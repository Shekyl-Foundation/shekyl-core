// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The reconcile by lookup over real spends (`POOL_OWNER_ROUND.md` §5i,
//! `RV-Q3`): the connector tells the pool's owner what each committed write
//! did, and the owner's next reconcile looks its spends up in the blocks it
//! was told of — judging exactly as the door does, which a pool never told
//! of a block judges every entry at. A block the owner was not told of, or a
//! pop, sends every entry to the door. A spend the floor has risen past is
//! refused by the lookup's policy, as by the door's. A spend whose reference
//! aged out reaches the door's refusal with its step 1 not run again: its
//! pass stands without the claim, as step 1 would record it.

use std::sync::Arc;

use shekyl_chain_rules::{
    admissible_references, judge_lone_stateless, newest_admissible_reference, AdmissionPolicy,
    CenRow, HeaderView, PolicyRefused, PolicyRow, RuleSet, StatelessPass, Tip,
};
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_harness_spender::Spender;
use shekyl_mempool::owner::{Answer, NodeDoor};
use shekyl_mempool::{
    Admission, AtTip, CommittedBlock, Judged, Pool, ReadScope, Recheck, Reconciled, Removed,
    TipChange,
};
use shekyl_types::{BlockHeight, TxHash, UnixSeconds};
use shekyl_wire::Transaction;

use crate::pool_door_tests::{matured, AT};
use crate::pool_owner_support::{held, offer, pool_owner_counted, Under, WAIT};
use crate::priced::{fee_at, SIZING_FEE};
use crate::scenario::RULES;
use crate::test_support::{h, FIRST_SPEND_HEIGHT};

/// The owner's wall clock, and the never-told pool's: one receive hour, so
/// both hold their entries in the same order.
const WALL: UnixSeconds = UnixSeconds::from_raw(10);

/// Reconcile through the owner, as the tip follower asks.
pub(crate) fn reconcile(node: &NodeDoor) -> Reconciled {
    node.tip_moved()
        .expect("the owner runs")
        .recv_timeout(WAIT)
        .expect("answered")
        .expect("it reconciles")
}

/// `store`'s chain as it stands, and the rule set at its connecting height.
fn at_tip<R>(store: &ChainStore, f: impl FnOnce(&SnapshotView<'_>, &RuleSet) -> R) -> R {
    let snapshot = store.begin_read().expect("a snapshot");
    let view = SnapshotView::new(&snapshot);
    let connecting = Tip::connecting_height(view.tip().expect("the tip").as_ref());
    f(&view, &RULES.in_force(connecting))
}

/// `tx`'s step 1 at `store`'s tip, judged afresh.
fn step1(store: &ChainStore, tx: &Transaction) -> StatelessPass {
    at_tip(store, |view, rule_set| {
        let at = AtTip::read(view, *rule_set).expect("the tip's facts");
        judge_lone_stateless(
            tx,
            rule_set,
            &shekyl_network::ChainNetwork::HARNESS,
            at.claims(),
            None,
        )
        .expect("step 1 admits it")
    })
}

/// A pool the test drives itself, told of a block only when the test tells
/// it: never told, its every reconcile is the door's.
struct Direct(Pool);

impl Direct {
    fn holding(store: &ChainStore, spends: &[&Transaction]) -> Self {
        at_tip(store, |view, rule_set| {
            let mut pool =
                Pool::empty(view, shekyl_network::ChainNetwork::HARNESS).expect("the limits read");
            let at = AtTip::read(view, *rule_set).expect("the tip's facts");
            for tx in spends {
                let admitted = pool
                    .admit(
                        (*tx).clone(),
                        ReadScope::Held,
                        WALL,
                        view,
                        &at,
                        &AdmissionPolicy::GENESIS,
                    )
                    .expect("no fault");
                assert!(
                    matches!(admitted, Admission::Admitted { .. }),
                    "{admitted:?}"
                );
            }
            Self(pool)
        })
    }

    fn reconcile(&mut self, store: &ChainStore) -> Reconciled {
        self.reconcile_with(store, |at| at)
    }

    /// Reconcile at the facts `facts` makes of the tip's.
    fn reconcile_with(
        &mut self,
        store: &ChainStore,
        facts: impl FnOnce(AtTip) -> AtTip,
    ) -> Reconciled {
        at_tip(store, |view, rule_set| {
            let at = facts(AtTip::read(view, *rule_set).expect("the tip's facts"));
            self.0
                .reconcile(view, &at, &AdmissionPolicy::GENESIS)
                .expect("it reconciles")
        })
    }
}

/// A spend of coinbase 0 paying `floor`, built as if listed where its
/// newest reference is the window's oldest at `connecting`: admitted now,
/// and out of the window one block on.
pub(crate) fn aging_spend(
    spender: &Spender,
    wallet: &shekyl_harness_spender::MinerWallet,
    connecting: BlockHeight,
    floor: u64,
) -> Transaction {
    let (oldest, _) = admissible_references(connecting).expect("a window");
    let listed_at = oldest + shekyl_chain_rules::REFERENCE_BLOCK_MIN_AGE;
    assert_eq!(newest_admissible_reference(listed_at), Some(oldest));
    let sized = spender.spend_coinbase(wallet, h(0), listed_at, SIZING_FEE);
    spender.spend_coinbase(wallet, h(0), listed_at, fee_at(&sized, floor))
}

/// The row a removal names, for a refusal at the chain-bound half.
fn chain_row(removed: &Removed) -> Option<CenRow> {
    match removed {
        Removed::Refused(Judged::Chain(refused)) => Some(refused.rule),
        _ => None,
    }
}

/// Four spends and a rival, then one block mining the first and the rival.
/// The owner's reconcile looks up: the mined one is mined, the spend whose
/// key image the rival took is refused at CEN-I7, the one whose reference
/// the block pushed out of CEN-I11's window is refused there, and the last
/// stands without the door. A pool never told of the block judges every
/// entry at the door and decides the same, entry by entry, and holds the
/// same entries and key images after.
///
/// Then a block the owner is not told of, and a pop, each send every entry
/// to the door; a block it is told of after a door reconcile is looked up
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_by_lookup_judges_as_the_door_does() {
    let (mut x, mut mined) = matured("pool-lookup").await;
    // Long enough that a spend admitted now can reference the oldest block
    // CEN-I11 admits, and that block holds coinbase 0's output.
    mined.extend(x.mine(REFERENCE_SPAN).await);
    let connecting = h(AT + REFERENCE_SPAN);
    let (oldest, _) = admissible_references(connecting).expect("a window");
    assert_eq!(
        oldest,
        h(FIRST_SPEND_HEIGHT),
        "the fixture's oldest reference"
    );

    // Built before the owner holds the store: the floor is read through it.
    let floor = x.connecting_relay_floor().await;
    let spender = Spender::on(x.network_id(), &mined);
    let wallet = x.wallet();
    let paying = |coinbase: u64, above: u64| {
        let sized = spender.spend_coinbase(wallet, h(coinbase), connecting, SIZING_FEE);
        spender.spend_coinbase(
            wallet,
            h(coinbase),
            connecting,
            fee_at(&sized, floor) + above,
        )
    };
    let aging = aging_spend(&spender, wallet, connecting, floor);
    let mined_one = paying(1, 0);
    let standing = paying(2, 0);
    let conflicted = paying(3, 0);
    let rival = paying(3, 1);
    assert_ne!(conflicted.txid_parts().hash, rival.txid_parts().hash);

    let store: Arc<ChainStore> = x.store();
    let (owner, probe) = pool_owner_counted(&store, WALL, &Under::harness());
    let node = owner.node();
    let operator = owner.operator();
    x.wire_pool(Some(owner.node())).await;
    // The aging spend's step 1 where it is admitted, its reference claimed.
    let aging_pass = step1(&store, &aging);
    assert!(aging_pass.proven().is_some(), "admitted on its reference");

    // No reconcile has finished: nothing to look up from.
    assert_eq!(reconcile(&node).recheck, Recheck::Door);
    let spends = [&aging, &mined_one, &standing, &conflicted];
    for tx in spends {
        let answer = offer(&operator, (*tx).clone());
        assert!(
            matches!(answer, Answer::Settled(Admission::Admitted { .. })),
            "{answer:?}"
        );
    }
    let mut door = Direct::holding(&store, &spends);

    // Every offer's step 1 has run: an answer comes after its proofs.
    let runs = probe.runs();
    x.mine_listing(vec![mined_one.clone(), rival])
        .await
        .unwrap_or_else(|outcome| panic!("the block connects: {outcome}"));
    // The aging spend's reference has no claim at the new tip. Its kept
    // pass stands as step 1 judges it afresh there, so the owner runs no
    // step 1 for it before the door refuses it at CEN-I11.
    at_tip(&store, |view, rule_set| {
        let at = AtTip::read(view, *rule_set).expect("the tip's facts");
        let network = shekyl_network::ChainNetwork::HARNESS;
        let afresh = judge_lone_stateless(&aging, rule_set, &network, at.claims(), None)
            .expect("step 1 admits it without a claim");
        assert_eq!(afresh.proven(), None, "the reference has no claim");
        assert_eq!(
            aging_pass.standing_under(&aging, rule_set, &network, at.claims()),
            Some(afresh)
        );
    });
    let looked = reconcile(&node);
    assert_eq!(probe.runs(), runs, "no step 1 ran for the aged-out spend");
    let judged = door.reconcile(&store);

    assert_eq!(looked.recheck, Recheck::Lookup { stood: 1 });
    assert_eq!(judged.recheck, Recheck::Door);
    assert_eq!(looked.admitted, judged.admitted, "the same entries stay");
    assert_eq!(
        looked.removed, judged.removed,
        "and leave, for the same reasons"
    );
    // Every cause the lookup decides is here (rule 47).
    let id = |tx: &Transaction| tx.txid_parts().hash;
    assert_eq!(looked.admitted, vec![id(&standing)]);
    let removed = |txid: TxHash| {
        looked
            .removed
            .iter()
            .find(|(gone, _)| *gone == txid)
            .map(|(_, why)| why.clone())
            .expect("removed")
    };
    assert_eq!(removed(id(&mined_one)), Removed::Mined);
    assert_eq!(chain_row(&removed(id(&conflicted))), Some(CenRow::I7));
    assert_eq!(chain_row(&removed(id(&aging))), Some(CenRow::I11));
    // The pool the lookup left is the door's.
    let rows = held(&operator);
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        judged.admitted
    );
    let images: usize = rows.iter().map(|row| row.key_images.len()).sum();
    assert_eq!(images, door.0.relay_view().key_images().len());
    for row in rows.iter() {
        for image in row.key_images.iter() {
            assert_eq!(
                door.0.relay_view().key_images().spender(image),
                Some(row.id)
            );
        }
    }

    // A block the owner is not told of: the chain grew past what the ledger
    // holds, so every entry goes to the door.
    x.wire_pool(None).await;
    x.mine(1).await;
    x.wire_pool(Some(owner.node())).await;
    let untold = reconcile(&node);
    assert_eq!(untold.recheck, Recheck::Door);
    assert_eq!(untold.admitted, vec![id(&standing)]);
    // Told again: looked up from the door's reconcile.
    let told = x.mine(1).await;
    assert_eq!(reconcile(&node).recheck, Recheck::Lookup { stood: 1 });

    // A pop: the chain under the pool did not only grow.
    let below = BlockHeight::from_raw(told[0].height.to_raw() - 1);
    x.rewind_to(below).await.expect("the rewind lands");
    x.mine(1).await;
    let rewound = reconcile(&node);
    assert_eq!(rewound.recheck, Recheck::Door);
    assert_eq!(rewound.admitted, vec![id(&standing)]);

    drop(operator);
    owner.stop();
    x.close().await;
}

/// The blocks mined past the matured prefix: CEN-I11's span less the two
/// the prefix holds past coinbase 0's maturity, so the oldest reference at
/// the next connecting height is the first that holds its output.
pub(crate) const REFERENCE_SPAN: u64 =
    shekyl_chain_rules::REFERENCE_BLOCK_MAX_AGE.to_raw() - (AT - FIRST_SPEND_HEIGHT);

/// How far the floors rise under the held spends: by this factor.
const FLOOR_RISE: u64 = 2;

/// Two spends held at the floor and one block on, the floors risen by
/// [`FLOOR_RISE`]: the one that paid the old floor is refused at CEN-M3,
/// and the one that paid the risen floor stands, by the lookup as at the
/// door. No regtest chain raises its floor (`AtTip::with_floors`), so both
/// reconciles read the risen floors through that seam; the chain, the
/// spends and their passes are real.
#[tokio::test(flavor = "multi_thread")]
async fn a_floor_risen_past_a_held_spend_refuses_it_on_the_lookup_as_at_the_door() {
    let (mut x, mined) = matured("pool-lookup-floor").await;
    let floor = x.connecting_relay_floor().await;
    let spender = Spender::on(x.network_id(), &mined);
    let wallet = x.wallet();
    let paying_at = |coinbase: u64, rate: u64| {
        let sized = spender.spend_coinbase(wallet, h(coinbase), h(AT), SIZING_FEE);
        spender.spend_coinbase(wallet, h(coinbase), h(AT), fee_at(&sized, rate))
    };
    let priced_out = paying_at(0, floor);
    let paying = paying_at(1, floor * FLOOR_RISE);

    let store: Arc<ChainStore> = x.store();
    let spends = [&priced_out, &paying];
    let mut looked = Direct::holding(&store, &spends);
    let mut door = Direct::holding(&store, &spends);
    // The looked-up pool's base: a finished reconcile at the tip it admitted
    // at.
    assert_eq!(looked.reconcile(&store).recheck, Recheck::Door);

    let parent = mined.last().expect("the matured prefix").hash;
    let block = x.mine(1).await.remove(0);
    looked
        .0
        .note_committed(TipChange::Extended(vec![CommittedBlock::listing(
            Tip {
                height: block.height,
                hash: block.hash,
            },
            parent,
            &block.template.transactions,
        )]));
    let risen = |at: AtTip| {
        let floors = at.floors().iter().map(|floor| floor * FLOOR_RISE).collect();
        at.with_floors(floors)
    };
    let looked_up = looked.reconcile_with(&store, risen);
    let judged = door.reconcile_with(&store, risen);

    // Both are judged by lookup, and its policy refuses one: the refusal
    // is the lookup's own, not the door's.
    assert_eq!(looked_up.recheck, Recheck::Lookup { stood: 2 });
    assert_eq!(judged.recheck, Recheck::Door);
    assert_eq!(looked_up.admitted, judged.admitted, "the same entries stay");
    assert_eq!(
        looked_up.removed, judged.removed,
        "and leave, for the same reasons"
    );
    let id = |tx: &Transaction| tx.txid_parts().hash;
    assert_eq!(looked_up.admitted, vec![id(&paying)]);
    assert_eq!(
        looked_up.removed,
        vec![(
            id(&priced_out),
            Removed::Refused(Judged::Policy(PolicyRefused {
                rule: PolicyRow::M3
            }))
        )]
    );
    x.close().await;
}
