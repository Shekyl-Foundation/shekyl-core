// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool door: the validator's own judgement of one transaction, and
//! nothing else (DRS-E5 PR-b b2; `DRS_E5_POOL_ALT_PRUNE.md` §2.2).
//!
//! Three calls, in order:
//!
//! 1. [`judge_lone_stateless`] — the function `form` runs at every slot,
//!    at `TxSlot::Lone`: `tx_form` (CEN-M2: the full NIC set), the
//!    signatures, the proofs against the claim read off this chain
//!    ([`ReferenceClaims::for_transaction`]), and the range proof as a
//!    batch of one. Its answer is a [`StatelessPass`], and a pass the pool
//!    already holds for the transaction is the answer again while its rule
//!    set and its claim hold (CEN-M8; the review of #1102, S1): nothing is
//!    verified twice.
//! 2. [`judge_lone_against`] over [`PoolView`] — `tx_against` at `Lone`,
//!    the view-bound half `validate` runs per slot, with the pool's key
//!    images added (CEN-M6, CEN-M7); it compares the chain's `(height,
//!    root)` at the reference with the claim step 1 verified. An emission
//!    claim's backing proof and auths (CEN-J25) are verified there, and a
//!    fact the pool kept from the claim's last judgement is the answer
//!    again while its key holds (`RV-Q4`): the claim's chain reads run
//!    every time, its proofs once.
//! 3. [`policy_form`] — CEN-M3, M4 and M5 over the relay floor window at
//!    the connecting height.
//!
//! Step 1 is [`stateless`], which needs no pool: a caller holding a lock
//! runs it before taking the lock and hands its pass to [`judge`], which
//! re-reads the claim under the lock and runs step 1 again only if the
//! claim moved in between.
//!
//! The answer names the step that refused, and the first refusal is the
//! answer: the pool drops a refused transaction whichever step refused it.
//! The submit engine reads the step to classify its reply (a chain-bound
//! refusal may be a race with a block or a held spend, `rust_pool_shim`).
//!
//! What depends on the tip alone is read once per tip, not once per
//! transaction ([`AtTip`]; `POOL_OWNER_ROUND.md` §5i, `RV-Q2`): the
//! connecting height, the claims of every header in CEN-I11's window and
//! the relay floors. A caller judging many transactions at one tip — a
//! reconcile, a batch of carried bodies, the relayed lane between tip
//! moves — reads it once and hands it to each judgement.
//!
//! A reconcile offers each held entry to [`rejudge`]. When the chain only
//! grew under the entry, that keeps a spend whose pass stands, the policy
//! alone run; every other entry is [`judge`].
//!
//! Steps 2 and 3 read the view step 1's claim was read off: [`judge`]
//! refuses an [`AtTip`] read at another tip than its view's, as
//! [`DoorFault::TipMoved`]. A [`Stale`](shekyl_chain_rules::Stale) from the
//! comparison is the validator's, and comes back inside
//! [`DoorFault::Chain`]. A relay-floor window the tip has dropped under is
//! [`DoorFault::TipMoved`] too: the transaction is unjudged. The floors the
//! policy sees are floors the chain recorded.

use shekyl_chain_rules::{
    judge_lone_against, judge_lone_stateless, policy_form, relay_floor_window, AdmissionPolicy,
    AgainstPass, AtHeight, ChainView, ClaimProofs, EmissionProofs, Fault, InvalidBlock,
    PolicyCoverage, PolicyRefused, ReferenceClaims, RuleSet, StatelessPass, Tip, ViewRead,
};
use std::sync::Arc;

use shekyl_network::ChainNetwork;
use shekyl_types::{BlockHeight, KeyImage};
use shekyl_wire::Transaction;

use crate::committed::Extension;
use crate::view::{KeyImages, PoolView};

/// What the door decided about one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// Every row passed.
    Admitted {
        /// Step 1's pass: what the proof verified against (CEN-M8's
        /// anchor) and the consensus rows it recorded. Boxed: every enum
        /// that carries a judgement would otherwise carry its size.
        pass: Box<StatelessPass>,
        /// Step 2's pass: the consensus rows it recorded, and how CEN-J25
        /// stood on an emission claim's two proofs. Boxed, as step 1's is.
        against: Box<AgainstPass>,
        /// The policy rows step 3 recorded.
        policy: PolicyCoverage,
    },
    /// Refused on the transaction's bytes (step 1): no chain admits it.
    Stateless(InvalidBlock),
    /// Refused by the chain-bound half (step 2), against this chain.
    Chain(InvalidBlock),
    /// Admitted by the consensus rows and refused by the admission policy
    /// (step 3).
    Policy(PolicyRefused),
}

/// What a held entry keeps from the door's last admission of it, handed
/// back at its next judgement: step 1's pass (CEN-M8's cache) and an
/// emission claim's CEN-J25 proofs (`RV-Q4`). Each is the answer again only
/// while its key holds, which the validator decides
/// ([`StatelessPass::standing_under`], [`judge_lone_against`]); the door
/// reads what is kept and never takes it on trust. Both are minted by the
/// validator alone, so nothing kept is a verdict the pool made up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// Step 1's pass; `None` judges step 1 afresh.
    pub pass: Option<StatelessPass>,
    /// An emission claim's two proofs; `None` off the class, or before
    /// the claim's first admission.
    pub proofs: Option<EmissionProofs>,
}

impl Kept {
    /// What an admission leaves to keep: its step-1 pass, and the proofs
    /// step 2 verified or kept.
    #[must_use]
    pub fn admitted(pass: &StatelessPass, against: &AgainstPass) -> Self {
        Self {
            pass: Some(*pass),
            proofs: against.claim_proofs().map(|claim| claim.proofs()),
        }
    }
}

/// Why the door could not judge. Never a judgement about the transaction.
///
/// A [`Fault`] is the validator's: the view failed, a store invariant
/// broke, or a premise of block admission went stale. A tip that dropped
/// under the relay-floor window is this door's own fact. [`Stale`](shekyl_chain_rules::Stale)
/// tells a driver to redo `form`, and the pool door is not `form`.
/// [`Fault::Corrupt`] is data no conforming store holds; a moved tip is a
/// chain that moved, and a corrupt arm reaching a connect would halt the
/// writer. The policy's empty window is CEN-M3, a fee refusal, so the
/// floors handed to it are floors the chain recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoorFault<F> {
    /// The validator could not judge against this view.
    Chain(Fault<F>),
    /// The window was read at `asked`, and that height was above the tip.
    /// `now` is the connecting height read again afterwards. The
    /// transaction is unjudged; the caller reads the chain again and judges
    /// once more. Equal heights stay this fault: the window was not priced,
    /// and nothing fills it in afterwards.
    TipMoved {
        /// The connecting height the window was read at.
        asked: BlockHeight,
        /// The connecting height read again after the window answered
        /// [`AtHeight::AboveTip`].
        now: BlockHeight,
    },
}

/// The floors `window` recorded at `asked`, or why it priced none.
///
/// `now` is the connecting height a caller re-read after [`AtHeight::AboveTip`].
/// A recorded window passes through. An absent one is [`DoorFault::TipMoved`]
/// at `(asked, now)`. A view fault stays the validator's [`DoorFault::Chain`].
fn priced_floors<F>(
    window: Result<AtHeight<Vec<u64>>, ViewRead<F>>,
    asked: BlockHeight,
    now: BlockHeight,
) -> Result<Vec<u64>, DoorFault<F>> {
    match window {
        Ok(AtHeight::Recorded(floors)) => Ok(floors),
        Ok(AtHeight::AboveTip) => Err(DoorFault::TipMoved { asked, now }),
        Err(read) => Err(DoorFault::Chain(read.into())),
    }
}

/// What the door reads that depends on the tip alone, read once per tip
/// (module docs): the tip, the height a block carrying a transaction would
/// connect at, the rule set in force there, the claim of every header in
/// CEN-I11's window, and the relay floors the window recorded. Built only
/// by [`AtTip::read`], from one view, so its parts agree with each other;
/// a test build may replace the floors (`with_floors`).
#[derive(Clone, Debug)]
pub struct AtTip {
    tip: Option<Tip>,
    connecting: BlockHeight,
    rule_set: RuleSet,
    claims: ReferenceClaims,
    floors: Arc<[u64]>,
}

impl AtTip {
    /// Read the tip's facts off `chain`, whose connecting height is under
    /// `rule_set`.
    ///
    /// # Errors
    ///
    /// [`DoorFault::Chain`] for the view's fault; [`DoorFault::TipMoved`]
    /// when the relay-floor window's height is above the tip.
    pub fn read<'id, V: ChainView<'id>>(
        chain: &V,
        rule_set: RuleSet,
    ) -> Result<Self, DoorFault<V::Fault>> {
        let tip = tip_of(chain)?;
        let connecting = Tip::connecting_height(tip.as_ref());
        let claims = ReferenceClaims::in_window(chain, connecting)
            .map_err(|fault| DoorFault::Chain(Fault::View(fault)))?;
        // The window ends at `connecting`. A view that holds still records
        // it. One whose tip dropped answers [`AtHeight::AboveTip`]; the
        // height read again is what the caller retries against. The policy
        // never sees an empty window manufactured for that answer.
        let window = relay_floor_window(chain, connecting);
        let now = if matches!(window, Ok(AtHeight::AboveTip)) {
            Tip::connecting_height(tip_of(chain)?.as_ref())
        } else {
            connecting
        };
        let floors = priced_floors(window, connecting, now)?;
        Ok(Self {
            tip,
            connecting,
            rule_set,
            claims,
            floors: floors.into(),
        })
    }

    /// The tip these facts were read at.
    #[must_use]
    pub const fn tip(&self) -> Option<Tip> {
        self.tip
    }

    /// The height a block carrying a transaction would connect at.
    #[must_use]
    pub const fn connecting(&self) -> BlockHeight {
        self.connecting
    }

    /// The rule set in force at [`Self::connecting`].
    #[must_use]
    pub const fn rule_set(&self) -> &RuleSet {
        &self.rule_set
    }

    /// The claim of every header in CEN-I11's window at
    /// [`Self::connecting`].
    #[must_use]
    pub const fn claims(&self) -> &ReferenceClaims {
        &self.claims
    }

    /// The relay floors the window recorded at [`Self::connecting`].
    #[must_use]
    pub fn floors(&self) -> &[u64] {
        &self.floors
    }

    /// Whether `chain` stands at the tip these facts were read at.
    ///
    /// # Errors
    ///
    /// [`DoorFault::Chain`] for the view's fault; [`DoorFault::TipMoved`]
    /// when it stands elsewhere, with the height it would connect at.
    pub fn holds_on<'id, V: ChainView<'id>>(&self, chain: &V) -> Result<(), DoorFault<V::Fault>> {
        let now = tip_of(chain)?;
        if now == self.tip {
            return Ok(());
        }
        Err(DoorFault::TipMoved {
            asked: self.connecting,
            now: Tip::connecting_height(now.as_ref()),
        })
    }
}

#[cfg(any(test, feature = "owner-test-seams"))]
impl AtTip {
    /// These facts with the relay floors `floors` in place of the ones the
    /// window recorded: for the tests of a reconcile whose floors rose
    /// since an entry was admitted. No regtest chain raises its floor: its
    /// volume stays under the release multiplier's lower clamp, so only the
    /// falling base reward moves it. Test builds only.
    #[must_use]
    pub fn with_floors(self, floors: Vec<u64>) -> Self {
        Self {
            floors: floors.into(),
            ..self
        }
    }
}

/// `chain`'s tip, a view fault as the door's.
fn tip_of<'id, V: ChainView<'id>>(chain: &V) -> Result<Option<Tip>, DoorFault<V::Fault>> {
    chain
        .tip()
        .map_err(|fault| DoorFault::Chain(Fault::View(fault)))
}

/// Step 1 for `tx` against `chain` under `rule_set`, at the height a block
/// carrying it would connect at: `prior` when it still holds, else the
/// judgement itself (module docs). It reads only the transaction's own
/// claim: the shape for a proof worker, which judges one transaction per
/// read. A caller judging many at one tip hands [`judge`] an [`AtTip`].
///
/// # Errors
///
/// The view's fault. None is a judgement about the transaction.
pub fn stateless<'id, V: ChainView<'id>>(
    tx: &Transaction,
    chain: &V,
    rule_set: &RuleSet,
    network: &ChainNetwork,
    prior: Option<&StatelessPass>,
) -> Result<Result<StatelessPass, InvalidBlock>, Fault<V::Fault>> {
    let connecting = Tip::connecting_height(chain.tip().map_err(Fault::View)?.as_ref());
    let claims = ReferenceClaims::for_transaction(chain, connecting, tx).map_err(Fault::View)?;
    Ok(judge_lone_stateless(tx, rule_set, network, &claims, prior))
}

/// Judge `tx` for the pool holding `pool`, against `chain` at `at` under
/// `policy`: the three calls of the module docs, at the
/// height a block carrying it would connect at. `kept` is what the caller
/// already holds for `tx`: the pool's, at a reconcile, or a step-1 pass a
/// proof worker computed off the owner's thread. [`Kept::default`] judges
/// afresh.
///
/// # Errors
///
/// [`DoorFault::Chain`] for the view's fault, a store invariant observed
/// broken ([`Fault::Corrupt`]), or a [`Fault::Stale`] — the claim's read
/// and the comparison's read answered from different chains.
/// [`DoorFault::TipMoved`] when `chain` does not stand at `at`'s tip. None
/// of these is a judgement about the transaction.
pub fn judge<'id, V: ChainView<'id>>(
    tx: &Transaction,
    chain: &V,
    at: &AtTip,
    pool: &KeyImages,
    network: &ChainNetwork,
    policy: &AdmissionPolicy,
    kept: Kept,
) -> Result<Judged, DoorFault<V::Fault>> {
    at.holds_on(chain)?;
    let rule_set = at.rule_set();
    let pass = match judge_lone_stateless(tx, rule_set, network, at.claims(), kept.pass.as_ref()) {
        Ok(pass) => pass,
        Err(refused) => return Ok(Judged::Stateless(refused)),
    };
    let view = PoolView::new(chain, pool);
    let against = match judge_lone_against(
        tx,
        &view,
        rule_set,
        network,
        pass.proven(),
        kept.proofs.as_ref(),
    )
    .map_err(DoorFault::Chain)?
    {
        Ok(against) => against,
        Err(refused) => return Ok(Judged::Chain(refused)),
    };
    Ok(match policy_at(tx, at, policy) {
        Err(refused) => Judged::Policy(refused),
        Ok(policy) => Judged::Admitted {
            pass: Box::new(pass),
            against: Box::new(against),
            policy,
        },
    })
}

/// Step 3 alone, over `at`'s relay floors: [`judge`]'s third call, and
/// [`rejudge`]'s when a spend's pass stands on the extension.
///
/// # Errors
///
/// The policy's refusal.
fn policy_at(
    tx: &Transaction,
    at: &AtTip,
    policy: &AdmissionPolicy,
) -> Result<PolicyCoverage, PolicyRefused> {
    policy_form(tx, policy, at.floors())
}

/// One held entry as [`rejudge`] sees it: the body, the key images it
/// spends, what its last admission kept, and a step 1 planted outside the
/// lock (`None` when the entry's own pass is the one to use).
pub(crate) struct HeldFacts<'a> {
    pub(crate) tx: &'a Transaction,
    pub(crate) images: &'a [KeyImage],
    pub(crate) kept: Kept,
    pub(crate) staged: Option<Result<StatelessPass, InvalidBlock>>,
}

/// What [`rejudge`] decided about one held entry.
pub(crate) enum Rejudged {
    /// The pass stood on the extension, so only the policy ran. `Ok` is the
    /// entry's own [`Kept`]. `Err` is the policy's refusal. Steps 1 and 2
    /// did not run either way.
    Lookup(Result<Kept, PolicyRefused>),
    /// The door's three steps admitted it.
    Admitted {
        /// What the next judgement keeps.
        kept: Kept,
        /// J25 stood on the proofs kept from the last judgement.
        claim_kept: bool,
    },
    /// The chain already holds the transaction.
    Mined,
    /// A step refused it.
    Refused(Judged),
}

/// Re-judge one held entry at `at`.
///
/// When `extension` says the chain only grew, a spend whose kept pass
/// stands on that extension and whose key images no block on the way spent
/// is kept under the policy alone. The kept pass is that question. A step
/// 1 planted for this round is not consulted: an entry planted with no
/// pass has nothing that stands, so it is [`judge`], and a planted result
/// does not override a pass that stands at this tip. Every other entry is
/// [`judge`], after the mined check, a planted refusal included, so a
/// refusal is the door's own.
///
/// # Errors
///
/// As [`judge`], plus the view's fault from the mined check.
pub(crate) fn rejudge<'id, V: ChainView<'id>>(
    facts: &HeldFacts<'_>,
    chain: &V,
    at: &AtTip,
    pool: &KeyImages,
    network: &ChainNetwork,
    policy: &AdmissionPolicy,
    extension: Option<&Extension>,
) -> Result<Rejudged, DoorFault<V::Fault>> {
    if let (Some(extension), Some(pass)) = (extension, facts.kept.pass) {
        let stands = !extension.spent_any(facts.images)
            && pass.stands_on_extension(facts.tx, at.rule_set(), network, at.claims());
        if stands {
            return Ok(Rejudged::Lookup(
                policy_at(facts.tx, at, policy).map(|_| facts.kept),
            ));
        }
    }
    let txid = facts.tx.txid_parts().hash;
    if chain
        .has_transaction(&txid)
        .map_err(|fault| DoorFault::Chain(Fault::View(fault)))?
    {
        return Ok(Rejudged::Mined);
    }
    let judged = if let Some(Err(refused)) = facts.staged {
        Judged::Stateless(refused)
    } else {
        let pass = match facts.staged {
            Some(Ok(pass)) => Some(pass),
            _ => facts.kept.pass,
        };
        judge(
            facts.tx,
            chain,
            at,
            pool,
            network,
            policy,
            Kept { pass, ..facts.kept },
        )?
    };
    Ok(match judged {
        Judged::Admitted { pass, against, .. } => Rejudged::Admitted {
            claim_kept: matches!(against.claim_proofs(), Some(ClaimProofs::Kept(_))),
            kept: Kept::admitted(&pass, &against),
        },
        refused => Rejudged::Refused(refused),
    })
}

#[cfg(test)]
#[path = "door_tests.rs"]
mod door_tests;
