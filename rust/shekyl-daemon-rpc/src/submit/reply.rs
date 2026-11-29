// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A submit's reply to its offer at the pool's owner: the facts at the two
//! readings, and the verdict named from the door's answer.
//!
//! Both calls run on the owner's thread. The first reading is keyed lookups
//! scoped to what the caller may know ([`FirstReading`]); it is the
//! baseline a moved premise is measured against. The answer comes with the
//! reading made when it was given: keyed again for an answer before the
//! proofs, the whole view after them.

use std::sync::mpsc::Sender;
use std::sync::Arc;

use shekyl_chain_rules::{policy_form, relay_floor_window, AtHeight, PolicyRow, Tip};
use shekyl_chain_store::store::{ReadSnapshot, SnapshotView};
use shekyl_mempool::owner::{
    Answer, Facts, FirstReading, KeyedChain, KeyedPool, OfferReply, Reading,
};
use shekyl_mempool::{shown, RelayView};
use shekyl_rpc_types::wire::tx::Verdict;
use shekyl_types::{BlockHash, BlockHeight, CurveTreeRoot, KeyImage, PCanonicalId, TxHash};

use crate::submit::engine::{classify, EngineFault, SubmitCaller};
use crate::submit::facts::{
    gather, ChainFacts, FactsUnread, FreshRefusals, OriginPublication, PoolFacts, Probes,
    SubmitFacts, ViewFacts,
};
use crate::submit::phase_a::ParsedSubmission;

/// This node's origin hold for a txid, on the relay task's clock.
pub type OriginHold = Arc<dyn Fn(&TxHash) -> Option<OriginPublication> + Send + Sync>;

/// One submit's reply.
pub(crate) struct SubmitReply {
    pub(crate) parsed: ParsedSubmission,
    pub(crate) probes: Probes,
    pub(crate) caller: SubmitCaller,
    pub(crate) origins: Option<OriginHold>,
    /// The first reading's facts: `None` until the owner took the offer,
    /// and when the chain could not be read then.
    pub(crate) baseline: Option<SubmitFacts>,
    pub(crate) done: Sender<(Result<Verdict, EngineFault>, bool)>,
}

impl SubmitReply {
    fn origin(&self) -> Option<OriginPublication> {
        self.origins
            .as_ref()
            .and_then(|origins| origins(&self.probes.txid))
    }
}

impl OfferReply for SubmitReply {
    fn first_reading(&mut self, reading: &FirstReading<'_, '_>) {
        self.baseline = gather(
            &Keyed(&reading.chain),
            &KeyedPoolFacts(&reading.pool),
            &self.probes,
            self.origin(),
            None,
        )
        .ok();
    }

    fn answered(self: Box<Self>, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
        let fresh = match facts {
            Some(Facts::Keyed(reading)) => gather(
                &Keyed(&reading.chain),
                &KeyedPoolFacts(&reading.pool),
                &self.probes,
                self.origin(),
                None,
            ),
            Some(Facts::Proved(reading)) => {
                fresh_refusals(reading, &self.parsed.tx).and_then(|refusals| {
                    gather(
                        &Proved {
                            snap: reading.snap,
                            view: reading.view,
                        },
                        &RelayFacts(reading.pool),
                        &self.probes,
                        self.origin(),
                        Some(refusals),
                    )
                })
            }
            None => Err(FactsUnread),
        };
        let verdict = classify(
            &self.parsed,
            &answer,
            self.baseline.as_ref(),
            fresh.ok().as_ref(),
            self.caller,
        );
        let _gone = self.done.send(verdict);
    }
}

/// What the pool and the chain as they stand would refuse a fresh
/// submission of `tx` for: the pool's room (CEN-M10) and the relay floor
/// at the tip (CEN-M3, by the policy step's own answer). A floor window
/// that cannot be read is unread facts, never "no floor".
fn fresh_refusals(
    reading: &Reading<'_, '_>,
    tx: &shekyl_wire::Transaction,
) -> Result<FreshRefusals, FactsUnread> {
    let tip = ViewFacts { view: reading.view }.tip()?;
    let connecting = Tip::connecting_height(tip.as_ref());
    let AtHeight::Recorded(floors) = unread(relay_floor_window(reading.view, connecting))? else {
        return Err(FactsUnread);
    };
    let floor = policy_form(tx, reading.policy, &floors)
        .is_err_and(|refused| refused.rule == PolicyRow::M3);
    Ok(FreshRefusals {
        room: reading.pool.refuses_for_room(tx),
        floor,
    })
}

/// The first reading's chain: keyed lookups only.
struct Keyed<'r, 'a, 's>(&'r KeyedChain<'a, 's>);

fn unread<T, E>(result: Result<T, E>) -> Result<T, FactsUnread> {
    result.map_err(|_| FactsUnread)
}

impl ChainFacts for Keyed<'_, '_, '_> {
    fn tip(&self) -> Result<Option<Tip>, FactsUnread> {
        unread(self.0.tip())
    }
    fn tx_height(&self, txid: &TxHash) -> Result<Option<BlockHeight>, FactsUnread> {
        unread(self.0.tx_height(txid))
    }
    fn has_key_image(&self, image: &KeyImage) -> Result<bool, FactsUnread> {
        unread(self.0.has_key_image(image))
    }
    fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, FactsUnread> {
        unread(self.0.height_of(hash))
    }
    fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, FactsUnread> {
        unread(self.0.root_at(height))
    }
    fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, FactsUnread> {
        unread(self.0.depth_at(height))
    }
    fn bond(&self, persona: &PCanonicalId) -> Result<Option<(u64, Vec<u64>)>, FactsUnread> {
        let record = unread(self.0.bond_record(persona))?;
        Ok(record.map(|record| {
            (
                record.bonded_total.to_raw(),
                record
                    .claimed_settlement_epochs
                    .iter()
                    .map(|epoch| epoch.to_raw())
                    .collect(),
            )
        }))
    }
}

/// The second reading's chain: the view, and the snapshot for a
/// transaction's height.
struct Proved<'a, 's> {
    snap: &'a ReadSnapshot<'s>,
    view: &'a SnapshotView<'s>,
}

impl ChainFacts for Proved<'_, '_> {
    fn tip(&self) -> Result<Option<Tip>, FactsUnread> {
        ViewFacts { view: self.view }.tip()
    }
    fn tx_height(&self, txid: &TxHash) -> Result<Option<BlockHeight>, FactsUnread> {
        Ok(unread(self.snap.tx_location(txid))?.map(|location| location.height))
    }
    fn has_key_image(&self, image: &KeyImage) -> Result<bool, FactsUnread> {
        ViewFacts { view: self.view }.has_key_image(image)
    }
    fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, FactsUnread> {
        ViewFacts { view: self.view }.height_of(hash)
    }
    fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, FactsUnread> {
        ViewFacts { view: self.view }.root_at(height)
    }
    fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, FactsUnread> {
        ViewFacts { view: self.view }.depth_at(height)
    }
    fn bond(&self, persona: &PCanonicalId) -> Result<Option<(u64, Vec<u64>)>, FactsUnread> {
        ViewFacts { view: self.view }.bond(persona)
    }
}

/// The first reading's pool: what the caller may know.
struct KeyedPoolFacts<'r, 'a>(&'r KeyedPool<'a>);

impl PoolFacts for KeyedPoolFacts<'_, '_> {
    fn presence(&self, txid: &TxHash) -> Option<bool> {
        self.0.record(txid).map(|record| shown(&record))
    }
    fn spender(&self, image: &KeyImage) -> Option<(TxHash, bool)> {
        let spender = self.0.spender(image)?;
        let shown = self.0.record(&spender).is_some_and(|record| shown(&record));
        Some((spender, shown))
    }
}

/// The second reading's pool: every entry (the proofs have run).
struct RelayFacts<'a>(RelayView<'a>);

impl PoolFacts for RelayFacts<'_> {
    fn presence(&self, txid: &TxHash) -> Option<bool> {
        self.0.record(txid).map(|record| shown(&record))
    }
    fn spender(&self, image: &KeyImage) -> Option<(TxHash, bool)> {
        let spender = self.0.key_images().spender(image)?;
        let shown = self.0.record(&spender).is_some_and(|record| shown(&record));
        Some((spender, shown))
    }
}
