// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The drain from the exit keys (`STAKING_SERVICE.md` §7).
//!
//! A release pays a staking slot's exit keys. The exit-key scan holds what
//! it paid in the ledger ([`LedgerBlock::exit_transfers`](shekyl_engine_state::LedgerBlock::exit_transfers)),
//! and this moves it to the wallet's own address: one sweep for each slot
//! that holds anything, built and submitted on the ordinary send path
//! ([`PendingTxEngine::build_sweep`]). The send journal's row is the one
//! durable record of a drain, as it is of a payment; nothing here keeps
//! another.
//!
//! Nothing is asked of the user and nothing is remembered between looks.
//! A slot whose outputs cannot be spent yet (not mature, the tree behind,
//! a drain already in flight holding them) is refused by the build as a
//! payment would be, and the next look tries again. A build that was not
//! submitted is discarded, so its inputs are free for that look.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Weak;

use shekyl_engine_state::KeySet;
use shekyl_types::PSlot;
use shekyl_units::AtomicUnits;

use super::super::error::{SendError, SubmitError};
use super::super::ledger_owner::{LedgerHandle, LedgerStopped};
use super::super::pending::{FeePriority, SubmitReceipt, TxDestination};
use super::super::signer::EngineSignerKind;
use super::super::traits::{
    DaemonEngine, EconomicsEngine, PendingTxEngine, PersistenceEngine, RefreshEngine,
};
use super::super::Engine;
use shekyl_types::ChainCount;

use super::{CadenceLeg, WeakEngine};

/// What one look did for one slot.
#[derive(Debug)]
pub(crate) enum ExitDrain {
    /// The drain left for the node. The send journal holds its row.
    Sent {
        /// The node's verdict on the drain.
        receipt: SubmitReceipt,
        /// What the drain pays the wallet's own address: everything this
        /// sweep could spend, less the fee.
        amount: AtomicUnits,
        /// Candidates the input limit left on the slot. The next sweep
        /// moves them. Zero means this sweep took every candidate.
        candidates_left: usize,
    },
    /// Nothing could be built now. Most refusals lift with time: an output
    /// not yet spendable, the tree behind, a drain in flight.
    NotBuilt(SendError),
    /// Built and not sent; the reservation was discarded.
    NotSent(SubmitError),
}

#[allow(private_bounds)]
impl<S, D, E, R, P, F> Engine<S, D, LedgerHandle, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    /// Drain every slot whose exit keys hold an output a build can take,
    /// to the wallet's own address. Answers what happened for each slot
    /// looked at; an empty answer is a wallet whose exit keys hold nothing
    /// ready now.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub(crate) async fn drain_exit_keys(&self) -> Result<BTreeMap<u32, ExitDrain>, LedgerStopped> {
        let readiness = self.curve_tree.published_readiness();
        let holdings = self.ledger.exit_holdings(readiness).await?;
        let mut done = BTreeMap::new();
        for (slot, holding) in holdings {
            if holding.has_ready() {
                done.insert(slot, self.drain_exit_slot(PSlot::from_raw(slot)).await);
            }
        }
        Ok(done)
    }

    /// Drain one slot's exit keys to the wallet's own address: one sweep of
    /// every output they can spend now, built and submitted on the ordinary
    /// send path. The drain the cadence runs and the one `stake collect`
    /// asks for are this one (`INPUT_GRAMMAR.md` IG-Q135).
    pub(crate) async fn drain_exit_slot(&self, slot: PSlot) -> ExitDrain {
        let Ok(address) = self.primary_address().encode() else {
            // The wallet's own address always encodes; refuse rather than
            // build to nothing.
            return ExitDrain::NotBuilt(SendError::BuildInvariant {
                reason: "the wallet's own address did not encode",
            });
        };
        let built = self
            .pending
            .build_sweep(
                KeySet::ExitSlot(slot.index()),
                TxDestination::Address(address),
                FeePriority::Standard,
            )
            .await;
        let swept = match built {
            Ok(swept) => swept,
            Err(refused) => return ExitDrain::NotBuilt(refused),
        };
        let pending = swept.pending;
        let amount =
            AtomicUnits::checked_sum(pending.recipients.iter().map(|r| r.amount_atomic_units));
        let Some(amount) = amount else {
            // A sweep pays what one slot's outputs hold, which a u64 holds.
            if let Err(kept) = self.discard_pending_tx(pending.id) {
                tracing::warn!(p_slot = slot.index(), error = %kept, "exit drain: the unsent build's reservation was not released");
            }
            return ExitDrain::NotBuilt(SendError::BuildInvariant {
                reason: "the sweep's recipient amounts overflowed",
            });
        };
        match self.pending.submit(pending.id, pending.content_gen).await {
            Ok(receipt) => ExitDrain::Sent {
                receipt,
                amount,
                candidates_left: swept.candidates_left,
            },
            Err(not_sent) => {
                // Free the inputs for the next look. A reservation the
                // submit already released is not an error here.
                if let Err(kept) = self.discard_pending_tx(pending.id) {
                    tracing::warn!(p_slot = slot.index(), error = %kept, "exit drain: the unsent build's reservation was not released");
                }
                ExitDrain::NotSent(not_sent)
            }
        }
    }
}

/// The cadence leg for the drain from the exit keys: one
/// [`Engine::drain_exit_keys`] per chain advance.
///
/// It runs after the stopped persona's exit leg, which posts the release
/// whose outputs this leg moves. It keeps nothing between fires: what is
/// left to drain is what the ledger's exit rows say, read each time. A
/// wallet whose exit keys hold nothing answers that from one ledger
/// question and builds nothing.
pub(super) struct ExitDrainLeg<S, D, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    pub(super) engine: WeakEngine<S, D, LedgerHandle, E, R, P, F>,
}

impl<S, D, E, R, P, F> CadenceLeg for ExitDrainLeg<S, D, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
    Engine<S, D, LedgerHandle, E, R, P, F>: Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        "exit-drain"
    }

    fn park_conditions(&self) -> shekyl_operator_alarm::WatchedRows {
        // A drain that cannot be built yet is a wait, and one the node
        // refused raises the send path's own alarms.
        shekyl_operator_alarm::WatchedRows::NONE
    }

    fn fire(&mut self, _count: ChainCount) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let weak = Weak::clone(&self.engine);
        Box::pin(async move {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let engine = engine.read().await;
            // A user's own send or stake is being built: its turn first.
            if engine.pending_gate.foreground_in_flight() {
                return;
            }
            // A closing wallet drains nothing more.
            let Ok(done) = engine.drain_exit_keys().await else {
                return;
            };
            for (slot, outcome) in done {
                match outcome {
                    ExitDrain::Sent { .. } => {
                        tracing::info!(
                            p_slot = slot,
                            "exit drain: sent to the wallet's own address"
                        );
                    }
                    ExitDrain::NotBuilt(why) => {
                        tracing::debug!(p_slot = slot, error = %why, "exit drain: not built at this tip");
                    }
                    ExitDrain::NotSent(why) => {
                        tracing::warn!(p_slot = slot, error = %why, "exit drain: built and not sent");
                    }
                }
            }
        })
    }
}
