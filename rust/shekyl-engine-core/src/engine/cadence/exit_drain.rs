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

use super::super::error::{SendError, SubmitError};
use super::super::ledger_owner::{LedgerHandle, LedgerStopped};
use super::super::pending::{FeePriority, TxDestination};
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
    Sent,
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
    /// Drain every slot whose exit keys hold an output, to the wallet's
    /// own address. Answers what happened for each slot looked at; an
    /// empty answer is a wallet whose exit keys hold nothing.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub(crate) async fn drain_exit_keys(&self) -> Result<BTreeMap<u32, ExitDrain>, LedgerStopped> {
        let slots = self.ledger.exit_slots_holding().await?;
        let mut done = BTreeMap::new();
        if slots.is_empty() {
            return Ok(done);
        }
        let to = match self.primary_address().encode() {
            Ok(address) => TxDestination::Address(address),
            Err(_) => {
                // The wallet's own address always encodes; refuse each
                // slot rather than build to nothing.
                for slot in slots {
                    done.insert(
                        slot,
                        ExitDrain::NotBuilt(SendError::BuildInvariant {
                            reason: "the wallet's own address did not encode",
                        }),
                    );
                }
                return Ok(done);
            }
        };
        for slot in slots {
            let built = self
                .pending
                .build_sweep(KeySet::ExitSlot(slot), to.clone(), FeePriority::Standard)
                .await;
            let outcome = match built {
                Err(refused) => ExitDrain::NotBuilt(refused),
                Ok(pending) => match self.pending.submit(pending.id, pending.content_gen).await {
                    Ok(_receipt) => ExitDrain::Sent,
                    Err(not_sent) => {
                        // Free the inputs for the next look. A reservation
                        // the submit already released is not an error here.
                        if let Err(kept) = self.discard_pending_tx(pending.id) {
                            tracing::warn!(p_slot = slot, error = %kept, "exit drain: the unsent build's reservation was not released");
                        }
                        ExitDrain::NotSent(not_sent)
                    }
                },
            };
            done.insert(slot, outcome);
        }
        Ok(done)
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
                    ExitDrain::Sent => {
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
