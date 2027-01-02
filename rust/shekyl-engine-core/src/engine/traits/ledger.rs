// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `LedgerEngine` trait surface.
//!
//! Per [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`] §2.2, `LedgerEngine` is
//! the wallet-side surface of the confirmed-chain ledger: `LedgerBlock`
//! (the chain projection scanned out of daemon blocks), the matured-output
//! index, and the balance projection. It is the reservation-agnostic half
//! of the wallet's spendable-state surface; the projection that subtracts
//! in-flight `PendingTx` reservations lives on the pending-tx engine (§2.4).
//!
//! # Reads are questions to the owner (`OW-R2`)
//!
//! The ledger has one owner, [`LedgerActor`], reached through a
//! [`LedgerHandle`] (`OWNERSHIP_ROUND.md` `OW-R5` package 1). Every method
//! here is a message to it, so every method is async and answers
//! [`LedgerStopped`] once the owner has stopped. `OW-R2` (Rick,
//! 2026-12-12) replaced the trait design's sync reads through a published
//! snapshot (§4.1): a reader waits behind the owner's queue, and the owner
//! states its longest step.
//!
//! # No `transfers()` method (Phase 0c)
//!
//! `TransferDetails` is deliberately not `Clone`: cloning would copy
//! `Zeroizing` secrets into allocations the compiler cannot track. A read
//! that needs transfers asks the owner for its result (a balance, a history
//! page, a candidate list) as a view type that carries no secret.
//!
//! [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`]: ../../../../../docs/V3_ENGINE_TRAIT_BOUNDARIES.md
//! [`LedgerActor`]: super::super::ledger_owner::LedgerActor
//! [`LedgerHandle`]: super::super::ledger_owner::LedgerHandle
//! [`LedgerStopped`]: super::super::ledger_owner::LedgerStopped

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use shekyl_types::BlockHeight;

use crate::engine::ledger_owner::{LedgerHandle, LedgerStopped};

/// Engine-side view of the confirmed-chain ledger surface (§2.2).
///
/// Callers ([`Engine<S>`](super::super::Engine) orchestration, the cadence
/// legs, the stake facades) bind against the trait. Its one implementor is
/// [`LedgerHandle`]; each method is one message to the ledger owner.
pub(crate) trait LedgerEngine: Clone + Send + Sync + 'static {
    /// Highest block height the wallet has fully ingested, or `None`
    /// before the first block (genesis included) is scanned.
    fn synced_height(
        &self,
    ) -> impl Future<Output = Result<Option<BlockHeight>, LedgerStopped>> + Send;

    /// Whether staking is enabled in the wallet's staking record. Read by
    /// the P-scan start gate to tell "not a staker" from "staking recovered
    /// this session, actor pending reopen" (rule 82).
    fn staking_enabled(&self) -> impl Future<Output = Result<bool, LedgerStopped>> + Send;

    /// The persona slots the staking record holds as bonded. Read by the
    /// body-store reconcile (`WSS-Q17`).
    fn bonded_slots(&self) -> impl Future<Output = Result<Vec<u32>, LedgerStopped>> + Send;

    /// The bonded slots the user stopped (`SINGLE_STAKE_ENTRY.md` SV-Q5). A
    /// stopped slot never begins serving, this session or any later one.
    fn stopped_slots(&self) -> impl Future<Output = Result<BTreeSet<u32>, LedgerStopped>> + Send;

    /// The stopped slots, each with the tip its serving ended at: the height
    /// of the newest block of the wallet's node, read once the persona's host
    /// had stopped answering reads. `None` until that reading is made. The
    /// stopped persona's exit waits `L + W₂` blocks past it
    /// (`shekyl_archival_retention::last_passes_recorded`).
    fn serving_ends(
        &self,
    ) -> impl Future<Output = Result<BTreeMap<u32, Option<BlockHeight>>, LedgerStopped>> + Send;

    /// The hash `slot`'s join must register, from the seed, and the hash its
    /// sighted join carried (`STAKING_SERVICE.md` STS-F26).
    fn exit_registration(
        &self,
        slot: u32,
    ) -> impl Future<Output = Result<crate::engine::bond_watch::ExitRegistration, LedgerStopped>> + Send;
}

impl LedgerEngine for LedgerHandle {
    fn synced_height(
        &self,
    ) -> impl Future<Output = Result<Option<BlockHeight>, LedgerStopped>> + Send {
        LedgerHandle::synced_height(self)
    }

    fn staking_enabled(&self) -> impl Future<Output = Result<bool, LedgerStopped>> + Send {
        LedgerHandle::staking_enabled(self)
    }

    fn bonded_slots(&self) -> impl Future<Output = Result<Vec<u32>, LedgerStopped>> + Send {
        LedgerHandle::bonded_slots(self)
    }

    fn stopped_slots(&self) -> impl Future<Output = Result<BTreeSet<u32>, LedgerStopped>> + Send {
        LedgerHandle::stopped_slots(self)
    }

    fn serving_ends(
        &self,
    ) -> impl Future<Output = Result<BTreeMap<u32, Option<BlockHeight>>, LedgerStopped>> + Send
    {
        LedgerHandle::serving_ends(self)
    }

    fn exit_registration(
        &self,
        slot: u32,
    ) -> impl Future<Output = Result<crate::engine::bond_watch::ExitRegistration, LedgerStopped>> + Send
    {
        LedgerHandle::exit_registration(self, slot)
    }
}
