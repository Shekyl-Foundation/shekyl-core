// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Payment-request bookkeeping API (FA-8d engine surface).

use shekyl_address::{format_payment_uri, parse_payment_uri, PaymentUri, MAX_ADDRESS_LEN};
use shekyl_engine_state::{
    check_payment_request_label, LocalLabel, PaymentRequest, PaymentRequestId,
    PaymentRequestLabelTooLong, PaymentRequestState, PAYMENT_REQUEST_LABEL_MAX_CHARS,
};
use shekyl_units::AtomicUnits;

use super::error::PersistenceError;
use super::lifecycle::drive_persistence;
use super::traits::{DaemonEngine, PendingTxEngine, PersistenceEngine, RefreshEngine};
use super::{Engine, EngineSignerKind, LocalLedger};
use crate::wallet_rpc_limits::{json_request_len, WALLET_RPC_BODY_LIMIT};

/// The longest link this wallet writes: the longest address, a label of
/// [`PAYMENT_REQUEST_LABEL_MAX_CHARS`] characters whose every UTF-8 byte is
/// percent-encoded, and the longest number in each numeric field.
const MAX_PAYMENT_URI_LEN: usize = "shekyl:?amount=&label=&rid=&expiry=".len()
    + MAX_ADDRESS_LEN
    + PAYMENT_REQUEST_LABEL_MAX_CHARS * char::MAX.len_utf8() * "%XX".len()
    + 3 * MAX_U64_DIGITS;
/// The digits of the largest `u64`.
const MAX_U64_DIGITS: usize = u64::MAX.ilog10() as usize + 1;
// A link to a Shekyl address is one the wallet RPC reads back.
const _: () = assert!(
    json_request_len("parse_uri", &[("uri", MAX_PAYMENT_URI_LEN)]) <= WALLET_RPC_BODY_LIMIT
);

/// Why [`Engine::create_payment_request_persisted`] made no request.
#[derive(Debug, thiserror::Error)]
pub enum CreatePaymentRequestError {
    /// The label is over its bound. Nothing was recorded.
    #[error(transparent)]
    LabelTooLong(#[from] PaymentRequestLabelTooLong),
    /// The save failed, and the request was taken back out of memory.
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
}

/// Input for creating an off-chain payment request.
#[derive(Clone, Debug)]
pub struct NewPaymentRequest {
    pub label: String,
    pub amount_atomic: AtomicUnits,
    pub created_at: shekyl_types::Timestamp,
    pub expiry: Option<shekyl_types::Timestamp>,
}

/// Filter for listing payment requests (minimal V3.0).
#[derive(Clone, Copy, Debug, Default)]
pub enum PaymentRequestFilter {
    #[default]
    All,
    Pending,
    Matched,
}

// Generic over `F: PersistenceEngine` (rather than the `F = WalletFile`
// default) so `create_payment_request_persisted` can drive the normal
// crash-atomic ledger save path — the same widening `stake_persist.rs` uses
// for `persist_bond_record`. `WalletFile` satisfies the bound, so every
// existing caller is unaffected.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: super::traits::EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
        F: PersistenceEngine,
    > Engine<S, D, LocalLedger, E, R, P, F>
{
    /// Add a new pending payment request **in memory only** and return its
    /// opaque id. Private: the one entry point is
    /// [`Self::create_payment_request_persisted`], which saves it before the
    /// id can leave (A19 audit: this was `pub` and named "persist" while
    /// saving nothing, so a caller could hand out a `rid` a restart lost).
    fn record_payment_request(&self, req: NewPaymentRequest) -> PaymentRequestId {
        const MAX_ID_COLLISION_RETRIES: u32 = 64;
        let mut guard = self.ledger.write();
        let requests = &guard.ledger.bookkeeping.payment_requests;
        let mut collisions = 0u32;
        let id = loop {
            let candidate = PaymentRequestId::new_random();
            if requests.iter().all(|r| r.id != candidate) {
                break candidate;
            }
            collisions += 1;
            if collisions >= MAX_ID_COLLISION_RETRIES {
                panic!("PaymentRequestId: exhausted collision retries");
            }
        };
        let pr = PaymentRequest {
            id,
            label: LocalLabel::from_owned(req.label),
            amount_atomic: req.amount_atomic,
            created_at: req.created_at,
            expiry: req.expiry,
            state: PaymentRequestState::Pending,
            matched_tx_hash: None,
            matched_output_index: None,
        };
        guard.ledger.bookkeeping.payment_requests.push(pr);
        id
    }

    /// Create a payment request **and durably commit it** via the normal
    /// crash-atomic ledger save path ([`PersistenceEngine::save_state`] →
    /// `atomic_write_file`), so the request survives a restart.
    ///
    /// This is the RPC-facing entry point: a merchant handing out a URI must
    /// be able to match the payment after a wallet restart, so the bookkeeping
    /// write is not left to ride the next incidental save. There is **no
    /// second writer path** — this is the same `save_state` every other ledger
    /// commit uses (mirrors `stake_persist::persist_bond_record`).
    ///
    /// The in-memory mutation happens first under a scoped write guard (via
    /// [`Self::record_payment_request`]), which is dropped before the
    /// read-guarded save (same `RwLock`; overlapping would deadlock).
    ///
    /// # Errors
    ///
    /// [`CreatePaymentRequestError::LabelTooLong`] before anything is
    /// recorded. [`CreatePaymentRequestError::Persistence`] if the durable
    /// save fails. The in-memory request is rolled back in that case, so a failed create leaves no phantom
    /// request that would silently vanish at the next restart (fail closed).
    pub fn create_payment_request_persisted(
        &self,
        req: NewPaymentRequest,
    ) -> Result<PaymentRequestId, CreatePaymentRequestError> {
        check_payment_request_label(&req.label)?;
        let id = self.record_payment_request(req);

        let save_result = {
            let ledger_guard = self.ledger.read();
            drive_persistence(
                self.persistence
                    .save_state(self.state_wrap_key(), &ledger_guard.ledger),
            )
        };

        if let Err(e) = save_result {
            // Fail closed: remove the in-memory request so the caller never
            // hands out a `rid` that would not survive a restart.
            let mut guard = self.ledger.write();
            guard
                .ledger
                .bookkeeping
                .payment_requests
                .retain(|r| r.id != id);
            let e: PersistenceError = e.into();
            return Err(e.into());
        }

        Ok(id)
    }

    /// List payment requests matching `filter`.
    ///
    /// Classification uses the host clock: a persisted `Pending` row whose
    /// expiry has passed is returned (and filtered) as `Expired`, so the
    /// pending list cannot keep a dead invoice (`SUBADDRESS_UNDER_PQC.md`
    /// §5.7.9). The on-disk row stays `Pending` until a write path persists
    /// the transition; every read of this list goes through the same clock.
    pub fn list_payment_requests(&self, filter: PaymentRequestFilter) -> Vec<PaymentRequest> {
        let now = crate::attribution::unix_now();
        self.ledger
            .read()
            .ledger
            .bookkeeping
            .payment_requests
            .iter()
            .filter(|r| match filter {
                PaymentRequestFilter::All => true,
                PaymentRequestFilter::Pending => r.state_at(now) == PaymentRequestState::Pending,
                PaymentRequestFilter::Matched => r.state == PaymentRequestState::Matched,
            })
            .map(|r| {
                let mut clone = r.clone();
                clone.state = clone.state_at(now);
                clone
            })
            .collect()
    }

    /// Build a `shekyl:…` URI for a persisted request (`address` is the payee).
    ///
    /// Amount, label, and expiry are taken from bookkeeping so the on-wire `rid`
    /// cannot drift from the stored request. Returns `None` when `id` is unknown.
    pub fn format_request_uri(&self, address: &str, id: PaymentRequestId) -> Option<String> {
        let guard = self.ledger.read();
        let req = guard
            .ledger
            .bookkeeping
            .payment_requests
            .iter()
            .find(|r| r.id == id)?;
        let label = (!req.label.is_empty()).then(|| req.label.expose().as_str());
        Some(format_payment_uri(
            address,
            Some(req.amount_atomic.to_raw()),
            label,
            Some(req.id.as_u64()),
            req.expiry.map(shekyl_types::Timestamp::to_raw),
        ))
    }

    /// Parse a cooperative payment URI from user input.
    pub fn parse_request_uri(uri: &str) -> Result<PaymentUri, shekyl_address::PaymentUriError> {
        parse_payment_uri(uri)
    }
}
