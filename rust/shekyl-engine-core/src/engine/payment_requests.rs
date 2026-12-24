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

use super::dispatch_durability::LedgerCommit;
use super::error::PersistenceError;
use super::local_ledger::LedgerState;
use super::traits::{DaemonEngine, PendingTxEngine, PersistenceEngine, RefreshEngine};
use super::{Engine, EngineSignerKind, LedgerHandle, LedgerStopped};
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

// `L = LedgerHandle`: the requests live in the ledger, so creating one is
// one step in the ledger owner (record, save, take back on a failed save),
// and listing one is a question to it.
#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: super::traits::EconomicsEngine,
        R: RefreshEngine,
        P: PendingTxEngine,
        F: PersistenceEngine,
    > Engine<S, D, LedgerHandle, E, R, P, F>
{
    /// Create a payment request **and durably commit it** via the normal
    /// crash-atomic ledger save path, so the request survives a restart.
    ///
    /// This is the RPC-facing entry point: a merchant handing out a URI must
    /// be able to match the payment after a wallet restart, so the bookkeeping
    /// write is not left to ride the next incidental save. There is **no
    /// second writer path** — this is the same save every other ledger
    /// commit uses (mirrors `stake_persist::record_bond_in`). The record and
    /// the save are one step in the ledger owner
    /// ([`create_payment_request_in`]).
    ///
    /// # Errors
    ///
    /// [`CreatePaymentRequestError::LabelTooLong`] before anything is
    /// recorded. [`CreatePaymentRequestError::Persistence`] if the durable
    /// save fails, or the wallet is closing. The in-memory request is rolled
    /// back in that case, so a failed create leaves no phantom request that
    /// would silently vanish at the next restart (fail closed).
    pub async fn create_payment_request_persisted(
        &self,
        req: NewPaymentRequest,
    ) -> Result<PaymentRequestId, CreatePaymentRequestError> {
        check_payment_request_label(&req.label)?;
        let saved = self
            .ledger
            .create_payment_request(req)
            .await
            .map_err(PersistenceError::from)?;
        Ok(saved?)
    }

    /// List payment requests matching `filter`.
    ///
    /// Classification uses the host clock: a persisted `Pending` row whose
    /// expiry has passed is returned (and filtered) as `Expired`, so the
    /// pending list cannot keep a dead invoice (`SUBADDRESS_UNDER_PQC.md`
    /// §5.7.9). The on-disk row stays `Pending` until a write path persists
    /// the transition; every read of this list goes through the same clock.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn list_payment_requests(
        &self,
        filter: PaymentRequestFilter,
    ) -> Result<Vec<PaymentRequest>, LedgerStopped> {
        let now = crate::attribution::unix_now();
        Ok(self
            .ledger
            .payment_requests()
            .await?
            .into_iter()
            .filter(|r| match filter {
                PaymentRequestFilter::All => true,
                PaymentRequestFilter::Pending => r.state_at(now) == PaymentRequestState::Pending,
                PaymentRequestFilter::Matched => r.state == PaymentRequestState::Matched,
            })
            .map(|mut r| {
                r.state = r.state_at(now);
                r
            })
            .collect())
    }

    /// Build a `shekyl:…` URI for a persisted request (`address` is the payee).
    ///
    /// Amount, label, and expiry are taken from bookkeeping so the on-wire `rid`
    /// cannot drift from the stored request. Returns `None` when `id` is unknown.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn format_request_uri(
        &self,
        address: &str,
        id: PaymentRequestId,
    ) -> Result<Option<String>, LedgerStopped> {
        Ok(self
            .ledger
            .payment_requests()
            .await?
            .iter()
            .find(|r| r.id == id)
            .map(|req| request_uri(address, req)))
    }

    /// Parse a cooperative payment URI from user input.
    pub fn parse_request_uri(uri: &str) -> Result<PaymentUri, shekyl_address::PaymentUriError> {
        parse_payment_uri(uri)
    }
}

/// The `shekyl:…` URI for a stored request (`address` is the payee): amount,
/// label and expiry come from the request, so the on-wire `rid` cannot drift
/// from it. A caller that has listed the requests formats each with this,
/// without asking the ledger again.
#[must_use]
pub fn request_uri(address: &str, req: &PaymentRequest) -> String {
    let label = (!req.label.is_empty()).then(|| req.label.expose().as_str());
    format_payment_uri(
        address,
        Some(req.amount_atomic.to_raw()),
        label,
        Some(req.id.as_u64()),
        req.expiry.map(shekyl_types::Timestamp::to_raw),
    )
}

/// Record a new pending payment request and save it, in one step of the
/// ledger owner ([`Engine::create_payment_request_persisted`]). A failed save
/// takes the request back out, so no `rid` leaves that a restart would lose
/// (A19).
pub(crate) fn create_payment_request_in(
    state: &mut LedgerState,
    commit: &(impl LedgerCommit + ?Sized),
    req: NewPaymentRequest,
) -> Result<PaymentRequestId, PersistenceError> {
    const MAX_ID_COLLISION_RETRIES: u32 = 64;
    let requests = &state.ledger.bookkeeping.payment_requests;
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
    state
        .ledger
        .bookkeeping
        .payment_requests
        .push(PaymentRequest {
            id,
            label: LocalLabel::from_owned(req.label),
            amount_atomic: req.amount_atomic,
            created_at: req.created_at,
            expiry: req.expiry,
            state: PaymentRequestState::Pending,
            matched_tx_hash: None,
            matched_output_index: None,
        });
    let durability = super::local_ledger_ops::save_or_rollback(state, commit, |state| {
        state
            .ledger
            .bookkeeping
            .payment_requests
            .retain(|r| r.id != id);
    })?;
    // A request does not broadcast. An applied write stands.
    super::dispatch_durability::accept_applied(&durability);
    Ok(id)
}
