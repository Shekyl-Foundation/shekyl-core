// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! Canonical Shekyl wallet state types.
//!
//! This crate owns the types that make up the persistent wallet ledger and the
//! live-mutating runtime state used by the scanner:
//!
//! - [`PaymentId`] — 8-byte encrypted payment ID (Shekyl V3 rejects the legacy
//!   unencrypted form at parse time).
//! - [`FcmpPrecomputedPath`] — daemon-provided FCMP++ curve-tree path attached to a transfer.
//! - [`TransferDetails`] — extended transfer record with PQC/HKDF-derived secrets.
//!   estimation.
//! - [`LedgerBlock`] — the persisted scanner-derived ledger (transfers, tip, reorg
//!   window). Inherent methods supply read-only queries plus the small set of
//!   mutators that touch only transfer state.
//! - [`LedgerIndexes`] — runtime-only lookup indexes plus the staker-pool aggregate.
//!   Rebuilt at wallet open from `LedgerBlock` + scanner replay; never persisted.
//!   See [`ledger_indexes`] for the full surface and the invariant that pins it
//!   there.
//!
//! The serialization-format policy for this crate is pinned by
//! `.cursor/rules/142-serialization-policy.mdc` (added in Commit 2n): the ledger blocks
//! defined here use `postcard` for on-disk storage. The earlier JSON metadata bundle in
//! `shekyl-crypto-pq` (identity + settings) was a superseded first draft and has been
//! deleted; identity is carried in the encrypted `.wallet.keys` envelope, and user
//! settings follow the placement in `docs/WALLET_SETTINGS.md` §1 (hardcoded
//! constants, session overrides, options of the process, and sealed ledger
//! state).

pub mod bookkeeping_block;
pub mod error;
pub mod group_ledger;
pub mod group_payee;
pub mod invariants;
pub mod ledger_block;
pub mod ledger_indexes;
pub mod local_label;
pub mod multisig_state;
pub mod output_commitment;
pub mod output_state;
pub mod payment_id;
pub mod payment_request;
pub mod pending_post_block;
pub mod pscan_cursor;
pub mod pscan_state;
pub mod safety_constants;
pub mod schema_snapshot;
pub mod send_journal_block;
pub(crate) mod send_reconcile;
pub mod serde_helpers;
pub mod staking_block;
pub mod sync_state_block;
pub mod transfer;
pub mod tx_meta_block;
// Public for its *documentation*, not its API: every block's public
// `from_postcard_bytes` links here for the load-ordering contract it obeys,
// so the module has to be reachable from the docs those methods generate.
// The gate functions stay `pub(crate)` — callers reach them only through a
// block's own loader.
pub mod version_gate;
pub mod wallet_ledger;

pub use bookkeeping_block::{AddressBookEntry, BookkeepingBlock, BOOKKEEPING_BLOCK_VERSION};
pub use error::WalletLedgerError;
pub use group_ledger::{
    ChainPlace, GroupCoin, GroupLedgerBlock, GroupOutput, GroupRefusalKind, GroupWalletLedger,
    RefusedGroupOutput, SpentAt, GROUP_LEDGER_BLOCK_VERSION, GROUP_WALLET_LEDGER_FORMAT_VERSION,
    INV_GROUP_OUTPUTS_UNIQUE,
};
pub use group_payee::{GroupFingerprint, StoredGroupAddress};
pub use ledger_block::{
    BlockchainTip, ExitTransfer, KeySet, LedgerBlock, ReorgBlocks, LEDGER_BLOCK_VERSION,
};
pub use ledger_indexes::LedgerIndexes;
pub use local_label::{LocalLabel, SecretStr};
pub use multisig_state::{MultisigState, Reservation, ReserveError, MULTISIG_STATE_VERSION};
pub use output_commitment::OutputCommitment;
pub use output_state::{
    OutputStanding, OutputState, Rule, SpendHorizon, SpendRule, TreeAndDepth, TreeOnly,
};
pub use payment_id::PaymentId;
pub use payment_request::{
    check_payment_request_label, DisputeReason, ParsePaymentRequestIdError, PaymentRequest,
    PaymentRequestId, PaymentRequestLabelTooLong, PaymentRequestState, ReceiveAttribution,
    PAYMENT_REQUEST_LABEL_MAX_CHARS,
};
pub use pending_post_block::{
    DrainedEndedPlan, DrainedSlashedExit, EndedPlan, EntryGap, FundingFate, PendingBondPlan,
    PendingBondPost, PendingDrain, PendingEmissionClaim, PendingPostBlock, PendingPostState,
    PendingRelease, PlanEnding, PlanWait, PlannedPosture, SignAdmission, SlashedExit, StakeStage,
    StakingOutcomes, UnfundedEnding, UnfundedStake, UnsentEnding, WaitingStake, Withdrawal,
    PENDING_POST_BLOCK, PENDING_POST_VERSION, STAKING_OUTCOMES_VERSION,
};
pub use safety_constants::{
    ReorgDepthBelowLockWindow, ReorgDepthOverride, WalletSafetyConstants, MIN_REORG_DEPTH,
};
pub use send_journal_block::{
    AbandonEdge, DispatchHeights, InFlightSpendLocks, JournalPayee, JournalRecipient,
    SendDestination, SendEndRule, SendInputRef, SendJournalBlock, SendRecipient, SendRecord,
    SendState, SentInputs, WatchOrigin, SEND_JOURNAL_BLOCK_VERSION,
};
pub use staking_block::{BondSighting, StakingBlock, STAKING_BLOCK_VERSION};
pub use sync_state_block::{SyncStateBlock, SYNC_STATE_BLOCK_VERSION};
pub use transfer::{
    AwaitingConfirmation, FcmpPrecomputedPath, LeafMark, ReceivedOutput, TransferDetails,
    UnspendableReason, SPENDABLE_AGE,
};
pub use tx_meta_block::{
    check_tx_note_len, PriorNote, ScannedPoolTx, SetTxNoteOutcome, TxMetaBlock, TxNoteTooLong,
    TxSecretKey, TxSecretKeys, TX_META_BLOCK_VERSION, TX_NOTE_MAX_BYTES,
};
pub use wallet_ledger::{AbandonSend, SetNoteError, WalletLedger, WALLET_LEDGER_FORMAT_VERSION};
