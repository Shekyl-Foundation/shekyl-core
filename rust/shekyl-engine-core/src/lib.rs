// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! Shekyl engine core: the wallet orchestrator ([`engine::Engine`]) and its supporting
//! transaction/scan builders for the wallet stack.

pub mod attribution;
pub mod consensus_constants;
pub mod engine;
pub mod outbound_label;
pub mod scan;
pub mod wallet_rpc_limits;

pub use consensus_constants::ARCHIVAL_BOND_FLOOR_ATOMIC;
pub use engine::balance_view::{BalanceSnapshot, BalanceView, BalanceViewError, StakedTotals};
pub use engine::creation_floor;
pub use engine::local_ledger_ops::{AbandonTxError, AbandonTxOutcome, SetTxNoteError};
pub use engine::payment_requests::{
    CreatePaymentRequestError, NewPaymentRequest, PaymentRequestFilter,
};
pub use engine::{
    AcknowledgeOutcomeError, Capability, CapabilityInput, CollectOutcome, CollectUnstakedError,
    Credentials, CurveTreeIngestFault, DaemonClient, DaemonExpectation, DaemonOp, DiagnosticSink,
    DrainBalanceReadError, DrainOutcome, DrainToPrincipalError, Engine, EngineCreateParams,
    EngineSignerKind, FeePriority, FeeTierQuote, GatherWait, GroupDestination, InFlightRecord,
    InFlightState, InputCount, InvalidShardChoice, IoError, KeyError, LocalRefresh, MalformedKind,
    Network, NoopDiagnosticSink, NothingToBond, OpenError, OpenStakeError, OpenedEngine,
    OutputCount, OutstandingReservations, PScanHandle, PScanStartError, PendingTx, PendingTxError,
    PersistenceError, ProtocolErrorKind, RefreshDiagnostic, RefreshError, RefreshHandle,
    RefreshOptions, RefreshPhase, RefreshProgress, RefreshReorgEvent, RefreshSummary,
    ReportedOutcome, ReservationId, ScannableBlock, SendError, ShardAlarm, ShardAlarmCause,
    ShardAlarmReport, ShardCheck, ShardChoice, ShardNotReady, ShardProgress, ShardRefill,
    SignerFault, SoloSigner, StageMismatch, StageNow, StageVerb, StakeError, StakeOutcome,
    StakeQuote, StakeRequest, StakedBalance, StakedOutput, StakingLedgerSnapshot, StakingReadError,
    StakingReadView, StateWrapKey, SubmitOutcome, SubmitReceipt, SuppressedClass, SweepPass,
    TracingDiagnosticSink, TxDestination, TxHash, TxRecipient, TxRecipientSummary, TxRequest,
    TxShapeEstimate, UnstakeError, UnstakeOutcome, ViewMaterial, DAEMON_METHODS,
};
/// The MS-5 multisig signer marker — only present under `--features multisig`.
#[cfg(feature = "multisig")]
pub use engine::{GroupWallet, GroupWalletCreate, GroupWalletError, MultisigSignerV2};
pub use outbound_label::{label_plaintext_for_recipient, RidNotEncodable};
// The signing pass's fault, bounded, that [`SendError::Sign`] carries, and
// the transaction limits it names.
pub use shekyl_tx_builder::{InternalSignFault, SignFault, MAX_INPUTS, MAX_OUTPUTS};
// The fault [`IoError::CurveTreeStore`] carries, re-exported so a consumer can
// name it without depending on `shekyl-curve-tree`.
pub use shekyl_curve_tree::StoreOpenFault;
// The archival parameter set. Its `bond_floor_atomic` is the exclusive
// upper bound of a stake's system-drawn cover (`stake` funds the
// persona with `amount + cover`, `cover ~ U[1, bound)`). Re-exported so the RPC/CLI
// disclosure copy renders the bound from the enforcing value — a hardcoded
// "0.75 SKL" twin would silently lie the day the rung moves. The exact per-draw figure is deliberately never
// disclosed pre-send (a discard-and-rebuild loop could steer the submitted
// cover distribution); only this bound is.
pub use shekyl_archival_retention::archival_params;
// Re-exported so the wallet-RPC layer's `make_uri` / `parse_uri` projections
// can consume the one payment-URI codec without a direct `shekyl-address`
// dependency — mirroring the `ShekylAddress` re-export in [`engine`].
// Canonical definition stays in `shekyl-address`; do not wrap or redefine.
/// The cadence driver's embedder surface (`ENGINE_CADENCE_DRIVER.md` §1):
/// the handle the wrap point parks beside the pscan/serving handles.
/// Same decomposition-ceiling rationale as `ServingHandle` above.
pub use engine::cadence::CadenceHandle;
/// SH-2b-2's embedder surface: the serving lifecycle handle and its start
/// failures, re-exported beside `PScanHandle` for the same reason — the
/// embedder parks the handle for the wallet's open lifetime and shuts it down
/// on close. Re-exported here rather than through `engine`'s own list because
/// that module sits at its decomposition ceiling.
pub use engine::stake_engine::serving::{
    ServingHandle, ServingPosture, ServingStartError, ServingStatus, TorConfigError, TorFile,
    TorFileRefused,
};
pub use engine::stake_facade::StakeFacade;
pub use scan::{DetectedTransfer, KeyImageObserved, ReorgRewind, ScanResult};
pub use shekyl_address::{format_payment_uri, parse_payment_uri, PaymentUri, PaymentUriError};
/// The tor-posture producer, re-exported so an embedder can spawn the
/// translator from this root rather than taking a second direct dependency.
///
/// The example compiles the path rather than asserting it in prose: a
/// re-export list that silently omits a name the docs point at is invisible to
/// every lint, because `unused_imports` does not fire on a `pub use` at a
/// public root.
///
/// ```
/// use shekyl_engine_core::tor_posture::spawn_tor_posture_translator;
/// use shekyl_engine_core::{AlarmCondition, Arming, DisarmedReason, OperatorAlarms};
///
/// let alarms = OperatorAlarms::new();
/// assert_eq!(
///     alarms.board().condition(AlarmCondition::TransportLiveness).arming(),
///     Arming::Disarmed(DisarmedReason::Unreported),
/// );
/// // The stop signal is generic; any future with the right bounds names it.
/// let _reachable_from_this_root: fn(_, _, std::future::Pending<()>) -> _ =
///     spawn_tor_posture_translator;
/// ```
pub use shekyl_operator_alarm::tor_posture;
/// The OA-1 operator alarm channel: the surface a human reads when a guarantee
/// the wallet cannot restore by itself has been lost.
///
/// Re-exported rather than re-declared, and it lives in its own leaf crate
/// because it names no engine type — an embedder can match on
/// [`OperatorAlarm`] and render a board without linking the orchestrator,
/// which is what rule 82 wants of a failure-mode surface. It is deliberately
/// **not** part of `engine::diagnostics`: that trait's contract is droppable,
/// silently-lossy and restart-amnesiac by design, all of which are wrong for a
/// condition whose evidence disappears before its consequence does.
///
/// A wallet has one board for its open span, [`Engine::operator_alarms`]: the
/// cadence driver and the serving lifecycle (the persona's tor among it) all
/// report onto it. The tor producer module is re-exported
/// [just below](tor_posture).
pub use shekyl_operator_alarm::{
    AlarmBoard, AlarmCondition, AlarmLifetime, Arming, ConditionState, DegradedCause,
    DisarmedReason, HoldCause, IncidentId, InstanceFault, OperatorAlarm, OperatorAlarms,
    RaisedAlarm, TransportFault,
};

/// **Not part of the public API.** Re-exports otherwise-`pub(crate)`
/// types so external Criterion benchmarks (`benches/*.rs`) can measure
/// internal data structures without weakening their crate-local
/// visibility for production callers. Gated behind the
/// `bench-internals` feature; consumers must not depend on it.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod __bench_internals {
    pub use crate::engine::local_keys::LocalKeys;
    pub use crate::engine::local_ledger::LocalLedger;
    pub use crate::engine::refresh::LedgerSnapshot;
    pub use crate::engine::{
        engine_account_public_address_for_bench, engine_balance_for_bench,
        engine_economics_base_emission_at_for_bench,
        engine_economics_parameters_snapshot_for_bench, engine_local_ledger_for_bench,
    };
    // §5.3 B9 dispatch-overhead + merge-path bench support.
    pub use crate::engine::key_dispatch_bench::{
        build_key_baseline_fixture, build_merge_projection_fixture, drop_key_baseline_fixture,
        drop_merge_projection_fixture, KeyBaselineBenchFixture, KeyDispatchBenchHarness,
        MergeProjectionBenchFixture, MERGE_BENCH_OUTPUT_COUNT,
    };
}

/// **Not part of the public API.** The external half of the `test-helpers`
/// feature (`Cargo.toml` `[features]` note): a narrow, feature-gated surface a
/// downstream crate's tests can use to construct engine states that production
/// RPC cannot construct without a chain-backed first-stake ceremony.
///
/// First (and currently sole) consumer: **`shekyl-wallet-rpc`**, whose WI-1
/// P-scan lifecycle test needs a *staker* wallet to prove the embedder wires
/// [`crate::StakeFacade::start_pscan_if_staker`] into open/close. Production staking RPC is
/// live; first-stake still needs proofs, a daemon, and the FSM, which those
/// tests must not run. The fixture path is [`Engine::persist_bond_record`]
/// — exposed here behind the feature rather than widened to `pub`, so no
/// production-visible surface changes. This is the
/// "public-re-export half lands with its first downstream consumer" step the
/// `test-helpers` feature doc reserved (rule 21): a named consumer, not
/// speculative pre-provisioning.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod __test_helpers {
    use crate::engine::{Engine, SoloSigner};
    use shekyl_types::PSlot;

    /// SP-R0 arm #1 DQ-F fire lane (see `engine/pscan/arm1_fire.rs`).
    /// `not(test)`: the harness only exists in compilations where
    /// `#[cfg(test)]` constructors do not (Guard 1, structural).
    #[cfg(not(test))]
    pub use crate::engine::pscan::arm1_fire::{
        run_arm1_fire, run_arm3_fire, Arm1FireReport, Arm3FireReport,
    };

    /// A stake actor holding one persona's keys, and the actor's receipt
    /// capability over them: the serving route's signer at the receipt
    /// envelope's width (`FN_DSA_HYBRID.md` §9). The capability is the
    /// production type, `ResidentReceiptKey`, the one the serving task
    /// binds; what is the test's is the actor, built without a wallet.
    ///
    /// Its consumer is the bundle producer's gate test in
    /// `shekyl-chain-ingest`: a persona that serves its shard with
    /// receipts, with no engine around it. The actor lives as long as the
    /// returned [`ReceiptKeyHolder`].
    ///
    /// Test-only (feature-gated); never compiled into a default production
    /// build. Needs an ambient Tokio runtime, as the actor does.
    pub fn resident_receipt_key(
        keys: shekyl_crypto_pq::archival_p::ArchivalPKeys,
        slot: u32,
    ) -> (ReceiptKeyHolder, std::sync::Arc<dyn shekyl_p_host::PassKey>) {
        use crate::engine::stake_engine::serving::receipt_key::ResidentReceiptKey;
        use crate::engine::stake_engine::StakeEngineHandle;
        let p_slot = PSlot::from_raw(slot);
        let bodies = shekyl_p_store::BodyStore::open_ephemeral(
            shekyl_p_store::StoreKey::from_bytes([0x5a; 32]),
        )
        .expect("an ephemeral body store opens");
        let stake = StakeEngineHandle::spawn(
            std::collections::BTreeMap::from([(p_slot, keys)]),
            std::collections::BTreeSet::from([p_slot]),
            Some(p_slot),
            bodies,
            // The holder signs receipts, never a spend: no signature is
            // made under this id.
            [0; 16],
        );
        let key = ResidentReceiptKey::new(&stake, p_slot);
        (ReceiptKeyHolder(stake), key)
    }

    /// Keeps the stake actor behind [`resident_receipt_key`] alive.
    pub struct ReceiptKeyHolder(
        #[expect(dead_code, reason = "held for its drop: the actor lives while it does")]
        crate::engine::stake_engine::StakeEngineHandle,
    );

    /// Turn an open [`Engine`] into a staker: persist a bond record for `slot`,
    /// which sets `staking_enabled` durably, so a subsequent reopen spawns the
    /// [`StakeEngine`](crate::engine::stake_engine::StakeEngine) and the
    /// embedder's P-scan auto-start has a persona to scan as. The bond ticket is
    /// discarded (the test only needs the staking-enabled side effect); errors
    /// are flattened to a `String` so no `pub(crate)` error type leaks.
    ///
    /// Test-only (feature-gated); never compiled into a default production build.
    pub fn make_staker_for_test(engine: &Engine<SoloSigner>, slot: u32) -> Result<(), String> {
        engine
            .persist_bond_record(PSlot::from_raw(slot))
            .map(|_ticket| ())
            .map_err(|e| e.to_string())
    }

    /// Canonical [`PFundingOutputRecord`] test fixture — the single owner of
    /// the full field list (a field added to the record is applied here once);
    /// `engine::test_support::funding_record` delegates here, so the in-crate
    /// suites and the feature-gated downstream consumers share one builder.
    /// `spendable_height` is derived through the same shared X5 maturity math
    /// the production paths use.
    pub fn funding_record_for_test(
        p_slot: u32,
        gindex: u64,
        height: u64,
        amount: u64,
        lineage: shekyl_engine_state::pscan_state::MintLineageOutput,
    ) -> shekyl_engine_state::pscan_state::PFundingOutputRecord {
        shekyl_engine_state::pscan_state::PFundingOutputRecord {
            p_slot: shekyl_types::PSlot::from_raw(p_slot),
            tx_hash: shekyl_types::TxHash::from_bytes([0xF7; 32]),
            index_in_transaction: 0,
            gindex: shekyl_types::GlobalOutputIndex::from_raw(gindex),
            output_key: [1u8; 32],
            commitment: [2u8; 32],
            ciphertext_x25519: [3u8; 32],
            ciphertext_ml_kem: vec![4u8; 8],
            amount: shekyl_units::AtomicUnits::from_raw(amount),
            height: shekyl_types::BlockHeight::from_raw(height),
            epoch: shekyl_types::SettlementEpoch::from_raw(0),
            lineage,
            spendable_height: shekyl_engine_state::transfer::eligible_height(
                shekyl_types::BlockHeight::from_raw(height),
                shekyl_types::Timelock::None,
            ),
        }
    }

    /// Seed a deterministic nonzero staking history into the wallet's sealed
    /// P-scan state, through the engine's own persistence handle and resident
    /// wrap key: one confirmed JoinMarket bond post under `slot` (→ a nonzero
    /// `bonded_principal_confirmed` leg) and one emission-reward funding
    /// output of `reward_atomic` under the same slot (→ a nonzero
    /// `rewards_received_unspent` leg). Second `test-helpers` consumer after
    /// [`make_staker_for_test`] (same rule-21 shape — a named downstream
    /// consumer, `shekyl-wallet-rpc`, whose WI-RPC-5 staking-field wiring
    /// test needs a wallet whose authoritative staking view is nonzero; no
    /// production API reaches that state offline, and an all-zero fixture
    /// cannot distinguish live projection from a hardcoded-zero regression).
    ///
    /// Overwrites any existing seal. Test-only (feature-gated); never
    /// compiled into a default production build.
    pub fn seed_staking_history_for_test(
        engine: &Engine<SoloSigner>,
        slot: u32,
        reward_atomic: u64,
    ) -> Result<(), String> {
        use shekyl_engine_state::pscan_cursor::PScanCursor;
        use shekyl_engine_state::pscan_state::{BondPostRecord, MintLineageOutput, PScanState};

        let persona = shekyl_types::PCanonicalId::from_bytes([0xA7; 32]);
        let state = PScanState::new(
            PScanCursor::genesis(),
            Default::default(),
            Default::default(),
            vec![BondPostRecord {
                height: shekyl_types::BlockHeight::from_raw(10),
                p_canonical_id: persona,
                post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
                bonded_total: shekyl_units::AtomicUnits::from_raw(
                    crate::archival_params().bond_floor_atomic,
                ),
            }],
            vec![funding_record_for_test(
                slot,
                10,
                5,
                reward_atomic,
                MintLineageOutput::EmissionReward,
            )],
            Vec::new(),
            Default::default(),
        );
        let bytes = state.to_postcard_bytes().map_err(|e| e.to_string())?;
        engine
            .persistence()
            .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
            .map_err(|e| e.to_string())
    }

    /// The P-scan's exhaustiveness check over fetched blocks
    /// (`engine/pscan/exhaustiveness.rs`): every listed id is a bound body
    /// and nothing else is in the batch. Consumer: `SB-Q2`'s falsifier (ii)
    /// in `shekyl-chain-ingest` (`DRS_SB_BELOW_HORIZON.md` §5), which runs
    /// it over a real store connected past a discard boundary. The verified
    /// batch and the error are `pub(crate)`; the verdict is flattened to a
    /// `String` so neither leaks.
    ///
    /// The archival fold the check starts from is the genesis fold (no
    /// archival good, no shard closed), so the range must start before the
    /// chain's first archival good. Each block's reported running total in
    /// the range is then checked against its bound lengths (`WSS-Q16`).
    ///
    /// Test-only (feature-gated); never compiled into a default production
    /// build.
    pub fn verify_exhaustive_for_test(
        first_height: shekyl_types::BlockHeight,
        anchor: shekyl_types::BlockHash,
        blocks: &[crate::engine::ScannableBlock],
    ) -> Result<(), String> {
        crate::engine::pscan::exhaustiveness::verify_exhaustive(
            first_height,
            anchor,
            &shekyl_engine_state::pscan_cursor::ArchivalFold::genesis(),
            blocks,
        )
        .map(|_batch| ())
        .map_err(|e| e.to_string())
    }

    /// The proof paths' transaction fetch (`engine/proofs_chain_facts.rs`):
    /// the skeleton under `prune`, bound to `txid`. Consumer: `SB-Q2`'s
    /// falsifier (iii) in `shekyl-chain-ingest`, a proof fetch for a spend
    /// whose shard the store discarded. Returns the bound body; the chain
    /// state and the error are `pub(crate)` and stay so.
    ///
    /// Test-only (feature-gated); never compiled into a default production
    /// build.
    pub async fn fetch_proof_tx_for_test<R: shekyl_rpc_client::Rpc>(
        rpc: &R,
        txid: [u8; 32],
    ) -> Result<shekyl_wire::Transaction, String> {
        crate::engine::proofs_chain_facts::fetch_proof_tx(rpc, txid)
            .await
            .map(|fetched| fetched.tx)
            .map_err(|e| e.to_string())
    }
}
