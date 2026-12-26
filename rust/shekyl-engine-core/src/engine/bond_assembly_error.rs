// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The bond-assembly path's error vocabulary (§3.6, rule 82), the `#[path]`
//! sibling of `bond_assembly.rs`, which re-exports it: carved out so the
//! assembly file stays under the decomposition ratchet's `NEW_FILE_CAP`
//! (`scripts/ci/engine_decomposition_ratchet.conf`).

use crate::engine::error::{CarriedFailure, ClassifiedFailure, PipelineFailure};

/// Failure surface of the bond-assembly path (`ARCHIVAL_BOND_WI2_ASSEMBLY.md`
/// §3.6). Every arm names its operator-facing disposition: refusals are
/// caller-recoverable states, defects are fail-closed build errors.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BondAssemblyError {
    /// The persona's spendable funding set (unreserved, scan-discovered
    /// outputs) sums below the bond floor + fee. Fund-from-earnings ramp
    /// (`ARCHIVAL_TIMING_CONSTANTS.md` §7): the caller waits for more
    /// earnings; there is **no** reach-across to principal outputs (that
    /// reach-across is the funding-seam linkage the architecture firewalls).
    #[error(
        "insufficient P-side funding: {available} available < {required} required; \
         the persona funds bonds from its own earnings — wait for further accrual"
    )]
    InsufficientFunding {
        /// Sum of the unreserved spendable records.
        available: u64,
        /// `bond_floor(holdings) + fee`.
        required: u64,
    },

    /// What is left for the outputs after the fee and the bond term cannot give
    /// each required output one atomic unit (`ICD-F19`). Named here, before any
    /// proving, instead of reaching the builder as a generic zero-amount
    /// refusal. The remedy is more funding.
    #[error(
        "{amount} atomic units left for the outputs cannot fill the {minimum} nonzero \
         outputs a transaction requires; fund the persona and retry"
    )]
    OutputsUnfillable {
        /// The amount that had to be split.
        amount: u64,
        /// The consensus minimum output count.
        minimum: usize,
    },

    /// The output the plan's funding send paid is not among the persona's
    /// unspent outputs: it was spent, or the scan that read it is behind. The
    /// post spends that output and no other
    /// ([`plan_funding`](super::plan_funding)), so nothing is assembled.
    #[error("the output that funds this stake is not among the persona's unspent outputs")]
    PlanFundingGone,

    /// The claim's two coins do not fit beside its emission vin at the
    /// reference depth (`max_spends_beside`). Raised BEFORE proving, so a
    /// transaction every public network would reject is never built —
    /// FAKECHAIN does not enforce the cap, so an e2e cannot catch this.
    #[error(
        "{count} spends do not fit beside the claim's own input at this tree depth, \
         which takes {max}"
    )]
    TooManyFundingInputs {
        /// How many spends the claim carries.
        count: usize,
        /// How many fit beside its emission vin.
        max: usize,
    },

    /// The presented input set carries **no funding input at all** — a
    /// structural shape refusal, not a shortfall. The rule belongs to
    /// [`bond_post_funding_floor_met`](shekyl_archival_retention::bond_post::bond_post_funding_floor_met):
    /// a bond post carries at least one real `txin_to_key` spend input, checked
    /// before any amount rule. This arm is what the producer raises when that
    /// predicate says no — the condition is not restated here.
    #[error(
        "the transaction carries no funding input: consensus requires at least one \
         txin_to_key spend input on a bond post"
    )]
    FundingInputsRequired,

    /// The curve-tree / ledger anchoring procedure could not produce a
    /// submittable [`ReferenceBlock`](shekyl_curve_tree::ReferenceBlock)
    /// (tree too far behind, ingest missing, ledger hash missing, chain too
    /// short). Loud resync — never a silent path fail (WI-2 F-6).
    #[error("bond reference unavailable: {detail}; resync")]
    ReferenceResyncing {
        /// Operator-facing detail naming which arm of the anchoring gate fired.
        detail: &'static str,
    },

    /// A record cleared the spendability filter but has no drained
    /// leaf in the REFERENCE tree yet (the reference lags tip by
    /// `REF_ANCHOR_AGE`, so a freshly-matured output can be spendable at
    /// tip and absent at the reference) — the one path-assembly refusal
    /// that is wait-and-retry, not a defect. Typed so retry policy (the
    /// regtest harness today, production retry logic later) matches on the
    /// variant instead of substring-scanning a rendered
    /// `ClientError::OutputNotDrained`.
    #[error(
        "funding output (gindex {gindex}) is not yet drained into the reference tree; \
         wait for the tree to catch up and retry"
    )]
    OutputNotYetDrained {
        /// The global output index the reference tree has no leaf for.
        gindex: u64,
    },

    /// A funding output in the reference tree whose block is not yet the
    /// session's reorg depth deep (`max(17, effective_max_reorg_depth)`):
    /// a reorg the session follows could still take it back, so nothing
    /// spends it yet. Wait-and-retry, like [`Self::OutputNotYetDrained`],
    /// and never folded into it: the tree has the leaf; the chain is not
    /// yet deep enough over it.
    #[error(
        "funding output (gindex {gindex}) is not yet the session's reorg depth deep; \
         it is in {} more blocks",
        wait.to_raw()
    )]
    FundingNotYetDeep {
        /// The global output index waiting for depth.
        gindex: u64,
        /// Blocks the tip must advance until it is deep enough.
        wait: shekyl_types::BlockCount,
    },

    /// A funding output the curve tree does not serve yet, so it holds no
    /// captures for its membership path. The wallet's outputs are registered
    /// when it loads and at each refresh, and a spend never registers one
    /// (`CA-7`: the only store read at a spend is the frontier snapshot), so
    /// this is an output the persona's scan has not yet sealed, or one the
    /// tree has not yet resolved: wait-and-retry, like
    /// [`Self::OutputNotYetDrained`], and never folded into it (its end is
    /// the wallet's sync, not the reference tree's drain).
    #[error(
        "funding output (gindex {gindex}) is not ready to spend yet, the wallet is \
         still syncing; retry after the next refresh"
    )]
    OutputNotYetRegistered {
        /// The global output index the curve tree holds no registration for.
        gindex: u64,
    },

    /// The funding arithmetic (`floor + fee`, change split, balance rule)
    /// overflowed u64 — unreachable with consensus-bounded amounts; fail
    /// closed rather than wrap.
    #[error("funding amount arithmetic overflowed")]
    AmountOverflow,

    /// `bond_floor(holdings)` is zero — structurally invalid holdings (empty
    /// / zero-count descriptor). Same refusal the wire builder and retention
    /// verifier raise (`BondBuildError::BondFloorZero`); refuse before sweep
    /// so a zero-`required` never reaches `assemble_tx` as an empty path set.
    #[error("bond_floor(holdings) is zero; holdings are structurally invalid")]
    BondFloorZero,

    /// A cryptographic step of the assemble pipeline failed (spend-bundle
    /// derivation, output construction, proving, PQC auth signing, or wire
    /// encoding). `stage` names the pipeline step; `detail` is the wrapped
    /// error's rendering (public error text — never key material). Nothing
    /// was persisted (§3.6: no partial state, funding never reserved).
    #[error("bond assembly failed at {stage}: {detail}")]
    Build {
        /// Pipeline step that failed.
        stage: &'static str,
        /// Rendered cause.
        detail: String,
    },

    /// The signer refused the spend, with its own bounded fault, which
    /// reaches the wallet RPC as it does for a transfer. Nothing was
    /// persisted (§3.6).
    #[error("the signer refused the spend: {0}")]
    Signer(shekyl_tx_builder::SignFault),

    /// The built transaction's weight is not the weight its fee was priced
    /// on. The fee would not be the lane's own. A defect in the weight
    /// model or the assembly, refused before the bytes are returned.
    #[error("the built transaction weighs {built} bytes; its shape predicted {predicted}")]
    WeightMispredicted {
        /// The weight the fee was priced on.
        predicted: usize,
        /// The built transaction's weight.
        built: usize,
    },
}

impl BondAssemblyError {
    /// The one constructor for a step that failed. A signer refusal keeps its
    /// [`SignFault`](shekyl_tx_builder::SignFault); every other failure is the
    /// [`Build`](Self::Build) arm. The type of `err` decides which
    /// ([`PipelineFailure`]), so a
    /// [`TxBuilderError`](shekyl_tx_builder::TxBuilderError) cannot be
    /// stringified into an internal fault.
    pub(crate) fn build(stage: &'static str, err: impl PipelineFailure) -> Self {
        match err.carry().classify(stage, "bond") {
            ClassifiedFailure::Signer(fault) => Self::Signer(fault),
            ClassifiedFailure::Pipeline { stage, detail } => Self::Build { stage, detail },
        }
    }
}

// Store and wire errors the bond pipeline renders. They are not signer
// faults. Named here, beside the constructor, so the error module does not
// depend on the stores that already depend on it.
crate::engine::error::pipeline_detail!(
    crate::engine::pscan::pending_file::PendingFileError,
    crate::engine::pscan::start::WalletFilePScanStoreError,
    crate::engine::pscan::block_source::BlockSourceError,
    shekyl_archival_retention::EmissionWireError,
);

impl PipelineFailure for BondAssemblyError {
    fn carry(self) -> CarriedFailure {
        match self {
            Self::Signer(fault) => CarriedFailure {
                fault: Some(fault),
                detail: fault.to_string(),
            },
            other => CarriedFailure {
                fault: None,
                detail: other.to_string(),
            },
        }
    }
}
