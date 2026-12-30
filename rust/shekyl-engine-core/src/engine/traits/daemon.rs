// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `DaemonEngine` trait surface and its supporting value types.
//!
//! Per [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`] §2.5, `DaemonEngine` is
//! the wallet-side trait the [`Engine`](super::super::Engine)
//! orchestrator binds against for daemon-bound calls. It is a
//! supertrait extension of [`shekyl_rpc_client::Rpc`] (the
//! upstream-vendored RPC trait that covers the transport primitives —
//! `get_height` / `block_show` / `tx_list` / `get_o_indexes` /
//! etc.), adding the wallet-specific methods that have no place on
//! `Rpc`: [`DaemonEngine::fetch_scannable_block`] — which composes
//! those transport primitives into a `shekyl-wire`-parsed
//! [`ScannableBlock`], superseding the legacy single-call
//! `Rpc::get_scannable_block_by_*` removed in the §8 step-4 migration
//! — plus [`DaemonEngine::get_fee_estimates`] and
//! [`DaemonEngine::submit_transaction`].
//!
//! # Two-trait shape rationale (§2.5)
//!
//! `Rpc` is the daemon-transport surface in `shekyl-rpc-client` (a first-party
//! crate relocated from the vendored `shekyl-oxide` `rpc` in the un-vendor, so the
//! original "don't modify upstream-vendored code / divergence-canary" pressure no
//! longer applies). The two-trait shape is retained on its own merits: `Rpc` stays
//! the generic, reusable daemon-transport surface and `DaemonEngine` carries the
//! wallet-specific methods as a supertrait extension. Consumers that need the
//! inherited `Rpc` methods reach them through the supertrait bound rather than
//! duplicating the surface on `DaemonEngine`.
//!
//! # Stage-4 swap-in (§7)
//!
//! At Stage 4 the `Rpc + DaemonEngine` bound is satisfied by an
//! `ActorRef<DaemonActor>` rather than by the in-process
//! [`DaemonClient`](super::super::DaemonClient). Trait method
//! signatures do not change; only the implementor type does. Callers
//! that bind against `D: DaemonEngine` get the swap-in for free.
//!
//! [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`]: ../../../../../docs/V3_ENGINE_TRAIT_BOUNDARIES.md
//! [`docs/CI_BASELINE.md`]: ../../../../../docs/CI_BASELINE.md

use shekyl_rpc_client::{FeeRate, RpcError};
use shekyl_rpc_types::wire;
use shekyl_scanner::ScannableBlock;
use shekyl_types::{BlockHash, BlockHeight, ChainCount, ShardId};
use shekyl_units::AtomicUnits;
use std::collections::BTreeSet;
use std::time::Duration;

use crate::engine::error::IoError;
use crate::engine::pending::TxHash;
use crate::engine::prpc::WalletChainReader;

/// The daemon's fee snapshot returned by
/// [`DaemonEngine::get_fee_estimates`]: its rate at each of the three
/// [`FeePriority`](shekyl_economics::FeePriority) tiers, captured at one
/// call instant. A payer's rate is always one of the three; there is no
/// per-wallet rate (`FEE_LADDER_DERIVATION.md` W3).
///
/// # `#[non_exhaustive]`
///
/// Phase 2a may extend this struct with further per-snapshot
/// metadata (e.g. estimation timestamp, observed mempool weight).
/// `#[non_exhaustive]` permits the additive growth without a Stage 1
/// `DaemonEngine` amendment per §8.2: callers construct via
/// field-by-name and match exhaustively only on the listed fields.
///
/// # Per-tier `FeeRate`
///
/// `FeeRate` is the `shekyl_rpc_client::FeeRate` (a per-weight cost; the
/// fee lattice it is rounded to is `shekyl_economics::FEE_QUANTIZATION_MASK`,
/// a constant). Resolving a tier to its rate is a projection of this one
/// snapshot, never a fresh daemon call.
///
/// # Atomic single-RPC snapshot (§3.3)
///
/// Per `PHASE_2A_SEND_PATH.md` §3.3, the whole snapshot derives from
/// **one** `fee` JSON-RPC call, not one call per tier: the reply's
/// `economy`, `standard` and `high` fields are the three tiers. This
/// guarantees the tier band derives from one daemon view, with no
/// tier-vs-tier skew from interleaved calls.
///
/// [`docs/V3_WALLET_DECISION_LOG.md`]: ../../../../../docs/V3_WALLET_DECISION_LOG.md
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeEstimates {
    /// Fee rate corresponding to
    /// [`FeePriority::Economy`](shekyl_economics::FeePriority::Economy):
    /// the slowest, cheapest tier targeting confirmation within a
    /// few blocks.
    pub economy: FeeRate,

    /// Fee rate corresponding to
    /// [`FeePriority::Standard`](shekyl_economics::FeePriority::Standard):
    /// the default tier balancing cost vs. confirmation time.
    pub standard: FeeRate,

    /// Fee rate corresponding to
    /// [`FeePriority::High`](shekyl_economics::FeePriority::High): the
    /// top rung, targeting next-block inclusion under normal mempool
    /// conditions.
    pub high: FeeRate,
}

/// One final shard, as a stake reads it from [`DaemonEngine::get_shard_coverage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CoverageRow {
    /// The shard.
    pub(crate) shard: ShardId,
    /// The block that closed it.
    pub(crate) closed_at: BlockHeight,
    /// Whether a settlement pass has priced it. Consensus admits no join to
    /// one that is not (CEN-J15).
    pub(crate) priced: bool,
    /// Its scarcity counting one more holder than it has, in millionths.
    pub(crate) scarcity: u64,
    /// What one more holder would earn from it over an epoch, or `None` when
    /// the node has no settled epoch to estimate from.
    pub(crate) profit: Option<AtomicUnits>,
}

/// A shard that has closed and is not final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnfinalRow {
    /// The shard.
    pub(crate) shard: ShardId,
    /// The block that closed it.
    pub(crate) closed_at: BlockHeight,
    /// The first height it is final as of.
    pub(crate) final_at: BlockHeight,
}

/// Every closed shard, as the node counts its holders
/// (`MARKET_STAKE_ENTRY.md` SL-D9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ShardCoverage {
    /// The node's tip when it counted.
    pub(crate) as_of: BlockHeight,
    /// The final shards, no shard twice.
    pub(crate) shards: Vec<CoverageRow>,
    /// The closed shards that are not final.
    pub(crate) unfinal: Vec<UnfinalRow>,
}

impl ShardCoverage {
    /// Read the daemon's `shard_coverage` reply.
    ///
    /// # Errors
    ///
    /// [`RpcError::InvalidNode`] when the reply lists a final shard twice:
    /// a set drawn from it would hold the shard twice.
    pub(crate) fn from_reply(reply: &wire::archival::Coverage) -> Result<Self, RpcError> {
        let mut seen = BTreeSet::new();
        let shards = reply
            .shard
            .iter()
            .map(|row| {
                let shard = ShardId::from_raw(row.id.0);
                if !seen.insert(shard) {
                    return Err(RpcError::InvalidNode(
                        "shard_coverage lists a shard twice".to_owned(),
                    ));
                }
                Ok(CoverageRow {
                    shard,
                    closed_at: BlockHeight::from_raw(row.freeze_height.0),
                    priced: row.served_count.0.is_some(),
                    scarcity: row.scarcity.0,
                    profit: row
                        .profit
                        .0
                        .map(shekyl_units::AtomicUnitsString::to_atomic_units),
                })
            })
            .collect::<Result<_, _>>()?;
        let unfinal = reply
            .unfinal
            .iter()
            .map(|row| UnfinalRow {
                shard: ShardId::from_raw(row.id.0),
                closed_at: BlockHeight::from_raw(row.closing_height.0),
                final_at: BlockHeight::from_raw(row.final_height.0),
            })
            .collect();
        Ok(Self {
            as_of: BlockHeight::from_raw(reply.height.0),
            shards,
            unfinal,
        })
    }
}

/// Outcome of a daemon transaction submission via
/// [`DaemonEngine::submit_transaction`].
///
/// The wallet-side projection of the daemon's atomic
/// [`Verdict`](shekyl_rpc_client::Verdict)
/// (`docs/design/DAEMON_SUBMIT_VERDICT.md` §2.1), plus the locally
/// computed [`TxHash`] on the identity-bearing variants. The verdict is
/// computed by the daemon's Rust admission engine with every mutable
/// premise re-checked under one lock scope, so the variants are mutually
/// consistent facts — never the racy multi-flag snapshot the deleted
/// `tx_submit` reply carried. Per-cause wallet dispositions
/// are specified in §2.5 and applied by the orchestrator
/// (`LocalPendingTx`), not here.
///
/// The legacy wallet-side `AlreadyKnown` heuristic (interpreting a
/// generic rejection as a dedup hit via a local hash record) is retired:
/// [`Self::AlreadyInPool`] / [`Self::AlreadyInChain`] are daemon-attested
/// identity facts. The formerly-deferred `ProofStale` detection is now
/// constructible as [`Rejection::StaleRoot`](shekyl_rpc_client::Rejection::StaleRoot), closing the
/// `fcmp_root_stale` FOLLOWUPS reopening criterion (its named reopen was
/// exactly "a daemon-side stale-root signal").
///
/// # Transport failures are not an outcome
///
/// A failed daemon round-trip (timeout, connection drop, unknown
/// top-level verdict tag per the §2.3 skew rules) is **not** a
/// `TxSubmitOutcome`: it is [`Self::Error`](DaemonEngine::Error), which
/// the orchestrator maps to
/// [`SubmitError::DaemonAmbiguous`](crate::engine::error::SubmitError::DaemonAmbiguous)
/// (R9 discipline — the inputs stay locked). Ambiguity is the *absence*
/// of a daemon verdict; representing it here too would duplicate the
/// concept across two enums.
///
/// # `#[non_exhaustive]`
///
/// New top-level verdict tags are a breaking wire change (F38) — but the
/// *outcome* enum stays `#[non_exhaustive]` so a coordinated
/// wire-version bump lands wallet-side additively.
///
/// # Retry contract (§5.2 / §2.5)
///
/// [`DaemonEngine::submit_transaction`] is idempotent as a status query:
/// resubmitting held bytes yields a definite verdict for every stable
/// state (mined → [`Self::AlreadyInChain`]; pool-resident →
/// [`Self::AlreadyInPool`], with **no** relay pulse per F31; competing
/// spend → [`Rejection::DoubleSpendConflict`](shekyl_rpc_client::Rejection::DoubleSpendConflict); dead → re-offered
/// through full admission). Callers MAY retry on transient transport
/// failures.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TxSubmitOutcome {
    /// Admitted to the daemon's pool at commit-check time; relay is
    /// daemon-owned from here. The pending-tx enters awaiting
    /// confirmation — liveness is keyed on chain confirmation observed
    /// via refresh, never on a daemon relay claim (§5.3).
    Submitted {
        /// Hash of the submitted transaction. Deterministic in the
        /// `tx_bytes` argument and computed **locally** from those
        /// bytes, never read from a daemon field.
        hash: TxHash,
    },

    /// Identity fact: these exact bytes (same txid) are already in the
    /// daemon's pool. Same wallet disposition as [`Self::Submitted`]
    /// (§2.5) — and it resolves prior transport ambiguity for this txid.
    AlreadyInPool {
        /// Locally computed hash, equal to the pool-resident txid.
        hash: TxHash,
        /// The daemon's relay state. `held_overdue` is judged when the
        /// state is read, on the daemon's clock. A missing origin row
        /// is `untracked`. This outcome does not carry a duration.
        relay: shekyl_rpc_client::Publication,
    },

    /// Identity fact: this txid is in the main chain. Confirmation
    /// observed by verdict; refresh remains the settlement authority
    /// (reorgs happen — the verdict authorizes lock-lifecycle
    /// transitions only).
    AlreadyInChain {
        /// Locally computed hash, equal to the chain-resident txid.
        hash: TxHash,
        /// Daemon-claimed confirming-block height (F40, §2.2 carve-out).
        /// Consumed only as a **release-path discriminant** (§2.5) under
        /// the R1/R2 bounds — never as settlement truth.
        height: u64,
    },

    /// Delivered, and not judged yet: the daemon is behind the chain, or
    /// no proof worker was free for it, and its pool holds the bytes in
    /// their turn. Same wallet disposition as [`Self::Submitted`] (§2.5):
    /// the awaiting-confirmation lock is placed, and the watchdog's
    /// resubmit of the same bytes collects the verdict.
    Queued {
        /// Locally computed hash of the delivered bytes.
        hash: TxHash,
    },

    /// Not taken, and not judged: the daemon cannot judge the bytes now,
    /// and this wallet already has as many waiting there as the daemon
    /// queues for one client (`bound.queued`). The send is held and the
    /// same bytes are offered again (§2.5), so nothing is lost and nothing
    /// is rebuilt.
    NotTaken {
        /// Locally computed hash of the offered bytes.
        hash: TxHash,
    },

    /// Not in pool, not in chain, and not admitted — `cause` says why.
    /// Under the single-egress theorem (§7.1) this carries the proof
    /// that the bytes were not relayed by this daemon, so lock release
    /// is safe where the §2.5 disposition calls for it.
    Rejected {
        /// Why the daemon refused the transaction. Dispositions per
        /// §2.5 are applied by the orchestrator. A consensus refusal
        /// carries its row inside the cause (IG-Q76).
        cause: shekyl_rpc_client::Rejection,
    },
}

/// Whether the daemon runs P2P, and when it does, whether it has a peer:
/// `daemon_status`' `offline` and `peered`, read together. An offline
/// daemon is a state of its own, not a daemon with no peers (Rick,
/// 2026-10-14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonP2p {
    /// P2P is off by configuration.
    Offline,
    /// P2P runs.
    Running {
        /// At least one handshaken session.
        has_peers: bool,
    },
}

impl DaemonP2p {
    /// P2P is off by configuration.
    pub(crate) const fn is_offline(self) -> bool {
        matches!(self, Self::Offline)
    }

    /// Whether the daemon has a peer; `None` while P2P is off.
    pub(crate) const fn has_peers(self) -> Option<bool> {
        match self {
            Self::Offline => None,
            Self::Running { has_peers } => Some(has_peers),
        }
    }
}

/// Daemon health facts the wallet reads from `daemon_status`.
///
/// Whether the daemon has a peer it can relay through, its chain height,
/// and whether it is synchronized. No new RPC
/// (`DAEMON_SUBMIT_VERDICT.md` §5.2 item 3). The submit ladder takes this
/// struct. A second copy would be free to grow a different reading of the
/// same reply, which is the split [`SyncedChainFacts`] exists to forbid
/// (`WSS-Q14`).
///
/// # Trust classification (§7.2)
///
/// Trusted under the own-daemon V3.0 deployment model; **untrusted**
/// under the multi-daemon reopen — a lying "I'm healthy" makes the wallet
/// wait on a non-propagating transaction, and a lying sync height flips
/// backoff at will. The damage cap is the ladder's rung 2: these facts
/// can only delay escalation, never authorize a rebuild.
///
/// [`SyncedChainFacts`]: super::super::daemon::synced_chain_facts::SyncedChainFacts
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DaemonHealth {
    /// Whether the daemon runs P2P, and when it does, whether it has a peer
    /// it can relay through: `daemon_status`'s Health (`offline`, `has_peers`).
    /// Not a count, and not derived from one: the counts are Status, which
    /// a daemon may withhold. An offline daemon is a state of its own, not
    /// a daemon with no peers (Rick, 2026-10-14).
    pub p2p: DaemonP2p,
    /// How many blocks the daemon's chain holds: its tip's height plus one.
    /// A count, never a height: the next block's height is
    /// [`ChainCount::next_height`], the tip's is [`ChainCount::tip`].
    pub count: ChainCount,
    /// The daemon's own `synchronized` flag: the protocol's predicate, as
    /// `daemon_status` reports it, and the wallet's one source for whether the
    /// daemon has caught up.
    ///
    /// The daemon's target height is deliberately not here. It comes from
    /// heights peers claim, so the wallet decides nothing on it
    /// (`daemon/synced_chain_facts.rs`, module docs).
    pub synchronized: bool,
    /// The hash of the daemon's newest block, from the same reply as
    /// `height`: which chain the height counts (rule 48, an answer about the
    /// chain carries its stamp). The cadence reads it to see a top that
    /// moved without the count rising.
    pub top_hash: BlockHash,
}

/// Engine-side view of the daemon RPC surface (§2.5).
///
/// Implementors carry the RPC client (today: [`DaemonClient`] wrapping
/// `shekyl_rpc_transport::DaemonTransport`, the owner's socket or an
/// enrolled channel; at Stage 4: an `ActorRef<DaemonActor>` per §1.4).
/// The plaintext view reader (`shekyl_rpc_transport::HttpRpc`) does not
/// implement [`WalletChainReader`], so it is not an implementor. Callers
/// ([`Engine<S>`](super::super::Engine) orchestration,
/// `RefreshEngine::produce_scan_result`, `PendingTxEngine::submit`)
/// bind against the trait, not the concrete type, so the Stage 4
/// swap-in does not require call-site changes.
///
/// # Supertrait bounds
///
/// - `WalletChainReader` (an `Rpc`) — inherits the upstream block /
///   height / output / mempool methods; consumers reach them through this
///   bound rather than re-importing. The wallet's daemon is also what its
///   persona reads go through ([`Self::bounded`], RT-W12).
/// - `Clone + Send + Sync + 'static` — the daemon handle is shared by
///   clone with the producer task in `run_refresh_task`'s
///   `tokio::spawn`'d future. [`DaemonClient`] satisfies these bounds, and
///   `ActorRef<DaemonActor>` will at Stage 4.
///
/// [`DaemonClient`]: super::super::DaemonClient
pub(crate) trait DaemonEngine: WalletChainReader + Clone + Send + Sync + 'static {
    /// This daemon with each later call bounded by `within`. A clone that
    /// shares the connection: the channel's pool, the owner socket's
    /// latched refusal and the identity verdict. A persona read that needs
    /// another bound than the wallet's calls takes it, so it reads through
    /// the wallet's one pool and stops when the wallet's channel does
    /// (RT-W12).
    #[must_use]
    fn bounded(&self, within: Duration) -> Self;

    /// Implementor-specific error. Convertible into
    /// [`IoError`] so [`Engine<S>`](super::super::Engine)
    /// orchestration code can propagate uniform errors regardless of
    /// implementor.
    type Error: Into<IoError>;

    /// Fetch the block at `number` in scannable form: the block, its pruned
    /// non-miner transactions, and the first global output index, all parsed
    /// through the canonical [`shekyl_wire`] parse.
    ///
    /// This is the engine-native replacement for the legacy
    /// `shekyl_rpc_client::Rpc::get_scannable_block_by_number`. The transport is the
    /// inherited [`Rpc`](shekyl_rpc_client::Rpc) surface (`block_show` / `tx_list` /
    /// `get_o_indexes`), but parsing is `shekyl_wire`, which reads the coinbase
    /// `Null` committed base correctly (`GENESIS_TX_WIRE_FORMAT.md` §9.6/§9.9)
    /// where the legacy parse dropped it and rejected live coinbase blocks as
    /// `InvalidNode("invalid block")`.
    ///
    /// # Cancellation
    ///
    /// Class **a** per §4: read-only network calls with no wallet-side side
    /// effect; dropping the returned future is equivalent to never calling.
    ///
    /// # Idempotency
    ///
    /// **Yes** per §4: repeated calls return whatever the daemon currently
    /// serves at `number`. Read-only methods are always retry-safe (§5.2).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] for transport failures and malformed daemon
    /// responses; a block that fails the `shekyl_wire` parse surfaces as
    /// [`RpcError::InvalidNode`].
    ///
    /// # Default implementation
    ///
    /// The **single override point** for scannable-block fetching, and the
    /// one body form (`SB-Q2`): every non-miner transaction arrives as a
    /// skeleton bound to its txid (`shekyl_wire::BoundTx`), which refresh,
    /// the proofs workflow and the P-scan all consume — the P-scan's SP-6
    /// exhaustiveness gate (`pscan::exhaustiveness`) reads each body's
    /// bound identity, so no whole-body form exists for it to need. An
    /// implementor (the Stage-4 `ActorRef<DaemonActor>` mailbox route, the
    /// test `TestDaemon`'s synthetic chains) overrides this one method. The
    /// default delegates to the in-crate native fetch
    /// (`engine::block_fetch`). Trait method signatures do not change across
    /// the swap-in (§7).
    fn fetch_scannable_block(
        &self,
        number: usize,
    ) -> impl std::future::Future<Output = Result<ScannableBlock, RpcError>> + Send {
        crate::engine::block_fetch::default_fetch_scannable_block(self, number)
    }

    /// Atomically snapshot the daemon's fee-rate estimate at each of the
    /// three tiers.
    ///
    /// # Cancellation
    ///
    /// Class **a** per §4: a network read with no wallet-side side
    /// effect; dropping the returned future before completion has
    /// the same observable effect as never calling. Callers may
    /// race the call against a cancellation token.
    ///
    /// # Idempotency
    ///
    /// **Yes** per §4: the daemon's fee-rate estimate is a
    /// snapshot read at call time; repeated calls return whatever
    /// the daemon's current estimate is. The §4 idempotency column
    /// describes the *property*; §5.2 describes the *retry
    /// contract* callers derive from it (read-only methods are
    /// always retry-safe).
    ///
    /// # Panics
    ///
    /// Never panics. Implementors that route through actor message
    /// handlers (Stage 4) surface handler panics as
    /// [`Self::Error`] (mappable to
    /// [`IoError::Daemon`]) per §5.1's `RuntimeFailure` discipline,
    /// not as a panic of this method.
    fn get_fee_estimates(
        &self,
    ) -> impl std::future::Future<Output = Result<FeeEstimates, Self::Error>> + Send;

    /// Submit serialized transaction bytes to the daemon for
    /// broadcast.
    ///
    /// # Cancellation
    ///
    /// Class **b** per §4: a network side-effecting call; dropping
    /// the returned future before completion does not cancel the
    /// daemon-side effect (the daemon may have already received
    /// and acted on the transaction). Callers that need to know
    /// whether a submission landed re-submit and observe
    /// [`TxSubmitOutcome::AlreadyInPool`] /
    /// [`TxSubmitOutcome::AlreadyInChain`].
    ///
    /// # Idempotency
    ///
    /// **Yes, as a status query** (`DAEMON_SUBMIT_VERDICT.md` §2.5):
    /// resubmitting the same `tx_bytes` returns the same locally
    /// computed hash and a definite verdict for every stable state —
    /// [`TxSubmitOutcome::AlreadyInPool`] for pool-resident bytes (no
    /// relay pulse, F31), [`TxSubmitOutcome::AlreadyInChain`] for mined
    /// bytes. Callers MAY retry on transient transport failures.
    ///
    /// # Panics
    ///
    /// Never panics. Per `get_fee_estimates`'s panic note.
    fn submit_transaction(
        &self,
        tx_bytes: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<TxSubmitOutcome, Self::Error>> + Send;

    /// Snapshot the daemon's health facts for the §5.3 watchdog escape
    /// ladder (§5.2 item 3): whether the daemon has peers and its sync
    /// position, which distinguish "tx stuck" from "daemon has no
    /// peers to relay to" and "daemon is behind." One `daemon_status` read;
    /// **no new RPC method** — the fields already exist on the info
    /// surface the wallet queries for network verification.
    ///
    /// # Cancellation
    ///
    /// Class **a** per §4: a read-only network call with no wallet-side
    /// side effect; dropping the returned future is equivalent to never
    /// calling.
    ///
    /// # Idempotency
    ///
    /// **Yes** per §4: a snapshot read at call time; repeated calls
    /// return whatever the daemon's current view is. Read-only methods
    /// are always retry-safe (§5.2).
    ///
    /// # Panics
    ///
    /// Never panics. Per `get_fee_estimates`'s panic note.
    fn get_health(
        &self,
    ) -> impl std::future::Future<Output = Result<DaemonHealth, Self::Error>> + Send;

    /// Read every closed shard and how well it is held: what a market stake
    /// picks from (`MARKET_STAKE_ENTRY.md` SL-D9). One `shard_coverage` call,
    /// so the whole list is one daemon view.
    ///
    /// `shards` is the most closed shards this wallet's scan allows the
    /// node to name (`reply_bounds::coverage_shards`); the reply is read
    /// under the bound it sets, and a reply past it is
    /// [`RpcError::ReplyPastBound`]: the node is ahead of the wallet.
    ///
    /// # Cancellation
    ///
    /// Class **a** per §4: a read with no side effect.
    ///
    /// # Idempotency
    ///
    /// **Yes** per §4: a snapshot read at call time.
    ///
    /// # Panics
    ///
    /// Never panics. Per `get_fee_estimates`'s panic note.
    fn get_shard_coverage(
        &self,
        shards: u64,
    ) -> impl std::future::Future<Output = Result<ShardCoverage, RpcError>> + Send;

    /// Confirm this daemon is one the wallet can use (`VC-4`), before work
    /// that reads from it.
    ///
    /// Every request is already refused on a mismatch; this lets an
    /// orchestrator ask first, so the typed verdict reaches it on its own
    /// error path. The refresh producer's error carries no daemon data
    /// (`STAGE_1_PR_4_REFRESH_ENGINE.md` §5.4.7 R6), so an identity refusal
    /// must be settled before the producer runs, not reported by it.
    ///
    /// # Default implementation
    ///
    /// An implementor with no identity handshake (the test daemons) is
    /// trivially confirmed. [`DaemonClient`] runs, or reuses, its handshake.
    ///
    /// [`DaemonClient`]: super::super::DaemonClient
    fn verify_identity(&self) -> impl std::future::Future<Output = Result<(), RpcError>> + Send {
        std::future::ready(Ok(()))
    }
}
