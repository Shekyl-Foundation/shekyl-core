// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Emission claim-source RPC client: request shape + response decode
//! (`EMISSION_CLAIM_BUILDER.md` §7, PR 1).
//!
//! The response contains the persona's live record and its unclaimed, settled
//! member epochs. The builder and its self-check borrow the same
//! [`PersonaEpochView`] values decoded here.
//!
//! The wallet asks its operator-owned daemon for the persona's on-chain claim data.
//! The request carries only `p_id`. It carries no epoch range or claimable subset.
//!
//! Untrusted-daemon posture (the daemon's reply is untrusted bytes): the reply
//! decodes strictly against the method table's type — a member absent, of the
//! wrong shape, or unknown is no reply, never a default — and a refusal is an
//! error object, never a body. On the typed reply the decode enforces the
//! invariants the consumers rely on: `claimed` strictly increasing (the
//! `claimed_epochs_contains` binary-search operand), `epoch` in strictly
//! ascending order, and `settled_epoch` consistent with `height` under the
//! frozen mapping (`settlement_epoch_at_height` — the daemon derives both from
//! one read, and the builder's window boundaries and the step-7 self-check
//! split the pair downstream).
//!
//! The record carries the hash of the block it was gathered at (IG-Q84), so
//! it vouches for which chain it describes on its own
//! ([`CoherentChainView`]).

use std::fmt;

use shekyl_archival_retention::{
    connecting_epoch, ClaimantBondRecord, HoldingsDescriptor, HoldingsKind, PersonaEpochView,
    PersonaShard, ShardClose, ShardSet,
};
use shekyl_rpc_client::{wire, Rpc, RpcError};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::wire::archival::{self as reply, ClaimSource, Holding, PersonaQuery};

use crate::engine::daemon::synced_chain_facts::{
    fetch_synced_chain_facts, AnchoredView, ChainAnchor, CoherentChainView, TimelineBreak,
};
use shekyl_types::{BlockHash, BlockHeight, ChainCount, PCanonicalId};

/// Claim-source fetch/decode failure.
#[derive(Debug, thiserror::Error)]
pub enum EmissionSourceError {
    /// Transport / JSON-RPC envelope failure.
    #[error(transparent)]
    Rpc(#[from] RpcError),
    /// The daemon's response decoded and does not hold together — an
    /// untrusted-input rejection (an inverted interval, an index past
    /// `usize`, an ordering-invariant violation, a settled epoch the height
    /// does not derive), never silently repaired.
    #[error("malformed emission claim-source response: {0}")]
    Malformed(String),
}

/// The whole-record release-cooldown anchor, as the **daemon folded it**.
///
/// Deliberately not an `Option<u64>` at rest, and the reason is a safety
/// boundary rather than a style preference. The consensus predicate that
/// consumes this operand treats an absent anchor as *permissive*:
/// `release_cooldown_elapsed` returns `true` on `None`. That is correct at the
/// daemon, where absence can only mean "no pass inside the cooldown's
/// window": the record never passed a draw, or its last pass is old enough
/// that its cooldown has elapsed and its epoch's slash deadline has run
/// (`release_last_served`) — nothing whose settlement an exit could outrun.
///
/// On this side of the wire a bare `None` could also mean "the field never
/// arrived", and that fact must be *fail-closed*: it would otherwise flow into
/// the same permissive branch and report an irreversible exit as ready on a
/// value the wallet never received. The wire therefore says the distinction
/// (`served_epoch: null` is "no pass inside the cooldown's window", RK-D23:
/// the record never passed a draw, or its last pass is older than the
/// window) instead of leaving it
/// inferred, the strict decode requires the member (an absent one is no
/// reply, never a default), and this type has no variant for "unknown" — so
/// the unsafe state cannot be constructed here at all, rather than being
/// constructible and merely discouraged.
///
/// Epoch 0 is a real settlement epoch, so a zero-means-absent encoding would
/// have collapsed the same two facts one layer lower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeAnchor {
    /// The daemon reported no pass inside the release cooldown's window: the
    /// record never passed a draw, or its last pass is older than the window.
    OutsideWindow,
    /// The daemon's folded whole-record anchor.
    ServedAt(u64),
}

impl ServeAnchor {
    /// The consensus predicate's operand form.
    ///
    /// The single place this becomes an `Option`, so every `None` reaching
    /// `release_cooldown_elapsed` provably came from a daemon that said
    /// "no pass inside the window" — not from a missing field.
    #[must_use]
    pub const fn as_verify_operand(self) -> Option<u64> {
        match self {
            Self::OutsideWindow => None,
            Self::ServedAt(epoch) => Some(epoch),
        }
    }
}

/// Renders the distinction this type exists to keep, so a refusal that quotes
/// the anchor cannot flatten it back to a bare integer on the way to the user.
impl fmt::Display for ServeAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutsideWindow => f.write_str("outside the cooldown's window"),
            Self::ServedAt(epoch) => write!(f, "epoch {epoch}"),
        }
    }
}

/// Part-A claim context: the claimant's bond record as the daemon read it.
#[derive(Debug, Clone)]
pub struct BondContext {
    /// `E_join` — verify step 2's `E ≥ E_join + 1` operand (read via
    /// [`Self::record`] by the §2 step-7 self-check).
    pub join_settlement_epoch: u64,
    /// The record's holdings descriptor — the vin copies this **by value**
    /// (§5.3/§6.4.1: verify demands record equality; the builder never
    /// recomputes a descriptor).
    pub holdings: HoldingsDescriptor,
    /// Strictly increasing claimed-epoch set — the step-1 dedup operand
    /// (`claimed_epochs_contains` binary-searches it; the ordering is
    /// enforced at decode, not assumed).
    pub claimed_settlement_epochs: Vec<u64>,
    /// The record's current bonded balance — `verify_release_bond_post`'s first
    /// operand (`NothingToRelease` at zero) and the exact value a full exit's
    /// `bond_debit` must equal.
    pub bonded_total_atomic: u64,
    /// The record's interval-log length — `verify_release_bond_post`'s sixth
    /// and last record operand (`record_bad_interval_count`).
    ///
    /// No presence flag, because the field has no absent state: an empty log
    /// is length 0. The permissive-default hazard is the same as the anchors'
    /// and lands here instead — `0 < MAX_BOND_BAD_INTERVALS` **passes**, so a
    /// field that never arrived would read as "the log has room" and let an
    /// unconnectable exit be assembled. Hence a required read, like every other
    /// exit operand.
    pub bad_interval_count: usize,
    /// The release-cooldown anchor. See [`ServeAnchor`] for why this is not an
    /// `Option<u64>`.
    pub last_served: ServeAnchor,
    /// The hash of the release outputs the join registered
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D2): a release connects only if its
    /// outputs hash to it (CEN-J38). A record always has one, so a bond the
    /// reply gives without it is refused at decode, never read as a zero
    /// hash.
    pub exit_outputs: shekyl_types::ExitOutputsHash,
}

impl BondContext {
    /// The verify-side view over this record — the §2 step-7 self-check's
    /// `EmissionVerifyContext::bond` operand.
    pub fn record(&self) -> ClaimantBondRecord<'_> {
        ClaimantBondRecord {
            holdings: &self.holdings,
            claimed_settlement_epochs: &self.claimed_settlement_epochs,
        }
    }
}

/// The decoded claim-source response: part-A claim context + the full
/// claim window's snapshots, exactly as the daemon serialized them.
#[derive(Debug, Clone)]
pub struct EmissionClaimSource {
    /// Chain block **count** at gather time ([`ChainCount`] — a count, not
    /// a height; the type's two bridges are the two facts consumers need).
    /// Its [`next_height`](ChainCount::next_height) is the §2 step-7
    /// self-check's verify-context height (the earliest inclusion height)
    /// and the derivation's strict-finalization operand (`emission_claim`
    /// step 2: verify admits `E` one count after the connect window does);
    /// its [`tip`](ChainCount::tip) is the designation/sweep spendability
    /// anchor and the §2 step-3 same-tip staleness operand (the
    /// `AssembleEmissionClaim` handler's same-tip check). The exact operand
    /// the daemon derived `current_settled_epoch` from —
    /// the daemon gathers both from one read.
    pub chain_height: ChainCount,
    /// The hash of the block at [`chain_height`](Self::chain_height)'s tip,
    /// from the same read (IG-Q84): which chain the record describes.
    pub tip_hash: BlockHash,
    /// The daemon's settled-epoch operand (same helper consensus uses),
    /// **decode-enforced** equal to [`connecting_epoch`] of the chain's count,
    /// the epoch of the next block. The step-1 window boundaries (which consume this field) and the
    /// step-7 self-check / on-chain verify (which recompute settled from
    /// `chain_height`) share that one basis. Step 1's window bounds derive
    /// from this via the landed predicate functions — never inline boundary
    /// arithmetic (§2 step 1).
    pub current_settled_epoch: u64,
    /// `None` when the daemon has no bond record for `p_id` — the builder
    /// refuses idle (`NoClaimableEpochs`), not an error.
    pub bond: Option<BondContext>,
    /// One entry per window epoch, in strictly ascending epoch order
    /// (enforced at decode, not assumed).
    pub epochs: Vec<PersonaEpochView>,
}

fn to_usize(value: u64, field: &str) -> Result<usize, EmissionSourceError> {
    usize::try_from(value)
        .map_err(|_| EmissionSourceError::Malformed(format!("`{field}` exceeds usize")))
}

/// Ordering invariants are load-bearing downstream (`claimed_epochs_contains`
/// binary-searches the claimed set; window iteration assumes ascending
/// epochs), so an out-of-order reply is rejected at decode — unspecified
/// binary-search results on unsorted data could silently skip a claimable
/// epoch (lost emission) or wedge the claim loop on a doomed vin.
fn require_strictly_increasing(values: &[u64], field: &str) -> Result<(), EmissionSourceError> {
    if values.windows(2).all(|pair| pair[0] < pair[1]) {
        Ok(())
    } else {
        Err(EmissionSourceError::Malformed(format!(
            "`{field}` not strictly increasing"
        )))
    }
}

fn integers(values: &[shekyl_rpc_types::kinds::Integer]) -> Vec<u64> {
    values.iter().map(|value| value.0).collect()
}

fn amount(value: &shekyl_units::wire::AtomicUnitsString) -> u64 {
    value.to_atomic_units().to_raw()
}

/// Decode the epoch's stored facts as of the reply's named block.
fn member_view(
    epoch: &reply::EpochView,
    tip: BlockHeight,
) -> Result<PersonaEpochView, EmissionSourceError> {
    use shekyl_archival_retention::{EpochClock, SettlementSchedule};
    let id = shekyl_types::SettlementEpoch::from_raw(epoch.id.0);
    let clock = EpochClock::for_schedule(id, SettlementSchedule::effective())
        .filter(|clock| clock.close_height().to_raw() == epoch.closing_height.0)
        .ok_or_else(|| {
            EmissionSourceError::Malformed(format!("epoch {id} has inconsistent closing height"))
        })?;
    if clock.settling_height() > tip {
        return Err(EmissionSourceError::Malformed(format!(
            "epoch {id} settles at {} beyond the snapshot tip {tip}",
            clock.settling_height()
        )));
    }
    let malformed = |cause| EmissionSourceError::Malformed(format!("epoch {id}: {cause}"));
    let shards = epoch
        .shard
        .iter()
        .map(|row| {
            let close = row.closing_height.0.map_or(ShardClose::Open, |height| {
                ShardClose::ClosedAt(BlockHeight::from_raw(height.0))
            });
            PersonaShard::new(
                shekyl_types::ShardId::from_raw(row.id.0),
                shekyl_types::archival::RMarket::from_raw(row.served_count.0),
                close,
            )
            .map_err(malformed)
        })
        .collect::<Result<_, _>>()?;
    PersonaEpochView::new(
        clock,
        shekyl_types::archival::SigmaWorkMilli::from_raw(epoch.work.0),
        epoch.budget.to_atomic_units(),
        shards,
    )
    .map_err(malformed)
}

impl EmissionClaimSource {
    /// Decode the `archival_claim_show` reply.
    pub fn from_reply(reply: &ClaimSource) -> Result<Self, EmissionSourceError> {
        let bond = match reply.joined_epoch.0 {
            None => None,
            Some(joined) => {
                let claimed_settlement_epochs = integers(&reply.claimed);
                require_strictly_increasing(&claimed_settlement_epochs, "claimed")?;
                Some(BondContext {
                    join_settlement_epoch: joined.0,
                    holdings: HoldingsDescriptor {
                        kind: match reply.holding {
                            Holding::Shards => HoldingsKind::ShardSetCompact,
                            Holding::CompleteTree => HoldingsKind::CompleteTree,
                        },
                        // Daemon-response decoder boundary: the shard list is
                        // untrusted input, so it is validated at construction
                        // (bound + duplicate-free) like every other holdings
                        // decoder. The ShardSetError carries the specific
                        // fault — surface it.
                        shard_ids: ShardSet::new(integers(&reply.shard))
                            .map_err(|e| EmissionSourceError::Malformed(format!("shard: {e}")))?,
                    },
                    claimed_settlement_epochs,
                    bonded_total_atomic: amount(&reply.bond_total),
                    bad_interval_count: to_usize(reply.interval_count.0, "interval_count")?,
                    // `null` is the daemon's word for "no pass inside the
                    // cooldown's window" — a fact
                    // only the daemon holds. An absent member never reaches
                    // here: the decode refused it (see `ServeAnchor`).
                    last_served: reply
                        .served_epoch
                        .0
                        .map_or(ServeAnchor::OutsideWindow, |epoch| {
                            ServeAnchor::ServedAt(epoch.0)
                        }),
                    exit_outputs: reply
                        .exit_outputs
                        .0
                        .map(|hash| shekyl_types::ExitOutputsHash::from_bytes(hash.to_bytes()))
                        .ok_or_else(|| {
                            EmissionSourceError::Malformed(
                                "a bond record without `exit_outputs`".into(),
                            )
                        })?,
                })
            }
        };
        if bond.is_none() && reply.exit_outputs.0.is_some() {
            return Err(EmissionSourceError::Malformed(
                "`exit_outputs` without a bond record".into(),
            ));
        }
        let tip = BlockHeight::from_raw(reply.height.0);
        let epochs = reply
            .epoch
            .iter()
            .map(|epoch| member_view(epoch, tip))
            .collect::<Result<Vec<_>, _>>()?;
        let epoch_ids: Vec<u64> = epochs.iter().map(|e| e.epoch().to_raw()).collect();
        require_strictly_increasing(&epoch_ids, "epoch.id")?;
        if epoch_ids.iter().any(|id| {
            bond.as_ref().is_none_or(|record| {
                *id <= record.join_settlement_epoch
                    || record.claimed_settlement_epochs.binary_search(id).is_ok()
            })
        }) {
            return Err(EmissionSourceError::Malformed(
                "member view does not belong to an unclaimed epoch of this bond".into(),
            ));
        }
        // The wire carries the tip's height, an ordinal (IG-Q45); the record
        // keeps the chain's count, one more, computed here once.
        let chain_count = ChainCount::with_tip(tip).ok_or_else(|| {
            EmissionSourceError::Malformed("`height` is the last representable block".into())
        })?;
        let current_settled_epoch = reply.settled_epoch.0;
        // The daemon derives both from one read, so the pair is redundant on
        // the wire — and the two boundary systems downstream split it: the
        // step-1 window verdicts consume `current_settled_epoch`, while the
        // step-7 self-check (and on-chain verify) recompute settled from the
        // count. Enforce the invariant here so an inconsistent reply is one
        // loud `Malformed` refusal at the untrusted boundary, never a
        // cause-blind whole-batch `SelfCheckFailed` (deflated settled) or a
        // silently-forfeited claimable epoch (inflated settled).
        // The epoch of the next block on this chain, the one function the
        // claim leg and the release leg use.
        let derived_settled = connecting_epoch(chain_count).to_raw();
        if current_settled_epoch != derived_settled {
            return Err(EmissionSourceError::Malformed(format!(
                "`settled_epoch` {current_settled_epoch} inconsistent with `height` {} \
                 (derives to {derived_settled})",
                reply.height.0
            )));
        }
        Ok(Self {
            // The typed-domain edge (rule 118): the count becomes a
            // ChainCount here, so no consumer can launder it into a
            // BlockHeight without naming which chain fact it means.
            chain_height: chain_count,
            tip_hash: BlockHash::from_bytes(reply.hash.to_bytes()),
            current_settled_epoch,
            bond,
            epochs,
        })
    }

    /// The block this record was gathered at: its own chain identity.
    pub(crate) fn anchor(&self) -> ChainAnchor {
        ChainAnchor {
            height: BlockHeight::from_raw(self.chain_height.to_raw().saturating_sub(1)),
            hash: self.tip_hash,
        }
    }
}

/// Issue the claim-source query and decode the response.
///
/// The request carries `p_id` **only** — the §7.2 watch item: no field of
/// this request can encode an epoch selection or the claimable subset, so
/// the daemon-visible query is identical for every claimant regardless of
/// serve history. Both production callers read from the wallet's daemon.
///
/// - [`orchestrate_emission_claim`](super::claim_orchestrator::orchestrate_emission_claim),
///   step 1 of the claim pipeline (the consumer the PR-1/PR-2 staging allows
///   named; the last of them dies here).
/// - [`EngineServeSetPinner`](super::stake_engine::serve_set_source::EngineServeSetPinner),
///   which derives a serving persona's shard obligations from the same
///   connected record (SH-2). It reads `bond.holdings` where the claim
///   pipeline reads the epoch set, so a transport audit has to see both.
pub async fn fetch_emission_claim_source<R: Rpc>(
    rpc: &R,
    p_id: &[u8; 32],
) -> Result<EmissionClaimSource, EmissionSourceError> {
    let reply = rpc
        .call_fixed::<wire::ArchivalClaimShow>(PersonaQuery {
            persona: HashHex::from_bytes(*p_id),
        })
        .await?;
    EmissionClaimSource::from_reply(&reply)
}

/// Whether the wallet can vouch for the record it is holding.
///
/// Exactly one of the two states, which is the point: the previous shape
/// was an `Option<view>` beside an `Option<reason>`, and "both `Some`" and
/// "both `None`" were representable states meaning nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Vouching {
    /// Both reads agree on a chain view; act on it.
    Vouched(CoherentChainView),
    /// The wallet holds the record but cannot vouch for it.
    Broken(TimelineBreak),
}

/// A claim source together with the wallet's ability to vouch for it.
///
/// # Why this is a type and not three call sites doing the same two awaits
///
/// `WSS-Q14` gave the wallet a witness; `WSS-25`'s review gave it a
/// reconciliation. Neither was enough on its own, because **both depend on
/// how the two reads were acquired**, and acquisition was left to each
/// caller:
///
/// - The witness must be read **before** the record, so that a record below
///   it is the signature of a rollback rather than ordinary chain advance. A
///   `tokio::join!` establishes no such ordering, and the resulting bug is
///   invisible at the call site — the code reads as if it had.
/// - The witness must be **retained** and reconciled against the record's
///   own height. A caller that reduces it to `matches!(…, Ok(Some(_)))` has
///   proved the daemon was synced *at some moment* and thrown away the only
///   thing that relates that moment to the record it is about to act on.
/// - The failure must keep its **class**. Collapsing "still syncing",
///   "answered garbage" and "unreachable" into one boolean sends operators
///   to the wrong subsystem.
///
/// Each of those is a discipline a call site can silently fail to follow,
/// and three call sites did. So the ordering, the reconciliation and the
/// classification move inside one constructor, and the pair can only be
/// obtained already correct. There is no way to write the unordered fetch,
/// because there is no exposed step to put in the wrong order.
/// One reading of a persona's bond record: the facts its lifecycle turns
/// on, and the block the reading rests on.
///
/// What a claim round and a release round hand the stake lifecycle's
/// owner beside their answer (`STAKE_LIFECYCLE.md` §6.0): the owner
/// judges a zero bond final, and when a release that was not ready may
/// be tried again, from readings and never from a conclusion another
/// part of the wallet reached. Held in memory only: a session reads the
/// record again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BondReading {
    /// The block the reading rests on.
    pub(crate) anchor: ChainAnchor,
    /// The record's bonded balance; zero once fully slashed.
    pub(crate) bonded_total_atomic: u64,
    /// The whole-record release-cooldown anchor, as read.
    pub(crate) last_served: ServeAnchor,
    /// The settled epoch the daemon derived from its tip: the epoch of
    /// the next block.
    pub(crate) settled_epoch: u64,
    /// The record's interval-log length.
    pub(crate) interval_count: usize,
    /// The release outputs' hash the record registered.
    pub(crate) exit_outputs: shekyl_types::ExitOutputsHash,
}

#[derive(Clone, Debug)]
pub(crate) struct VouchedClaimSource {
    source: EmissionClaimSource,
    vouching: Vouching,
}

impl VouchedClaimSource {
    /// The decoded record. Always present — a daemon that is syncing still
    /// answers, and a consumer that only needs to *describe* what it holds
    /// (the serve-set witness) must keep doing so while refusing to *act*.
    pub(crate) fn source(&self) -> &EmissionClaimSource {
        &self.source
    }

    /// Take the record, once its vouching has been decided.
    ///
    /// Consuming rather than cloning: the acting lanes need to own the
    /// source, and a `clone` here would copy every epoch snapshot in it
    /// purely to satisfy a borrow.
    pub(crate) fn into_source(self) -> EmissionClaimSource {
        self.source
    }

    /// The view to act on, or the reason there is none.
    ///
    /// For consumers that **act on the record's contents** — signing a claim
    /// against its gather tip, reading an exit verdict out of its cooldown.
    /// A rolled-back record is refused here rather than clocked around,
    /// because no choice of clock repairs contents drawn from a view the
    /// chain has abandoned.
    pub(crate) fn actionable(&self) -> Result<AnchoredView, TimelineBreak> {
        match self.vouching {
            Vouching::Vouched(view) => view.anchored(),
            Vouching::Broken(why) => Err(why),
        }
    }

    /// The bond record as read, with the block the reading rests on: the
    /// anchor [`Self::actionable`] gives, which the exit path also judges
    /// a zero bond at. `None` when the record may not be acted on, or when
    /// the daemon holds no bond record for the persona: no record is not a
    /// zero bond (rule 43).
    pub(crate) fn bond_reading(&self) -> Option<BondReading> {
        let anchor = self.actionable().ok()?.anchor();
        let bond = self.source.bond.as_ref()?;
        Some(BondReading {
            anchor,
            bonded_total_atomic: bond.bonded_total_atomic,
            last_served: bond.last_served,
            settled_epoch: self.source.current_settled_epoch,
            interval_count: bond.bad_interval_count,
            exit_outputs: bond.exit_outputs,
        })
    }
}

impl VouchedClaimSource {
    /// Pair a response with a vouching **without** having read a witness.
    ///
    /// Test-only, and deliberately not feature-gated, for the same reason
    /// [`ClaimSourceFor::for_test`] is not: production has exactly one way
    /// to obtain this pair, and this is the hatch that lets a test build the
    /// states production refuses in order to assert that it refuses them.
    /// Vouches at the record's own height, so a test that does not care
    /// about the sync axis reads as though it were synced.
    #[cfg(test)]
    pub(crate) fn for_test(source: EmissionClaimSource) -> Self {
        let facts = crate::engine::daemon::synced_chain_facts::SyncedChainFacts::new(
            source.chain_height,
            true,
            source.tip_hash,
        )
        .expect("test vouching is synchronized by construction");
        let vouching = Vouching::Vouched(CoherentChainView::reconcile(&facts, source.anchor()));
        Self { source, vouching }
    }

    /// Pair a response with an explicit vouching, for tests that assert what
    /// production **refuses**. Same hatch as [`Self::for_test`], same
    /// reason it is not feature-gated.
    #[cfg(test)]
    pub(crate) fn for_test_with_vouching(source: EmissionClaimSource, vouching: Vouching) -> Self {
        Self { source, vouching }
    }
}

/// Fetch the sync witness and then the claim source, and reconcile them.
///
/// **The order is the contract.** The witness is read first and awaited
/// before the record request is issued, so the record can only be equal or
/// later in wall-clock time; a record *height* below the witness is
/// therefore a rollback, not a race. Reversing these two lines would not
/// change what any caller reads — it would change what a rolled-back read
/// looks like, silently — which is exactly why callers do not get to write
/// them.
///
/// Deliberately **not** a `tokio::join!` of the two: the concurrency saved
/// is one round trip on a path that then signs a transaction, and the
/// ordering it destroys is the whole guarantee. Callers that want
/// concurrency can join *this* future with an independent one — a local
/// store read, say — which is safe because the ordering that matters is
/// internal.
///
/// **No bracket.** The record names the block it was gathered at, read in
/// the same snapshot (IG-Q84), so it says on its own which chain it
/// describes; a reorg that crosses the witness tip and catches back up
/// inside the window changes nothing a re-read could add. Two sequential
/// round trips: witness, record.
///
/// # Errors
///
/// [`EmissionSourceError`] for the record read, and for a witness whose
/// fault is a target refusal ([`shekyl_rpc_client::DaemonFault::is_target_refusal`]):
/// a failed peer check or a service at "this computer". Those are not a
/// [`Vouching::Broken`] the record might still describe — nothing answered,
/// and the record request is not issued. Every other failed facts read is
/// not an error here: it is [`Vouching::Broken`], because the record may
/// still be worth describing even when it cannot be acted on.
pub(crate) async fn fetch_vouched_claim_source<R: Rpc>(
    rpc: &R,
    p_id: &[u8; 32],
) -> Result<VouchedClaimSource, EmissionSourceError> {
    // Witness first, and awaited, before the record request is issued.
    let witness = fetch_synced_chain_facts(rpc).await;
    if let Err(error) = &witness {
        if error.fault().is_target_refusal() {
            return Err(EmissionSourceError::Rpc(error.clone()));
        }
    }
    let source = fetch_emission_claim_source(rpc, p_id).await?;
    // The record names its own block, so it needs no re-read after it: the
    // witness is the sync gate and the height a record must not fall below.
    let vouching = match witness {
        Ok(Some(facts)) => Vouching::Vouched(CoherentChainView::reconcile(&facts, source.anchor())),
        Ok(None) => Vouching::Broken(TimelineBreak::DaemonSyncing),
        Err(e) => Vouching::Broken(TimelineBreak::from_facts_error(&e)),
    };
    Ok(VouchedClaimSource { source, vouching })
}

/// A claim-source response **paired with the `P` it was actually requested
/// for**, by the code that sent the request.
///
/// The pairing exists because `(p_id, response)` as two arguments is not a
/// binding — it is a *label*. A caller holding persona A's response and persona
/// B's id can pair them, and every downstream equality check then agrees with
/// the label rather than with the record the facts came from: readiness gets
/// computed from A's cooldown and watermark while B's post is built. On a path
/// whose confirmation is an irreversible persona-key wipe, that answer being
/// wrong is the whole hazard.
///
/// So the field is private and [`fetch_claim_source_for`] is the only
/// constructor, writing the id from the argument it just sent. There is no way
/// to express a mismatched pair.
///
/// This is one of **two** checks, not a replacement for the other. This one
/// proves the facts came back from a request that named this `P`. The
/// `AssembleRelease` handler separately proves that `P` is the one whose
/// *handle* is being spent (`RecordPersonaMismatch`) — a caller can still fetch
/// A honestly and present it with B's handle, and that is the handler's arm to
/// refuse.
///
/// # What this type does NOT prove
///
/// **The pairing is request association, not response authentication.** It says
/// what the wallet *asked for*; it says nothing about whether the daemon
/// answered with that record. A stale cache, a misrouted reply, or a lying node
/// can return B's facts to a request naming A, and this type will label them A
/// honestly — every downstream equality check then agrees, because they are all
/// checking the label. Do not read `p_id()` as "these facts belong to this
/// persona".
///
/// **No echo — settled, not reopened here.** A responder-supplied `p_id` to
/// check against is self-certified and would authenticate nothing while looking
/// authoritative. That decision stands; the reasoning is pinned once in
/// `the_fetch_binds_the_response_to_the_id_it_asked_for` rather than re-argued
/// at every site that touches the pairing.
///
/// The residual is bounded. Consensus re-verifies every operand against the real
/// record, so wrong facts produce a **rejected transaction**, not a wrong state
/// transition, and the persona-key wipe is gated on confirmed on-chain evidence
/// rather than anything read here. The cost of a wrong answer is a wrong
/// *readiness verdict* on a screen that reads as irreversible — a UX failure on
/// a serious screen, not a fund-loss one.
///
/// The *handle* side is not this type's problem, and it is a live hazard rather
/// than a theoretical one — for a reason that is easy to get backwards. A wallet
/// activates one persona at a time, but it **holds many**, and the exit path is
/// precisely why the non-active ones stay resident: `ARCHIVAL_BOND_CONSTRUCTION.md`
/// keeps the bonded *union* rather than a clean lookahead window because the
/// archival model rotates *while bonded*, leaving a retired persona's bonds
/// on-chain as dormant balances, and "releasing a retired persona later needs
/// that persona's `bond_spend` key" — dropping them "bricks releasing". So the
/// persona being exited is routinely **not** the active one, several are held at
/// once, and a caller really can pair one persona's record with another's
/// handle. That is the arm `AssembleRelease` refuses.
///
/// It is also why the exit must **not** resolve `active_persona()`: that would
/// brick releasing every retired-but-bonded persona. *One persona on the wire
/// at a time* is the invariant (no simultaneous wire activity — the firewall
/// permits the dormant balances); *"only the active persona can be released"*
/// is not, and the two read alike.
#[derive(Debug, Clone)]
pub struct ClaimSourceFor {
    p_id: PCanonicalId,
    vouched: VouchedClaimSource,
}

impl ClaimSourceFor {
    /// The `P` the request named.
    #[must_use]
    pub fn p_id(&self) -> PCanonicalId {
        self.p_id
    }

    /// The decoded response.
    #[must_use]
    pub fn source(&self) -> &EmissionClaimSource {
        self.vouched.source()
    }

    /// The chain view this record may be acted on against, or why it may
    /// not be.
    ///
    /// The **second** binding this type carries. Its own doc argues that
    /// `(p_id, response)` as two arguments is a label rather than a binding;
    /// exactly the same is true of `(witness, response)`, and for the same
    /// reason — a caller holding one persona's witness and another moment's
    /// record can pair them, and every downstream check then agrees with the
    /// pairing rather than with the chain. So the witness is acquired with
    /// the record, inside one constructor, and cannot be re-associated.
    pub(crate) fn actionable(&self) -> Result<AnchoredView, TimelineBreak> {
        self.vouched.actionable()
    }

    /// The bond record as read ([`VouchedClaimSource::bond_reading`]).
    pub(crate) fn bond_reading(&self) -> Option<BondReading> {
        self.vouched.bond_reading()
    }

    /// Pair a response with an id **without** having sent the request.
    ///
    /// Test-only, and deliberately not `cfg(any(test, feature = ...))`: the
    /// production path has exactly one way to obtain a pairing, and this is the
    /// escape hatch that lets a test construct the mismatched state in order to
    /// assert it is refused.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_test(p_id: PCanonicalId, source: EmissionClaimSource) -> Self {
        Self {
            p_id,
            vouched: VouchedClaimSource::for_test(source),
        }
    }

    /// The binding in an explicit vouching state — the states the exit
    /// path must refuse, constructed so that refusal can be observed.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_test_with_vouching(
        p_id: PCanonicalId,
        source: EmissionClaimSource,
        vouching: Vouching,
    ) -> Self {
        Self {
            p_id,
            vouched: VouchedClaimSource::for_test_with_vouching(source, vouching),
        }
    }
}

/// Fetch the claim source for `p_id`, keeping the two bound together.
///
/// **Not a convenience wrapper over [`fetch_emission_claim_source`] — it is the
/// binding.** The bare fetch returns facts with no record of whose they are, so
/// a consumer that needs to know (anything on the `Release` readiness/exit path)
/// would have to re-attach an id by hand, which is the mislabeling
/// [`ClaimSourceFor`] exists to make impossible. Reach for this one there, and
/// do not collapse the two: the delegation is a single line precisely so the
/// pair cannot drift, and the bare form stays for consumers (the claim
/// orchestrator, the serve-set pinner) that already carry `P` in their own
/// context and read only the record's contents.
pub async fn fetch_claim_source_for<R: Rpc>(
    rpc: &R,
    p_id: PCanonicalId,
) -> Result<ClaimSourceFor, EmissionSourceError> {
    let vouched = fetch_vouched_claim_source(rpc, p_id.as_bytes()).await?;
    Ok(ClaimSourceFor { p_id, vouched })
}

#[cfg(test)]
#[path = "emission_source_tests.rs"]
mod tests;
