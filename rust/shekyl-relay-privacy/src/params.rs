// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Dandelion++ parameters — **derived from the paper, not inherited as
//! constants**.
//!
//! This is the module PR-1 exists for. The inherited daemon hard-coded six
//! `#define`s in `src/cryptonote_config.h` and explained one of them in a
//! comment in `src/cryptonote_core/tx_pool.cpp`. That comment states the
//! derivation inputs — `k = 5`, `ep = 0.10`, `hop = 175 ms` — and then states
//! the answer: 39 seconds. **The stated inputs do not produce the stated
//! answer.** Under the Dandelion++ paper's formula they produce 16.61 s; the
//! 39 s figure is reproduced only by substituting a base-10 logarithm for the
//! natural logarithm the formula calls for.
//!
//! That is not a rounding quibble — it is a factor of 2.3 on the black-hole
//! recovery timer of the whole relay layer, carried into Shekyl unexamined
//! because it arrived as a `#define`. The counter-check is
//! [`reconciles_under_log10`]: the discrepancy is asserted here, in code, so
//! nobody has to take this doc comment's word for it.
//!
//! The fix is structural rather than a new magic number. [`DandelionParams`]
//! takes the *design inputs* (hop latency, fluff probability, target travel
//! probability) and **computes** the embargo timeout, so the parameter can no
//! longer drift from its own justification. `Cuprate`'s
//! `p2p/dandelion-tower/src/config.rs` reaches the same conclusion
//! independently and is the prior art for this shape; the derivation below is
//! written from the paper rather than adapted from that crate (see the crate
//! docs on why the crate itself is not a dependency).
//!
//! # Which direction is the inherited value wrong in
//!
//! The embargo is a liveness backstop: if a stem stalls (a black hole, or just
//! a peer that went away), the embargo fires and the node fluffs anyway. A
//! *longer* embargo raises the probability that a transaction completes its
//! full stem before any node's timer fires — better for the privacy property
//! the parameter is nominally tuned for — at the cost of a transaction sitting
//! undiffused for longer when something genuinely goes wrong. So the inherited
//! 39 s is conservative-for-privacy and worse-for-liveness. It is not a
//! vulnerability. It is an unexamined trade the design round should make
//! deliberately rather than inherit.
#![allow(clippy::cast_precision_loss)]
// ^ Small integer parameters (`k`, hop milliseconds) widen to `f64` for the
//   closed-form derivation below. Every value involved is far below 2^53.

use crate::basis::DerivationMs;

/// The inherited `hop`, 175 ms: an assumption. It is the number inside a
/// `tx_pool.cpp` comment (§21), never measured on any path.
/// [`DandelionParams::inherited`] carries it; the adopted set derives its
/// hop instead (§97).
pub const INHERITED_HOP: DerivationMs = DerivationMs::assumption(175);

/// `fluff_return_ms`, 3250 ms: a model result. F-7's transit-free p90 first
/// passage at degree 12 under `FloodReach::OutboundOnly`, provisional under
/// `DAEMON_RELAY_PRIVACY.md` §96 item 2. The C++ transports every flush
/// today; this number is the instrument's, not a reading of that transport
/// (§97).
pub const FLUFF_RETURN: DerivationMs = DerivationMs::model(3_250);

/// Probability that a stem transaction travels its full expected length before
/// *any* node on the path fires its embargo timer.
///
/// This is `1 - ep` in the Dandelion++ paper's appendix B.5 formula. The
/// inherited C++ comment names `ep = 0.10`, so `0.90` reproduces its stated
/// intent; it is a design input here rather than a buried literal precisely so
/// the design round can move it and watch the embargo follow.
pub const EMBARGO_FULL_TRAVEL_PROBABILITY: f64 = 0.90;

/// How many stem completions the network asks for before one judgment is
/// early, as `1 / one_in`, derived from [`EMBARGO_FULL_TRAVEL_PROBABILITY`].
///
/// At `alpha = 0.90`, nine stems in ten finish before any node on the path
/// fires. The residual `1 - alpha` is the rate at which calling a stem
/// complete is early, so `one_in = 1 / (1 - alpha)`. If `alpha` moves, this
/// follows (§94.8). It is not a second chosen bar.
///
/// The name is the question this rate was derived to answer: an origin's
/// re-broadcast, at that same confidence. The re-broadcast is gone (Rick,
/// 2026-11-18). Once a transaction has been sent, this node's own draws the
/// same embargo as a relayed one. Nothing arms a timer from this rate. It
/// prices two reads that know the transaction's shape but not which
/// connector carried the stem, so each reads the longest hop that shape can
/// take: the
/// age at which the daemon reports an unpublished own transaction overdue
/// (`shekyl-relay`'s `origin_publication_budget_ms`, status only), and how
/// long a test watches for an embargo fire that must not come
/// (`embargo_quiet_wait_secs`).
///
/// `MIN_RELAY_TIME` (300 s) is not this rate. It governed a pool
/// re-broadcast of an already-fluffed transaction, and it sits below the
/// median of the embargo over the longest transit.
#[must_use]
pub fn origin_retry_one_in() -> u64 {
    // Rounded. An `alpha` that is not `1 - 1/N` cannot be an integer rate,
    // and this cast is the whole expression of that rate.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let one_in = (1.0 / (1.0 - EMBARGO_FULL_TRAVEL_PROBABILITY)).round() as u64;
    one_in
}

/// R-1 mixed eligibility: the chance an *originated* transaction takes the
/// anonymity zone instead of the public one, in hundredths of a percent
/// (so `100` = 1.00 %, `5000` = 50 %). One roll, at origination (Q12-D5a).
/// Relayed traffic does not consult this; it inherits its arrival zone.
///
/// **This is an indifference point on a linear trade, not a measured
/// optimum.** Transport privacy gained and propagation latency paid are
/// both linear in `p` with no threshold on either side, so the midpoint
/// is the point of indifference. Precision is `q/(1+q)` at every value
/// (Q12-D4's cancellation, which holds under once-at-origin and only
/// there), so nothing about privacy varies with `p`.
///
/// **What would replace it:** a measured asymmetry in either term —
/// latency that is not linear in `p`, or a privacy cost that appears on
/// one side of some threshold. Until that measurement exists, do not
/// re-derive this number from prose. Four prior derivations in this arc
/// reasoned about a code path that was dormant.
///
/// **Fixed, not operator-configurable.** A per-operator `p` is weakly
/// observable to peers (the fraction of that node's originations that
/// arrive on each zone) and would partition the node population into
/// distinguishable classes. That is *privacy is never a setting* in a
/// new place.
///
/// Formerly `MIXED_ELIGIBILITY_PER_HOP_PCT_HUNDREDTHS = 200`. The name
/// described the deleted per-arrival divert; the 2 % was conservative
/// under a stem-shortening cost that no longer applies. History:
/// `DAEMON_RELAY_PRIVACY.md` §59–§64 / §89,
/// `Q12_FORWARD_DELAY_AND_ZONE_FIELD.md`.
pub const MIXED_ELIGIBILITY_PCT_HUNDREDTHS: u32 = 5000;

/// Should this *originated* transaction take the anonymity zone?
///
/// **Once-at-origin (Q12-D5a).** The origin rolls; no node re-rolls.
/// Relayed traffic inherits its arrival zone and coherence holds it.
/// Re-rolling per arrival plus coherence was the one-way absorbing
/// process that destroyed Q12-D4's cancellation.
///
/// Callers own the pre-fluff test: this answers *whether to take
/// anonymity*, not *whether the transaction is still stemming*. Once it
/// fluffs it leaves the zone, which is what keeps a transaction that
/// entered over Tor reaching the public network at all.
#[must_use]
pub fn divert_to_anonymity_zone<R: shekyl_draw_rng::RelayRng + ?Sized>(rng: &mut R) -> bool {
    // `bounded_uniform` rather than `% 10_000` for consistency with every
    // other draw in this crate, not because the bias matters here: at this
    // range it is `2^64 mod 10_000 / 2^64` ≈ 8.8e-17, which needs ~1e32
    // samples to observe. Stated rather than implied, because a comment
    // claiming a bias defence invites a test that cannot fail — one was
    // written here and deleted for exactly that reason.
    shekyl_draw_rng::bounded_uniform(rng, 9_999) < u64::from(MIXED_ELIGIBILITY_PCT_HUNDREDTHS)
}

/// Outbound connections a node opens per zone by default — the deployed
/// network's out-degree.
///
/// **This is the one owner of the value**: the transport's dial profile
/// (`shekyl-transport-layer` `profile.rs`) and the conformance instruments
/// read it. It was `#define P2P_DEFAULT_CONNECTIONS_COUNT 12` in the
/// inherited `cryptonote_config.h`, mirrored by hand into every Rust
/// instrument that simulates the deployed topology — five copies, no owner,
/// and nothing that fails when the daemon's value moves. That is F-7's failure mode one layer down: an instrument measuring
/// a degree the deployment does not run, feeding derivations that then report
/// numbers for a network that does not exist.
///
/// **Distinct from [`MIN_PROVISIONED_OUT_PEERS`], which is not an alias for
/// it.** They hold the same number today and are derived in opposite
/// directions: this one is the *configuration* the privacy quantities are
/// measured **at**, while the floor below is derived **from** a measurement
/// (`fluff_return_ms`) taken at this degree. Consuming either in place of the
/// other inverts a derivation — if a future re-measure moves the floor, this
/// default does not follow, and if the network default moves, the
/// measurements are re-run rather than the floor being edited.
///
/// It lives in this crate because this crate owns the *relationship* between
/// outbound degree and relay privacy: every consumer is an instrument here,
/// and the one C++ needs is already exported from here.
pub const P2P_DEFAULT_OUT_PEERS: u32 = 12;

/// The per-zone outbound-connection floor the F-7 embargo provisioning
/// assumes (F-8b, §45).
///
/// `fluff_return_ms = 3250` is the provisional p90 first passage at usable
/// degree **12** (§44; provisional pending §96 item 2, Rick 2026-10-08).
/// Below degree 12 the transit-free first passage *exceeds* that
/// provisional value, and the embargo is under-provisioned in the direction
/// the `fluff_return_ms` note names as a privacy loss. An operator can reach that
/// region with `--tx-proxy <zone>,<addr>,N` for `N < 12`, so the C++ argument
/// parser refuses such counts, consuming this constant through
/// `shekyl_relay_zone_min_provisioned_out_peers` — one owner, no C++ mirror.
/// If a future re-measure extends the instrument below degree 12, this floor
/// moves with `fluff_return_ms`, not independently of it — which is why it is
/// its own constant and not an alias of [`P2P_DEFAULT_OUT_PEERS`].
///
/// It is also the address-hiding outbound target (Rick, 2026-10-07). The
/// hidden outbound sessions — those whose connector declares
/// `address_hidden_from_peer`, from which the relay draws the hidden stem
/// slot (`DAEMON_RELAY_PRIVACY.md` §95.3) — are this degree. Dandelion++
/// §4.3 Algorithm 2 draws its two outbound relays from the node's P2P
/// outbound edges. "4-regular" is that graph's expected degree (two out
/// plus about two in), not the pool size. *Records-was:
/// `HOP0_OUTBOUND_TARGET` = 4.*
pub const MIN_PROVISIONED_OUT_PEERS: u32 = 12;

/// The stem-graph shape, which fixes how many outbound peers carry stem
/// traffic in an epoch — i.e. the stem graph's out-degree.
///
/// The count is a topological corner, not a tuning knob (derivation:
/// `DAEMON_RELAY_PRIVACY.md` §12.7). Privacy alone wants out-degree 1 (a pure
/// line, maximal anonymity-set per hop), but 1 makes every stem a single-node
/// black-hole point-of-failure; out-degree ≥ 3 fans the stem toward a tree and
/// leaks more to the first-spy estimator. 2 is the *minimum* out-degree at which
/// the stem graph becomes a low-degree expander (the paper's ~4-regular
/// construction: no small cuts, short paths) rather than a set of severable lines
/// — the least robustness privacy can afford. So the slot-occupancy attack
/// (W3/ProxyMark) is *not* fixed by raising the count (that is a privacy
/// regression); it is defended at the selection layer (`g_max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StemGraph {
    /// One stem peer per epoch (out-degree 1). Most private in the honest case,
    /// but a single black-holing successor severs the whole stem — the
    /// point-of-failure `QuasiFourRegular` exists to remove. Not the shipped
    /// value.
    Line,
    /// Two stem peers per epoch, each source pinned to one of them (out-degree 2).
    /// The paper's recommendation and what the inherited
    /// `CRYPTONOTE_DANDELIONPP_STEMS = 2` implements: the expander-minimum that is
    /// robust to a single dropper while staying as near a line as a robust graph
    /// can be. Do not raise to harden occupancy — see the type-level note above.
    #[default]
    QuasiFourRegular,
}

impl StemGraph {
    /// Number of outbound peers used to stem transactions in an epoch.
    #[must_use]
    pub const fn stem_count(self) -> usize {
        match self {
            Self::Line => 1,
            Self::QuasiFourRegular => 2,
        }
    }
}

/// The fewest hops a fluff takes back to the node that stemmed the
/// transaction: two.
///
/// A node that fluffs sends to every session but the one the transaction
/// came from, so the stem's last hop never sends the fluff straight back up
/// the stem. The shortest return is the fluffing node to a third node, and
/// that node to the one that stemmed. Each of the two is a flush wait
/// ([`crate::schedule::FluffScheduler::single_path_return_millis`]) and one
/// hop ([`DandelionParams::embargo_floor_hops_ms`]).
pub const SINGLE_PATH_RETURN_HOPS: u32 = 2;

/// The complete Dandelion++ parameter set, expressed as design inputs.
///
/// Every derived quantity is a method, never a stored field: a caller cannot
/// construct a parameter set whose embargo disagrees with its fluff
/// probability, which is exactly the failure the inherited `#define` layout
/// permitted.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DandelionParams {
    /// Elapsed time from a relay **receiving** a stem transaction to that
    /// relay having **forwarded** it. Better to overestimate: it scales the
    /// embargo directly.
    ///
    /// # What it includes (§71) — three terms, not one
    ///
    /// ```text
    /// hop  =  A→B transit  +  B's verification  +  B's scheduling
    /// ```
    ///
    /// **Verification is inside the critical path**, not beside it: the
    /// relay owner stems or fluffs a 2002 batch only after the pool has
    /// admitted it (`shekyl-relay`'s `owner`), and the pool's door is
    /// `shekyl_chain_rules::judge_slot_stateless` at `TxSlot::Lone`. The term
    /// is that door's sequence: one authorization check per input (CEN-I18;
    /// one hybrid Ed25519 + ML-DSA-65 verification for a single-signer input,
    /// M of them for an M-of-N multisig input, M ≤ 5), the FCMP++ membership
    /// proof (scaling with input count) with the per-output mask check, and
    /// the range proof as a batch of one (CEN-H19) (§72.2, amended
    /// 2026-11-08). It is not a rounding error, and **it moves when the proof
    /// system moves** — this is not a network constant that can be measured
    /// once, which is why an instruction-count gate on the admission path
    /// belongs beside it rather than a comment.
    ///
    /// The inherited `175` already carried a processing term: §21 records its
    /// whole justification as *"a testrun from a recent Intel laptop took
    /// ~80 ms […] At least 50 ms will be added to the latency if crossing an
    /// ocean."* The shape was right; the ~80 ms is Monero-era verification.
    ///
    /// **Measure forward-to-forward at the relay layer, never round-trip at
    /// the transport.** An RTT rig omits verification and scheduling, so it
    /// under-estimates — transactions cut short of their stem, which is the
    /// privacy-losing direction (§21's asymmetry). The definition is identical
    /// on clearnet and on the anonymity zone; only the transit term differs,
    /// which is what makes the two arms comparable.
    ///
    /// # Quantile policy (§66) — an *effective* scalar, not a per-hop quantile
    ///
    /// Set so that the hop contribution to `S(h)` — `Σ_{k=1..h} k·hop_k` under
    /// the shipped stem-length distribution — reaches its **p90**. It is the
    /// scalar that reproduces a quantile *of the sum*, **not** the p90 of the
    /// per-hop marginal.
    ///
    /// **Do not set this by parity with [`Self::fluff_return_ms`], which is a
    /// p90 of its own marginal.** The two differ in draw structure, and the
    /// difference is the whole policy: `F` is **one** realisation per
    /// transaction entering every term (the flood returns once), so its
    /// marginal quantile *is* its contribution's quantile. `hop` is **`h`
    /// independent** draws entering with weight `k`, and independent draws
    /// average — the weighted sum concentrates relative to its own marginal.
    /// Substituting a measured per-hop p90 here over-provisions by **1.35×**
    /// at clearnet-plausible dispersion and **1.97×** at SPIKE-F-16's 30×
    /// spread. Safe in direction, unbounded in cost, and §6.7 prices embargo
    /// lengthening as real.
    ///
    /// Consequence for anyone measuring this: the field work must yield a
    /// **distribution**, not a number. A point estimate cannot be converted
    /// into this scalar without the spread, and the spread is the dominant
    /// term. **`175` is not yet such a value** — it is a provenance (§21), and
    /// the clearnet measurement is owed first (§65.3).
    ///
    /// A [`DerivationMs`]: the value carries the basis it was built or
    /// derived with (§97). [`Self::inherited`] carries [`INHERITED_HOP`], an
    /// assumption; [`Self::adopted_for_transit_ms`] derives it, and the
    /// result carries the weakest basis of its inputs.
    pub time_between_hop_ms: DerivationMs,
    /// Minimum epoch duration in seconds, before jitter.
    pub min_epoch_secs: u32,
    /// Width of the uniform jitter added to each epoch, in seconds.
    pub epoch_jitter_secs: u32,
    /// `q` in the paper: probability that a node spends an epoch in the fluff
    /// state, as a percentage. The paper recommends a small value; smaller
    /// means longer stems (better anonymity) and higher broadcast latency.
    pub fluff_probability_pct: u32,
    /// Time for the fluff flood to travel *back* from the terminal stem node
    /// to an arbitrary stem node, in milliseconds.
    ///
    /// **RD-1.** A stem node's embargo is not disarmed when the terminal node
    /// emits the fluff — it is disarmed when that fluff *reaches it* and
    /// `upgrade_relay_method` transitions the transaction out of stem state
    /// (`tx_pool.cpp` `add_tx` / `set_relayed`). Every stem node's exposure
    /// window therefore carries a diffusion-return term on top of its stem
    /// slack, and the closed form has no place to put it.
    ///
    /// Measured by `conformance::simulate_fluff_return`, not assumed.
    /// Like [`Self::time_between_hop_ms`] this is a topology input with a
    /// testnet reopening trigger, and it is set from a high quantile rather
    /// than a mean because over-estimating lengthens the embargo (safe) while
    /// under-estimating shortens it (a privacy loss).
    ///
    /// A [`DerivationMs`] taken from [`FLUFF_RETURN`], a model result
    /// (§97): the instrument's number, not a reading of the C++ that
    /// transports the flush today. §96 item 2 is its operational
    /// replacement, on the Rust path after RD.
    pub fluff_return_ms: DerivationMs,
    /// Stem-graph shape.
    pub graph: StemGraph,
}

impl DandelionParams {
    /// The parameter set Shekyl inherited from the C++ relay's
    /// `CRYPTONOTE_DANDELIONPP_*` defines. Those defines are deleted; this is
    /// the only copy of the values.
    ///
    /// This constructor exists to be *measured against*, not to be shipped.
    /// It is the baseline the design round compares its own derivation to.
    /// Production constructs [`Self::adopted`], which re-anchors the `hop`
    /// input to measured provenance and inherits the rest of this set with
    /// its documented dispositions.
    #[must_use]
    pub const fn inherited() -> Self {
        Self {
            // The `hop = 175 ms` fudge factor named in the `tx_pool.cpp`
            // comment. Not a config constant in C++ — it exists only inside
            // that comment's arithmetic, which is part of the problem.
            time_between_hop_ms: INHERITED_HOP,
            // CRYPTONOTE_DANDELIONPP_MIN_EPOCH = 10 minutes.
            min_epoch_secs: 600,
            // CRYPTONOTE_DANDELIONPP_EPOCH_RANGE = 30 seconds.
            epoch_jitter_secs: 30,
            // CRYPTONOTE_DANDELIONPP_FLUFF_PROBABILITY = 20, out of 100.
            fluff_probability_pct: 20,
            // **Transit-free provisional p90 — F-7 (§26, §40, §44).**
            // *Records-was:* provisioned as the worst zone, not as one
            // measurement. Measured p90 first-passage, memoryless
            // fluff flood (`simulate_fluff_return`), by deployed fluff rule at
            // Shekyl's `P2P_DEFAULT_OUT_PEERS = 12`:
            //
            //   EveryPeer (usable degree ~24)                 ~1250 ms
            //   retired D7 OutboundOnly (degree 12 exact)     ~3250 ms
            //
            // **Provisional (Rick, 2026-10-08).** 3250 ms is the transit-free
            // reading, kept so the system can be built and tested. It is not
            // an approval that the embargo's input covers a return path with
            // real per-connector transit. The operational test that replaces
            // it is `DAEMON_RELAY_PRIVACY.md` §96 item 2. Until that test
            // moves the input, the value stays, and a composition whose
            // transit-bearing fluff return exceeds it is not approvable.
            //
            // Production fluff is EveryPeer on every connector (D7 deleted
            // 2026-10-02). 3250 ms was measured on the longer graph and has
            // not been remeasured on the production one.
            // Over-estimating F lengthens the embargo, which is the
            // privacy-safe direction. The old 2250 was an EveryPeer
            // measurement at peers = 8. The gap to 3250 is a degree effect:
            // at matched usable degree the two rules measure close together;
            // halving the usable degree is what costs (§40.1).
            //
            // One process-wide F for every zone: a fluff wave returns over
            // whatever network the *node* is on, so there is no per-zone F to
            // pick (§63.2's keeper; restated at §89.2). It was set to the
            // transit-free longer-graph p90. The provisional note above is
            // the status of that number. §44.3 prices the over-provisioned
            // zone: this constant's only
            // production consumer is the embargo derivation, so over-estimating
            // F *lengthens* the embargo — which *reduces* the §6.7 prefix-fire
            // leak and pays only in black-hole recovery latency. Privacy-safe
            // on both axes. Under the *inherited* Poisson delay the same
            // instrument gives ~13.75 s — see F-5.
            fluff_return_ms: FLUFF_RETURN,
            // CRYPTONOTE_DANDELIONPP_STEMS = 2.
            graph: StemGraph::QuasiFourRegular,
        }
    }

    /// The modal clearnet parameter set — [`Self::inherited`] with the `hop`
    /// input derived from measured provenance (§80, §72.2; the floor session
    /// of `CEN_I4_INPUT_CAP_DERIVATION.md` `ICD-R5`): [`Self::for_shape`] at
    /// 1 input, the genesis tree, [`crate::verify_cost::ADOPTED_TRANSIT`]
    /// and no carrier. The relay prices each stem by its own shape through
    /// [`Self::for_shape`]; this is the reference cell.
    ///
    /// # What moved, and what deliberately did not
    ///
    /// **`time_between_hop_ms` is derived through
    /// [`crate::verify_cost::adopted_hop_ms_for`]** — the spec machine's
    /// modal verification cell (the pool door's sequence at 1 input, genesis
    /// tree: 141.00 ms on the Pi 4), its node crypto (0.96 ms), the pool
    /// owner's lane wait (10 ms) and the labelled 50 ms transit assumption:
    /// 202 ms, where the inherited set restates `175`. The inherited number
    /// was never pure transit (§71.3 — a ~80 ms Monero-era verification
    /// figure plus one ocean crossing); our verification is larger, so the
    /// clearnet embargo draw's mean is 195 s against the inherited set's
    /// 190 s.
    ///
    /// Every other field carries its own already-recorded disposition:
    /// `fluff_return_ms` is F-7's transit-free p90 at degree 12, provisional
    /// pending the operational test in `DAEMON_RELAY_PRIVACY.md` §96 item 2,
    /// `fluff_probability_pct` is D-6's retained `q = 20 %`, the epoch pair
    /// and graph are the inherited values with their §21 ledger entries.
    ///
    /// # What this does NOT close (§65.3, §66.3)
    ///
    /// The hop value here is the **measured floor** of §66.3's effective
    /// scalar, not that scalar: verification is inside every hop's critical
    /// path, so no field measurement can come back below it — but the
    /// clearnet forward-to-forward *distribution* is still owed, and only it
    /// can produce the p90-of-the-sum value the policy defines. When that
    /// measurement lands it replaces this floor; until then the floor with
    /// stated provenance supersedes a comment about a 2019 laptop.
    ///
    /// # Panics
    ///
    /// Panics if the table refuses the modal genesis shape — a build-breaking
    /// contradiction, since [`crate::verify_cost::SPEC_VERIFY_COST`] prices
    /// every legal shape and the test suite asserts it.
    #[must_use]
    pub fn adopted() -> Self {
        Self::adopted_for_transit_ms(crate::verify_cost::ADOPTED_TRANSIT)
    }

    /// The modal parameter set for one transit term, no carrier:
    /// [`Self::for_shape`] at 1 input and the genesis tree. The instruments
    /// and the reference figures read it; the relay prices each stem by its
    /// own shape.
    ///
    /// # Panics
    ///
    /// Panics if the table refuses the modal genesis shape, as
    /// [`Self::adopted`] does.
    #[must_use]
    pub fn adopted_for_transit_ms(transit: crate::basis::DerivationMs) -> Self {
        Self::for_shape(
            1,
            crate::verify_cost::GENESIS_TREE_DEPTH,
            transit,
            crate::verify_cost::HopCarrier::Off,
        )
        .expect("the modal genesis cell is a floor measurement")
    }

    /// The adopted parameter set for one stem: its transaction's shape
    /// (`n_in` inputs, a proof over `depth` layers), the successor's
    /// declared transit, and whether the carrier takes the hop. Only
    /// `time_between_hop_ms` changes, and it is one value: the draw's mean,
    /// the floor and the overdue budget are all read from it (Rick,
    /// 2027-01-01).
    ///
    /// # Errors
    ///
    /// The table's refusal, for a shape it does not price (§83.3). The
    /// caller decides what an unpriced shape gets; this never clamps.
    pub fn for_shape(
        n_in: usize,
        depth: u32,
        transit: crate::basis::DerivationMs,
        carrier: crate::verify_cost::HopCarrier,
    ) -> Result<Self, crate::verify_cost::VerifyCostRefusal> {
        let hop = crate::verify_cost::adopted_hop_ms_for(n_in, depth, transit, carrier)?;
        Ok(Self {
            time_between_hop_ms: hop,
            ..Self::inherited()
        })
    }

    /// The embargo timeout the inherited daemon actually uses:
    /// `CRYPTONOTE_DANDELIONPP_EMBARGO_AVERAGE` = 39 seconds.
    ///
    /// Deliberately *not* a field of [`DandelionParams`] — it is not an input,
    /// it is an output that the inherited code froze by hand. Compare it with
    /// [`Self::closed_form_embargo_secs`] (diagnosis) and
    /// [`crate::schedule::EmbargoTimer::adopted`] (the production path).
    pub const INHERITED_EMBARGO_SECS: u32 = 39;

    /// Expected stem length `k`, the reciprocal of the fluff probability.
    ///
    /// # Panics
    ///
    /// Panics if the fluff probability is zero: a node that never fluffs gives
    /// an infinite expected stem, and the embargo derivation below has no
    /// finite answer.
    #[must_use]
    pub fn expected_stem_length(&self) -> f64 {
        assert!(
            self.fluff_probability_pct > 0,
            "fluff probability must be non-zero — k = 1/q is otherwise unbounded"
        );
        100.0 / f64::from(self.fluff_probability_pct)
    }

    /// The stem length the network's own confidence covers: the smallest
    /// `h` that a stem exceeds no more often than one time in
    /// [`origin_retry_one_in`], the integer form of
    /// [`EMBARGO_FULL_TRAVEL_PROBABILITY`].
    ///
    /// Stem length is geometric on `{1, 2, …}` (the origin always stems its
    /// own transaction, RD-4), so `P(stem > h) = (1 - q)^h`, and this is the
    /// smallest `h` with `(1 - q)^h <= 1 / one_in`. At the shipped `q = 20 %`
    /// and one in ten it is 11 hops. Computed in integers, with no `ln` and
    /// no `pow`, like the derivation it sits beside ([`crate::derive`]).
    ///
    /// It is not a second bar. Both inputs are the ones the embargo mean is
    /// solved from, so it moves when either of them moves.
    ///
    /// # Panics
    ///
    /// Panics if the fluff probability is zero (no stem ever ends) or above
    /// 100 %.
    #[must_use]
    pub fn full_travel_stem_hops(&self) -> u32 {
        /// A percentage's whole.
        const PCT: u128 = 100;
        /// One, in the fixed point the tail `(1 - q)^h` is carried at.
        const ONE: u128 = 1 << 64;
        assert!(
            self.fluff_probability_pct > 0,
            "fluff probability must be non-zero — no stem length covers a stem that never ends"
        );
        let stay = PCT
            .checked_sub(u128::from(self.fluff_probability_pct))
            .expect("a fluff probability is at most 100 %");
        let one_in = u128::from(origin_retry_one_in());
        // The tail is rounded up at every step, so it is never read as
        // shorter than it is and the count never comes out a hop short.
        let shorten = |tail: u128| (tail * stay).div_ceil(PCT);
        let mut tail = shorten(ONE);
        let mut hops = 1_u32;
        while tail.checked_mul(one_in).expect("stem tail fits u128") > ONE {
            tail = shorten(tail);
            hops += 1;
        }
        hops
    }

    /// The hop part of the embargo floor, in milliseconds: every hop a
    /// stemmed transaction and its returning fluff cross before the node
    /// that stemmed it can hear it again (Rick, 2026-11-22).
    ///
    /// ```text
    /// (full_travel_stem_hops + SINGLE_PATH_RETURN_HOPS) · hop
    /// ```
    ///
    /// The stem's hops out, on a stem of the length the network's confidence
    /// covers ([`Self::full_travel_stem_hops`]), and the hops of the shortest
    /// way a fluff can come back ([`SINGLE_PATH_RETURN_HOPS`]). The origin
    /// has the longest slack on any stem ([`crate::derive`]: node `i` of a
    /// stem of length `h` waits `(h - i)·hop` plus the return), and every
    /// node takes this one figure. A node does not know its place on a stem,
    /// and a floor that read whether a transaction is the node's own would be
    /// the own/relayed difference `shekyl-relay`'s embargo removed.
    ///
    /// The floor's other part is the wait at each returning hop, which is the
    /// flush scheduler's and lives beside it:
    /// [`crate::schedule::FluffScheduler::single_path_return_millis`]. The
    /// sum is [`crate::schedule::EmbargoTimer::adopted_floor_millis`], which
    /// states why there is a floor at all.
    #[must_use]
    pub fn embargo_floor_hops_ms(&self) -> u64 {
        u64::from(self.full_travel_stem_hops())
            .checked_add(u64::from(SINGLE_PATH_RETURN_HOPS))
            .and_then(|hops| hops.checked_mul(u64::from(self.time_between_hop_ms.ms())))
            .expect("embargo floor fits u64")
    }

    /// Paper appendix B.5 closed-form `Tbase` — **diagnosis only**.
    ///
    /// ```text
    /// Tbase = (-k * (k - 1) * hop) / (2 * ln(1 - ep))
    /// ```
    ///
    /// with `k` the expected stem length, `hop` the per-node traversal time,
    /// and `1 - ep` = [`EMBARGO_FULL_TRAVEL_PROBABILITY`]. Rounded up to whole
    /// seconds.
    ///
    /// This is **not** the embargo this crate recommends shipping. The closed
    /// form under-provisions (Finding 3): it substitutes `E[K]` into an
    /// expression in `K(K-1)`, omits the fluff-return term (RD-1), and lets the
    /// origin fluff (pre-RD-4). The production path is
    /// [`crate::schedule::EmbargoTimer::adopted`] /
    /// [`crate::derive::derive_embargo`].
    ///
    /// Kept so the F-1 log-base defect and the F-3 under-provisioning finding
    /// stay executable. Note the logarithm is **natural**. Substituting
    /// `log10` is what reproduces the inherited 39 s — see
    /// [`reconciles_under_log10`].
    #[must_use]
    pub fn closed_form_embargo_secs(&self) -> u32 {
        let k = self.expected_stem_length();
        let hop = f64::from(self.time_between_hop_ms.ms()) / 1000.0;
        let secs = (-k * (k - 1.0) * hop) / (2.0 * EMBARGO_FULL_TRAVEL_PROBABILITY.ln());
        // `ceil` before narrowing; the value is a few tens of seconds for any
        // sane input, so the cast cannot truncate meaningfully. Clamp anyway
        // rather than let a pathological input wrap.
        let ceiled = secs.ceil();
        if ceiled.is_finite() && ceiled > 0.0 && ceiled < f64::from(u32::MAX) {
            // Exact: `ceiled` is integral and within u32.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                ceiled as u32
            }
        } else {
            0
        }
    }

    /// Historical name for [`Self::closed_form_embargo_secs`].
    #[deprecated(note = "closed form is diagnosis-only; use EmbargoTimer::adopted for production")]
    #[must_use]
    pub fn average_embargo_secs(&self) -> u32 {
        self.closed_form_embargo_secs()
    }

    /// Number of outbound peers carrying stem traffic this epoch.
    #[must_use]
    pub const fn stem_count(&self) -> usize {
        self.graph.stem_count()
    }

    /// How far the inherited hard-coded embargo departs from the paper closed
    /// form, as a ratio. `1.0` means they agree. Diagnosis only — see
    /// [`Self::closed_form_embargo_secs`].
    #[must_use]
    pub fn inherited_embargo_ratio(&self) -> f64 {
        let closed = self.closed_form_embargo_secs();
        if closed == 0 {
            return f64::INFINITY;
        }
        f64::from(Self::INHERITED_EMBARGO_SECS) / f64::from(closed)
    }
}

/// Reproduce the inherited 39 s constant by substituting a base-10 logarithm
/// for the natural logarithm the Dandelion++ formula specifies.
///
/// This exists as a *diagnosis*, not as an API anyone should call in anger. It
/// is the evidence for the claim in the module docs: the inherited constant is
/// not an independent design choice that happens to differ from the formula,
/// it is the formula evaluated with the wrong logarithm base. Under `log10`
/// the same stated inputs (`k = 5`, `ep = 0.10`, `hop = 175 ms`) give 38.2 s,
/// which rounds to the shipped 39 at `hop = 178 ms`.
#[must_use]
pub fn reconciles_under_log10(params: &DandelionParams) -> f64 {
    let k = params.expected_stem_length();
    let hop = f64::from(params.time_between_hop_ms.ms()) / 1000.0;
    (-k * (k - 1.0) * hop) / (2.0 * EMBARGO_FULL_TRAVEL_PROBABILITY.log10())
}

/// The values the inherited C++ relay block carried, kept as the only copy:
/// the `#define`s they came from are deleted and no C++ reads any of them.
///
/// These are *not* re-derived — they are the current values, present so a
/// measurement run and a design round can reference them.
pub mod inherited {
    /// `CRYPTONOTE_DANDELIONPP_FLUSH_AVERAGE` — mean fluff-flush delay for
    /// *inbound* peers, in seconds. Drawn as a Poisson over quarter-seconds
    /// (λ = 20) so the variance is usable; see `levin_notify.cpp:75-90`.
    pub const FLUFF_AVERAGE_IN_SECS: u32 = 5;
    /// Mean fluff-flush delay for *outbound* peers. Half the inbound average,
    /// on the reasoning that the node controls its own outbound connections.
    /// λ = 10 quarter-seconds.
    pub const FLUFF_AVERAGE_OUT_QUARTER_SECS: u32 = 10;
    /// λ for the inbound fluff draw, in quarter-seconds.
    pub const FLUFF_AVERAGE_IN_QUARTER_SECS: u32 = 20;

    // The covert cadence and its epoch-window budget MOVED to `super::carrier`
    // on 2026-08-28, with `_SECS` becoming `_MS`.
    //
    // They were mirrors of `CRYPTONOTE_NOISE_MIN_DELAY` and
    // `CRYPTONOTE_NOISE_DELAY_RANGE`; both `#define`s had zero readers and are
    // deleted by the same change. This module holds the inherited relay
    // values, so a value that is derived rather than inherited does not
    // belong here — and the carrier module is where the ceiling those
    // numbers now have to satisfy can be asserted against `WINDOW_BYTES`.

    /// Max outbound connections per zone used for covert sending (the
    /// inherited `CRYPTONOTE_NOISE_CHANNELS`).
    pub const NOISE_CHANNELS: usize = 2;
}

/// The longest an embargo's mean may be, floor included: 30 minutes
/// (`COVER_TRAFFIC_RESTORATION.md` §1.7, axis 1). It binds the timer's
/// mean, the draw and the floor together, on every zone and every shape,
/// carrier included (Rick, 2027-01-01). The relay asserts every priced
/// stem's timer against it.
pub const EMBARGO_MEAN_LIMIT_SECS: u32 = 1_800;

pub mod carrier;

#[cfg(test)]
mod r1_tests {
    use super::*;
    use shekyl_draw_rng::SplitMix64;

    /// Pins the indifference point and that production's sampler uses it.
    ///
    /// What edit reds the value: change `MIXED_ELIGIBILITY_PCT_HUNDREDTHS`.
    /// What edit reds the sampler: make `divert_to_anonymity_zone` ignore
    /// the constant (hardcode a different threshold). Deleting this test
    /// is not the edit that reds either.
    #[test]
    fn the_roll_matches_the_indifference_point() {
        assert_eq!(
            MIXED_ELIGIBILITY_PCT_HUNDREDTHS, 5000,
            "p = 0.5 is the indifference point; do not re-derive from prose"
        );

        const N: u32 = 200_000;
        let mut rng = SplitMix64::new(0x5211);
        let mut hits = 0_u32;
        for _ in 0..N {
            if divert_to_anonymity_zone(&mut rng) {
                hits += 1;
            }
        }
        let observed = f64::from(hits) / f64::from(N);
        let target = f64::from(MIXED_ELIGIBILITY_PCT_HUNDREDTHS) / 10_000.0;
        assert!(
            (observed - target).abs() < 0.01,
            "sampler rate {observed:.4} should be {target:.4}"
        );
    }

    /// A stem arriving at a random moment waits the residual of the gap
    /// between windows, 2,593 ms at today's cadence (Rick, 2027-01-02): more
    /// than half the mean gap, because a stem lands in a long gap more often
    /// than a short one, and less than the whole of it. Red edit:
    /// `MEAN_STEM_WINDOW_WAIT_MS` as half the mean gap, 2,500 ms.
    #[test]
    fn a_stem_waits_the_residual_of_the_carrier_gap() {
        assert_eq!(carrier::MEAN_STEM_WINDOW_WAIT_MS, 2_593);
        const { assert!(carrier::MEAN_STEM_WINDOW_WAIT_MS > carrier::MEAN_CADENCE_MS / 2) };
        const { assert!(carrier::MEAN_STEM_WINDOW_WAIT_MS < carrier::MEAN_CADENCE_MS) };
    }

    /// The shipped epoch still carries a full-size message, with named slack
    /// rather than a tautology on integer division.
    ///
    /// The historical 300 s / 20-window coincidence (`MAX_FRAGMENTS` was set
    /// equal to `noise_windows_in_epoch(300)`) is not the derivation. What
    /// this pins is the live relationship: the inherited epoch is 600 s and
    /// the derived cap of 5 sits well under what it affords.
    ///
    /// # The 300 s tripwire fired, on purpose, and is retired here
    ///
    /// The final assertion used to read `noise_windows_in_epoch(300) == 20`,
    /// kept — in its own words — *"so a cadence change that would have moved
    /// that coincidence reds here"*. The 2026-08-28 cadence change is that
    /// change, and it did red here. The coincidence it was watching is now
    /// **gone rather than moved**: 300 s affords 44 windows against a cap of
    /// 5, so there is no longer a number for `MAX_FRAGMENTS` to be silently
    /// equal to. Re-pinning it at 44 would keep a tripwire whose subject has
    /// been dismantled, so what is asserted instead is the property that
    /// actually matters — the epoch affords the cap with room, and the cap is
    /// not the ceiling.
    #[test]
    fn the_shipped_epoch_carries_a_full_noise_message_with_named_slack() {
        let per_send_ms = carrier::NOISE_MIN_DELAY_MS + carrier::NOISE_DELAY_JITTER_MS;
        let shipped = DandelionParams::inherited().min_epoch_secs;
        assert_eq!(shipped, 600, "CRYPTONOTE_DANDELIONPP_MIN_EPOCH");
        assert_eq!(
            carrier::noise_windows_in_epoch(shipped),
            (shipped * 1_000) / per_send_ms,
            "the epoch-window budget is integer division of the shipped epoch"
        );
        let affords = carrier::noise_windows_in_epoch(shipped);
        assert!(
            affords >= carrier::MAX_FRAGMENTS,
            "a {shipped} s epoch affords {affords} windows; the cap is {} — \
             slack is {affords} − {}, not a coincidence with the cap",
            carrier::MAX_FRAGMENTS,
            carrier::MAX_FRAGMENTS,
        );
        assert!(
            affords > carrier::MAX_FRAGMENTS,
            "the cap must sit STRICTLY under the epoch ceiling: at equality \
             the cap would again be a restatement of the epoch rather than a \
             bound derived from the transactions it carries"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The finding, as an executable assertion.
    ///
    /// If someone later "fixes" the inherited constant or the derivation, this
    /// test tells them which of the two moved.
    #[test]
    fn inherited_embargo_disagrees_with_its_own_stated_derivation() {
        let p = DandelionParams::inherited();

        // The stated inputs: k = 1/0.20 = 5, hop = 175 ms, ep = 0.10.
        assert!((p.expected_stem_length() - 5.0).abs() < 1e-12);

        // What the paper's formula actually yields (diagnosis, not production).
        let closed = p.closed_form_embargo_secs();
        assert_eq!(
            closed, 17,
            "paper formula (natural log) over the inherited inputs"
        );

        // What the daemon ships.
        assert_eq!(DandelionParams::INHERITED_EMBARGO_SECS, 39);

        // The gap, stated as a ratio so a reader sees the magnitude.
        let ratio = p.inherited_embargo_ratio();
        assert!(
            (2.2..2.4).contains(&ratio),
            "inherited/closed-form embargo ratio = {ratio}"
        );
    }

    #[test]
    fn log10_substitution_reproduces_the_inherited_constant() {
        let p = DandelionParams::inherited();
        let under_log10 = reconciles_under_log10(&p);
        // 38.245 s — the shipped 39 with the comment's own rounding slack
        // (39 exactly at hop = 178 ms).
        assert!(
            (38.0..38.5).contains(&under_log10),
            "log10 substitution gives {under_log10}"
        );
    }

    /// The floor's stem length is the one the full-travel confidence covers:
    /// at most one stem in `origin_retry_one_in` is longer, and one hop
    /// fewer does not meet that.
    /// Red edit: a literal hop count in `full_travel_stem_hops`.
    #[test]
    fn the_floor_stem_length_follows_the_fluff_probability() {
        let one_in = f64::from(u32::try_from(origin_retry_one_in()).expect("small"));
        for q in [1_u32, 5, 10, 20, 25, 50, 90, 99] {
            let p = DandelionParams {
                fluff_probability_pct: q,
                ..DandelionParams::adopted()
            };
            let hops = p.full_travel_stem_hops();
            let stay = 1.0 - f64::from(q) / 100.0;
            let exceeds = |h: u32| stay.powi(i32::try_from(h).expect("small"));
            assert!(exceeds(hops) <= 1.0 / one_in + 1e-12, "q {q}: {hops} hops");
            assert!(
                hops == 1 || exceeds(hops - 1) > 1.0 / one_in - 1e-12,
                "q {q}: {hops} hops is one more than needed"
            );
        }
        let certain = DandelionParams {
            fluff_probability_pct: 100,
            ..DandelionParams::adopted()
        };
        assert_eq!(certain.full_travel_stem_hops(), 1);
        assert_eq!(DandelionParams::adopted().full_travel_stem_hops(), 11);
    }

    /// The floor's hop part is the covered stem out and the two hops of the
    /// shortest return, per transit: 13 modal hops of 202 ms on clearnet and
    /// 1777 ms on Tor, each with the lane wait (`DAEMON_RELAY_PRIVACY.md`
    /// §100 states the terms).
    /// Red edit: either term dropped from `embargo_floor_hops_ms`.
    #[test]
    fn the_embargo_floor_counts_the_covered_stem_and_the_return_hops() {
        for (transit, hops_ms) in [
            (crate::verify_cost::ADOPTED_TRANSIT, 2_626_u64),
            (crate::verify_cost::ANON_ZONE_TRANSIT, 23_101),
        ] {
            let p = DandelionParams::adopted_for_transit_ms(transit);
            assert_eq!(
                p.embargo_floor_hops_ms(),
                (u64::from(p.full_travel_stem_hops()) + u64::from(SINGLE_PATH_RETURN_HOPS))
                    * u64::from(p.time_between_hop_ms.ms())
            );
            assert_eq!(
                p.embargo_floor_hops_ms(),
                hops_ms,
                "transit {} ms",
                transit.ms()
            );
        }
    }

    #[test]
    fn embargo_scales_with_stem_length() {
        // Halving the fluff probability doubles k, which more than triples the
        // embargo (the k(k-1) term). This is the coupling the inherited
        // `#define` layout hid: the two constants cannot be tuned separately.
        let mut p = DandelionParams::inherited();
        let base = p.closed_form_embargo_secs();
        p.fluff_probability_pct = 10;
        let doubled_k = p.closed_form_embargo_secs();
        assert!(
            doubled_k > base * 3,
            "k doubled: embargo went {base} -> {doubled_k}, expected >3x"
        );
    }

    #[test]
    fn full_travel_probability_property_holds() {
        // The derived timeout must be long enough that the probability of a
        // transaction travelling its full expected stem is at least the target
        // — the appendix B.5 property the formula is solving for. Swept across
        // the parameter space rather than checked at one point.
        for pct in 1..=100_u32 {
            for hop_ms in [1_u32, 25, 175, 1_000, 10_000] {
                let p = DandelionParams {
                    time_between_hop_ms: DandelionParams::inherited()
                        .time_between_hop_ms
                        .derived(hop_ms),
                    fluff_probability_pct: pct,
                    ..DandelionParams::inherited()
                };
                let k = p.expected_stem_length();
                if k <= 1.0 {
                    // q = 100%: the node always fluffs, there is no stem to
                    // protect and the formula degenerates to zero.
                    continue;
                }
                let hop = f64::from(hop_ms) / 1000.0;
                let t = f64::from(p.closed_form_embargo_secs());
                let probability = ((-k * (k - 1.0) * hop) / (2.0 * t)).exp();
                assert!(
                    probability >= EMBARGO_FULL_TRAVEL_PROBABILITY,
                    "q={pct}% hop={hop_ms}ms: travel probability {probability} < target"
                );
            }
        }
    }

    /// The adopted set differs from the inherited one in the `hop` input
    /// alone: the Pi modal cell's door sequence plus the lane wait and the
    /// stated transit assumption is 202 ms against the inherited 175 (§72.2).
    /// Every other field is the inherited value. If the hop assertion fails, a
    /// table cell, the lane wait or the transit assumption moved — a legitimate act, but one that
    /// re-derives the embargo (the §80.2 price list moves with it) and owes a
    /// CHANGELOG entry saying so.
    #[test]
    fn adopted_params_differ_from_inherited_only_in_the_hop() {
        let adopted = DandelionParams::adopted();
        assert_eq!(adopted.time_between_hop_ms.ms(), 202);
        assert_eq!(DandelionParams::inherited().time_between_hop_ms.ms(), 175);
        assert_eq!(
            DandelionParams {
                time_between_hop_ms: INHERITED_HOP,
                ..adopted
            },
            DandelionParams::inherited()
        );
    }

    #[test]
    fn the_clearnet_transit_is_the_adopted_set() {
        assert_eq!(
            DandelionParams::adopted(),
            DandelionParams::adopted_for_transit_ms(crate::verify_cost::ADOPTED_TRANSIT),
            "adopted() is the clearnet transit assumption"
        );
        assert_eq!(
            DandelionParams::adopted().time_between_hop_ms.ms(),
            202,
            "the clearnet hop moved off its derived value (§88, §72.2)"
        );
        // The adopted hop carries the clearnet transit's basis: an assumption.
        assert_eq!(
            DandelionParams::adopted().time_between_hop_ms.basis(),
            crate::basis::AdmissibleBasis::Assumption
        );
        assert_eq!(
            DandelionParams::adopted().fluff_return_ms.basis(),
            crate::basis::AdmissibleBasis::Model
        );
    }

    #[test]
    fn the_longer_transit_takes_the_longer_hop() {
        let anon = DandelionParams::adopted_for_transit_ms(crate::verify_cost::ANON_ZONE_TRANSIT);
        // *Records-was:* §89.2 keyed this hop on `RelayZone::Tor`. The live
        // input is that connector's measured transit.
        assert_eq!(anon.time_between_hop_ms.ms(), 1_777);
        assert!(
            anon.time_between_hop_ms.ms() > DandelionParams::adopted().time_between_hop_ms.ms(),
            "the anonymity hop must exceed clearnet's: a rendezvous path is six \
             relays where clearnet is one direct connection. If this ever \
             inverts, the interim has been edited to the privacy-losing side"
        );
    }

    #[test]
    fn stem_counts_match_the_graph() {
        assert_eq!(StemGraph::Line.stem_count(), 1);
        assert_eq!(StemGraph::QuasiFourRegular.stem_count(), 2);
        // The inherited CRYPTONOTE_DANDELIONPP_STEMS = 2.
        assert_eq!(DandelionParams::inherited().stem_count(), 2);
    }

    #[test]
    #[should_panic(expected = "non-zero")]
    fn zero_fluff_probability_is_rejected() {
        let p = DandelionParams {
            fluff_probability_pct: 0,
            ..DandelionParams::inherited()
        };
        let k = p.expected_stem_length();
        assert!(k.is_finite(), "unreachable: the call panics above");
    }
}
