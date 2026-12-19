//! Core model types for the staker-archival coverage simulation.
//!
//! Canonical model: `docs/design/STAKER_ARCHIVAL_SIM.md` §*Iteration 1 — coverage
//! dynamics*. The reward under test is age-weighted scarcity
//! `scarcity(shard) ∝ (1/R) · g(age)` + a per-pseudonym banded plateau-cap + the
//! competitive-share `Σwork` servo, with per-shard retention bonds on deep
//! history. This module defines the world (shards, actors, holdings) and the
//! age-dependent functions; reward computation lives in `reward.rs`, agent
//! best-response in `agent.rs`, metrics in `metrics.rs`.
//!
//! **Actor vs. pseudonym.** The firewall makes pseudonyms unlinkable, so coverage
//! and spread must be measured at the *actor* level (ground truth the live chain
//! cannot see). Holdings are tracked per actor; the reward/`R` economics are what
//! the protocol sees per pseudonym. Under rational play no actor self-replicates a
//! shard (it doubles storage cost and lowers its own `1/R` reward — self-defeating),
//! so per-shard distinct-pseudonym count equals distinct-actor count, and `R` here
//! is the actor-distinct count. The actor/pseudonym divergence that *does* matter is
//! the spread of shards-held: an actor spreading holdings over many pseudonyms to
//! evade the per-pseudonym cap looks egalitarian under a pseudonym-level Gini and
//! concentrated under the actor-level one (see `metrics.rs`).

/// A shard of historical curve-tree state. `age ∈ [0, 1]`: 0 = hot/recent
/// (widely held anyway), 1 = deepest history (irreplaceable). `query_rate` decays
/// with age but is *not* a reward input (reward is retention-based, not
/// retrieval-based — the load-bearing reason iteration 1 can be single-region; see
/// the spec's resolved open-question 4). It is reported only as context.
#[derive(Debug, Clone)]
pub struct Shard {
    /// Relative position in the sampled archive, used for coverage and turnover.
    pub age: f64,
    /// Coupled snapshots supply consensus reward age in integer milli.
    /// Abstract scenarios derive their reward age from the simulated depth.
    pub consensus_age_milli: Option<u64>,
}

impl Shard {
    pub fn new(age: f64) -> Self {
        Self {
            age,
            consensus_age_milli: None,
        }
    }
    pub fn reward_age_milli(&self) -> u64 {
        self.consensus_age_milli
            .unwrap_or_else(|| crate::reward::age_milli(self.age))
    }

    /// The proposed term freezes the same age used for work at acquisition.
    /// Preserve the unquantized float age of the historical abstract scenarios.
    pub fn holding_term(&self, base: f64, scale: f64) -> u32 {
        let age = self.consensus_age_milli.map_or(self.age, |milli| {
            milli as f64 / shekyl_archival_retention::WORK_MILLI_SCALE as f64
        });
        bond_duration(age, base, scale)
    }

    /// Deep-history shards require a per-shard retention bond. Hot shards do not.
    pub fn is_deep(&self, deep_threshold: f64) -> bool {
        self.age >= deep_threshold
    }
}

/// An actor: one real entity, possibly running many pseudonyms. `storage_capacity`
/// bounds total shards held; `capital` bounds total deep-shard bonds posted
/// (`deep_held · bond_rate ≤ capital`). The keystone: total bond scales with
/// shards-held × rate, *independent of pseudonym count*, so a Sybil whale gains
/// nothing from splitting — its only lever is more capital. The whale is modeled as
/// one actor with a large endowment, and the actor-level spread metric is what
/// catches it.
#[derive(Debug, Clone)]
pub struct Actor {
    pub storage_capacity: usize,
    pub capital: f64,
    pub is_whale: bool,
    /// **Reservation yield** (L11): the per-epoch risk-adjusted return this actor's
    /// staking capital could earn elsewhere (its opportunity cost). The actor
    /// participates as a bonded archiver only while its realized archival yield
    /// (`net token reward ÷ committed bond capital`) clears this. Heterogeneous across
    /// actors (different capital has different alternatives). Ignored when the scenario
    /// is not `endogenous` (fixed population — every prior iteration), so legacy
    /// behavior is unchanged.
    pub reservation: f64,
}

/// The simulated world: shards, actors, and per-actor holdings (sets of shard ids).
#[derive(Clone)]
pub struct World {
    pub(crate) wallet: Option<crate::market_entry::Wallet>,
    pub(crate) indexed_bonds: Option<crate::market_bond::IndexedBonds>,
    pub shards: Vec<Shard>,
    pub actors: Vec<Actor>,
    /// `holdings[a]` = set of shard ids actor `a` currently retains.
    pub holdings: Vec<Vec<bool>>,
    /// `locks[a][s]` = epochs remaining on actor `a`'s retention commitment to deep
    /// shard `s` (0 = unlocked/free to drop). A locked holding cannot be dropped
    /// without slashing the bond, so a rational actor retains it — this is how the
    /// age-scaled **duration** (L9) damps churn. Always 0 in the static iteration-1
    /// model (no `dynamic`/duration), so iteration-1 behavior is unchanged.
    pub locks: Vec<Vec<u32>>,
    /// `inflight[a][s]` = epochs remaining until actor `a`'s *fetch* of shard `s`
    /// completes (0 = seated/serving, or not held). The L10 **backfill-lag** state:
    /// a freshly-acquired deep shard is *committed* (consumes storage + posts the
    /// bond) but is **not yet serving** — it does not count toward replication or
    /// reward until the fetch finishes (`shard size ÷ anonymizing-transport
    /// throughput`, the post-testnet measurement). Drops are instant; backfill is
    /// lagged. This is what makes coverage **timing-bound**, not merely
    /// capacity-bound, so the model can finally exhibit (or fail to exhibit) the
    /// drop-without-standing-replacement oscillation age-scaled duration would damp.
    /// Always 0 when `fetch_latency == 0` (every prior scenario), so iteration-1/2
    /// behavior is byte-identical.
    pub inflight: Vec<Vec<u32>>,
    /// `active[a]` = whether actor `a` is currently participating (L11 endogenous
    /// participation). An inactive actor holds nothing and earns nothing; it is a
    /// *potential* entrant the free-entry dynamics may admit. Initialized all-`true`
    /// (the fixed-population model of every prior iteration); `run_sim` overrides it
    /// only when the scenario is `endogenous`, so legacy behavior is byte-identical.
    pub active: Vec<bool>,
    /// `below_streak[a]` = consecutive epochs actor `a`'s realized yield has failed its
    /// reservation (or it has deployed zero bond capital). Exit fires after the
    /// scenario's patience window — hysteresis that damps entry/exit thrashing, the
    /// same async-update discipline the shard game uses. Inert unless `endogenous`.
    pub below_streak: Vec<u32>,
    /// `cooling[a]` = per-actor list of `(frozen_amount, epochs_remaining)` release-
    /// cooldown escrow entries (L18 — `HoldingsUpdate` mobility friction). When actor
    /// `a` **voluntarily** drops a deep shard, the released bond collateral does not
    /// return to its spendable `capital` at once: it is frozen for
    /// `RELEASE_COOLDOWN_EPOCHS` (gate-4 §4.4 per-shard release cooldown) before it can
    /// fund a new bond. `frozen_capital(a)` (the sum of live entries) is subtracted from
    /// the agent's capital budget each epoch, so in the capital-poor deep tail a dropped
    /// shard's collateral cannot instantly recycle into a replacement — the optimism the
    /// pre-L18 model carried (instant redeploy). **Flat amount:** each entry is the flat
    /// `ARCHIVAL_BOND_FLOOR` (modeled as `bond_rate`), per gate-4 §8.1
    /// (`bond_floor = ARCHIVAL_BOND_FLOOR × |set|` — per-shard capital is depth-flat); the
    /// freeze's *coverage incidence* is age-stratified (deep capital is least mobile via
    /// the L9 lock, and the deep tail is thinnest), not its *amount*. Always empty when
    /// `release_cooldown_epochs == 0` (every pre-L18 scenario), so legacy behavior is
    /// byte-identical. Exits never escrow here: a voluntary L11 exit is a `Release`
    /// and escrows its whole bond in `releasing`, an L17 shock exit is a slash that
    /// burns (`participation::slash_exit`), and the age-1 recycle is a window
    /// boundary with no production event. Only voluntary drops cool. This per-shard
    /// escrow models the rejected `HoldingsUpdate` and goes with D2.
    pub cooling: Vec<Vec<(f64, u32)>>,
    /// Per actor, the release escrow: `(bond, epochs_remaining)` for each
    /// voluntary exit still in its cooldown (R10, ruled 2026-11-08). A voluntary
    /// exit is a production `Release`, which returns the whole record's bond
    /// `RELEASE_COOLDOWN_EPOCHS` after the last served epoch, and a slash before
    /// then burns it. The escrowed capital cannot fund a bond if the actor
    /// re-enters, and `participation::slash_exit` burns it. Ticked once per epoch
    /// by [`World::tick_releases`]. Empty when the exit cooldown is 0 (the
    /// registered arm).
    pub releasing: Vec<Vec<(f64, u32)>>,
}

impl World {
    pub fn new(shards: Vec<Shard>, actors: Vec<Actor>) -> Self {
        let n_shard = shards.len();
        let n_actor = actors.len();
        let holdings = vec![vec![false; n_shard]; n_actor];
        let locks = vec![vec![0u32; n_shard]; n_actor];
        let inflight = vec![vec![0u32; n_shard]; n_actor];
        let active = vec![true; n_actor];
        let below_streak = vec![0u32; n_actor];
        let cooling = vec![Vec::new(); n_actor];
        let releasing = vec![Vec::new(); n_actor];
        Self {
            wallet: None,
            indexed_bonds: None,
            shards,
            actors,
            holdings,
            locks,
            inflight,
            active,
            below_streak,
            cooling,
            releasing,
        }
    }

    /// Capital actor `a` has in the release escrow: bonds from voluntary exits
    /// whose cooldown has not elapsed. Not spendable on a new bond.
    pub fn released_capital(&self, a: usize) -> f64 {
        self.releasing[a].iter().map(|&(amt, _)| amt).sum()
    }

    /// A voluntary exit, a production `Release`: escrow the record's `bond` for
    /// `cooldown_epochs`, then deactivate. An exit at the end of epoch `e` has
    /// its bond back for the best-response of epoch `e + cooldown_epochs`:
    /// [`World::tick_releases`] runs at the start of every epoch, before the
    /// best-responses. A cooldown of 0 refunds at once.
    pub fn release_exit(&mut self, a: usize, bond: f64, cooldown_epochs: u32) {
        if cooldown_epochs > 0 && bond > 0.0 {
            self.releasing[a].push((bond, cooldown_epochs));
        }
        self.deactivate(a);
    }

    /// Advance every release escrow one epoch; a bond whose cooldown has
    /// elapsed leaves the escrow and is spendable again. Runs at the start of
    /// each epoch, dynamic window or not.
    pub fn tick_releases(&mut self) {
        for entries in &mut self.releasing {
            for e in entries.iter_mut() {
                e.1 = e.1.saturating_sub(1);
            }
            entries.retain(|&(_, rem)| rem > 0);
        }
    }

    /// Capital currently frozen in actor `a`'s release-cooldown escrow (L18). The sum
    /// of live entry amounts; subtracted from the actor's spendable bond budget in
    /// `best_response`. `0.0` whenever no voluntary drop is cooling (every pre-L18
    /// scenario, since entries are pushed only when `release_cooldown_epochs > 0`).
    pub fn frozen_capital(&self, a: usize) -> f64 {
        self.cooling[a].iter().map(|&(amt, _)| amt).sum()
    }

    /// Deactivate actor `a`: clears its holdings, locks, and in-flight fetches, and
    /// resets its streak. Capital is untouched here, and so is the release escrow. A
    /// voluntary L11 exit is a production `Release` and goes through
    /// [`World::release_exit`], which escrows the bond for the cooldown first (R10).
    /// A slash burns the bond, and goes through `participation::slash_exit`, which
    /// calls this after the burn (A18). Exit overrides L9 retention locks: production has no lock that
    /// refuses a `Release` (R6), and duration deters *voluntary drop while staying*,
    /// not *capital flight*.
    pub fn deactivate(&mut self, a: usize) {
        if let Some(bonds) = &mut self.indexed_bonds {
            bonds.posted[a].fill(0.);
        }
        self.active[a] = false;
        self.below_streak[a] = 0;
        for h in self.holdings[a].iter_mut() {
            *h = false;
        }
        for l in self.locks[a].iter_mut() {
            *l = 0;
        }
        for f in self.inflight[a].iter_mut() {
            *f = 0;
        }
        // L18: clear release-cooldown escrow. Exit is a full slash/clean-release event,
        // not a voluntary mid-life drop; the actor's capital state resets, and a
        // re-entrant starts fresh (no carried freeze). Clearing here prevents a stale
        // escrow from double-freezing capital on the exit→re-entry path (the clean
        // `Release` already requires the cooldown to have elapsed as a precondition —
        // gate-4 §3.2/§4.3 — so re-entering capital is not still cooling).
        self.cooling[a].clear();
    }

    /// Append a fresh `age` shard to the frontier — the L12 **growing-window**
    /// (bootstrap) primitive. The steady-state `advance_epoch` recycles a *fixed-size*
    /// window in place; bootstrap instead starts from a small genesis core and grows the
    /// window toward its steady-state size as the chain produces blocks, so deep history
    /// accrues *from zero* rather than being present at `t=0`. Extends every actor's
    /// holdings/locks/inflight by one (unheld, unlocked, not-in-flight) slot so the new
    /// shard is consistently indexable. No-op on legacy scenarios (never called when
    /// `!bootstrap`).
    pub fn append_shard(&mut self, age: f64) {
        self.shards.push(Shard::new(age));
        if let Some(wallet) = &mut self.wallet {
            wallet.served.push(None);
        }
        if let Some(bonds) = &mut self.indexed_bonds {
            bonds.payout_atomic.push(0);
            for row in &mut bonds.posted {
                row.push(0.);
            }
        }
        for a in 0..self.actors.len() {
            self.holdings[a].push(false);
            self.locks[a].push(0);
            self.inflight[a].push(0);
        }
    }

    /// Advance the world one epoch in the **dynamic frontier-window** model (L9 churn
    /// source): every shard ages by `age_step`; any shard reaching `age ≥ 1.0` is
    /// retired and its slot recycled as a fresh `age = 0` shard (holdings + locks on
    /// that slot cleared — a retired shard is out of the active window). Remaining
    /// locks decrement by one epoch. This is the realistic churn pressure (the chain
    /// grows; shards transit hot→deep), and it is the only thing that gives the
    /// duration knob something to damp.
    ///
    /// **Modeling simplification (documented):** the window models the *churn
    /// frontier* (the hot→deep transit where acquisition/drop decisions happen).
    /// Permanent archival of the truly-oldest state is a gate-5 foundation concern,
    /// out of this window — so "retire at age 1" is a window boundary, not a claim
    /// that irreplaceable data is discarded.
    pub fn advance_epoch(&mut self, age_step: f64) {
        for (s, shard) in self.shards.iter_mut().enumerate() {
            shard.age += age_step;
            if shard.age >= 1.0 {
                // Retire + recycle the slot as a new shard.
                shard.age = 0.0;
                if let Some(wallet) = &mut self.wallet {
                    wallet.served[s] = None;
                }
                if let Some(bonds) = &mut self.indexed_bonds {
                    bonds.payout_atomic[s] = 0;
                    for row in &mut bonds.posted {
                        row[s] = 0.;
                    }
                }
                for a in 0..self.actors.len() {
                    self.holdings[a][s] = false;
                    self.locks[a][s] = 0;
                    self.inflight[a][s] = 0;
                }
            }
        }
        // Decrement remaining locks and advance in-flight fetches (a fetch in
        // progress gets one epoch closer to seated; at 0 it begins serving).
        for a in 0..self.actors.len() {
            for l in self.locks[a].iter_mut() {
                *l = l.saturating_sub(1);
            }
            for (s, f) in self.inflight[a].iter_mut().enumerate() {
                // Only count down fetches the actor is still committed to.
                if self.holdings[a][s] {
                    *f = f.saturating_sub(1);
                } else {
                    *f = 0;
                }
            }
            // L18 release-cooldown escrow: tick each frozen entry one epoch closer to
            // release; drop entries that reach 0 (capital returns to spendable). This
            // decrement runs *before* this epoch's best-responses, so an entry pushed with
            // `epochs_remaining = release_cooldown_epochs` is observed frozen for
            // `release_cooldown_epochs - 1` of these later best-responses; the drop epoch
            // itself is the first frozen epoch, enforced separately in `best_response` by
            // pre-charging the dropped shard's collateral (it cannot refund a same-epoch
            // acquisition). Pre-charge (drop epoch) + escrow (the next C-1) span the full
            // `RELEASE_COOLDOWN_EPOCHS` — the faithful-freeze fix for Copilot PR#148 #4/#5
            // that closes the pre-genesis off-by-one (escrow alone froze only C-1). No-op
            // when no escrow is live.
            for e in self.cooling[a].iter_mut() {
                e.1 = e.1.saturating_sub(1);
            }
            self.cooling[a].retain(|&(_, rem)| rem > 0);
        }
    }

    /// **Committed** replication per shard = number of distinct actors holding it
    /// (in-flight or seated). This is what the economic game and reward see — an actor
    /// is paid to *store* (committed), not for instantaneous retrievability. (Equals
    /// distinct-pseudonym count under rational no-self-replication; see the module
    /// docstring.) Unchanged from iterations 1–2.
    pub fn replication(&self) -> Vec<usize> {
        let mut r = vec![0usize; self.shards.len()];
        for held in &self.holdings {
            for (s, &h) in held.iter().enumerate() {
                if h {
                    r[s] += 1;
                }
            }
        }
        r
    }

    /// **Serving** replication per shard = distinct actors holding it *and seated*
    /// (`inflight == 0`). In-flight fetches are committed but not yet retrievable —
    /// the L10 backfill lag. This is the *retrieval-coverage* view, decoupled from the
    /// economic game (`replication`): a drop removes a serving copy instantly, but the
    /// backfilling actor's copy is not serving until its fetch seats, so serving
    /// coverage can dip below committed coverage for `fetch_latency` epochs — the
    /// timing-bound oscillation channel. Equals `replication()` when no shard is
    /// in-flight (`fetch_latency == 0`, all prior scenarios).
    pub fn serving_replication(&self) -> Vec<usize> {
        self.seated_counts(&self.holdings)
    }

    /// A bonded seat can answer requests once its initial fetch completes.
    pub(crate) fn fetch_complete(&self, actor: usize, shard: usize) -> bool {
        self.inflight[actor][shard] == 0
    }

    /// Settlement can observe a subset of the physically serving roster.
    pub(crate) fn seated_counts(&self, roster: &[Vec<bool>]) -> Vec<usize> {
        let mut r = vec![0usize; self.shards.len()];
        for (a, held) in roster.iter().enumerate() {
            for (s, &h) in held.iter().enumerate() {
                if h && self.fetch_complete(a, s) {
                    r[s] += 1;
                }
            }
        }
        r
    }

    pub fn actor_shard_count(&self, a: usize) -> usize {
        self.holdings[a].iter().filter(|&&h| h).count()
    }

    /// **L18 causal freeze-harm predicate** — is some active actor a
    /// *willing-and-able-but-frozen* archiver for shard `s`? True iff an active actor
    /// (i) is not already holding `s`, (ii) holds at least one floor (`bond_rate`) of
    /// **frozen** capital, and (iii) has a spare storage slot. This is the
    /// structural-necessary condition for the *freeze* — rather than absolute capital
    /// shortage — to be what keeps `s` under target: an actor who would re-cover `s` but
    /// for collateral locked in release cooldown.
    ///
    /// **It never fires in the L18 sweep — but the preclusion is a rationality property of
    /// the cooldown-aware `best_response`, not a structural impossibility**
    /// (`STAKER_ARCHIVAL_SIM.md` §L18 detector validation). `best_response` budgets on
    /// `effective_capital = capital − Σ frozen` and additionally **pre-charges** the
    /// collateral of every deep shard held at epoch start (it *sees* the cooldown from the
    /// drop epoch onward, not just the epoch after), so it never makes the one move that
    /// strands an actor — the futile drop-to-reallocate (drop A to fund B while A's freed
    /// collateral is frozen and useless this window, the drop epoch included). It instead
    /// points
    /// scarce budget at the *thinnest* (most scarcity-profitable) shards and *holds* them
    /// (condition i fails); the shards that stay under target are in absolute shortage
    /// (nobody can afford them), never frozen-but-idle. So a sweep reading of `0` means the
    /// willing-and-able-but-frozen state is **precluded under cooldown-aware optimization**,
    /// **not** "the computation is dead": the unit tests `freeze_predicate_fires_when_blocked`
    /// / `..._silent_when_*` are the positive/negative control proving the predicate fires
    /// when the state *is* constructed. The state stays **reachable by a naive operator** who
    /// drops A intending to immediately bond B without modeling the cooldown — that
    /// residual is routed to operator-education + a wallet-conformance guard (§L18), not the
    /// consensus floor. Consequently the freeze-harm bracket
    /// (`freeze_harm_co − freeze_harm_causal`) is maximally wide in this sweep ⇒ maximal
    /// entanglement ⇒ causal attribution carries no marginal information; the trustworthy
    /// reads are the co-occurrence upper bound and the structural `oldest_min_committed`
    /// floor, which *are* complementary detectors.
    pub fn freeze_blocks_recoverage(&self, s: usize, bond_rate: f64) -> bool {
        let required = match &self.indexed_bonds {
            Some(market) => market.quote(s),
            None => (bond_rate > 0.).then_some(bond_rate),
        };
        let Some(required) = required else {
            return false;
        };
        (0..self.actors.len()).any(|a| {
            let frozen = self.frozen_capital(a);
            let sufficient = if self.indexed_bonds.is_some() {
                crate::market_bond::can_fund(frozen, required)
            } else {
                frozen + 1e-9 >= required
            };
            self.active[a]
                && !self.holdings[a][s]
                && sufficient
                && self.actor_shard_count(a) < self.actors[a].storage_capacity
        })
    }
}

/// The production bond floor in model units: `archival_params()`'s
/// `bond_floor_atomic` at one model unit per SKL (Appendix B, Units), so 0.75.
/// The lean and gate-4 pins run at it; the baseline's `bond_rate` 2.0 is a
/// declared arm above it.
pub const BOND_FLOOR: f64 = shekyl_archival_retention::archival_params().bond_floor_atomic as f64
    / shekyl_units::ATOMIC_UNITS_PER_SKL as f64;

/// Production's release cooldown, in epochs: `archival_params()`'s
/// `release_cooldown_epochs`. One sim epoch is one settlement epoch (Appendix B,
/// R11). The production arm's exit waits it (R10).
pub const RELEASE_COOLDOWN_EPOCHS: u32 = {
    let epochs = shekyl_archival_retention::archival_params().release_cooldown_epochs;
    assert!(epochs <= u32::MAX as u64, "the release cooldown fits a u32");
    epochs as u32
};

/// Production age-weight slope, in the units [`g_age`] takes.
///
/// `ARCHIVAL_REWARD_AGE_WEIGHT_MILLI / WORK_MILLI_SCALE`. The milli constant
/// is the owner. This is that slope as an `f64`.
pub const AGE_WEIGHT: f64 = shekyl_archival_retention::ARCHIVAL_REWARD_AGE_WEIGHT_MILLI as f64
    / shekyl_archival_retention::WORK_MILLI_SCALE as f64;

/// Age-weighted scarcity multiplier `g(age)`. `age_weight = 0` gives `g ≡ 1`
/// (the pure-`1/R` baseline included specifically to *confirm* the predicted
/// deep-history failure — sim-validating the equilibrium analysis). `age_weight > 0`
/// gives `g = 1 + age_weight · age`, the privacy-clean premium (age is a public
/// shard property, carrying no tier oracle) that pays deep shards more to overcome
/// the bond asymmetry. The production slope is [`AGE_WEIGHT`].
pub fn g_age(age: f64, age_weight: f64) -> f64 {
    1.0 + age_weight * age
}

/// Per-deep-shard bond cost as a function of age. `bond_age_scale = 0` gives a
/// **flat** bond (`bond_rate` for every deep shard — iteration-1's model). `> 0`
/// gives a **mean-preserving age-tilted** bond that *redistributes* bond demand
/// toward older shards while holding the average deep bond at `bond_rate`:
/// `bond_rate · (1 + scale·(age − deep_mid))`, with `deep_mid = (deep_threshold+1)/2`
/// the mean deep age under a uniform age distribution. Mean-preservation is what makes
/// flat vs. tilted comparable at equal *aggregate* capital demand, so the L4 question
/// (does tilting concentrate affording-actor scarcity onto the oldest tail?) is
/// isolated from a mere total-cost increase. Clamped to a small positive floor so the
/// youngest deep shards never bond free. Hot shards carry no bond (callers guard).
pub fn bond_age(age: f64, bond_rate: f64, bond_age_scale: f64, deep_threshold: f64) -> f64 {
    let deep_mid = (deep_threshold + 1.0) / 2.0;
    let factor = (1.0 + bond_age_scale * (age - deep_mid)).max(0.05);
    bond_rate * factor
}

/// Per-deep-shard bond **duration** (retention-commitment horizon, in epochs) as a
/// function of age — the L9 second bond axis, orthogonal to magnitude. `base` is the
/// flat horizon; `dur_age_scale > 0` makes older shards carry a *longer* commitment
/// (`base · (1 + dur_age_scale · age)`), encoding the tier system's old
/// commitment-horizon job. Unlike magnitude, duration is an opportunity-cost on
/// *willingness* (the same capital committed longer), not a hard affordability gate —
/// it does not shrink the affording pool, so it damps tail churn without concentrating
/// distinct holders (see `docs/design/STAKER_ARCHIVAL_SIM.md` L4/L9). Returns whole
/// epochs (rounded, floored at 1 for deep shards).
pub fn bond_duration(age: f64, base: f64, dur_age_scale: f64) -> u32 {
    let d = base * (1.0 + dur_age_scale * age);
    (d.round() as i64).max(1) as u32
}

/// Fetch latency in **epochs** to seat a freshly-acquired shard — the L10 backfill
/// lag. Hot shards are small and widely held, so they seat instantly (`0`). A deep
/// shard's latency scales with its size over the anonymizing transport's throughput:
/// `round(deep_shard_size · latency_per_unit)`, where `latency_per_unit` is the
/// post-testnet measurement (epochs of fetch per storage unit). `latency_per_unit = 0`
/// ⇒ instant seating ⇒ the capacity-bound iteration-1/2 model (byte-identical).
pub fn fetch_latency(deep: bool, deep_shard_size: f64, latency_per_unit: f64) -> u32 {
    if !deep || latency_per_unit <= 0.0 {
        return 0;
    }
    (deep_shard_size * latency_per_unit).round().max(1.0) as u32
}

/// Age-dependent durability replication floor `R_target(age)`. Higher for deep
/// history because deep state is irreplaceable (lose every copy → gone forever),
/// while hot state is widely held anyway. Linear from `r_target_hot` (age 0) to
/// `r_target_deep` (age 1).
pub fn r_target(age: f64, r_target_hot: f64, r_target_deep: f64) -> usize {
    let t = r_target_hot + (r_target_deep - r_target_hot) * age;
    // Round to nearest; floor at 1 (every shard needs at least one copy).
    (t.round() as usize).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two deep shards, one actor with capacity 2. `s = 0` is the under-target shard
    /// the predicate is asked about.
    fn one_actor_world(capacity: usize) -> World {
        let shards = vec![Shard::new(1.0), Shard::new(1.0)];
        let actors = vec![Actor {
            storage_capacity: capacity,
            capital: 100.0,
            is_whale: false,
            reservation: 0.0,
        }];
        World::new(shards, actors)
    }

    /// **Positive control for the L18 causal freeze-harm detector.** Constructs exactly
    /// the willing-and-able-but-frozen state — active, not holding `s = 0`, one floor
    /// (`bond_rate = 10`) frozen, a spare slot — and confirms the predicate fires. This is
    /// the analogue of the `double_jitter_trap_fails_the_same_check` discipline: it proves a
    /// sweep reading of `0` means the state is "precluded under cooldown-aware optimization"
    /// (reachable by a naive drop-to-reallocate operator), not "the metric is dead".
    #[test]
    fn freeze_predicate_fires_when_blocked() {
        let mut w = one_actor_world(2);
        w.cooling[0].push((10.0, 2)); // one floor frozen
        assert!(
            w.freeze_blocks_recoverage(0, 10.0),
            "predicate must fire: active, not holding s, ≥1 floor frozen, spare storage"
        );
    }

    /// **Negative controls** — each of the four conjuncts, individually falsified, must
    /// silence the predicate. Confirms the detector is selective (not always-true), the
    /// other half of the validation.
    #[test]
    fn freeze_predicate_silent_when_any_conjunct_fails() {
        // (i) already holding s → not a re-coverage candidate.
        let mut holding = one_actor_world(2);
        holding.cooling[0].push((10.0, 2));
        holding.holdings[0][0] = true;
        assert!(!holding.freeze_blocks_recoverage(0, 10.0));

        // (ii) no frozen capital → freeze is not the binding constraint.
        let unfrozen = one_actor_world(2);
        assert!(!unfrozen.freeze_blocks_recoverage(0, 10.0));

        // (iii) frozen below one floor → cannot fund even one seat.
        let mut thin = one_actor_world(2);
        thin.cooling[0].push((9.0, 2));
        assert!(!thin.freeze_blocks_recoverage(0, 10.0));

        // (iv) storage full → no spare slot to seat the re-cover.
        let mut full = one_actor_world(1);
        full.cooling[0].push((10.0, 2));
        full.holdings[0][1] = true; // occupies the single slot (a different shard)
        assert!(!full.freeze_blocks_recoverage(0, 10.0));

        // (v) inactive → not a participant.
        let mut inactive = one_actor_world(2);
        inactive.cooling[0].push((10.0, 2));
        inactive.active[0] = false;
        assert!(!inactive.freeze_blocks_recoverage(0, 10.0));
    }

    /// The floor the sim reads is production's, at one model unit per SKL.
    #[test]
    fn bond_floor_is_production_floor_in_skl() {
        let atomic = shekyl_archival_retention::archival_params().bond_floor_atomic;
        assert_eq!(atomic, 750_000_000);
        assert_eq!(BOND_FLOOR, 0.75);
    }
}
