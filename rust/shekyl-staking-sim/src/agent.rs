//! Agent behavior: myopic, share-reward-maximizing best-response under storage and
//! capital budgets.
//!
//! Each epoch, actors are processed in shuffled order (asynchronous / Gauss–Seidel:
//! `R` updates after each actor moves, which damps the simultaneous-update
//! oscillation that is the canonical myopia artifact — see the spec's
//! churn-stability pre-commitment). Each actor re-chooses its shard portfolio by
//! ranking shards on net marginal value:
//!
//! `net(s) = price · (1/R_eff(s)) · g(age(s)) − storage_unit_cost − carry(s)`
//!
//! and greedily filling under two budgets: total shards ≤ `storage_capacity`, and
//! posted bonds `Σ bond(age) ≤ capital` (the per-shard retention bond — the
//! keystone Sybil/deep-history lever). Which held shards post a bond is
//! [`BondScope`]: every held shard by default, as production's `bond_floor_of`
//! does. The bond is flat (`bond_rate` per bonded shard) when `bond_age_scale = 0`
//! and age-scaled otherwise (older shards cost more capital to bond — L4).
//! `carry(s)` is [`CarryShape`]: capital carry on the posted bond plus an
//! operating cost per held shard. `price` is the previous epoch's work→reward exchange
//! rate, carrying the competitive-share servo's dilution into the marginal decision.

use crate::model::{bond_age, fetch_latency, World};
use crate::reward::{shard_value, RewardArm};
use crate::rng::SplitMix64;

#[derive(Debug, Clone)]
pub struct AgentParams {
    /// Simulation durability targets used by shortfall-first entry.
    pub r_target_hot: f64,
    pub r_target_deep: f64,
    /// Flow cost per held shard (storage/bandwidth). Stops agents from holding
    /// everything when marginal reward is ~0.
    pub storage_unit_cost: f64,
    /// Capital locked per bonded shard (the swept bond rate: low/mid/high).
    /// `0` disables the bond (the toothless-cap baseline).
    pub bond_rate: f64,
    /// Age-scaling of the bond *magnitude* (L4). Resolved to `0` (flat) — kept as a
    /// parameter only so the 1c counter-evidence sweeps remain reproducible.
    pub bond_age_scale: f64,
    /// The per-epoch carry on a holding beyond its storage (A6).
    pub carry: CarryShape,
    /// `age ≥ deep_threshold` ⇒ deep history. Under [`BondScope::DeepOnly`]
    /// it also decides which shards bond.
    pub deep_threshold: f64,
    /// Storage units a deep shard occupies (L8 storage leg / gate-5 granularity lever).
    /// `1.0` = iteration-1 behavior (every shard costs one unit).
    pub deep_shard_size: f64,
    // --- L9 duration axis (iteration 2; inert when `bond_dur_base == 0`) ---
    /// Flat retention-commitment horizon in epochs.
    pub bond_dur_base: f64,
    /// Age-scaling of the commitment horizon: `> 0` ⇒ older shards lock longer.
    pub bond_dur_age_scale: f64,
    /// Anticipation of the lock's opportunity cost. `0` = myopic (acquires on
    /// present net value, ignoring the future commitment — so duration damps churn
    /// but never suppresses participation). `> 0` = forward-looking: a longer lock
    /// deters *acquisition* of long-duration (old) shards, surfacing the willingness
    /// ceiling the spec pre-committed to testing under anticipatory agents.
    pub lock_anticipation: f64,
    // --- L10 backfill-lag axis (iteration 3; inert when `fetch_latency_per_unit == 0`) ---
    /// Epochs of fetch per storage unit over the anonymizing transport (the
    /// post-testnet measurement). A deep shard takes `round(deep_shard_size · this)`
    /// epochs to seat after acquisition; during the fetch it is committed (storage +
    /// bond) but not serving. `0` ⇒ instant seating ⇒ capacity-bound iteration-1/2.
    pub fetch_latency_per_unit: f64,
    /// Max *fresh* deep-shard fetches an actor may start per epoch (bandwidth bound).
    /// `0` = unlimited (the default; fetch latency alone carries the lag).
    pub acq_rate: usize,
    /// **Foundation re-seed bandwidth** (swan-4): network-wide cap on fresh deep
    /// acquisitions per epoch of shards with **zero serving market holders** — those
    /// fetches must source from the foundation complete-tree seeds (the retention
    /// guarantee makes them the source of last resort; few seats ⇒ serialized
    /// seeding). `0` = unlimited (legacy sourceless-instant behavior, byte-identical).
    /// Market-sourced fetches (≥1 serving holder) are never throttled by this knob.
    pub reseed_rate: usize,
    // --- L18 release-cooldown axis (genesis HoldingsUpdate friction; inert when 0) ---
    /// Epochs a **voluntarily dropped** deep shard's bond collateral stays frozen
    /// before it can fund a new bond (gate-4 §4.4 per-shard release cooldown;
    /// `RELEASE_COOLDOWN_EPOCHS = 2`). While frozen, the released **flat**
    /// `ARCHIVAL_BOND_FLOOR` (modeled as `bond_rate`) is subtracted from the actor's
    /// spendable capital budget, so freed deep-tail capital cannot instantly recycle
    /// into a replacement seat — the optimism the pre-L18 model carried. `0` ⇒ instant
    /// redeploy (every pre-L18 scenario, byte-identical).
    pub release_cooldown_epochs: u32,
    /// **L18 adversarial-dodge preference** (the cooldown's *bad-actor* / upper-bound seal
    /// leg). `0` ⇒ the faithful cooldown-aware rational agent (the good-actor / lower-bound
    /// leg — under it the cooldown is correctly inert because a rational actor never makes
    /// the futile drop-to-reallocate move). `> 0` models a **non-cooldown-aware** operator
    /// that *wants* the drop-and-refund dodge P2B-7 Pin 3's cooldown defends against: it
    /// over-values acquiring a **fresh** deep bond (chasing the next reward / shedding an
    /// aged retention obligation) by this additive net-value bonus, so under the capital-
    /// and capacity-tight lean point it tries to drop a held deep shard and refund the bond
    /// into a fresh one *every* epoch, never modeling that the freed collateral is frozen.
    /// It does not plan around the cooldown — the faithful budget enforcement (frozen-
    /// capital subtraction + epoch-start pre-charge in `best_response`) is what decides
    /// whether the attempt *succeeds*: at `release_cooldown_epochs == 0` the freed bond
    /// refunds the rotation in the same epoch (the dodge succeeds, the deep tail churns);
    /// at `> 0` the pre-charge strands the freed bond and the rotation is refused (the
    /// dodge is defeated, the tail is held). This is the agent the seal must hold against,
    /// not only the rational one that never dodges.
    pub dodge_pref: f64,
    /// The reward arm the agent values shards under: the work term it is paid
    /// on (`reward::shard_value`).
    pub reward_arm: RewardArm,
    /// A7: which held shards post a bond.
    pub bond_scope: BondScope,
    /// R10: epochs a voluntary exit's bond stays in the release escrow
    /// (`World::release_exit`), slashable, before it is spendable again.
    /// Production's `RELEASE_COOLDOWN_EPOCHS` on the production arm; 0 (refund
    /// at once) on the registered arm.
    pub exit_cooldown_epochs: u32,
}

/// Which held shards post a bond (A7, ruled 2026-11-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BondScope {
    /// Every held shard posts the bond. Production's shape: `bond_floor_of`
    /// is the floor times the held set. The default.
    EveryHeld,
    /// Deep shards only (`age ≥ deep_threshold`). The registered arm's scope,
    /// and a named arm beside the default (`a7_*_deep_*`).
    DeepOnly,
}

/// The per-epoch carry on a holding beyond its storage (A6, ruled 2026-11-08).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CarryShape {
    /// Capital carry proportional to the posted bond (`capital_rate` per unit
    /// of bond per epoch), plus `operating_per_shard` on every held shard. The
    /// default. The operating cost is the coupling half's calibration; it is
    /// not `storage_unit_cost`, which scales with a shard's bytes.
    Split {
        capital_rate: f64,
        operating_per_shard: f64,
    },
    /// A flat amount per bonded shard, whatever the bond: A6 as registered.
    /// The registered arm's shape; it goes when that arm goes.
    FlatPerBond(f64),
}

impl CarryShape {
    /// The carry on one held shard that posts `bond` when `bonds` is true.
    #[must_use]
    pub fn per_shard(self, bonds: bool, bond: f64) -> f64 {
        match self {
            Self::Split {
                capital_rate,
                operating_per_shard,
            } => (if bonds { capital_rate * bond } else { 0.0 }) + operating_per_shard,
            Self::FlatPerBond(carry) => {
                if bonds {
                    carry
                } else {
                    0.0
                }
            }
        }
    }
}

impl AgentParams {
    /// Whether holding `shard` posts a bond (and carries its cost).
    #[must_use]
    pub fn bonds(&self, shard: &crate::model::Shard) -> bool {
        match self.bond_scope {
            BondScope::EveryHeld => true,
            BondScope::DeepOnly => shard.is_deep(self.deep_threshold),
        }
    }
}

/// One actor's best-response. Mutates `world.holdings[actor]` (and `world.locks`).
// Several loops index parallel collections (holdings, locks, r, shards) by `s`;
// enumerate over one is no cleaner than the range loop.
// `sole_source`: epoch-start serving replication + the epoch's shared foundation
// re-seed budget (swan-4); `None` when `reseed_rate == 0` (unlimited, legacy).
#[allow(clippy::needless_range_loop)]
fn best_response(
    world: &mut World,
    actor: usize,
    price: f64,
    ap: &AgentParams,
    age_weight: f64,
    sole_source: Option<&[usize]>,
    reseed_budget: &mut usize,
) {
    let n_shard = world.shards.len();
    let r = world.replication();
    let cap_storage = world.actors[actor].storage_capacity;
    // L18: spendable bond budget = endowment minus capital still frozen in release
    // cooldown from earlier voluntary drops. `frozen_capital` is 0 when no drop is
    // cooling (every pre-L18 scenario), so `capital` is unchanged there.
    // R10: a bond still in the release escrow from an earlier exit cannot fund
    // a new one either.
    let capital =
        (world.actors[actor].capital - world.frozen_capital(actor) - world.released_capital(actor))
            .max(0.0);
    let bonded = ap.bond_rate > 0.0;
    let was_held = world.holdings[actor].clone();

    let bond_cost = |s: usize| -> Option<f64> {
        if let Some(bonds) = &world.indexed_bonds {
            return if was_held[s] {
                Some(bonds.posted[actor][s])
            } else {
                bonds.quote(s)
            };
        }
        let age = world.shards[s].age;
        Some(if bonded {
            bond_age(age, ap.bond_rate, ap.bond_age_scale, ap.deep_threshold)
        } else {
            0.0
        })
    };

    // L18 faithful-freeze pre-charge (Copilot PR#148 findings #4/#5). Under a release
    // cooldown, the collateral of a deep shard *held at epoch start* is committed for THIS
    // epoch whether the shard is kept (still bonded) or voluntarily dropped: a drop sends
    // that collateral into release cooldown (gate-4 §4.4), frozen *from the drop epoch
    // itself*, so it cannot refund a fresh acquisition in the same best-response. The
    // pre-genesis model let a same-epoch drop instantly recycle its bond — which made the
    // cooldown *amplify* drop-to-reallocate churn (a move a cooldown-aware actor never makes,
    // §L18 detector validation) and overstated freeze harm (see `STAKER_ARCHIVAL_SIM.md`
    // §L18 "faithful-freeze reconciliation"). Such held-at-start deep shards are
    // "pre-charged": their bond seeds `used_bond` below and a same-epoch drop never refunds
    // it. Locked deep shards are always pre-charged (they cannot be dropped). With
    // `release_cooldown_epochs == 0` only locked shards pre-charge, so a drop refunds its bond
    // the same epoch — byte-identical to the no-cooldown model (every `c0` arm is unchanged).
    let cooldown_active = ap.release_cooldown_epochs > 0 && bonded;
    let precharged: Vec<bool> = (0..n_shard)
        .map(|s| {
            world.holdings[actor][s]
                && ap.bonds(&world.shards[s])
                && (world.locks[actor][s] > 0 || cooldown_active)
        })
        .collect();

    // Forced set: deep shards under an unexpired retention commitment cannot be
    // dropped (the L9 lock), so they are retained regardless of present net value.
    let cap_storage = cap_storage as f64;
    // Storage a shard occupies: deep shards cost `deep_shard_size` units (the L8 storage
    // leg / granularity lever); hot shards cost one unit.
    let stor_cost = |s: usize| {
        if world.shards[s].is_deep(ap.deep_threshold) {
            ap.deep_shard_size
        } else {
            1.0
        }
    };

    let mut new_held = vec![false; n_shard];
    let mut used_storage = 0.0f64;
    // Bond budget consumed this epoch, seeded with every PRE-CHARGED deep bond (capital
    // committed at epoch start that this epoch cannot free); the greedy fill below charges
    // FRESH bond only for non-pre-charged deep selections. A voluntarily dropped pre-charged
    // shard stays counted here — its collateral is frozen, not reusable this epoch.
    let mut used_bond = 0.0f64;
    for s in 0..n_shard {
        if precharged[s] {
            used_bond += bond_cost(s).expect("held bond has a posting price");
        }
    }
    for s in 0..n_shard {
        if world.locks[actor][s] > 0 && world.holdings[actor][s] {
            new_held[s] = true;
            // Bond already in `used_bond` via the pre-charge seed; add only storage.
            used_storage += stor_cost(s);
        }
    }

    // Net marginal value of the remaining (unlocked) shards.
    let mut ranked: Vec<(usize, f64, bool, bool, f64)> = Vec::with_capacity(n_shard);
    for s in 0..n_shard {
        if new_held[s] {
            continue; // already forced in
        }
        let held = world.holdings[actor][s];
        // If already held, R already counts me; else adding me makes R+1.
        let r_eff = if held { r[s].max(1) } else { r[s] + 1 };
        let Some(bond) = bond_cost(s) else { continue };
        let deep = world.shards[s].is_deep(ap.deep_threshold);
        let bonds = ap.bonds(&world.shards[s]);
        let value = shard_value(ap.reward_arm, price, r_eff, &world.shards[s], age_weight);
        let mut cost = ap.storage_unit_cost + ap.carry.per_shard(bonds, bond);
        // Anticipatory lock cost: acquiring a deep shard commits storage for its
        // (age-scaled) duration, foregone if value later drops. Charged only on a
        // *fresh* acquisition (not already held), proportional to the horizon — so
        // it deters long-duration (old) shards specifically (the willingness ceiling).
        if deep && !held && ap.lock_anticipation > 0.0 {
            let dur = world.shards[s].holding_term(ap.bond_dur_base, ap.bond_dur_age_scale) as f64;
            cost += ap.lock_anticipation * dur * ap.storage_unit_cost;
        }
        // L18 adversarial-dodge preference (bad-actor seal leg): a non-cooldown-aware
        // dodger over-values acquiring a *fresh* deep bond (one it does not already hold)
        // by `dodge_pref`, modeling the obligation-shedding / drop-and-refund incentive —
        // it would rather rotate its capital into a new deep seat (fresh reward) than retain
        // an aged one. Under the capital-tight lean point this ranks fresh deep above held
        // deep, so the greedy fill below tries to drop a held deep shard and refund the bond
        // into the fresh one. Whether that *succeeds* is decided downstream by the faithful
        // budget (the pre-charge freezes the dropped collateral under a live cooldown), not
        // here. `0` for the rational agent ⇒ this term vanishes ⇒ byte-identical ranking.
        let dodge_bonus = if deep && !held && ap.dodge_pref > 0.0 {
            ap.dodge_pref
        } else {
            0.0
        };
        ranked.push((s, value - cost + dodge_bonus, deep, bonds, bond));
    }
    // Highest net first.
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    // Greedily fill remaining budget with positive-net shards. `fresh_fetches` counts
    // new deep acquisitions started this epoch, capped by `acq_rate` (bandwidth bound;
    // 0 = unlimited).
    let mut fresh_fetches = 0usize;
    for (s, net, deep, bonds, bond) in ranked {
        if net <= 0.0 {
            break;
        }
        // Storage budget: deep shards may cost >1 unit, so skip-and-continue (a smaller
        // hot shard may still fit) rather than break.
        if used_storage + stor_cost(s) > cap_storage {
            continue;
        }
        // Capital budget on posted bonds. A pre-charged deep shard (held at epoch start under
        // an active cooldown) costs no fresh capital to keep — its bond is already in
        // `used_bond`; only a fresh deep acquisition (or any deep shard in the no-cooldown
        // regime) draws from the remaining budget. Skip shards whose bond would overrun it;
        // keep scanning (a cheaper deep shard may fit).
        let charges_bond = bonds && bonded && !precharged[s];
        if charges_bond {
            let required = used_bond + bond;
            let affordable = if world.indexed_bonds.is_some() {
                crate::market_bond::can_fund(capital, required)
            } else {
                required <= capital
            };
            if !affordable {
                continue;
            }
        }
        // Acquisition-rate bound (L10): a *fresh* deep fetch (not already held) consumes
        // one of the epoch's fetch slots. Held-through deep shards re-selected here are
        // free (no new fetch). Hot shards are unthrottled (seat instantly).
        let fresh_deep = deep && !was_held[s];
        if fresh_deep && ap.acq_rate > 0 && fresh_fetches >= ap.acq_rate {
            continue;
        }
        // Foundation re-seed bound (swan-4): a fresh deep fetch of a shard with zero
        // serving market holders at epoch start must source from the foundation seeds
        // and consumes one of the epoch's shared re-seed slots; budget exhausted ⇒ the
        // seat defers to a later epoch. (The epoch-start snapshot means same-epoch
        // concurrent fetches of one sole-source shard each consume a slot — they all
        // hit the foundation.) Market-sourced fetches are untouched.
        if fresh_deep {
            if let Some(serving0) = sole_source {
                if serving0[s] == 0 {
                    if *reseed_budget == 0 {
                        continue;
                    }
                    *reseed_budget -= 1;
                }
            }
        }
        new_held[s] = true;
        used_storage += stor_cost(s);
        if charges_bond {
            used_bond += bond;
        }
        if fresh_deep {
            fresh_fetches += 1;
        }
    }

    // Arm retention commitments on *fresh* deep acquisitions (false→true). Held-through
    // shards keep their counting-down lock; this is what makes duration damp churn.
    if ap.bond_dur_base > 0.0 {
        for s in 0..n_shard {
            if new_held[s] && !was_held[s] && world.shards[s].is_deep(ap.deep_threshold) {
                world.locks[actor][s] =
                    world.shards[s].holding_term(ap.bond_dur_base, ap.bond_dur_age_scale);
            }
        }
    }

    // L10 backfill lag: start the fetch clock on *fresh* deep acquisitions (committed
    // but not serving until it seats); held-through shards keep their counting-down
    // fetch; dropped/unheld shards clear to 0. Inert when `fetch_latency_per_unit == 0`.
    for s in 0..n_shard {
        let deep = world.shards[s].is_deep(ap.deep_threshold);
        if new_held[s] && !was_held[s] {
            // Egress is the shard's own bytes (the possession read is whole-shard,
            // `SF-D1`), so the backfill lag scales with its size.
            world.inflight[actor][s] =
                fetch_latency(deep, ap.deep_shard_size, ap.fetch_latency_per_unit);
        } else if !new_held[s] {
            world.inflight[actor][s] = 0;
        }
        // held-through (new_held && was_held): leave inflight as-is (decremented by
        // advance_epoch each epoch until seated).
    }

    // L18 release-cooldown escrow: a *voluntary* drop of a bonded (deep) shard freezes a
    // shipped flat floor (or the original indexed post in the bond experiment) for `release_cooldown_epochs` epochs, anchored at the drop epoch
    // ≡ last-served epoch (the sim is serve-until-drop: a held seated shard always serves, and
    // a locked shard serves until its lock clears, so a voluntary drop's last-served epoch is
    // the drop epoch). The drop epoch is already the FIRST frozen epoch — the shard was
    // pre-charged above, so its collateral could not refund a same-epoch acquisition. This
    // escrow carries the freeze through the remaining best-responses: pushed with
    // `epochs_remaining = release_cooldown_epochs`, and because `advance_epoch` decrements each
    // entry *before* the next best-response (see model.rs), it is observed frozen for exactly
    // `release_cooldown_epochs - 1` later epochs. Pre-charge (drop epoch) + escrow (the next
    // C-1) = the full C-epoch freeze; do not "fix" the decrement-before-act by pushing `+1` or
    // the drop epoch is double-counted. Pushed per dropped shard, so re-adding the same shard
    // inside the window needs *fresh* capital (the 2× anti-dodge bite — P2B-7 Pin 3).
    // Exits (a voluntary L11 `Release`, an L17 slash) and the age-1 recycle clear holdings
    // outside `best_response` and never reach here, so only voluntary drops cool. Inert when
    // `release_cooldown_epochs == 0`.
    if ap.release_cooldown_epochs > 0 && bonded {
        for s in 0..n_shard {
            if was_held[s] && !new_held[s] && ap.bonds(&world.shards[s]) {
                let returned = world
                    .indexed_bonds
                    .as_ref()
                    .map_or(ap.bond_rate, |b| b.posted[actor][s]);
                world.cooling[actor].push((returned, ap.release_cooldown_epochs));
            }
        }
    }

    if let Some(bonds) = &mut world.indexed_bonds {
        for (s, &held) in new_held.iter().enumerate() {
            if held && !was_held[s] {
                bonds.posted[actor][s] = bonds.quote(s).expect("selected a priced shard");
            } else if !held {
                bonds.posted[actor][s] = 0.;
            }
        }
    }
    world.holdings[actor] = new_held;
}

/// Run one epoch of asynchronous best-response. Returns the per-actor holding-set
/// change count (for churn metrics).
pub fn run_epoch(
    world: &mut World,
    price: f64,
    ap: &AgentParams,
    age_weight: f64,
    rng: &mut SplitMix64,
) -> usize {
    // Only *active* actors best-respond (L11 endogenous participation). Inactive actors
    // hold nothing and earn nothing — they are potential entrants the free-entry layer
    // may admit. With the default all-active world (every pre-L11 scenario), this is the
    // full population in shuffled order, byte-identical to before.
    let mut order: Vec<usize> = (0..world.actors.len())
        .filter(|&a| world.active[a])
        .collect();
    rng.shuffle(&mut order);
    if world.wallet.is_some() {
        return crate::market_entry::post_wallet_bonds(world, &order, price, ap);
    }
    let before = world.holdings.clone();
    // Foundation re-seed budget (swan-4): shared across the epoch's best-responses,
    // against the epoch-start serving view. Inert (`None`) when `reseed_rate == 0`.
    let serving0 = if ap.reseed_rate > 0 {
        Some(world.serving_replication())
    } else {
        None
    };
    let mut reseed_budget = ap.reseed_rate;
    for a in order {
        best_response(
            world,
            a,
            price,
            ap,
            age_weight,
            serving0.as_deref(),
            &mut reseed_budget,
        );
    }

    // Total (actor, shard) holding flips this epoch.
    let mut changes = 0usize;
    for (a, held_before) in before.iter().enumerate() {
        for (s, &b) in held_before.iter().enumerate() {
            if b != world.holdings[a][s] {
                changes += 1;
            }
        }
    }
    changes
}
