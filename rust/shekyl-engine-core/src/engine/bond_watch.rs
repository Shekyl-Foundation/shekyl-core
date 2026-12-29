// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Bond-post observation — the single owner of "what counts as a cleartext
//! bond-post observation" in a scanned transaction.
//!
//! Two consumers read `Input::BondPost` from blocks in hand:
//!
//! - the **P-scan dual extractor** (`pscan::scan_step::run_dual_extractor`),
//!   which matches observations against the bonded-persona set and records
//!   [`BondPostMatch`](super::pscan::scan_step::BondPostMatch) rows into the
//!   sealed accrual evidence; and
//! - the **principal scan's bond watch** (SA-R-6 from-seed reconstruction):
//!   the refresh/rescan merge matches observations against the persisted
//!   probe-id cache (`StakingBlock::persona_id_cache`) to re-adopt bonds a
//!   restored wallet's record lost and raise the monotone `p_slot` cursor.
//!
//! Both must agree byte-for-byte on what an observation *is* — the id lift at
//! the wire→domain boundary and the post-kind byte — or the probe could sight
//! a bond the P-scan would later fail to corroborate (or vice versa), and the
//! sighting bridge in the open-time reconcile would wedge. Hence one free
//! function for the lift, and one for "lookup this id in an id→slot map":
//! which map (bonded personas vs probe-id cache) stays with each consumer.

use std::collections::BTreeMap;

use shekyl_engine_state::{BondSighting, StakingBlock};
use shekyl_types::{BlockHeight, ExitOutputsHash, PCanonicalId, TxHash};
use shekyl_wire::transaction::{BondPostKind, Input, Transaction};

use super::error::RefreshError;
use super::key_actor::key_set::OutputCandidates;
use crate::scan::{BondSightingObserved, ExitReleaseObserved, ScanResult};

/// One cleartext bond-post observation lifted from a transaction input:
/// the posting persona's public canonical id and the wire post-kind byte.
/// Carries no height/tx context — the caller owns that pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BondPostObservation {
    /// The posting persona's canonical id, lifted from the wire `[u8; 32]`
    /// once, at the wire→domain boundary.
    pub(crate) p_canonical_id: PCanonicalId,
    /// Wire post-kind byte (`0x05` = JoinMarket; otherwise the `Other`
    /// tag), via [`post_kind_byte`]. Ask "is this a JoinMarket?" through
    /// [`is_join_market_post_kind`](shekyl_wire::transaction::is_join_market_post_kind),
    /// never by comparing to the byte.
    pub(crate) post_kind: u8,
    /// The post's `bonded_total_atomic`: for a JoinMarket, what the bond locks.
    pub(crate) bonded_total: shekyl_units::AtomicUnits,
    /// A JoinMarket's registered hash of its release's outputs
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D1); `None` for every other kind,
    /// which carries none on the wire.
    pub(crate) exit_outputs: Option<ExitOutputsHash>,
}

/// Iterate the bond-post observations in one transaction, in input order.
///
/// Pure read of public wire data — no secret is touched, nothing is cloned.
/// A transaction with no `Input::BondPost` yields nothing at the cost of an
/// input walk (inputs are few; bond posts are rare).
pub(crate) fn bond_post_observations(
    tx: &Transaction,
) -> impl Iterator<Item = BondPostObservation> + '_ {
    tx.prefix.inputs.iter().filter_map(|input| match input {
        Input::BondPost(bp) => Some(BondPostObservation {
            p_canonical_id: bp.p_canonical_id,
            post_kind: post_kind_byte(&bp.kind),
            bonded_total: shekyl_units::AtomicUnits::from_raw(bp.bonded_total_atomic),
            exit_outputs: match &bp.kind {
                BondPostKind::JoinMarket { exit_outputs, .. } => Some(*exit_outputs),
                BondPostKind::Other(_) => None,
            },
        }),
        _ => None,
    })
}

/// The wire post-kind byte (JoinMarket's tag is `0x05`,
/// `shekyl_wire::transaction` §9.11). Single-sourced from the wire crate's own
/// [`BOND_POST_KIND_JOINMARKET`](shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET)
/// so the recorded byte and the confirmation filter in
/// [`PScanAccrual`](super::pscan::accrual::PScanAccrual) cannot drift from the
/// wire definition; every filter asks
/// [`is_join_market_post_kind`](shekyl_wire::transaction::is_join_market_post_kind).
pub(crate) fn post_kind_byte(kind: &BondPostKind) -> u8 {
    match kind {
        BondPostKind::JoinMarket { .. } => shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
        BondPostKind::Other(b) => *b,
    }
}

/// Observations in `tx` whose canonical id is in `watch`, paired with the
/// mapped slot. Shared match — the P-scan extractor and the principal-scan
/// watch differ only in *which* id→slot map they pass.
pub(crate) fn match_watch<'a>(
    tx: &'a Transaction,
    watch: &'a BTreeMap<PCanonicalId, u32>,
) -> impl Iterator<Item = (BondPostObservation, u32)> + 'a {
    bond_post_observations(tx).filter_map(move |obs| {
        watch
            .get(&obs.p_canonical_id)
            .copied()
            .map(|slot| (obs, slot))
    })
}

/// Slot-resolved sightings in `tx` at `height` against the principal scan's
/// probe-id watch. The producer owns per-attempt dedup and the reorg rewind;
/// this is just the per-tx match.
///
/// **JoinMarket posts only** — the same confirmation filter as
/// [`PScanAccrual::confirmed_join_market_personas`](super::pscan::accrual::PScanAccrual::confirmed_join_market_personas),
/// so the two consumers agree on the post-kind byte as the module docs
/// require. A sighting *adopts* the slot as live-bonded; only the
/// bond-establishing kind is evidence of that. A future non-establishing
/// kind (release/close) observed here must not re-adopt a slot whose bond
/// that very post says is gone — the P-scan would refuse to corroborate and
/// the sighting bridge would wedge.
pub(crate) fn sightings_in<'a>(
    tx: &'a Transaction,
    height: shekyl_types::BlockHeight,
    watch: &'a BTreeMap<PCanonicalId, u32>,
) -> impl Iterator<Item = BondSightingObserved> + 'a {
    match_watch(tx, watch).filter_map(move |(obs, slot)| {
        if !shekyl_wire::transaction::is_join_market_post_kind(obs.post_kind) {
            return None;
        }
        // A JoinMarket carries the hash by type; the kind byte and the
        // variant are one fact (`post_kind_byte`).
        obs.exit_outputs.map(|exit_outputs| BondSightingObserved {
            block_height: height,
            slot,
            exit_outputs,
        })
    })
}

/// The slots whose release `tx` is: one for each bond input of the
/// release kind whose persona id is in `watch`.
///
/// A release is known by its bond input and by nothing else
/// (`STAKING_SERVICE.md` `STS-F18`): the wallet takes a returned bond from
/// the transaction this names, never from another output under the same
/// keys. Pure read of public wire data.
pub(crate) fn release_slots_in<'a>(
    tx: &'a Transaction,
    watch: &'a BTreeMap<PCanonicalId, u32>,
) -> impl Iterator<Item = u32> + 'a {
    match_watch(tx, watch).filter_map(|(obs, slot)| {
        (obs.post_kind == shekyl_archival_retention::BondPostKind::Release as u8).then_some(slot)
    })
}

/// What the exit-key scan carries to the merge for `tx`: one entry for
/// each slot whose release it is ([`release_slots_in`]), with the
/// transaction's outputs for the key owner to read under that slot's exit
/// keys.
///
/// `at` is the transaction's hash, its block's height and the chain-wide
/// index of its first output. It is `None` when the node gave no index
/// for the block, and then nothing is carried: the scanner reads nothing
/// from such a block either. A transaction with more outputs than a batch
/// holds is one no block can hold ([`OutputCandidates::of`]).
pub(crate) fn exit_releases_in(
    tx: &Transaction,
    at: Option<(TxHash, BlockHeight, u64)>,
    watch: &BTreeMap<PCanonicalId, u32>,
) -> Vec<ExitReleaseObserved> {
    let Some((tx_hash, height, first_output_index)) = at else {
        return Vec::new();
    };
    release_slots_in(tx, watch)
        .filter_map(|slot| {
            let candidates = OutputCandidates::of(tx_hash, height, first_output_index, tx.clone())?;
            Some(ExitReleaseObserved { slot, candidates })
        })
        .collect()
}

/// The release watch: the whole probe-id cache inverted (id → slot),
/// retired slots included.
///
/// [`watch_map`] leaves a retired slot out because a sighting adopts a
/// bond. A release adopts nothing: it is read for what it paid the slot's
/// exit keys, and a rescan must find a retired slot's release as the first
/// scan did, or the rebuilt ledger would differ from the kept one.
pub(crate) fn release_watch_map(staking: &StakingBlock) -> BTreeMap<PCanonicalId, u32> {
    staking
        .persona_id_cache
        .iter()
        .map(|(slot, id)| (*id, *slot))
        .collect()
}

/// What the wallet knows of one slot's registered release outputs: the hash
/// its seed gives the slot, and the hash its sighted join carried. Each is
/// `None` when the wallet has none (rule 43): a slot this open derived no
/// exit keys for, or a join the bond watch has not sighted.
///
/// These two are the sighting check (`STAKING_SERVICE.md` STS-F26). The
/// hash the release pays is the custody keys', asked of the stake engine,
/// and is not this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExitRegistration {
    /// The hash the seed gives the slot ([`ExpectedExitOutputs::of`]).
    pub(crate) expected: Option<ExitOutputsHash>,
    /// The hash the slot's sighted join registered.
    pub(crate) sighted: Option<ExitOutputsHash>,
}

/// Why [`ExitRegistration`] will not admit a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationRefusal {
    /// The open derived no hash for this slot. A bundle slot has one; its
    /// absence is a fault in the open, and the release is not sent.
    NoExpected,
    /// The sighted join registered a hash other than the seed's. Its bond
    /// returns to keys this wallet does not hold.
    OtherOutputs,
}

impl ExitRegistration {
    /// The open derived the hash this slot's join must register.
    pub(crate) fn require_derived(&self) -> Result<(), RegistrationRefusal> {
        if self.expected.is_none() {
            Err(RegistrationRefusal::NoExpected)
        } else {
            Ok(())
        }
    }

    /// The sighted join, when the scan has seen one, registered
    /// [`Self::expected`].
    ///
    /// A join not sighted yet holds: the record's hash binds the release
    /// until the scan reads the post. [`RegistrationRefusal::NoExpected`]
    /// when the open derived none, which [`Self::require_derived`] also
    /// names, so a caller that checked that first does not see it here.
    pub(crate) fn sighting_matches(&self) -> Result<(), RegistrationRefusal> {
        let Some(expected) = self.expected else {
            return Err(RegistrationRefusal::NoExpected);
        };
        if self.sighted.is_some_and(|sighted| sighted != expected) {
            Err(RegistrationRefusal::OtherOutputs)
        } else {
            Ok(())
        }
    }
}

/// The hash of the release outputs each slot's join must register, from
/// the seed (`STAKING_SERVICE.md` STS-F26).
///
/// A slot's release is built under its release key to its exit keys, both
/// the seed's, so the hash its join registers is the seed's too. The open
/// derives it for every slot whose exit keys it derives, which covers every
/// slot the bond watch can sight ([`watch_map`] is the probe-id cache, and
/// the open's exit-key set holds the cache), and every slot with a bundle.
/// Never stored: each open derives it again, and a bundle's custody keys
/// compute the same value (`PersonaCustodyKeys::exit_outputs_hash`).
///
/// The wallet compares it with the hash a sighted join carried, at that
/// sighting and at every open, and the release compares it with the bond
/// record's. A join that registered other outputs returns its bond to keys
/// this wallet does not hold: the machine that posted it built that join
/// wrong, or for someone else.
#[derive(Clone, Default)]
pub(crate) struct ExpectedExitOutputs(BTreeMap<u32, ExitOutputsHash>);

impl ExpectedExitOutputs {
    /// The hash of each slot of `exit_keys`, under `network`'s id: the
    /// slot's release key from the seed, its two outputs built ahead to its
    /// exit destination, and their hash. `anchors_of` gives a slot's claim
    /// anchors, which the destination carries; the hash covers each
    /// output's leaf point and not its record (REO-D7), so they do not
    /// move it.
    ///
    /// # Errors
    ///
    /// The derivation's own refusal ([`release_outputs_ahead`]): a property
    /// of the seed and the slot, never of anything a peer sent.
    ///
    /// [`release_outputs_ahead`]: shekyl_crypto_pq::exit_outputs::release_outputs_ahead
    pub(crate) fn derive(
        master_seed: &[u8; shekyl_crypto_pq::account::MASTER_SEED_BYTES],
        network: shekyl_address::Network,
        exit_keys: &super::key_actor::key_set::ExitKeySets,
        mut anchors_of: impl FnMut(u32) -> shekyl_crypto_pq::archival_p::SlotClaimAnchors,
    ) -> Result<Self, shekyl_crypto_pq::CryptoError> {
        let network_id = network.network_id();
        let mut expected = BTreeMap::new();
        for (slot, exit) in exit_keys.iter() {
            let tx_key = shekyl_crypto_pq::TxKey::from_release_seed(
                &shekyl_crypto_pq::archival_p::derive_release_tx_key_seed(
                    master_seed,
                    network,
                    slot,
                ),
            );
            let outputs = shekyl_crypto_pq::exit_outputs::release_outputs_ahead(
                &tx_key,
                &exit.destination(&anchors_of(slot)),
            )?;
            expected.insert(
                slot,
                shekyl_crypto_pq::exit_outputs::exit_outputs_hash(&network_id, &outputs),
            );
        }
        Ok(Self(expected))
    }

    /// The hash `slot`'s join must register; `None` for a slot this open
    /// derived no exit keys for.
    pub(crate) fn of(&self, slot: u32) -> Option<ExitOutputsHash> {
        self.0.get(&slot).copied()
    }

    /// The slots of `rows` whose sighted join registered a hash other than
    /// the seed's, ascending. A slot with no expected hash is not judged: the
    /// open derives one for every slot the watch can sight.
    pub(crate) fn differing<'a>(
        &self,
        rows: impl IntoIterator<Item = (&'a u32, &'a BondSighting)>,
    ) -> Vec<u32> {
        rows.into_iter()
            .filter(|(slot, row)| self.of(**slot).is_some_and(|e| e != row.exit_outputs))
            .map(|(slot, _)| *slot)
            .collect()
    }

    /// Log at warn each slot of `rows` whose join registered other outputs
    /// ([`Self::differing`]), naming `when` the wallet looked. Returns the
    /// slots.
    pub(crate) fn warn_differing<'a>(
        &self,
        rows: impl IntoIterator<Item = (&'a u32, &'a BondSighting)>,
        when: &'static str,
    ) -> Vec<u32> {
        let differing = self.differing(rows);
        for slot in &differing {
            tracing::warn!(
                p_slot = *slot,
                when,
                "staking: this persona's join registered release outputs this wallet's seed does \
                 not give it; its bond returns to keys this wallet does not hold, so its release \
                 is not sent, and the machine that posted the join is not to be trusted"
            );
        }
        differing
    }

    /// One slot's expected hash, for a test that builds the map by hand.
    #[cfg(test)]
    pub(crate) fn of_slots(slots: impl IntoIterator<Item = (u32, ExitOutputsHash)>) -> Self {
        Self(slots.into_iter().collect())
    }
}

/// Extend the persisted probe-id cache to cover the derive-forward window
/// `{bonded} ∪ {cursor ..= cursor + window}` — called at open (`assemble`),
/// the one seam where the seed is transiently in scope. Derive-once: a slot
/// already cached is skipped (ids are pure functions of the seed and never
/// invalidate), and a durably-retired slot is never cached (its cursor burn
/// is arm #2's; the watch must not churn re-adopting it).
pub(crate) fn extend_probe_cache<E>(
    staking: &mut StakingBlock,
    retired: &std::collections::BTreeSet<u32>,
    window: u32,
    mut id_of_slot: impl FnMut(u32) -> Result<PCanonicalId, E>,
) -> Result<(), E> {
    for slot in staking.derive_forward_slots(window) {
        if retired.contains(&slot) || staking.persona_id_cache.contains_key(&slot) {
            continue;
        }
        let id = id_of_slot(slot)?;
        staking.persona_id_cache.insert(slot, id);
    }
    Ok(())
}

/// The producer-facing watch map: the probe-id cache inverted (id → slot),
/// with `retired` filtered out — a cache row from an *earlier* open whose
/// slot has since retired must not re-enter the watch. On an unreadable
/// seal the refusal set is empty and arm #2 heals any re-adoption at the
/// next open (converging).
pub(crate) fn watch_map(
    staking: &StakingBlock,
    retired: &std::collections::BTreeSet<u32>,
) -> BTreeMap<PCanonicalId, u32> {
    let mut map = BTreeMap::new();
    for (slot, id) in &staking.persona_id_cache {
        if retired.contains(slot) {
            continue;
        }
        let previous = map.insert(*id, *slot);
        // Two slots sharing a canonical id would mean a collision in the
        // persona derivation (cSHAKE over distinct derived pubkeys) — not a
        // state this map may paper over with a silent overwrite, since the
        // sighting would then resolve to the wrong slot. Fail loudly in
        // debug; in release the later (higher) slot wins deterministically.
        debug_assert!(
            previous.is_none(),
            "duplicate persona canonical id across probe-cache slots"
        );
    }
    map
}

/// O5 untrusted-`ScanResult` contract checks for the bond-watch sightings.
///
/// Height checks mirror the per-height-vector gates the merge body applies
/// (empty range carries no sightings; every height sits inside the processed
/// range). The **slot** check is the load-bearing extra: a sighting adopts
/// into `bonded_slots` and raises the monotone cursor, so an unknown slot
/// would permanently burn the allocation sequence. Only a slot already in
/// `persona_id_cache` — a slot this wallet asked to watch — may be adopted.
/// Called inside the ledger owner's merge step, **before** the LedgerBlock apply, so
/// a malformed result cannot advance the tip and then fail.
pub(crate) fn validate_bond_sightings(
    result: &ScanResult,
    staking: &StakingBlock,
) -> Result<(), RefreshError> {
    if result.processed_height_range.start == result.processed_height_range.end
        && !result.bond_sightings.is_empty()
    {
        return Err(RefreshError::MalformedScanResult {
            reason: "bond_sightings non-empty for empty processed_height_range",
        });
    }
    if result
        .bond_sightings
        .iter()
        .any(|s| !result.processed_height_range.contains(&s.block_height))
    {
        return Err(RefreshError::MalformedScanResult {
            reason: "bond_sighting height outside processed_height_range",
        });
    }
    if result
        .bond_sightings
        .iter()
        .any(|s| !staking.persona_id_cache.contains_key(&s.slot))
    {
        return Err(RefreshError::MalformedScanResult {
            reason: "bond_sighting slot not in persona_id_cache",
        });
    }
    Ok(())
}

/// Each slot's earliest sighting in one batch, with the hash its post
/// carried. An untrusted `ScanResult` can list a slot high-then-low, so the
/// batch is collapsed before any row is read or recorded against it.
pub(crate) fn first_sighting_per_slot(
    sightings: &[BondSightingObserved],
) -> BTreeMap<u32, BondSighting> {
    let mut batch_first: BTreeMap<u32, BondSighting> = BTreeMap::new();
    for s in sightings {
        let row = BondSighting {
            height: s.block_height,
            exit_outputs: s.exit_outputs,
        };
        batch_first
            .entry(s.slot)
            .and_modify(|kept| {
                if row.height < kept.height {
                    *kept = row;
                }
            })
            .or_insert(row);
    }
    batch_first
}

/// Bond watch (SA-R-6): adopt each sighted slot into the staking record and
/// raise the monotone `p_slot` cursor — the merge-side half of the from-seed
/// reconstruction.
///
/// **Positive evidence only.** A sighting is a bond post actually observed in
/// a scanned block, so the raise is sound on any coverage — no absence claim
/// is made, no exhaustiveness token consulted. Adoption is what keeps the
/// persona derivable under Model D: `bonded_slots` is the only derive-forward
/// input, so raising past a sighted slot without adopting it would strand the
/// bond (the arm-#4 adopt-before-raise lesson, applied here).
///
/// A later reorg of the sighted block drops the row at that merge
/// (`StakingBlock::discard_sightings_at_or_above`). A scan rewrites or
/// removes the row in `StakingBlock::apply_scan_sightings`, including a
/// row the scan has not reached when it found the post lower, so the
/// insert below finds that row already at the scan's height. Adoption is
/// re-entrant: a slot the open-time sweep drops in between is re-adopted.
/// The burned cursor is the privacy-correct direction either way and is
/// never lowered.
///
/// Per-slot **batch minimum** first: a committed sighting row is immutable
/// (`record_first_sighting`), so within-batch order-independence — an
/// untrusted `ScanResult` can list the same slot high-then-low — is owned
/// here, by collapsing the batch to each slot's earliest height before
/// recording.
///
/// Membership before position on the `bonded_slots` insert: the vec is kept
/// ascending by its writers (persisted-byte determinism — two wallets in the
/// same logical state serialize identically), but a deserialized hint that
/// lost its order (corrupt file, older writer — the same shape the phantom
/// sweep defends against) would make an order-assuming `binary_search`
/// misreport membership and insert a duplicate. `contains` decides; the
/// sorted position is only where the new entry goes.
/// Returns the slots **newly inserted** into `bonded_slots` by this call —
/// the session-adoption record the merge keeps so the staking status surface
/// can report "recovered; finishes at next open" (a mid-session adoption
/// cannot reach the actor under Model D).
pub(crate) fn adopt_bond_sightings(
    staking: &mut StakingBlock,
    sightings: &[BondSightingObserved],
) -> Vec<u32> {
    if sightings.is_empty() {
        return Vec::new();
    }
    let batch_first = first_sighting_per_slot(sightings);
    let mut newly_adopted = Vec::new();
    let mut sighted_high: Option<u32> = None;
    for (&slot, &row) in &batch_first {
        staking.record_first_sighting(slot, row);
        if !staking.bonded_slots.contains(&slot) {
            let pos = staking.bonded_slots.partition_point(|&b| b < slot);
            staking.bonded_slots.insert(pos, slot);
            newly_adopted.push(slot);
        }
        sighted_high = Some(sighted_high.map_or(slot, |m| m.max(slot)));
    }
    // A chain-proven bond makes this wallet a staker: the next open spawns
    // the actor and the P-scan corroborates (then supersedes) the sightings.
    staking.staking_enabled = true;
    if let Some(high) = sighted_high {
        let raised = staking.monotone_current_slot(Some(high));
        if raised > staking.p_slot {
            staking.p_slot = raised;
        }
    }
    tracing::info!(
        sighted = sightings.len(),
        cursor = staking.p_slot,
        "bond watch: chain-observed bond posts adopted at merge"
    );
    newly_adopted
}

#[cfg(test)]
mod tests {
    use super::{adopt_bond_sightings, validate_bond_sightings};
    use crate::engine::RefreshError;
    use crate::scan::ScanResult;

    fn sighting(slot: u32, height: u64) -> crate::scan::BondSightingObserved {
        crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(height),
            slot,
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
        }
    }

    /// A staking block whose probe cache covers `slots` (dummy public ids).
    /// O5's slot-membership check reads this map; the bytes are not matched.
    fn staking_with_cached_slots(slots: &[u32]) -> shekyl_engine_state::StakingBlock {
        let mut staking = shekyl_engine_state::StakingBlock::empty();
        for (i, &slot) in slots.iter().enumerate() {
            let mut bytes = [0u8; 32];
            bytes[0] = u8::try_from(i.saturating_add(1)).unwrap_or(1);
            staking
                .persona_id_cache
                .insert(slot, shekyl_types::PCanonicalId::from_bytes(bytes));
        }
        staking
    }

    /// The from-seed reconstruction's merge half: sighting a bond for a slot
    /// the record lost ADOPTS it (sorted), records the first-sighting height,
    /// re-arms staking, and raises the monotone cursor above the highest
    /// sighted slot — on a fresh (restored) staking block starting from zero.
    #[test]
    fn adopt_bond_sightings_adopts_raises_and_rearms_from_zero() {
        let mut staking = shekyl_engine_state::StakingBlock::empty();
        adopt_bond_sightings(
            &mut staking,
            &[sighting(0, 100), sighting(2, 130), sighting(1, 120)],
        );
        assert_eq!(staking.bonded_slots, vec![0, 1, 2], "adopted, ascending");
        assert!(
            staking.staking_enabled,
            "a chain-proven bond re-arms staking"
        );
        assert_eq!(
            staking.p_slot, 3,
            "cursor raised one past the highest sighting"
        );
        assert_eq!(
            staking
                .bond_sightings
                .get(&2)
                .copied()
                .map(|row| row.height.to_raw()),
            Some(130),
            "first-sighting height recorded"
        );
    }

    /// A sighted slot below existing entries (partial rollback shape) inserts
    /// in sorted position; an already-bonded slot neither duplicates nor
    /// disturbs; the cursor never lowers.
    #[test]
    fn adopt_bond_sightings_sorted_insert_no_dup_never_lowers() {
        let mut staking = shekyl_engine_state::StakingBlock::new(true, 6, vec![5]);
        adopt_bond_sightings(&mut staking, &[sighting(3, 90), sighting(5, 95)]);
        assert_eq!(
            staking.bonded_slots,
            vec![3, 5],
            "sorted insert below, no dup"
        );
        assert_eq!(
            staking.p_slot, 6,
            "cursor already above every sighting stays put (never lowered)"
        );
    }

    /// Within one untrusted batch the slot's earliest height is recorded
    /// regardless of row order. Across batches this function does not
    /// rewrite a committed row: a later result must not advance the bar or
    /// lower it. A scan rewrites or removes a row in
    /// `StakingBlock::apply_scan_sightings`; a reorg drops it in
    /// `discard_sightings_at_or_above`.
    #[test]
    fn adopt_bond_sightings_batch_min_then_committed_row_is_immutable() {
        let mut staking = shekyl_engine_state::StakingBlock::empty();
        // One batch, high then low: the batch min wins, not the first row.
        adopt_bond_sightings(&mut staking, &[sighting(0, 90), sighting(0, 40)]);
        assert_eq!(
            staking
                .bond_sightings
                .get(&0)
                .copied()
                .map(|row| row.height.to_raw()),
            Some(40)
        );
        assert_eq!(staking.bonded_slots, vec![0]);
        // Later batches — higher OR lower — leave the committed row alone.
        adopt_bond_sightings(&mut staking, &[sighting(0, 80)]);
        assert_eq!(
            staking
                .bond_sightings
                .get(&0)
                .copied()
                .map(|row| row.height.to_raw()),
            Some(40)
        );
        adopt_bond_sightings(&mut staking, &[sighting(0, 10)]);
        assert_eq!(
            staking
                .bond_sightings
                .get(&0)
                .copied()
                .map(|row| row.height.to_raw()),
            Some(40)
        );
        assert_eq!(staking.bonded_slots, vec![0]);
    }

    /// A batch that lists a slot twice keeps the earlier post's row, hash
    /// included: the hash that row carries is the one the join registered,
    /// never a later post's (`STAKING_SERVICE.md` STS-F26).
    ///
    /// Red edit: build each row in `first_sighting_per_slot` with a zero
    /// hash, and the row loses what the post carried.
    #[test]
    fn the_first_sighting_keeps_its_posts_hash() {
        let post = |slot, height, byte| crate::scan::BondSightingObserved {
            block_height: shekyl_types::BlockHeight::from_raw(height),
            slot,
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([byte; 32]),
        };
        let rows = super::first_sighting_per_slot(&[post(0, 90, 0x90), post(0, 40, 0x40)]);
        let row = rows.get(&0).copied().expect("slot 0 sighted");
        assert_eq!(row.height.to_raw(), 40);
        assert_eq!(
            row.exit_outputs,
            shekyl_types::ExitOutputsHash::from_bytes([0x40; 32])
        );
    }

    /// The seed's hash for a slot is the one that slot's bundle registers
    /// in its join (`PersonaCustodyKeys::exit_outputs_hash`): the open's
    /// derivation and the join builder's agree for every slot, so a join
    /// the wallet built itself never reads as another's.
    ///
    /// Red edit: derive the release key for `slot + 1` in
    /// `ExpectedExitOutputs::derive`, and every slot differs.
    #[test]
    fn the_seeds_hash_is_every_bundles_registered_hash() {
        use crate::engine::stake_engine::test_fixtures::{derive_bundle, TEST_SEED};
        let slots = 0u32..=3;
        let anchors: std::collections::BTreeMap<u32, _> = slots
            .clone()
            .map(|slot| {
                let anchors = shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
                    &TEST_SEED,
                    shekyl_address::Network::Mainnet,
                    slot,
                );
                (slot, anchors)
            })
            .collect();
        let exit_keys = crate::engine::key_actor::key_set::ExitKeySets::derive(
            &TEST_SEED,
            shekyl_address::Network::Mainnet,
            slots.clone(),
            |slot| anchors[&slot].exit(),
        )
        .expect("exit keys derive");
        let expected = super::ExpectedExitOutputs::derive(
            &TEST_SEED,
            shekyl_address::Network::Mainnet,
            &exit_keys,
            |slot| anchors[&slot],
        )
        .expect("the release outputs derive");
        for slot in slots {
            let registered = derive_bundle(slot)
                .custody
                .exit_outputs_hash()
                .expect("the bundle's hash");
            assert_eq!(expected.of(slot), Some(registered), "slot {slot}");
        }
        assert_eq!(expected.of(4), None, "a slot with no exit keys has no hash");
    }

    /// Only a sighted join whose hash differs from the seed's is named; a
    /// matching join is not, and neither is a slot the open derived no hash
    /// for (it is not judged).
    ///
    /// Red edit: compare with `==` in `ExpectedExitOutputs::differing`, and
    /// the matching join is named instead.
    #[test]
    fn only_a_join_with_another_hash_differs() {
        let hash = |byte| shekyl_types::ExitOutputsHash::from_bytes([byte; 32]);
        let row = |byte| shekyl_engine_state::BondSighting {
            height: shekyl_types::BlockHeight::from_raw(9),
            exit_outputs: hash(byte),
        };
        let expected = super::ExpectedExitOutputs::of_slots([(0, hash(1)), (1, hash(2))]);
        let rows = std::collections::BTreeMap::from([(0, row(1)), (1, row(7)), (5, row(7))]);
        assert_eq!(expected.differing(&rows), vec![1]);
        assert_eq!(expected.warn_differing(&rows, "test"), vec![1]);
    }

    /// The release admits a sighting that matches the seed, and a join the
    /// scan has not seen. A sighting of another hash is refused, and so is
    /// a slot the open derived no hash for. Red edit: compare with `==` in
    /// `ExitRegistration::sighting_matches`, and the other hash is admitted.
    #[test]
    fn a_sighted_join_with_another_hash_is_refused_and_an_unsighted_join_holds() {
        let hash = |byte| shekyl_types::ExitOutputsHash::from_bytes([byte; 32]);
        let reg = |expected, sighted| super::ExitRegistration { expected, sighted };
        assert_eq!(
            reg(Some(hash(1)), Some(hash(7))).sighting_matches(),
            Err(super::RegistrationRefusal::OtherOutputs)
        );
        assert_eq!(reg(Some(hash(1)), Some(hash(1))).sighting_matches(), Ok(()));
        assert_eq!(
            reg(Some(hash(1)), None).sighting_matches(),
            Ok(()),
            "a join not sighted yet is not this check's refusal"
        );
        assert_eq!(reg(Some(hash(1)), None).require_derived(), Ok(()));
        assert_eq!(
            reg(None, Some(hash(7))).require_derived(),
            Err(super::RegistrationRefusal::NoExpected)
        );
    }

    /// The membership check is `contains`, not an order-assuming
    /// `binary_search`: on a deserialized hint that lost its order (the
    /// corrupt-file / older-writer shape the phantom sweep also defends
    /// against) a re-sighted slot must not be inserted a second time.
    #[test]
    fn adopt_bond_sightings_never_duplicates_on_an_unsorted_hint() {
        let mut staking = shekyl_engine_state::StakingBlock::new(true, 3, vec![2, 0]);
        adopt_bond_sightings(&mut staking, &[sighting(2, 100)]);
        assert_eq!(
            staking.bonded_slots,
            vec![2, 0],
            "slot 2 is already a member — no duplicate, no reorder"
        );
    }

    /// O5 contract: an empty processed range must carry no sightings, and a
    /// sighting height outside the range is malformed.
    #[test]
    fn validate_bond_sightings_rejects_contract_violations() {
        let staking = staking_with_cached_slots(&[0]);
        let mut empty_range = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
        empty_range.bond_sightings.push(sighting(0, 5));
        assert!(matches!(
            validate_bond_sightings(&empty_range, &staking),
            Err(RefreshError::MalformedScanResult { .. })
        ));

        let mut out_of_range = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
        out_of_range.processed_height_range =
            shekyl_types::BlockHeight::from_raw(10)..shekyl_types::BlockHeight::from_raw(20);
        out_of_range.bond_sightings.push(sighting(0, 25));
        assert!(matches!(
            validate_bond_sightings(&out_of_range, &staking),
            Err(RefreshError::MalformedScanResult { .. })
        ));

        let mut ok = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
        ok.processed_height_range =
            shekyl_types::BlockHeight::from_raw(10)..shekyl_types::BlockHeight::from_raw(20);
        ok.bond_sightings.push(sighting(0, 15));
        assert!(validate_bond_sightings(&ok, &staking).is_ok());
    }

    /// A sighting whose slot is not in the probe cache is malformed — this
    /// bites against a producer (or test double) naming an unwatched slot,
    /// which would otherwise permanently raise the monotone cursor. It does
    /// NOT cover retired-slot re-adoption (arm #2 heals that at the next
    /// open; the cache may still hold the retired row).
    #[test]
    fn validate_bond_sightings_rejects_a_slot_not_in_the_probe_cache() {
        let staking = staking_with_cached_slots(&[0]);
        let mut unknown = ScanResult::empty_at(shekyl_types::BlockHeight::from_raw(1), None);
        unknown.processed_height_range =
            shekyl_types::BlockHeight::from_raw(10)..shekyl_types::BlockHeight::from_raw(20);
        unknown.bond_sightings.push(sighting(999, 15));
        let err = validate_bond_sightings(&unknown, &staking).expect_err("unknown slot");
        match err {
            RefreshError::MalformedScanResult { reason } => {
                assert!(reason.contains("persona_id_cache"), "got {reason:?}");
            }
            other => panic!("expected MalformedScanResult, got {other:?}"),
        }
    }

    /// One transaction carrying a single bond post of `kind` for persona
    /// `id` — the watch reads only the input.
    fn bond_tx(
        id: shekyl_types::PCanonicalId,
        kind: shekyl_wire::transaction::BondPostKind,
    ) -> shekyl_wire::transaction::Transaction {
        use shekyl_wire::transaction::{BondPost, Transaction, TxPrefix};
        use shekyl_wire::{Ct, CtBase, Holdings};
        Transaction {
            prefix: TxPrefix {
                unlock_time: TxPrefix::NO_UNLOCK_TIME,
                inputs: vec![shekyl_wire::Input::BondPost(Box::new(BondPost {
                    hybrid_public_key: Vec::new(),
                    p_canonical_id: id,
                    kind,
                    holdings: Holdings::CompleteTree,
                    bonded_total_atomic: 1_000,
                    bond_credit: 1_000,
                    bond_debit: 0,
                }))],
                outputs: vec![],
                extra: vec![],
            },
            ct: Ct::Null(CtBase {
                enc_amounts: vec![],
                enc_labels: vec![],
                commitments: vec![],
            }),
        }
    }

    /// A JoinMarket (`post_kind` 5, what the wallet's own builder emits) is
    /// a sighting. The recorded byte is the wire's and the filter is the
    /// wire crate's JoinMarket predicate, so the wallet cannot build a post
    /// it then fails to recognize. A Release, the retired keyless byte (0)
    /// and the two refused bytes (3, 4) are not sightings.
    ///
    /// Red edit: compare `obs.post_kind` to `0` in `sightings_in` — the
    /// byte a JoinMarket had before the receipt key became mandatory — and
    /// the wallet's own bond stops sighting.
    #[test]
    fn a_join_market_sights_and_nothing_else_does() {
        use shekyl_wire::transaction::{BondPostKind, BOND_POST_KIND_JOINMARKET};
        let id = shekyl_types::PCanonicalId::from_bytes([0x4B; 32]);
        let watch = std::collections::BTreeMap::from([(id, 7u32)]);
        let height = shekyl_types::BlockHeight::from_raw(42);
        let join = BondPostKind::JoinMarket {
            bond_spend_pk: Vec::new(),
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5C; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
            ),
            endpoint: [0xEE; 32],
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0xE0; 32]),
        };
        assert_eq!(BOND_POST_KIND_JOINMARKET, 5);
        assert_eq!(super::post_kind_byte(&join), BOND_POST_KIND_JOINMARKET);
        let tx = bond_tx(id, join);
        let observed: Vec<_> = super::bond_post_observations(&tx).collect();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].post_kind, 5, "the recorded byte is the wire's");
        let sighted: Vec<_> = super::sightings_in(&tx, height, &watch).collect();
        assert_eq!(sighted.len(), 1);
        assert_eq!(sighted[0].slot, 7);
        assert_eq!(sighted[0].block_height, height);
        assert_eq!(
            sighted[0].exit_outputs,
            shekyl_types::ExitOutputsHash::from_bytes([0xE0; 32]),
            "the sighting carries the hash the post registered"
        );

        // `Other(0)` is not a value the wire reads; it stands here for the
        // byte, which no filter may take for a JoinMarket any more.
        for tag in [0u8, 1, 2, 3, 4, 6, 0x7F] {
            let tx = bond_tx(id, BondPostKind::Other(tag));
            assert_eq!(super::post_kind_byte(&BondPostKind::Other(tag)), tag);
            assert_eq!(
                super::sightings_in(&tx, height, &watch).count(),
                0,
                "post_kind {tag} is not a JoinMarket"
            );
        }
    }

    /// A release is known by a bond input of the release kind for a watched
    /// persona, and by nothing else (`STS-F18`): a join of the same
    /// persona, any other kind, a release of a persona the wallet does not
    /// watch and a transaction with no bond input name no slot, whatever
    /// their outputs pay.
    ///
    /// Red edit: drop the kind comparison in `release_slots_in`, and the
    /// join names the slot.
    #[test]
    fn a_release_is_known_by_its_bond_input_and_nothing_else() {
        use shekyl_wire::transaction::BondPostKind;
        let id = shekyl_types::PCanonicalId::from_bytes([0x4B; 32]);
        let stranger = shekyl_types::PCanonicalId::from_bytes([0x4C; 32]);
        let watch = std::collections::BTreeMap::from([(id, 7u32)]);
        let release = shekyl_archival_retention::BondPostKind::Release as u8;
        let slots = |tx: &shekyl_wire::transaction::Transaction| -> Vec<u32> {
            super::release_slots_in(tx, &watch).collect()
        };

        assert_eq!(slots(&bond_tx(id, BondPostKind::Other(release))), [7]);

        let join = BondPostKind::JoinMarket {
            bond_spend_pk: Vec::new(),
            receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
                [0x5C; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
            ),
            endpoint: [0xEE; 32],
            exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0; 32]),
        };
        assert!(slots(&bond_tx(id, join)).is_empty());
        for tag in [0u8, 1, 3, 4, 6, 0x7F] {
            assert_ne!(tag, release);
            assert!(
                slots(&bond_tx(id, BondPostKind::Other(tag))).is_empty(),
                "post_kind {tag} is not a release"
            );
        }
        assert!(slots(&bond_tx(stranger, BondPostKind::Other(release))).is_empty());

        let mut no_bond_input = bond_tx(id, BondPostKind::Other(release));
        no_bond_input.prefix.inputs = vec![shekyl_wire::Input::Gen(0)];
        assert!(slots(&no_bond_input).is_empty());
    }
}
