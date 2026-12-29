// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The GF-4b rung-1 classifier [`run_dual_extractor`](super::run_dual_extractor)
//! consults: which of our persona slots' own emission vin a transaction
//! carries. Split from `scan_step.rs` by workflow (`check_engine_decomposition.sh`).

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_retention::{p_canonical_id_from_hybrid_pubkey, ArchivalRewardEmissionVin};
#[cfg(doc)]
use shekyl_engine_state::pscan_state::MintLineageOutput;
use shekyl_network::NameId;
use shekyl_types::{PCanonicalId, TxHash};
use shekyl_wire::{transaction::Input, BoundTx};

/// GF-4b rung-1 classifier (C-1, `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §5
/// item 2): per tx, the set of *our* persona slots whose **own** emission
/// vin the tx carries — the structural proof that lifts the tx's recovered
/// outputs to [`MintLineageOutput::EmissionReward`]. Public data only: an
/// emission vin is on-chain cleartext, and its `p_pubkey → p_canonical_id`
/// derivation ([`p_canonical_id_from_hybrid_pubkey`], the §6.1 rule) is the
/// same one the bond post published, so no secret is touched.
///
/// **Lazy, memoized per tx — hot-path economics.** Parsing an emission vin
/// allocates its proof blob, work-claim rows, and two canonical-length auth
/// vectors, then hashes a ~4 KiB hybrid pubkey — and the verdict is only
/// ever consulted for a tx that recovered one of OUR outputs (rare). An
/// eager per-block pre-pass would pay that parse for every emission vin on
/// chain, scaling every wallet's full P-scan with chain-wide claim volume.
/// [`Self::contains`] therefore parses on first query per tx and memoizes;
/// unqueried txs cost one 32-byte hash→index map entry.
///
/// **Fail-toward-forbidden (GF4b-4), enforced by what does *not* classify.**
/// A tx yields a slot only when *all* of the following hold; each failure
/// yields the empty set, so the caller's classification defaults the output
/// to rung 3 (`ExternalTransfer`):
///
/// - **The blob parses under the archival-retention reader** —
///   [`ArchivalRewardEmissionVin::read`], the crate that *is* the Rust
///   validator for this wire (`shekyl-wire` deliberately carries the vin as
///   an opaque blob; the C++ posture). The reader enforces the §8.0.2
///   structural invariants inline as it parses (canonical key/sig lengths,
///   epoch bounds/ordering, amount positivity, proof-size bounds), so
///   "parses" here means *structurally valid*, not merely "bytes read".
/// - **The parse consumed the blob exactly.** `read` alone stops at the last
///   field; a blob with trailing bytes is not the canonical encoding of the
///   vin it fronts, so it is not a structural proof. Same exact-parse
///   discipline as `read_payload_exact`, applied at this consumption site.
/// - **The derived `p_canonical_id` is one of ours** — a foreign emission vin
///   proves someone *else's* claim, never ours.
/// - **The tx's hash is present** in the positionally-paired
///   `transaction_hashes` — a hash-less tx cannot be keyed, so its outputs
///   cannot be lifted (the same under-classify posture as the bond-post
///   pre-pass; upstream, the scanner refuses a mispaired block outright and
///   the caller's debug tripwire catches it in test builds, so this arm is
///   the innermost of three defenses).
///
/// A misclassification in this direction can only *exclude* a safe output
/// from backing eligibility, never admit an unsafe one (GF4b-4's acceptance
/// criterion for this arm).
pub(super) struct OwnEmissionSlots<'a> {
    transactions: &'a [BoundTx],
    known_personas: &'a BTreeMap<PCanonicalId, u32>,
    /// The personas' network's `name_id`, which a vin's persona id is
    /// framed under.
    name: &'a NameId,
    /// Positionally-paired hash → tx index (32-byte copies only; built
    /// without touching any vin blob).
    idx_by_hash: BTreeMap<TxHash, usize>,
    /// Computed verdicts: an entry present means "parsed" (possibly empty).
    memo: BTreeMap<TxHash, BTreeSet<u32>>,
}

impl<'a> OwnEmissionSlots<'a> {
    pub(super) fn new(
        transactions: &'a [BoundTx],
        transaction_hashes: &'a [TxHash],
        known_personas: &'a BTreeMap<PCanonicalId, u32>,
        name: &'a NameId,
    ) -> Self {
        Self {
            transactions,
            known_personas,
            name,
            idx_by_hash: transaction_hashes
                .iter()
                .enumerate()
                .map(|(j, h)| (*h, j))
                .collect(),
            memo: BTreeMap::new(),
        }
    }

    /// Whether `tx_hash`'s tx carries `slot`'s own emission vin — parsing
    /// (and memoizing) that one tx's emission vins on first query.
    pub(super) fn contains(&mut self, tx_hash: TxHash, slot: u32) -> bool {
        if let Some(slots) = self.memo.get(&tx_hash) {
            return slots.contains(&slot);
        }
        let mut slots = BTreeSet::new();
        if let Some(&j) = self.idx_by_hash.get(&tx_hash) {
            for input in &self.transactions[j].tx().prefix.inputs {
                let Input::ArchivalRewardEmission { canonical_bytes } = input else {
                    continue;
                };
                let mut r = canonical_bytes.as_slice();
                let Ok(vin) = ArchivalRewardEmissionVin::read(&mut r) else {
                    continue; // unparseable → no lift → rung 3
                };
                if !r.is_empty() {
                    continue; // trailing bytes → not canonical → rung 3
                }
                let id = p_canonical_id_from_hybrid_pubkey(self.name, &vin.p_pubkey);
                if let Some(s) = self.known_personas.get(&id) {
                    slots.insert(*s);
                }
            }
        }
        let contained = slots.contains(&slot);
        self.memo.insert(tx_hash, slots);
        contained
    }
}
