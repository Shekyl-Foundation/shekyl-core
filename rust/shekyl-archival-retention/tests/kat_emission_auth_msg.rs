// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Pinned known-answer vectors for the emission-vin consensus surfaces
//! (`EMISSION_AUTH_MSG_V1`): the two role auth digests (`auth_msg`, the R1.A
//! `emission_auth_msg` inventory under the Q1 role customizations) and the
//! serialized wire bytes of the same fixture vin.
//!
//! Differential tests (stability / role-separation / non-replay) cannot catch a
//! refactor that changes the digest *for both roles at once* — field reordering,
//! a framing-width change, a customization edit, or an XOF-read change all keep
//! the differential suite green while silently forking the consensus digest.
//! These absolute pins are the tripwire (`30-cryptography.mdc`: "vectors define
//! consensus and cannot drift silently"; same discipline as
//! `kat_p_canonical_id_cross_check.rs` / `ARCHIVAL_P_DERIVE_V2`).
//!
//! The pinned hexes mirror `docs/test_vectors/EMISSION_AUTH_MSG_V1/vectors.json`.
//! A deliberate digest/wire-format change (pre-genesis only!) must regenerate
//! that corpus and update these constants in lockstep; the lockstep is the
//! tripwire.
//!
//! **Regenerated for the D1 micro-precision fix** (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`
//! F-E): the auth customizations bumped `-v1 → -v2` because the digested
//! work-claim entries changed meaning (scarcity-milli → scarcity-micro), so both
//! role digests moved.
//!
//! **The corpus *name* is historical.** `EMISSION_AUTH_MSG_V1` is a directory
//! label fixed at the corpus's birth; the **active customizations are `-v2`**.
//! The path was deliberately not renamed — renaming it would churn every
//! reference for no tripwire benefit — so read `V1` as "corpus rev 1", never as
//! "customization v1".
//!
//! **Regenerated for `PL-D3` (2026-09-14, `FCMP_SPEND_LINKABILITY.md` §6.2,
//! round-doc ruling 9):** the vin's `pqc_pk_hash` field left the wire (the
//! backing leaf's binding is the membership-only proof's in-circuit opening),
//! so `EXPECTED_WIRE_LEN` (10 933 → 10 901) and `EXPECTED_WIRE_DIGEST_HEX`
//! moved; both role digests are unchanged because the auth message never
//! framed that field.
//!
//! **What "values unchanged" does and does not mean.** The fixture's scarcity
//! numbers are **retained operands**, not micro-unit recomputes: the same
//! integers are now *interpreted* as micro where they were milli, which is why
//! the wire bytes — and `EXPECTED_WIRE_LEN` / `EXPECTED_WIRE_DIGEST_HEX` — did
//! not move and the only movement is the isolated `-v2` auth change. They are
//! **not** the ×1000-scaled values a physical micro recompute would produce
//! (other fixtures *were* rescaled where their arithmetic is under test). Holding
//! the operands fixed is deliberate: it keeps the wire digest a stable tripwire
//! so an unintended *format* change cannot hide behind an intended *semantic*
//! one.

use shekyl_archival_retention::hash::{cshake256_32, cshake256_64};
use shekyl_archival_retention::{
    ArchivalRewardEmissionVin, EmissionAuthRole, HoldingsDescriptor, HoldingsKind,
    MembershipOnlyBacking, RewardCommit, ShardSet, ShardWorkEntry, WorkEpochClaim,
    EMISSION_AUTH_BACKING, EMISSION_AUTH_CLAIM,
};
use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
use shekyl_network::Network;
use shekyl_types::TxSignableHash;

/// The vector file, read whole: the framed inventory and the per-network
/// role digests are pinned there, where `scripts/kat/emission_auth_msg_oracle.py`
/// recomputes each digest independently.
const VECTORS: &str = include_str!("../../../docs/test_vectors/EMISSION_AUTH_MSG_V1/vectors.json");

/// Expected serialized wire length of the fixture vin.
const EXPECTED_WIRE_LEN: usize = 10_901;
/// Expected `cshake256_32("shekyl/emission-wire-kat-v1", wire_bytes)` of the
/// fixture vin's full serialization (tag included) — pins the wire layout.
const EXPECTED_WIRE_DIGEST_HEX: &str =
    "5ae6e93b35c690fc9c08cf95aa5448a3ac0010a8d73ba552285209b335b6f357";

/// Fully deterministic fixture — every byte fixed, no RNG, so the vectors are
/// reproducible from this source alone.
fn fixture_vin() -> ArchivalRewardEmissionVin {
    ArchivalRewardEmissionVin {
        p_pubkey: vec![0x5A; SINGLE_KEY_CANONICAL_LEN],
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![7, 42]).unwrap(),
        },
        settlement_epochs: vec![11, 12, 15],
        work_claim: vec![
            WorkEpochClaim {
                epoch: 11,
                shard_entries: vec![
                    ShardWorkEntry {
                        shard_id: 7,
                        serve_credit_bit: true,
                        scarcity_micro: 850,
                    },
                    ShardWorkEntry {
                        shard_id: 42,
                        serve_credit_bit: false,
                        scarcity_micro: 0,
                    },
                ],
            },
            WorkEpochClaim {
                epoch: 12,
                shard_entries: vec![ShardWorkEntry {
                    shard_id: 7,
                    serve_credit_bit: true,
                    scarcity_micro: 1_000,
                }],
            },
            WorkEpochClaim {
                epoch: 15,
                shard_entries: vec![],
            },
        ],
        backing: MembershipOnlyBacking {
            proof: vec![0xEE; 64],
            pseudo_out: [0x22; 32],
            backing_pubkey: vec![0xB2; SINGLE_KEY_CANONICAL_LEN],
            tree_depth: 3,
        },
        // Strictly positive per ARCHIVAL_REWARD_GATE_M1.md §2.3 wire
        // positivity (the pre-gate corpus carried a trailing 0; the vectors
        // were regenerated in lockstep at the gate's implementation PR).
        reward_amount_plain: vec![1_000_000, 2_000_000, 3_000_000],
        auth_backing: vec![0xC3; SINGLE_SIG_CANONICAL_LEN],
        auth_claim: vec![0xD4; SINGLE_SIG_CANONICAL_LEN],
    }
}

fn fixture_commits() -> Vec<RewardCommit> {
    vec![RewardCommit {
        commitment: [0x55; 32],
        amount_plain: 3_000_000,
        one_time_key: [0x66; 32],
    }]
}

/// The fixture's field 8: a stand-in `tx_signable` (the message is over its
/// 32 bytes, whatever transaction produced them).
const FIXTURE_TX_SIGNABLE: TxSignableHash = TxSignableHash::from_bytes([0x42; 32]);

#[test]
fn emission_auth_msg_matches_pinned_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
    let vin = fixture_vin();
    let commits = fixture_commits();

    assert_eq!(
        vectors["customizations"]["backing"].as_str(),
        std::str::from_utf8(EMISSION_AUTH_BACKING.customization()).ok(),
        "the file's backing customization is the code's"
    );
    assert_eq!(
        vectors["customizations"]["claim"].as_str(),
        std::str::from_utf8(EMISSION_AUTH_CLAIM.customization()).ok(),
        "the file's claim customization is the code's"
    );

    // Each network's framed inventory (fields 1-9), the part after the
    // network id: field 1 is the persona's id under the network's name.
    let pinned_framed = &vectors["expected"]["auth_msg_framed_by_network"];
    for net in Network::ALL {
        let framed = vin
            .auth_msg_framed(&net.name_id(), &commits, &FIXTURE_TX_SIGNABLE)
            .expect("fixture is valid");
        assert_eq!(
            pinned_framed[net.name()].as_str(),
            Some(hex::encode(&framed).as_str()),
            "{net} framed inventory moved — consensus fault unless a deliberate \
             pre-genesis format bump regenerated EMISSION_AUTH_MSG_V1"
        );
    }

    // Each network's two digests, as the oracle computes them: the
    // envelope frame of the fields under the id, 64 bytes (NI-F11; the
    // signing envelope §2.2, §2.7).
    let pinned = &vectors["expected"]["auth_msgs_by_network"];
    let mut seen = Vec::new();
    for net in Network::ALL {
        let network = net.chain_network();
        for (role, key) in [
            (EmissionAuthRole::Backing, "backing"),
            (EmissionAuthRole::Claim, "claim"),
        ] {
            let digest = vin
                .auth_msg(&network, &commits, &FIXTURE_TX_SIGNABLE, role)
                .expect("fixture is valid");
            assert_eq!(
                pinned[net.name()][key].as_str(),
                Some(hex::encode(digest).as_str()),
                "{net} {key} auth digest moved — consensus fault unless a \
                 deliberate pre-genesis format bump regenerated EMISSION_AUTH_MSG_V1"
            );
            seen.push(digest);
        }
    }
    let count = seen.len();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), count, "two networks or roles share a digest");
}

/// The id is load-bearing: the same framed fields hashed without it are no
/// network's digest. Fails if the 16 bytes are ever dropped from the input.
#[test]
fn the_digest_without_the_network_id_is_not_pinned() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors parse");
    for net in Network::ALL {
        let framed = fixture_vin()
            .auth_msg_framed(&net.name_id(), &fixture_commits(), &FIXTURE_TX_SIGNABLE)
            .expect("fixture is valid");
        let bare = hex::encode(cshake256_64(EMISSION_AUTH_CLAIM.customization(), &framed));
        let pinned = vectors["expected"]["auth_msgs_by_network"][net.name()]["claim"]
            .as_str()
            .unwrap_or_else(|| panic!("{net}: no claim digest pinned"));
        assert_ne!(
            pinned, bare,
            "{net}: the pinned digest does not depend on the network id"
        );
    }
}

#[test]
fn emission_wire_bytes_match_pinned_vector() {
    let wire = fixture_vin().serialize().expect("fixture is valid");
    assert_eq!(
        wire.len(),
        EXPECTED_WIRE_LEN,
        "fixture wire length moved — wire-format change"
    );
    assert_eq!(
        hex::encode(cshake256_32(b"shekyl/emission-wire-kat-v1", &wire)),
        EXPECTED_WIRE_DIGEST_HEX,
        "fixture wire digest moved — wire-format change to the frozen 0x04 vin"
    );
}
