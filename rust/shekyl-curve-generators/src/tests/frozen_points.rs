// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Frozen-hex KAT on the **derived** generator points.
//!
//! These generators are genesis-frozen: the FCMP++ membership/range proofs are
//! verified against exactly these points, so any drift silently changes which
//! proofs are valid — a consensus corruption that compiles clean. The Bulletproof
//! generator tables are *varint-derived* (`BulletproofGenerators::new` feeds
//! `shekyl_curve_io::write_varint(&i, …)` into each generator's hash preimage), so this
//! KAT is what backstops the `shekyl-curve-io` serialization layer:
//! a future "tidy-up" of the varint utility that shifts its output would move these
//! points, and only a release-running assertion on the points themselves catches it.
//!
//! The pre-existing coverage does **not** do this:
//! - [`super::test_vectors`] pins `biased_hash_to_point` (the function, against the
//!   Monero `tests.txt` vectors), not the derived tables.
//! - [`super::single_and_multithreaded_generators`] asserts the single- and
//!   multi-threaded builders agree — but both call the same `write_varint`, so a
//!   varint shift drifts both together and the assert stays green.
//! - The only point-equality in the builder is a `debug_assert`, compiled out in
//!   release.
//!
//! This is a plain `#[test]` (not a `debug_assert`): it runs and asserts in release.
//! If a toolchain/dependency bump legitimately re-derives a point, regenerate these
//! constants in the same PR and justify the change against the genesis freeze.

use group::GroupEncoding;
use sha3::{Digest, Keccak256};

use shekyl_helioselene::{Helios, Selene};

use crate::{
    BulletproofGenerators, FcmpGenerators, H_pow_2, FCMP_PLUS_PLUS_U, FCMP_PLUS_PLUS_V, H,
    HELIOS_HASH_INIT, PQC_LEAF_COMMITMENT_G_K, PQC_LEAF_COMMITMENT_G_K_TABLE,
    PQC_LEAF_COMMITMENT_J, PQC_LEAF_COMMITMENT_J_TABLE, SELENE_HASH_INIT, T,
};

fn ed_hex(p: &curve25519_dalek::EdwardsPoint) -> String {
    hex::encode(p.compress().to_bytes())
}

/// Keccak-256 over the concatenated compressed bytes of a Bulletproof generator
/// table (`G` then `H`), built with the genesis DST `prefix`.
fn bp_digest(prefix: &'static [u8]) -> String {
    let g = BulletproofGenerators::new(prefix);
    let mut h = Keccak256::new();
    for p in &g.G {
        h.update(p.compress().to_bytes());
    }
    for p in &g.H {
        h.update(p.compress().to_bytes());
    }
    hex::encode(h.finalize())
}

/// Keccak-256 over an FCMP generator set (`g, h, g_bold, h_bold`).
fn fcmp_digest<C>(gens: &FcmpGenerators<C>) -> String
where
    C: shekyl_ciphersuite::Ciphersuite,
    C::G: GroupEncoding<Repr = [u8; 32]>,
{
    let mut h = Keccak256::new();
    h.update(gens.generators.g().to_bytes());
    h.update(gens.generators.h().to_bytes());
    for p in gens.generators.g_bold_slice() {
        h.update(p.to_bytes());
    }
    for p in gens.generators.h_bold_slice() {
        h.update(p.to_bytes());
    }
    hex::encode(h.finalize())
}

#[test]
fn frozen_singletons() {
    assert_eq!(
        ed_hex(&H),
        "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94",
        "Pedersen amount generator H moved"
    );
    assert_eq!(
        ed_hex(&T),
        "61b736ce93b62a3d3778ab204da85d3b4cdc07250f5da7e3df2629928134d526",
        "key-image blinding generator T moved"
    );
    assert_eq!(
        ed_hex(&FCMP_PLUS_PLUS_U),
        "506b23f6d6e530997abcacc6fd347734b14c2bd79bea00eeb04857e8eadd1a8a",
        "FCMP++ generator U moved"
    );
    assert_eq!(
        ed_hex(&FCMP_PLUS_PLUS_V),
        "6935f413f83109138a7a14b409552d3b76d88fca81bb5927e9a1e130cdfe29f9",
        "FCMP++ generator V moved"
    );
    // PL-D3 (2026-09-14): the PQC leaf-commitment generators, NUMS from their
    // frozen DSTs; a moved point silently changes which spends are valid.
    assert_eq!(
        ed_hex(&PQC_LEAF_COMMITMENT_G_K),
        "4b0a97c470e3346aa84bf505ff2d5812bb67823841e201404dbc969578ed01bd",
        "PQC leaf-commitment key generator G_k moved"
    );
    assert_eq!(
        ed_hex(&PQC_LEAF_COMMITMENT_J),
        "ce50952ec0eb88a68a5ae4dc2c81b6f0eb1490e91c79b4dd0c3f3bcc7ebbcc68",
        "PQC leaf-commitment blind generator J moved"
    );
    // Pairwise distinct from every Ed25519 generator the proofs use.
    let all = [
        ed_hex(&H),
        ed_hex(&T),
        ed_hex(&FCMP_PLUS_PLUS_U),
        ed_hex(&FCMP_PLUS_PLUS_V),
        ed_hex(&PQC_LEAF_COMMITMENT_G_K),
        ed_hex(&PQC_LEAF_COMMITMENT_J),
    ];
    let distinct: std::collections::HashSet<&String> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        all.len(),
        "generators must be pairwise distinct"
    );
    assert_eq!(
        hex::encode(HELIOS_HASH_INIT.to_bytes()),
        "139352002b5c2011a636f8cfa1c14c1f93510c8054929578c44b69638f7c070d",
        "Helios hash-init generator moved"
    );
    assert_eq!(
        hex::encode(SELENE_HASH_INIT.to_bytes()),
        "8681759fee95c1c97169b8d1476cfab7da101edef5932cf03053ae56f7081d07",
        "Selene hash-init generator moved"
    );
}

/// The precomputed fixed-base tables are pinned to their frozen points:
/// table-mul must equal plain point-mul for a nonzero scalar. This bites if a
/// table is ever built from (or edited to) a different point than the frozen
/// generator it names; it does NOT re-pin the points themselves — that is
/// [`frozen_singletons`].
#[test]
fn leaf_commitment_tables_match_their_points() {
    let s = curve25519_dalek::Scalar::from(0xd3d3_d3d3_d3d3_d3d3u64);
    assert_ne!(s, curve25519_dalek::Scalar::ZERO);
    assert_eq!(
        &*PQC_LEAF_COMMITMENT_G_K_TABLE * &s,
        *PQC_LEAF_COMMITMENT_G_K * s,
        "G_k table drifted from the frozen G_k point"
    );
    assert_eq!(
        &*PQC_LEAF_COMMITMENT_J_TABLE * &s,
        *PQC_LEAF_COMMITMENT_J * s,
        "J table drifted from the frozen J point"
    );
}

#[test]
fn frozen_h_pow_2_head() {
    // The first four entries of the amount-bit table H * 2^i.
    let expected = [
        "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94",
        "8faa448ae4b3e2bb3d4d130909f55fcd79711c1c83cdbccadd42cbe1515e8712",
        "12a7d62c7791654a57f3e67694ed50b49a7d9e3fc1e4c7a0bde29d187e9cc71d",
        "789ab9934b49c4f9e6785c6d57a498b3ead443f04f13df110c5427b4f214c739",
    ];
    for (i, want) in expected.iter().enumerate() {
        assert_eq!(ed_hex(&H_pow_2()[i]), *want, "H_pow_2[{i}] moved");
    }
}

#[test]
fn frozen_bulletproof_tables() {
    // Varint-derived tables — the direct backstop for the io/curve-io varint.
    assert_eq!(
        bp_digest(b"bulletproof"),
        "7cff383078801a697f3f0a6f49322b9a10c06abc50a1425477d97214a64b8144",
        "Bulletproof generator table moved"
    );
    assert_eq!(
        bp_digest(b"bulletproof_plus"),
        "1889356594fef8a7d84eb3eabdce1d5d763bdfbc73a178e3718035f075dbe9cc",
        "Bulletproof+ generator table moved"
    );
}

/// The table lengths the two digests below were pinned at, before the tables
/// were sized to the protocol's need (`ICD-R2`). A record of the pin, not a
/// protocol limit.
const PINNED_SELENE_GENERATORS: usize = 65_536;
const PINNED_HELIOS_GENERATORS: usize = 32_768;

/// The production table is exactly the first part of `long`.
fn assert_is_prefix<C>(production: &FcmpGenerators<C>, long: &FcmpGenerators<C>, what: &str)
where
    C: shekyl_ciphersuite::Ciphersuite,
    C::G: GroupEncoding<Repr = [u8; 32]> + PartialEq,
{
    let (table, pinned) = (&production.generators, &long.generators);
    assert!(table.g() == pinned.g(), "{what}: g moved");
    assert!(table.h() == pinned.h(), "{what}: h moved");
    let n = table.g_bold_slice().len();
    assert!(
        n < pinned.g_bold_slice().len(),
        "{what}: not a shorter table"
    );
    assert!(
        table.g_bold_slice() == &pinned.g_bold_slice()[..n],
        "{what}: g_bold is not a prefix"
    );
    assert!(
        table.h_bold_slice() == &pinned.h_bold_slice()[..n],
        "{what}: h_bold is not a prefix"
    );
}

/// The derivation is the one the digests were pinned on, and the production
/// tables are prefixes of it. The long tables come from the **production**
/// derivation at a larger length, so the unchanged digests speak for the code
/// that builds the shipped tables. A proof uses the first `n` generators, so
/// a prefix changes nothing a proof can see.
#[test]
fn frozen_fcmp_tables() {
    let helios = FcmpGenerators::<Helios>::new_internal(PINNED_HELIOS_GENERATORS);
    let selene = FcmpGenerators::<Selene>::new_internal(PINNED_SELENE_GENERATORS);
    assert_eq!(
        fcmp_digest(&helios),
        "a34f6eedcdaf2e182366f8a39cbfb547948b16e32abab03e5d7225a49df9d71d",
        "FCMP Helios generator table moved"
    );
    assert_eq!(
        fcmp_digest(&selene),
        "962475d4395396be7196a15581ea57b5a2cbd5a8f15cb451c467447a25b7ca3e",
        "FCMP Selene generator table moved"
    );
    let shipped_helios = FcmpGenerators::<Helios>::new();
    let shipped_selene = FcmpGenerators::<Selene>::new();
    assert_eq!(
        shipped_helios.generators.g_bold_slice().len(),
        crate::FCMP_HELIOS_GENERATORS
    );
    assert_eq!(
        shipped_selene.generators.g_bold_slice().len(),
        crate::FCMP_SELENE_GENERATORS
    );
    assert_is_prefix(&shipped_helios, &helios, "Helios");
    assert_is_prefix(&shipped_selene, &selene, "Selene");
}
