// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! SA-3b intra-mechanism domain distinctness.
//!
//! Reads the single-source registry (`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv`)
//! and asserts that, **within each mechanism**, no two distinct signing/derivation
//! contexts share the same domain identity.
//!
//! Why per-mechanism, not a flat 80-way test: a domain-separation collision only
//! matters between two contexts that feed the *same* primitive. Every domain seam
//! in the tree feeds exactly one mechanism (cSHAKE customization, HKDF salt+info,
//! FROST transcript label, Blake2b DST, keccak/schnorr challenge DST, or the
//! SHA3-256 micro-bucket), so `b"shekyl-kem-v1"` (an HKDF salt) and a cSHAKE
//! customization that happened to share bytes could never collide — they are
//! never hashed by the same construction. A flat all-pairs distinctness assertion
//! would be a category error (and would spuriously flag the legitimate
//! cross-mechanism reuse of `b"nonce"`).
//!
//! The distinctness IDENTITY is the registry `key` column, defaulting to the
//! literal, **decoded to bytes** before comparison: registry spellings are
//! source-faithful (the CI gate greps them verbatim at the defining site), so
//! `b"A"` and `b"\x41"` — identical domains — may legitimately be spelled
//! differently, and comparing spellings would let a real same-mechanism
//! collision hide behind escape encoding. Mechanism 2 (HKDF) is keyed by
//! `salt|info`, because a derivation's
//! separation comes from the (salt, info) pair, not the info alone: the three
//! shared info labels (`shekyl-ed25519-spend/-view/-ml-kem-768`) appear as both a
//! const (composed `salt_for` salt) and the harness fixture wallet's inline
//! `fixture_expand` (fixed `shekyl-master-derive-v1` salt, test-only) —
//! legitimately distinct derivations that a
//! bare-info test would wrongly report as a collision, and which SA-3b is NOT
//! permitted to "fix" (it mutates zero domain values).
//!
//! `test-only` rows are the segregation census: domains minted by test/bench
//! code. They are excluded from production distinctness (test-vs-test collisions
//! are legitimate) but must never equal a production identity in the same
//! mechanism — a test-minted artifact would otherwise verify against the
//! production context (cross-context replay of test artifacts).
//!
//! The per-mechanism census counts are pinned HERE and nowhere else: the TSV
//! section headers carry no counts, and the CBOM / SIGNATURE_ALIGNMENT copies
//! are dated snapshots that defer to this pin. A registry row silently vanishing
//! (which row-presence in the CI gate cannot see — it iterates the rows that
//! exist) fails the census pin instead.
//!
//! This test is the collision-catcher; the CI gate
//! (`scripts/ci/domain_registry_gate.sh`) is the drift-closer for *registered*
//! rows (row-presence + const binding + entry-point count-pins on mech 1/3 +
//! frozen-doc cross-check). Together they keep the registry honest against the
//! code without publishing any security constant. Completeness for mech 2/4/5/6
//! (new unregistered domains) is a review duty — see the gate header and CBOM §3.

use std::collections::{HashMap, HashSet};

#[path = "support/registry_parse.rs"]
mod registry_parse;

use registry_parse::{parse_rows, Row};

const REGISTRY: &str = include_str!("../../../docs/design/CRYPTO_DOMAIN_REGISTRY.tsv");

/// Pinned census: (mech, shekyl-live rows, frozen-inherited rows). Update when
/// a row is deliberately added/removed — the failure message names the drift.
/// The CBOM table (docs/CRYPTOGRAPHIC_INVENTORY.md §3) is a dated snapshot of
/// these numbers.
const PRODUCTION_PINS: [(&str, usize, usize); 7] = [
    ("1", 64, 0), // the serving socket's cutover (SH-7): +1 (serve-socket-name-v1, the persona's serving socket name); the OKC-Q1 build slice 2 (OKC-D2): net 0 (pqc-leaf-record-v1 became -v2 in place, binding the recipient's claim anchor and the amount); the OKC-Q1 build slice 5 (OKC-D3): +1 (multisig-claim-anchor-v1, a group's claim anchor, a NameDomain); the tables digest v2 (#2061): net 0 (chain-store/tables-digest/v1 replaced by -v2, which leaves out empty tables and schema_version); the OKC-Q1 build slice 1 (OKC-D2): +1 (claim-anchor-v1, an account's claim anchor, a NameDomain); the staking service slice 1 (STS-Q12): +1 (release-exit-outputs-v1, the hash a bond post registers for its release's two outputs); armored proofs (Rick, 2026-12-18): +2 (tx-proof-ck-v1, reserve-proof-ck-v1, each proof kind's armor checksum); CF-4b: +1 (chain-store/tables-digest/v1, the store's every-table digest a trace carries at each indexed event); WSS-Q16: +1 (shard-rows-digest-v1); multisig E′ slice 3 PR-B (R-6): +2 (multisig-envelope-v1, the sender's frame; multisig-envelope-scheme-v1, its scheme domain); the serve-credit input (SO-D12 4b C7): -4 (archival-serve-challenge-leaf-v2, archival-serve-challenge-fire-v1, archival-serve-credit-response-v1, archival-serve-credit-scheme-v1); the identity pass path and the attestation record (SO-D12 4b C7): -2 (archival-attestation-scheme-v3, archival-attestation-root-v1); multisig E′ slice 1 (R-3): +1 (multisig-key-hash-v1); no retired rows before genesis: -2 (archival-serve-credit-batch-v1, archival-witness-carrier-scheme-v1; the test-only archival-serve-challenge-leaf-v1 went too); proofs on the envelope: +4 (tx-proof-outbound-v1, tx-proof-inbound-v1, reserve-proof-message-v1, reserve-proof-dleq-context-v1); message signing on the envelope: -1 (msg-hash-v1 retired; msg-sign-v1 became -v2 in place); the signing envelope §2.2: +1 (tx-signable-v1; fcmp-spend-signing-v1 became -v2 in place); NI-Q4: +1 (fcmp-spend-signing-v1); network name: +1 (network-name-v1, the signing envelope §2.6); support stream: +2 (archival-support-draw-v1, archival-support-challenge-nonce-v1); SO-D12 increment 2: +1 (archival-drawable-epoch-v1); FCMP++ batch weights (R3): +2 (fcmp-pp-batch-weights-v1, fcmp-membership-only-batch-weights-v1); CEN-H19 (ruling R3): +1 (bp-plus-batch-weights-v1); bundle verifier: +4 (archival-witness-bundle-scheme-v1, scheme 3; archival-serve-credit-bundle-v1, archival-bundle-prunable-v1, archival-bundle-root-v1); RT-W8: +2 (rpc-rendezvous-name-v1, rpc-static-fingerprint-v1); public urn deleted: -1 (archival-challenge-assignment-v1); Slice C: +4 (archival-draw-v1, archival-draw-commit-v1, archival-challenge-nonce-v1, archival-serve-credit-batch-v1); WSS-Q1: +2 (p-store-aead-v1, p-store-slot-v1); FN-DSA hybrid: +2 (archival-receipt-scheme-v1, archival-witness-carrier-scheme-v1, both scheme 3); settlement: +2 (archival-settlement-select-v1, archival-issued-index-v1); PL-D3: +2 (pqc-leaf-key-v1, pqc-leaf-record-v1); DRS-P0d: +3 (chain-digest/v0{,/chain,/spent-elem}); SF-D8: -1 (attestation-nonce-v1 retired); S-CHAIN-W: +1 (chain-store/undo-log/post-image-v1); PWD-T5: +1 (p2p-wire-prefix-v1); network id: +1 (p2p-network-id-v1); SF-D8 v3: +1 (archival-pass-delivery-digest-v1); SV-D1: +1 (archival-shard-view-hash-v1)
    ("2", 61, 0), // the keystore blocks (STS-Q18): +1 (persona-keystore-aead-v1, a block kind's cipher key from the half's wrapping key); the OKC-Q1 build slice 6a (OKC-D4): +4 (archival-p-claim-ml-dsa-65-v1, archival-p-claim-slh-dsa-v1, a persona destination's claim keys; archival-p-exit-claim-ml-dsa-65-v1, archival-p-exit-claim-slh-dsa-v1, the exit keys' claim keys); the OKC-Q1 build slice 1 (OKC-D2): +2 (claim-key-ml-dsa-65-v1, claim-key-slh-dsa-v1, an account's claim keys); the transaction seed (Rick, 2026-12-23): +2 (tx-seed-key-v1, tx-seed-kem-root-v1; multisig-intent-tx-key-v1 became multisig-intent-tx-seed-v1, archival-p-release-tx-key-v1 became archival-p-release-tx-seed-v1 and tx-output-order-v1 became -v2 in place); the staking service slice 1 (STS-Q12, STS-Q16, STS-F19): +6 (archival-p-exit-ed25519-spend-v1, -exit-ed25519-view-v1, -exit-ml-kem-768-v1, the exit keys; archival-p-control-ed25519-v1, -control-ml-dsa-65-v1, the control key; archival-p-release-tx-key-v1); the prefs file deleted (2026-11-21): -1 (shekyl-prefs-hmac-v1, deleted with its code); multisig E′ slice 4a-1 (R-24): +1 (tx-output-order-v1); (R-14): +4 (multisig-intent-tx-key-v1, multisig-intent-pseudo-out-blind-v1, multisig-intent-rerandomize-v1, multisig-intent-seed-fingerprint-v1); multisig E′ slice 1: -5 (the Option D shekyl-v31-* labels, with multisig_receiving.rs), +3 (multisig-transport-v1; output-multisig-key-hashes; shekyl-v31-hybrid-sign, moved to multisig_output.rs); one derivation (NI-R7, 2026-11-03): -4 (the fixed-salt seed derivation left production for the harness fixture wallet: shekyl-master-derive-v1 + its three infos, now test-only); persona SLH-DSA key deleted (2026-10-18, FND-25): -1 (archival-p msg-sign identity); receipt key: +2 (archival-p-receipt-ed25519-v1, archival-p-receipt-fn-dsa-1024-v1); PL-D3: +2 (pqc-leaf-blind, pqc-leaf-record-blind); fork-(ii) layout: +1 (archival-p msg-sign identity, the 7th P label)
    ("3", 1, 7), // serai's crates first-party (2026-12-04): +4 frozen (shekyl-frost's FROST, FROST_rho, nonce, commitments)
    ("4", 8, 0), // PL-D3: -1 (shekyl-pqc-leaf retired; the leaf key hash is mech 1 now)
    ("5", 6, 8), // SA-3c: -1 (snapshot-id left mechanism 5)
    ("6", 1, 0),
    ("7", 4, 0), // RT-W8: the RPC channel's Noise prologue label (rpc-channel-v2 since RT-W16, in place of the retired -v1; the count is unchanged); mac1 (2026-10-20): +1 (rpc-mac1-v1, the mac1 key's label); +1 (rpc-busy-v1, the busy reply's label); RT-W9 step 5: +1 (noise-record-header-v1, ClassedRecord's header-protection key)
];
/// Pinned counts for the non-production sections.
// RT-W9 step 6: +2 (the two Noise protocol names, one reason: the RPC
// channel's hybridXK and the P2P handshake's NNhfs).
// serai's crates first-party (2026-12-04): +1 (shekyl-schnorr's half-aggregation label, which no Shekyl crate calls);
// -1 (2026-12-05: the half-aggregation is deleted, with its label).
// the keystore blocks (STS-Q18): +1 (SHEKYLPK, a persona keystore block's magic).
const EXCLUDED_EXPECTED: usize = 11;
// One derivation (NI-R7): +4 (the harness fixture wallet's fixed salt and its three infos).
// CF-1c: +1 (shekyl/chain-forge/seed-v1, the chain forge's seed derivation).
// serai's crates first-party (2026-12-04): +3 (shekyl-transcript's test suite: d, d1, d2).
const TEST_ONLY_EXPECTED: usize = 15;
/// Labels mainnet used and then retired: none before genesis (Rick,
/// 2026-11-05). The binding gate refuses their reuse in code.
const RETIRED_EXPECTED: usize = 0;

/// A row that participates in production distinctness (live or frozen).
fn is_production(row: &Row<'_>) -> bool {
    matches!(row.status, "shekyl-live" | "frozen-inherited")
}

/// Parse the registry or fail the calling test with the shared parser's diagnostic.
fn parsed_registry() -> Vec<Row<'static>> {
    parse_rows(REGISTRY).expect("registry must parse with valid mech ids, columns, and statuses")
}

/// Decode the Rust byte-string escapes a registry spelling may contain
/// (`\0`, `\t`, `\n`, `\r`, `\\`, `\'`, `\"`, `\xHH`) into the bytes the
/// mechanism actually hashes. Distinctness must compare BYTES, not spellings:
/// `b"A"` and `b"\x41"` are the same domain, and the registry deliberately
/// keeps SOURCE-FAITHFUL spellings (the CI gate greps the literal verbatim
/// at its defining site), so two rows could otherwise register identical
/// bytes under different escape encodings and pass. Unknown escapes are a
/// loud parse error, never passed through.
fn decode_escapes(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let Some(&esc) = b.get(i + 1) else {
            return Err(format!("{s:?}: dangling backslash"));
        };
        match esc {
            b'0' => out.push(0x00),
            b't' => out.push(b'\t'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b'\\' => out.push(b'\\'),
            b'\'' => out.push(b'\''),
            b'"' => out.push(b'"'),
            b'x' => {
                let hex = s
                    .get(i + 2..i + 4)
                    .ok_or_else(|| format!("{s:?}: truncated \\x escape"))?;
                out.push(
                    u8::from_str_radix(hex, 16)
                        .map_err(|_| format!("{s:?}: bad \\x{hex} escape"))?,
                );
                i += 4;
                continue;
            }
            other => {
                return Err(format!(
                    "{s:?}: unsupported escape \\{} — extend decode_escapes deliberately",
                    other as char
                ));
            }
        }
        i += 2;
    }
    Ok(out)
}

/// The identity a row occupies within its mechanism's separation space,
/// decoded to bytes (escape-blind — see `decode_escapes`). For keyed rows
/// (mech-2 `salt|info` composites) the key is decoded the same way: its
/// fragments are literal spellings joined by separators.
fn identity(row: &Row<'_>) -> Vec<u8> {
    let spelling = if row.key.is_empty() {
        row.literal
    } else {
        row.key
    };
    decode_escapes(spelling).unwrap_or_else(|e| panic!("row {:?} ({}): {e}", row.literal, row.file))
}

/// The census pin: per-mechanism production row counts, plus the excluded and
/// test-only section sizes. This is the ONLY place counts live (the TSV headers
/// and prose docs defer here), and it is what makes a silently vanished row
/// loud — the CI gate iterates the rows that exist, so it cannot miss one.
#[test]
fn registry_census_matches_pins() {
    let rows = parsed_registry();

    let mut live: HashMap<&str, usize> = HashMap::new();
    let mut frozen: HashMap<&str, usize> = HashMap::new();
    let mut excluded = 0usize;
    let mut test_only = 0usize;
    let mut retired = 0usize;
    for row in &rows {
        match row.status {
            "shekyl-live" => *live.entry(row.mech).or_default() += 1,
            "frozen-inherited" => *frozen.entry(row.mech).or_default() += 1,
            "excluded" => excluded += 1,
            "test-only" => test_only += 1,
            "retired" => retired += 1,
            other => unreachable!("registry parser validated status, got {other:?}"),
        }
    }

    for (mech, want_live, want_frozen) in PRODUCTION_PINS {
        assert_eq!(
            live.get(mech).copied().unwrap_or(0),
            want_live,
            "mechanism {mech}: shekyl-live row count drifted from the pin — \
             if the registry change is deliberate, update PRODUCTION_PINS and \
             the dated CBOM census (docs/CRYPTOGRAPHIC_INVENTORY.md §3)"
        );
        assert_eq!(
            frozen.get(mech).copied().unwrap_or(0),
            want_frozen,
            "mechanism {mech}: frozen-inherited row count drifted from the pin — \
             frozen DSTs are closed except by a genesis-parameter change \
             (docs/FROZEN_DOMAIN_SEPARATORS.md)"
        );
    }
    assert_eq!(
        excluded, EXCLUDED_EXPECTED,
        "excluded (mech x) row count drifted from the pin"
    );
    assert_eq!(
        retired, RETIRED_EXPECTED,
        "retired-after-genesis row count drifted from the pin"
    );
    assert_eq!(
        test_only, TEST_ONLY_EXPECTED,
        "test-only row count drifted from the pin — register new test domains \
         (or update the pin when one is deleted)"
    );
}

#[test]
fn intra_mechanism_domains_are_distinct() {
    let rows = parsed_registry();

    // Group PRODUCTION identities by mechanism; excluded rows are not domains
    // and test-only rows are policed by the segregation test instead
    // (test-vs-test collisions are legitimate).
    let mut by_mech: HashMap<&str, Vec<(Vec<u8>, &str)>> = HashMap::new();
    for row in &rows {
        if !is_production(row) {
            continue;
        }
        by_mech
            .entry(row.mech)
            .or_default()
            .push((identity(row), row.file));
    }

    // Every one of the five mechanisms + the SHA3-256 micro-bucket must be present,
    // so a mechanism silently vanishing from the registry fails loudly.
    for expected in ["1", "2", "3", "4", "5", "6"] {
        assert!(
            by_mech.contains_key(expected),
            "mechanism {expected} missing from the registry entirely"
        );
    }

    let mut collisions = Vec::new();
    for (mech, entries) in &by_mech {
        let mut seen: HashMap<&[u8], &str> = HashMap::new();
        for (id, file) in entries {
            if let Some(prev_file) = seen.insert(id, file) {
                collisions.push(format!(
                    "mechanism {mech}: identity {:?} appears twice \
                     ({prev_file} and {file}) — a same-mechanism domain collision \
                     (compared as decoded BYTES, so differing escape spellings \
                     of the same bytes still collide)",
                    String::from_utf8_lossy(id)
                ));
            }
        }
    }

    assert!(
        collisions.is_empty(),
        "intra-mechanism domain collisions:\n{}",
        collisions.join("\n")
    );
}

/// Test-domain segregation (SA-3b scope item): a domain minted by test/bench
/// code must never equal a production identity in the same mechanism —
/// otherwise a test-minted signature or KAT vector verifies against the
/// production context (cross-context replay of test artifacts).
#[test]
fn test_domains_are_segregated_from_production() {
    let rows = parsed_registry();

    let production: HashSet<(&str, Vec<u8>)> = rows
        .iter()
        .filter(|r| is_production(r))
        .map(|r| (r.mech, identity(r)))
        .collect();

    let mut violations = Vec::new();
    for row in rows.iter().filter(|r| r.status == "test-only") {
        if production.contains(&(row.mech, identity(row))) {
            violations.push(format!(
                "mechanism {}: test-only domain {:?} ({}) equals a production \
                 identity (compared as decoded bytes) — test artifacts would \
                 verify in the production context",
                row.mech,
                String::from_utf8_lossy(&identity(row)),
                row.file
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "test-domain segregation violations:\n{}",
        violations.join("\n")
    );
}

/// Guards the mechanism-2 model itself: the three shared info labels MUST still
/// appear as two rows each (const site + the harness's inline fixture_expand), distinct only by
/// salt. If a future edit collapses one, this fails — surfacing that the
/// salt-keyed distinctness model no longer matches the code, rather than letting
/// the main test pass on a silently-changed shape.
#[test]
fn shared_info_labels_stay_salt_separated() {
    let rows = parsed_registry();
    for shared in [
        "shekyl-ed25519-spend",
        "shekyl-ed25519-view",
        "shekyl-ml-kem-768",
    ] {
        let occurrences: Vec<&Row> = rows
            .iter()
            .filter(|r| r.mech == "2" && r.literal == shared)
            .collect();
        assert_eq!(
            occurrences.len(),
            2,
            "mech-2 info {shared:?}: expected exactly 2 salt-separated occurrences, found {}",
            occurrences.len()
        );
        // Their distinctness identities must differ (the salt qualifier is what
        // separates them).
        assert_ne!(
            identity(occurrences[0]),
            identity(occurrences[1]),
            "mech-2 info {shared:?}: the two occurrences share a distinctness key — \
             salt separation was lost"
        );
    }
}
