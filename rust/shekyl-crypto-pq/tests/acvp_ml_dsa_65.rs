// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! NIST ACVP conformance for the pinned `fips204` ML-DSA-65 key generation
//! from `ξ` (`PQ_OUTPUT_KEY_CUSTODY.md` §12.2, `OKC-D2`).
//!
//! The vectors are imported into `docs/test_vectors/ML_DSA_65_ACVP/` from
//! NIST's own ACVP-Server repository, not from the crate's bundled copies,
//! with provenance (source commit and the source file's sha256) in the
//! manifest. A claim key's public half is hashed into an anchor that every
//! address and every output's record will carry, so a nonconforming
//! `keygen_from_seed` would freeze nonconforming keys into the chain, and a
//! corrected crate could never re-derive them. This proves the key
//! generation conforming before that freeze.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _};
use serde::Deserialize;

const KEYGEN: &str = include_str!("../../../docs/test_vectors/ML_DSA_65_ACVP/keygen.json");

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("ACVP vector is valid hex")
}

#[derive(Deserialize)]
struct KeygenFile {
    cases: Vec<KeygenCase>,
}

#[derive(Deserialize)]
struct KeygenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    pk: String,
    sk: String,
}

/// Every pinned ACVP keyGen case: `keygen_from_seed(ξ)` reproduces NIST's
/// public and secret key bytes.
#[test]
fn acvp_ml_dsa_65_keygen_from_xi_matches_nist() {
    let file: KeygenFile = serde_json::from_str(KEYGEN).expect("keygen.json parses");
    assert_eq!(file.cases.len(), 10, "the manifest pins ten cases");
    for case in &file.cases {
        let xi: [u8; 32] = unhex(&case.seed).try_into().expect("ξ is 32 bytes");
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
        assert_eq!(
            pk.into_bytes().to_vec(),
            unhex(&case.pk),
            "tcId {} public key",
            case.tc_id
        );
        assert_eq!(
            sk.into_bytes().to_vec(),
            unhex(&case.sk),
            "tcId {} secret key",
            case.tc_id
        );
    }
}
