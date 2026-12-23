// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a reading of the resident caches says about one seed.

use shekyl_pow_randomx::Seedhash;

use crate::{Residency, Resident};

fn seed(byte: u8) -> Seedhash {
    Seedhash::from_bytes([byte; 32])
}

/// **A seed is warm in a reading when its cache is built**: warm or leased.
/// One still being built, one being returned, and one the reading does not
/// hold are not.
///
/// Red edit: count `Building` as built, and the reading says a cache is
/// warm before a warm loan on it could be granted.
#[test]
fn a_reading_says_a_seed_is_warm_only_when_its_cache_is_built() {
    let reading = Resident {
        caches: vec![
            (seed(1), Residency::Warm),
            (seed(2), Residency::Leased),
            (seed(3), Residency::Building),
            (seed(4), Residency::Retiring),
        ],
        ..Resident::default()
    };
    assert!(reading.warm(&seed(1)), "warm");
    assert!(reading.warm(&seed(2)), "leased");
    assert!(!reading.warm(&seed(3)), "still building");
    assert!(!reading.warm(&seed(4)), "being returned");
    assert!(!reading.warm(&seed(5)), "not held");
}
