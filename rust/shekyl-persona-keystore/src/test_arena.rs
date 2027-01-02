// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The locked arena this crate's test process draws from (Rick,
//! 2027-01-02, the persona PR, item 12): [`shekyl_process::start`], then
//! [`shekyl_locked_pages::start`], once per test process,
//! [`OnRefusal::RunUnlocked`], with a plan summed from the `Need`s of the
//! keys these tests hold. Step 3 folds the two calls into one.

use std::sync::OnceLock;

use shekyl_crypto_pq::archival_p::{PersonaBodyStoreKey, PersonaWrappingKey};
use shekyl_locked_pages::{Need, OnRefusal, Plan, Reservation, Started};

/// Units of each `Need` the plan counts: the tests run on parallel
/// threads and share one arena.
const UNITS: usize = 16;

const NEEDS: [Need; 3] = [
    PersonaWrappingKey::NEED,
    PersonaBodyStoreKey::NEED,
    PersonaBodyStoreKey::PLAINTEXT_NEED,
];

fn started() -> Started {
    static STARTED: OnceLock<Started> = OnceLock::new();
    *STARTED.get_or_init(|| {
        shekyl_process::start("shekyl-persona-keystore-tests").expect("the test process hardens");
        let plan = NEEDS
            .iter()
            .fold(Plan::new(), |plan, need| plan.need(need, UNITS));
        shekyl_locked_pages::start(&plan, OnRefusal::RunUnlocked)
            .expect("a start that may run unlocked is not refused")
    })
}

/// One unit of `need`: in the arena, or past it in ordinary memory, as the
/// desk wallet's admission does. A test never fails for the arena's size.
pub(crate) fn reserve(need: &Need) -> Reservation {
    let started = started();
    let unprotected = started
        .unprotected()
        .expect("a start that may run unlocked holds the capability");
    started.arena().reserve_or_unprotected(need, unprotected)
}
