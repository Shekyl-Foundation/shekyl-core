// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The locked arena this crate's test process draws from (Rick,
//! 2027-01-02, the persona PR, item 12): [`shekyl_process::start`], then
//! [`shekyl_locked_pages::start`], once per test process,
//! [`OnRefusal::RunUnlocked`], with a plan summed from the arena forms'
//! `Need`s. Step 3 folds the two calls into one.
//!
//! The tests of a process share one arena, and run on parallel threads, so
//! the plan counts [`UNITS`] of each. A test that needs an exact reservation
//! (a unit's test that every slot is drawn and none past it) takes one of
//! its own from the same arena.

use std::sync::OnceLock;

use shekyl_locked_pages::{Need, OnRefusal, Plan, Reservation, Started};

use crate::archival_p::{
    InArena, PersonaBodyStoreKey, PersonaCustodyBlock, PersonaCustodyKeys, PersonaServingBlock,
    PersonaServingKeys, PersonaWrappingKey,
};
use crate::fn_dsa_hybrid::FnDsaHybridSecretKeyInArena;
use crate::signature::HybridSecretKeyInArena;
use crate::tx_seed_hedge::TxSeedHedgeKeyInArena;

/// Units of each `Need` the plan counts.
const UNITS: usize = 16;

/// Every arena form this crate defines, by its `Need`.
pub(crate) const NEEDS: [Need; 13] = [
    HybridSecretKeyInArena::NEED,
    FnDsaHybridSecretKeyInArena::NEED,
    shekyl_onion_key::OnionKeypairInArena::NEED,
    TxSeedHedgeKeyInArena::NEED,
    PersonaServingBlock::<InArena>::NEED,
    PersonaServingBlock::<InArena>::PLAINTEXT_NEED,
    PersonaCustodyBlock::<InArena>::NEED,
    PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED,
    PersonaServingKeys::<InArena>::NEED,
    PersonaCustodyKeys::<InArena>::NEED,
    PersonaWrappingKey::NEED,
    PersonaBodyStoreKey::NEED,
    PersonaBodyStoreKey::PLAINTEXT_NEED,
];

fn started() -> Started {
    static STARTED: OnceLock<Started> = OnceLock::new();
    *STARTED.get_or_init(|| {
        shekyl_process::start("shekyl-crypto-pq-tests").expect("the test process hardens");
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
