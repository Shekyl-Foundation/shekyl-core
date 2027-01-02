// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One test for each arena form's `Need` (`SECRET_STORAGE.md` LS-Q12; Rick,
//! 2027-01-02, the persona PR, item 11): every production constructor that
//! draws from the unit builds one unit against a reservation of exactly its
//! `Need`, and then no slot is left undrawn. A draw past the reservation
//! panics naming the unit and the type, so a build that finishes drew none
//! past it.

use shekyl_locked_pages::{Need, Reservation};
use shekyl_onion_key::OnionKeypairInArena;

use crate::account::{Network, MASTER_SEED_BYTES};
use crate::archival_p::{
    build_hybrid_in, derive_exit_keys, derive_persona_handoff, derive_slot_claim_anchors, InArena,
    PersonaBodyStoreKey, PersonaCustodyBlock, PersonaCustodyKeys, PersonaHandoff,
    PersonaServingBlock, PersonaServingKeys, PersonaWrappingKey,
};
use crate::fn_dsa_hybrid::{FnDsaHybridSecretKeyInArena, HybridEd25519FnDsa};
use crate::signature::HybridSecretKeyInArena;
use crate::tx_seed_hedge::TxSeedHedgeKeyInArena;

const SEED: [u8; MASTER_SEED_BYTES] = [0x7d; MASTER_SEED_BYTES];
const NET: Network = Network::Testnet;
const SLOT: u32 = 5;

/// A reservation of exactly one unit of `need`.
fn exact(need: &Need) -> Reservation {
    crate::test_arena::reserve(need)
}

/// Every slot of the unit was drawn.
fn all_drawn(reservation: &Reservation) {
    assert_eq!(
        reservation.undrawn(),
        0,
        "{} left slots undrawn",
        reservation.unit()
    );
}

/// The wallet's handoff of one slot's two blocks.
fn handoffs() -> (PersonaHandoff, PersonaHandoff) {
    let (custody, serving) = derive_persona_handoff(
        &SEED,
        &derive_exit_keys(&SEED, NET, SLOT).expect("exit keys derive"),
        &derive_slot_claim_anchors(&SEED, NET, SLOT),
    )
    .expect("handoff");
    (custody.to_handoff().expect("handoff"), serving.to_handoff())
}

fn wrapping_key() -> PersonaWrappingKey {
    PersonaWrappingKey::from_bytes_in(&mut exact(&PersonaWrappingKey::NEED), &[0x2e; 32])
}

fn custody_block() -> PersonaCustodyBlock<InArena> {
    PersonaCustodyBlock::from_handoff(
        &handoffs().0,
        NET,
        SLOT,
        &mut exact(&PersonaCustodyBlock::<InArena>::NEED),
    )
    .expect("custody")
}

fn serving_block() -> PersonaServingBlock<InArena> {
    PersonaServingBlock::from_handoff(
        &handoffs().1,
        NET,
        SLOT,
        &mut exact(&PersonaServingBlock::<InArena>::NEED),
    )
    .expect("serving")
}

#[test]
fn a_hybrid_key_draws_its_need() {
    let mut reservation = exact(&HybridSecretKeyInArena::NEED);
    let _key = build_hybrid_in(&mut reservation, &[1; 32], &[2; 32]).expect("keygen");
    all_drawn(&reservation);
}

#[test]
fn an_fn_dsa_hybrid_key_draws_its_need() {
    let mut reservation = exact(&FnDsaHybridSecretKeyInArena::NEED);
    let _key = HybridEd25519FnDsa::keypair_from_seeds_in(&mut reservation, &[3; 32], &[4; 32])
        .expect("keygen");
    all_drawn(&reservation);
}

#[test]
fn an_onion_keypair_draws_its_need() {
    let mut reservation = exact(&OnionKeypairInArena::NEED);
    let _key = OnionKeypairInArena::from_seed_in(&mut reservation, &[5; 32]);
    all_drawn(&reservation);
}

#[test]
fn a_persona_hedge_key_draws_its_need() {
    let mut reservation = exact(&TxSeedHedgeKeyInArena::NEED);
    let _key = TxSeedHedgeKeyInArena::of_persona_spend_seed_in(&mut reservation, &[6; 64], NET);
    all_drawn(&reservation);
}

#[test]
fn a_serving_block_draws_its_need_by_handoff_and_by_open() {
    let (_, form) = handoffs();
    let mut by_handoff = exact(&PersonaServingBlock::<InArena>::NEED);
    let block =
        PersonaServingBlock::from_handoff(&form, NET, SLOT, &mut by_handoff).expect("serving");
    all_drawn(&by_handoff);

    let key = wrapping_key();
    let sealed = block
        .seal(
            &key,
            &mut exact(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED),
        )
        .expect("seal");
    let mut by_open = exact(&PersonaServingBlock::<InArena>::NEED);
    let _opened = PersonaServingBlock::open(
        &sealed,
        &key,
        NET,
        SLOT,
        &mut exact(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED),
        &mut by_open,
    )
    .expect("open");
    all_drawn(&by_open);
}

#[test]
fn a_serving_blocks_plaintext_draws_its_need_at_seal_and_at_open() {
    let key = wrapping_key();
    let mut at_seal = exact(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED);
    let sealed = serving_block().seal(&key, &mut at_seal).expect("seal");
    all_drawn(&at_seal);

    let mut at_open = exact(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED);
    let _opened = PersonaServingBlock::open(
        &sealed,
        &key,
        NET,
        SLOT,
        &mut at_open,
        &mut exact(&PersonaServingBlock::<InArena>::NEED),
    )
    .expect("open");
    all_drawn(&at_open);
}

#[test]
fn a_custody_block_draws_its_need_by_handoff_and_by_open() {
    let (form, _) = handoffs();
    let mut by_handoff = exact(&PersonaCustodyBlock::<InArena>::NEED);
    let block =
        PersonaCustodyBlock::from_handoff(&form, NET, SLOT, &mut by_handoff).expect("custody");
    all_drawn(&by_handoff);

    let key = wrapping_key();
    let sealed = block
        .seal(
            &key,
            &mut exact(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED),
        )
        .expect("seal");
    let mut by_open = exact(&PersonaCustodyBlock::<InArena>::NEED);
    let _opened = PersonaCustodyBlock::open(
        &sealed,
        &key,
        NET,
        SLOT,
        &mut exact(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED),
        &mut by_open,
    )
    .expect("open");
    all_drawn(&by_open);
}

#[test]
fn a_custody_blocks_plaintext_draws_its_need_at_seal_and_at_open() {
    let key = wrapping_key();
    let mut at_seal = exact(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED);
    let sealed = custody_block().seal(&key, &mut at_seal).expect("seal");
    all_drawn(&at_seal);

    let mut at_open = exact(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED);
    let _opened = PersonaCustodyBlock::open(
        &sealed,
        &key,
        NET,
        SLOT,
        &mut at_open,
        &mut exact(&PersonaCustodyBlock::<InArena>::NEED),
    )
    .expect("open");
    all_drawn(&at_open);
}

#[test]
fn the_serving_keys_draw_their_need() {
    let mut reservation = exact(&PersonaServingKeys::<InArena>::NEED);
    let _keys =
        PersonaServingKeys::from_seeds(&serving_block(), &mut reservation).expect("serving keys");
    all_drawn(&reservation);
}

#[test]
fn the_custody_keys_draw_their_need() {
    let mut reservation = exact(&PersonaCustodyKeys::<InArena>::NEED);
    let _keys =
        PersonaCustodyKeys::from_seeds(&custody_block(), &mut reservation).expect("custody keys");
    all_drawn(&reservation);
}

#[test]
fn a_wrapping_key_draws_its_need_from_bytes_and_generated() {
    let mut from_bytes = exact(&PersonaWrappingKey::NEED);
    let _key = PersonaWrappingKey::from_bytes_in(&mut from_bytes, &[0x31; 32]);
    all_drawn(&from_bytes);

    let mut generated = exact(&PersonaWrappingKey::NEED);
    let _key = PersonaWrappingKey::generate_in(&mut generated).expect("random");
    all_drawn(&generated);
}

#[test]
fn a_body_store_key_draws_its_need_generated_and_opened() {
    let mut generated = exact(&PersonaBodyStoreKey::NEED);
    let key = PersonaBodyStoreKey::generate_in(&mut generated).expect("random");
    all_drawn(&generated);

    let wrapping = wrapping_key();
    let sealed = key
        .seal(
            &wrapping,
            NET,
            &mut exact(&PersonaBodyStoreKey::PLAINTEXT_NEED),
        )
        .expect("seal");
    let mut opened = exact(&PersonaBodyStoreKey::NEED);
    let _key = PersonaBodyStoreKey::open(&sealed, &wrapping, NET, &mut opened).expect("open");
    all_drawn(&opened);
}

#[test]
fn a_body_store_keys_plaintext_draws_its_need_at_seal() {
    let key =
        PersonaBodyStoreKey::generate_in(&mut exact(&PersonaBodyStoreKey::NEED)).expect("random");
    let mut at_seal = exact(&PersonaBodyStoreKey::PLAINTEXT_NEED);
    let _sealed = key.seal(&wrapping_key(), NET, &mut at_seal).expect("seal");
    all_drawn(&at_seal);
}
