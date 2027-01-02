// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The keystore blocks' round trips, refusals and pinned encodings
//! (`STAKING_SERVICE.md` STS-Q18, "Tests and vectors").

use super::*;
use crate::account::MASTER_SEED_BYTES;
use crate::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_persona_handoff, derive_release_tx_key_seed,
    derive_slot_claim_anchors, ExitDestination, PersonaCustodyKeys, PersonaServingKeys,
};
use crate::claim_key::CLAIM_ANCHOR_LEN;
use crate::exit_outputs::{exit_outputs_hash, AmountFreeOutput};
use crate::kem::{ML_KEM_768_EK_LEN, X25519_SECRET_LEN};
use crate::keys::SpendPublicKey;
use crate::output::construct_output;
use crate::TxKey;
use shekyl_locked_pages::{Need, Reservation};

const SEED: [u8; MASTER_SEED_BYTES] = [0x3c; MASTER_SEED_BYTES];
const NET: Network = Network::Testnet;
const SLOT: u32 = 4;

fn reserve(need: &Need) -> Reservation {
    crate::test_arena::reserve(need)
}

fn wrapping_key(byte: u8) -> PersonaWrappingKey {
    PersonaWrappingKey::from_bytes_in(
        &mut reserve(&PersonaWrappingKey::NEED),
        &[byte; WRAPPING_KEY_BYTES],
    )
}

fn generated_wrapping_key() -> PersonaWrappingKey {
    PersonaWrappingKey::generate_in(&mut reserve(&PersonaWrappingKey::NEED)).expect("random")
}

fn body_store_key() -> PersonaBodyStoreKey {
    PersonaBodyStoreKey::generate_in(&mut reserve(&PersonaBodyStoreKey::NEED)).expect("random")
}

/// The wallet's handoff of `p_slot`, read into the arena as the staking
/// service reads it: the blocks these tests seal and open.
fn blocks(p_slot: u32) -> (PersonaCustodyBlock<InArena>, PersonaServingBlock<InArena>) {
    let (custody, serving) = derive_persona_handoff(
        &SEED,
        &derive_exit_keys(&SEED, NET, p_slot).expect("exit keys derive"),
        &derive_slot_claim_anchors(&SEED, NET, p_slot),
    )
    .expect("handoff");
    (
        PersonaCustodyBlock::from_handoff_t(&custody.to_handoff().expect("handoff"), NET, p_slot)
            .expect("custody"),
        PersonaServingBlock::from_handoff_t(&serving.to_handoff(), NET, p_slot).expect("serving"),
    )
}

/// A slot block's arena form, each call drawing from its own reservation.
trait InTest: Sized {
    fn seal_t(&self, key: &PersonaWrappingKey) -> Result<Vec<u8>, PersonaBlockError>;
    fn seal_with_nonce_t(
        &self,
        key: &PersonaWrappingKey,
        nonce: &[u8; NONCE_BYTES],
    ) -> Result<Vec<u8>, PersonaBlockError>;
    fn open_t(
        bytes: &[u8],
        key: &PersonaWrappingKey,
        net: Network,
        p_slot: u32,
    ) -> Result<Self, PersonaBlockError>;
    fn from_handoff_t(
        form: &PersonaHandoff,
        net: Network,
        p_slot: u32,
    ) -> Result<Self, PersonaBlockError>;
}

macro_rules! in_test {
    ($block:ty, $kind:expr) => {
        impl InTest for $block {
            fn seal_t(&self, key: &PersonaWrappingKey) -> Result<Vec<u8>, PersonaBlockError> {
                self.seal(key, &mut reserve(&<$block>::PLAINTEXT_NEED))
            }
            fn seal_with_nonce_t(
                &self,
                key: &PersonaWrappingKey,
                nonce: &[u8; NONCE_BYTES],
            ) -> Result<Vec<u8>, PersonaBlockError> {
                let mut buffer = vec![0u8; $kind.plaintext_bytes()];
                self.seal_in(key, nonce, &mut buffer)
            }
            fn open_t(
                bytes: &[u8],
                key: &PersonaWrappingKey,
                net: Network,
                p_slot: u32,
            ) -> Result<Self, PersonaBlockError> {
                <$block>::open(
                    bytes,
                    key,
                    net,
                    p_slot,
                    &mut reserve(&<$block>::PLAINTEXT_NEED),
                    &mut reserve(&<$block>::NEED),
                )
            }
            fn from_handoff_t(
                form: &PersonaHandoff,
                net: Network,
                p_slot: u32,
            ) -> Result<Self, PersonaBlockError> {
                <$block>::from_handoff(form, net, p_slot, &mut reserve(&<$block>::NEED))
            }
        }
    };
}

in_test!(PersonaCustodyBlock<InArena>, PersonaBlockKind::Custody);
in_test!(PersonaServingBlock<InArena>, PersonaBlockKind::Serving);

/// The body-store key's arena form, each call drawing from its own
/// reservation.
trait BodyInTest: Sized {
    fn seal_t(&self, key: &PersonaWrappingKey, net: Network) -> Result<Vec<u8>, PersonaBlockError>;
    fn open_t(
        bytes: &[u8],
        key: &PersonaWrappingKey,
        net: Network,
    ) -> Result<Self, PersonaBlockError>;
}

impl BodyInTest for PersonaBodyStoreKey {
    fn seal_t(&self, key: &PersonaWrappingKey, net: Network) -> Result<Vec<u8>, PersonaBlockError> {
        self.seal(key, net, &mut reserve(&Self::PLAINTEXT_NEED))
    }
    fn open_t(
        bytes: &[u8],
        key: &PersonaWrappingKey,
        net: Network,
    ) -> Result<Self, PersonaBlockError> {
        Self::open(bytes, key, net, &mut reserve(&Self::NEED))
    }
}

fn custody_keys_of(
    block: &PersonaCustodyBlock<InArena>,
) -> Result<PersonaCustodyKeys<InArena>, crate::archival_p::PersonaHalfError> {
    PersonaCustodyKeys::from_seeds(block, &mut reserve(&PersonaCustodyKeys::<InArena>::NEED))
}

fn serving_keys_of(
    block: &PersonaServingBlock<InArena>,
) -> Result<PersonaServingKeys<InArena>, crate::archival_p::PersonaHalfError> {
    PersonaServingKeys::from_seeds(block, &mut reserve(&PersonaServingKeys::<InArena>::NEED))
}

#[test]
fn the_forms_have_their_kinds_lengths() {
    let key = wrapping_key(1);
    let (custody, serving) = blocks(SLOT);
    let body = body_store_key();
    let cases = [
        (
            PersonaBlockKind::Custody,
            custody.seal_t(&key).expect("seal").len(),
        ),
        (
            PersonaBlockKind::Serving,
            serving.seal_t(&key).expect("seal").len(),
        ),
        (
            PersonaBlockKind::BodyStore,
            body.seal_t(&key, NET).expect("seal").len(),
        ),
    ];
    for (kind, got) in cases {
        assert_eq!(got, kind.sealed_bytes(), "{kind:?}");
    }
    assert_eq!(
        custody.to_handoff().expect("handoff").as_bytes().len(),
        PersonaBlockKind::Custody.handoff_bytes()
    );
    assert_eq!(
        serving.to_handoff().as_bytes().len(),
        PersonaBlockKind::Serving.handoff_bytes()
    );
}

#[test]
fn a_sealed_block_opens_and_its_keys_check() {
    let key = wrapping_key(2);
    let (custody, serving) = blocks(SLOT);
    let custody_sealed = custody.seal_t(&key).expect("seal");
    let serving_sealed = serving.seal_t(&key).expect("seal");

    let custody_open = PersonaCustodyBlock::open_t(&custody_sealed, &key, NET, SLOT).expect("open");
    let serving_open = PersonaServingBlock::open_t(&serving_sealed, &key, NET, SLOT).expect("open");
    let custody_keys = custody_keys_of(&custody_open).expect("custody keys");
    let serving_keys = serving_keys_of(&serving_open).expect("serving keys");

    let original = custody_keys_of(&custody).expect("original");
    assert_eq!(
        custody_keys.spend_sk.as_canonical_bytes(),
        original.spend_sk.as_canonical_bytes()
    );
    assert_eq!(
        custody_keys.release_tx_key().public_bytes(),
        original.release_tx_key().public_bytes()
    );
    assert_eq!(
        serving_keys.onion_key().public_key(),
        serving.public().onion_pk().to_owned()
    );
    // A fresh nonce each time: two seals of one block differ.
    assert_ne!(serving.seal_t(&key).expect("seal"), serving_sealed);
}

#[test]
fn a_handoff_reads_back_and_its_keys_check() {
    let (custody, serving) = blocks(SLOT);
    let custody_handoff =
        PersonaHandoff::from_bytes(custody.to_handoff().expect("handoff").as_bytes());
    let serving_handoff = PersonaHandoff::from_bytes(serving.to_handoff().as_bytes());
    let custody_back =
        PersonaCustodyBlock::from_handoff_t(&custody_handoff, NET, SLOT).expect("custody");
    let serving_back =
        PersonaServingBlock::from_handoff_t(&serving_handoff, NET, SLOT).expect("serving");
    custody_keys_of(&custody_back).expect("custody keys");
    serving_keys_of(&serving_back).expect("serving keys");
    assert_eq!(
        PersonaServingBlock::from_handoff_t(&serving_handoff, NET, SLOT + 1).err(),
        Some(PersonaBlockError::Slot {
            expected: SLOT + 1,
            found: SLOT
        })
    );
    assert!(!format!("{custody_handoff:?}").contains(&format!("{:02x}", SEED[0])));
}

#[test]
fn the_body_store_key_round_trips_and_has_no_slot() {
    let key = wrapping_key(3);
    let body = body_store_key();
    let sealed = body.seal_t(&key, NET).expect("seal");
    let opened = PersonaBodyStoreKey::open_t(&sealed, &key, NET).expect("open");
    assert_eq!(opened.key_bytes(), body.key_bytes());
    // Magic, version, network, kind: no slot follows.
    assert_eq!(
        PersonaBlockKind::BodyStore.header_bytes(),
        HEADER_FIXED_BYTES
    );
    assert_eq!(format!("{body:?}"), "PersonaBodyStoreKey([REDACTED])");
    assert_eq!(format!("{key:?}"), "PersonaWrappingKey([REDACTED])");
}

/// The install makes a half's wrapping key and hands it to the platform's
/// store through `write_to`; the half reads it back with `from_bytes`. The
/// bytes written are the whole key and nothing else, and a key read back
/// opens what the made one sealed. Two made keys differ. Red edits: write
/// one byte short, or seed `generate` with zeros.
#[test]
fn a_made_wrapping_key_written_and_read_back_opens_its_blocks() {
    let made = generated_wrapping_key();
    let mut written = Zeroizing::new(Vec::new());
    made.write_to(&mut *written).expect("write");
    assert_eq!(written.len(), PERSONA_WRAPPING_KEY_BYTES);
    let bytes: &[u8; WRAPPING_KEY_BYTES] = written.as_slice().try_into().expect("32 bytes");
    let read_back =
        PersonaWrappingKey::from_bytes_in(&mut reserve(&PersonaWrappingKey::NEED), bytes);

    let (_, serving) = blocks(SLOT);
    let sealed = serving.seal_t(&made).expect("seal");
    PersonaServingBlock::open_t(&sealed, &read_back, NET, SLOT)
        .expect("the read-back key opens it");

    let other = generated_wrapping_key();
    assert_ne!(made.0.as_array(), other.0.as_array());
    assert_ne!(made.0.as_array(), &[0u8; WRAPPING_KEY_BYTES]);
}

#[test]
fn each_header_field_is_refused_by_name_before_decryption() {
    let key = wrapping_key(4);
    let (custody, serving) = blocks(SLOT);
    let serving_sealed = serving.seal_t(&key).expect("seal");
    let custody_sealed = custody.seal_t(&key).expect("seal");
    let body_sealed = body_store_key().seal_t(&key, NET).expect("seal");

    // Another kind asked for.
    assert_eq!(
        PersonaCustodyBlock::open_t(&serving_sealed, &key, NET, SLOT).err(),
        Some(PersonaBlockError::Kind {
            expected: PersonaBlockKind::Custody,
            found: PersonaBlockKind::Serving
        })
    );
    assert_eq!(
        PersonaBodyStoreKey::open_t(&custody_sealed, &key, NET).err(),
        Some(PersonaBlockError::Kind {
            expected: PersonaBlockKind::BodyStore,
            found: PersonaBlockKind::Custody
        })
    );
    // Another network asked for.
    assert_eq!(
        PersonaServingBlock::open_t(&serving_sealed, &key, Network::Mainnet, SLOT).err(),
        Some(PersonaBlockError::Network {
            expected: Network::Mainnet,
            found: NET
        })
    );
    assert_eq!(
        PersonaBodyStoreKey::open_t(&body_sealed, &key, Network::Stagenet).err(),
        Some(PersonaBlockError::Network {
            expected: Network::Stagenet,
            found: NET
        })
    );

    let edit = |at: usize, value: u8| {
        let mut bytes = serving_sealed.clone();
        bytes[at] = value;
        PersonaServingBlock::open_t(&bytes, &key, NET, SLOT).err()
    };
    assert_eq!(edit(0, b'X'), Some(PersonaBlockError::Magic));
    assert_eq!(
        edit(MAGIC_BYTES, 9),
        Some(PersonaBlockError::Version {
            kind: PersonaBlockKind::Serving,
            expected: PERSONA_SERVING_BLOCK_VERSION,
            found: 9
        })
    );
    assert_eq!(
        edit(MAGIC_BYTES + 1, 0xee),
        Some(PersonaBlockError::UnknownNetwork(0xee))
    );
    assert_eq!(
        edit(MAGIC_BYTES + 2, 0x7f),
        Some(PersonaBlockError::UnknownKind(0x7f))
    );

    // A short block and a long one.
    let short = &serving_sealed[..serving_sealed.len() - 1];
    assert_eq!(
        PersonaServingBlock::open_t(short, &key, NET, SLOT).err(),
        Some(PersonaBlockError::Length {
            expected: PersonaBlockKind::Serving.sealed_bytes(),
            got: short.len()
        })
    );
    let mut long = serving_sealed.clone();
    long.push(0);
    assert!(matches!(
        PersonaServingBlock::open_t(&long, &key, NET, SLOT),
        Err(PersonaBlockError::Length { .. })
    ));
    assert!(matches!(
        PersonaServingBlock::open_t(&[], &key, NET, SLOT),
        Err(PersonaBlockError::Length { .. })
    ));
}

#[test]
fn a_changed_byte_or_another_key_fails_the_tag() {
    let key = wrapping_key(5);
    let (custody, _) = blocks(SLOT);
    let sealed = custody.seal_t(&key).expect("seal");
    let header = PersonaBlockKind::Custody.header_bytes();
    for at in [
        header,
        header + NONCE_BYTES,
        sealed.len() / 2,
        sealed.len() - 1,
    ] {
        let mut bytes = sealed.clone();
        bytes[at] ^= 0x01;
        assert_eq!(
            PersonaCustodyBlock::open_t(&bytes, &key, NET, SLOT).err(),
            Some(PersonaBlockError::Tag),
            "byte {at}"
        );
    }
    assert_eq!(
        PersonaCustodyBlock::open_t(&sealed, &wrapping_key(6), NET, SLOT).err(),
        Some(PersonaBlockError::Tag)
    );
}

/// Where the custody plaintext carries the exit destination: its last
/// [`ExitDestination::WIRE_BYTES`], the three keys in the order spend,
/// X25519, encapsulation key, then the exit anchor. Offsets are from the
/// plaintext's start.
fn destination_offsets() -> [usize; 4] {
    let spend = PersonaBlockKind::Custody.plaintext_bytes() - ExitDestination::WIRE_BYTES;
    let x25519 = spend + std::mem::size_of::<SpendPublicKey>();
    let ml_kem_ek = x25519 + X25519_SECRET_LEN;
    let anchor = ml_kem_ek + ML_KEM_768_EK_LEN;
    [spend, x25519, ml_kem_ek, anchor]
}

/// Where the custody plaintext carries the persona anchor: the
/// [`CLAIM_ANCHOR_LEN`] bytes just before the exit destination.
fn persona_anchor_offset() -> usize {
    PersonaBlockKind::Custody.plaintext_bytes() - ExitDestination::WIRE_BYTES - CLAIM_ANCHOR_LEN
}

/// The custody block carries the persona anchor a payment to the persona
/// binds, and authenticates it: the opened keys' payment destination holds
/// the slot's persona anchor, a byte changed in it in the sealed form fails
/// the tag, and in the handoff form it is read back as another anchor.
#[test]
fn the_block_carries_and_seals_the_persona_anchor() {
    let key = wrapping_key(7);
    let (custody, _) = blocks(SLOT);
    let anchors = derive_slot_claim_anchors(&SEED, NET, SLOT);
    let sealed = custody.seal_t(&key).expect("seal");
    let opened = PersonaCustodyBlock::open_t(&sealed, &key, NET, SLOT).expect("open");
    let keys = custody_keys_of(&opened).expect("custody keys");
    assert_eq!(keys.payment_destination().anchor(), &anchors.persona());
    assert_eq!(keys.exit_destination().anchor(), &anchors.exit());

    let header = PersonaBlockKind::Custody.header_bytes();
    let at = persona_anchor_offset();
    let mut form = custody.to_handoff().expect("handoff").as_bytes().to_vec();
    form[header + at] ^= 0x01;
    let read = PersonaCustodyBlock::from_handoff_t(&PersonaHandoff::from_bytes(&form), NET, SLOT)
        .expect("the handoff form reads");
    let keys = custody_keys_of(&read).expect("the seeds still check");
    assert_ne!(keys.payment_destination().anchor(), &anchors.persona());

    let mut bytes = sealed;
    bytes[header + NONCE_BYTES + at] ^= 0x01;
    assert_eq!(
        PersonaCustodyBlock::open_t(&bytes, &key, NET, SLOT).err(),
        Some(PersonaBlockError::Tag)
    );
}

/// The custody block authenticates the exit destination it carries: a
/// byte changed in any of its three keys or its anchor, in the sealed form,
/// fails the
/// tag (the destination sits under the header's associated data, inside the
/// seal). The handoff form is checked at the same offsets to show they are
/// the destination's: there the change is read back as another destination,
/// since the handoff form's integrity is the channel's and the handoff
/// signature's, not this crate's.
#[test]
fn a_block_whose_stored_destination_is_altered_is_refused() {
    let key = wrapping_key(7);
    let (custody, _) = blocks(SLOT);
    let stored = derive_exit_keys(&SEED, NET, SLOT)
        .expect("exit keys derive")
        .destination(&derive_slot_claim_anchors(&SEED, NET, SLOT));
    let sealed = custody.seal_t(&key).expect("seal");
    let handoff = custody.to_handoff().expect("handoff");
    let header = PersonaBlockKind::Custody.header_bytes();
    for at in destination_offsets() {
        let mut form = handoff.as_bytes().to_vec();
        form[header + at] ^= 0x01;
        let read =
            PersonaCustodyBlock::from_handoff_t(&PersonaHandoff::from_bytes(&form), NET, SLOT)
                .expect("the handoff form reads");
        let keys = custody_keys_of(&read).expect("the seeds still check");
        assert_ne!(
            keys.exit_destination(),
            &stored,
            "offset {at} is the destination's"
        );

        let mut bytes = sealed.clone();
        bytes[header + NONCE_BYTES + at] ^= 0x01;
        assert_eq!(
            PersonaCustodyBlock::open_t(&bytes, &key, NET, SLOT).err(),
            Some(PersonaBlockError::Tag),
            "offset {at}"
        );
    }
    let opened = PersonaCustodyBlock::open_t(&sealed, &key, NET, SLOT).expect("open");
    let keys = custody_keys_of(&opened).expect("custody keys");
    assert_eq!(keys.exit_destination(), &stored);
}

/// The release as a builder makes it, from the seed and not from the
/// custody keys: both outputs to the slot's exit keys, placed by the slot's
/// release key, paying `amounts`.
fn built_release_hash(amounts: [u64; 2]) -> shekyl_types::ExitOutputsHash {
    let tx_key = TxKey::from_release_seed(&derive_release_tx_key_seed(&SEED, NET, SLOT));
    let exit = derive_exit_keys(&SEED, NET, SLOT)
        .expect("exit keys derive")
        .destination(&derive_slot_claim_anchors(&SEED, NET, SLOT));
    let outputs: Vec<AmountFreeOutput> = tx_key
        .place(amounts.to_vec())
        .into_iter()
        .map(|(position, amount)| {
            AmountFreeOutput::from_output(
                &construct_output(position, exit.recipient(), amount).expect("an output builds"),
            )
        })
        .collect();
    let outputs: [AmountFreeOutput; 2] = outputs.try_into().expect("two outputs");
    exit_outputs_hash(&NET.network_id(), &outputs)
}

/// The custody keys' hash is the hash of the release the slot's keys build,
/// whatever it pays: from the wallet's bundle, and from a restarted custody
/// half's keys, rebuilt from its sealed block.
#[test]
fn the_custody_hash_is_the_hash_of_a_release_built_from_the_same_keys() {
    let key = wrapping_key(8);
    let (custody, _) = blocks(SLOT);
    let sealed = custody.seal_t(&key).expect("seal");
    let restarted =
        custody_keys_of(&PersonaCustodyBlock::open_t(&sealed, &key, NET, SLOT).expect("open"))
            .expect("custody keys");
    let bundle = derive_archival_p_keys(
        &SEED,
        &derive_exit_keys(&SEED, NET, SLOT).expect("exit keys derive"),
        &derive_slot_claim_anchors(&SEED, NET, SLOT),
    )
    .expect("bundle");
    let from_bundle = bundle.custody.exit_outputs_hash().expect("hash");
    let from_restart = restarted.exit_outputs_hash().expect("hash");
    for amounts in [
        [0, 0],
        [1, 2],
        [u64::MAX, 0],
        [50_000_000_000, 49_999_999_999],
        [0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210],
    ] {
        let built = built_release_hash(amounts);
        assert_eq!(from_bundle, built, "bundle, amounts {amounts:?}");
        assert_eq!(from_restart, built, "restart, amounts {amounts:?}");
    }
    // Another slot's keys hash another release.
    let (other, _) = blocks(SLOT + 1);
    let other = custody_keys_of(&other).expect("custody keys");
    assert_ne!(other.exit_outputs_hash().expect("hash"), from_bundle);
}

/// The ruling of 2026-12-26: a block renamed to another slot's file is
/// refused at the header, naming both slots; one whose header slot was
/// edited to match is refused at the tag.
#[test]
fn a_block_under_another_slots_name_is_refused_at_the_header_then_the_tag() {
    let key = wrapping_key(7);
    let (custody, serving) = blocks(SLOT);
    let other = SLOT + 3;
    let slot_at = HEADER_FIXED_BYTES;

    for (sealed, kind) in [
        (
            custody.seal_t(&key).expect("seal"),
            PersonaBlockKind::Custody,
        ),
        (
            serving.seal_t(&key).expect("seal"),
            PersonaBlockKind::Serving,
        ),
    ] {
        let open = |bytes: &[u8]| match kind {
            PersonaBlockKind::Custody => PersonaCustodyBlock::open_t(bytes, &key, NET, other).err(),
            _ => PersonaServingBlock::open_t(bytes, &key, NET, other).err(),
        };
        // Renamed: the file says `other`, the header says SLOT.
        assert_eq!(
            open(&sealed),
            Some(PersonaBlockError::Slot {
                expected: other,
                found: SLOT
            }),
            "{kind:?}"
        );
        // Edited to match: the header now says `other`, and the tag,
        // over the header as associated data, refuses it.
        let mut edited = sealed.clone();
        edited[slot_at..slot_at + SLOT_BYTES].copy_from_slice(&other.to_le_bytes());
        assert_eq!(open(&edited), Some(PersonaBlockError::Tag), "{kind:?}");
    }
}

#[test]
fn each_kind_takes_its_own_cipher_key() {
    let key = wrapping_key(8);
    let custody = key.aead_key(PersonaBlockKind::Custody);
    let serving = key.aead_key(PersonaBlockKind::Serving);
    let body = key.aead_key(PersonaBlockKind::BodyStore);
    assert_ne!(*custody, *serving);
    assert_ne!(*serving, *body);
    assert_ne!(*custody, *body);
}

#[test]
fn a_plaintext_of_the_wrong_length_is_refused_at_seal() {
    let key = wrapping_key(9);
    let cases = [
        (
            BlockId::Custody(SLOT),
            PersonaBlockKind::Custody.plaintext_bytes(),
        ),
        (
            BlockId::Serving(SLOT),
            PersonaBlockKind::Serving.plaintext_bytes(),
        ),
        (BlockId::BodyStore, BODY_STORE_KEY_BYTES),
    ];
    for (id, right) in cases {
        for got in [right - 1, right + 1] {
            let mut plaintext = vec![0u8; got];
            assert_eq!(
                seal(id, NET, &mut plaintext, &key, &[0u8; NONCE_BYTES]),
                Err(PersonaBlockError::Length {
                    expected: right,
                    got
                }),
                "{:?} with {got} bytes",
                id.kind()
            );
        }
        assert!(seal(id, NET, &mut vec![0u8; right], &key, &[0u8; NONCE_BYTES]).is_ok());
    }
}

#[test]
fn a_block_id_carries_a_slot_exactly_for_the_kinds_with_one() {
    for id in [
        BlockId::Custody(SLOT),
        BlockId::Serving(SLOT),
        BlockId::BodyStore,
    ] {
        assert_eq!(id.slot().is_some(), id.kind().has_slot(), "{:?}", id.kind());
        assert_eq!(header(id, NET).len(), id.kind().header_bytes());
    }
}

/// The rule-142 pins: each kind's whole sealed encoding from a fixed seed,
/// wrapping key and nonce. `schema-snapshot.yml` runs this module by its
/// path and holds each kind's version constant to its snapshot.
mod snapshot {
    use super::*;
    use std::path::PathBuf;

    const SNAP_SEED: [u8; MASTER_SEED_BYTES] = [0x21; MASTER_SEED_BYTES];
    const SNAP_WRAPPING_KEY: [u8; WRAPPING_KEY_BYTES] = [0x42; WRAPPING_KEY_BYTES];
    const SNAP_NONCE: [u8; NONCE_BYTES] = [0x5e; NONCE_BYTES];
    const SNAP_BODY_KEY: [u8; BODY_STORE_KEY_BYTES] = [0x6f; BODY_STORE_KEY_BYTES];
    const SNAP_NET: Network = Network::Mainnet;
    const SNAP_SLOT: u32 = 2;

    /// Each kind: its snapshot's stem, its version constant's name and
    /// value, and its encoding. Built inline (rule 142).
    ///
    /// The persona blocks' input is `derive_persona_handoff` of a fixed
    /// seed, not literal key bytes, on purpose: so a change to the key
    /// generation, and not only to the layout, also moves the snapshot and
    /// asks for a version bump. Key generation is pinned by
    /// `ARCHIVAL_P_DERIVE_V2`, and changing it would break every stored
    /// block through the start's mismatch alarm anyway (STS-Q18,
    /// requirement 1). Do not replace the derivation with literals.
    fn kinds() -> [(&'static str, &'static str, u8, Vec<u8>); 3] {
        let key = PersonaWrappingKey::from_bytes_in(
            &mut reserve(&PersonaWrappingKey::NEED),
            &SNAP_WRAPPING_KEY,
        );
        let (custody, serving) = derive_persona_handoff(
            &SNAP_SEED,
            &derive_exit_keys(&SNAP_SEED, SNAP_NET, SNAP_SLOT).expect("exit keys derive"),
            &derive_slot_claim_anchors(&SNAP_SEED, SNAP_NET, SNAP_SLOT),
        )
        .expect("handoff");
        // Sealed as the staking service seals: read into the arena, then
        // sealed there.
        let custody = PersonaCustodyBlock::from_handoff_t(
            &custody.to_handoff().expect("handoff"),
            SNAP_NET,
            SNAP_SLOT,
        )
        .expect("custody");
        let serving =
            PersonaServingBlock::from_handoff_t(&serving.to_handoff(), SNAP_NET, SNAP_SLOT)
                .expect("serving");
        let body = PersonaBodyStoreKey(LockedBytes::copied_from_in(
            &mut reserve(&PersonaBodyStoreKey::NEED),
            &SNAP_BODY_KEY,
        ));
        [
            (
                "persona_custody_block",
                "PERSONA_CUSTODY_BLOCK_VERSION",
                PERSONA_CUSTODY_BLOCK_VERSION,
                custody.seal_with_nonce_t(&key, &SNAP_NONCE).expect("seal"),
            ),
            (
                "persona_serving_block",
                "PERSONA_SERVING_BLOCK_VERSION",
                PERSONA_SERVING_BLOCK_VERSION,
                serving.seal_with_nonce_t(&key, &SNAP_NONCE).expect("seal"),
            ),
            (
                "persona_body_store_block",
                "PERSONA_BODY_STORE_BLOCK_VERSION",
                PERSONA_BODY_STORE_BLOCK_VERSION,
                body.seal_with_nonce(
                    &key,
                    SNAP_NET,
                    &SNAP_NONCE,
                    &mut reserve(&PersonaBodyStoreKey::PLAINTEXT_NEED),
                )
                .expect("seal"),
            ),
        ]
    }

    fn rendered(stem: &str, constant: &str, version: u8, bytes: &[u8]) -> String {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "# shekyl-crypto-pq {stem}, the sealed encoding of a fixed seed, wrapping key\n\
             # and nonce. A change here is a format change: bump {constant}\n\
             # (rust/shekyl-crypto-pq/src/archival_p_seal.rs) in the same commit.\n\
             version = {version}\n\
             bytes = {hex}\n"
        )
    }

    fn snap_path(stem: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("schemas/{stem}.snap"))
    }

    #[test]
    fn each_kinds_sealed_encoding_matches_its_committed_snapshot() {
        let update = std::env::var_os("UPDATE_SNAPSHOTS").is_some();
        for (stem, constant, version, bytes) in kinds() {
            let now = rendered(stem, constant, version, &bytes);
            if update {
                std::fs::write(snap_path(stem), &now).expect("write snapshot");
                continue;
            }
            let committed = std::fs::read_to_string(snap_path(stem)).unwrap_or_else(|_| {
                panic!("schemas/{stem}.snap is committed; regenerate with UPDATE_SNAPSHOTS=1")
            });
            assert_eq!(
                committed, now,
                "{stem}'s bytes moved. If intended, bump {constant} and run \
                 UPDATE_SNAPSHOTS=1 cargo test -p shekyl-crypto-pq --lib seal::tests::snapshot"
            );
        }
        assert!(
            !update,
            "the persona keystore snapshots were regenerated. Bump each moved kind's \
             version constant, then re-run without UPDATE_SNAPSHOTS: a run that rewrites \
             its own expectation asserts nothing."
        );
    }

    /// A pinned encoding still opens to keys that check.
    #[test]
    fn each_pinned_encoding_opens() {
        let key = PersonaWrappingKey::from_bytes_in(
            &mut reserve(&PersonaWrappingKey::NEED),
            &SNAP_WRAPPING_KEY,
        );
        let [(_, _, _, custody), (_, _, _, serving), (_, _, _, body)] = kinds();
        let custody =
            PersonaCustodyBlock::open_t(&custody, &key, SNAP_NET, SNAP_SLOT).expect("custody");
        let serving =
            PersonaServingBlock::open_t(&serving, &key, SNAP_NET, SNAP_SLOT).expect("serving");
        custody_keys_of(&custody).expect("custody keys");
        serving_keys_of(&serving).expect("serving keys");
        let body = PersonaBodyStoreKey::open_t(&body, &key, SNAP_NET).expect("body");
        assert_eq!(body.key_bytes(), &SNAP_BODY_KEY);
    }

    /// Rule 47: the workflow is this gate's other half. It must still run
    /// this module by name and pair each snapshot with its constant.
    #[test]
    fn the_workflow_runs_this_module_and_pairs_each_constant() {
        let workflow = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.github/workflows/schema-snapshot.yml");
        let text = std::fs::read_to_string(&workflow).expect("schema-snapshot.yml");
        assert!(
            text.contains("cargo test -p shekyl-crypto-pq --lib seal::tests::snapshot"),
            "schema-snapshot.yml no longer runs the persona keystore snapshots"
        );
        for (stem, constant, _, _) in kinds() {
            let pair =
                format!("\"{stem}|rust/shekyl-crypto-pq/src/archival_p_seal.rs|{constant}\"");
            assert!(
                text.contains(&pair),
                "schema-snapshot.yml lacks the pair {pair}"
            );
        }
    }
}
