// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The four section caps held to the encoder (`ARCHIVAL_SETTLEMENT_WRITER.md`
//! §18.5): the largest legal message of each command, built at the test
//! epoch's section bound, encodes within its cap. 2015 and 2017 are exact
//! counts, so they are held equal; 2008 and 2014 are over-bounds, so they
//! are held from above, at the shapes that fill their framing.

use shekyl_economics::BLOCK_WEIGHT_MAX_BYTES;
use shekyl_levin::{
    encoded_body_len, new_bundle_cap, new_compact_block_cap, response_bodies_cap,
    BlockCompleteEntry, HeldBundleBody, NewBundle, NewCompactBlock, PortableMap, ResponseBodies,
    ResponseBundleBodies, ResponseBundleBodiesSize, TxBlobEntry, BODIES_RESPONSE_BYTES, HASH_SIZE,
    MAX_BLOCK_TXS, MAX_BODIES_REQUESTED,
};
use shekyl_types::archival::SectionBytes;
use shekyl_types::{ArchivalLength, PqcAuthHash, PrunableHash};
use shekyl_wire::block::MAX_BLOCK_HEADER_SIZE;
use shekyl_wire::varint::MAX_VARINT_LEN;
use shekyl_wire::{BlockBody, SkeletonTx, TxBody, MIN_PRUNED_SEGMENT};

#[path = "support/caps.rs"]
mod caps;

fn usize_of(n: u64) -> usize {
    usize::try_from(n).expect("fits usize")
}

fn len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("fits u64")
}

/// `total` bytes cut into `count` blobs, as even as they come.
fn blobs(count: u64, total: u64) -> Vec<Vec<u8>> {
    if count == 0 {
        return Vec::new();
    }
    let each = total / count;
    let extra = total % count;
    (0..count)
        .map(|i| vec![0xA5; usize_of(each + u64::from(i < extra))])
        .collect()
}

/// The block blob beside [`MAX_BLOCK_TXS`] listed transactions: the header
/// bound, the count varint and one hash each.
fn block_blob() -> Vec<u8> {
    vec![0x5A; MAX_BLOCK_HEADER_SIZE + MAX_VARINT_LEN + MAX_BLOCK_TXS * HASH_SIZE]
}

/// The count and its exact encoder agree for every shape of answer.
///
/// Red edit: drop the hash's member from `with`. Every non-empty answer
/// then counts short.
#[test]
fn the_bundle_body_answer_count_is_the_encoder() {
    let one = caps::bundle().bodies();
    for lens in [
        vec![],
        vec![0],
        vec![one],
        vec![63, 64, 16_383, 16_384],
        vec![one; 500],
    ] {
        let answer = ResponseBundleBodies {
            bodies: lens
                .iter()
                .enumerate()
                .map(|(i, body_len)| HeldBundleBody {
                    hash: [u8::try_from(i % 251).expect("fits"); HASH_SIZE],
                    body: vec![0; usize_of(*body_len)],
                })
                .collect(),
        };
        let counted = lens
            .iter()
            .fold(ResponseBundleBodiesSize::EMPTY, |size, body_len| {
                size.with(*body_len)
            })
            .encoded_len();
        assert_eq!(
            u128::from(len(&answer.store().expect("stores"))),
            counted,
            "{}",
            lens.len()
        );
    }
}

/// A bundle relay at the bound is exactly the cap, and one more byte of
/// body is past it.
///
/// Red edit: drop the reference's member from `new_bundle_cap`. The relay
/// at the bound is then over the cap.
#[test]
fn a_bundle_at_the_bound_is_the_cap() {
    let bound = caps::bundle();
    let relay = NewBundle {
        reference: vec![1; usize_of(bound.references())],
        body: vec![2; usize_of(bound.bodies())],
    };
    let cap = new_bundle_cap(bound);
    assert_eq!(len(&relay.store().expect("stores")), cap);
    let more = NewBundle {
        body: vec![2; usize_of(bound.bodies() + 1)],
        ..relay
    };
    assert!(len(&more.store().expect("stores")) > cap);
}

/// The largest compact block encodes within its cap: the block blob, the
/// transactions filling block weight in the pruned form (the larger
/// entry), the weight field written, and the section's references at the
/// bound.
///
/// Red edit: drop the references term from `new_compact_block_cap`, or
/// the weight term. The block is then over the cap.
#[test]
fn the_largest_compact_block_is_within_its_cap() {
    let section = caps::section();
    let entry = BlockCompleteEntry {
        pruned: true,
        block: block_blob(),
        block_weight: BLOCK_WEIGHT_MAX_BYTES,
        txs: blobs(
            u64::try_from(MAX_BLOCK_TXS).expect("fits"),
            BLOCK_WEIGHT_MAX_BYTES,
        )
        .into_iter()
        .map(|blob| TxBlobEntry {
            blob,
            prunable_hash: [7; HASH_SIZE],
        })
        .collect(),
        bundle_references: blobs(section.elements(), section.references()),
    };
    let block = NewCompactBlock {
        b: entry,
        current_blockchain_height: u64::MAX,
    };
    let encoded = len(&block.store().expect("stores"));
    let cap = new_compact_block_cap(section);
    assert!(encoded <= cap, "{encoded} over {cap}");
    // Without its references the block is far under a cap that has none:
    // the references term is what this block's size needs.
    let bare = new_compact_block_cap(SectionBytes::EMPTY);
    assert!(encoded > bare, "{encoded} within {bare}");
}

/// Skeletons whose unprunable segments sum to `total`, one per listed
/// transaction.
fn skeletons(count: u64, total: u64) -> Vec<TxBody> {
    blobs(count, total)
        .into_iter()
        .map(|unprunable| {
            TxBody::Skeleton(SkeletonTx {
                unprunable,
                prunable_hash: PrunableHash::from_bytes([3; 32]),
                pqc_auth_hash: Some(PqcAuthHash::from_bytes([4; 32])),
                archival_len: ArchivalLength::from_raw(u64::MAX),
            })
        })
        .collect()
}

fn hashes(count: usize) -> Vec<[u8; HASH_SIZE]> {
    (0..count)
        .map(|i| {
            let mut hash = [0u8; HASH_SIZE];
            hash[..8].copy_from_slice(&u64::try_from(i).expect("fits").to_le_bytes());
            hash
        })
        .collect()
}

/// One largest body, the rest of the request deferred: the block and its
/// skeletons filling block weight, and the whole section at the bound. At
/// [`caps::SIZES`] and at [`caps::LARGE`].
///
/// Red edit: drop the bodies array from `response_bodies_cap`'s largest
/// body. The answer is then over the cap.
#[test]
fn one_largest_body_is_within_the_bodies_cap() {
    for sizes in [caps::SIZES, caps::LARGE] {
        one_largest_body_at(caps::section_at(sizes));
    }
}

fn one_largest_body_at(section: SectionBytes) {
    let body = BlockBody {
        block: block_blob(),
        txs: skeletons(
            u64::try_from(MAX_BLOCK_TXS).expect("fits"),
            BLOCK_WEIGHT_MAX_BYTES,
        ),
        bundle_references: blobs(section.elements(), section.references()),
        bundle_bodies: blobs(section.elements(), section.bodies()),
    };
    assert!(u64::try_from(encoded_body_len(&body)).expect("fits") > BODIES_RESPONSE_BYTES);
    let rest = MAX_BODIES_REQUESTED - 1;
    let answer = ResponseBodies {
        bodies: vec![body],
        deferred: hashes(rest),
        missed_ids: Vec::new(),
    };
    let encoded = len(&answer.store().expect("stores"));
    let cap = response_bodies_cap(section);
    assert!(encoded <= cap, "{encoded} over {cap}");
}

/// The budget filled to its last byte by as many bodies as one request may
/// name: every requested block sent, each listing minimum skeletons, the
/// framing-heaviest transactions. A body charges its encoded length, so the
/// framing is inside the budget, and the cap has no term that grows with
/// how many blocks a request names beyond the hash lists. At a section
/// small enough that the budget is the cap's larger term.
///
/// Red edit: take the largest body's bytes alone as the sent bodies in
/// `response_bodies_wide`. The answer is then over the cap.
#[test]
fn a_budget_of_small_bodies_is_within_the_bodies_cap() {
    let budget = usize_of(BODIES_RESPONSE_BYTES);
    let count = MAX_BODIES_REQUESTED;
    let segment = u64::try_from(MIN_PRUNED_SEGMENT).expect("fits");
    let txs = 20;
    let small = |total: usize| {
        let bare = BlockBody {
            block: Vec::new(),
            txs: skeletons(txs, txs * segment),
            bundle_references: Vec::new(),
            bundle_bodies: Vec::new(),
        };
        // The block's length varint is one byte when empty and two here.
        let block = vec![0x5A; total - encoded_body_len(&bare) - 1];
        let body = BlockBody { block, ..bare };
        assert_eq!(encoded_body_len(&body), total);
        body
    };
    let each = budget / count;
    let extra = budget % count;
    let bodies: Vec<BlockBody> = (0..count)
        .map(|i| small(each + usize::from(i < extra)))
        .collect();
    assert_eq!(bodies.iter().map(encoded_body_len).sum::<usize>(), budget);
    let answer = ResponseBodies {
        bodies,
        deferred: Vec::new(),
        missed_ids: Vec::new(),
    };
    let encoded = len(&answer.store().expect("the budget admits it"));
    assert!(encoded > BODIES_RESPONSE_BYTES);
    let cap = response_bodies_cap(SectionBytes::EMPTY);
    assert!(encoded <= cap, "{encoded} over {cap}");
    // What the cap holds above this answer is the two hash lists.
    let lists = 2 * u64::try_from(count * HASH_SIZE).expect("fits") + 64;
    assert!(cap - encoded <= lists, "{encoded} far under {cap}");
}
