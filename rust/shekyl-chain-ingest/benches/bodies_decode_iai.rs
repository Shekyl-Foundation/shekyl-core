// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One inbound body response, decoded (`BENCHMARK_ALIGNMENT.md` BA-T45).
//!
//! **`crypto_bench_levin_bodies_decode`**: `ResponseBodies::decode` and
//! `check_form` over the response's payload: the portable-storage parse of
//! the body list under its caps, and the comparison with the request. The
//! first thing the sync model does with a body response
//! (`shekyl-chain-sync` `runs/bodies.rs`).
//!
//! The payload is the response (command 2014) a serving node gives for a
//! request of the tail of a block-path fixture's chain: the bytes
//! `serve_bodies` and the encoder produce in setup, so the decoder reads
//! what the serving side writes. The subject block lists the unit
//! fixture's spends, each carried whole.
//!
//! The bench is this crate's for the store the response is served from
//! (`bench_support.rs`). The row shares the body exchange's path set
//! with the serve: `shekyl-levin` is a normal dependency of
//! `shekyl-chain-sync-runtime`, so a change to the decoder selects both.
//!
//! An instruction count on the CI runner's x86, never a floor figure
//! (rule 176).

use std::hint::black_box;

use gungraun::{library_benchmark, library_benchmark_group, main};
use shekyl_chain_sync_runtime::serve::serve_bodies;
use shekyl_levin::{PortableMap, RequestBodies, ResponseBodies};

#[path = "support/tail.rs"]
mod tail;
use tail::{RequestedTail, SUBJECT_SPENDS, TAIL_BLOCKS};

const SPEND_1IN_2OUT: &[u8] = include_bytes!("fixtures/block_path_spend_1in_2out_unit.corpus");

/// The request for the fixture chain's tail, and the encoded response a
/// serving node answers it with.
fn served(corpus: &[u8]) -> (Vec<[u8; 32]>, Vec<u8>) {
    let tail = RequestedTail::connected(corpus);
    let response = serve_bodies(
        tail.chain.store(),
        &RequestBodies {
            hashes: tail.hashes.clone(),
        },
    )
    .expect("the serve");
    assert_eq!(response.bodies.len(), TAIL_BLOCKS, "every body is sent");
    assert_eq!(
        response.bodies[TAIL_BLOCKS - 1].txs.len(),
        SUBJECT_SPENDS,
        "the subject carries its spends"
    );
    let payload = response.store().expect("the response encodes");
    (tail.hashes, payload)
}

#[library_benchmark]
#[bench::bodies_response(args = (SPEND_1IN_2OUT), setup = served)]
fn crypto_bench_levin_bodies_decode(
    (requested, payload): (Vec<[u8; 32]>, Vec<u8>),
) -> (Vec<[u8; 32]>, Vec<u8>, ResponseBodies) {
    let response = black_box(ResponseBodies::decode(black_box(&payload)).expect("the payload"));
    response
        .check_form(&requested)
        .expect("the response answers the request");
    (requested, payload, response)
}

library_benchmark_group!(
    name = bodies_decode_group;
    benchmarks = crypto_bench_levin_bodies_decode
);

main!(library_benchmark_groups = bodies_decode_group);
