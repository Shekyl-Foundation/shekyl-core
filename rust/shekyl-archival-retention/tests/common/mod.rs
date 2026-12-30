// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Decode the frozen JSON indices at the fixture edge. The settling pass
//! receives the same distinct persona and shard identities as the node.
use serde_json::Value;
use shekyl_archival_retention::{good_through, BadInterval, ShardClose, ShardCloseWire};
use shekyl_types::{PCanonicalId, ShardId};
use std::collections::{BTreeMap, BTreeSet};

pub fn parse_bad_intervals(v: &Value) -> Vec<BadInterval> {
    v.as_array()
        .expect("bad_intervals")
        .iter()
        .map(|iv| BadInterval {
            start_epoch: iv["start"].as_u64().expect("start"),
            end_exclusive: iv["end_exclusive"].as_u64().expect("end_exclusive"),
        })
        .collect()
}

pub struct CloseFixture {
    pub served: BTreeMap<PCanonicalId, BTreeSet<ShardId>>,
    pub shards: Vec<(ShardId, ShardClose)>,
}

pub fn close_fixture(ec: &Value) -> CloseFixture {
    let eligible: Vec<_> = ec["bonds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            good_through(
                b["join_epoch"].as_u64().unwrap(),
                ec["settlement_epoch"].as_u64().unwrap(),
                &parse_bad_intervals(&b["bad_intervals"]),
            )
        })
        .collect();
    let shards: Vec<_> = ec["shards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                ShardId::from_raw(s["shard_id"].as_u64().unwrap()),
                ShardClose::from_wire(ShardCloseWire {
                    has_segment: s["has_segment"].as_bool().unwrap(),
                    freeze_height: s["freeze_height"].as_u64().unwrap(),
                }),
            )
        })
        .collect();
    let mut served: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for pair in ec["credit_pairs"].as_array().unwrap() {
        let bond = pair["bond"].as_u64().unwrap();
        let shard = shards[usize::try_from(pair["shard"].as_u64().unwrap()).unwrap()].0;
        if eligible[usize::try_from(bond).unwrap()] {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&bond.to_le_bytes());
            served
                .entry(PCanonicalId::from_bytes(id))
                .or_default()
                .insert(shard);
        }
    }
    CloseFixture { served, shards }
}
