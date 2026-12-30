// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slash-scan bench (`BENCHMARK_ALIGNMENT.md` `BA-I27`) on Chain L's
//! slash wave (`CHAIN_FORGE.md` `CF-E38`): the measurement
//! `ARCHIVAL_SETTLEMENT_WRITER.md` §3.1 owes for "the scan runs once per
//! epoch on the floor".
//!
//! The wave is complete trees that withhold every draw from their join
//! on, sized to the most personas a chain admits in one epoch, all
//! demoted by one deadline pass. The forge names that pass's block
//! `slash-wave` and the deadline an epoch before it
//! [`SLASH_WAVE_EVE`]. The bench resumes the chain's store at the eve
//! (`forged_snapshot`, `CHAIN_FORGE.md` §8), then connects the epoch after
//! it out of the corpus on one thread ([`BlockPath`]): the epoch's
//! ordinary connects, then the deadline connect that slashes the wave.
//! Each block is handed its own production RandomX hash before its timed
//! calls, so the store records the chain the forge replayed.
//!
//! It prints the validate and connect times of the ordinary connects
//! (the mean over the epoch's blocks with no bundle section, and apart the
//! mean over those with one) and of the slashing connect, and the
//! ratio of the slashing validate to the ordinary one. ARW-Q1 reads the
//! **ratio**: both sides run the same code on the same machine, and the
//! floor device (rule 176) scales both. ARW-Q1 reopens if a run on the
//! floor device shows the slashing connect dominating the ordinary one.
//! The figures a CI runner prints decide nothing; what the lane asserts is
//! that the slashing connect still slashes the whole wave and lands on
//! the trace's tables.
//!
//! Until this bench the scan was measured on the store's own slash chain
//! (`shekyl-chain-store` `slash_scan_bench_tests.rs`), whose misses are
//! planted draws. That chain stays as the per-PR witness of the slash
//! writer and the `0x04` pin; its bench is this one.

// Test code: `lib.rs` declares the module under `cfg(test)`, and this says
// so in the file, where the debug-macro lint (`build.yml`) reads it. The
// bench prints its figures, which is its job, not a debug leftover.
#![cfg(test)]

use std::fs::File;
use std::io::BufReader;

use shekyl_chain_forge::{Action, SLASH_WAVE_EVE};
use shekyl_chain_rules::{Candidate, SlashLogFloor};
use shekyl_types::archival::SlashedHolding;

use crate::bench_support::{production_longhash, BlockPath, ConnectPhases};
use crate::corpus::CorpusSource;
use crate::forged_snapshot::{self, CHAIN_L};
use crate::source::{IngestEvent, Source as _};
use crate::test_support::own_hasher;

/// The event Chain L's plan names its slash-wave step with.
const SLASH_WAVE: &str = "slash-wave";

/// The trees Chain L's plan puts in its wave.
fn wave_size() -> usize {
    let fetched =
        shekyl_chain_forge::hosted::open(CHAIN_L).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let plan = manifest
        .plan
        .load()
        .unwrap_or_else(|fault| panic!("{fault}"));
    let mut waves = plan.steps.iter().filter_map(|step| match step.action {
        Action::SlashWave { count, .. } => Some(count),
        _ => None,
    });
    let count = waves.next().expect("Chain L's plan has a slash wave");
    assert!(waves.next().is_none(), "Chain L's plan has one slash wave");
    usize::try_from(count).expect("fits")
}

/// The corpus's blocks after `eve` through `wave`, read once, in order.
///
/// # Panics
///
/// A record in that range is not an extend: the epoch the bench times is
/// main-chain blocks only.
fn epoch_after(
    corpus: &std::path::Path,
    eve: forged_snapshot::MainEvent,
    wave: forged_snapshot::MainEvent,
) -> Vec<Candidate> {
    let mut source = CorpusSource::open(BufReader::new(
        File::open(corpus).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("Chain L's corpus: {fault}"));
    let mut blocks = Vec::new();
    while let Some(next) = source
        .next()
        .unwrap_or_else(|fault| panic!("Chain L's corpus: {fault}"))
    {
        let record = next.seq.to_raw();
        if record <= eve.record.to_raw() {
            continue;
        }
        match next.event {
            IngestEvent::Extend(candidate) => blocks.push(*candidate),
            other => panic!(
                "record {record}, between `{SLASH_WAVE_EVE}` and `{SLASH_WAVE}`, is not an \
                 extend: {other:?}"
            ),
        }
        if record == wave.record.to_raw() {
            return blocks;
        }
    }
    panic!("Chain L's corpus ends before `{SLASH_WAVE}`")
}

/// The mean validate and connect of `phases`, in seconds; `None` for none.
fn mean(phases: &[ConnectPhases]) -> Option<(f64, f64)> {
    let n = f64::from(u32::try_from(phases.len()).expect("an epoch's blocks"));
    (!phases.is_empty()).then(|| {
        (
            phases.iter().map(|p| p.validate_s).sum::<f64>() / n,
            phases.iter().map(|p| p.connect_s).sum::<f64>() / n,
        )
    })
}

/// The slash-scan bench: Chain L's slashing connect against the ordinary
/// connects of its epoch.
///
/// Ignored: it replays Chain L from genesis to the eve when the snapshot
/// cache holds none, then hashes an epoch under production RandomX; the
/// nightly ignored lane runs it.
#[test]
#[ignore = "chain-ingest-ignored: Chain L replayed from genesis to `slash-wave-eve`, unless the cache holds it, then its last epoch connected under production RandomX"]
fn the_slash_wave_connect_against_its_epochs_ordinary_ones() {
    let _lane = crate::test_support::lane_time!();
    let at = forged_snapshot::event(CHAIN_L, SLASH_WAVE_EVE);
    let eve = at.main(SLASH_WAVE_EVE);
    let wave = at.main(SLASH_WAVE);
    assert_eq!(
        wave.height.to_raw(),
        eve.height.to_raw() + at.settlement_epoch_blocks(),
        "`{SLASH_WAVE_EVE}` is the deadline an epoch before `{SLASH_WAVE}`"
    );
    let size = wave_size();
    let blocks = epoch_after(&at.corpus(), eve, wave);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime for the snapshot's replay");
    let started = std::time::Instant::now();
    let ensured = runtime.block_on(at.ensure());
    eprintln!("{}", ensured.readiness(at.name(), started.elapsed()));
    let rules = at.rules();
    let mut chain = BlockPath::resumed(|to| at.open(ensured.cached(), to), rules);
    let own = own_hasher();

    let mut bare = Vec::new();
    let mut sectioned = Vec::new();
    let mut slashing = None;
    for candidate in blocks {
        let with_section = !candidate.bundle_bodies.is_empty();
        let claimed = chain.claims(&candidate);
        chain.remember_window(&claimed);
        let hashed = production_longhash(&own.pow, &candidate, &claimed);
        let height = claimed.height;
        let formed = chain.form_hashed(candidate, &claimed, &hashed);
        let phases = chain.connect_phased(formed, &claimed);
        if height == wave.height {
            slashing = Some(phases);
        } else if with_section {
            sectioned.push(phases);
        } else {
            bare.push(phases);
        }
    }
    let slashing = slashing.expect("the walk ends at the slashing connect");

    // The subject: the slashing connect demoted the whole wave, and only
    // it. Every slash the epoch logged is a complete tree's, at
    // `slash-wave`.
    let in_force = rules.in_force(wave.height);
    let floor = SlashLogFloor::under(
        wave.height,
        in_force.settlement_schedule().blocks(),
        in_force.reorg_cap(),
    );
    let logged = chain
        .store()
        .begin_read()
        .and_then(|read| read.slash_log_rows_after(eve.height, floor))
        .expect("the slash log reads");
    assert!(
        logged.iter().all(|row| row.height == wave.height),
        "every slash after `{SLASH_WAVE_EVE}` is at `{SLASH_WAVE}`"
    );
    assert_eq!(
        logged.len(),
        size,
        "the slashing connect logs exactly the wave's {size} demotions"
    );
    assert!(
        logged
            .iter()
            .all(|row| row.entry.holding == SlashedHolding::CompleteTree),
        "every demotion in the wave is a complete tree"
    );
    assert_eq!(
        chain.tables_digest(),
        at.digest_at(SLASH_WAVE),
        "the store at `{SLASH_WAVE}` is the trace's"
    );

    let (bare_validate, bare_connect) =
        mean(&bare).expect("the epoch has blocks with no bundle section");
    println!(
        "slash-scan bench on Chain L: {size} trees slashed at height {}",
        wave.height
    );
    println!(
        "  ordinary, no section ({} blocks): validate {:.6} s, connect {:.6} s (means)",
        bare.len(),
        bare_validate,
        bare_connect
    );
    if let Some((validate, connect)) = mean(&sectioned) {
        println!(
            "  ordinary, a section ({} blocks): validate {validate:.6} s, connect {connect:.6} s (means)",
            sectioned.len()
        );
    }
    println!(
        "  slashing: validate {:.6} s, connect {:.6} s",
        slashing.validate_s, slashing.connect_s
    );
    println!(
        "  ratio, slashing to ordinary: validate {:.2}, connect {:.2}",
        slashing.validate_s / bare_validate,
        slashing.connect_s / bare_connect
    );
}
