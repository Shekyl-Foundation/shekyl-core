#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The chain store's `#[ignore]`d set, run by nightly.yml's store-ignored
# job. The set lives here, in the tree under test, and not in the workflow
# file: the copy of nightly.yml that runs a leg need not be the tested
# tree's own (a dispatch with `ref` runs one branch's file over another's
# tree), so a set written there would judge one branch by another's list
# (#1094 and #1095: a test deleted on dev on 2026-10-09 stayed named in
# main's copy). Each branch judges itself, and the `workflow_dispatch` `ref`
# input proves a branch's own set.
#
# The set: the two benches (`weights_read_bench`, `slash_scan_bench`) and
# the RT-W10 floor-device harness (`rt_w10_coinbase_span_cost`), which here
# writes into a temporary directory it removes: the run proves the harness
# still runs, and its timings off the floor device are not a measurement.
# The slash bench starts from the forged shard-fill chain (CHAIN_FORGE.md
# CF-4a), fetched by its pin before anything runs. An `#[ignore]`d test no
# scheduled lane runs is a deleted test with a comment on it.
#
# Rule 47: the lane asserts every subject it owns is in the set before
# running it — a renamed, deleted or un-ignored member fails here by name,
# not by passing a run that no longer contains it. The names are the lane's
# charter; a further ignored test runs too and is counted, and joins the
# list when it is this lane's to own. The benches run at their defaults: a
# default that builds a chain the constants refuse is exactly what this lane
# exists to see. Rule 46: the listing is captured once and judged, and the
# count that judges it reads to the end of its input (a `grep -q` can end
# the pipe early and fail `pipefail` on a match); the run's own exit is the
# verdict and travels through no pipe.
#
# `--check` (ignored_set_mode.sh) stops after this judgement. The per-PR
# Rust job uses it; the run below is the nightly lane.
set -euo pipefail
. "$(dirname "$0")/ignored_set_mode.sh"
ignored_set_mode "$@"
cd "$(dirname "$0")/../../rust"
branch="${BRANCH:-the checked-out ref}"

list=$(cargo test --locked "${ignored_set_profile[@]}" -p shekyl-chain-store --lib -- --list --ignored)
for subject in \
  'store::rt_w10_cost::rt_w10_coinbase_span_cost' \
  'store::slash_scan_bench_tests::slash_scan_bench' \
  'store::weights_read_bench_tests::weights_read_bench'
do
  matches=$(printf '%s\n' "$list" | grep -cxF -- "${subject}: test" || true)
  if [ "${matches}" -eq 0 ]; then
    echo "::error::${subject} is not in shekyl-chain-store's ignored set"
    exit 1
  fi
done
count=$(printf '%s\n' "$list" | grep -c ': test$')
echo "shekyl-chain-store ignored set: ${count} test(s)"
ignored_set_stop_after_judgement

# The forged shard-fill chain the slash bench starts from (CHAIN_FORGE.md
# CF-4a), pulled by its pin and checked layer by layer before anything
# reads it. A missing or damaged copy stops the lane here, by name.
python3 ../scripts/ci/fetch_test_chain.py shard-fill

START=$(date +%s)
cargo test --locked --release -p shekyl-chain-store --lib -- --ignored --nocapture --exact
END=$(date +%s)
echo "::notice::Chain store ignored set completed on ${branch} in $((END - START))s (budget 120m)"
