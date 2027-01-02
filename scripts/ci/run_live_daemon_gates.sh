#!/usr/bin/env bash
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Armed #[ignore]d regtest_e2e gates against a live shekyld.
#
# Invoked from .github/workflows/build.yml after the daemon is built. The
# script locates the repo from its own path, so SHEKYLD_BIN resolves inside
# the job container (where github.workspace is the host path, not this tree).
#
# A gate belongs on ARMED only once it has been OBSERVED FAILING for the
# reason it exists. `cargo test --exact` on a moved name exits 0 with
# "0 passed", so a rename would otherwise turn a gate off silently.
#
# Enumeration is `cargo test -- --list --ignored`, the runner's own answer.
# A grep over source counts `#[ignore]` written in doc comments too
# (21 lines, 17 attributes) and would silently disagree with the runner.
#
# The accounting is the load-bearing ratchet: every ignored test is on
# exactly one of the six lists below (ARMED, ARMED_SLOW, ARMED_EMBARGO,
# ARMED_TOR, ACCEPTANCE, DECIDED_DARK), so the undecided set is empty by
# construction.
#
# The work splits, and the split is deliberate. The per-name existence checks
# catch a gate RENAMED OR DELETED -- naming it, and saying the gate is now
# off. The identity catches one ADDED that nobody decided. Because every
# ignored test is named by one of the lists, a deletion always trips a name
# check BEFORE the arithmetic, so the identity fires in the "too many"
# direction only and its message is written for that case. Verified by
# biting it: deleting an armed gate reports the name, not a count mismatch.
#
# Five lanes share this script (GATE_LANE, default "pr"):
#   pr    — ARMED, per-PR in build.yml (each gate <= ~3.5 min, measured
#           2026-09-08 local Release; sum ~20 min).
#   slow  — ARMED_SLOW, the nightly live-daemon workflow (depth-3 spend
#           780 s measured 2026-09-08 local Release, and the two slice-7
#           gates — too heavy per-PR, still consensus gates; the walks of
#           a stake that never posts; and the walks that start on Chain
#           L's snapshots and post no bond, each snapshot built when the
#           lane reaches its walk).
#   embargo — ARMED_EMBARGO, its own leg of the nightly live-daemon
#           workflow: the relay embargo's two live walks. Each waits for
#           a real embargo fire, which is a random draw (mean 230 s on
#           the clearnet connector the walks use), so their run time has
#           no fixed bound and would time the slow lane out on a long
#           draw. A leg of their own keeps a long draw from reddening the
#           consensus gates.
#   tor   — ARMED_TOR, its own leg of the nightly live-daemon workflow,
#           with the pinned bundle staged: the walks whose subject waits
#           on a persona's onion being published on the public Tor
#           network (SINGLE_STAKE_ENTRY.md SV-Q4: a bond post is sent
#           only once its persona's onion is up). Every walk that bonds
#           a persona is here: the post is the stake lifecycle owner's
#           act, and no walk sends one past the owner. Two of them start
#           on Chain L's snapshots, each built when the lane reaches
#           that walk. Tor's bootstrap and
#           publication take minutes and vary with the network, so a
#           slow network reddens this leg and not the consensus gates
#           (Rick, 2026-12-10). Needs SHEKYL_TEST_TOR_BINARY, the pinned
#           bundle's tor.
#   acceptance — ACCEPTANCE, run by hand on a quiet fleet VM under a
#           USAGE.md claim (Rick, 2026-11-14): the emission walk over Tor,
#           about thirteen hours, on the public Tor network with the pinned
#           managed Tor. It WAITS on a healthy public onion network: run it
#           when the Tor lane reports the network healthy, and rerun a
#           failure on propagation. Then it runs before each release cut.
#           It has no per-PR coverage: its capture is a run record, never a
#           committed corpus (CHAIN_FORGE.md CF-R6), and the corpus role
#           passes to Chain L. Needs
#           SHEKYL_TEST_TOR_BINARY, the pinned bundle's tor
#           (scripts/release/tor_bundle.py stage).
# Every lane name-checks ALL lists, so a rename is caught in every run.
#
# PR #660 ruled against a cost tier on the grounds that a nightly tier
# without a route by which a human sees its reds joins a silence. That
# named criterion is met here: nightly-live-daemon-slow.yml opens (or
# comments on) a tracking issue on failure, so a slow-lane red is pushed
# at a human rather than waiting to be noticed. If that notification step
# is ever removed, the split loses its justification and the slow gates
# move back to ARMED.
#
# LAUNCHING A LONG RUN ON A HOST. Start this script with
#   setsid -f env --default-signal=INT,HUP scripts/ci/run_live_daemon_gates.sh
# (or from an interactive shell whose stops are not ignored), never with
# `nohup` or a background `&` from a script. `nohup` starts it with SIGHUP
# ignored, and a non-interactive shell's `&` starts it with SIGINT ignored.
# A non-interactive shell cannot trap or reset a signal it was started with
# ignored, so this script's own `trap` cannot undo such a launch. Every
# process it spawns inherits the ignore, the wallet server honours it, and
# a stop the gates send would then never arrive.
# each_stop_signal_closes_the_wallet (ARMED) reads its own start and
# refuses such a launch at once, naming the ignored signal.
#
# `setsid -f` puts the run in a session of its own, so closing the login
# cannot hang it up, but it keeps any ignore it inherits: launched from
# inside a `nohup` or a script's `&`, it still passes the ignore on.
# `env --default-signal` (GNU coreutils) resets SIGINT and SIGHUP to their
# defaults before the script starts, so the line above works from any
# shell.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

export SHEKYLD_BIN="${SHEKYLD_BIN:-$REPO_ROOT/build/bin/shekyld}"
test -x "$SHEKYLD_BIN" || {
  echo "FATAL: no shekyld at $SHEKYLD_BIN" >&2
  exit 1
}
export SHEKYL_CLI_BIN="${SHEKYL_CLI_BIN:-$REPO_ROOT/build/bin/shekyl-cli}"
test -x "$SHEKYL_CLI_BIN" || {
  echo "FATAL: no shekyl-cli at $SHEKYL_CLI_BIN" >&2
  exit 1
}
export SHEKYL_WALLET_RPC_BIN="${SHEKYL_WALLET_RPC_BIN:-$REPO_ROOT/build/bin/shekyl-wallet-rpc}"
test -x "$SHEKYL_WALLET_RPC_BIN" || {
  echo "FATAL: no shekyl-wallet-rpc at $SHEKYL_WALLET_RPC_BIN" >&2
  exit 1
}

cd rust

ignored="$(mktemp)"
gate_log="$(mktemp)"
trap 'rm -f "$ignored" "$gate_log"' EXIT

# Redirected, not piped: a pipeline's status is the last command's, so
# `| tee` would swallow cargo's verdict.
cargo test -p shekyl-engine-core --lib -- --list --ignored >"$ignored" 2>&1

# `grep -c` exits 1 on zero matches, which `set -e` would turn into a
# bare abort with no message — and zero matches is exactly the case this
# must report, not die on (rule 47: assert your own subject).
# Checked FIRST: if the enumeration is empty every name below looks
# renamed, and the gate would blame seventeen tests for one broken command.
regtest_ignored=$(grep -c '^engine::regtest_e2e::.*: test$' "$ignored" || true)
[ "${regtest_ignored:-0}" -gt 0 ] || {
  echo "FATAL: enumerated no regtest_e2e ignored tests — the module moved or the enumeration broke" >&2
  exit 1
}

# Declared once. The lane loop iterates one list and the undecided count is
# derived from all three, so they cannot drift.
#
# Every armed gate carries its red observation (the date it was seen failing
# for its own reason — a doc'd historical red or a 2026-09-08 sabotage run
# that inverted the gate's subject assertion and watched it panic there):
#   restricted_listener / ported_console / ported_p2p / native_handlers /
#     e2e_fcmp_spend_accepted_by_daemon — pre-existing (armed 2026-09-07;
#     the north-star also failed red in CI 2026-09-08, PR #656).
#   e2e_fcmp_spend_reorg_restores_pool_and_fee — sabotage 2026-09-23:
#     fee-delta expected value dropped `+ txn_fee`; panicked at the mined
#     sum (8455500000) against the pre-mine sum (0).
#   regtest_daemon_spawns_and_mines_to_wallet_address — sabotage 2026-09-08.
#   e2e_refresh_scans_coinbase_balance — historical red: RpcError::
#     InvalidNode("invalid block") before the shekyl-wire parse migration.
#   e2e_trim_curve_tree_restores_grow_root — sabotage 2026-09-08.
#   e2e_arm3_phantom_slot_collected_at_open — sabotage 2026-09-08.
#     Stays armed: it persists a bond locally and never broadcasts one.
#   jsonrpc_we_carries_handler_status_through_the_result_envelope — the
#     result-envelope leg split out of restricted_listener_* by PR #782;
#     sabotage 2026-09-18 (envelope pointer inverted, panicked there).
#   get_output_histogram_stays_unrouted — PR #782's deletion falsifier
#     (SOK-Q3): red by construction on any tree that routes the method
#     (dev at 8494f2a27 does); sabotage 2026-09-18 (expected message
#     inverted, panicked there).
#   restricted_listener_is_withheld_status_and_capped_by_native_handlers — the
#     gate armed 2026-09-07 as restricted_listener_applies_request_caps_
#     through_the_ffi_bridge, renamed in RK-5c commit 4 when its last leg
#     (/get_info) went native and it stopped saying anything about the
#     bridge. Sabotage 2026-10-10, daemon rebuilt: the listener's posture
#     mapped to full disclosure for every caller; panicked at "each listener
#     must say which it is".
#   get_info_console_commands_answer_on_the_in_process_arm — RK-5c commit
#     4: status, diff, version and print_pool_stats on the daemon's own
#     console. Sabotage 2026-10-10, daemon rebuilt: `diff` cut off from the
#     native method; panicked at "the in-process diff must name the live
#     tip" after `status` had passed.
#   restricted_listener_hides_a_transaction_this_node_has_not_broadcast —
#     the origin guard anchored on include_sensitive (RK-5c commit 1), two
#     daemons. Sabotage 2026-10-09, twice, each rebuilding the daemon:
#     dispatch_json passing nullptr for the origin panicked naming the three
#     bridged pool routes and not the native one; the native
#     /get_transactions handler passing `true` for the flag panicked naming
#     that route alone. ~77 s measured, local Release daemon.
#   sync::a_dialing_node_hands_its_tip_to_the_peer_it_dials — DX-Q2 item 5 (the
#     design review's M2): a restarted node's first outbound handshake
#     carries the tip it read from its store. Two daemons, one restart.
#     Red check seen 2026-10-29 (the flip's owner, local debug build) with
#     the tip forwarder disabled in shekyl-node: "the restarted A never
#     handed B its tip: after 90s: fresh incoming connections on B: []
#     (wanted one at height Some(21))", 114 s. Green 35 s measured
#     2026-10-29, local debug build.
ARMED=(
  engine::regtest_e2e::origin::restricted_listener_is_withheld_status_and_capped_by_native_handlers
  # Renamed 2026-11-03 (R8): the words run through shekyl-cli, not the
  # daemon's stdin. Observed red 2026-11-03 with the genesis assertion
  # inverted to "NOT-A-COINBASE": panicked at "tx show must locate the
  # genesis coinbase".
  engine::regtest_e2e::tx_show_and_chain_spent_answer_through_shekyl_cli
  # Renamed 2026-11-03 (R8). Observed red 2026-11-03 with the offline
  # line inverted to "P2P: online": panicked at "sync status must render
  # the live core's P2P state".
  engine::regtest_e2e::peer_words_answer_through_shekyl_cli
  # Renamed at RPC 4.0 (RW-Q8): the caps are `bound.tx` and
  # `bound.key-image` on `tx_list` and `chain_spent`.
  engine::regtest_e2e::handlers_apply_their_own_request_caps
  engine::regtest_e2e::e2e_fcmp_spend_accepted_by_daemon
  engine::regtest_e2e::e2e_fcmp_spend_reorg_restores_pool_and_fee
  engine::regtest_e2e::regtest_daemon_spawns_and_mines_to_wallet_address
  engine::regtest_e2e::a_stops_last_line_reaches_the_log_file
  # The 2026-11-02 incident itself (#1346): the chain on a 1 MiB tmpfs,
  # mined until a commit meets ENOSPC, no signal sent. The daemon logs the
  # fault at error, logs that it stops on it, and exits failed. Needs
  # SHEKYL_SMALL_DISK (checked below). Observed red 2026-11-11, twice,
  # each against a rebuilt daemon: with the fault line at warn it
  # panicked at "the fault is recorded below `error`" (122 s); with the
  # run loop not reading the node's end it panicked at "the daemon has
  # refused to mine for 120s ... and is still up: a half-up node"
  # (reconstructed run, 223 s). That 223 s is the measurement, not the
  # 34 minutes the node stayed up on 2026-11-02. The bound covers the
  # call in flight. Green 110 s, local debug daemon.
  engine::regtest_e2e::full_disk::a_full_disk_stops_the_daemon_with_an_error_line_and_a_failed_exit
  # The other half (#1346): a SIGTERM after three mined blocks logs
  # nothing at error and exits 0. Observed red 2026-11-11 against a
  # daemon rebuilt to log an error line in its teardown: panicked at "a
  # requested stop logged". Green 8 s with the stop gate above.
  engine::regtest_e2e::a_requested_stop_logs_no_error_and_exits_0
  # The dependency round (redb 4.6, whose close waits for the reads in
  # progress): a wallet closed mid-scan, at a frame the scan reports,
  # closes and reopens where it was; then SIGTERM stops the daemon.
  # Prints both closes' durations. Observed red 2026-11-21 against an
  # engine rebuilt to forget itself at release (its stores left open):
  # panicked at "the wallet closed mid-scan reopens" (AlreadyLocked).
  # Green 104-125 s on a build VM: the wallet's close 8-11 ms; the
  # daemon's SIGTERM to its exit 17-24 ms (waited on the exit itself;
  # its own line: the node closed in 6-9 ms).
  engine::regtest_e2e::a_close_during_a_scan_keeps_the_wallet_and_the_daemon_stops
  # The daemon side of the same round: SIGTERM to the daemon while a
  # wallet's scan reads from it. The daemon exits 0 within 60 s, the scan
  # ends with an error (its block fetches retry a bounded number of
  # times), and the wallet closes and reopens where it was. Prints the
  # stop's duration. Observed red 2026-11-21 against a producer whose
  # block fetches never give up (MAX_BLOCK_FETCH_RETRIES = u32::MAX):
  # panicked at "the scan did not end within 60s of its daemon's stop".
  # Green 124-129 s on a build VM: the daemon's stop mid-scan 21-27 ms
  # from SIGTERM to its exit (its own line: the node closed in 8 ms).
  engine::regtest_e2e::a_daemon_stopped_mid_scan_exits_and_the_wallet_keeps_its_place
  engine::regtest_e2e::e2e_refresh_scans_coinbase_balance
  engine::regtest_e2e::e2e_trim_curve_tree_restores_grow_root
  engine::regtest_e2e::e2e_arm3_phantom_slot_collected_at_open
  # Replaces the result-envelope leg at RPC 4.0 (RW-Q3): a refusal is an
  # error object, never a status word inside a result.
  engine::regtest_e2e::chain_coinbase_sum_refuses_a_range_past_the_tip
  engine::regtest_e2e::get_output_histogram_stays_unrouted
  engine::regtest_e2e::origin::restricted_listener_hides_a_transaction_this_node_has_not_broadcast
  engine::regtest_e2e::origin::restricted_listener_names_a_transaction_this_node_shows
  # Renamed 2026-11-03 (R8): daemon status, chain difficulty, version and
  # txpool stats through shekyl-cli. Observed red 2026-11-03 with the
  # diff assertion inverted to "NOT-THE-TIP": panicked at "the in-process
  # diff must name the live tip".
  engine::regtest_e2e::origin::daemon_words_answer_through_shekyl_cli
  # Renamed 2026-11-04 (NI-R8): dev-rpc is regtest's alone, so the armed
  # switch is held on regtest; a testnet daemon given it is refused at load.
  engine::regtest_e2e::the_armed_switch_serves_two_levers_and_knows_no_third
  engine::regtest_e2e::sync::a_dialing_node_hands_its_tip_to_the_peer_it_dials
  # Observed red 2026-10-30 on the flip at e4280bfbf5 before the sync-head
  # fix: the joiner stood at height 21 of 101 (one span) until the deadline.
  engine::regtest_e2e::sync::a_node_syncs_a_chain_longer_than_the_doors_window_from_a_peer
  # CS-Q2 step 8, the declaration (Rick, 2026-11-01). Observed red
  # 2026-11-01 on the #1237 head before it (a95bc9afa5): the offline
  # testnet node posted no template at open, refused mine.not_synced
  # (no_view); the closed node whose last peer left refused
  # mine.not_synced. Green 106 s and 49 s, local Release daemon. The
  # testnet gate mined one block then, real proof of work at the
  # network's difficulty: 5 s, 123 s and past the 180 s HTTP timeout on
  # one 2-CPU runner (2026-11-02), so it was split: the testnet half
  # reads synced and a posted template at open, the regtest half mines
  # under dev-difficulty.
  engine::regtest_e2e::sync::an_offline_testnet_node_is_synced_at_open
  engine::regtest_e2e::sync::an_offline_regtest_node_mines
  engine::regtest_e2e::sync::a_closed_node_whose_peer_is_down_mines_and_opens_when_it_arrives
  # The CS-5 tune-up §2: a block mined by generateblocks and one taken by
  # submit_block reach the peer by relay. Observed red 2026-11-04 with the
  # model's relay of a local tip removed: "the peer did not take the block
  # generateblocks made within 20s". Green 4.4 s, local Release daemon.
  engine::regtest_e2e::sync::a_block_a_node_mines_reaches_its_peer_by_relay
  # A19 (#1362): a real shekyl-wallet-rpc process, killed, signalled and
  # refused a write. The kill gate was observed red 2026-11-13 for its
  # own subject before the canonical tx-key mint: the reopened wallet's
  # OUTBOUND proof refused "tx_key_secret is not a canonical scalar".
  # Green 97 s, local Release binaries.
  engine::regtest_e2e::send_durable::a_send_survives_a_kill_after_its_accept
  # Observed red 2026-11-13 against a wallet server rebuilt without the
  # close at shutdown: panicked at "SIGTERM: the close is logged".
  engine::regtest_e2e::send_durable::each_stop_signal_closes_the_wallet
  # Observed red 2026-11-13 against a wallet server rebuilt to mint the
  # hand-off when the dispatch save failed: the submit answered ACCEPTED
  # (verdict_saved false) where it must refuse -29131 SAVE_IO_FAILED (the
  # blocked rename's EISDIR is the disk's error).
  engine::regtest_e2e::send_durable::a_send_that_cannot_be_saved_is_not_sent
  # The wallet lane's PR 2 (A17, A16): the balance's legs and the signer's
  # change through real shekyl-wallet-rpc processes. Each was observed red
  # 2026-11-15 against a build with its defect put back, and green on a
  # fleet host with release binaries.
  # Red with the pre-A17 balance rule: "spendable at a tip a build refused
  # -29112" (50 SKL spendable at a wait of 7). Green 161 s.
  engine::regtest_e2e::balance::the_balance_says_spendable_exactly_when_a_build_can_spend
  # Red with an in-flight send's change dropped from incoming: "incoming
  # holds the change". Green 182 s.
  engine::regtest_e2e::balance::a_send_moves_its_input_to_outgoing_and_its_change_to_incoming
  # Red with outgoing summed over every journal row: "outgoing goes to
  # zero". Green 158 s.
  engine::regtest_e2e::balance::a_refused_send_returns_its_input_to_spendable
  # Red with the pre-fix fee choice: -29119, fault balance-self-check (the
  # TRC-1 wallet's intermittent failure). Green 167 s.
  engine::regtest_e2e::balance::a_change_below_dust_balances
  # WSS-Q16's one seam: a real daemon whose block reply is altered in
  # transit. The P-scan's archival step catches the running total its
  # block's bound lengths do not add up to. Red with the step's comparison
  # disabled: the altered batch verifies. Green 28 s.
  engine::regtest_e2e::body_fill::e2e_a_running_total_altered_in_transit_fails_the_archival_step
)

# Consensus gates too heavy for the per-PR lane (depth-3 spend, 13 min
# measured 2026-09-08; the two slice-7 gates ~5 min each in a debug build,
# fifty spends apiece). The nightly live-daemon workflow runs these with
# GATE_LANE=slow.
# The withdrawn-plan walk (BD-Q3, how a plan ends, ruled 2026-11-26) runs
# the persona scan and the stake lifecycle's owner against the wallet's
# own node. Its plan never reaches its due, so it waits on no onion and
# stays here; its sibling, the plan signed at its due, is on ARMED_TOR.
#   e2e_a_withdrawn_plan_is_drained_to_the_principal_and_retired — a
#     withdrawn plan, a reopen between its ending's save and the drain,
#     one drain to the principal, the persona retired, and the drain's
#     sealed bytes diffed against an ordinary transfer's (T-DS-6/7):
#     green 280 s (2026-12-21, a release daemon). Red with
#     `drain_ended_persona` returning before it sends: no drain.
#   - e2e_a_stake_refused_after_its_funding_is_built_releases_the_funding:
#     SINGLE_STAKE_ENTRY.md SV-Q2 W1. The wallet's saves are refused after
#     the funding is built; nothing reaches the pool, no reservation holds,
#     and the slot stakes once saves work again: green 85 s. Red with the
#     discard removed from `first_stake`'s `persist_bond_record` arm: one
#     reservation still held.
ARMED_SLOW=(
  # The wallet's sync leg (ENGINE_CADENCE_DRIVER.md §3 leg 7), on a real
  # daemon, service and CLI. The follower: a service for a wallet that has
  # not staked follows two new tips with no client call. Red with the leg
  # unregistered (2026-12-16): "the service did not follow the daemon to 1
  # within 300s (wallet at 0)". The send: a one-shot `send` on a wallet 250
  # blocks behind catches up and sends. Red with the CLI's retry after the
  # catch-up removed (2026-12-16): "syncing: 250 blocks behind", -29228.
  # Green 2026-12-16: the send in 994 s, nearly all of it mining.
  engine::regtest_e2e::wallet_follow::a_non_staker_service_follows_new_tips_with_no_client_call
  engine::regtest_e2e::wallet_follow::a_one_shot_send_on_a_stale_wallet_catches_up_and_succeeds
  # The send path's change floor (2026-12-09). A separate miner funds the
  # two wallets, and each build is priced at that wallet's spend-reference
  # layer count. The floor is one input's marginal fee at the rung the send
  # pays. The dust build stays one input: the dust cannot lift the change
  # to that fee. Red of the floor: return the cover before
  # `apply_change_floor` and the second build stays one input. The
  # new-change check goes red on
  # `a_remainder_that_cannot_reach_the_floor_is_not_taken`.
  # At 1e57ef45da, before the filter was removed, deleting the economic
  # pass left the dust build at one input (273.87s) and returning the cover
  # before the floor left the second build at one input (left 1, right 2,
  # 268.25s). At 39c6ec3ce9 (2026-12-10), on a release daemon built from
  # this tree, the same test was green in 114.82s. Returning the cover
  # before the floor panicked at regtest_e2e_dust.rs:347, left 1, right 2
  # ("a short change did not take the other input"), in 113.20s. The
  # economic pass has no site on this commit. This gate is the floor on a
  # live regtest daemon.
  engine::regtest_e2e::dust::a_send_leaves_an_uneconomic_output_and_a_short_change_takes_one_more_input
  # The genesis scan (2026-12-15): a wallet with nothing scanned scans
  # block 0, so regtest wallet 1 finds its genesis allocation and spends
  # it. On a release daemon built from the branch (2026-12-16, a build VM,
  # debug test binary) the allocation walk was green in 12 s and the spend
  # walk in 233 s, its spend confirmed at height 82. Red: a ledger with
  # nothing scanned starting at block 1 (both `next_scan_height` no-tip
  # arms) failed each walk's first refresh, the merge refusing block 1's
  # unrecorded genesis parent (`ConcurrentMutation { expected: 1, result:
  # 1 }`), in 77 s and 13 s.
  engine::regtest_e2e::genesis::regtest_wallet_one_sees_its_genesis_allocation
  engine::regtest_e2e::genesis::a_genesis_output_is_spent_and_confirms
  # Depth-3 on Chain L (CF-5): the daemon starts on L's
  # `body-fill-complete-tree` snapshot, where the tree already has three
  # layers (it deepened inside L's prefix, and the test finds the height).
  # The wallet refreshes from genesis across that height and spends over
  # three layers, as L's `tree-depth-3` does at the next block. It shares
  # the CompleteTree walk's snapshot (CHAIN_L_WALKS). Mined from genesis it
  # took 739.6 s on the hosted runner (2026-12-10, a dispatch on dev).
  engine::regtest_e2e::e2e_fcmp_spend_over_depth3_tree_on_chain_l
  engine::regtest_e2e::e2e_cxx_template_fills_to_its_median
  engine::regtest_e2e::e2e_a_rust_block_at_the_consensus_bound_is_judged_by_the_cxx
  engine::regtest_e2e::e2e_a_withdrawn_plan_is_drained_to_the_principal_and_retired
  engine::regtest_e2e::e2e_a_stake_refused_after_its_funding_is_built_releases_the_funding
  # Observed red 2026-10-30 (the handed-over span removed from the queue
  # before the door connected it): the joiner stood at one height with the
  # door reporting no room, as the F-B subjects did at 724 of 762.
  engine::regtest_e2e::sync::a_node_syncs_fifteen_spans_from_a_peer
  # The pool has no file (POOL_OWNER_ROUND.md §5c, proofs 1 and 2): a
  # restart each, on a live daemon with one simulated peer.
  engine::regtest_e2e::pool_owner::a_restarted_daemon_starts_empty_and_holds_its_peers_refill_shown
  engine::regtest_e2e::pool_owner::a_held_send_lost_with_the_pool_is_offered_again_and_stemmed
  # Two walks that start on Chain L and post no bond (regtest_e2e_chain_l.rs,
  # CHAIN_FORGE.md §8). CHAIN_L_WALKS pairs each with the ignored test that
  # builds its snapshot, and chain_l_snapshot_before runs that test when the
  # lane reaches the walk, after the gates above.
  #   At `body-fill-market`: a wallet created there starts a finality window below
  #   the chain and finds the payment of the next block. It mines one
  #   block. The epoch quote below it opens the same snapshot.
  engine::regtest_e2e::genesis::a_wallet_created_on_a_long_chain_finds_its_first_payment
  engine::regtest_e2e::chain_l::a_wallet_server_quotes_the_chain_l_epoch
  # RT-W12 acceptance 3: a wallet server holding another real node's
  # bundle, two daemons and two wallet servers. Every PR already runs the
  # wallet server's side against stand-in responders
  # (shekyl-wallet-rpc tests/http_daemon_identity.rs), so the real node's
  # walk is nightly. Observed red 2026-12-07 against binaries rebuilt with
  # the pool not stopping at NotRecognised (fault.rs admission_stop):
  # "the wallet dialled the node that did not recognise it again", 3
  # connections for 1. Green 95 s on a build VM, debug test binary,
  # release-profile daemons from cargo xtask build.
  engine::regtest_e2e::channel_identity::another_nodes_bundle_is_not_recognised_and_is_not_retried
  # Armored proofs (Rick, 2026-12-18). Every PR already runs the codec,
  # the caps' const asserts, the CLI's file handling and the coinbase
  # binding as unit tests, each seen red, so the real wallet server's walks
  # are nightly. Both green together in 107 s on a build VM, 2026-12-18,
  # debug test binaries, release-profile daemon from cargo xtask build.
  #   The many-output reserve proof over the RPC and through the CLI's
  #   files. Observed red 2026-12-18 four ways: with the Bech32m writer the
  #   check refused the proof as malformed (-29300); with the proof file
  #   made by File::create it was 0664, not 0600; with the CLI printing the
  #   proof it was caught on stdout; with a coinbase bound as a skeleton the
  #   check refused with -29209.
  engine::regtest_e2e::proofs_e2e::a_reserve_proof_with_many_outputs_round_trips_over_rpc_and_through_files
  #   The largest reserve proof with the longest message, at the request
  #   limit exactly, reaches the daemon (-29303); a byte more is refused.
  #   Red 2026-12-18 with the locator cap raised by one: the build fails
  #   on the const assert that the request fits.
  engine::regtest_e2e::proofs_e2e::the_largest_reserve_proof_with_the_longest_message_is_read_over_http
  # The remedy -29016 names, walked through a wallet server (shekyl-dev
  # #59), and the owner-only invariant on the way: a wallet file and a
  # .curvetree loosened to 0664 are 0600 after an open, a .curvetree that
  # is a link is refused, one that is not a store is refused with the
  # cause incomplete, and once deleted the store is rebuilt from the
  # chain and an output received before the deletion is spent and mined.
  # A walk that runs only by hand stops being run (Rick, 2026-12-23), and
  # at four minutes it is too long for every PR, so it is nightly; every
  # PR still runs the refusal, the remake and the tightening at the engine
  # (lifecycle_tests), the stores and the file handle. Green twice,
  # 243 s and 258 s, on a build VM, 2026-12-24, debug test binary,
  # release-profile daemons from cargo xtask build. Observed red the same
  # day with the tightening removed from the wallet file's open and the
  # store's open: "the wallet file after an open", 0664 for 0600. Observed
  # red a second way, with the store's open no longer naming a file that is
  # not a store: the open answers -29013 where the walk expects -29016
  # ("the half-made store is not a store").
  engine::regtest_e2e::store_rebuild::a_curve_tree_file_that_is_not_a_store_is_refused_and_rebuilt_once_deleted
  # A stake signed at its due that the wallet cannot serve (the seed-post
  # walk, 2027-01-01): the post waits for its persona's onion
  # (SINGLE_STAKE_ENTRY.md SV-Q4), staking_info reads it pending with its
  # sentence, and the wallet's alarms say why. One walk under a daemon with
  # no peer (the start row reads held), one under a daemon with a peer on a
  # machine where discovery finds no Tor (it first asserts that it finds
  # none). No onion is published, so neither needs the public Tor network.
  # Each mines to its plan's real draw, then the chain stands still while
  # the driver signs. Red with the Unserved arm dropped from
  # staking_outcomes::in_flight: the held post reads pending with no reason.
  engine::regtest_e2e::onion_hold::e2e_a_post_held_for_its_onion_under_a_peerless_daemon_says_why
  engine::regtest_e2e::onion_hold::e2e_a_post_held_for_its_onion_with_no_tor_found_says_why
)

# The relay embargo's two live walks (RX-1, Rick 2026-10-29), in a lane of
# their own (GATE_LANE=embargo). Once sent, the origin's transaction draws
# the embargo a relayed one draws (Rick, 2026-11-18), so each walk waits
# for a random fire: it polls up to the timer's 1-in-1000 quantile
# (shekyl_relay::embargo_fire_wait_secs), and the second then watches the
# 1-in-10 quantile for a fire that must not come
# (embargo_quiet_wait_secs). Neither walk has run on the shared timer yet:
# the figures below are from the fixed origin interval they stood under.
#   origin::embargo::an_origin_with_no_alternate_fluffs_at_its_first_fire_and_is_mined
#     — the origin and one simulated Levin peer, its only successor: the
#     peer hears one stem and then, at the first fire, a fluff (W3b), read
#     from the peer's record whenever the fire comes. Red before the
#     embargo landed: the origin held its transaction in stem past 600 s
#     (2026-10-29). On the fixed 1,148 s origin interval it then stood
#     under, against a second daemon as the sink: broadcast at 1 148.6 s,
#     mined, 1 230 s, 2026-10-30.
#   origin::embargo::an_origin_whose_successor_drops_re_stems_to_its_alternate_and_never_fluffs
#     — the origin and three simulated Levin peers (regtest_e2e_peer.rs):
#     two take its stem slots and swallow stems, one dials in and fluffs
#     the transaction back. Re-stem to the alternate, disarmed by the
#     return, no fluff through the quiet wait, mined. A second fire that
#     beats the return is a legal race: the walk detects it and tries a
#     fresh transaction, three attempts in all. On the fixed
#     interval: re-stem at 1 148.0 s; 2 497 s, 2026-10-30. No daemon
#     option drops stems (Rick, 2026-10-29: the adversary belongs in the
#     test). Red seen 2026-10-30 on a daemon built to fluff on every fire
#     (the C++ behaviour §14 rejected): the first fire reached the
#     alternate as a fluff, "the re-stem is a stem".
ARMED_EMBARGO=(
  engine::regtest_e2e::origin::embargo::an_origin_with_no_alternate_fluffs_at_its_first_fire_and_is_mined
  engine::regtest_e2e::origin::embargo::an_origin_whose_successor_drops_re_stems_to_its_alternate_and_never_fluffs
)

# The walks that wait on a persona's onion, in a lane of their own
# (GATE_LANE=tor) with the pinned bundle staged (the lane note above).
#   e2e_a_plan_signed_at_its_due_block_lands_at_reference_age_six — the
#     bond-post delay round's falsifier (BD-Q3): the production stake
#     entry, the cadence driver's serving leg bringing the persona's onion
#     up on the pinned managed Tor, the stake lifecycle's owner signing at
#     the due block, the first send carrying reference age 6 within 8 blocks of
#     its due, and the bond landing, its swept funding pruned and its
#     change found again. The due is read from the sealed plan and the
#     found funding (`bond_plan::plan_due`): under SV-Q1 the funding comes
#     after the request, so the due is the funding's sweepable height plus
#     the draw. The bound this walk held before, "the request plus the
#     draw", was refuted by SV-Q1 (2026-12-10, replayed draw 12: the walk
#     stopped mining at that bound, count 83, short of the plan's due, and
#     the driver never sent). It mines toward the plan's
#     real draw (0–600 blocks at the box's block pace), so its time moves
#     with the draw and with Tor's publication. The draw is logged;
#     SHEKYL_TEST_REPLAY_PLAN_DRAW replays one. Green at the replayed draw
#     12 in 365 s, local debug build (2026-12-10). Records of the walk on
#     ARMED_SLOW, before the onion gate: green at the replayed draw 20 in
#     392 s (2026-11-28); red with `select_reference_height` one block
#     older, the first send carrying age 7; red before 4b6d7370b6 (mining
#     every round), first sent at count 450, due by 118.
#     Its daemon has a peer, because a persona's host starts only under a
#     daemon that follows the chain (SINGLE_STAKE_ENTRY.md §4.4). After the
#     bond lands the walk goes on into the tip gate: the peer leaves, the
#     cadence starts again, and for the launch standoff's bound and
#     five minutes more (15 min) no host starts and the start row reads held;
#     the peer returns and the onion comes up only then. That adds the
#     15 min watch, one standoff draw (0-10 min) and one publication.
#     At the due the walk mines one block and asks the wallet for nothing,
#     so only the sync leg can bring it on to sign. Green at the replayed
#     draw 12 in 2 296 s, local debug build (2026-12-17). Red with
#     `SyncLeg::fire` no longer advancing the leg: the wallet stays one
#     block behind the tip for the 180 s the walk waits.
#   tip_gate::a_tor_restart_under_a_fresh_stamp_keeps_answering_reads — a
#     restart of the persona's Tor does nothing to the tip
#     (SINGLE_STAKE_ENTRY.md §4.4): a persona serves on the pinned Tor with
#     a stamped tip and a producer nobody reads on, its onion is confirmed,
#     its Tor is killed, and the onion is confirmed again on the next Tor;
#     the stamp stands and no daemon read was asked for. No daemon runs.
#     Two publications on the public Tor network. Red with the tip watch
#     given the host's posture again and clearing the cache when a ready
#     Tor reads starting: the stamp is gone.
#
# The walks that bond a persona and go on from the bond. Each takes the
# bond from `stake_persona_to_confirmed_bond`, which runs the wallet's
# persona scan and cadence on the pinned Tor: the stake lifecycle's owner
# signs the post at its due and sends it once the onion is confirmed, so
# each adds one publication on the public Tor network. They were on
# ARMED_SLOW while a walk could sign and send a post past the owner; the
# entry points that allowed it are deleted (STAKE_LIFECYCLE.md, SLO-3).
# After the bond a claim, an exit and a drain are the owner's own acts on
# a scan tick, and the walk waits for the owner's saved record. Each
# daemon has a peer. None has run on a runner since the move: the times
# below are from ARMED_SLOW, before the publication was part of the walk.
#   The two market-bond walks stake a compact join onto shard 0, which
#     CEN-J15 admits only once the shard is closed, final and priced by a
#     slash pass. Each opens with `close_shard_through_the_daemon` from
#     the staker wallet it then stakes from: 289 real wallet spends
#     (10 579 B of archival good apiece, sixteen a block) close the shard,
#     `reorg_cap` blocks make it final, the wallet's P-scan covers the
#     fill ahead of the retention prune, and the chain is mined through
#     the pass that prices it — the daemon's `shard_coverage`
#     is the exit, never arithmetic. That fill is most of each walk's
#     time (the box's block pace, 1–3 s, sets the rest). Observed red on
#     the flip binary 2026-10-29 before the fill existed, each at its
#     first stake (the pool door's J15 refusal), and green with it, local
#     debug build:
#     e2e_release_accepted_and_connected — 1 385 s (SEB 32, cap 8).
#     e2e_unstake_collect_retire_composed_arc — 1 348 s (SEB 8, cap 2;
#       the 248-block claim window included).
#   exit_drain::a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal
#     — the exit-key scan and the drain from the exit keys
#     (STAKING_SERVICE.md §7): a complete-tree bond whose join registers
#     its release's outputs, the product unstake and the owner's exit
#     paying the slot's exit keys (REGISTERED_EXIT_OUTPUTS.md REO-D4), the
#     scan, a close and reopen, and the cadence's drain leg. No shard fill
#     and no levered schedule: the walk mines the exit's late-pass wait
#     (504 blocks on the shipped schedule). Green on a build VM, debug
#     test build, release daemon, 2026-12-28: 1491 s.
#   The persona body-store fill (WSS-Q4, WSS-Q15..Q18). Each walk starts
#     on Chain L at the cut its steps begin from: the chain store of its
#     daemon, and of that daemon's peer, is that event's snapshot, built
#     by the production replay from genesis and held to the pinned trace
#     (regtest_e2e_chain_l.rs, CHAIN_FORGE.md §8). CHAIN_L_WALKS pairs the
#     walk with the ignored test that builds its snapshot, and
#     chain_l_snapshot_before runs that test when the lane reaches the
#     walk. The plan's drawn delay is zero on these two: Chain L's pinned
#     heights leave no room for one. Measured on the hosted runner
#     (2026-12-03, a dispatch on dev, while each walk still had its own
#     job and the step included the replay): CompleteTree 1 004 s, market
#     818 s. The snapshot times alone are in CHAIN_FORGE.md §8.
#     body_fill::e2e_complete_tree_bond_fills_serves_pulls_and_reconciles
#       — at `body-fill-complete-tree` (shard 0 closed at 681 and final,
#       shard 1 closed at 698 and not): a CompleteTree bond filled,
#       posted, served, shard 1 pulled before its freeze epoch opens at
#       900, a corrupt body and a deleted store repaired, and the fill
#       refused past the discard boundary at 1 200.
#     body_fill::e2e_market_bond_refuses_a_shard_that_is_not_final_then_fills_posts_and_serves
#       — at `body-fill-market` (shards 0 and 1 final, shard 2 open): a
#       market bond refused on the open shard, then shard 0 filled before
#       its discard at 1 200, priced by the pass at 899, joined at 900
#       where the forge's first compact join did, and served.
ARMED_TOR=(
  engine::regtest_e2e::e2e_a_plan_signed_at_its_due_block_lands_at_reference_age_six
  engine::regtest_e2e::tip_gate::a_tor_restart_under_a_fresh_stamp_keeps_answering_reads
  engine::regtest_e2e::e2e_release_accepted_and_connected
  engine::regtest_e2e::e2e_unstake_collect_retire_composed_arc
  engine::regtest_e2e::exit_drain::a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal
  engine::regtest_e2e::body_fill::e2e_complete_tree_bond_fills_serves_pulls_and_reconciles
  engine::regtest_e2e::body_fill::e2e_market_bond_refuses_a_shard_that_is_not_final_then_fills_posts_and_serves
)

# Deliberately never run here, with the reason recorded (rule 23: a decided
# disposition leaves a grep surface). Removing or renaming one fails the
# name-check below, so the decision cannot rot silently.
#   generate_ct2_tier_b_fixture — fixture regenerator, not a pass/fail
#     proposition; run manually when the CT-2 Tier-B scenarios change.
#   rt_p5::rt_p5_dry_run, rt_p5::rt_p5_registered_run — RT-P5's sizes
#     part, a registered measurement
#     (docs/benchmarks/rt_p5_rpc_message_sizes_20261115.md), not a
#     pass/fail proposition: each writes its trace under RT_P5_OUT and is
#     run by hand when the registration says. The parser they rely on is
#     covered by ordinary unit tests in the same module.
#   capture_chain_keeps_its_datadir — the DX-Q8 chain generator. One
#     regtest daemon, data directory kept on drop, the directory asserted
#     still present. Run by hand with SHEKYLD_BIN before
#     scripts/bench/capture_kept_chain.py. Not a pass/fail proposition for
#     this lane: the subject is the keep, and the lane would spend a
#     daemon start proving a bool. Sibling of generate_ct2_tier_b_fixture.
#   sync::a_node_and_an_alpha_11_node_refuse_each_other_cleanly — CS-5 §6's
#     mixed-version refusal: a CS-5 node and a released alpha.11 node,
#     linked; alpha.11 never takes the chain and both stay up. Needs the
#     released binary as SHEKYLD_ALPHA11_BIN, which CI does not have; run
#     by hand before a release that changes the wire.
#   bench_source::bench_tx_source — the performance budget's transaction
#     source (DAEMON_REDB_STORE.md §1.3a, PB-S1's pool point). A load
#     generator driven by scripts/bench/drs_crash.py against a daemon it
#     did not start (SHEKYL_BENCH_DAEMON_SOCKET_DIR); without that daemon it has
#     nothing to do. Not a pass/fail proposition: the crash harness judges
#     the subject, and the source only feeds it.
#   flood::a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered
#     — BA-T48's live flood (POOL_OWNER_ROUND.md §5g): twenty peers flood a
#     daemon for three timed phases while probes read its handshakes and
#     timed syncs. A registered floor measurement, run by hand on the floor
#     device (FLOOR_RUN_SHEET.md §10); its times mean something there and
#     nowhere else, and on a CI runner it would spend minutes of every
#     run's cores for a figure no one reads.
#   sync_floor::sync_floor_chunk_costs — what a sync chunk costs by stage,
#     and what a save writes, for a small and a large wallet
#     (ENGINE_CADENCE_DRIVER.md §3 leg 7; Rick, 2026-12-16). The chunk
#     size's measurement, run by hand on the floor device in a release
#     build; not a pass/fail proposition, and its times mean nothing on a
#     CI runner.
#   funding_time::the_funding_step_on_this_host,
#   funding_time::the_funding_step_at_the_most_inputs_on_this_host — the
#     stake engine's longest step, the funding, timed by the wallet
#     server's own log line at one input and at 22 (OWNERSHIP_ROUND.md
#     OW-R2; BENCHMARK_ALIGNMENT.md BA-G13). A registered floor
#     measurement, run by hand on the floor device in a release build; its
#     times mean something there and nowhere else. The line itself is
#     checked in every PR by open_stake_tests'
#     the_funding_step_logs_its_time_and_inputs.
DECIDED_DARK=(
  # The `spend-depth3` corpus's generator, the one its manifest names: it
  # mines about 750 blocks to a three-layer tree and spends over it, and
  # is run only with SHEKYL_CAPTURE_CHAIN_VECTORS to re-capture. The gate
  # is e2e_fcmp_spend_over_depth3_tree_on_chain_l (ARMED_SLOW). It goes
  # when the corpus's readers move to Chain L (CHAIN_FORGE.md §12.2).
  engine::regtest_e2e::e2e_fcmp_spend_over_depth3_tree
  engine::regtest_e2e::bench_source::bench_tx_source
  engine::regtest_e2e::flood::a_flood_of_transactions_leaves_handshakes_and_timed_syncs_answered
  engine::regtest_e2e::capture_chain_keeps_its_datadir
  engine::regtest_e2e::sync::a_node_and_an_alpha_11_node_refuse_each_other_cleanly
  engine::regtest_e2e::generate_ct2_tier_b_fixture
  engine::regtest_e2e::rt_p5::rt_p5_dry_run
  engine::regtest_e2e::rt_p5::rt_p5_registered_run
  engine::regtest_e2e::sync_floor::sync_floor_chunk_costs
  engine::regtest_e2e::funding_time::the_funding_step_on_this_host
  engine::regtest_e2e::funding_time::the_funding_step_at_the_most_inputs_on_this_host
)

# The acceptance lane's walks: over live Tor, hours long, run by hand (the
# lane note above).
#   e2e_emission_claim_accepted_and_applied — the emission walk (SO-D12 4b):
#     five daemons on the pinned managed Tor, each connected to the others,
#     the persona's wallet serving its shard on an onion, the mining
#     daemon's producer reading it, the served epoch's bundles admitted and
#     settled, the claim accepted and paid, and the reward re-discovered by
#     the wallet's P-scan.
#     Prior reds: sabotage 2026-09-08 (was ARMED_SLOW).
#   sv_walk::a_stake_serves_and_a_second_waits_its_turn — the single-stake
#     walk's serving part, the alpha.13 gate (SINGLE_STAKE_ENTRY.md §5;
#     Rick, 2026-12-12): one shekyl-wallet-rpc on the pinned Tor, its
#     daemon with one peer, the production schedule, complete-tree
#     personas, nothing made by hand. Shard 0 is closed with ordinary
#     sends; stake A, its funding found, its due, its onion, its post, the
#     match; shard 0 fetched from A's onion through a Tor the wallet does
#     not own and checked against the chain; stake B, which waits and says
#     why; unstake A, whose onion stops answering; B's post not before the
#     SV-Q7 gap read from the server's log; B's onion serves shard 0.
#     Two onions published on the public Tor network, each after its
#     launch standoff: hours.
#     Red with a second persona let begin while another serves
#     (stake_lifecycle/persona/bonding.rs, `other_serves` at a plan's
#     due): B never names its wait.
#   never_landed::a_sent_post_that_never_lands_returns_its_coin_to_the_principal
#     — BD-Q3's ending 1: a sent post passes its end date unmined, and the
#     driver drains its funding to the principal and retires the persona
#     with nothing asked of the owner. Minutes, and it needs no Tor. It is
#     here and not on ARMED_SLOW because the nightly withdrawn-plan walk
#     already drives the same drain against a daemon, and the end date's
#     half is a driver test in every PR. Green in 574 s, local debug build
#     (2026-12-20).
ACCEPTANCE=(
  engine::regtest_e2e::e2e_emission_claim_accepted_and_applied
  engine::regtest_e2e::sv_walk::a_stake_serves_and_a_second_waits_its_turn
  engine::regtest_e2e::never_landed::a_sent_post_that_never_lands_returns_its_coin_to_the_principal
)

for a in "${ARMED[@]}" "${ARMED_SLOW[@]}" "${ARMED_EMBARGO[@]}" "${ARMED_TOR[@]}" "${ACCEPTANCE[@]}" "${DECIDED_DARK[@]}"; do
  grep -qx "$a: test" "$ignored" || {
    echo "FATAL: listed gate '$a' names no ignored test — it was renamed or deleted, and its disposition is now dangling" >&2
    exit 1
  }
done

# A name REPEATED inside one list — or appearing on two lists — is the hole
# the identity cannot see: the count below sums list LENGTHS, so a duplicate
# inflates the total by one and a genuinely undecided gate balances against
# it and stays dark. Confirmed by biting it (PR #660) — an extra ARMED line
# plus one new #[ignore]d test passed every check and ran the loop.
#
# Rejected rather than de-duplicated. Silently collapsing the repeat would
# fix the arithmetic and keep the defect: a duplicated ARMED entry also runs
# its gate twice, and on this step that is minutes of CI spent re-proving one
# result; a name on two run lanes is run twice across lanes the same way.
# The name is the thing to delete, so the message says so.
repeated=$(printf '%s\n' "${ARMED[@]}" "${ARMED_SLOW[@]}" "${ARMED_EMBARGO[@]}" "${ARMED_TOR[@]}" "${ACCEPTANCE[@]}" "${DECIDED_DARK[@]}" | sort | uniq -d)
[ -z "$repeated" ] || {
  echo "FATAL: repeated across ARMED/ARMED_SLOW/ARMED_EMBARGO/ARMED_TOR/ACCEPTANCE/DECIDED_DARK: $(printf '%s' "$repeated" | tr '\n' ' ')" >&2
  echo "A repeat inflates the accounting by one and lets an undecided gate balance against it; delete the duplicate line." >&2
  exit 1
}

# THE DARK SET MAY NOT GROW SILENTLY, and the ratchet is an identity rather
# than a pinned number: every ignored test is armed, scheduled slow, or
# decided dark, so the undecided set is EMPTY by construction.
#
# The two sides come from INDEPENDENT sources — the left from the runner's
# `--list --ignored`, the right from the lists declared above — so this can
# fail when they disagree. A baseline computed as `regtest_ignored - ARMED`
# could not: its expected value would be written by the thing it audits.
#
# It sums list LENGTHS, which equals the number of distinct names only
# because the repeat check above rejects duplicates. That check is
# load-bearing for this arithmetic, not housekeeping.
accounted=$(( ${#ARMED[@]} + ${#ARMED_SLOW[@]} + ${#ARMED_EMBARGO[@]} + ${#ARMED_TOR[@]} + ${#ACCEPTANCE[@]} + ${#DECIDED_DARK[@]} ))
if [ "$regtest_ignored" -ne "$accounted" ]; then
  echo "FATAL: $regtest_ignored ignored regtest_e2e tests, but ${#ARMED[@]} armed + ${#ARMED_SLOW[@]} slow + ${#ARMED_EMBARGO[@]} embargo + ${#ARMED_TOR[@]} tor + ${#ACCEPTANCE[@]} acceptance + ${#DECIDED_DARK[@]} dark = $accounted." >&2
  echo "A new #[ignore]d test must be armed (observe it red first), added to ARMED_SLOW, ARMED_EMBARGO or ARMED_TOR, or decided dark with its reason recorded here." >&2
  exit 1
fi

# A walk that starts on Chain L opens one event (regtest_e2e_chain_l.rs).
# CHAIN_L_WALKS is the walk; CHAIN_L_SNAPSHOTS is chain-ingest's ignored
# test that replays that one event from genesis. One row, one walk: a walk
# that opens an event adds one entry to each array, and the two stay the
# same length. Two walks may open one event, and its row is then repeated
# in CHAIN_L_SNAPSHOTS. CI keeps no snapshot between runs (CHAIN_FORGE.md
# §8), and a combined replay is refused there, so each event is built from
# genesis once in the run, by the first walk that opens it.
#
# fetch_chain_l brings the pinned corpus once in this process. Every layer
# is checked against its pin. prepare_chain_l_snapshot then replays the one
# event, in a release build, the step the emission-claim bench row takes
# (capture_rust_baseline.sh): the walk runs in a debug build, and a replay
# there would verify RandomX unoptimised. A later row in the same process
# finds the corpus already fetched and the release artifacts already built,
# and still replays its own event from genesis into its own store. A row
# whose event an earlier row built is not run again: the walk's own
# `ensure` finds the snapshot in the cache and holds it to its seal.
#
# After a walk with a row, its log must say its snapshot was already in the
# cache (`ForgedEvent::readiness`). A walk that replayed would have done it
# in the debug test binary, unoptimised, and passed: the lane would still
# be green, its time gone.
#
# chain_l_snapshot_before is what a lane calls when it reaches a gate. The
# gates listed above a walk therefore run first, and a red among them never
# fetches or replays. A walk with no row opens the chain it mines.
#
# The check holds every walk to a lane the loop runs, so a renamed walk
# fails here, in every lane, before any gate runs. A walk moved to
# DECIDED_DARK drops its row in the same edit, since that list never
# runs. A renamed snapshot test fails in prepare, which names one test
# and holds the run to one pass (rule 47). The log is written, the exit
# kept, then shown (rule 46).
CHAIN_L_WALKS=(
  engine::regtest_e2e::e2e_fcmp_spend_over_depth3_tree_on_chain_l
  engine::regtest_e2e::body_fill::e2e_complete_tree_bond_fills_serves_pulls_and_reconciles
  engine::regtest_e2e::body_fill::e2e_market_bond_refuses_a_shard_that_is_not_final_then_fills_posts_and_serves
  engine::regtest_e2e::genesis::a_wallet_created_on_a_long_chain_finds_its_first_payment
  engine::regtest_e2e::chain_l::a_wallet_server_quotes_the_chain_l_epoch
)
CHAIN_L_SNAPSHOTS=(
  chain_l::the_body_fill_complete_tree_snapshot_builds_and_opens
  chain_l::the_body_fill_complete_tree_snapshot_builds_and_opens
  chain_l::the_body_fill_market_snapshot_builds_and_opens
  chain_l::the_body_fill_market_snapshot_builds_and_opens
  chain_l::the_body_fill_market_snapshot_builds_and_opens
)

# Empty until fetch_chain_l has the pinned corpus.
chain_l_fetched=
# The snapshot tests already run in this process, one per line.
chain_l_prepared=

if [ "${#CHAIN_L_WALKS[@]}" -ne "${#CHAIN_L_SNAPSHOTS[@]}" ]; then
  echo "FATAL: CHAIN_L_WALKS has ${#CHAIN_L_WALKS[@]} walks and CHAIN_L_SNAPSHOTS has ${#CHAIN_L_SNAPSHOTS[@]} tests." >&2
  exit 1
fi
[ "${#CHAIN_L_WALKS[@]}" -gt 0 ] || {
  echo "FATAL: CHAIN_L_WALKS is empty: the depth-3 spend and the body-fill walks open Chain L snapshots" >&2
  exit 1
}
for chain_l_index in "${!CHAIN_L_WALKS[@]}"; do
  chain_l_walk="${CHAIN_L_WALKS[$chain_l_index]}"
  chain_l_snapshot="${CHAIN_L_SNAPSHOTS[$chain_l_index]}"
  [ -n "$chain_l_walk" ] && [ -n "$chain_l_snapshot" ] || {
    echo "FATAL: a Chain L row is empty" >&2
    exit 1
  }
  chain_l_listed=
  for chain_l_lane_gate in "${ARMED[@]}" "${ARMED_SLOW[@]}" "${ARMED_EMBARGO[@]}" "${ARMED_TOR[@]}" "${ACCEPTANCE[@]}"; do
    if [ "$chain_l_walk" = "$chain_l_lane_gate" ]; then
      chain_l_listed=1
      break
    fi
  done
  [ -n "$chain_l_listed" ] || {
    echo "FATAL: Chain L walk '$chain_l_walk' is on no running lane — it was renamed, removed, or moved to DECIDED_DARK" >&2
    exit 1
  }
done
repeated=$(printf '%s\n' "${CHAIN_L_WALKS[@]}" | sort | uniq -d)
if [ -n "$repeated" ]; then
  echo "FATAL: a Chain L walk is listed twice: $(printf '%s' "$repeated" | tr '\n' ' ')" >&2
  exit 1
fi

fetch_chain_l() {
  if [ -n "$chain_l_fetched" ]; then
    return 0
  fi
  python3 "$REPO_ROOT/scripts/ci/fetch_test_chain.py" chain-l || {
    echo "FATAL: Chain L did not fetch: the body-fill walks start on its snapshots" >&2
    exit 1
  }
  chain_l_fetched=1
}

prepare_chain_l_snapshot() {
  local test=$1 log status=0
  fetch_chain_l
  log="$(mktemp)"
  (
    cd "$REPO_ROOT/rust"
    cargo test --locked --release -p shekyl-chain-ingest --features pipeline --lib -- \
      --ignored --exact --nocapture "$test"
  ) >"$log" 2>&1 || status=$?
  cat "$log"
  if [ "$status" -ne 0 ]; then
    rm -f "$log"
    echo "FATAL: the snapshot step $test failed" >&2
    exit "$status"
  fi
  grep -qE '^test result: ok\. 1 passed' "$log" || {
    rm -f "$log"
    echo "FATAL: the snapshot step $test selected no test: the name moved" >&2
    exit 1
  }
  rm -f "$log"
}

chain_l_snapshot_before() {
  local walk=$1 chain_l_index snapshot
  for chain_l_index in "${!CHAIN_L_WALKS[@]}"; do
    if [ "$walk" = "${CHAIN_L_WALKS[$chain_l_index]}" ]; then
      snapshot="${CHAIN_L_SNAPSHOTS[$chain_l_index]}"
      if grep -qxF -- "$snapshot" <<< "$chain_l_prepared"; then
        echo "the Chain L snapshot $snapshot for $walk was built for an earlier walk in this run"
        return 0
      fi
      echo "building the Chain L snapshot $snapshot for $walk"
      prepare_chain_l_snapshot "$snapshot"
      chain_l_prepared+="$snapshot"$'\n'
      return 0
    fi
  done
}

# A walk with a Chain L row found its snapshot in the cache, as the step
# before it left it: one readiness line, and it says so. Run on one test
# thread (RUST_TEST_THREADS=1, or a host with one CPU), libtest prints
# `test <name> ... ` before the test's first output, on the same line.
chain_l_readiness='^(test [^ ]+ \.\.\. )?snapshot `[^`]+`: ready in '
chain_l_walk_found_its_snapshot() {
  local walk=$1 log=$2 chain_l_walk ready
  for chain_l_walk in "${CHAIN_L_WALKS[@]}"; do
    if [ "$walk" = "$chain_l_walk" ]; then
      ready=$(grep -cE "$chain_l_readiness" "$log" || true)
      [ "$ready" = 1 ] || {
        echo "FATAL: $walk printed ${ready:-0} snapshot readiness lines, not one: it did not open its Chain L snapshot through start_at" >&2
        exit 1
      }
      grep -qE "$chain_l_readiness"'[0-9.]+ s \(already in the cache\)' "$log" || {
        echo "FATAL: $walk replayed its Chain L snapshot in the debug test binary: the step before it did not leave it in the cache" >&2
        exit 1
      }
      return 0
    fi
  done
}

# A lane whose walks read over Tor through the pinned bundle. Without it the
# first walk refuses to start its Tor, minutes in (rule 47).
require_tor_binary() {
  [ -n "${SHEKYL_TEST_TOR_BINARY:-}" ] && [ -x "$SHEKYL_TEST_TOR_BINARY" ] || {
    echo "FATAL: SHEKYL_TEST_TOR_BINARY names no executable. Stage the pinned bundle:" >&2
    echo "  python3 scripts/release/tor_bundle.py fetch --host <triple> --sources <dir>" >&2
    echo "  python3 scripts/release/tor_bundle.py stage --host <triple> --sources <dir> --dest <stage>/tor --licenses <stage>/tor-licenses" >&2
    exit 1
  }
}

GATE_LANE="${GATE_LANE:-pr}"

case "$GATE_LANE" in
  pr)
    LANE_GATES=("${ARMED[@]}")
    # The full-disk gate fills a small filesystem. Checked here, before the
    # first gate runs, so a lane that forgot the mount fails at once with
    # the remedy and not twenty minutes in (rule 47). build.yml mounts it
    # on the job container; a local run goes through with_small_disk.sh.
    [ -n "${SHEKYL_SMALL_DISK:-}" ] && [ -d "$SHEKYL_SMALL_DISK" ] || {
      echo "FATAL: SHEKYL_SMALL_DISK names no directory. The full-disk gate needs a 1 MiB tmpfs:" >&2
      echo "  CI: the job container's --tmpfs option and the gate step's env (build.yml)." >&2
      echo "  Locally: $REPO_ROOT/scripts/ci/with_small_disk.sh $REPO_ROOT/scripts/ci/run_live_daemon_gates.sh" >&2
      exit 1
    }
    ;;
  slow)
    LANE_GATES=("${ARMED_SLOW[@]}")
    ;;
  embargo) LANE_GATES=("${ARMED_EMBARGO[@]}") ;;
  tor)
    LANE_GATES=("${ARMED_TOR[@]}")
    require_tor_binary
    ;;
  acceptance)
    LANE_GATES=("${ACCEPTANCE[@]}")
    require_tor_binary
    ;;
  *)
    echo "FATAL: unknown GATE_LANE '$GATE_LANE' (expected 'pr', 'slow', 'embargo', 'tor' or 'acceptance')" >&2
    exit 1
    ;;
esac

# A lane that lists no gate would run nothing and exit green (rule 47).
# The nightly workflow's lane probe trusts a lane's case arm above to mean
# the lane has gates; this is what makes that true.
[ "${#LANE_GATES[@]}" -gt 0 ] || {
  echo "FATAL: GATE_LANE '$GATE_LANE' lists no gate: an empty lane would pass having run nothing" >&2
  exit 1
}

for t in "${LANE_GATES[@]}"; do
  chain_l_snapshot_before "$t"
  set +e
  cargo test -p shekyl-engine-core --lib "$t" \
    -- --ignored --exact --nocapture >"$gate_log" 2>&1
  status=$?
  set -e
  cat "$gate_log"
  if [ "$status" -ne 0 ]; then
    echo "FATAL: $t failed" >&2
    exit "$status"
  fi
  grep -qE '^test result: ok\. 1 passed' "$gate_log" || {
    echo "FATAL: $t selected no test — the filter or the name moved" >&2
    exit 1
  }
  chain_l_walk_found_its_snapshot "$t" "$gate_log"
done

# shekyl-cli's ignored tests. The lib tests are the §13 words against a
# live daemon (SHEKYLD_BIN). The wallet-script integration test is dark:
# it opens a wallet and refreshes, and it is not a console-word gate.
# Same ratchet as shekyl-levin: every ignored test the binary lists is
# named here.
#
#   section_13_words_answer_a_regtest_daemon — the §13 coverage. Observed
#     red 2026-11-03 with the height assertion inverted to "0": panicked
#     at `assertion left == right failed: chain height is the mined height: 4`.
#   tx_show_reads_the_wallet_or_the_daemon — the wallet-or-daemon report.
#     Observed red 2026-11-03 with the held-record assertion inverted:
#     panicked at "the wallet's record stays the report".
#   a_failed_wallet_read_does_not_ask_the_daemon — a failed wallet read
#     stops the command. Observed red 2026-11-03 with the request-log
#     assertion inverted: panicked at "a failed wallet read asked the daemon".
ARMED_CLI=(
  tx_show::regtest::tx_show_reads_the_wallet_or_the_daemon
  tx_show::regtest::a_failed_wallet_read_does_not_ask_the_daemon
  tx_show::regtest::section_13_words_answer_a_regtest_daemon
)
DARK_CLI_LIB=(
  # The writer of docs/generated/shekyl-cli_commands.tsv, run by hand after
  # a change to a command. It checks nothing; the non-ignored
  # the_committed_commands_are_the_catalogs is the gate on that file.
  catalog::tests::write_the_commands
)
DARK_CLI=(
  # The wallet script against an offline testnet daemon. Not a §13 word
  # gate; the three lib tests above are the console coverage.
  daemon_script_drives_balance_refresh_and_a_refused_send
)

cargo test -p shekyl-cli --lib -- --list --ignored >"$ignored" 2>&1
cli_ignored=$(grep -c ': test$' "$ignored" || true)
[ "${cli_ignored:-0}" -gt 0 ] || {
  echo "FATAL: shekyl-cli --lib lists no ignored test — the module moved or the enumeration broke" >&2
  exit 1
}
for name in "${ARMED_CLI[@]}" "${DARK_CLI_LIB[@]}"; do
  grep -qx "$name: test" "$ignored" || {
    echo "FATAL: listed gate '$name' names no shekyl-cli ignored test — it was renamed or deleted" >&2
    exit 1
  }
done
if [ "$cli_ignored" -ne $(( ${#ARMED_CLI[@]} + ${#DARK_CLI_LIB[@]} )) ]; then
  echo "FATAL: shekyl-cli --lib lists $cli_ignored ignored test(s), but ${#ARMED_CLI[@]} are armed and ${#DARK_CLI_LIB[@]} decided dark here." >&2
  echo "A new #[ignore]d lib test must be armed (observe it red first) or decided dark." >&2
  exit 1
fi

cargo test -p shekyl-cli --test json_script -- --list --ignored >"$ignored" 2>&1
script_ignored=$(grep -c ': test$' "$ignored" || true)
[ "${script_ignored:-0}" -gt 0 ] || {
  echo "FATAL: shekyl-cli --test json_script lists no ignored test" >&2
  exit 1
}
for name in "${DARK_CLI[@]}"; do
  grep -qx "$name: test" "$ignored" || {
    echo "FATAL: decided-dark '$name' names no shekyl-cli ignored test — it was renamed or deleted" >&2
    exit 1
  }
done
if [ "$script_ignored" -ne "${#DARK_CLI[@]}" ]; then
  echo "FATAL: shekyl-cli --test json_script lists $script_ignored ignored test(s), but ${#DARK_CLI[@]} are decided dark." >&2
  exit 1
fi

# The armed gates that live outside regtest_e2e, as `<test binary>:<name>`
# in shekyl-levin's integration tests. Same ratchet, per binary: every
# ignored test the binary lists is on this list, and every name here is
# listed, so a rename or a new ignored test fails here rather than going
# dark. PR lane only: each is a short live run.
#
#   refused_inbound — the refused-inbound gate (DAEMON_CONFIG_CUTOVER.md
#     §5.2; Rick, 2026-10-14): the daemon under a lowered soft descriptor
#     limit derives its inbound ceiling and refuses the peer past it.
#     Observed red 2026-10-15 by filling one short of the ceiling: the
#     extra peer was admitted and the test panicked at "must be refused".
#     Unix only (PWD-B1: Windows has no per-process descriptor limit); this
#     script runs on Linux.
#   socks_credentials — the SOCKS username and password ride the dial
#     (DAEMON_CONFIG_CUTOVER.md DC-Q7; Rick, 2026-10-17): a daemon behind a
#     SOCKS5 proxy that takes only RFC 1929 presents the configured pair on
#     the clearnet and the operator-Tor dial, and a refused pair is named by
#     its rows while the daemon keeps running. Observed red 2026-10-17 with
#     both dials forced to no-auth: all three timed out with the proxy
#     seeing only method 0x00. Unix only (the configuration file's mode).
#   session_black_box — the p2p remnant cutover's evidence
#     (P2P_3_REMNANT_CUTOVER_BRIEF.md §5; Rick, 2026-11-04): a simulated
#     peer over a real socket against the shipped daemon, one test per
#     thing the session layer holds. Each observed red 2026-11-05 against
#     a daemon built with the guard removed:
#       an_other_network_handshake_is_dropped_and_the_host_is_not_banned —
#         the network check made to pass: "must close the socket
#         unanswered; the wire did Message(Response { command: 1001 ..".
#       nothing_but_a_handshake_is_accepted_before_it — the connector's
#         first-frame check, the session's pre-handshake refusal and its
#         handshake deadline all removed (any one alone still closes the
#         socket): "a timed sync before the handshake must close the
#         socket; the wire did Quiet".
#       a_second_handshake_closes_the_session — the refusal removed:
#         "a second handshake must close the session" (Quiet).
#       a_malformed_transaction_severs_its_session_behind_or_synchronised
#         — renamed 2026-11-30 with the pool's owner (#1581): the door
#         parses each blob as it arrives, so a malformed one severs its
#         session while the node is behind too; only a well-formed one's
#         judgement waits. Observed red 2026-11-30 with the door's form
#         refusal made an ignore: "a malformed transaction on an
#         unsynchronised node must sever the session".
#       the_txpool_complement_is_served — the reply dropped: "must be
#         served as a 2018; the wire did Quiet" (a 2002 until #1581).
#       a_flood_of_notifications_is_read_one_at_a_time_without_growing_memory
#         — the permit made unlimited and each 2002 kept: "resident set
#         grew 25040 KiB under a 33554493-byte flood".
#       the_download_cap_paces_and_counts_the_bytes_on_the_wire — observed
#         red 2026-11-27 against a daemon whose download budget refunds the
#         Noise channel's overhead after decoding (it charges plaintext):
#         the download count never reached the peer's wire bytes. The
#         honest daemon, three runs: 655,429 wire bytes (425,691 plaintext)
#         in 9.03 to 9.07 s at 64KiB/s against an 8.1 s wire floor, and the
#         node's totals equal to the peer's wire bytes after the close.
#     The first run against the honest daemon was red too: every clearnet
#     admission on a Tor-off node ended as the node's own failure, because
#     the pump that hands admissions to the session layer ended when the
#     Tor channel (never opened) closed. Fixed in shekyl-p2p's network.rs;
#     shekyl-p2p's start_stop test holds it at the crate.
ARMED_LEVIN=(
  refused_inbound:the_inbound_ceiling_derived_from_the_descriptor_limit_refuses_the_next_peer
  socks_credentials:the_clearnet_dial_presents_its_pair_and_tunnels_through_the_proxy
  socks_credentials:a_refused_pair_names_its_rows_and_the_daemon_keeps_running
  socks_credentials:the_operator_tor_dial_presents_its_pair
  session_black_box:an_other_network_handshake_is_dropped_and_the_host_is_not_banned
  session_black_box:nothing_but_a_handshake_is_accepted_before_it
  session_black_box:a_second_handshake_closes_the_session
  session_black_box:a_malformed_transaction_severs_its_session_behind_or_synchronised
  session_black_box:the_txpool_complement_is_served
  session_black_box:a_flood_of_notifications_is_read_one_at_a_time_without_growing_memory
  session_black_box:the_download_cap_paces_and_counts_the_bytes_on_the_wire
)

for entry in "${ARMED_LEVIN[@]}"; do
  binary="${entry%%:*}"
  name="${entry#*:}"
  cargo test -p shekyl-levin --test "$binary" -- --list --ignored >"$ignored" 2>&1
  listed=$(grep -c ': test$' "$ignored" || true)
  [ "${listed:-0}" -gt 0 ] || {
    echo "FATAL: shekyl-levin --test $binary lists no ignored test — the binary moved or the enumeration broke" >&2
    exit 1
  }
  grep -qx "$name: test" "$ignored" || {
    echo "FATAL: listed gate '$entry' names no ignored test — it was renamed or deleted" >&2
    exit 1
  }
  armed_here=$(printf '%s\n' "${ARMED_LEVIN[@]}" | grep -c "^$binary:" || true)
  if [ "$listed" -ne "$armed_here" ]; then
    echo "FATAL: shekyl-levin --test $binary lists $listed ignored test(s), but $armed_here are armed here." >&2
    echo "A new #[ignore]d test in that binary must be armed (observe it red first) or moved." >&2
    exit 1
  fi
done

if [ "$GATE_LANE" = pr ]; then
  for name in "${ARMED_CLI[@]}"; do
    set +e
    cargo test -p shekyl-cli --lib "$name" \
      -- --ignored --exact --nocapture >"$gate_log" 2>&1
    status=$?
    set -e
    cat "$gate_log"
    if [ "$status" -ne 0 ]; then
      echo "FATAL: $name failed" >&2
      exit "$status"
    fi
    grep -qE '^test result: ok\. 1 passed' "$gate_log" || {
      echo "FATAL: $name selected no test — the filter or the name moved" >&2
      exit 1
    }
  done
  for entry in "${ARMED_LEVIN[@]}"; do
    binary="${entry%%:*}"
    name="${entry#*:}"
    set +e
    cargo test -p shekyl-levin --test "$binary" "$name" \
      -- --ignored --exact --nocapture >"$gate_log" 2>&1
    status=$?
    set -e
    cat "$gate_log"
    if [ "$status" -ne 0 ]; then
      echo "FATAL: $entry failed" >&2
      exit "$status"
    fi
    grep -qE '^test result: ok\. 1 passed' "$gate_log" || {
      echo "FATAL: $entry selected no test — the filter or the name moved" >&2
      exit 1
    }
  done
fi
