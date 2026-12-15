#!/usr/bin/env bash
# Drive `open_edge` (WSS-Q1(b), WSS_Q1B_BENCH_SPEC.md §4) against a live
# `shekyld --network regtest`.
#
# Get the mining address from the deterministic regtest wallet:
#
#   SHEKYLD_BIN=<path> cargo test --release -p shekyl-engine-core --lib \
#     regtest_daemon_spawns_and_mines_to_wallet_address -- --ignored --nocapture
#
# which prints `wallet address: ...` and validates the daemon binary on the way.
#
# KNOWN LIMIT, and it is the reason this script is not a grading instrument:
# blocks mined this way are COINBASE-ONLY, so the fetch makes two round trips
# per block instead of three and each block carries ~1.4 kB. The volume term is
# therefore untested rather than measured -- see the FOLLOWUPS row.
#
# Exit status is `open_edge`'s, unpiped (46-shell-gate-exits).
set -u
WT="${WT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
SCRATCH="${SCRATCH:-${TMPDIR:-/tmp}/wss-q1b}"
mkdir -p "$SCRATCH"
BIN="${SHEKYLD_BIN:-$WT/build/bin/shekyld}"
# Under the account's home: the daemon refuses a data directory under a
# directory another account can write, /tmp included.
DATA="${DATA:-$HOME/.shekyl-test/$$-oe-run}"
mkdir -p -m 0700 "$(dirname "$DATA")"
ADDR="${1:?usage: wss_q1b_regtest_open_edge.sh <mining-address> [blocks]}"
BLOCKS="${2:-40}"
# The sample is derived from what was mined, not fixed: the fetch used to start
# at height 1 and always take 30, so `blocks=20` mined 20 and then failed
# fetching heights 21-30 -- an argument the script accepted and did not honour.
# One block is held back because height 0 is genesis and the mined range ends at
# $BLOCKS.
SAMPLE=$(( BLOCKS < 30 ? BLOCKS : 30 ))
if [ "$BLOCKS" -lt 2 ]; then
  echo "blocks must be at least 2 (one genesis, one sampled); got $BLOCKS"; exit 7
fi

# Owner-only: the daemon refuses an existing data directory others can enter.
rm -rf "$DATA"; mkdir -p -m 0700 "$DATA"
# The daemon exits on stdin EOF (its own log says so: "EOF on stdin, exiting"),
# which is why the Rust harness gives it a piped stdin and holds the handle.
# Nothing reads the daemon's stdin without `--console`, so a closed stdin
# is fine. The grammar's spellings (INPUT_GRAMMAR.md §5): both connectors
# off is the offline posture.
# --dev-rpc: dev_block_generate is an armed test lever, served only with this
# switch set (RPC_CHANNEL.md section 6.1). The daemon announces it at
# start, checked below once RPC is up.
# --rpc-socket-dir: this account's session directory, the default
# rendezvous, named so the launcher gate sees it. open_edge reaches the node
# as a wallet on this computer does, on the owner's leg at the default
# rendezvous (RT-W12 D1), so the node is this computer's: the bench refuses
# to start beside another node of this account there, which would also
# leave the template wait two sockets to choose from. The lever and the
# template wait go there too: the owner's socket serves them, and no
# plaintext listener does (RT-W12).
RUN="/run/user/$(id -u)"
if [ ! -d "$RUN" ]; then
  echo "no session directory $RUN: open_edge reaches this computer's node there"; exit 11
fi
for held in "$RUN"/shekyl-*.sock; do
  if [ -e "$held" ]; then
    echo "a node of this account already serves $held; stop it before the bench"; exit 11
  fi
done
# `--config-file none`: the default file is the machine's (/etc/shekyl),
# where a host's own regtest node keeps its settings.
"$BIN" --network regtest --config-file none --clearnet off --tor off --dev-difficulty 1 --dev-rpc \
  --mine-address "$ADDR" \
  --rpc-socket-dir "$RUN" \
  --data-dir "$DATA" --log-file "$DATA/shekyld.log" --log-level info < /dev/null > "$DATA/daemon.out" 2>&1 &
DPID=$!
echo "daemon pid $DPID"

# Wait for the first posted template, rather than sleeping a guessed
# interval or taking an answer to another method as ready: a
# dev_block_generate sent before it is refused `no_view`. The helper's exit
# status is the verdict; nothing is piped (46-shell-gate-exits).
if ! python3 "$WT/scripts/posted_template.py" "$RUN" 120; then
  echo "the daemon posted no template; tail of its log:"; tail -20 "$DATA/daemon.out"
  kill -9 "$DPID" 2>/dev/null; exit 9
fi
echo "daemon ready"

# This spawn calls dev_block_generate. The row is armed above, and the
# announcement is this process's log. armed_lever.py owns the line; the
# producer test is the_armed_lever_switch_announces_itself. The check's
# exit status is the verdict: nothing is piped.
if ! python3 "$WT/scripts/armed_lever.py" --check-log "$DATA/daemon.out"; then
  echo "tail of the daemon log:"; tail -20 "$DATA/daemon.out"
  kill -9 "$DPID" 2>/dev/null; exit 10
fi

# The one socket the daemon bound in its directory (`shekyl-<name>.sock`);
# the template wait above saw it answer.
SOCK=$(echo "$RUN"/shekyl-*.sock)
if [ ! -S "$SOCK" ]; then
  echo "no owner socket in $RUN"; kill -9 "$DPID" 2>/dev/null; exit 9
fi
curl -s -m 60 --unix-socket "$SOCK" -X POST "http://localhost/json_rpc" -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"dev_block_generate\",\"params\":{\"count\":$BLOCKS}}" \
  > "$SCRATCH/generate.json" 2>&1
python3 - "$SCRATCH/generate.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if "error" in d: print("dev_block_generate ERROR:", d["error"]); sys.exit(1)
r=d["result"]; print("mined to height", r["height"], "blocks", len(r["hash"]))
PY
GEN=$?
if [ "$GEN" -ne 0 ]; then kill -9 "$DPID" 2>/dev/null; exit 8; fi

"${OPEN_EDGE:-$WT/rust/target/release/open_edge}" --network regtest \
  --blocks "$SAMPLE" --from-height 1 --floor-samples 50 \
  --json "$SCRATCH/openedge.json"
RC=$?
kill -9 "$DPID" 2>/dev/null
echo "open_edge exit=$RC"
exit "$RC"
