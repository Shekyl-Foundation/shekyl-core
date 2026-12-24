#!/bin/bash
# RT-P10 from the dev box: drives the floor device (pi.sh) and the client
# host (client.sh) over ssh (shekyl-core
# docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md). It logs into the
# floor device only at phase boundaries, never during a step.
#
#   run.sh ENVFILE setup              build on the client host (its own
#                                     binaries and the floor device's), copy
#                                     the floor device's binaries, scripts and
#                                     source over, and build the handshake
#                                     harness there, detached (read its
#                                     summary.txt)
#   run.sh ENVFILE handshake          the handshake cell, detached on the
#                                     floor device
#   run.sh ENVFILE handshake-fetch    its captures, and handshake_p99_ns
#   run.sh ENVFILE service stop|start the floor device's testnet node
#   run.sh ENVFILE dry ATTEMPT        the dry run
#   run.sh ENVFILE registered ATTEMPT the registered series
#
# ENVFILE sets, for this run only and never committed to shekyl-core:
#   FLOOR    the floor device's ssh name
#   CLIENT   the client host's ssh name
#   LISTEN   the daemon's channel listener on the LAN, address:port
#   SERVICE  the floor device's testnet service
#   BRANCH   the shekyl-core branch whose tip is the subject
#   REPO     a local shekyl-core checkout holding that branch
#   OUT      the local directory the captures are copied to
#   STANDIN  set to `native` when FLOOR is a stand-in host of the client's
#            architecture: a rehearsal, never the registered run
set -u
ENVFILE=$1; WHAT=$2
# shellcheck source=/dev/null
. "$ENVFILE"
HERE=$(dirname "$(readlink -f "$0")")
R=rt-p10
LOG=$OUT/run.log
mkdir -p "$OUT"
note() { echo "$* $(date -u +%FT%TZ)" | tee -a "$LOG"; }
on_floor() { ssh -o BatchMode=yes "$FLOOR" "$@"; }
on_client() { ssh -o BatchMode=yes -o ServerAliveInterval=30 "$CLIENT" "$@"; }
commit() { git -C "$REPO" rev-parse "origin/$BRANCH"; }
# Copies by tar over ssh: the hosts have no rsync.
put() {  # put HOST LOCAL_DIR REMOTE_DIR (relative to the remote home)
  tar -C "$2" -cf - . | ssh -o BatchMode=yes "$1" "rm -rf ~/$3 && mkdir -p ~/$3 && tar -C ~/$3 -xf -"
}
get() {  # get HOST REMOTE_DIR LOCAL_DIR
  mkdir -p "$3" && ssh -o BatchMode=yes "$1" "tar -C ~/$2 -cf - ." | tar -C "$3" -xf -
}

# wait_phase RUN NAME: one login that waits for the client's phase to end.
wait_phase() {
  local run=$1 name=$2 done
  until done=$(on_client "until [ -e ~/$R/$run/../$name.done ]; do sleep 5; done; cat ~/$R/$run/../$name.done"); do
    note "the wait for $name dropped; waiting again"
    sleep 30
  done
  note "phase $name: $done"
  [[ "$done" == rc=0* ]]
}

floor_restart() {  # floor_restart [MAX]
  on_client "~/$R/scripts/client.sh tunnel-stop" || return 1
  on_floor "~/$R/scripts/pi.sh stop && ~/$R/scripts/pi.sh start $LISTEN ${1:-}" || return 1
  on_client "~/$R/scripts/client.sh tunnel-start"
}

# begin ATTEMPT: a fresh chain and enrollment, prepared on the client host
# and copied whole to the floor device; a measured start there, the floor
# sampler, and the client's forwarders, tunnel 0 and sampler. One floor
# login for the copy and one for the start.
PREP_LISTEN=127.0.0.1:28798
begin() {
  local a=$1 run=runs/$1/run
  local fps; fps=$(on_client "cat ~/$R/fp0 ~/$R/fp1" | tr '\n' ' ')
  on_client "~/$R/scripts/client.sh cond begin_$a" || return 1
  on_client "RTP10_HOME=~/$R/prep ~/$R/scripts/pi.sh fresh && RTP10_HOME=~/$R/prep ~/$R/scripts/pi.sh prepare $PREP_LISTEN $fps" ||
    { on_client "tail -5 ~/$R/prep/log/summary.txt"; return 1; }
  rm -rf "$OUT/$a.data"
  get "$CLIENT" "$R/prep/data" "$OUT/$a.data" || return 1
  on_client "cat ~/$R/prep/node.bundle" > "$OUT/$a.bundle" || return 1
  on_client "cp ~/$R/prep/node.bundle ~/$R/node.bundle" || return 1
  note "chain prepared on the client host for $a"
  on_floor "~/$R/scripts/pi.sh fresh" || return 1
  put "$FLOOR" "$OUT/$a.data" "$R/data" || return 1
  on_floor "chmod 700 ~/$R/data && mkdir -p ~/$R/runs/$a && ~/$R/scripts/pi.sh start $LISTEN \
    && ~/$R/scripts/pi.sh sampler-start ~/$R/runs/$a/floor.tsv && ~/$R/scripts/pi.sh cond begin_$a $SERVICE" || return 1
  note "floor started for $a"
  on_client "~/$R/scripts/client.sh up ~/$R/$run $LISTEN"
}

# finish ATTEMPT: stop both hosts' parts and copy the capture. One floor
# login for the stop, one for the copy.
finish() {
  local a=$1 run=runs/$1/run
  on_client "~/$R/scripts/client.sh down; ~/$R/scripts/client.sh cond end_$a"
  on_floor "~/$R/scripts/pi.sh stop; ~/$R/scripts/pi.sh sampler-stop; ~/$R/scripts/pi.sh cond end_$a $SERVICE; getconf CLK_TCK > ~/$R/runs/$a/clk_tck"
  mkdir -p "$OUT/$a"
  get "$CLIENT" "$R/runs/$a" "$OUT/$a" && get "$CLIENT" "$R/log" "$OUT/$a/client_log"
  get "$FLOOR" "$R/runs/$a" "$OUT/$a/floor" && get "$FLOOR" "$R/log" "$OUT/$a/floor_log"
  cp "$OUT/$a/floor/floor.tsv" "$OUT/$a/floor/clk_tck" "$OUT/$a/run/"
  note "copied $a"
}

case "$WHAT" in
  setup)
    c=$(commit) || exit 1
    note "subject $c"
    rm -rf "$OUT/src.git"
    git clone -q --bare --depth 1 --branch "$BRANCH" "file://$(readlink -f "$REPO")" "$OUT/src.git" || exit 1
    [ "$(git -C "$OUT/src.git" rev-parse HEAD)" = "$c" ] || { note "the bare clone is not $c"; exit 1; }
    # The summaries at the subject commit.
    rm -rf "$OUT/bench"; mkdir -p "$OUT/bench"
    git -C "$OUT/src.git" archive HEAD scripts/bench | tar -C "$OUT/bench" -xf - || exit 1
    for h in "$FLOOR" "$CLIENT"; do
      put "$h" "$HERE" "$R/scripts" || exit 1
    done
    on_client "~/$R/scripts/client.sh setup $c ${STANDIN:-}" > "$OUT/fingerprints" || exit 1
    rm -rf "$OUT/floor-bin"; get "$CLIENT" "$R/floor-bin" "$OUT/floor-bin" || exit 1
    put "$FLOOR" "$OUT/src.git" "$R/src.git" && put "$FLOOR" "$OUT/floor-bin" "$R/bin" || exit 1
    on_floor "setsid -f ~/$R/scripts/pi.sh setup $c < /dev/null > /dev/null 2>&1"
    note "client set up; floor binaries copied; the handshake harness's build detached"
    ;;
  handshake)
    on_floor "setsid -f ~/$R/scripts/pi.sh handshake $SERVICE < /dev/null > /dev/null 2>&1"
    note "handshake cell started"
    ;;
  handshake-fetch)
    on_floor "tail -3 ~/$R/log/summary.txt"
    get "$FLOOR" "$R/hs" "$OUT/hs" && ssh -o BatchMode=yes "$FLOOR" "cat ~/$R/log/conditions.txt" > "$OUT/hs/conditions.txt"
    python3 "$OUT/bench/scripts/bench/rt_p6_summary.py" "$OUT/hs/registered" > "$OUT/hs/summary_registered.md"
    note "rt_p6_summary rc=$?"
    # The daemon's whole handshake, CPU p99, in µs, to ns.
    awk -F'|' '/^\| daemon \| [0-9]+ \|/ { gsub(/[ ,]/, "", $10); printf "%d\n", $10 * 1000 }' \
      "$OUT/hs/summary_registered.md" > "$OUT/handshake_p99_ns"
    note "handshake_p99_ns $(cat "$OUT/handshake_p99_ns")"
    ;;
  service)
    on_floor "~/$R/scripts/pi.sh service $3 $SERVICE"
    ;;
  dry)
    a=$3
    begin "$a" || exit 1
    on_client "~/$R/scripts/client.sh dry ~/$R/runs/$a/run $LISTEN"
    wait_phase "runs/$a/run" dry
    finish "$a"
    python3 "$OUT/bench/scripts/bench/rt_p10_summary.py" --dry "$OUT/$a/run" > "$OUT/$a/summary.md"
    note "dry summary rc=$?"
    ;;
  registered)
    a=$3
    begin "$a" || exit 1
    on_client "~/$R/scripts/client.sh series ~/$R/runs/$a/run"
    wait_phase "runs/$a/run" series
    floor_restart 256 || exit 1
    on_client "~/$R/scripts/client.sh strangers ~/$R/runs/$a/run raised $LISTEN 25 50 100 200"
    wait_phase "runs/$a/run" strangers_raised
    floor_restart || exit 1
    on_client "~/$R/scripts/client.sh strangers ~/$R/runs/$a/run default $LISTEN 25 50"
    wait_phase "runs/$a/run" strangers_default
    finish "$a"
    cp "$OUT/handshake_p99_ns" "$OUT/$a/run/"
    python3 "$OUT/bench/scripts/bench/rt_p10_summary.py" "$OUT/$a/run" > "$OUT/$a/summary.md"
    note "summary rc=$?"
    ;;
  *)
    sed -n '2,24p' "$0" >&2
    exit 2
    ;;
esac
