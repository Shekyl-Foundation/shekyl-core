#!/bin/bash
# RT-P10 on the client host (shekyl-core
# docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md). Every host and
# address is an argument; the script names none.
#
#   client.sh setup COMMIT              clone, check out and build: the
#                                       tunnel and the driver for this host,
#                                       the daemon and the driver for the
#                                       floor device (aarch64); make the two
#                                       tunnels' keys; print fingerprints.
#   client.sh setup COMMIT native       the same, with the floor device's
#                                       binaries built for this host: a
#                                       rehearsal on a stand-in host
#   client.sh cond LABEL                record the conditions
#   client.sh up RUN DAEMON             the forwarders, tunnel 0 and the
#                                       sampler, writing into RUN
#   client.sh down                      stop everything `up` started
#   client.sh tunnel-stop|tunnel-start  tunnel 0, around a daemon restart, so
#                                       no session is dialed while it is down
#   client.sh series RUN                arms S and L, the two-key arm, the
#                                       churn series and the bursts
#   client.sh strangers RUN PASS DAEMON N...   the stranger step's pass
#   client.sh dry RUN DAEMON            the dry run's steps
#
# `series`, `strangers` and `dry` run detached and write RUN/../<phase>.done
# with their status when they end.
set -u
# No group or other write bit: the daemon and the tunnel refuse a file
# another account could change.
umask 022
SELF=$(readlink -f "$0")
HERE=$(dirname "$SELF")
B=$HOME/rt-p10
L=$B/log
mkdir -p "$L"
chmod go-w "$B" "$L"
export PATH=$HOME/.cargo/bin:$PATH
SRC=$B/src
T=$SRC/rust/target/release
X=$T/examples/rt_p10_tunnel_load
TUN=$T/shekyl-rpc-tunnel
ARM=aarch64-unknown-linux-gnu
CONF=$B/tunnel.toml
RATES="1 2 5 10 20 50 100 200 500 1000"
NO_KNEE=500
WARMUP=15
READ=60
CHURN_GAPS="10 20 29 31 45 60"
CHURN_S=30
BURSTS="5 8 16"
REPEATS="1 2 3"
IDLE_BEFORE_BURST=60
STRANGER_RAMP=10
STRANGER_S=60
DESCRIPTORS=65536
# Loopback ports: tunnel i listens on TUNNEL_PORT+i, its forwarder on
# FORWARD_PORT+i.
TUNNEL_PORT=18980
FORWARD_PORT=18990

say() { echo "$* $(date -u +%FT%TZ)" >> "$L/summary.txt"; }
tunnel_addr() { echo "127.0.0.1:$((TUNNEL_PORT + $1))"; }
forward_addr() { echo "127.0.0.1:$((FORWARD_PORT + $1))"; }
alive() { [ -s "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }

# detached PIDFILE LOG CMD...
detached() {
  local pidfile=$1 log=$2; shift 2
  setsid -f sh -c 'echo $$ > "$0"; exec "$@"' "$pidfile" "$@" < /dev/null > "$log" 2>&1
  sleep 0.5
}

stop_pid() {
  local pidfile=$1 i
  alive "$pidfile" || { rm -f "$pidfile"; return 0; }
  kill -TERM "$(cat "$pidfile")"
  for i in $(seq 1 60); do
    alive "$pidfile" || { rm -f "$pidfile"; return 0; }
    sleep 0.5
  done
  kill -KILL "$(cat "$pidfile")"; rm -f "$pidfile"
}

wait_port() {
  local port=${1##*:} i
  for i in $(seq 1 120); do
    ss -ltnH "sport = :$port" | grep -q . && return 0
    sleep 0.5
  done
  return 1
}

tunnel_up() {
  local i=$1
  detached "$B/t$i.pid" "$L/tunnel_$i.stderr" "$TUN" --network regtest --config-file "$CONF" \
    --daemon-endpoint "$(forward_addr "$i")" --daemon-bundle-file "$B/node.bundle" \
    --rpc-key-file "$B/k$i.key" --listen "$(tunnel_addr "$i")" --log-file "$L/tunnel_$i.log"
  wait_port "$(tunnel_addr "$i")" || { say "tunnel $i not listening"; return 1; }
  say "tunnel $i pid=$(cat "$B/t$i.pid")"
}

# load DIR RATE ARM TUNNELS WARMUP SECONDS FILE
load() {
  ulimit -n $DESCRIPTORS
  "$X" load --tunnel "$4" --arm "$3" --rate "$2" --warmup "$5" --seconds "$6" --out "$7" \
    2>> "$L/driver.stderr"
  local rc=$?
  say "load arm=$3 rate=$2 tunnels=$4 out=${7#$B/} rc=$rc"
  return $rc
}

burst() {
  ulimit -n $DESCRIPTORS
  "$X" burst --tunnel "$(tunnel_addr 0)" --arm S --n "$1" --out "$2" 2>> "$L/driver.stderr"
  say "burst n=$1 out=${2#$B/} rc=$?"
}

# is_knee FILE RATE: the summary's own reading of one step.
is_knee() {
  python3 -I - "$SRC/scripts/bench" "$1" "$2" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import rt_p10_summary as s
rate = int(sys.argv[3])
step = s.load_step(sys.argv[2], "step", rate, 1, s.REGISTERED,
                   s.rate_counts(rate, s.REGISTERED))
sys.exit(0 if s.below_knee_share(step) else 1)
EOF
}

below() {  # the registered rate below $1, or $1 at the first
  local prev=$1 r
  for r in $RATES; do [ "$r" -ge "$1" ] && break; prev=$r; done
  echo "$prev"
}

# arm RUN ARM: the steps to two past the knee, then the half-knee step;
# prints the knee read (NO_KNEE when none is reached).
arm() {
  local run=$1 arm=$2 knee="" past=0 rate
  mkdir -p "$run/$arm"
  for rate in $RATES; do
    load "$run/$arm" "$rate" "$arm" "$(tunnel_addr 0)" $WARMUP $READ "$run/$arm/$rate.tsv"
    if [ -z "$knee" ]; then
      if is_knee "$run/$arm/$rate.tsv" "$rate"; then knee=$rate; say "knee arm=$arm rate=$rate"; fi
    else
      past=$((past + 1))
      [ $past -ge 2 ] && break
    fi
  done
  [ -n "$knee" ] || say "no knee arm=$arm"
  local at=${knee:-$NO_KNEE}
  local half=$((at / 2))
  if [ -e "$run/$arm/$half.tsv" ]; then
    say "half-knee arm=$arm rate=$half is the series' own step"
  else
    load "$run/$arm" "$half" "$arm" "$(tunnel_addr 0)" $WARMUP $READ "$run/$arm/$half.tsv"
  fi
  echo "$at" > "$run/../knee_$arm"
}

series() {
  local run=$1 a at k g n
  for a in S L; do arm "$run" "$a"; done
  tunnel_up 1 || return 1
  for a in S L; do
    at=$(cat "$run/../knee_$a")
    mkdir -p "$run/${a}2"
    for rate in "$(below "$at")" "$at"; do
      load "$run/${a}2" "$rate" "$a" "$(tunnel_addr 0),$(tunnel_addr 1)" $WARMUP $READ "$run/${a}2/$rate.tsv"
    done
  done
  stop_pid "$B/t1.pid"; say "tunnel 1 stopped"
  at=$(cat "$run/../knee_S")
  local half=$((at / 2)) under; under=$(below "$at")
  mkdir -p "$run/churn"
  load "$run/churn" "$half" S "$(tunnel_addr 0)" 0 $CHURN_S "$L/churn_fill.tsv"
  for g in $CHURN_GAPS; do
    for k in $REPEATS; do
      sleep "$g"
      load "$run/churn" "$half" S "$(tunnel_addr 0)" 0 $CHURN_S "$run/churn/gap${g}_$k.tsv"
    done
  done
  mkdir -p "$run/burst"
  for n in $BURSTS; do
    for k in $REPEATS; do
      sleep $IDLE_BEFORE_BURST
      burst "$n" "$run/burst/idle_${n}_$k.tsv"
    done
  done
  # Warm: during arm S at the step below the knee, after its warm-up.
  local spacing=10 count=0
  for n in $BURSTS; do for k in $REPEATS; do count=$((count + 1)); done; done
  load "$run/burst" "$under" S "$(tunnel_addr 0)" $WARMUP $((count * spacing + spacing)) "$L/warm_load.tsv" &
  local loader=$!
  sleep $WARMUP
  for n in $BURSTS; do
    for k in $REPEATS; do
      burst "$n" "$run/burst/warm_${n}_$k.tsv"
      sleep $spacing
    done
  done
  wait $loader
}

# strangers RUN PASS DAEMON N...: before each N, one request through the
# tunnel, so it holds its session when the strangers arrive.
strangers() {
  local run=$1 pass=$2 daemon=$3 ramp=$4 seconds=$5 n; shift 5
  mkdir -p "$run/strangers"
  for n in "$@"; do
    ulimit -n $DESCRIPTORS
    "$X" burst --tunnel "$(tunnel_addr 0)" --arm S --n 1 --out "$L/strangers_warm_${pass}_$n.tsv" 2>> "$L/driver.stderr"
    say "strangers warm pass=$pass n=$n outcome=$(awk -F'\t' '!/^#/{print $10}' "$L/strangers_warm_${pass}_$n.tsv")"
    "$X" strangers --to "$daemon" --n "$n" --ramp "$ramp" --seconds "$seconds" \
      --probe "$(tunnel_addr 0)" --out "$run/strangers/${pass}_$n.tsv" 2>> "$L/driver.stderr"
    say "strangers pass=$pass n=$n rc=$?"
    sleep 15
  done
}

dry() {
  local run=$1 daemon=$2 rate
  mkdir -p "$run/S" "$run/burst"
  for rate in 1 2; do
    load "$run/S" "$rate" S "$(tunnel_addr 0)" 5 15 "$run/S/$rate.tsv"
  done
  sleep $IDLE_BEFORE_BURST
  burst 5 "$run/burst/idle_5_1.tsv"
  # The burst's extra sessions close on their own idle before the strangers
  # (line 3's halves on the dry run).
  sleep $IDLE_BEFORE_BURST
  strangers "$run" default "$daemon" 5 15 25
}

# phase NAME CMD...: run detached; RUN/../NAME.done holds the status.
phase() {
  local name=$1 run=$2; shift 2
  rm -f "$run/../$name.done"
  setsid -f bash -c '"$0" _run "$@"' "$SELF" "$name" "$run" "$@" < /dev/null > "$L/$name.stdout" 2>&1
}

case "${1:-}" in
  setup)
    commit=$2
    rm -rf "$SRC"
    git clone -q https://github.com/Shekyl-Foundation/shekyl-core "$SRC" > "$L/clone.log" 2>&1 || exit 1
    git -C "$SRC" checkout -q --detach "$commit" || exit 1
    git -C "$SRC" rev-parse HEAD > "$L/commit.txt"
    grep -q "^$commit" "$L/commit.txt" || { say "commit mismatch"; exit 1; }
    (cd "$SRC/rust" && cargo build --release --locked -p shekyl-rpc-tunnel --bin shekyl-rpc-tunnel \
      --example rt_p10_tunnel_load && cargo build --release --locked -p shekyld) > "$L/build.log" 2>&1 ||
      { say "build failed"; exit 1; }
    # The chain's preparation runs here, with this host's daemon.
    mkdir -p "$B/prep/bin"
    ln -sf "$T/shekyld" "$X" "$B/prep/bin/"
    if [ "${3:-}" = native ]; then
      FT=$T
    else
      (
        cd "$SRC/rust" || exit 1
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
          CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++
        cargo build --release --locked --target $ARM -p shekyld &&
          cargo build --release --locked --target $ARM -p shekyl-rpc-tunnel --example rt_p10_tunnel_load
      ) > "$L/build_floor.log" 2>&1 || { say "the floor build failed"; exit 1; }
      FT=$SRC/rust/target/$ARM/release
    fi
    rm -rf "$B/floor-bin"; mkdir -p "$B/floor-bin"
    cp "$FT/shekyld" "$FT/examples/rt_p10_tunnel_load" "$B/floor-bin/"
    sha256sum "$TUN" "$X" "$T/shekyld" "$B"/floor-bin/* > "$L/binary_sha256.txt"
    install -m 600 /dev/null "$CONF"
    for i in 0 1; do
      rm -f "$B/k$i.key"
      "$TUN" --network regtest --config-file "$CONF" --rpc-key-create --rpc-key-file "$B/k$i.key" \
        > "$B/fp$i" || exit 1
    done
    say SETUP_DONE
    cat "$B/fp0" "$B/fp1"
    ;;
  cond)
    {
      echo "== $2 $(date -u +%FT%T.%NZ) epoch_ns $(date +%s%N)"
      echo "loadavg $(cat /proc/loadavg)"
      echo "nproc $(nproc)"
      echo "descriptor_limit_hard $(ulimit -Hn) driver $DESCRIPTORS"
      echo "clk_tck $(getconf CLK_TCK)"
      echo "chrony"; chronyc tracking 2>&1 || timedatectl timesync-status 2>&1
    } >> "$L/conditions.txt"
    ;;
  up)
    run=$2; daemon=$3
    mkdir -p "$run"
    for i in 0 1; do
      detached "$B/f$i.pid" "$L/forward_$i.stderr" "$X" forward --listen "$(forward_addr "$i")" \
        --to "$daemon" --out "$run/forward_$i.tsv"
      wait_port "$(forward_addr "$i")" || { say "forwarder $i not listening"; exit 1; }
    done
    tunnel_up 0 || exit 1
    detached "$B/sampler.pid" "$L/sampler.stderr" python3 "$HERE/sampler.py" client \
      "$run/client.tsv" "$B/t0.pid" "$B/t1.pid"
    alive "$B/sampler.pid" || { say "sampler not running"; exit 1; }
    say "UP run=${run#$B/}"
    ;;
  tunnel-stop)
    stop_pid "$B/t0.pid"; say "tunnel 0 stopped"
    ;;
  tunnel-start)
    tunnel_up 0 || exit 1
    ;;
  down)
    for p in t1 t0 f1 f0 sampler; do stop_pid "$B/$p.pid"; done
    say DOWN
    ;;
  series) phase series "$2" series "$2" ;;
  strangers) run=$2; pass=$3; daemon=$4; shift 4
    phase "strangers_$pass" "$run" strangers "$run" "$pass" "$daemon" $STRANGER_RAMP $STRANGER_S "$@" ;;
  dry) phase dry "$2" dry "$2" "$3" ;;
  _run)
    name=$2; run=$3; shift 3
    "$@"; rc=$?
    echo "rc=$rc $(date -u +%FT%TZ)" > "$run/../$name.done"
    say "PHASE $name rc=$rc"
    ;;
  *)
    sed -n '2,20p' "$SELF" >&2
    exit 2
    ;;
esac
