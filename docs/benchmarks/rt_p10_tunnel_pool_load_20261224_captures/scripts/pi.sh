#!/bin/bash
# RT-P10's daemon host (shekyl-core
# docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md): the floor device,
# and on the client host, with RTP10_HOME set, the chain's preparation.
# Every host and address is an argument; the script names none.
#
#   pi.sh setup COMMIT          check out the commit from $B/src.git (a bare
#                               clone copied over the LAN) and build the
#                               handshake harness; the daemon and the driver
#                               are cross-built on the client host and copied
#                               to $B/bin
#   pi.sh cond LABEL SERVICE    record the conditions
#   pi.sh handshake SERVICE     the handshake cell: dry, then registered,
#                               pinned to core 3, the testnet node running
#   pi.sh prepare LISTEN FP...  the armed start: mine the chain, write the
#                               bundle, enroll each fingerprint, stop (run
#                               on the client host; the data directory is
#                               then copied to the floor device)
#   pi.sh start LISTEN [MAX]    a measured start (MAX: rpc-connections-max)
#   pi.sh stop                  stop the daemon this script started, by pid
#   pi.sh sampler-start OUT     the floor sampler, as root, until stopped
#   pi.sh sampler-stop
#   pi.sh service stop|start SERVICE
#   pi.sh fresh                 remove the data directory, socket directory
#                               and bundle (the daemon must be stopped)
set -u
# No group or other write bit: the daemon and the tunnel refuse a file
# another account could change.
umask 022
B=${RTP10_HOME:-$HOME/rt-p10}
L=$B/log
mkdir -p "$L"
chmod go-w "$B" "$L"
export PATH=$HOME/.cargo/bin:$PATH
SRC=$B/src
T=$SRC/rust/target/release
D=$B/bin/shekyld
X=$B/bin/rt_p10_tunnel_load
H=$T/examples/rt_p6_handshake_cost
P=/sys/devices/system/cpu/cpufreq/policy0
PIDFILE=$B/daemon.pid
SAMPLER_PID=$B/sampler.pid
BLOCKS=200

say() { echo "$* $(date -u +%FT%TZ)" >> "$L/summary.txt"; }
step() {
  local n=$1; shift
  local t0; t0=$(date +%s)
  "$@" > "$L/$n.log" 2>&1
  local rc=$?
  say "$n rc=$rc secs=$(( $(date +%s) - t0 ))"
  return $rc
}

cond() {
  local label=$1 service=$2 dpid
  dpid=$(systemctl show -p MainPID --value "$service" 2>/dev/null)
  {
    echo "== $label $(date -u +%FT%T.%NZ) epoch_ns $(date +%s%N)"
    echo "governor $(cat $P/scaling_governor)"
    echo "temp_millic $(cat /sys/class/hwmon/hwmon0/temp1_input)"
    echo "loadavg $(cat /proc/loadavg)"
    echo "undervoltage_alarm $(cat /sys/class/hwmon/hwmon1/in0_lcrit_alarm 2>/dev/null || echo unreadable)"
    echo "throttled $(vcgencmd get_throttled 2>/dev/null || echo unreadable)"
    echo "total_trans $(cat $P/stats/total_trans)"
    echo "time_in_state"; cat $P/stats/time_in_state
    echo "testnet_daemon $(systemctl is-active "$service") pid $dpid"
    if [ -n "$dpid" ] && [ "$dpid" != 0 ]; then
      echo "testnet_daemon_utime_stime_ticks $(awk '{print $14, $15}' /proc/$dpid/stat)"
    fi
    if [ -s "$PIDFILE" ]; then echo "run_daemon_pid $(cat "$PIDFILE")"; fi
    echo "clk_tck $(getconf CLK_TCK)"
    echo "chrony"; chronyc tracking 2>&1 || timedatectl timesync-status 2>&1
  } >> "$L/conditions.txt" 2>&1
}

running() { [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

# Wait up to 120 s for the channel listener's port.
listening() {
  local port=${1##*:} i
  for i in $(seq 1 240); do
    running || return 1
    ss -ltnH "sport = :$port" | grep -q . && return 0
    sleep 0.5
  done
  return 1
}

# daemon LABEL LISTEN EXTRA...: a detached daemon whose pid is $PIDFILE.
daemon() {
  local label=$1 listen=$2; shift 2
  running && { say "daemon_already_running"; return 1; }
  # The daemon makes its data directory, this account's alone; the socket
  # directory must already be 0700.
  mkdir -p "$B/s" && chmod 700 "$B/s"
  setsid -f sh -c 'echo $$ > "$0"; exec "$@"' "$PIDFILE" "$D" \
    --network regtest --config-file none --clearnet off --tor off \
    --rpc-listen "$listen" --data-dir "$B/data" --rpc-socket-dir "$B/s" \
    --log-file "$L/shekyld-$label.log" "$@" \
    < /dev/null > "$L/shekyld-$label.stdout" 2>&1
  sleep 1
  listening "$listen" || { say "daemon_$label not listening"; return 1; }
  say "daemon_$label pid=$(cat "$PIDFILE") args=$*"
}

stop() {
  running || { rm -f "$PIDFILE"; return 0; }
  local pid i; pid=$(cat "$PIDFILE")
  kill -TERM "$pid"
  for i in $(seq 1 120); do
    kill -0 "$pid" 2>/dev/null || { rm -f "$PIDFILE"; say "daemon_stopped pid=$pid"; return 0; }
    sleep 0.5
  done
  say "daemon_stop_timeout pid=$pid"
  return 1
}

case "${1:-}" in
  setup)
    commit=$2
    cond setup none
    rm -rf "$SRC"
    step clone git clone --no-checkout "$B/src.git" "$SRC" || exit 1
    git -C "$SRC" checkout --detach "$commit" > "$L/checkout.log" 2>&1 || { say STOPPED; exit 1; }
    git -C "$SRC" rev-parse HEAD > "$L/commit.txt"
    grep -q "^$commit" "$L/commit.txt" || { say "commit mismatch"; exit 1; }
    cd "$SRC/rust" || exit 1
    step build_handshake cargo build --release --locked -p shekyl-rpc-channel --example rt_p6_handshake_cost || { say STOPPED; exit 1; }
    sha256sum "$D" "$X" "$H" > "$L/binary_sha256.txt"
    cond after_build none
    say SETUP_DONE
    ;;
  cond)
    cond "$2" "$3"
    ;;
  handshake)
    service=$2
    mkdir -p "$B/hs"
    cond before_handshake_dry "$service"
    step handshake_dry taskset -c 3 "$H" "$B/hs/dry" dry || { cond end_after_dry_failure "$service"; say STOPPED; exit 1; }
    sleep 60
    cond before_handshake_registered "$service"
    step handshake_registered taskset -c 3 "$H" "$B/hs/registered" registered
    cond after_handshake "$service"
    say HANDSHAKE_DONE
    ;;
  prepare)
    listen=$2; shift 2
    address=$("$X" address) || { say "address failed"; exit 1; }
    daemon armed "$listen" --dev-rpc --dev-difficulty 1 --mine-address "$address" || exit 1
    # Until the node posts its first template it refuses `mine.syncing`:
    # wait for it, up to 60 s, as the regtest harness's spawn does.
    for i in $(seq 1 60); do
      step generate "$X" generate --socket-dir "$B/s" --count $BLOCKS && break
      grep -q 'mine.syncing' "$L/generate.log" || { stop; exit 1; }
      [ "$i" -eq 60 ] && { stop; exit 1; }
      sleep 1
    done
    tip=$(tail -1 "$L/generate.log")
    [ "$tip" -ge $BLOCKS ] 2>/dev/null || { say "generate tip $tip"; stop; exit 1; }
    step bundle "$X" bundle --socket-dir "$B/s" --out "$B/node.bundle" || { stop; exit 1; }
    for fp in "$@"; do
      step "enroll_${fp:0:8}" "$X" enroll --socket-dir "$B/s" --fingerprint "$fp" || { stop; exit 1; }
    done
    stop || exit 1
    say "PREPARED tip=$tip"
    ;;
  start)
    listen=$2; max=${3:-}
    if [ -n "$max" ]; then
      daemon "max$max" "$listen" --rpc-connections-max "$max"
    else
      daemon default "$listen"
    fi
    ;;
  stop)
    stop
    ;;
  sampler-start)
    out=$2
    sudo -n setsid -f sh -c 'echo $$ > "$0"; exec python3 "$1" floor "$2" "$3"' \
      "$SAMPLER_PID" "$(dirname "$(readlink -f "$0")")/sampler.py" "$PIDFILE" "$out" < /dev/null > "$L/sampler.stderr" 2>&1
    sleep 2
    sudo -n kill -0 "$(cat "$SAMPLER_PID")" && say "sampler pid=$(cat "$SAMPLER_PID")"
    ;;
  sampler-stop)
    [ -s "$SAMPLER_PID" ] && sudo -n kill -TERM "$(cat "$SAMPLER_PID")"
    say "sampler stopped"
    ;;
  fresh)
    running && { say "fresh refused: the daemon runs"; exit 1; }
    rm -rf "$B/data" "$B/s" "$B/node.bundle"
    say FRESH
    ;;
  service)
    sudo -n systemctl "$2" "$3"; rc=$?
    say "service $2 $3 rc=$rc active=$(systemctl is-active "$3")"
    exit $rc
    ;;
  *)
    sed -n '2,21p' "$0" >&2
    exit 2
    ;;
esac
