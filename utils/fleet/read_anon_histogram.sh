#!/usr/bin/env bash
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# The run's readout. For every node in the inventory, report two DIFFERENT
# quantities: ACHIEVED outbound anonymity links, and STORED anonymity
# candidates. Neither substitutes for the other.
#
# `connection_info` already carries `incoming` and `address_type`, and
# `address_type` 4 is Tor (`ADDRESS_TYPE_TOR`, rust/shekyl-p2p/src/facts.rs).
#
# ---------------------------------------------------------------------------
# Why two series (Q12, §11.9)
#
# The outbound TARGET is `P2P_DEFAULT_OUT_PEERS` = 12 and the F-8b floor is
# also 12, so at small `A` a healthy node sits at exactly 12 and the link count
# SATURATES at the value under test: a flat line is consistent both with
# "nothing ever failed" and with "everything failed and recovered between
# samples". Links alone therefore cannot separate healthy churn from the
# suppression failure this run is about.
#
#   links  = is the node above the floor D9's live check will gate on
#   stored = does it have anywhere to RECOVER to
#
# A node at 11 links with a full candidate list is churn. The same node with
# every candidate burned is the failure. Only the pair distinguishes them.
#
# Note what the floor is NOT, today: `set_max_out_peers` refuses a CONFIGURED
# cap below the floor at startup, and nothing checks the ACHIEVED count at
# runtime. That live check is owed (Q12-U2), so this script measures a quantity
# nothing currently gates on.
# ---------------------------------------------------------------------------
#
# ---------------------------------------------------------------------------
# One reading is not a measurement (Q12-R8, Q12-R13)
#
# The density test read 29 outbound at t+0 and 62 at t+240 — a single reading
# would have reported less than half the converged count. Worse, a node that
# failed a dial has that address suppressed for 3600 s
# (P2P_FAILED_ADDR_FORGET_SECONDS), so a reading taken inside that window
# measures the start procedure rather than peer discovery, and a reading taken
# exactly at expiry catches the node mid-recovery.
#
# So: THREE readings, the last two far enough apart to agree. This script takes
# ONE. The caller schedules them, and an arm whose last two readings disagree is
# not reported as a measurement.
# ---------------------------------------------------------------------------
#
# Inventory format, one node per line, '#' comments and blanks ignored:
#
#   <ssh-host> <instance> <label>
#
# `<instance>` is the fleet index the node's units carry (`skl-node@<i>`,
# `skl-clearnet@<i>`). The node is read on its owner's socket in
# /run/shekyl-fleet/<i>, the one door to a node run as its account since the
# plaintext admin listener was deleted (RT-W12). The socket admits the
# daemon's account alone, so the ssh account reads it through
# `sudo -n -u shekyl`: that account needs a sudo rule for it, and a missing
# rule fails the reading rather than reading zero.
#
# Usage: read_anon_histogram.sh [--tsv] <inventory-file>
#
# `--tsv` emits a parsing CONTRACT instead of prose, because a consumer that
# regexes the human format is a defect waiting to happen — one such extractor
# matched the histogram summary rows as well as the per-node rows and reported
# nine values for six nodes. Rows:
#
#   READ <iso8601>
#   NODE <label> <anon_out> <anon_in> <public> <white> <gray>
#   FAIL <label> <reason>
#   END  <nodes-read> <nodes-failed>
#
# `END` is what lets a consumer tell a short reading from a complete one
# without inferring it from the row count it happened to get.
#
# Exit:  0  every node answered
#        1  at least one node did not answer — the reading is INCOMPLETE and
#           must not be treated as a converged distribution
#        2  bad invocation

set -uo pipefail

TSV=0
if [ "${1:-}" = "--tsv" ]; then TSV=1; shift; fi

if [ "$#" -ne 1 ]; then
  echo "usage: $0 [--tsv] <inventory-file>" >&2
  exit 2
fi

INVENTORY="$1"
[ -r "$INVENTORY" ] || { echo "REFUSE: cannot read $INVENTORY" >&2; exit 2; }

# This script's contract is that it never reports a wrong number, so a missing
# dependency must announce itself rather than turn every node into NO ANSWER --
# which would read as a fleet-wide outage instead of a missing interpreter.
command -v python3 >/dev/null || { echo "REFUSE: python3 not found; every node would read as NO ANSWER" >&2; exit 2; }
command -v ssh     >/dev/null || { echo "REFUSE: ssh not found" >&2; exit 2; }
# `timeout` wraps every ssh call below with exactly the same load-bearing
# role as ssh itself, and was the one dependency not preflighted.
command -v timeout >/dev/null || { echo "REFUSE: timeout not found; every node would read as NO ANSWER" >&2; exit 2; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
[ -r "$SCRIPT_DIR/anon_readout_parse.py" ] || {
  echo "REFUSE: anon_readout_parse.py not found next to this script;" >&2
  echo "        every node would read as NO ANSWER" >&2; exit 2; }

SSH_TIMEOUT="${SSH_TIMEOUT:-30}"
counts=()
failed=0

if [ "$TSV" = 1 ]; then
  printf 'READ\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
else
  echo "reading at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

while read -r host instance label; do
  case "${host:-}" in ''|'#'*) continue ;; esac

  # An inventory is a file, and a file is input. A host beginning with `-` is
  # read by ssh as an OPTION, and a non-numeric instance is interpolated into a
  # remote shell command. Neither is a plausible typo that fails loudly, so both
  # are refused here rather than producing a confusing reading later.
  case "$host" in -*) echo "REFUSE: host '$host' starts with '-' and would be read as an ssh option" >&2; exit 2 ;; esac
  case "${instance:-}" in ''|*[!0-9]*) echo "REFUSE: instance '${instance:-}' for '$label' is not a fleet index" >&2; exit 2 ;; esac

  # TWO readings, one round trip, measuring DIFFERENT quantities — not one
  # quantity twice.
  #
  #   peer_connections  ACHIEVED outbound anonymity links. This is what the
  #                     F-8b floor is about: fluff first passage depends on how
  #                     many peers you actually send to.
  #   peer_list         STORED anonymity candidates. This is what RECOVERY is
  #                     about: a node at 11 links with known-good candidates
  #                     recovers; the same node with every candidate burned
  #                     cannot, and the link count alone cannot tell them apart.
  #
  # Both are JSON-RPC 2.0 methods at /json_rpc, the only route the daemon
  # serves. Each stored entry is `{endpoint, tier}`; an onion's endpoint is
  # its onion and port.
  #
  # `local: true` is sent EXPLICITLY, and it is load-bearing for what this
  # script measures: the reading is the whole stored peerlist, not the
  # publicly dialable subset the method answers by default. Leaving it to the
  # default would narrow the reading from stored candidates to the publicly
  # shareable ones — the instrument changing what it counts without changing
  # what it says.
  # The daemon names its socket `shekyl-<rendezvous name>.sock`; the
  # directory is this instance's alone, so the one match is the node's.
  out=$(timeout "$SSH_TIMEOUT" ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$host" \
    "sock=\$(sudo -n -u shekyl sh -c 'ls /run/shekyl-fleet/$instance/shekyl-*.sock')
     sudo -n -u shekyl curl -s -m 10 --unix-socket \"\$sock\" http://localhost/json_rpc -H 'Content-Type: application/json' \
     -d '{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"peer_connections\"}'
     echo '@@SPLIT@@'
     sudo -n -u shekyl curl -s -m 10 --unix-socket \"\$sock\" http://localhost/json_rpc -H 'Content-Type: application/json' \
       -d '{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"peer_list\",\"params\":{\"local\":true}}'" 2>/dev/null)

  # An RPC ERROR MUST NOT READ AS ZERO CONNECTIONS. `peer_connections` is
  # refused outside the peers grant (OutsideTheGrant), and a `.get("result", {})` turns
  # that refusal into an empty list — reporting a healthy, well-connected node
  # as isolated. Zero is the most dangerous false value this script can produce,
  # because an isolated node IS the run's headline claim: the instrument would
  # manufacture the result it exists to test. Caught on the production testnet
  # estate, where every node read 0/0/0 and every node was fine.
  # The parser is a FILE next to this script, not an inline `python3 -c`.
  # See the header of anon_readout_parse.py for why.
  parsed=$(printf '%s' "$out" | python3 "$SCRIPT_DIR/anon_readout_parse.py" 2>/dev/null)

  case "${parsed:-}" in
    'OK '*) parsed="${parsed#OK }" ;;
    ERR*)
      if [ "$TSV" = 1 ]; then printf 'FAIL\t%s\t%s\n' "$label" "$parsed"
      else printf '  %-24s %-14s %s\n' "$label" "$host" "$parsed"; fi
      failed=$((failed + 1))
      continue
      ;;
    *)
      if [ "$TSV" = 1 ]; then printf 'FAIL\t%s\tNO-ANSWER\n' "$label"
      else printf '  %-24s %-14s NO ANSWER\n' "$label" "$host"; fi
      failed=$((failed + 1))
      continue
      ;;
  esac

  set -- $parsed
  if [ "$TSV" = 1 ]; then
    printf 'NODE\t%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$1" "$2" "$3" "$4" "$5"
  else
    printf '  %-24s anon_out=%-3s anon_in=%-3s public=%-3s white=%-3s gray=%-3s\n' \
      "$label" "$1" "$2" "$3" "$4" "$5"
  fi
  counts+=("$1")
done < "$INVENTORY"

if [ "$TSV" = 1 ]; then
  # A consumer must be able to tell a short reading from a complete one without
  # inferring it from the row count it happened to receive.
  printf 'END\t%s\t%s\n' "${#counts[@]}" "$failed"
elif [ "${#counts[@]}" -gt 0 ]; then
  echo
  printf '%s\n' "${counts[@]}" | sort -n | uniq -c | \
    awk '{printf "  anon_out=%-3s %s node(s)\n", $2, $1}'
  printf '%s\n' "${counts[@]}" | awk '{s+=$1} END {printf "\n  total outbound anonymity links: %d across %d nodes\n", s, NR}'
fi

if [ "$failed" -gt 0 ]; then
  echo >&2
  echo "INCOMPLETE: $failed node(s) did not answer. This is not a converged" >&2
  echo "distribution — a silent node is indistinguishable from an isolated one," >&2
  echo "and reporting it as zero would bias the histogram toward the run's own" >&2
  echo "headline claim." >&2
  exit 1
fi
