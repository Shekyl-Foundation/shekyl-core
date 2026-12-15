#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# One regtest session the durability harnesses compose: ports, a daemon
# spawn, block generation, and one digest walk per chain
# (DAEMON_REDB_STORE.md §1.3a). The crash harness owns the wallet. This
# session does not.
#
# Replay schedule flags are omitted. When both are absent,
# shekyl-chain-replay uses CappedEpoch::PRODUCTION, the pair the
# regtest daemon mines under. Restating that pair here would be a second
# copy of it.
#
# The daemon's `chain_height` answers the tip's height, an ordinal. The
# session counts blocks where it lays chains: a chain of N blocks has its
# tip at N - 1.

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import drs_bench as B  # noqa: E402
import armed_lever  # noqa: E402
import owner_socket  # noqa: E402

# A bounded caller is refused a `block_header_list` range longer than this
# (`bound.header`, RESTRICTED_BLOCK_HEADER_RANGE). The owner's socket is
# not bounded. A chunk of the cap is a complete read on either door.
HEADER_RANGE = 1000
# Chain identity only. The schedule pair is the tool's production default.
# `fetch` names the chain alone (the corpus header's tag); the commands that
# validate (`baseline`, `replay`, `digest`) also fix the regtest difficulty.
FETCH_CHAIN = ("--chain", "regtest")
REPLAY_CHAIN = FETCH_CHAIN + ("--fixed-difficulty", "1")
HEIGHT_DIGESTS_SCHEMA = "shekyl_height_digests_v1"


def run_tool(argv):
    """Run the replay tool and return its stdout. A refusal fails the run
    with the tool's own words, not a bare exit status."""
    proc = subprocess.run(argv, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        B._fail(f"`{os.path.basename(argv[0])} {argv[1]}` exited {proc.returncode}: "
                f"{(proc.stderr or proc.stdout).strip()[-2000:]}")
    return proc.stdout
# The crash and power-loss harnesses each run a seed, a fork and a subject:
# a P2P port each, and a view port for the seed and for the fork, each of
# which the replay tool fetches its chain from over plaintext HTTP (reads
# only).
PORTS = 5
_GEN_TIMEOUT_S = 86400


def published_tip(height):
    """The tip index a chain of `height` blocks has, or None for no chain.

    `height` is a chain count, genesis included. A count of one has
    published block 0.
    """
    if isinstance(height, bool) or not isinstance(height, int) or height <= 0:
        return None
    return height - 1


def header_spans(start, end, cap=HEADER_RANGE):
    """Inclusive header spans of at most `cap` blocks, in order."""
    if end < start:
        return []
    spans = []
    at = start
    while at <= end:
        stop = min(end, at + cap - 1)
        spans.append((at, stop))
        at = stop + 1
    return spans


class Session:
    """The chain a durability harness serves, and the digests of that chain."""

    def __init__(self, args):
        self.args = args
        self.work = B.owner_dir(args.work_dir)
        self.daemon = B.daemon_executable(args.daemon)
        self.replay = os.path.abspath(args.replay_bin)
        (self.sp2p, self.fp2p, self.bp2p, sview, fview), held = B._reserve_ports(PORTS)
        for sk in held:
            sk.close()
        # Each role's owner socket, one directory for the session: a respawn
        # of the role binds it again (a dead socket is replaced, a live one
        # refused). Every call goes there (`B._rpc`), levers included.
        self.srpc = owner_socket.directory("seed")
        self.frpc = owner_socket.directory("fork")
        self.brpc = owner_socket.directory("subject")
        # The view port each chain's role serves, for the replay tool's
        # fetch (`digest_chain`). The subject serves none: nothing fetches
        # from it.
        self.views = {self.srpc: sview, self.frpc: fview}
        # chain key -> {tip index: digest hex}, filled by one baseline walk.
        self.digests = {}
        self.hashes = {"main": {}, "fork": {}}
        # The first height the two chains can differ. Below it they are one chain.
        self.prefix = None

    def spawn(self, tag, data_dir, extra, p2p, rpc, offline=False):
        # `--config-file none`: the default file is the machine's
        # (`/etc/shekyl`), where a host's own regtest node keeps its settings.
        common = ["--network", "regtest", "--config-file", "none",
                  "--dev-difficulty", "1", "--p2p-local",
                  "--tor", "off", "--log-level", "info"]
        net = ["--clearnet", "off"] if offline else ["--clearnet-listen", f"127.0.0.1:{p2p}"]
        view = self.views.get(rpc)
        view_argv = [] if view is None else ["--rpc-view-listen", f"127.0.0.1:{view}"]
        argv = [self.daemon] + common + ["--data-dir", data_dir] + net + view_argv + [
            "--log-file", os.path.join(self.work, f"{tag}.daemon.log")] + extra + \
            ["--rpc-socket-dir", rpc]
        log = open(os.path.join(self.work, f"{tag}.log"), "a", encoding="utf-8")
        try:
            return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, cwd=data_dir)
        finally:
            log.close()

    def running(self, proc, rpc):
        return B._RunningDaemon(proc, rpc, self.args.startup_timeout, self.args.shutdown_timeout)

    def generate(self, data_dir, count, address):
        """Mine `count` blocks into `data_dir` and return the chain count."""
        gen_log = os.path.join(self.work, "gen.log")
        gen_from = armed_lever.log_size(gen_log)
        proc = self.spawn("gen", data_dir, [armed_lever.FLAG, "--mine-address", address],
                          self.sp2p, self.srpc, offline=True)
        with self.running(proc, self.srpc) as gen:
            if not gen.ready:
                B._fail(f"a generating daemon never came up; see {self.work}/gen.log")
            if not armed_lever.announced_since(gen_log, gen_from):
                B._fail(f"the generating daemon did not announce {armed_lever.ANNOUNCEMENT!r} "
                        f"at start; see {gen_log}")
            B._await_posted(self.srpc, self.args.startup_timeout)
            timeout = getattr(self.args, "gen_timeout", _GEN_TIMEOUT_S)
            resp = B._rpc(self.srpc, "dev_block_generate", {"count": count}, timeout=timeout)
            if not B.generated(resp):
                B._fail(f"dev_block_generate refused: {json.dumps(resp)[:300]}")
            return B.chain_count(self.srpc)

    def lay_fork(self, seed_dir, fork_dir, blocks, fork_depth, address, fork_address):
        """A shared prefix, then a main tip and a heavier fork of it.

        Returns `(prefix, main_tip, fork_tip)` as a block count and two tip
        indices. `blocks` is the main chain's length.
        """
        prefix = blocks - fork_depth
        if prefix < 1:
            B._fail(f"fork depth {fork_depth} leaves no shared prefix of a {blocks}-block chain")
        self.prefix = prefix
        for directory in (seed_dir, fork_dir):
            shutil.rmtree(directory, ignore_errors=True)
            B.owner_dir(directory)
        self.generate(seed_dir, prefix, address)
        shutil.rmtree(fork_dir)
        shutil.copytree(seed_dir, fork_dir)
        main_tip = published_tip(self.generate(seed_dir, fork_depth, address))
        fork_tip = published_tip(self.generate(fork_dir, fork_depth + 2, fork_address))
        if main_tip is None or fork_tip is None:
            B._fail("a laid chain published no tip")
        return prefix, main_tip, fork_tip

    def view_url(self, rpc):
        """The plaintext view listener of the role whose socket is `rpc`:
        reads only, what the replay tool's `fetch` needs."""
        if rpc not in self.views:
            B._fail(f"the role on {rpc} serves no view listener")
        return f"http://127.0.0.1:{self.views[rpc]}"

    def observed_tip(self, rpc, timeout=60):
        """The tip index this daemon's `chain_height` has published."""
        return B._rpc(rpc, "chain_height", timeout=timeout)["result"]["height"]

    def headers(self, rpc, start, end):
        """Headers from `start` through `end`, one range per call. Each slot
        is a header; a state or `null` in a slot fails the run."""
        body = B._rpc(rpc, "block_header_list", {"from": start, "to": end})
        result = body.get("result")
        if not isinstance(result, list):
            B._fail(f"block_header_list {start}..{end} refused: {json.dumps(body)[:300]}")
        for slot in result:
            if not isinstance(slot, dict) or "hash" not in slot:
                B._fail(f"block_header_list {start}..{end} held {slot!r} in a header's slot")
        return result

    def record_hashes(self, chain_key, rpc, top):
        """Block hashes from the fork point through `top`, for chain_of."""
        if self.prefix is None or top < self.prefix:
            return
        for start, end in header_spans(self.prefix, top):
            for hdr in self.headers(rpc, start, end):
                self.hashes[chain_key][int(hdr["height"])] = hdr["hash"]

    def tx_counts(self, rpc, start, end):
        """`tx_count` on every header from `start` through `end`.

        The field is the non-coinbase count (`transaction_hashes.len()`).
        """
        counts = []
        for start_at, end_at in header_spans(start, end):
            by_height = {int(hdr["height"]): int(hdr["tx_count"])
                         for hdr in self.headers(rpc, start_at, end_at)}
            for height in range(start_at, end_at + 1):
                if height not in by_height:
                    B._fail(f"header {height} was absent from {start_at}..{end_at}")
                counts.append(by_height[height])
        return counts

    def chain_of(self, tip, tip_hash):
        """Which served chain `tip` is on, or None when its hash is on neither.

        Below the fork point the two chains are one, and that one is main.
        """
        if self.prefix is not None and tip < self.prefix:
            return "main"
        for key, hashes in self.hashes.items():
            if hashes.get(tip) == tip_hash:
                return key
        return None

    def store_digest(self, store):
        """The replay tool's read of `store`: tip, hash and logical-state digest."""
        return json.loads(run_tool([self.replay, "digest", "--store", store, *REPLAY_CHAIN]))

    def digest_chain(self, seed_rpc, chain_key, tip):
        """One fetch and one baseline of `chain_key` through `tip`.

        The baseline is asked for a digest at every height, which forces a
        window of one commit. The rows are the store's own
        `logical_state_digest_v0`. The walk's directory is removed, store
        file included.
        """
        directory = os.path.join(self.work, f"digest-{chain_key}")
        shutil.rmtree(directory, ignore_errors=True)
        os.makedirs(directory)
        try:
            corpus = os.path.join(directory, "corpus.e2")
            store_dir = os.path.join(directory, "store")
            os.makedirs(store_dir)
            store = os.path.join(store_dir, "chain.db")
            table_path = os.path.join(directory, "digests.json")
            run_tool([self.replay, "fetch", "--daemon", self.view_url(seed_rpc),
                      *FETCH_CHAIN, "--from", "0", "--to", str(tip + 1), "--out", corpus])
            run_tool([self.replay, "baseline", "--corpus", corpus, "--store", store,
                      *REPLAY_CHAIN, "--out", os.path.join(directory, "trace.e2"),
                      "--digests-out", table_path])
            with open(table_path, encoding="utf-8") as fh:
                table = json.load(fh)
            if table.get("schema") != HEIGHT_DIGESTS_SCHEMA:
                B._fail(f"digest walk of {chain_key} wrote schema {table.get('schema')!r}, "
                        f"expected {HEIGHT_DIGESTS_SCHEMA!r}")
            got = {int(row["height"]): row["digest"] for row in table.get("rows") or []}
            missing = [height for height in range(tip + 1) if height not in got]
            if missing:
                B._fail(f"digest walk of {chain_key} omitted {len(missing)} height(s) "
                        f"through {tip}, first {missing[:5]}")
            self.digests[chain_key] = got
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    def expected_digest(self, chain_key, tip):
        """The digest `digest_chain` recorded at `tip`, or None."""
        return self.digests.get(chain_key, {}).get(tip)


def _selftest():
    fails = []

    def check(name, got, want):
        check.names.append(name)
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    check.names = []
    check("an empty chain has no tip", published_tip(0), None)
    check("a chain of one block has published block 0", published_tip(1), 0)
    check("the tip index is the length minus one", published_tip(5040), 5039)
    check("a bool is not a height", published_tip(True), None)
    check("one cap is one span", header_spans(0, HEADER_RANGE - 1), [(0, HEADER_RANGE - 1)])
    check("one past the cap is a second span",
          header_spans(0, HEADER_RANGE), [(0, HEADER_RANGE - 1), (HEADER_RANGE, HEADER_RANGE)])
    check("an empty range is no span", header_spans(5, 4), [])
    if fails:
        for failure in fails:
            print("FAIL", failure, file=sys.stderr)
        sys.exit(1)
    print(f"regtest session selftest: {len(check.names)} cases OK")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv == ["--selftest"]:
        _selftest()
        return
    print("drs_regtest: the session the durability harnesses compose; "
          "run a harness, or --selftest", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    main()
