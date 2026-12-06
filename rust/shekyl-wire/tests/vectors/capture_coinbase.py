#!/usr/bin/env python3
"""Oracle-emit: capture coinbase block blobs + their consensus hashes.

Mines a few coinbase blocks on a throwaway regtest shekyld (to the genesis
treasury address — no wallet needed) and, for heights 0/1/2, writes the raw
block body (`regtest_coinbase_h{h}.block`) plus the daemon's reported
header `hash` and `coinbase` id (`regtest_coinbase_hashes.json`, under the
vector's keys `block_hash` and `miner_tx_hash`). The C++
daemon is the genesis hashing oracle (GENESIS_TX_WIRE_FORMAT.md §11); these feed
the round-trip KAT (`../block.rs` analogue) and the hash KAT
(`../coinbase_hash.rs`).

Usage: python3 capture_coinbase.py   [SHEKYLD_BIN / MINING_RECIPIENTS / GENESIS_RECIPIENTS env]
"""
import base64
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# checkout root (this file is rust/shekyl-wire/tests/vectors/ → 4 levels up). In a
# git worktree the C++ build is usually in the main checkout; set SHEKYLD_BIN.
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import armed_lever  # noqa: E402
import owner_socket  # noqa: E402
import posted_template  # noqa: E402
SHEKYLD = os.environ.get("SHEKYLD_BIN", os.path.join(ROOT, "build", "bin", "shekyld"))
# Default to a freshly-derived current-format regtest address committed beside the
# vectors (regenerate via `cargo test -p shekyl-wire --test emit_regtest_addr
# -- --ignored --nocapture`). The genesis treasury recipients live in-repo at
# config/genesis_recipients.*.json (current post-#327 format), but the mining
# target here is deliberately a local fixture: what gets mined to is a vector
# concern, not the treasury allocation. See README.md (this directory).
# Env: prefer MINING_RECIPIENTS; GENESIS_RECIPIENTS kept as a legacy alias.
MINING_RECIPIENTS_PATH = os.environ.get(
    "MINING_RECIPIENTS",
    os.environ.get(
        "GENESIS_RECIPIENTS", os.path.join(HERE, "regtest_mining_recipients.json")))
N_BLOCKS = 5
CAPTURE_HEIGHTS = [0, 1, 2]


def rpc(socket_dir, method, params=None):
    """One JSON-RPC 2.0 call on the owner's socket in `socket_dir`, which
    serves the armed levers (RT-W12 deleted the plaintext admin listener);
    a refusal raises with its class and code."""
    res = owner_socket.json_rpc(socket_dir, method, params, timeout=60)
    if "error" in res:
        raise RuntimeError(f"{method} -> {res['error']}")
    return res["result"]


def account_home():
    """The account's home from the operating system where it has one: in a CI
    container `$HOME` is a directory another account owns."""
    if os.name == "posix":
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_dir
    return os.path.expanduser("~")


def start_daemon(workdir, addr, attempts=5):
    """Launch shekyld on a fresh owner's socket, retrying if it dies before its
    RPC is ready (and on a plain readiness timeout) instead of failing the whole
    capture. A daemon that is up and did not announce the armed row is stopped
    and the capture fails at once: that is the binary, not the start.
    Returns (daemon, socket_dir, log); raises if every attempt fails.
    """
    last = "unknown"
    unannounced = False
    for attempt in range(attempts):
        socket_dir = owner_socket.directory("coinbase")
        log = open(os.path.join(workdir, f"daemon.{attempt}.log"), "w")
        # dev_block_generate is an armed test lever. The row is set on this
        # spawn, and the announcement is checked once RPC is up.
        daemon = subprocess.Popen(
            # `--config-file none`: the default file is the machine's
            # (`/etc/shekyl`), where a host's own regtest node keeps its
            # settings.
            [SHEKYLD, "--network", "regtest", "--config-file", "none",
             "--clearnet", "off", "--tor", "off",
             "--dev-difficulty", "1", armed_lever.FLAG, "--mine-address", addr,
             "--data-dir", workdir,
             "--log-file", os.path.join(workdir, "shekyld.log"),
             "--log-level", "warn", "--rpc-socket-dir", socket_dir],
            stdout=log, stderr=subprocess.STDOUT)
        for _ in range(120):
            if daemon.poll() is not None:
                last = f"daemon exited early (rc={daemon.returncode}); see {log.name}"
                break
            try:
                ready = isinstance(rpc(socket_dir, "daemon_status"), dict)
            except Exception:
                ready = False
            if ready:
                if armed_lever.announced_since(log.name, 0):
                    return daemon, socket_dir, log
                # Up, and this spawn did not announce the row. Retrying the
                # same binary will not announce it either, so stop here.
                last = (
                    f"the daemon did not announce {armed_lever.ANNOUNCEMENT!r} "
                    f"at start; see {log.name}"
                )
                unannounced = True
                break
            time.sleep(0.5)
        else:
            last = f"daemon RPC not ready after ~60s (see {log.name})"
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGINT)
            try:
                daemon.wait(timeout=20)
            except subprocess.TimeoutExpired:
                daemon.kill()
        log.close()
        if unannounced:
            raise RuntimeError(last)
    raise RuntimeError(f"shekyld failed to start after {attempts} attempts: {last}")


def main():
    with open(MINING_RECIPIENTS_PATH) as f:
        addr = json.load(f)["recipients"][0]["address"]
    # Under the account's home: the daemon refuses a data directory under a
    # directory another account can write, /tmp included.
    root = os.path.join(account_home(), ".shekyl-test")
    os.makedirs(root, mode=0o700, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix=f"{os.getpid()}-cbcap_", dir=root)
    daemon, socket_dir, log = start_daemon(workdir, addr)
    try:
        posted_template.await_posted_on_socket(socket_dir)
        rpc(socket_dir, "dev_block_generate", {"count": N_BLOCKS})
        hashes = {}
        for h in CAPTURE_HEIGHTS:
            blk = rpc(socket_dir, "block_show", {"height": h})
            blob = base64.b64decode(blk["body"], validate=True)
            out = os.path.join(HERE, f"regtest_coinbase_h{h}.block")
            with open(out, "wb") as f:
                f.write(blob)
            hashes[str(h)] = {
                "block_hash": blk["header"]["hash"],
                "miner_tx_hash": blk["header"]["coinbase"],
            }
            print(f"  h{h}: {len(blob)}B block_hash={hashes[str(h)]['block_hash'][:16]}...",
                  file=sys.stderr)
        with open(os.path.join(HERE, "regtest_coinbase_hashes.json"), "w") as f:
            json.dump(hashes, f, indent=2, sort_keys=True)
        print("wrote regtest_coinbase_hashes.json", file=sys.stderr)
    finally:
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGINT)
            try:
                daemon.wait(timeout=20)
            except subprocess.TimeoutExpired:
                daemon.kill()
        log.close()
        # Clean up the throwaway regtest dir unless asked to keep it for debugging.
        if os.environ.get("KEEP_WORKDIR"):
            print(f"kept workdir: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
