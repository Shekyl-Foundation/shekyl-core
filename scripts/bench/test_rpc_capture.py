#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

import base64
import json
import os
import pathlib
import socketserver
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture_kept_chain as K  # noqa: E402
import rpc_capture as C  # noqa: E402

# A body that is not JSON, as a daemon cut off mid-reply would send.
MALFORMED = b'{"jsonrpc": "2.0", "res\xff'


class _Handler(BaseHTTPRequestHandler):
    """A daemon on its owner's socket. `server.answer` picks the reply:
    `echo` returns the request as a result, `malformed` a body that is not
    JSON, and `too_large` an HTTP 413 with a JSON diagnostic."""

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode())
        status = 200
        if self.server.answer == "malformed":
            raw = MALFORMED
        elif self.server.answer == "too_large":
            status = 413
            raw = json.dumps({"code": "rpc.body.too_large"}).encode()
        else:
            params = body.get("params")
            height = params.get("height") if isinstance(params, dict) else None
            raw = json.dumps({"jsonrpc": "2.0", "id": body.get("id"), "result": {
                "method": body.get("method"), "params": params, "height": height,
                "sent": body}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def address_string(self):
        # A Unix socket's peer has no host to name.
        return "owner"

    def log_message(self, fmt, *args):
        return


class _OwnerSocket:
    """A stand-in daemon serving a socket named as the daemon names its
    own, in a private directory: the `--rpc-socket-dir` a capture is given."""

    def __init__(self, answer="echo"):
        self.dir = tempfile.mkdtemp(prefix="rpc-capture-sock-", dir="/tmp")
        self.server = socketserver.UnixStreamServer(
            os.path.join(self.dir, "shekyl-regtest.sock"), _Handler)
        self.server.answer = answer
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self):
        return self.dir

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _record(out, name):
    with open(os.path.join(out, name), encoding="utf-8") as fh:
        return json.load(fh)


class Capture(unittest.TestCase):
    def test_one_file_per_request_keeps_the_raw_reply(self):
        with _OwnerSocket() as socket_dir:
            out = tempfile.mkdtemp(prefix="rpc-capture-")
            n = C.capture(
                socket_dir,
                [{"method": "block_show", "params": {"height": 0}}],
                out)
        self.assertEqual(n, 1)
        got = _record(out, "000-block_show.json")
        self.assertEqual(got["method"], "block_show")
        self.assertEqual(got["params"], {"height": 0})
        self.assertEqual(got["status"], 200)
        self.assertEqual(got["response"]["result"]["height"], 0)
        omitted = _record(out, "omitted.json")
        methods = [row["method"] for row in omitted]
        self.assertIn("dev_block_generate", methods)
        self.assertIn("peer_connections", methods)
        # No transaction id was given: both transaction reads are named.
        self.assertIn("tx_show", methods)
        self.assertIn("tx_list", methods)

    def test_a_reply_that_is_not_json_is_kept_as_its_bytes(self):
        """A malformed body is evidence: the capture records it and goes on
        to the next request."""
        with _OwnerSocket("malformed") as socket_dir:
            out = tempfile.mkdtemp(prefix="rpc-capture-")
            n = C.capture(
                socket_dir,
                [{"method": "chain_height", "params": None},
                 {"method": "fee", "params": None}],
                out)
        self.assertEqual(n, 2)
        for name in ("000-chain_height.json", "001-fee.json"):
            got = _record(out, name)
            self.assertEqual(got["status"], 200)
            self.assertIs(got["response"]["unparsed"], True)
            self.assertEqual(base64.b64decode(got["response"]["raw_base64"]), MALFORMED)

    def test_an_answer_other_than_200_is_kept_with_its_status(self):
        with _OwnerSocket("too_large") as socket_dir:
            out = tempfile.mkdtemp(prefix="rpc-capture-")
            C.capture(socket_dir, [{"method": "block_show", "params": {"height": 0}}], out)
        got = _record(out, "000-block_show.json")
        self.assertEqual(got["status"], 413)
        self.assertEqual(got["response"], {"code": "rpc.body.too_large"})

    def test_a_request_no_daemon_answered_records_the_fault(self):
        """No socket in the directory: the request has no answer, so the
        record carries the fault and neither a status nor a response."""
        socket_dir = tempfile.mkdtemp(prefix="rpc-capture-sock-", dir="/tmp")
        out = tempfile.mkdtemp(prefix="rpc-capture-")
        n = C.capture(socket_dir, [{"method": "fee", "params": None}], out, timeout=1)
        self.assertEqual(n, 1)
        got = _record(out, "000-fee.json")
        self.assertIn("0 daemon sockets", got["capture_error"])
        self.assertNotIn("status", got)
        self.assertNotIn("response", got)

    def test_chain_requests_cover_genesis_tip_and_past_the_tip(self):
        # The tip height is an ordinal: the tip block is at 96.
        reqs = C.chain_requests(96, "ab" * 32, "cd" * 32)
        heights = [r["params"].get("height") for r in reqs
                   if r["method"] == "block_show"]
        self.assertEqual(heights, [0, 96, 106])
        listed = [r["params"]["height"] for r in reqs if r["method"] == "block_list"]
        self.assertEqual(listed, [[0, 96, 106]])

    def test_a_genesis_only_chain_is_a_chain(self):
        reqs = C.chain_requests(0, "ab" * 32, "ab" * 32)
        ranges = [r["params"] for r in reqs if r["method"] == "block_header_list"
                  and "from" in r["params"]]
        self.assertEqual(ranges, [{"from": 0, "to": 0}])

    def test_a_height_that_is_not_an_ordinal_is_refused(self):
        for height in (-1, True, None, 1.0):
            with self.subTest(height=height):
                with self.assertRaises(ValueError):
                    C.chain_requests(height, "ab" * 32, "cd" * 32)

    def test_every_table_row_is_asked_or_named_omitted(self):
        """The daemon's method table is the schema's `method` rows. Each is
        asked by the capture or named in OMITTED with its reason, never
        both and never neither; nothing else is asked."""
        schema = pathlib.Path(__file__).resolve().parents[2] / \
            "docs" / "generated" / "rpc_wire_schema.tsv"
        table = set()
        for line in schema.read_text(encoding="utf-8").splitlines():
            cells = line.split("\t")
            if len(cells) > 1 and cells[1] == "method":
                table.add(cells[0])
        self.assertEqual(len(table), 47)
        asked = {r["method"] for r in C.chain_requests(5, "ab" * 32, "cd" * 32, "ee" * 32)}
        omitted = [m for m, _ in C.OMITTED]
        self.assertEqual(len(omitted), len(set(omitted)))
        self.assertEqual(asked & set(omitted), set())
        self.assertEqual(asked | set(omitted), table)

    def test_a_request_is_one_method_and_its_params(self):
        out = tempfile.mkdtemp(prefix="rpc-capture-")
        with self.assertRaises(ValueError):
            C.capture(tempfile.mkdtemp(prefix="rpc-capture-sock-"),
                      [{"kind": "rest", "method": "/get_info", "params": {}}],
                      out, timeout=1)
        self.assertEqual(os.listdir(out), [])

    def test_a_missing_replies_directory_is_this_runs(self):
        parent = tempfile.mkdtemp(prefix="rpc-capture-")
        missing = os.path.join(parent, "replies")
        self.assertIsNone(C.occupied_replies_refusal(missing))

    def test_a_replies_directory_that_already_holds_a_capture_is_refused(self):
        """The previous run asked for a transaction. This run does not, so
        its omitted list would say `tx_show` was not requested
        while the old reply file still sat beside it. The stale file stays,
        and nothing from this run is written."""
        out = tempfile.mkdtemp(prefix="rpc-capture-")
        stale = os.path.join(out, "000-tx_show.json")
        stale_body = '{"stale": true}\n'
        with open(stale, "w", encoding="utf-8") as fh:
            fh.write(stale_body)
        with self.assertRaises(ValueError) as caught:
            C.capture(
                tempfile.mkdtemp(prefix="rpc-capture-sock-"),
                [{"method": "block_show", "params": {"height": 0}}],
                out,
                timeout=1)
        self.assertIn(out, str(caught.exception))
        self.assertIn("mix replies from two runs", str(caught.exception))
        with open(stale, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), stale_body)
        self.assertFalse(os.path.exists(os.path.join(out, "000-block_show.json")))
        self.assertFalse(os.path.exists(os.path.join(out, "omitted.json")))

    def test_json_rpc_sends_one_strict_envelope(self):
        """JSON-RPC 2.0 with a numeric id. A method with no parameters
        leaves `params` out; an empty object is still sent as one."""
        with _OwnerSocket() as socket_dir:
            bare = C.json_rpc(socket_dir, "chain_height", timeout=5)
            empty = C.json_rpc(socket_dir, "option_show", {}, timeout=5)
        self.assertEqual(bare["id"], 0)
        self.assertNotIn("params", bare["result"]["sent"])
        self.assertEqual(bare["result"]["sent"]["jsonrpc"], "2.0")
        self.assertEqual(empty["result"]["params"], {})


class KeptDatadir(unittest.TestCase):
    def test_a_directory_that_holds_a_fixture_is_the_subject(self):
        parent = tempfile.mkdtemp(prefix="kept-datadir-")
        data = os.path.join(parent, "data")
        os.mkdir(data)
        with open(os.path.join(data, "chain"), "w", encoding="utf-8") as fh:
            fh.write("kept\n")
        self.assertIsNone(K.kept_datadir_refusal(data))

    def test_a_missing_kept_datadir_is_refused_before_the_output_exists(self):
        """The daemon creates a missing data directory and opens genesis in
        it. The height check would then accept that chain. The refusal comes
        before the output directory, so a mistyped path leaves nothing."""
        parent = tempfile.mkdtemp(prefix="kept-datadir-")
        data = os.path.join(parent, "missing")
        out = os.path.join(parent, "out")
        argv = sys.argv
        try:
            sys.argv = ["capture_kept_chain", os.path.join(parent, "shekyld"), data, out]
            with self.assertRaises(SystemExit) as caught:
                K.main()
        finally:
            sys.argv = argv
        self.assertIn(data, str(caught.exception))
        self.assertIn("does not exist", str(caught.exception))
        self.assertIn("genesis", str(caught.exception))
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists(data))

    def test_an_empty_directory_is_not_a_kept_fixture(self):
        parent = tempfile.mkdtemp(prefix="kept-datadir-")
        data = os.path.join(parent, "empty")
        os.mkdir(data)
        reason = K.kept_datadir_refusal(data)
        self.assertIn("empty", reason)
        self.assertIn("genesis", reason)

    def test_a_file_is_not_a_kept_data_directory(self):
        parent = tempfile.mkdtemp(prefix="kept-datadir-")
        data = os.path.join(parent, "file")
        with open(data, "w", encoding="utf-8") as fh:
            fh.write("x")
        self.assertIn("not a directory", K.kept_datadir_refusal(data))


if __name__ == "__main__":
    unittest.main()
