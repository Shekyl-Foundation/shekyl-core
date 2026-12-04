#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The owner's socket directory a harness names for each daemon it starts.
#
# A daemon run as its user serves that user on a socket in a directory only
# that account can reach (RPC_CHANNEL.md §7.1). With no session directory,
# as on a CI runner, it refuses to start unless it is named one
# (`rpc-socket-dir`, INPUT_GRAMMAR.md IG-Q104), and two daemons of one
# network and instance in one directory are one too many: the second
# refuses. So every harness names a private directory per daemon, made
# here: mode 0700, this account's, short enough for the socket path limit
# (108 bytes on Linux, 104 on macOS), and removed when the harness exits.
#
# `scripts/ci/check_owner_socket_launchers.py` fails a regtest spawn that
# does not name one.

"""A private directory for one daemon's owner socket, and a JSON-RPC call
over that socket."""

import atexit
import glob
import http.client
import json
import os
import shutil
import socket
import tempfile

# The daemon's own flag.
FLAG = "--rpc-socket-dir"


def directory(tag):
    """A new private directory for one daemon's socket, `tag` naming it."""
    # mkdtemp makes the directory 0700 and this account's. Under /tmp, not
    # $TMPDIR: macOS's per-user TMPDIR is about 49 bytes, which with the
    # socket's 38 leaves too little of the 104 for a tag.
    made = tempfile.mkdtemp(prefix=f"shekyl-{tag}-", dir="/tmp")
    atexit.register(shutil.rmtree, made, ignore_errors=True)
    return made


def argv(tag):
    """`[FLAG, <a new private directory>]` for one daemon, `tag` naming it."""
    return [FLAG, directory(tag)]


# The daemon names its socket `shekyl-<rendezvous name>.sock` in the
# directory (`shekyl_rpc_rendezvous::file_name`). One daemon per directory,
# so the one match is that daemon's.
SOCKET_GLOB = "shekyl-*.sock"


def socket_path(directory):
    """The daemon's socket in `directory`. Raises FileNotFoundError while
    the daemon has not bound it, which a readiness wait retries."""
    found = glob.glob(os.path.join(directory, SOCKET_GLOB))
    if len(found) != 1:
        raise FileNotFoundError(
            f"{len(found)} daemon sockets in {directory}, expected one")
    return found[0]


class _UnixConnection(http.client.HTTPConnection):
    """An HTTP/1.1 connection over the owner's socket."""

    def __init__(self, path, timeout):
        # The daemon's owner leg reads the host as `localhost`
        # (`shekyl_rpc_transport::local::post_over`).
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def json_rpc(directory, method, params=None, timeout=60):
    """One JSON-RPC 2.0 call to the daemon serving its owner's socket in
    `directory` (its `--rpc-socket-dir`), on `/json_rpc`, `Connection:
    close`. `params` is the method's named object; None leaves it out. The
    raw reply: a `result`, or an `error`. The owner's socket is the host's
    administrator, so it serves the armed levers (`dev_block_generate`,
    `dev_chain_pop`), submission and mining work. A status other than 200
    raises OSError, as does a reply that is not HTTP; a missing socket
    raises FileNotFoundError."""
    envelope = {"jsonrpc": "2.0", "id": 0, "method": method}
    if params is not None:
        envelope["params"] = params
    body = json.dumps(envelope).encode()
    connection = _UnixConnection(socket_path(directory), timeout)
    try:
        connection.request("POST", "/json_rpc", body=body, headers={
            "Content-Type": "application/json", "Connection": "close"})
        reply = connection.getresponse()
        data = reply.read()
        if reply.status != 200:
            raise OSError(f"the daemon answered HTTP {reply.status}: {data[:200]!r}")
        return json.loads(data)
    except http.client.HTTPException as fault:
        # A malformed or cut-short reply (a daemon still starting or
        # stopping) is a transport fault, so callers' retry loops, which
        # catch OSError, see it as one.
        raise OSError(f"the daemon's reply was not HTTP: {fault!r}") from fault
    finally:
        connection.close()
