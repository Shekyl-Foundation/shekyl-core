#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""A full sender's room over a Unix-socket hop, against TCP loopback.

The wake-after-wake figures for a Unix stream socket in a 0700 directory,
plus the property itself: a peer that reads 5,000 bytes a second (500 bytes
every 100 ms) for 240 s, and the longest time the sender went without room.
shekyl-p-serve's stall bound is 30 s. The sender has SO_SNDBUF 65536 (set on
the listener for TCP, on the accepted socket for the Unix socket); the peer
sets nothing, as a Tor that sets nothing has it.
Python 3.6+, standard library only. About 10 minutes, near idle.
"""
import os, platform, select, shutil, socket, sys, tempfile, time

SNDBUF = 65536
BLOCK = b"\x66" * 65536


def pair(kind):
    if kind == "unix":
        d = tempfile.mkdtemp(prefix="sndroom-")
        os.chmod(d, 0o700)
        lst = socket.socket(socket.AF_UNIX)
        lst.bind(os.path.join(d, "s"))
    else:
        d = None
        lst = socket.socket()
        lst.bind(("127.0.0.1", 0))
        lst.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SNDBUF)
    lst.listen(1)
    cli = socket.socket(lst.family)
    cli.connect(lst.getsockname())
    srv, _ = lst.accept()
    if kind == "unix":
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SNDBUF)
    srv.setblocking(False)
    lst.close()
    if d:
        shutil.rmtree(d)
    print("  sender SO_SNDBUF=%d; peer SO_RCVBUF=%d" % (
        srv.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
        cli.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)))
    return srv, cli


def waiter(srv):
    if hasattr(select, "kqueue"):
        kq = select.kqueue()
        kq.control([select.kevent(srv.fileno(), select.KQ_FILTER_WRITE,
                                  select.KQ_EV_ADD | select.KQ_EV_CLEAR)], 0, 0)
        return (lambda t: bool(kq.control(None, 8, t))), (lambda: kq.control(None, 8, 0))
    return (lambda t: bool(select.select([], [srv], [], t)[1])), (lambda: None)


def push(srv):
    """Send until nothing is accepted. Returns bytes accepted."""
    total = 0
    try:
        while True:
            total += srv.send(BLOCK)
    except BlockingIOError:
        return total


def fill(srv):
    total, quiet = 0, time.monotonic()
    while time.monotonic() - quiet < 0.2:
        n = push(srv)
        if n:
            total += n
            quiet = time.monotonic()
        else:
            time.sleep(0.01)
    return total


def take(cli, n):
    cli.settimeout(0.5)
    got = 0
    try:
        while got < n:
            got += len(cli.recv(n - got))
    except socket.timeout:
        pass
    return got


def cycles(kind, step, wait, count):
    srv, cli = pair(kind)
    ready, drain = waiter(srv)
    for cycle in range(count):
        accepted = fill(srv)
        drain()
        read, woke = 0, False
        while read < 1_500_000:
            read += take(cli, step)
            t1 = time.monotonic()
            if ready(wait):
                print("  cycle %d: refill took %d; room after the peer read %d more (%.2f s after its last read)" % (
                    cycle, accepted, read, time.monotonic() - t1))
                woke = True
                break
            if step > 10_000:
                print("  cycle %d: refill took %d; NO room %.0f s after the peer read %d more" % (
                    cycle, accepted, wait, read))
        if not woke:
            print("  cycle %d: gave up after the peer read %d more" % (cycle, read))
            break
    srv.close()
    cli.close()


def paced(kind, seconds):
    """The peer reads 500 bytes every 100 ms; the sender sends whenever it is
    told it has room. Reports the longest stretch in which it accepted nothing."""
    srv, cli = pair(kind)
    ready, drain = waiter(srv)
    fill(srv)
    drain()
    cli.settimeout(0.5)
    start = last = time.monotonic()
    longest, wakes, sent, read, nxt = 0.0, 0, 0, 0, start
    while time.monotonic() - start < seconds:
        nxt += 0.1
        try:
            read += len(cli.recv(500))
        except socket.timeout:
            pass
        if ready(max(0.0, nxt - time.monotonic())):
            n = push(srv)
            if n:
                now = time.monotonic()
                longest = max(longest, now - last)
                last, wakes, sent = now, wakes + 1, sent + n
        rest = nxt - time.monotonic()
        if rest > 0:
            time.sleep(rest)
    longest = max(longest, time.monotonic() - last)
    print("  %d s at 5,000 B/s: the peer read %d; the sender was given room %d times and sent %d; longest stretch with no room %.1f s (the stall bound is 30 s)" % (
        seconds, read, wakes, sent, longest))
    srv.close()
    cli.close()


print(platform.platform(), platform.machine(), sys.version.split()[0],
      "kqueue" if hasattr(select, "kqueue") else "select")
print(time.strftime("start %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
# Windows Python has no AF_UNIX: TCP loopback alone there.
for kind in (("unix", "tcp") if hasattr(socket, "AF_UNIX") else ("tcp",)):
    print("%s, 10000-byte reads:" % kind)
    cycles(kind, 10_000, 0.3, 6)
    print("%s, 150000-byte reads, up to 45 s:" % kind)
    cycles(kind, 150_000, 45.0, 4)
    print("%s, a peer reading at the slowest pace served:" % kind)
    paced(kind, 240)
print(time.strftime("end %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
