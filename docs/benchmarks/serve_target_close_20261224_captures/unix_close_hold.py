#!/usr/bin/env python3
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""What does the far end get when a server closes a socket with unread bytes?

This file is unix_close.py with two other closes, run alone:

  wait   the write half shut down, then reads until the far end closes
         (120 s at most), then closed
  hold   nothing shut down after the body: the server reads until it has
         the requester's late bytes, or the far end closes, or 120 s pass,
         and only then shuts down and closes

It asks where the late bytes do their damage. If `hold` keeps the body whole
and `wait` does not, the body is lost because the stream was ended before the
late bytes were sent, whatever the server's socket did afterwards.

usage: unix_close_hold.py [--reps N] [--tor /path/to/tor [--tor-reps N] [--minutes M]]

A server reads a 64-byte request line and no more, sends a body, and closes.
The request line names the arm:

  size   the body: 1,120 bytes, or 1,048,576 (more than the socket holds)
  junk   0, or 4,096 more bytes from the requester that the server never
         reads (the drain apart)
  when   none    no such bytes
         before  sent with the line. The server waits until they have arrived
                 before it writes the body
         after   sent late: the requester reads the body up to a tail, stops,
                 waits, sends them, waits again, and reads on. The server has
                 usually finished and closed by then; each row says in how
                 many of its requests it had
  close  plain   close the socket
         shut    shut the write half down, then close at once
         drain   shut the write half down, read until the far end closes or
                 2 s pass, then close

over a TCP loopback socket and over a Unix stream socket. The requester reads
to the end and reports how much of the body it got and how the read ended.

Part 1 is the two processes' ends alone, on this machine. Part 2 (with --tor)
starts that tor with a fresh data directory, publishes one onion over the TCP
target and one over the Unix target, and makes the same requests through the
tor's own SOCKS port, so the server's far end is tor and the requester is
behind a circuit. A request that fails before the onion answers is retried
and counted apart: it is not a sample. With --minutes, part 2 starts no arm
after that many minutes and says which arms it did not run.

The TCP arms with unread bytes and a plain close are the control that the
probe can see a loss; the arms without them are the control that it sees
none.
Python 3.6+, standard library only. Part 2 uses the Tor network.
"""
import errno, os, platform, select, shutil, socket, subprocess, sys, tempfile, threading, time

LINE = 64
JUNK = 4096
SIZES = (1120, 1048576)
CLOSES = ("wait", "hold")
WAIT_SECONDS = 120.0
# (when, tail): the tail is how much of the body is still unread when the
# late bytes go out. None is the whole body.
WHENS_LOCAL = (("none", 0), ("before", 0), ("after", 4096))
WHENS_TOR = (("none", 0), ("before", 0), ("after", 4096), ("after", 262144))
DONE = {}
DONE_LOCK = threading.Lock()
DRAIN_SECONDS = 2.0
UNIT = b"0123456789abcdef"


def body(size):
    return (UNIT * (size // len(UNIT) + 1))[:size]


def read_exact(c, n):
    got = b""
    while len(got) < n:
        part = c.recv(n - len(got))
        if not part:
            return got
        got += part
    return got


def handle(c, log):
    c.settimeout(120)
    try:
        line = read_exact(c, LINE)
        if len(line) < LINE:
            log.append("short line")
            return
        words = dict(w.split("=") for w in line.decode().split())
        size, how, ident = int(words["size"]), words["close"], words["id"]
        if words["when"] == "before":
            # Wait for the unread bytes to be here. Do not read them.
            if not select.select([c], [], [], 60)[0]:
                log.append("junk never arrived")
        c.sendall(body(size))
        if how == "hold":
            # The stream stays open until the late bytes are here.
            end, have = time.time() + WAIT_SECONDS, 0
            c.settimeout(0.2)
            while have < int(words["junk"]) and time.time() < end:
                try:
                    part = c.recv(65536)
                except socket.timeout:
                    continue
                if not part:
                    break
                have += len(part)
            c.settimeout(120)
        if how in ("shut", "drain", "wait", "hold"):
            c.shutdown(socket.SHUT_WR)
        if how not in ("drain", "wait"):
            c.close()
        with DONE_LOCK:
            DONE[ident] = time.time()
        if how in ("drain", "wait"):
            end = time.time() + (DRAIN_SECONDS if how == "drain" else WAIT_SECONDS)
            c.settimeout(0.2)
            while time.time() < end:
                try:
                    if not c.recv(65536):
                        break
                except socket.timeout:
                    continue
    except OSError as e:
        log.append("server: %s" % (errno.errorcode.get(e.errno, e)))
    finally:
        c.close()


def serve(lst, log):
    while True:
        try:
            c, _ = lst.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(c, log), daemon=True).start()


COUNTER = [0]


def request(s, size, when, tail, how, local):
    """One request on a connected socket.

    Returns (bytes got, intact, ending, server had finished before the late
    bytes were sent: True, False, or None when there were none).
    """
    COUNTER[0] += 1
    ident = "%d" % COUNTER[0]
    junk = 0 if when == "none" else JUNK
    line = ("size=%d junk=%d when=%s close=%s id=%s" % (size, junk, when, how, ident)).ljust(LINE).encode()
    s.sendall(line + (b"J" * junk if when == "before" else b""))
    want, got, ending, sent_at = body(size), b"", "eof", None
    stop = max(0, size - tail) if when == "after" else None
    s.settimeout(180)
    if local:
        # Let the server finish and close before this end reads anything.
        time.sleep(0.3)
    while True:
        if stop is not None and len(got) >= stop:
            stop = None
            time.sleep(1.0 if local else 3.0)
            sent_at = time.time()
            try:
                s.sendall(b"J" * junk)
            except OSError as e:
                ending = "send-" + errno.errorcode.get(e.errno, str(e))
            time.sleep(0.5 if local else 2.0)
        try:
            part = s.recv(65536)
        except socket.timeout:
            ending = "timeout"
            break
        except OSError as e:
            ending = errno.errorcode.get(e.errno, str(e))
            break
        if not part:
            break
        got += part
        if local:
            time.sleep(0.002)
    finished = None
    if sent_at is not None:
        end = time.time() + 5
        while time.time() < end:
            with DONE_LOCK:
                at = DONE.get(ident)
            if at is not None:
                break
            time.sleep(0.05)
        finished = at is not None and at < sent_at
    return len(got), got == want[:len(got)], ending, finished


def socks(port, host):
    s = socket.create_connection(("127.0.0.1", port), timeout=60)
    s.settimeout(120)
    s.sendall(b"\x05\x01\x00")
    if read_exact(s, 2) != b"\x05\x00":
        raise OSError("socks greeting refused")
    h = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (80).to_bytes(2, "big"))
    rep = read_exact(s, 10)
    if len(rep) < 2 or rep[1] != 0:
        raise OSError("socks reply %r" % rep[:2])
    return s


def arms(whens):
    for size in SIZES:
        for when, tail in whens:
            for how in CLOSES:
                # A small body has one late arm: nothing read before the bytes.
                if when == "after" and size <= tail:
                    continue
                yield size, when, (size if when == "after" and size < 65536 else tail), how


def report(kind, size, when, tail, how, rows, not_samples=0):
    full = sum(1 for r in rows if r[0] == size and r[1])
    ends = {}
    for r in rows:
        ends[r[2]] = ends.get(r[2], 0) + 1
    least = min(r[0] for r in rows) if rows else 0
    bad = sum(1 for r in rows if not r[1])
    late = [r[3] for r in rows if r[3] is not None]
    label = when if when != "after" else "after/%d" % tail
    print("%-5s size=%-8d when=%-13s close=%-6s whole body %2d/%-2d least=%-8d endings=%s%s%s%s" % (
        kind, size, label, how, full, len(rows), least,
        ",".join("%s:%d" % kv for kv in sorted(ends.items())),
        " server done first %d/%d" % (sum(1 for x in late if x), len(late)) if late else "",
        " WRONG BYTES in %d" % bad if bad else "",
        " (%d failed before the onion answered)" % not_samples if not_samples else ""), flush=True)
    return full, len(rows)


def listeners(work):
    tcp = socket.socket()
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(64)
    sockdir = os.path.join(work, "serve")
    os.mkdir(sockdir, 0o700)
    path = os.path.join(sockdir, "shekyl-0123456789abcdef01234567.sock")
    ux = socket.socket(socket.AF_UNIX)
    ux.bind(path)
    os.chmod(path, 0o600)
    ux.listen(64)
    return tcp, ux, path


def part_one(reps, tcp, ux, path):
    print("part 1: the two ends alone, %d requests an arm" % reps)
    port = tcp.getsockname()[1]
    table = {}
    for kind in ("tcp", "unix"):
        for size, when, tail, how in arms(WHENS_LOCAL):
            rows = []
            for _ in range(reps):
                if kind == "tcp":
                    s = socket.create_connection(("127.0.0.1", port), timeout=30)
                else:
                    s = socket.socket(socket.AF_UNIX)
                    s.connect(path)
                rows.append(request(s, size, when, tail, how, True))
                s.close()
            table[(kind, size, when, tail, how)] = report(kind, size, when, tail, how, rows)
    return table


class Control:
    def __init__(self, port):
        deadline = time.time() + 60
        while True:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        self.f = self.s.makefile("rwb", buffering=0)
        self.events = []

    def ask(self, line):
        self.f.write(line.encode() + b"\r\n")
        out = []
        while True:
            row = self.f.readline().decode().rstrip("\r\n")
            if row.startswith("650"):
                self.events.append(row)
                continue
            out.append(row)
            if len(row) >= 4 and row[3] == " ":
                return out

    def wait_uploads(self, ids, seconds):
        deadline, seen = time.time() + seconds, set()
        while time.time() < deadline and len(seen) < len(ids):
            for e in self.events:
                for i in ids:
                    if "UPLOADED" in e and i in e:
                        seen.add(i)
            if select.select([self.s], [], [], 1.0)[0]:
                row = self.f.readline().decode().rstrip("\r\n")
                if row.startswith("650"):
                    self.events.append(row)
        return seen


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def part_two(tor, reps, work, tcp, path, minutes):
    began = time.time()
    print(time.strftime("part 2 start %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    print("part 2: through tor, %d requests an arm" % reps)
    print(subprocess.run([tor, "--version"], stdout=subprocess.PIPE).stdout.decode().splitlines()[0])
    blank = os.path.join(work, "blank")
    open(blank, "w").close()
    data = os.path.join(work, "data")
    os.mkdir(data, 0o700)
    cport, sport = free_port(), free_port()
    child = subprocess.Popen(
        [tor, "--torrc-file", blank, "--defaults-torrc", blank, "--DataDirectory", data,
         "--ControlPort", "127.0.0.1:%d" % cport, "--SocksPort", "127.0.0.1:%d" % sport,
         "--Log", "warn stdout"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print("the probe's tor is pid %d" % child.pid, flush=True)
    table, moved, skipped = {}, 0, []
    try:
        ctl = Control(cport)
        ctl.ask("AUTHENTICATE")
        deadline = time.time() + 240
        phase = ""
        while time.time() < deadline:
            phase = ctl.ask("GETINFO status/bootstrap-phase")[0]
            if "PROGRESS=100" in phase:
                break
            time.sleep(2)
        print("bootstrap:", "done" if "PROGRESS=100" in phase else phase)
        ctl.ask("SETEVENTS HS_DESC")
        ids = {}
        for kind, target in (("tcp", "127.0.0.1:%d" % tcp.getsockname()[1]), ("unix", "unix:" + path)):
            reply = ctl.ask("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,%s" % target)
            sid = [r.split("=", 1)[1] for r in reply if "ServiceID=" in r]
            print("ADD_ONION, %s target -> %s" % (kind, reply[-1]))
            if sid:
                ids[kind] = sid[0]
        seen = ctl.wait_uploads(list(ids.values()), 240)
        print("descriptor uploads seen: %d of %d" % (len(seen), len(ids)))
        for kind in ("tcp", "unix"):
            if kind not in ids:
                continue
            for size, when, tail, how in arms(WHENS_TOR):
                if minutes and time.time() - began > minutes * 60:
                    skipped.append("%s size=%d when=%s/%d close=%s" % (kind, size, when, tail, how))
                    continue
                rows, lost = [], 0
                while len(rows) < reps and lost < 3 * reps:
                    try:
                        s = socks(sport, ids[kind] + ".onion")
                    except OSError:
                        lost += 1
                        time.sleep(3)
                        continue
                    rows.append(request(s, size, when, tail, how, False))
                    moved += rows[-1][0]
                    s.close()
                table[(kind, size, when, tail, how)] = report(kind, size, when, tail, how, rows, lost)
        for sid in ids.values():
            ctl.ask("DEL_ONION " + sid)
    finally:
        child.terminate()
        try:
            out = child.communicate(timeout=20)[0].decode(errors="replace")
        except subprocess.TimeoutExpired:
            child.kill()
            out = child.communicate()[0].decode(errors="replace")
        warns = [l for l in out.splitlines() if "[warn]" in l or "[err]" in l]
        print("tor warnings: %d" % len(warns))
        for l in warns[:12]:
            print("  " + l)
        print("body bytes that reached the requester through tor: %d" % moved)
        print("arms not run for the time limit: %d%s" % (len(skipped), "".join("\n  " + x for x in skipped)))
        print(time.strftime("part 2 end %Y-%m-%dT%H:%M:%SZ", time.gmtime()), flush=True)
    return table


def verdict(name, table):
    """The controls, then what the Unix socket did. Keys: kind, size, when, tail, close."""
    if not table:
        print("RESULT %s: no table" % name)
        return False
    def lossy(kind, when, how=None):
        return sorted(k for k, (full, n) in table.items()
                      if k[0] == kind and k[2] == when and how in (None, k[4]) and full < n)
    null_ok = not lossy("tcp", "none") and not lossy("unix", "none")
    seen = lossy("tcp", "after", "wait") + lossy("unix", "after", "wait")
    print("RESULT %s: control without unread bytes: %s" % (
        name, "every body whole" if null_ok else "BODIES LOST, the probe is wrong"))
    print("RESULT %s: control, late bytes with the stream already ended: %s" % (
        name, "loss seen" if seen else "no loss seen here"))
    for when in ("before", "after"):
        for how in CLOSES:
            if not any(k[0] == "unix" and k[2] == when and k[4] == how for k in table):
                continue
            bad = lossy("unix", when, how)
            print("RESULT %s: Unix socket, unread bytes %s, close=%s: %s" % (
                name, when, how, "every body whole" if not bad else "body lost in %s" % ", ".join(
                    "size=%d tail=%d" % (k[1], k[3]) for k in bad)))
    sys.stdout.flush()
    return null_ok


def main():
    args = sys.argv[1:]
    reps, tor, tor_reps, minutes = 20, None, 10, 0
    while args:
        a = args.pop(0)
        if a == "--reps":
            reps = int(args.pop(0))
        elif a == "--tor":
            tor = args.pop(0)
        elif a == "--tor-reps":
            tor_reps = int(args.pop(0))
        elif a == "--minutes":
            minutes = float(args.pop(0))
        else:
            sys.exit(__doc__)
    print(platform.platform(), platform.machine(), sys.version.split()[0])
    print(time.strftime("start %Y-%m-%dT%H:%M:%SZ", time.gmtime()), flush=True)
    work = tempfile.mkdtemp(prefix="unix-close-")
    os.chmod(work, 0o700)
    ok = True
    try:
        tcp, ux, path = listeners(work)
        log = []
        for lst in (tcp, ux):
            threading.Thread(target=serve, args=(lst, log), daemon=True).start()
        ok = verdict("part 1", part_one(reps, tcp, ux, path)) and ok
        print(time.strftime("part 1 end %Y-%m-%dT%H:%M:%SZ", time.gmtime()), flush=True)
        if tor:
            ok = verdict("part 2", part_two(tor, tor_reps, work, tcp, path, minutes)) and ok
        notes = {}
        for l in log:
            notes[l] = notes.get(l, 0) + 1
        print("server notes: %s" % (", ".join("%s x%d" % kv for kv in sorted(notes.items())) or "none"))
        tcp.close()
        ux.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(time.strftime("end %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    return 0 if ok else 1


sys.exit(main())
