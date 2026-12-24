#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Does tor take a Unix-socket target on ADD_ONION, and carry a fetch to it?

usage: onion_unix_target.py /path/to/tor

Starts that tor as a child with a fresh data directory and blank torrc files,
binds a Unix stream socket (mode 0600) in a fresh 0700 directory, publishes a
new ephemeral v3 onion with `Port=80,unix:<path>`, waits for a descriptor
upload, then fetches from the onion through the same tor's SOCKS port and
checks the bytes the socket's server sent. It also sends the TCP form
(`Port=80,127.0.0.1:<port>`) so the two replies can be read side by side.
Removes the onions, stops tor and deletes its directories.
Python 3.6+, standard library only. Uses the Tor network: a few minutes.
"""
import os, platform, select, shutil, socket, subprocess, sys, tempfile, threading, time

BODY = b"served over the unix socket\n" * 40
LISTENER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unix_listener.ps1")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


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
        """Send one command; return its reply lines. Events are set aside."""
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

    def wait_event(self, needle, seconds):
        deadline = time.time() + seconds
        while time.time() < deadline:
            for e in self.events:
                if needle in e:
                    return e
            if select.select([self.s], [], [], 1.0)[0]:
                row = self.f.readline().decode().rstrip("\r\n")
                if row.startswith("650"):
                    self.events.append(row)
        return None


def serve(lst, seen):
    while True:
        try:
            c, _ = lst.accept()
        except OSError:
            return
        c.settimeout(10)
        try:
            seen.append(c.recv(4096))
            c.sendall(BODY)
        except OSError:
            pass
        c.close()


def fetch(socks_port, host, seconds):
    deadline, last = time.time() + seconds, None
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), timeout=60)
            s.settimeout(90)
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                raise OSError("socks greeting refused")
            h = host.encode()
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (80).to_bytes(2, "big"))
            rep = s.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                raise OSError("socks reply %r" % rep[:2])
            s.sendall(b"hello\n")
            got = b""
            while len(got) < len(BODY):
                part = s.recv(4096)
                if not part:
                    break
                got += part
            s.close()
            return got
        except OSError as e:
            last = e
            time.sleep(5)
    print("  fetch failed: %s" % last)
    return None


def main():
    tor = sys.argv[1]
    print(platform.platform(), platform.machine(), sys.version.split()[0])
    print(subprocess.run([tor, "--version"], stdout=subprocess.PIPE).stdout.decode().splitlines()[0])
    print(time.strftime("start %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    work = tempfile.mkdtemp(prefix="onion-unix-", dir=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    os.chmod(work, 0o700)
    blank = os.path.join(work, "blank")
    open(blank, "w").close()
    data = os.path.join(work, "data")
    os.mkdir(data, 0o700)
    sockdir = os.path.join(work, "serve")
    os.mkdir(sockdir, 0o700)
    path = os.path.join(sockdir, "shekyl-0123456789abcdef01234567.sock")
    # Windows: Python has no AF_UNIX here, so the listener is .NET's (unix_listener.ps1) in a child pwsh.
    seen = []
    lst = subprocess.Popen(["pwsh", "-NoProfile", "-File", LISTENER, "-Path", path],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    first = lst.stdout.readline().decode().strip()
    print("listener:", first)
    if not first.startswith("ready"):
        raise SystemExit("listener did not start: %r" % first)
    def collect():
        for row in lst.stdout:
            row = row.decode().strip()
            if row.startswith("read "):
                seen.append(bytes.fromhex(row[5:]))
            else:
                print("  listener:", row)
    threading.Thread(target=collect, daemon=True).start()
    print("socket path is %d bytes; socket exists: %s" % (len(path.encode()), os.path.exists(path)))
    cport, sport = free_port(), free_port()
    child = subprocess.Popen(
        [tor, "--torrc-file", blank, "--defaults-torrc", blank, "--DataDirectory", data,
         "--ControlPort", "127.0.0.1:%d" % cport, "--SocksPort", "127.0.0.1:%d" % sport,
         "--Log", "warn stdout"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ok = False
    try:
        ctl = Control(cport)
        print("AUTHENTICATE ->", ctl.ask("AUTHENTICATE")[-1])
        deadline = time.time() + 240
        while time.time() < deadline:
            phase = ctl.ask("GETINFO status/bootstrap-phase")[0]
            if "PROGRESS=100" in phase:
                break
            time.sleep(2)
        print("bootstrap:", "done" if "PROGRESS=100" in phase else phase)
        ctl.ask("SETEVENTS HS_DESC")
        tcp = ctl.ask("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:%d" % free_port())
        print("ADD_ONION with a TCP target ->", tcp[-1])
        reply = ctl.ask("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,unix:%s" % path)
        print("ADD_ONION with unix:<path> ->", " | ".join(
            r if "ServiceID" not in r else "250-ServiceID=<56 characters>" for r in reply))
        sid = [r.split("=", 1)[1] for r in reply if "ServiceID=" in r]
        if sid:
            up = ctl.wait_event("UPLOADED", 180)
            print("descriptor upload:", "seen" if up else "not seen in 180 s")
            got = fetch(sport, sid[0] + ".onion", 240)
            if got is not None:
                ok = got == BODY
                print("fetch through the onion: %d bytes, %s; the socket's server read %r" % (
                    len(got), "equal to what the socket's server sent" if ok else "NOT what was sent",
                    seen[-1] if seen else None))
            print("DEL_ONION ->", ctl.ask("DEL_ONION " + sid[0])[-1])
        for r in tcp:
            if "ServiceID=" in r:
                ctl.ask("DEL_ONION " + r.split("=", 1)[1])
    finally:
        child.terminate()
        try:
            out = child.communicate(timeout=20)[0].decode(errors="replace")
        except subprocess.TimeoutExpired:
            child.kill()
            out = child.communicate()[0].decode(errors="replace")
        warns = [l for l in out.splitlines() if "[warn]" in l or "[err]" in l]
        print("tor warnings: %d" % len(warns))
        for l in warns[:10]:
            print("  " + l)
        lst.kill()
        lst.wait()
        shutil.rmtree(work, ignore_errors=True)
    print(time.strftime("end %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    print("RESULT:", "tor carried a fetch to the Unix-socket target" if ok else "NOT shown")
    return 0 if ok else 1


sys.exit(main())
