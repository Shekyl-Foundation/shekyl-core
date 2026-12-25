#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Can a loopback TCP listener on Windows find the process that owns the other end?

usage: tcp_owner.py --out FILE [--outside-port-file FILE] [--tor PATH]

A listener on 127.0.0.1 accepts connections and, for each, asks GetExtendedTcpTable
(iphlpapi.dll, called through ctypes) for the row whose local address and port are the
accepted socket's remote address and port, and whose remote address and port are the
listener's. It reports that row's owning PID against the PID of the process it launched.

  1  a child the listener launched (one held connection, then 200 short ones per table class)
  2  a process the listener did not launch (needs --outside-port-file: the listener writes its
     port there and waits 60 s for some other process to connect and send "pid <n>")
  3  the token this ran under (printed in the header) and what the table shows it
  4  the client closed, or its process gone, before the lookup
  5  with --tor: a TCP-target onion published by that tor; who owns the connection that arrives

Writes every line to stdout and to --out (LF line endings). Parts 1 to 4 use loopback only.
Part 5 uses the Tor network for a few minutes. Windows, Python 3.8+, standard library only.
"""
import ctypes, os, platform, select, shutil, socket, statistics, struct, subprocess, sys
import tempfile, threading, time
from ctypes import wintypes

BODY = b"served over the tcp target\n" * 40


def child(mode, port, n):
    if mode == "burst":
        for _ in range(n):
            s = socket.create_connection(("127.0.0.1", port))
            s.recv(1)
            s.close()
        return
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(b"pid %d\n" % os.getpid())
    if mode == "hold":
        s.recv(1)
    elif mode == "close":
        s.close()
        print("closed", flush=True)
        sys.stdin.read()
    elif mode == "exit":
        os._exit(0)


if len(sys.argv) > 1 and sys.argv[1] == "--child":
    child(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    sys.exit(0)

iphlpapi = ctypes.WinDLL("iphlpapi")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

iphlpapi.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                                         wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                ctypes.POINTER(wintypes.DWORD)]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]

CLASSES = (("TCP_TABLE_OWNER_PID_CONNECTIONS", 4), ("TCP_TABLE_OWNER_PID_ALL", 5))
STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
          7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
ERROR_INSUFFICIENT_BUFFER = 122
OUT = None


def say(text=""):
    print(text, flush=True)
    if OUT:
        OUT.write(text + "\n")
        OUT.flush()


def table(cls):
    """Every IPv4 row of one table class: (state, local addr, local port, remote addr, remote port, pid)."""
    size = wintypes.DWORD(0)
    buf = None
    while True:
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, socket.AF_INET, cls, 0)
        if rc == 0:
            break
        if rc != ERROR_INSUFFICIENT_BUFFER:
            raise OSError(rc, "GetExtendedTcpTable")
        buf = ctypes.create_string_buffer(size.value)
    if buf is None:
        return [], 0
    raw = buf.raw
    count = struct.unpack_from("<I", raw, 0)[0]
    rows = []
    for i in range(count):
        state, la, lp, ra, rp, pid = struct.unpack_from("<6I", raw, 4 + 24 * i)
        rows.append((state, socket.inet_ntoa(struct.pack("<I", la)), socket.ntohs(lp & 0xFFFF),
                     socket.inet_ntoa(struct.pack("<I", ra)), socket.ntohs(rp & 0xFFFF), pid))
    return rows, size.value


def owner(peer, me, cls):
    """The rows for the other end of an accepted connection, the table's size, and the time taken."""
    t0 = time.perf_counter()
    rows, size = table(cls)
    hit = [r for r in rows if (r[1], r[2]) == peer and (r[3], r[4]) == me]
    return hit, len(rows), size, time.perf_counter() - t0


def image(pid):
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wintypes.DWORD(1024)
        if not kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return None
        return os.path.basename(buf.value)
    finally:
        kernel32.CloseHandle(h)


def shown(hit):
    if not hit:
        return "no row"
    return "; ".join("state %s, owning PID %d (%s)" % (
        STATES.get(r[0], r[0]), r[5], image(r[5]) or "a process that cannot be opened") for r in hit)


def token():
    tok = wintypes.HANDLE()
    advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(tok))  # TOKEN_QUERY
    n = wintypes.DWORD()
    elevated = wintypes.DWORD()
    advapi32.GetTokenInformation(tok, 20, ctypes.byref(elevated), 4, ctypes.byref(n))  # TokenElevation

    def sid_of(info_class):
        advapi32.GetTokenInformation(tok, info_class, None, 0, ctypes.byref(n))
        buf = ctypes.create_string_buffer(n.value)
        advapi32.GetTokenInformation(tok, info_class, buf, n.value, ctypes.byref(n))
        return buf, ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]

    keep, psid = sid_of(25)  # TokenIntegrityLevel
    rid = advapi32.GetSidSubAuthority(psid, advapi32.GetSidSubAuthorityCount(psid)[0] - 1)[0]
    level = {0x1000: "low", 0x2000: "medium", 0x2100: "medium plus", 0x3000: "high", 0x4000: "system"}.get(rid, hex(rid))
    keep2, psid = sid_of(1)  # TokenUser
    text = wintypes.LPWSTR()
    advapi32.ConvertSidToStringSidW(psid, ctypes.byref(text))
    sid = text.value
    account = {"S-1-5-18": "LocalSystem (S-1-5-18)", "S-1-5-19": "LocalService (S-1-5-19)",
               "S-1-5-20": "NetworkService (S-1-5-20)"}.get(sid)
    if account is None:
        account = "a virtual service account (S-1-5-80-...)" if sid.startswith("S-1-5-80-") else "a user account (SID not printed)"
    kernel32.CloseHandle(tok)
    return bool(elevated.value), level, account


def spawn(mode, port, n=0, **kw):
    return subprocess.Popen([sys.executable, "-I", "-u", os.path.abspath(__file__), "--child", mode,
                             str(port), str(n)], **kw)


def line(c):
    """One line from the client: its text, or how the read ended."""
    c.settimeout(10)
    out = b""
    try:
        while not out.endswith(b"\n"):
            part = c.recv(1)
            if not part:
                return out.decode().strip() or "end of stream, nothing read"
            out += part
    except OSError as e:
        return "read failed: %s" % type(e).__name__
    return out.decode().strip()


def part1(lst, me):
    say("1. a child the listener launched:")
    ch = spawn("hold", me[1])
    c, peer = lst.accept()
    said = line(c)
    for name, cls in CLASSES:
        hit, rows, size, dt = owner(peer, me, cls)
        say("  %s: %s; the child is PID %d and says \"%s\": %s" % (
            name, shown(hit), ch.pid, said,
            "EQUAL" if len(hit) == 1 and hit[0][5] == ch.pid else "NOT equal"))
    c.close()
    ch.wait()
    for name, cls in CLASSES:
        count = 200
        ch = spawn("burst", me[1], count)
        there = mine = 0
        times, sizes, rowcounts = [], [], []
        for _ in range(count):
            c, peer = lst.accept()
            hit, rows, size, dt = owner(peer, me, cls)
            there += len(hit) == 1
            mine += len(hit) == 1 and hit[0][5] == ch.pid
            times.append(dt * 1000)
            sizes.append(size)
            rowcounts.append(rows)
            c.sendall(b"k")
            c.close()
        ch.wait()
        times.sort()
        say("  %d short connections, looked up at accept, %s: exactly one row %d times, with the child's PID %d times;" % (
            count, name, there, mine))
        say("    one lookup: median %.3f ms, 95th percentile %.3f ms, longest %.3f ms; the table held %d to %d rows (%d to %d bytes)" % (
            statistics.median(times), times[int(count * 0.95) - 1], times[-1],
            min(rowcounts), max(rowcounts), min(sizes), max(sizes)))


def part2(lst, me, port_file):
    say("2. a process the listener did not launch:")
    if not port_file:
        say("  not run: no --outside-port-file given")
        return
    with open(port_file + ".tmp", "w") as f:
        f.write(str(me[1]))
    os.replace(port_file + ".tmp", port_file)
    lst.settimeout(60)
    try:
        c, peer = lst.accept()
    except socket.timeout:
        say("  no outside process connected in 60 s")
        return
    finally:
        lst.settimeout(None)
    said = line(c)
    for name, cls in CLASSES:
        hit, rows, size, dt = owner(peer, me, cls)
        pid = hit[0][5] if len(hit) == 1 else None
        say("  %s: %s; it says \"%s\": %s; it is the listener's own parent process: %s" % (
            name, shown(hit), said, "EQUAL" if said == "pid %s" % pid else "NOT equal", pid == os.getppid()))
    c.sendall(b"k")
    c.close()


def part3():
    say("3. what the table shows this token:")
    for name, cls in CLASSES:
        rows, size = table(cls)
        pids = sorted(set(r[5] for r in rows))
        closed = [p for p in pids if image(p) is None]
        say("  %s: %d rows, %d distinct owning PIDs, %d of them processes this token cannot open" % (
            name, len(rows), len(pids), len(closed)))


def looks(peer, me, when):
    for name, cls in CLASSES:
        hit, rows, size, dt = owner(peer, me, cls)
        say("    %s, %s: %s" % (when, name, shown(hit)))


def part4(lst, me):
    say("4. the client closed, or its process gone, before the lookup:")
    say("  a. the client closed its socket after the accept; its process is still running (PID below):")
    ch = spawn("close", me[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    c, peer = lst.accept()
    said = line(c)
    ch.stdout.readline()
    say("    the client is PID %d and said \"%s\"; the listener then read: %s" % (ch.pid, said, line(c)))
    looks(peer, me, "at once")
    time.sleep(2)
    looks(peer, me, "2 s later")
    c.close()
    time.sleep(0.5)
    looks(peer, me, "0.5 s after the listener closed too")
    ch.stdin.close()
    ch.wait()

    say("  b. the client closed its socket before the listener called accept; its process is still running:")
    ch = spawn("close", me[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    ch.stdout.readline()
    time.sleep(0.5)
    c, peer = lst.accept()
    say("    the client is PID %d; accept succeeded 0.5 s after it closed" % ch.pid)
    looks(peer, me, "at accept")
    say("    the listener then read: \"%s\"" % line(c))
    c.close()
    ch.stdin.close()
    ch.wait()

    say("  c. the client's process exited without closing, before the listener called accept:")
    ch = spawn("exit", me[1])
    ch.wait()
    time.sleep(0.5)
    c, peer = lst.accept()
    say("    the client was PID %d; accept succeeded 0.5 s after it exited" % ch.pid)
    looks(peer, me, "at accept")
    say("    the listener then read: \"%s\"" % line(c))
    c.close()

    say("  d. the client's process was killed after the accept:")
    ch = spawn("hold", me[1])
    c, peer = lst.accept()
    said = line(c)
    looks(peer, me, "before the kill")
    ch.kill()
    ch.wait()
    say("    the client was PID %d and said \"%s\"" % (ch.pid, said))
    looks(peer, me, "at once after the kill")
    time.sleep(2)
    looks(peer, me, "2 s later")
    say("    the listener then read: %s" % line(c))
    c.close()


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
        self.s.settimeout(None)
        self.f = self.s.makefile("rwb", buffering=0)
        self.events = []

    def ask(self, text):
        self.f.write(text.encode() + b"\r\n")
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


def fetch(socks_port, host, seconds, result):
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
            result.append(got)
            return
        except OSError as e:
            last = e
            time.sleep(5)
    result.append("fetch failed: %s" % last)


def part5(lst, me, tor):
    version = subprocess.run([tor, "--version"], stdout=subprocess.PIPE).stdout.decode().splitlines()[0]
    say("5. a TCP-target onion, %s" % version)
    work = tempfile.mkdtemp(prefix="tcp-owner-")
    blank = os.path.join(work, "blank")
    open(blank, "w").close()
    data = os.path.join(work, "data")
    os.mkdir(data)
    cport, sport = free_port(), free_port()
    ch = subprocess.Popen(
        [tor, "--torrc-file", blank, "--defaults-torrc", blank, "--DataDirectory", data,
         "--ControlPort", "127.0.0.1:%d" % cport, "--SocksPort", "127.0.0.1:%d" % sport,
         "--Log", "warn stdout"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    say("  the tor the listener launched is PID %d (%s)" % (ch.pid, image(ch.pid)))
    try:
        ctl = Control(cport)
        say("  AUTHENTICATE -> %s" % ctl.ask("AUTHENTICATE")[-1])
        deadline = time.time() + 240
        phase = ""
        while time.time() < deadline:
            phase = ctl.ask("GETINFO status/bootstrap-phase")[0]
            if "PROGRESS=100" in phase:
                break
            time.sleep(2)
        say("  bootstrap: %s" % ("done" if "PROGRESS=100" in phase else phase))
        ctl.ask("SETEVENTS HS_DESC")
        reply = ctl.ask("ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:%d" % me[1])
        say("  ADD_ONION with the listener as TCP target -> %s" % " | ".join(
            r if "ServiceID" not in r else "250-ServiceID=<56 characters>" for r in reply))
        sid = [r.split("=", 1)[1] for r in reply if "ServiceID=" in r]
        if sid:
            say("  descriptor upload: %s" % ("seen" if ctl.wait_event("UPLOADED", 180) else "not seen in 180 s"))
            for attempt in (1, 2, 3):
                result = []
                t = threading.Thread(target=fetch, args=(sport, sid[0] + ".onion", 240, result))
                t.start()
                lst.settimeout(300)
                try:
                    c, peer = lst.accept()
                except socket.timeout:
                    t.join()
                    say("  fetch %d: no connection arrived at the target in 300 s (%s)" % (attempt, result[0] if result else "no result"))
                    break
                finally:
                    lst.settimeout(None)
                say("  fetch %d: a connection arrived at the target from %s" % (attempt, peer[0]))
                for name, cls in CLASSES:
                    hit, rows, size, dt = owner(peer, me, cls)
                    say("    %s: %s: %s the tor the listener launched" % (
                        name, shown(hit), "EQUAL to" if len(hit) == 1 and hit[0][5] == ch.pid else "NOT"))
                c.settimeout(30)
                try:
                    read = c.recv(4096)
                    c.sendall(BODY)
                except OSError as e:
                    read = "read failed: %s" % type(e).__name__
                c.close()
                t.join()
                got = result[0] if result else None
                say("    the target read %r; the fetch got %s" % (read, (
                    "%d bytes, %s" % (len(got), "equal to what the target sent" if got == BODY else "NOT what was sent"))
                    if isinstance(got, bytes) else got))
            say("  DEL_ONION -> %s" % ctl.ask("DEL_ONION " + sid[0])[-1])
    finally:
        ch.terminate()
        try:
            out = ch.communicate(timeout=20)[0].decode(errors="replace")
        except subprocess.TimeoutExpired:
            ch.kill()
            out = ch.communicate()[0].decode(errors="replace")
        warns = [l for l in out.splitlines() if "[warn]" in l or "[err]" in l]
        say("  tor warnings: %d" % len(warns))
        for l in warns:
            say("    " + l.replace(work, "<dir>").replace(os.getcwd(), "<cwd>"))
        shutil.rmtree(work, ignore_errors=True)


def main():
    global OUT
    args = sys.argv[1:]
    opt = {}
    while args:
        opt[args[0]] = args[1]
        args = args[2:]
    OUT = open(opt["--out"], "w", encoding="utf-8", newline="\n")
    elevated, level, account = token()
    say("%s %s Python %s" % (platform.platform(), platform.machine(), sys.version.split()[0]))
    say("GetExtendedTcpTable (iphlpapi.dll) through ctypes, AF_INET, rows of MIB_TCPROW_OWNER_PID")
    say("token: elevated %s; integrity %s; account: %s" % (elevated, level, account))
    say(time.strftime("start %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(64)
    me = lst.getsockname()
    say("the listener is PID %d (%s) on 127.0.0.1" % (os.getpid(), image(os.getpid())))
    part1(lst, me)
    part2(lst, me, opt.get("--outside-port-file"))
    part3()
    part4(lst, me)
    if "--tor" in opt:
        part5(lst, me, opt["--tor"])
    else:
        say("5. not run: no --tor given")
    lst.close()
    say(time.strftime("end %Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    OUT.close()


main()
