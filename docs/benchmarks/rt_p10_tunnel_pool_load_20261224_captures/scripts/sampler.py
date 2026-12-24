#!/usr/bin/env python3
# RT-P10's samplers (shekyl-core docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md,
# "The samplers"). One sample at the middle of each whole epoch second, on
# deadlines counted from the start, so no second is skipped or taken twice.
#
#   sampler.py floor PIDFILE OUT     the floor device, run as root: the
#                                    daemon named by PIDFILE, followed across
#                                    restarts. Columns: epoch_ns, CPU ticks
#                                    (utime + stime), VmRSS kB, descriptors or
#                                    `unread`, get_throttled. A second with no
#                                    live daemon writes no row.
#   sampler.py client OUT PIDFILE0 PIDFILE1
#                                    the client host: epoch_ns, the host's
#                                    busy share in thousandths, and each
#                                    tunnel's CPU in thousandths of one core,
#                                    or `-` while it is not running.
#
# It runs until it is sent SIGTERM; every row is flushed as it is written.

import os
import signal
import subprocess
import sys
import time

NS = 1_000_000_000
HALF = NS // 2
TCK = os.sysconf("SC_CLK_TCK")
THROTTLED = "/sys/devices/platform/soc/soc:firmware/get_throttled"


def stopping(*_):
    sys.exit(0)


def pid_of(path):
    try:
        with open(path) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return None
    return pid if os.path.exists(f"/proc/{pid}") else None


def ticks(pid):
    """utime + stime of `pid`, or None."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
    except OSError:
        return None
    # After the command's closing parenthesis, field 3 is the state, so
    # utime (field 14) and stime (field 15) are at 11 and 12.
    return int(fields[11]) + int(fields[12])


def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def descriptors(pid):
    try:
        return str(len(os.listdir(f"/proc/{pid}/fd")))
    except OSError:
        return "unread"


def throttled():
    try:
        with open(THROTTLED) as f:
            return hex(int(f.read().strip(), 16))
    except (OSError, ValueError):
        pass
    try:
        out = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True,
                             check=False).stdout.strip()
    except OSError:
        return "unread"
    return out.split("=", 1)[1] if "=" in out else "unread"


def host_busy():
    """(busy, total) jiffies of the whole host."""
    with open("/proc/stat") as f:
        cells = [int(x) for x in f.readline().split()[1:]]
    idle = cells[3] + cells[4]
    return sum(cells) - idle, sum(cells)


def seconds():
    """Each whole epoch second's middle, from the next one on."""
    second = time.time_ns() // NS + 1
    while True:
        wait = second * NS + HALF - time.time_ns()
        if wait > 0:
            time.sleep(wait / NS)
        yield second
        second += 1


def floor(pidfile, out):
    with open(out, "a", buffering=1) as rows:
        for second in seconds():
            pid = pid_of(pidfile)
            if pid is None:
                continue
            cpu, rss, fds = ticks(pid), rss_kb(pid), descriptors(pid)
            if cpu is None or rss is None:
                continue
            rows.write(f"{second * NS + HALF}\t{cpu}\t{rss}\t{fds}\t{throttled()}\n")


def client(out, pidfiles):
    before = host_busy()
    last = [None, None]
    with open(out, "a", buffering=1) as rows:
        for second in seconds():
            now = host_busy()
            busy = round((now[0] - before[0]) * 1000 / max(1, now[1] - before[1]))
            before = now
            cells = []
            for i, path in enumerate(pidfiles):
                pid = pid_of(path)
                t = None if pid is None else ticks(pid)
                if t is None or last[i] is None or last[i][0] != pid:
                    cells.append("-")
                else:
                    cells.append(str(round((t - last[i][1]) * 1000 / TCK)))
                last[i] = None if t is None else (pid, t)
            rows.write(f"{second * NS + HALF}\t{busy}\t{cells[0]}\t{cells[1]}\n")


def main(argv):
    signal.signal(signal.SIGTERM, stopping)
    if len(argv) == 4 and argv[1] == "floor":
        floor(argv[2], argv[3])
    elif len(argv) == 5 and argv[1] == "client":
        client(argv[2], argv[3:5])
    else:
        sys.exit("usage: sampler.py floor PIDFILE OUT | client OUT PIDFILE0 PIDFILE1")


if __name__ == "__main__":
    main(sys.argv)
