#!/usr/bin/env python3
# Copyright (c) 2027, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
"""SH-15 replayed over a holder's recorded writes.

The rule (SERVE_TARGET_SOCKET.md §5.5): a write that gets no bytes accepted
for P = 120 s ends the connection (a pause cut); after the start allowance
A = 120 s the bytes accepted must stay ahead of S * (t - A) / (W - A), with
S = 3,000,000 and W = 600 s, t from the response's first write (a slow cut);
the line never cuts at or after W, where the whole-response bound ends it.
Each write's deadline is min(its start + P, the instant the line reaches the
bytes accepted before it), as `write_bounded` computes it. `timeout_at`
polls the write first, so a write that has not begun by its deadline is
not a cut: a later write that finds the socket writable completes, and the
line moves on with the bytes it took. A write that was already waiting
when the deadline passed is a cut at the deadline, which is what a prompt
poll does. A poll that does not run until the socket is ready accepts the
write; the capture has no poll time.

Inputs: a fetch join (`fetches.txt`, one line per fetch naming its holder
connection as `conn N <how it ended>`), and the holder's `waits-<N>.tsv`
files, one line per write: `utc_ms wait_ms accepted written`.

Usage: replay.py RECORD FETCHES HOLDER_DIR NAME_REGEX  (TSV on stdout)
"""
import os
import re
import sys

S, A, P, W = 3_000_000, 120.0, 120.0, 600.0
WHOLE = 3_002_943  # the response's bytes: head, body and envelope


def line_reaches(first, accepted):
    t = A + accepted * (W - A) / S
    return None if t >= W else first + t


def deadline_of(first, began, accepted):
    """The earlier of the pause and the line, and which rule it is.

    `None` for the line means it is at `W` or after it, so only the pause
    can end this write before the whole-response bound.
    """
    pause_at = began + P
    slow_at = line_reaches(first, accepted)
    if slow_at is not None and slow_at < pause_at:
        return slow_at, "slow"
    return pause_at, "pause"


def cut_if_waiting(first, began, returned, accepted):
    """A cut, when this write was already waiting at its deadline.

    A write that begins at or after the deadline was not waiting. The
    socket took the bytes the write returned, which is what `timeout_at`
    does when it polls a ready write first.
    """
    deadline, cut = deadline_of(first, began, accepted)
    if began < deadline and deadline - first < W and returned > deadline:
        return cut, deadline - first
    return None


def replay(path):
    rows = []
    for text in open(path, encoding="ascii").read().split("\n"):
        if text.strip():
            utc_ms, wait_ms, _accepted, written = text.split("\t")[:4]
            rows.append((int(utc_ms) / 1000.0, float(wait_ms) / 1000.0, int(written)))
    first = rows[0][0] - rows[0][1]
    accepted, longest = 0, 0.0
    for returned, wait, written in rows:
        began = returned - wait
        found = cut_if_waiting(first, began, returned, accepted)
        if found is not None:
            cut, at = found
            return cut, at, accepted, longest
        if returned - first >= W:
            return "overrun", W, accepted, longest
        longest = max(longest, wait)
        accepted = written
    ended = "whole" if accepted >= WHOLE else "no-cut-before-its-end"
    return ended, rows[-1][0] - first, accepted, longest


def _selftest():
    """The edit that makes this red: cut a write that had not begun.

    One million bytes accepted at the first write. The line reaches them
    at 280 s. A write that begins at 300 s and returns at once is ready,
    so it is not a cut at 280 s. A write that began at 270 s and returned
    at 290 s was waiting at 280 s, and a prompt poll cuts it there.
    """
    first = 0.0
    assert line_reaches(first, 1_000_000) == 280.0
    assert cut_if_waiting(first, 300.0, 300.0, 1_000_000) is None
    assert cut_if_waiting(first, 270.0, 290.0, 1_000_000) == ("slow", 280.0)


def main():
    _selftest()
    record, fetches, holder_dir, name = sys.argv[1:5]
    wanted = re.compile(name)
    print("record\tfetch\tholder_conn\tended_then\tsh15\tat_s\taccepted\tlongest_wait_s")
    for text in open(fetches, encoding="utf-8"):
        m = re.match(r"\s*(\S+)\s+(\d+\s+)?.*?\bconn (\d+) (\S+)", text)
        if not m or not wanted.search(m.group(1)):
            continue
        fetch = m.group(1) + ("#" + m.group(2).strip() if m.group(2) else "")
        conn, then = m.group(3), m.group(4)
        sh15, at, accepted, longest = replay(os.path.join(holder_dir, f"waits-{conn}.tsv"))
        print(f"{record}\t{fetch}\t{conn}\t{then}\t{sh15}\t{at:.1f}\t{accepted}\t{longest:.2f}")


main()
