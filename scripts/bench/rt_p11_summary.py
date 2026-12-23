#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""RT-P11: read the probe's rows and apply the rule fixed before the run.

    rt_p11_summary.py <out dir> [<out dir> ...]

Each directory is one role's output from `rt_p11_progress_gaps`
(`rust/shekyl-rpc-stream/examples/`): `client.tsv`, `serve.tsv`, or both.
A client directory's own name is its arm (`gaps`, `submission`,
`largest`): two arms can send the same kind of request, and the
registration's gate counts answered samples arm by arm, over every leg.

For each arm and leg it prints the first silence (the request's last
record handed to the transport, to the first arrival after it) and every
later gap between arrivals of progress records, then the node role's CPU
from the first record it sent to the last (clock ticks, as `getconf
CLK_TCK` counts them on that host), and last the figure the rule gives:

    PROGRESS_MISSED = max(longest first silence, longest later gap)
                      + PROGRESS_INTERVAL, rounded up to a whole second

(`docs/design/RPC_CHANNEL.md` §10, `RT-O38`.)

A progress record is 529 bytes on the wire, and so is the answer's record.
A transport may deliver a record in two reads, or two in one, so the bytes
read after the request was sent are counted: a record has arrived at the
read that brought its last byte. The `answered` row says how many progress
records the node role sealed, and that many of the arrivals are progress
records; the answer's own arrival is not a gap's end. A sample with no
answer counts every whole record it read, and is an error besides. Two
progress records made whole by one read are a merged arrival, counted and
reported: they hid a gap between them at the sender.

Exit status: 0 with a figure; 1 when a directory has no rows, a sample
ended in an error, or no gap was measured.
"""

import math
import os
import sys

PROGRESS_WIRE_LEN = 529
PROGRESS_INTERVAL_S = 30
NS = 1_000_000_000
# The gate: an arm with fewer of its samples answered is void.
ANSWERED_PERCENT = 90


def rows_of(path, columns):
    """The file's rows as dicts. A file with a header and nothing else has none."""
    rows = []
    with open(path, encoding="utf-8") as handle:
        header = None
        for line in handle:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            cells = line.split("\t")
            if header is None:
                header = cells
                if header != columns:
                    sys.exit(f"{path}: columns are {header}, expected {columns}")
                continue
            if len(cells) != len(header):
                sys.exit(f"{path}: a row has {len(cells)} cells: {line!r}")
            rows.append(dict(zip(header, cells)))
    return rows


def percentile(sorted_values, fraction):
    """Nearest-rank percentile of a sorted, non-empty list."""
    rank = max(1, math.ceil(fraction * len(sorted_values)))
    return sorted_values[rank - 1]


def line_of(name, values_ns):
    if not values_ns:
        return f"  {name}: none"
    values = sorted(values_ns)
    seconds = lambda v: f"{v / NS:.3f}"
    return (
        f"  {name}: count {len(values)}, min {seconds(values[0])} s, "
        f"median {seconds(percentile(values, 0.5))} s, "
        f"p99 {seconds(percentile(values, 0.99))} s, max {seconds(values[-1])} s"
    )


def read_client(path, groups, errors, arm):
    columns = ["sample", "leg", "kind", "event", "at_ns", "bytes", "note"]
    rows = rows_of(path, columns)
    samples = {}
    for row in rows:
        samples.setdefault((row["leg"], row["kind"], row["sample"]), []).append(row)
    for (leg, kind, sample), events in samples.items():
        group = groups.setdefault(
            (arm, leg, kind),
            {
                "first": [],
                "later": [],
                "merged": 0,
                "samples": 0,
                "answered": 0,
                "unanswered": [],
                "short": 0,
            },
        )
        group["samples"] += 1
        sent = None
        first_read = None
        sealed = None
        received = 0
        arrivals = []  # one instant for each whole record, in order
        ended = None
        for row in events:
            at = int(row["at_ns"])
            event = row["event"]
            if event == "error":
                ended = at
                errors.append(f"{path}: sample {sample} ({leg}, {kind}): {row['note']}")
            elif event == "answered":
                group["answered"] += 1
                sealed = int(row["bytes"])
            elif event == "sent":
                sent = at
            elif event == "read" and sent is not None:
                if first_read is None:
                    first_read = at
                before = received // PROGRESS_WIRE_LEN
                received += int(row["bytes"])
                arrivals.extend([at] * (received // PROGRESS_WIRE_LEN - before))
        if sent is None:
            continue
        if sealed is None:
            # Not answered. Its last wait has no arrival at its far end, so
            # it is no gap: how long it waited is reported beside the gaps,
            # and nothing of the sample is derived from.
            if ended is not None:
                group["unanswered"].append(ended - (arrivals[-1] if arrivals else sent))
            continue
        if sealed > len(arrivals):
            # The gate: every record the node says it sealed was read.
            group["short"] += 1
            errors.append(
                f"{path}: sample {sample} ({leg}, {kind}): the node sealed {sealed} "
                f"progress records and {len(arrivals)} whole records were read"
            )
        progress = arrivals[:sealed]
        if progress:
            # To the first progress record whole, as the rule words it.
            group["first"].append(progress[0] - sent)
        elif first_read is not None:
            # No progress record was due: the answer ended the silence.
            group["first"].append(first_read - sent)
        pairs = list(zip(progress, progress[1:]))
        group["later"].extend(b - a for a, b in pairs if b > a)
        group["merged"] += sum(1 for a, b in pairs if b == a)
    return len(rows)


def read_serve(path, sends, errors):
    columns = ["connection", "sample", "event", "n", "at_ns", "cpu_ticks", "note"]
    rows = rows_of(path, columns)
    ticks = []
    for row in rows:
        event = row["event"]
        if event == "error":
            errors.append(f"{path}: connection {row['connection']}: {row['note']}")
        elif event == "progress_not_sealed":
            errors.append(
                f"{path}: connection {row['connection']}: record {row['n']} was not sealed"
            )
        elif event == "progress":
            sends["records"] += 1
        if event == "progress" and row["cpu_ticks"] != "-":
            ticks.append(int(row["cpu_ticks"]))
    if ticks:
        # From the first progress record sent to the last: the process's
        # CPU between them, which leaves out the handshakes and requests
        # before the first and takes in any that came between.
        sends["ticks"] += max(ticks) - min(ticks)
        sends["with_ticks"] = True
    return len(rows)


def main(directories):
    if not directories:
        sys.exit(__doc__)
    groups = {}
    sends = {"records": 0, "ticks": 0, "with_ticks": False}
    errors = []
    for directory in directories:
        found = 0
        arm = os.path.basename(os.path.normpath(directory))
        for name, reader, into in (
            ("client.tsv", lambda p, g, e: read_client(p, g, e, arm), groups),
            ("serve.tsv", read_serve, sends),
        ):
            path = os.path.join(directory, name)
            if os.path.exists(path):
                found += reader(path, into, errors)
        if found == 0:
            sys.exit(f"{directory}: no rows (no client.tsv or serve.tsv with a row in it)")

    longest = None
    void = []
    arms = {}
    for (arm, leg, kind), group in sorted(groups.items()):
        print(
            f"arm {arm}, leg {leg}, {kind}: {group['samples']} samples, "
            f"{group['answered']} answered"
        )
        total = arms.setdefault(arm, [0, 0])
        total[0] += group["samples"]
        total[1] += group["answered"]
        if group["short"]:
            void.append(
                f"arm {arm}, leg {leg}: {group['short']} answered samples read fewer "
                f"records than the node sealed"
            )
        if group["unanswered"]:
            print(line_of("waited before an unanswered sample ended", group["unanswered"]))
        print(line_of("first silence", group["first"]))
        print(line_of("later gaps", group["later"]))
        print(f"  progress records made whole by the same read as the one before: {group['merged']}")
        for value in group["first"] + group["later"]:
            longest = value if longest is None else max(longest, value)

    for arm, (samples, answered) in sorted(arms.items()):
        print(f"arm {arm}: {samples} samples, {answered} answered, over every leg")
        if answered * 100 < samples * ANSWERED_PERCENT:
            void.append(f"arm {arm}: fewer than {ANSWERED_PERCENT} % answered")

    if sends["records"]:
        print(f"node: {sends['records']} progress records sent")
        if sends["with_ticks"]:
            per = sends["ticks"] / sends["records"]
            print(
                f"  process CPU from the first record sent to the last: "
                f"{sends['ticks']} ticks, {per:.4f} a record"
            )
        else:
            print("  process CPU: not read on this host")

    for error in errors:
        print(f"ERROR {error}", file=sys.stderr)
    if void:
        for why in void:
            print(f"VOID: {why}")
        print("VOID: nothing is derived from this attempt")
        return 1
    if longest is None:
        print("no first silence or gap was measured", file=sys.stderr)
        return 1
    missed = math.ceil(longest / NS) + PROGRESS_INTERVAL_S
    print(
        f"PROGRESS_MISSED by the rule = max(longest first silence, longest later gap) "
        f"+ PROGRESS_INTERVAL = ceil({longest / NS:.3f} s) + {PROGRESS_INTERVAL_S} s = {missed} s"
    )
    # A sample that was not answered is reported above and derives nothing.
    # Past the gates it does not fail the summary.
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
