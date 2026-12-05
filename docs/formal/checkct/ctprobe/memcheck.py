#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Run the CA-2 taint probe under Memcheck: mark its operand buffer undefined through vgdb, and
fail on any conditional jump Memcheck attributes to it (CRYPTO_AUDIT.md §2.2).

The field's ops must report no jump. The divisor path's validity exits and never-taken checks
(the zero-scalar and identity refusals, the degree-bound fault, overflow checks on bounded counts)
do branch on the scalar, so a divisor op passes when every jump it reports sits on a line reviewed
in `memcheck-reviewed.tsv`: KEY<TAB>LINEHASH<TAB>REASON, keyed as the branch gate keys a line
(`scripts/ci/ct_branch_gate.py`), at the jump's innermost frame in an enforcing gate subject, so
std and `subtle` are judged by their caller. A moved or edited line fails until it is read again.

After shekyl-prism's barrier audit check 3. The planted `control` must be reported, or the check is
void (rule 47: a gate shows its instrument sees the thing it looks for).

Usage: memcheck.py PROBE [--ops square,mul,...] [--outdir DIR]
  PROBE   the built `ct-probe` binary (cargo build --release in this directory)
  --ops   default: square,mul,invert,sqrt,sub (the field's batch loops; the per-PR set). The divisor
          path is divisor-selene,divisor-helios (release and toolchain-bump tier).
Exit: 0 every op clean and the control detected; 1 an op reported an unreviewed jump; 2 the check
is void.
"""
import argparse
import re
import select
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "scripts" / "ci"))
import ct_branch_gate as gate  # noqa: E402

REPORT = "Conditional jump or move depends on uninitialised value"
REVIEWED = Path(__file__).resolve().parent / "memcheck-reviewed.tsv"
# The ops whose reports are read against REVIEWED; every other op must report none.
REVIEWED_OPS = ("divisor-selene", "divisor-helios")
FRAME = re.compile(r"^==\d+==\s+(?:at|by) 0x[0-9A-F]+: .* \((/[^()]*:\d+)\)$")


def report_keys(err):
    """Each Memcheck jump report's (key, line hash), at its innermost frame in an enforcing gate
    subject; (None, None) for a report with no such frame."""
    enforcing = [s.pattern for s in gate.SUBJECTS.values() if s.role != gate.Role.CALLER]
    keys = []
    for block in err.split(REPORT)[1:]:
        found = (None, None)
        for line in block.split("\n")[1:]:
            # The stack ends at the blank line, or where --track-origins starts the origin's.
            if not line.startswith("==") or line.split("==", 2)[-1].strip() == "" or "value was created" in line:
                break
            m = FRAME.match(line)
            if m and any(p.search(m[1]) for p in enforcing):
                text = gate.source_line(m[1])
                found = (gate.short(m[1]), gate.line_hash(text) if text is not None else "no-source")
                break
        keys.append(found)
    return keys


def one(probe, variant, op, tmp):
    prefix = f"--vgdb-prefix={tmp}/vgdb"
    resume = Path(tmp) / "resume"
    resume.unlink(missing_ok=True)
    cmd = ["valgrind", "--tool=memcheck", "--error-exitcode=93", "--track-origins=yes",
           "--fullpath-after=", "--vgdb-poll=1000", prefix, probe, variant, op, str(resume)]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            if not select.select([proc.stdout], [], [], 120)[0]:
                raise ValueError("the probe did not announce its buffer")
            ready = proc.stdout.readline().strip()
            m = re.fullmatch(r"(0x[0-9a-f]+) (\d+)", ready)
            if not m:
                raise ValueError(f"unexpected announcement {ready!r}")
            addr, n = m[1], int(m[2])
            monitor = ["vgdb", prefix, f"--pid={proc.pid}", "--cmd-time-out=10", "--max-invoke-ms=0"]
            marked = subprocess.run([*monitor, "-c", f"make_memory undefined {addr} {n}",
                                     "-c", f"get_vbits {addr} {n}"], capture_output=True, text=True, timeout=60)
            if marked.returncode:
                raise ValueError(f"vgdb failed: {marked.stderr}")
            vbits = re.findall(r"\b[0-9a-f]{8}\b", marked.stdout)
            if "".join(vbits) != "ff" * n:
                raise ValueError(f"Memcheck did not mark all {n} bytes ({len(vbits) * 4} reported)")
            resume.touch()
            _, err = proc.communicate(timeout=7200)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    jumps = err.count(REPORT)
    where = sorted(set(gate.short(p) for p in re.findall(
        REPORT + r"\(s\)\n==\d+==\s+at 0x[0-9A-F]+: .*?\(([^()]+:\d+)\)", err)))
    return proc.returncode, jumps, where, err


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("probe")
    ap.add_argument("--ops", default="square,mul,invert,sqrt,sub")
    ap.add_argument("--outdir")
    a = ap.parse_args()
    outdir = Path(a.outdir) if a.outdir else None
    if outdir:
        outdir.mkdir(parents=True, exist_ok=True)
    bad = 0
    reviewed = gate.load_one(REVIEWED)
    with tempfile.TemporaryDirectory() as tmp:
        rc, jumps, _, err = one(a.probe, "control", "square", tmp)
        if outdir:
            (outdir / "memcheck-control.stderr.txt").write_text(err)
        if not (rc == 93 and jumps > 0):
            print(f"control: rc={rc} reports={jumps}: MISSED, so the check is void")
            print(err[-3000:])
            return 2
        print(f"control: rc={rc} reports={jumps}: detected")
        for op in a.ops.split(","):
            rc, jumps, where, err = one(a.probe, "field", op, tmp)
            if outdir:
                (outdir / f"memcheck-field-{op}.stderr.txt").write_text(err)
            print(f"field {op:<14} rc={rc} conditional-jump reports={jumps} lines={where[:12]}")
            if rc not in (0, 93) or (rc == 93) != (jumps > 0):
                bad += 1
                print(f"  the run did not finish as Memcheck reports: rc={rc}, {jumps} report(s)")
                print(err[-4000:])
                continue
            if op not in REVIEWED_OPS:
                if jumps:
                    bad += 1
                    print(err[-4000:])
                continue
            unreviewed = [(k, h) for k, h in report_keys(err) if k is None or h not in reviewed.get(k, {})]
            for k, h in unreviewed:
                print(f"  UNREVIEWED {k or 'no enforcing subject frame'} {h or ''}")
            if unreviewed:
                bad += 1
            else:
                print(f"  every report is on a reviewed line ({REVIEWED.name})")
    print("FAIL: a conditional jump depends on a tainted operand" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
