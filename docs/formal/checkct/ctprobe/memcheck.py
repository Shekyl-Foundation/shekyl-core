#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Run the CA-2 taint probe under Memcheck: mark its operand buffer undefined through vgdb, and
fail on any conditional jump Memcheck attributes to it (CRYPTO_AUDIT.md §2.2).

After shekyl-prism's barrier audit check 3. The planted `control` must be reported, or the check is
void (rule 47: a gate shows its instrument sees the thing it looks for).

Usage: memcheck.py PROBE [--ops square,mul,...] [--outdir DIR]
  PROBE   the built `ct-probe` binary (cargo build --release in this directory)
  --ops   default: square,mul,invert,sqrt,sub (the field's batch loops; the per-PR set). The divisor
          path is divisor-selene,divisor-helios (about an hour; release and toolchain-bump tier).
Exit: 0 every op clean and the control detected; 1 an op reported a jump; 2 the check is void.
"""
import argparse
import re
import select
import subprocess
import sys
import tempfile
from pathlib import Path

REPORT = "Conditional jump or move depends on uninitialised value"


def one(probe, variant, op, tmp):
    prefix = f"--vgdb-prefix={tmp}/vgdb"
    resume = Path(tmp) / "resume"
    resume.unlink(missing_ok=True)
    cmd = ["valgrind", "--tool=memcheck", "--error-exitcode=93", "--track-origins=yes",
           "--vgdb-poll=1000", prefix, probe, variant, op, str(resume)]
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
    where = sorted(set(re.findall(REPORT + r"\(s\)\n==\d+==\s+at 0x[0-9A-F]+: .*?\(([\w./-]+:\d+)\)", err)))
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
            if rc != 0:
                bad += 1
                print(err[-4000:])
    print("FAIL: a conditional jump depends on a tainted operand" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
