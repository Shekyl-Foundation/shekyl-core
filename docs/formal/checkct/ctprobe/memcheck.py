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

Only jumps are reviewed. Every error context Memcheck counts (its ERROR SUMMARY) is read, and any
other kind (a tainted value used as an address, an invalid read) fails every op.

After shekyl-prism's barrier audit check 3. The planted `control` must be reported, or the check is
void (rule 47: a gate shows its instrument sees the thing it looks for).

Usage: memcheck.py PROBE [--ops square,mul,...] [--outdir DIR]
  PROBE   the built `ct-probe` binary (cargo build --release in this directory)
  --ops   default: square,mul,invert,sqrt,sub (the field's batch loops; the per-PR set). The divisor
          path is divisor-selene,divisor-helios (release and toolchain-bump tier).
Exit: 0 every op clean and the control detected; 1 an op reported an unreviewed jump or any other
Memcheck error; 2 the check is void (its self-test failed, or the control went undetected).
"""
import argparse
import re
import select
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import ct_branch_gate as gate  # noqa: E402

REPORT = "Conditional jump or move depends on uninitialised value"
REVIEWED = Path(__file__).resolve().parent / "memcheck-reviewed.tsv"
# The ops whose reports are read against REVIEWED; every other op must report none.
REVIEWED_OPS = ("divisor-selene", "divisor-helios")
FRAME = re.compile(r"^==\d+==\s+(?:at|by) 0x[0-9A-F]+: .* \((/[^()]*:\d+)\)$")
# Memcheck's count of the distinct error contexts it found, every kind.
SUMMARY = re.compile(r"^==\d+== ERROR SUMMARY: \d+ errors? from (\d+) contexts?", re.M)
# Printed when Memcheck stops printing errors (past its different- or total-error limit).
STOPPED = "I'm not reporting any more"
# Memcheck's exit code on any error (`--error-exitcode`).
ERROR_EXIT = 93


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
    # --error-limit=no: Helios's divisor path has more than Memcheck's default 1,000 distinct
    # contexts (fiat-crypto's overflow checks, inlined at each call site), and a run that stops
    # printing them can't be read.
    cmd = ["valgrind", "--tool=memcheck", f"--error-exitcode={ERROR_EXIT}", "--track-origins=yes",
           "--error-limit=no", "--fullpath-after=", "--vgdb-poll=1000", prefix, probe, variant, op, str(resume)]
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


def problems(op, rc, err, reviewed):
    """Why one op's run fails, read from its exit code and Memcheck's stderr; an empty list passes.

    Every error context Memcheck counted is accounted for: each must be a conditional jump, so a
    use of a tainted value as an address or an invalid read fails even beside reviewed jumps. A
    field op passes with no context at all; a divisor op when each jump is on a reviewed line."""
    summary = SUMMARY.findall(err)
    if not summary or STOPPED in err:
        return ["Memcheck printed no ERROR SUMMARY or stopped printing errors: its reports can't all be read"]
    contexts, jumps = int(summary[-1]), err.count(REPORT)
    if rc not in (0, ERROR_EXIT) or (rc == ERROR_EXIT) != (contexts > 0):
        return [f"the run did not finish as Memcheck reports: rc={rc}, {contexts} error context(s)"]
    found = []
    if contexts != jumps:
        found.append(f"Memcheck counted {contexts} error context(s), {jumps} of them conditional jumps: "
                     "every other kind fails")
    if op not in REVIEWED_OPS:
        if jumps:
            found.append(f"{jumps} conditional jump report(s), and a field op must report none")
        return found
    found += [f"UNREVIEWED {k or 'no enforcing subject frame'} {h or ''}"
              for k, h in report_keys(err) if k is None or h not in reviewed.get(k, {})]
    return found


def selftest():
    """`problems` on canned Memcheck stderr, before it judges a real run (rule 47)."""
    reviewed_frame = f"{ROOT}/rust/shekyl-ec-divisors/src/lib.rs:480"
    text = gate.source_line(reviewed_frame)
    if text is None:
        print(f"selftest: {reviewed_frame} can't be read")
        return False
    reviewed = {gate.short(reviewed_frame): {gate.line_hash(text): "selftest"}}

    def stderr(*blocks, contexts=None, tail=""):
        body = "".join(blocks)
        n = len(blocks) if contexts is None else contexts
        return (f"==1== Memcheck, a memory error detector\n==1== \n{body}{tail}"
                f"==1== ERROR SUMMARY: {7 * n} errors from {n} contexts (suppressed: 0 from 0)\n")

    jump = (f"==1== {REPORT}(s)\n==1==    at 0x1: <shekyl_ec_divisors::ScalarDecomposition<F>>::new ({reviewed_frame})\n"
            "==1==    by 0x2: ct_probe::main (/p/main.rs:158)\n==1==  Uninitialised value was created by a client request\n"
            "==1==    at 0x3: statx (statx.c:28)\n==1== \n")
    unreviewed_jump = jump.replace("lib.rs:480", "lib.rs:409")
    address = (f"==1== Use of uninitialised value of size 8\n==1==    at 0x4: <shekyl_ec_divisors::Poly<F>>::mul ({reviewed_frame})\n"
               "==1==  Uninitialised value was created by a client request\n==1==    at 0x3: statx (statx.c:28)\n==1== \n")
    invalid_read = ("==1== Invalid read of size 4\n==1==    at 0x5: ct_probe::main (/p/main.rs:160)\n"
                    "==1==  Address 0x0 is not stack'd, malloc'd or (recently) free'd\n==1== \n")
    cases = [
        ("a divisor op's reviewed jump passes", "divisor-selene", ERROR_EXIT, stderr(jump), True),
        ("a divisor op's unreviewed jump fails", "divisor-selene", ERROR_EXIT, stderr(unreviewed_jump), False),
        ("an address use and an invalid read beside a reviewed jump fail", "divisor-helios", ERROR_EXIT,
         stderr(jump, address, invalid_read), False),
        ("an address use alone fails a divisor op", "divisor-helios", ERROR_EXIT, stderr(address), False),
        ("a context the text doesn't show fails", "divisor-selene", ERROR_EXIT, stderr(jump, contexts=2), False),
        ("a field op with no error passes", "square", 0, stderr(), True),
        ("a field op's jump fails", "square", ERROR_EXIT, stderr(jump), False),
        ("a field op's address use fails", "mul", ERROR_EXIT, stderr(address), False),
        ("errors Memcheck stopped printing fail", "divisor-selene", ERROR_EXIT,
         stderr(jump, tail=f"==1== More than 1000 different errors detected.  {STOPPED}.\n"), False),
        ("a run with no ERROR SUMMARY fails", "square", 0, "==1== Memcheck, a memory error detector\n", False),
        ("an exit code Memcheck didn't give fails", "square", 1, stderr(), False),
    ]
    ok = True
    for name, op, rc, err, passes in cases:
        right = (not problems(op, rc, err, reviewed)) == passes
        ok &= right
        print(f"selftest: {name}: {'as required' if right else 'WRONG'}")
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("probe")
    ap.add_argument("--ops", default="square,mul,invert,sqrt,sub")
    ap.add_argument("--outdir")
    a = ap.parse_args()
    if not selftest():
        print("the classifier's self-test failed, so the check is void")
        return 2
    outdir = Path(a.outdir) if a.outdir else None
    if outdir:
        outdir.mkdir(parents=True, exist_ok=True)
    bad = 0
    reviewed = gate.load_one(REVIEWED)
    with tempfile.TemporaryDirectory() as tmp:
        rc, jumps, _, err = one(a.probe, "control", "square", tmp)
        if outdir:
            (outdir / "memcheck-control.stderr.txt").write_text(err)
        if not (rc == ERROR_EXIT and jumps > 0):
            print(f"control: rc={rc} reports={jumps}: MISSED, so the check is void")
            print(err[-3000:])
            return 2
        print(f"control: rc={rc} reports={jumps}: detected")
        for op in a.ops.split(","):
            rc, jumps, where, err = one(a.probe, "field", op, tmp)
            if outdir:
                (outdir / f"memcheck-field-{op}.stderr.txt").write_text(err)
            print(f"field {op:<14} rc={rc} conditional-jump reports={jumps} lines={where[:12]}")
            found = problems(op, rc, err, reviewed)
            for problem in found:
                print(f"  {problem}")
            if found:
                bad += 1
                print(err[-4000:])
            elif op in REVIEWED_OPS:
                print(f"  every report is a jump on a reviewed line ({REVIEWED.name})")
    print("FAIL: a tainted operand reached a jump or an address Memcheck reported" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
