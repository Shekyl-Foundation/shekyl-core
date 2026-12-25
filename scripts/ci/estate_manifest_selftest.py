#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The estate manifest gate's self-test.

This file is not an estate copy. Consumers do not carry it. The gate's
``--selftest`` loads it, and the planted failures run against that gate.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

from check_estate_manifest import (
    COMPANIONS,
    CT_BARRIER,
    ESTATE_KEY,
    ESTATE_NAME,
    FIXED,
    MANIFEST,
    RULES,
    Elsewhere,
    FixedCopy,
    ManifestRow,
    collect_fixed,
    parse_rows,
    read_text,
)


def run(root: str, script: str) -> int:
    ok = True
    me = os.path.abspath(script)

    def note(name: str, passed: bool) -> None:
        nonlocal ok
        print(f"selftest: {name}: {'as required' if passed else 'WRONG'}")
        ok = ok and passed

    def refused(name: str, call, needle: str) -> None:
        try:
            call()
        except SystemExit as exc:
            note(name, needle in str(exc))
            return
        note(name, False)

    note(
        "the fixed sets are the barrier, and the estate is not one of them",
        ESTATE_KEY not in FIXED and FIXED.get(CT_BARRIER.key) is CT_BARRIER,
    )
    refused("a fixed set registered twice", lambda: collect_fixed(CT_BARRIER, CT_BARRIER), "already registered")
    refused(
        "a fixed set named estate",
        lambda: FixedCopy(
            key=ESTATE_KEY, noun="estate", manifest_rel="M", header="#\n", subdir="d", files=("a",),
        ),
        "estate set's name",
    )
    refused(
        "a fixed set with no files",
        lambda: FixedCopy(
            key="empty", noun="empty", manifest_rel="M", header="#\n", subdir="d", files=(),
        ),
        "missing files",
    )
    refused(
        "a fixed member that leaves the set root",
        lambda: FixedCopy(
            key="out", noun="out", manifest_rel="M", header="#\n", subdir="d", files=("../a",),
        ),
        "set root",
    )
    refused(
        "a fixed member listed twice",
        lambda: FixedCopy(
            key="twice", noun="twice", manifest_rel="M", header="#\n", subdir="d", files=("a", "a"),
        ),
        "lists a twice",
    )
    refused(
        "a manifest row whose repos list is empty",
        lambda: ManifestRow("ab", ()),
        "no list means required everywhere",
    )
    refused(
        "an elsewhere clause with nothing listed",
        lambda: Elsewhere(0, 0),
        "listed must be at least one",
    )
    refused(
        "an elsewhere clause that holds more than it lists",
        lambda: Elsewhere(1, 2),
        "held must sit within listed",
    )
    estate_fix, barrier_fix = ESTATE_NAME.fix_write(), CT_BARRIER.name().fix_write()
    note(
        "the default set omits --set, and the barrier names itself",
        "--set" not in estate_fix
        and "estate edit" in estate_fix
        and "--set ct-barrier" in barrier_fix
        and "barrier edit" in barrier_fix,
    )

    def run(directory: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, me, "--root", directory, *args],
            capture_output=True,
            text=True,
        )

    def flip(path: str) -> None:
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[-2] ^= 0x01
        with open(path, "wb") as fh:
            fh.write(bytes(data))

    def canonical_cycle(
        repo: str, args: tuple[str, ...], absent: str, clean: str, edited: str, edit_rel: str,
    ) -> None:
        steps = [(absent, run(repo, *args).returncode != 0)]
        run(repo, *args, "--write")
        steps.append((clean, run(repo, *args).returncode == 0))
        with open(os.path.join(repo, edit_rel), "a", encoding="utf-8") as fh:
            fh.write("x")
        steps.append((edited, run(repo, *args).returncode != 0))
        run(repo, *args, "--write")
        for name, passed in steps:
            note(name, passed)

    with tempfile.TemporaryDirectory() as temporary:
        core, consumer = os.path.join(temporary, "core"), os.path.join(temporary, "cons")
        for directory in (core, consumer):
            os.makedirs(os.path.join(directory, RULES))
            os.makedirs(os.path.join(directory, "scripts/ci"))
        for index in range(6):
            body = (
                "---\ndescription: d\nalwaysApply: true\nscope: estate\n"
                "repos: [core, gui, prism]\n---\n"
                f"# rule {index}\n"
            )
            with open(os.path.join(core, RULES, f"0{index}-r.mdc"), "w", encoding="utf-8") as fh:
                fh.write(body)
        with open(os.path.join(core, RULES, "106-core-only.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: core\n---\n")
        # A rule that leaves prism out, and a rule with no repos line.
        with open(os.path.join(core, RULES, "06-gui.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: estate\nrepos: [core, gui]\n---\n# for the GUI\n")
        with open(os.path.join(core, RULES, "08-bare.mdc"), "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nscope: estate\n---\n# no list\n")
        for path in COMPANIONS:
            with open(os.path.join(core, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        canonical_cycle(
            core, (),
            "core: no manifest",
            "core: manifest written, clean",
            "core: estate edited without --write",
            os.path.join(RULES, "03-r.mdc"),
        )
        manifest_path = os.path.join(core, MANIFEST)
        clean_manifest = read_text(manifest_path)
        with open(manifest_path, "w", encoding="utf-8") as fh:
            fh.write(clean_manifest.replace("  core,gui,prism\n", "  core,gui\n", 1))
        list_drift = run(core)
        note(
            "core: a repos list that disagrees with the file names the file",
            list_drift.returncode != 0
            and f"{RULES}/00-r.mdc" in list_drift.stdout
            and "manifest repos core,gui" in list_drift.stdout
            and "file repos core,gui,prism" in list_drift.stdout,
        )
        run(core, "--write")
        manifest_copy = os.path.join(temporary, "manifest")
        prism = ("--repo", "prism")
        shutil.copy(os.path.join(core, MANIFEST), manifest_copy)
        rows = parse_rows(read_text(manifest_copy))
        for path in rows:
            dest = os.path.join(consumer, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(os.path.join(core, path), dest)
        note(
            "core: a rule's row carries its list, and a companion's and a bare rule's none",
            rows[f"{RULES}/06-gui.mdc"].repos == ("core", "gui")
            and rows[f"{RULES}/08-bare.mdc"].repos is None
            and all(rows[path].repos is None for path in COMPANIONS),
        )

        def refuse_repos(name: str, repos_body: str, needle: str) -> None:
            path = os.path.join(core, RULES, "09-block.mdc")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"---\ndescription: d\nscope: estate\n{repos_body}\n---\n")
            outcome = run(core)
            note(name, outcome.returncode != 0 and needle in outcome.stdout + outcome.stderr)
            os.remove(path)

        refuse_repos(
            "core: a repos list this script cannot read",
            "repos:\n  - core",
            "repos must be one line",
        )
        refuse_repos(
            "core: a second repos key in another form",
            "repos: [core, gui, prism]\nrepos:\n  - gui",
            "repos must be one line",
        )
        refuse_repos(
            "core: a repos name repeated",
            "repos: [core, core]",
            "distinct repository names",
        )
        refuse_repos(
            "core: an empty repos list",
            "repos: []",
            "distinct repository names",
        )
        refuse_repos(
            "core: a repos name that is not a slug",
            "repos: [core, GUI]",
            "distinct repository names",
        )
        gui_rule = os.path.join(consumer, RULES, "06-gui.mdc")
        bare_rule = os.path.join(consumer, RULES, "08-bare.mdc")
        exact = run(consumer, *prism, "--against", manifest_copy)
        note(
            "consumer: exact copies, the other repository's rule among them",
            exact.returncode == 0 and "1 held here and exact, 0 not held" in exact.stdout,
        )
        flip(gui_rule)
        note(
            "consumer: one-byte edit in a rule for another repository",
            run(consumer, *prism, "--against", manifest_copy).returncode != 0,
        )
        os.remove(gui_rule)
        absent = run(consumer, *prism, "--against", manifest_copy)
        note(
            "consumer: a rule for another repository not held",
            absent.returncode == 0 and "0 held here and exact, 1 not held" in absent.stdout,
        )
        note(
            "consumer: the repository that rule is for must hold it",
            run(consumer, "--repo", "gui", "--against", manifest_copy).returncode != 0,
        )
        os.remove(bare_rule)
        note("consumer: a rule with no list missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "08-bare.mdc"), bare_rule)
        companion = os.path.join(consumer, COMPANIONS[0])
        os.remove(companion)
        note("consumer: a companion missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, COMPANIONS[0]), companion)
        note("consumer: clean again", run(consumer, *prism, "--against", manifest_copy).returncode == 0)
        unsaid = run(consumer, "--against", manifest_copy)
        note("consumer: no repository named", unsaid.returncode != 0 and "needs --repo" in unsaid.stdout)
        unknown = run(consumer, "--repo", "prsim", "--against", manifest_copy)
        note(
            "consumer: a repository no row lists",
            unknown.returncode != 0 and "no row of" in unknown.stdout,
        )
        # Every rule moved to another repository: the companions and the
        # bare rule alone are not a check of this one.
        emptied = os.path.join(temporary, "emptied")
        with open(emptied, "w", encoding="utf-8") as fh:
            fh.write(read_text(manifest_copy).replace("  core,gui,prism\n", "  core,gui\n") + "0" * 64 + "  x.mdc  prism\n")
        hollow = run(consumer, *prism, "--against", emptied)
        note(
            "consumer: a manifest that requires almost nothing of it",
            hollow.returncode != 0 and "would describe nothing" in hollow.stdout,
        )
        note(
            "the barrier's set given a repository",
            run(consumer, "--repo", "prism", "--set", CT_BARRIER.key, "--against", manifest_copy).returncode != 0,
        )
        target = os.path.join(consumer, RULES, "02-r.mdc")
        flip(target)
        note("consumer: one-byte edit in a copy", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "02-r.mdc"), target)
        os.remove(os.path.join(consumer, RULES, "04-r.mdc"))
        note("consumer: a copy missing", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        shutil.copy(os.path.join(core, RULES, "04-r.mdc"), os.path.join(consumer, RULES, "04-r.mdc"))
        stray = os.path.join(consumer, RULES, "07-stray.mdc")
        with open(stray, "w", encoding="utf-8") as fh:
            fh.write("---\ndescription: d\nalwaysApply: true\nscope: estate\nrepos: [gui]\n---\n")
        note("consumer: an estate file core does not have", run(consumer, *prism, "--against", manifest_copy).returncode != 0)
        os.remove(stray)
        note("consumer: clean once the stray file is gone", run(consumer, *prism, "--against", manifest_copy).returncode == 0)

        crate = os.path.join(core, CT_BARRIER.subdir)
        os.makedirs(os.path.join(crate, "src"))
        for path in CT_BARRIER.files:
            with open(os.path.join(crate, path), "w", encoding="utf-8") as fh:
                fh.write(f"stand-in for {path}\n")
        barrier = ("--set", CT_BARRIER.key)
        canonical_cycle(
            core, barrier,
            "ct-barrier core: no manifest",
            "ct-barrier core: manifest written, clean",
            "ct-barrier core: edited without --write",
            os.path.join(CT_BARRIER.subdir, "src/lib.rs"),
        )
        barrier_manifest = os.path.join(temporary, "ct-manifest")
        copy = os.path.join(temporary, "copy")
        shutil.copy(os.path.join(crate, CT_BARRIER.manifest_rel), barrier_manifest)
        os.makedirs(os.path.join(copy, "src"))
        for path in CT_BARRIER.files:
            shutil.copy(os.path.join(crate, path), os.path.join(copy, path))
        note("ct-barrier consumer: exact copy", run(copy, *barrier, "--against", barrier_manifest).returncode == 0)
        with_list = os.path.join(temporary, "barrier-with-repos")
        rewritten = []
        added = False
        for line in read_text(barrier_manifest).splitlines(True):
            if not added and line and not line.startswith("#"):
                line = line.rstrip("\n") + "  core\n"
                added = True
            rewritten.append(line)
        with open(with_list, "w", encoding="utf-8") as fh:
            fh.write("".join(rewritten))
        listed_set = run(copy, *barrier, "--against", with_list)
        note(
            "ct-barrier consumer: a repos list on a fixed set",
            listed_set.returncode != 0 and "gives a repos list" in listed_set.stdout,
        )
        flip(os.path.join(copy, "AUDIT.md"))
        note(
            "ct-barrier consumer: one edited file",
            run(copy, *barrier, "--against", barrier_manifest).returncode != 0,
        )
        shutil.copy(os.path.join(crate, "AUDIT.md"), os.path.join(copy, "AUDIT.md"))
        os.remove(os.path.join(copy, "LICENSE"))
        note(
            "ct-barrier consumer: a file missing",
            run(copy, *barrier, "--against", barrier_manifest).returncode != 0,
        )
        foreign_barrier = run(copy, *barrier, "--against", manifest_copy)
        note(
            "ct-barrier consumer: the estate manifest given",
            foreign_barrier.returncode != 0 and "not shekyl-core's barrier manifest" in foreign_barrier.stdout,
        )
        tiny = os.path.join(temporary, "tiny-manifest")
        with open(tiny, "w", encoding="utf-8") as fh:
            fh.write("# not a manifest\n")
        under_floor = run(consumer, *prism, "--against", tiny)
        note(
            "estate consumer: under the manifest floor",
            under_floor.returncode != 0 and "lists 0 files" in under_floor.stdout,
        )
        barrier_as_estate = run(consumer, *prism, "--against", barrier_manifest)
        note(
            "estate consumer: the barrier manifest given",
            barrier_as_estate.returncode != 0 and "lists 3 files" in barrier_as_estate.stdout,
        )
        with open(manifest_copy, encoding="utf-8") as fh:
            kept = [line for line in fh if "check_rule_scope.py" not in line]
        omitted = os.path.join(temporary, "omitted-companion")
        with open(omitted, "w", encoding="utf-8") as fh:
            fh.writelines(kept)
        omitted_run = run(consumer, *prism, "--against", omitted)
        note(
            "estate consumer: a companion omitted",
            omitted_run.returncode != 0
            and "omits" in omitted_run.stdout
            and "check_rule_scope.py" in omitted_run.stdout,
        )
    return 0 if ok else 1

