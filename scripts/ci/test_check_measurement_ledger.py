#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Self-test for the measurement-ledger gate. Each scenario builds its own
# repository, so a case does not depend on commits an earlier case happened
# to leave behind. A control constant stays green beside every red one.

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import check_measurement_ledger as gate

# Git exports GIT_DIR and its kin into hooks. A throwaway repository built
# here must not inherit them, or `git init --bare` and `git config` act on the
# caller's real repository (a pre-push hook's run once made it bare and gave
# it a test author, 2026-11-15). Git finds a repository from the working
# directory without them.
for _name in [_k for _k in os.environ if _k.startswith("GIT_")]:
    del os.environ[_name]

LEDGER = gate.LEDGER
HEADER = gate.REV_SOURCE_HEADER
TRACKED = "| Id | Benchmark |\n| --- | --- |\n| **BA-T1** | a |\n| **BA-T2** | b |\n"
# Every constant that is not current names its disposition. The fixtures
# retire theirs: `replaced_by` reads no other file, so a scenario about
# something else does not have to build a run sheet or a forge plan.
DISPOSED = 'disposition = "retire"\nreplaced_by = "the selftest names its replacement"\n'
CARRIER = 'carrier = "BA-T1 floor re-run, owed"\n' + DISPOSED
SENTENCE = "selftest: cost effect noted"


class StubGraph:
    """A crate graph for the throwaway trees, in `Workspace`'s shape: crate
    directories (repository-relative, trailing slash) and the edges between
    them. Every scenario reads `GRAPH`; the crypto-closure scenario plants
    its own."""

    def __init__(self, crates: dict[str, str] | None = None, links: dict[str, set[str]] | None = None) -> None:
        self.crates = crates or {}          # directory -> package name
        self.links = links or {}            # directory -> directories it links
        self.dir_of = {name: d for d, name in self.crates.items()}

    def crate_dir(self, path: str) -> str | None:
        best = None
        for d in self.crates:
            if (path.rstrip("/") + "/").startswith(d) and (best is None or len(d) > len(best)):
                best = d
        return best

    def linked_closure(self, dirs: set[str]) -> dict[str, str]:
        out, todo = {}, list(dirs)
        while todo:
            d = todo.pop()
            if d not in out:
                out[d] = self.crates[d]
                todo.extend(self.links.get(d, ()))
        return out


GRAPH = StubGraph()
gate.load_crate_graph = lambda root: GRAPH


class Results:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passed = 0

    def expect(
        self, root: Path, text: str, want: int, why: str, says: str = "",
        *, absent: tuple[str, ...] = (),
    ) -> None:
        code, out = verdict(root, text)
        leaked = [item for item in absent if item in out]
        if code != want or (says and says not in out) or leaked:
            wanted = f"exit {want}"
            if says:
                wanted += f" naming {says!r}"
            if leaked:
                wanted += f" without {leaked!r}"
            self.failures.append(f"{why}: wanted {wanted}, got {code}\n{out}")
        else:
            self.passed += 1

    def expect_code(self, root: Path, want: int, why: str) -> None:
        code = quiet(root)
        if code != want:
            self.failures.append(f"{why}: wanted exit {want}, got {code}")
        else:
            self.passed += 1


def sh(root: Path, *args: str, check: bool = True) -> str:
    # A fixture that borrows the developer's identity passes locally and
    # fails on a runner that has none.
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.invalid",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_SYSTEM=os.devnull,
    )
    completed = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, env=env
    )
    if check and completed.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {completed.stderr}")
    return completed.stdout.strip()


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def commit(root: Path, message: str, ledger: bool = False) -> str:
    # The ledger a case writes is worktree state. It is committed only when
    # the case asks, so HEAD^1 holds the ledger the retirement check reads.
    if ledger:
        sh(root, "add", "-A")
    else:
        sh(root, "add", "-A", "--", ".", f":(exclude){LEDGER}")
    sh(root, "commit", "-q", "-m", message, "--allow-empty")
    return sh(root, "rev-parse", "HEAD")


def path_set(set_id: str = "hot", spec: str = '["src/hot"]', body: str = "") -> str:
    return f'[[path_set]]\nid = "{set_id}"\nspec = {spec}\n{body}\n'


def heard(*oids: str) -> str:
    entries = ", ".join(
        f'{{ through = "{oid}", note = "{SENTENCE}" }}' for oid in oids
    )
    return f"stale_through = [{entries}]\n"


def cleared(oid: str, reason: str = "comment only; no code path changed") -> str:
    return f'cleared = [{{ through = "{oid}", reason = "{reason}" }}]\n'


def constant(
    name: str,
    status: str,
    rev: str = "",
    *,
    set_id: str = "hot",
    body: str = "",
    needle: str = "LIMIT = 4",
    defined: str = "src/consts.txt",
    measured: str = '["BA-T1"]',
    built: str | None = "compiler_built = true\n",
) -> str:
    text = (
        f'[[constant]]\nname = "{name}"\ndefined_in = "{defined}"\n'
        f'needle = "{needle}"\nmeasured_by = {measured}\nstatus = "{status}"\n'
        f'path_set = "{set_id}"\n' + (built or "")
    )
    if status != "unmeasured":
        text += (
            f'capture = "docs/benchmarks/cap.txt"\ncapture_rev = "{rev}"\n'
            f'rev_source = "{HEADER}"\n'
        )
    return text + body + "\n"


def estimated(
    name: str,
    *,
    set_id: str = "hot",
    body: str = "",
    captures: str = '["docs/benchmarks/cap.txt"]',
    estimate: str = '{ low = 40, high = 60, unit = "ms" }',
    basis: str = "24.8 ms before plus one 23.9 ms digest pass",
) -> str:
    return (
        f'[[constant]]\nname = "{name}"\ndefined_in = "src/consts.txt"\n'
        f'needle = "LIMIT = 4"\nmeasured_by = ["BA-T1"]\nstatus = "estimated"\n'
        f'path_set = "{set_id}"\ncompiler_built = true\n'
        f'estimate = {estimate}\nbasis = "{basis}"\n'
        f"basis_captures = {captures}\n{CARRIER}" + body + "\n"
    )


def retired(
    name: str,
    rev: str,
    *,
    measured: str = "67.2",
    verdict: str = "falsified",
    capture: str = "docs/benchmarks/cap.txt",
    estimate: str = '{ low = 40, high = 60, unit = "ms" }',
) -> str:
    return (
        f'[[retired_estimate]]\nname = "{name}"\nestimate = {estimate}\n'
        f'measured = {measured}\ncapture = "{capture}"\ncapture_rev = "{rev}"\n'
        f'verdict = "{verdict}"\n'
        'note = "The digest costs more inside the stream than alone."\n\n'
    )


def document(
    sets: str, rows: str, toolchain: str = "", toolchain_file: str = "toolchain.toml",
    *, preamble: str = "",
) -> str:
    return (
        f'tracked_set = "docs/design/TRACKED.md"\n'
        f'toolchain_file = "{toolchain_file}"\n\n'
        + preamble + toolchain + sets + rows
    )


def exempt_class(
    class_id: str = "shared-types", why: str | None = None, crates: tuple[str, ...] | None = None,
) -> str:
    """One `[crypto_exempt_class]` table. The default ceiling is every cost crate."""
    if why is None:
        why = "Reached through shared types. The measured path does not run these crates."
    names = gate.COST_CRATES if crates is None else crates
    listed = ", ".join(f'"{name}"' for name in names)
    return f'[crypto_exempt_class.{class_id}]\nwhy = "{why}"\ncrates = [{listed}]\n\n'


def exempt(reason: str, class_id: str = "shared-types") -> str:
    return f'crypto_exempt = {{ class = "{class_id}", reason = "{reason}" }}\n'


def verdict(root: Path, text: str) -> tuple[int, str]:
    write(root, LEDGER, text)
    return _run(root)


def _run(root: Path) -> tuple[int, str]:
    held = sys.stdout
    sys.stdout = buf = io.StringIO()
    try:
        code = gate.run(root)
    finally:
        sys.stdout = held
    return code, buf.getvalue()


def quiet(root: Path) -> int:
    code, _ = _run(root)
    return code


def init_tree(root: Path) -> dict[str, str]:
    """A capture at c1, then one commit on a path nobody budgets."""
    sh(root, "init", "-q", "-b", "main")
    write(root, "src/consts.txt", "LIMIT = 4\n")
    write(root, "src/hot/a.rs", "fn a() {}\n")
    write(root, "src/cold/b.rs", "fn b() {}\n")
    write(root, "toolchain.toml", 'channel = "1.0"\n')
    write(root, "docs/design/TRACKED.md", TRACKED)
    c1 = commit(root, "c1: the measured tree")
    write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
    c1b = commit(root, "capture lands")
    write(root, "src/cold/b.rs", "fn b() { /* cold */ }\n")
    c2 = commit(root, "c2: touches a path nobody budgets")
    return {"c1": c1, "c1b": c1b, "c2": c2}


def stale_body(since: str) -> str:
    return f'stale_since = "{since}"\n{CARRIER}'


def scenario_current(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1 = rev["c1"]
        control = constant("control", "current", c1)
        results.expect(
            root, document(path_set(), control), 0,
            "control: an untouched hot path is current",
        )
        write(root, "src/hot/a.rs", "fn a() { /* slower */ }\n")
        c3 = commit(root, "c3: changes the hot path")
        results.expect(
            root, document(path_set(), control), 1,
            "a newer commit on a budgeted path fails a current constant",
            "c3: changes the hot path",
        )
        both = control + constant("cold", "current", c1, set_id="cold")
        sets = path_set() + path_set("cold", '["src/cold"]')
        results.expect(
            root, document(sets, both), 1,
            "the question is asked per path set", "c2: touches a path",
        )
        scoped = constant("scoped", "current", c1, set_id="docs")
        results.expect(
            root, document(path_set("docs", '["docs/design"]'), scoped), 0,
            "a path set that did not move after its capture is current",
        )
        results.expect(
            root, document(path_set(body=cleared(c3)), control), 0,
            "a cleared note through the newer commit is the review point",
        )
        results.expect(
            root, document(path_set(body=cleared(c3, "ok")), control), 1,
            "a cleared note without a sentence is refused", "says nothing",
        )
        both_notes = (
            f'cleared = [{{ through = "{c3}", reason = "comment only; no code path changed" }}, '
            f'{{ through = "{rev["c2"]}", reason = "moves the review point backwards" }}]\n'
        )
        results.expect(
            root, document(path_set(body=both_notes), control), 0,
            "cleared notes are a set: order does not matter",
        )
        results.expect(
            root, document(path_set(), constant("control", "current", "0" * 40)), 1,
            "an unknown revision is refused", "not a commit",
        )
        results.expect(
            root, document(path_set(spec='["src/gone"]'), constant("control", "current", c3)), 1,
            "a pathspec that matches no tracked file is refused",
            "matches no tracked file",
        )
        results.expect(
            root,
            document(path_set(), constant("control", "current", c3, needle="LIMIT = 5")),
            1, "a constant whose value changed is refused", "needle",
        )
        fresh = constant("control", "current", c3)
        results.expect(
            root, document(path_set(), fresh.replace('["BA-T1"]', '["BA-T9"]')), 1,
            "a measured_by id the tracked set does not define is refused", "BA-T9",
        )
        results.expect(
            root, document(path_set(), fresh + 'typo_key = "x"\n'), 1,
            "an unknown key is refused", "typo_key",
        )
        results.expect(
            root, document(path_set(), fresh + 'paths = ["src/hot"]\n'), 1,
            "pathspecs belong on the path set, not the constant", "paths",
        )
        results.expect(
            root, document(path_set(), fresh + fresh), 1,
            "a duplicate constant name is refused", "duplicate",
        )
        results.expect(
            root, document(path_set(body='cleared = "nope"\n'), fresh), 1,
            "a cleared value that is not a list of tables is a finding",
            "must be a list of tables",
        )
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c3}\nvalue=2\n")
        results.expect(
            root, document(path_set(spec='["src/hot", ":(exclude,glob)src/hot/*"]'), fresh), 0,
            "an exclude pathspec is not required to match a file on its own",
        )


def scenario_stale_and_comments(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1, c3 = rev["c1"], ""
        write(root, "src/hot/a.rs", "fn a() { /* slower */ }\n")
        c3 = commit(root, "c3: changes the hot path")
        stale = constant("control", "stale", c1, body=stale_body(c3))
        results.expect(
            root, document(path_set(body=heard(c3)), stale), 0,
            "a stale constant that has heard every commit passes", "stale: control",
        )
        results.expect(
            root, document(path_set(), stale), 1,
            "a stale path set with no stale_through is refused", "stale_through",
        )
        wrong = constant("control", "stale", c1, body=stale_body(rev["c2"]))
        results.expect(
            root, document(path_set(body=heard(rev["c2"])), wrong), 1,
            "stale_since must be a commit that touched the paths", "is not among",
        )
        no_carrier = constant("control", "stale", c1, body=f'stale_since = "{c3}"\ncarrier = ""\n')
        results.expect(
            root, document(path_set(body=heard(c3)), no_carrier), 1,
            "a stale constant without a carrier is refused", "carrier",
        )
        # Inverse: the capture moves forward to c3, and the constant still says stale.
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c3}\nvalue=2\n")
        commit(root, "a newer capture lands")
        cries = constant("control", "stale", c3, body=stale_body(c3))
        results.expect(
            root, document(path_set(body=heard(c3)), cries), 1,
            "stale with nothing newer is refused", "mark it current",
        )
        fresh = constant("control", "current", c3)
        results.expect(
            root, document(path_set(), fresh), 0,
            "a newer capture makes the constant current",
        )
        results.expect(
            root, document(path_set(), constant("control", "current", c1)), 1,
            "a ledger revision that disagrees with the capture header is refused",
            "disagrees with the revision",
        )
        unmeasured = constant(
            "placeholder", "unmeasured", body='carrier = "BA-T2 derives it on the floor"\n' + DISPOSED
        )
        results.expect(
            root, document(path_set() + path_set("other", '["src/cold"]'), fresh + unmeasured.replace(
                'path_set = "hot"', 'path_set = "other"'
            )), 0, "an unmeasured constant with a carrier passes",
        )
        bare = constant("placeholder", "unmeasured", body='carrier = ""\n')
        results.expect(
            root, document(path_set() + path_set("other", '["src/cold"]'), fresh + bare.replace(
                'path_set = "hot"', 'path_set = "other"'
            )), 1, "an unmeasured constant without a carrier is refused", "carrier",
        )
        claimed = constant(
            "placeholder", "unmeasured",
            body='carrier = "BA-T2 derives it"\ncapture = "x"\n',
        )
        results.expect(
            root, document(path_set() + path_set("other", '["src/cold"]'), fresh + claimed.replace(
                'path_set = "hot"', 'path_set = "other"'
            )), 1, "an unmeasured constant may not claim a capture", "capture",
        )
        # Cleared is not a way to retire staleness, and a stale constant does not read it.
        absorbed = path_set(body=heard(c3) + cleared(c3))
        results.expect(
            root, document(absorbed, cries), 1,
            "cleared on a path set with no current constant is refused",
            "read only by a current constant",
        )

        # The cries-wolf case rewrote the capture header to c3. These rows
        # quote c1, so the header has to agree with them again.
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        write(root, "src/k.rs", "// pub const K: u8 = 4;\npub const K: u8 = 5;\n")
        write(root, "src/k.h", "#define K_MAX  8   // bounds the thing\n")
        write(root, "src/mid.h", "int x; /* #define K_MAX  8 */\n#define OTHER 1\n")
        write(root, "src/k.py", "# IBD = 1.25\nIBD = 9\n")
        commit(root, "constants in source files")
        held = heard(c3)
        results.expect(
            root, document(path_set(body=held), constant(
                "control", "stale", c1, body=stale_body(c3),
                needle="pub const K: u8 = 4;", defined="src/k.rs",
            )), 1, "an old value that survives only in a line comment is refused",
            "only inside a comment",
        )
        results.expect(
            root, document(path_set(body=held), constant(
                "control", "stale", c1, body=stale_body(c3),
                needle="pub const K: u8 = 5;", defined="src/k.rs",
            )), 0, "the live definition is found beside its trailing comment",
        )
        results.expect(
            root, document(path_set(body=held), constant(
                "control", "stale", c1, body=stale_body(c3),
                needle="#define K_MAX  8", defined="src/k.h",
            )), 0, "a C #define is code",
        )
        results.expect(
            root, document(path_set(body=held), constant(
                "control", "stale", c1, body=stale_body(c3),
                needle="#define K_MAX  8", defined="src/mid.h",
            )), 1, "a needle that survives only in a mid-line block comment is refused",
            "only inside a comment",
        )
        results.expect(
            root, document(path_set(body=held), constant(
                "control", "stale", c1, body=stale_body(c3),
                needle="IBD = 1.25", defined="src/k.py",
            )), 1, "a hash-comment quotation is not the definition",
            "only inside a comment",
        )


def scenario_listening(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "src/hot/a_tests.rs", "fn t() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        c1 = commit(root, "c1: the measured tree")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        commit(root, "capture lands")
        write(root, "src/hot/a.rs", "fn a() { /* twice the work */ }\n")
        cause = commit(root, "cause: doubles the cost")
        body = stale_body(cause)
        stale = constant("control", "stale", c1, body=body)
        results.expect(
            root, document(path_set(body=heard(cause)), stale), 0,
            "control: a stale path set that has heard its cause passes",
        )
        for label, token in (
            ("HEAD", "HEAD"), ("a branch", "main"),
        ):
            results.expect(
                root, document(path_set(body=heard(token)), stale), 1,
                f"an entry naming {label} is not a commit id", "not a commit",
            )
        results.expect(
            root, document(
                path_set(body='stale_through = [{ note = "no commit named at all" }]\n'),
                stale,
            ), 1, "an entry with no commit is not a commit id", "not a commit",
        )
        results.expect(
            root, document(path_set(body=cleared("HEAD")), constant("control", "current", c1)), 1,
            "a cleared note naming HEAD cannot clear a current constant", "not a commit",
        )
        results.expect(
            root, document(path_set(body=heard(cause)), constant(
                "control", "stale", c1, body='stale_since = "HEAD"\n' + CARRIER
            )), 1, "stale_since naming HEAD is refused", "not a commit",
        )
        results.expect(
            root, document(path_set(body=heard(c1)), stale), 1,
            "a stale_through entry that does not cover the cause leaves it unheard",
            "cause: doubles the cost",
        )
        write(root, "src/hot/a.rs", "fn a() { /* four times the work */ }\n")
        again = commit(root, "again: doubles it once more")
        results.expect(
            root, document(path_set(body=heard(cause)), stale), 1,
            "a stale path set keeps listening for a later commit",
            "again: doubles it once more",
        )
        results.expect(
            root, document(path_set(body=heard(cause, again)), stale), 0,
            "advancing stale_through with a note clears the later commit",
        )
        results.expect(
            root, document(path_set(body=heard(again, cause)), stale), 0,
            "stale_through entries are a set: their order does not matter",
        )
        # Two constants, one path set, one acknowledgment.
        pair = stale + constant("sibling", "stale", c1, body=body)
        results.expect(
            root, document(path_set(body=heard(cause, again)), pair), 0,
            "two constants on one path set share one acknowledgment",
        )
        write(root, "src/hot/a.rs", "fn a() { /* shared */ }\n")
        commit(root, "shared: both constants hear this once")
        code, out = verdict(root, document(path_set(body=heard(cause, again)), pair))
        if code != 1 or "control:" not in out or "sibling:" not in out:
            results.failures.append(
                f"a shared path set names every constant that has not heard the commit, got {code}\n{out}"
            )
        else:
            results.passed += 1

        # A test file matched by an exclude does not move the path set.
        spec = '["src/hot", ":(exclude,glob)src/hot/*_tests.rs"]'
        write(root, "src/hot/a_tests.rs", "fn t() { /* not the cost */ }\n")
        commit(root, "tests: not budgeted")
        # The "shared" commit is still unheard. Hear it, then the test commit must not matter.
        # `shared` is HEAD~1 after the test commit. Hear every non-test commit explicitly.
        shared = sh(root, "rev-parse", "HEAD~1")
        results.expect(
            root, document(path_set(spec=spec, body=heard(cause, again, shared)), stale), 0,
            "a change matched only by an exclude pathspec is not a new cost",
        )
        write(root, "src/hot/a.rs", "fn a() { /* included */ }\n")
        commit(root, "included: the budgeted file moves")
        results.expect(
            root, document(path_set(spec=spec, body=heard(cause, again, shared)), stale), 1,
            "the same path set still hears a change to an included file",
            "included: the budgeted file moves",
        )

        # Parallel tips. Neither is an ancestor of the other.
        results.expect(
            root, document(path_set(body=heard(cause, again, shared)), constant(
                "control", "stale", c1, body=stale_body(sh(root, "rev-parse", "HEAD"))
            )), 1, "the included commit is the new cause once it is named",
            "have not been heard",
        )


def scenario_parallel_and_merge(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        c1 = commit(root, "c1: the measured tree")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        commit(root, "capture lands")
        write(root, "src/hot/a.rs", "fn a() { /* twice */ }\n")
        cause = commit(root, "cause: doubles the cost")
        body = stale_body(cause)
        sh(root, "checkout", "-q", "-b", "left")
        write(root, "src/hot/left.rs", "fn left() {}\n")
        left = commit(root, "left: one pull request")
        sh(root, "checkout", "-q", "-b", "right", cause)
        write(root, "src/hot/right.rs", "fn right() {}\n")
        right = commit(root, "right: another pull request")
        sh(root, "checkout", "-q", "main")
        sh(root, "merge", "-q", "--no-ff", "-m", "Merge pull request #1", "left")
        sh(root, "merge", "-q", "--no-ff", "-m", "Merge pull request #2", "right")
        stale = constant("control", "stale", c1, body=body)
        results.expect(
            root, document(path_set(body=heard(cause, left)), stale), 1,
            "acknowledging one of two parallel tips leaves the other unheard",
            "right: another pull request",
        )
        results.expect(
            root, document(path_set(body=heard(cause, left, right)), stale), 0,
            "both tips acknowledged, the merge is covered",
        )
        results.expect(
            root, document(path_set(body=heard(right, left)), stale), 0,
            "the two tips alone cover everything behind them",
        )
        # Mixed status on one path set: cleared advances only the current constant.
        tip = sh(root, "rev-parse", "HEAD")
        mixed_set = path_set(body=heard(cause, left, right) + cleared(tip))
        mixed = (
            constant("live", "current", c1)
            + constant("owed", "stale", c1, body=body)
        )
        results.expect(
            root, document(mixed_set, mixed), 0,
            "cleared does not retire the stale constant that shares the path set",
            "stale: owed",
        )

        write(root, "src/hot/a.rs", "fn a() { /* third */ }\n")
        third = commit(root, "third: the hot path moves under the new capture")
        owed3 = stale_body(third)
        sh(root, "checkout", "-q", "-b", "x")
        write(root, "src/hot/a.rs", "fn a() { /* x */ }\n")
        x = commit(root, "x: one side")
        sh(root, "checkout", "-q", "-b", "y", third)
        write(root, "src/hot/a.rs", "fn a() { /* y */ }\n")
        y = commit(root, "y: the other side")
        sh(root, "checkout", "-q", "main")
        sh(root, "merge", "-q", "--no-ff", "-m", "Merge pull request #3", "x")
        sh(root, "merge", "-q", "--no-ff", "--no-commit", "y", check=False)
        write(root, "src/hot/a.rs", "fn a() { /* neither: written in the merge */ }\n")
        resolved = commit(root, "Merge pull request #4, resolved by hand")
        cap = sh(root, "rev-parse", "HEAD")
        # The capture header must name `third` only if we use it. Use c1 and stay stale.
        results.expect(
            root, document(path_set(body=heard(third, x, y)), constant(
                "control", "stale", c1, body=owed3
            )), 1, "a merge that resolves a conflict on the path is its own change",
            "resolved by hand",
        )
        results.expect(
            root, document(path_set(body=heard(resolved)), constant(
                "control", "stale", c1, body=owed3
            )), 0, "acknowledging the hand-resolved merge clears it",
        )
        del cap


def scenario_retirement(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        c1 = commit(root, "c1: the measured tree")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        commit(root, "capture lands")
        write(root, "src/hot/a.rs", "fn a() { /* cause */ }\n")
        cause = commit(root, "cause: doubles the cost")
        stale = document(
            path_set(body=heard(cause)),
            constant("control", "stale", c1, body=stale_body(cause)),
        )
        write(root, LEDGER, stale)
        commit(root, "the ledger as the base branch holds it", ledger=True)
        commit(root, "the pull request's commit")
        tip = sh(root, "rev-parse", "HEAD")
        absorbed = document(
            path_set(body=cleared(tip)),
            constant("control", "current", c1),
        )
        results.expect(
            root, absorbed, 1,
            "stale to current without a capture is refused against the first parent",
            "does not include",
        )
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={tip}\nvalue=4\n")
        fresh = document(path_set(), constant("control", "current", tip))
        results.expect(
            root, fresh, 0,
            "a capture that includes the cause retires the stale constant",
        )
        # Deleting the name retires nothing, even when the replacement capture is new.
        renamed = document(path_set(), constant("renamed", "current", tip))
        results.expect(
            root, renamed, 1,
            "a stale constant that disappears under a new name is refused",
            "is gone",
        )
        # Parent ledger that does not parse: the question cannot be asked.
        write(root, LEDGER, "[[constant]\n")
        commit(root, "a parent ledger that does not parse", ledger=True)
        commit(root, "the next commit")
        results.expect(
            root, fresh, 2,
            "a parent ledger that does not parse is exit 2", "does not parse",
        )
        # Parent stale_since that is not a commit. The child looks current.
        dead = "0" * 40
        parent = document(
            path_set(body=heard(cause)),
            constant("control", "stale", c1, body=stale_body(dead)),
        )
        write(root, LEDGER, parent)
        commit(root, "parent names a commit that is not in the repository", ledger=True)
        commit(root, "child drops the id")
        results.expect(
            root, fresh, 1,
            "an unresolvable parent stale_since does not pass in silence",
            "not a commit",
        )
        write(root, LEDGER, 'tracked_set = "docs/design/TRACKED.md"\nconstant = "nope"\n')
        commit(root, "parent ledger has no constant list", ledger=True)
        commit(root, "the commit after a shapeless parent")
        results.expect(
            root, fresh, 2,
            "a parent ledger whose constants are not a list is exit 2",
            "no constant list",
        )


def scenario_no_parent(results: Results) -> None:
    """The first commit has no HEAD^1. That is no stale constant, not a missing subject."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        born = commit(root, "the first commit")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={born}\nvalue=1\n")
        results.expect(
            root, document(path_set(), constant("control", "current", born)), 0,
            "a repository with no parent has no stale constant to retire",
        )


def scenario_subject_and_shallow(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        fresh = constant("control", "current", rev["c1"])
        # After init_tree the hot path has not moved (c2 touched cold). c1 is current.
        results.expect(root, document("", ""), 2, "an empty ledger is a missing subject")
        only = constant(
            "placeholder", "unmeasured", body='carrier = "BA-T2 derives it on the floor"\n' + DISPOSED
        )
        results.expect(
            root, document(path_set(), only), 2,
            "a ledger with no measured constant never asks the question",
        )
        write(root, LEDGER, 'tracked_set = "docs/design/NOPE.md"\n\n' + path_set() + fresh)
        results.expect_code(root, 2, "a missing tracked-set document did not refuse")
        (root / LEDGER).unlink()
        results.expect_code(root, 2, "a missing ledger did not refuse")

        sh(root, "checkout", "-q", "-b", "side", rev["c1"])
        write(root, "src/side.txt", "x\n")
        side = commit(root, "a side branch that never merges")
        sh(root, "checkout", "-q", "main")
        write(root, "docs/benchmarks/cap.txt", "value=3\n")
        commit(root, "a capture with no header revision")
        # The hot path changed at... init_tree's c2 is cold. Hot is untouched on main
        # since c1, and side did not touch hot. A stale claim on hot is a cry of wolf
        # unless something touched hot. Touch it.
        write(root, "src/hot/a.rs", "fn a() { /* after */ }\n")
        moved = commit(root, "hot moves on main")
        off = constant(
            "control", "stale", side, body=stale_body(moved)
        ).replace(f'rev_source = "{HEADER}"', 'rev_source = "the run record names it"')
        results.expect(
            root, document(path_set(body=heard(moved)), off), 0,
            "a non-ancestor revision is compared from the merge-base",
            "not an ancestor of HEAD",
        )
        results.expect(
            root, document(path_set(body=heard(moved)), constant(
                "control", "stale", side, body=stale_body(moved)
            )), 1, "rev_source 'capture header' with no header revision is refused",
            "records no revision",
        )
        ledger = document(
            path_set(body=heard(moved)), off
        )
        write(root, LEDGER, ledger)
        commit(root, "ledger", ledger=True)
        recent = sh(root, "rev-parse", "HEAD~1")
        inside = constant("control", "current", recent).replace(
            f'rev_source = "{HEADER}"', 'rev_source = "the run record names it"'
        )
        with tempfile.TemporaryDirectory() as shallow:
            subprocess.run(
                ["git", "clone", "-q", "--depth", "1", "file://" + str(root), shallow],
                check=True, capture_output=True,
            )
            results.expect_code(Path(shallow), 2, "a shallow clone cut inside the range did not refuse")
        with tempfile.TemporaryDirectory() as shallow:
            subprocess.run(
                ["git", "clone", "-q", "--depth", "3", "file://" + str(root), shallow],
                check=True, capture_output=True,
            )
            write(Path(shallow), LEDGER, document(path_set(), inside))
            results.expect_code(
                Path(shallow), 0,
                "a shallow clone cut older than the review point was refused",
            )


def scenario_toolchain(results: Results) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        c1 = commit(root, "c1: the measured tree")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        commit(root, "capture lands")
        # Compiler-independent: the acknowledgment is the question here. A
        # compiler-built row across a channel move is scenario_compiler_built's.
        fresh = constant("control", "current", c1, built=NOT_BUILT)
        write(root, "toolchain.toml", 'channel = "2.0"\n')
        bump = commit(root, "bump: the pinned toolchain moves")
        results.expect(
            root, document(path_set(), fresh), 1,
            "a toolchain change after a current capture fails",
            "bump: the pinned toolchain moves",
        )
        ack = (
            f'[[toolchain]]\ncommit = "{bump}"\n'
            'note = "codegen may differ; allocation path re-read"\n\n'
        )
        results.expect(
            root, document(path_set(), fresh, toolchain=ack), 0,
            "one ledger-level acknowledgment clears a toolchain change",
        )
        write(root, "src/unrelated.txt", "not the toolchain\n")
        unrelated = commit(root, "unrelated: does not touch the pin")
        wrong = (
            f'[[toolchain]]\ncommit = "{unrelated}"\n'
            'note = "acknowledges the wrong commit"\n\n'
        )
        results.expect(
            root, document(path_set(), fresh, toolchain=wrong), 1,
            "an acknowledgment naming a commit that did not change the pin is refused",
            "does not change",
        )
        results.expect(
            root, document(path_set(), fresh, toolchain=ack, toolchain_file="nope.toml"), 1,
            "a toolchain_file that matches no tracked file is refused",
            "matches no tracked file",
        )
        write(root, "src/hot/a.rs", "fn a() { /* and again */ }\n")
        third = commit(root, "third: the hot path moves")
        results.expect(
            root, document(path_set(body=heard(third)), constant(
                "control", "stale", c1, body=stale_body(third)
            )), 0, "a ledger with no current constant owes no toolchain acknowledgment",
        )
        results.expect(
            root, document(path_set(spec='[":(exclude)src/hot"]'), fresh), 1,
            "a spec with no included pathspec is refused", "included pathspec",
        )


NOT_BUILT = (
    "compiler_built = false\n"
    'compiler_independent_reason = "network latency over Tor, not this tree\'s CPU"\n'
)


def scenario_compiler_built(results: Results) -> None:
    """A channel move stales every compiler-built row captured before it."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "docs/design/TRACKED.md", TRACKED)
        unpinned = commit(root, "c0: no toolchain file yet")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={unpinned}\nvalue=1\n")
        commit(root, "capture lands, unpinned")
        write(root, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        pin = commit(root, "pin: the toolchain file is created")
        pin_ack = f'[[toolchain]]\ncommit = "{pin}"\nnote = "{SENTENCE}"\n\n'
        results.expect(
            root, document(path_set(), constant("cpu", "current", unpinned), pin_ack), 1,
            "creating the toolchain file moves the channel from unpinned",
            "unpinned -> 1.0",
        )
        write(root, "toolchain.toml", '# the bump policy\n[toolchain]\nchannel = "1.0"\n')
        comment = commit(root, "comment: the channel does not move")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={pin}\nvalue=1\n")
        commit(root, "capture at the pin")
        comment_ack = f'[[toolchain]]\ncommit = "{comment}"\nnote = "{SENTENCE}"\n\n'
        results.expect(
            root, document(path_set(), constant("cpu", "current", pin), pin_ack + comment_ack),
            0, "a comment-only change to the toolchain file stales nothing",
        )
        write(root, "toolchain.toml", '[toolchain]\nchannel = "2.0"\n')
        bump = commit(root, "bump: the channel moves")
        bump_ack = f'[[toolchain]]\ncommit = "{bump}"\nnote = "{SENTENCE}"\n\n'
        acks = pin_ack + comment_ack + bump_ack
        results.expect(
            root, document(path_set(), constant("cpu", "current", pin), acks), 1,
            "a compiler-built row current across a channel move is refused",
            "moved the channel 1.0 -> 2.0",
        )
        results.expect(
            root, document(path_set(), constant(
                "cpu", "stale", pin, body=stale_body(bump)
            ), acks), 0,
            "a compiler-built row is stale at the channel move, which touches none of its paths",
        )
        results.expect(
            root, document(path_set(), constant(
                "cpu", "stale", pin, body=stale_body(comment)
            ), acks), 1,
            "a comment-only toolchain commit is not a stale cause; the finding names the move",
            "nor the channel move(s) its capture does not contain (",
        )
        results.expect(
            root, document(path_set(), constant("tor", "current", pin, built=NOT_BUILT), acks),
            0, "a compiler-independent row stays current across a channel move",
        )
        results.expect(
            root, document(path_set(), constant(
                "tor", "stale", pin, built=NOT_BUILT,
                body=stale_body(bump),
            ), acks), 1,
            "a compiler-independent row is refused as stale at a channel move",
            "compiler_built = false",
        )
        results.expect(
            root, document(path_set(), constant("cpu", "current", pin, built=None), acks), 1,
            "a constant that does not say compiler_built is refused",
            "missing 'compiler_built'",
        )
        results.expect(
            root, document(path_set(), constant(
                "tor", "current", pin, built="compiler_built = false\n"
            ), acks), 1,
            "compiler_built = false without a reason is refused",
            "compiler_independent_reason",
        )
        results.expect(
            root, document(path_set(), constant(
                "cpu", "current", pin,
                built='compiler_built = true\ncompiler_independent_reason = "not needed here"\n',
            ), acks), 1,
            "a reason on a compiler-built row is refused",
            "belongs only to a row whose compiler_built is false",
        )
        results.expect(
            root, document(path_set(), constant(
                "cpu", "current", pin, built='compiler_built = "yes"\n'
            ), acks), 1,
            "compiler_built that is not a bool is refused", "must be true or false",
        )
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={bump}\nvalue=1\n")
        commit(root, "capture on the new compiler")
        results.expect(
            root, document(path_set(), constant("cpu", "current", bump), acks), 0,
            "a capture at the channel move is built by the new compiler",
        )
        write(root, "toolchain.toml", "# no channel here\n")
        broken = commit(root, "broken: the file names no channel")
        broken_ack = f'[[toolchain]]\ncommit = "{broken}"\nnote = "{SENTENCE}"\n\n'
        results.expect(
            root, document(path_set(), constant("cpu", "current", bump), acks + broken_ack),
            2, "a toolchain file that names no channel is exit 2 (rule 47)", "names no channel",
        )


def scenario_channel_move_edges(results: Results) -> None:
    """Review of #1635: parallel branches, a move that also edits the paths,
    a deleted pin, and a history cut at the toolchain commit."""
    def ack(oid: str) -> str:
        return f'[[toolchain]]\ncommit = "{oid}"\nnote = "{SENTENCE}"\n\n'

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "docs/design/TRACKED.md", TRACKED)
        write(root, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        pin = commit(root, "pin: 1.0")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={pin}\nvalue=1\n")
        commit(root, "capture at the pin")

        # A capture on 1.0 and the bump to 2.0 land through parallel branches:
        # neither is the other's ancestor, and the capture is not built by 2.0.
        sh(root, "checkout", "-q", "-b", "side")
        write(root, "src/hot/a.rs", "fn a() { let _ = 1; }\n")
        side = commit(root, "side: the hot path changes")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={side}\nvalue=1\n")
        commit(root, "side: capture on 1.0")
        sh(root, "checkout", "-q", "main")
        write(root, "toolchain.toml", '[toolchain]\nchannel = "2.0"\n')
        bump = commit(root, "main: bump to 2.0")
        sh(root, "merge", "-q", "--no-ff", "-m", "merge the side branch", "side")
        acks = ack(pin) + ack(bump)
        results.expect(
            root, document(path_set(), constant("cpu", "current", side), acks), 1,
            "a capture that landed beside a channel move, not after it, is refused as current",
            "does not contain",
        )
        results.expect(
            root, document(path_set(), constant(
                "cpu", "stale", side, body=stale_body(bump)
            ), acks), 0,
            "the same capture is stale at the parallel move",
        )

        # One commit moves the channel and edits the paths: a
        # compiler-independent row is staled by the edit.
        write(root, "toolchain.toml", '[toolchain]\nchannel = "3.0"\n')
        write(root, "src/hot/a.rs", "fn a() { let _ = 2; }\n")
        both = commit(root, "bump to 3.0 and edit the hot path")
        acks += ack(both)
        results.expect(
            root, document(path_set(body=heard(both)), constant(
                "tor", "stale", side, built=NOT_BUILT, body=stale_body(both)
            ), acks), 0,
            "a compiler-independent row is stale at a move that also edits its paths",
        )

        # Deleting the toolchain file moves the channel to unpinned.
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={both}\nvalue=1\n")
        commit(root, "capture on 3.0")
        (root / "toolchain.toml").unlink()
        gone = commit(root, "the toolchain file is deleted")
        results.expect(
            root, document(path_set(), constant("cpu", "current", both), acks + ack(gone)), 1,
            "deleting the toolchain file moves the channel to unpinned",
            "3.0 -> unpinned",
        )

    # A history cut at the toolchain commit: the channel before it is
    # unknown, not unpinned.
    with tempfile.TemporaryDirectory() as raw:
        full = Path(raw) / "full"
        cut = Path(raw) / "cut"
        full.mkdir()
        sh(full, "init", "-q", "-b", "main")
        write(full, "src/consts.txt", "LIMIT = 4\n")
        write(full, "src/hot/a.rs", "fn a() {}\n")
        write(full, "docs/design/TRACKED.md", TRACKED)
        write(full, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        commit(full, "the pin exists")
        write(full, "toolchain.toml", '# the policy\n[toolchain]\nchannel = "1.0"\n')
        comment = commit(full, "a comment on the pin")
        write(full, "docs/benchmarks/cap.txt", f"# git_rev={comment}\nvalue=1\n")
        commit(full, "capture")
        sh(Path(raw), "clone", "-q", "--depth", "2", f"file://{full}", str(cut))
        results.expect(
            cut, document(path_set(), constant("cpu", "current", comment), ack(comment)), 2,
            "a toolchain commit whose parent is cut from the history is exit 2, not a move",
            "shallow",
        )


def scenario_channel_move_reading(results: Results) -> None:
    """Second review of #1635: an older move is no stale cause of its own,
    a pin that is not a file is exit 2, and the history is read only when a
    row asks."""
    def ack(oid: str) -> str:
        return f'[[toolchain]]\ncommit = "{oid}"\nnote = "{SENTENCE}"\n\n'

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "docs/design/TRACKED.md", TRACKED)
        write(root, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        commit(root, "pin: 1.0")
        # A move that also edits the hot path, then a capture after it.
        write(root, "toolchain.toml", '[toolchain]\nchannel = "2.0"\n')
        write(root, "src/hot/a.rs", "fn a() { let _ = 1; }\n")
        old_move = commit(root, "bump to 2.0 and edit the hot path")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={old_move}\nvalue=1\n")
        commit(root, "capture on 2.0")
        capture = old_move
        write(root, "src/hot/a.rs", "fn a() { let _ = 2; }\n")
        edit = commit(root, "the hot path changes")
        sets = path_set(body=heard(edit))
        results.expect(
            root, document(sets, constant(
                "tor", "stale", capture, built=NOT_BUILT, body=stale_body(old_move)
            ), ack(old_move)), 1,
            "a compiler-independent row stale at a move older than its capture is "
            "told which path commits are newer",
            "is not among the 1 commit(s) touching its paths after its capture",
        )
        results.expect(
            root, document(sets, constant(
                "tor", "stale", capture, built=NOT_BUILT, body=stale_body(edit)
            ), ack(old_move)), 0,
            "the same row stale at the path commit",
        )

    # A toolchain path that is a gitlink, not a file: unreadable, not unpinned.
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "docs/design/TRACKED.md", TRACKED)
        write(root, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        pin = commit(root, "pin: 1.0")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={pin}\nvalue=1\n")
        commit(root, "capture")
        sh(root, "rm", "-q", "--cached", "toolchain.toml")
        (root / "toolchain.toml").unlink()
        sh(root, "update-index", "--add", "--cacheinfo", f"160000,{pin},toolchain.toml")
        # Committed as staged: the helper's `add -A` would stage a deletion.
        sh(root, "commit", "-q", "-m", "the pin becomes a gitlink")
        link = sh(root, "rev-parse", "HEAD")
        sh(root, "rm", "-q", "--cached", "toolchain.toml")
        write(root, "toolchain.toml", '[toolchain]\nchannel = "1.0"\n')
        back = commit(root, "the pin is a file again")
        acks = ack(pin) + ack(link) + ack(back)
        current = constant("cpu", "current", pin)
        results.expect(
            root, document(path_set(), current, acks), 2,
            "a toolchain path that is a gitlink is exit 2, not a move to unpinned",
            "is a commit, not a file",
        )
        # No row asks the toolchain question: the history is not read.
        results.expect(
            root, document(path_set(), constant(
                "tor", "current", pin, built=NOT_BUILT
            ), acks), 0,
            "with no compiler-built row, an unreadable pin is not read",
        )


def scenario_estimated(results: Results) -> None:
    """A prediction with its arithmetic, and the one way it becomes a measurement."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1 = rev["c1"]
        control = constant("control", "current", c1)
        guess = estimated("guess")
        results.expect(
            root, document(path_set(), control + guess), 0,
            "control: an estimate beside a current constant passes",
            "estimate: guess",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", captures='["docs/benchmarks/nope.txt"]')), 1,
            "an estimate whose basis capture is not in the tree is refused",
            "not a tracked file",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", captures='["docs/benchmarks"]')), 1,
            "a basis capture that is a directory, not a file, is refused",
            "not a tracked file",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", captures='["docs/benchmarks/*.txt"]')), 1,
            "a basis capture that is a glob is refused", "not a tracked file",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", estimate='"about 50 ms"')), 1,
            "an estimate that is a sentence, not a band, is refused",
            "table of low, high and unit",
        )
        results.expect(
            root, document(path_set(), control + estimated(
                "guess", estimate='{ low = 60, high = 40, unit = "ms" }'
            )), 1,
            "a band whose low is above its high is refused", "is above high",
        )
        results.expect(
            root, document(path_set(), control + estimated(
                "guess", estimate='{ low = 40, high = 60 }'
            )), 1,
            "a band with no unit is refused", "names its unit",
        )
        results.expect(
            root, document(path_set(), control + estimated(
                "guess", estimate='{ low = "40", high = 60, unit = "ms" }'
            )), 1,
            "a band whose bound is a string is refused", "low and high are numbers",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", basis="x")), 1,
            "an estimate without its arithmetic is refused", "arithmetic",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess", captures="[]")), 1,
            "an estimate that names no basis capture is refused", "captures its basis",
        )
        results.expect(
            root, document(path_set(), control + estimated(
                "guess", body='capture = "docs/benchmarks/cap.txt"\n'
            )), 1,
            "an estimate may not claim a capture", "not valid for an estimated constant",
        )
        # The transition. The parent holds the estimate; the child calls it
        # current on a capture the parent tree already had.
        write(root, LEDGER, document(path_set(), control + guess))
        commit(root, "the ledger as the base branch holds it", ledger=True)
        commit(root, "the pull request's commit")
        hardened = document(path_set(), control + constant("guess", "current", c1))
        results.expect(
            root, hardened, 1,
            "AN ESTIMATE MAY NOT HARDEN: current on a capture the parent already held",
            "parent tree already held",
        )
        results.expect(
            root, document(path_set(), control), 1,
            "an estimate that vanishes is refused", "is gone",
        )
        results.expect(
            root, document(path_set(), control + retired("guess", c1)), 1,
            "AN ESTIMATE MAY NOT BE RETIRED on a capture the parent already held",
            "parent tree already held",
        )
        withdrawn = document(path_set(), control + constant(
            "guess", "unmeasured", body=CARRIER
        ))
        results.expect(
            root, withdrawn, 0, "an estimate withdrawn to unmeasured passes",
        )
        write(root, "docs/benchmarks/new_cap.txt", f"# git_rev={c1}\nvalue=51\n")
        commit(root, "the measurement lands")
        measured = document(path_set(), control + constant("guess", "current", c1).replace(
            'capture = "docs/benchmarks/cap.txt"', 'capture = "docs/benchmarks/new_cap.txt"'
        ))
        # The capture file is new to the parent tree, which is the shape a PR
        # that lands a measurement and updates the ledger has.
        results.expect(
            root, measured, 0,
            "a capture file the parent tree did not hold makes the estimate current",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "guess", c1, capture="docs/benchmarks/new_cap.txt"
            )), 0,
            "a capture the parent tree did not hold retires the estimate beside its number",
            "retired estimate: guess — predicted 40 to 60 ms, measured 67.2 ms: falsified",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "guess", c1, capture="docs/benchmarks/new_cap.txt",
                estimate='{ low = 40, high = 70, unit = "ms" }', verdict="held",
            )), 1,
            "THE BAND IS THE ONE PREDICTED: 40 to 60 may not retire as 40 to 70 and held",
            "keeps the band it was given",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "guess", c1, capture="docs/benchmarks/new_cap.txt",
                estimate='{ low = 40, high = 60, unit = "s" }',
            )), 1,
            "nor under another unit", "keeps the band it was given",
        )


def scenario_retired(results: Results) -> None:
    """A prediction beside its measurement, with a verdict the gate computes."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1 = rev["c1"]
        control = constant("control", "current", c1)
        results.expect(
            root, document(path_set(), control + retired("old", c1)), 0,
            "control: a falsified estimate recorded beside its measurement passes",
            "measured 67.2 ms: falsified",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "old", c1, measured="55", verdict="held"
            )), 0,
            "a measurement inside the band is recorded as held", "measured 55 ms: held",
        )
        results.expect(
            root, document(path_set(), control + retired("old", c1, verdict="held")), 1,
            "A VERDICT IS COMPUTED: 67.2 against 40 to 60 may not be called held",
            "is falsified",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "old", c1, measured="55", verdict="falsified"
            )), 1,
            "and 55 against 40 to 60 may not be called falsified", "is held",
        )
        results.expect(
            root, document(path_set(), control + retired("old", c1, measured="60", verdict="held")), 0,
            "the band's edge is inside it",
        )
        results.expect(
            root, document(path_set(), control + retired(
                "old", c1, capture="docs/benchmarks"
            )), 1,
            "a retired estimate's capture is one tracked file", "not a tracked file",
        )
        results.expect(
            root, document(path_set(), control + retired("old", "0" * 40)), 1,
            "a retired estimate's capture_rev is a commit here", "not a commit",
        )
        results.expect(
            root, document(path_set(), control + retired("old", c1, measured='"67.2"')), 1,
            "a measured value that is a string is refused", "measured is a number",
        )
        results.expect(
            root, document(path_set(), control + retired("old", c1) + retired("old", c1)), 1,
            "two retired estimates may not share a name", "duplicate name",
        )
        results.expect(
            root, document(path_set(), control + retired("", c1)), 1,
            "a retired estimate with an empty name is refused", "non-empty string",
        )
        results.expect(
            root, document(path_set(), control + retired("old", c1).replace(
                'name = "old"', "name = 7"
            )), 1,
            "a retired estimate whose name is not a string is refused", "non-empty string",
        )
        results.expect(
            root, document(path_set(), control + estimated("guess") + retired("guess", c1)), 1,
            "OPEN OR SETTLED, NOT BOTH: one name as an estimate and as a retired estimate",
            "open or settled, not both",
        )
        results.expect(
            root, document(path_set(), control + retired("control", c1)), 1,
            "a retired estimate may not take a measured constant's name either",
            "open or settled, not both",
        )


CAPTURE = (
    "BENCHES=(\n"
    '  # a comment between rows\n'
    '  "crate-a:wall:wall_iai"\n'
    ")\n"
    "NIGHTLY_BENCHES=(\n"
    '  "crate-b::count_iai:bench-internals,harness"\n'
    ")\n"
)


def gated(bench: str, set_id: str = "hot", measured: str = '["BA-T1"]') -> str:
    return (
        f'[[gated_row]]\nbench = "{bench}"\nmeasured_by = {measured}\n'
        f'path_set = "{set_id}"\n\n'
    )


def scenario_gated_rows(results: Results) -> None:
    """A gated row names a row the capture script runs and a path set that exists."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        oids = init_tree(root)
        control = constant("control", "current", oids["c1"])
        base = document(path_set(), control)
        results.expect(
            root, base + gated("crate-a::wall_iai"), 2,
            "a gated row with no capture script cannot be judged",
            says="missing subject",
        )
        write(root, gate.CAPTURE_SCRIPT, CAPTURE)
        commit(root, "the capture script")
        results.expect(
            root, base + gated("crate-a::wall_iai") + gated("crate-b::count_iai"), 0,
            "two gated rows the script runs, one with a criterion arm and one "
            "count-only with features",
            says="2 gated rows name their path sets",
        )
        results.expect(
            root, base + gated("crate-c::absent_iai"), 1,
            "a gated row the script does not run", says="no such row in BENCHES",
        )
        results.expect(
            root, base + gated("crate-a::wall_iai"), 1,
            "a row the script captures with no gated row", says="crate-b::count_iai, which has no [[gated_row]]",
        )
        results.expect(
            root, base + gated("crate-a::wall_iai", set_id="nowhere") + gated("crate-b::count_iai"), 1,
            "a gated row on an undefined path set", says="is not defined",
        )
        results.expect(
            root, base + gated("crate-a::wall_iai", measured='["BA-T99"]') + gated("crate-b::count_iai"), 1,
            "a gated row measured by an id the tracked set lacks",
            says="not defined in the tracked-set document",
        )
        results.expect(
            root, base + gated("crate-a::wall_iai") + gated("crate-a::wall_iai"), 1,
            "the same bench twice", says="duplicate bench",
        )
        results.expect(
            root, base + gated("crate-a:wall_iai"), 1,
            "a bench not spelled <crate>::<target>", says="is not <crate>::<gungraun-target>",
        )
        # A path set only a gated row reads is referenced; with neither a
        # constant nor a gated row it is refused, as before.
        own = path_set("rows", '["src/cold"]')
        results.expect(
            root, document(path_set() + own, control) + gated("crate-a::wall_iai", set_id="rows") + gated("crate-b::count_iai"),
            0, "a path set whose only reader is a gated row",
        )
        results.expect(
            root, document(path_set() + own, control), 1,
            "a path set nothing reads", says="no constant or gated row references it",
        )
        write(root, gate.CAPTURE_SCRIPT, "BENCHES=(\n)\n")
        results.expect(
            root, base + gated("crate-a::wall_iai"), 2,
            "an empty BENCHES array is a missing subject", says="holds no row",
        )


SHEET = "docs/benchmarks/RUN_SHEET.md"
PLAN = "docs/design/FORGE.md"
FORGE_CATALOGUE = (
    "| ID | Name |\n| --- | --- |\n| CF-E10 | `shard-<k>-closed` |\n"
    "| CF-E11 | `first-compact-join` |\n"
)


def disposed(name: str, body: str, carrier: str = "BA-T1 floor re-run, owed") -> str:
    """An unmeasured constant with `body` as its disposition."""
    return constant(name, "unmeasured", body=f'carrier = "{carrier}"\n' + body)


def scenario_dispositions(results: Results) -> None:
    """Every constant that is not current names where its measurement comes from."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        oids = init_tree(root)
        control = constant("control", "current", oids["c1"])
        heads = f'floor_run_sheet = "{SHEET}"\nforge_plan = "{PLAN}"\n'

        def ledger(rows: str, extra: str = "") -> str:
            return heads + document(path_set(), control + rows) + extra

        floor = disposed("on_floor", 'disposition = "floor"\n')
        results.expect(
            root, ledger(floor), 2,
            "a floor row with no run sheet in the tree", says="missing subject",
        )
        write(root, SHEET, "| Constant | Reads |\n| --- | --- |\n| `on_floor` | its time |\n")
        write(root, PLAN, FORGE_CATALOGUE)
        results.expect(
            root, ledger(floor), 0,
            "a floor row the run sheet lists", says="1 floor",
        )
        results.expect(
            root, ledger(disposed("elsewhere", 'disposition = "floor"\n') + floor), 1,
            "a floor row the run sheet does not list", says="elsewhere: a floor row the run sheet",
        )
        results.expect(
            root, ledger(disposed("on_floor", DISPOSED)), 1,
            "the run sheet lists a row that is not a floor row",
            says="lists on_floor, which is not a floor row",
        )
        write(root, SHEET, "| `on_floor` | a |\n| `on_floor` | b |\n")
        results.expect(
            root, ledger(floor), 1, "a row listed twice", says="more than once",
        )
        write(root, SHEET, "no table here\n")
        results.expect(
            root, ledger(floor), 2, "a run sheet that lists nothing", says="lists no constant",
        )
        write(root, SHEET, "| `on_floor` | its time |\n")
        results.expect(
            root, ledger(disposed("no_word", "")), 1,
            "an unmeasured row with no disposition", says="names its disposition",
        )
        results.expect(
            root, ledger(disposed("bad_word", 'disposition = "someday"\n')), 1,
            "a disposition outside the four", says="one of ci, floor, forge, retire",
        )
        results.expect(
            root, ledger(constant(
                "current_too", "current", oids["c1"], body='disposition = "floor"\n'
            )), 1,
            "a current constant with a disposition", says="not valid for a current constant",
        )
        results.expect(
            root, ledger(disposed("mixed", 'disposition = "floor"\nreplaced_by = "something else now"\n')), 1,
            "a key of another disposition", says="does not belong to a floor disposition",
        )
        results.expect(
            root, ledger(disposed("bare_retire", 'disposition = "retire"\n')), 1,
            "a retire row that names nothing in its place", says="names its 'replaced_by'",
        )
        forge = 'disposition = "forge"\nforge_event = "first-compact-join"\n'
        results.expect(
            root, ledger(floor + disposed("waits", forge, carrier="chain forge F4, then BA-T7")), 0,
            "a forge row on an event of the plan",
        )
        results.expect(
            root, ledger(disposed("waits", forge)), 1,
            "a forge row whose carrier does not say so", says="carrier says 'chain forge'",
        )
        results.expect(
            root, ledger(disposed(
                "waits", 'disposition = "forge"\nforge_event = "first-slash"\n',
                carrier="chain forge F4, then BA-T7",
            )), 1,
            "a forge event the plan does not catalogue", says="is not an event of",
        )
        results.expect(
            root, ledger(floor + disposed(
                "waits", 'disposition = "forge"\nforge_event = "shard-<k>-closed"\n',
                carrier="chain forge F4, then BA-T7",
            )), 0,
            "an event name read exactly as the catalogue spells it",
        )
        write(root, gate.CAPTURE_SCRIPT, CAPTURE)
        commit(root, "the capture script and the plan")
        rows = gated("crate-a::wall_iai") + gated("crate-b::count_iai")
        results.expect(
            root, ledger(floor + disposed("counted", 'disposition = "ci"\nci_row = "crate-a::wall_iai"\n'), rows), 0,
            "a ci row on a gated bench",
        )
        results.expect(
            root, ledger(disposed("counted", 'disposition = "ci"\nci_row = "crate-z::none_iai"\n'), rows), 1,
            "a ci row on a bench no capture runs", says="is not a [[gated_row]] bench",
        )


def scenario_full_ids(results: Results) -> None:
    """Every commit id the ledger writes is the full 40 hex and names a
    commit (Rick, 2026-11-15). A short or upper-case spelling that still
    names a commit stays on its row. A parent ledger written before the
    rule is read from HEAD^1."""
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1 = rev["c1"]
        write(root, "src/hot/a.rs", "fn a() { /* slower */ }\n")
        c3 = commit(root, "c3: changes the hot path")
        stale = constant("control", "stale", c1, body=stale_body(c3))
        results.expect(
            root, document(path_set(body=heard(c3)), stale), 0,
            "full ids everywhere pass",
        )
        short = c3[:10]
        results.expect(
            root, document(path_set(body=heard(short)), stale), 1,
            "a short through is refused, though it resolves", "written in full",
            absent=("needs stale_through", "have not been heard"),
        )
        results.expect(
            root, document(
                path_set(body=cleared(short)), constant("control", "current", c1),
            ), 1,
            "a short cleared id is refused, and the review point still moves",
            "written in full", absent=("says current",),
        )
        results.expect(
            root, document(
                path_set(body=heard(c3)),
                constant("control", "stale", c1, body=stale_body(short)),
            ), 1, "a short stale_since is refused",
            "stale_since is not a commit id written in full",
            absent=("is not a commit in this repository",),
        )
        results.expect(
            root, document(
                path_set(body=heard(c3)),
                constant("control", "stale", c1[:9], body=stale_body(c3)),
            ), 1, "a short capture_rev is refused",
            "capture_rev is not a commit id written in full",
            absent=("is not a commit in this repository",),
        )
        results.expect(
            root, document(path_set(body=heard(c3.upper())), stale), 1,
            "upper-case hex is not the id, and the commit is still heard",
            "written in full", absent=("needs stale_through",),
        )
        unknown = "0123456789abcdef0123456789abcdef01234567"
        results.expect(
            root, document(path_set(body=heard(unknown)), stale), 1,
            "a full id that names no commit is refused", "not a commit",
        )
        # The abbreviated ledger has to be HEAD^1. A commit that only adds
        # it leaves HEAD^1 as the commit before the ledger existed, and the
        # parent read returns quietly.
        write(root, LEDGER, document(
            path_set(body=heard(short)),
            constant("control", "stale", c1[:10], body=stale_body(short)),
        ))
        commit(root, "the parent ledger, short ids", ledger=True)
        commit(root, "the pull request's commit")
        results.expect(
            root, document(path_set(body=heard(c3)), stale), 0,
            "a full-id ledger over a short-id parent passes",
        )
        results.expect(
            root, document(
                path_set("cold", '["src/cold"]'),
                constant("other", "current", c1, set_id="cold"),
            ), 1,
            "a short-id parent is read: dropping its stale constant is refused",
            "is gone",
        )
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        sh(root, "init", "-q", "-b", "main")
        write(root, "src/consts.txt", "LIMIT = 4\n")
        write(root, "src/hot/a.rs", "fn a() {}\n")
        write(root, "toolchain.toml", 'channel = "1.0"\n')
        write(root, "docs/design/TRACKED.md", TRACKED)
        c1 = commit(root, "c1: the measured tree")
        write(root, "docs/benchmarks/cap.txt", f"# git_rev={c1}\nvalue=1\n")
        commit(root, "capture lands")
        fresh = constant("control", "current", c1, built=NOT_BUILT)
        write(root, "toolchain.toml", 'channel = "2.0"\n')
        bump = commit(root, "bump: the pinned toolchain moves")
        ack = (
            f'[[toolchain]]\ncommit = "{bump[:10]}"\n'
            'note = "codegen may differ; allocation path re-read"\n\n'
        )
        results.expect(
            root, document(path_set(), fresh, toolchain=ack), 1,
            "a short toolchain commit is refused, and the bump stays acknowledged",
            "written in full", absent=("Add a [[toolchain]] entry",),
        )
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        c1 = rev["c1"]
        control = constant("control", "current", c1)
        write(root, LEDGER, document(path_set(), control + estimated("guess")))
        commit(root, "the ledger as the base branch holds it", ledger=True)
        commit(root, "the pull request's commit")
        write(root, "docs/benchmarks/new_cap.txt", f"# git_rev={c1}\nvalue=51\n")
        commit(root, "the measurement lands")
        results.expect(
            root, document(path_set(), control + retired(
                "guess", c1[:10], capture="docs/benchmarks/new_cap.txt",
            )), 1,
            "a short retired capture_rev is refused, and the estimate stays retired",
            "written in full", absent=("is gone",),
        )


def scenario_crypto_closure(results: Results) -> None:
    """Coverage is the files the pathspecs name. A class is a ceiling: the
    check computes the reach, and a citation that excuses nothing is stale.
    The cost-crate list is asserted against the graph (rule 47)."""
    global GRAPH
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        rev = init_tree(root)
        write(root, "vendor/field/src/lib.rs", "fn mul() {}\n")
        write(root, "vendor/field/src/skip.rs", "fn skip() {}\n")
        field = commit(root, "the field crate lands")
        reached = StubGraph(
            {"src/hot/": "hot", "vendor/field/": "shekyl-helioselene", "src/cold/": "cold"},
            {"src/hot/": {"vendor/field/"}},
        )
        quiet_graph = StubGraph({"src/hot/": "hot"})
        GRAPH = reached
        current = constant("control", "current", rev["c1"])
        reason = "the hot path frames bytes and runs no field arithmetic"
        ceiling = exempt_class()
        cited = exempt(reason)
        covered = '["src/hot", "vendor/field/src"]'
        excluded = '["src/hot", "vendor/field/src", ":(exclude)vendor/field/src/skip.rs"]'
        literal = '["src/hot", ":(literal)vendor/field/src"]'
        try:
            results.expect(
                root, document(path_set(), current), 1,
                "a closure reaching a cost-bearing crate the spec does not cover is refused",
                "cost-bearing crate shekyl-helioselene",
            )
            results.expect(
                root, document(path_set(body=cited), current, preamble=ceiling), 0,
                "a class and a path reason pass when the spec leaves the crate uncovered",
            )
            results.expect(
                root, document(
                    path_set(spec=covered, body=cleared(field)), current,
                ), 0,
                "a spec that hears every source file passes",
            )
            results.expect(
                root, document(
                    path_set(spec=covered, body=cleared(field) + cited), current,
                    preamble=ceiling,
                ), 1,
                "an exemption that leaves nothing uncovered is stale",
                "excuses nothing",
            )
            results.expect(
                root, document(
                    path_set(body=exempt("n/a")), current, preamble=ceiling,
                ), 1,
                "an exemption without a judgeable reason is refused", "needs a reason",
            )
            results.expect(
                root, document(
                    path_set(body=exempt("x" * 12, "no-such")), current,
                ), 1,
                "a citation of an unknown class is refused", "unknown exempt class",
            )
            GRAPH = quiet_graph
            results.expect(
                root, document(path_set(body=cited), current, preamble=ceiling), 1,
                "a citation that excuses nothing, because the closure reaches no cost crate, is stale",
                "excuses nothing",
            )
            results.expect(
                root, document(path_set(), current, preamble=ceiling), 1,
                "an uncited class is refused even when the closure reaches nothing uncovered",
                "cited by no path set",
            )
            GRAPH = reached
            narrow = exempt_class(crates=("shekyl-ct-barrier",))
            results.expect(
                root, document(path_set(body=cited), current, preamble=narrow), 1,
                "a reached cost crate outside the class ceiling is refused",
                "does not include",
            )
            outside = exempt_class(crates=("serde",))
            results.expect(
                root, document(path_set(body=cited), current, preamble=outside), 1,
                "a class crate outside COST_CRATES is refused", "not a cost-bearing crate",
            )
            twice = exempt_class(crates=("shekyl-helioselene", "shekyl-helioselene"))
            results.expect(
                root, document(path_set(body=cited), current, preamble=twice), 1,
                "a class that names a crate twice is refused", "named twice",
            )
            results.expect(
                root, document(
                    path_set(spec=excluded), current, preamble=ceiling,
                ), 1,
                "excluding one source file is not coverage", "skip.rs",
            )
            results.expect(
                root, document(
                    path_set(spec=excluded, body=cleared(field) + cited), current,
                    preamble=ceiling,
                ), 0,
                "an exemption covers the source an exclude leaves out",
            )
            results.expect(
                root, document(
                    path_set(spec=literal, body=cleared(field)), current,
                ), 0,
                "a literal pathspec covers the source files it names",
            )
            try:
                gate.assert_cost_crates(StubGraph(
                    {"src/hot/": "hot", "vendor/field/": "shekyl-helioselene"},
                ))
                results.failures.append("a graph that lacks the cost crates must fail the subject assertion")
            except gate.GateError:
                results.passed += 1

            def unreadable(_root: Path):
                raise gate.GateError("the crate graph could not be read: planted")

            gate.load_crate_graph = unreadable
            results.expect(
                root, document(path_set(), current), 2,
                "an unreadable crate graph is a gate that could not ask (exit 2)",
                "could not be read",
            )
        finally:
            GRAPH = StubGraph()
            gate.load_crate_graph = lambda _root: GRAPH


def selftest() -> int:
    results = Results()
    scenario_crypto_closure(results)
    scenario_full_ids(results)
    scenario_dispositions(results)
    scenario_gated_rows(results)
    scenario_estimated(results)
    scenario_retired(results)
    scenario_current(results)
    scenario_stale_and_comments(results)
    scenario_listening(results)
    scenario_parallel_and_merge(results)
    scenario_retirement(results)
    scenario_no_parent(results)
    scenario_subject_and_shallow(results)
    scenario_toolchain(results)
    scenario_compiler_built(results)
    scenario_channel_move_edges(results)
    scenario_channel_move_reading(results)
    if results.failures:
        print("SELFTEST FAIL:")
        for failure in results.failures:
            print("  " + failure)
        return 1
    print(f"selftest: {results.passed} cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(selftest())
