#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Names a merge deleted or retired, read again at a later tip (RT-W13's sweep).

Every tracked file but the documentation, the rules and the sweep's own two
files is read (`PATHS`, `scope`): the sources, the scripts in every language
(PowerShell included), the workflows and the launch recipes. For each merge, against its first parent, a name is one of:

- **gone**: an identifier of six or more characters, or a quoted hyphenated
  option name, on the merge's removed lines (comments aside) that the tree
  held before the merge and does not hold after it.
- **undeclared**: a Rust or TypeScript declaration (`DECL`) of six or more
  characters on the merge's removed code lines whose name nothing declares
  after the merge, though
  the word is still in the tree. A compiled reader of the deleted item
  fails the build; a reader in a script, a workflow or a string does not,
  and this kind finds it. A re-export under the name (`use ... as NAME`)
  declares it.
- **retired**: an option the merge gave a refusal row (`REFUSAL`). A
  one-word option is matched in its option forms alone (`--name`,
  `"name"`, a `name =` key), since the bare word is prose.

Each use of a name at the tip is sorted as a refusal row, a comment, a
test (a test file, or the item a Rust file gates with `#[cfg(test)]`) or a
reader; every name used at the tip is listed with its sorts. A gated item
is its one line when that line ends it (`mod tests;`), and otherwise runs
to the first line that is the item's indentation and `}`, where rustfmt,
which CI holds every Rust file to, closes it. A gated item with no such
line is not test code, so a use there is a reader: what the sweep cannot
place, a person judges.

The sweep does not read itself or the judgment file it is given: their
names are its instruments, not readers.

A reader is a path a person still has to judge: it may read what was
deleted, or it may be the same word used for something else. The judgment
file records the second kind, one row per path. The sweep fails when a
reader path is not in that file for the names this run classified, and
when a recorded path is no longer a reader. A row whose name this run did
not classify belongs to another repo's merges and is not this run's subject.

The file: a `key <name>` line declares a subject (one per repo the sweep
is run against). A data row is `key`, `name`, `path`, `reason`, separated
by tabs. The reason is required. A path is relative to that repo, as
`git grep` prints it.

Usage: deleted_name_sweep.py <repo> <tip> <judged-file> <key> <merge>...
       deleted_name_sweep.py --selftest
Exit 0 when every merge yields at least one name, every reader path of a
name this run classified is judged, and every judgment for such a name is
still a reader. Exit 1 otherwise.
"""
import collections
import os
import re
import subprocess
import sys
import tempfile

IDENT = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{5,}\b")
QUOTED_OPTION = re.compile(r'"([a-z][a-z0-9]*(?:-[a-z0-9]+)+)"')
DECL = re.compile(
    r"^\s*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|extern|default)\s+)*"
    r"(?:fn|struct|enum|trait|type|const|static|mod|function|interface|class)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
# A re-export under the same name declares it too (`pub use a::B as NAME;`).
USE_AS = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+[^;]*\bas\s+([A-Za-z_][A-Za-z0-9_]*)")
DECL_FILES = (".rs", ".ts", ".tsx")
# A refusal row of a grammar table, and a test asserting one.
REFUSAL = re.compile(r'\b(?:rejected|name_is_refused)\(\s*"([a-z][a-z0-9]*(?:-[a-z0-9]+)*)"')
COMMENT = ("//", "#", "*", "/*", "<!--")
PATHS = ["--", ".", ":(exclude)*.md", ":(exclude)docs/", ":(exclude).cursor/", ":(exclude)*.lock"]
COMMON = set("assert_eq assert_ne expect unwrap matches return Option Result String format".split())
FILES_SHOWN = 4


def git(repo, *args):
    done = subprocess.run(
        ["git", "-C", repo, *args], capture_output=True, text=True, errors="replace", check=False
    )
    if done.returncode not in (0, 1):
        sys.exit(f"git {' '.join(args[:2])}: {done.stderr.strip()}")
    return done.stdout


def strip_rev(rev, line):
    """`path`, `rest` from a `git grep` line at `rev`."""
    path, _, rest = line[len(rev) + 1 :].partition(":")
    return path, rest


def scope(repo, *own):
    """`PATHS` without `own`, the sweep's files, where they lie in `repo`."""
    base = os.path.realpath(repo)
    excluded = []
    for path in own:
        relative = os.path.relpath(os.path.realpath(path), base)
        if relative != os.pardir and not relative.startswith(os.pardir + os.sep):
            excluded.append(f":(exclude){relative}")
    return PATHS + excluded


def word_uses(repo, rev, names, paths):
    """Each name's uses as a word at `rev`, and their files, from one grep."""
    times = collections.Counter()
    files = collections.defaultdict(set)
    if not names:
        return times, files
    with tempfile.NamedTemporaryFile("w", suffix=".pat", delete=False) as pat:
        pat.write("\n".join(sorted(names)) + "\n")
    try:
        out = git(repo, "grep", "-I", "-o", "-w", "-F", "-f", pat.name, rev, *paths)
    finally:
        os.unlink(pat.name)
    for line in out.splitlines():
        path, word = strip_rev(rev, line)
        if word in names:
            times[word] += 1
            files[word].add(path)
    return times, files


def declared_at(repo, rev, names):
    """Which of `names` a Rust or TypeScript file declares at `rev`."""
    if not names:
        return set()
    alternatives = "|".join(sorted(names))
    keyword = r"(fn|struct|enum|trait|type|const|static|mod|function|interface|class)[[:space:]]+"
    found = set()
    for pattern, line_re in ((keyword + f"({alternatives})", DECL), (f"use .* as ({alternatives})", USE_AS)):
        out = git(repo, "grep", "-I", "-h", "-w", "-E", "-e", pattern, rev, "--", *(f"*{s}" for s in DECL_FILES))
        found |= {m.group(1) for line in out.splitlines() if (m := line_re.match(line)) and m.group(1) in names}
    return found


def parse_diff(text):
    """A unified diff's removed and added lines, comments aside, each with
    its file. A file's header runs from its `diff --git` line to its first
    hunk, and only there is a `---` or `+++` line a file name: a removed
    line reading `-- x` is `--- x` in a hunk. A removed line is the old
    file's (`--- a/`), so a deleted file's lines keep its name past
    `+++ /dev/null`; an added line is the new file's (`+++ b/`)."""
    removed, added = [], []
    old = new = ""
    header = False
    for line in text.splitlines():
        if line.startswith("diff --git "):
            header, old, new = True, "", ""
            continue
        if header:
            if line.startswith("--- "):
                old = line[6:] if line.startswith("--- a/") else ""
            elif line.startswith("+++ "):
                new = line[6:] if line.startswith("+++ b/") else ""
            elif line.startswith("@@"):
                header = False
            continue
        body = line[1:]
        if body.lstrip().startswith(COMMENT):
            continue
        if line.startswith("-"):
            removed.append((old, body))
        elif line.startswith("+"):
            added.append((new, body))
    return removed, added


def changed(repo, merge, paths):
    """The merge's removed and added lines, comments aside, with their files."""
    return parse_diff(git(repo, "diff", f"{merge}^1", merge, *paths))


def kinds(repo, merge, paths):
    """The merge's gone, undeclared and retired names."""
    removed, added = changed(repo, merge, paths)
    words = set()
    declared = set()
    for path, body in removed:
        words |= set(IDENT.findall(body)) | set(QUOTED_OPTION.findall(body))
        if path.endswith(DECL_FILES) and (found := DECL.match(body)) and IDENT.fullmatch(found.group(1)):
            declared.add(found.group(1))
    words -= COMMON
    declared -= COMMON
    retired = {n for _, body in added for n in REFUSAL.findall(body)}
    retired -= {n for _, body in removed for n in REFUSAL.findall(body)}
    before, _ = word_uses(repo, f"{merge}^1", words, paths)
    after, _ = word_uses(repo, merge, words | declared, paths)
    gone = {n for n in words if before[n] and not after[n]}
    undeclared = {n for n in declared - declared_at(repo, merge, declared) if after[n]} - gone
    return {"gone": gone, "undeclared": undeclared, "retired": retired}


def option_forms(name):
    """How a use of option `name` is written."""
    if "-" in name:
        return re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(name)}(?![A-Za-z0-9_-])")
    return re.compile(rf'--{re.escape(name)}(?![A-Za-z0-9_-])|"{re.escape(name)}"|^\s*#?\s*{re.escape(name)}\s*=')


def test_spans(lines):
    """The 1-based `(first, last)` line spans of the items `lines`, a
    rustfmt-formatted Rust file, gates with `#[cfg(test)]`, the attribute
    included. The item is the next line that is not an attribute; it ends
    on that line when the line ends it (`;`, or a `}` closing every brace
    it opened), and otherwise at the first later line that is its
    indentation and `}`. A gated item with no such line has no span."""
    spans = []
    for at, raw in enumerate(lines):
        if raw.strip() != "#[cfg(test)]":
            continue
        item = at + 1
        while item < len(lines) and lines[item].lstrip().startswith("#["):
            item += 1
        if item == len(lines):
            continue
        head = lines[item].rstrip()
        if head.endswith(";") or (head.endswith("}") and head.count("{") == head.count("}")):
            spans.append((at + 1, item + 1))
            continue
        indent = head[: len(head) - len(head.lstrip())]
        close = next(
            (n for n in range(item + 1, len(lines)) if lines[n].rstrip() in (indent + "}", indent + "};")),
            None,
        )
        if close is not None:
            spans.append((at + 1, close + 1))
    return spans


def in_tests(repo, rev, path, number, cache):
    """Whether line `number` of `path` is test code: a test file, or an item
    a Rust file gates with `#[cfg(test)]` (`test_spans`)."""
    if re.search(r"(^|/)tests?(/|\.rs$)|_tests?\.rs$|\.test\.tsx?$", path):
        return True
    if not path.endswith(".rs"):
        return False
    if path not in cache:
        cache[path] = test_spans(git(repo, "show", f"{rev}:{path}").splitlines())
    return any(first <= number <= last for first, last in cache[path])


def word_form(name):
    """A use of `name` as `git grep -w` reads a word."""
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")


def sorted_uses(repo, rev, name, forms, paths):
    """`name`'s uses at `rev` written as `forms`, sorted as a refusal row, a
    comment, a test or a reader; and the readers' files."""
    sorts = collections.Counter()
    files = set()
    cache = {}
    out = git(repo, "grep", "-I", "-n", "-F", "-e", name, rev, *paths)
    for line in out.splitlines():
        path, rest = strip_rev(rev, line)
        number, _, text = rest.partition(":")
        if not forms.search(text):
            continue
        if name in REFUSAL.findall(text):
            sorts["refusal"] += 1
        elif text.lstrip().startswith(COMMENT):
            sorts["comment"] += 1
        elif in_tests(repo, rev, path, int(number), cache):
            sorts["test"] += 1
        else:
            sorts["reader"] += 1
            files.add(path)
    return sorts, files


def shown(where):
    where = sorted(where)
    return ", ".join(where[:FILES_SHOWN]) + (" ..." if len(where) > FILES_SHOWN else "")


def parse_judged(text):
    """The judgment file's subjects and their accepted reader paths.

    A subject is a `key` line. A data row is that key, a name, a path and a
    reason. Returns `(declared keys, {(key, name, path): reason})`.
    """
    keys = []
    rows = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = raw.split("\t")
        if parts[0] == "key" and len(parts) == 2 and parts[1]:
            if parts[1] in keys:
                raise ValueError(f"line {number}: {parts[1]} is already a subject")
            keys.append(parts[1])
            continue
        if len(parts) != 4 or not all(parts):
            raise ValueError(f"line {number}: want key, name, path and reason")
        key, name, path, reason = parts
        if key not in keys:
            raise ValueError(f"line {number}: {key} is not a declared subject")
        pair = (key, name, path)
        if pair in rows:
            raise ValueError(f"line {number}: {name} in {path} is judged twice")
        rows[pair] = reason
    if not keys:
        raise ValueError("the judgment file declares no subject")
    return keys, rows


def reader_verdict(found, judged_for_key, names):
    """`(new, stale)` reader paths for the names `names` this run classified.

    `found` is `{(name, path)}` sorted as readers. `judged_for_key` is
    `{(name, path)}` the record accepts. A judgment whose name this run did
    not classify is another repo's and is ignored. A found path with no
    judgment is new. A judgment for a classified name that was not found is
    stale.
    """
    in_play = {pair for pair in judged_for_key if pair[0] in names}
    return sorted(found - in_play), sorted(in_play - found)


def load_judged(path, key):
    """The accepted `(name, path)` pairs for `key` in the judgment file."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as error:
        sys.exit(f"{path}: {error}")
    try:
        keys, rows = parse_judged(text)
    except ValueError as error:
        sys.exit(f"{path}: {error}")
    if key not in keys:
        sys.exit(f"{path}: {key} is not a declared subject ({', '.join(keys)})")
    return {pair[1:]: reason for pair, reason in rows.items() if pair[0] == key}


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    if len(argv) < 6:
        sys.exit(__doc__)
    repo, tip, judged_path, key, merges = argv[1], argv[2], argv[3], argv[4], argv[5:]
    judged = load_judged(judged_path, key)
    paths = scope(repo, __file__, judged_path)
    found = set()
    names = set()
    empty = []
    for merge in merges:
        named = kinds(repo, merge, paths)
        if not set().union(*named.values()):
            empty.append(merge)
        names |= set().union(*named.values())
        times, _files = word_uses(repo, tip, named["gone"] | named["undeclared"], paths)
        read = []
        sorted_out = []
        for kind in ("gone", "undeclared", "retired"):
            for name in sorted(named[kind]):
                if kind != "retired" and not times[name]:
                    continue
                forms = option_forms(name) if kind == "retired" else word_form(name)
                sorts, where = sorted_uses(repo, tip, name, forms, paths)
                sorted_out.append(
                    f"{kind} {name} ({', '.join(f'{k} {v}' for k, v in sorted(sorts.items())) or 'no use'})"
                )
                for path in where:
                    found.add((name, path))
                    read.append((name, path))
        sizes = ", ".join(f"{len(v)} {k}" for k, v in named.items())
        print(f"{merge[:10]}: {sizes}; reader paths at {tip}: {len(read)}")
        if sorted_out:
            print(f"    at {tip}: {'; '.join(sorted_out)}")
        for name, path in read:
            print(f"    {name} {path}")
    new, stale = reader_verdict(found, set(judged), names)
    print(f"new reader paths: {len(new)}; stale judgments: {len(stale)}; merges that yielded no name: {len(empty)}")
    for name, path in new:
        print(f"    new {name} {path}")
    for name, path in stale:
        print(f"    stale {name} {path}")
    return 0 if not new and not stale and not empty else 1


def selftest():
    """The verdict and the file. Red edits: drop a found path from the
    judgment, or leave a judgment whose path is no longer a reader."""
    text = "\n".join(
        [
            "# a subject, then one accepted path",
            "key\tcore",
            "key\tgui",
            "core\tHTTPError\tscripts/ci/upstream_watch.py\turllib, not the deleted type",
            "gui\tLocalRpc\tsrc/rpc.rs\tcore's client, taken up again",
            "",
        ]
    )
    keys, rows = parse_judged(text)
    assert keys == ["core", "gui"], keys
    core = {pair[1:] for pair in rows if pair[0] == "core"}
    found = {("HTTPError", "scripts/ci/upstream_watch.py")}
    new, stale = reader_verdict(found, core, {"HTTPError"})
    assert new == [] and stale == [], (new, stale)
    # A path the record does not name is a new reader.
    new, stale = reader_verdict(
        found | {("HTTPError", "scripts/ci/other.py")}, core, {"HTTPError"}
    )
    assert new == [("HTTPError", "scripts/ci/other.py")] and stale == [], (new, stale)
    # A recorded path that is no longer a reader is stale.
    new, stale = reader_verdict(set(), core, {"HTTPError"})
    assert new == [] and stale == [("HTTPError", "scripts/ci/upstream_watch.py")], (new, stale)
    # The other subject's row is not this run's, even when its name was not classified.
    new, stale = reader_verdict(found, core, {"HTTPError"})
    assert ("LocalRpc", "src/rpc.rs") not in {(n, p) for n, p in new + stale}
    # A judgment for a name this run did not classify is not stale.
    new, stale = reader_verdict(set(), core, {"proxy"})
    assert new == [] and stale == [], (new, stale)
    for bad in (
        "core\tHTTPError\tscripts/ci/upstream_watch.py\turllib\n",
        "key\tcore\ncore\tHTTPError\tscripts/ci/upstream_watch.py\n",
        "key\tcore\ncore\tHTTPError\tscripts/ci/upstream_watch.py\tone\ncore\tHTTPError\tscripts/ci/upstream_watch.py\ttwo\n",
        "\n",
    ):
        try:
            parse_judged(bad)
        except ValueError:
            continue
        raise SystemExit(f"accepted a judgment file that cannot be read: {bad!r}")
    selftest_scan()
    print("selftest: judgment file, reader verdict, diff files, test spans, own files")
    return 0


def selftest_scan():
    """What the sweep reads. Red edits: name a removed line by the file
    before it, end the test code at the end of the file, or read the
    sweep's own files."""
    diff = "\n".join(
        [
            "diff --git a/kept.rs b/kept.rs",
            "--- a/kept.rs",
            "+++ b/kept.rs",
            "@@ -1 +1 @@",
            "-fn kept_old() {}",
            "+fn kept_new() {}",
            "diff --git a/gone.rs b/gone.rs",
            "deleted file mode 100644",
            "--- a/gone.rs",
            "+++ /dev/null",
            "@@ -1,2 +0,0 @@",
            "-pub struct GoneType;",
            "--- not a header",
            "diff --git a/born.rs b/born.rs",
            "new file mode 100644",
            "--- /dev/null",
            "+++ b/born.rs",
            "@@ -0,0 +1 @@",
            "+pub struct BornType;",
        ]
    )
    removed, added = parse_diff(diff)
    assert removed == [
        ("kept.rs", "fn kept_old() {}"),
        ("gone.rs", "pub struct GoneType;"),
        ("gone.rs", "-- not a header"),
    ], removed
    assert added == [("kept.rs", "fn kept_new() {}"), ("born.rs", "pub struct BornType;")], added

    rust = [
        "pub mod a;",
        "#[cfg(test)]",
        "mod tests;",
        "pub fn reader() {}",
        "#[cfg(test)]",
        "mod inline {",
        "    fn x() {",
        '        let s = "{";',
        "    }",
        "}",
        "pub fn after() {}",
        "#[cfg(test)]",
        "#[allow(dead_code)]",
        "fn one_line() {}",
        "pub fn last() {}",
        "#[cfg(test)]",
        "mod unclosed {",
        "    fn y() {}",
    ]
    assert test_spans(rust) == [(2, 3), (5, 10), (12, 14)], test_spans(rust)

    with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as away:
        inside = os.path.join(repo, "scripts", "sweep.py")
        outside = os.path.join(away, "judged.tsv")
        assert scope(repo, inside, outside) == PATHS + [f":(exclude){os.path.join('scripts', 'sweep.py')}"], scope(
            repo, inside, outside
        )


if __name__ == "__main__":
    sys.exit(main(sys.argv))
