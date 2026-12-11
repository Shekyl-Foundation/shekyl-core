#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Names a merge deleted or retired, read again at a later tip (RT-W13's sweep).

Every tracked file but the documentation and the rules is read (`PATHS`): the sources,
the scripts in every language (PowerShell included), the workflows and the
launch recipes. For each merge, against its first parent, a name is one of:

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
test (a test file, or a Rust file's lines after its first `#[cfg(test)]`)
or a reader; every name used at the tip is listed with its sorts. A reader
is printed with its files for a person to judge: a reader of what was
deleted, or a new use of the same word.

Usage: deleted_name_sweep.py <repo> <tip> <merge>...
Exit 0 when every merge yields at least one name and none is read at the
tip; 1 otherwise.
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


def word_uses(repo, rev, names):
    """Each name's uses as a word at `rev`, and their files, from one grep."""
    times = collections.Counter()
    files = collections.defaultdict(set)
    if not names:
        return times, files
    with tempfile.NamedTemporaryFile("w", suffix=".pat", delete=False) as pat:
        pat.write("\n".join(sorted(names)) + "\n")
    try:
        out = git(repo, "grep", "-I", "-o", "-w", "-F", "-f", pat.name, rev, *PATHS)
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


def changed(repo, merge):
    """The merge's removed and added lines, comments aside, with their files."""
    removed, added = [], []
    path = ""
    for line in git(repo, "diff", f"{merge}^1", merge, *PATHS).splitlines():
        if line.startswith("--- "):
            continue
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else path
            continue
        body = line[1:]
        if body.lstrip().startswith(COMMENT):
            continue
        if line.startswith("-"):
            removed.append((path, body))
        elif line.startswith("+"):
            added.append((path, body))
    return removed, added


def kinds(repo, merge):
    """The merge's gone, undeclared and retired names."""
    removed, added = changed(repo, merge)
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
    before, _ = word_uses(repo, f"{merge}^1", words)
    after, _ = word_uses(repo, merge, words | declared)
    gone = {n for n in words if before[n] and not after[n]}
    undeclared = {n for n in declared - declared_at(repo, merge, declared) if after[n]} - gone
    return {"gone": gone, "undeclared": undeclared, "retired": retired}


def option_forms(name):
    """How a use of option `name` is written."""
    if "-" in name:
        return re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(name)}(?![A-Za-z0-9_-])")
    return re.compile(rf'--{re.escape(name)}(?![A-Za-z0-9_-])|"{re.escape(name)}"|^\s*#?\s*{re.escape(name)}\s*=')


def in_tests(repo, rev, path, number, cache):
    """Whether line `number` of `path` is test code: a test file, or a Rust
    file's line after its first `#[cfg(test)]`."""
    if re.search(r"(^|/)tests?(/|\.rs$)|_tests?\.rs$|\.test\.tsx?$", path):
        return True
    if not path.endswith(".rs"):
        return False
    if path not in cache:
        text = git(repo, "show", f"{rev}:{path}").splitlines()
        cache[path] = next((i + 1 for i, l in enumerate(text) if l.strip() == "#[cfg(test)]"), None)
    start = cache[path]
    return start is not None and number > start


def word_form(name):
    """A use of `name` as `git grep -w` reads a word."""
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")


def sorted_uses(repo, rev, name, forms):
    """`name`'s uses at `rev` written as `forms`, sorted as a refusal row, a
    comment, a test or a reader; and the readers' files."""
    sorts = collections.Counter()
    files = set()
    cache = {}
    out = git(repo, "grep", "-I", "-n", "-F", "-e", name, rev, *PATHS)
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


def main(argv):
    if len(argv) < 4:
        sys.exit(__doc__)
    repo, tip, merges = argv[1], argv[2], argv[3:]
    read_again = 0
    empty = []
    for merge in merges:
        named = kinds(repo, merge)
        if not set().union(*named.values()):
            empty.append(merge)
        times, files = word_uses(repo, tip, named["gone"] | named["undeclared"])
        read = []
        sorted_out = []
        for kind in ("gone", "undeclared", "retired"):
            for name in sorted(named[kind]):
                if kind != "retired" and not times[name]:
                    continue
                forms = option_forms(name) if kind == "retired" else word_form(name)
                sorts, where = sorted_uses(repo, tip, name, forms)
                sorted_out.append(f"{kind} {name} ({', '.join(f'{k} {v}' for k, v in sorted(sorts.items())) or 'no use'})")
                if sorts["reader"]:
                    read.append(f"{kind} {name} x{sorts['reader']}: {shown(where)}")
        read_again += len(read)
        sizes = ", ".join(f"{len(v)} {k}" for k, v in named.items())
        print(f"{merge[:10]}: {sizes}; read at {tip}: {len(read)}")
        if sorted_out:
            print(f"    at {tip}: {'; '.join(sorted_out)}")
        for entry in read:
            print(f"    {entry}")
    print(f"names read again: {read_again}; merges that yielded no name: {len(empty)}")
    return 0 if read_again == 0 and not empty else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
