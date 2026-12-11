#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Names a merge deleted, read again at a later tip (RT-W13's sweep).

For each merge, a deleted name is an identifier of six or more characters,
or a quoted hyphenated option name, on the merge's removed lines (comments
aside) that the tree held before the merge and does not hold after it.
Each deleted name is then counted with `git grep -w -F` at the tip. A name
read at the tip is printed with its count, for a person to judge: a reader
of what was deleted, or a new use of the same word.

Usage: deleted_name_sweep.py <repo> <tip> <merge>...
The base of each merge is its first parent. Exit 0 when every merge yields
at least one deleted name and none is read at the tip; 1 otherwise.
"""
import re
import subprocess
import sys

IDENT = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{5,}\b")
OPTION = re.compile(r'"([a-z][a-z0-9]*(?:-[a-z0-9]+)+)"')
PATHS = ["--", "*.rs", "*.ts", "*.tsx", "*.toml", "*.conf", "*.py", "*.sh"]
COMMON = set("assert_eq assert_ne expect unwrap matches return Option Result String format".split())


def git(repo, *args):
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        sys.exit(f"git {' '.join(args[:2])}: {done.stderr.strip()}")
    return done.stdout


def count(repo, rev, name):
    out = git(repo, "grep", "-c", "-w", "-F", name, rev, *PATHS)
    return sum(int(line.rsplit(":", 1)[1]) for line in out.splitlines() if line)


def main(argv):
    if len(argv) < 4:
        sys.exit(__doc__)
    repo, tip, merges = argv[1], argv[2], argv[3:]
    read_again = 0
    empty = []
    for merge in merges:
        names = set()
        for line in git(repo, "diff", f"{merge}^1", merge, *PATHS).splitlines():
            if line.startswith("-") and not line.startswith("---"):
                body = line[1:]
                if body.lstrip().startswith(("//", "#", "*")):
                    continue
                names |= set(IDENT.findall(body)) | set(OPTION.findall(body))
        deleted = sorted(
            n for n in names - COMMON if count(repo, f"{merge}^1", n) and not count(repo, merge, n)
        )
        if not deleted:
            empty.append(merge)
        read = [(n, c) for n in deleted if (c := count(repo, tip, n))]
        read_again += len(read)
        print(f"{merge[:10]}: {len(deleted)} names deleted; read at {tip}: {len(read)}")
        for name, times in read:
            print(f"    {name} x{times}")
    print(f"names read again: {read_again}; merges that deleted no name: {len(empty)}")
    return 0 if read_again == 0 and not empty else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
