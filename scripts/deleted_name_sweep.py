#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Names a merge deleted or retired, read again at a later tip (RT-W13's sweep).

Every tracked file but the documentation, the rules and the sweep's own two
files is read (`PATHS`, `scope`): the sources, the scripts in every language
(PowerShell included), the workflows and the launch recipes. For each merge, against its first parent, a name is one of:

- **gone**: an identifier of six or more characters, or a hyphenated
  option name (quoted, with or without its `--`, or after `--` on a command
  line), on the merge's removed lines (comment lines aside) that the tree
  held before the merge and does not hold after it. A hyphenated name is
  held as one token (`name_form`), never as part of a longer name.
- **undeclared**: a Rust or TypeScript declaration (`DECL`) of six or more
  characters on the merge's removed code lines whose name nothing declares
  after the merge, though
  the word is still in the tree. A compiled reader of the deleted item
  fails the build; a reader in a script, a workflow or a string does not,
  and this kind finds it. A re-export under the name (`use ... as NAME`)
  declares it.
- **retired**: an option the merge gave a refusal row (`REFUSAL`). A
  one-word option is matched in its option forms alone (`--name`,
  `"name"`, `'name'`, a `name =` key, and in YAML a `name:` key), since
  the bare word is prose; a hyphenated one as one token, with or without
  its `--`. A source names an option in its binary's one
  table, as a string (INPUT_GRAMMAR's rule of one table per binary), so a
  Rust field or parameter of the same word is not an option form.

A comment line is read by its file's kind (`comment_mark`): `//` and `/*`
in a C-family source, where a block comment's later lines are comment too,
and `#` in a script or a configuration file. A line is comment only when
nothing but comment is on it (`comment_lines`): a line of any other kind,
a line that does not open with its kind's mark, and a line with code
before or after a comment are code. `#[...]` is a Rust attribute and `*` a
dereference or a splat. A Rust file is read whole (`rust_lines`), on each
side of a merge's diff and at the tip: a string, a raw string and a block
comment, nested ones counted, carry from line to line, so a line inside a
string is code, and a gate, a brace or a comment mark inside one is none.
A Rust file that ends inside a string or a comment is read as code
throughout. Lines are numbered as git numbers them (`git_lines`), so a
reading and a hunk header or a `git grep -n` line name the same line.

Each use of a name at the tip is sorted as a refusal row, a comment, a
test (a test file, a Rust file whose leading inner attributes hold
`#![cfg(test)]`, or the item, statement or match arm a Rust file gates
with `#[cfg(test)]`) or a reader; every name used at the tip is listed
with its sorts. A gated item
is its one line when that line ends it (`mod tests;`, a trailing comment
aside), and otherwise ends where rustfmt, which CI holds every Rust file
to, ends it: the `}` at its indentation once its block is open, or its
last line before the next line at its indentation (`test_spans`,
`item_close`). A gated item the sweep cannot end is not test code, so a
use there is a reader.

Every error in these readings goes one way: a use the sweep cannot place,
or places unsure, is a reader, which a person judges. The one known way to
take a reader for a comment is a line inside a multi-line string or a
heredoc, in a file other than Rust, that opens with its file's comment
mark: the sweep reads strings across lines in Rust alone.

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
# A hyphenated option name as a source writes it: quoted, with or without
# its dashes, or after `--` on a command line.
HYPHENATED = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)+"
QUOTED_OPTION = re.compile(
    rf"""["'](?:--)?({HYPHENATED})["']|(?<![A-Za-z0-9_-])--({HYPHENATED})(?![A-Za-z0-9_-])"""
)
DECL = re.compile(
    r"^\s*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|extern|default)\s+)*"
    r"(?:fn|struct|enum|trait|type|const|static|mod|function|interface|class)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
# A re-export under the same name declares it too (`pub use a::B as NAME;`).
USE_AS = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+[^;]*\bas\s+([A-Za-z_][A-Za-z0-9_]*)")
DECL_FILES = (".rs", ".ts", ".tsx")
# A refusal row of a grammar table, and a test asserting one.
REFUSAL = re.compile(r'\b(?:rejected|name_is_refused)\(\s*"([a-z][a-z0-9]*(?:-[a-z0-9]+)*)"')
# The files whose comments the sweep reads, by kind (`comment_mark`).
SLASH_COMMENTS = (".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".c", ".h", ".cc", ".cpp",
                  ".hpp", ".go", ".java", ".kt", ".swift")
HASH_COMMENTS = (".py", ".sh", ".bash", ".ps1", ".psm1", ".yml", ".yaml", ".toml", ".cfg",
                 ".conf", ".cmake", ".service")
HASH_NAMES = ("Makefile", "Dockerfile", "CMakeLists.txt")
YAML_FILES = (".yml", ".yaml")
PATHS = ["--", ".", ":(exclude)*.md", ":(exclude)docs/", ":(exclude).cursor/", ":(exclude)*.lock"]
COMMON = set("assert_eq assert_ne expect unwrap matches return Option Result String format".split())
FILES_SHOWN = 4


def git(repo, *args):
    """git's output, decoded and not translated: text mode would end a line
    at a lone `\r`, where git does not (`git_lines`)."""
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    if done.returncode not in (0, 1):
        sys.exit(f"git {' '.join(args[:2])}: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout.decode("utf-8", "replace")


def git_lines(text):
    """`text`'s lines as git numbers them: a line ends at `\n` and nowhere
    else, a CRLF line's `\r` being its ending. `str.splitlines` also ends one
    at a lone `\r`, `\v`, `\f`, U+2028 and others, which would move every
    line after it off the number a hunk header or `git grep -n` gives."""
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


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
    """Each name's uses at `rev`, and their files. An identifier is a word as
    `git grep -w` reads one. A hyphenated name is a use only in its own
    form (`name_form`): `-w` takes a hyphen for a boundary, so it would
    count `x-daemon-address` as `daemon-address`."""
    times = collections.Counter()
    files = collections.defaultdict(set)
    plain = {n for n in names if "-" not in n}
    if plain:
        for line in git_lines(grep_names(repo, rev, plain, paths, "-o", "-w")):
            path, word = strip_rev(rev, line)
            if word in plain:
                times[word] += 1
                files[word].add(path)
    for name in sorted(names - plain):
        form = name_form(name)
        for line in git_lines(git(repo, "grep", "-I", "-F", "-e", name, rev, *paths)):
            path, text = strip_rev(rev, line)
            if found := len(form.findall(text)):
                times[name] += found
                files[name].add(path)
    return times, files


def grep_names(repo, rev, names, paths, *flags):
    """`git grep` at `rev` for any of `names`, fixed strings."""
    with tempfile.NamedTemporaryFile("w", suffix=".pat", delete=False) as pat:
        pat.write("\n".join(sorted(names)) + "\n")
    try:
        return git(repo, "grep", "-I", *flags, "-F", "-f", pat.name, rev, *paths)
    finally:
        os.unlink(pat.name)


def declared_at(repo, rev, names):
    """Which of `names` a Rust or TypeScript file declares at `rev`."""
    if not names:
        return set()
    alternatives = "|".join(sorted(names))
    keyword = r"(fn|struct|enum|trait|type|const|static|mod|function|interface|class)[[:space:]]+"
    found = set()
    for pattern, line_re in ((keyword + f"({alternatives})", DECL), (f"use .* as ({alternatives})", USE_AS)):
        out = git(repo, "grep", "-I", "-h", "-w", "-E", "-e", pattern, rev, "--", *(f"*{s}" for s in DECL_FILES))
        found |= {m.group(1) for line in git_lines(out) if (m := line_re.match(line)) and m.group(1) in names}
    return found


def comment_mark(path):
    """The marks that open a comment in `path`'s kind of file, or () for a
    kind whose comments the sweep does not read: its lines are code."""
    if path.endswith(SLASH_COMMENTS):
        return ("//", "/*")
    if path.endswith(HASH_COMMENTS) or path.rsplit("/", 1)[-1] in HASH_NAMES:
        return ("#",)
    return ()


def comment_lines(path, lines):
    """The 1-based numbers of `lines`, read in order from `path`, that are
    comment and nothing else. A line is comment when it opens with its
    kind's mark and nothing but comment follows: in a C-family file a
    `/* ... */` may close on the line, and what follows its `*/` is read
    again, so `/* c */ code` is code. A `/*` that does not close carries
    its block onto the next lines, which are comment up to the `*/`, and a
    line with code after that `*/` is code. A `/*` after code opens
    nothing, since a string may hold one, and a comment after code leaves
    the line code: what is unsure is code, a reader a person judges. A
    single line, as a diff gives one, is read with no block open before
    it."""
    marks = comment_mark(path)
    found = set()
    inside = False
    for number, raw in enumerate(lines, start=1):
        rest = raw.strip()
        if inside:
            _, closed, rest = rest.partition("*/")
            if not closed:
                found.add(number)
                continue
            inside = False
            if not rest.strip():
                found.add(number)
                continue
        elif not (marks and rest.startswith(marks)):
            continue
        comment, inside = only_comment(rest, marks)
        if comment:
            found.add(number)
    return found


def only_comment(rest, marks):
    """`(comment, open)`: whether `rest`, a line's text from one of `marks`
    on, is comment to its end, and whether a `/*` in it is still open."""
    while True:
        rest = rest.strip()
        if not rest or rest.startswith(tuple(m for m in marks if m != "/*")):
            return True, False
        if "/*" not in marks or not rest.startswith("/*"):
            return False, False
        close = rest.find("*/", 2)
        if close < 0:
            return True, True
        rest = rest[close + 2 :]


def parse_diff(text, comments=None):
    """A unified diff's removed and added lines, comments aside, each with
    its file. A file's header runs from its `diff --git` line to its first
    hunk, and only there is a `---` or `+++` line a file name: a removed
    line reading `-- x` is `--- x` in a hunk. A removed line is the old
    file's (`--- a/`), so a deleted file's lines keep its name past
    `+++ /dev/null`; an added line is the new file's (`+++ b/`).

    `comments(side, path)`, `side` being `"old"` or `"new"`, gives the
    comment line numbers of that side's file read whole, or None; a line
    is then placed by its number, which the hunk headers count. Without
    them, a line is read alone (`comment_lines`)."""
    removed, added = [], []
    old = new = ""
    header = False
    old_at = new_at = 0

    def comment(side, path, number, body):
        whole = comments(side, path) if comments and path else None
        return number in whole if whole is not None else bool(comment_lines(path, [body]))

    for line in git_lines(text):
        if line.startswith("diff --git "):
            header, old, new = True, "", ""
            continue
        if found := HUNK.match(line):
            header = False
            old_at, new_at = int(found.group(1)), int(found.group(2))
            continue
        if header:
            if line.startswith("--- "):
                old = line[6:] if line.startswith("--- a/") else ""
            elif line.startswith("+++ "):
                new = line[6:] if line.startswith("+++ b/") else ""
            continue
        body = line[1:]
        if line.startswith("-"):
            if not comment("old", old, old_at, body):
                removed.append((old, body))
            old_at += 1
        elif line.startswith("+"):
            if not comment("new", new, new_at, body):
                added.append((new, body))
            new_at += 1
        elif line.startswith(" "):
            old_at += 1
            new_at += 1
    return removed, added


# A hunk's header: where its lines start in the old file and in the new.
HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def changed(repo, merge, paths):
    """The merge's removed and added lines, comments aside, with their
    files. A Rust file's comments are read from the file whole on each side
    (`rust_comment_lines`), so a line inside a string is code."""
    revs = {"old": f"{merge}^1", "new": merge}
    read = {}

    def comments(side, path):
        if not path.endswith(".rs"):
            return None
        if (side, path) not in read:
            read[side, path] = rust_comment_lines(git_lines(git(repo, "show", f"{revs[side]}:{path}")))
        return read[side, path]

    return parse_diff(git(repo, "diff", f"{merge}^1", merge, *paths), comments)


def kinds(repo, merge, paths):
    """The merge's gone, undeclared and retired names."""
    removed, added = changed(repo, merge, paths)
    words = set()
    declared = set()
    for path, body in removed:
        words |= set(IDENT.findall(body)) | {a or b for a, b in QUOTED_OPTION.findall(body)}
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


def name_form(name):
    """A hyphenated name as one token, with or without the `--` of a
    command line: `--daemon-address`, `"daemon-address"`, `daemon-address =`,
    never part of a longer name such as `x-daemon-address`."""
    return re.compile(rf"(?<![A-Za-z0-9_-])(?:--)?{re.escape(name)}(?![A-Za-z0-9_-])")


def option_forms(name):
    """How a use of option `name` is written: a test of a line of a path."""
    word = re.escape(name)
    if "-" in name:
        hyphenated = name_form(name)
        return lambda path, text: bool(hyphenated.search(text))
    written = re.compile(
        rf"(?<![A-Za-z0-9_-])--{word}(?![A-Za-z0-9_-])|\"{word}\"|'{word}'|^\s*#?\s*{word}\s*="
    )
    yaml_key = re.compile(rf"^\s*-?\s*{word}\s*:(?!:)")
    return lambda path, text: bool(
        written.search(text) or (path.endswith(YAML_FILES) and yaml_key.search(text))
    )


def rust_lines(lines):
    """Each line of `lines`, a Rust file read whole, as `(code, start,
    unplaced)`: its code; what the line starts inside, `"string"`,
    `"comment"` or None for code; and whether it starts inside a block
    comment and holds code after it, code whose indentation the line does
    not show. A line that opens with a `/* ... */` keeps its own
    indentation, the code after the comment following it. The code is the
    line with its comments cut, a block
    comment's included, and each string's and character's contents
    dropped, its quotes kept, so a brace, a `;` or a comment mark inside one
    (`"}"`, `'{'`, `"http://x"`) counts for nothing. What a line leaves
    open carries onto the next: a string, a raw string to its own number of
    `#`s (`r#"..."#`, `br"..."`), and a block comment, nested ones counted.
    None when the file ends inside a string or a comment: a file the sweep
    cannot read is read as code, its uses readers."""
    out = []
    state = None
    for raw in lines:
        start = state[0] if state else None
        code = []
        lead = None
        at = 0
        while at < len(raw):
            if state is None:
                if raw.startswith("//", at):
                    break
                if raw.startswith("/*", at):
                    state = ["comment", 1]
                    if lead is None and not "".join(code).strip():
                        lead = len(raw) - len(raw.lstrip())
                    at += 2
                elif found := RAW_OPEN.match(raw, at):
                    code.append('"')
                    state = ["raw", '"' + found.group(1)]
                    at = found.end()
                elif raw[at] == '"':
                    code.append('"')
                    state = ["string"]
                    at += 1
                elif found := CHAR.match(raw, at):
                    code.append("''")
                    at = found.end()
                else:
                    code.append(raw[at])
                    at += 1
            elif state[0] == "comment":
                if raw.startswith("/*", at):
                    state[1] += 1
                    at += 2
                elif raw.startswith("*/", at):
                    state[1] -= 1
                    at += 2
                    if not state[1]:
                        state = None
                else:
                    at += 1
            elif state[0] == "string":
                if raw[at] == "\\":
                    at += 2
                elif raw[at] == '"':
                    code.append('"')
                    state = None
                    at += 1
                else:
                    at += 1
            elif raw.startswith(state[1], at):
                code.append('"')
                at += len(state[1])
                state = None
            else:
                at += 1
        text = "".join(code).rstrip()
        if lead is not None and start is None:
            text = raw[:lead] + text.lstrip()
        out.append((text, "string" if start == "raw" else start, start == "comment" and bool(text.strip())))
    return None if state else out


# A raw string's open, its `#`s kept to find its close: `r"`, `r#"`,
# `br##"`; never the end of a longer name, nor a raw identifier (`r#type`).
RAW_OPEN = re.compile(r'(?<![A-Za-z0-9_])[bc]?r(#*)"')
# A Rust character literal, so its `"` opens no string: `'"'`, `'\''`,
# `'\u{7d}'`; a lifetime (`'a`) has no closing quote and is code.
CHAR = re.compile(r"'(?:\\(?:u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2}|.)|[^\\'])'")


def rust_comment_lines(lines):
    """The 1-based numbers of `lines`, a Rust file read whole, that are
    comment and nothing else (`rust_lines`): no code on them, and either
    inside a block comment or holding one. A line inside a string is none.
    A file `rust_lines` cannot read has none."""
    lexed = rust_lines(lines)
    if lexed is None:
        return set()
    return {
        number
        for number, (raw, (code, start, _)) in enumerate(zip(lines, lexed), start=1)
        if not code.strip() and start != "string" and (raw.strip() or start == "comment")
    }


def test_spans(lines):
    """The 1-based `(first, last)` line spans of `lines`, a
    rustfmt-formatted Rust file, that are test code: the whole file when
    `#![cfg(test)]` is among its inner attributes, which come before its
    first item; otherwise each item it gates with `#[cfg(test)]`, the
    attribute included. Each line is read as `rust_lines` gives it, so a
    gate, a brace or an attribute inside a string or a comment is none.

    The item, a statement or a match arm too, is the next line that is not
    blank, a comment or an attribute (one may run over several lines). It
    ends on that line when the line's code ends it: `;`, `,`, or a `}`
    closing every brace it opened. Otherwise it runs to the line
    `item_close` finds, where rustfmt ends it. An item `item_close` cannot
    end has no span, nor does a gate written another way
    (`#[cfg(all(test, ...))]`), nor any in a file `rust_lines` cannot read:
    a use there is a reader, for a person to judge. In rustfmt's layout,
    which CI holds every Rust file to, every error of this reading ends test
    code early or not at all, never late."""
    lexed = rust_lines(lines)
    if lexed is None:
        return []
    attribute = []
    depth = 0
    for code, _, _ in lexed:
        text = code.strip()
        if not depth and not text:
            continue
        if not depth and not text.startswith("#!["):
            break
        attribute.append(text)
        depth += text.count("[") - text.count("]")
        if not depth:
            if "".join(attribute) == "#![cfg(test)]":
                return [(1, len(lines))]
            attribute = []
    spans = []
    for at, (code, _, _) in enumerate(lexed):
        if code.strip() != "#[cfg(test)]":
            continue
        item = at + 1
        depth = 0
        while item < len(lines):
            text = lexed[item][0].strip()
            if depth or text.startswith("#["):
                depth += text.count("[") - text.count("]")
            elif text:
                break
            item += 1
        if item == len(lines) or lexed[item][2]:
            continue
        code = lexed[item][0]
        if code.endswith((";", ",")) or (code.endswith("}") and code.count("{") == code.count("}")):
            spans.append((at + 1, item + 1))
            continue
        close = item_close(lexed, item, code[: len(code) - len(code.lstrip())], code.endswith("{"))
        if close is not None:
            spans.append((at + 1, close + 1))
    return spans


def item_close(lexed, item, indent, opened):
    """The index of the line that ends the item `lexed[item]` begins at
    `indent`, or None; `lexed` is the file's `rust_lines`, and `opened` is
    whether the item's first line opens its block.

    A line that starts inside a string is the item's, and ends nothing. A
    line that starts inside a block comment and holds code after it cannot
    be placed, since its indentation is the comment's: the item has no
    span. Once the block is open, the first later line at `indent` that
    starts with `}` closes it: rustfmt puts the close there. Before it
    opens, a deeper line or a blank one is the item's, and at `indent` a
    line starting with `}` ends it, as does one starting with `)`, `]` or
    `>` that ends with `;` or `,`; such a line that does not, and a `where`
    or `{`, continue it, and any line of the item that ends with `{` opens
    its block. Any other line at `indent`, or one above it, is past the
    item, which then ended on its last line when that line ends with `;` or
    `,`, and otherwise was not read whole and has no span."""
    last = item
    for n in range(item + 1, len(lexed)):
        code, start, unplaced = lexed[n]
        if not code.strip():
            continue
        if unplaced:
            return None
        if opened:
            if code.startswith(indent + "}"):
                return n
            continue
        if start == "string":
            last, opened = n, code.endswith("{")
            continue
        depth = len(code) - len(code.lstrip())
        text = code.strip()
        if depth > len(indent):
            last = n
            continue
        if depth == len(indent):
            if text.startswith("}"):
                return n
            if text.startswith((")", "]", ">")) or text in ("where", "{"):
                if text.endswith((";", ",")):
                    return n
                last, opened = n, text.endswith("{")
                continue
        return last if lexed[last][0].strip().endswith((";", ",")) else None
    return None


def file_reading(repo, rev, path, cache):
    """`path` at `rev`, read once: its comment lines and, for a Rust file,
    its test spans. A Rust file is read whole, strings and block comments
    across lines (`rust_comment_lines`, `test_spans`); any other file by
    its kind's marks (`comment_lines`)."""
    if path not in cache:
        lines = git_lines(git(repo, "show", f"{rev}:{path}"))
        if path.endswith(".rs"):
            cache[path] = (rust_comment_lines(lines), test_spans(lines))
        else:
            cache[path] = (comment_lines(path, lines), [])
    return cache[path]


def is_comment(repo, rev, path, number, cache):
    """Whether line `number` of `path` is comment and nothing else
    (`file_reading`), the file read whole for its block comments."""
    return number in file_reading(repo, rev, path, cache)[0]


def in_tests(repo, rev, path, number, cache):
    """Whether line `number` of `path` is test code: a test file, or an item
    a Rust file gates with `#[cfg(test)]` (`test_spans`)."""
    if re.search(r"(^|/)tests?(/|\.rs$)|_tests?\.rs$|\.test\.tsx?$", path):
        return True
    if not path.endswith(".rs"):
        return False
    return any(first <= number <= last for first, last in file_reading(repo, rev, path, cache)[1])


def word_form(name):
    """A use of `name` as `git grep -w` reads a word: a test of a line of a
    path, as `option_forms`'s is."""
    word = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")
    return lambda path, text: bool(word.search(text))


def sorted_uses(repo, rev, name, forms, paths, cache):
    """`name`'s uses at `rev` written as `forms`, sorted as a refusal row, a
    comment, a test or a reader; and the readers' files. `cache` holds each
    file's reading at `rev` (`file_reading`), shared across names."""
    sorts = collections.Counter()
    files = set()
    out = git(repo, "grep", "-I", "-n", "-F", "-e", name, rev, *paths)
    for line in git_lines(out):
        path, rest = strip_rev(rev, line)
        number, _, text = rest.partition(":")
        if not forms(path, text):
            continue
        if name in REFUSAL.findall(text):
            sorts["refusal"] += 1
        elif is_comment(repo, rev, path, int(number), cache):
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
    for number, raw in enumerate(git_lines(text), start=1):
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
        text = open(path, encoding="utf-8", newline="").read()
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
    cache = {}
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
                forms = option_forms(name) if kind == "retired" or "-" in name else word_form(name)
                sorts, where = sorted_uses(repo, tip, name, forms, paths, cache)
                sorted_out.append(
                    f"{kind} {name} ({', '.join(f'{k} {v}' for k, v in sorted(sorts.items())) or 'no use'})"
                )
                for path in sorted(where):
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
    print("selftest: judgment file, reader verdict, diff files, test spans, own files, comments, option names and forms")
    return 0


def selftest_scan():
    """What the sweep reads. Red edits: name a removed line by the file
    before it, read a diff's Rust line alone or count no hunk context line,
    end the test code at the end of the file, read the sweep's own files,
    read `#` or `*` as a comment in every kind of file, read a line that
    opens with `/*` as comment whatever follows, take a comment after
    `#[cfg(test)]` for its item or a gate with a trailing comment for none,
    drop a one-word option's single-quoted or key form, refuse a hyphenated
    option its `--`, take names only from `"x-y"`, close a gated item only
    on a bare `}` or at any later `}` at its indentation, keep an item going
    past its end or end an unended one at its last line, skip no multi-line
    attribute, read `#![cfg(test)]` nowhere or anywhere; and in reading a
    Rust file whole, cut no comment, count a string's or a character's
    contents, carry no string or comment onto the next line, close a raw
    string at its first `"`, count no nested comment, let a line in a string
    end an item, place code after a block comment the line starts inside,
    drop the indentation of a line that opens with one, or read a file that
    ends inside a string; and end a line where git does not, at a `\r` read
    in text mode or at a separator `str.splitlines` takes."""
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
    # A Rust file's removed line is placed by its number in the old file
    # read whole: inside a string it is code, though it opens with `//`.
    old_rs = ["fn f() {", "// real", '    let s = "', "// in_string_word", '";', "}"]
    diff = "\n".join(["diff --git a/s.rs b/s.rs", "--- a/s.rs", "+++ b/s.rs", "@@ -1,6 +1,4 @@", " fn f() {",
                      " // real", '-    let s = "', "-// in_string_word", '-";', "+    let s = 1;", " }"])
    removed, _ = parse_diff(diff, lambda side, path: rust_comment_lines(old_rs) if side == "old" else set())
    assert ("s.rs", "// in_string_word") in removed, removed
    removed, _ = parse_diff(diff)
    assert ("s.rs", "// in_string_word") not in removed, removed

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
    documented = [
        "#[cfg(test)]",
        "/// The tests.",
        "",
        "mod tests {",
        "    fn t() {}",
        "}",
        "pub fn production() {}",
    ]
    assert test_spans(documented) == [(1, 6)], test_spans(documented)
    spaced = [
        "impl Thing {",
        "    #[cfg(test)]",
        "",
        "    // a helper the tests share",
        "    fn helper() {",
        "        body();",
        "    }",
        "    pub fn production() {}",
        "}",
    ]
    assert test_spans(spaced) == [(2, 7)], test_spans(spaced)

    # A gated item's close or head may carry a trailing comment; a gate
    # with a trailing comment still gates; a multi-line attribute, a block
    # comment and a doc comment sit between a gate and its item.
    trailing = [
        "#[cfg(test)] // the suite",
        "mod tests {",
        "    fn t() {}",
        "} // mod tests",
        "pub fn production() {}",
        "#[cfg(test)]",
        "mod more; // the rest",
        "pub fn also_production() {}",
        "}",
    ]
    assert test_spans(trailing) == [(1, 4), (6, 7)], test_spans(trailing)
    attributed = [
        "#[cfg(test)]",
        "#[allow(",
        "    clippy::unwrap_used,",
        ")]",
        "/* a block",
        "   comment */",
        "mod tests;",
        "pub fn production() {}",
        "}",
    ]
    assert test_spans(attributed) == [(1, 7)], test_spans(attributed)
    fields = [
        "pub struct S {",
        "    #[cfg(test)]",
        "    seen: u32,",
        "    kept: u32,",
        "}",
        "impl S {",
        "    pub fn get(&self) -> u32 {",
        "        self.kept",
        "    }",
        "}",
    ]
    assert test_spans(fields) == [(2, 3)], test_spans(fields)
    # A gated statement, macro call or match arm ends where rustfmt ends it.
    macro = ["#[cfg(test)]", "some_macro!(", "    x", ");", "pub fn production() {}", "}"]
    assert test_spans(macro) == [(1, 4)], test_spans(macro)
    statement = [
        "fn read(&self) {",
        "    #[cfg(test)]",
        "    self.reads",
        "        .lock()",
        "        .push(site);",
        "    #[cfg(not(test))]",
        "    let _ = site;",
        "    self.db.begin_read()",
        "}",
    ]
    assert test_spans(statement) == [(2, 5)], test_spans(statement)
    arm = [
        "    let rpc = match node {",
        "        EngineNode::Real(r) => r,",
        "        #[cfg(test)]",
        "        EngineNode::Owner(owner) => Target::Owner(owner)",
        "            .connect()",
        "            .map_err(|e| e)?,",
        "    };",
        "    production(rpc);",
    ]
    assert test_spans(arm) == [(3, 6)], test_spans(arm)
    closure = ["match x {", "    #[cfg(test)]", "    A => run(|| {", "        go();", "    }),",
               "    B => production(),", "}"]
    assert test_spans(closure) == [(2, 5)], test_spans(closure)
    # A brace in a string or a character counts for nothing, and neither
    # does one in a string the line leaves open.
    for one in ("fn brace() -> char { '}' }", 'fn text() -> &'"'"'static str { "}" }'):
        lines = ["#[cfg(test)]", one, "pub fn production() {", "    uses();", "}"]
        assert test_spans(lines) == [(1, 2)], (one, test_spans(lines))
    opened = ["#[cfg(test)]", 'const T: &str = "a {', "b", '";', "pub fn production() {", "}"]
    assert test_spans(opened) == [(1, 4)], test_spans(opened)
    url = ["#[cfg(test)]", 'const URL: &str = "http://x"; // c', "pub fn p() {}", "}"]
    assert test_spans(url) == [(1, 2)], test_spans(url)
    # A one-line block with a trailing comment ends on its line; a `//` in
    # its string is no comment.
    for one in ("fn one() {} // c", 'fn url() -> &'"'"'static str { "http://x" } // c'):
        lines = ["#[cfg(test)]", one, "pub fn production() {}"]
        assert test_spans(lines) == [(1, 2)], (one, test_spans(lines))
    # A multi-line item that does not close with `}` ends at its own
    # close, or has no span: never at a later item's `}`.
    continued = [
        "#[cfg(test)]",
        "const LIMIT: usize =",
        "    compute();",
        "pub fn production() {",
        "    uses();",
        "}",
    ]
    assert test_spans(continued) == [(1, 3)], test_spans(continued)
    unread = ["#[cfg(test)]", "const LIMIT: usize =", "    compute()", "pub fn production() {", "}"]
    assert test_spans(unread) == [], test_spans(unread)
    stringy = [
        "#[cfg(test)]",
        "mod tests {",
        "    const TOML: &str = r#\"",
        "[section]",
        "}",
        "key = 1",
        "\"#;",
        "    fn t() {}",
        "}",
        "pub fn production() {}",
    ]
    assert test_spans(stringy) == [(1, 9)], test_spans(stringy)
    # What a line leaves open carries onto the next: a gate, a brace or a
    # close inside a string, a raw string or a block comment is none, and
    # `#![cfg(test)]` gates the file only among its leading inner attributes.
    for hidden in (
        ["/*", "#![cfg(test)]", "*/", "pub fn p() {}"],
        ['const S: &str = r#"', "#![cfg(test)]", '"#;', "pub fn p() {}"],
        ["pub fn p() {}", "#![cfg(test)]"],
        ["/*", "#[cfg(test)]", "fn x() {", "*/", "pub fn p() {", "}"],
        ['const S: &str = "', "#[cfg(test)]", "mod t {", '";', "pub fn p() {", "}"],
        ["#[cfg(test)]", "mod t {", "}", 'const S: &str = "', "pub fn p() {}"],
    ):
        assert test_spans(hidden) == [], (hidden, test_spans(hidden))
    # Code after a block comment a line starts inside has no indentation
    # the line shows, so an item whose head or later line holds some has
    # no span; a line that opens with `/* ... */` keeps its own.
    for unplaced in (
        ["#[cfg(test)]", "const X: u32 =", "    1;", "/* c", "*/ pub fn production() {", "    uses();", "}"],
        ["#[cfg(test)]", "mod t {", "    fn x() {}", "/* c", "*/ }", "pub fn production() {", "    uses();", "}"],
        ["impl S {", "    #[cfg(test)]", "    /* c", "    */fn x() {", "    }", "    pub fn p() {", "        uses();",
         "    }", "}"],
    ):
        assert test_spans(unplaced) == [], (unplaced, test_spans(unplaced))
    for labelled, span in (
        (["#[cfg(test)]", "mod t {", "    fn x() {}", "/* c */ }", "pub fn production() {", "    uses();", "}"], (1, 4)),
        (["#[cfg(test)]", "fn t() {", "    f(", "        /* index */ 0,", "    );", "}", "pub fn p() {}"], (1, 6)),
        (["impl S {", "    #[cfg(test)]", "    /* c */ fn x() {", "    }", "    pub fn p() {}", "}"], (2, 4)),
    ):
        assert test_spans(labelled) == [span], (labelled, test_spans(labelled))
    leading = ["//! Tests.", "#![allow(", "    dead_code", ")]", "#![cfg(test)]", "fn t() {}"]
    assert test_spans(leading) == [(1, 6)], test_spans(leading)
    for ended, span in (
        (["#[cfg(test)]", "const S: &str =", '    "a', "{", 'b";', "pub fn p() {", "    uses();", "}"], (1, 5)),
        (["#[cfg(test)]", 'const J: &str = r##"', '"# {', '"##;', "pub fn p() {", "}"], (1, 4)),
        (["#[cfg(test)]", "mod tests {", '    const J: &[u8] = br#"', '"}"', "}", '"#;', "}", "pub fn p() {", "}"],
         (1, 7)),
        (["/* a /* b */", "#[cfg(test)]", "fn x() {}", "*/", "#[cfg(test)]", "fn y() {}", "pub fn p() {}"], (5, 6)),
        (["#[cfg(test)]", "fn q() -> char { '\"' }", "pub fn p() {", "}"], (1, 2)),
        (["#[cfg(test)]", "fn f<'a>(x: &'a str) -> &'a str { x }", "pub fn p() {", "}"], (1, 2)),
    ):
        assert test_spans(ended) == [span], (ended, test_spans(ended))
    carried = ['let s = "', "// in the string", '";', "/* a /* nested */", "still */", "code(); /* opens",
               "inside", "*/", "after(); // c"]
    assert rust_comment_lines(carried) == {4, 5, 7, 8}, rust_comment_lines(carried)
    assert rust_comment_lines(["/* open", "still"]) == set()
    assert test_spans(["//! A test file.", "#![cfg(test)]", "fn t() {}"]) == [(1, 3)]
    assert test_spans(["mod inner {", "    #![cfg(test)]", "}", "pub fn p() {}"]) == []
    signature = [
        "#[cfg(test)]",
        "fn helper<T>(",
        "    t: T,",
        ") -> u32",
        "where",
        "    T: Copy,",
        "{",
        "    1",
        "}",
        "pub fn production() {}",
    ]
    assert test_spans(signature) == [(1, 9)], test_spans(signature)
    listed = ["#[cfg(test)]", "const ALL: [u8; 2] = [", "    1, 2,", "];", "pub fn production() {", "}"]
    assert test_spans(listed) == [(1, 4)], test_spans(listed)

    # A comment is its file kind's, and a line is comment only when nothing
    # but comment is on it: `#` opens a Rust attribute, `*` a dereference
    # or a splat, and code after a closed `/* */` keeps the line code.
    rs = [
        '#[arg(long = "proxy")]',
        "// a comment",
        "/*",
        " * inside",
        " */",
        "*ptr = 1;",
        'let glob = "a/*";',
        "next();",
        "/* lead */ code();",
        "/* one */ // two",
        "/* opens */ /* and stays",
        "   open",
        "*/ after();",
        "call(); // trailing",
        "/* a */ #define X",
    ]
    assert comment_lines("x.rs", rs) == {2, 3, 4, 5, 10, 11, 12}, comment_lines("x.rs", rs)
    for path, line in (("x.py", "# a comment"), ("w.yml", "  # a comment"), ("x.rs", "/* c */"),
                       ("x.ts", "// c")):
        assert comment_lines(path, [line]) == {1}, (path, line)
    for path, line in (("x.py", "    *args,"), ("x.rs", '#[arg(long = "proxy")]'),
                       ("notes.txt", "# not a kind the sweep reads"), ("x.rs", "/* c */ code();"),
                       ("x.py", "x = 1  # c")):
        assert comment_lines(path, [line]) == set(), (path, line)
    removed, _ = parse_diff(
        "\n".join(["diff --git a/c.rs b/c.rs", "--- a/c.rs", "+++ b/c.rs", "@@ -1,3 +1 @@",
                   '-    #[arg(long = "proxy")]', "-    // gone_word", "-    /* c */ kept_word();"])
    )
    assert removed == [("c.rs", '    #[arg(long = "proxy")]'), ("c.rs", "    /* c */ kept_word();")], removed

    # An option name is taken from a removed line in each way a source
    # writes one.
    for line, name in (('"daemon-address"', "daemon-address"), ('"--daemon-address"', "daemon-address"),
                       ("'rpc-bind'", "rpc-bind"), ("run --rpc-bind 1", "rpc-bind")):
        assert {a or b for a, b in QUOTED_OPTION.findall(line)} == {name}, line
    for line in ("well-known", "x--rpc-bind", "--rpc-bind-port"):
        assert "rpc-bind" not in {a or b for a, b in QUOTED_OPTION.findall(line)}, line

    forms = option_forms("proxy")
    for written in ("--proxy", '"proxy"', "'proxy'", "proxy = 1", "run --proxy=x"):
        assert forms("x.py", written) and forms("x.rs", written), written
    for key in ("proxy: on", "  - proxy: on"):
        assert forms("w.yml", key) and not forms("x.rs", key), key
    for prose in ("a proxy here", "proxy::Client", "proxyish: 1", "--socks-proxy", "x--proxy"):
        assert not forms("w.yml", prose), prose
    forms = option_forms("daemon-address")
    for written in ("--daemon-address", '"--daemon-address"', '"daemon-address"', "daemon-address = x",
                    "run --daemon-address=1.2.3.4", "'daemon-address'"):
        assert forms("x.sh", written), written
    for other in ("--old-daemon-address", "x-daemon-address", "--daemon-address-file", "daemon_address"):
        assert not forms("x.sh", other), other

    assert git_lines("a\r\nb\rc\x0bd\x0ce\u2028f\n\ng") == ["a", "b\rc\x0bd\x0ce\u2028f", "", "g"]
    assert git_lines("") == [] and git_lines("a\n") == ["a"]
    # A line git counts once, holding a lone `\r` and a U+2028 in a block
    # comment: the declaration after it keeps git's number on both sides of
    # a diff and at the tip, so it is code, not a comment before it or, the
    # diff's piece ` c` counted as context, the comment after it.
    with tempfile.TemporaryDirectory() as repo:
        commit = ["-c", "user.name=sweep", "-c", "user.email=sweep@invalid", "-c", "commit.gpgsign=false"]
        git(repo, "init", "-q")
        os.mkdir(os.path.join(repo, "src"))
        with open(os.path.join(repo, "src", "x.rs"), "wb") as file:
            file.write("/* a\rb\u2028 c\nd */\npub fn gone() {}\n// after\n".encode())
        git(repo, "add", "src/x.rs")
        git(repo, *commit, "commit", "-q", "--no-verify", "-m", "one")
        uses, _ = sorted_uses(repo, "HEAD", "gone", word_form("gone"), PATHS, {})
        assert uses == {"reader": 1}, uses
        with open(os.path.join(repo, "src", "x.rs"), "wb") as file:
            file.write("/* a\rb\u2028 c\nd */\n// after\n".encode())
        git(repo, *commit, "commit", "-q", "--no-verify", "-a", "-m", "two")
        removed, _ = changed(repo, "HEAD", PATHS)
        assert removed == [("src/x.rs", "pub fn gone() {}")], removed

    with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as away:
        inside = os.path.join(repo, "scripts", "sweep.py")
        outside = os.path.join(away, "judged.tsv")
        assert scope(repo, inside, outside) == PATHS + [f":(exclude){os.path.join('scripts', 'sweep.py')}"], scope(
            repo, inside, outside
        )


if __name__ == "__main__":
    sys.exit(main(sys.argv))
