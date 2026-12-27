# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# IG-3's walk over the RPC wire's names (docs/design/INPUT_GRAMMAR.md Part C).
#
# The glossary is the tree of terms in §3, §11, §14.2 and §19; every RPC
# method, parameter and reply-field name in §17 and §18 is a path through it
# (RPC_WIRE.md RW-Q1, RW-Q10; INPUT_GRAMMAR.md IG-Q42). This gate refuses:
#   - an undefined term: a segment no glossary table defines;
#   - a non-edge: an adjacent pair that is not a parent -> child edge;
#   - a misplaced qualifier: `max` or `min` anywhere but last;
#   - a duplicate definition: a term with two defining rows, counting every
#     `| Term | Parents |` table in the document, as the daemon's own grammar
#     test does, so a staging table left beside §19 is caught here too;
#   - a cycle: a term that is its own ancestor (IG-2);
#   - a method that does not end in a command: its last term must be a view
#     or a verb under the parent its walk used, read from the Kind column
#     (`parent:view` / `parent:verb`, `—` for a bare subject; IG-3);
#   - a kind written only in prose: a row whose meaning carries the italic
#     *view* / *verb* marker must carry the same kinds in its Kind cell, and
#     each Kind pair must name one of the row's own parents;
#   - drift: a method §17 lists that the types do not carry, or the
#     reverse; or a parameter or field name §17 or §18 gives that no type
#     carries.
#
# How a name walks (IG-Q42). A method starts at a subject and each pair is an
# edge; after `dev`, the rest is a reference (IG-Q49). A parameter or field
# walks its holder's path followed by its own terms; failing that, it may be a
# reference: it starts at a subject and each of its own pairs is an edge. A
# name valid neither way is refused. Glossary edges express refinement only.
#
# The names come from the types (RPC_WIRE.md RW-Q7). shekyl-rpc-types renders
# its method table to docs/generated/rpc_wire_schema.tsv, one line per
# method, parameter and field with the holder its walk starts from, and a
# test there holds the committed file equal to the rendering. This gate
# walks that file. No table of names is kept by hand.
#
# The wallet has two more tables: the wallet RPC's methods, parameters and
# fields (docs/generated/wallet_rpc_names.tsv, from shekyl-wallet-rpc's method
# table) and the console's commands and flags (shekyl-cli_commands.tsv, from
# shekyl-cli's catalog). They walk by the same rules (§16.11). The names that
# predate the wallet's own rename (§16.1) are listed in
# scripts/ci/wallet_names_before_rename.tsv; the list only shrinks.
#
# Whether a name holds the kind its last term requires (an `address` holding
# an endpoint, a `_height` holding a count) is the types' own test,
# `shekyl-rpc-types` `wire::tests::every_name_holds_its_kind`.
#
# The status table at the document's head is held to the document too. It has
# one row for each Part (Part A is §0 to §9, the sections before Part B's
# heading), and the gate refuses a row that is missing or names no Part, a
# row whose sections are not its Part's, a row whose questions are not
# exactly those its Part defines, and a row whose `Open:` list is not
# exactly its Part's questions whose own line is not ruled: neither RULED
# nor DERIVED in it, or PROPOSED or RECOMMENDED beside it. A question is
# defined by its `**IG-Qn — ` line, once in the document; a later
# `**IG-Qn amended …**` line is not a second definition.
#
# §2 restates no rule (rule 83's IG-15): rule 83 holds the rules, and §2
# points there and lists the amendments. The gate refuses a line in §2
# that begins a rule, `**IG-<n>`.
#
# Instance of 47-gate-subject-assertion.mdc: an empty glossary or schema is a
# missing subject and fails rather than passing vacuously, and so is a
# document with no status table or no questions.
#
# Usage: check_input_grammar_walk.py [--selftest] [INPUT_GRAMMAR.md [schema.tsv]]

from __future__ import annotations

import os
import pathlib
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOC = os.path.join(ROOT, "docs", "design", "INPUT_GRAMMAR.md")
SCHEMA = os.path.join(ROOT, "docs", "generated", "rpc_wire_schema.tsv")
# The rules IG-1…IG-15 are rule 83's alone (§2); IG-4's terms are read there.
RULE_83 = os.path.join(ROOT, ".cursor", "rules", "83-input-grammar.mdc")

# The wallet's two surfaces (§16.11), each rendered from its own types.
SURFACES = {
    "wallet-rpc": "docs/generated/wallet_rpc_names.tsv",
    "shekyl-cli": "docs/generated/shekyl-cli_commands.tsv",
}
COMMAND_KINDS = {"method", "command"}
# A keyword row is a value on the wire, not a name: it is not walked, and
# its spelling is held to KEYWORD (§16.14).
KEYWORD_KIND = "keyword"
# A code row is an error code's name, read beside its number: not walked, and
# no segment is an IG-4 term (§16.14, IG-Q86).
CODE_KIND = "code"
SURFACE_KINDS = COMMAND_KINDS | {"parameter", "field", "flag", KEYWORD_KIND, CODE_KIND}
KEYWORD = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
# The surfaces whose tables carry keyword rows (§16.14).
KEYWORD_SURFACES = {"wallet-rpc"}
# The names that predate the wallet's rename, and how many are left.
OLD_NAMES_REL = "scripts/ci/wallet_names_before_rename.tsv"
OLD_NAMES_COUNT = 214
# The error codes whose names hold an IG-4 term until their rename, and how
# many are left.
OLD_CODES_REL = "scripts/ci/wallet_codes_before_rename.tsv"
OLD_CODES_COUNT = 21

QUALIFIERS = {"max", "min"}
# Value keywords a parameters cell names that are values, not names.
VALUE_KEYWORDS = {"auto"}  # `tip` is a selector parameter since IG-Q94
WALK_KINDS = ("method", "parameter", "field")
GLOSSARY = [
    ("§3", "## 3. Glossary", "\n## 4."),
    ("§11", "## 11. Glossary", "\n## 12."),
    ("§14.2", "### 14.2", "\n## 15."),
    ("§19", "## 19. Glossary", "\n## 20."),
]
ROW = re.compile(r"^\| ([a-z0-9]+) \|[^\n]*$", re.M)
KINDS = {"view", "verb"}
TICK = re.compile(r"`([^`]+)`")
IDENT = re.compile(r"[a-z][a-z0-9_]*")
# A literal method name. `self.call(method, ...)` is not a name and is skipped.
CALL = re.compile(r"self\.call\('([a-z0-9_]+)'")
DAEMON_PY = os.path.join(ROOT, "utils", "python-rpc", "framework", "daemon.py")


def section(doc: str, start: str, end: str) -> str:
    i = doc.index(start)
    return doc[i:doc.index(end, i)]


def cells(line: str) -> list[str]:
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def glossary(doc: str, errors: list[str]):
    """Edges, subjects, defined terms and kinds; duplicate and stray rows are errors."""
    kinds: dict[tuple[str, str], str] = {}
    defined: dict[str, list[str]] = {}
    gains: list[tuple[str, str]] = []
    edges: set[tuple[str, str]] = set()
    subjects: set[str] = set()
    for name, start, end in GLOSSARY:
        sec = section(doc, start, end)
        parts = [(name, sec, True)]
        if name == "§19":
            i, j = sec.index("**New terms:**"), sec.index("**Terms of §3")
            parts = [("§19 new", sec[i:j], True), ("§19 gains", sec[j:], False)]
        for where, text, defining in parts:
            for m in ROW.finditer(text):
                row = cells(m.group(0))
                term, parents = row[0], [x.strip() for x in row[1].split(",")]
                meaning = row[2] if len(row) > 2 else ""
                kind_cell = row[3] if len(row) > 3 else ""
                if defining:
                    defined.setdefault(term, []).append(where)
                else:
                    gains.append((term, where))
                for p in parents:
                    if p in ("—", "any"):
                        subjects.add(term)
                    elif re.fullmatch(r"[a-z0-9]+", p):
                        edges.add((p, term))
                    else:
                        errors.append(f"{where}: `{term}` has a parent that is no term: {p!r}")
                written = set()
                for pair in (x.strip() for x in kind_cell.split(",") if x.strip()):
                    pm = re.fullmatch(r"(—|[a-z0-9]+):(\w+)", pair)
                    if not pm or pm.group(2) not in KINDS:
                        errors.append(f"{where}: `{term}`'s Kind cell has {pair!r}: a pair is `parent:view` or `parent:verb`")
                        continue
                    if pm.group(1) not in parents:
                        errors.append(f"{where}: `{term}`'s Kind pair {pair!r} names a parent the row does not list")
                    kinds[(term, pm.group(1))] = pm.group(2)
                    written.add(pm.group(2))
                prose = set(re.findall(r"\*(view|verb)\*", meaning))
                if prose and not written:
                    errors.append(f"kind drift: {where}: `{term}` is marked *{'*/*'.join(sorted(prose))}* in its meaning and has no Kind cell")
                elif prose != written and (prose or written):
                    errors.append(f"kind drift: {where}: `{term}`'s meaning marks {sorted(prose)} and its Kind cell says {sorted(written)}")
    # Any other `| Term | Parents |` table defines terms too: the daemon's
    # grammar test (shekyl-daemon-config/tests/grammar_names.rs) reads every
    # one, so a staging table outside the sections above is a second home.
    spans = [(doc.index(start), doc.index(end, doc.index(start))) for _, start, end in GLOSSARY]
    lines = doc.split("\n")
    offset, table_line = 0, None
    for n, line in enumerate(lines, 1):
        inside = any(a <= offset < b for a, b in spans)
        if line.startswith("| Term | Parents |") and not inside:
            table_line = n
        elif table_line and not line.startswith("|"):
            table_line = None
        elif table_line and not inside:
            m = ROW.match(line)
            if m:
                defined.setdefault(m.group(1), []).append(f"the table at line {table_line}")
        offset += len(line) + 1
    for term, wheres in sorted(defined.items()):
        if len(wheres) > 1:
            errors.append(f"duplicate definition: `{term}` is defined in {', '.join(wheres)}")
    for term, where in gains:
        if term not in defined:
            errors.append(f"{where}: `{term}` gains a parent but no table defines it")
    for p, c in sorted(edges):
        for t in (p, c):
            if t not in defined and t not in QUALIFIERS:
                errors.append(f"undefined term: `{t}` is a parent in the glossary but no table defines it")
    return edges, subjects, set(defined), kinds


def cycles(edges: set[tuple[str, str]]) -> list[list[str]]:
    children: dict[str, list[str]] = {}
    for p, c in edges:
        children.setdefault(p, []).append(c)
    found, state, stack = [], {}, []

    def visit(t: str) -> None:
        state[t] = 1
        stack.append(t)
        for c in sorted(children.get(t, [])):
            if state.get(c) == 1:
                found.append(stack[stack.index(c):] + [c])
            elif c not in state:
                visit(c)
        stack.pop()
        state[t] = 2

    for t in sorted(children):
        if t not in state:
            visit(t)
    return found


def schema_rows(text: str, errors: list[str]):
    """The schema file's names: (label, holder path or None for a method, [name]).

    One row per distinct (holder, name): a name that several methods carry
    under one holder is walked once.
    """
    rows, seen = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cells = line.split("\t")
        if len(cells) != 6 or cells[1] not in WALK_KINDS:
            errors.append(f"schema line {n} is not `method kind holder name shown-to shape`: {line!r}")
            continue
        method, kind, holder, name = cells[:4]
        obj = None if kind == "method" else holder.split()
        key = (kind == "method", holder, name)
        if key in seen:
            continue
        seen.add(key)
        rows.append((f"{method} {kind}", obj, [name]))
    return rows


def state_keys(schema: str) -> set[str]:
    """The keys of one-key states (IG-Q70, IG-Q73), from the shape column.

    A state's key is a keyword on the wire, not a walked name, but a §18
    row that names it (`archived`) names something the types carry.
    """
    keys = set()
    for shape in re.findall(r"state ([a-z0-9|-]+)", schema):
        keys.update(shape.split("|"))
    return keys


def drift(doc: str, rows, errors: list[str], carried: set[str]) -> None:
    """§17 and §18 against what the types carry."""
    walked = {n for _, _, ns in rows for n in ns} | carried
    methods = {n for _, obj, ns in rows if obj is None for n in ns}
    s17 = section(doc, "## 17.", "\n## 18.")
    seen17 = set()
    for line in s17.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or cells[0] in ("Served today",) or set(cells[0]) <= {"-"}:
            continue
        for m in TICK.findall(cells[1]):
            seen17.add(m)
            if m not in methods:
                errors.append(f"drift: §17 names the method `{m}`, which the types do not carry")
        for t in TICK.findall(cells[2]):
            keys = re.findall(r'"([a-z][a-z0-9_]*)"\s*:', t) or ([t] if IDENT.fullmatch(t) else [])
            for k in keys:
                if k not in walked and k not in methods and k not in VALUE_KEYWORDS:
                    errors.append(f"drift: §17 names the parameter `{k}`, which no type carries")
    for m in sorted(methods - seen17):
        errors.append(f"drift: the types carry the method `{m}`, which §17 does not list")
    s18 = section(doc, "## 18.", "\n## 19.")
    news = set(re.findall(r"→ `([a-z][a-z0-9_]*)`", s18))
    part_c_cols: list[int] = []
    for line in s18.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|"):
            part_c_cols = []
            continue
        if "Part C" in cells:
            part_c_cols = [i for i, c in enumerate(cells) if c == "Part C"]
            continue
        for i in part_c_cols:
            if i < len(cells):
                news.update(t for t in TICK.findall(cells[i]) if IDENT.fullmatch(t))
    for n in sorted(news - walked):
        errors.append(f"drift: §18 gives the name `{n}`, which no type carries")


def python_client(schema: str) -> list[str]:
    """The Python client's literal calls are the table's method names.

    The client spells each name itself (`utils/python-rpc`). This holds that
    set equal to the method rows. A schema that does not parse is the
    walk's failure, not this one's, so a selftest mutation is left alone.
    The client file is a subject (rule 47): missing, it fails closed.
    """
    parse_errors: list[str] = []
    rows = schema_rows(schema, parse_errors)
    if parse_errors:
        return []
    methods = {name for _, holder, names in rows if holder is None for name in names}
    if not os.path.exists(DAEMON_PY):
        return [f"python client: {DAEMON_PY} is missing: no subject to check (rule 47)"]
    with open(DAEMON_PY, encoding="utf-8") as source:
        calls = set(CALL.findall(source.read()))
    errors = [f"python client does not call `{name}`, which the types carry" for name in sorted(methods - calls)]
    errors += [f"python client calls `{name}`, which the types do not carry" for name in sorted(calls - methods)]
    return errors


def walk_fault(where: str, obj: list[str] | None, segs: list[str], edges, subjects, defined, kinds) -> str | None:
    """Why a name is not a path through the glossary, or None when it is.

    `obj` is the holder's path, or None for a method or a command, which must
    start at a subject and end in a view or a verb.
    """
    def pairs_bad(path: list[str]) -> list[tuple[str, str]]:
        return [(a, b) for a, b in zip(path, path[1:]) if b not in QUALIFIERS and (a, b) not in edges]

    undefined = [s for s in segs if s not in defined and s not in QUALIFIERS]
    if undefined:
        return f"undefined term: {where} uses {', '.join('`' + s + '`' for s in undefined)}"
    if any(s in QUALIFIERS for s in segs[:-1]):
        return f"misplaced qualifier: {where}: `max` and `min` may only end a path"
    if obj is None:
        if segs[0] not in subjects:
            return f"non-edge: {where} starts at `{segs[0]}`, which is not a subject"
        path = segs[1:] if segs[0] == "dev" and len(segs) > 1 and segs[1] in subjects else segs
        bad = pairs_bad(path)
        parent = path[-2] if len(path) > 1 else "—"
        if not bad and kinds.get((path[-1], parent)) not in KINDS:
            under = f"under `{parent}`" if parent != "—" else "bare"
            return f"not a command: {where} ends in `{path[-1]}`, which is neither a view nor a verb {under}"
    else:
        bad = pairs_bad(obj + segs)
        if bad and segs[0] in subjects and not pairs_bad(segs):
            bad = []  # a reference
    if bad:
        return f"non-edge: {where}: " + ", ".join(f"`{a}` -> `{b}`" for a, b in bad) + " (and not a reference)"
    return None


def surface_rows(text: str, label: str, errors: list[str]) -> list[tuple[str, str, str, str]]:
    """A wallet table's rows: (method or command, kind, holder, name)."""
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cells = line.split("\t")
        if len(cells) != 4 or cells[1] not in SURFACE_KINDS:
            errors.append(f"{label} line {n} is not `method kind holder name`: {line!r}")
            continue
        rows.append(tuple(cells))
    return rows


def old_names(text: str, errors: list[str]) -> set[tuple[str, str, str]]:
    """The names that predate the wallet's rename: (surface, holder, name)."""
    old = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cells = line.split("\t")
        if len(cells) != 3 or cells[0] not in SURFACES:
            errors.append(f"{OLD_NAMES_REL} line {n} is not `surface holder name`: {line!r}")
        elif tuple(cells) in old:
            errors.append(f"{OLD_NAMES_REL} line {n} repeats {line!r}")
        else:
            old.add(tuple(cells))
    return old


def old_codes(text: str, errors: list[str]) -> set[str]:
    """The error codes whose names keep an IG-4 term until their rename."""
    old = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        if "\t" in line or not line.strip():
            errors.append(f"{OLD_CODES_REL} line {n} is not one code's name: {line!r}")
        elif line in old:
            errors.append(f"{OLD_CODES_REL} line {n} repeats {line!r}")
        else:
            old.add(line)
    return old


def negations(rule: str, errors: list[str]) -> set[str]:
    """IG-4's refused terms, read from its own sentence in rule 83, never a copy."""
    m = re.search(r"\*\*IG-4 No negation\.\*\*\s+No term is (.+?)\.\s", rule, re.S)
    terms = set(re.findall(r"`([a-z]+)`", m.group(1))) if m else set()
    if not terms:
        errors.append("IG-4's sentence lists no term: no negation to refuse (rule 47)")
    return terms


def check_wallet(doc: str, rule: str, surfaces: dict[str, str], old_text: str, codes_text: str,
                 old_count: int = OLD_NAMES_COUNT, codes_count: int = OLD_CODES_COUNT) -> list[str]:
    """The wallet RPC's and the console's names (§16.11).

    A name is a glossary path, or it is on the list of names that predate the
    wallet's own rename (§16.1). The list only shrinks: a row whose name is
    gone, or now walks, is refused, and so is a list longer than its count.
    An error code's name has no IG-4 term as a segment, or it is on the
    second list, which shrinks the same way (§16.14).
    """
    errors: list[str] = []
    edges, subjects, defined, kinds = glossary(doc, [])  # its own faults are check()'s
    old = old_names(old_text, errors)
    held_codes = old_codes(codes_text, errors)
    negated = negations(rule, errors)
    if len(old) != old_count:
        errors.append(f"{OLD_NAMES_REL} holds {len(old)} names and OLD_NAMES_COUNT is {old_count}: "
                      "the list only shrinks, and the count goes down with it")
    if len(held_codes) != codes_count:
        errors.append(f"{OLD_CODES_REL} holds {len(held_codes)} codes and OLD_CODES_COUNT is {codes_count}: "
                      "the list only shrinks, and the count goes down with it")
    unwalked = set()
    negated_codes = set()
    for surface, text in surfaces.items():
        rows = surface_rows(text, SURFACES[surface], errors)
        if not any(kind in COMMAND_KINDS for _, kind, _, _ in rows):
            errors.append(f"{SURFACES[surface]} names no method: no subject to check (rule 47)")
        if surface in KEYWORD_SURFACES and not any(kind == KEYWORD_KIND for _, kind, _, _ in rows):
            errors.append(f"{SURFACES[surface]} names no keyword: no subject to check (rule 47)")
        if surface in KEYWORD_SURFACES and not any(kind == CODE_KIND for _, kind, _, _ in rows):
            errors.append(f"{SURFACES[surface]} names no error code: no subject to check (rule 47)")
        seen = set()
        for method, kind, holder, name in rows:
            if kind == KEYWORD_KIND:
                if not KEYWORD.fullmatch(name):
                    errors.append(f"keyword: {surface}: {method}: `{name}` is not lower-case and "
                                  "hyphenated (§16.14)")
                for word in sorted(set(name.split("-")) & negated):
                    errors.append(f"keyword: {surface}: {method}: `{name}` has IG-4's term `{word}` "
                                  "as a word (§16.14)")
                continue
            if kind == CODE_KIND:
                terms = sorted(set(name.lower().split("_")) & negated)
                if terms:
                    negated_codes.add(name)
                    if name not in held_codes:
                        errors.append(f"code: {surface}: `{name}` has IG-4's term `{terms[0]}` as a segment "
                                      "(§16.14, IG-Q86)")
                continue
            key = (surface, holder, name)
            if key in seen:
                continue
            seen.add(key)
            obj = None if kind in COMMAND_KINDS else holder.split()
            why = walk_fault(f"{surface}: {method} {kind}: `{name}`", obj, re.split(r"[ _-]", name),
                             edges, subjects, defined, kinds)
            if why is None:
                continue
            unwalked.add(key)
            if key not in old:
                errors.append(why)
    for surface, holder, name in sorted(old - unwalked):
        errors.append(f"stale: {OLD_NAMES_REL} lists `{name}` ({surface}, under `{holder or '—'}`), which is gone "
                      "or is now a glossary path: delete the row")
    for name in sorted(held_codes - negated_codes):
        errors.append(f"stale: {OLD_CODES_REL} lists `{name}`, which is gone or holds no IG-4 term: "
                      "delete the row")
    return errors


STATUS_HEADER = "| Part | Sections | Questions | Status |"
PART_HEADING = re.compile(r"^## (\d+)\. Part ([A-Z]) — ")
SECTION_HEADING = re.compile(r"^## (\d+)\.")
QUESTION_LINE = re.compile(r"^\s*(?:- )?\*\*IG-Q(\d+) — ")
QUESTION_REF = re.compile(r"IG-Q(\d+)(?:…IG-Q(\d+))?")
RULES_HEADING = "## 2. The rules"
RULE_LINE = re.compile(r"^\*\*IG-\d+\b")


def rules_pointer(doc: str) -> list[str]:
    """§2 points to rule 83 and lists the amendments: no line in it begins a rule."""
    lines = doc.splitlines()
    try:
        head = lines.index(RULES_HEADING)
    except ValueError:
        return [f"rules: the document has no `{RULES_HEADING}` section: no subject to check (rule 47)"]
    errors = []
    for n, line in enumerate(lines[head + 1:], head + 2):
        if line.startswith("## "):
            break
        if RULE_LINE.match(line):
            errors.append(f"rules: line {n} of §2 restates a rule; the rules are rule 83's: {line[:60]}")
    return errors


def question_head(lines: list[str], i: int) -> str:
    """A question's own line, from its opening `**` to the closing one, which
    may fall on a later line."""
    text = lines[i]
    j = i
    while text.count("**") < 2 and j + 1 < len(lines):
        j += 1
        text += " " + lines[j]
    start = text.index("**") + 2
    end = text.find("**", start)
    return text[start:end] if end >= 0 else text[start:]


def is_open(head: str) -> bool:
    settled = "RULED" in head or "DERIVED" in head
    return not settled or "PROPOSED" in head or "RECOMMENDED" in head


def doc_parts(doc: str):
    """Each Part as (letter, first section, last section, questions, open
    questions), and the faults of the questions' definitions."""
    lines = doc.splitlines()
    faults: list[str] = []
    bounds = [(next((i for i, l in enumerate(lines) if l.startswith("## 0.")), 0), "A")]
    bounds += [(i, m.group(2)) for i, l in enumerate(lines) if (m := PART_HEADING.match(l))]
    seen: dict[int, str] = {}
    parts = []
    for k, (start, letter) in enumerate(bounds):
        end = bounds[k + 1][0] if k + 1 < len(bounds) else len(lines)
        secs = [int(m.group(1)) for l in lines[start:end] if (m := SECTION_HEADING.match(l))]
        qs: set[int] = set()
        open_qs: set[int] = set()
        for i in range(start, end):
            m = QUESTION_LINE.match(lines[i])
            if not m:
                continue
            n = int(m.group(1))
            if n in seen:
                faults.append(f"status: IG-Q{n} is defined twice, in Part {seen[n]} and Part {letter}")
            seen[n] = letter
            qs.add(n)
            if is_open(question_head(lines, i)):
                open_qs.add(n)
        parts.append((letter, secs[0] if secs else None, secs[-1] if secs else None, qs, open_qs))
    return parts, faults


def question_set(cell: str) -> set[int]:
    out: set[int] = set()
    for m in QUESTION_REF.finditer(cell):
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        out.update(range(lo, hi + 1))
    return out


def status_table(doc: str) -> list[str]:
    """The status table against the Parts, their sections and questions."""
    lines = doc.splitlines()
    try:
        head = lines.index(STATUS_HEADER)
    except ValueError:
        return ["status: the document has no status table: no subject to check (rule 47)"]
    rows = {}
    errors_rows: list[str] = []
    for line in lines[head + 2:]:
        if not line.startswith("|"):
            break
        row = cells(line)
        if len(row) != 4:
            errors_rows.append(f"status: a row has {len(row)} cells, not 4: {line.strip()}")
            continue
        part, secs, qs, status = row
        letter = part.split(" — ")[0].strip()
        if letter in rows:
            errors_rows.append(f"status: Part {letter} has a second row in the status table")
            continue
        rows[letter] = (secs, qs, status)
    parts, errors = doc_parts(doc)
    errors = errors_rows + errors
    if not any(p[3] for p in parts):
        return errors + ["status: the document defines no questions: no subject to check (rule 47)"]
    letters = [p[0] for p in parts]
    for letter in rows:
        if letter not in letters:
            errors.append(f"status: the row for Part {letter} names no Part of the document")
    for letter, first, last, qs, open_qs in parts:
        if letter not in rows:
            errors.append(f"status: Part {letter} has no row in the status table")
            continue
        secs, qcell, status = rows[letter]
        want = f"§{first}" if first == last else f"§{first}–§{last}"
        if secs != want:
            errors.append(f"status: Part {letter}'s row gives sections {secs}; the Part is {want}")
        listed = question_set(qcell)
        if listed != qs:
            errors.append(
                f"status: Part {letter}'s row lists questions {sorted(listed - qs)} it does not define"
                f" and omits {sorted(qs - listed)} it does"
            )
        _, _, tail = status.partition("Open:")
        named = question_set(tail)
        if named != open_qs:
            errors.append(
                f"status: Part {letter}'s Open list names {sorted(named - open_qs)} whose line is ruled"
                f" and omits {sorted(open_qs - named)} whose line is not"
            )
    return errors


def check(doc: str, schema: str) -> list[str]:
    errors: list[str] = []
    edges, subjects, defined, kinds = glossary(doc, errors)
    if not edges or not defined:
        return errors + ["the glossary is empty: no subject to check (rule 47)"]
    for cyc in cycles(edges):
        errors.append("cycle: " + " -> ".join(cyc))
    rows = schema_rows(schema, errors)
    if not rows or not any(obj is None for _, obj, _ in rows):
        return errors + ["the schema has no names, or no methods: no subject to check (rule 47)"]

    for label, obj, names in rows:
        for name in names:
            why = walk_fault(f"{label}: `{name}`", obj, name.split("_"), edges, subjects, defined, kinds)
            if why:
                errors.append(why)
    drift(doc, rows, errors, state_keys(schema))
    errors.extend(status_table(doc))
    errors.extend(rules_pointer(doc))
    return errors


def selftest_wallet(doc: str, rule: str, surfaces: dict[str, str], old_text: str, codes_text: str) -> int:
    """Red edits of the wallet's tables; returns the failing cases."""
    def field(name: str, holder: str = "stake") -> dict[str, str]:
        return {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + f"stake\tfield\t{holder}\t{name}\n"}

    old_rows = [line for line in old_text.splitlines() if line and not line.startswith("#")]
    gone = f"{old_text}wallet-rpc\tstake\tselftest_gone\n"
    listed_path = f"{old_text}wallet-rpc\tstake\tarchival_size\n"
    cases = [
        ("a wallet field named `storage_bytes`", field("storage_bytes"), old_text, OLD_NAMES_COUNT, "undefined term"),
        ("a wallet field that is a listed name under another holder",
         field("restore_height_hint", "tx"), old_text, OLD_NAMES_COUNT, "undefined term"),
        ("a wallet method `get_stake`",
         {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "get_stake\tmethod\t\tget_stake\n"},
         old_text, OLD_NAMES_COUNT, "undefined term"),
        ("a console flag `--storage-bytes`",
         {**surfaces, "shekyl-cli": surfaces["shekyl-cli"] + "stake add\tflag\tstake add\tstorage-bytes\n"},
         old_text, OLD_NAMES_COUNT, "undefined term"),
        ("`storage_bytes` put on the list of old names",
         field("storage_bytes"), old_text + "wallet-rpc\tstake\tstorage_bytes\n", OLD_NAMES_COUNT, "the list only shrinks"),
        ("a listed name that no table carries", surfaces, gone, OLD_NAMES_COUNT + 1, "stale"),
        ("a listed name that is a glossary path", surfaces, listed_path, OLD_NAMES_COUNT + 1, "stale"),
        ("a listed name deleted from the list while the wire carries it",
         surfaces, old_text.replace(old_rows[0] + "\n", "", 1), OLD_NAMES_COUNT - 1, "shekyl"),
        ("rule 47: an empty wallet table", {**surfaces, "wallet-rpc": ""}, old_text, OLD_NAMES_COUNT, "no subject"),
        ("a keyword with an underscore",
         {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "stake\tkeyword\t\tended_unconfirmed\n"},
         old_text, OLD_NAMES_COUNT, "not lower-case and hyphenated"),
        ("an upper-case keyword",
         {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "stake\tkeyword\t\tWrongAmount\n"},
         old_text, OLD_NAMES_COUNT, "not lower-case and hyphenated"),
        ("a keyword with a doubled hyphen",
         {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "stake\tkeyword\t\tnone--held\n"},
         old_text, OLD_NAMES_COUNT, "not lower-case and hyphenated"),
        ("a keyword with an IG-4 term",
         {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "error\tkeyword\t\tnot-a-store\n"},
         old_text, OLD_NAMES_COUNT, "IG-4's term `not`"),
        ("rule 47: a wallet table with no keyword",
         {**surfaces, "wallet-rpc": "\n".join(line for line in surfaces["wallet-rpc"].splitlines()
                                              if "\tkeyword\t" not in line) + "\n"},
         old_text, OLD_NAMES_COUNT, "names no keyword"),
        ("rule 47: a wallet table with no error code",
         {**surfaces, "wallet-rpc": "\n".join(line for line in surfaces["wallet-rpc"].splitlines()
                                              if "\tcode\t" not in line) + "\n"},
         old_text, OLD_NAMES_COUNT, "names no error code"),
    ]
    held_rows = [line for line in codes_text.splitlines() if line and not line.startswith("#")]
    planted = {**surfaces, "wallet-rpc": surfaces["wallet-rpc"] + "error\tcode\t\tSTAKE_NOT_SELFTEST\n"}
    code_cases = [
        ("a new error code `STAKE_NOT_SELFTEST`", planted, codes_text, OLD_CODES_COUNT,
         "IG-4's term `not` as a segment"),
        ("`STAKE_NOT_SELFTEST` put on the list of codes", planted, codes_text + "STAKE_NOT_SELFTEST\n",
         OLD_CODES_COUNT, "the list only shrinks"),
        ("a listed code no table carries", surfaces, codes_text + "WALLET_NOT_SELFTEST\n",
         OLD_CODES_COUNT + 1, "stale"),
        ("a listed code that holds no IG-4 term", surfaces, codes_text + "WALLET_ALREADY_OPEN\n",
         OLD_CODES_COUNT + 1, "stale"),
        ("a listed code deleted from the list while the wire carries it",
         surfaces, codes_text.replace(held_rows[0] + "\n", "", 1), OLD_CODES_COUNT - 1, "IG-4's term"),
    ]
    failed = 0
    unlisted = rule.replace("**IG-4 No negation.**", "**IG-4 Negation.**", 1)
    errs = check_wallet(doc, unlisted, surfaces, old_text, codes_text) if unlisted != rule else []
    if any("IG-4's sentence lists no term" in e for e in errs):
        print("ok    rule 47: IG-4's sentence not found: refused")
    else:
        print(f"FAIL  rule 47: IG-4's sentence not found: expected a refusal, got {errs or 'none'}")
        failed += 1
    base = check_wallet(doc, rule, surfaces, old_text, codes_text)
    if base:
        print("FAIL  the wallet's tables as they stand must pass:\n  " + "\n  ".join(base))
        failed += 1
    else:
        print("ok    the wallet's tables as they stand pass")
    for title, edited, old, count, expect in cases:
        if edited == surfaces and old == old_text:
            print(f"FAIL  {title}: the edit did not apply")
            failed += 1
            continue
        errs = check_wallet(doc, rule, edited, old, codes_text, count)
        if any(expect in e for e in errs):
            print(f"ok    {title}: refused ({next(e for e in errs if expect in e)})")
        else:
            print(f"FAIL  {title}: expected a `{expect}` refusal, got {errs or 'none'}")
            failed += 1
    for title, edited, codes, count, expect in code_cases:
        if edited == surfaces and codes == codes_text:
            print(f"FAIL  {title}: the edit did not apply")
            failed += 1
            continue
        errs = check_wallet(doc, rule, edited, old_text, codes, codes_count=count)
        if any(expect in e for e in errs):
            print(f"ok    {title}: refused ({next(e for e in errs if expect in e)})")
        else:
            print(f"FAIL  {title}: expected a `{expect}` refusal, got {errs or 'none'}")
            failed += 1
    return failed


def selftest(doc: str, rule: str, schema: str, surfaces: dict[str, str], old_text: str, codes_text: str) -> int:
    def add_name(holder: str, name: str, kind: str = "field") -> str:
        return schema + f"selftest\t{kind}\t{holder}\t{name}\tstatus\ttext\n"

    def add_row(table_marker: str, row: str) -> str:
        i = doc.index(table_marker)
        j = doc.index("\n| ", doc.index("|---", i))
        return doc[:j] + "\n" + row + doc[j:]

    def add_method_doc(name: str) -> str:
        i = doc.index("## 17.")
        j = doc.index("\n| ", doc.index("|---", i))
        return doc[:j] + f"\n| selftest | `{name}` | — | chain | selftest |" + doc[j:]

    def drop(name: str) -> str:
        return "".join(line + "\n" for line in schema.splitlines() if line.split("\t")[3:4] != [name])

    cases = [
        ("add chain_coinbase as a method in §17 and the types",
         add_method_doc("chain_coinbase"), add_name("", "chain_coinbase", "method"),
         "ends in `coinbase`, which is neither a view nor a verb under `chain`"),
        ("a meaning marked *view* with no Kind cell",
         add_row("**New terms:**", "| selftestview | chain | *view* — a selftest | |"), schema, "kind drift"),
        ("a Kind cell that disagrees with its meaning's marker",
         add_row("**New terms:**", "| selftestview | chain | *view* — a selftest | chain:verb |"), schema, "kind drift"),
        ("a Kind pair naming a parent the row does not list",
         add_row("**New terms:**", "| selftestview | chain | *view* — a selftest | block:view |"), schema, "does not list"),
        ("a field `socks_tor` under `daemon`: socks -> tor", doc, add_name("daemon", "socks_tor"), "non-edge"),
        ("a method that starts below a subject: `socks_tor`",
         add_method_doc("socks_tor"), add_name("", "socks_tor", "method"), "non-edge"),
        ("a field `age_ms` under `sync session header`: `ms` is a unit, no term",
         doc, add_name("sync session header", "age_ms"), "undefined term"),
        ("an undefined term: `bogus`", doc, add_name("daemon", "bogus"), "undefined term"),
        ("a misplaced qualifier: `weight_max_total`", doc, add_name("txpool", "weight_max_total"), "misplaced qualifier"),
        ("a duplicate definition: `height` again in §19",
         add_row("**New terms:**", "| height | block | a duplicate |"), schema, "duplicate definition"),
        ("a staging table outside §19 that defines `hiding` again",
         doc.replace("## 23. Part E", "| Term | Parents | Meaning |\n|---|---|---|\n| hiding | daemon | a duplicate |\n\n## 23. Part E", 1),
         schema, "duplicate definition"),
        ("add a cycle: `block` under `header`",
         add_row("**Terms of §3", "| block | header | a cycle |"), schema, "cycle"),
        ("drift: §18 gives `stalled`, the types drop it", doc, drop("stalled"), "drift"),
        ("drift: the types carry a method §17 does not list",
         doc, add_name("", "chain_alt_list", "method"), "drift"),
        ("rule 47: an empty schema", doc, "# method\tkind\tholder\tname\tshown-to\tshape\n", "no subject"),
        ("status: Part L's row deleted",
         "\n".join(l for l in doc.splitlines() if not l.startswith("| L — ")), schema, "Part L has no row"),
        ("status: a row for a Part the document lacks",
         doc.replace("| A — ", "| Z — nothing | §99 | IG-Q999 | RULED. |\n| A — ", 1), schema, "names no Part"),
        ("status: Part C's sections end at §19",
         doc.replace("| C — the RPC wire's names | §16–§20 |", "| C — the RPC wire's names | §16–§19 |", 1),
         schema, "the Part is §16–§20"),
        ("status: Part C's row drops IG-Q126…IG-Q128",
         doc.replace("| IG-Q42…IG-Q57, IG-Q126…IG-Q128, IG-Q140 |", "| IG-Q42…IG-Q57, IG-Q140 |", 1), schema, "omits [126, 127, 128]"),
        ("status: Part C's Open list drops IG-Q128",
         doc.replace("Open: IG-Q127, IG-Q128.", "Open: IG-Q127.", 1), schema, "omits [128]"),
        ("status: IG-Q127's line ruled while the Open list still names it",
         doc.replace("**IG-Q127 — the state's name — RECOMMENDED 2026-12-23; the name is Rick's to rule.**",
                     "**IG-Q127 — the state's name — RULED 2026-12-27 (Rick).**", 1), schema, "names [127] whose line is ruled"),
        ("status: a partly ruled line stays open (IG-Q139 dropped from Part O's Open list)",
         doc.replace(", IG-Q138, IG-Q139. |", ", IG-Q138. |", 1), schema, "omits [139]"),
        ("status: IG-Q12 defined a second time in Part B",
         doc.replace("## 15. Questions for Part B", "## 15. Questions for Part B\n\n**IG-Q12 — again — RULED.**", 1),
         schema, "IG-Q12 is defined twice"),
        ("status: Part L's row loses its Status cell",
         doc.replace("| L — ", "| L — x | §33 |\n| L0 — ", 1), schema, "cells, not 4"),
        ("status: a second row for Part L",
         doc.replace("| L — ", "| L — again | §33 | IG-Q112…IG-Q114 | RULED. |\n| L — ", 1), schema,
         "Part L has a second row"),
        ("rules: §2 restates IG-13",
         doc.replace("## 3. Glossary", "**IG-13 Inputs come from the table, and nowhere else.**\n\n## 3. Glossary", 1),
         schema, "restates a rule"),
        ("rule 47: no §2", doc.replace(RULES_HEADING + "\n", "## 2. Rules\n", 1), schema, "no `## 2. The rules`"),
        ("rule 47: no status table", doc.replace(STATUS_HEADER, "| Part | Status |", 1), schema, "no status table"),
    ]
    base = check(doc, schema)
    failed = 0
    if base:
        print("FAIL  the document and schema as they stand must pass:\n  " + "\n  ".join(base))
        failed += 1
    else:
        print("ok    the document and schema as they stand pass")
    for title, mutated_doc, mutated_schema, expect in cases:
        if mutated_doc == doc and mutated_schema == schema:
            print(f"FAIL  {title}: the edit did not apply")
            failed += 1
            continue
        errs = check(mutated_doc, mutated_schema)
        if any(expect in e for e in errs):
            print(f"ok    {title}: refused ({next(e for e in errs if expect in e)})")
        else:
            print(f"FAIL  {title}: expected a `{expect}` refusal, got {errs or 'none'}")
            failed += 1
    failed += selftest_wallet(doc, rule, surfaces, old_text, codes_text)
    print(f"{failed} failing case(s)")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    path = args[0] if args else DOC
    schema_path = args[1] if len(args) > 1 else SCHEMA
    wallet_files = [os.path.join(ROOT, rel) for rel in (*SURFACES.values(), OLD_NAMES_REL, OLD_CODES_REL)]
    for p in (path, schema_path, RULE_83, *wallet_files):
        if not os.path.exists(p):
            print(f"input grammar walk: {p} is missing: no subject to check (rule 47)")
            return 1
    with open(path, encoding="utf-8") as source:
        doc = source.read()
    with open(schema_path, encoding="utf-8") as source:
        schema = source.read()
    rule = pathlib.Path(RULE_83).read_text(encoding="utf-8")
    *tables, old_text, codes_text = (pathlib.Path(p).read_text(encoding="utf-8") for p in wallet_files)
    surfaces = dict(zip(SURFACES, tables))
    if "--selftest" in argv:
        return selftest(doc, rule, schema, surfaces, old_text, codes_text)
    errors = check(doc, schema)
    errors.extend(python_client(schema))
    errors.extend(check_wallet(doc, rule, surfaces, old_text, codes_text))
    for e in errors:
        print(e)
    if errors:
        print(f"\ninput grammar walk: {len(errors)} refusal(s)")
        return 1
    rows = schema_rows(schema, [])
    print(
        f"input grammar walk: {len(rows)} names walked over the glossary, "
        "acyclic; the python client matches the method table"
    )
    carried = {(k, r[2], r[3]) for k, t in surfaces.items() for r in surface_rows(t, k, [])}
    print(
        f"input grammar walk: {len(carried)} names on the wallet's surfaces, "
        f"{OLD_NAMES_COUNT} of them from before its rename"
    )
    codes = {r[3] for r in surface_rows(surfaces["wallet-rpc"], "wallet-rpc", []) if r[1] == CODE_KIND}
    print(f"input grammar walk: {len(codes)} wallet error codes, {OLD_CODES_COUNT} of them holding an IG-4 term "
          "until their rename")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
