#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Every command a Shekyl program prints for a person to type is spelled by
# one owner per program: `shekyl-cli`'s by `shekyl_rpc_types::operator`,
# `shekyld`'s by `shekyl_daemon_config::command`. Each names the network
# unless it is mainnet, the program's default.
#
# Both programs act on mainnet unless `--network` names another network. A
# command written out by hand anywhere else, without the network, sends a
# testnet or stagenet operator who runs it to mainnet's node, wallets or
# keys. That happened in ten places before this gate (core #1853), and in
# the console key's reset line after it. The gate refuses command text in
# any Rust source but the owners:
#
#   - `shekyl-cli` followed by one of its options (`--network`, ...) or by a
#     command path;
#   - `shekyld` followed by one of its options (`--service`, `--network`,
#     `--rpc-console-key-reset`, ...);
#   - a command path of two or more words inside backticks
#     (`rpc key create`, `wallet open <name>`);
#   - a command path of two or more words after a format placeholder, the
#     way a program name held elsewhere is put in front of one
#     ("{} rpc key show", "{PROGRAM} rpc bundle show").
#
# The command paths are read from the CLI's own catalog
# (rust/shekyl-cli/src/catalog.rs, each command's `usage`), its options
# from its table (rust/shekyl-cli/src/table.rs) and the daemon's options
# from the daemon's table (rust/shekyl-daemon-config/src/table.rs), never
# typed here, so a command or option added to a grammar is covered without
# editing this gate. The daemon and the service installer print no
# `shekyl-cli` command: they return typed refusals for the program the
# operator types into to render, so they may not name the CLI's owner. Comments are not program output and are not read; tests are read,
# so a test pins a command through the owner too. A string continued over
# lines with a trailing `\` is read as one line.
#
# Not covered: other programs' commands, shell scripts
# under contrib/, documents under docs/, and the
# GUI's sources, which live in their own repository and spell commands
# through the same owner. A command path bare in a string ("rpc key
# create") is not read: the grammar's own parsing tests are made of them,
# and two-word paths ("block header", "chain height") are ordinary prose,
# so reading them refused 441 lines, nearly all of them no command printed
# for anyone. A one-word command (`help`) is not read either.
#
# Instance of 47-gate-subject-assertion.mdc: the gate asserts both owners
# exist, that the catalog gave it command paths (with `rpc key create`
# among them), that the daemon's table gave it `service`, `network` and
# `rpc-console-key-reset`, and that it read Rust files at all.
#
# Usage: check_operator_commands.py [--selftest] [ROOT]

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

OWNER = Path("rust/shekyl-rpc-types/src/operator.rs")
DAEMON_OWNER = Path("rust/shekyl-daemon-config/src/command.rs")
CATALOG = Path("rust/shekyl-cli/src/catalog.rs")
TABLE = Path("rust/shekyl-cli/src/table.rs")
DAEMON_TABLE = Path("rust/shekyl-daemon-config/src/table.rs")
OPTION = re.compile(r'^\s*row\(\s*"([a-z][a-z0-9-]*)"', re.MULTILINE)
# The daemon's rows: its constructors, and a row written out in full.
DAEMON_OPTION = re.compile(
    r'^\s*(?:public|runtime|dev|rejected)\(\s*"([a-z][a-z0-9-]*)"'
    r'|^\s*name:\s*"([a-z][a-z0-9-]*)"',
    re.MULTILINE,
)
DAEMON_SUBJECT = ("service", "network", "rpc-console-key-reset")
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
# Crates that render no command: they return typed refusals instead.
RENDERS_NONE = (Path("rust/shekyl-daemon-rpc"), Path("rust/shekyl-service-install"))
OWNER_NAME = "rpc_types::operator"
USAGE = re.compile(
    r'(?:=>\s*(?:root|child|flagged|interior|record|meta)\(\s*"[^"]*",\s*"([^"]*)")'
    r'|(?:usage:\s*"([^"]*)")'
)


def command_paths(catalog_text: str) -> set[str]:
    """Each command's word path, from its usage: the words before the
    first argument, option or optional part."""
    paths: set[str] = set()
    for match in USAGE.finditer(catalog_text):
        usage = match.group(1) or match.group(2) or ""
        words = []
        for token in usage.split():
            if token[0] in "<[-":
                break
            words.append(token)
        if words:
            paths.add(" ".join(words))
    return paths


def logical_lines(text: str):
    """(first line number, text) per source line, a line ending in `\\`
    (a string continued) joined with the next. Comment lines are skipped."""
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        start = index
        line = lines[index]
        while line.rstrip().endswith("\\") and index + 1 < len(lines):
            index += 1
            line = line.rstrip()[:-1] + " " + lines[index].lstrip()
        index += 1
        if line.lstrip().startswith("//"):
            continue
        yield start + 1, line


def daemon_options(table_text: str) -> set[str]:
    """The daemon table's row names."""
    return {a or b for a, b in DAEMON_OPTION.findall(table_text)}


def daemon_pattern(options: set[str]) -> re.Pattern[str]:
    flags = "|".join(re.escape(o) for o in sorted(options, key=len, reverse=True))
    return re.compile(r"shekyld\s+--(?:" + flags + r")(?![A-Za-z0-9_-])")


def patterns(
    paths: set[str], options: set[str]
) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    by_length = sorted(paths, key=len, reverse=True)
    alternatives = "|".join(re.escape(p) for p in by_length)
    multi = "|".join(re.escape(p) for p in by_length if " " in p)
    flags = "|".join(re.escape(o) for o in sorted(options, key=len, reverse=True))
    after_program = re.compile(
        r"shekyl-cli\s+(?:--(?:" + flags + r")|(?:" + alternatives + r"))(?![A-Za-z0-9_-])"
    )
    backticked = re.compile(r"`(?:" + multi + r")(?=[ `])")
    after_placeholder = re.compile(
        r"\{[A-Za-z0-9_.:]*\}\s+(?:" + multi + r")(?![A-Za-z0-9_-])"
    )
    return after_program, backticked, after_placeholder


def command_text(line: str, after_program, backticked, after_placeholder) -> str | None:
    """The command text on `line`, if any: the program and a command or
    option, a command path in backticks, or one after a placeholder."""
    found = after_program.search(line) or backticked.search(line)
    if found:
        return found.group(0)
    for literal in STRING.finditer(line):
        found = after_placeholder.search(literal.group(0))
        if found:
            return found.group(0)
    return None


def check(root: Path) -> int:
    owner = root / OWNER
    catalog = root / CATALOG
    for path in (OWNER, DAEMON_OWNER):
        if not (root / path).is_file():
            print(f"operator commands: the owner {path} is missing")
            return 1
    daemon_table = root / DAEMON_TABLE
    if not daemon_table.is_file():
        print(f"operator commands: the daemon's table {DAEMON_TABLE} is missing")
        return 1
    flags = daemon_options(daemon_table.read_text(encoding="utf-8"))
    missing = [name for name in DAEMON_SUBJECT if name not in flags]
    if missing:
        print(
            f"operator commands: the daemon's table gave {len(flags)} options without "
            f"{', '.join(missing)}; the reading of {DAEMON_TABLE} is stale"
        )
        return 1
    after_daemon = daemon_pattern(flags)
    if not catalog.is_file():
        print(f"operator commands: the catalog {CATALOG} is missing")
        return 1
    table = root / TABLE
    if not table.is_file():
        print(f"operator commands: the option table {TABLE} is missing")
        return 1
    options = set(OPTION.findall(table.read_text(encoding="utf-8")))
    if "network" not in options:
        print(
            f"operator commands: the table gave {len(options)} options without "
            "`network`; the reading of table.rs is stale"
        )
        return 1
    paths = command_paths(catalog.read_text(encoding="utf-8"))
    if "rpc key create" not in paths or len(paths) < 20:
        print(
            f"operator commands: the catalog gave {len(paths)} command paths "
            "without `rpc key create`; the reading of catalog.rs is stale"
        )
        return 1
    after_program, backticked, after_placeholder = patterns(paths, options)
    files = 0
    hits = []
    for path in sorted((root / "rust").rglob("*.rs")):
        relative = path.relative_to(root)
        if "target" in relative.parts or relative in (OWNER, DAEMON_OWNER):
            continue
        files += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        renders_none = any(relative.is_relative_to(crate) for crate in RENDERS_NONE)
        for number, line in logical_lines(text):
            found = command_text(line, after_program, backticked, after_placeholder)
            daemon = after_daemon.search(line)
            if daemon:
                hits.append(
                    f"{relative}:{number}: `{daemon.group(0)}` (spell it with "
                    f"shekyl_daemon_config::command) in: {line.strip()[:140]}"
                )
            elif found:
                hits.append(f"{relative}:{number}: `{found}` in: {line.strip()[:140]}")
            elif renders_none and OWNER_NAME in line:
                hits.append(
                    f"{relative}:{number}: this crate returns typed refusals and "
                    "renders no command"
                )
    if files == 0:
        print("operator commands: no Rust file was read")
        return 1
    if hits:
        print(
            "operator commands: command text written outside its owner; spell "
            "a shekyl-cli command with shekyl_rpc_types::operator::Command and a "
            "shekyld command with shekyl_daemon_config::command, which name the "
            "network:"
        )
        for hit in hits:
            print(f"  {hit}")
        return 1
    print(f"operator commands: {files} Rust files, no command text outside the owners")
    return 0


def selftest() -> int:
    catalog = (
        'X => root("help", "help [command]"),\n'
        'Y => child("create", "rpc key create", RpcKey),\n'
        'Z => Meta { word: "open", usage: "wallet open <name>", },\n'
        + "".join(f'W{i} => root("w{i}", "w{i}"),\n' for i in range(20))
    )
    table = (
        '    row("network", Kind::Network, Default::Value("mainnet"), Surface::Both, "x"),\n'
        '    row("wallet-password-file", Kind::PATH, Default::Unset, Surface::Cli, "x"),\n'
    )
    daemon_table = (
        '    public("rpc-console-key-reset", Kind::Switch, Default::Unset, Surface::Cli, "x"),\n'
        '    public("network", Kind::OneOf(NETWORKS), Default::Value("mainnet"), Surface::Cli, "x"),\n'
        "    Row {\n"
        '        name: "service",\n'
        "    },\n"
    )
    cases = {
        # (file text, refused?)
        'let a = "run `rpc key create` first";': True,
        'let a = "shekyl-cli rpc key create";': True,
        'let a = "Use: shekyl-cli \\\n    --wallet-password-file <path>";': True,
        'let a = "so use `wallet open <name>`";': True,
        'let a = "shekyl-cli help";': True,
        "/// `rpc key create` makes the key": False,
        'let a = "shekyl-cli did not answer `help`";': False,
        'let a = format!("shekyl-cli {version}");': False,
        'let a = "rpc key create";': False,
        'let a = format!("{} rpc key create", PROGRAM);': True,
        'let a = format!("{PROGRAM} wallet open {name}");': True,
        'let a = "shekyl-cli --network testnet";': True,
        'let a = "run: cargo test -p shekyl-cli --test grammar_names";': False,
        'let a = "the wallet opened";': False,
        'let a = "a key create step";': False,
        'let a = "reset it with shekyld --rpc-console-key-reset";': True,
        'let a = "shekyld --service --network testnet";': True,
        'let a = format!("{}", "shekyld --network stagenet");': True,
        "/// `shekyld --rpc-console-key-reset` replaces it": False,
        'let a = "shekyld did not start";': False,
        'let a = "run shekyld with --network";': False,
    }
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / CATALOG).parent.mkdir(parents=True)
        (root / CATALOG).write_text(catalog, encoding="utf-8")
        (root / TABLE).write_text(table, encoding="utf-8")
        (root / DAEMON_TABLE).parent.mkdir(parents=True)
        (root / DAEMON_TABLE).write_text(daemon_table, encoding="utf-8")
        (root / OWNER).parent.mkdir(parents=True)
        (root / OWNER).write_text('const A: &str = "shekyl-cli --network";\n', encoding="utf-8")
        (root / DAEMON_OWNER).write_text(
            'const A: &str = "shekyld --service --rpc-console-key-reset";\n', encoding="utf-8"
        )
        probe = root / "rust/probe/src/lib.rs"
        probe.parent.mkdir(parents=True)
        for text, refused in cases.items():
            probe.write_text(text + "\n", encoding="utf-8")
            verdict = check(root) != 0
            if verdict != refused:
                print(f"selftest: {text!r} was {'refused' if verdict else 'passed'}")
                return 1
        probe.write_text('let a = "fine";\n', encoding="utf-8")
        daemon = root / "rust/shekyl-daemon-rpc/src/lib.rs"
        daemon.parent.mkdir(parents=True)
        daemon.write_text("use shekyl_rpc_types::operator::Command;\n", encoding="utf-8")
        if check(root) == 0:
            print("selftest: the daemon naming the owner passed")
            return 1
        daemon.unlink()
        (root / DAEMON_TABLE).write_text(daemon_table.replace("service", "srv"), encoding="utf-8")
        if check(root) == 0:
            print("selftest: a daemon table without `service` did not fail the gate")
            return 1
        (root / DAEMON_TABLE).write_text(daemon_table, encoding="utf-8")
        (root / DAEMON_OWNER).unlink()
        if check(root) == 0:
            print("selftest: a missing daemon owner did not fail the gate")
            return 1
        (root / DAEMON_OWNER).write_text("", encoding="utf-8")
        (root / OWNER).unlink()
        if check(root) == 0:
            print("selftest: a missing owner did not fail the gate")
            return 1
    print("selftest: ok")
    return 0


def main(argv: list[str]) -> int:
    if argv[1:2] == ["--selftest"]:
        return selftest()
    root = Path(argv[1]) if len(argv) > 1 else Path(".")
    return check(root)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
