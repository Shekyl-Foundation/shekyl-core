#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The recipe gate (DAEMON_CONFIG_CUTOVER.md DC-Q8, §5.2): the launchers that
ship or that provision the fleet say only what the daemon's table says.

Checks over an enumerated set of files:

1. Every `--flag` a unit's `ExecStart` passes to `shekyld` is a row of the
   table (the generated fragment `docs/generated/shekyld_options.md`, which
   a `shekyl-daemon-config` test holds equal to the table). A command-line
   row is fine there; a file-only row is not. A unit that restarts
   `shekyld` counts exit 130 clean (`SuccessExitStatus=130`): a second
   stop is the operator's, never restarted (Rick, 2026-11-21). `Restart`
   and `SuccessExitStatus` are read from `[Service]`; an assignment in
   another section does not change them. A unit that restarts also carries
   the start limit in `[Unit]` and in no other section
   (`StartLimitBurst=3`, `StartLimitIntervalSec=600`; SWR-Q4, Rick,
   2026-12-13). systemd allows those three starts in the 600 seconds that
   begin at the first and refuses the next start until that window has
   passed. A long run does not open a new window. systemd's own limit,
   five starts in ten seconds, is never reached at a `RestartSec` of
   seconds. The tunnel's unit is held to the same limit (check 6).
2. No launcher (a unit, the rc.d script, the launchd job) passes
   `--data-dir`: a node's data directory is the daemon's default, the
   network's name under its root (Rick, 2026-12-11). A unit that names
   `--log-file` names a file under `/var/log/<LogsDirectory>`: the paths
   systemd creates and the paths the daemon writes are one pair, not two
   that happen to agree today. A `--service` unit's `StateDirectory` is its network's
   data directory, the daemon's default: `<network>` inside the data home
   (`SERVICE_DATA_HOME` in `rust/shekyl-rpc-rendezvous/src/place.rs` under
   `LINUX_SERVICE_PARENT` in `rust/shekyl-process/src/platform.rs`), at
   `StateDirectoryMode=0700`. The data home itself is check 8's.
3. Every key the fleet's generators write into a node's TOML
   (`echo "key = …"` lines) is a row the file accepts, and the generator's
   default roots are the fleet units' `StateDirectory` and `LogsDirectory`.
4. A unit has no session directory, so its daemon either runs as the
   machine's service instance (`--service`), names no socket directory and
   has the service's rendezvous directory, `/run/shekyl`
   (`RuntimeDirectory=shekyl`, `RuntimeDirectoryMode=0755`), or names
   `--rpc-socket-dir /run/<RuntimeDirectory>` with
   `RuntimeDirectoryMode=0700` (RPC_CHANNEL.md §7.1; INPUT_GRAMMAR.md
   IG-Q104, IG-Q105). Neither is a daemon that refuses to start.
5. The FreeBSD rc.d script holds the same contract, in rc.d's shape
   (RPC_CHANNEL.md §7.1; Rick, 2026-11-14). Its `supervise` branch is the
   command daemon(8) runs, and the words after `supervise` are shekyld's
   arguments: each is a command-line row, `--service` is present, and
   `--rpc-socket-dir` is absent. `start_precmd` names a function, and the
   directories are created in that function's body — an uncalled function
   does not count. The data home is `SERVICE_DATA_HOME` under
   `FREEBSD_SERVICE_PARENT`, made at mode 0700; the log directory is mode
   0750; and the rendezvous
   directory is the path of `FREEBSD_SERVICE_RENDEZVOUS` in
   `rust/shekyl-rpc-rendezvous/src/place.rs`, at the shipped unit's
   `RuntimeDirectoryMode`. daemon(8) is not passed
   `-r` or `-R`: FreeBSD 14 restarts every termination under those flags,
   including a clean exit. The script's `restart_seconds` equals the
   shipped unit's `RestartSec`, and that unit is `Restart=on-failure` with
   `SuccessExitStatus=130`: a second stop's exit is the operator's, not a
   failure (Rick, 2026-11-21), and the script's clean set has 130.
   The daemon creates none of these directories; it checks them.
6. The RPC tunnel's unit and rc.d script (RPC_CHANNEL.md §8; Rick,
   2026-11-16) run `shekyl-rpc-tunnel` with only command-line rows of its
   own table (`rust/shekyl-rpc-tunnel/src/table.rs`), as its own account
   `shekyl-tunnel`, never the daemon's `shekyl` and never root; name a
   configuration file; keep its key (`--rpc-key-file`) in its own state
   directory, `/var/lib/<StateDirectory>` at mode 0700 (`/var/db/...` made
   0700 by the rc.d prestart), and its log in its own log directory; and
   pass `--listen`, if they pass it, as a loopback address. The unit is
   `Restart=on-failure` with `SuccessExitStatus=130`, both read from
   `[Service]`, and check 1's start limit in `[Unit]`. The rc.d script's
   restart loop and clean-exit
   rule are the daemon script's, at the tunnel unit's `RestartSec`. The
   unit carries the hardening set (Rick, 2026-11-16), each directive at its
   ruled value (`TUNNEL_HARDENING`).
7. The shipped unit is the template `shekyld@.service`, one instance per
   network (INPUT_GRAMMAR.md IG-Q64). Every `shekyld` command line in it is
   covered: there is exactly one `ExecStart` and one `ExecStartPre`, and no
   other command, all in `[Service]` (systemd ignores a command anywhere
   else); `ExecStart` passes `--network %i` and `--log-file`
   (check 2 pairs it with the log directory); and
   `ExecStartPre` is that command line plus `--config-verify`, so the check
   and the start share one environment.
8. The package declares the service's data home, `d <home> 0700 shekyl
   shekyl -` in `shekyl.tmpfiles`: tmpfiles sets that one directory's
   owner and mode at install and every boot and never recurses, so a home
   an earlier package left root's at 0755 is the account's at 0700 before
   the upgraded unit starts (Rick, 2026-12-11). It declares the tunnel's account and its configuration
   directory (Rick, 2026-11-21): `shekyl.sysusers` declares `shekyl-tunnel`
   once, a system user with no home (`/nonexistent`) and no login
   (`/usr/sbin/nologin`), never a member of the daemon's group;
   `shekyl.tmpfiles` makes `/etc/shekyl-tunnel` exactly
   `d /etc/shekyl-tunnel 0750 root shekyl-tunnel -`; and the tunnel unit's
   `--config-file` is in that directory. The daemon's `/etc/shekyl` is its
   group's alone, which the tunnel is not in. On FreeBSD the rc.d script's
   prestart makes the configuration's directory root:shekyl-tunnel 0750
   before every start.
9. The macOS launchd service holds the same contract, in launchd's shape
   (Rick, 2026-12-04). The plist template runs the network's own
   `shekyld-supervise` (in `/usr/local/libexec/shekyl/@NETWORK@`) with
   `/bin/sh` as the account `shekyl`, with `RunAtLoad` and `KeepAlive`
   restarting only an unsuccessful exit (`SuccessfulExit` false):
   launchd's KeepAlive counts only exit 0 clean, so the daemon's restart is
   the script's, which exits 0 at every clean end and stops the daemon on
   SIGHUP, SIGINT and SIGTERM; launchd restarts a killed script. The words after the script are shekyld's arguments: each
   is a command-line row, `--service` and `--network @NETWORK@` are
   present, `--rpc-socket-dir` and `--data-dir` are absent, and the log file is under
   `/var/log/shekyl/@NETWORK@`. The supervisor runs the `shekyld` beside
   it with `--config-verify` before every start (the unit's
   `ExecStartPre`), waits for it and starts the daemon only when it exits
   0, and runs `shekyld` nowhere else; its `restart_seconds` is the shipped unit's
   `RestartSec`, and its clean set is the FreeBSD script's. The installer's
   steps are in `service-common`, which the tunnel's installer reads too
   (check 11): the gate holds each step there, and that each installer
   calls them in their order. The installers
   run one at a time (one `shlock` for both), and a run removes what a stopped run made (an EXIT
   trap), never reads a `dscl` query through a pipe, and refuses a path to
   the copy with a directory another account could change before it
   changes anything. It checks the account before it creates it and again
   once it exists, each time for a login, admin or wheel membership (and a
   membership `dseditgroup` cannot answer), a sudo rule, a uid or gid
   another record has, another primary group and another member of the
   group (by name, by identity or nested); creates it with no login and
   hidden, listing each record for removal before it creates it; stages
   the network's copy (the daemon and the supervisor beside it, all root's,
   with no ACL and readable by every account), checks it as the service's account and group before it
   stops the service and writes the plist, and moves it where the plist
   runs it (stop_job waits for launchd to drop the job first), and, when
   the run stops between the swap and the new service's start, stops what
   launchd holds of the new service and puts back the copy and the plist it
   found, starting the service again only if it was running (a pid, not a
   loaded job); renders the plist into `/Library/LaunchDaemons`; and makes the
   data home (`SERVICE_DATA_HOME`
   under `MACOS_SERVICE_PARENT`, mode 0700), the rendezvous directory
   (`MACOS_SERVICE_RENDEZVOUS`, at the shipped unit's
   `RuntimeDirectoryMode`), the log directories (0750; the parent root's,
   so the account cannot swap the network's directory for a link) and
   `/etc/shekyl` (root:shekyl 0750, as `shekyl.tmpfiles` makes it on
   Linux), each through make_dir, which refuses a link and clears the
   directory's own access control list straight after install -d, parent
   before child. It reads a disabled label in both spellings
   `launchctl print-disabled` uses (`disabled`, or `true` on older
   releases) and refuses any value it cannot read. A rollback enables the
   label before it starts the service again (launchd refuses to load a
   disabled label) and disables again a label that was disabled, and a
   stale backup is removed before the stop.
   A record it created is reported removed only when the directory says
   it is gone (`eDSRecordNotFound`).

10. The wallet server's per-user unit, `shekyl-wallet-rpc@.service`
   (STAKING_WALLET_RESTART.md SWR-Q1, SWR-Q4; Rick, 2026-12-13), is a
   template, one instance per network: its one `ExecStart` runs
   `shekyl-wallet-rpc` with `--network %i` and only command-line rows of
   the server's table (`rust/shekyl-wallet-rpc/src/table.rs`), and its one
   `ExecStartPre` is that command line plus `--config-verify`; nothing else
   runs, and only from `[Service]`. It names no wallet: `wallet-file` and
   `wallet-password-file` are the account's, in its configuration file,
   which it names (`--config-file %h/.shekyl/shekyl-wallet-rpc-%i.toml`) so
   a missing file is refused rather than read as the defaults. It listens
   only on `%t/shekyl-wallet-rpc-%i/rpc.sock`, in its `RuntimeDirectory`
   with mode 0700, never on a TCP port: a loopback port is open to every
   account on the host, and the wallet behind it is open. It sets no `User=` or
   `Group=`, because a user unit runs as the account that enables it and
   the wallet is never a system service (SWR-F3). It restarts as the
   daemon's unit does (`Restart=on-failure`, a `RestartSec`,
   `SuccessExitStatus=130`, check 1's start limit), and it is wanted by
   the account's `default.target`.
11. The tunnel's macOS launchd service (RPC_CHANNEL_RT_W14_PREFLIGHT.md
   D7) is check 9's shape with check 6's terms: one service per computer,
   `org.shekyl.rpc-tunnel`, whose plist runs the supervisor as the account
   `_shekyl-tunnel` with only command-line rows of the tunnel's table; a
   supervisor at the tunnel unit's `RestartSec`; and an installer that
   refuses the account in the daemon's group `shekyl`, makes the key's
   directory 0700 and the log's 0750 as the account and the settings'
   root:_shekyl-tunnel 0750, has the account make or read the key with the
   staged copy before it stops anything, and installs no service until the
   settings file is there and the account can read it.

Exit 0 when every check holds; 1 naming each failure; 2 on a subject that
could not be read (rule 47: a gate asserts its own subject).
"""

from __future__ import annotations

import ipaddress
import plistlib
import re
import shlex
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

TABLE_FRAGMENT = "docs/generated/shekyld_options.md"
PLATFORM_RS = "rust/shekyl-process/src/platform.rs"
# The service's rendezvous rows and its data home's name, defined once for
# the daemon and every client (`shekyl_rpc_rendezvous::service_rendezvous`).
PLACE_RS = "rust/shekyl-rpc-rendezvous/src/place.rs"
# The constant `service_rendezvous()` returns on FreeBSD (in PLACE_RS). The
# gate reads the paths from the source so the launchers and the daemon
# cannot diverge.
FREEBSD_RENDEZVOUS_CONST = "FREEBSD_SERVICE_RENDEZVOUS"
# The parents `service_parent()` returns on Linux and FreeBSD (in
# PLATFORM_RS), and the data home's leaf under them (in PLACE_RS).
LINUX_PARENT_CONST = "LINUX_SERVICE_PARENT"
FREEBSD_PARENT_CONST = "FREEBSD_SERVICE_PARENT"
DATA_HOME_CONST = "SERVICE_DATA_HOME"
# macOS (check 9): its rendezvous row (in PLACE_RS) and its parent (in
# PLATFORM_RS), and the files the archive ships for launchd.
MACOS_RENDEZVOUS_CONST = "MACOS_SERVICE_RENDEZVOUS"
MACOS_PARENT_CONST = "MACOS_SERVICE_PARENT"
MACOS_PLIST = "contrib/packaging/macos/org.shekyl.shekyld.plist"
MACOS_SUPERVISE = "contrib/packaging/macos/shekyld-supervise"
MACOS_INSTALLER = "contrib/packaging/macos/shekyld-install"
# What both macOS installers read from beside themselves.
MACOS_COMMON = "contrib/packaging/macos/service-common"
MACOS = (MACOS_PLIST, MACOS_SUPERVISE, MACOS_INSTALLER, MACOS_COMMON)
# The installer replaces this word with the network in the plist template.
MACOS_NETWORK = "@NETWORK@"
MACOS_LABEL = f"org.shekyl.shekyld.{MACOS_NETWORK}"
# Where the installer puts each network's copy of shekyld, its Tor bundle and
# the supervisor, in a directory named for the network.
MACOS_LIBEXEC = "/usr/local/libexec/shekyl"

SHIPPED_UNIT = "contrib/packaging/linux/shekyld@.service"
UNITS = [
    SHIPPED_UNIT,
    "utils/fleet/skl-node@.service",
    "utils/fleet/skl-clearnet@.service",
]

# FreeBSD's rc.d scripts (check 5).
RC_SCRIPTS = [
    "contrib/packaging/freebsd/shekyld",
]

# generator -> (the units whose directories it must agree with)
GENERATORS = {
    "utils/fleet/gen_host_configs.sh": ["utils/fleet/skl-node@.service", "utils/fleet/skl-clearnet@.service"],
    "utils/fleet/run_arm.sh": [],
}

# The service account the rc.d script creates its directories as.
SERVICE_ACCOUNT = "shekyl"
# The data home is the account's alone. The rendezvous mode is the shipped
# unit's RuntimeDirectoryMode, not a second number here.
DATA_HOME_MODE = "0700"
LOG_DIRECTORY_MODE = "0750"
# The tunnel (check 6).
TUNNEL_TABLE_RS = "rust/shekyl-rpc-tunnel/src/table.rs"
TUNNEL_UNIT = "contrib/packaging/linux/shekyl-rpc-tunnel.service"
TUNNEL_RC = "contrib/packaging/freebsd/shekyl-rpc-tunnel"
TUNNEL_BINARY = "/usr/local/bin/shekyl-rpc-tunnel"
# Its own account (Rick, 2026-11-16): never the daemon's, never root.
TUNNEL_ACCOUNT = "shekyl-tunnel"
# The tunnel on macOS (check 11), where a system account's name begins with
# an underscore: its files, one service per computer, and the tunnel unit
# whose RestartSec its supervisor holds.
MACOS_TUNNEL_ACCOUNT = "_shekyl-tunnel"
MACOS_TUNNEL_LABEL = "org.shekyl.rpc-tunnel"
MACOS_TUNNEL_HOME = "/usr/local/libexec/shekyl-tunnel"
MACOS_TUNNEL = (
    "contrib/packaging/macos/org.shekyl.rpc-tunnel.plist",
    "contrib/packaging/macos/shekyl-rpc-tunnel-supervise",
    "contrib/packaging/macos/shekyl-rpc-tunnel-install",
)
# A second stop's exit status (`shekyl_process::stop::EXIT_SECOND_STOP`):
# the operator forced the stop, so a unit does not restart on it (Rick,
# 2026-11-21). It is 128 + SIGINT, which the rc.d scripts' clean set
# already holds as a shell reports it.
SECOND_STOP_STATUS = "130"

# The wallet server's per-user unit (check 10).
WALLET_TABLE_RS = "rust/shekyl-wallet-rpc/src/table.rs"
WALLET_UNIT = "contrib/packaging/linux/shekyl-wallet-rpc@.service"
WALLET_BINARY = "/usr/local/bin/shekyl-wallet-rpc"
# The rows that name the account's wallet and its password: the account's
# configuration file sets them, never the shipped unit.
WALLET_OWN_ROWS = ("wallet-file", "wallet-password-file", "wallet-dir")
# A user unit's target: the account's session, started at boot when the
# account lingers.
USER_UNIT_TARGET = "default.target"
# The instance's configuration file, named so that a missing file is refused
# rather than read as the defaults: the account's root (its passwd home and
# `.shekyl`, `shekyl_os_account::per_account_root_in`) and the server's
# per-network name.
WALLET_CONFIG = "%h/.shekyl/shekyl-wallet-rpc-%i.toml"
# The instance's runtime directory under the account's $XDG_RUNTIME_DIR (%t),
# and the socket the server listens on there.
WALLET_RUNTIME_DIR = "shekyl-wallet-rpc-%i"
WALLET_SOCKET_NAME = "rpc.sock"

# The package's account and directory declarations (check 8).
SYSUSERS = "contrib/packaging/linux/shekyl.sysusers"
TMPFILES = "contrib/packaging/linux/shekyl.tmpfiles"
# The tunnel's configuration directory and the one tmpfiles line that makes
# it: root's, readable by the tunnel's group alone.
TUNNEL_CONFIG_DIR = "/etc/shekyl-tunnel"
TUNNEL_CONFIG_DIR_LINE = ["d", TUNNEL_CONFIG_DIR, "0750", "root", TUNNEL_ACCOUNT, "-"]
# The tunnel unit's hardening set, each at its ruled value (Rick,
# 2026-11-16). shekyld's unit is not held to it: RandomX's JIT needs W^X
# off.
TUNNEL_HARDENING = {
    "NoNewPrivileges": "true",
    "ProtectSystem": "strict",
    "ProtectHome": "true",
    "PrivateTmp": "true",
    "CapabilityBoundingSet": "",
    "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
    "PrivateDevices": "true",
    "ProtectKernelTunables": "true",
    "ProtectKernelModules": "true",
    "ProtectKernelLogs": "true",
    "ProtectControlGroups": "true",
    "ProtectClock": "true",
    "ProtectHostname": "true",
    "RestrictNamespaces": "true",
    "RestrictRealtime": "true",
    "RestrictSUIDSGID": "true",
    "LockPersonality": "true",
    "MemoryDenyWriteExecute": "true",
    "SystemCallFilter": "@system-service",
    "SystemCallArchitectures": "native",
    "UMask": "0077",
}
# daemon(8) flags that restart a clean exit. The script's own loop is the
# on-failure policy; these must not also be set.
DAEMON_RESTART_FLAGS = ("-r", "-R", "--restart", "--restart-delay")


def rows(table_text: str) -> dict[str, str]:
    """name -> where ("command line" | "file" | "both")."""
    out: dict[str, str] = {}
    for m in re.finditer(r"^\| `([a-z][a-z0-9-]*)` \| .*? \| .*? \| (command line|file|both) \|", table_text, flags=re.M):
        out[m.group(1)] = m.group(2)
    dev = re.search(r"<!-- development rows[^:]*: (.*?) -->", table_text)
    if dev:
        for name in re.findall(r"(?:^|; )([a-z][a-z0-9-]*) \(", dev.group(1)):
            out.setdefault(name, "both")
    return out


def tunnel_rows(table_rs: str) -> dict[str, str]:
    """The tunnel's table, from its source: name -> where."""
    where = {"Cli": "command line", "Both": "both", "File": "file"}
    out: dict[str, str] = {}
    for m in re.finditer(r'^\s*row\("([a-z][a-z0-9-]*)",.*\bSurface::(Cli|Both|File)\b', table_rs, flags=re.M):
        out[m.group(1)] = where[m.group(2)]
    return out


# Settings systemd adds to on each line, as a list of words; an empty
# assignment clears the list. Every other setting is the last line's value.
LIST_SETTINGS = ("SuccessExitStatus",)
# The sections systemd reads. A setting in another section is not the setting.
UNIT_SECTION = "Unit"
SERVICE_SECTION = "Service"
# A restarting unit's start limit (check 1; SWR-Q4, Rick, 2026-12-13).
# The window begins at the first counted start and lasts
# START_LIMIT_INTERVAL_SEC. systemd allows START_LIMIT_BURST_COUNT starts
# in that window and refuses the next one. A long run does not open a new
# window. systemd reads the two settings from [Unit].
START_LIMIT_INTERVAL_KEY = "StartLimitIntervalSec"
START_LIMIT_BURST_KEY = "StartLimitBurst"
START_LIMIT_INTERVAL_SEC = "600"
START_LIMIT_BURST_COUNT = "3"
START_LIMIT = {
    START_LIMIT_INTERVAL_KEY: START_LIMIT_INTERVAL_SEC,
    START_LIMIT_BURST_KEY: START_LIMIT_BURST_COUNT,
}


@dataclass(frozen=True)
class ParsedUnit:
    """One unit file, read once, with each assignment under the `[section]` systemd reads.

    A later assignment in another section cannot stand in for this one.
    Restart policy is `[Service]`. The start limit is `[Unit]`.
    """

    sections: dict[str, dict[str, str]]

    def section(self, name: str) -> dict[str, str]:
        """The assignments under `[name]`, or an empty map when the section is absent."""
        return self.sections.get(name, {})


def assign_setting(fields: dict[str, str], key: str, value: str) -> None:
    """Record one assignment. A list setting appends words; an empty assignment clears it; anything else is last-wins."""
    if key in LIST_SETTINGS and value and fields.get(key):
        value = f"{fields[key]} {value}"
    fields[key] = value


def parse_unit(text: str) -> ParsedUnit:
    """Read a unit file once. Each assignment stays in the section that contains it."""
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip(), {})
            continue
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if current is None:
            current = sections.setdefault("", {})
        assign_setting(current, key, value)
    return ParsedUnit(sections)


def _placed(section: str) -> str:
    """Where a setting sits, for an error. A blank section is the lines before the first header."""
    return f"[{section}]" if section else "the lines before a section"


def start_limit(rel: str, parsed: ParsedUnit) -> list[str]:
    """A restarting unit carries the start limit in [Unit] and in no other section."""
    errors: list[str] = []
    for section, fields in parsed.sections.items():
        if section == UNIT_SECTION:
            continue
        for key in START_LIMIT:
            if key in fields:
                errors.append(f"{rel}: {key} is in {_placed(section)}; the start limit is a [{UNIT_SECTION}] setting")
    unit = parsed.section(UNIT_SECTION)
    for key, value in START_LIMIT.items():
        if unit.get(key) != value:
            errors.append(
                f"{rel}: [{UNIT_SECTION}] {key}={unit.get(key)}, not {value}; a restarting unit allows "
                f"{START_LIMIT_BURST_COUNT} starts in {START_LIMIT_INTERVAL_SEC} seconds from the first, "
                "and the next start in that window shows it failed (SWR-Q4)"
            )
    return errors


def service_restarts(service: dict[str, str]) -> bool:
    """`[Service] Restart=` asks systemd to start the process again. `no`, and an absent setting, do not."""
    return service.get("Restart") not in (None, "no")


def second_stop_is_clean(fields: dict[str, str]) -> bool:
    """The unit counts a second stop's exit as success: 130 is one of its SuccessExitStatus words."""
    return SECOND_STOP_STATUS in fields.get("SuccessExitStatus", "").split()


def exec_flags(exec_start: str) -> tuple[list[str], dict[str, str]]:
    """(flags in order, flag -> the value word after it)."""
    words = shlex.split(exec_start)
    flags: list[str] = []
    values: dict[str, str] = {}
    for i, w in enumerate(words):
        if w.startswith("--"):
            name = w[2:].split("=", 1)[0]
            flags.append(name)
            if "=" in w:
                values[name] = w.split("=", 1)[1]
            elif i + 1 < len(words) and not words[i + 1].startswith("--"):
                values[name] = words[i + 1]
    return flags, values


def command_line_rows(
    rel: str, where: str, flags: list[str], live: dict[str, str], table: str = "the daemon's table"
) -> list[str]:
    """Flags that are not command-line rows of `table`."""
    errors: list[str] = []
    for flag in flags:
        place = live.get(flag)
        if place is None:
            errors.append(f"{rel}: {where} passes `--{flag}`, which is not a row of {table}")
        elif place == "file":
            errors.append(f"{rel}: {where} passes `--{flag}`, a file-only row")
    return errors


def no_data_dir(rel: str, where: str, values: dict[str, str]) -> list[str]:
    """A launcher passes no `--data-dir`: a service refuses it, its data
    directory being the network's name under its root (Rick, 2026-12-11)."""
    if "data-dir" in values:
        return [f"{rel}: {where} passes --data-dir, which a service refuses; its data directory is <root>/<network>"]
    return []


def check_unit(rel: str, parsed: ParsedUnit, live: dict[str, str], service_home: str) -> list[str]:
    errors: list[str] = []
    # systemd runs [Service]. A later assignment in [Install] is not the process it starts.
    service = parsed.section(SERVICE_SECTION)
    exec_start = service.get("ExecStart")
    if not exec_start or "shekyld" not in exec_start:
        return [f"{rel}: no ExecStart that runs shekyld"]
    flags, values = exec_flags(exec_start)
    errors.extend(command_line_rows(rel, "ExecStart", flags, live))
    restart = service.get("Restart")
    if service_restarts(service) and not second_stop_is_clean(service):
        errors.append(
            f"{rel}: Restart={restart} without SuccessExitStatus={SECOND_STOP_STATUS}; a second stop's "
            "exit is the operator's and must not restart shekyld"
        )
    if service_restarts(service):
        errors.extend(start_limit(rel, parsed))
    state = service.get("StateDirectory")
    logs = service.get("LogsDirectory")
    errors.extend(no_data_dir(rel, "ExecStart", values))
    if "log-file" in values:
        if not logs:
            errors.append(f"{rel}: ExecStart names --log-file but the unit has no LogsDirectory")
        elif str(Path(values["log-file"]).parent) != f"/var/log/{logs}":
            errors.append(f"{rel}: --log-file {values['log-file']} is not under /var/log/{logs} (LogsDirectory)")
    runtime = service.get("RuntimeDirectory")
    if "service" in flags:
        if "rpc-socket-dir" in values:
            errors.append(f"{rel}: ExecStart names --service and --rpc-socket-dir; a service is given no socket directory")
        if runtime != "shekyl" or service.get("RuntimeDirectoryMode") != "0755":
            errors.append(f"{rel}: a --service unit needs the service's rendezvous directory: RuntimeDirectory=shekyl with RuntimeDirectoryMode=0755")
        data_dir = f"{service_home}/{values.get('network', 'mainnet')}"
        if state and f"/var/lib/{state}" != data_dir:
            errors.append(
                f"{rel}: a --service unit's data directory is the daemon's default {data_dir}, "
                f"but StateDirectory makes /var/lib/{state}"
            )
        if not state:
            errors.append(f"{rel}: a --service unit has no StateDirectory for its data directory")
        elif service.get("StateDirectoryMode") != DATA_HOME_MODE:
            errors.append(
                f"{rel}: the service's data directory /var/lib/{state} is not StateDirectoryMode={DATA_HOME_MODE}"
            )
    elif "rpc-socket-dir" not in values:
        errors.append(f"{rel}: ExecStart names neither --service nor --rpc-socket-dir; a unit has no session directory, so the daemon would refuse to start")
    elif not runtime:
        errors.append(f"{rel}: ExecStart names --rpc-socket-dir but the unit has no RuntimeDirectory")
    elif values["rpc-socket-dir"] != f"/run/{runtime}":
        errors.append(f"{rel}: --rpc-socket-dir {values['rpc-socket-dir']} is not /run/{runtime} (RuntimeDirectory)")
    elif service.get("RuntimeDirectoryMode") != "0700":
        errors.append(f"{rel}: the socket directory /run/{runtime} is not RuntimeDirectoryMode=0700")
    return errors


def assignment(text: str, name: str) -> str | None:
    """The value of a `name=value` or `name="value"` line."""
    m = re.search(rf'^{re.escape(name)}=(?:"([^"]*)"|(\S+))', text, flags=re.M)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def function_body(text: str, name: str) -> str | None:
    """The body of `name()`, braces excluded, or None when it is absent."""
    m = re.search(rf"^{re.escape(name)}\(\)\n\{{", text, flags=re.M)
    if not m:
        return None
    depth = 1
    i = m.end()
    start = i
    while i < len(text) and depth:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    if depth:
        return None
    return text[start : i - 1]


def made_dirs(body: str, account: str = SERVICE_ACCOUNT, group: str | None = None, helper: bool = False) -> dict[str, str]:
    """directory -> mode, for each `install -d -o ACCOUNT -g GROUP -m MODE DIR`
    (GROUP is ACCOUNT unless named), or with `helper` for each
    `make_dir ACCOUNT GROUP MODE DIR` (the macOS installer's). DIR may be
    double-quoted, for a path with a space in it."""
    if helper:
        command = rf"make_dir {re.escape(account)} {re.escape(group or account)} (\d{{4}}) "
    else:
        command = rf"install -d -o {re.escape(account)} -g {re.escape(group or account)} -m (\d{{4}}) "
    pattern = rf"^\s*{command}" + r'(?:"(/[^"]+)"|(/\S+))'

    return dict((quoted or bare, mode) for mode, quoted, bare in re.findall(pattern, body, flags=re.M))


def string_constant(text: str, name: str) -> str | None:
    """The value of `[pub] const NAME: &str = "…";`, or None when the constant is absent."""
    m = re.search(rf'^(?:pub(?:\([a-z]+\))? )?const {re.escape(name)}: &str = "([^"]+)";', text, flags=re.M)
    return m.group(1) if m else None


def supervise_call(text: str) -> str | None:
    """The function the `supervise` branch calls, or None when the branch is absent."""
    m = re.search(
        r'^if \[ "\$\{1:-\}" = "supervise" \]; then\n\tshift\n\t(\w+) "\$@"\nfi\n',
        text,
        flags=re.M,
    )
    return m.group(1) if m else None


def check_rc_script(
    rel: str,
    text: str,
    live: dict[str, str],
    rendezvous: str,
    data_home: str,
    shipped: dict[str, str],
) -> list[str]:
    errors: list[str] = []
    line = assignment(text, "command_args")
    if line is None:
        return [f"{rel}: no command_args line"]
    words = line.split()
    if "supervise" not in words:
        return [f"{rel}: command_args does not run the supervise branch"]
    at = words.index("supervise")
    daemon_words = words[:at]
    for flag in DAEMON_RESTART_FLAGS:
        if flag in daemon_words:
            errors.append(
                f"{rel}: daemon(8) is passed {flag}; it restarts a clean exit, and shekyld_supervise is the on-failure policy"
            )
    called = supervise_call(text)
    if called is None:
        return errors + [f"{rel}: no supervise branch calls its function"]
    body = function_body(text, called)
    if body is None:
        return errors + [f"{rel}: {called}() is called and not defined"]
    binary = re.search(r"^\s*(/usr/local/bin/shekyld) \"\$@\" &", body, flags=re.M)
    if binary is None:
        errors.append(f"{rel}: {called}() does not run /usr/local/bin/shekyld")
    shekyld_line = " ".join(words[at + 1 :])
    flags, values = exec_flags(shekyld_line)
    errors.extend(command_line_rows(rel, "the command line", flags, live))
    if "service" in flags and "rpc-socket-dir" in values:
        errors.append(f"{rel}: the command line names --service and --rpc-socket-dir; a service is given no socket directory")
    restart = re.search(r"^\s*restart_seconds=(\d+)\s*$", body, flags=re.M)
    unit_restart = shipped.get("Restart")
    unit_delay = shipped.get("RestartSec")
    if unit_restart != "on-failure" or not unit_delay or not second_stop_is_clean(shipped):
        errors.append(
            f"{rel}: the shipped unit's restart policy is not Restart=on-failure with RestartSec "
            f"and SuccessExitStatus={SECOND_STOP_STATUS}"
        )
    elif restart is None:
        errors.append(f"{rel}: {called}() sets no restart_seconds")
    elif restart.group(1) != unit_delay:
        errors.append(
            f"{rel}: restart_seconds is {restart.group(1)}, not the shipped unit's RestartSec={unit_delay}"
        )
    if not re.search(r'case "\$status" in\n\s*0 \| 129 \| 130 \| 141 \| 143\) exit 0 ;;\n\s*esac\n', body):
        errors.append(
            f"{rel}: {called}() retries a clean exit; exit 0, or death by SIGHUP, SIGINT, SIGTERM or SIGPIPE "
            "(the shipped unit's Restart=on-failure counts them clean), must end the supervisor"
        )
    hook = assignment(text, "start_precmd")
    rc_name = assignment(text, "name")
    if hook is None or rc_name is None:
        return errors + [f"{rel}: start_precmd does not name a function"]
    prestart = hook.replace("${name}", rc_name)
    pre_body = function_body(text, prestart)
    if pre_body is None:
        return errors + [f"{rel}: start_precmd names {prestart}(), which is not defined"]
    made = made_dirs(pre_body)
    errors.extend(no_data_dir(rel, "the supervise command line", values))
    mode = made.get(data_home)
    if mode is None:
        errors.append(f"{rel}: the service's data home {data_home} is not made by {prestart}()")
    elif mode != DATA_HOME_MODE:
        errors.append(f"{rel}: the data home {data_home} is made at mode {mode}, not {DATA_HOME_MODE}")
    if "log-file" in values:
        parent = str(Path(values["log-file"]).parent)
        mode = made.get(parent)
        if mode is None:
            errors.append(f"{rel}: --log-file {values['log-file']} is in {parent}, which {prestart}() does not make")
        elif mode != LOG_DIRECTORY_MODE:
            errors.append(f"{rel}: the log directory {parent} is made at mode {mode}, not {LOG_DIRECTORY_MODE}")
    runtime_mode = shipped.get("RuntimeDirectoryMode")
    if "service" not in flags:
        errors.append(f"{rel}: the command line does not pass --service; a service script has no session directory")
    elif not runtime_mode:
        errors.append(f"{rel}: the shipped unit sets no RuntimeDirectoryMode for the rendezvous directory")
    elif made.get(rendezvous) != runtime_mode:
        errors.append(
            f"{rel}: a --service script needs the service's rendezvous directory: "
            f"{rendezvous} made at mode {runtime_mode}"
        )
    return errors


def mac_plist(
    rel: str, text: str, label: str, account: str, supervise_at: str, live: dict[str, str], table: str
) -> tuple[list[str], list[str], dict[str, str] | None]:
    """What both launchd plists are: the errors, and the flags and values the
    supervisor is given (the values None when the plist cannot be read that far)."""
    errors: list[str] = []
    try:
        plist = plistlib.loads(text.encode("utf-8"))
    except Exception as e:  # noqa: BLE001 - any parse failure is the finding
        return [f"{rel}: does not parse as a property list: {e}"], [], None
    if plist.get("Label") != label:
        errors.append(f"{rel}: Label is {plist.get('Label')!r}, not {label!r}")
    for key in ("UserName", "GroupName"):
        if plist.get(key) != account:
            errors.append(f"{rel}: {key} is {plist.get(key)!r}; the service runs as {account}")
    if plist.get("RunAtLoad") is not True:
        errors.append(f"{rel}: RunAtLoad is not true; the service would not start at boot")
    if plist.get("KeepAlive") != {"SuccessfulExit": False}:
        errors.append(
            f"{rel}: KeepAlive is not {{SuccessfulExit: false}}; launchd must restart a killed supervisor "
            f"and nothing else (true would restart a second stop's exit {SECOND_STOP_STATUS}; false leaves a killed "
            "supervisor's service down)"
        )
    argv = plist.get("ProgramArguments")
    if not isinstance(argv, list) or argv[:2] != ["/bin/sh", supervise_at]:
        return errors + [f"{rel}: ProgramArguments does not run /bin/sh {supervise_at}"], [], None
    flags, values = exec_flags(shlex.join(argv[2:]))
    errors.extend(command_line_rows(rel, "ProgramArguments", flags, live, table))
    if values.get("network") != MACOS_NETWORK:
        errors.append(f"{rel}: ProgramArguments does not pass --network {MACOS_NETWORK}")
    return errors, flags, values


def mac_supervisor(rel: str, text: str, unit: dict[str, str], unit_name: str) -> list[str]:
    """What both supervisors are: the unit's restart policy, and a stop that exits 0."""
    errors: list[str] = []
    if not re.search(r"^\s*trap on_stop HUP INT TERM$", text, flags=re.M):
        errors.append(
            f"{rel}: does not stop the daemon and exit 0 on SIGHUP, SIGINT and SIGTERM (trap on_stop HUP INT TERM); "
            "launchd restarts a supervisor killed by a signal"
        )
    restart = re.search(r"^\s*restart_seconds=(\d+)\s*$", text, flags=re.M)
    unit_delay = unit.get("RestartSec")
    if unit.get("Restart") != "on-failure" or not unit_delay or not second_stop_is_clean(unit):
        errors.append(
            f"{rel}: {unit_name}'s restart policy is not Restart=on-failure with RestartSec "
            f"and SuccessExitStatus={SECOND_STOP_STATUS}"
        )
    elif restart is None:
        errors.append(f"{rel}: sets no restart_seconds")
    elif restart.group(1) != unit_delay:
        errors.append(f"{rel}: restart_seconds is {restart.group(1)}, not {unit_name}'s RestartSec={unit_delay}")
    if not re.search(r'case "\$status" in\n\s*0 \| 129 \| 130 \| 141 \| 143\) exit 0 ;;\n\s*esac\n', text):
        errors.append(
            f"{rel}: retries a clean exit; exit 0, or death by SIGHUP, SIGINT, SIGTERM or SIGPIPE "
            f"({unit_name}'s Restart=on-failure counts them clean), must end the supervisor"
        )
    return errors


def piped_dscl(rel: str, text: str) -> list[str]:
    """A `dscl` query read through a pipe."""
    if any(
        not line.lstrip().startswith("#") and re.search(r"\bdscl\b.*(?<!\|)\|(?!\|)", line)
        for line in text.splitlines()
    ):
        return [
            f"{rel}: reads a dscl query through a pipe; the pipe's status is the reader's, so a failed query "
            "reads as an empty answer, which passes the account's checks"
        ]
    return []


def in_order(body: str, *lines: str) -> bool:
    """Each regular expression matches a line of `body`, each after the one before."""
    at = 0
    for line in lines:
        m = re.compile(line, flags=re.M).search(body, at)
        if m is None:
            return False
        at = m.end()
    return True


def check_mac_common(rel: str, text: str) -> list[str]:
    """The half of check 9 both installers share: `service-common`."""
    errors: list[str] = []
    begin_body = function_body(text, "begin_run") or ""
    settle_body = function_body(text, "settle_account") or ""
    swap_body = function_body(text, "swap_in") or ""
    stop_body = function_body(text, "stop_job") or ""
    cleanup_body = function_body(text, "cleanup") or ""
    if 'launchctl bootout "system/$label"' not in stop_body or (
        'while launchctl print "system/$label" >/dev/null 2>&1; do' not in stop_body
    ):
        errors.append(
            f"{rel}: stop_job() does not wait for launchd to remove the job after the stop (bootout, then wait "
            "while launchctl print holds the label); bootout returns first, and a bootstrap of the "
            "label before the job is gone fails"
        )
    if (
        not in_order(
            swap_body,
            r"^\tstop_job \|\| die ",
            r"^\tswapping=1$",
            r'^\s*mv "\$home" "\$home\.old"$',
            r'^\tmv "\$stage" "\$home"$',
            r'^\tinstall -m 0644 -o root -g wheel "\$rendered" "\$plist"$',
            r'^\tlaunchctl bootstrap system "\$plist" \|\|',
            r'^\tswapping=""$',
        )
        or len(re.findall(r'^\s*swapping=""$', swap_body, flags=re.M)) != 1
        or 'mv "$home.old" "$home"' not in cleanup_body
        or '"$previous" "$plist"' not in cleanup_body
        or "if stop_job; then" not in cleanup_body
    ):
        errors.append(
            f"{rel}: a run that stops between the swap and the new service's start does not put back the copy "
            "and the plist it found (swap_in(): stop_job, swapping=1 before the moves and cleared only after the "
            "bootstrap; cleanup() moving $home.old back and reinstalling $previous, after stop_job: a failed "
            "bootstrap can leave the label loaded); the service would stay down"
        )
    if not in_order(swap_body, r'^\trm -rf "\$home\.old"$', r"^\tstop_job \|\| die "):
        errors.append(
            f"{rel}: does not remove a stale $home.old before the stop; a removal that fails after it "
            "leaves the service stopped with nothing to put back"
        )
    if "launchctl print-disabled system" not in swap_body or not re.search(
        r'^\tdisabled \| true\) disabled=1 ;;\n\tenabled \| false \| ""\) ;;\n\t\*\) die ', swap_body, flags=re.M
    ):
        errors.append(
            f"{rel}: does not read a disabled label in either spelling launchctl print-disabled uses "
            '("disabled" or "true"; "enabled", "false" or absent is enabled) and refuse any other; a disabled '
            "label read as enabled stays enabled after a rollback"
        )
    if '\t\tif [ -n "$disabled" ]; then\n\t\t\tlaunchctl disable "system/$label"' not in cleanup_body:
        errors.append(
            f"{rel}: a rollback does not disable again a label that was disabled (launchctl print-disabled "
            "before the run; launchctl disable in cleanup()); the run enabled it, and the next boot would start it"
        )
    if 'launchctl enable "system/$label" && launchctl bootstrap system "$plist"' not in cleanup_body:
        errors.append(
            f"{rel}: a rollback does not enable the label before it starts the service again; launchd "
            "refuses to load a disabled label, and a running service can have one"
        )
    restart_gate = '\tif [ -n "$running" ] && [ -n "$put_back" ]; then'
    pid_probe = 'if printf \'%s\\n\' "$job" | awk \'$1 == "pid" && $2 == "=" { found = 1 } END { exit !found }\'; then\n\t\trunning=1\n'
    if restart_gate not in cleanup_body or pid_probe not in swap_body:
        errors.append(
            f"{rel}: a rollback does not start the service again only if it was running (a pid in launchctl "
            "print); loading the plist starts it, and a service stopped before the run would start"
        )
    if not in_order(begin_body, r"^\ttrap cleanup EXIT$", r"^\tshlock -f /var/run/shekyl-install\.pid -p \$\$ \|\|$"):
        errors.append(
            f"{rel}: begin_run() does not arm its cleanup (trap cleanup EXIT) and take /var/run/shekyl-install.pid "
            "(shlock); two runs would share the account's creation, the staged copy and the swap, and a run that "
            "stops would leave the records it created or its staged copy"
        )
    errors.extend(piped_dscl(rel, text))
    if not in_order(settle_body, r"^\tcheck_account$", r"^\tcreate_account$"):
        errors.append(f"{rel}: settle_account() does not refuse an account that is a login before it creates the account")
    if not in_order(settle_body, r"^\tcreate_account$", r"^\tif ! \(check_account\); then$", r"^\taccepted=1$"):
        errors.append(
            f"{rel}: settle_account() does not check the account again once it exists and then accept it; a sudo rule "
            "for its group or a group that lists it names the account before it does, and a run that never accepts "
            "the account removes it"
        )
    check_body = function_body(text, "check_account") or ""
    for needle, what in (
        ("UserShell", "a login shell"),
        ("for group in admin wheel", "an administrator or a member of wheel"),
        ("wheel $NEVER_IN; do", "a member of a group the installer rules out (NEVER_IN)"),
        ("67) ;;", "a membership dseditgroup could not answer"),
        ('system_id "$gid" || refuse', "a gid outside the system range"),
        ('system_id "$uid" || refuse', "a uid outside the system range"),
        ('for member in $members; do', "another member by name"),
        ("others_with Users PrimaryGroupID", "a group that is another account's primary group"),
        ("sudo -n -l -U", "a sudo rule"),
        ("others_with Users UniqueID", "a uid another account has"),
        ("others_with Groups PrimaryGroupID", "a gid another group has"),
        ("attribute Groups GroupMembers)", "a member by identity"),
        ("attribute Groups NestedGroups)", "a nested group"),
        ('[ "$primary" = "$gid" ]', "a primary group other than its own"),
    ):
        if needle not in check_body:
            errors.append(f"{rel}: check_account() does not refuse {what}")
    if "*eDSRecordNotFound*) continue ;;" not in cleanup_body:
        errors.append(
            f"{rel}: cleanup() confirms a removed record by something other than eDSRecordNotFound; a read that "
            "failed for another reason would report the account removed while it remains"
        )
    create_body = function_body(text, "create_account") or ""
    for kind, first in (("Groups", "PrimaryGroupID"), ("Users", "UniqueID")):
        listed = create_body.find(f'created="/{kind}/$ACCOUNT')
        made = create_body.find(f'dscl . -create "/{kind}/$ACCOUNT" {first}')
        if listed < 0 or made < 0 or listed > made:
            errors.append(
                f"{rel}: create_account() does not list /{kind}/$ACCOUNT for removal before it creates it; "
                "a create macOS refuses can leave the record"
            )
    for needle in ('UserShell /usr/bin/false', 'IsHidden 1', 'NFSHomeDirectory /var/empty'):
        if needle not in create_body:
            errors.append(f"{rel}: create_account() does not set {needle}")
    make_body = function_body(text, "make_dir") or ""
    if (
        '[ ! -L "$4" ] || die' not in make_body
        or 'install -d -o "$1" -g "$2" -m "$3" "$4"\n\tchmod -N "$4"' not in make_body
    ):
        errors.append(
            f"{rel}: make_dir() does not refuse a link and clear the directory's own access control list "
            "straight after install -d; install -d follows a link as root, and an allow entry would open what the "
            "mode closes"
        )
    return errors


def mac_installer(rel: str, text: str, account: str, plist_name: str, label: str, files: tuple[str, ...], check_line: str) -> list[str]:
    """What both installers are: `service-common`'s steps in their order around a
    staged copy. `check_line` is the last thing the run asks of the staged
    copy, as the service's account, before the swap."""
    errors: list[str] = []
    if not re.search(r'^\. "\$here/service-common"$', text, flags=re.M):
        errors.append(f"{rel}: does not read service-common from beside itself")
    if assignment(text, "ACCOUNT") != account:
        errors.append(f"{rel}: ACCOUNT is not {account}")
    if not in_order(text, r"^begin_run$", r"^settle_account$", r"^(make_dir|install) "):
        errors.append(
            f"{rel}: does not call begin_run (the cleanup and the one lock) and settle_account, in that order, before it "
            "makes a directory or copies a file"
        )
    if not in_order(text, r'^protected "\$home"$', r"^settle_account$"):
        errors.append(
            f"{rel}: does not refuse a path to the installed copy with a directory another account could change "
            '(protected "$home") before it changes anything'
        )
    if not re.search(r'^stage="\$home\.new"$', text, flags=re.M):
        errors.append(f"{rel}: does not stage the new copy beside the installed one ($home.new)")
    for file in files:
        source = "here" if file.endswith("-supervise") else "archive"
        if f'\ninstall -m 0755 -o root -g wheel "${source}/{file}" "$stage/{file}"\n' not in text:
            errors.append(f"{rel}: does not put {file} in the staged copy, where the service runs it")
    if not re.search(r'^chown -R root:wheel "\$stage"\nchmod -R -N "\$stage"\nchmod -R u=rwX,go=rX "\$stage"$', text, flags=re.M):
        errors.append(
            f"{rel}: does not make the whole staged copy root's, with no access control list, and readable by every "
            "account with nothing set-id (chown -R root:wheel, chmod -R -N, chmod -R u=rwX,go=rX); the archive's files are "
            "whoever unpacked it, at the modes and ACLs they chose"
        )
    early = re.search(r'^[^#\n]*(\bstop_job\b|launchctl (bootout|bootstrap|enable|disable)|install [^\n]*"\$plist")', text, flags=re.M)
    if early is not None or not in_order(text, check_line, r"^swap_in$") or len(re.findall(r"^\s*swap_in\b", text, flags=re.M)) != 1:
        errors.append(
            f"{rel}: does not check the staged copy as the service's account and group before it stops the "
            "service and writes the plist (swap_in, once, after the check, and nothing else that does either); "
            "a refused configuration would stop a running service or start at boot"
        )
    if not re.search(rf'^sed "s/{MACOS_NETWORK}/\$network/g" "\$here/{re.escape(plist_name)}" >"\$rendered"$', text, flags=re.M):
        errors.append(f"{rel}: does not render the plist template's {MACOS_NETWORK}")
    if assignment(text, "label") != label or not re.search(r'^plist="/Library/LaunchDaemons/\$label\.plist"$', text, flags=re.M):
        errors.append(f"{rel}: does not install the plist as /Library/LaunchDaemons/{label}.plist")
    errors.extend(piped_dscl(rel, text))
    raw = re.findall(r'^\s*install -d [^\n]*?"?(/(?:var/db|var/log|etc|Library)/[^"\n]*)', text, flags=re.M)
    if raw:
        errors.append(f"{rel}: makes {', '.join(raw)} with install -d, not make_dir; its link and ACL would stand")
    return errors


def check_macos(
    rels: tuple[str, str, str, str],
    texts: tuple[str, str, str, str],
    live: dict[str, str],
    rendezvous: str,
    data_home: str,
    shipped: dict[str, str],
) -> list[str]:
    """Check 9: the launchd plist template, its supervisor, its installer and
    what the installer shares with the tunnel's."""
    plist_rel, supervise_rel, installer_rel, common_rel = rels
    plist_text, supervise_text, installer_text, common_text = texts
    # Each network's copy: the plist runs the supervisor there, and the
    # supervisor runs the shekyld beside it.
    supervise_at = f"{MACOS_LIBEXEC}/{MACOS_NETWORK}/shekyld-supervise"
    errors, flags, values = mac_plist(
        plist_rel, plist_text, MACOS_LABEL, SERVICE_ACCOUNT, supervise_at, live, "the daemon's table"
    )
    if values is None:
        return errors
    if "service" not in flags:
        errors.append(f"{plist_rel}: ProgramArguments does not pass --service; a launchd job has no session directory")
    if "rpc-socket-dir" in values:
        errors.append(f"{plist_rel}: ProgramArguments names --rpc-socket-dir; a service is given no socket directory")
    errors.extend(no_data_dir(plist_rel, "ProgramArguments", values))
    log_dir = f"/var/log/shekyl/{MACOS_NETWORK}"
    if "log-file" not in values or str(Path(values["log-file"]).parent) != log_dir:
        errors.append(f"{plist_rel}: --log-file is not a file in {log_dir}")

    if not re.search(r'^\s*shekyld="\$\(dirname "\$0"\)/shekyld"$', supervise_text, flags=re.M):
        errors.append(f"{supervise_rel}: does not run the shekyld beside it (shekyld=\"$(dirname \"$0\")/shekyld\")")
    # Each start is the check, its wait, and the daemon only when the check
    # exited 0; the check and the daemon are the only two runs of shekyld.
    verify_then_start = (
        r'^([ \t]*)"\$shekyld" "\$@" --config-verify &\n\1child=\$!\n\1wait "\$child"\n\1status=\$\?\n\1child=0\n'
        r'\1if \[ "\$status" -eq 0 \]; then\n\1\t"\$shekyld" "\$@" &\n'
    )
    if not re.search(verify_then_start, supervise_text, flags=re.M):
        errors.append(
            f"{supervise_rel}: does not check the configuration before a start (\"$shekyld\" \"$@\" --config-verify, "
            "its wait, then \"$shekyld\" \"$@\" only if the check exited 0)"
        )
    runs = re.findall(r'^[ \t]*"\$shekyld"', supervise_text, flags=re.M)
    if len(runs) != 2:
        errors.append(
            f"{supervise_rel}: runs \"$shekyld\" {len(runs)} times, not twice (the check and the daemon it allows)"
        )
    errors.extend(mac_supervisor(supervise_rel, supervise_text, shipped, "the shipped unit"))

    errors.extend(check_mac_common(common_rel, common_text))
    errors.extend(
        mac_installer(
            installer_rel,
            installer_text,
            SERVICE_ACCOUNT,
            "org.shekyl.shekyld.plist",
            "org.shekyl.shekyld.$network",
            ("shekyld", "shekyld-supervise"),
            r'sudo -u "\$ACCOUNT" -g "\$ACCOUNT" "\$stage/shekyld" .*\n.*--config-verify\); then$',
        )
    )
    if assignment(installer_text, "LIBEXEC") != MACOS_LIBEXEC or assignment(installer_text, "home") != "$LIBEXEC/$network":
        errors.append(
            f"{installer_rel}: does not install the copy in {MACOS_LIBEXEC}/$network, the directory the plist names "
            '(LIBEXEC, home="$LIBEXEC/$network")'
        )
    made = made_dirs(installer_text, helper=True)
    if made.get(data_home) != DATA_HOME_MODE:
        errors.append(f"{installer_rel}: the service's data home {data_home} is not made at mode {DATA_HOME_MODE}")
    runtime_mode = shipped.get("RuntimeDirectoryMode")
    if not runtime_mode or made.get(rendezvous) != runtime_mode:
        errors.append(
            f"{installer_rel}: a --service daemon needs the service's rendezvous directory: {rendezvous} made at mode {runtime_mode}"
        )
    if made.get("/var/log/shekyl/$network") != LOG_DIRECTORY_MODE:
        errors.append(f"{installer_rel}: the log directory /var/log/shekyl/$network is not made at mode {LOG_DIRECTORY_MODE}")
    root_made = made_dirs(installer_text, account="root", group=SERVICE_ACCOUNT, helper=True)
    if root_made.get("/var/log/shekyl") != LOG_DIRECTORY_MODE or "/var/log/shekyl" in made:
        errors.append(
            f"{installer_rel}: /var/log/shekyl is not made root:{SERVICE_ACCOUNT} {LOG_DIRECTORY_MODE}; an account that "
            "owns it could swap the network's log directory for a link the next run follows as root"
        )
    parent = re.search(r"^make_dir root \S+ \d{4} /var/log/shekyl$", installer_text, flags=re.M)
    child = re.search(r'^make_dir \S+ \S+ \d{4} "/var/log/shekyl/\$network"$', installer_text, flags=re.M)
    if parent is None or child is None or parent.start() > child.start():
        errors.append(
            f"{installer_rel}: does not make /var/log/shekyl before /var/log/shekyl/$network; the parent must be "
            "closed to the account before its child is touched"
        )
    if root_made.get("/etc/shekyl") != "0750":
        errors.append(f"{installer_rel}: /etc/shekyl is not made root:{SERVICE_ACCOUNT} 0750")
    return errors


def check_macos_tunnel(
    rels: tuple[str, str, str],
    texts: tuple[str, str, str],
    rows: dict[str, str],
    unit: dict[str, str],
) -> list[str]:
    """Check 11: the tunnel's launchd plist template, its supervisor and its
    installer. `service-common`, which the installer reads, is check 9's."""
    plist_rel, supervise_rel, installer_rel = rels
    plist_text, supervise_text, installer_text = texts
    errors, _, values = mac_plist(
        plist_rel,
        plist_text,
        MACOS_TUNNEL_LABEL,
        MACOS_TUNNEL_ACCOUNT,
        f"{MACOS_TUNNEL_HOME}/shekyl-rpc-tunnel-supervise",
        rows,
        "the tunnel's table",
    )
    if values is None:
        return errors
    errors.extend(loopback_listen(plist_rel, values))

    if not re.search(r'^\s*tunnel="\$\(dirname "\$0"\)/shekyl-rpc-tunnel"$', supervise_text, flags=re.M) or not re.search(
        r'^\s*"\$tunnel" "\$@" &$', supervise_text, flags=re.M
    ):
        errors.append(f"{supervise_rel}: does not run the shekyl-rpc-tunnel beside it with the plist's arguments")
    errors.extend(mac_supervisor(supervise_rel, supervise_text, unit, "the tunnel unit"))

    verify_line = (
        r'^if ! \(cd / && sudo -u "\$ACCOUNT" -g "\$ACCOUNT" "\$stage/shekyl-rpc-tunnel" --network "\$network" \\\n'
        r'\t--config-file "\$settings" --rpc-key-file "\$key" \\\n'
        r"\t--log-file (\S+) --config-verify\); then$"
    )
    key_line = r'^fingerprint="\$\(cd / && sudo -u "\$ACCOUNT" -g "\$ACCOUNT" "\$stage/shekyl-rpc-tunnel" "\$word" --rpc-key-file "\$key"\)" \|\|$'
    errors.extend(
        mac_installer(
            installer_rel,
            installer_text,
            MACOS_TUNNEL_ACCOUNT,
            "org.shekyl.rpc-tunnel.plist",
            MACOS_TUNNEL_LABEL,
            ("shekyl-rpc-tunnel", "shekyl-rpc-tunnel-supervise"),
            verify_line,
        )
    )
    if not in_order(installer_text, key_line, r"^swap_in$"):
        errors.append(f"{installer_rel}: does not make or read the key as the tunnel's account before the swap")
    verified = re.search(verify_line, installer_text, flags=re.M)
    if verified is not None and verified.group(1) != values.get("log-file"):
        errors.append(
            f"{installer_rel}: checks the settings with --log-file {verified.group(1)}, not the plist's {values.get('log-file')}"
        )
    if assignment(installer_text, "home") != MACOS_TUNNEL_HOME:
        errors.append(f"{installer_rel}: home is not {MACOS_TUNNEL_HOME}, the directory the plist names")
    if SERVICE_ACCOUNT not in (assignment(installer_text, "NEVER_IN") or "").split():
        errors.append(
            f"{installer_rel}: NEVER_IN does not name the group {SERVICE_ACCOUNT}; a tunnel in the daemon's group "
            "reads what the daemon's group reads"
        )
    # A service with no settings fails and starts again for ever, so there
    # is no service until the account can read them.
    if not in_order(
        installer_text,
        r'^if \[ ! -e "\$settings" \]; then$',
        r"^\texit 0$",
        r'^sudo -u "\$ACCOUNT" -g "\$ACCOUNT" test -r "\$settings" \|\|$',
        r"^swap_in$",
    ):
        errors.append(
            f"{installer_rel}: installs the service before its settings file is there and the account can read it; "
            "it would fail and start again for ever"
        )
    own = made_dirs(installer_text, account=MACOS_TUNNEL_ACCOUNT, helper=True)
    roots = made_dirs(installer_text, account="root", group=MACOS_TUNNEL_ACCOUNT, helper=True)
    for flag, name, made, mode, owner in (
        ("rpc-key-file", "key", own, DATA_HOME_MODE, MACOS_TUNNEL_ACCOUNT),
        ("config-file", "settings", roots, "0750", "root"),
        ("log-file", None, own, LOG_DIRECTORY_MODE, MACOS_TUNNEL_ACCOUNT),
    ):
        path = values.get(flag)
        if path is None:
            errors.append(f"{plist_rel}: ProgramArguments names no --{flag}")
            continue
        if name is not None and assignment(installer_text, name) != path:
            errors.append(f"{installer_rel}: {name}= is not {path}, the plist's --{flag}")
        parent = str(Path(path).parent)
        if made.get(parent) != mode:
            errors.append(f"{installer_rel}: {parent}, the directory of --{flag}, is not made {owner}:{MACOS_TUNNEL_ACCOUNT} {mode}")
    return errors


def loopback_listen(rel: str, values: dict[str, str]) -> list[str]:
    """A `--listen` is a loopback address and a port (RT-14)."""
    if "listen" not in values:
        return []
    host = values["listen"].rsplit(":", 1)[0].strip("[]")
    try:
        if ipaddress.ip_address(host).is_loopback:
            return []
    except ValueError:
        pass
    return [f"{rel}: --listen {values['listen']} is not a loopback address; the tunnel serves its consumers on this host only"]


def wallet_listener(rel: str, service: dict[str, str], values: dict[str, str]) -> list[str]:
    """The wallet server listens on a socket in the instance's owner-only runtime directory, never on TCP.

    A loopback port is reachable by every account on the host, and the
    open wallet behind it spends with no password; each network's
    instance would also contend for the one default port.
    """
    errors: list[str] = []
    if "rpc-listen" in values:
        errors.append(f"{rel}: ExecStart passes --rpc-listen; the wallet's unit listens on its socket file only")
    runtime = service.get("RuntimeDirectory")
    if runtime != WALLET_RUNTIME_DIR:
        errors.append(f"{rel}: [Service] RuntimeDirectory={runtime}, not {WALLET_RUNTIME_DIR}, the instance's own directory")
    if service.get("RuntimeDirectoryMode") != DATA_HOME_MODE:
        errors.append(
            f"{rel}: [Service] RuntimeDirectoryMode={service.get('RuntimeDirectoryMode')}, not {DATA_HOME_MODE}; "
            "the socket's directory is one only this account can enter"
        )
    expected = f"%t/{WALLET_RUNTIME_DIR}/{WALLET_SOCKET_NAME}"
    if values.get("rpc-socket-file") != expected:
        errors.append(
            f"{rel}: ExecStart's --rpc-socket-file is {values.get('rpc-socket-file')}, not {expected}; "
            "a loopback port is open to every account on the host, and the wallet behind it is open"
        )
    return errors


def check_wallet_unit(rel: str, text: str, rows: dict[str, str]) -> list[str]:
    """Check 10: the wallet server's per-user unit."""
    errors: list[str] = []
    if not Path(rel).name.endswith("@.service"):
        errors.append(f"{rel}: the wallet's unit is not a template, shekyl-wallet-rpc@<network>.service")
    parsed = parse_unit(text)
    service = parsed.section(SERVICE_SECTION)
    lines = service_exec_lines(rel, text, errors)
    others = [key for key, cmd in lines if WALLET_BINARY not in cmd]
    if others:
        errors.append(f"{rel}: {', '.join(others)} runs something other than {WALLET_BINARY}")
    stray = [key for key, cmd in lines if WALLET_BINARY in cmd and key not in ("ExecStart", "ExecStartPre")]
    if stray:
        errors.append(f"{rel}: {', '.join(stray)} runs the wallet server; only ExecStart and its ExecStartPre check may")
    starts = [cmd for key, cmd in lines if key == "ExecStart" and WALLET_BINARY in cmd]
    checks = [cmd for key, cmd in lines if key == "ExecStartPre" and WALLET_BINARY in cmd]
    if len(starts) != 1:
        return errors + [f"{rel}: {len(starts)} ExecStart lines that run {WALLET_BINARY}; the unit has exactly one"]
    flags, values = exec_flags(starts[0])
    errors.extend(command_line_rows(rel, "ExecStart", flags, rows, "the wallet server's table"))
    if values.get("network") != "%i":
        errors.append(f"{rel}: ExecStart does not pass --network %i; the instance name is the network")
    named = [f"--{flag}" for flag in flags if flag in WALLET_OWN_ROWS]
    if named:
        errors.append(
            f"{rel}: ExecStart passes {', '.join(named)}; the unit names no wallet, the account's "
            "configuration file does"
        )
    if values.get("config-file") != WALLET_CONFIG:
        errors.append(
            f"{rel}: ExecStart's --config-file is {values.get('config-file')}, not {WALLET_CONFIG}; "
            "the default path's missing file means the defaults, so a deleted configuration would "
            "serve with no wallet open, and a named path's missing file is refused"
        )
    errors.extend(wallet_listener(rel, service, values))
    if len(checks) != 1:
        errors.append(f"{rel}: {len(checks)} ExecStartPre checks; the unit has exactly one, its start plus --config-verify")
    elif shlex.split(checks[0]) != shlex.split(starts[0]) + ["--config-verify"]:
        errors.append(f"{rel}: ExecStartPre is not ExecStart's command line plus --config-verify")
    for key in ("User", "Group"):
        if key in service:
            errors.append(
                f"{rel}: {key}={service[key]}; a user unit runs as the account that enables it, and the "
                "wallet is never a system service (SWR-F3)"
            )
    if (
        service.get("Restart") != "on-failure"
        or not service.get("RestartSec")
        or not second_stop_is_clean(service)
    ):
        errors.append(
            f"{rel}: the wallet's unit is not Restart=on-failure with RestartSec "
            f"and SuccessExitStatus={SECOND_STOP_STATUS}"
        )
    errors.extend(start_limit(rel, parsed))
    if parsed.section("Install").get("WantedBy") != USER_UNIT_TARGET:
        errors.append(f"{rel}: [Install] WantedBy is not {USER_UNIT_TARGET}, the account's own target")
    return errors


def check_tunnel_unit(rel: str, parsed: ParsedUnit, rows: dict[str, str]) -> list[str]:
    errors: list[str] = []
    service = parsed.section(SERVICE_SECTION)
    exec_start = service.get("ExecStart")
    if not exec_start or TUNNEL_BINARY not in exec_start:
        return [f"{rel}: no ExecStart that runs {TUNNEL_BINARY}"]
    flags, values = exec_flags(exec_start)
    errors.extend(command_line_rows(rel, "ExecStart", flags, rows, "the tunnel's table"))
    for key in ("User", "Group"):
        if service.get(key) != TUNNEL_ACCOUNT:
            errors.append(f"{rel}: {key}={service.get(key)}; the tunnel runs as its own account {TUNNEL_ACCOUNT}, never {SERVICE_ACCOUNT} and never root")
    if "config-file" not in values:
        errors.append(f"{rel}: ExecStart names no --config-file; the tunnel's node, bundle and listener live there")
    state = service.get("StateDirectory")
    if not state:
        errors.append(f"{rel}: no StateDirectory for the tunnel's key")
    else:
        if service.get("StateDirectoryMode") != DATA_HOME_MODE:
            errors.append(f"{rel}: the tunnel's state directory /var/lib/{state} is not StateDirectoryMode={DATA_HOME_MODE}")
        key = values.get("rpc-key-file")
        if key is None:
            errors.append(f"{rel}: ExecStart names no --rpc-key-file in the state directory")
        elif str(Path(key).parent) != f"/var/lib/{state}":
            errors.append(f"{rel}: --rpc-key-file {key} is not in /var/lib/{state} (StateDirectory)")
    logs = service.get("LogsDirectory")
    if "log-file" in values and (not logs or str(Path(values["log-file"]).parent) != f"/var/log/{logs}"):
        errors.append(f"{rel}: --log-file {values['log-file']} is not under /var/log/<LogsDirectory>")
    errors.extend(loopback_listen(rel, values))
    if (
        service.get("Restart") != "on-failure"
        or not service.get("RestartSec")
        or not second_stop_is_clean(service)
    ):
        errors.append(
            f"{rel}: the tunnel's unit is not Restart=on-failure with RestartSec "
            f"and SuccessExitStatus={SECOND_STOP_STATUS}"
        )
    errors.extend(start_limit(rel, parsed))
    for key, value in TUNNEL_HARDENING.items():
        if service.get(key) != value:
            errors.append(f"{rel}: {key}={service.get(key)}; the hardening set is {key}={value}")
    return errors


def declaration_lines(text: str) -> list[list[str]]:
    """A sysusers or tmpfiles file's declarations, each split into its fields."""
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            lines.append(shlex.split(line))
    return lines


def check_service_home(tmpfiles_rel: str, tmpfiles: str, service_home: str) -> list[str]:
    """Check 8: the package declares the service's data home, the daemon's
    account's alone. tmpfiles sets that one directory's owner and mode at
    install and at every boot, and never recurses into it."""
    want = ["d", service_home, DATA_HOME_MODE, SERVICE_ACCOUNT, SERVICE_ACCOUNT, "-"]
    homes = [d for d in declaration_lines(tmpfiles) if d[1:2] == [service_home]]
    if homes != [want]:
        return [f"{tmpfiles_rel}: the service's data home is not `{' '.join(want)}` (found {[' '.join(d) for d in homes]})"]
    return []


def check_tunnel_packaging(
    sysusers_rel: str, sysusers: str, tmpfiles_rel: str, tmpfiles: str, unit_rel: str, unit_values: dict[str, str]
) -> list[str]:
    """Check 8: the tunnel's account and its configuration directory."""
    errors: list[str] = []
    declared = declaration_lines(sysusers)
    users = [d for d in declared if d[:2] == ["u", TUNNEL_ACCOUNT]]
    if len(users) != 1:
        errors.append(f"{sysusers_rel}: declares the account {TUNNEL_ACCOUNT} {len(users)} times; the package declares it once")
    elif len(users[0]) != 6 or users[0][2] != "-" or users[0][4:] != ["/nonexistent", "/usr/sbin/nologin"]:
        errors.append(
            f"{sysusers_rel}: {TUNNEL_ACCOUNT} is not a system user with no home and no login "
            f"(`u {TUNNEL_ACCOUNT} - \"...\" /nonexistent /usr/sbin/nologin`)"
        )
    for d in declared:
        if d[:1] == ["m"] and TUNNEL_ACCOUNT in d[1:2] and SERVICE_ACCOUNT in d[2:3]:
            errors.append(f"{sysusers_rel}: puts {TUNNEL_ACCOUNT} in the group {SERVICE_ACCOUNT}; the daemon's group is the daemon's alone")
    dirs = [d for d in declaration_lines(tmpfiles) if d[1:2] == [TUNNEL_CONFIG_DIR]]
    if dirs != [TUNNEL_CONFIG_DIR_LINE]:
        errors.append(
            f"{tmpfiles_rel}: the tunnel's configuration directory is not `{' '.join(TUNNEL_CONFIG_DIR_LINE)}` "
            f"(found {[' '.join(d) for d in dirs]})"
        )
    config = unit_values.get("config-file")
    if config is not None and str(Path(config).parent) != TUNNEL_CONFIG_DIR:
        errors.append(f"{unit_rel}: --config-file {config} is not in {TUNNEL_CONFIG_DIR}, the tunnel's configuration directory")
    return errors


def check_tunnel_rc(rel: str, text: str, rows: dict[str, str], unit: dict[str, str]) -> list[str]:
    errors: list[str] = []
    line = assignment(text, "command_args")
    if line is None:
        return [f"{rel}: no command_args line"]
    words = line.split()
    if "supervise" not in words:
        return [f"{rel}: command_args does not run the supervise branch"]
    at = words.index("supervise")
    daemon_words = words[:at]
    if "-u" not in daemon_words or daemon_words[daemon_words.index("-u") + 1 :][:1] != [TUNNEL_ACCOUNT]:
        errors.append(f"{rel}: daemon(8) does not run the tunnel as {TUNNEL_ACCOUNT}; never {SERVICE_ACCOUNT} and never root")
    for flag in DAEMON_RESTART_FLAGS:
        if flag in daemon_words:
            errors.append(f"{rel}: daemon(8) is passed {flag}; it restarts a clean exit")
    called = supervise_call(text)
    if called is None:
        return errors + [f"{rel}: no supervise branch calls its function"]
    body = function_body(text, called)
    if body is None:
        return errors + [f"{rel}: {called}() is called and not defined"]
    if not re.search(rf'^\s*{re.escape(TUNNEL_BINARY)} "\$@" &', body, flags=re.M):
        errors.append(f"{rel}: {called}() does not run {TUNNEL_BINARY}")
    flags, values = exec_flags(" ".join(words[at + 1 :]))
    errors.extend(command_line_rows(rel, "the command line", flags, rows, "the tunnel's table"))
    if "config-file" not in values:
        errors.append(f"{rel}: the command line names no --config-file")
    errors.extend(loopback_listen(rel, values))
    restart = re.search(r"^\s*restart_seconds=(\d+)\s*$", body, flags=re.M)
    if restart is None or restart.group(1) != unit.get("RestartSec"):
        errors.append(f"{rel}: restart_seconds is not the tunnel unit's RestartSec={unit.get('RestartSec')}")
    if not re.search(r'case "\$status" in\n\s*0 \| 129 \| 130 \| 141 \| 143\) exit 0 ;;\n\s*esac\n', body):
        errors.append(f"{rel}: {called}() retries a clean exit")
    hook = assignment(text, "start_precmd")
    rc_name = assignment(text, "name")
    if hook is None or rc_name is None:
        return errors + [f"{rel}: start_precmd does not name a function"]
    prestart = hook.replace("${name}", rc_name)
    pre_body = function_body(text, prestart)
    if pre_body is None:
        return errors + [f"{rel}: start_precmd names {prestart}(), which is not defined"]
    made = made_dirs(pre_body, TUNNEL_ACCOUNT)
    key = values.get("rpc-key-file")
    if key is None:
        errors.append(f"{rel}: the command line names no --rpc-key-file")
    else:
        key_dir = str(Path(key).parent)
        if made.get(key_dir) != DATA_HOME_MODE:
            errors.append(f"{rel}: the key's directory {key_dir} is not made at mode {DATA_HOME_MODE} as {TUNNEL_ACCOUNT} by {prestart}()")
    if "log-file" in values:
        parent = str(Path(values["log-file"]).parent)
        if made.get(parent) != LOG_DIRECTORY_MODE:
            errors.append(f"{rel}: the log directory {parent} is not made at mode {LOG_DIRECTORY_MODE} by {prestart}()")
    config = values.get("config-file")
    if config is not None:
        config_dir = str(Path(config).parent)
        pattern = rf"^\s*install -d -o root -g {re.escape(TUNNEL_ACCOUNT)} -m 0750 {re.escape(config_dir)}(\s|$)"
        if not re.search(pattern, pre_body, flags=re.M):
            errors.append(
                f"{rel}: the configuration's directory {config_dir} is not made root:{TUNNEL_ACCOUNT} 0750 by {prestart}(); "
                "the tunnel reads it and the daemon's group must not"
            )
    return errors


def check_generator(rel: str, text: str, live: dict[str, str], units: dict[str, dict[str, str]]) -> list[str]:
    errors: list[str] = []
    keys = re.findall(r'echo\s+\\?"([a-z][a-z0-9-]*) = ', text)
    if not keys:
        return [f"{rel}: emits no `key = ` line — the pattern is wrong or the generator moved"]
    for key in keys:
        where = live.get(key)
        if where is None:
            errors.append(f"{rel}: writes `{key} = …`, which is not a row of the daemon's table")
        elif where == "command line":
            errors.append(f"{rel}: writes `{key} = …`, a command-line-only row, into a file")
    roots = dict(re.findall(r'^(DATA_ROOT|LOG_ROOT)="\$\{[A-Z_]+:-([^}]+)\}"', text, flags=re.M))
    for unit_rel, fields in units.items():
        state = fields.get("StateDirectory", "").split("/%i", 1)[0]
        logs = fields.get("LogsDirectory", "")
        if "DATA_ROOT" in roots and state and roots["DATA_ROOT"] != f"/var/lib/{state}":
            errors.append(f"{rel}: DATA_ROOT defaults to {roots['DATA_ROOT']}, not /var/lib/{state} ({unit_rel} StateDirectory)")
        if "LOG_ROOT" in roots and logs and roots["LOG_ROOT"] != f"/var/log/{logs}":
            errors.append(f"{rel}: LOG_ROOT defaults to {roots['LOG_ROOT']}, not /var/log/{logs} ({unit_rel} LogsDirectory)")
    return errors


def exec_lines(text: str) -> list[tuple[str, str, str]]:
    """Every `Exec*=` line of a unit, in order, as (section, key, command).

    A line scan, not `parse_unit`: a command setting may repeat, and each
    line is its own command. The section is kept, because systemd runs a
    command only from `[Service]`.
    """
    out: list[tuple[str, str, str]] = []
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip().startswith("Exec") and value.strip():
            out.append((section, key.strip(), value.strip()))
    return out


def service_exec_lines(rel: str, text: str, errors: list[str]) -> list[tuple[str, str]]:
    """The unit's `[Service]` commands as (key, command); a command in any other section is an error.

    systemd ignores an `Exec*=` outside `[Service]`, so a check or a start
    placed there would never run while a check reading every line passed.
    """
    out: list[tuple[str, str]] = []
    for section, key, cmd in exec_lines(text):
        if section != SERVICE_SECTION:
            errors.append(f"{rel}: {key} is in {_placed(section)}; systemd runs a command only from [{SERVICE_SECTION}]")
            continue
        out.append((key, cmd))
    return out


def check_template(rel: str, text: str, live: dict[str, str]) -> list[str]:
    """Check 7: the shipped template's command lines (IG-Q64)."""
    errors: list[str] = []
    if not Path(rel).name.endswith("@.service"):
        errors.append(f"{rel}: the shipped unit is not a template, shekyld@<network>.service (IG-Q64)")
    lines = service_exec_lines(rel, text, errors)
    others = [key for key, cmd in lines if "shekyld" not in cmd]
    if others:
        errors.append(f"{rel}: {', '.join(others)} runs something other than shekyld; the template's commands are its check and its start")
    stray = [key for key, cmd in lines if "shekyld" in cmd and key not in ("ExecStart", "ExecStartPre")]
    if stray:
        errors.append(f"{rel}: {', '.join(stray)} runs shekyld; only ExecStart and its ExecStartPre check may")
    starts = [cmd for key, cmd in lines if key == "ExecStart"]
    checks = [cmd for key, cmd in lines if key == "ExecStartPre" and "shekyld" in cmd]
    if len(starts) != 1:
        errors.append(f"{rel}: {len(starts)} ExecStart lines; the template has exactly one")
        return errors
    if len(checks) != 1:
        errors.append(f"{rel}: {len(checks)} ExecStartPre checks; the template has exactly one, its start plus --config-verify")
    _, values = exec_flags(starts[0])
    if values.get("network") != "%i":
        errors.append(f"{rel}: ExecStart does not pass --network %i; the instance name is the network")
    if "log-file" not in values:
        errors.append(f"{rel}: ExecStart does not pass --log-file; the unit sets it (IG-Q64)")
    if len(checks) == 1:
        if shlex.split(checks[0]) != shlex.split(starts[0]) + ["--config-verify"]:
            errors.append(f"{rel}: ExecStartPre is not ExecStart's command line plus --config-verify")
        pre_flags, _ = exec_flags(checks[0])
        errors.extend(command_line_rows(rel, "ExecStartPre", pre_flags, live))
    return errors


def check(
    repo: Path,
    units: list[str],
    generators: dict[str, list[str]],
    rc_scripts: list[str] | None = None,
    shipped_unit: str | None = None,
    tunnel: tuple[str, str, str, str] | None = None,
    template: str | None = None,
    macos: tuple[str, str, str, str] | None = None,
    wallet: str | None = None,
    macos_tunnel: tuple[tuple[str, str, str], str] | None = None,
) -> list[str]:
    errors: list[str] = []
    try:
        live = rows((repo / TABLE_FRAGMENT).read_text(encoding="utf-8"))
    except OSError as e:
        return [f"cannot read {TABLE_FRAGMENT}: {e}"]
    if len(live) < 10:
        return [f"{TABLE_FRAGMENT} names {len(live)} rows — the fragment or the pattern is wrong"]
    sources: dict[str, str] = {}
    for rel in (PLATFORM_RS, PLACE_RS):
        try:
            sources[rel] = (repo / rel).read_text(encoding="utf-8")
        except OSError as e:
            return [f"cannot read {rel}: {e}"]
    constants: dict[str, str] = {}
    for rel, name in (
        (PLACE_RS, FREEBSD_RENDEZVOUS_CONST),
        (PLATFORM_RS, LINUX_PARENT_CONST),
        (PLATFORM_RS, FREEBSD_PARENT_CONST),
        (PLACE_RS, DATA_HOME_CONST),
        (PLACE_RS, MACOS_RENDEZVOUS_CONST),
        (PLATFORM_RS, MACOS_PARENT_CONST),
    ):
        value = string_constant(sources[rel], name)
        if value is None:
            return [f"{rel}: {name} is not a string constant — the gate has no path to check"]
        constants[name] = value
    linux_home = f"{constants[LINUX_PARENT_CONST]}/{constants[DATA_HOME_CONST]}"
    freebsd_home = f"{constants[FREEBSD_PARENT_CONST]}/{constants[DATA_HOME_CONST]}"
    macos_home = f"{constants[MACOS_PARENT_CONST]}/{constants[DATA_HOME_CONST]}"
    unit_texts: dict[str, dict[str, str]] = {}
    for rel in units:
        try:
            text = (repo / rel).read_text(encoding="utf-8")
        except OSError as e:
            errors.append(f"cannot read {rel}: {e}")
            continue
        parsed = parse_unit(text)
        # The other launchers agree with the process systemd runs, which is [Service].
        unit_texts[rel] = parsed.section(SERVICE_SECTION)
        errors.extend(check_unit(rel, parsed, live, linux_home))
        if rel == template:
            errors.extend(check_template(rel, text, live))
    if template is not None and template not in unit_texts:
        errors.append(f"cannot read {template}: the shipped template is not among the units checked")
    for rel, unit_rels in generators.items():
        try:
            text = (repo / rel).read_text(encoding="utf-8")
        except OSError as e:
            errors.append(f"cannot read {rel}: {e}")
            continue
        errors.extend(check_generator(rel, text, live, {u: unit_texts[u] for u in unit_rels if u in unit_texts}))
    scripts = rc_scripts or []
    if scripts:
        if shipped_unit is None or shipped_unit not in unit_texts:
            errors.append(f"no shipped unit is loaded — the rc.d check has no RestartSec to read ({shipped_unit})")
            shipped: dict[str, str] = {}
        else:
            shipped = unit_texts[shipped_unit]
        rendezvous = constants[FREEBSD_RENDEZVOUS_CONST]
        for rel in scripts:
            try:
                text = (repo / rel).read_text(encoding="utf-8")
            except OSError as e:
                errors.append(f"cannot read {rel}: {e}")
                continue
            errors.extend(check_rc_script(rel, text, live, rendezvous, freebsd_home, shipped))
    if tunnel is not None:
        try:
            tunnel_live = tunnel_rows((repo / TUNNEL_TABLE_RS).read_text(encoding="utf-8"))
        except OSError as e:
            return errors + [f"cannot read {TUNNEL_TABLE_RS}: {e}"]
        if len(tunnel_live) < 10:
            return errors + [f"{TUNNEL_TABLE_RS} names {len(tunnel_live)} rows — the table or the pattern is wrong"]
        unit_rel, rc_rel, sysusers_rel, tmpfiles_rel = tunnel
        try:
            unit_text = (repo / unit_rel).read_text(encoding="utf-8")
            rc_text = (repo / rc_rel).read_text(encoding="utf-8")
            sysusers_text = (repo / sysusers_rel).read_text(encoding="utf-8")
            tmpfiles_text = (repo / tmpfiles_rel).read_text(encoding="utf-8")
        except OSError as e:
            return errors + [f"cannot read the tunnel's launchers or the package's declarations: {e}"]
        tunnel_unit = parse_unit(unit_text)
        errors.extend(check_tunnel_unit(unit_rel, tunnel_unit, tunnel_live))
        errors.extend(check_tunnel_rc(rc_rel, rc_text, tunnel_live, tunnel_unit.section(SERVICE_SECTION)))
        exec_start = tunnel_unit.section(SERVICE_SECTION).get("ExecStart") or ""
        _, unit_values = exec_flags(exec_start)
        errors.extend(
            check_tunnel_packaging(sysusers_rel, sysusers_text, tmpfiles_rel, tmpfiles_text, unit_rel, unit_values)
        )
        errors.extend(check_service_home(tmpfiles_rel, tmpfiles_text, linux_home))
    if macos is not None:
        try:
            macos_texts = tuple((repo / rel).read_text(encoding="utf-8") for rel in macos)
        except OSError as e:
            return errors + [f"cannot read the macOS launchd files: {e}"]
        if shipped_unit is None or shipped_unit not in unit_texts:
            errors.append(f"no shipped unit is loaded — the launchd check has no RestartSec to read ({shipped_unit})")
            macos_shipped: dict[str, str] = {}
        else:
            macos_shipped = unit_texts[shipped_unit]
        errors.extend(
            check_macos(
                macos, macos_texts, live, constants[MACOS_RENDEZVOUS_CONST], macos_home, macos_shipped  # type: ignore[arg-type]
            )
        )
    if macos_tunnel is not None:
        mac_rels, mac_unit_rel = macos_tunnel
        try:
            mac_tunnel_live = tunnel_rows((repo / TUNNEL_TABLE_RS).read_text(encoding="utf-8"))
            mac_texts = tuple((repo / rel).read_text(encoding="utf-8") for rel in mac_rels)
            mac_unit = parse_unit((repo / mac_unit_rel).read_text(encoding="utf-8")).section(SERVICE_SECTION)
        except OSError as e:
            return errors + [f"cannot read the tunnel's launchd files, its table or its unit: {e}"]
        if len(mac_tunnel_live) < 10:
            return errors + [f"{TUNNEL_TABLE_RS} names {len(mac_tunnel_live)} rows — the table or the pattern is wrong"]
        errors.extend(check_macos_tunnel(mac_rels, mac_texts, mac_tunnel_live, mac_unit))  # type: ignore[arg-type]
    if wallet is not None:
        try:
            wallet_live = tunnel_rows((repo / WALLET_TABLE_RS).read_text(encoding="utf-8"))
            wallet_text = (repo / wallet).read_text(encoding="utf-8")
        except OSError as e:
            return errors + [f"cannot read the wallet server's table or its unit: {e}"]
        if len(wallet_live) < 10:
            return errors + [f"{WALLET_TABLE_RS} names {len(wallet_live)} rows — the table or the pattern is wrong"]
        errors.extend(check_wallet_unit(wallet, wallet_text, wallet_live))
    if not units and not generators and not scripts and tunnel is None and macos is None and wallet is None and macos_tunnel is None:
        errors.append("no unit, rc.d script, or generator is listed — the gate has no subject")
    return errors


def selftest() -> int:
    table = (
        "| Option | Kind | Default | Where | Runtime | Description |\n|---|---|---|---|---|---|\n"
        "| `network` | word | `mainnet` | command line | no | x |\n"
        "| `config-file` | path | — | command line | no | x |\n"
        "| `data-dir` | path | — | both | no | x |\n"
        "| `log-file` | path | — | both | no | x |\n"
        "| `log-level` | word | `warn` | both | yes | x |\n"
        "| `clearnet-listen` | list | — | both | no | x |\n"
        "| `rpc-listen` | list | — | both | no | x |\n"
        "| `tor` | word | `managed` | both | no | x |\n"
        "| `tor-socks` | endpoint | — | both | no | x |\n"
        "| `notify-block` | command | — | file | no | x |\n"
        "| `console` | switch | — | command line | no | x |\n"
        "| `service` | switch | — | command line | no | x |\n"
        "| `rpc-socket-dir` | path | — | both | no | x |\n"
        "| `config-verify` | switch | — | command line | no | x |\n"
        "<!-- development rows, live on the named networks only and not in --help: dev-difficulty (regtest) -->\n"
    )
    unit_ok = (
        "[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n"
        "[Service]\nExecStart=/usr/local/bin/shekyld --service --log-file /var/log/shekyl/shekyld.log\n"
        "RuntimeDirectory=shekyl\nRuntimeDirectoryMode=0755\nStateDirectory=shekyl/mainnet\nStateDirectoryMode=0700\nLogsDirectory=shekyl\n"
        "Restart=on-failure\nRestartSec=30\nSuccessExitStatus=130\n"
    )
    fleet_ok = (
        "[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n"
        "[Service]\nExecStart=/usr/local/bin/shekyld --network stagenet --config-file /etc/f/node-%i.toml --rpc-socket-dir /run/f/%i\n"
        "RuntimeDirectory=f/%i\nRuntimeDirectoryMode=0700\nStateDirectory=f/%i\nLogsDirectory=f\n"
    )
    gen_ok = (
        'DATA_ROOT="${DATA_ROOT:-/var/lib/f}"\nLOG_ROOT="${LOG_ROOT:-/var/log/f}"\n'
        '    echo "data-dir = \\"$DATA_ROOT/$i\\""\n    echo "log-level = \\"info\\""\n    echo "tor = \\"off\\""\n'
    )
    cases = [
        ("agreeing recipes pass", unit_ok, fleet_ok, gen_ok, []),
        ("a dead flag on ExecStart is named", unit_ok.replace("--log-file", "--non-interactive --log-file"), fleet_ok, gen_ok, ["`--non-interactive`, which is not a row"]),
        ("a file-only row on ExecStart is named", unit_ok.replace("--log-file", "--notify-block x --log-file"), fleet_ok, gen_ok, ["`--notify-block`, a file-only row"]),
        ("a unit that passes --data-dir is named", unit_ok.replace("--service ", "--service --data-dir /var/lib/shekyl "), fleet_ok, gen_ok, ["ExecStart passes --data-dir"]),
        ("a service StateDirectory off the daemon's data directory is named", unit_ok.replace("\nStateDirectory=shekyl/mainnet", "\nStateDirectory=shekyl"), fleet_ok, gen_ok, ["the daemon's default /var/lib/shekyl/mainnet, but StateDirectory makes /var/lib/shekyl"]),
        ("a service StateDirectory on another network is named", unit_ok.replace("--service ", "--service --network testnet "), fleet_ok, gen_ok, ["the daemon's default /var/lib/shekyl/testnet, but StateDirectory makes /var/lib/shekyl/mainnet"]),
        ("a service data home not 0700 is named", unit_ok.replace("StateDirectoryMode=0700", "StateDirectoryMode=0755"), fleet_ok, gen_ok, ["is not StateDirectoryMode=0700"]),
        ("a service unit without a StateDirectory is named", unit_ok.replace("\nStateDirectory=shekyl/mainnet\nStateDirectoryMode=0700", ""), fleet_ok, gen_ok, ["has no StateDirectory for its data directory"]),
        ("a log file off LogsDirectory is named", unit_ok.replace("/var/log/shekyl/shekyld.log", "/var/log/other/shekyld.log"), fleet_ok, gen_ok, ["is not under /var/log/shekyl (LogsDirectory)"]),
        ("a fleet unit that restarts a second stop's exit 130 is named", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\n", gen_ok, ["u/fleet@.service: Restart=on-failure without SuccessExitStatus=130"]),
        ("a fleet unit that counts 130 clean passes", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=130\n", gen_ok, []),
        ("a fleet unit listing 130 among other statuses passes", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=129 130 SIGUSR1\n", gen_ok, []),
        ("a fleet unit adding 130 on a second line passes", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=129\nSuccessExitStatus=130\n", gen_ok, []),
        ("a fleet unit whose empty assignment clears 130 is named", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=130\nSuccessExitStatus=\n", gen_ok, ["u/fleet@.service: Restart=on-failure without SuccessExitStatus=130"]),
        ("a shipped unit without the start limit is named", unit_ok.replace("StartLimitBurst=3\n", ""), fleet_ok, gen_ok, ["u/shipped.service: [Unit] StartLimitBurst=None, not 3"]),
        ("a shipped unit with another start limit is named", unit_ok.replace("StartLimitIntervalSec=600", "StartLimitIntervalSec=10"), fleet_ok, gen_ok, ["[Unit] StartLimitIntervalSec=10, not 600"]),
        ("a start limit in [Service] is named", unit_ok.replace("StartLimitBurst=3\n", "") + "StartLimitBurst=3\n", fleet_ok, gen_ok, ["StartLimitBurst is in [Service]", "[Unit] StartLimitBurst=None, not 3"]),
        ("a start limit copied into [Service] is named", unit_ok + "StartLimitBurst=3\n", fleet_ok, gen_ok, ["u/shipped.service: StartLimitBurst is in [Service]"]),
        ("a start limit copied into [Install] is named", unit_ok + "[Install]\nStartLimitIntervalSec=600\n", fleet_ok, gen_ok, ["StartLimitIntervalSec is in [Install]"]),
        ("a Restart=no outside [Service] does not hide a restarting unit", unit_ok, fleet_ok.replace("[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n", "") + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=130\n[Install]\nRestart=no\n", gen_ok, ["u/fleet@.service: [Unit] StartLimitIntervalSec=None", "u/fleet@.service: [Unit] StartLimitBurst=None"]),
        ("a SuccessExitStatus outside [Service] does not count a second stop clean", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\n[Install]\nSuccessExitStatus=130\n", gen_ok, ["u/fleet@.service: Restart=on-failure without SuccessExitStatus=130"]),
        ("a fleet unit that restarts without the start limit is named", unit_ok, fleet_ok.replace("[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n", "") + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=130\n", gen_ok, ["u/fleet@.service: [Unit] StartLimitIntervalSec=None", "u/fleet@.service: [Unit] StartLimitBurst=None"]),
        ("a unit that never restarts needs no start limit", unit_ok.replace("[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n", "").replace("Restart=on-failure\nRestartSec=30\nSuccessExitStatus=130\n", "Restart=no\n"), fleet_ok, gen_ok, []),
        ("a fleet unit with 1300 is named", unit_ok, fleet_ok + "Restart=on-failure\nRestartSec=10\nSuccessExitStatus=1300\n", gen_ok, ["u/fleet@.service: Restart=on-failure without SuccessExitStatus=130"]),
        ("a dead key written by a generator is named", unit_ok, fleet_ok, gen_ok.replace('"tor = ', '"no-igd = '), ["`no-igd = …`, which is not a row"]),
        ("a command-line row written into a file is named", unit_ok, fleet_ok, gen_ok.replace('"tor = ', '"network = '), ["`network = …`, a command-line-only row"]),
        ("a generator root off the fleet unit is named", unit_ok, fleet_ok, gen_ok.replace("/var/lib/f", "/var/lib/g"), ["DATA_ROOT defaults to /var/lib/g"]),
        ("a unit with neither service nor a socket directory is named", unit_ok.replace("--service ", ""), fleet_ok, gen_ok, ["names neither --service nor --rpc-socket-dir"]),
        ("a service unit without the rendezvous directory is named", unit_ok.replace("RuntimeDirectoryMode=0755", "RuntimeDirectoryMode=0700"), fleet_ok, gen_ok, ["needs the service's rendezvous directory"]),
        ("a service given a socket directory is named", unit_ok.replace("--service ", "--service --rpc-socket-dir /run/shekyl "), fleet_ok, gen_ok, ["a service is given no socket directory"]),
        ("a socket directory off RuntimeDirectory is named", unit_ok, fleet_ok.replace("--rpc-socket-dir /run/f/%i", "--rpc-socket-dir /run/g/%i"), gen_ok, ["is not /run/f/%i (RuntimeDirectory)"]),
        ("a socket directory not 0700 is named", unit_ok, fleet_ok.replace("RuntimeDirectoryMode=0700", "RuntimeDirectoryMode=0755"), gen_ok, ["is not RuntimeDirectoryMode=0700"]),
    ]
    rc_ok = (
        "name=shekyld\n"
        'start_precmd="${name}_prestart"\n'
        'command_args="-f -S -T ${name} -P ${pidfile} -u shekyl /bin/sh /usr/local/etc/rc.d/shekyld supervise'
        ' --service --log-file /var/log/shekyl/shekyld.log ${shekyld_args}"\n'
        "shekyld_supervise()\n"
        "{\n"
        "\trestart_seconds=30\n"
        '\t/usr/local/bin/shekyld "$@" &\n'
        '\tcase "$status" in\n'
        "\t0 | 129 | 130 | 141 | 143) exit 0 ;;\n"
        "\tesac\n"
        "}\n"
        'if [ "${1:-}" = "supervise" ]; then\n'
        "\tshift\n"
        '\tshekyld_supervise "$@"\n'
        "fi\n"
        "shekyld_prestart()\n"
        "{\n"
        "\tinstall -d -o shekyl -g shekyl -m 0755 /var/run/shekyl || return 1\n"
        "\tinstall -d -o shekyl -g shekyl -m 0700 /var/db/shekyl || return 1\n"
        "\tinstall -d -o shekyl -g shekyl -m 0750 /var/log/shekyl || return 1\n"
        "}\n"
    )
    platform_ok = (
        'const FREEBSD_SERVICE_RENDEZVOUS: &str = "/var/run/shekyl";\n'
        'const LINUX_SERVICE_PARENT: &str = "/var/lib";\n'
        'const FREEBSD_SERVICE_PARENT: &str = "/var/db";\n'
        'const MACOS_SERVICE_RENDEZVOUS: &str = "/Library/Application Support/Shekyl";\n'
        'const MACOS_SERVICE_PARENT: &str = "/var/db";\n'
    )
    paths_ok = 'const SERVICE_DATA_HOME: &str = "shekyl";\n'

    def place_of(platform: str) -> str:
        """The rendezvous crate's fixture for a platform fixture: the
        rendezvous row as that fixture spells it, and the data home's name.
        One fixture text carries a case's edit to either file."""
        return platform + paths_ok

    rc_cases = [
        ("an agreeing rc.d script passes", rc_ok, platform_ok, unit_ok, []),
        ("a dead flag on the rc.d command line is named", rc_ok.replace("--log-file", "--detach --log-file"), platform_ok, unit_ok, ["`--detach`, which is not a row"]),
        ("an rc.d data home the prestart function does not make is named", rc_ok.replace("-m 0700 /var/db/shekyl", "-m 0700 /var/db/other"), platform_ok, unit_ok, ["the service's data home /var/db/shekyl is not made by shekyld_prestart()"]),
        ("an rc.d script that passes --data-dir is named", rc_ok.replace("--service ", "--service --data-dir /var/db/shekyl "), platform_ok, unit_ok, ["the supervise command line passes --data-dir"]),
        ("an rc.d data home off the platform constant is named", rc_ok, platform_ok.replace('"/var/db"', '"/var/other"'), unit_ok, ["the service's data home /var/other/shekyl is not made"]),
        ("a unit data home off the platform constant is named", rc_ok, platform_ok.replace('"/var/lib"', '"/srv"'), unit_ok, ["the daemon's default /srv/shekyl/mainnet, but StateDirectory makes /var/lib/shekyl/mainnet"]),
        ("a missing data-home constant is refused", rc_ok, platform_ok.replace("LINUX_SERVICE_PARENT", "LINUX_PARENT"), unit_ok, ["LINUX_SERVICE_PARENT is not a string constant"]),
        ("an rc.d data home not 0700 is named", rc_ok.replace("-m 0700 /var/db/shekyl", "-m 0750 /var/db/shekyl"), platform_ok, unit_ok, ["made at mode 0750, not 0700"]),
        ("an rc.d log directory the prestart function does not make is named", rc_ok.replace("-m 0750 /var/log/shekyl", "-m 0750 /var/log/other"), platform_ok, unit_ok, ["which shekyld_prestart() does not make"]),
        ("an rc.d log directory not 0750 is named", rc_ok.replace("-m 0750 /var/log/shekyl", "-m 0777 /var/log/shekyl"), platform_ok, unit_ok, ["made at mode 0777, not 0750"]),
        ("an rc.d script without --service is named", rc_ok.replace("--service ", ""), platform_ok, unit_ok, ["does not pass --service"]),
        ("an rc.d script given a socket directory is named", rc_ok.replace("--service ", "--service --rpc-socket-dir /var/run/shekyl "), platform_ok, unit_ok, ["a service is given no socket directory"]),
        ("an rc.d script without the rendezvous directory is named", rc_ok.replace("-m 0755 /var/run/shekyl", "-m 0700 /var/run/shekyl"), platform_ok, unit_ok, ["/var/run/shekyl made at mode 0755"]),
        ("an rc.d rendezvous path off the platform constant is named", rc_ok, platform_ok.replace("/var/run/shekyl", "/var/run/other"), unit_ok, ["/var/run/other made at mode 0755"]),
        ("an rc.d script that runs no shekyld is named", rc_ok.replace("/usr/local/bin/shekyld", "/usr/local/bin/other"), platform_ok, unit_ok, ["does not run /usr/local/bin/shekyld"]),
        ("an rc.d script whose prestart is not the called function is named", rc_ok.replace('start_precmd="${name}_prestart"', 'start_precmd="${name}_other"'), platform_ok, unit_ok, ["shekyld_other()"]),
        ("an rc.d supervise branch that calls no function is named", rc_ok.replace('\tshekyld_supervise "$@"\n', "\t:\n"), platform_ok, unit_ok, ["no supervise branch calls its function"]),
        ("an rc.d script that restarts a clean exit is named", rc_ok.replace("0 | 129 | 130 | 141 | 143) exit 0", "0 | 129 | 130 | 141 | 143) :"), platform_ok, unit_ok, ["retries a clean exit"]),
        ("an rc.d script that restarts a death by SIGTERM is named", rc_ok.replace("0 | 129 | 130 | 141 | 143)", "0 | 129 | 130 | 141)"), platform_ok, unit_ok, ["retries a clean exit"]),
        ("an rc.d script that passes daemon -R is named", rc_ok.replace("-f -S", "-f -R 30 -S"), platform_ok, unit_ok, ["daemon(8) is passed -R"]),
        ("an rc.d restart delay off the shipped unit is named", rc_ok.replace("restart_seconds=30", "restart_seconds=5"), platform_ok, unit_ok, ["restart_seconds is 5, not the shipped unit's RestartSec=30"]),
        ("a shipped unit that restarts a second stop's exit 130 is named", rc_ok, platform_ok, unit_ok.replace("SuccessExitStatus=130\n", ""), ["and SuccessExitStatus=130", "Restart=on-failure without SuccessExitStatus=130"]),
    ]
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        (repo / "docs" / "generated").mkdir(parents=True)
        (repo / TABLE_FRAGMENT).write_text(table)
        (repo / "u").mkdir()
        (repo / "rust" / "shekyl-process" / "src").mkdir(parents=True)
        (repo / PLATFORM_RS).write_text(platform_ok)
        (repo / "rust" / "shekyl-rpc-rendezvous" / "src").mkdir(parents=True)
        (repo / PLACE_RS).write_text(place_of(platform_ok))
        shipped = "u/shipped.service"
        for title, unit, fleet, gen, expect in cases:
            (repo / "u" / "shipped.service").write_text(unit)
            (repo / "u" / "fleet@.service").write_text(fleet)
            (repo / "u" / "gen.sh").write_text(gen)
            errors = check(repo, ["u/shipped.service", "u/fleet@.service"], {"u/gen.sh": ["u/fleet@.service"]})
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        for title, script, platform, unit, expect in rc_cases:
            (repo / "u" / "shipped.service").write_text(unit)
            (repo / "u" / "fleet@.service").write_text(fleet_ok)
            (repo / "u" / "gen.sh").write_text(gen_ok)
            (repo / "u" / "rc").write_text(script)
            (repo / PLATFORM_RS).write_text(platform)
            (repo / PLACE_RS).write_text(place_of(platform))
            errors = check(repo, ["u/shipped.service", "u/fleet@.service"], {"u/gen.sh": ["u/fleet@.service"]}, ["u/rc"], shipped)
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        # Checks 9 and 11 on the shipped macOS files, each case one edit of one file
        # or of the platform fixture (an edit names the file by its index in
        # MACOS + MACOS_TUNNEL: 0 the plist, 1 the supervisor, 2 the
        # installer, 3 what both installers share, 4 to 6 the tunnel's
        # plist, supervisor and installer; -1 the platform fixture). The
        # tunnel's table and unit are the tree's own.
        here = Path(__file__).resolve().parents[2]
        mac_ok = [(here / rel).read_text(encoding="utf-8") for rel in MACOS + MACOS_TUNNEL]
        mac_rels = tuple(f"u/mac{i}" for i in range(len(mac_ok)))
        (repo / "rust" / "shekyl-rpc-tunnel" / "src").mkdir(parents=True)
        (repo / TUNNEL_TABLE_RS).write_text((here / TUNNEL_TABLE_RS).read_text(encoding="utf-8"))
        (repo / "u" / "mac-tunnel.service").write_text((here / TUNNEL_UNIT).read_text(encoding="utf-8"))
        mac_cases = [
            ("the shipped launchd files pass", -1, "", "", []),
            ("a plist KeepAlive true is named", 0, "<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>", "<key>KeepAlive</key>\n\t<true/>", ["KeepAlive is not {SuccessfulExit: false}"]),
            ("a plist KeepAlive false is named", 0, "<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>", "<key>KeepAlive</key>\n\t<false/>", ["KeepAlive is not {SuccessfulExit: false}"]),
            ("a plist that restarts a clean exit is named", 0, "<key>SuccessfulExit</key>\n\t\t<false/>", "<key>SuccessfulExit</key>\n\t\t<true/>", ["KeepAlive is not {SuccessfulExit: false}"]),
            ("a supervisor a SIGHUP kills is named", 1, "trap on_stop HUP INT TERM", "trap on_stop TERM", ["does not stop the daemon and exit 0 on SIGHUP, SIGINT and SIGTERM"]),
            ("a plist not run at load is named", 0, "<key>RunAtLoad</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<false/>", ["RunAtLoad is not true"]),
            ("a plist run as root is named", 0, "<key>UserName</key>\n\t<string>shekyl</string>", "<key>UserName</key>\n\t<string>root</string>", ["UserName is 'root'"]),
            ("a dead flag in the plist is named", 0, "<string>--service</string>", "<string>--service</string>\n\t\t<string>--detach</string>", ["`--detach`, which is not a row"]),
            ("a plist without --service is named", 0, "<string>--service</string>\n", "", ["does not pass --service"]),
            ("a plist given a socket directory is named", 0, "<string>--service</string>", "<string>--service</string>\n\t\t<string>--rpc-socket-dir</string>\n\t\t<string>/tmp/s</string>", ["a service is given no socket directory"]),
            ("a plist given a data directory is named", 0, "<string>--service</string>", "<string>--service</string>\n\t\t<string>--data-dir</string>\n\t\t<string>/var/db/shekyl/@NETWORK@</string>", ["ProgramArguments passes --data-dir"]),
            ("a plist with a fixed network is named", 0, "<string>--network</string>\n\t\t<string>@NETWORK@</string>", "<string>--network</string>\n\t\t<string>testnet</string>", ["does not pass --network @NETWORK@"]),
            ("a plist log file off the network's log directory is named", 0, "<string>/var/log/shekyl/@NETWORK@/shekyld.log</string>", "<string>/var/log/other/shekyld.log</string>", ["--log-file is not a file in /var/log/shekyl/@NETWORK@"]),
            ("a plist that runs the daemon directly is named", 0, "<string>/bin/sh</string>\n\t\t<string>/usr/local/libexec/shekyl/@NETWORK@/shekyld-supervise</string>", "<string>/usr/local/libexec/shekyl/@NETWORK@/shekyld</string>", ["does not run /bin/sh /usr/local/libexec/shekyl/@NETWORK@/shekyld-supervise"]),
            ("a plist that runs a supervisor shared by every network is named", 0, "<string>/usr/local/libexec/shekyl/@NETWORK@/shekyld-supervise</string>", "<string>/usr/local/libexec/shekyl/shekyld-supervise</string>", ["does not run /bin/sh /usr/local/libexec/shekyl/@NETWORK@/shekyld-supervise"]),
            ("a plist that does not parse is named", 0, "</dict>\n</plist>", "</plist>", ["does not parse as a property list"]),
            ("a supervisor with no check before a start is named", 1, '"$shekyld" "$@" --config-verify &', "true &", ["does not check the configuration before a start", 'runs "$shekyld" 1 times']),
            ("a supervisor that starts the daemon before the check is named", 1, '"$shekyld" "$@" --config-verify &\n\t\tchild=$!\n\t\twait "$child"\n\t\tstatus=$?\n\t\tchild=0\n\t\tif [ "$status" -eq 0 ]; then\n\t\t\t"$shekyld" "$@" &', '"$shekyld" "$@" &\n\t\tchild=$!\n\t\twait "$child"\n\t\tstatus=$?\n\t\tchild=0\n\t\tif [ "$status" -eq 0 ]; then\n\t\t\t"$shekyld" "$@" --config-verify &', ["does not check the configuration before a start"]),
            ("a supervisor that starts the daemon whatever the check says is named", 1, 'if [ "$status" -eq 0 ]; then', "if :; then", ["does not check the configuration before a start"]),
            ("a supervisor that does not wait for the check is named", 1, '&\n\t\tchild=$!\n\t\twait "$child"\n', '&\n\t\tchild=$!\n', ["does not check the configuration before a start"]),
            ("a supervisor that starts the daemon outside the check is named", 1, "\twhile :; do", '\t"$shekyld" "$@" &\n\twhile :; do', ['runs "$shekyld" 3 times']),
            ("a supervisor that runs a shekyld not beside it is named", 1, 'shekyld="$(dirname "$0")/shekyld"', 'shekyld=/usr/local/libexec/shekyl/shekyld', ["does not run the shekyld beside it"]),
            ("a supervisor restart delay off the shipped unit is named", 1, "restart_seconds=30", "restart_seconds=10", ["restart_seconds is 10, not the shipped unit's RestartSec=30"]),
            ("a supervisor that restarts exit 130 is named", 1, "0 | 129 | 130 | 141 | 143)", "0 | 129 | 141 | 143)", ["retries a clean exit"]),
            ("an installer data home not 0700 is named", 2, "shekyl 0700 /var/db/shekyl", "shekyl 0755 /var/db/shekyl", ["/var/db/shekyl is not made at mode 0700"]),
            ("an installer without the rendezvous directory is named", 2, 'shekyl 0755 "/Library/Application Support/Shekyl"', 'shekyl 0700 "/Library/Application Support/Shekyl"', ["/Library/Application Support/Shekyl made at mode 0755"]),
            ("an installer log parent the account owns is named", 2, "make_dir root shekyl 0750 /var/log/shekyl\n", "make_dir shekyl shekyl 0750 /var/log/shekyl\n", ["/var/log/shekyl is not made root:shekyl 0750", "does not make /var/log/shekyl before"]),
            ("an installer run without the lock is named", 3, "shlock -f /var/run/shekyl-install.pid -p $$ ||", ": ||", ["take /var/run/shekyl-install.pid"]),
            ("an installer that takes the lock after the account check is named", 2, 'begin_run\n\nprotected "$home"\n\nsettle_account\n', 'protected "$home"\n\nsettle_account\n\nbegin_run\n', ["does not call begin_run"]),
            ("an installer without its cleanup is named", 3, "trap cleanup EXIT", "trap - EXIT", ["does not arm its cleanup"]),
            ("an installer that never accepts the account is named", 3, "accepted=1", "accepted=", ["does not check the account again once it exists and then accept it"]),
            ("an installer that does not guard the copy's path is named", 2, 'protected "$home"', ': "$home"', ["does not refuse a path to the installed copy"]),
            ("an installer that reads dscl through a pipe is named", 3, '	users="$(listing Users UniqueID)" || exit 1', '	users="$(dscl . -list /Users UniqueID | sort)"', ["reads a dscl query through a pipe"]),
            ("an installer that takes a failed membership query for no is named", 3, "67) ;;", "*) ;;", ["a membership dseditgroup could not answer"]),
            ("an installer whose make_dir keeps the directory's ACL is named", 3, '\tchmod -N "$4"\n', '', ["make_dir() does not refuse a link and clear"]),
            ("an installer whose make_dir follows a link is named", 3, '[ ! -L "$4" ] || die', ': || die', ["make_dir() does not refuse a link and clear"]),
            ("an installer that makes a service directory with install -d is named", 2, "make_dir root shekyl 0750 /etc/shekyl", "install -d -o root -g shekyl -m 0750 /etc/shekyl", ["makes /etc/shekyl with install -d", "/etc/shekyl is not made root:shekyl 0750"]),
            ("an installer that makes the network's log directory before its parent is named", 2, 'make_dir root shekyl 0750 /var/log/shekyl\nmake_dir shekyl shekyl 0750 "/var/log/shekyl/$network"', 'make_dir shekyl shekyl 0750 "/var/log/shekyl/$network"\nmake_dir root shekyl 0750 /var/log/shekyl', ["does not make /var/log/shekyl before"]),
            ("an installer that removes a stale backup after the stop is named", 3, 'trap \'\' HUP INT TERM\n\trm -rf "$home.old"\n', "trap '' HUP INT TERM\n", ["does not remove a stale $home.old before the stop"]),
            ("an installer whose rollback leaves a disabled label enabled is named", 3, '\t\t\tlaunchctl disable "system/$label"', '\t\t\t:', ["does not disable again a label that was disabled"]),
            ("an installer whose rollback restarts a disabled label without enabling it is named", 3, 'launchctl enable "system/$label" && launchctl bootstrap system "$plist"', 'launchctl bootstrap system "$plist"', ["does not enable the label before it starts the service again"]),
            ("an installer that reads only one spelling of a disabled label is named", 3, "disabled | true) disabled=1 ;;", "disabled) disabled=1 ;;", ["does not read a disabled label in either spelling"]),
            ("an installer that takes an unread label state for enabled is named", 3, '*) die "launchctl print-disabled system gives', '*) : "launchctl print-disabled system gives', ["does not read a disabled label in either spelling"]),
            ("an installer that takes a failed read for a removed record is named", 3, "*eDSRecordNotFound*) continue ;;", "*) continue ;;", ["confirms a removed record"]),
            ("an installer that keeps the archive's ACLs on the copy is named", 2, 'chmod -R -N "$stage"\n', "", ["with no access control list"]),
            ("an installer that drops a swap stopped between its moves is named", 3, "\tswapping=1\n", "", ["does not put back the copy"]),
            ("an installer that drops the rollback before the new service starts is named", 3, 'staged=""\n\tinstall -m 0644', 'staged=""\n\tswapping=""\n\tinstall -m 0644', ["does not put back the copy"]),
            ("an installer whose rollback loads a stopped service is named", 3, '\tif [ -n "$running" ] && [ -n "$put_back" ]; then', '\tif [ -n "$put_back" ]; then', ["only if it was running"]),
            ("an installer that takes a loaded job for a running one is named", 3, """awk '$1 == "pid" && $2 == "=" { found = 1 } END { exit !found }'""", """awk 'NF { found = 1 } END { exit !found }'""", ["only if it was running"]),
            ("an installer whose rollback does not stop the new job first is named", 3, "\t\tif stop_job; then", "\t\tif :; then", ["does not put back the copy"]),
            ("an installer that does not put the previous plist back is named", 3, 'install -m 0644 -o root -g wheel "$previous" "$plist"', ':', ["does not put back the copy"]),
            ("an installer that lists the group for removal only after creating it is named", 3, '		created="/Groups/$ACCOUNT"\n		dscl . -create "/Groups/$ACCOUNT" PrimaryGroupID "$gid"\n', '		dscl . -create "/Groups/$ACCOUNT" PrimaryGroupID "$gid"\n		created="/Groups/$ACCOUNT"\n', ["does not list /Groups/$ACCOUNT for removal"]),
            ("an installer that lists the account for removal only after creating it is named", 3, '		created="/Users/$ACCOUNT $created"\n		dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"\n', '		dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"\n		created="/Users/$ACCOUNT $created"\n', ["does not list /Users/$ACCOUNT for removal"]),
            ("an installer that accepts a gid outside the system range is named", 3, 'system_id "$gid" || refuse', 'system_id "$gid" || :', ["a gid outside the system range"]),
            ("an installer that accepts a uid outside the system range is named", 3, 'system_id "$uid" || refuse', 'system_id "$uid" || :', ["a uid outside the system range"]),
            ("an installer that accepts another member by name is named", 3, "for member in $members; do", "for member in; do", ["another member by name"]),
            ("an installer that accepts a group another account has as its primary group is named", 3, 'holder="$(others_with Users PrimaryGroupID "$gid")" || exit 1', 'holder=""', ["a group that is another account's primary group"]),
            ("an installer that leaves the archive's modes on the copy is named", 2, 'chmod -R u=rwX,go=rX "$stage"', 'chmod -R u=rwX "$stage"', ["readable by every account with nothing set-id"]),
            ("an installer without the network's log directory is named", 2, 'shekyl 0750 "/var/log/shekyl/$network"', 'shekyl 0750 "/var/log/other/$network"', ["/var/log/shekyl/$network is not made at mode 0750", "does not make /var/log/shekyl before"]),
            ("an installer /etc/shekyl other than root:shekyl 0750 is named", 2, "make_dir root shekyl 0750 /etc/shekyl", "make_dir root shekyl 0755 /etc/shekyl", ["/etc/shekyl is not made root:shekyl 0750"]),
            ("an installer that creates the account before checking it is named", 3, "\tcheck_account\n\tcreate_account\n", "\tcreate_account\n\tcheck_account\n", ["before it creates the account"]),
            ("an installer that does not refuse an administrator is named", 3, "for group in admin wheel", "for group in staff wheel", ["does not refuse an administrator or a member of wheel"]),
            ("an installer that does not check the account once it exists is named", 3, "if ! (check_account); then", "if false; then", ["does not check the account again once it exists"]),
            ("an installer that accepts a uid another account has is named", 3, 'holder="$(others_with Users UniqueID "$uid")" || exit 1\n\t\t[ -z "$holder" ] || refuse "the account', 'holder=""\n\t\t[ -z "$holder" ] || refuse "the account', ["a uid another account has"]),
            ("an installer that accepts a gid another group has is named", 3, 'holder="$(others_with Groups PrimaryGroupID "$gid")"', 'holder=""', ["a gid another group has"]),
            ("an installer that accepts a member by identity is named", 3, 'identities="$(attribute Groups GroupMembers)"', 'identities=""', ["a member by identity"]),
            ("an installer that accepts a nested group is named", 3, 'nested="$(attribute Groups NestedGroups)"', 'nested=""', ["a nested group"]),
            ("an installer that accepts another primary group is named", 3, '[ -n "$gid" ] && [ "$primary" = "$gid" ] ||', "true ||", ["a primary group other than its own"]),
            ("an installer that writes the plist before the check is named", 2, "# The check the supervisor makes before every start", 'install -m 0644 -o root -g wheel "$rendered" "$plist"\n# The check the supervisor makes before every start', ["before it stops the service and writes the plist"]),
            ("an installer that stops the service before the check is named", 2, "# The check the supervisor makes before every start", 'stop_job || die "x"\n# The check the supervisor makes before every start', ["before it stops the service and writes the plist"]),
            ("an installer that shares one copy between networks is named", 2, 'home="$LIBEXEC/$network"', 'home="$LIBEXEC"', ["does not install the copy in"]),
            ("an installer that leaves the archive's owner on the copy is named", 2, 'chown -R root:wheel "$stage"', 'chown -R root:wheel "$stage/tor"', ["does not make the whole staged copy root's"]),
            ("an installer that does not wait for the job to go is named", 3, '\twhile launchctl print "system/$label" >/dev/null 2>&1; do', '\twhile false; do', ["does not wait for launchd to remove the job"]),
            ("an installer that checks the configuration as root is named", 2, 'sudo -u "$ACCOUNT" -g "$ACCOUNT" "$stage/shekyld"', '"$stage/shekyld"', ["does not check the staged copy as the service's account and group"]),
            ("an installer account with a login shell is named", 3, "UserShell /usr/bin/false", "UserShell /bin/zsh", ["does not set UserShell /usr/bin/false"]),
            ("an installer that puts the supervisor elsewhere is named", 2, '"$stage/shekyld-supervise"', '"/usr/local/bin/shekyld-supervise"', ["does not put shekyld-supervise in the staged copy"]),
            ("an installer that swaps before the check is named", 2, "# The check the supervisor makes before every start", "swap_in\n# The check the supervisor makes before every start", ["before it stops the service and writes the plist"]),
            ("an installer that does not read what both share is named", 2, '. "$here/service-common"', ":", ["does not read service-common"]),
            ("an account check that passes over the groups the installer rules out is named", 3, "wheel $NEVER_IN; do", "wheel; do", ["a member of a group the installer rules out"]),
            ("a tunnel plist run as the daemon's account is named", 4, "<key>UserName</key>\n\t<string>_shekyl-tunnel</string>", "<key>UserName</key>\n\t<string>shekyl</string>", ["UserName is 'shekyl'"]),
            ("a tunnel plist not run at load is named", 4, "<key>RunAtLoad</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<false/>", ["RunAtLoad is not true"]),
            ("a tunnel plist that restarts a clean exit is named", 4, "<key>SuccessfulExit</key>\n\t\t<false/>", "<key>SuccessfulExit</key>\n\t\t<true/>", ["KeepAlive is not {SuccessfulExit: false}"]),
            ("a dead flag in the tunnel plist is named", 4, "<string>--network</string>", "<string>--detach</string>\n\t\t<string>--network</string>", ["`--detach`, which is not a row of the tunnel's table"]),
            ("a tunnel plist with a fixed network is named", 4, "<string>@NETWORK@</string>", "<string>testnet</string>", ["does not pass --network @NETWORK@"]),
            ("a tunnel plist listening off loopback is named", 4, "<string>--network</string>", "<string>--listen</string>\n\t\t<string>192.0.2.7:1</string>\n\t\t<string>--network</string>", ["is not a loopback address"]),
            ("a tunnel plist that names no configuration file is named", 4, "\t\t<string>--config-file</string>\n\t\t<string>/etc/shekyl-tunnel/shekyl-rpc-tunnel.toml</string>\n", "", ["names no --config-file"]),
            ("a tunnel plist whose key the installer does not make is named", 4, "/var/db/shekyl-tunnel/rpc-shekyl-rpc-tunnel.key", "/var/db/shekyl-tunnel/other.key", ["key= is not /var/db/shekyl-tunnel/other.key"]),
            ("a tunnel plist whose log is outside its directory is named", 4, "/var/log/shekyl-tunnel/shekyl-rpc-tunnel.log", "/var/log/other/shekyl-rpc-tunnel.log", ["not the plist's /var/log/other/shekyl-rpc-tunnel.log", "/var/log/other, the directory of --log-file"]),
            ("a tunnel plist that runs the tunnel directly is named", 4, "shekyl-rpc-tunnel-supervise</string>", "shekyl-rpc-tunnel</string>", ["does not run /bin/sh /usr/local/libexec/shekyl-tunnel/shekyl-rpc-tunnel-supervise"]),
            ("a tunnel supervisor that runs another tunnel is named", 5, 'tunnel="$(dirname "$0")/shekyl-rpc-tunnel"', "tunnel=/usr/local/bin/shekyl-rpc-tunnel", ["does not run the shekyl-rpc-tunnel beside it"]),
            ("a tunnel supervisor restart delay off its unit is named", 5, "restart_seconds=30", "restart_seconds=5", ["restart_seconds is 5, not the tunnel unit's RestartSec=30"]),
            ("a tunnel supervisor that restarts exit 130 is named", 5, "0 | 129 | 130 | 141 | 143)", "0 | 129 | 141 | 143)", ["retries a clean exit"]),
            ("a tunnel supervisor a SIGHUP kills is named", 5, "trap on_stop HUP INT TERM", "trap on_stop TERM", ["exit 0 on SIGHUP, SIGINT and SIGTERM"]),
            ("a tunnel installer that makes the daemon's account is named", 6, "ACCOUNT=_shekyl-tunnel", "ACCOUNT=shekyl", ["ACCOUNT is not _shekyl-tunnel"]),
            ("a tunnel installer that allows the daemon's group is named", 6, "NEVER_IN=shekyl", 'NEVER_IN=""', ["NEVER_IN does not name the group shekyl"]),
            ("a tunnel key directory the installer makes 0755 is named", 6, "0700 /var/db/shekyl-tunnel", "0755 /var/db/shekyl-tunnel", ["the directory of --rpc-key-file, is not made _shekyl-tunnel:_shekyl-tunnel 0700"]),
            ("a tunnel settings directory the account owns is named", 6, "make_dir root _shekyl-tunnel 0750 /etc/shekyl-tunnel", "make_dir _shekyl-tunnel _shekyl-tunnel 0750 /etc/shekyl-tunnel", ["the directory of --config-file, is not made root:_shekyl-tunnel 0750"]),
            ("a tunnel installer that installs a service with no settings is named", 6, "\texit 0\n", "\t:\n", ["installs the service before its settings file is there"]),
            ("a tunnel installer that does not ask whether the account reads the settings is named", 6, 'test -r "$settings" ||', "true ||", ["installs the service before its settings file is there"]),
            ("a tunnel installer that makes the key as root is named", 6, 'sudo -u "$ACCOUNT" -g "$ACCOUNT" "$stage/shekyl-rpc-tunnel"', '"$stage/shekyl-rpc-tunnel"', ["does not make or read the key as the tunnel's account"]),
            ("a tunnel installer that does not check the settings is named", 6, " --config-verify); then", "); then", ["does not check the staged copy"]),
            ("a tunnel installer that checks another log is named", 6, "--log-file /var/log/shekyl-tunnel/shekyl-rpc-tunnel.log", "--log-file /tmp/t.log", ["checks the settings with --log-file /tmp/t.log"]),
            ("a tunnel installer that stops the service before the key is named", 6, "# The key is the account's, made by the account", "stop_job || die x\n# The key is the account's, made by the account", ["before it stops the service and writes the plist"]),
            ("a tunnel installer that does not take the lock is named", 6, "\nbegin_run\n", "\n", ["does not call begin_run"]),
            ("a tunnel installer that installs its copy elsewhere is named", 6, "home=/usr/local/libexec/shekyl-tunnel", "home=/usr/local/libexec/tunnel", ["home is not /usr/local/libexec/shekyl-tunnel"]),
            ("a macOS data home off the platform constant is named", -1, 'MACOS_SERVICE_PARENT: &str = "/var/db"', 'MACOS_SERVICE_PARENT: &str = "/var/other"', ["/var/other/shekyl is not made at mode 0700"]),
            ("a macOS rendezvous off the platform constant is named", -1, '"/Library/Application Support/Shekyl";', '"/Library/Other";', ["/Library/Other made at mode 0755"]),
            ("a missing macOS constant is refused", -1, "MACOS_SERVICE_PARENT", "MACOS_PARENT", ["MACOS_SERVICE_PARENT is not a string constant"]),
        ]
        for title, which, old, new, expect in mac_cases:
            texts = list(mac_ok)
            platform = platform_ok
            if which >= 0:
                if old not in texts[which]:
                    print(f"FAIL: {title} — its edit finds no text")
                    failures += 1
                    continue
                texts[which] = texts[which].replace(old, new, 1)
            elif old:
                assert old in platform, title
                platform = platform.replace(old, new, 1)
            for rel, text in zip(mac_rels, texts):
                (repo / rel).write_text(text)
            (repo / "u" / "shipped.service").write_text(unit_ok)
            (repo / PLATFORM_RS).write_text(platform)
            (repo / PLACE_RS).write_text(place_of(platform))
            errors = check(repo, ["u/shipped.service"], {}, shipped_unit=shipped, macos=mac_rels[:4],  # type: ignore[arg-type]
                           macos_tunnel=(mac_rels[4:], "u/mac-tunnel.service"))  # type: ignore[arg-type]
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        (repo / PLATFORM_RS).write_text(platform_ok)
        (repo / PLACE_RS).write_text(place_of(platform_ok))
        t_table = "".join(
            f'    row("{name}", Kind::Path, Default::Unset, Surface::{where}, "x"),\n'
            for name, where in (
                ("help", "Cli"), ("version", "Cli"), ("network", "Cli"), ("config-file", "Cli"),
                ("daemon-endpoint", "Both"), ("daemon-bundle-file", "Both"), ("rpc-key-file", "Both"),
                ("rpc-grant", "Both"), ("listen", "Both"), ("log-file", "Both"), ("log-level", "Both"),
                ("rpc-key-create", "Cli"),
            )
        )
        t_unit = (
            "[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n"
            "[Service]\nExecStart=/usr/local/bin/shekyl-rpc-tunnel --config-file /etc/shekyl-tunnel/t.toml"
            " --rpc-key-file /var/lib/shekyl-tunnel/k.key --log-file /var/log/shekyl-tunnel/t.log\n"
            "User=shekyl-tunnel\nGroup=shekyl-tunnel\nStateDirectory=shekyl-tunnel\nStateDirectoryMode=0700\n"
            "LogsDirectory=shekyl-tunnel\nRestart=on-failure\nRestartSec=30\nSuccessExitStatus=130\n"
            + "".join(f"{key}={value}\n" for key, value in TUNNEL_HARDENING.items())
        )
        t_rc = (
            "name=shekyl_rpc_tunnel\n"
            'start_precmd="${name}_prestart"\n'
            'command_args="-f -S -T shekyl-rpc-tunnel -P ${pidfile} -u shekyl-tunnel /bin/sh /usr/local/etc/rc.d/shekyl-rpc-tunnel supervise'
            ' --config-file /usr/local/etc/shekyl/t.toml --rpc-key-file /var/db/shekyl-tunnel/k.key'
            ' --log-file /var/log/shekyl-tunnel/t.log ${shekyl_rpc_tunnel_args}"\n'
            "shekyl_rpc_tunnel_supervise()\n{\n\trestart_seconds=30\n"
            '\t/usr/local/bin/shekyl-rpc-tunnel "$@" &\n'
            '\tcase "$status" in\n\t0 | 129 | 130 | 141 | 143) exit 0 ;;\n\tesac\n}\n'
            'if [ "${1:-}" = "supervise" ]; then\n\tshift\n\tshekyl_rpc_tunnel_supervise "$@"\nfi\n'
            "shekyl_rpc_tunnel_prestart()\n{\n"
            "\tinstall -d -o root -g shekyl-tunnel -m 0750 /usr/local/etc/shekyl || return 1\n"
            "\tinstall -d -o shekyl-tunnel -g shekyl-tunnel -m 0700 /var/db/shekyl-tunnel || return 1\n"
            "\tinstall -d -o shekyl-tunnel -g shekyl-tunnel -m 0750 /var/log/shekyl-tunnel || return 1\n}\n"
        )
        tunnel_cases = [
            ("agreeing tunnel launchers pass", t_unit, t_rc, []),
            ("a tunnel unit run as the daemon's account is named", t_unit.replace("User=shekyl-tunnel", "User=shekyl"), t_rc, ["User=shekyl; the tunnel runs as its own account"]),
            ("a tunnel unit without the start limit is named", t_unit.replace("StartLimitIntervalSec=600\n", ""), t_rc, ["[Unit] StartLimitIntervalSec=None, not 600"]),
            ("a tunnel unit run as root is named", t_unit.replace("Group=shekyl-tunnel", "Group=root"), t_rc, ["Group=root"]),
            ("a tunnel key outside the state directory is named", t_unit.replace("/var/lib/shekyl-tunnel/k.key", "/etc/k.key"), t_rc, ["is not in /var/lib/shekyl-tunnel (StateDirectory)"]),
            ("a tunnel state directory not 0700 is named", t_unit.replace("StateDirectoryMode=0700", "StateDirectoryMode=0755"), t_rc, ["is not StateDirectoryMode=0700"]),
            ("a dead flag on the tunnel unit is named", t_unit.replace("--config-file", "--detach --config-file"), t_rc, ["`--detach`, which is not a row of the tunnel's table"]),
            ("a tunnel unit without a configuration file is named", t_unit.replace("--config-file /etc/shekyl-tunnel/t.toml ", ""), t_rc, ["names no --config-file"]),
            ("a tunnel listening off loopback is named", t_unit.replace("--log-file", "--listen 192.0.2.7:1 --log-file"), t_rc, ["is not a loopback address"]),
            ("a loopback tunnel listener passes", t_unit.replace("--log-file", "--listen [::1]:1 --log-file"), t_rc, []),
            ("a tunnel rc.d script run as the daemon's account is named", t_unit, t_rc.replace("-u shekyl-tunnel", "-u shekyl"), ["does not run the tunnel as shekyl-tunnel"]),
            ("a tunnel key directory the prestart makes 0755 is named", t_unit, t_rc.replace("-m 0700 /var/db/shekyl-tunnel", "-m 0755 /var/db/shekyl-tunnel"), ["is not made at mode 0700 as shekyl-tunnel"]),
            ("a tunnel rc.d restart delay off its unit is named", t_unit, t_rc.replace("restart_seconds=30", "restart_seconds=5"), ["restart_seconds is not the tunnel unit's RestartSec=30"]),
            ("a tunnel unit that restarts a second stop's exit 130 is named", t_unit.replace("SuccessExitStatus=130\n", ""), t_rc, ["and SuccessExitStatus=130"]),
            ("a tunnel rc.d script that does not make the configuration's directory is named", t_unit, t_rc.replace("\tinstall -d -o root -g shekyl-tunnel -m 0750 /usr/local/etc/shekyl || return 1\n", ""), ["is not made root:shekyl-tunnel 0750"]),
            ("a tunnel configuration directory the daemon's group can read is named", t_unit, t_rc.replace("-o root -g shekyl-tunnel -m 0750 /usr/local/etc/shekyl", "-o root -g shekyl -m 0750 /usr/local/etc/shekyl"), ["is not made root:shekyl-tunnel 0750"]),
            ("a tunnel unit with W^X off is named", t_unit.replace("MemoryDenyWriteExecute=true", "MemoryDenyWriteExecute=false"), t_rc, ["MemoryDenyWriteExecute=false; the hardening set is MemoryDenyWriteExecute=true"]),
            ("a tunnel unit without a capability bound is named", t_unit.replace("CapabilityBoundingSet=\n", ""), t_rc, ["CapabilityBoundingSet=None; the hardening set is CapabilityBoundingSet="]),
            ("a tunnel unit with a wider address set is named", t_unit.replace("AF_INET AF_INET6 AF_UNIX", "AF_INET AF_INET6 AF_UNIX AF_NETLINK"), t_rc, ["the hardening set is RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"]),
            ("a tunnel rc.d script that runs another binary is named", t_unit, t_rc.replace('/usr/local/bin/shekyl-rpc-tunnel "$@"', '/usr/local/bin/shekyld "$@"'), ["does not run /usr/local/bin/shekyl-rpc-tunnel"]),
        ]
        t_sysusers = (
            '# the daemon\nu shekyl - "Shekyl daemon" /nonexistent /usr/sbin/nologin\n'
            '# the tunnel\nu shekyl-tunnel - "Shekyl RPC tunnel" /nonexistent /usr/sbin/nologin\n'
        )
        t_tmpfiles = "d /etc/shekyl 0750 root shekyl -\nd /var/lib/shekyl 0700 shekyl shekyl -\nd /etc/shekyl-tunnel 0750 root shekyl-tunnel -\n"
        package_cases = [
            ("the package's tunnel declarations pass", t_unit, t_sysusers, t_tmpfiles, []),
            ("a package that does not declare the tunnel's account is named", t_unit, t_sysusers.split("# the tunnel")[0], t_tmpfiles, ["declares the account shekyl-tunnel 0 times"]),
            ("a tunnel account with a home is named", t_unit, t_sysusers.replace('"Shekyl RPC tunnel" /nonexistent', '"Shekyl RPC tunnel" /var/lib/shekyl-tunnel'), t_tmpfiles, ["is not a system user with no home and no login"]),
            ("a tunnel account that can log in is named", t_unit, t_sysusers.replace("tunnel\" /nonexistent /usr/sbin/nologin", "tunnel\" /nonexistent /bin/sh"), t_tmpfiles, ["is not a system user with no home and no login"]),
            ("the tunnel put in the daemon's group is named", t_unit, t_sysusers + "m shekyl-tunnel shekyl\n", t_tmpfiles, ["puts shekyl-tunnel in the group shekyl"]),
            ("a configuration directory the daemon's group can read is named", t_unit, t_sysusers, t_tmpfiles.replace("0750 root shekyl-tunnel", "0750 root shekyl"), ["the tunnel's configuration directory is not"]),
            ("a world-readable configuration directory is named", t_unit, t_sysusers, t_tmpfiles.replace("/etc/shekyl-tunnel 0750", "/etc/shekyl-tunnel 0755"), ["the tunnel's configuration directory is not"]),
            ("a package without the configuration directory is named", t_unit, t_sysusers, "d /etc/shekyl 0750 root shekyl -\nd /var/lib/shekyl 0700 shekyl shekyl -\n", ["the tunnel's configuration directory is not"]),
            ("a package that does not declare the service's data home is named", t_unit, t_sysusers, t_tmpfiles.replace("d /var/lib/shekyl 0700 shekyl shekyl -\n", ""), ["the service's data home is not `d /var/lib/shekyl 0700 shekyl shekyl -`"]),
            ("a data home others can enter is named", t_unit, t_sysusers, t_tmpfiles.replace("/var/lib/shekyl 0700", "/var/lib/shekyl 0755"), ["the service's data home is not"]),
            ("a data home left root's is named", t_unit, t_sysusers, t_tmpfiles.replace("0700 shekyl shekyl", "0700 root root"), ["the service's data home is not"]),
            ("a tunnel reading its configuration from the daemon's directory is named", t_unit.replace("/etc/shekyl-tunnel/t.toml", "/etc/shekyl/t.toml"), t_sysusers, t_tmpfiles, ["--config-file /etc/shekyl/t.toml is not in /etc/shekyl-tunnel"]),
        ]
        (repo / TUNNEL_TABLE_RS).write_text(t_table)
        (repo / PLATFORM_RS).write_text(platform_ok)
        (repo / PLACE_RS).write_text(place_of(platform_ok))
        tunnel_paths = ("u/tunnel.service", "u/tunnel-rc", "u/sysusers", "u/tmpfiles")
        (repo / "u" / "sysusers").write_text(t_sysusers)
        (repo / "u" / "tmpfiles").write_text(t_tmpfiles)
        for title, unit, rc, expect in tunnel_cases:
            (repo / "u" / "tunnel.service").write_text(unit)
            (repo / "u" / "tunnel-rc").write_text(rc)
            errors = check(repo, [], {}, tunnel=tunnel_paths)
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        for title, unit, sysusers, tmpfiles, expect in package_cases:
            (repo / "u" / "tunnel.service").write_text(unit)
            (repo / "u" / "tunnel-rc").write_text(t_rc)
            (repo / "u" / "sysusers").write_text(sysusers)
            (repo / "u" / "tmpfiles").write_text(tmpfiles)
            errors = check(repo, [], {}, tunnel=tunnel_paths)
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        live = rows(table)
        start = "/usr/local/bin/shekyld --service --network %i --log-file /var/log/shekyl/%i/shekyld.log"
        template_ok = (
            f"[Service]\nExecStartPre={start} --config-verify\nExecStart={start}\n"
            "RuntimeDirectory=shekyl\nRuntimeDirectoryMode=0755\nStateDirectory=shekyl/%i\nStateDirectoryMode=0700\n"
            "LogsDirectory=shekyl/%i\nRestart=on-failure\nRestartSec=30\nSuccessExitStatus=130\n"
        )
        template_cases = [
            ("the shipped template passes", "u/shekyld@.service", template_ok, []),
            ("a shipped unit that is not a template is named", "u/shekyld.service", template_ok, ["is not a template"]),
            ("an ExecStart without --network %i is named", "u/shekyld@.service", template_ok.replace("--network %i ", "--network testnet "), ["does not pass --network %i"]),
            ("a check that is not the start plus --config-verify is named", "u/shekyld@.service", template_ok.replace(" --config-verify", " --log-level info --config-verify", 1), ["ExecStartPre is not ExecStart's command line"]),
            ("a template with no check is named", "u/shekyld@.service", template_ok.replace(f"ExecStartPre={start} --config-verify\n", ""), ["0 ExecStartPre checks"]),
            ("another command in the template is named", "u/shekyld@.service", template_ok.replace("[Service]\n", "[Service]\nExecStartPre=/bin/mkdir -p /var/log/shekyl\n"), ["runs something other than shekyld"]),
            ("shekyld run from ExecStartPost is named", "u/shekyld@.service", template_ok + f"ExecStartPost={start}\n", ["ExecStartPost runs shekyld"]),
            ("an ExecStart without --log-file is named", "u/shekyld@.service", template_ok.replace(" --log-file /var/log/shekyl/%i/shekyld.log", ""), ["does not pass --log-file"]),
            ("a template check in [Unit] is named", "u/shekyld@.service", "[Unit]\n" + f"ExecStartPre={start} --config-verify\n" + template_ok.replace(f"ExecStartPre={start} --config-verify\n", ""), ["ExecStartPre is in [Unit]", "0 ExecStartPre checks"]),
        ]
        for title, name, unit, expect in template_cases:
            errors = check_template(name, unit, live)
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        w_rows = {"network": "command line", "config-verify": "command line", "config-file": "command line",
                  "wallet-file": "both", "wallet-password-file": "both", "wallet-dir": "both",
                  "rpc-listen": "both", "rpc-socket-file": "both",
                  "log-level": "both", "rpc-password": "file"}
        w_sock = "%t/shekyl-wallet-rpc-%i/rpc.sock"
        w_cmd = (
            "/usr/local/bin/shekyl-wallet-rpc --network %i --config-file %h/.shekyl/shekyl-wallet-rpc-%i.toml "
            f"--rpc-socket-file {w_sock}"
        )
        w_unit = (
            "[Unit]\nStartLimitIntervalSec=600\nStartLimitBurst=3\n"
            f"[Service]\nExecStartPre={w_cmd} --config-verify\nExecStart={w_cmd}\n"
            "RuntimeDirectory=shekyl-wallet-rpc-%i\nRuntimeDirectoryMode=0700\n"
            "Restart=on-failure\nRestartSec=30\nSuccessExitStatus=130\n"
            "[Install]\nWantedBy=default.target\n"
        )
        w_name = "u/shekyl-wallet-rpc@.service"
        wallet_cases = [
            ("the wallet's user unit passes", w_name, w_unit, []),
            ("a wallet unit that is not a template is named", "u/shekyl-wallet-rpc.service", w_unit, ["is not a template"]),
            ("a wallet unit with a User= is named", w_name, w_unit.replace("[Service]\n", "[Service]\nUser=shekyl\n"), ["User=shekyl; a user unit runs as the account"]),
            ("a wallet unit that names the wallet is named", w_name, w_unit.replace(f"ExecStartPre={w_cmd} --config-verify\nExecStart={w_cmd}\n", f"ExecStartPre={w_cmd} --wallet-file /h/w.wallet --config-verify\nExecStart={w_cmd} --wallet-file /h/w.wallet\n"), ["passes --wallet-file; the unit names no wallet"]),
            ("a file-only row on the wallet unit is named", w_name, w_unit.replace(f"ExecStart={w_cmd}\n", f"ExecStart={w_cmd} --rpc-password x\n"), ["`--rpc-password`, a file-only row", "ExecStartPre is not ExecStart's command line"]),
            ("a dead flag on the wallet unit is named", w_name, w_unit.replace("--network %i ", "--network %i --detach "), ["`--detach`, which is not a row of the wallet server's table"]),
            ("a wallet unit without --network %i is named", w_name, w_unit.replace("--network %i", "--network testnet"), ["does not pass --network %i"]),
            ("a wallet unit with no check is named", w_name, w_unit.replace(f"ExecStartPre={w_cmd} --config-verify\n", ""), ["0 ExecStartPre checks"]),
            ("another command in the wallet unit is named", w_name, w_unit.replace("[Service]\n", "[Service]\nExecStartPost=/bin/true\n"), ["runs something other than /usr/local/bin/shekyl-wallet-rpc"]),
            ("a wallet unit that restarts exit 130 is named", w_name, w_unit.replace("SuccessExitStatus=130\n", ""), ["SuccessExitStatus=130"]),
            ("a wallet unit without the start limit is named", w_name, w_unit.replace("StartLimitBurst=3\n", ""), ["StartLimitBurst"]),
            ("a wallet unit wanted by a system target is named", w_name, w_unit.replace("WantedBy=default.target", "WantedBy=multi-user.target"), ["WantedBy is not default.target"]),
            ("a wallet unit that leaves its configuration file implicit is named", w_name, w_unit.replace(" --config-file %h/.shekyl/shekyl-wallet-rpc-%i.toml", ""), ["--config-file is None"]),
            ("a wallet unit on a TCP port is named", w_name, w_unit.replace(f" --rpc-socket-file {w_sock}", " --rpc-listen 127.0.0.1:29500"), ["passes --rpc-listen", "--rpc-socket-file is None"]),
            ("a wallet socket outside its runtime directory is named", w_name, w_unit.replace(w_sock, "%t/rpc.sock"), ["--rpc-socket-file is %t/rpc.sock"]),
            ("a wallet runtime directory others can enter is named", w_name, w_unit.replace("RuntimeDirectoryMode=0700", "RuntimeDirectoryMode=0755"), ["RuntimeDirectoryMode=0755, not 0700"]),
            ("a wallet unit with no runtime directory is named", w_name, w_unit.replace("RuntimeDirectory=shekyl-wallet-rpc-%i\n", ""), ["RuntimeDirectory=None"]),
            ("a wallet check in [Install] is named", w_name, w_unit.replace(f"ExecStartPre={w_cmd} --config-verify\n", "") + f"ExecStartPre={w_cmd} --config-verify\n", ["ExecStartPre is in [Install]", "0 ExecStartPre checks"]),
            ("wallet commands in [Unit] are named", w_name, w_unit.replace(f"ExecStartPre={w_cmd} --config-verify\nExecStart={w_cmd}\n", "").replace("[Unit]\n", f"[Unit]\nExecStartPre={w_cmd} --config-verify\nExecStart={w_cmd}\n"), ["ExecStartPre is in [Unit]", "ExecStart is in [Unit]", "0 ExecStart lines"]),
        ]
        for title, name, unit, expect in wallet_cases:
            errors = check_wallet_unit(name, unit, w_rows)
            ok = (not errors) if not expect else len(errors) == len(expect) and all(any(e in err for err in errors) for e in expect)
            print(f"{'ok' if ok else 'FAIL'}: {title}" + ("" if ok else f" — got {errors}"))
            failures += 0 if ok else 1
        errors = check(repo, [], {})
        ok = bool(errors) and any("no subject" in e for e in errors)
        print(f"{'ok' if ok else 'FAIL'}: an empty subject is refused" + ("" if ok else f" — got {errors}"))
        failures += 0 if ok else 1
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()
    repo = Path(__file__).resolve().parents[2]
    errors = check(
        repo, UNITS, GENERATORS, RC_SCRIPTS, SHIPPED_UNIT, (TUNNEL_UNIT, TUNNEL_RC, SYSUSERS, TMPFILES), SHIPPED_UNIT, MACOS,
        WALLET_UNIT, (MACOS_TUNNEL, TUNNEL_UNIT),
    )
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 2 if any("cannot read" in e or "pattern is wrong" in e or "no subject" in e or "not a string constant" in e for e in errors) else 1
    print(
        f"launch recipes: {len(UNITS)} unit(s), {len(RC_SCRIPTS)} rc.d script(s), the macOS launchd service "
        f"and {len(GENERATORS)} generator(s) "
        "say only what the daemon's table says; the tunnel's unit, rc.d script and launchd service only what its table says; "
        "the wallet server's user unit only what its table says"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
