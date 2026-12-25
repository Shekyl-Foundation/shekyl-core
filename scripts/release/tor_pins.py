#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""The pin file's reader (`docs/design/TOR_BUNDLE_DISTRIBUTION.md` TB-9, TB-14).

`config/tor_pins.json` is the one record of what Shekyl ships. This module
judges every row: pinned, system and unavailable, including the shapes a
row may not carry. `build.rs` compiles the row for the build target and
applies the same rules there. `tor_bundle.py` loads this module and is the
packager: fetch, stage, verify. A row this module refuses is a row the
packager never fetches.

Inputs are the pin file's path. A refusal is `Refused`, and its message is
the whole diagnosis.
"""

import json
import re


class Refused(Exception):
    """A check failed. The message is the whole diagnosis."""


def is_digest(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def is_label(value):
    """A version or target label. These compose `/opt/shekyl/<version>-<target>`
    and the download URL, so they are a closed alphabet: nothing that could
    name another directory, split a loader path, or bend a URL."""
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    return (
        isinstance(value, str)
        and value not in ("", ".", "..")
        and all(c in allowed for c in value)
    )


WORK_ITEM_RE = re.compile(r"[A-Z]+-[0-9]+")


def is_work_item(value):
    """An identifier from a registered family, e.g. `TB-11`: what a pending
    row waits on, or the record of the ruling a switched-off row cites. A
    sentence here would be a second `reason`; the point of the field is that
    a gate can read it. ASCII only, the same rule as `build.rs`'s
    `is_work_item`: `str.isalpha`/`isdigit` would also accept non-ASCII
    letters and digits that the build script refuses."""
    return isinstance(value, str) and WORK_ITEM_RE.fullmatch(value) is not None


FLOOR_RE = re.compile(r"[0-9]{1,5}(\.[0-9]{1,5}){3}")


def is_floor(value):
    """A system row's floor: four dot-separated numbers, each fitting a
    `u16`, as `build.rs`'s `floor_expr` and the binary's `TorVersion`
    read one."""
    return (
        isinstance(value, str)
        and FLOOR_RE.fullmatch(value) is not None
        and all(int(part) <= 0xFFFF for part in value.split("."))
    )


def is_system_path(value):
    """A system row's path: absolute, plain components, printable ASCII
    with no space, the same rule as `build.rs`'s `system_expr`."""
    return (
        isinstance(value, str)
        and value.startswith("/")
        and all(part not in ("", ".", "..") for part in value.split("/")[1:])
        and all("!" <= c <= "~" for c in value)
    )


def is_command(value):
    """A system row's install or upgrade command: one line of printable
    ASCII, as `build.rs`'s `checked_command` holds."""
    return (
        isinstance(value, str)
        and value.strip() != ""
        and all(" " <= c <= "~" for c in value)
    )


PINNED_ONLY_KEYS = ("bundle_version", "bundle_target", "tor_version", "tarball_sha256", "files", "executable")


def is_plain_name(value):
    return (
        isinstance(value, str)
        and value not in ("", ".", "..")
        and not any(c in value for c in "/\\\0")
    )


# A gitian host triple is how the release names a target. `os`/`arch` is how
# `build.rs` names the same target, and packaging selects a row by the host
# while the binary selects one by os/arch. The suffix is the OS family and
# the stem is the Cargo arch. darwin's trailing number is a deployment
# version.
_HOST_TRIPLES = (
    (re.compile(r"([A-Za-z0-9_]+)-linux-gnu\Z"), "linux"),
    (re.compile(r"([A-Za-z0-9_]+)-unknown-freebsd\Z"), "freebsd"),
    (re.compile(r"([A-Za-z0-9_]+)-w64-mingw32\Z"), "windows"),
    (re.compile(r"([A-Za-z0-9_]+)-apple-darwin[0-9]+\Z"), "macos"),
)


def release_target(host):
    """The `(os, arch)` a gitian host triple compiles, or `None` when this
    reader cannot check the triple."""
    if not isinstance(host, str):
        return None
    for pattern, os_name in _HOST_TRIPLES:
        match = pattern.match(host)
        if match:
            return os_name, match.group(1)
    return None


def file_identity(os_name, name):
    """The name the loader treats as this file. Windows folds case, which is
    `TorPin.names_match`; every other platform keeps the bytes."""
    return name.lower() if os_name == "windows" else name


def load_pins(path):
    """Read the pin file and refuse one that is not well formed.

    The build script applies the same rules to the row it compiles; applying
    them to every row here means a malformed row for a target nobody built
    today is still caught by the gate that runs this.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Refused(f"cannot read {path}: {exc}") from exc

    for key in ("signing_key_fingerprint", "bundle_url", "source_url", "source_signature_url"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise Refused(f"{path}: missing {key!r}")
    rows = doc.get("targets")
    if not isinstance(rows, list) or not rows:
        raise Refused(f"{path}: no targets")

    seen_targets = set()
    seen_hosts = set()
    for row in rows:
        where = f"{path} [{row.get('os')}/{row.get('arch')}]"
        for key in ("os", "arch", "gitian_host", "disposition"):
            if not isinstance(row.get(key), str) or not row[key]:
                raise Refused(f"{where}: missing {key!r}")
        target = (row["os"], row["arch"])
        if target in seen_targets:
            raise Refused(f"{where}: more than one row for this target")
        seen_targets.add(target)
        if row["gitian_host"] in seen_hosts:
            raise Refused(f"{where}: host {row['gitian_host']} is listed twice")
        seen_hosts.add(row["gitian_host"])
        compiled = release_target(row["gitian_host"])
        if compiled is None:
            raise Refused(
                f"{where}: gitian_host {row['gitian_host']!r} is not a release "
                "triple this reader knows, so it cannot be checked against os/arch"
            )
        if compiled != target:
            raise Refused(
                f"{where}: gitian_host {row['gitian_host']!r} is the release triple "
                f"for {compiled[0]}/{compiled[1]}, not {target[0]}/{target[1]}"
            )

        # Closed shape, the same rule as build.rs `check_switched_off`:
        # unavailable, not pending, a work-item id. Any other shape is
        # refused here, so a later reader can treat the key's presence as
        # the whole fact.
        if "switched_off" in row and (
            row["disposition"] != "unavailable"
            or "pending" in row
            or not is_work_item(row["switched_off"])
        ):
            raise Refused(
                f"{where}: \"switched_off\" belongs on an unavailable row that is not "
                "pending, and names the record of the ruling that took this target out "
                "of the release matrix, as an identifier such as CA-1, "
                f"got {row['switched_off']!r}"
            )
        if "pending" in row and (
            row["disposition"] != "unavailable" or not is_work_item(row["pending"])
        ):
            raise Refused(
                f"{where}: \"pending\" belongs on an unavailable row and names the "
                "work that will pin it, as an identifier such as TB-11"
            )
        if row["disposition"] == "unavailable":
            if not isinstance(row.get("reason"), str) or not row["reason"].strip():
                raise Refused(f"{where}: an unavailable target must state its reason; none is given")
            continue
        if row["disposition"] == "system":
            # TB-14, the same rules as build.rs `system_expr`.
            if row["os"] != "freebsd":
                raise Refused(
                    f"{where}: a system row is for FreeBSD, the one target whose access "
                    "lists the system check reads"
                )
            for key in PINNED_ONLY_KEYS:
                if key in row:
                    raise Refused(
                        f"{where}: {key!r} belongs to a pinned row; a system row carries no tor"
                    )
            if not is_system_path(row.get("path")):
                raise Refused(f"{where}: path is an absolute path of plain components")
            if not is_floor(row.get("floor")):
                raise Refused(f"{where}: floor is four dot-separated numbers")
            for key in ("install", "upgrade"):
                if not is_command(row.get(key)):
                    raise Refused(f"{where}: {key} is one line of printable ASCII")
            continue
        if row["disposition"] != "pinned":
            raise Refused(f"{where}: disposition is 'pinned', 'system' or 'unavailable'")

        for key in ("bundle_version", "bundle_target", "tor_version"):
            if not is_label(row.get(key)):
                raise Refused(
                    f"{where}: {key} is letters, digits, '.', '_' and '-' "
                    "(it composes an install path and a URL)"
                )
        if not is_digest(row.get("tarball_sha256")):
            raise Refused(f"{where}: tarball_sha256 is 64 lowercase hex characters")
        files = row.get("files")
        if not isinstance(files, list) or not files:
            raise Refused(f"{where}: a pinned target lists its files")
        names = []
        for entry in files:
            if not is_plain_name(entry.get("name")):
                raise Refused(f"{where}: {entry.get('name')!r} is not a plain file name")
            if not is_digest(entry.get("sha256")):
                raise Refused(f"{where}: {entry['name']}: sha256 is 64 lowercase hex characters")
            names.append(file_identity(row["os"], entry["name"]))
        if len(set(names)) != len(names):
            raise Refused(f"{where}: a file is listed twice")
        executable = row.get("executable")
        if (
            not is_plain_name(executable)
            or file_identity(row["os"], executable) not in names
        ):
            raise Refused(f"{where}: the executable is not among the pinned files")
        # The DLLs a Windows executable may import (TB-11). A PE image names
        # them; no other format's row has the list, so a row elsewhere that
        # carries one is a mistake about which reader checks it.
        imports = row.get("imports")
        if row["os"] == "windows":
            if not isinstance(imports, list) or not imports:
                problem = "is missing" if imports is None else "is not a non-empty list"
                raise Refused(
                    f"{where}: \"imports\" {problem}; a pinned Windows target must list "
                    "the DLLs its executable may import"
                )
            folded = []
            for name in imports:
                if not is_plain_name(name):
                    raise Refused(f"{where}: import {name!r} is not a plain file name")
                folded.append(name.lower())
            if len(set(folded)) != len(folded):
                raise Refused(f"{where}: an import is listed twice")
        elif "imports" in row:
            raise Refused(f"{where}: \"imports\" is the PE import list; only a Windows row has one")
        # Tor's own bytes, which the shipped (signed) files are tied to (TB-11).
        # Only a macOS row ships files Shekyl has changed.
        upstream = row.get("upstream")
        if row["os"] == "macos":
            if not isinstance(upstream, list) or not upstream:
                raise Refused(
                    f"{where}: a pinned macOS target lists Tor's own files as \"upstream\", "
                    "beside the signed files it ships"
                )
            upstream_names = []
            for entry in upstream:
                if not is_plain_name(entry.get("name")):
                    raise Refused(f"{where}: upstream {entry.get('name')!r} is not a plain file name")
                if not is_digest(entry.get("sha256")):
                    raise Refused(f"{where}: upstream {entry['name']}: sha256 is 64 lowercase hex characters")
                upstream_names.append(entry["name"])
            if sorted(upstream_names) != sorted(names):
                raise Refused(f"{where}: \"upstream\" and \"files\" name different files")
        elif upstream is not None:
            raise Refused(
                f"{where}: \"upstream\" is for files Shekyl signs; only a macOS row has it"
            )
        licenses = row.get("licenses")
        if not isinstance(licenses, list) or not licenses:
            raise Refused(f"{where}: a pinned target lists the bundle's licence texts")
        staged_names = []
        for member in licenses:
            if not isinstance(member, str) or member.startswith("/") or ".." in member.split("/"):
                raise Refused(f"{where}: {member!r} is not a path inside the tarball")
            staged_names.append(member.rsplit("/", 1)[-1].lower())
        # Licence texts are staged flat, under their base names, beside the
        # generated SOURCE.txt. Two members sharing a base name would leave
        # one text silently overwriting the other.
        if len(set(staged_names)) != len(staged_names) or "source.txt" in staged_names:
            raise Refused(
                f"{where}: two licence texts would be staged under one name "
                "(base names must be unique, and SOURCE.txt is generated)"
            )
    _require_signed_url(path, doc, rows)
    return doc


def row_for_host(doc, host):
    for row in doc["targets"]:
        if row["gitian_host"] == host:
            return row
    known = ", ".join(sorted(r["gitian_host"] for r in doc["targets"]))
    raise Refused(f"no row for host {host!r} in the pin file (known: {known})")


def not_pinned(row):
    """Why a row has no bundle, in words: its reason, or the system's tor."""
    if row["disposition"] == "system":
        return f"a system target, running the tor its packages install at {row['path']}"
    return f"unavailable ({row['reason']})"


def pinned_row(doc, host):
    row = row_for_host(doc, host)
    if row["disposition"] != "pinned":
        raise Refused(f"{host} is {not_pinned(row)}; there is no bundle for it")
    return row

# The three fields `signed_url` is filled with. A release asset is
# `{bundle_target}-{name}` under `tor-macos-{bundle_version}-signed`.
SIGNED_URL_FIELDS = ("bundle_version", "bundle_target", "name")


def carries_upstream(row):
    """The row ships bytes that are not Tor's release.

    `upstream` is Tor's own files. `files` is what the daemon checks.
    `load_pins` allows that pair on a macOS row and on no other, so the
    packager follows the row instead of the operating-system name.
    """
    upstream = row.get("upstream")
    return isinstance(upstream, list) and bool(upstream)


def signed_file_url(template, row, name):
    """Fill `signed_url` for one shipped file. A template that cannot be
    filled, or that does not stay https, is a refusal."""
    try:
        url = template.format(
            bundle_version=row["bundle_version"],
            bundle_target=row["bundle_target"],
            name=name,
        )
    except (KeyError, IndexError, ValueError) as exc:
        raise Refused(
            f"{row['gitian_host']}: signed_url cannot be filled for {name} ({exc}). "
            'A pinned macOS row needs "signed_url", an https template of '
            "{bundle_version}, {bundle_target} and {name}"
        ) from exc
    if not url.startswith("https://"):
        raise Refused(f"refusing to fetch over anything but https: {url}")
    return url


def _require_signed_url(path, doc, rows):
    """A row that carries upstream names one https template, and that template
    fills for every file the row ships."""
    signed_rows = [row for row in rows if row["disposition"] == "pinned" and carries_upstream(row)]
    if not signed_rows:
        return
    template = doc.get("signed_url")
    intro = (
        f'{path}: a pinned macOS row needs "signed_url", an https template of '
        "{bundle_version}, {bundle_target} and {name}"
    )
    if not isinstance(template, str) or not template.startswith("https://"):
        raise Refused(intro)
    missing = [f"{{{field}}}" for field in SIGNED_URL_FIELDS if f"{{{field}}}" not in template]
    if missing:
        raise Refused(f"{intro}; this one does not name {', '.join(missing)}")
    for row in signed_rows:
        for entry in row["files"]:
            signed_file_url(template, row, entry["name"])
