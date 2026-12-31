# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Independent oracle for the emission auth digests (NETWORK_IDENTITY.md NI-F11).

`docs/test_vectors/EMISSION_AUTH_MSG_V1/vectors.json` pins, per network, the
emission vin fixture's framed field inventory
(`expected.auth_msg_framed_by_network`, fields 1-9 of
`ArchivalRewardEmissionVin::auth_msg`) and, per network and role, the 64-byte
digest the two hybrid auths sign:

    auth_msg(role) = frame("shekyl/archival-emission-auth-<role>-v4", network_id,
                           [field 1, ..., field 9])[..64]

the signing envelope's frame (§2.2, §2.6, §2.7) with `network_id` the network's
16-byte genesis-derived id at position 0, field 1 the persona's id framed under
the network's name,

    P_canonical_id = frame("shekyl/archival-p-id-v2", name_id, [p_pubkey])[..32]

field 8 the transaction's `tx_signable` and field 9 the backing's wire bytes.
The frame's input is `network_id || framed`, so the digest is recomputed from
the pinned framed bytes.
This script recomputes every digest from the framed bytes through
`stdlib_cshake.py`, which shares nothing with the Rust and is anchored before
use. It anchors the framed bytes too:
- field 1 must be the fixture key's id under the network's name, computed here;
- fields 2-9 must be the same bytes for every network;
- fields 2-8, behind the fixture key's id under the prior unnamed formula
  (`cSHAKE256(p_pubkey, S = "shekyl/archival-p-id-v1")[..32]`) and hashed alone
  under the `-v2` customizations, which carried no id, must give the two
  digests the file pinned before NI-F11 (written out below), so that part of
  the inventory is the one pinned independently of these changes;
- field 9 must be the backing section this script builds from the fixture's
  description by the wire layout (`varint(len) || proof || pseudo_out ||
  varint(len) || backing_pubkey || tree_depth`).

Modes: with no flag it checks the pinned framed bytes, digests and ids (exit 0,
1 on a mismatch, 2 when the file has no framed bytes to check, rule 47). With
`--write` it writes `expected.auth_msg_framed_by_network`,
`expected.auth_msgs_by_network` and `network_ids`, each network's field 1
computed here and fields 2-9 taken from the pinned bytes. Run with
`python3 -I`; stdlib only.

Usage: python3 -I scripts/kat/emission_auth_msg_oracle.py [--write]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import sys

_HERE = pathlib.Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location("stdlib_cshake", _HERE / "stdlib_cshake.py")
cs = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cs)

VECTORS = cs.ROOT / "docs/test_vectors/EMISSION_AUTH_MSG_V1/vectors.json"
CUSTOMIZATIONS = {
    "backing": b"shekyl/archival-emission-auth-backing-v4",
    "claim": b"shekyl/archival-emission-auth-claim-v4",
}

# The fixture's digests as pinned on 2026-09-14 (PL-D3), under the -v2
# customizations, before the id entered the input: the framed bytes must still
# give them.
PRIOR_V2 = {
    b"shekyl/archival-emission-auth-backing-v2": (
        "c975235c70fa6c9bd80b429e8a92f06dea988a22edb6d6af38e53d62fdb79432"
        "70947bbcd8320ca7061e0e9b6c3161fdf93dfbfc4116d208287f8d54ac73c901"
    ),
    b"shekyl/archival-emission-auth-claim-v2": (
        "dd39154467976ebd6ca98456ffde6934cbcd29adee749e8621903e7908230fbc"
        "28ceeca5dd693e9b571fe7965bc64987ed684e320d46ab5d62f8858eb338b6f5"
    ),
}


def unframe(framed: bytes) -> list[tuple[int, bytes]]:
    """The fields of a framed inventory, each behind its u64-LE length, with
    the offset where each field's frame starts."""
    fields, at = [], 0
    while at < len(framed):
        n = int.from_bytes(framed[at:at + 8], "little")
        fields.append((at, framed[at + 8:at + 8 + n]))
        at += 8 + n
    if at != len(framed) or len(fields) != 9:
        sys.exit("the framed bytes are not nine length-framed fields")
    return fields


def varint(n: int) -> bytes:
    """The wire's LEB128 varint."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def work_section(rows: list[dict]) -> bytes:
    out = bytearray()
    for row in rows:
        entries = row["shard_entries"]
        out.extend(varint(len(entries)))
        for entry in entries:
            out.extend(varint(entry["shard_id"]))
            out.append(int(entry["serve_credit_bit"]))
            out.extend(varint(entry["scarcity_micro"]))
    return bytes(out)


def repeated(desc: str) -> bytes:
    """A fixture blob described as `0xNN repeated K times` (K may be written
    `NAME (K)`)."""
    m = re.fullmatch(r"0x([0-9A-Fa-f]{2}) repeated (?:[A-Z_]+ \((\d+)\)|(\d+)) times", desc)
    if not m:
        sys.exit(f"unreadable fixture blob: {desc!r}")
    return bytes([int(m.group(1), 16)]) * int(m.group(2) or m.group(3))


def backing_section(backing: dict) -> bytes:
    proof = repeated(backing["proof"])
    pseudo_out = repeated(backing["pseudo_out"])
    pubkey = repeated(backing["backing_pubkey"])
    return (
        varint(len(proof)) + proof + pseudo_out + varint(len(pubkey)) + pubkey
        + bytes([backing["tree_depth"]])
    )


P_ID_DOMAIN = b"shekyl/archival-p-id-v2"
# The persona id's formula before it carried the network's name: what field 1
# held when the prior digests below were pinned.
PRIOR_P_ID_DOMAIN = b"shekyl/archival-p-id-v1"


def p_id(name: str, p_pubkey: bytes) -> bytes:
    """The persona's id under the network's name (`archival-p-id-v2`)."""
    return cs.frame(P_ID_DOMAIN, cs.name_id(name), [p_pubkey], 32)


def with_field1(framed: bytes, field1: bytes) -> bytes:
    """`framed` with its first field replaced by `field1`."""
    (_, old), *_ = unframe(framed)
    return cs.framed(field1) + framed[8 + len(old):]


def digests(framed_by_network: dict) -> dict:
    out = {}
    for name in cs.NETWORKS:
        fields = [field for _, field in unframe(framed_by_network[name])]
        nid = cs.network_id(name)
        out[name] = {
            role: cs.frame(custom, nid, fields, 64).hex()
            for role, custom in CUSTOMIZATIONS.items()
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    cs.anchor()
    doc = json.loads(VECTORS.read_text())
    pinned = doc.get("expected", {}).get("auth_msg_framed_by_network")
    if not pinned:
        print("the vector file has no framed bytes", file=sys.stderr)
        return 2
    p_pubkey = repeated(doc["fixture"]["p_pubkey"])
    # Fields 2-9 are network-blind: any network's pinned bytes carry them.
    some = bytes.fromhex(next(iter(pinned.values())))
    fields = [value for _, value in unframe(some)]
    work = doc["fixture"]["work_claim"]
    fields[5] = work_section(work)
    current = b"".join(cs.framed(field) for field in fields)
    framed = {name: with_field1(current, p_id(name, p_pubkey)) for name in cs.NETWORKS}
    # CVP-D8 requires every entry to be credited. The historical fixture
    # denied its second shard. Reconstruct precisely that field for its pins.
    from copy import deepcopy
    historical_work = deepcopy(work)
    historical_work[0]["shard_entries"][1]["serve_credit_bit"] = False
    fields[5] = work_section(historical_work)
    historical = b"".join(cs.framed(field) for field in fields)
    prior = with_field1(historical, cs.cshake256(p_pubkey, 32, s=PRIOR_P_ID_DOMAIN))
    field9_at, field9 = unframe(prior)[8]
    if field9 != backing_section(doc["fixture"]["backing"]):
        print("field 9 is not the fixture's backing section", file=sys.stderr)
        return 1
    for custom, prior_pin in PRIOR_V2.items():
        if cs.cshake256(prior[:field9_at], 64, s=custom).hex() != prior_pin:
            print(
                f"the framed bytes do not give the prior {custom.decode()} digest",
                file=sys.stderr,
            )
            return 1
    framed_hex = {name: framed[name].hex() for name in cs.NETWORKS}
    computed = digests(framed)
    ids = {name: cs.network_id(name).hex() for name in cs.NETWORKS}
    customizations = {role: custom.decode() for role, custom in CUSTOMIZATIONS.items()}
    if args.write:
        doc["customizations"] = customizations
        doc["network_ids"] = ids
        doc["expected"]["auth_msg_framed_by_network"] = framed_hex
        doc["expected"]["auth_msgs_by_network"] = computed
        VECTORS.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        print(f"wrote {len(cs.NETWORKS)} networks x 2 roles to {VECTORS.relative_to(cs.ROOT)}")
        return 0
    bad = []
    if doc.get("customizations") != customizations:
        bad.append("customizations")
    if doc.get("network_ids") != ids:
        bad.append("network_ids")
    if pinned != framed_hex:
        bad.append("expected.auth_msg_framed_by_network")
    if doc["expected"].get("auth_msgs_by_network") != computed:
        bad.append("expected.auth_msgs_by_network")
    if bad:
        print(f"{VECTORS.relative_to(cs.ROOT)}: not the oracle's: {', '.join(bad)}", file=sys.stderr)
        return 1
    print(
        f"emission auth oracle: framed bytes anchored on the prior pins; "
        f"{len(cs.NETWORKS)} networks x 2 roles match"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
