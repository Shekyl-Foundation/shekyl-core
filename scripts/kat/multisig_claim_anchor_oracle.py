# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Independent oracle for a multisig member's claim keys and the group anchor.

`docs/test_vectors/MULTISIG_CLAIM_ANCHOR_V1.json` pins what `shekyl-crypto-pq`'s
`claim_key.rs` derives, as `PQ_OUTPUT_KEY_CUSTODY.md` sections 12.3 and 12.8
state it. Each member's 32-byte claim seed is the input keying material of
the account's claim-key derivation, salted by salt_for(network):

    xi        = expand("shekyl/claim-key-ml-dsa-65-v1", 32)
    slh_seed  = expand("shekyl/claim-key-slh-dsa-v1", 72)   SK.seed || SK.prf || PK.seed
    a_i       = frame("shekyl/claim-anchor-v1", name_id, [ml_dsa_65_pk, slh_dsa_pk])

and the group's anchor, 32 bytes, under the network's name:

    group_anchor = frame("shekyl/multisig-claim-anchor-v1", name_id,
                         [B_group, Y_group, m || n, a_1 || ... || a_n])

This oracle has no ML-DSA or SLH-DSA. The member public keys are pinned from
the Rust, whose fips204 and fips205 key generations are each held to NIST's
ACVP vectors. Of each key it checks the part its seed fixes directly (ML-DSA's
rho, SLH-DSA's PK.seed), as `claim_anchor_oracle.py` does for an account; it
checks every member anchor, that no anchor repeats, and the group anchor.

The labels are written out below from the design text, never parsed out of
the Rust source. HKDF and salt_for are `address_derivation_v3_oracle.py`'s,
cSHAKE256, name_id and the frame are `stdlib_cshake.py`'s, and rho and the
key lengths are `claim_anchor_oracle.py`'s, each anchored before use.

Exit 0 when every vector holds, 1 on a mismatch, 2 when the file is missing
or pins no vector (rule 47). Run with `python3 -I`; stdlib only.

Usage: python3 -I scripts/kat/multisig_claim_anchor_oracle.py
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

_HERE = pathlib.Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ad = _load("address_derivation_v3_oracle")
cs = _load("stdlib_cshake")
ca = _load("claim_anchor_oracle")

VECTORS = ad.ROOT / "docs/test_vectors/MULTISIG_CLAIM_ANCHOR_V1.json"

MULTISIG_CLAIM_ANCHOR = b"shekyl/multisig-claim-anchor-v1"
CLAIM_SEED_LEN = 32
POINT_LEN = 32


def check_member(net: str, salt: bytes, member: dict, at: str) -> tuple[list[str], bytes]:
    seed = bytes.fromhex(member["claim_seed_hex"])
    ml_pk = bytes.fromhex(member["ml_dsa_65_pk_hex"])
    slh_pk = bytes.fromhex(member["slh_dsa_pk_hex"])
    if (len(seed), len(ml_pk), len(slh_pk)) != (CLAIM_SEED_LEN, ca.ML_DSA_65_PK_LEN, ca.SLH_DSA_PK_LEN):
        return [f"{at}: a field has the wrong length"], b""
    bad = []
    xi = ad.hkdf512(salt, seed, ca.CLAIM_KEY_ML_DSA_65_INFO, ca.XI_LEN)
    slh_seed = ad.hkdf512(salt, seed, ca.CLAIM_KEY_SLH_DSA_INFO, ca.SLH_SEED_LEN)
    if ml_pk[:32] != ca.ml_dsa_rho(xi):
        bad.append(f"{at}: the ML-DSA-65 key does not begin with rho of its xi")
    if slh_pk[: ca.SLH_N] != slh_seed[2 * ca.SLH_N :]:
        bad.append(f"{at}: the SLH-DSA key does not begin with its PK.seed")
    anchor = cs.frame(ca.CLAIM_ANCHOR, cs.name_id(net), [ml_pk, slh_pk], ca.ANCHOR_LEN)
    if member["anchor_hex"] != anchor.hex():
        bad.append(f"{at}: anchor_hex is not the oracle's")
    return bad, anchor


def check(v: dict, n: int) -> list[str]:
    net = v["network"]
    salt = ad.salt_for(net)
    bad = [] if v["salt_hex"] == salt.hex() else [f"vector {n}: salt_hex is not the oracle's"]
    b_group = bytes.fromhex(v["b_group_hex"])
    y_group = bytes.fromhex(v["y_group_hex"])
    m, size = v["m"], v["n"]
    if (len(b_group), len(y_group)) != (POINT_LEN, POINT_LEN):
        return bad + [f"vector {n}: a point has the wrong length"]
    if len(v["members"]) != size or not 1 <= m <= size:
        return bad + [f"vector {n}: m, n and the member list disagree"]
    anchors = []
    for i, member in enumerate(v["members"]):
        lines, anchor = check_member(net, salt, member, f"vector {n} member {i}")
        bad += lines
        anchors.append(anchor)
    if len(set(anchors)) != len(anchors):
        bad.append(f"vector {n}: two members' anchors are the same")
    group = cs.frame(
        MULTISIG_CLAIM_ANCHOR,
        cs.name_id(net),
        [b_group, y_group, bytes([m, size]), b"".join(anchors)],
        ca.ANCHOR_LEN,
    )
    if v["group_anchor_hex"] != group.hex():
        bad.append(f"vector {n}: group_anchor_hex is not the oracle's")
    return bad


def main() -> int:
    ad.self_test()
    cs.anchor()
    if not VECTORS.exists():
        print(f"FAIL: {VECTORS.relative_to(ad.ROOT)} is missing", file=sys.stderr)
        return 2
    pinned = json.loads(VECTORS.read_text(encoding="utf-8")).get("vectors")
    if not pinned:
        print("FAIL: the vectors file pins no vector", file=sys.stderr)
        return 2
    networks = {v["network"] for v in pinned}
    if networks != set(ad.NETWORKS):
        print(f"FAIL: the vectors cover {sorted(networks)}, not every network", file=sys.stderr)
        return 1
    bad = [line for n, v in enumerate(pinned) for line in check(v, n)]
    for line in bad:
        print(f"FAIL: {line}", file=sys.stderr)
    if bad:
        return 1
    members = sum(len(v["members"]) for v in pinned)
    print(f"OK: {len(pinned)} group anchors, {members} member anchors, across {len(networks)} networks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
