# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Independent oracle for an account's claim keys and their anchor.

`docs/test_vectors/CLAIM_ANCHOR_V1.json` pins what `shekyl-crypto-pq`'s
`claim_key.rs` derives from an account's 64-byte master seed, as
`PQ_OUTPUT_KEY_CUSTODY.md` section 12.2 states it. One HKDF-SHA-512
instance salted by salt_for(network), the master seed as IKM:

    xi        = expand("shekyl/claim-key-ml-dsa-65-v1", 32)
    slh_seed  = expand("shekyl/claim-key-slh-dsa-v1", 72)   SK.seed || SK.prf || PK.seed
    anchor    = frame("shekyl/claim-anchor-v1", name_id(network), [ml_dsa_65_pk, slh_dsa_pk])

the signing envelope's frame, 32 bytes, under the network's name
(ruled 2026-12-25).

This oracle has no ML-DSA or SLH-DSA. The two public keys are pinned from
the Rust, whose fips204 and fips205 key generations are each held to NIST's
ACVP vectors (tests/acvp_ml_dsa_65.rs, tests/acvp_slh_dsa_192s.rs). What it
checks of each key is the part its seed fixes directly: an ML-DSA-65 public
key begins with rho, the first 32 bytes of SHAKE256(xi || 6 || 5) (FIPS 204
Algorithm 6), and an SLH-DSA public key begins with PK.seed, the last 24
bytes of the 72-byte seed. It checks the salt, both expands, those two
prefixes, and the anchor over the pinned keys.

The labels are written out below from the design text, never parsed out of
the Rust source. HKDF and salt_for are `address_derivation_v3_oracle.py`'s,
cSHAKE256, name_id and the frame are `stdlib_cshake.py`'s, each anchored before use; SHAKE256 is the
standard library's.

Exit 0 when every vector holds, 1 on a mismatch, 2 when the file is missing
or pins no vector (rule 47). Run with `python3 -I`; stdlib only.

Usage: python3 -I scripts/kat/claim_anchor_oracle.py
"""

from __future__ import annotations

import hashlib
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

VECTORS = ad.ROOT / "docs/test_vectors/CLAIM_ANCHOR_V1.json"

CLAIM_KEY_ML_DSA_65_INFO = b"shekyl/claim-key-ml-dsa-65-v1"
CLAIM_KEY_SLH_DSA_INFO = b"shekyl/claim-key-slh-dsa-v1"
CLAIM_ANCHOR = b"shekyl/claim-anchor-v1"
MASTER_SEED_LEN = 64
XI_LEN = 32
SLH_SEED_LEN = 72
SLH_N = 24
ML_DSA_65_PK_LEN = 1952
SLH_DSA_PK_LEN = 48
ANCHOR_LEN = 32
# FIPS 204 Table 1: ML-DSA-65's (k, l).
ML_DSA_65_K, ML_DSA_65_L = 6, 5


def ml_dsa_rho(xi: bytes) -> bytes:
    """rho: the first 32 bytes of H(xi || k || l), FIPS 204 Algorithm 6."""
    return hashlib.shake_256(xi + bytes([ML_DSA_65_K, ML_DSA_65_L])).digest(128)[:32]


def check(v: dict, n: int) -> list[str]:
    bad = []
    seed = bytes.fromhex(v["master_seed_hex"])
    ml_pk = bytes.fromhex(v["ml_dsa_65_pk_hex"])
    slh_pk = bytes.fromhex(v["slh_dsa_pk_hex"])
    if (len(seed), len(ml_pk), len(slh_pk)) != (MASTER_SEED_LEN, ML_DSA_65_PK_LEN, SLH_DSA_PK_LEN):
        return [f"vector {n}: a field has the wrong length"]
    salt = ad.salt_for(v["network"])
    xi = ad.hkdf512(salt, seed, CLAIM_KEY_ML_DSA_65_INFO, XI_LEN)
    slh_seed = ad.hkdf512(salt, seed, CLAIM_KEY_SLH_DSA_INFO, SLH_SEED_LEN)
    expected = {
        "salt_hex": salt.hex(),
        "xi_hex": xi.hex(),
        "slh_seed_hex": slh_seed.hex(),
        "anchor_hex": cs.frame(CLAIM_ANCHOR, cs.name_id(v["network"]), [ml_pk, slh_pk], ANCHOR_LEN).hex(),
    }
    for field, value in expected.items():
        if v[field] != value:
            bad.append(f"vector {n}: {field} is not the oracle's")
    if ml_pk[:32] != ml_dsa_rho(xi):
        bad.append(f"vector {n}: the ML-DSA-65 key does not begin with rho of its xi")
    if slh_pk[:SLH_N] != slh_seed[2 * SLH_N:]:
        bad.append(f"vector {n}: the SLH-DSA key does not begin with its PK.seed")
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
    print(f"OK: {len(pinned)} claim anchor vectors across {len(networks)} networks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
