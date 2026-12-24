# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Independent oracle for a transaction seed's split.

`docs/test_vectors/TX_SEED_V1.json` pins what `shekyl-crypto-pq`'s
`tx_key.rs` derives from a transaction's 32-byte seed, as the design states
it. One HKDF-SHA-512 instance, no salt, the seed as IKM:

    r        = wide(expand("shekyl/tx-seed-key-v1", 64))   reduced mod l
    R        = r * G                                       the 0x01 extra field
    kem_root = expand("shekyl/tx-seed-kem-root-v1", 32)

and, per output, the KEM seed `derivation.rs`'s `derive_kem_seed` takes
from the KEM root and the recipient's KEM keys:

    per_output_seed = HKDF-SHA-512(salt = "shekyl-output-kem-v1", ikm = kem_root)
                        .expand(SHA3-256(x25519_pk || ml_kem_ek) || u64_le(output_index), 64)

whose first 32 bytes are the X25519 ephemeral secret and last 32 the
ML-KEM-768 encapsulation seed. `r` is not an input of the KEM seed: the
file also pins, per vector, that the KEM seed taken from `r`'s bytes in the
KEM root's place differs.

The labels are written out below from the design text, never parsed out of
the Rust source. HKDF and Ed25519 are the hand-written RFC 5869 / RFC 8032
code of `address_derivation_v3_oracle.py`, anchored there and run here
before use; SHA3-256 is the standard library's.

It also holds the first steps of `docs/test_vectors/KEM_DERIVE_V1_KAT.json`,
the vectors that run from a transaction's seed to a combined shared secret
with real recipient keys: each vector's KEM root must be its seed's, its
recipient fingerprint the SHA3-256 of its keys, and its per-output KEM seed
the derivation above. The encapsulations past that point (X25519, ML-KEM-768,
the combiner) are that file's own test's, in `derivation.rs`; this oracle
has no ML-KEM.

Other oracles import `tx_scalar` and `kem_root` from here, so the split is
written once.

Modes: with no flag it checks the pinned file (exit 0, 1 on a mismatch, 2
when the file is missing or pins no vector, rule 47). With `--write` it
writes the file. Run with `python3 -I`; stdlib only.

Usage: python3 -I scripts/kat/tx_seed_oracle.py [--write]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import pathlib
import sys

_HERE = pathlib.Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location(
    "address_derivation_v3_oracle", _HERE / "address_derivation_v3_oracle.py"
)
ad = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ad)

VECTORS = ad.ROOT / "docs/test_vectors/TX_SEED_V1.json"
KEM_VECTORS = ad.ROOT / "docs/test_vectors/KEM_DERIVE_V1_KAT.json"

LABEL_TX_SEED_KEY = b"shekyl/tx-seed-key-v1"
LABEL_TX_SEED_KEM_ROOT = b"shekyl/tx-seed-kem-root-v1"
SALT_KEM_DERIVE = b"shekyl-output-kem-v1"
NO_SALT = b""
WIDE_LEN = 64
SEED_LEN = 32
ROOT_LEN = 32
KEM_SEED_LEN = 64
X25519_PK_LEN = 32
ML_KEM_768_EK_LEN = 1184


def tx_scalar(seed: bytes) -> int:
    """The transaction's scalar r."""
    return ad.scalar_from_wide(ad.hkdf512(NO_SALT, seed, LABEL_TX_SEED_KEY, WIDE_LEN))


def kem_root(seed: bytes) -> bytes:
    """The transaction's KEM root."""
    return ad.hkdf512(NO_SALT, seed, LABEL_TX_SEED_KEM_ROOT, ROOT_LEN)


def per_output_seed(root: bytes, x25519_pk: bytes, ml_kem_ek: bytes, index: int) -> bytes:
    fingerprint = hashlib.sha3_256(x25519_pk + ml_kem_ek).digest()
    info = fingerprint + index.to_bytes(8, "little")
    return ad.hkdf512(SALT_KEM_DERIVE, root, info, KEM_SEED_LEN)


def pattern(length: int, start: int, step: int) -> bytes:
    """Fixture bytes for a recipient key. `derive_kem_seed` reads its keys
    as bytes, so they need be no real key."""
    return bytes((start + step * i) % 256 for i in range(length))


# The fixture: seeds that span the byte range (all-ones among them: a seed
# is 32 bytes, never a scalar, so nothing reduces it), each with a
# recipient and an output index; index 0, a middle one and the u64 top.
CASES = [
    (bytes(SEED_LEN), pattern(X25519_PK_LEN, 9, 1), pattern(ML_KEM_768_EK_LEN, 0, 1), 0),
    (bytes([0x51]) * SEED_LEN, pattern(X25519_PK_LEN, 9, 1), pattern(ML_KEM_768_EK_LEN, 0, 1), 1),
    (bytes(range(SEED_LEN)), pattern(X25519_PK_LEN, 200, 3), pattern(ML_KEM_768_EK_LEN, 7, 5), 15),
    (bytes([0xFF]) * SEED_LEN, pattern(X25519_PK_LEN, 1, 7), pattern(ML_KEM_768_EK_LEN, 3, 11), 2),
    (bytes(range(SEED_LEN, 0, -1)), pattern(X25519_PK_LEN, 1, 7), pattern(ML_KEM_768_EK_LEN, 3, 11), 2**64 - 1),
]


def vectors() -> dict:
    out = []
    for seed, x25519_pk, ml_kem_ek, index in CASES:
        r = tx_scalar(seed)
        root = kem_root(seed)
        kem_seed = per_output_seed(root, x25519_pk, ml_kem_ek, index)
        from_r = per_output_seed(ad.scalar_bytes(r), x25519_pk, ml_kem_ek, index)
        # The point of the split (rule 47: the file must be able to tell).
        if kem_seed == from_r or root in (seed, ad.scalar_bytes(r)):
            raise SystemExit("FAIL: a vector does not separate r from the KEM root")
        out.append(
            {
                "tx_seed_hex": seed.hex(),
                "tx_key_scalar_hex": ad.scalar_bytes(r).hex(),
                "tx_key_public_hex": ad.scalar_base_mult(r).hex(),
                "kem_root_hex": root.hex(),
                "x25519_pk_hex": x25519_pk.hex(),
                "ml_kem_ek_hex": ml_kem_ek.hex(),
                "output_index": index,
                "per_output_seed_hex": kem_seed.hex(),
                "per_output_seed_from_scalar_hex": from_r.hex(),
            }
        )
    return {
        "description": (
            "A transaction seed's split: from the 32-byte seed, the scalar r, its point R, "
            "and the KEM root; and one output's KEM seed from the KEM root and a "
            "recipient's key bytes. per_output_seed_from_scalar is the KEM seed r's bytes "
            "would give in the KEM root's place, which no build derives: it is pinned so "
            "a check can hold that the two differ. Written by "
            "scripts/kat/tx_seed_oracle.py; checked by shekyl-crypto-pq's tx_key.rs "
            "(the_seed_split_matches_the_oracle)."
        ),
        "vectors": out,
    }


def check_kem_vectors() -> int:
    """The seed-to-KEM-seed steps of KEM_DERIVE_V1_KAT.json. Returns the
    number of vectors held, or exits: 2 when the file is missing or pins no
    vector, 1 on a mismatch."""
    if not KEM_VECTORS.exists():
        print(f"FAIL: {KEM_VECTORS.relative_to(ad.ROOT)} is missing", file=sys.stderr)
        sys.exit(2)
    pinned = json.loads(KEM_VECTORS.read_text(encoding="utf-8")).get("vectors")
    if not pinned:
        print("FAIL: the KEM derivation file pins no vector", file=sys.stderr)
        sys.exit(2)
    for n, v in enumerate(pinned):
        seed = bytes.fromhex(v["tx_seed"])
        x25519_pk = bytes.fromhex(v["x25519_pk"])
        ml_kem_ek = bytes.fromhex(v["ml_kem_ek"])
        root = kem_root(seed)
        checks = {
            "kem_root": root.hex(),
            "recipient_fingerprint": hashlib.sha3_256(x25519_pk + ml_kem_ek).hexdigest(),
            "per_output_seed": per_output_seed(root, x25519_pk, ml_kem_ek, v["output_index"]).hex(),
        }
        for field, value in checks.items():
            if v[field] != value:
                print(
                    f"FAIL: {KEM_VECTORS.relative_to(ad.ROOT)} vector {n}: {field} is not the oracle's",
                    file=sys.stderr,
                )
                sys.exit(1)
    return len(pinned)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write the vectors file")
    args = parser.parse_args()
    ad.self_test()
    computed = vectors()
    if args.write:
        VECTORS.write_text(json.dumps(computed, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {VECTORS.relative_to(ad.ROOT)}: {len(computed['vectors'])} vectors")
        return 0
    if not VECTORS.exists():
        print(f"FAIL: {VECTORS.relative_to(ad.ROOT)} is missing", file=sys.stderr)
        return 2
    pinned = json.loads(VECTORS.read_text(encoding="utf-8"))
    if not pinned.get("vectors"):
        print("FAIL: the vectors file pins no vector", file=sys.stderr)
        return 2
    if pinned != computed:
        print("FAIL: the pinned vectors differ from the oracle's", file=sys.stderr)
        return 1
    held = check_kem_vectors()
    print(
        f"OK: {len(computed['vectors'])} transaction seed vectors; "
        f"{held} KEM derivation vectors' seed-to-KEM-seed steps"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
