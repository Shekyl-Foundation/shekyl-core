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

It also writes and checks `docs/test_vectors/TX_SEED_HEDGE_V1.json`, the
hedge on a wallet's seed (`tx_seed_hedge.rs`):

    hedge_key = HKDF-SHA-512(salt = salt_for(network), ikm = master_seed)
                  .expand("shekyl/tx-seed-hedge-key-v1", 32)
    output_i  = frame("shekyl/tx-spend-intent-output-v1", network_id,
                      [payee_i, u64_le(amount_i)])
    intent    = frame("shekyl/tx-spend-intent-v1", network_id,
                      [key_image_1 ‖ … ‖ key_image_k, output_1 ‖ … ‖ output_m,
                       u64_le(fee)])
    seed      = HKDF-SHA-512(salt = hedge_key, ikm = fresh)
                  .expand("shekyl/tx-seed-hedge-v1" ‖ intent, 32)

A persona's hedge key comes from its custody seeds' wide spend seed, the
`archival_out("spend_wide", ...)` of `address_derivation_v3_oracle.py`:

    persona_hedge_key = HKDF-SHA-512(salt = salt_for(network), ikm = spend_wide)
                          .expand("shekyl/persona-tx-seed-hedge-key-v1", 32)

`frame` is `stdlib_cshake.py`'s, anchored there.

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
HEDGE_VECTORS = ad.ROOT / "docs/test_vectors/TX_SEED_HEDGE_V1.json"
KEM_VECTORS = ad.ROOT / "docs/test_vectors/KEM_DERIVE_V1_KAT.json"

LABEL_TX_SEED_KEY = b"shekyl/tx-seed-key-v1"
LABEL_TX_SEED_KEM_ROOT = b"shekyl/tx-seed-kem-root-v1"
SALT_KEM_DERIVE = b"shekyl-output-kem-v1"
LABEL_TX_SEED_HEDGE_KEY = b"shekyl/tx-seed-hedge-key-v1"
LABEL_TX_SEED_HEDGE = b"shekyl/tx-seed-hedge-v1"
LABEL_PERSONA_TX_SEED_HEDGE_KEY = b"shekyl/persona-tx-seed-hedge-key-v1"
SPEND_INTENT = b"shekyl/tx-spend-intent-v1"
SPEND_INTENT_OUTPUT = b"shekyl/tx-spend-intent-output-v1"
MASTER_SEED_LEN = 64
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


def spend_intent(net_id: bytes, key_images: list[bytes], outputs: list[tuple[bytes, int]], fee: int) -> bytes:
    """A spend's intent: the key images, each output's frame, the fee."""
    framed_outputs = b"".join(
        ad.cs.frame(SPEND_INTENT_OUTPUT, net_id, [payee, amount.to_bytes(8, "little")])
        for payee, amount in outputs
    )
    return ad.cs.frame(SPEND_INTENT, net_id, [b"".join(key_images), framed_outputs, fee.to_bytes(8, "little")])


def hedged_seed(hedge_key: bytes, fresh: bytes, intent: bytes) -> bytes:
    return ad.hkdf512(hedge_key, fresh, LABEL_TX_SEED_HEDGE + intent, SEED_LEN)


# The hedge fixture: a master seed per case and network, the spend it
# builds and the OS's draw. Two cases share a draw and differ in one key
# image, the repeated-draw case the hedge exists for; one pays a payee the
# size of an address's KEM key; one spends a single input at fee zero.
HEDGE_CASES = [
    ("regtest", pattern(MASTER_SEED_LEN, 1, 1), [pattern(32, 3, 5), pattern(32, 4, 7)],
     [(pattern(40, 9, 1), 5), (pattern(40, 10, 3), 6)], 9, bytes(SEED_LEN)),
    ("regtest", pattern(MASTER_SEED_LEN, 1, 1), [pattern(32, 3, 5), pattern(32, 5, 7)],
     [(pattern(40, 9, 1), 5), (pattern(40, 10, 3), 6)], 9, bytes(SEED_LEN)),
    ("testnet", pattern(MASTER_SEED_LEN, 200, 3), [pattern(32, 0, 1)],
     [(pattern(1289, 7, 5), 2**64 - 1), (pattern(33, 0, 0), 1)], 0, bytes([0xFF]) * SEED_LEN),
    ("mainnet", pattern(MASTER_SEED_LEN, 77, 11), [pattern(32, i, 3) for i in range(4)],
     [(pattern(1289, 1, 1), 1000), (pattern(1289, 2, 1), 2000), (pattern(1289, 3, 1), 3000)],
     123456, bytes(range(SEED_LEN))),
]


# Persona hedge keys: one master seed at two slots on one network (two
# keys), and one slot on another network.
PERSONA_CASES = [
    ("regtest", pattern(MASTER_SEED_LEN, 1, 1), 0),
    ("regtest", pattern(MASTER_SEED_LEN, 1, 1), 1),
    ("mainnet", pattern(MASTER_SEED_LEN, 77, 11), 4294967295),
]


def persona_vectors() -> list:
    out = []
    for network, master, slot in PERSONA_CASES:
        spend_wide = ad.archival_out("spend_wide", master, network, slot)
        key = ad.hkdf512(ad.salt_for(network), spend_wide, LABEL_PERSONA_TX_SEED_HEDGE_KEY, 32)
        out.append(
            {
                "network": network,
                "master_seed_hex": master.hex(),
                "p_slot": slot,
                "spend_wide_hex": spend_wide.hex(),
                "hedge_key_hex": key.hex(),
            }
        )
    if out[0]["hedge_key_hex"] == out[1]["hedge_key_hex"]:
        raise SystemExit("FAIL: two slots give one persona hedge key")
    return out


def hedge_vectors() -> dict:
    out = []
    for network, master, images, outputs, fee, fresh in HEDGE_CASES:
        key = ad.hkdf512(ad.salt_for(network), master, LABEL_TX_SEED_HEDGE_KEY, 32)
        net_id = ad.cs.network_id(network)
        intent = spend_intent(net_id, images, outputs, fee)
        out.append(
            {
                "network": network,
                "master_seed_hex": master.hex(),
                "hedge_key_hex": key.hex(),
                "network_id_hex": net_id.hex(),
                "key_images_hex": [image.hex() for image in images],
                "outputs": [{"payee_hex": payee.hex(), "amount": amount} for payee, amount in outputs],
                "fee": fee,
                "intent_hex": intent.hex(),
                "fresh_hex": fresh.hex(),
                "seed_hex": hedged_seed(key, fresh, intent).hex(),
            }
        )
    # The repeated draw (rule 47: the file must be able to tell).
    if out[0]["fresh_hex"] != out[1]["fresh_hex"] or out[0]["seed_hex"] == out[1]["seed_hex"]:
        raise SystemExit("FAIL: the repeated-draw cases do not show two seeds from one draw")
    return {
        "description": (
            "The hedge on a wallet's transaction seed: the hedge key from a master seed, "
            "a spend's intent, and the seed the hedge gives from the OS's draw. The first "
            "two vectors share a draw and differ in one key image. Written by "
            "scripts/kat/tx_seed_oracle.py; checked by shekyl-crypto-pq's tx_seed_hedge.rs "
            "(the_hedge_matches_the_oracle). persona_vectors are a persona's hedge key from "
            "its custody seeds' wide spend seed, checked by archival_p_halves_tests.rs "
            "(a_persona_hedge_key_matches_the_oracle)."
        ),
        "vectors": out,
        "persona_vectors": persona_vectors(),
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
    ad.cs.anchor()
    computed = vectors()
    hedged = hedge_vectors()
    if args.write:
        VECTORS.write_text(json.dumps(computed, indent=2) + "\n", encoding="utf-8")
        HEDGE_VECTORS.write_text(json.dumps(hedged, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {VECTORS.relative_to(ad.ROOT)}: {len(computed['vectors'])} vectors")
        print(f"wrote {HEDGE_VECTORS.relative_to(ad.ROOT)}: {len(hedged['vectors'])} vectors")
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
    if not HEDGE_VECTORS.exists():
        print(f"FAIL: {HEDGE_VECTORS.relative_to(ad.ROOT)} is missing", file=sys.stderr)
        return 2
    pinned_hedge = json.loads(HEDGE_VECTORS.read_text(encoding="utf-8"))
    if not pinned_hedge.get("vectors"):
        print("FAIL: the hedge vectors file pins no vector", file=sys.stderr)
        return 2
    if pinned_hedge != hedged:
        print("FAIL: the pinned hedge vectors differ from the oracle's", file=sys.stderr)
        return 1
    held = check_kem_vectors()
    print(
        f"OK: {len(computed['vectors'])} transaction seed vectors; "
        f"{len(hedged['vectors'])} hedge vectors; "
        f"{held} KEM derivation vectors' seed-to-KEM-seed steps"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
