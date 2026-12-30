# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Independent oracle for the sealing of the sent transactions' keys.

`docs/test_vectors/TX_KEY_STORE_V1.json` pins what `shekyl-crypto-pq`'s
`tx_key_store.rs` computes, as `WALLET_FILE_FORMAT_V1.md` section 3.1 states
it. From the 64-byte master seed, under salt_for(network):

    seal_key   = HKDF-SHA-512(salt_for(net), master_seed, "shekyl/tx-key-store-seal-key-v1", 32)
    lookup_key = HKDF-SHA-512(salt_for(net), master_seed, "shekyl/tx-key-store-lookup-key-v1", 32)

and for one record of transaction `txid` in the file bound by `binding`:

    lookup_tag = cSHAKE256(lookup_key || txid, 32, S = "shekyl/tx-key-store-lookup-tag-v1")
    sealed     = XChaCha20-Poly1305(seal_key, nonce, seed,
                                    aad = "SHEKYLTK" || txid || binding || record_version)
    header     = XChaCha20-Poly1305(seal_key, header_nonce, "",
                                    aad = "SHEKYLTK" || file_version || binding)

The labels are written out here from the design text, never parsed out of the
Rust source. HKDF and salt_for are `address_derivation_v3_oracle.py`'s and
cSHAKE256 is `stdlib_cshake.py`'s, each anchored before use. ChaCha20,
Poly1305 and HChaCha20 are below, anchored to RFC 8439 section 2.8.2's AEAD
vector and the XChaCha draft's HChaCha20 vector (draft-irtf-cfrg-xchacha
section 2.2.1).

Exit 0 when every vector holds, 1 on a mismatch, 2 when the file is missing
or pins no vector (rule 47). Run with `python3 -I`; stdlib only. With
`--write`, writes the vectors file from the fixed inputs below instead.

Usage: python3 -I scripts/kat/tx_key_store_oracle.py [--write]
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import struct
import sys

_HERE = pathlib.Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ad = _load("address_derivation_v3_oracle")
cs = _load("stdlib_cshake")

VECTORS = ad.ROOT / "docs/test_vectors/TX_KEY_STORE_V1.json"

SEAL_KEY_INFO = b"shekyl/tx-key-store-seal-key-v1"
LOOKUP_KEY_INFO = b"shekyl/tx-key-store-lookup-key-v1"
LOOKUP_TAG_DOMAIN = b"shekyl/tx-key-store-lookup-tag-v1"
MAGIC = b"SHEKYLTK"
FILE_VERSION = 1
RECORD_VERSION = 1

# --- ChaCha20, Poly1305, HChaCha20 (RFC 8439; draft-irtf-cfrg-xchacha) ------

_MASK = 0xFFFFFFFF


def _rotl(v: int, c: int) -> int:
    return ((v << c) & _MASK) | (v >> (32 - c))


def _quarter(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _MASK
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _MASK
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK
    s[b] = _rotl(s[b] ^ s[c], 7)


def _rounds(s: list[int]) -> None:
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)


_SIGMA = struct.unpack("<4I", b"expand 32-byte k")


def _block(key: bytes, counter: int, nonce: bytes) -> bytes:
    init = list(_SIGMA) + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    s = init[:]
    _rounds(s)
    return struct.pack("<16I", *[(x + y) & _MASK for x, y in zip(s, init)])


def _chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i : i + 64], ks))
    return bytes(out)


def _poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i : i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"\x00" * (-len(b) % 16)


def aead_seal(key: bytes, nonce12: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """RFC 8439 ChaCha20-Poly1305: ciphertext || tag."""
    otk = _block(key, 0, nonce12)[:32]
    ct = _chacha20(key, 1, nonce12, plaintext)
    mac = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305(otk, mac)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    s = list(_SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    _rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xaead_seal(key: bytes, nonce24: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """XChaCha20-Poly1305: the subkey of the nonce's first 16 bytes, then
    ChaCha20-Poly1305 under 4 zero bytes and the nonce's last 8."""
    return aead_seal(hchacha20(key, nonce24[:16]), b"\x00" * 4 + nonce24[16:], plaintext, aad)


def anchor_aead() -> None:
    # RFC 8439 section 2.8.2.
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    out = aead_seal(key, nonce, pt, aad)
    if out[-16:].hex() != "1ae10b594f09e26a7e902ecbd0600691":
        sys.exit("ChaCha20-Poly1305 disagrees with RFC 8439's section 2.8.2 tag")
    if out[:16].hex() != "d31a8d34648e60db7b86afbc53ef7ec2":
        sys.exit("ChaCha20 disagrees with RFC 8439's section 2.8.2 ciphertext")
    # draft-irtf-cfrg-xchacha section 2.2.1.
    sub = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    if sub.hex() != "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc":
        sys.exit("HChaCha20 disagrees with the XChaCha draft's section 2.2.1 vector")


# --- the store --------------------------------------------------------------


def compute(net: str, master_seed: bytes, txid: bytes, binding: bytes, seed: bytes,
            nonce: bytes, header_nonce: bytes) -> dict:
    salt = ad.salt_for(net)
    seal_key = ad.hkdf512(salt, master_seed, SEAL_KEY_INFO, 32)
    lookup_key = ad.hkdf512(salt, master_seed, LOOKUP_KEY_INFO, 32)
    tag = cs.cshake256(lookup_key + txid, 32, s=LOOKUP_TAG_DOMAIN)
    sealed = xaead_seal(seal_key, nonce, seed, MAGIC + txid + binding + bytes([RECORD_VERSION]))
    header = xaead_seal(seal_key, header_nonce, b"", MAGIC + bytes([FILE_VERSION]) + binding)
    return {
        "network": net,
        "master_seed_hex": master_seed.hex(),
        "txid_hex": txid.hex(),
        "binding_hex": binding.hex(),
        "seed_hex": seed.hex(),
        "nonce_hex": nonce.hex(),
        "header_nonce_hex": header_nonce.hex(),
        "seal_key_hex": seal_key.hex(),
        "lookup_key_hex": lookup_key.hex(),
        "lookup_tag_hex": tag.hex(),
        "sealed_hex": sealed.hex(),
        "header_tag_hex": header.hex(),
    }


INPUT_FIELDS = ("master_seed_hex", "txid_hex", "binding_hex", "seed_hex", "nonce_hex", "header_nonce_hex")
LENGTHS = {"master_seed_hex": 64, "txid_hex": 32, "binding_hex": 16, "seed_hex": 32,
           "nonce_hex": 24, "header_nonce_hex": 24}


def fixed_inputs() -> list[tuple]:
    out = []
    for i, net in enumerate(ad.NETWORKS):
        b = i + 1
        out.append((
            net,
            bytes((b * 7 + j) & 0xFF for j in range(64)),
            bytes((b * 11 + 3 * j) & 0xFF for j in range(32)),
            bytes((b * 13 + 5 * j) & 0xFF for j in range(16)),
            bytes((b * 17 + 7 * j) & 0xFF for j in range(32)),
            bytes((b * 19 + 9 * j) & 0xFF for j in range(24)),
            bytes((b * 23 + 11 * j) & 0xFF for j in range(24)),
        ))
    return out


def check(v: dict, n: int) -> list[str]:
    for f in INPUT_FIELDS:
        if len(bytes.fromhex(v[f])) != LENGTHS[f]:
            return [f"vector {n}: {f} has the wrong length"]
    want = compute(v["network"], *(bytes.fromhex(v[f]) for f in INPUT_FIELDS))
    return [f"vector {n}: {k} is not the oracle's" for k in want if v.get(k) != want[k]]


def main() -> int:
    ad.self_test()
    cs.anchor()
    anchor_aead()
    if "--write" in sys.argv[1:]:
        doc = {
            "description": "The sealing of the sent transactions' keys (WALLET_FILE_FORMAT_V1.md section 3.1): "
            "the two held keys, a record's lookup tag and sealed key, and the header check. "
            "Checked by scripts/kat/tx_key_store_oracle.py and rust/shekyl-crypto-pq/tests/kat_tx_key_store_v1.rs.",
            "vectors": [compute(*inputs) for inputs in fixed_inputs()],
        }
        VECTORS.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {VECTORS.relative_to(ad.ROOT)}")
        return 0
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
    print(f"OK: {len(pinned)} tx-key store vectors across {len(networks)} networks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
