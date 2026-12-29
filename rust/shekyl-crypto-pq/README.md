# shekyl-crypto-pq

Post-quantum cryptographic primitives for Shekyl: ML-DSA, ML-KEM, the hybrid signatures and the
per-output PQC keys. The crate's documentation is its rustdoc (`cargo doc -p shekyl-crypto-pq`).

## Upstream

No file here is adapted from monero-oxide. The upstream watch (`rust/UPSTREAM_WATCH.toml`) maps
monero-oxide's Cypher Stack audit folder to this crate, starting where the crates forked in the
un-vendor's slice 2 start (upstream `066229801a`). Each upstream commit it lists is ported here or
recorded below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `946ec5f` (#178) | A documentation line of the guaranteed view pair drops "non-zero". | No: documentation of a type not here. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
