# Genesis Allocations

The complete, verifiable record of what genesis creates on each Shekyl
network: who receives it, how much, and how to rebuild the exact bytes
pinned in the source. This document fulfils the commitment made in
[`GENESIS_TRANSPARENCY.md`](GENESIS_TRANSPARENCY.md) §5.

Every figure here is checkable against the repository — nothing below is a
claim you have to take on trust. See [Reproducing genesis](#3-reproducing-genesis).

---

## 1. Summary

| | |
|---|---|
| Recipients per network | 11: five founders and six Foundation seed nodes (regtest: five test wallets) |
| Founder allocation each | 20,000 SKL (`20,000,000,000,000` atomic) |
| Seed-node allocation each | 60 SKL (`60,000,000,000` atomic) on mainnet, stagenet and testnet |
| Total at genesis | 100,360 SKL on mainnet, stagenet and testnet (`100,360,000,000,000` atomic); regtest 100,000 SKL (`100,000,000,000,000` atomic) |
| Share of the 2^32 supply ceiling | 0.002337% on mainnet, stagenet and testnet |
| Foundation allocation | the seed nodes' 360 SKL on mainnet, stagenet and testnet, for their archival bonds; nothing else |
| Premine beyond the above | none |

Amounts are in **SKL**, the abbreviation for the coin; its name is Shekyl.
Genesis is the only block whose contents are not earned
by proof of work, and it is deliberately small and public. The five founder
allocations are identical; there is no tiered or preferential distribution
among them. Each Foundation seed node on mainnet, stagenet and testnet receives 60 SKL so that it can post
a CompleteTree archival bond from its first blocks: a daemon discards a
shard's transaction bodies two epochs after the shard closes, and the
chain's earliest history survives only if an archival server holds it from
the start (`GENESIS_TRANSPARENCY.md` §5). On mainnet, stagenet and testnet,
the remaining 99.997663% of all SKL that will ever exist must be mined.

Genesis outputs carry **cleartext amounts** (CT type Null) — unlike every
later transaction, they are not confidential. That is intentional: the
founding allocation is auditable by anyone, forever. Once spent, these
outputs receive exactly the same FCMP++ membership privacy as any other
output; the transparency is scoped to the allocation itself.

## 2. Allocations

Every network's genesis is built the same way (`NETWORK_IDENTITY.md`
NI-R4): one output for each recipient its file lists, at the amount the
file gives (the file is the allocation; the tool checks the network, the
addresses, the sum, and the transaction's 16-output ceiling, and sets no
count or amount of its own), the transaction key derived from the network's
name and its recipients, and the block header with the network's mint time
and nonce 0 (NI-R18). A ceremony that writes one cohort into that file
(`geblock gen-wallets`) runs the same sum, and the 1-to-16 count, before it
draws a seed or creates a directory. The pins live in the network table,
`rust/shekyl-network/genesis/<network>.tx.hex`, `<network>.timestamp` and
`<network>.hash`.

### mainnet

Source of truth: [`config/genesis_recipients.mainnet.json`](../config/genesis_recipients.mainnet.json)

**Provisional.** These addresses are derived under the current wallet
derivation from the seeds the custodians hold (`geblock rederive`). At the
genesis ceremony each custodian confirms their own address and mainnet is
minted again, and this table and the pin move with it (NI-R11;
`docs/FOLLOWUPS.md`). The genesis below is not the one mainnet launches
with.

| # | Label | Amount | Address |
|---|---|---|---|
| 1 | Founder allocation 1 | 20,000 SKL | `shekyl1qycgwpz9h…eh4tnsm5ndd3` |
| 2 | Founder allocation 2 | 20,000 SKL | `shekyl1q950fy6py…4udwls0q882w` |
| 3 | Founder allocation 3 | 20,000 SKL | `shekyl1q8ef7krzs…28ullsynf0pa` |
| 4 | Founder allocation 4 | 20,000 SKL | `shekyl1qx4d333xv…yl8kes4rpvjk` |
| 5 | Founder allocation 5 | 20,000 SKL | `shekyl1qywezyttw…9m92xsmu9xfg` |
| 6 | Foundation seed node, Australia | 60 SKL | `shekyl1q8ul5rzve…u9qzkqrxvg9s` |
| 7 | Foundation seed node, Brazil | 60 SKL | `shekyl1qyfp4s3px…epkfsqpqd4ug` |
| 8 | Foundation seed node, EU | 60 SKL | `shekyl1qxhkhgdhn…vgfz7qeh5mkc` |
| 9 | Foundation seed node, Japan | 60 SKL | `shekyl1qykskk0m7…mnwpkqlxt0vd` |
| 10 | Foundation seed node, US-East | 60 SKL | `shekyl1qxw0qc6lc…p0tf5qqr0w3m` |
| 11 | Foundation seed node, US-West | 60 SKL | `shekyl1q999awvyh…42lamsl9daua` |

Genesis identity:

```text
tx hash        26a731da2b84109f2b84ba3a1a32939838019e68dda73781fd9524a9a2873cc8
minted         1796866523 (2026-12-10 01:35:23 UTC)
block id       bedfe3b4b26f04623b4a62c98da1362a7736c6d528225f3f3cb8948f01d705ae
```

### stagenet

Source of truth: [`config/genesis_recipients.stagenet.json`](../config/genesis_recipients.stagenet.json)

| # | Label | Amount | Address |
|---|---|---|---|
| 1 | Founder allocation 1 | 20,000 SKL | `sshekyl1qyfcskvl…k7r4lqmna0wy` |
| 2 | Founder allocation 2 | 20,000 SKL | `sshekyl1q834vknk…cnyujq9hpd72` |
| 3 | Founder allocation 3 | 20,000 SKL | `sshekyl1qywmgzk8…vjc9eq945auw` |
| 4 | Founder allocation 4 | 20,000 SKL | `sshekyl1q8rk2wxf…mda6lqqt2rn4` |
| 5 | Founder allocation 5 | 20,000 SKL | `sshekyl1qxwz8w4h…qtthdq0qv0st` |
| 6 | Foundation seed node, Australia | 60 SKL | `sshekyl1q8q20ptt…74ymvs0pquur` |
| 7 | Foundation seed node, Brazil | 60 SKL | `sshekyl1qyg03vdn…su24cq3dkgh7` |
| 8 | Foundation seed node, EU | 60 SKL | `sshekyl1q90svpqp…v20u4qtu99vg` |
| 9 | Foundation seed node, Japan | 60 SKL | `sshekyl1qxf8cprf…fjwpqsls3ffj` |
| 10 | Foundation seed node, US-East | 60 SKL | `sshekyl1q9ma9csu…gl85nqq6jc9s` |
| 11 | Foundation seed node, US-West | 60 SKL | `sshekyl1q8759fmt…dgh0zs73ljyc` |

Genesis identity:

```text
tx hash        0b3bfe1f6cc1820c491f3e1781f2c00ab6011d0bb358c52c058f0b65e4dbc926
minted         1796866523 (2026-12-10 01:35:23 UTC)
block id       ad6d828326050df0ba9d4140840359aa6001cf36a345147459d63a5edbf8db83
```

### testnet

Source of truth: [`config/genesis_recipients.testnet.json`](../config/genesis_recipients.testnet.json)

| # | Label | Amount | Address |
|---|---|---|---|
| 1 | Developer 1 | 20,000 SKL | `tshekyl1qylh4dak…av8rvsxypdv0` |
| 2 | Developer 2 | 20,000 SKL | `tshekyl1qyqsj9em…qpv7ns64wtly` |
| 3 | Developer 3 | 20,000 SKL | `tshekyl1q9hqaurw…9u556su2pkz4` |
| 4 | Developer 4 | 20,000 SKL | `tshekyl1q8nx0z5w…5qv65qz3u27m` |
| 5 | Developer 5 | 20,000 SKL | `tshekyl1qxgvt06s…383jmsmk4cue` |
| 6 | Foundation seed node, Australia | 60 SKL | `tshekyl1qy47zpq3…dyaqrq4gelgw` |
| 7 | Foundation seed node, Brazil | 60 SKL | `tshekyl1qxpr7dl8…87cv0scl98rn` |
| 8 | Foundation seed node, EU | 60 SKL | `tshekyl1q8dsa2u0…5s9fkqdtsm3u` |
| 9 | Foundation seed node, Japan | 60 SKL | `tshekyl1qyzy44f4…g0ekcqxnyqmf` |
| 10 | Foundation seed node, US-East | 60 SKL | `tshekyl1q8ttuyh6…8vdzksjgl374` |
| 11 | Foundation seed node, US-West | 60 SKL | `tshekyl1qx6vmrt2…20sxnscjqtea` |

Genesis identity:

```text
tx hash        44f4c2fbd24bbe58662883c7bb8d6f8b5ec32858b24754631d5e0f7ce7aed198
minted         1796866523 (2026-12-10 01:35:23 UTC)
block id       3a68e00d16d103702ea658aa63edcb7c4da64e4bf87dd0c3d05073f3179a286e
```

### regtest

Source of truth: [`config/genesis_recipients.regtest.json`](../config/genesis_recipients.regtest.json)

Regtest's recipients are test wallets whose seeds are published in the
repository (`REGTEST_GENESIS_SEEDS`, `rust/shekyl-genesis-tool/src/table.rs`)
so a regtest harness can spend its genesis outputs. They hold nothing of
value and exist on no other network.

| # | Label | Amount | Address |
|---|---|---|---|
| 1 | Regtest test wallet 1 | 20,000 SKL | `rshekyl1q8kzj2s4…5k2f2svnjpx9` |
| 2 | Regtest test wallet 2 | 20,000 SKL | `rshekyl1q82e75az…h4vsksw663vd` |
| 3 | Regtest test wallet 3 | 20,000 SKL | `rshekyl1qytj4xn0…fsl4cq74lrau` |
| 4 | Regtest test wallet 4 | 20,000 SKL | `rshekyl1q97w3w35…sdtfxs03n8wc` |
| 5 | Regtest test wallet 5 | 20,000 SKL | `rshekyl1q8es9vja…8v86zsvcw5xy` |

Genesis identity:

```text
tx hash        9b2438d706ee7085f67e2d954d8f87fb27121ffb07c07a19e9363d656cbf1153
minted         1794760828 (2026-11-15 16:40:28 UTC)
block id       14d750a3e6c51abfb83ada68a1ac32207137d5c21864b98d0eeb9a3e16feb8a8
```

Addresses are truncated above for readability only — the full strings are
in the linked JSON files, which are the bytes genesis actually commits to.
Each address is a three-segment Bech32m string
(`<classical>/<ML-KEM part A>/<ML-KEM part B>`) carrying the hybrid
post-quantum key material Shekyl requires from genesis.

## 3. Reproducing genesis

The genesis transaction key is **derived deterministically from the
network's name and its recipients file**, so every pinned genesis is
reproducible by anyone — you do not have to trust that the published
addresses are the ones actually paid. From a checkout at the commit that
pins this genesis:

```bash
cd rust
cargo run -p shekyl-genesis-tool --bin geblock -- verify
cargo run -p shekyl-genesis-tool --bin geblock -- build --network mainnet > /dev/null
```

`verify` rebuilds all four networks from the committed recipients files at
each network's recorded mint time and byte-compares each transaction, mint
time and block hash against the network table's pins; `build` prints the transaction hash to check against the tables
above. CI runs the same comparison on every change
(`rust/shekyl-genesis-tool/tests/genesis_table.rs`), which also recomputes
each pinned coinbase's transaction key from the network's name, so the
pins, the names and the published recipients cannot drift apart unnoticed.

### Why the transaction key is public

Genesis publishes its amounts and its recipients by design, so a genesis
transaction key protects nothing: its jobs — amount privacy and recipient
unlinkability — are deliberately absent at height 0. It also cannot spend:
moving these funds requires the recipients' secret spend keys and an FCMP++
membership proof. Deriving it publicly therefore discloses nothing this
document does not already state, and buys full reproducibility of the
founding block.

Derivation (`R` written by `rust/shekyl-genesis-tool/src/txkey.rs`; the
frame and the reduction are `shekyl_crypto_pq::TxKey::from_genesis_seed`,
`rust/shekyl-crypto-pq/src/tx_key.rs`):

```text
R = varint(n_recipients)
    ‖ for each recipient, in file order:
        spend_pk(32) ‖ view_pk(32)
        ‖ varint(len(ek)) ‖ ek              ML-KEM-768 encap key
        ‖ amount_atomic as u64 little-endian

seed      = frame("shekyl/genesis-tx-seed-v1", name_id, [R])   32 bytes
tx_secret = wide_reduce(HKDF-SHA-512(no salt, seed)
              .expand("shekyl/tx-seed-key-v1", 64))            mod ℓ
tx_pub    = tx_secret · G                   (the tx_extra 0x01 field)
kem_root  = HKDF-SHA-512(no salt, seed)
              .expand("shekyl/tx-seed-kem-root-v1", 32)
```

`frame` is the signing envelope's: cSHAKE256 under the customization,
over the 16-byte binding and then each field behind its u64
little-endian length. The binding is the network's `name_id`, derived
from its name (`shekyl/network-name-v1`), the value every key derivation
is salted with. This is how genesis commits to the network's name
(NI-R12): the same recipients under another name give another key, so
another transaction and another block.

## 4. Key custody

Testnet's and stagenet's recipient wallets were generated on 2026-11-04,
under the derivation salt `name_id ‖ shekyl-master-derive-v3`, with fresh
operating-system entropy (`geblock gen-wallets`), one 32-byte
seed per wallet, written once as its 24 BIP-39 words to custody files
outside any repository. The ceremony checks that the cohort is one genesis
can pay before any seed is drawn, and every address is decoded back for
its network before it is written. Mainnet's custodians generate theirs the same way at
the genesis ceremony. The six Foundation seed nodes' wallets, one per seed
node on each of mainnet, stagenet and testnet, were generated on 2026-12-09;
the Foundation holds their seeds offline, and each seed node's wallet posts
its CompleteTree bond. No component of the Shekyl stack can re-export a seed
after creation.

Only public addresses appear in this repository. Seed material for
mainnet, stagenet and testnet has never been committed to any repository
and is held offline. Regtest's seeds are the exception, published on
purpose (§2).

## 5. Change policy

Genesis is frozen at launch: after the first block is mined on a network,
its allocations cannot change. Before launch, any change to this table
means regenerating the genesis transaction and re-pinning every derived
artifact together: `geblock mint --network <name>` stamps the network's
mint time from the clock and writes the network table's pins (`geblock pin`
rewrites them under the recorded times and never reads the clock), and the
procedure is `shekyl-dev/docs/GENESIS_WALKTHROUGH.md`. The header carries
the mint time, never zero, and nonce 0 on every network (NI-R18, NI-Q1). The network id is not a constant beside the chain:
it is the first 16 bytes of
`cSHAKE256(S = "shekyl/p2p-network-id-v1", X = genesis_block_hash)`, so
regenerating the genesis transaction rotates it. There is no id byte to
leave untouched.
