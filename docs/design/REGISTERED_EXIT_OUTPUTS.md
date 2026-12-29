# Registered exit outputs: the release pays only the wallet's own outputs

**Status:** OPEN, Round 0 (posed 2026-12-24), every question RULED. The
design round for [`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7, which
Rick gave the DRS lane on 2026-12-23. STS-Q12 rules *what* this does;
this document says *how*. Rick ruled REO-Q1, REO-Q2 and REO-Q3 on
2026-12-24 (§5), and that a persona id joins once (REO-D6). No question
is open. The consensus half, the wallet half and the forged chains
are built: the JoinMarket carries the hash (REO-D1), the bond record
keeps it (REO-D2, schema 38), CEN-J38 refuses a release that does not
pay it (REO-D3), every producer builds the release ahead (REO-D4), and
Chain L, Chain M and the in-tree chains are forged with it (REO-D5).
The join-once rule's test on the store is built.

**Ground:** every code anchor was read at `dev` `27eca1d13c`. Anchors in
`shekyl-crypto-pq`'s `exit_outputs`, `archival_p` and `output` modules
are read at `dev` `50624175bc`, the merge of #2032. Where §7 and the code
disagree, the code wins, and §6 lists each place. #2032's hash has
REO-Q3's coverage, and its vectors (`ARCHIVAL_EXIT_DERIVE_V1`) are
recorded under the release's transaction seed (`OKC-Q2`).

**Identifier family:** `REO-` (registered here and in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 at birth, rule
194). `REO-D#` is a design decision, `REO-T#` an attacker objective,
`REO-Q#` a question for Rick.

## 1. What it is for

A staking service holds a persona's keys, `bond_spend_sk` included, so it
can sign the persona's release (STAKING_SERVICE.md §4.1). Without this
change the release may pay any two outputs, and the service, or whoever
holds its keys, can take the bond. With it, the join registers a 32-byte
hash of the release's two outputs as the wallet built them ahead
(STS-F17), and consensus refuses a release whose outputs do not hash to
it. The service can still release early, which pays the wallet's exit
keys. It can no longer pay anyone else.

## 2. The audit (rule 126 A2)

| Surface | Today, at `27eca1d13c` | What changes |
| --- | --- | --- |
| The post on the wire | `BondPost` and `BondPostKind::JoinMarket{bond_spend_pk, receipt_sign_pk, endpoint}`, `rust/shekyl-wire/src/transaction.rs:650-704`; write, read, validate `:707-820`; `bond_post_input_len` measures the writer `:823-864`. No version byte: the discriminants are `post_kind` and `holdings_kind`, `:101-128` | REO-D1 |
| The post's second codec | `ArchivalBondPostVin`, `rust/shekyl-archival-retention/src/bond_wire.rs:199-211`, `join_market :354`, `write :461-485`, `read_payload :493-538`; joined to the wire post by `retention_vin`, `rust/shekyl-chain-rules/src/rules/tx_bond.rs:625-681`, and `bond_post_input`, `rust/shekyl-archival-bond-builder/src/wire_input.rs:24-65` | REO-D1 |
| Length formulas | `release_input_len`, `rust/shekyl-wire/src/transaction/weight.rs:690-713`; `join_market_input_len`, `rust/shekyl-engine-core/src/engine/p_lane_fee.rs:356-378`; `PERSONA_POST_WEIGHT`, `rust/shekyl-chain-forge/executor/posts.rs:39-41` | REO-D1 |
| The record | `BondRecord`, `rust/shekyl-types/src/archival/bond.rs:321-387`; codec `rust/shekyl-store-codec/src/archival.rs:27-230`; `SCHEMA_VERSION = 36`, `rust/shekyl-chain-store/src/codec/schema_version.rs:428`; snapshot `rust/shekyl-chain-store/schemas/bond_record.snap` | REO-D2 |
| The persona's id | CEN-J11 refuses a post whose `p_canonical_id` is not the hash of its `hybrid_public_key`, `rust/shekyl-chain-rules/src/rules/tx_inputs.rs:340-369`; J13 holds that key to the input's signature, `tx_bond.rs:481-485`. The wallet derives the key from the slot alone, `derive_archival_p_identity_pk(master_seed, net, p_slot)`, `rust/shekyl-crypto-pq/src/archival_p.rs:648-657` | REO-D6 |
| Who writes the record | Only `join` inserts it, `rust/shekyl-chain-rules/src/archival/inputs.rs:62-122`, and refuses a persona that already has one (SI-19, `:79-82`). `release` `:126-177` and `reinstate` `:179-` update it in place. `RecordWriteKind` has Insert and Update and no delete, `archival/delta.rs:254-263` | REO-D2, REO-T2, REO-T5 |
| The release's judge | `judge_release(view, rule_set, arm, pqc_auths, input, locus)`, `tx_bond.rs:417-452`, reads the record, the cold-authority pin (J13) and the release terms (J16), and not the transaction. `judge_bond_post` holds `cx.tx`, `tx_bond.rs:275-318`. `judge_against` has the network, `rust/shekyl-chain-rules/src/lone.rs:273-291`, `validate.rs:794-875` | REO-D3 |
| What the judge may assume | `tx_form` runs before `tx_against`, `validate.rs:691-741`: H21 holds a release to two spends and two outputs, `rules/tx.rs:801-809`; I19 holds `extra` to one `0x06` field of `1120·n` bytes and one `0x07` field of `64·n`, every leaf point canonical, `rules/tx_extra.rs:52-89` | REO-D3 |
| The outputs' fields | Output `key`, `view_tag`, `transaction.rs:875-890`; `CtBase{enc_amounts, enc_labels, commitments}`, `:933-947`; `pqc_kem_per_output`, `pqc_leaf_entries_per_output`, `rust/shekyl-wire/src/tx_extra/mod.rs:443-467` | REO-D3 |
| The hash | `exit_outputs_hash(&NetworkId, &[AmountFreeOutput; 2])` over each output's key, view tag, amount tag byte, encrypted label, KEM ciphertext and leaf point (REO-Q3), `rust/shekyl-crypto-pq/src/exit_outputs.rs:181-184`; the label `RELEASE_EXIT_OUTPUTS`, `exit_outputs.rs:88`; `AmountFreeOutput::from_output` for a chain-side check, `exit_outputs.rs:162` | REO-D3, REO-D7 |
| Producers | Wallet join `rust/shekyl-engine-core/src/engine/stake_engine/bond.rs`; wallet release `stake_engine/release.rs`, its outputs built under the custody keys' release key in `stake_engine/bond_post_assemble.rs` (`BondSlotKey::BondSpend`); harness `rust/shekyl-harness-spender/src/persona.rs:181-311`; rules fixture `rust/shekyl-chain-rules/src/harness/fixture/archival.rs:263-293`; the forge, `rust/shekyl-chain-forge/executor/mod.rs:1231-1269`, `executor/posts.rs:241-310` | REO-D4 |
| Chains and vectors that carry a join | Chain L and Chain M (hosted, `rust/shekyl-chain-forge/chains/hosted.toml:82-128`, fetched by CI, `.github/workflows/build.yml:603`, read by `shekyl-chain-ingest`'s `chain_l` tests); the small chain and the producer plan (`plans/small.toml:60-61`, `plans/producer.toml:46-47`); the bond-post vector `rust/shekyl-chain-ingest/tests/vectors/bond-post/`; the bench corpora `block_path_bond_post_{unit,full}.corpus` | REO-D5 |

## 3. The design

**REO-D1: the JoinMarket post carries the hash.** `BondPostKind::JoinMarket`
gains `exit_outputs: ExitOutputsHash`, 32 bytes after `endpoint`, in
both codecs and every length formula. §7 says "every post of every kind
of bond"; market and complete-tree are the two holdings of the one
JoinMarket post (`transaction.rs:579-648`), and only the join writes the
record, so this is that rule and no narrower. Release and reinstate posts
carry nothing new.

**REO-D2: the record keeps it.** `BondRecord` gains `exit_outputs`,
written by `join` alone and never by an update. The codec writes it,
`SCHEMA_VERSION` goes up one, and `bond_record.snap` changes with it
(rule 142). `ExitOutputsHash` lives in `shekyl-types`, beside the record:
`shekyl-types` and `shekyl-store-codec` cannot depend on
`shekyl-crypto-pq`, which depends on `shekyl-types` (rule 118). It is
defined there: `shekyl_types::ExitOutputsHash`, a `hash32!` word at the
crate root, which `exit_outputs_hash` returns.

**REO-D3: one new rule, its own census row.** A release whose two
outputs do not hash to its record's `exit_outputs` is refused, under a
new row (CEN-J38 at this pin), after J13 and J16 so their refusals keep
their names. It is not folded into J16: a release that is on time and
pays the wrong outputs is a different failure. `judge_release` gains the
transaction and the network from `judge_bond_post`. It builds the two
`AmountFreeOutput`s from the outputs, `CtBase`'s encrypted amounts and
labels, and `extra`'s `0x06` and `0x07` fields, and refuses, never
indexes, if any is missing (rule 44), though H21 and I19 have already
held the shape on both paths. It also refuses an `extra` that carries a
second `0x06` or `0x07` field itself, without relying on I19 (Rick,
2026-12-26): a release with two leaf fields has no one set of outputs,
and the first copy matching the registration says nothing of the second.

**REO-D4: every producer builds the release ahead.** The wallet derives
the exit keys and the release key (`derive_exit_keys`,
`derive_release_tx_key_seed`, `TxKey::from_release_seed`), computes the
hash with `release_outputs_ahead` before the join, and puts it in the
post. The release is built under that same transaction key, so its
outputs are the registered ones. The harness, the rules fixture and the
forge do the same. A transaction key is a 32-byte seed (`OKC-Q2`), and
`TxKey::from_release_seed` takes the slot's
`shekyl-archival-p-release-tx-seed-v1` output as that seed.

In the wallet each of these has one owner (RULED 2026-12-26, Rick;
points 1 and 2 RULED again 2026-12-27, on the persona's two halves of
#2104). Each per-slot value has one derivation and one owner:

| Value | Owner | How it gets there |
|---|---|---|
| The exit spend and view secrets | the KeyActor alone | moved in at spawn, derived at open where the seed is borrowed (`lifecycle::assemble`) |
| The release transaction's seed | the persona's custody half (`PersonaCustodyKeys`) | already there since #2104 (`release_tx_key`) |
| The exit destination (public) | the custody half, as a carried value | set when the persona's bundle is built, from the exit keys the open derived |
| The hash, for the join and the release | not stored | a method on the custody keys, over their own release key and destination |
| The hash the wallet expects (STS-F26) | the bond watch | a public map by slot, built at open |

1. The key owner holds no seed. Every key is derived at open, where the
   seed's borrow is, and moved into its owner. The exit spend and view
   secrets never leave the KeyActor. One function names the slots: the
   KeyActor gets exit keys for the slots the bond watch covers and for
   every slot with a bundle, and each bundle takes its destination from
   that set. A bundle slot with no exit keys is a typed error at open.
2. The StakeEngine holds the destination and the release seed inside
   the persona's custody half, which is the set `STAKING_SERVICE.md` §7
   hands the service. The custody block stores the destination, so a
   restarted service can build its release. The exit keys' claim anchor
   waits for `OKC-Q1` slice 2, and then goes inside the destination's
   type.
3. The join and release handlers read them from the StakeEngine's own
   state. `AssembleBond` and `AssembleRelease` do not carry them, and the
   orchestrator never sees them.
4. `BondPostAssembleArgs` does not grow optional fields. The release's
   own transaction key is a type the caller cannot leave out.
5. The consensus rule (REO-D3) is a pure check over the chain view. It
   adds no state and keeps no second copy of the record.

The wallet checks the hash twice (STS-F26, RULED 2026-12-27 and
2026-12-28). At open it derives the hash it expects for each watched slot
(`ExpectedExitOutputs`, `engine/bond_watch.rs`). The bond watch keeps, on
each sighting row, the hash the join carried: a chain fact, so a rescan
rebuilds it and a reorg drops it with the row (rule 148; the staking
block is version 7). At each sighting and at every open the wallet
compares the two, and a join that registered other outputs is logged at
warn with its slot. Its release is not sent
(`ReleaseNotReady::JoinRegisteredOtherOutputs`), decided by
`ExitRegistration`: the sighted hash against the seed's, and a missing
derivation is its own refusal. The release also reads the record's
`exit_outputs` from the daemon's claim reply (RPC 4.28, the reply's
persona half). The dispatch asks the stake engine for the custody keys'
hash and does not send when that differs from the record
(`ReleaseNotReady::PaysUnregisteredOutputs`, the CEN-J38 mirror). The
watch's hash is not a stand-in for the custody hash. A release the node
refuses under CEN-J38 ends for the session
and is not tried again; the refusal is the node's and no chain fact, so
it is not stored, and the next open checks again. The alarm itself, the
wallet RPC view and the GUI half are the next PR's, before alpha.14
(`docs/FOLLOWUPS.md`).

**REO-D5: the chains are forged again inside this PR.** A join is 32
bytes longer, so Chain L and Chain M no longer parse under the new code.
As in #1908, which pinned Chain L at its own commit (`eed474564f`), the
chain forge lane forges both from this branch and the PR pins their new
digests. §7's "after the DRS lane's PR" becomes "from its branch". The
small chain, the producer plan, the bond-post vector and the bench
corpora are in-tree and regenerate in the PR. The shard-fill chain holds
no join (`plans/shard-fill.toml`) and parses unchanged; whether the
schema bump moves the store digest its trace carries is checked in the
build. The transaction seed (`OKC-Q2`, #2031) moved every network's
genesis, so this PR's chains are forged on that genesis, and are forged
once.

The `-v2` leaf record and the claim-key anchor (OKC-Q1) are built in
slices ([`PQ_OUTPUT_KEY_CUSTODY.md`](PQ_OUTPUT_KEY_CUSTODY.md) §12.10):
the anchors exist, and slice 2 moves the record. This PR's chains do not
wait for it. Whichever of this build and slice 2 lands second forges the
chains again, since each `0x07` record changes; the registered bytes do
not move: the hash covers the leaf point, which neither the amount nor
the anchor enters, and no other field of `AmountFreeOutput` reads either
(the amount tag byte comes from the shared secret,
`rust/shekyl-crypto-pq/src/exit_outputs.rs:99-101`).
If the exit destination carries the anchor, `release_outputs_ahead` may
take it as an input and still return the same bytes. Round 1 keeps the
anchor out of the leaf point's key and blind, and a draft that does
otherwise goes to the DRS lane first.

**REO-D6: a release key is used once (its ground RULED 2026-12-24).**
Rick ruled that a persona id joins once, for the life of the chain, and
that rejoin and any record deletion that forgets the id are REJECTED
([`V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md), "A persona
id joins once"). The release key and the exit
destination are per slot (`derive_release_tx_key_seed(master_seed, net,
p_slot)`), so two releases from one slot would carry the same output keys
and one key image. Consensus already makes a second bond under one slot
impossible. A slot has one identity key, CEN-J11 makes the persona's id
the hash of that key, and J13 makes that key sign the post, so a slot has
one id. SI-19 lets an id join once and the record is never deleted. One
release per record follows: CEN-J16 refuses a release of a record whose
total is zero, before it reads the debit (`release_pre_cooldown_guards`'
`NothingToRelease`), and `release_connect`'s `DebitZero` is the fold's
belt beneath it. So the
same outputs, R and key images cannot reach the chain twice, and the
derivation needs nothing per bond. The wallet also never reuses a slot
(SA-R-6's monotone cursor), so an honest wallet does not reach the
refusal. The rule is witnessed on the store by `shekyl-chain-ingest`'s
`a_released_persona_posts_nothing_more_and_the_next_slot_joins`: after
a release connects, the persona's second join, second release and
reinstate are each refused, the record is still there with a zero
total, and the next slot's persona joins on the same chain.

The cost is one permanent record for each persona that ever joined. A
later trim of a released record may drop everything but the id, which is
all the refusal reads. That trim is not designed or built here.

**REO-D7: the hash covers the amount-free fields (RULED 2026-12-24,
REO-Q3).** It covers each output's key, view tag, amount tag byte,
encrypted label, KEM ciphertext and the leaf point `CM` of its `0x07`
entry. The leaf point is covered because a release that keeps the keys
and publishes another leaf would leave the exit keys unable to spend
(the spend opens the leaf, not the key). The leaf point depends on
neither the amount nor the claim-key anchor, so the wallet builds it
ahead. The hash does not cover R, the commitments, the eight encrypted
amount bytes or the entry's 32-byte record. Those take the amount, which
the fee sets (STS-F17): Rick's OKC-Q1 ruling (2026-12-23, #2027) makes
the record bind it. `exit_outputs_hash` on `dev` has this coverage:
`AmountFreeOutput` carries `pqc_leaf_point` and no record.

**A release output's record binds the exit keys' anchor.** The record of
each output a release pays to the exit keys binds the anchor of the exit
keys' own claim keys (`OKC-D4`, [`PQ_OUTPUT_KEY_CUSTODY.md`](PQ_OUTPUT_KEY_CUSTODY.md)
§12.4; `derive_exit_claim_public_keys`), never the persona destination's,
so a claim on a returned bond needs keys only the wallet holds. The
staking service builds the release from the anchor the handoff gives it,
never the claim keys. The record is not covered by the registered hash
(REO-D7), so binding the anchor moves no registered byte. Whichever of
this build and OKC-Q1 slice 2 lands second binds the exit anchor (§6).

## 4. Attacker objectives (rule 126 A3)

- **REO-T1, the service pays itself.** Closed by REO-D3: any other
  output key, label, ciphertext or leaf changes the hash.
- **REO-T2, the service registers its own hash.** Before the post the
  hash is the service's to write, and that window is ruled accepted
  (STS-F26). After it, no arm writes the field again (REO-D2), so it
  cannot be replaced. The wallet's bond watch checks the posted hash and
  raises the alarm.
- **REO-T3, the service publishes the honest keys with another leaf.**
  Closed by REO-D7.
- **REO-T4, the service burns the bond.** Accepted (REO-Q1, RULED
  2026-12-24).
- **REO-T5, one release key twice.** Closed by REO-D6.
- **REO-T7, a release with the registered leaf point and another
  record.** Accepted (REO-Q3, RULED 2026-12-24). The output spends
  today and fails its claim after a break, which burns and takes
  nothing: the same class of risk as REO-Q1.
- **REO-T6, a malformed release reaches the new rule.** It is refused,
  never indexed or unwrapped (REO-D3, rule 44).

## 5. Questions, all RULED (Rick, 2026-12-24)

- **REO-Q1, a release with wrong amounts: ACCEPTED.** The hash leaves
  out the commitments and the encrypted amounts. A release that pays the
  registered outputs with a commitment the wallet cannot open, or an
  encrypted amount that does not decrypt to it, passes consensus. That
  burns the whole bond and takes none of it. It is the same class of
  risk as a slash caused by stopping, and STAKING_SERVICE.md §4.1
  records it. The wallet's bond watch raises an alarm when the release
  pays an output it cannot open.
- **REO-Q2, a release rebuilt under the same key: ACCEPTED.** Two
  commitments under one mask disclose the difference of the amounts,
  and the encrypted amount bytes, an XOR under one key stream
  (`rust/shekyl-crypto-pq/src/output.rs:619`), disclose the XOR of the
  two amounts: a few low bits of the change output's amount.
  Three reasons make that harmless, recorded beside REO-Q1 in §4.1:
  both versions spend the same inputs, so only one reaches the chain;
  the bond total and the fees are public; and both outputs belong to the
  exit keys.
- **REO-Q3, the `0x07` record under OKC-Q1: the hash covers the leaf
  point `CM`, not the record.** Raised by Crypto Audit on #2032. The
  record becomes
  `cSHAKE256("shekyl/pqc-leaf-record-v2", pk ‖ a ‖ amount ‖ r_h)`, a
  function of the amount, so the wallet cannot build it ahead. Each
  output's hashed bytes therefore leave out the 32-byte record
  (REO-D7). A release may carry the registered point with a wrong
  record: the same class of risk as REO-Q1 (REO-T7). #2032's hash has
  this coverage. How the wallet handles an output with a wrong
  record (sweep it, not refuse it) belongs to Crypto Audit's Round 1 for
  #2027, and is not part of this document.

## 6. Where §7 and the code disagree

- §7: "every post of every kind of bond". The code has one post kind
  that writes the record, JoinMarket, with two holdings (REO-D1).
- §7: "the hash of its two output keys". The hash covers every
  amount-free field, the leaf point included and the leaf record not
  (REO-D7; §7 as merged in #2032 says the same).
- §7: Chain L "after the DRS lane's PR". CI replays it, so it is forged
  from the PR's branch (REO-D5).
- §3: a release output's record binds the exit keys' anchor. A release
  pays the persona's own base today (`construct_vouts_to_base`, the
  bond-post assembly every post shares), so OKC-Q1 slice 2 binds the
  persona destination's anchor in a release's records: the anchor of what
  the output pays (ruled 2026-12-26). Whichever of this build and slice 2
  lands second binds the exit anchor
  ([`FOLLOWUPS.md`](../FOLLOWUPS.md), the registered exit outputs row).
