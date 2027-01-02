# Staking service: persona keys in their own service

**Status:** OPEN, Round 1 (posed 2026-12-23; Rick's rulings of 2026-12-23,
2026-12-24, 2026-12-25, 2026-12-26 and 2027-01-02 recorded). A public design round. Sixteen of its eighteen
questions are ruled (§5); STS-Q3 is open, and of STS-Q11 the binary's
name is ruled and its words are open. §7, the registered exit
outputs, is the DRS lane's starting brief and is not ruled, and §8, the
build order, is proposed and not ruled. Of §8, slices 1 and 3 are built
(the derivations and the hash in `shekyl-crypto-pq`; the channel server
and its HTTP loop), of slice 4 the onion-key test and its first PR, and
of slice 5 the two processes. Nothing else is built.

**Ground:** every code anchor below was verified at `dev` `69a77dece2`,
except in STS-F18, STS-F21, STS-F28 and STS-F29, which state their own. Where a brief and
the code disagree, the code wins, and §6 lists each place.

**Identifier families:** `STS-F1…STS-Fn` (findings) and `STS-Q1…STS-Qn`
(questions), registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md)
§2 at birth. The two prefixes were checked distinct from each other and
from every registered family (`check_index_prefix_uniqueness.py`).

**What this round replaces:** the wallet as staker. SWR-Q3's downgrade
and SWR-Q5 in [`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md) are
superseded (STS-Q1, STS-Q8), and so is the macOS and Windows per-user
work of SWR-Q1 (STS-Q2).

## 1. The problem

Staking today runs inside the Principal's wallet. A persona serves, posts
and claims only while that wallet is open, so an unattended staker is an
unattended open wallet. Three things follow.

1. **The password file is the whole wallet.** An unattended staking wallet
   opens from `wallet-password-file` (SWR-Q2), and that open decrypts the
   seed. SWR-Q3's downgrade would drop the Principal's spend key from
   memory after the open. The wallet must still restart with nobody
   present, so the key is one restart away from whoever holds the host.
   Closing that needs a second secret at rest that opens only persona
   keys. That is a staking service's keystore, built inside the wallet.
2. **The wallet cannot be a system service.** SWR-F3 records the ruling:
   per-user custody. So on macOS and Windows staking stops at logout, and
   missed serving counts toward a slash. On Windows the wallet gets a
   per-user scheduled task, the mechanism rejected for the daemon on
   2026-10-08 ([`RPC_CHANNEL.md`](RPC_CHANNEL.md) §12, under RT-16).
3. **The staking wallet holds the wallet file's lock.** The lock is taken
   on the keys file at open and held while the wallet is open
   (`rust/shekyl-engine-file/src/lock.rs:250`). A graphical wallet cannot
   open the wallet the staking server has open.

## 2. Findings — STS-F1 to STS-F29

STS-F15, STS-F16 and STS-F29 are measurements, dated in their own lines, and
STS-F25 is read from the platforms' own documentation. Every other
finding was read at the ground. Paths under `engine/` are in
`rust/shekyl-engine-core/src/engine/`.

- **STS-F1 — a persona's keys come from the seed per slot, under their own
  labels.** Each key is HKDF-SHA-512 output over the master seed with
  `info = LABEL ‖ 0x00 ‖ p_slot` (`rust/shekyl-crypto-pq/src/archival_p.rs:29`,
  `p_info` at `rust/shekyl-crypto-pq/src/archival_p.rs:221`). The labels are
  the persona's own (`rust/shekyl-crypto-pq/src/archival_p.rs:158` to `:212`);
  none is a Principal label. A slot's bundle
  (`ArchivalPKeys`, `rust/shekyl-crypto-pq/src/archival_p.rs:507`) therefore
  reveals nothing of the Principal's keys or of another slot's.
- **STS-F2 — what each persona transaction signs with.** A persona coin is
  spent with `x = ho + b`, where `b` is the persona's spend key and `ho`
  is recovered with its view key and its ML-KEM decapsulation key
  (`derive_p_source_secrets_bundle`, `engine/stake_engine/helpers.rs:281`).
  So every row that spends a coin needs all three payment keys.

  | Transaction | Key in its archival slot | Persona coins spent | Anchor |
  | --- | --- | --- | --- |
  | Bond post | identity (`hybrid_sign_sk`) | 1, the output the funding paid | `engine/stake_engine/bond.rs:179`, `engine/bond_funding_selection.rs:18` |
  | Claim | identity, twice, and the backing coin's per-output key | 2 (`PERSONA_SPENDS`) | `engine/stake_engine/claim.rs:406`, `:556`, `:386`, `:287` |
  | Release | `bond_spend_sk` | 2 | `engine/stake_engine/release.rs:406`, `:227` |
  | Exit drain | none: it is transfer-shaped | 2 | `engine/drain_assembly.rs:283`, `:361` |
  | Serving receipt | receipt key (not a transaction) | 0 | `engine/stake_engine/types.rs:191` |
  | Onion service | the onion keypair, handed to Tor | 0 | `engine/stake_engine/persona.rs:254` |

  `PERSONA_SPENDS` is `rust/shekyl-archival-retention/src/persona_shape.rs:27`.
- **STS-F3 — two things cross between Principal and persona.** The
  release pays the persona's own keys: "These outputs return to P's OWN
  base address — never the principal" (`engine/stake_engine/release.rs:339`).
  The drain pays the Principal's three public keys (`DrainDestination`,
  `engine/drain_assembly.rs:174`), resolved engine-side from the wallet's
  primary address and never supplied by a caller
  (`engine/drain_dispatch.rs:284`, `:299`). The funding in and the drain
  out are the only crossings.
- **STS-F4 — the stake engine is already an actor that holds persona
  bundles and not the seed.** `StakeEngine` owns the held personas, "**not**
  the master seed" (`engine/stake_engine/actor.rs:36`, `held` at `:45`).
  The persona scan runs on its own loop
  ([`ENGINE_CADENCE_DRIVER.md`](ENGINE_CADENCE_DRIVER.md) §6).
  `StakeServices` (`engine/stake_services.rs:137`) lists what the actor
  reaches outside itself, but only "to gather and fund a stake"
  (`engine/stake_services.rs:6`). The post at its due, the claims, the
  release and the drain are still driven from `Engine`, and they reach
  more: the node, to submit and to read the claim source
  (`engine/claim_orchestrator.rs:301`); the wallet's curve tree, for
  membership paths (`engine/bond_due.rs:369`); the persona lane's fee
  pricing (`engine/p_lane_fee.rs`); the pending-post store and the persona
  scan's state, both sealed in the wallet's own files
  (`WalletFilePendingSealStore`, `engine/pscan/pending_file.rs:121`); the
  body store (STS-F13); and the wallet's primary address, for the drain
  (`engine/drain_dispatch.rs:284`). A service needs each of these or its
  own equivalent. The list is longer than the trait, and this reading does
  not claim it is complete.
- **STS-F5 — operations absent from a wallet kind's type: ruled, built
  in the ledger, not yet in the engine.** `EngineSignerKind`
  (`engine/signer.rs:84`) parameterizes the engine. Multisig ruling R-31
  binds engine operations to the signer kind (index row for `R-1…R-37`),
  and the group ledger has that form: staking is "absent from the type,
  not empty in it" (`rust/shekyl-engine-state/src/group_ledger.rs:601`).
  The engine does not have it yet. Only open and assemble are bound to a
  kind (`engine/lifecycle/open.rs:29`, `engine/lifecycle/assemble.rs:32`);
  the stake facade, the send path and the due and drain paths are generic
  over every kind (for one, `engine/stake_facade.rs:56`). So "send and
  fund do not exist on the service's type" rests on work that is ruled
  and open (multisig slice 4a-2b). The trait is also sealed to two kinds,
  `SoloSigner` and `MultisigSignerV2` (`engine/signer.rs:112`, `:164`),
  and its module doc states the audit guarantee as "the two well-defined
  signing paths" (`engine/signer.rs:34`). The service's engine is a third kind (ruled, §3),
  which amends that sentence.
- **STS-F6 — a claim has 26 epochs, and consensus recomputes its reward.**
  `MAX_CLAIM_AGE_W_EPOCHS` is 26 (`rust/shekyl-types/src/archival/mod.rs:234`).
  Consensus recomputes the work and the three-channel reward from its own
  state and compares them with the claim
  ([`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §7.1 steps 4 and 5).
- **STS-F7 — on Windows `shekyl-wallet-rpc` had no owner-only listener.**
  `rpc-socket-file` is refused there (a Unix socket has no Windows form),
  which left the loopback port, open to every account on the host.
  **Closed (2026-12-23):** `rpc-pipe` listens on this account's pipe for
  the network, and `shekyl-cli --wallet-rpc-pipe` reaches it
  ([`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md) §2.3).
- **STS-F8 — the endpoint update does not exist, and reinstatement signs
  with the identity key.** `EndpointUpdate` was rejected on 2026-09-13: a
  bonded persona's endpoint never changes
  (`rust/shekyl-archival-retention/src/bond_wire.rs:53`;
  [`ARCHIVAL_ENDPOINT_UPDATE.md`](ARCHIVAL_ENDPOINT_UPDATE.md)). The
  endpoint is written once, in the bond post, from the onion key
  (`engine/stake_engine/bond.rs:111`). A reinstatement is an identity-key
  post (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:478`). It moves no
  bond value and must spend at least one persona coin, which pays its fee
  (`rust/shekyl-chain-rules/src/rules/tx.rs:795`); its count is not yet
  fixed (`:805`, and the FOLLOWUPS row "Reinstatement's shape is not
  fixed"). No wallet builds one (`engine/bond_assembly.rs:297`). When one
  is built it needs the identity key and the payment keys, which the
  service of §3 holds, and no key it lacks.
- **STS-F9 — the bundle is one type, whole, and never at rest.** The held
  bundle carries every persona key, `bond_spend_sk` included, and the
  struct's contract is "**Not persisted at rest.** Persist only `p_slot`
  … rederive every secret on wallet open"
  (`rust/shekyl-crypto-pq/src/archival_p.rs:505`). The wallet derives the
  bundles at open, while the seed is in scope
  (`engine/lifecycle/assemble.rs:540`). Under §3 the service holds the whole
  bundle, `bond_spend_sk` included, and keeps it at rest, which the
  contract above forbids today. STS-Q7 rules how it is kept. Under
  STS-Q17 the bundle is two secret types in `shekyl-crypto-pq` (rule 36),
  one for each half: the serving half's holds the onion keypair and the
  receipt key; the custody half's holds every other key, with the two
  public halves the bond post needs: the receipt key's public half, which `bond_post_keys` carries, and the onion's, from which the bond post's endpoint is written (`engine/stake_engine/bond.rs:111`). Each half keeps its own at rest, in its own
  keystore, and neither holds the other's secrets.
- **STS-F10 — the returned bond is a persona coin.** The release's two
  outputs go to the persona's own keys (STS-F3), and are spendable with
  the persona's spend key like any persona coin (STS-F2). The bond-spend
  key stops a serving host from *posting* a release
  (`engine/stake_engine/release.rs:377` to `:381`). It does not stop a
  holder of the persona's spend key from spending what a release returned.
  A service that keeps the spend key for the persona's life could spend a
  bond returned that way. STS-Q12 rules the answer: the release pays exit
  keys, which the service cannot spend.
- **STS-F11 — the wallet's lock is on the keys file.** Non-blocking, taken
  at open and at create, and a second opener is refused
  (`rust/shekyl-engine-file/src/lock.rs:250`). The body store is a second
  single-owner lock (STS-F13).
- **STS-F12 — the slot mark and the bond watch are the wallet's.** The
  wallet keeps a monotone high-water mark on `p_slot`
  (`rust/shekyl-engine-state/src/staking_block.rs:141`;
  [`SIGNATURE_ALIGNMENT.md`](SIGNATURE_ALIGNMENT.md) SA-R-6). After a
  restore the bond watch rebuilds it from bond posts seen on chain
  (`adopt_bond_sightings`, `engine/bond_watch.rs:253`), over a probe window
  of 32 slots for each open and rescan
  (`engine/stake_engine/types.rs:87`). It sights posts only: a slot that
  was funded and never posted leaves nothing for it to find. Nothing in
  either records which process was handed a slot's keys.
- **STS-F13 — the shard store and the serving host live in the wallet
  process.** The persona's bodies are one redb file beside the wallet
  (`rust/shekyl-engine-file/src/paths.rs:110`), owned by one actor and
  locked while it lives (`engine/stake_engine/body_store_actor.rs:8`). The
  gather is a task of the stake engine (`engine/stake_engine/open_stake.rs:406`),
  and the serving host starts from the same process
  (`start_serving_if_staker`, `engine/stake_engine/serving/start.rs:128`).

- **STS-F14 — the claims and the release spend the same two coins.** A
  claim spends the persona's pair and pays a new pair
  (`engine/stake_engine/claim.rs:287`); the release spends the pair the
  last claim left (`engine/stake_engine/release.rs:227`). Whoever signs
  the release needs that pair's records and membership paths, which come
  from the persona scan's state (STS-F4), and needs the pair not to be
  spent again by a claim. Under §3 the service makes both, so the pair
  has one spender (STS-Q13).
- **STS-F15 — MEASURED 2026-12-23: Task Scheduler restarts a task that
  fails to launch, not a process that exits with a failure.** On a
  Windows Server 2025 host, a task set to restart every minute up to
  three times (`RestartCount` 3, `RestartInterval` `PT1M`), whose process
  exits 4 or 130, ran once and was not started again in four minutes,
  whether started on demand or by a one-time trigger. Its last result
  held the exit status. So a per-user task gets no SWR-Q4 restart from
  that setting. A restart triggered by an event would need Task
  Scheduler's history log, which is off by default and was off on that
  host. Recorded here at Rick's request (2026-12-23): it bears on STS-Q5.
- **STS-F16 — MEASURED 2026-12-23: a task's actions run in order whatever
  the first one returns.** On the same host, action 1 exited 2, action 2
  ran 70 ms later, and the task's result was the last action's. A verify
  action cannot hold back a start action, so the Linux unit's
  verify-before-start pair (`STAKING_WALLET_RESTART.md` §2.1) has no
  two-action form in a Windows task. Recorded at the same request; it
  bears on STS-Q5.
- **STS-F17 — an output's keys can be built ahead of its transaction; its
  amount cannot.** Every output of a transaction is built from one
  transaction key `r`, and its position is drawn from `r` alone over the
  output count (R-34; `place`,
  `rust/shekyl-crypto-pq/src/output_order.rs:183`). The output key is
  `O = (ho+b)·G + y·T`, where `ho` and `y` come from the encapsulation of
  `r` to the recipient at that position
  (`rust/shekyl-crypto-pq/src/derivation.rs:190`); the amount is not an
  input to it. The commitment and the encrypted amount are
  (`construct_output`, `rust/shekyl-crypto-pq/src/output.rs:282`). So a
  holder of `r` and of the recipient's public keys can fix, long before
  the transaction exists, both output keys, their positions, the
  ciphertexts and `R`. It cannot fix the commitments: a release pays the
  bond plus the pair less a fee, and neither the pair nor the fee rate is
  known when the bond is posted. R-34 does not stand in the way, since
  the position follows from the key and nobody chooses it. Two things are
  missing. A wallet's transaction key is random
  (`rust/shekyl-crypto-pq/src/tx_key.rs:100`); the only key derived from a
  seed is the multisig intent's (`:126`), so a key fixed at the bond post
  needs a new constructor or has to be kept from the post to the release.
  And a bond record that names output keys is a change to the bond post's
  wire.

- **STS-F18 — why the bond post registers a hash and not the keys.** The
  wallet's ledger keeps the first output it sees under a key and drops
  any later one with the same key
  (`rust/shekyl-engine-state/src/ledger_indexes.rs:138`). The scanner
  leaves that check to its caller
  (`rust/shekyl-scanner/src/scan.rs:1145`), and the persona scan makes
  none at its step (`engine/pscan/scan_step.rs:853`). The persona scan's
  scanner is the guaranteed variant, described as immune to a duplicated
  output (`rust/shekyl-scanner/src/view_pair.rs:113`), and it refuses no
  copy (verified at `dev` `fcc50b51cb`, read and not run; the wallet lane
  confirmed the reading): it is the
  same scanner as the plain one (`rust/shekyl-scanner/src/scan.rs:1152`,
  `:1277`), and nothing in it binds a recovered output to its
  transaction. The step sums and records every output it recovers
  (`engine/pscan/scan_step.rs:815`), and a second output under a watched
  key image replaces the first in the watch set (`:389`), so the one
  spend prunes one record and the other stays. Two limits: a copy
  recovers only at the same output index in its own transaction, and the
  doubled epoch sum has no production reader today
  (`engine/pscan/accrual.rs:466`), so what a copy leaves is a record that
  is never pruned, not a bond of the wrong size. The check is the wallet
  lane's to add, outside this round. Consensus has no rule that an
  output key is unique; only a key image is. Output keys published at the
  bond post could therefore be copied, with their ciphertext, into a dust
  output long before the release, and a first-seen wallet would keep the
  dust and drop the bond. A hash keeps the keys secret until the release.
  They are public from the moment the release is in the pool, so a copy
  can still be mined ahead of it or beside it. The hash does not close
  that; the wallet does, by taking the returned bond from the release
  transaction itself, which it knows by its bond input, and never from
  another output under those keys (§7). (STS-F19 and STS-F20 are
  verified at `dev` `69a77dece2`, the ground.)
- **STS-F19 — the release's transaction key has to come from the seed.**
  The registered output keys follow from the release's transaction key
  (STS-F17), and a wallet's key is random today
  (`rust/shekyl-crypto-pq/src/tx_key.rs:100`). A random key kept from the
  post to the release is one more secret whose loss makes the registered
  outputs unbuildable and the bond unreleasable. Derived per slot from
  the seed, it is rebuilt by any restore.
- **STS-F20 — the last claim and the earliest release become admissible
  at the same block.** A claim for epoch E is admissible once E's slash
  pass has written its work total, from connecting height `(E+2)·SEB`
  (`rust/shekyl-chain-rules/src/rules/tx_emission_against.rs:102`). A
  release needs the current epoch to be at least the last served epoch L
  plus the cooldown of 2 (`release_cooldown_elapsed`,
  `rust/shekyl-archival-retention/src/release_cooldown.rs:79`;
  `release_last_served`, `rust/shekyl-chain-rules/src/rules/tx_bond.rs:585`),
  which is also `(L+2)·SEB`. Every epoch before L is claimable a whole
  epoch earlier. So the cooldown makes every owed claim possible no later
  than the release, and not before it: the claim for L ties. The release
  rule reads nothing about unclaimed epochs, and the record persists
  after a release "for backlog claims"
  (`rust/shekyl-archival-retention/src/bond_connect.rs:167`), so a claim
  after the release is admissible
  (`rust/shekyl-archival-retention/tests/emission_verify_kat.rs:273`).
  The claim and the release spend the same pair, so they cannot share a
  block; claiming first costs the release one block and the claim's
  outputs their spendable age of 10 blocks
  (`rust/shekyl-engine-state/src/transfer.rs:33`). The stop itself is not
  a chain event: `unstake` "sends nothing"
  (`engine/unstake_facade.rs:74`). This is the reading behind STS-Q14.
- **STS-F21 — a release that connects before a pass is recorded loses
  that pass, and the producer waits it out.** This finding is
  verified at `dev` `fcc50b51cb`. The cooldown's
  anchor counts only passes already recorded in a two-epoch window
  (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:596`), and no pass in
  the window counts as elapsed
  (`rust/shekyl-archival-retention/src/release_cooldown.rs:115`). A pass
  may be recorded up to 500 blocks after its draw, so a release can
  connect while one is unrecorded. That pass is then recorded against
  holdings the release emptied, and its epoch's slash pass counts none of
  its draws (`rust/shekyl-archival-retention/src/held_at_height.rs:58`).
  Consensus admits such a release, and that is accepted
  (`rust/shekyl-archival-retention/src/release_cooldown.rs:48`): a rule
  that refused a release over an open draw could hold a stopped
  persona's bond for good, and the only thing lost is the releasing
  persona's own settlement of that epoch. So there is no consensus
  change, and the wait is the producer's. It is one predicate,
  `shekyl_archival_retention::last_passes_recorded`
  (`rust/shekyl-archival-retention/src/release_cooldown.rs:211`): no
  release is posted until the bond record is read far enough past the
  tip the persona stopped serving at for every pass it signed to be
  recorded (`late_pass_reach`, `:147`). The wallet's exit check calls it
  (`engine/stake_engine/release.rs:227`), and the service's release
  calls the same function (§8, slice 6), beside the claims STS-Q14 puts
  before the release. The predicate takes the tip of the persona's own
  node, read after its host stopped answering reads and from a node that
  reports itself synchronized. Today that is the wallet's saved stop. In
  the service it is a record of the service's own (Rick, 2026-12-24):
  the service writes it when it stops answering reads. A service that
  starts and finds a stopping persona with no stop tip records the tip
  it reads then, which is later and so makes the release wait longer.
  Tested: the wallet's wait
  (`engine/stake_engine/release_tests.rs:114`), and on a chain a release
  that outruns its last pass and one held for it
  (`rust/shekyl-chain-ingest/src/archival_slash_tests.rs:912`, `:979`).
  (STS-F22 onward is verified at `dev` `69a77dece2`, the ground.)
- **STS-F22 — what a registered hash touches.** The bond post's wire
  (`BondPost`, `rust/shekyl-wire/src/transaction.rs:689`), the bond record
  (`BondRecord`, `rust/shekyl-types/src/archival/bond.rs:339`) and its
  codec, and the store's schema version, 36 today
  (`rust/shekyl-chain-store/src/codec/schema_version.rs:428`; rule 142).
  The release's judge does not receive the transaction's outputs today
  (`judge_release`, `rust/shekyl-chain-rules/src/rules/tx_bond.rs:420`);
  the bond-post judge above it does. A new field is signed without more
  work, because the post rides the signed prefix. Every producer of a
  bond post changes: the wallet, the shared bond builder, the chain
  forge, the harness spender and the hand-built fixtures. Chain L was to
  be forged once, in #1908, which is merged; this forges it again.
- **STS-F23 — the RPC channel exists as a client and as a server a
  program hosts; the grants and the methods above it are the daemon's.** The
  handshake is hybrid and mutual: X25519 with ML-KEM-768, both static
  identities hybrid ([`RPC_CHANNEL.md`](RPC_CHANNEL.md) RT-10, RT-11,
  §4.1). A client is enrolled by the fingerprint of its key
  (`rust/shekyl-rpc-channel/src/lib.rs:103`) with a ceiling of grants, by
  a method over the channel and not by a file (§5 there). What a second
  server can take: the handshake's responder
  (`rust/shekyl-rpc-channel/src/handshake.rs:524`), the key file, the
  client side, and from `shekyl-rpc-channel-server` the listener
  (`rust/shekyl-rpc-channel-server/src/listener.rs:119`), the enrolment
  store (`rust/shekyl-rpc-channel-server/src/store.rs:38`) and the
  session index (slice 3, §8). That server takes its grants from the
  program that hosts it and hands it each session's record stream. The
  daemon's grants are its twelve
  (`rust/shekyl-rpc-grants/src/lib.rs:29`), and the handshake's payload
  is sized by them (`rust/shekyl-rpc-channel/src/handshake.rs:134`), so
  "its own grant table" is a second vocabulary in that payload. The handshake's
  prologue names the network and not the server's role
  (`rust/shekyl-rpc-channel/src/lib.rs:44`); a daemon and a service on
  one network are told apart only by the pinned key. The wallet already
  speaks the channel as a client, with one key for each account and
  network, shared by `shekyl-cli`, `shekyl-wallet-rpc` and the graphical
  wallet (`rust/shekyl-rpc-transport/src/channel/wallet.rs:24`): a grant
  given to that key is held by all three. A service's listener defaults
  to loopback (`rust/shekyl-daemon-config/src/table.rs:368`). No control
  onion exists in the tree, and none is added.
- **STS-F24 — what a system service reuses** (the RPC lane's reading,
  2026-12-23, checked at the ground).
  - *Install.* `shekyl-service-install` holds one policy for every
    platform and makes its calls on Windows only
    (`rust/shekyl-service-install/src/lib.rs:37`). Its `Plan` (`:373`) has
    two makers, the node's and the tunnel's; a staking service is a
    third. An install is elevated, registers a virtual account with a
    restricted service SID, sets the failure actions and a delayed
    start, reads every setting back, creates the data home and registry
    subkey with their final descriptors, starts the service and undoes
    its work on a failure. It does not refuse an install directory that
    others can write: it names it in its report and goes on
    (`rust/shekyl-service-install/src/windows.rs:655`). On Linux the
    account is a `sysusers` line and the service a unit
    (`contrib/packaging/linux/shekyl.sysusers:7`); on macOS a script
    makes the account and a plist runs the service
    (`contrib/packaging/macos/shekyld-install:153`). None of that is in
    the library.
  - *Listener on Windows.* The per-user pipe of STS-F7 admits one logon
    session, so a service whose clients are another account cannot use
    it. Two shapes exist for that: a pipe that admits listed accounts
    (`rust/shekyl-win-sec/src/listed_pipe.rs:57`), and the daemon
    service's console pipe, whose two ends the channel's handshake
    authenticates (`rust/shekyl-win-sec/src/pipe.rs:215`). STS-Q6 rules
    the channel on loopback, which needs neither.
  - *Stop.* One mechanism stops every Shekyl program. A Windows service
    reaches it through `service_control`
    (`rust/shekyl-process/src/stop.rs:452`), and a Unix service through
    its signals, so a staking service needs nothing new: no hidden
    window, no Restart Manager, no stop method for the CLI. The time
    Windows allows a service before shutdown is 90 seconds
    (`rust/shekyl-service-install/src/lib.rs:88`); whether a persona's
    clean stop fits in it is not measured.
- **STS-F25 — the platforms' stores for a service, read from their own
  documentation; nothing in the tree uses one.** The daemon's channel
  keys are owner-only files, not encrypted. What a keystore can reuse is
  an authenticated cipher that takes a raw key
  (`rust/shekyl-chacha/src/lib.rs:64`).
  - *Linux.* A systemd credential encrypted to the machine's TPM, to a
    root-only host key, or to both, is handed to one service in memory
    that is not swapped (`systemd-creds`, systemd 250 and later). With no
    TPM it falls back to the host key, which is a root-only file. A
    credential is made by root and cannot be changed by the service, so
    the wrapping key is made at install.
  - *Windows.* The TPM-backed key provider keeps keys that cannot be
    exported. Whether it serves a per-service virtual account, where
    that account's key is kept, and whether such a key can unwrap a
    symmetric key are not stated in Microsoft's reference: to measure.
  - *macOS.* A launchd daemon must use the file-based keychain, and the
    data protection keychain, which the Secure Enclave requires, "is
    only available in a user login context" (Apple, TN3137). The System
    keychain is unlocked by the system from a file on the same disk. So
    on macOS the wrapping key is bound to no hardware; that is Apple's
    limit. Whether a daemon that is not root can read its item is to
    measure.
  - *Virtual machines.* A virtual TPM's state is kept with the machine
    by most hypervisors, so a full backup or a clone can unseal what the
    original can. A backup of such a machine holds the keystore and the
    means to open it, and a cloned or rolled-back machine is a second
    copy of the service with no handoff (STS-Q10's third check).
- **STS-F26 — before the bond is posted, the service can spend what will
  become it.** The funding pays the persona's payment keys (STS-F3) and
  waits there for the post's due, and the service holds those keys. A
  funded plan that ends with no bond waits there too, until the service
  sends it on (STS-Q4). The service also builds and signs the bond post,
  so the registered hash is the service's to write. A service taken
  before the post can spend the funding, or post the bond with a hash of
  its own keys and collect it at the exit. From the post on, a bond
  whose record carries the wallet's hash can go only to the exit keys.
  The wallet's bond watch sights every post of its personas (STS-F12)
  and keeps the hash each join carried, so the wallet checks it against
  the hash its seed gives at that sighting and at every open, and sends
  no release for a join that registered other outputs
  (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). The window is ruled accepted
  (§3).
- **STS-F27 — the Tor supervisor already tells a newer copy of a
  descriptor from its own.** It fetches a descriptor from the
  directories and reads its revision counter
  (`rust/shekyl-tor-control-client/src/supervisor/core/directories.rs:84`),
  and a counter above its own that it did not publish is counted as a
  newer copy. STS-Q10's third check is that reading, made before the
  persona's onion is published. A descriptor left by a copy that has
  stopped stays at the directories until it expires, so the check also
  holds back a rightful restore for that long.

- **STS-F28 — the service's Tor runs in the account that holds the
  keys, and a program in that account reaches them.** Read at `dev`
  `fd4f133f75`, and measured on a build VM on 2026-12-26 (Debian 13,
  systemd 257, Yama's `ptrace_scope` at Debian's default of 0).

  The managed Tor is a direct child of the program that launches it,
  with a cleared environment and the control connection inherited, and
  with no `User` and no `Sandbox` option
  (`managed_tor_command`,
  `rust/shekyl-tor-control-client/src/control/launch.rs:200`). A
  service that launches its Tor that way runs Tor in its own account,
  beside its keys. Tor is the part of the service the whole network
  reaches, and it is C
  code we did not write. A remote code execution bug in it, or in our
  own code that answers the onion, runs as the service's account.

  What a second program in the account reads, on Linux, by the way the
  wrapping key is handed over. Each column is a child started the way
  `managed_tor_command` starts Tor: another program, a cleared
  environment, the same account.

  | The child reads | `LoadCredentialEncrypted=`, the unit as the account | The same, the service not dumpable | A credential scoped to the account's user id | The unit starts as root, reads the key, drops to the account |
  | --- | --- | --- | --- | --- |
  | The wrapping key | yes, from the unit's credential directory | yes | yes, `systemd-creds decrypt --user` decrypts it for any process of that user id | no: the directory and the encrypted file are root's |
  | The service's memory | yes, the decrypted key found in it | no | not measured | no: the drop leaves the process not dumpable |
  | The account's own files and sockets | not measured | not measured | not measured | yes: it read the service's channel key file, wrote its records and connected to its socket in a 0700 directory |

  So on Linux the start-as-root-and-drop closes the wrapping key and the
  decrypted keys to Tor. Only another account, or a confinement of Tor,
  closes the account's own files and sockets. No handover closes
  anything to a bug in the service's own serving code, which runs in the
  process that holds the keys.

  FreeBSD is read, not measured: STS-Q7's root-only key file is either
  readable by the account, and then by Tor, or read by the rc.d script
  as root and handed in, which is the Linux drop. macOS and Windows are
  to measure in the keystore's PR (slice 4): a second binary in the
  account against the System keychain item, whose access list names
  programs and not accounts, and against the account's TPM-backed key;
  and on Windows, whether a process of the same account reads the
  service's memory.

  What the serving path itself uses. It signs each pass with the
  persona's receipt key
  (`engine/stake_engine/serving/start.rs:274`,
  `engine/stake_engine/serving/receipt_key.rs:132`), and the chain
  checks passes under the bond record's receipt key
  (`rust/shekyl-chain-ingest/src/shard_facts.rs:112`). It hands the onion
  keypair to Tor (STS-F2). No served read uses the identity key or a
  payment key. The reachability probe sends a nonce and nothing signed
  (`rust/shekyl-p-serve/src/probe.rs:86`). The body store's key is not a
  persona key: it is derived from the wallet file's key-encryption key
  (`rust/shekyl-p-store/src/store.rs:83`,
  `engine/lifecycle/assemble.rs:224`). The service has no wallet file, so
  its body store needs a key of its own: under STS-Q17, a key the serving
  half makes at install and keeps in its keystore.

  The gather does not use Tor. The fill reads a shard's bodies from the
  persona's own node and checks them against the shard's seal
  (`engine/stake_engine/fill.rs:13`). The seal is computed from the
  transactions' txid-bound rows, with no key
  (`ShardClose`, `rust/shekyl-engine-state/src/pscan_cursor.rs:196`). So
  the persona scan is two walks: a keyless walk that seals shards, and
  the output scan, which needs the view key. Passes are filed by the
  block producer that drew them, not by the persona
  ([`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md)
  §2 step 4), and a persona cannot know its draws ahead: nothing about a
  block's draws is public before the producer's reveal. The service's
  own fact about passes is the stop tip (STS-F21).

- **STS-F29 — what keeping a half's memory out of swap and locked
  costs.** Measured 2026-12-27 for STS-Q7's question on locking (ruled 2026-12-28)
  the custody half's memory, with stand-ins for the halves: no half is
  built yet.

  - **Linux, `MemorySwapMax=0`** (Debian 13, systemd 257, cgroup v2,
    swap on). Two transient system units with the setting, one for each
    half, and a control unit without it, each holding 256 MB. Both
    units read `memory.swap.max` 0 and used no swap; the control
    swapped 187 MB under the same pressure. The cost shows only when the
    unit itself is pressed: under `MemoryHigh=128M` the two stalled
    while the control swapped and finished, and under `MemoryMax=128M`
    the OOM killer ended the two while the control swapped and lived.
    So a half with the setting and no memory limit of its own is never
    swapped, and one that outgrows a limit is killed, not slowed.
  - **FreeBSD 15.1.** An account's own limit is 64 KiB, and
    `mlockall(MCL_CURRENT | MCL_FUTURE)` and `mlock` of a 64 MB set are
    both refused. Started as rc.subr starts a service (`limits -C
    daemon`, then `su -m` to the account), the `daemon` class gives
    128 MB: a 64 MB set locked in 0.09 s, and a 256 MB set was refused.
    With the limit unlimited, 0.04 s for 64 MB and 0.12 s for 256 MB.
    `mlockall` wires more than the set: the process's resident size
    rose to 90 MB for a 64 MB set and 345 MB for a 256 MB set. Locking
    only the set with `mlock` took 0.01 s and 0.05 s.
  - **macOS 27.** `mlockall` is not implemented (`ENOSYS`). `mlock` of
    the set needs no raised limit (the limit is unlimited and the
    user wire limit is most of memory) and took 2 ms for 64 MB and 9 ms
    for 256 MB. On macOS a half can lock only the regions it names.

## 3. The design, as ruled

Rick's principle (2026-12-23): **each agent holds only the data its own
job needs.** The wallet holds the Principal and the seed. The service
holds personas and everything staking does with them. The node holds the
chain.

A persona engine in its own service, split by key into two halves, each
a system service under its own account (STS-Q17, Rick, 2026-12-26). It
replaces the wallet as staker.

- **The serving half**, the binary `shekyl-shardd`, holds the onion
  keypair, the receipt key and its body store's key. It runs the service's Tor, the keyless walk that
  seals shards, the fill, the serving endpoint, the probe and STS-Q10's
  descriptor check, and it answers the network.
- **The custody half**, the binary `shekyl-stakerd`, holds every other
  persona key, `bond_spend_sk`
  included, and the two public halves the bond post needs (STS-F9). It
  takes the wallet's channel, checks each handoff and stop,
  keeps the plan, runs the output scan, and makes the post, the claims,
  the release and the transfers to the exit keys, through its own node.
  It runs no Tor and answers nothing on the network. It dials the
  serving half; the serving half has no way in.

Where this section says "the service", it means the two halves together;
a row that names a half is that half's alone.

**Its own Tor** (Rick, 2026-12-23; the half, STS-Q17): the serving half
launches its Tor as its own child, under the serving half's account, and
publishes each persona's onion through that Tor and no other
([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §4.7 cites this
line). It runs that Tor only while it holds a persona that is not stopped
(Rick, 2027-01-02): a serving half with no such persona starts no Tor,
and stops its Tor when its last one stops.

**The handoff's order** (Rick, 2027-01-02): the custody half writes its
block and marks the slot pending, then the serving half writes its part.
A handoff left in part, a slot found pending, is an alarm, and the same
handoff sent again completes it.

**The slot count between the halves** (Rick, 2027-01-02): the custody
half states its slot count to the serving half at each link open, under
the rule the wallet's stated count follows at the custody half (§8,
slice 5).

| Step | Who | Key |
| --- | --- | --- |
| Enrol the wallet's channel key and its handoff key's fingerprint with the custody half, once, at setup | The person | the two channel keys; the handoff key's public half, from the seed (STS-Q16) |
| `stake`: ask the custody half for the shard list and work out the funding from the chain | Wallet, attended | none |
| Derive slot S's persona bundle, its exit keys' public half, its control key's public half, the release's transaction key and the hash of the release's two output keys; hand them over to the custody half, signed by the wallet's handoff key (STS-Q16); the custody half passes the onion keypair and the receipt key to the serving half and keeps neither secret | Wallet, attended | seed |
| Gather the shards and report ready | Serving half | none |
| Keep the plan | Custody half | none |
| Funding (SL-D19) | Wallet, attended | Principal spend |
| Bond post at its due, carrying the hash | Custody half | persona identity and payment keys |
| Serving, receipts, onion | Serving half | receipt, onion |
| Claims, on the epoch schedule, and every claim owed before the release | Custody half | persona identity and payment keys |
| `unstake`, or `cancel` before the funding: stop serving, or end the plan | Wallet tells the custody half, attended, which checks the signature and tells the serving half to stop | the slot's control key, rederived from the seed (STS-Q16) |
| Release, when the cooldown admits it, paying the exit keys | Custody half | `bond_spend_sk`, the payment keys, the release's transaction key |
| A funded plan that ended with no bond: send its coins to the exit keys | Custody half | persona payment keys |
| A fully slashed persona: stop it, and send its pair to the exit keys | Custody half, which tells the serving half to stop | persona payment keys |
| Drain from the exit keys to the Principal | Wallet, attended | exit keys, rederived from the seed |

**Exit keys** are a second key set for each slot, derived from the seed
under their own labels. The service holds their public half and can pay
them. Only the wallet can spend from them.

**The control key** is one more key for each slot, derived from the seed
under its own label: a hybrid signing key, the scheme the persona's
identity key uses. The service holds its public half. A message that
stops a persona's serving or ends its plan is obeyed only under its
signature (STS-Q16).

**The handoff key** is one key for the wallet, derived from the seed
under its own label with the network bound: a hybrid signing key of the
same scheme. The service is enrolled with it at setup, beside the
wallet's channel key, and takes a handoff only under its signature
(STS-Q16). The slot's control key and exit keys arrive under that
signature.

The rulings, all Rick's, 2026-12-23; §5 has each in full:

- The service is how staking is implemented, built in alpha.14 after the
  owners packages (STS-Q1).
- Claims stay in the service, on the epoch schedule, and never follow a
  person's attendance.
- The service posts the release, and can never send the bond anywhere
  but the exit keys: the bond post registers them and consensus holds the
  release to it (STS-Q12, STS-Q13). `bond_spend_sk` stays in the service
  for the persona's life, and `unstake` hands over no key.
- "Never the bond" holds from the bond post on, and the window before
  it is accepted. Before the post, whoever holds the service's keys can
  spend the funding, so binding the hash earlier would protect nothing
  more. The wallet's check of the hash, when its bond watch sights the
  post, is the alarm (STS-F26).
- The service claims everything owed, then posts the release (STS-Q14).
  It stops a fully slashed persona itself and sends its pair to the exit
  keys (STS-Q15).
- The wallet sends the drain, from the exit keys. The service never
  holds the Principal's destination.
- A stop is signed. Every message that stops a persona's serving or ends
  its plan carries a signature from the slot's control key. A handoff is
  signed too, by the wallet's handoff key. The status reads need the
  channel key only (STS-Q16).
- The service's engine is a third signer kind. Send and fund do not
  exist on its type (STS-F5 is what of that is built).
- One service serves one wallet.
- Two halves split by key, the serving half and the custody half, each a
  system service under its own account on every platform, neither the
  daemon's (STS-Q5, STS-Q17); the RPC channel on every leg between wallet
  and service, and between the halves (STS-Q6); an encrypted keystore for
  each half (STS-Q7).
- The service is the only source of staking state (STS-Q8) and owns the
  shard store, the gather and the plan (STS-Q9). The wallet keeps the
  slot mark, each handoff and the funding it sent (STS-Q9, STS-Q10).

**Its runtime directory.** The directory is the serving half's: the
serve sockets are its, and Tor, its child, enters the directory as that
account (STS-Q17). The stem is the serving half's binary's name,
`shekyl-shardd` (STS-Q11, STS-Q17); where each platform puts it is as
below. The custody half needs no
runtime directory: it listens only on the wallet's channel and dials the
serving half.
[`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §4.3 leaves the
directory of the service's serve sockets to this document: one fixed
path on each platform, owned by the serving half's account, mode 0700,
not the daemon's and not under a data home. A path goes into Tor's port line
unquoted, so each directory holds only the bytes `A-Z a-z 0-9 / . _ -`
(§4.1 there), and with the separator and the 42-byte socket name it
comes to 103 bytes or less. A constant assertion beside the constants
holds both, so a directory that breaks either does not compile.

| | Directory, the serving half's | Its length | The path | Created by |
| --- | --- | --- | --- | --- |
| Linux | `/run/shekyl-shardd` | 18 | 61 | the unit's `RuntimeDirectory` |
| macOS | `/var/db/shekyl-shardd-run` | 25 | 68 | the installer, at a path that outlasts a reboot |
| FreeBSD | `/var/run/shekyl-shardd` | 22 | 65 | the rc.d script |

The macOS directory is not cleared at boot, so a start can find a socket
file a stopped service left; the stale-socket rule covers it
(`SERVE_TARGET_SOCKET.md` §4.5). Windows has no directory to name: its
serve target is not a Unix socket (`SERVE_TARGET_SOCKET.md` §4.2). The
service ships on FreeBSD (STS-Q5), so its row is a path that is used.

**What the design amends.** Each is a ruled or stated text that changes:

- The bond post's wire and the release's rule: a registered hash of the
  release's two output keys (§7). This is a consensus change, and
  `MARKET_STAKE_ENTRY.md` SL-D13's fixed shapes gain it.
- SL-D13's exit drain "spends exactly two inputs … There is no gap
  before the drain", and SV-Q5's "the drain, automatic". The release
  stays automatic. The drain is the wallet's, from the exit keys, at an
  attended open.
- SL-D13's first build condition, a claim after the release that spends
  the release's outputs: those outputs are now on keys the service cannot
  spend, and the path leaves the wallet's and the service's code. The
  consensus rule that admits a backlog claim is unchanged (STS-Q14).
- SL-D13's exit of a fully slashed persona, which the wallet sends
  today: the service stops the persona and sends its pair to the exit
  keys (STS-Q15).
- The bundle's contract, "Not persisted at rest" (STS-F9): each half
  keeps its own part, encrypted (STS-Q7, STS-Q17).
- SL-D19's approving session: any attended wallet session, since no
  unattended session holds the Principal's spend key.
- SWR-Q1's macOS and Windows parts, SWR-Q2's password file for a staker,
  SWR-Q3 and SWR-Q5: superseded (STS-Q1, STS-Q2, STS-Q8).
- The signer trait's "two well-defined signing paths" (STS-F5): the
  service's engine is a third.

## 4. The wargame

Two designs in every table: **built**, the wallet as it stakes today, and
**service**, §3. Each part names the adversary, its route and the harm.

### 4.1 Who reaches the service's keys

Five adversaries, by route. Under each, what it takes from the service.

| Adversary and route | What it holds | What it takes | What it cannot take |
| --- | --- | --- | --- |
| **A stranger, through the published onion:** a bug in the serving path or in the service's Tor | The serving half's account while it runs: the onion keypair, the receipt key and the body store (STS-Q17) | No coin. It can stop serving, which is a slash that burns bond and takes none; it can tell the custody half a lie, each of which burns bond or loses a settlement (STS-Q17's table); and it can publish the persona's onion elsewhere (§4.8) | Every key of the custody half, and so the reward pair, the funding and the persona's coin history. Anything of the Principal, of another slot, or on the exit keys |
| **A bug in the custody half:** reached through the replies of the user's own node, the wallet's channel past its handshake, or the serving half's replies | The custody half's account while it runs: every handed-over persona key but the serving half's two, `bond_spend_sk` included | The reward pair. A funding that has arrived and is not yet posted, and a no-bond plan's coins before they are sent on (STS-F26). The persona's coin history, through its view key. It can stop serving, which is a slash that burns bond and takes none; and it can release early, which pays the exit keys | A posted bond whose record carries the wallet's hash. Anything of the Principal, of another slot, or on the exit keys |
| **A compromised node on the same machine:** a bug in `shekyld`, reached through the network, publishing a record of its own where the custody half looks for the serving half | The node's account | Nothing, as `INPUT_GRAMMAR.md` IG-Q138 rules the record (Rick, 2026-12-26): in the serving half's own rendezvous directory, never the node's, and read only when its owner is exactly the serving half's account. Without that it would collect every persona's onion key and receipt key from the next handoff | The custody half's keys, which never cross to the serving half |
| **Whoever runs or backs up the machine:** a copy of the disk, a backup, a snapshot | The keystore, encrypted, and whatever the platform stores of its wrapping key (STS-F25) | Nothing from a disk copy where the key is bound to a TPM the copy does not include. Everything the first two rows list where it is not: macOS, a root-only key file, and a virtual machine copied with its virtual TPM. A running copy is also a second service (§4.8) | As the second row |
| **Anything running as the person:** it reads the wallet's channel key, a file in the person's account that is not encrypted and that the CLI, the wallet server and the graphical wallet share (STS-F23) | A session with the service under the wallet's grants | Staking state, at the status grant's detail. It can make no handoff, its own persona's or one built from another seed: a handoff without the enrolled handoff key's signature is refused. It can make no stop: a stop without the control key's signature is refused (STS-Q16), so it cannot force a slash | Any key or coin |
| **An administrator-level compromise of the person's own machine** | Both halves, as in the first two rows, and the wallet at its next attended open | Everything. Not defended: this adversary has the wallet | Nothing |

Built today, the first row's bug is in the wallet's own process and takes
the seed. Under STS-Q17 it reaches only the serving half.

"Never the bond" holds from the post on. Before it, STS-F26 is the
exposure: the funding is a persona coin until the post, and the hash is
the service's to write. The window is accepted (Rick, 2026-12-23).
Whoever holds the service's keys before the post can spend the funding
itself, so a hash bound earlier would protect nothing more. The wallet's
check of the posted hash is the alarm; it does not bring the coins back.

After the post, whoever holds the service's keys can still burn the
bond without taking it, and three such cases are accepted (Rick,
2026-12-24; [`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md)
REO-Q1 to REO-Q3). They are the same class of risk as the first row's
slash caused by stopping.

- **A release with wrong amounts.** The registered hash leaves out the
  commitments and the encrypted amounts, which take the amount. A release
  that pays the registered outputs with an amount the wallet cannot open
  passes consensus and burns the whole bond. The wallet's bond watch
  raises an alarm when the release pays an output it cannot open.
- **A release with a wrong leaf record.** The hash covers each output's
  leaf point and not its 32-byte record, which binds the amount. Such an
  output spends today and fails its claim after a break.
- **A release rebuilt under the same key.** Two commitments under one
  mask disclose the difference of the amounts. The eight encrypted
  amount bytes are an XOR under the same key stream in both versions
  (`rust/shekyl-crypto-pq/src/output.rs:619`), so an observer of both
  also learns the XOR of the two amounts: a few low bits of the change
  output's amount. That is harmless: both versions spend the same
  inputs, so only one reaches the chain; the bond total and the fees are
  public; and both outputs belong to the exit keys.

### 4.2 The persona–Principal link at rest

The adversary holds a copy of the files at rest and no running process.

| Design | What the files join |
| --- | --- |
| Built | The staking wallet is the Principal's wallet. Its files hold the slot mark, the saved plan and the persona scan's state beside the Principal's ledger. |
| Service | The service's files hold persona keys, exit public keys, the plan and the body store, and nothing derived from a Principal key. The wallet's files hold the slot mark, each handoff as slot and service fingerprint, and the funding it sent. A link remains by place: one host or one backup holding both. |

### 4.3 Another local account

The adversary is another unprivileged account on the host. It can connect
to any loopback port and read any file it has permission for.

| Design | What it reaches |
| --- | --- |
| Built | On Linux the server listens only on a socket in a 0700 directory (`STAKING_WALLET_RESTART.md` §2.1). On Windows it can listen on this account's pipe alone (`rpc-pipe`, STS-F7), and no Windows recipe exists yet to require that; a server started on `rpc-listen` still has a loopback port open to every account. |
| Service | The loopback port, and nothing past the handshake: a key that is not enrolled gets no session (STS-Q6). The keystores and the halves' channel keys are files of the halves' accounts. What remains is the wallet's own client key, a file in the person's account that the CLI, the wallet server and the graphical wallet all read (STS-F23). By itself it reads status, hands nothing over and stops nothing (STS-Q16). |

### 4.4 The handoff

The adversary sits where persona secrets travel from the wallet to the
service: a process listening where the wallet expects the service, a
reader of the wire, or a replayer of an old handoff.

| Design | Exposure |
| --- | --- |
| Built | None. The keys never leave the wallet process. |
| Service | The channel's. The wallet pins the service's key at enrolment and the service knows the wallet's by its fingerprint, so an impostor on the port completes no handshake, and a reader of the wire sees a hybrid-encrypted session. What is left is the enrolment itself, one step at setup in which a person compares a fingerprint, and a handoff repeated on purpose (§4.8). |

### 4.5 A chain observer

The adversary sees every transaction and its time. It tries to link a
persona to a Principal, or to a person's habits.

| Event | Built | Service |
| --- | --- | --- |
| Funding | An attended send, or SL-D19's delayed one | The same. Not moved. |
| Bond post | At its due and its delay draw, if the wallet is open | The same, with the service always open. It carries 32 more bytes, the same in every post. Not moved. |
| Claims | On the epoch schedule while the wallet is open. On macOS and Windows they stop at logout, so today they can follow a person. | On the epoch schedule. Moved only toward the schedule. |
| Release | Automatic when the cooldown admits it (SV-Q5) | Automatic, posted by the service after the last claim (STS-Q14): eleven blocks later than today, for every persona alike. |
| Exit drain | Automatic, no gap (SL-D13) | **Moved.** At an attended open, from the exit keys. It is transfer-shaped and spends coins no persona transaction names as its own, so its time shows a person's attendance to nobody who cannot already tie the exit keys to the persona. Until it is sent the returned bond rests on keys only the wallet holds. |
| A stake that ended with no bond | One automatic drain | Two transfers: the service's to the exit keys, automatic, and the wallet's drain, attended. |

### 4.6 The user's own node

The wallet and the service both talk to the user's node, so the node sees
both. This is not a residual. `MARKET_STAKE_ENTRY.md` says so in SL-D9
("**Not a residual:** distrusting your own daemon is not designed for")
and rules it in SL-D14 ("the user's own daemon is trusted by definition").
Both lines were written about the coverage list a node serves, and they
carry: a node the user runs already sees the Principal's submissions and
the persona's in the built design. On a split across machines the node
the service uses is still the operator's, by STS-Q6's advice; a service
pointed at someone else's node is outside what is designed.

### 4.7 Logout, sleep, reboot and upgrade

No adversary: the harm is missed serving, which counts toward a slash,
and claims that age toward the 26-epoch floor (STS-F6).

| Event | Built | Service |
| --- | --- | --- |
| Logout | Linux: keeps running, with lingering. macOS and Windows: stops; no per-user agent or task is built (STS-Q2). | Keeps running on every platform. |
| Sleep | Stops on every platform. | Stops on every platform. No design here changes that. |
| Reboot | Linux: the unit starts at boot. macOS and Windows: nothing runs until the person logs in. | Starts at boot. The keystore opens with nobody present, from the platform's store (STS-Q7). |
| A failed exit | Linux: the unit restarts it. Windows: a task would not (STS-F15). | The service manager restarts it on every platform (STS-Q5). |
| Upgrade | The installer stops the wallet server; a per-user process is restarted by its own account. | The installer stops and restarts the service. A keystore or handoff format that changed must be read or refused by name, and the wallet and the service can be of different versions across the channel. |

### 4.8 Two services with the same persona

The cause is a mistake, a restore, or a cloned machine. Both copies would
publish one onion key, sign receipts with one key and post claims for
the same epochs. The one-onion invariant holds inside each service and
fails across them.

| Design | What stops it |
| --- | --- |
| Built | The keys-file lock stops two opens on one host (STS-F11). A wallet file copied to a second host is not stopped. |
| Service | Three checks (STS-Q10). The wallet records each handoff and refuses a live slot to a second service without the person's word. Before a handoff the wallet asks its service which slots it holds. Before serving, the service looks for a descriptor newer than its own last and refuses if it finds one. The third is the only one that catches a clone, which no handoff made. Its limits: a wallet restored from the seed has lost its handoff records, and a stopped copy's descriptor outlives it for a while (STS-F27). The person's word that the first service is gone clears the third check as well, and the refusal says when the old descriptor expires. |

### 4.9 Restore

| Lost | Built (wallet files lost) | Service |
| --- | --- | --- |
| The wallet's files, service intact | The bond watch adopts posted personas again, 32 slots for each open and rescan. | The same for the slot mark. The handoff records are gone; the wallet asks the service which slots it holds and takes its answer for them. |
| The service's state, wallet intact | — | The bundle, the exit keys, the release's transaction key and the hash are all rederived from the seed (STS-F19), and handed to a new service on the person's word that the first is gone. Shard bodies are gathered again; serving is missed meanwhile. A persona funded and not yet posted is found from the wallet's record of the funding it sent. |
| Both | A persona funded and not yet posted is not found: the watch sights posts only (STS-F12). | The same gap. Posted personas are adopted and handed over again. |
| Claim progress | Read from the chain. | The same. |
| The returned bond and no-bond coins | — | On the exit keys, found by the wallet's scan of them from any restore. |

## 5. Questions — STS-Q1 to STS-Q18

Ruled: STS-Q1, Q2, Q4 to Q10 and Q12 to Q16, all by Rick on 2026-12-23.
Open: STS-Q3 and Q11. Each line below carries
its own status.

- **STS-Q1 — RULED 2026-12-23 — where the service comes in the order of
  work.** The SWR-Q3 downgrade was due before mainnet genesis, and the
  service replaces it, so building the service late meant building the
  downgrade and deleting it. The positions were: before the owners
  packages; after them and inside alpha.14; after the cut, with the
  downgrade built first.

  **RULED (Rick, 2026-12-23):** in alpha.14, after the owners packages.
  The service is how staking is implemented. It replaces the wallet as
  staker and SWR-Q3's downgrade.
- **STS-Q2 — RULED 2026-12-24 — the macOS and Windows per-user work.**
  The hidden-window stop, the task and agent recipes and the installer's
  handling of them served only the wallet as staker.

  **RULED (Rick, 2026-12-24): superseded, not held.** STS-Q1 and STS-Q5
  make staking a system service under its own account on every platform,
  so no per-user task or agent starts a staking wallet and none of this
  work is owed. `STAKING_WALLET_RESTART.md` SWR-Q1 keeps the list, as
  what a per-user task would need if a named need reopened a run-as-me
  mode (STS-Q5). The Windows owner-only listener is built (STS-F7): a
  standalone wallet server needs it whether or not it stakes.
- **STS-Q3 — OPEN — a claim that is not a spend.** The service needs the
  payment keys only because the bond post and each claim spend persona
  coins (STS-F2). Consensus already recomputes the reward (STS-F6). Could
  a claim credit the bond record's public balance under the identity
  key, with the release paying it out? Two problems. The backing proof
  proves spend authority over the pair (`REWARD_EMISSION_LEG.md` §7.2),
  and a credit has no pair. And the bond post still spends the funding
  output, so this alone does not take the spend key out of the service.
  It is a consensus change to the claim's shape and gets its own round.
  Candidates: keep the claim as a spend; open that round.
- **STS-Q4 — RULED 2026-12-23 — a funded stake that ends with no bond.**
  A plan that ends `Unbondable`, or is withdrawn after funding, drains by
  itself today (`engine/pscan/plan_tick.rs:280`, `engine/bond_due.rs:480`),
  and the service has no Principal destination.

  **RULED (Rick, 2026-12-23):** the service sends the coins to the exit
  keys, and the wallet drains them from there.
- **STS-Q5 — RULED 2026-12-23 — run modes.**

  **RULED (Rick, 2026-12-23):** a system service under its own account on
  Linux, macOS and Windows, through the daemon's install library. No
  run-as-me mode; that reopens on a named need. The account is not the
  daemon's: both programs parse bytes from strangers, and one account
  turns a bug in either into both.

  **RULED (Rick, 2026-12-24): FreeBSD too.** The service ships there, as
  the daemon and the tunnel do (`rust/xtask/matrix.toml`'s FreeBSD host;
  the rc.d scripts under `contrib/packaging/freebsd/`). Tor on FreeBSD is
  a separate matter and not in this round.

  **RULED (Rick, 2026-12-26): two accounts.** The service is two system
  services, the serving half and the custody half (STS-Q17), each under
  its own account: neither is the daemon's, and neither is the other's.
  The install makes both accounts and both units, a wrapping key for
  each half (STS-Q7), and enrols each half's channel key with the other.
  On each platform that is one account, one unit and one wrapping key
  more than a single service would take.

  What the code adds: the install library makes its calls on Windows
  only, and Linux and macOS install the daemon from packaging files
  (STS-F24). "Through the library" is a third plan on Windows and a unit,
  an account line, a plist and an install script beside the daemon's on
  the others, unless the library grows those platforms. On Windows the
  install already sets the failure-actions flag, so a non-zero exit is
  restarted (`rust/shekyl-service-install/src/lib.rs:71`,
  `rust/shekyl-service-install/src/windows.rs:289`). STS-F15 and STS-F16
  no longer bear on anything built: no design here uses a scheduled task.
- **STS-Q6 — RULED 2026-12-23 — the channel between wallet and service.**

  **RULED (Rick, 2026-12-23):** the full RPC channel on every leg:
  hybrid, mutually authenticated, enrolled by fingerprint, with the
  service's own key file and its own grant table of three grants: hand
  over a persona, stop one, read status. The listener binds loopback by
  default. The recommended setup is wallet, daemon and service on one
  machine the person controls, with enrolment as one step at setup. A
  split across machines is supported through the operator's own network;
  the project advises and does not police. No control onion.

  What the code adds (STS-F23): the server half of the channel is inside
  the daemon's crate and its grants are the daemon's, so a second server
  needs that half taken out and a second grant vocabulary. Nothing in the
  handshake says which kind of server answered; the pinned key does. The
  wallet's key is shared by the CLI, the wallet server and the graphical
  wallet, so each holds whatever that key is granted.

  **RULED (Rick, 2026-12-25), the wire:** the service's channel carries
  the same HTTP JSON-RPC as the daemon's, with the same client, the same
  time-limit header and the same progress records. The service does not
  copy the serving loop: it moves out of the daemon and both hosts share
  it, in a crate beside the server's (`shekyl-rpc-channel-http`) that
  depends on it. The crate that does the handshake and the admission
  takes no HTTP dependency. The daemon keeps its authority stamp, its
  answer to a session past its key's cap, the submission claim and its
  methods, and the shared loop keeps its ordering: it does not read past
  the session's last record.
- **STS-Q7 — RULED 2026-12-23 — the keystore.** The service restarts with
  nobody present, so no person's password seals its keys.

  **RULED (Rick, 2026-12-23):** the keystore is always encrypted, by our
  own code, in one format on every platform. The wrapping key is kept in
  the platform's store for services: systemd credentials on Linux, the
  operating system's key storage on Windows, the System keychain on
  macOS, and a root-only key file where none exists. It is bound to
  hardware wherever the platform lets a service use the hardware: Linux
  and Windows with a TPM. macOS does not allow it for a daemon, which is
  Apple's limit. No setting.

  This reopens and replaces SWR-Q2's rejection of the operating system's
  key store, which was written for a wallet that needed a login. STS-F25
  is what was read, and three things in it are to measure before the
  keystore is built: how the Windows TPM-backed provider behaves for a
  virtual service account, whether a macOS daemon that is not root can
  read its System keychain item, and what a service on Linux does when
  its credential cannot be unsealed after a hardware change.

  The keystore carries two conditions (Rick, 2026-12-24;
  [`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md)
  §9.6.1, hard invariant 2): a test that after `ADD_ONION` with a
  supplied key Tor's data directory holds no onion key, and, where the
  platform allows, core dumps off for the service and decrypted key
  memory locked. The test is the keystore slice's (§8, slice 4). Core
  dumps off is slice 5's: `harden_process()` is the first statement of
  each half's `main`, and a half whose hardening fails does not start
  (rule 135; Rick, 2026-12-28). Locking is not slice 4's. **RULED (Rick, 2026-12-28):**

  - **Linux, now.** Each half's systemd unit carries `MemorySwapMax=0`
    and no memory limit of its own (STS-F29: a half with the setting and
    no limit is never swapped; one that outgrows a limit is killed). It
    is written with the units, in slice 5.
  - **Every platform, before genesis.** A long-lived secret lives in
    storage locked out of swap and excluded from core dumps, and it gets
    that by being held in one shared type. No caller calls an OS
    function for it (rule 135). That type, and the move of the
    long-lived secrets into it, are the secrets-storage work
    (`docs/FOLLOWUPS.md`, the row on rule 35's OS-level section), which
    starts with a design round of its own.

  The test
  is `tors_data_directory_holds_no_onion_key_after_add_onion`
  (`rust/shekyl-tor-control-client/src/control/actor.rs`). It needs a
  Tor and no service, and it is written once: the node and the service
  publish through the one control client and its managed launch. It
  reads every file under the directory while Tor holds the service and
  again after Tor has stopped, for each disk-write setting a launch
  takes, with and without the flag that stops Tor returning the key.

  **RULED (Rick, 2026-12-26), from the measurements (STS-F28), one
  keystore for each half (STS-Q17):**

  1. **Linux: each half asks for its own credential.** The credential is
     scoped to the half's account, and the half asks for it after it has
     started, as that account. Neither half starts as root. A credential
     it cannot open is a refusal: the half stays up to report it and
     serves nothing, so the unit does not restart in a loop before the
     half's own code runs. Both halves are not dumpable (slice 5). The oldest
     systemd that can do this is 256: it added the options that scope a
     credential to a user and the Varlink interface through which an
     account that is not root decrypts its own (systemd's NEWS, "CHANGES
     WITH 256"). Debian 13 ships 257; Ubuntu 24.04 ships 255, Debian 12
     252 and Ubuntu 22.04 249 (their archives' indexes, 2026-12-26).

     **RULED (Rick, 2026-12-26), below 256.** From 251 to 255, the half
     takes its credential through `LoadCredentialEncrypted=` with
     `RestartPreventExitStatus=243`, and an `OnFailure=` unit starts the
     same binary with no credential, serving nothing and answering
     status with the alarm. Measured on systemd 255 with stand-in
     programs (2026-12-26): a refused credential fails the unit once with
     status 243 and does not restart it; the fallback unit starts and
     answers with the alarm; a restart that meets the refusal does the
     same; and starting the normal unit again stops the fallback, through
     `Conflicts=` on both. So "stays up to report" holds there too. Not
     measured: across a reboot, and with a TPM, which the host lacks;
     slice 5 runs the half itself this way. Below 251 the half keeps its
     wrapping key in a key file in its own account, as this question
     rules where no store exists: 250 has encrypted credentials but no
     `systemd-creds has-tpm2`, which the install needs to choose the
     binding, and it arrives in 251 (Rick, 2026-12-28). The install does not refuse. The status read names the
     binding in effect: a credential bound to the TPM and the host key,
     one bound to the host key, or a key file.

     **RULED (2026-12-27):** the install picks the store by the version
     of systemd it finds and records the binding it made. The half uses
     the recorded binding and never works it out again at start, so an
     upgrade of systemd across 251 or 256 does not stop a half. Moving a
     half to a newer binding is a step of its own: it wraps every block
     again under the new key, and no block is ever absent while it does.

     A credential scoped to an account opens for any process of that
     account (STS-F28), which under STS-Q17 is at most the serving half's
     own Tor, and it reaches only the serving half's keys.
  2. **TPM with no PCR.** The credential is bound to the TPM and the
     host key together, and to the host key alone where there is no TPM,
     with no PCR policy, so a firmware or Secure Boot change does not
     lock the service out. systemd does not offer the TPM alone for a
     credential scoped to an account: on systemd 257 (2026-12-27),
     `systemd-creds encrypt --with-key=tpm2 --uid=` is refused, and
     `--with-key=host+tpm2` with no PCR decrypts for that account and
     for no other. The host key is a lockout the TPM alone would not
     have: a host that loses `/var/lib/systemd/credential.secret` loses
     the credential. **RULED (2026-12-27):** accepted, because the
     blocks are under `/var` too, and the recovery is the wallet's
     handoff either way. The package depends
     on the three TPM libraries (`libtss2-esys`, `libtss2-rc`,
     `libtss2-mu`): without them systemd has no TPM path, which a stock
     Debian 13 install showed. The status read says which binding is in
     effect (point 1).
  3. **Clones are accepted.** A virtual machine's TPM is kept with the
     machine, so a copy of the machine unseals what the original does.
     The operator documentation says so: a virtual machine's TPM does not
     protect against whoever can copy the machine. STS-Q10's checks are
     what notice a running copy.
  4. **macOS: a keychain item that trusts only our signed binary.** Each
     half has its own item, which trusts only our signed binary, and the
     half reads it only when it runs as its own account. Three cases are
     measured on a signed build in slice 4: a second binary in the
     account must be refused; the other half's account running the
     trusted binary must be refused, which is the separation STS-Q17
     rests on; and an upgrade of the trusted binary must still read the
     item. If one fails, the half keeps its wrapping key in a key file
     instead. **RULED (2026-12-27):** until a signed build is measured,
     the half on macOS keeps its wrapping key in a key file. The operator
     documentation says FileVault is what protects the keystore against a
     copied disk.
- **STS-Q8 — RULED 2026-12-23 — who reads staking state.**

  **RULED (Rick, 2026-12-23):** the service is the only source of staking
  state. The wallet, the CLI and the graphical wallet read it over the
  channel under the status grant, through the wallet's one enrolled key,
  and store none of it. There are two levels of detail. The service
  keeps its own alarm record. SWR-Q5 is answered: alarms are shown at the
  next wallet open; a service that is not running is the service
  manager's to show, and the wallet says it cannot reach it. Nothing is
  pushed to a closed wallet.

  **RULED (Rick, 2026-12-25), added:** the serving endpoint's two cut
  totals, the connections its stall rule has ended and those its
  whole-response bound has ended (`shekyl-p-serve`,
  `REQUESTER_PROGRESS.md` §3.6), are shown at the detailed level of the
  status read, under the status grant, and nowhere else. They are never
  logged when they move (invariant 5).

  **RULED (Rick, 2026-12-25), later:** the two totals are added to the
  detailed level of the status read before the throttled Windows fetch
  (`REQUESTER_PROGRESS.md` §8 item 1), which records them. Until slice 8
  the status read is the wallet RPC's `staking_info`: its detailed level
  is the field `serving_cuts`, which `get_wallet_info`'s staking block
  does not carry. The wallet RPC has one credential, and its holder holds
  every level. Slice 8 moves the read to the channel, where the status
  grant decides who sees them.
- **STS-Q9 — RULED 2026-12-23 — the shard store, the gather and the
  plan.**

  **RULED (Rick, 2026-12-23):** the service owns the shard store, the
  gather and the plan from the request on. The wallet keeps only the slot
  high-water mark and the record of the funding it sent. The wallet takes
  the shard list from the service and computes the funding amount itself
  from the chain; it never displays the service's figure.
- **STS-Q10 — RULED 2026-12-23 — one persona, one service.**

  **RULED (Rick, 2026-12-23):** three checks. The wallet records each
  handoff as slot plus service fingerprint, and refuses a live slot to
  another service without the person's word that the first is gone.
  Before a handoff it asks its service which slots it holds. Before
  serving, the service fetches its persona's onion descriptor and refuses
  to serve if one newer than its own last exists, with a message naming
  which copy to stop.

  **RULED (Rick, 2026-12-23), added:** the person's word that the first
  service is gone, already required for a second handoff, also clears
  the service's onion check. The refusal message says when the old
  descriptor expires. The word travels in the handoff, under the handoff
  key's signature (STS-Q16), which only a holder of the seed can make.

  STS-F27 is the reading behind the third check, and §4.8 its limits.
- **STS-Q11 — the name RULED 2026-12-24, the words OPEN — the name of
  the binary and its words.**

  **RULED (Rick, 2026-12-24): the binary is `shekyl-stakerd`.** "Staker"
  stays the word for the person.

  **RULED (Rick, 2026-12-26), with STS-Q17: two binaries.** The custody
  half is `shekyl-stakerd`, and the serving half is `shekyl-shardd`. The
  runtime directories, the serving half's, take `shekyl-shardd` as their
  stem (§3).

  Open, for the input grammar round
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md)): its option table, its service
  words, the three grants' names and the words the wallet uses for the
  handoff and the stop. A new binary is a new Part there, carried by this
  lane: Part O (§36), proposed and not ruled, with the two binaries'
  tables and the link between the halves in IG-Q137 to IG-Q139.
- **STS-Q12 — RULED 2026-12-23 — the returned bond.** STS-F10: a release
  that pays persona keys returns the bond to keys the service holds.

  **RULED (Rick, 2026-12-23):** exit keys, with registered exit outputs.
  The service posts the release automatically when the cooldown admits
  it; the wallet sends the drain. The bond post carries a hash of the
  release's two output keys, and consensus refuses a release whose output
  keys do not hash to it. `bond_spend_sk` stays in the service for the
  persona's life; `unstake` hands over no key. This replaces the wording
  of the morning's first ruling and keeps its purpose: the service can
  never send the bond anywhere but the exit keys. §7 is the design.
- **STS-Q13 — RULED 2026-12-23 — one pair, two spenders.** STS-F14.

  **RULED (Rick, 2026-12-23):** by STS-Q12. The service makes the claims
  and the release, so the pair has one spender, and the wallet never
  needs it.
- **STS-Q14 — RULED 2026-12-23 — the claim for the last served epochs.**
  SL-D13 lets a claim follow the release and spend the release's two
  outputs. Those are now on exit keys, which the service cannot spend,
  so that path cannot be the service's. STS-F20 is the reading: the
  cooldown makes every owed claim possible by the block at which the
  release is first admitted, and not before it, so the last claim and
  the release tie and the service has to choose an order.

  **RULED (Rick, 2026-12-23):** the service claims everything owed, then
  posts the release. The claim-after-release path leaves the wallet's
  and the service's code. The consensus rule that admits a backlog claim
  is unchanged. The cost is eleven blocks on every release (STS-F20).
- **STS-Q15 — RULED 2026-12-23 — a fully slashed persona has no
  release.** Its bond is gone, so nothing pays the exit keys, and its
  pair stays on keys the service holds. Today the wallet sends that exit
  drain itself, with no release, once the slash is as deep as it needs
  (`engine/cadence/release.rs:480`; `MARKET_STAKE_ENTRY.md` SL-D13), and
  the persona serves on until its owner gives `unstake`.

  **RULED (Rick, 2026-12-23):** the service stops a fully slashed
  persona automatically, on the evidence the wallet uses today. Its pair
  goes to the exit keys, and the wallet drains it from there. A slash
  takes the bond only; the pair is the persona's own coins (SL-D13).
  This stop is the service's own act on chain evidence and carries no
  signature (STS-Q16 covers messages). No walk slashes a real persona
  today. The regtest that does is this lane's, in slice 6 of §8: the
  staking service lane is the persona serve lane.
- **STS-Q16 — RULED 2026-12-23, amended 2026-12-25 — a signed stop and
  a signed handoff.** The wallet's channel
  key is not encrypted, sits in the person's account and is shared by
  the CLI, the wallet server and the graphical wallet (STS-F23). So
  anything running as that person could tell the service to stop, and
  force a slash.

  **RULED (Rick, 2026-12-23):** every message that stops a persona's
  serving or ends its plan carries a signature from a control key, one
  for each slot, derived from the seed. The service receives the public
  half at the handoff. The key is hybrid, the scheme the persona's
  identity key uses. The signature binds the slot and a challenge the
  service issues. The status reads need the channel key only.

  **RULED (Rick, 2026-12-25):** a handoff is signed too. The ruling of
  2026-12-23 left it on the channel key. "A handoff takes the seed to make" holds for the wallet's own
  persona and not for one built from another seed, which is as well
  formed; anything running as the person holds the channel key and
  could hand the service a persona it did not expect. So the wallet has
  a handoff key, one for the wallet and not one for each slot, derived
  from the seed with the network bound. The service is enrolled with it
  beside the wallet's channel key, and refuses a handoff that does not
  carry its signature. The signature covers the service's challenge,
  the service's fingerprint and a hash of the handoff's contents: a
  handoff signed for one service is refused by another, and the slot's
  control key and exit keys arrive under the signature. Enrolling a new
  handoff key is refused while the service holds a persona that is not
  released, and the refusal names each one. The channel key alone reads
  status and nothing else; which slots the service holds is such a
  read.

  How it is carried is not part of the ruling. Proposed with the
  service's words (`INPUT_GRAMMAR.md` Part O, IG-Q131): the key is hybrid, the control
  key's scheme, so its public half is too long to type. The service is
  enrolled with its fingerprint, each handoff carries the public half,
  and the service checks the one against the other before the
  signature.

  The messages covered, as the wallet has them today: `unstake`, which
  stops a live persona for good or withdraws a stake that is still a
  plan (`engine/unstake_facade.rs:641`), and `cancel`, which ends an
  open stake before it is funded (`engine/stake_facade.rs:253`). Any
  later message that stops serving or ends a plan joins them. The
  handoff is signed by the handoff key, not a control key. Not covered
  by either: the status reads. The wallet's pause at close (`engine/stake_facade.rs:200`) has
  no message: the service does not close with the wallet. The control
  key is the fourth derivation of slice 1 (§8), with its label in the
  domain registry. The handoff key's derivation, its label and its
  pinned vectors come with slice 5, which builds the check.

- **STS-Q17 — RULED 2026-12-26 — where the service's Tor runs.**

  **RULED (Rick, 2026-12-26): C.** The service splits by key into a
  serving half and a custody half under two accounts, as below. §3,
  STS-Q5, STS-F9, §3's runtime directory and §8 carry it.
  `INPUT_GRAMMAR.md` Part O carries the halves' tables and words
  (IG-Q132, IG-Q137 to IG-Q139).

  **RULED (Rick, 2026-12-26): two binaries.** The custody half is
  `shekyl-stakerd` and the serving half is `shekyl-shardd` (STS-Q11). One
  binary in two roles would let the serving half's account run the
  program custody's macOS keychain item trusts, leaving the binary's own
  account check as all that stands between the halves (STS-Q7 point 4).
  A gate holds the two apart: the serving binary's dependency tree has
  no transaction builder or proof crate, and custody's has no Tor
  control client or shard server.

  STS-F28: a service that launches its Tor as its child runs Tor in the
  account that holds its keys. The adversary is a remote code execution bug in the pinned Tor,
  or in anything else that answers the onion. With the wrapping key it
  opens the keystore. It cannot take the bond, since a release pays only
  the registered exit outputs. It can take the persona's spend key, and
  with it every reward the persona is paid from then on, and its
  identity key, with which it can get the bond slashed (§4.1, first
  row). Three shapes, costed on Linux, macOS, Windows and FreeBSD.

  **A. Tor under its own account.** A second unit on each platform,
  which the service drives over a control socket.

  - Adds an account and a unit on each platform, and a control socket
    (a loopback control port with a cookie on Windows) that the service's
    account can open.
  - Gives up the inherited control connection, which today means no
    control port, port file or cookie exists. The supervisor no longer
    owns the process it restarts, and the hash check of the pinned Tor
    moves from the launch to the install or the unit. The node keeps
    its child launch, so the control client carries two launch paths,
    and the onion-key test (STS-Q7) runs against both.
  - Meets `SERVE_TARGET_SOCKET.md` §4.7 (SH-10) head on: a Tor under
    another account cannot enter the serve socket's 0700 directory, and
    widening the directory for it reopens the local port that round
    closes. SH-10's reopening criterion has to be answered.
  - Amends §3's Tor, launched as the service's own child.
  - Covers a Tor bug. Leaves a bug in our serving code (the serving
    endpoint and the serve socket's reader) in the process that holds
    every key.

  **B. Tor stays a child, confined.**

  - Tor's own sandbox is out. Its manual for the pinned version (0.4.9.18,
    the `Sandbox` entry) says it works only on Linux, and that "launching
    new Onion Services through the control port is not supported", which
    is how every persona's onion is published.
  - Linux: Landlock, applied to the child before it starts Tor, which in
    Rust is a pre-exec hook, so `unsafe` (rule 145) and a new dependency
    (rule 17). Whether it also stops the credential service's decrypt is
    to measure; with the drop of STS-F28 that route is closed anyway.
  - macOS: a sandbox profile for the child. Windows: a restricted
    token or an AppContainer for the child, through Win32 calls (rule
    145). FreeBSD: Tor has no Capsicum mode, and a jail needs root at
    each launch, so B there is A.
  - No account or unit is added, except on FreeBSD. Each mechanism
    needs an escape test on its platform, and each has its own gaps.
  - Covers a Tor bug as far as each mechanism holds. Leaves our serving
    code, as A does.

  **C. Split the service by key into two accounts.**
  `ArchivalPKeys` (`rust/shekyl-crypto-pq/src/archival_p.rs:470`)
  already separates the keys:

  - The serving half holds the onion keypair and the receipt key, and a
    body store key of its own (STS-F28). It runs Tor, the keyless walk
    that seals shards, the fill, the serving endpoint, the probe and
    STS-Q10's descriptor check, and answers the network.
  - The custody half holds the spend, view and ML-KEM keys, the
    identity key, `bond_spend_sk`, and the two public halves the bond
    post needs (STS-F9). It
    holds the handoff, the plan, the output scan, the post, the claims,
    the release and the transfers to the exit keys. It takes the
    wallet's channel, reads its own node, and submits through it. It
    needs no Tor and answers nothing on the network. It dials the
    serving half, so the serving half has no listener into custody:
    custody's surface to it is the replies custody parses, a small,
    fixed vocabulary.

  What crosses between the halves, each fact's kind and owner under
  rule 48, and what a serving half that lies can make custody do:

  | Fact | Kind and owner | Crosses | A lying serving half |
  | --- | --- | --- | --- |
  | The onion keypair and the receipt key | Secrets, in the serving half's keystore | Custody to serving, once, at the handoff; custody keeps the public halves and wipes the secrets | — |
  | The plan's shard set | Custody's record (the plan) | Custody to serving, when the plan is made | Gathers other shards or none: the persona's draws fail |
  | The persona's id, the endpoint, the person's word that clears STS-Q10's check | Custody's record of the handoff | Custody to serving, with the keys | Skips the check: two copies serve (§4.8) |
  | Shard seals and the body store | A view of the chain and a cache, the serving half's | Nothing: it walks and fills from its own node | Serves wrong bodies: the reader's check refuses them, and the persona's passes are lost |
  | The gather's readiness | Serving's state; custody asks before the post and stores none of it | Serving to custody | Says ready early: the bond posts before the shards are held, and the persona's draws fail |
  | A signed stop | Custody's record; custody checks the control key's signature | Custody to serving | Ignores it and keeps serving: the release still goes on custody's schedule |
  | The stop tip (STS-F21) | Custody's record, read from custody's own node once serving says it has stopped | Serving to custody: that it has stopped | Says so early: the release may outrun a last pass, and the persona loses that epoch's settlement, which STS-F21 accepts |
  | The serving counters (STS-Q8's `serving_cuts`) | Serving's, in memory | Serving to custody, on each status read | Misreports them |
  | Alarms | Each half's own record (rule 48: each records its side) | The status read gathers both | Hides its own |

  Every lie on that list harms the persona the way stopping does: it
  burns bond or loses a settlement, and moves no coin.

  - Adds an account, a unit and a wrapping key on each platform (two
    systemd credentials, two keychain items, two TPM-backed keys, two key
    files), one key pair enrolled between the halves at install, and a
    second runtime directory.
  - Keeps the Tor launch as it is: Tor stays a child, SH-10 holds as
    written, and the supervisor, the hash check and the onion-key test
    are unchanged.
  - Amends §3, STS-Q5's accounts,
    STS-F9's one bundle (`ArchivalPKeys` splits into two secret types in
    `shekyl-crypto-pq`, rule 36), the runtime directory table,
    `INPUT_GRAMMAR.md` Part O (rule 83: one table for each binary, or one
    binary with two roles) and rule 148's rows (two programs, two
    keystores).
  - Changes slices 4 to 9. Slice 4: the keystore takes any key set, run
    twice. Slice 5: two accounts, two units, the channel between them on
    `shekyl-rpc-channel-server` with a vocabulary of its own. Slice 6:
    the stake engine splits into a serving engine and a custody engine,
    and the persona scan into its two walks. Slice 7: the wallet enrols
    with custody only, and the handoff's wire is unchanged. Slice 8: the
    status read asks the serving half for its counters. Slice 9: the
    descriptor check is the serving half's.
  - Covers a Tor bug and a bug in any of our code that answers the
    network. A full compromise of the serving half holds two keys that
    move no coins, the body store, and its channel key to custody.

  **Why C.**
  - It is the only shape that covers our own serving code as well as
    Tor.
  - It leaves Tor's launch as built and as SH-10 rules it.
  - It costs the most of the three, and costs least now, before slices 5
    and 6 are written.
  - It makes A and B unnecessary: a Tor bug reaches only the serving
    half.

  What it leaves exposed:
  - A compromised serving half can burn bond: by stopping, by the lies
    in the table above, or by serving the persona's onion from elsewhere.
  - A compromised custody half is §4.1's first row, reached through the
    replies of the user's own node, the wallet's channel (enrolled keys
    only) and the serving half's replies.
  - An administrator-level compromise is as §4.1.
- **STS-Q18 — RULED 2026-12-26 — the keystore's blocks.** What each
  half's keystore stores, how a block is sealed, and what a half checks
  before it uses a key. Worked out with the Crypto Audit lane, which
  owns `shekyl-crypto-pq` and will review its part. Slice 4 builds it
  (§8).

  **RULED (Rick, 2026-12-26), as written here, with the rulings marked below:** each half stores the
  seeds its keys are made from, not the keys themselves, as the Crypto
  Audit lane proposed, with three requirements:
  1. Each block stores the public half of every key its seeds rebuild.
     At start the half rebuilds each key, compares it with the stored
     public half, and on a mismatch refuses and raises the alarm. It
     never signs with a key that differs from the stored public half.
  2. The header (layout version, network, slot, and which half) is
     bound into the block's encryption as associated data.
  3. This text lists each block's seeds by name. A test shows that
     neither block's seeds make a key outside its list. The custody
     block holds no seed for the exit keys, the control key, the
     handoff key or the claim keys.

  Why seeds and not the keys:
  - Every seed has a fixed width, and every value of that width is a
    valid seed. Reading a block back checks its header, its length and
    its version, and refuses anything else with a typed error (rule
    44). Storing the keys instead would need a new parser for each
    secret-key type: ML-DSA-65, FN-DSA-1024, ML-KEM-768 and the hybrid.
  - The keys are rebuilt by the same key generation the slot's vectors
    pin (`ARCHIVAL_P_DERIVE_V2`), so the path that stores keys is the
    path that derives them.
  - The rebuild costs about half a second for each persona at each
    start on the floor device. A whole slot's derivation is 466 ms on a
    Pi 4 (`docs/benchmarks/ba_t33_fn_dsa_floor_device_20261015.md`).

  **The serving block.** Three seeds, 96 bytes:
  `ARCHIVAL_P_HS_ID_INFO` (the onion keypair),
  `ARCHIVAL_P_RECEIPT_ED_INFO` and `ARCHIVAL_P_RECEIPT_FN_DSA_INFO`
  (the receipt key). Public halves stored: the onion public key and
  `receipt_sign_pk`.

  **The custody block.** Eight seeds, 352 bytes:
  `ARCHIVAL_P_SPEND_INFO`, `ARCHIVAL_P_VIEW_INFO` and
  `ARCHIVAL_P_KEM_INFO` (64 bytes each; the payment keys),
  `ARCHIVAL_P_ACCOUNT_SIGN_INFO` and `ARCHIVAL_P_ML_DSA_INFO` (the
  identity key), `ARCHIVAL_P_BOND_SPEND_ED_INFO` and
  `ARCHIVAL_P_BOND_SPEND_ML_DSA_INFO` (`bond_spend`), and
  `ARCHIVAL_P_RELEASE_TX_SEED_INFO` (the release's transaction key,
  rebuilt only through `TxKey::from_release_seed`, so the key still has
  no constructor from bytes). Public halves stored: the spend, view and
  KEM public keys, the X25519 key, the identity key, `bond_spend_pk`
  and the release's `R`. Beside them, four public values the custody
  half cannot rebuild: `receipt_sign_pk` and the onion public key, which
  the bond post needs (STS-F9), the persona destination's claim anchor,
  which a payment to the persona binds, and the exit destination, the
  exit keys' public half (their spend, X25519 and ML-KEM-768
  encapsulation keys and their claim anchor), which the release pays
  (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4). The first two are read by the
  decoders that already exist. The anchor is 32 bytes, read as stored.
  The destination is four fixed-width fields, and every value of those
  widths is read; a key that does not parse is refused
  where an output is built to it. The destination is set by the wallet's
  derivation or by the authenticated block, and by nothing else. One
  function at open names the slots: the exit keys cover the probe window
  the release watch reads and every slot with a persona bundle, each
  derived once and moved into the key owner, and each bundle takes its
  destination from that set. A bundle slot with no exit keys is a typed
  error at open (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). The hash of the release's two
  outputs is not stored: the custody keys compute it from their release
  key and their destination (Rick, 2026-12-27).

  Not in either block: the exit keys (`ARCHIVAL_P_EXIT_SPEND_INFO`,
  `ARCHIVAL_P_EXIT_VIEW_INFO`, `ARCHIVAL_P_EXIT_KEM_INFO`), the control
  key (`ARCHIVAL_P_CONTROL_ED_INFO`, `ARCHIVAL_P_CONTROL_ML_DSA_INFO`),
  the claim keys, and the handoff key, which is the wallet's, derived
  once for each wallet and not for each slot. Its label arrives with
  slice 5, and the exclusion test takes it then.

  **The body-store key.** The serving half's body store has a key of its
  own (STS-F28): 32 random bytes, the serving half's alone, with no
  seed and no slot. It is a third kind of block. Its header carries no slot field.
  The kind decides whether a slot follows, so there is no zero standing
  in for "no slot" (rule 43). It is made from the operating system's
  random source and sealed in `shekyl-crypto-pq`. What uses it once
  opened is the serving half's code: it passes the key's bytes
  (`PersonaBodyStoreKey::key_bytes`) to `shekyl_p_store::derive_store_key`,
  which derives the store's own key under its registered label
  (`shekyl/p-store-aead-v1`), as the wallet's body store does from its file
  key. **STAGED** (rule 23): `key_bytes` has no caller until the serving
  half's start, slice 5 of §8, which is that consumer.

  **Sealing.** `shekyl-crypto-pq` seals and opens every block. The
  seeds leave that crate in two forms only, both its own: the sealed
  block at rest, and the handoff form below, which travels inside the
  channel's encryption. No other crate reads a seed from either (rule
  36). The keystore crate
  only fetches the wrapping key from the platform's store (STS-Q7) and
  reads and writes files.
  - The block is a clear header, then a 24-byte nonce, then the
    XChaCha20-Poly1305 ciphertext, as the wallet file's envelope is
    built (`wallet_envelope.rs`).
  - The header is a magic of 8 bytes, the layout version, the network,
    the kind (custody, serving or body store) and, for the first two,
    the slot. The whole header is the associated data (requirement 2).
  - The platform's 32 bytes are a key that wraps, not the cipher's key.
    The cipher's key for each kind comes from it by HKDF-SHA-512 under a
    new label, registered in the domain registry, with the kind in the
    info. So a block of one kind cannot be opened as another, even
    under the same wrapping key.
  - Each seal takes a fresh nonce from the operating system's random
    source. A failure to get one is a typed error.
  - Opening takes the expected kind, network and, for a persona's
    block, slot, the slot of the file it was asked for. It compares
    them with the clear header and refuses a mismatch with a typed error
    naming the field, before any decryption. The header is also the
    associated data, so a header edited to pass that comparison fails
    the tag.
  - **RULED (Rick, 2026-12-26):** a block's slot is taken from its
    authenticated header and checked against the slot expected, never
    from the file name. A block renamed or copied to another slot's
    file is refused, naming both slots.

  **The start's check (requirement 1).** For each block, the half
  rebuilds every key from its seeds, encodes each to its canonical
  bytes and compares them with the stored public half. The comparison
  is over public bytes and needs no decoder. A mismatch is a typed error
  that names the key, never its bytes, and the alarm says which persona
  and which key.

  **RULED (Rick, 2026-12-26):** a mismatch refuses that persona alone.
  The half keeps serving or holding the others, and the alarm names the
  one refused. Refusing the whole half would stop personas whose blocks
  are sound and burn their bonds, and would protect nothing, since the
  refused key is never used. A fault in the code that rebuilds the keys
  fails every block at once, and the half then holds none.

  **The types** (`shekyl-crypto-pq`, a new module beside
  `archival_p_slot.rs`):
  - `derive_persona_handoff(master_seed, &ExitKeys, &SlotClaimAnchors)`
    makes both seed sets; the slot and network are the exit keys'. It is
    the wallet's, at the handoff, and uses the slot's labels
    with no new domain string. `derive_archival_p_keys` becomes "derive
    the seed sets, then build from them", so there is one key-generation
    path.
  - A half's keys are built only from its seeds, by `from_seeds`, which
    returns the half or the mismatch. `ArchivalPKeys` becomes the pair
    of the two halves. Its bond-post, payment-destination and identity
    accessors move to the custody half and stay on the pair as one-line
    calls, so each still has one producer and the wallet's callers keep
    their method calls.
  - The seed types, the wrapping key and the opened body-store key are
    wiped on drop, not `Clone`, show no bytes in `Debug`, and have no
    accessor that yields a seed. Each seed sits at one heap address
    (`HeapSecret`), as the crate's FN-DSA secret does, so a move copies
    no seed. Rule 135 has the crate's long-lived secret types lock their
    pages and keep them out of a core dump; none does yet, and these
    types join the ones the secrets-storage work locks
    (`docs/FOLLOWUPS.md`, the row on rule 35's OS-level section). Each
    half's process is not dumpable meanwhile, from the first statement of
    its `main` (STS-Q7, slice 5).
  - Each seed set has two forms, and `shekyl-crypto-pq` writes and reads
    both. The sealed form is the one at rest. The handoff form is the
    seed set's fixed-width bytes with the same header, written into a
    locked buffer that is wiped on drop. It travels inside the channel's
    encryption, from the wallet to the custody half and, for the serving
    seeds, on to the serving half (§3's table of what crosses). The
    channel's code carries the buffer and never reads a seed from it;
    the receiving half hands it back to `shekyl-crypto-pq`, which
    rebuilds and checks the keys (requirement 1) before the half seals
    them under its own wrapping key.

  **Tests and vectors.**
  - Each seed type has a constant list of the labels it expands. One
    test checks that each list is this text's, that the two lists share
    no label, and that neither holds an exit, control, claim or (from
    slice 5) handoff label. A second checks that `from_seeds` rebuilds
    exactly that half's keys, each equal to the `ARCHIVAL_P_DERIVE_V2`
    public keys. Together they show that no key is made outside a list
    (requirement 3).
  - A vector pins each kind's whole sealed encoding, from a fixed seed,
    wrapping key and nonce: header, nonce and ciphertext. A change to
    the layout then fails the vector before it can ship without a new
    layout version.
  - The body-store kind's vector pins its header and associated data.
    Round trips and refusals cover the rest: wrong kind, wrong network,
    a changed header byte, a changed ciphertext byte.
  - A persona's block renamed to another slot's file is refused at the
    header; one whose header slot was edited to match is refused at the
    tag. One test holds both.
  - Each kind is a persisted block: a version constant, a fixture
    snapshot under rule 142 with the gate's scope widened to take it,
    and a rule 148 row of kind secret, one row for each kind.

  **The keystore crate** takes any number of blocks, and the two halves
  each run one (§8, slice 4). One file for each block, written to a
  temporary name, synced and renamed into place. A persona's files go
  when the persona ends. The serving half's goes when it stops the
  persona for good. The custody half's goes when its last act for the
  persona is done: a release that is final, a cancellation before the
  funding, or, for a fully slashed persona, the send of its pair to the
  exit keys once it is final (§3).

  **RULED (Rick, 2026-12-26):** the wrapping key is never a command-line
  argument, an environment variable, or a file outside its store, on
  any platform. Where an installer hands it to the platform's store, it
  goes on standard input or through the store's own interface. The
  platforms' stores for the wrapping key are STS-Q7's:
  - **Linux:** on systemd 256 and later, a credential scoped to the
    half's account, which the half decrypts as that account with
    `systemd-creds --user decrypt`, the path STS-F28 measured. On 251 to
    255, the `LoadCredentialEncrypted=` file, kept in systemd's encrypted
    credential directory, `/etc/credstore.encrypted/`, under the half's
    unit's name (`<unit>.wrapping-key`), which the unit names in full;
    the install makes that directory the superuser's alone when it is
    absent. The half reads systemd's decrypted copy at its fixed path
    under `/run/credentials/` and not through the service manager's
    environment (rule 83). Below 251, a key file in the half's account:
    `has-tpm2`, which the install needs to choose the binding, arrives in
    251 (Rick, 2026-12-28).
    The install makes the credential with `systemd-creds encrypt`, the
    key on standard input and the ciphertext on standard output, and
    writes that file itself, the way it writes the key file. The half
    reads the file and passes the ciphertext back on standard input to
    `systemd-creds --user decrypt`. Neither call is given a path. The
    install records which store and binding it made; the half reads that
    record and does not choose again (STS-Q7 point 1). The install asks
    the host only what it can answer: no systemd is its marker directory,
    `/run/systemd/system`, absent; the version is `systemctl --version`'s;
    the TPM is `systemd-creds has-tpm2`'s first word, `yes`, or `no` or
    `partial` for none it can use, because its exit status is the set of
    what is missing. A probe that fails refuses the install and names the
    probe; it is never read as no systemd or no TPM (Rick, 2026-12-28).
    The owner and mode of each file the install gives the half are set
    on the file's creating handle, never by its path.
  - **Windows:** a key held by the TPM's key storage provider under the
    half's virtual service account, which unwraps the wrapping key at
    each start, as STS-F25 measured. With no TPM, the software key
    storage provider under the same account, and the status read names
    it. The calls go through `windows-sys`, already in the tree, in the
    crate that holds the workspace's Windows security calls
    (`shekyl-win-sec`, rule 145).
  - **macOS:** a System keychain item that trusts only the half's
    signed binary. The half makes its own item at its first start, in
    its own process, so the key is never an argument to a tool; or, if
    the platform does not let a daemon that is not root add an item to
    the System keychain, the installer makes it and gives the key in a
    way that is not an argument. The half reads it in its own process,
    so the trusted program is the half and not a tool it runs. No crate in the tree reads the keychain. Reading it needs one,
    checked at its source under rule 17 before it is added, or
    bindings of our own in a crate that carries `unsafe` (rule 145).
    Slice 4's macOS measurements (§8) decide which of the two makes
    the item, and between the item and the key file. Until a signed
    build is measured, a key file in the half's account (STS-Q7 point
    4).
  - **FreeBSD:** a key file in the half's account.

## 6. Where the Round 1 brief and the code disagree

- "Through the daemon's install library" on three platforms: the library
  acts on Windows only (STS-F24).
- "Its own grant table": the channel's server half and its grants are
  the daemon's today (STS-F23).
- The duplicate-key guard cited at `ledger_indexes.rs` is the Principal
  ledger's. The persona scan's step has none (unverified against its
  scanner variant). The exit-key scan needs none of that kind: it reads
  only a release's own transaction, known by its bond input, and holds
  each output once, by its transaction and place and by its key image
  (STS-F18).
- "The reward pair, never the bond": true from the bond post on. Before
  it the funding is a persona coin and the hash is the service's to
  write (STS-F26). Ruled accepted on 2026-12-23 (§3).
- The RPC lane's summary said the install refuses a directory others can
  write. It reports it and goes on (STS-F24).

One statement is still carried on a brief's word alone: that the claim's
shape freezes at genesis (STS-Q3).

## 7. Registered exit outputs — PROPOSED design; a consensus change with its own PR

STS-Q12 rules what this does. How it does it is proposed here and is not
ruled. The DRS lane builds it (Rick, 2026-12-23): the bond post's wire,
the bond record and the release's judge. This section is that lane's
starting brief, and it runs its own design round on it before building
(rule 126). The staking service lane builds slice 1 of §8 first and
hands it over, since the release's check depends on it. The chain forge
lane forges Chain L again after the DRS lane's PR.

**Keys and labels.** Three new derivations for each slot, beside the
persona's in `shekyl-crypto-pq` (rows of the one label family in
`archival_p_label.rs`), each HKDF output under its own label
(STS-F1): the exit keys (a spend key, a view key and an ML-KEM-768 key,
the shape of a persona's payment keys), and the release's transaction
key, through a new constructor in `tx_key.rs`, the one place a
transaction key is made. The hash takes one more domain string. All of
them are registered in `CRYPTO_DOMAIN_REGISTRY.tsv` and pinned by its
test in the change that adds them
([`SIGNATURE_ALIGNMENT.md`](SIGNATURE_ALIGNMENT.md) §5); the registry
lists strings that exist in code, so they are not registered ahead.
Their vectors run on both architectures, like the persona's. The same
slice derives the slot's control key (STS-Q16), which is no part of this
consensus change.

**What the hash covers** is every part of the two outputs that does not
depend on the amount, not the output keys alone: the output key, the view
tag, the encrypted amount's tag byte, the encrypted label, the KEM
ciphertext and the leaf point `CM`, the first 32 bytes of the `0x07` PQC
leaf entry. The output constructor fixes all of these from the
transaction key, the position and the recipient. The commitment and the
eight encrypted amount bytes take the amount, and the entry's 32-byte
record is to bind it
([`PQ_OUTPUT_KEY_CUSTODY.md`](PQ_OUTPUT_KEY_CUSTODY.md) `OKC-F6`), so
those are not covered (Rick, 2026-12-24). The keys alone would leave the
leaf free: spending an output
takes a signature under the hybrid key its leaf commits to, and consensus
admits a leaf at creation after checking only that it is a valid point,
never against the output key. A release that kept the registered keys and
published another leaf would return the bond to outputs the exit keys
cannot spend; the wallet's scan marks such an output received and
unspendable. An output whose leaf point is right and whose published
record differs beside it is reported and stays spendable, because a
spend signs for the leaf point (`REO-Q3`). The hash is `exit_outputs_hash` in `shekyl-crypto-pq`, one
function over public bytes, bound to the chain's network id because the
consensus crate holds that and never the network's name id. Its
32-byte type, `ExitOutputsHash`, is `shekyl-types`', so that the bond
record and the bond post can carry it.

**At the handoff** the wallet derives the exit keys and the release's
transaction key, builds the release's two outputs ahead of their amounts
(STS-F17; `release_outputs_ahead`, which runs the constructor's own
amount-free part), and hashes them in the order the transaction key
places them. It hands the service the persona bundle, the exit keys'
public half, the transaction key and the hash.

**The bond post** carries the hash, 32 bytes, in every post of every
kind of bond: one rule for market and complete-tree bonds and for every
network (rule 171). The record keeps it.

**The release** has exactly two outputs already (CEN-H21). Its rule gains
one check: the hash of its two outputs' amount-free parts, in their
order, equals the record's. The amounts are free, as they must be
(STS-F17).

**The wallet** checks the hash in each of its personas' records when the
bond watch sights the post, and raises an alarm on a mismatch
(STS-F26). It scans for its exit keys, and takes the returned bond from
the release transaction, known by its bond input, never from another
output under those keys (STS-F18).

**What it touches** is STS-F22: the wire, the record and its codec, the
store's schema version, the release's judge, every producer of a bond
post, and Chain L.

Nothing binds the hash to the wallet before the post, and that is ruled
accepted (§3, STS-F26).

**The service can derive the exit outputs' post-quantum keys.** It
holds the release's transaction key, so it can derive each exit
output's shared secret, and an output's per-output signing key derives
from that secret alone
([`PQ_OUTPUT_KEY_CUSTODY.md`](PQ_OUTPUT_KEY_CUSTODY.md) `OKC-F2`). The
hash stops the service publishing a different entry. It does not stop
the service knowing the honest entry's key. Two rulings of that round
(Rick, 2026-12-23) touch this design, and its Round 1 writes out the
first:

- `OKC-Q1`: an output's record binds a 32-byte anchor of claim keys
  that only the recipient holds. The exit keys gain such an anchor, and
  so does the persona destination, and the handoff carries both anchors,
  never the claim keys
  ([`PQ_OUTPUT_KEY_CUSTODY.md`](PQ_OUTPUT_KEY_CUSTODY.md) §12.4). In
  `shekyl-crypto-pq` the wallet makes them with
  `derive_persona_claim_public_keys` and `derive_exit_claim_public_keys`,
  each a `ClaimPublicKeys` whose `anchor()` is the `ClaimAnchor` handed
  over. The custody half reads one with
  `ClaimAnchor::from_wire_unverified`: an anchor is not a key and proves
  nothing by itself, and the anchors arrive under the handoff key's
  signature, which is what the half checks. The `0x07`
  entry stays 64 bytes, and the hash covers its leaf point alone
  (above). The anchor closes
  the gap where it matters: a claim on an exit output must also sign
  under a claim key, and the service never holds one. It closes nothing
  for a live v3 spend, which the exit keys' spend key guards as before.
- `OKC-Q2`: a transaction key is built from a 32-byte seed, a persona's
  release included: its seed is the slot's
  `shekyl-archival-p-release-tx-seed-v1` output. What the wallet hands
  the service for the release is that seed, the key's stored form.

**What the hash does not close**, read while slice 1 was built:

- *The amount-dependent fields are the builder's.* A release whose
  commitment or encrypted amount is wrong is refused by the recipient's
  scan. That burns the returned bond and takes none of it.
- *One transaction key, more than one transaction.* No consensus, pool or
  scanner state is keyed on a transaction's public key. A retry sends the
  same bytes. A release that cannot be mined as signed is rebuilt at other
  amounts under the same key, so two releases that were both broadcast
  share each output's mask and amount key. Their commitments differ by
  the difference of the amounts, which the two public fees already give.
  The eight encrypted amount bytes are an XOR under the same key stream
  in both versions (`rust/shekyl-crypto-pq/src/output.rs:619`), so an
  observer of both also learns the XOR of the two amounts, a few low bits
  of the change output's amount. Accepted (Rick, 2026-12-24, `REO-Q2` of
  the registered exit outputs round): both versions spend the same
  inputs, so only one reaches the chain; the bond total and the fees are
  public; and both outputs belong to the exit keys. The service keeps no
  record of the amounts it signed under a key and refuses no rebuild, and
  the release key's derivation takes no index. An outbound payment proof
  publishes the transaction key and would open every release built from
  it; the release lane keeps no such key today.
- *One slot, one release.* The release's transaction key and the exit
  keys are per slot, so two releases from one slot would pay the same
  output keys, and only one of the two could be spent. Consensus admits
  one release per persona. A persona joins once: a second join is refused
  while its record exists (`RecordExists`,
  `rust/shekyl-archival-retention/src/bond_post.rs:272`), and a release
  keeps the record. A release takes the whole bond
  (`DebitNotFullBalance`), a released record has nothing to release
  (`NothingToRelease`, `rust/shekyl-archival-retention/src/bond_post.rs:307`),
  and nothing credits it again: a reinstatement restates holdings that a
  released record no longer has. The derivations rest on those rules. A
  change that let a persona bond again would need something per bond in
  them.
- *The leaf record is the builder's.* The hash covers the leaf point
  and not the record. A release that carries the registered point and a
  wrong record spends today and fails its claim after a break. Accepted
  (Rick, 2026-12-24).

## 8. Build order — PROPOSED, not ruled

Slices in order, each bundled by what validates it (rule 119). Slices 1
and 3 are built; of slice 4, the onion-key test (STS-Q7) and its first PR,
the block store with the Linux stores and the key file (its Windows and
macOS stores are its second and third PRs); and of slice 5, the two
processes: each half's binary with the rows its process, key and log take,
its data directory checked and never created, its key switches acting
on the default key only after that check, its lock, the plan step and
the arena's start, and the root that starts and stops it, held apart from
the other half by `scripts/ci/check_staking_halves_apart.py`. Each half's
alarm and status owners come with the channels, where the status grant
reads them (Rick, 2027-01-02). The first five slices touch none of the
wallet's owners and go ahead of the owners packages (STS-Q1; slice 4 by
Rick's ruling of 2026-12-25, slice 5 by his ruling of 2027-01-02). Every
later slice still waits for them. STS-Q7's three measurements are done and its
four points ruled (2026-12-26). From slice 4 on, the service is two halves
(STS-Q17).

| Slice | What | Validated by |
| --- | --- | --- |
| 1. Exit and control derivations. Built first and handed to the DRS lane | The exit keys, the release's transaction key, the control key (STS-Q16), and the two output keys built ahead with their hash and its domain string, in `shekyl-crypto-pq`. Registry rows and pinned vectors | The crate's vectors on both architectures; the domain registry gate |
| 2. Registered exit outputs. The DRS lane's; the chain forge lane forges Chain L after it | §7's consensus change, in its own PR after its own design round: wire, record, schema version, the release's rule, every producer, Chain L forged again | The consensus conformance suite, the forged chains, the schema snapshot gate |
| 3. A channel server any program can take | The listener, the enrolment store and the session index out of the daemon's crate, in `shekyl-rpc-channel-server`; grants as a vocabulary the host supplies. The daemon moves onto it with no change on the wire. The host is handed the record stream. The HTTP loop above it, one message at a time with the running call's progress records, is `shekyl-rpc-channel-http`, a crate beside the server's that both hosts call (STS-Q6) | The channel's tests and the daemon's RPC suite, unchanged; a second host with grants of its own, at the server and at the loop |
| 4. The keystore | One encrypted format, a wrapping-key provider for each platform as STS-Q7's four points rule it, and any key set: each half has a keystore of its own (STS-Q17). The blocks are STS-Q18's: each half's seeds and the public halves they rebuild, sealed in `shekyl-crypto-pq` with the header as associated data, and the body-store key as a third kind. Three PRs (2026-12-27): the block store with the Linux stores and the key file; then Windows, in `shekyl-win-sec`; then macOS, which keeps a key file until a signed build is measured | The format's vectors; STS-Q18's label-list and rebuild tests; a run on a host of each platform, with and without a TPM, that also shows the refusal a half stays up to report, and the binding the status read names; on Linux, first, the ruled combination as a whole: a credential scoped to the half's account, bound to the TPM and the host key with no PCR, decrypted by that account; on macOS, on a signed build, a second binary in the account and the other half's account each refused the item, and an upgraded binary still reading it; a test that after `ADD_ONION` with a key from the keystore Tor's data directory holds no onion key (STS-Q7) |
| 5. The service's shell | Both halves: their binaries, `shekyl-stakerd` and `shekyl-shardd`, with the tables `INPUT_GRAMMAR.md` Part O gives them, their two accounts, their install on Linux, macOS, Windows and FreeBSD, their stop; the serving half's runtime directory (§3) and its own Tor (the wallet's Tor manager, moved here); the custody half's channel listener with three grants; the channel between the halves, with a vocabulary of its own; the handoff key's derivation in `shekyl-crypto-pq` with its registry row and vectors, the enrolment of the wallet's two keys with the custody half, the checks of a signed handoff and a signed stop (STS-Q16); the custody block stores the slot's control public key as a carried value, inside the seal, with a layout version bump, and a restarted half checks a signed stop against it (Rick, 2026-12-27); and the words (STS-Q11); on systemd 251 to 255 the `OnFailure=` start with no credential (STS-Q7 point 1); before the custody half posts a bond, it compares the `receipt_sign_pk` and onion public key it carries with the public half the serving half reports for that slot, and refuses the post on a mismatch, naming the key (Rick, 2026-12-27); a persona the plan holds with no block is an alarm (2026-12-27); on Linux each half's unit carries `MemorySwapMax=0` and no memory limit of its own (STS-Q7, Rick, 2026-12-28); core dumps off: `shekyl_process::start` with the half's plan step first in each half's `main` (rule 135; STS-Q7, Rick, 2026-12-28; `SECRET_STORAGE.md` `LS-Q10`, Rick, 2027-01-01); the custody half's arena plan (`SECRET_STORAGE.md` §4; Rick, 2027-01-01), started after the crate's step 2a lands (`SECRET_STORAGE.md` §16.9) and built after the persona halves' key types move onto the arena, the crypto audit lane's next PR after step 2a and ahead of step 2b (Rick, 2027-01-02); the slice uses the crate and those types and changes neither: the wallet states its slot count at each channel open, the half keeps it as a record of its own and plans for the larger of that and the slots it holds, plus 32 spares; a stated count above the current plan is recorded and the half exits with a code its service manager restarts on (one restart, not one for each 32 slots); a count it could not lock is refused when stated, and the old plan stands | The launch-recipe gate; the gate that holds the two binaries' dependency trees apart (STS-Q17); an install, a reboot and a failed exit of each half on a host of each platform, and on Linux each half's `memory.swap.max` read as 0; on each platform, each half shown not dumpable and with no core limit; a refused credential on systemd 255; a custody half started with no state, stated a count past its plan, restarted once and then holding every slot; a stated count it cannot lock refused, with the old plan standing |
| 6. Personas in the service | `ArchivalPKeys` as the two halves' secret types in `shekyl-crypto-pq` (STS-F9), already on the arena: the crypto audit lane moves them after the crate's step 2a and ahead of step 2b (Rick, 2027-01-02), and the slice uses them and the crate and changes neither. The stake engine in two: the serving half's (the keyless walk that seals shards, the body store with a key of its own, the fill, the serving host, the probe) and the custody half's (the output scan, the plan, the post, the claims and the release), each run from its own keystore. Every owed claim before the release (STS-Q14). The no-bond transfer to the exit keys, and the stop and transfer of a fully slashed persona (STS-Q15) | The stake engine's suite moved with it; the local Chain L walk through the service; a regtest that slashes a real persona |
| 7. The wallet's side | The signed handoff to the custody half and its record, the signed stop, the funding from the service's shard list, the check of the posted hash, the exit-key scan and the drain from the exit keys. In the same change, the wallet's own staking paths, its unit and its two options go, and so does the wallet's Tor manager: it existed so that the wallet could serve shards, and it moves to the service (Rick, 2026-12-23) | The wallet's suite; the local walk end to end with no state made by hand |
| 8. Reading staking state | `staking_info` and the alarms over the channel, for the CLI and, in a paired change, the graphical wallet. The custody half answers, and asks the serving half for its counters and its alarms | The wallet RPC contract's tests; the graphical wallet's |
| 9. One persona, one service | STS-Q10's three checks, the third in the serving half, and the restores of §4.9 | A second service and a cloned one on the testnet |
| 10. The testnet walk | Stake, serve, claim, unstake, release and drain on the real system, on each platform | The market walk on the alpha.14 testnet after the cut |

Slices 6 and 7 build apart and run only together: `dev` builds after
each and stakes again after the second.

## 9. Out of scope

Neither is designed in this round. Each names what reopens it.

- **Group wallets staking through the service.** A group wallet does not
  stake at all in this version (multisig R-32). Reopens when a group
  wallet's staking is designed.
- **A service serving personas of more than one wallet.** One service
  serves one wallet (ruled, §3). More than one would hold
  two Principals' personas in one process and one onion host, which is a
  link §4.2 does not have. Reopens if a host with several wallets cannot
  run one service for each.
