# Staking service: persona keys in their own service

**Status:** OPEN, Round 0 (posed 2026-12-23; STS-Q2 ruled 2026-12-23). A
public design round. Nothing here is ruled except the two lines in §3
marked "Rick" and STS-Q2. The round
exists to be wargamed: §4 is the wargame and §5 the questions put for
ruling. No code is built from this document until its questions are ruled.

**Ground:** every code anchor below was verified at `dev` `b6f5b9706a`.
Where the round's brief and the code disagree, the code wins, and §6 lists
each place.

**Identifier families:** `STS-F1…STS-Fn` (findings) and `STS-Q1…STS-Qn`
(questions), registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md)
§2 at birth. The two prefixes were checked distinct from each other and
from every registered family (`check_index_prefix_uniqueness.py`).

**What this round may replace:** SWR-Q3's downgrade and SWR-Q5 in
[`STAKING_WALLET_RESTART.md`](STAKING_WALLET_RESTART.md), and the macOS and
Windows per-user work SWR-Q1 rules. Whether and when is STS-Q1; STS-Q2
is ruled and holds that work until then.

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

## 2. Findings — STS-F1 to STS-F17

STS-F1 to STS-F14 and STS-F17 were read at the ground. STS-F15 and
STS-F16 are measurements, dated in their own lines. Paths under `engine/` are in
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
  signing paths" (`engine/signer.rs:34`). A third kind amends that
  sentence.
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
  (`engine/lifecycle/assemble.rs:536`). A service's bundle is a narrower
  type that does not exist yet: the payment keys, the identity key, the
  receipt key and the onion key, without `bond_spend_sk`. A service that
  restarts alone also keeps that bundle at rest, which the contract above
  forbids today (STS-Q7).
- **STS-F10 — the returned bond is a persona coin.** The release's two
  outputs go to the persona's own keys (STS-F3), and are spendable with
  the persona's spend key like any persona coin (STS-F2). The bond-spend
  key stops a serving host from *posting* a release
  (`engine/stake_engine/release.rs:377` to `:381`). It does not stop a
  holder of the persona's spend key from spending what a release returned.
  A service that keeps the spend key for the persona's life can spend the
  returned bond from the release's confirmation until the drain confirms
  (STS-Q12).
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
  gather is a task of the stake engine (`engine/stake_engine/open_stake.rs:536`),
  and the serving host starts from the same process
  (`start_serving_if_staker`, `engine/stake_engine/serving/start.rs:128`).

- **STS-F14 — the claims and the release spend the same two coins.** A
  claim spends the persona's pair and pays a new pair
  (`engine/stake_engine/claim.rs:287`); the release spends the pair the
  last claim left (`engine/stake_engine/release.rs:227`). Whoever signs
  the release needs that pair's records and membership paths, which come
  from the persona scan's state (STS-F4), and needs the pair not to be
  spent again by a claim. Under §3 the claims are the service's and the
  release is the wallet's, so one pair has two spenders (STS-Q13).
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

## 3. The proposal

A persona engine as a third signer kind, in its own service binary. Send
and fund do not exist on its type. STS-F5 is what that rests on, and what
of it is not built.

| Step | Who | Key |
| --- | --- | --- |
| `stake`: derive slot S's bundle and hand it over | Wallet, attended | seed |
| Gather the shards, report ready | Service | none |
| Funding (SL-D19 unchanged) | Wallet, attended | Principal spend |
| Bond post at its due | Service | persona identity and payment keys |
| Serving, receipts, onion | Service | receipt, onion |
| Claims, on the epoch schedule | Service | persona identity and payment keys |
| `unstake`: stop serving | Wallet tells the service | none |
| Release, then drain | Wallet, attended | `bond_spend_sk` and the persona's payment keys, rederived from the seed |

- **RULED (Rick, 2026-12-23).** The wallet signs the release and the
  drain, so the service never holds `bond_spend_sk` or the Principal's
  destination.
- **RULED (Rick, 2026-12-23).** Claims must not follow a person's
  attendance. So claims stay in the service, and the service holds the
  persona's spend key for the persona's life.

The rest is proposed, not ruled:

- The service runs under its own account, with its own Tor. It is not
  inside `shekyld`: that would put persona spend keys in the process that
  faces the peer network, and the persona's onion beside the node's
  identity.
- One service per wallet. The one-onion invariant
  ([`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md) SV-Q4) and the handover
  from persona A to persona B (SV-Q6, SV-Q7) stay inside that one service.

**What the proposal amends if it is ruled.** Each is a ruled text that
would change, named so the ruling can say so:

- SV-Q5: the release and the drain are automatic today, posted when the
  cooldown admits them. Under the table they wait for an attended wallet.
- [`MARKET_STAKE_ENTRY.md`](MARKET_STAKE_ENTRY.md) SL-D13: "There is no gap
  before the drain." The wallet can keep that only if it stays open from
  the release's confirmation to the drain (§4.5).
- SL-D19: "what counts as the approving session" was to be read against
  SWR-Q3. Under the table it is any attended wallet session, because no
  unattended session holds the Principal's spend key.
- SWR-Q1, SWR-Q2 and SWR-Q3: the per-user service, its password file and
  the downgrade serve the wallet as staker (STS-Q1, STS-Q2).
- STS-F5's sealed-trait sentence and STS-F9's "not persisted at rest".

## 4. The wargame

Three designs in every table: **built**, the wallet as it stakes today;
**downgrade**, the wallet with SWR-Q3's downgrade, which is posed and not
designed; and **service**, §3. Each subsection names the adversary, what
it can do, and the harm.

### 4.1 The unattended host is taken

The adversary reads every file and all memory of the account that stakes,
and can restart its processes. Rick's standing position (2026-12-14, as
the round's brief records it; no earlier document states it) is that this
host is not defended. The table records what each design loses anyway.

| Design | What the adversary takes |
| --- | --- |
| Built | The seed, through the password file: every Principal coin, every persona, and the bond through a release it can sign. |
| Downgrade | The same, one restart later. The spend key is out of memory, and the password file that brings it back is on the host. |
| Service | The handed-over personas' payment, identity, receipt and onion keys. With them: the reward pair; a funding that has arrived and not yet been posted; a forced slash, by not serving; the persona's coin history, through its view key; and the returned bond, in the window of STS-F10. Not the Principal's coins, not another slot, not the Principal's destination. |

The brief's line for the service was "never the bond". STS-F10 is why the
table does not say so: the bond is safe while it is bonded, and exposed
from the release's confirmation until the drain's. STS-Q12 poses it.

### 4.2 The persona–Principal link at rest

The adversary holds a copy of the files at rest and no running process.

| Design | What the files join |
| --- | --- |
| Built | The staking wallet is the Principal's wallet. Its files hold the slot mark, the saved plan and the persona scan's state beside the Principal's ledger. |
| Downgrade | The same files. |
| Service | The service's files hold persona keys, the plan and the body store, and nothing derived from a Principal key. A link remains only by place: the same host or the same backup holding both. |

### 4.3 Another local account

The adversary is another unprivileged account on the host. It can connect
to any loopback port and read any file it has permission for.

| Design | What it reaches |
| --- | --- |
| Built | On Linux the server listens only on a socket in a 0700 directory (`STAKING_WALLET_RESTART.md` §2.1). On Windows it can listen on this account's pipe alone (`rpc-pipe`, STS-F7), and no Windows recipe exists yet to require that; a server started on `rpc-listen` still has a loopback port open to every account. |
| Downgrade | The same listener. What it guards is smaller once the spend key is out of memory. |
| Service | The service still has a listener: the handoff, the stop and the status reads arrive on it. An unauthenticated stop is a forced slash, and an unauthenticated handoff plants a persona. The keystore is a file under the service's account. STS-Q6 and STS-Q7 own both. |

### 4.4 The handoff

The adversary sits where persona secrets travel from the wallet to the
service: a process listening where the wallet expects the service, a
reader of the channel, or a replayer of an old handoff.

| Design | Exposure |
| --- | --- |
| Built | None. The keys never leave the wallet process. |
| Downgrade | None. |
| Service | New. A bundle sent to an impostor is a persona given away before it is funded, and the wallet would then fund it. A bundle read in transit is §4.1's loss without taking the host. A replayed handoff is §4.8. The wallet must know it is talking to its own service before it sends, and the service must know the sender is its wallet (STS-Q6). |

### 4.5 A chain observer

The adversary sees every transaction and its time. It tries to link a
persona to a Principal, or to a person's habits.

| Event | Built | Service |
| --- | --- | --- |
| Funding | An attended send, or SL-D19's delayed one | The same. Not moved. |
| Bond post | At its due and its delay draw, if the wallet is open | The same, with the service always open. Not moved. |
| Claims | On the epoch schedule while the wallet is open. On macOS and Windows they stop at logout, so today they can follow a person. | On the epoch schedule. Moved only toward the schedule. |
| Release | Automatic when the cooldown admits it (SV-Q5) | **Moved.** Posted at the first attended open after the cooldown. A release is a persona-attributed public event, so its lateness shows when the persona's owner next opened a wallet. A release signed by the wallet follows attendance, which is the pattern the second ruling of §3 excludes for claims. |
| Exit drain | Automatic, no gap (SL-D13) | **Moved.** It needs the release confirmed and an attended wallet. If the wallet closes between the two, the drain waits for the next open, and the returned bond sits on persona keys meanwhile (STS-F10). The drain is transfer-shaped, so its time is not attributed to the persona. |
| Drain of a stake that ended with no bond | Automatic | **Moved,** or not possible in the service at all (STS-Q4). |

The downgrade is the built column in every row, if the downgraded wallet
keeps `bond_spend_sk`; SWR-Q3 does not say.

### 4.6 The user's own node

The wallet and the service both talk to the user's node, so the node sees
both. This is not a residual. `MARKET_STAKE_ENTRY.md` says so in SL-D9
("**Not a residual:** distrusting your own daemon is not designed for")
and rules it in SL-D14 ("the user's own daemon is trusted by definition").
Both lines were written about the coverage list a node serves, and they
carry: a node the user runs already sees the Principal's submissions and
the persona's in the built design. The position changes only if the
service runs on another host against a node that is not the user's
(STS-Q6).

### 4.7 Logout, sleep, reboot and upgrade

No adversary: the harm is missed serving, which counts toward a slash,
and claims that age toward the 26-epoch floor (STS-F6).

| Event | Built and downgrade | Service, as a system service |
| --- | --- | --- |
| Logout | Linux: keeps running, with lingering. macOS: the agent stops. Windows: the per-user task stops, or runs on with a stored account password. Neither of the last two is built. | Keeps running on all three. |
| Sleep | Stops on every platform. | Stops on every platform. No design here changes that. |
| Reboot | Linux: the unit starts at boot. macOS and Windows: nothing runs until the person logs in. | Starts at boot, if its keystore opens with nobody present (STS-Q7). |
| Upgrade | The installer stops the wallet server; a per-user process is restarted by its own account. | The installer stops and restarts the service. A keystore or handoff format that changed between versions must be read or refused by name, and the wallet and the service can be of different versions across the handoff. |

### 4.8 Two services given the same persona

The cause is a mistake or a restore, or §4.4's replay. Both services
publish the same onion key, sign receipts with the same key, and post
claims for the same epochs. The one-onion invariant holds inside each
service and fails across them.

| Design | What stops it |
| --- | --- |
| Built | The keys-file lock stops two opens on one host (STS-F11). A wallet file copied to a second host is not stopped today. |
| Downgrade | The same. |
| Service | Nothing yet. The wallet's slot mark does not record a handoff (STS-F12), so the same slot can be handed twice. STS-Q10. |

### 4.9 Restore from seed with the service's state lost

| Lost | Built (wallet files lost) | Service (its state lost, wallet restored) |
| --- | --- | --- |
| Posted personas | The bond watch adopts them again, 32 slots for each open and rescan. | The same in the wallet, which can then rederive a bundle and hand it over again. That second handoff must not be §4.8. |
| The release and the drain | Keys rederived from the seed; the pair found by the persona scan from a rescan. | The keys are rederived the same way. The pair is not: the scan that knows it was the service's (STS-F14). The wallet needs its own scan of the persona's coins, or a new service handed the bundle to scan again (STS-Q13). |
| Shard bodies | Lost with the body store; gathered again. | The same. Serving is missed until the gather ends. |
| A persona funded and not yet posted | The watch sights posts only (STS-F12). Not found by it. | The same gap, and now the plan that would post it was in the lost state. |
| Claim progress | Read from the chain. | The same. |

## 5. Questions for ruling — STS-Q1 to STS-Q13; STS-Q2 RULED, the rest OPEN

Each states the problem and then the candidates. Only STS-Q2 is ruled.

- **STS-Q1 — timing.** The SWR-Q3 downgrade is due before mainnet genesis,
  and the service replaces it. Building the service after genesis means
  building the downgrade and then deleting it. Candidates: the service is
  a gate of the alpha.14 cut; it is alpha.15; it is later, and the
  downgrade is built first.
- **STS-Q2 — the macOS and Windows per-user work.** The Windows owner-only
  listener is needed in every design (STS-F7). The hidden-window stop, the
  task and agent recipes and the installer's handling of them serve only
  the wallet as staker. Candidates: hold that work until STS-Q1 is ruled;
  build it for alpha.14 as ruled (SWR-Q1, 2026-12-16) and delete it with
  the downgrade.

  **RULED (Rick, 2026-12-23): hold.** The hidden-window stop, the task
  and agent recipes and the installer's handling of them are not built
  until STS-Q1 is ruled. The Windows owner-only listener goes ahead.
- **STS-Q3 — a claim that is not a spend.** The service needs the payment
  keys only because the bond post and each claim spend persona coins
  (STS-F2). Consensus already recomputes the reward (STS-F6). Could a
  claim credit the bond record's public balance under the identity key,
  with the release paying it out? Two open problems. The backing proof
  proves spend authority over the pair (`REWARD_EMISSION_LEG.md` §7.2),
  and a credit has no pair. And the bond post still spends the funding
  output, so this alone does not take the spend key out of the service:
  the post would need its own answer. It changes SL-D13's claim shape,
  which the brief says freezes at genesis. Candidates: keep the claim as a
  spend; open a consensus round on the credit shape before genesis.
- **STS-Q4 — a funded stake that ends with no bond.** A plan that ends
  `Unbondable`, or is withdrawn after funding, drains by itself today
  (`engine/pscan/plan_tick.rs:278`, `engine/bond_due.rs:480`). The service
  has no destination to drain to (§3). Candidates: the coins wait on the
  persona's keys for the next attended open, exposed as in §4.1; the
  wallet hands the service a one-use drain signed in advance, which fixes
  its inputs before they exist. Giving the service the destination for
  this case is not a candidate: it is what the first ruling of §3 keeps
  out.
- **STS-Q5 — run modes.** Candidates: a system service under its own
  account on all three platforms, on the daemon's RT-W14 machinery
  ([`RPC_CHANNEL_RT_W14_PREFLIGHT.md`](RPC_CHANNEL_RT_W14_PREFLIGHT.md)); a
  run-as-me mode that stops at logout; both, as the daemon has, with the
  daemon's rule that the two never run side by side. On Windows a
  run-as-me mode run from a scheduled task inherits STS-F15 and STS-F16:
  no restart after a failed exit, and no verify step ahead of the start.
  A system service does not: the daemon's service install already sets
  the failure-actions flag, so a non-zero exit is restarted
  (`rust/shekyl-service-install/src/lib.rs:71`,
  `rust/shekyl-service-install/src/windows.rs:289`), and a staking service
  installed through that library gets the same.
- **STS-Q6 — the handoff.** §4.4 is the problem: persona secrets cross a
  process boundary, and each end must know the other. Candidates: a
  same-user socket or pipe, which a system service under another account
  is not on the same side of; the RPC channel with enrolment; both. And
  whether the service may run on another host, which also reopens §4.6.
- **STS-Q7 — the service's keystore.** The service restarts with nobody
  present, so no human password seals its keys, and the bundle's contract
  today is that it is never at rest (STS-F9). Candidates: an owner-only
  file under the service's account, which is SWR-Q2's password-file
  exposure narrowed to persona keys; the operating system's key store
  scoped to the service's account, which reopens SWR-Q2's rejection, whose
  stated reason was the headless login; no keystore, so after a restart
  the service waits for the wallet to hand the bundle again, and claims
  follow attendance after every reboot.
- **STS-Q8 — what the wallet and the graphical wallet read from the
  service.** `staking_info`, the alarms, and SWR-Q5: what a user is told
  when staking has stopped. With a service, "stopped" has a process that
  can say so, and SWR-Q5's three candidates (the next open, the daemon,
  the supervisor) gain a fourth. Candidates: the wallet relays the
  service's reads; the front end reads the service directly; the service
  raises its own alarm through the supervisor.
- **STS-Q9 — who gathers and owns the shard store.** The store and the
  gather are the wallet process's today (STS-F13), and serving needs the
  store. If the service owns both, `cancel` and the confirmation of
  `stake` have to reach it, and the wallet's saved plan is split from the
  gather it describes. Candidates: the service owns the store, the gather
  and the plan from the request on; the wallet gathers and hands the
  store over with the bundle.
- **STS-Q10 — slots.** The wallet keeps the slot mark and the bond watch
  (STS-F12). Nothing stops a slot being handed to two services (§4.8).
  Candidates: the wallet records each handoff with the mark and refuses a
  second; the service proves on request which personas it holds and the
  wallet checks before a handoff; a restore is the one case allowed to
  hand a slot again, and how it shows the first holder is gone.
- **STS-Q11 — the name of the binary and its words.** For the input
  grammar round ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md)): the binary's
  name, its option table and the words the wallet uses for the handoff
  and the stop. A new binary is a new Part there, carried by this lane.
- **STS-Q12 — the returned bond while the service holds the spend key.**
  STS-F10: under §3 the release returns the bond to keys the service
  holds, and the drain follows only when the release confirms and a
  wallet is attended (§4.5). Rick's two rulings stand in every candidate.
  Candidates: accept the window, as a loss on a taken host (§4.1); the
  service destroys its payment keys when the wallet tells it the last
  claim is in, which protects against a later taking and not against a
  copy already made; the release pays a fresh key only the wallet can
  derive, which needs a new label and a scan for it. A release that pays
  the Principal directly is not a candidate: it would remove the window
  and the drain together, and it is the edge the release was built not to
  draw (`engine/stake_engine/release.rs:339`).

  A further candidate, **exit keys**: the service posts the release by
  itself when the cooldown admits it, paying exit keys. Exit keys are a
  second key set derived from the seed per slot under a new label, and
  the service holds only their public half. The wallet sends the drain
  from them at any attended open. The release no longer follows
  attendance (§4.5), and the returned bond never rests on keys the
  service can spend. What it needs: `bond_spend_sk` in the service from
  the `unstake` until the release confirms, which amends the first ruling
  of §3 for that span, and a wallet scan for the exit keys. What it
  leaves open: SL-D13's first build condition lets a claim for the last
  served epochs follow the release and spend the release's two outputs,
  and those would now be on keys the service cannot spend. A taken host
  that holds `bond_spend_sk` in that span can also post a release that
  pays keys of its own, which the next candidate closes.

  Its stronger form, as a candidate of its own, **registered exit
  outputs**: the bond post registers the release's outputs, and consensus
  refuses a release that pays anything else. Then `bond_spend_sk` in the
  service can only send the bond where the wallet fixed it at the post.
  STS-F17 is what can be registered: the two output keys, not the whole
  outputs, because the amounts are not known at the post. It changes the
  bond post's wire and the release's rule, and it needs a transaction key
  fixed at the post.
- **STS-Q13 — one pair, two spenders.** STS-F14: the service's claims and
  the wallet's release spend the same two coins, and the scan that tracks
  them is on the service's side. The wallet has to learn the pair, its
  paths and that no further claim will spend it, and a claim built late
  must not race the release. Candidates: `unstake` ends the service's
  claims at a stated epoch, and the service reports the final pair to the
  wallet, which checks it on chain before it signs; the wallet runs its
  own scan of the persona's coins with keys it rederives, and trusts
  nothing the service reports; the wallet takes the remaining claims too
  once `unstake` is given, so the service's spend key is finished at the
  stop, which makes the last claims follow attendance. A further
  candidate is STS-Q12's exit keys: the service posts the release too, so
  the pair has one spender from the first claim to the release, and the
  wallet never needs the pair. It needs what STS-Q12 states,
  `bond_spend_sk` in the service from the `unstake` until the release
  confirms, and it leaves open the same thing: a claim after the release
  would have to spend outputs that are on exit keys.

## 6. Where the brief and the code disagree

The round's brief was written against the same ground. The document
follows the code where the two differ:

- "Never the bond" on a taken service host: STS-F10.
- "`StakeServices` is the full list of what it reaches outside itself":
  it lists the gather and the funding only (STS-F4).
- "`EngineSignerKind` already makes operations absent from a wallet
  kind's type": ruled, and built in the ledger only (STS-F5).
- The release and the drain as the wallet's alone: the release spends the
  pair the service's claims spend (STS-F14).
- "The release pays the persona's own address": a persona has no address.
  It pays the persona's keys (`payment_destination`,
  `rust/shekyl-crypto-pq/src/archival_p.rs:595`).
- The endpoint update, which the brief asked to be read: it is a rejected
  kind and signs nothing (STS-F8).
- The Windows scheduled task's rejection for the daemon is in
  `RPC_CHANNEL.md` §12 under the 2026-10-08 rulings, not in the decision
  log.
- SL-D9's "not a residual" is about the coverage list, and the ruling
  behind it is SL-D14 (§4.6).

Two statements of the brief have no text in the tree and are carried on
its word alone: that SL-D13's claim shape freezes at genesis (STS-Q3), and
the 2026-12-14 position on a taken host (§4.1).

## 7. Out of scope

Neither is designed in this round. Each names what reopens it.

- **Group wallets staking through the service.** A group wallet does not
  stake at all in this version (multisig R-32). Reopens when a group
  wallet's staking is designed.
- **A service serving personas of more than one wallet.** It would hold
  two Principals' personas in one process and one onion host, which is a
  link §4.2 does not have. Reopens if a host with several wallets cannot
  run one service for each.
