# Wallet RPC — staking outcomes a user can see: Round 0, ruled

**Status:** RULED — Round 0 posed and ruled 2026-10-15 (Rick): WR-Q1…WR-Q5
accepted, with the amendments recorded in each ruling (§3). **WR-Q3 amended
2026-10-16:** no daemon verdict releases a submitted record of any kind
([`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md) BD-Q3).
**Implemented in #1109** (§7), with the review rulings of 2026-10-17
(§7.3). **WR-Q6** (what an entry holds, §3) ruled 2026-11-07 and
implemented 2026-11-09. **WR-Q1 amended 2026-12-30 and 2026-12-31:** a
record of any kind past its end date on the wallet ledger reads
`confirming` until the staking scan reaches that date; one end-date judge
decides every record against the scan's frontier (§7.4). Built on #2135
(wallet RPC 0.71.0). One dependency on the bond lane is open (§1.1), recorded in
FOLLOWUPS and posed in the bond lane's Round 0
([`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md)). One
follow-on is not ruled here (§5).

**Ground:** `shekyl-core` `dev` at `a0d3ebcb1` (the #1076 merge, after
#1075), with the daemon RPC at `CORE_RPC_VERSION` 3.54 (#1057). Every
`file:line` below was read at that commit.

**Identifier family:** `WR-Q1…WR-Q6` (the questions), registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 at birth. The
round extends `WI-RPC-1`'s `staking_info` and adds nothing to any other
family.

**The bar:** failure modes are first-class
([`82-failure-mode-ux`](../../.cursor/rules/82-failure-mode-ux.mdc)); a
user needs no protocol knowledge to act on what they see
([`81-no-protocol-knowledge`](../../.cursor/rules/81-no-protocol-knowledge.mdc));
absence is not a value
([`43-absence-is-not-a-value`](../../.cursor/rules/43-absence-is-not-a-value.mdc)).

---

## 1. The gap

A stake, an emission claim, a drain and an exit each become a durable
pending record before any byte is sent. Each record holds a funding
reservation while it lives. The user sees none of these records.

**What the wallet RPC reports today.** `staking_info` returns:

- whether staking is enabled;
- the staked balance;
- the staked-output count;
- the P-scan frontier;
- `recovery_pending_reopen`;
- the serving posture and the serving-priority count.

See `StakingInfoResult`, `rust/shekyl-wallet-rpc/src/types.rs:785-827`.
The response type is built in two places, `staking.rs:76-86` and
`queries.rs:289-300` (`get_wallet_info`'s `staking` block). Any change
below changes both.

Nothing in `staking_info` names a record in flight, refused or stuck:

- **A refused stake** drops `bonded_principal_pending` back to zero and
  writes one log line.
- **A stuck stake** changes nothing the RPC shows.
- **Ordinary sends already have this.** `SendState::TerminalRejected` is
  projected through the transfer queries (`project.rs:197`,
  `queries.rs:547`). Pending records never pass through that journal.

### 1.1 Dependency: the bond-post delay does not decorrelate the funding transfer from the bond — RULED in the bond lane's Round 0, built in its slice

Recorded in `docs/FOLLOWUPS.md` as "The bond-post delay does not
decorrelate the funding transfer from the bond", owned by the bond lane's
Round 0, [`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md)
(`BD-Q1…BD-Q5`: the observers, the delay's anchor, signing at the due
time, the window, `MIN_COLD_START_SPACING`). BD-Q1, BD-Q2, BD-Q3 and BD-Q5
were ruled 2026-10-16, how a plan ends on 2026-11-26 (its §3.6), and the
window is open. The implementation slice builds them; its §5 says where,
and its §6 lists what it passes back to this round. "What the code does"
below describes the code at this document's ground.

**What the code does.**

- The delay is measured from the stake request. The post is assembled
  and signed at that request, `anchor_t0`, the daemon's claimed tip
  (`engine/bond_orchestrator.rs:555-557`).
- Its reference is `min(ledger synced height, curve-tree ingested tip) −
  REF_ANCHOR_AGE` (6) (`bond_orchestrator.rs:455-461`). So the reference
  is at most `anchor_t0 − 6`.
- It is first sent at `anchor_t0 + bond_post_offset_blocks`. The offset
  is drawn uniformly over 0 to 600 inclusive
  (`engine/stake_engine/actor.rs:154-170`; `shekyl-standoff/src/draw.rs:31-36`,
  `:80`, `:96-98`). The guard keeps the first draw of a distinct pair
  and discards the second, which only probes the entropy source
  (`engine/stake_engine/helpers.rs:455-463`, `:487-503`), so the offset
  stays uniform.
- Both daemons refuse a reference older than
  `FCMP_REFERENCE_BLOCK_MAX_AGE` (100): `src/cryptonote_core/blockchain.cpp`
  and `shekyl-chain-rules/src/rules/tx_against.rs:320-324`. A proof built
  at the canonical anchor stays submittable for `PROOF_VALIDITY_HORIZON`
  (94) blocks (`shekyl-curve-tree/src/reference.rs:95-106`).

**What follows.**

- **Most posts are dead on arrival.** Any offset over 94 sends a
  reference already past the window. That is 506 of the 601 equally
  likely offsets, about 84 %.
- **The answer is not final.** The Rust daemon answers a too-old
  reference `StaleRoot` (`shekyl-daemon-rpc/src/submit/engine.rs:483`).
  The wallet classes `StaleRoot` as retryable
  (`engine/transaction_submitter.rs:270`), so the driver resends the same
  bytes on every due tick until the 900-block alarm
  (`pscan/dispatch.rs:820-839`, `:601-610`).
- **The reference reveals the signing time.** `REF_ANCHOR_AGE` is
  privacy-canonical, so that "the on-wire reference age does not
  fingerprint the wallet" (`reference.rs:75-84`). A post sent `offset`
  blocks after signing carries reference age `offset + 6` instead of 6.
  It shows every node when it was signed, which is the stake request,
  and so the drawn offset. The delay therefore does not hide the request
  it starts from.
- **The funding-to-bond spacing guard is unwired.** `MIN_COLD_START_SPACING`
  (one settlement epoch between the principal's funding transfer and the
  bond post) is `#[allow(dead_code)]`, "inert until cold-start spacing
  check is wired" (`engine/stake_timing.rs:192-203`).

**Shown by a dispatch unit test**, committed `#[ignore]`d with its
reason pointing at the FOLLOWUPS row:
`a_bond_post_sent_past_its_proof_lifetime_is_resent_unchanged_to_the_horizon`
(`engine/pscan/dispatch_tests.rs`). It asserts the defect, so it passes
while the defect stands and the bond lane's round inverts or replaces it.
A post with offset 300:

- is not sent one block before it is due;
- at its first send, carries a reference whose age is at least 306,
  against a `MAX_AGE` of 100;
- answered `StaleRoot` each time, is resent with identical bytes at every
  tick until `at + 900`;
- then stops, with the record held as `Dispatched` and nine attempts
  counted.

**Inputs to the bond lane's Round 0.** This round decides none of
them; they are what it found:

- **The delay's anchor.** It is measured from the stake request. The
  funding transfer is what the delay is meant to separate the bond from,
  and `MIN_COLD_START_SPACING`, the guard that measures from it, is
  unwired.
- **The window.** 600 blocks, against a proof lifetime of 94.
- **Signing at the due time.** The reference age at broadcast becomes
  the canonical 6 and stops showing when the post was signed. Assembly
  moves to the due tick, where the secrets must be re-derived inside the
  actor: `CB-2`'s seed discipline (`EMISSION_CLAIM_BUILDER.md`, "CB-2
  no-seed-re-borrow").
- **Bounding the offset to the proof lifetime.** One signing at
  `anchor_t0` is kept, but the window shrinks from 600 to 94 blocks, and
  the reference age still shows the offset.

**How this round depends on it.** The expiry mechanism of WR-Q3 works
whatever that round decides. It needs only each record's reference
height, and it also covers the defect as it stands. Until that round
lands, most stakes on the Rust daemon would end as `expired`, and the
reason sentence must not blame the user.

---

## 2. What happens to each kind today

The four kinds live in one sealed block, `PendingPostBlock`
(`shekyl-engine-state/src/pending_post_block/mod.rs:453-507`), version 12
(`:94`). Every kind shares one state type, `PendingPostState`
(`:113-130`): `Pending`, or `Dispatched { at, attempts }`.

- `at` is a **chain count**, not a height: the claimed count the
  due-check fired against (`:119-122`).
- There is no `Confirmed` arm. Confirmation removes the record, and the
  reservation goes with it (`:100-103`).

| Kind | Record | Sent by | Terminal rejection | Ambiguous or retryable (`StaleRoot` included) | Past the horizon |
| --- | --- | --- | --- | --- | --- |
| Stake (bond post) | `PendingBondPost` (`:138-177`) | the dispatch driver, every sweep tick (`pscan/dispatch.rs:521-842`) | record removed, reservation released, one log line (`dispatch.rs:794-819`) | resent byte-identical on the next due tick (`:820-839`) | resends stop; one log alarm per session (`:601-610`, `:719-735`); record and reservation held |
| Emission claim | `PendingEmissionClaim` (`:209-224`) | the claim seam, once (`claim_dispatch.rs:422-435`) | **held**: any submit failure leaves the record live | held; never resent | one log alarm per session (`dispatch.rs:566-599`, `:696-717`); held |
| Drain | `PendingDrain` (`:252-266`) | the drain seam, once (`drain_dispatch.rs:255`) | **held** | held; never resent | as the claim |
| Exit (`Release`) | `PendingRelease` (`:296-309`) | the release seam, once (`release_dispatch.rs:655-669`) | **removed at the seam** on a definite first-send `RejectedTerminal` (`:304-310`, `:633-669`; #601) | held; never resent (`:728-736` pins `StaleRoot` as held); the user already sees `-29522 UNSTAKE_FATE_UNKNOWN` from `unstake` (`shekyl-wallet-contract/src/error.rs:339`) (`-29522` RETIRED 2026-12-10: `unstake` sends nothing, and the cadence sends the exit, `SINGLE_STAKE_ENTRY.md` SV-Q5) | as the claim |

**Every kind carries a reference, and none re-proves.**

- All four are FCMP++ spends anchored `REF_ANCHOR_AGE` behind the
  wallet's tip:
  - the stake and the exit through `anchored_reference_block`
    (`bond_orchestrator.rs:443-461`; `release_dispatch.rs:503-506`);
  - the drain "exactly as a bond post is" (`drain_dispatch.rs:20-24`);
  - the claim through `claim_reference_height`
    (`claim_orchestrator.rs:25-30`).
- No kind rebuilds its proof after sealing. The stake resends the same
  bytes; the other three send once and hold.
- So every record has an **end date**: `reference_height +
  FCMP_REFERENCE_BLOCK_MAX_AGE`, inclusive. After it, no block on any
  chain can include the transaction.
- The transaction carries its reference as a block hash
  (`rv.referenceBlock`, resolved to a height at `blockchain.cpp:3600-3601`).
  Assembly has the height in hand (`reference.height`,
  `release_dispatch.rs:506`) but does not store it.

**The horizon.** `DISPATCH_ALARM_HORIZON_BLOCKS` is 900: the reorg-deep
confirmation floor (720) plus 25 % (`dispatch.rs:185-216`). It bounds how
long the driver waits for a confirmation before it alarms. It is not the
end date, and it says nothing about whether the transaction can still
land.

**Alarm memory.** Both alarm-once sets are in memory only, and a restart
re-raises them (`dispatch.rs:428-436`). So is the set that holds
resubmits after a successful broadcast (`:427`, `:777-781`). None of them
can be the source of a reported state.

**Where the one prune slot sits.** Claims and drains have no
terminal-reject prune. The driver's comment calls the log line "the
honest half-measure while terminal-reject prune is a separate slice"
(`dispatch.rs:566-573`). The slot that prune will fill is leg 4 of the
cadence driver:

- registered and invoked each tick with an empty body
  (`engine/cadence/mod.rs:172-175`);
- described in `ENGINE_CADENCE_DRIVER.md:331-342`;
- owed in the FOLLOWUPS row "Drain/claim/release dispatch driver —
  terminal-reject prune + byte-identical resubmit remain", which marks
  the prune a security item and says never to land resubmit alone. Its
  security note names the reference age window as "the only other bound"
  on the replay channel.

### 2.1 Findings at source

- **The cause type.** The cause the dispatcher holds is the engine's
  `TerminalErrorKind` (`engine/error/submit.rs:34`). `RejectCause` is the
  daemon reply's type (line 210 of `shekyl-rpc-types/src/lib.rs` at `a0d3ebcb1`); the wallet
  contract has no reject-cause type.
- **The exit is the one kind pruned at its seam.** A definite first-send
  refusal removes it (§2's table). Claims and drains are held.
- **The pool has no clock.** It drops an entry when its reference leaves
  CEN-I11's window, `REFERENCE_BLOCK_MAX_AGE` (100) blocks after the block
  it names, about 3.3 hours, or sooner under weight pressure
  (`DRS_E5_POOL_ALT_PRUNE.md`, CEN-M10, ruled 2026-10-17). Either way the
  pool is not what ends a transaction; its reference window is (§2).
- **The dispatcher's clock is not one the RPC has.** The driver judges
  against the sweep's claimed daemon count (`pscan/task.rs:435-437`).
  `staking_info` reads only sealed files (`engine/staking_read.rs:417-450`).
- **The scan frontier is already reorg-deep.** The P-scan's ingest
  ceiling trails the tip by `ARCHIVAL_REORG_DEPTH_BLOCKS`
  (`config/consensus_constants.json:26`); its sealed frontier is
  `PScanState::synced_height` (`shekyl-engine-state/src/pscan_state.rs:481-484`).
- **The response type's contract has drifted.**
  - `pscan_synced_height`: documented as `null` in Rust
    (`types.rs:792-797`), as absent in `wallet_rpc.yaml:2813-2818`, and
    omitted by the code.
  - `recovery_pending_reopen`: a Rust field with `serde(default)`
    (`types.rs:801-802`), and **missing from `wallet_rpc.yaml`
    altogether**.

---

## 3. Rulings

Each question below states what Rick ruled on 2026-10-15 and what that
means for the code. The falsifiers are the acceptance tests the
implementation lands with.

### WR-Q1 — What `staking_info` reports about records in flight — RULED 2026-10-15; AMENDED 2026-12-30, 2026-12-31

**Ruled.** `staking_info` gains a required field `in_flight`: a list,
one entry per live pending record, in no meaningful order.

- **`kind`**: `stake`, `claim`, `drain` or `exit`.
- **`state`**, one of:
  - `pending`: sealed, not yet sent. A stake the send would offer now,
    held because its persona's onion is not confirmed
    (`SINGLE_STAKE_ENTRY.md` SV-Q4), carries a `reason`: "Your stake is
    due and signed. It is sent once this wallet can serve it over Tor,
    which takes a few minutes after it starts; if it takes longer, the
    wallet's alarms say why." "Now" is the send's own gate on the
    daemon-claimed tip: due, at the canonical reference, and still able
    to land. A stake that is not yet due, whose reference must be signed
    again, or read while the node has not claimed a tip, stays `pending`
    with no such sentence. The sentence names no cause, and shows whether
    or not an alarm is raised: why the wallet cannot serve is the serving
    alarms' to say (Rick, 2027-01-01, the seed-post walk);
  - `dispatched`, with `dispatched_at_height` and `attempts`;
  - `expired`, with `funds_return_at`: the staking scan has read through
    the end date, so the transaction can never be mined, and the record
    did not land (AMENDED 2026-12-31, Rick: for every kind; the wallet
    ledger reaching the end date does not by itself make a record
    `expired`). What it holds returns with the release that writes its
    outcome. `funds_return_at` is the end date (WR-Q3), a height
    comparable with `pscan_synced_height` in the same response.
  - `confirming`, with `funds_return_at` — AMENDED 2026-12-30, 2026-12-31
    (Rick): a stake, claim, drain or exit whose end date the wallet
    ledger has reached and the staking scan has not. With no scan
    evidence at all it reads `confirming`, not `expired`. A record the
    scan shows landed during catch-up leaves on the confirmed path and
    writes no outcome. Wallet RPC 0.71.0.
  - `refused`, with `reason` and `funds_return_at`: a terminal verdict
    was seen and sending stopped. Not final: the record and its
    reservation are held to the end date, and a post that lands before
    it takes the confirmed path (WR-Q3). `rejected` is only an outcome
    (WR-Q2), never a state.

  **Precedence follows whether the transaction can still land:** a record
  that saw a terminal verdict is `refused` until its end date and
  `expired` after it. `reason` is present whenever a terminal verdict was
  recorded, so a `confirming` or `expired` entry carries it too. After the
  end date on the ledger, and until the staking scan reaches it, a record
  reads `confirming` (2026-12-31). Every `expired` entry's `reason` says
  what happens next, which differs by kind, after the verdict when there
  was one: a stake's funds come back and the user can stake again, a
  drain or a release is sent again on its own, a claim is claimed again on
  its own (Rick, 2027-01-01; wallet RPC 0.71.0). The reward of an expired
  claim is not lost: an epoch stays claimable for `max_claim_age_w`
  epochs, and the release waits for claims.
- **No per-record handle** (WR-Q5).

There is no `stalled` state. Under WR-Q3 and WR-Q4 every record ends by
confirmation or release at its end date, so no state is left
for it to describe (rule 15). The log alarm for a reservation past the
900-block horizon is not a reported state and stays an operator signal.

An empty list means nothing is in flight. No field is absent or `null` to
mean that (rule 43). A new required list is additive for a reader that
ignores unknown keys; a reader that refuses unknown keys updates in the
same change.

**Sealed states come from the records.** `pending` and `dispatched` are
the record's `PendingPostState`. `refused` is the terminal verdict
recorded on the record (its `TerminalErrorKind`) while the end date has
not passed. `expired` is the record's durable `reference_height` (WR-Q3)
against the clock below. None of those is read from the in-memory alarm
sets (§2), so each of them survives a restart.

The serve sentence on a `pending` stake does not. Each read re-derives it
from the daemon-claimed tip and from whether the persona's onion is
confirmed (`engine/staking_outcomes.rs`, `InFlightState::AwaitingServe`).
A restart asks again: the lane is down until the host confirms, and the
sentence shows until then. The sealed record stays `pending`.

**The end date is judged against the staking scan, never a clock**
(AMENDED 2026-12-31, Rick; §7.4). One judge decides each record from the
scan's evidence: its frontier (the last block the saved scan verified),
the live coins, and the confirmed stakes. `expired` and `held` wait for
that frontier to reach the end date. The wallet ledger's verified height
only tells `confirming` from the states before the end date (`pending`,
`dispatched`, `refused`); it ends nothing.

**Naming.** `at` is a `ChainCount` (`pending_post_block.rs:119-122`). The
wire converts it to the tip height, `count − 1`, and names it
`dispatched_at_height`, as every other height on this response is a
height (`HEIGHT_SEMANTICS.md`).

**Open strings.** `kind`, `state` and `outcome` (WR-Q2) are open strings
with documented values. The contract already refuses a closed response
enum for `posture`, because an older validator would reject the whole
`staking_info` reply over one display field (`wallet_rpc.yaml:2830-2842`).

**The two existing rule-43 breaches are fixed in the same change.**

- `pscan_synced_height` becomes required, and `null` when the wallet has
  never scanned as a staker. "Never scanned" is an answer, not something
  withheld.
- `recovery_pending_reopen` loses `serde(default)` and is added to
  `wallet_rpc.yaml` as required.

Both tighten existing fields. A Rust reader built from the new type
refuses an older wallet RPC's reply that omits either. The wallet RPC
and its clients ship together pre-genesis, so only mixed builds are
affected.

**Falsifiers.**
- A `staking_info` reply with no `in_flight` key, or `null` in its place,
  fails to decode.
- A record of any kind whose ledger passes `r + 100` while the staking
  scan has not reads `confirming` with `funds_return_at == r + 100`,
  including after a restart. Once the scan reaches that height and the
  record did not land, it reads `expired`. A record the scan shows
  landed leaves on the confirmed path (AMENDED 2026-12-31).
- A test seals a record with reference height `r` and a recorded
  terminal verdict. Below `r + 100` it reads `refused` with the verdict's
  `reason` and `funds_return_at == r + 100`; past `r + 100` it reads
  `expired` with the same `reason`.
- The `in_flight` state set in `docs/api/wallet_rpc.yaml` lists `refused`
  and no `rejected`; `rejected` appears only in the `outcomes` set.
- `rg -n 'stalled' rust/shekyl-wallet-rpc/src rust/shekyl-wallet-contract/src docs/api/wallet_rpc.yaml`
  returns nothing.
- `rg -n 'alarmed_this_session|alarmed_reservations' rust/shekyl-wallet-rpc`
  returns nothing.

### WR-Q2 — How an ending is reported once the record is gone — RULED 2026-10-15

Today removal is the whole effect (`dispatch.rs:799-803`). Dispatch runs
on a background tick, so no RPC call is waiting for the answer.

**Ruled.** The pending block keeps one durable **last outcome** per
`(kind, persona)`, the key every pending record set already uses.
`staking_info` reports them as a second required list, `outcomes`, each
entry with:

- **`kind`**;
- **`outcome`**, one of four:

  | `outcome` | When | `funds` |
  | --- | --- | --- |
  | `rejected` | a terminal verdict was seen and a record holding reserved inputs reached its end date without landing (WR-Q3) | `returned` |
  | `expired` | the end date passed with every reserved input still live: the transaction never landed | `returned` |
  | `ended-unconfirmed` | the end date passed for a record with **no** reserved inputs, the Q11 zero-fee claim, whose landing the scan cannot see (WR-Q3). It takes precedence over `rejected` when a terminal verdict was seen | none were held |
  | `spent-elsewhere` | the end date passed with the record's reserved inputs **partly** spent by another transaction (WR-Q3) | the unspent rest is `returned` |

  A stake's `returned` is the principal's balance: the stake's persona ends
  with it, and a drain sends back what it held
  (`ARCHIVAL_BOND_POST_DELAY.md` §3.6). Any other kind's is the persona's
  own, free for its next record.

- **`reason`**: a user sentence, never an enum name (rule 81):
  - `rejected`: chosen from `TerminalErrorKind`; every kind has a row
    (`staking_outcomes.rs` `refusal`).
  - `expired`: one sentence that does not blame the user, since under
    §1.1 the cause is usually the wallet's own timing. For example: "The
    stake was not accepted in time and has been withdrawn. Its funds are
    being returned to this wallet."
  - `ended-unconfirmed`: "This reward claim could not be confirmed. If it
    was accepted, the reward it earned will appear in your balance." When
    a terminal verdict was recorded, the daemon's refusal sentence is kept
    with it.
  - `spent-elsewhere`: "Some of the funds set aside for this were spent by
    another transaction. The rest are spendable again. This should not
    happen; check the wallet's logs and your keys."
- **`at_height`**: the tip height when the outcome was written;
- **`funds`**: `returned`, or `none-held` for `ended-unconfirmed`.

**How it is written.** In the same `mutate` closure that removes the
record, which for every outcome is the end-date release of WR-Q3. The
endings are in a file of their own, `.wallet.outcomes` (Rick, 2026-12-19),
because `.wallet.pending` goes when nothing in it is live. The save writes
the ending first and the record's removal second. A crash between the two
leaves an ending beside a record that is still live, and the reader leaves
that ending out, so the two never disagree: the record has not ended until
its removal is saved. `spent-elsewhere` alone is shown beside its record,
and is written over itself when the record ends again. No daemon verdict removes
a submitted record (WR-Q3). A terminal verdict is recorded on the record
when it is seen, its `TerminalErrorKind` in the shared v13 bump, so the
end-date outcome can be `rejected` with its reason. The removal-ordering contract (`pending_post_block.rs:105-112`) is
unaffected: a `refused` record that the scan sees land takes the confirmed
path and writes no outcome, and a record released at its end date cannot
gain a match (WR-Q3).

**How it is cleared** (the acknowledgement RULED 2026-10-17, §7.3).
- By the next successful seal of the same kind for the same persona,
  except `spent-elsewhere`, which clears only on acknowledgement.
- Or by `acknowledge_staking_outcome { kind, through_height }`, which
  clears every outcome of `kind`, for every persona, written at or below
  `through_height`: the newest ending the owner was shown. No persona or
  handle is named (WR-Q5).

**Schema.** `STAKING_OUTCOMES_VERSION`, its own word and snapshot (rule
142). The file is history, so one this wallet cannot decode never stops an
open or a stake: it is logged, reported as no ending, and replaced by the
next one.

**Falsifier.** `a_terminal_verdict_holds_the_post_and_never_resends`
(`engine/pscan/dispatch_tests.rs`) and
`a_recorded_verdict_reads_refused_then_expired_with_its_reason`
(`engine/staking_outcomes.rs`) pin a terminal rejection's arc. After the
refusal the record
stays in `in_flight` as `refused`, with its reservation, the reason and
`funds_return_at`; past the end date, until the release, it shows
`expired` with the reason; at the release `staking_info` shows
`outcomes[0].outcome == "rejected"` for `kind == "stake"`, with the
reason, `funds == "returned"` and `in_flight` empty. After a restart it
still does. The pre-flip dispatch log's "its funds are spendable again"
became the return at `funds_return_at`.

### WR-Q3 — How a record that will never land ends — RULED 2026-10-15

**Ruled: release at the end date.**

- A record's **end date** is `reference_height +
  FCMP_REFERENCE_BLOCK_MAX_AGE`, inclusive (§2). Past it, no block on any
  chain can include the transaction.
- Once the staking scan's sealed frontier reaches the end date, the
  record is removed, its reservation with it, and an outcome (WR-Q2) is
  written in the same save. `funds_return_at` is the end date.
- The frontier already trails the tip by `ARCHIVAL_REORG_DEPTH_BLOCKS`
  (720): the sweep ceiling is that far behind (`pscan/start.rs:93-95`), so
  every block at or below it is final under the wallet's own model. The
  release therefore needs no further margin.
- The release runs in the dispatch tick, which already holds the scan's
  accrual (`pscan/task.rs:426-437`). It runs last in the tick's one
  `mutate` pass (`dispatch.rs:539`), after both retires.
- **Fee:** none. **User action:** none.

**The reference height is durable.** Each pending record gains
`reference_height: BlockHeight`, written at assembly, where the height is
already in hand (`reference.height`; `release_dispatch.rs:506`). Schema
v13, refuse old files (rule 142), shared with WR-Q2. The transaction
itself carries only a block hash (`rv.referenceBlock`,
`blockchain.cpp:3600-3601`), and resolving that hash every tick through
the wallet's own chain view could fail to answer.

**Nothing is sent past the end date.** The driver makes no first send of
a post due after its end date (under §1.1, most are) and no resend after
it. Such a send can never land, wastes traffic, and shows one origin
re-offering the same dead bytes on every tick. With the end date always
first, the 900-block alarm horizon no longer governs bond posts, and its
bond-post use retires (rule 15).

**How each record ends at the end date.** Both retires and the release
read the same evidence: one accrual, one frontier, one reorg depth
(`pscan/task.rs:426-437`). At release the frontier is at or past the end
date, and a record's transaction can only have landed at or below it.

| What the scan shows | Kind | What happens | Outcome |
| --- | --- | --- | --- |
| a reorg-deep JoinMarket match for the persona | stake | `remove_confirmed` already retired it (`dispatch.rs:549`) | none: a confirmed stake |
| every reserved input gone from live funding | claim, drain, exit | `remove_settled` already retired it (`dispatch.rs:561`; `pending_post_block.rs:1003-1043`) | none: it landed |
| no match, or every reserved input still live | any | released; the reservation is freed | `expired` |
| the record reserves **no** inputs | the Q11 zero-fee claim | released; the per-persona claim gate reopens | `ended-unconfirmed` |
| reserved inputs **partly** spent | claim, drain, exit | released; the unspent rest is freed; a loud alarm | `spent-elsewhere` |

**The phantom-slot cleanup is safe after a release.** The cleanup
(`engine/stake_persist.rs:187-231`) drops a bonded slot when covered scan
evidence shows no bond and no pending record bridges it.

- No block above the end date can include the post: both daemons refuse a
  reference older than `MAX_AGE` (§1.1).
- Every block at or below the end date is inside the sealed frontier,
  which is reorg-deep, and was scanned with the persona watched while the
  pending record kept it live.
- So if the post landed, the scan holds its match and the confirmation
  retire ran first. If it did not, no bond exists and none can. A slot
  the cleanup then drops is a stake that never happened.

**The Q11 zero-fee claim.**

- **It carries a reference, so it has an end date.** It has no fee
  inputs, but its backing's membership path is assembled against one
  reference snapshot with the rest of the claim (`claim_orchestrator.rs:39-42`,
  step 5).
- **Why it is released.** Past its end date the claim can never be mined,
  so holding it protects nothing. `remove_settled` never settles an empty
  reservation (`pending_post_block.rs:987-1001`), so today the persona's
  claim gate (`has_live_claim_for`) stays shut for good, and that persona
  can never claim again.
- **Why the outcome is `ended-unconfirmed`, not `expired`.** The scan
  cannot tell whether this claim landed. If it did, the reward arrives
  through the scan like any other.
- **A terminal verdict does not make it `rejected`.** A daemon can relay
  the claim and still answer a refusal, and nothing the wallet holds shows
  whether it landed, so asserting `rejected` (funds `returned`) could be
  false for a claim that landed and held no funds. The outcome stays
  `ended-unconfirmed`, funds `none-held`, with the daemon's reason kept.
- **After the gate reopens.** The next claim is built from the daemon's
  claim source (`fetch_vouched_claim_source`, `emission_source.rs:752`).
  Since the release waits for a reorg-deep frontier, that source already
  reflects the old claim if it landed.

**The partly spent reservation.**

- **What it means.** A record's own transaction spends all of its inputs
  or none. A part spent means another transaction spent some, and nothing
  outside the wallet can spend `P`'s outputs at all
  (`pending_post_block.rs:979-980`). So it signals a wallet bug or a
  compromised key.
- **Why it is released.** Past the end date the record's transaction can
  never be mined, so the unspent rest is freed.
- **The alarm.** It is loud, and it survives a restart.
  - The durable `spent-elsewhere` outcome is the system of record.
  - A new operator-alarm condition with the `LatchedRederived` lifetime
    (`shekyl-operator-alarm/src/lib.rs:259-282`) is re-detected from that
    outcome on every wallet start, and clears when the outcome is
    acknowledged.
  - An error log line is written on each start while the outcome stands.
  - A person reads it through `wallet_alarm` (`wallet alarm` in the
    CLI), beside the log line and the `staking_info` outcome, and clears
    it with `wallet_alarm_acknowledge`.

**Invariant: the end date assumes the age limit never rises.** The end
date is `reference_height + FCMP_REFERENCE_BLOCK_MAX_AGE` read now, while
a record was signed under the limit in force then.

- A **raised** limit would make the computed end date too early. The
  wallet would release, and let the phantom-slot cleanup drop, a bond
  that can still land: the stuck-funds case the cleanup exists to
  prevent.
- A **lowered** limit only holds funds longer.
- The limit is a consensus constant (`config/consensus_constants.json:5`);
  raising it makes a different chain. The sentinels that pin it today sit
  in other modules (`reference.rs:69`, `tx_against.rs:71`).
- **Ruled:** the release module carries its own compile-time sentinel,
  `FCMP_REFERENCE_BLOCK_MAX_AGE == 100`, whose message names this round
  and says what raising the limit breaks, and a test beside it.
- **Reopen** (rule 21) if a per-era limit is ever proposed: then each
  record stores the limit in force at signing beside `reference_height`.

**Wargames.**

| Case | Outcome |
| --- | --- |
| The post lands late | It can land only at or below its end date. The scan matches it before the frontier passes the end date, and the confirmation retire removes it as a confirmed stake. No release fires |
| A reorg near the end date | The release waits for a frontier that is itself reorg-deep. A reorg within that depth changes nothing; one deeper is outside the wallet's finality model everywhere |
| A hostile node holds the bytes and broadcasts them later | After the end date, every daemon refuses them for their reference age. Before it, they can land only as the user's own stake, which the scan retires as confirmed |
| The scan stalls | The frontier does not advance and nothing is released early. A record of any kind past its end date on the ledger reads `confirming` with its `funds_return_at` until the scan reaches the end date, then `expired` if it did not land; a stake with every input spent reads `held` only once the scan reaches its end date (AMENDED 2026-12-31, §7.4) |
| The consensus age limit changes | Covered by the invariant above: the release module's sentinel fails the build |

**Rejected alternatives.**

- **Free the inputs at the 900-block horizon — REJECTED.**
  - It is never final: the horizon bounds waiting, not landing
    (`dispatch.rs:185-216`).
  - The user's next send becomes the transaction that loses a race.
  - It removes the pending record while a bond can still land. That
    record is the bridge that stops the phantom-slot cleanup from
    dropping a real bond, and a dropped slot can never be re-adopted
    (`stake_persist.rs:211-214`).
- **Prune on a definite terminal verdict — REJECTED:** the daemon holds
  valid bytes from the first submit; only the end date ends a record.
- **Cancel by spending the reserved inputs, through a `Cancelling` state
  arm — REJECTED.**
  - It costs a fee.
  - It is an on-chain linkage event: the cancel spends inputs whose key
    images the post already published.
  - It is unneeded: the reference window ends every record by itself,
    for free and with the same finality.

**Falsifiers.**
- A sealed post with reference height `r` and a frontier below `r + 100`
  stays in `in_flight`, and reads `confirming` once the ledger reaches
  `r + 100` (AMENDED 2026-12-31). A frontier at `r + 100` removes it,
  writes `outcomes[0].outcome == "expired"` in the same seal, and
  releases its gindexes.
- A post matched by the scan at or below `r + 100` is retired as
  confirmed, and no outcome is written, whether or not a terminal verdict
  was recorded on it.
- A post with a recorded terminal verdict and no match at the frontier
  `r + 100` is released, writing `outcomes[0].outcome == "rejected"` with
  its reason in the same seal.
- A drain whose inputs are all absent from live funding at that frontier
  is retired as settled, with no outcome.
- A drain with part of its inputs absent is released at the frontier
  `r + 100`. Its remaining gindexes are freed, `outcomes[0].outcome ==
  "spent-elsewhere"` is written in the same seal, and the alarm condition
  is raised. After a restart the alarm is raised again from the outcome,
  and acknowledging the outcome clears it.
- A zero-fee claim with no reserved inputs is released at the frontier
  `r + 100`, `outcomes[0].outcome == "ended-unconfirmed"` is written, and
  `has_live_claim_for` for its persona returns `false`.
- A zero-fee claim with a recorded terminal verdict is released at the
  frontier `r + 100` as `ended-unconfirmed`, funds `none-held`, with the
  daemon's reason kept; never as `rejected`.
- A due tick past `r + 100` sends nothing.
- Changing `fcmp_reference_block_max_age` fails the release module's own
  sentinel.

### WR-Q4 — One surface for claims, drains and exits — RULED 2026-10-15

The kinds fail differently today (§2): a stake the daemon refuses is
removed, an exit refused on its one send is removed at the seam, and a
refused claim or drain is **held**, because the prune that would remove it is
leg 4's empty body.

**Release on a daemon verdict, per kind, at source.** The WR-Q3
amendment (no daemon verdict releases a submitted record) covers every
kind that does it today:

| Kind | Releases on a daemon verdict today? | Under the amendment |
| --- | --- | --- |
| Stake | yes: the dispatch driver's terminal arm removes the record and releases its reservation (`pscan/dispatch.rs:794-803`) | held to the end date as `refused`; the outcome is `rejected` with its reason if it did not land |
| Exit | yes, on a definite first-send `RejectedTerminal` (`release_dispatch.rs:303-309`, `:657-669`), on the premise that such bytes "were never admitted to any pool and never relayed" (`:640-649`), true only for an honest daemon, and to avoid bricking the one-live-exit lane, which the end date now prevents | held to the end date as `refused`; the outcome is `rejected` with its reason if it did not land. The `PersonaMismatch` release stays: it is refused before any transport, so no byte left the wallet and no daemon gave a verdict |
| Claim | no: a submit failure leaves the sealed record live (`claim_dispatch.rs:428-435`); `remove_claim` has no production caller, and retirement is `remove_settled` on chain evidence (`pscan/dispatch.rs:561`) | unchanged; one that saw a terminal verdict reports `rejected` with its reason at the end date, not `expired`, except the zero-fee claim, which reports `ended-unconfirmed` with the reason kept |
| Drain | no: as the claim (`drain_dispatch.rs:443-449`; `remove_drain` has no production caller) | as the claim |

**Each kind carries a reference, and none re-proves.**

| Kind | Carries an FCMP++ reference | On `StaleRoot` |
| --- | --- | --- |
| Claim | yes, through its backing membership path (`claim_orchestrator.rs:25-30`, `:39-42`) | the seam returns the error; the record is held; never resent or re-proved (`claim_dispatch.rs:422-435`) |
| Drain | yes (`drain_dispatch.rs:20-24`) | as the claim |
| Exit | yes (`release_dispatch.rs:503-506`) | held; never resent or re-proved (`:728-736`) |

**Ruled: release at the end date, for every kind, in this round.** WR-Q3's
release applies to all four kinds and to every case in its table,
including the empty and the partly spent reservation.

- **Why it lands alone.** It is the prune half of leg 4, by proof, and
  adds no resubmit, so it keeps the FOLLOWUPS row's "never land resubmit
  alone". That row's security note names the reference age window as the
  other bound on the replay channel. Past the end date the retained copy
  cannot be mined by anyone, so pruning it then loses nothing.
- **Resubmit within the lifetime** landed apart from this round, in the
  dispatch tick (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4), and cadence leg 4
  is retired.
- **No daemon verdict releases a submitted record, of any kind** (the
  amendment of 2026-10-16, [`ARCHIVAL_BOND_POST_DELAY.md`](ARCHIVAL_BOND_POST_DELAY.md) BD-Q3 Rule 2). From the first
  submit the daemon holds valid bytes; a lying daemon can report a
  terminal verdict, wait for the release, and relay the transaction
  inside the window. Every submitted record ends at its end date. On a
  terminal verdict the wallet stops sending, keeps the record and the
  reservation, and shows the reason at once: the record's `in_flight`
  state is `refused`, with `reason` and `funds_return_at` (the end
  date). At the end date the chain decides: a record the scan saw land
  takes the confirmed path; one that did not ends `rejected` with its
  reason. The exception is a record with no reserved inputs, the Q11
  zero-fee claim, whose landing the scan cannot see: it ends
  `ended-unconfirmed`, with the daemon's reason kept.
- **What it costs.** The `reference_height` field on all four kinds (the
  one shared v13 bump), with the terminal verdict seen, if any. A refused
  stake, claim, drain or exit keeps the record until about a day after its
  end date. What it still holds is `reserved` (WR-Q6): zero when the
  record reserved nothing. It then reports `rejected` with its reason
  (the zero-fee claim holds none and reports `ended-unconfirmed`).

**The exit's "fate unknown" gets an end** (the code is RETIRED since 2026-12-10, `SINGLE_STAKE_ENTRY.md` SV-Q5)**.** `unstake`'s
`-29522 UNSTAKE_FATE_UNKNOWN` today has no way to resolve. Its message
says the record is held "until it settles" and not to retry blindly
(`shekyl-wallet-contract/src/error.rs:945-949`), and the contract says it
waits for "the recovery slice (FOLLOWUPS dispatch-driver
prune+resubmit)" (`wallet_rpc.yaml:1344-1353`). Under this ruling,
`outcomes` holds a definite answer for the exit by `funds_return_at`:
settled, `expired`, or `spent-elsewhere`. The error's text and its
contract entry say so in plain words. For example: "Check
`staking_info`: by the height it names, this exit will either have
completed or been withdrawn with its funds returned."

**Falsifiers.**
- A sealed, dispatched drain with reference height `r` reads
  `kind == "drain"`, `state == "expired"` once the clock passes `r + 100`.
  It leaves `in_flight` with an `outcomes` entry once the frontier
  reaches `r + 100`.
- `rg -n 'reference_height' rust/shekyl-engine-state/src/pending_post_block/`
  hits on `PendingBondPost`, `PendingEmissionClaim`, `PendingDrain` and
  `PendingRelease`.
- The `-29522` message names `staking_info`. RETIRED 2026-12-10 with the code (`SINGLE_STAKE_ENTRY.md` SV-Q5).
- An exit answered `RejectedTerminal` on its first send stays sealed with
  its reservation and reads `refused`; a `PersonaMismatch` refusal
  releases it.

### WR-Q5 — What the response reveals, and to whom — RULED 2026-10-15

**To whom: the wallet's owner.** The wallet RPC has no per-connection
grant table. A caller reaches it on a Unix socket protected by
filesystem permission, on Windows on this account's pipe (`rpc-pipe`),
or on TCP behind HTTP basic auth or a loopback bind
(`shekyl-wallet-rpc/src/auth.rs:6-10`).

- Every admitted caller holds every method, the same set that can already
  call `transfer` and `unstake`.
- The grants of `RPC_CHANNEL.md` §6.1 are the daemon's. RT-W12 put the
  wallet's daemon client on the channel; the wallet RPC's own listeners
  took no grant table from it.
- If L1 ever gains per-connection grants, these fields belong to whatever
  grant then holds staking state.

**What the lists reveal.**

- **Counts.** The length of `in_flight` is the number of records in
  flight per kind. The code treats that count as `P`-activity volume and
  redacts it from `Debug` (`pending_post_block.rs:133-136`, `:390-392`,
  `:444`). For stakes it is already derivable from `staking_info`:
  `bonded_principal_pending` is that count times the bond floor
  (`staking_read.rs:236-251`).
- **Timing.**
  - `dispatched_at_height` reveals when the wallet first sent a record.
  - `funds_return_at` reveals the reference height, so roughly when the
    record was built. For a sent record, every node that saw the bytes
    already knows that. For a stake that expired before it was sent
    (§1.1), it tells the owner when the wallet signed. It is not
    coarsened.
  - The wire never carries `anchor_t0`, the offset or the due count, and a
    `pending` entry reveals nothing about when it will be sent.
- **No persona.** Persona ids, transaction bytes and funding gindexes
  never reach the wire.

**No slots, no handles.** Every staking action refuses a `p_slot`
parameter (`handlers.rs:393-403`), and `stake` says "the user never names
a slot" (`lifecycle.rs:836-838`, rule 81). So entries carry neither a
slot nor a handle. **The reopen clause fired and is resolved
(RULED 2026-10-17, §7.3):** an exit's ending belongs to a persona that is
routinely not active, so `acknowledge_staking_outcome` names no persona at
all and clears by kind and height, across every persona. The opaque-handle
shape stays the reopen if a wallet must ever act on one record of a
persona that is not active.

**Linkage, said to the user.** A broadcast record publishes the key
images of its inputs to every node that saw it in a pool. When its funds
come back, any later spend of them can be linked to the attempt. The
`expired`, `rejected` and `spent-elsewhere` outcomes of a record that was
sent carry, in plain words: "Anyone who saw this attempt can link a later
spend of these funds to it."

**Logs.** Nothing new is logged, except the `spent-elsewhere` error line
on each start (WR-Q3), which names no persona.

**Falsifiers.**
- `rg -n 'p_slot|persona|anchor_t0|offset|gindex'` over the `in_flight`
  and `outcomes` wire types returns nothing.
- A decode test refuses an `acknowledge_staking_outcome` request carrying
  `p_slot`.

### WR-Q6 — How much an entry holds — RULED 2026-11-07

Posed by the GUI lane ("Say when an outstanding staking record holds
funds"). A new question, not a reopening of WR-Q1.

**Ruling (Rick, 2026-11-07).** Every `in_flight` entry carries a required
`reserved` field in atomic units: `0` when nothing is held, and for a
partly spent reservation the amount still held.

**What "held" is.** A record reserves inputs by global output index; the
record stores no amount. The amount is the sum of the staking scan's
recovered `amount` over the record's reserved inputs that are still in the
live funding set. A partly spent reservation therefore holds what is
left, and a `held` stake, whose every reserved input is spent, holds `0`,
as does an empty reservation.

**The one case the ruling did not name.** When the staking scan has
produced no evidence (no scan seal, or a frontier still at zero), the
funding set cannot be read, so neither can the amount. That is not "0":
`0` says nothing is held. The field is required and `null` there, the
contract's convention for an answer that is not known yet (rule 43), as
`funds_return_at` and `pscan_synced_height` already are. The CLI says
the amount shows once the staking scan has run.

**What it reveals, and to whom.** The caller is the wallet's owner, as
in WR-Q5. A per-record amount says how much each piece of staking work
moves; the totals were already on `staking_info`. No gindex, persona or
slot reaches the wire. The engine's record redacts the amount from
`Debug`, as the funding records it is summed from are redacted.

**No sentence claims funds the field does not show.** Before WR-Q6 the
engine's `refused` reason ended "Its funds stay set aside until its
transaction can no longer be mined", and the CLI added "Its funds return
once the staking scan passes height N" to every `refused` and `expired`
line. Both are false for a zero-fee claim, which reserves nothing. The
state cannot know what is held, so the `refused` reason now says only the
refusal and that nothing more will be sent; `reserved` carries the funds.
The CLI says a record holds funds that return at the end date only when
`reserved` is above zero. At `"0"` with an end date it says the record
holds nothing and stays until the staking scan passes that height. At
`null` it says the amount shows once the scan has run, and, when there
is an end date, that the record stays until the scan passes it. Neither
sentence says the scan will show whether the record was mined: a
zero-fee claim ends `ended-unconfirmed` because the scan cannot see
whether it landed (§5).

**Overflow.** The inputs are the wallet's own distinct outputs, so a sum
past `u64` is corrupt state. The read fails closed with the staking
read's overflow error; a money total is never wrapped.

**Falsifiers.** `an_in_flight_record_reports_what_it_still_holds`
(engine: all live, partly spent, fully spent, empty, no scan, frontier at
zero, and the redacted `Debug`); `an_in_flight_entry_carries_what_it_holds`
(wire: a decimal string, `"0"`, `null`);
`staking_info_refuses_a_reply_missing_a_required_member` (the field is
required, `null` decodes, a JSON number does not);
`an_in_flight_line_says_what_it_holds` (CLI: an amount, nothing, unknown,
and on a `refused` line no claim of funds unless something is held, and
neither the zero nor the unread line says the scan will show whether it
was mined);
`reasons_are_user_sentences_and_linkage_follows_the_send` (no `refused`
reason says funds are set aside).

---

## 4. Proving it

The ruled shape is proved against a real daemon (regtest), not mocks,
where a daemon can produce the case.

- **Now:** a terminal refusal, end to end. The #1075 tripwire already
  drives it against the C++ daemon (WR-Q2's falsifier).
- **At `DEL-008`:** a dispatched stake, a late landing and an end-date
  release all need a daemon that admits a kind-5 JoinMarket post. That is
  the Rust daemon at the cutover. The named blocker is the FOLLOWUPS row
  "The five bonded regtest walks are decided dark…", and the fixtures for
  those rows land with the walks it un-darkens. Until the bond lane's
  Round 0 on §1.1 lands, an `expired` outcome is what most stakes on that
  daemon will show.
- **Without a daemon:** the state projection (WR-Q1), the outcome write
  (WR-Q2) and every row of WR-Q3's release table are tested against
  sealed state with a fixed clock and frontier. They are projections of
  durable state and need no network to be right.

## 5. Follow-on: settlement evidence for the Q11 zero-fee claim — not ruled here

WR-Q3 releases the zero-fee claim as `ended-unconfirmed` because the scan
cannot see whether it landed. The real fix closes the FOLLOWUPS row "Q11
zero-fee-input emission claim has no settlement evidence", whose named
blocker is that the accrual has no claim-match set.

**Is the minted output's arrival that evidence? Not on its own, today.**

- The scan does recognise the claim's own transaction. A recovered output
  in a transaction carrying the owning persona's own emission input is
  classed `EmissionReward` (`pscan/scan_step.rs:835-838`; `:255-263`).
- But the funding record keeps no transaction hash
  (`shekyl-engine-state/src/pscan_state.rs:214-260`). So a later
  `EmissionReward` output cannot be tied to a particular claim, and the
  persona's earlier claims mint the same lineage.
- **The evidence exists at one point:** the classification step has the
  transaction hash in hand (`wo.transaction()`, `scan_step.rs:835`).
  Recording `(persona, transaction hash)` there, for each emission
  transaction of ours that the scan sees, is the claim-match set. A
  pending claim whose stored bytes hash to an entry has landed. That
  closes the Q11 row, and the zero-fee claim then retires as landed,
  before its end date, like any other.
- This depends on the claim minting an output the persona's scan
  recovers. A claim that paid nothing to `P` would leave no recovered
  output to classify, and would need the emission input itself recorded.

The follow-on is the claim lane's. Until it lands, `ended-unconfirmed` is
the honest outcome for that one case.

## 6. What this round does not do

- No C++.
- No wallet-contract removal in this round.
- No change to when or how a bond post is signed. That belongs to the
  bond lane's Round 0 (§1.1).
- No byte-identical resubmit for claims, drains or exits. The dispatch
  tick has it since 2026-12-21 (`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4).
- No claim-match set (§5).
- The rulings are implemented in #1109 (§7), with the falsifiers above as
  its acceptance tests.

## 7. Implementation — IMPLEMENTED in #1109

The rulings and BD-Q3 Rule 2 land on #1109: the state (schema v13), the
engine (Rule 2, no sends past the end date, the end-date release), the
integrity alarm, the wallet RPC and contract (`wallet_rpc.yaml` 0.14.0),
and the review rulings of 2026-10-17 (§7.3).

### 7.1 Shapes the rulings left open — chosen in #1109

- **An `in_flight` entry is one flat object.** `kind`, `state`,
  `dispatched_at_height`, `attempts`, `funds_return_at` and `reason`
  are all required. `null` means there is no answer (rule 43): no send
  yet, no return expected, no refusal. `dispatched_at_height` and
  `attempts` are facts about the record's sends, so a `rejected` or
  `expired` record that was sent still reports them. `attempts` is `0`
  for a record never sent.
- **`refused` and `expired` follow WR-Q1 as amended** (Rule 2): a record a
  daemon refused reads `refused` until its end date and `expired` after
  it, carrying the reason on both sides; the outcome `rejected` is written
  at the release. A record of any kind whose staking scan has not reached
  the end date reads `confirming`, not `expired` (§7.4). A zero-fee claim with a recorded verdict ends
  `ended-unconfirmed`, keeping the daemon's sentence, and reports
  `funds: none-held`.
- **One error line per start, and nothing else logged** (WR-Q3, WR-Q5).
  The cadence driver's outcome leg writes it when it first reads a
  `spent-elsewhere` outcome or a held stake, and again only when the
  counts change. It names no persona, slot or record. The release itself
  logs nothing.
- **`held` is an `in_flight` state** (ruled 2026-10-17, §7.3): a stake whose
  end date the staking scan has reached, with every reserved input spent
  and no confirmation seen (§7.4). `funds_return_at` is `null`, because
  nothing reserved is left to return.
- **The persisted outcome records whether the record was sent.** Only a
  sent record published its inputs' key images, so only its ending carries
  WR-Q5's linkage sentence. Sent means the record reached `Dispatched`,
  which is sealed before the first send, or a daemon answered it with a
  terminal verdict: a send that died in transport still counts, so the
  sentence errs toward warning. Most §1.1 posts reach their end date
  unsent. The field rides this PR's own v13 bump.
- **`acknowledge_staking_outcome` answers `cleared`**, the number of
  endings cleared; `0` when there were none, so it adds no error code.
- **`-29521` now means only a refusal before any byte was sent** (both `-29521` and `-29522` RETIRED 2026-12-10, `SINGLE_STAKE_ENTRY.md` SV-Q5) (the
  persona-pairing check). A daemon's terminal verdict on a sent exit is
  `-29522`, held to its end date, because the exit seam keeps that record
  (Rule 2).
- **The CLI remembers what it showed.** `stake` records, per kind, the
  newest `at_height` it displayed; `stake acknowledge <kind>` sends that
  as `through_height`, and refuses with "run `stake` first" when nothing
  of that kind has been shown. Opening or closing a wallet forgets the
  heights.

### 7.2 The falsifiers, as tests

| Ruling | Test |
| --- | --- |
| WR-Q1: no `in_flight`, or `null`, fails to decode; the tightened fields (`pscan_synced_height`, `recovery_pending_reopen`, `posture`, `serving_priority_not_lowered`) are required | `types::tests::staking_info_refuses_a_reply_missing_a_required_member` (wallet RPC) |
| WR-Q1, amended 2026-12-31: a record past its end date on the ledger reads `confirming` until the scan reaches the end date, then `expired`, the same after a reload | `staking_outcomes::tests::a_record_reads_confirming_from_a_ledger_at_its_end_date_until_the_scan_covers_it`; `a_record_past_its_end_date_reads_the_same_after_a_reload`; the alpha.13 replay, `pscan::dispatch` `the_alpha_13_drain_reads_confirming_until_the_scan_passes_the_block_that_mined_it` |
| WR-Q1: no `stalled` | `rg -nw stalled` over the three paths returns only two comments about RPC concurrency in `send.rs`; without `-w` it also matches `installed` |
| WR-Q1, amended 2026-10-16 and 2026-12-31: `refused` below the end date, `confirming` with the same reason while the scan is behind it, `expired` with that reason once the scan reaches it | `a_recorded_verdict_reads_refused_then_expired_with_its_reason` |
| WR-Q2, amended: the full arc of a terminal refusal | `a_terminal_verdict_holds_the_post_and_never_resends` (the driver records the cause, holds the record and its reservation, never resends, and releases at the end date with the outcome carrying the reason) and `a_recorded_verdict_reads_refused_then_expired_with_its_reason` (the read before and after the end date) |
| WR-Q3: a refused zero-fee claim ends `ended-unconfirmed` | `pscan::end_date` `past_the_end_date_the_verdict_follows_the_precedence_table`; its sentence and `none-held` in `reasons_are_user_sentences_and_linkage_follows_the_send` |
| WR-Q3 / WR-Q5: the error line once per start | `the_integrity_error_is_written_once_per_start_and_on_change` |
| WR-Q2: the acknowledgement by kind and height | `pending_post_block` `an_acknowledgement_clears_every_persona_through_the_height_shown`; through the facade and the seal, `an_acknowledgement_clears_every_personas_outcome_through_the_height_shown`; the CLI default, `acknowledge_defaults_to_the_newest_ending_shown` |
| WR-Q3 / WR-Q4: the release table, every kind | `pending_post_block` tests and `the_release_moves_each_kind_from_in_flight_to_outcomes` |
| §7.3: a stake with every input spent holds; a partly spent one releases | `past_the_end_date_the_verdict_follows_the_precedence_table`; `pending_post_block` `every_ended_record_is_released_and_a_held_stake_stays`; `a_stake_with_every_input_spent_reads_held_once_the_scan_covers_its_end_date` (the ledger at the end date with the scan behind reads `confirming`); the alarm from the two seals, `the_pending_outcomes_leg_re_derives_the_integrity_alarm_from_the_seal` |
| §7.3: `spent-elsewhere` clears only on acknowledgement | `spent_elsewhere_survives_a_new_seal_and_a_new_ending`; its alarm survives a new seal in `the_pending_outcomes_leg_re_derives_the_integrity_alarm_from_the_seal` |
| WR-Q6: an entry's `reserved` is what its reserved inputs still hold; `null` with no scan evidence | `staking_outcomes::tests::an_in_flight_record_reports_what_it_still_holds`; `staking::tests::an_in_flight_entry_carries_what_it_holds`; `types::tests::staking_info_refuses_a_reply_missing_a_required_member`; the CLI's `an_in_flight_line_says_what_it_holds`; `staking_outcomes::tests::reasons_are_user_sentences_and_linkage_follows_the_send` (no `refused` reason claims funds) |
| WR-Q1: a stake sealed at its due and waiting for its onion reads `pending` with its sentence | `staking_outcomes::tests::a_post_waiting_on_its_onion_says_so`; the wire, `staking::tests::an_in_flight_entry_names_its_state_and_end_date`; on a real daemon, `onion_hold::e2e_a_post_held_for_its_onion_under_a_peerless_daemon_says_why` and `onion_hold::e2e_a_post_held_for_its_onion_with_no_tor_found_says_why` |
| WR-Q5: no persona, slot, delay or funding output on the wire; `p_slot` refused | `types::tests::staking_outcome_wire_names_no_persona_slot_or_funding_output`, `staking_reads_on_fresh_wallet_at_the_tip_are_zero` |

### 7.3 Review rulings — RULED 2026-10-17 (Rick, on #1109 at `c9ac6bf52`)

- **A stake whose reserved inputs are all spent is held, not released.**
  A transaction spends all its inputs or none, so this is the stake
  itself, landed and unmatched, or a total spend elsewhere. Releasing it
  would remove the bridge the phantom-slot cleanup relies on
  (`engine/stake_persist.rs` `reconcile_phantom_bonded_slots`), the slot
  could never be adopted again, and nothing would be returned. The record
  stays; `in_flight` reads `held`; the `PendingFundsIntegrity` alarm is
  raised, re-derived on every cadence fire from the two seals
  (`ReservationSpentElsewhere`, `held_stakes`). A stake with only part of
  its inputs spent still releases as `spent-elsewhere`.
  The read, the release and the alarm all judge `held` against the
  staking scan's frontier (AMENDED 2026-12-31, §7.4): a stake with every
  input spent reads `held` once the scan reaches its end date, and
  `confirming` before that.
- **`spent-elsewhere` clears only on acknowledgement.** A new seal or a
  new ending of the same kind for that persona leaves it, and its alarm,
  in place.
- **The acknowledgement, and WR-Q5's reopen resolved.** An exit's ending
  belongs to a persona that is routinely not active (`unstake` exits a
  rotated-away persona, `wallet_rpc.yaml`'s wire-activity pin), and that
  persona never seals another exit, so an acknowledgement scoped to the
  active persona could never clear it. Ruled: `acknowledge_staking_outcome
  { kind, through_height }` clears every outcome of `kind`, across all
  personas, with `at_height <= through_height`. Idempotent, and no persona
  or handle on the wire. The CLI form is `stake acknowledge <kind>`,
  through the height last shown.
- **`posture` and `serving_priority_not_lowered`** become required and
  `null` when no host or serving process is running (rule 43), in the same
  0.14.0 contract.
- **The CLI word `stake acknowledge` is RULED as proposed**
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) §12.3).
- **Order:** #1109 merges before the bond slice, which takes pending-post
  schema v14.

### 7.4 One end-date judge — RULED 2026-12-31 (Rick, built on #2135)

Every record's end date is decided by one judge, against one kind of
evidence; no function takes a separate clock.

- **The evidence** is `pscan::end_date::StakeScan`, built only from the
  saved staking scan (`StakeScan::from_saved`): its frontier, the last
  block the saved scan verified (the saved synced height is exclusive, so
  the frontier is that height less one, and a saved height of `0` or no
  saved scan is no evidence); the live coins, each with its slot and
  amount; and the confirmed JoinMarket stakes. The owner's tick carries
  it, with the wallet ledger's verified height, which judges nothing.
- **The judge** (`impl Judge for StakeScan`) answers `Open`, `Landed`,
  `Held` or `Ended(outcome)`. With no evidence, every record is `Open`.
  A stake the scan shows confirmed is `Landed`; a claim, a drain or an
  exit with every reserved input spent is `Landed`, whatever its end
  date. Once the scan covers the end date (`StakeScan::covers`, an
  inclusive height against the inclusive end date), a stake with every
  input spent and no confirmation is `Held`, and any other record is
  `Ended` with the outcome of the private precedence table. Before that,
  `Open`.
- **The writer:** the dispatch retires and releases only by the judge
  (`pscan::dispatch::settle`); the owner's `C3` and the held alarm use it
  too. `release_ended` takes the judge, and a held stake gets no event.
- **The read:** `Open` with the ledger at or past the end date reads
  `confirming`; `Held` reads `held`; `Ended` reads `expired`; `Landed`, and
  `Open` before the end date, read the sealed state. Until the hosting PR
  moves `staking_info` onto the owner, the read calls the same judge; that
  PR then deletes `project` and `in_flight`.
- **Tests:** `the_writer_and_the_read_agree_on_every_row` runs every kind
  against every frontier, ledger and input state and asserts that the
  writer's action and the read agree (red edit: give the read the
  ledger's clock, and it fails); the alpha.13 replay,
  `the_alpha_13_drain_reads_confirming_until_the_scan_passes_the_block_that_mined_it`,
  mines a drain at 10,927 with its end date at 11,011 and the ledger
  past it, and reads `confirming` for a drain, a claim and an exit until
  the scan passes 10,927, then nothing; `pscan::end_date`'s tests pin
  the precedence table and the frontier boundary (red edit: `covers`
  strict, and it fails).
