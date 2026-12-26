# RT-W16 — the node's progress record: rule-126 pre-flight

**Status:** **CLOSED 2026-12-23: built.** `RT-W16` landed in #1965
(step 1), #1969 (step 2), #1970 (step 3) and #1973 (step 4, with step 5's
`RT-P11` on its branch); the series was closed on 2026-12-24 (Rick). It
was a Round 0 pre-flight, opened 2026-12-21 when `RT-W16` was
authorized (Rick, 2026-12-21, with the ruling of `RT-O38`). The one
question minted here, `RT-O39`, the limit a forwarded request takes, is
**RULED 2026-12-21** (Rick) as proposed (§4).
**Ground:** `shekyl-core` `dev` **`300e038a09`**. Every path below was read
at that commit.
**Parent:** [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §4.4, §6.3, §9 (`RT-P11`),
§10 (`RT-O38`) and the `RT-W16` row of §13.
**Family:** `RT-` (registered). This document mints **RT-O39**.
**Decision authority:** Rick.

---

## 1. What RT-W16 is, and is not

**It is** the build of `RT-O38` as ruled: a 529-byte record that carries
nothing, sent by the node's side of a channel session every
`PROGRESS_INTERVAL` while a call runs; a client that ends its session
after `PROGRESS_MISSED` of silence while an answer is owed; and the
prologue `shekyl/rpc-channel-v2`, a clean break.

**It is not** a change to any method, to the hang-up rule, or to the
record idle's length. No method sends a record or learns of one. Cover
traffic stays out of scope (§4.4): the channel is not a connector under
`WIRE_SIZE_SYSTEM.md` `WSZ-0`.

## 2. Rulings given with the authorization (Rick, 2026-12-21)

1. `PROGRESS_INTERVAL` 30 s and `PROGRESS_MISSED` 90 s, as Assumptions.
   `RT-P11` is run before the slice lands and sets `PROGRESS_MISSED`: the
   longest first silence or later gap, plus one interval. (Rick,
   2026-12-23: RT-P11's run missed its own gate and is accepted;
   `PROGRESS_MISSED` stays 90 s, with no third attempt. `RPC_CHANNEL.md`
   §10.)
2. A clean break to `shekyl/rpc-channel-v2`. No mixed-version operation.
3. The record is the reserved occupancy value in the smallest class.
4. A record carries nothing: no attempt number.
5. Build conditions: new known answers in `shekyl-noise`; a test that the
   P2P framer refuses the value; a test that a progress record out of
   place ends the session.
6. Order: the every-call-has-a-limit inventory and its failing test, then
   a limit of its own for `Pool::send`, before any progress record is
   sent.

## 3. Substrate re-check

### 3.1 Every way a client sends a request on a channel

All of them are in `rust/shekyl-rpc-transport/src/channel/`. A session's
own `Session::send`, `Session::post` and `Session::confirm` (`session.rs`)
take no limit; whatever bounds a call is applied by the pool function
around them.

| Path | Who calls it | Its limit |
|---|---|---|
| `Pool::post(body, within)` | `WalletChannel::post` (`wallet.rs`), the blocking channel (`sync.rs`); through them the wallet engine, `shekyl-wallet-rpc` and `shekyl-cli` | `within`, the caller's: `CALL_WITHIN` (30 s) unless the call names another, as the handoff names `SHARD_SHOW_WAIT` |
| `Pool::open_kept()` | a pool asked to keep a session | `HANDSHAKE_DEADLINE` (11 s) around `Session::confirm` |
| `Pool::closed_exchange` | `Pool::post`, after a hang-up | the recheck is a lend: it dials within the handshake deadline and sends no request |
| `Pool::send(request)` | the tunnel's forwarder (`rust/shekyl-rpc-tunnel/src/serve.rs`) | **none.** The wait ends when the consumer hangs up, the transport ends, or at `RECORD_IDLE` |
| `Lent::session()` | public: any holder of a lent session can call `Session::send` or `Session::post` directly | **none**, and nothing stops a new caller from using it |

So two holes, not one: `Pool::send`, and the public way round every pool
function.

### 3.2 The record layer

- `rust/shekyl-noise/src/classed.rs`: a record's plaintext is a 2-byte
  little-endian occupancy, the payload, then zeros to the class's length.
  Opening a record yields the payload or a refusal. An occupancy past the
  class is refused. The progress record is a third outcome there.
- `rust/shekyl-rpc-stream/src/frame.rs`: occupancy 0 in the smallest class
  is the close record; occupancy 0 in the largest is a submission's
  padding; occupancy 0 in the middle class is refused. The stream's place
  machine (`Place`) is where "a progress record out of place" is decided.
- `rust/shekyl-rpc-stream/src/lib.rs`: `WRITE_STALL` (4 s) and
  `RECORD_IDLE` (1 h). The limit on silence is a third timer beside them,
  armed only while an answer is owed.
- `rust/shekyl-p2p-transport/src/noise.rs` is the P2P framer. It shares
  `shekyl-noise`'s direction types and not `ClassedRecord`.

### 3.3 The node's side

`rust/shekyl-rpc-types/src/wire/mod.rs` is the method table: each method's
grant and its `OnHangUp` mark (`Ends` or `Finishes`). The channel's
one-message wrapper in `rust/shekyl-rpc-channel-http/src/message.rs` watches
the connection while a call runs, and the call watch beside it
(`rust/shekyl-rpc-channel-http/src/call.rs`) carries the mark. The wrapper is the sender of §10 item 1.

## 4. The question — RULED 2026-12-21 (Rick)

### RT-O39 — RULED 2026-12-21: the limit a forwarded request takes

**The question.** `Pool::send` forwards a consumer's request for the
tunnel. The ruling gives it a limit of its own. What is the limit?

**Ruled: the method's own, read from the method table.** Each row of the
table carries the longest its call may take, and the node and the tunnel
read that one table. The tunnel reads the method name from the request it
forwards, as it already reads a submission from it (`is_submission`), and
applies that row's limit. The wallet's handoff takes its `within` from
`shard_show`'s row, so `SHARD_SHOW_WAIT` is named once. The wallet's
other callers keep the bound of the connection they call on, which is
never longer than their method's row; `get_shard_view` is one, and waits
its connection's bound for a `shard_fetch` whose row allows the node's
whole fetch budget.

- **A method the table does not have** takes `CALL_WITHIN`. The tunnel
  decodes the request as the node does, so the name it reads is the one
  the node dispatches (`within_of`).
- **A batch** names no method. The node refuses one at the envelope ("one
  request per message; a batch is refused",
  `rust/shekyl-daemon-rpc/src/handlers/rpc.rs`), so through the tunnel it
  is forwarded under `CALL_WITHIN` and refused at once by the node. The
  tunnel does not parse a batch's members, and no limit is taken from
  them.
- **Every exchange on a lent session takes a limit,** so no public path is
  unbounded: `Session`'s request functions take one, and `Lent::session()`
  cannot be used to go round the pool.

- It keeps constraint 2 of `RT-O38` true for a tunnelled caller as for a
  direct one: every call has its own limit.
- The cost is one new column in the method table. The schema file does
  not change: a limit is the caller's wait, not a name or a shape on the
  wire, as the `OnHangUp` mark beside it is not.
- **The values** are the ones callers already wait: `CALL_WITHIN` (30 s)
  for every method but the two shard reads, `SHARD_SHOW_WAIT` for
  `shard_show`, and for `shard_fetch` the same fetch budget and
  `CALL_WITHIN` for its small answer (`SHARD_FETCH_WAIT`, the one new
  name; it is a sum of two figures the tree had) (`each_call_has_a_limit_and_only_the_shard_reads_a_long_one`,
  `rust/shekyl-rpc-types/src/wire/mod.rs`).
- **The node's reading** comes with its sender in step 4: it sends
  progress records for a call no longer than that call's row allows. In
  step 1 the readers are the tunnel (`within_of`) and the wallet's
  handoff.

**Not taken: one limit for every forwarded request,** the longest any
method has (`SHARD_SHOW_WAIT`, 58 minutes). A consumer whose `chain_height`
is never answered would wait 58 minutes with progress records arriving the
whole time. It is a ceiling on the tunnel, not a limit on a call.

**Built in step 1.** `Pool::send` takes `within`
(`rust/shekyl-rpc-transport/src/channel/pool.rs`), and the tunnel answers
504 when it runs out, where any other fault on the leg stays 502.

## 5. Plan

One pull request for each step, off `dev`. Steps 2 and 3 land dark: they
read a record no node sends yet. Step 4 is the cutover and changes the
version string in the same pull request that first sends a record.

| Step | What | Its test |
|---|---|---|
| 1 | The inventory. `Session`'s request functions take a limit, so no path can send without one; `Lent::session()` stops being public; the method table gains each method's limit, and `Pool::send` takes it (`RT-O39`) | A node that takes a request and never answers: every path of §3.1 ends with `ChannelFault::Budget` at its limit. Written first, and failing on `Pool::send` at the ground |
| 2 | `shekyl-noise`: occupancy 65,535 (`u16::MAX`) in the smallest class, over an all-zero body, opens as a third outcome | New known answers; 65,535 in either larger class is refused, and 65,534 in every class; the P2P framer refuses the value |
| 3 | `shekyl-rpc-stream`: a progress record yields no bytes and restarts the limit on silence; it does not begin the answer | A progress record inside an answer, or with no question asked, ends the session; a silent node ends the session at `PROGRESS_MISSED` |
| 4 | The node's sender in the channel wrapper, and the prologue `shekyl/rpc-channel-v2` with the handshake's known answers made again | A call marked `Finishes` whose progress write stalls still completes, and its session is counted until it has; a v1 peer fails at message 1 |
| 5 | `RT-P11` on an onion leg to the floor device, then `PROGRESS_MISSED` set by the pre-fixed rule (run 2026-12-23; void by its gate, accepted, 90 s kept) | The probe's record under `docs/benchmarks/` |

Step 5 runs on the branch of step 4, before it merges.

**Built in step 4**, beyond the table's row:

- The stream holds the client's rule from the node's side too: it seals a
  progress record only after the peer has asked and before a byte of the
  answer (`RecordStream::begin_progress`,
  `rust/shekyl-rpc-stream/src/lib.rs`). The wrapper knows the rest: that
  the whole request has arrived, and the running call's limit.
- A call with the limit a caller gets by naming none, one interval, sends
  no record: the `n`th is due `n` intervals after the request's last
  byte, and only inside the call's limit
  (`a_call_of_one_interval_sends_no_progress`,
  `a_call_sends_no_progress_past_its_own_limit`,
  `rust/shekyl-daemon-rpc/src/channel/tests/progress.rs`).
- A session ended at `PROGRESS_MISSED` is a fault of its own,
  `ChannelFault::Silent`, with the wallet code `-29230 CHANNEL_SILENT`
  (`RPC_CHANNEL.md` §10, `RT-O38`, "Built").
- A client of the retired version is refused at message 1: with the same
  keys and randomness the two versions' first messages differ in the tag
  alone, and the retired tag, kept from the oracle's retired vectors, does
  not verify (`a_message_1_of_the_retired_version_is_refused`,
  `rust/shekyl-rpc-channel/src/pinned_handshake.rs`). The other direction
  is the same check with the sides exchanged.
