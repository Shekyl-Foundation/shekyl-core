# Shekyl P2P protocol — normative specification

**Status:** OPEN — **P2P-2 design round; cluster I (identity and Sybil
resistance) ratified and merged (#594); cluster T (transport) delivered for
ratification; clusters B and A not yet drafted.** Produced by the P2P-2
design round dispatched on
[`P2P_2_DISPATCH_BRIEF.md`](P2P_2_DISPATCH_BRIEF.md). Ratification is Rick's,
**per cluster**, on the relay-round convention; the umbrella chat reviews each
package first. **Implementation status: PARTIAL.** P2P-3 was never opened as a named round; PWD-B7's typed drop verdict lands through this PR on the ordinary lane (the same pattern §0.5 records). This document said "nothing here is implemented" until 2026-09-08, while at least eight merged PRs had already built parts of the round. [§0.5](#05-implementation-status--per-decision) carries a per-decision status with its evidence; read it before assuming any row is unbuilt, and before assuming any row is built.

**Pinned:** `dev` @ `47bfa66c33000249b1402a4bb104ae20ab68b757`
(`git ls-remote origin dev`, 2026-09-01). Papers corpus at `shekyl-dev`
`4cabe8ef2`. Every claim below was read at these pins.

**Identifier family:** `PWD-` (P2P wire decision), registered at birth in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md).

**Section-reference convention.** `§N` **with no document named** is a section
of **this** document. A section of another document is always named —
`DAEMON_RELAY_PRIVACY.md §12.10`, `the census §5.2`, `the brief §3`. *Where a
bare `§6.x`/`§7`/`§12.x`/`§13.x`/`§33.x`/`§54.x`/`§91.x` appears in cluster I's
prose it is `DAEMON_RELAY_PRIVACY.md`'s* — those numbers do not exist here, and
this line is the resolution for a reader who arrives at a section directly
rather than reading forward.

---

## 0. How a decision is stated here

Every decision carries four things, and **a decision missing the fourth is not
ruled — it is a deferral with extra words**:

1. **Options** actually considered.
2. **The adversary and the channel** each option answers. Naming `T` and its
   channel is the threat-model bar; an option that answers no named adversary
   is decoration.
3. **What is conceded.**
4. **The falsifier.** For a value choice with no experiment to run, this is a
   **named reopening criterion** — a concrete future observation. The
   operational test: *a future reader must be able to recognise the trigger
   without re-deriving the decision.* "Reopen if p99 handshake latency at the
   Pi-4 floor exceeds X" passes; "reopen if this turns out wrong" does not.

---

## 0.5 Implementation status — per decision

**Swept 2026-09-08 against `dev` `2f02cd3bc`.** Until that date this document
claimed nothing in it was implemented. That was false: **eight merged PRs had
already built parts of the round**, one of them (#629) naming a PWD id in its
own branch. P2P-3, the round nominated to carry implementation, **was never
opened as a named round until 2026-09-21** — the work landed through ordinary lanes instead, and no
document reconciled the two. **It is open now**
([`P2P_3_IMPLEMENTATION_ROUND.md`](P2P_3_IMPLEMENTATION_ROUND.md)), with LV-3
as slice 1, and the opening carried a 37-citation sweep of the rows that were
waiting on it. *Records-was: this sentence read "has never been opened" from
the 2026-09-08 sweep until that date; the eight-merged-PRs finding above is
what the absence cost.* **UPDATE 2026-09-09:** PWD-B7's typed drop
verdict is the next instance of that pattern (`shekyl-peer-policy`, FFI
`shekyl_drop_verdict_severs`; row flipped IMPLEMENTED below).
**UPDATE 2026-09-21 (second):** **PWD-I8 is minted** — the accepting-side
category from PWD-I7's re-diagnosis. It is **routed, not ruled**, and carries
no implementation by design. The set is **39**.
**UPDATE 2026-09-21:** **PWD-I7 is minted** (per-host inbound admission), the first PWD id added after the 2026-09-08 sweep. It is not a P2P-2 round decision — it is inherited behaviour that had no row — so the "37" below becomes **38** and the figure stops being co-extensive with the round's own decision set. Re-tallied from the rows, not adjusted by hand.
**UPDATE 2026-09-10:** the block-ingest twin of that verdict
(`BlockIngest`, `bvc.m_outcome`) lands on the same row — still
IMPLEMENTED; P2P asks `shekyl_block_announce_action` /
`shekyl_block_sync_action` rather than failed-set-ness.

**UPDATE 2026-09-09:** PWD-B3 / PWD-B3a / PWD-B4 landed (see rows below).
PWD-E7 / PWD-E9 landed the same day on `dev` (#672). PWD-B6 landed in #677;
PWD-B7's typed drop verdict in #674. Counts below include all of these.

**UPDATE 2026-09-10:** PWD-B5 landed (see row below). Counts include it.

**How a verdict was reached.** PWD ids appear nowhere in code, so nothing here
was grepped by identifier. For each decision the question asked was *what would
have to be true of the tree if this were built* — a deleted symbol absent, a
new field present, a cap at a given value, a handler taking a given branch —
and that consequence was searched for. Evidence is a PR number or a
`file:line`, never an impression. Where the consequence could not be
established the row says so rather than guessing.

**Two ways this sweep's instrument misled, recorded so the next one is not
misled the same way.** A guessed symbol produced a false negative:
`m_idle_peer_kicker` is a *live* timer and was never PWD-B8's subject, which
was `m_bad_peer_checker`. And for deletion-shaped decisions a surviving grep
hit is usually a **comment recording the deletion** — `peer_id` and `anchor`
both still match, and both matches are evidence the deletion *happened*.
Read the hit before scoring it.

**The `alpha.8?` column records RICK'S RULINGS, made 2026-09-08 against this
table when it carried proposals.** Six decisions are required; three that were
proposed as required were deferred, each with a reason recorded in its row.

**The governing argument, because it is what decides future rows.** A testnet
run puts nodes on a wire, and **every command removed or newly gated afterwards
is a second wire change against nodes already speaking the first**. That cost
is paid by the people we most want testing. So the question for any new row is
not "is this important" but "does deferring it force a second migration on
people who already ran the first".

Rick's goal is that *"alpha.8 runs the new p2p"*. He ruled PWD-T1's handshake
out of scope — *"that doesn't necessarily include NoiseNN, so that is fine if
not implemented for alpha.8"* — and that ruling covers the whole transport
cluster.

**Required (6, of which B10 is already satisfied — five outstanding):** B6 and
B10, each removing a wire command — *"the clearest
cases; do them before nodes exist, not after"*. B3, B3a and B4 **as one unit**,
because caps and ingress rejection gate what the wire accepts, which is wire
shape even though no command changes, and **B4 is the placement for B3a** — so
splitting them ships a check with nowhere to live. And **B7's remainder**, the
typed verdict: *"leaving a half-corrected drop path through a testnet is how
the sync-arm defect survived, and this is the same surface."*

**Deferred to alpha.9 (3), and the reasons matter more than the verdicts.**

- **B9** — this row was split against the proposal, and the distinction is the
  reusable part. The **mechanism** is already merged (#643); what is
  outstanding is a **number** informed by the deferred PWD-I4. *A number is not
  a wire change* — it is a constant that moves in alpha.9 at no compatibility
  cost. Ship the mechanism with its current conservative value and treat that
  value as **provisional pending I4**.
- **E1, E2** — not wire shape: they change what a node *claims*, using fields
  that already exist. They are also the largest of the nine by a distance, with
  no mechanism at all in `src/p2p/` or `shekyl-levin`, and *"rushing a dial-back
  mechanism into a release is how you get the ping-back-as-DoS-amplifier
  problem."* Until they land, **a node's advertised port stays
  operator-configured — a known, documented and testnet-acceptable state**, not
  an oversight.

*Records-was: the proposals this sweep put to Rick were B3, B3a, B4, B6, B7,
B9, B10, E1 and E2 — nine. The three he deferred are the three above; the
mechanism-versus-number split on B9 is his, not the sweep's.*

| id | status | evidence | alpha.8? (ruled) |
|---|---|---|---|
| **T1** handshake `Noise_NNhfs…` | **IMPLEMENTED** (as of 2026-09-24) | `rust/shekyl-p2p-transport`: `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`, messages 1216 and 1152. `--clearnet-transport-encrypt` is the clearnet connector's channel option (`channel_choice`), off by default. The pipe is gone. Levin stays the session. The flip deletes the option | **No** — Rick ruled; the default flip is a later commit |
| **T2** PW-3 retired, no padding band | NOT IMPLEMENTED | no padding band present or pinned | No — transport cluster |
| **T3** BOLT-8 rekeying | **IMPLEMENTED** (as of 2026-09-24) | `shekyl-noise` `direction.rs` `REKEY_NONCES = 1000`; the interim framer spends two nonces per record (encrypted length, then body), so 500 records | No — transport cluster |
| **T4** `e1` / `ekem1` normative | **IMPLEMENTED** (as of 2026-09-24) | `noise.rs` writes `e, e1` then `e, ee, ekem1`; empty payloads | No — transport cluster |
| **T5** 8-byte prefix stays | **INTERIM** (as of 2026-09-25) | Every clearnet connection starts with `prefix_for`'s prefix (`prefix.rs`): the encrypted transport is the only clearnet transport since the flip (alpha.13; Rick, 2026-11-23). No plaintext path is left, and `LEVIN_SIGNATURE` is deleted with the frame codec (2026-12-25) | n/a |
| **T6** packet limits derived | **PARTIAL** (2026-12-07) | Both inherited packet limits are deleted. Before the handshake a session admits the handshake command only, at its one-cell cap; after it, each message takes its command's cap in force (`Command::payload_cap`, `CapsInForce`, `rust/shekyl-levin/src/ingress.rs`), those of 2008, 2014, 2015 and 2017 set from chain state (`SO-D12u`), and what a session holds unfinished is the link layer's share (`rust/shekyl-link`; [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md) `WSZ-4`). Not here: the clearnet first-flight row, which is the transport's | No — transport cluster |
| **T7** no compression | **IMPLEMENTED** (2026-10-19) | the protocol has no compressor; a cell's flag byte has no compression bit, and the cell codec refuses any bit it does not define (`rust/shekyl-link/src/cell.rs`) | n/a |
| **T8** Shekyl mints its own KATs | **IMPLEMENTED** (as of 2026-09-24) | `noise.rs` `pinned_messages_mix_steps_and_rekey` pins both messages and the record after one rekey in each direction. The transport keys and their rekey (`ck'`, `k'`) are pinned from that transcript's chaining key in `shekyl-noise` (`split_of_the_pinned_chaining_key_rekeys_to_the_pinned_keys`); the initial chaining key is the hash of the protocol name, pinned beside `SymmetricState`. `wrong_prologue_and_wrong_suite_fail_like_garbage` is one `Decrypt` for a wrong prologue, random message 2, and a different protocol name. `pipe.rs` `wrong_prefix_fails_before_the_noise_message` drops eight wrong prefix bytes before Noise. The prefix KAT is `prefix_for` of the id derived from each genesis, recorded in `rust/shekyl-node/src/genesis.rs` (`each_genesis_derives_its_recorded_id_and_prefix`; in `shekyl-ffi`'s `network_id_ffi.rs` until 2026-11-05) | No — follows T1 |
| **B1** rate limiting adopted | **PARTIAL** (as of 2026-11-05): the pre-handshake guard, the invoke correlation and the per-session read permit are held by the session layer; the per-connection token bucket is NOT IMPLEMENTED | **UPDATE 2026-11-05 (the p2p remnant cutover, `P2P_3_REMNANT_CUTOVER_BRIEF.md` §2 rule 2, rule 6).** The four C++ invoke routes and the nine `HANDLE_NOTIFY_T2` entries are deleted with their files; every command now enters through `shekyl-p2p-session`'s one exhaustive `match` over `shekyl-levin`'s `Command`. What that layer holds **by type**: nothing but a 1001 request reaches a session before its handshake (`Established` has no constructor an owner can reach, and every owner handler takes `&Established`); one 1002 outstanding per session, a response with no request a form failure; one unread frame per session (`SESSION_QUEUE_DEPTH = 1`), the owner's `Taken` being the permit to read the next, so a slow owner holds the peer's reads rather than growing memory. What it does **not** hold: a per-connection rate on known commands after the handshake — a peer may still send admitted 2002 batches as fast as the per-session permit cycles. That token bucket is this row's remaining work, and its surface is now one place (the dispatch table), not thirteen. **MEASURED ON A LIVE DAEMON 2026-10-06 — on Windows this is the ONLY inbound bound available, and it is an ADDITION to the p2p Rust migration rather than a transfer.** `InboundCeiling` resolves `NoPerProcessLimit` there (no per-process descriptor quantity exists to read), PWD-I7's per-host cap is deleted, and an unset `--in-peers` is `UINT32_MAX` — so a Windows node has no inbound bound of any kind until this lands, by count, by source address or by rate. **There is no C++ mechanism to port**, so a slice that moves the p2p stack faithfully still lands Windows unbounded; the bound has to be engineered in. See the Windows inbound-bound row in [`FOLLOWUPS.md`](../FOLLOWUPS.md) | No — hardening; does not change the wire |
| **B2** jitter, scoped by observability | **IMPLEMENTED** (as of 2026-11-05; the `min`/`jitter` split is an `Assumption` awaiting Rick's ruling) | **UPDATE 2026-11-05 (the p2p remnant cutover).** Timed sync is per session: `shekyl-p2p-session` `timing.rs` draws `TIMED_SYNC_MIN + U(0, TIMED_SYNC_JITTER)` = `45 s + U(0, 30 s)` (mean 60 s, the ruled constraint), re-drawn only when that session's own 1002 fires, `0` a valid draw (`the_timed_sync_draw_is_min_plus_a_bounded_jitter_with_the_pwd_b2_mean`, `a_zero_min_and_zero_jitter_draw_zero`). The split's basis is `P2P_3_REMNANT_CUTOVER_BRIEF.md` §7.6 (F2): posed as an `Assumption` under Ruling B, not a derivation. The purely local timers this row left fixed (the idle-peer kick, the standby check, the protocol handler's three) are deleted with the C++ host; the Rust owners' wakes are each a timing-engine owner with its own cadence. *Records-was:* all seven timers still fixed-interval (`net_node.h:628-632`, `cryptonote_protocol_handler.h:210,212`); no per-connection deadline anywhere in p2p | No — hardening |
| **B3** per-command caps | **IMPLEMENTED** | PWC-A2, the bucket header's length field that waited on these caps, is resolved by that header's deletion (2026-12-25). the one `Command` enum in `rust/shekyl-levin/src/ingress.rs`, each arm's `payload_cap` applied at a message's opening cell (2001, 1003, 1007, 2003, 2004, 2006 and 2007 are unknown dispatch; sole block-announce path is 2008 `NOTIFY_NEW_COMPACT_BLOCK`; sync is 2011–2014 and the bundle transport 2015–2017, both owned by chain sync through the session layer's dispatch table); handshake derived from `DISCLOSE_COUNT`; 2009, 2010 and 2011 are derived from the most transactions a block lists, the most a pool holds and the longest locator (`WIRE_SIZE_SYSTEM.md`, the cap census), and 2008 follows the tip; 2002 takes PWD-B12's release cap, `CAP_NEW_TRANSACTIONS` = 1 000 044 bytes, a notice of one `MAX_TX_SIZE` transaction (as of 2026-11-20); 2015 and 2017 take the packet limit because a bundle's size grows with the drawable pairs `D`, and 2016 is derived from `W₂`'s ruled upper edge (below) | **YES** — with B3a and B4, as one unit |
| **B3a** unknown input rejected at ingress | **IMPLEMENTED** | a command outside the set converts to no `Command` (`Command::from_wire`, `rust/shekyl-levin/src/ingress.rs`) and is refused at its opening cell; the cell codec refuses an undefined flag bit; a dummy cell names no command; 2001 is unknown input, the same class as ping 1003 | **YES** — with B3 and B4, as one unit |
| **B4** places B3a's ingress check | **IMPLEMENTED** | `shekyl_levin_ingress_admit` + `get_max_bytes(command, flags)` on outer and inner header parse; decompress uses the cached cap; codec still round-trips unknown bits (PWC-A6) | **YES** — with B3 and B3a; B4 is B3a's placement, so splitting them ships a check with nowhere to live |
| **B5** `return_code` deleted | **IMPLEMENTED** | No header carries a `return_code`: the cell header and the message header (`rust/shekyl-link`) have no such field, and the Levin header codec is deleted. | **YES** — delete before nodes exist; cheaper than carrying four dead bytes into the Rust rewrite |
| **B6** one block path | **IMPLEMENTED** | 2001 deleted; 2008 is the sole path. Since 2026-11-05 the evidence is Rust's: `Command::NewCompactBlock` is the one block-announce arm of `shekyl-p2p-session`'s dispatch, routed to the sync owner, and `shekyl-levin`'s `Command` has no 2001. *Records-was:* `HANDLE_NOTIFY_T2(NOTIFY_NEW_COMPACT_BLOCK)` at `cryptonote_protocol_handler.h:99`; `relay_block` emits `NOTIFY_NEW_COMPACT_BLOCK::ID` at `.inl:2725`; no `NOTIFY_NEW_BLOCK` handler remains. Identifiers are `COMPACT_*` (ids still 2008/2009). Two-limb test `block_propagation_has_exactly_one_command` refuses 2001 (`LEVIN_ERROR_CONNECTION_HANDLER_NOT_DEFINED`) and still dispatches 2008. | **YES** — landed; do it before nodes exist |
| **B7** drop only when attributable | **IMPLEMENTED** | typed verdict in `shekyl-peer-policy`; FFI `shekyl_drop_verdict_severs`; `m_no_drop_offense` gone as a field. Three sites (tx relay, announce size, block-sync prepare). UPDATE 2026-09-10: block twin — `BlockIngest` / `bvc.m_outcome`; announce and sync ask `shekyl_block_announce_action` / `shekyl_block_sync_action`, not failed-set-ness. `drop_connections`-by-host and the score floor remain deferred (E9/E5), not this row | **YES** — the typed verdict: "leaving a half-corrected drop path through a testnet is how the sync-arm defect survived" |
| **B8** delete the undriven timer | **IMPLEMENTED** | #629 deleted `m_bad_peer_checker`, `network_address_old`, `connection_entry_base` | done |
| **B9** same-host outbound cap | **PARTIAL** | mechanism present: the dialer's candidate filter refuses a host that already holds a session in either direction (`host_occupied`, `rust/shekyl-dialer/src/candidate.rs`), from #643's PWD-I1 amendment; a host that dialed in is not dialed back, and a retry that comes due while that host is in session stays waiting (Rick, 2026-11-09); the **numeric** value is informed by PWD-I4, which is deferred | **NO — deferred to alpha.9.** Rick split this: the mechanism is merged, the outstanding part is a NUMBER informed by deferred I4, and a number is not a wire change — it moves in alpha.9 at no compatibility cost. Ship the mechanism; its value is **provisional pending I4**. *(Sweep proposed Yes for the mechanism.)* |
| **B10** delete the back-ping | **IMPLEMENTED** | #643 (`f98de6b30`) deleted `COMMAND_PING` and the whole back-ping; 1003 is no `Command` arm, and `Command::from_wire(1003)` is `None` (`the_command_set_has_ten_arms`, `rust/shekyl-levin/src/ingress.rs`). *Records-was: this sweep first scored it NOT IMPLEMENTED — see the correction note below* | **YES**, and already satisfied |
| **B11** `sanitize_peerlist` port-0 | **IMPLEMENTED in PR-3 (2026-10-13)** | **RULED 2026-10-11 (Rick).** A network-learned address with port 0 is refused at `admit_gray` on every address type, so `tor_address::unknown()` never enters from the network. The check is `shekyl-peerlist`'s refused set; `sanitize_peerlist` is deleted in the same PR (Rick, 2026-10-13; *records-was* it stays until slice 4, and the status was NOT IMPLEMENTED). *Records-was:* deferred, named blocker the tor port-0 semantics were disputed | No — not an alpha.8 wire item; the check is in flight for PR-3 |
| **B12** bound the fluff batch | **PARTIAL** (as of 2026-11-20): the release bound is IMPLEMENTED at 1 000 044 bytes; the held bound is NOT IMPLEMENTED, blocked on B1 charging notify dispatch | `Relay::flush_fluff` (`rust/shekyl-relay/src/graph/mod.rs`) releases whole transactions in arrival order up to `CAP_NEW_TRANSACTIONS` (`rust/shekyl-levin/src/payload/notifies.rs`), at least one, and re-arms a peer that keeps a remainder; the receiver caps 2002 at the same constant; `peer.queued` itself is a `VecDeque` with no bound at either end | No — hardening; but see the note below |
| **I1** no peer identifier on the wire | **IMPLEMENTED** | #643; `BasicNodeData` carries `network_id` alone (`rust/shekyl-levin/src/payload/types.rs`), and an unknown key decodes ignored | done |
| **I2** peerlist acceptance restricted | **IMPLEMENTED** | #637 | done |
| **I3** tenure by address, never serialized | **SUPERSEDED** | its mechanism *was* the anchor list, deleted by #637 (`net_peerlist.cpp:82`, `p2p_protocol_defs.h:76`); body retained as records-was | n/a |
| **I4** `ρ` / `g_max` | **DEFERRED** | deferred to its own round with the blocker named; parameter ownership unresolved | No — blocked |
| **I5** Q-10 write-back obligation | **BLOCKED** | discharge gated on I4 | No — blocked |
| **I6** Shi et al. sub-attacks closed | **N/A** | verification row: closed by rules ruled in I2, no separate artifact | n/a |
| **I7** per-host **inbound** admission | **DELETED** — the mechanism is removed, not completed | **Deleted 2026-09-22.** `has_too_many_connections`, the `--max-connections-per-ip` descriptor, the `max_connections` member, `HostInboundCap` / `InboundZone` and the four `shekyl_host_inbound_*` FFI exports are all gone; `is_host_limit` is the total-ceiling check and nothing else. The flag is retired by name through `REMOVED_FLAGS` (`src/common/removed_flags.cpp`), so a config carrying it gets a named message rather than a parse error. **Four independent reasons, three of them measurements:** a host is not an operator (no `k` works under CGNAT); PWD-E4's inverted ratio (~3c/address for an attacker, impossible for a CGNAT subscriber); the only measured inbound adversary opens **one** edge per victim, which a cap of 1 admits in full; and the white list is already defended at the **promotion boundary**. The residual job — slots — is the total ceiling six lines above the deleted call. *Records-was: "PARTIAL … the NUMBER is owed to the maintainer" — the number is dissolved by the deletion, and the residual safety bound is derived from the descriptor limit (`InboundCeiling`); there is no policy ceiling below it (`INPUT_GRAMMAR.md` IG-Q40)* | **n/a — minted 2026-09-21, after the alpha.8 ruling.** The forward cut is behaviour-preserving and carries no wire change. **Closed 2026-10-14** (Rick, IG-Q40): the operator inbound cap is deleted, so no number is owed |
| **I8** *what is this inbound connection to me?* | **OPEN — routed** | minted 2026-09-21 with PWD-I7's re-diagnosis: the accepting-side category `is_same_host` cannot answer. **No code lands here by design** — separating the nouns needs a total ceiling plus an eviction policy with a protection set, and `RULE_20_RUST_VS_CPP` makes migrating a subsystem a planning activity with its own round. Tier 1 (local self-classification, no wire) is separable and could land alone | **n/a — not ruled.** The trade (door refusal → eviction preference) is judged right and argued in the row; the protection set must be designed against a named adversary, and must not become a reachability ranking (§80.4's sorting one axis over) |
| **A1** archival submission path | **NOT RULED** | a question in the dispatch brief with no ruling in this deliverable; the census narrowed it to a falsifiable claim | n/a — unruled decision, not a status |
| **E1** node determines its own endpoint | NOT IMPLEMENTED | no endpoint-determination mechanism in `src/p2p/` or `shekyl-levin` | **NO — deferred to alpha.9.** Changes what a node *claims* using existing fields, not wire shape; largest of the nine, with no mechanism at all. Until it lands the advertised port stays operator-configured — a known, documented, testnet-acceptable state. *(Sweep proposed Yes.)* |
| **E2** what verifies a candidate endpoint | NOT IMPLEMENTED | no dial-back, no hairpin, no verification site | **NO — deferred to alpha.9** with E1: *"rushing a dial-back mechanism into a release is how you get the ping-back-as-DoS-amplifier problem."* *(Sweep proposed Yes.)* |
| **E3** self-dial avoidance | **RULED ELSEWHERE** | not open in this round; substance ruled in the deliverable at `:639` | n/a |
| **E4** cross-port duplicate avoidance | **RULED ELSEWHERE** | as E3 | n/a |
| **E5** is §4 discharged by PWD-I1? | **IMPLEMENTED** | discharged: `PeerlistEntry` carries `adr` and no `id` (`rust/shekyl-levin/src/payload/types.rs`; `last_seen` left the wire too, 2026-10-13, PR-3) | done |
| **E6** `--p2p-external-port` | **IMPLEMENTED** | the capability is `clearnet-advertise` (`INPUT_GRAMMAR.md` §5, DC-Q10a absorbed the external port), read by `shekyl-p2p` into the dialer's own-address entry (`Dialer::set_own_addresses`). *Records-was:* present in `src/p2p/net_node.cpp` / `net_node.h` (deleted 2026-11-05) | done |
| **E7** overlay endpoint, two postures | **IMPLEMENTED** (as of 2026-09-09) | **UPDATE 2026-10-17:** the managed Tor is started and stopped by `shekyl-daemon`'s `tor.rs` over `DaemonTorControl` (#1088); the `shekyl_daemon_tor_*` exports and `node_server::add_ephemeral_tor_zone` are deleted (`TOR_SUPERVISOR.md` §9). *Records-was (2026-09-09):* the three blocking questions were ruled 2026-09-08 as PWD-E9's ambiguous classes; both postures lived: ephemeral default in `rust/shekyl-tor-control-daemon` (`DaemonTorControl`: managed pinned tor, in-memory key, `ADD_ONION` `DiscardPK`, per-boot `ServiceID`) wired via `shekyl_daemon_tor_start` into `node_server::add_ephemeral_tor_zone` (`src/p2p/net_node.inl`); operator-provisioned `--anonymous-inbound` unchanged and yields-to when configured; opt-out `--no-ephemeral-tor` | done — no wire change (the posture publishes an address; the handshake is untouched) |
| **E8** address volatility measurement | **DEFERRED** | external blocker chain, first link now discharged: E7 shipped 2026-09-09, so the measurement finally *has a subject* — the remaining links (fleet runs it, stressed, `T` measured admissibly) stay owed from the Q12-D6a rig | No — blocked |
| **E9** E7's isolation boundary | **IMPLEMENTED** (as of 2026-09-09) | ruled by Rick 2026-09-08; structural in the build it constrains: the shared instance driver (`shekyl-tor-supervisor`) and `shekyl-tor-control-wallet` never name each other (manifest-checkable), and the Tor code they share is `shekyl-tor-control-client`; each instance's files are inside its own root, created private and locked while it runs (`instance.lock`): the daemon's is `<data-dir>/tor/`, holding its per-boot `DataDirectory` (`ephemeral-tor-<hex>`, never reused across boots), its directory cache and a persistent onion's guard state, and never a wallet path; the managed launch takes instance identity as parameters, and the shared crate holds no process-wide state (its source gate, `TOR_SUPERVISOR_LIFT_ROUND.md` §5.1), so shared code cannot produce a shared instance | done — node-local isolation, nothing on the wire |

**Counts, tallied from the rows above by script rather than by reading — the
first draft of this paragraph had three of them wrong.** 37 decisions, which is
exactly the set of PWD ids present across the round documents and the index
**plus PWD-I7 and PWD-I8, both minted 2026-09-21 and neither a round
decision** (see the updates above) — **39** as of those mints:

| | |
|---|---|
| IMPLEMENTED | 14 *(B5 this PR; B3/B3a/B4 #675; B6 #677; B7 #674; E7 and E9 2026-09-09; B8/B10/I1/I2/E5/E6 were already implemented)* |
| PARTIAL | 1 *(B9 the outbound cap, a shipped mechanism whose NUMBER is unruled)* |
| CLOSED, no number owed | 1 *(I7, 2026-10-14: the operator inbound cap is deleted)* |
| NOT IMPLEMENTED | 12 *(the sweep's 11, plus B11 on 2026-10-11. Not a fresh recount of the rows)* |
| NO BUILD REQUIRED | 2 |
| DEFERRED | 2 *(the sweep's 3, minus B11. I4 and E8 remain. Not a fresh recount of the rows)* |
| BLOCKED on another row | 1 |
| RULED ELSEWHERE | 2 |
| SUPERSEDED | 1 |
| verification-only | 1 |
| never ruled / not ruled | 1 (A1) |
| OPEN — routed to its own round | 1 *(I8 — minted with no implementation by design; `RULE_20_RUST_VS_CPP` makes the eviction subsystem a planning activity)* |

**13 of 39 are ruled and unbuilt** on the sweep's formula (12 NOT IMPLEMENTED + 1 PARTIAL), which now includes B11 and is not a fresh recount. **I8 is
not among them** — it is not yet ruled, so it is neither built nor unbuilt in
this figure's sense; it changes the denominator only. Six of those thirteen are
the transport cluster, which Rick has ruled out of alpha.8.
*(This read 18 at the #665 ruling. E7 and E9 landed 2026-09-09; B7 landed in
#674; B6 landed in #677; B10 was already implemented and is scored that way
below; B3/B3a/B4 land here. The figure is re-tallied from the rows, not
adjusted by hand.)*

**What this says about "alpha.8 runs the new p2p".** The identity cluster is
substantially built and the transport cluster is entirely unbuilt, which is the
right way round given Rick's ruling. B6 and B10 have landed: one block path
(`NOTIFY_NEW_COMPACT_BLOCK` 2008; a Q/S-flagged 2001 is unknown dispatch), and
no `COMMAND_PING`. B3, B3a and B4 land here: unknown commands and unknown flag
bits are rejected at ingress, and the 11-arm per-command cap table lives in
`shekyl-levin`. The alpha.8 wire set Rick named (B6, B10, B3/B3a/B4, B7's
typed remainder) is implemented. **PWD-B5 is an extra wire shrink on the
same pre-nodes window:** deleting the inherited header `i32` is cheaper
now than carrying it into the Rust rewrite. Transport (T1–T4, T6, T8)
remains unbuilt.

**Correction, 2026-09-08 — one row of this sweep was wrong, and it was wrong in
the way this section warns about.** PWD-B10 was first recorded NOT IMPLEMENTED
on the evidence that `COMMAND_PING` was "still in `src/p2p/p2p_protocol_defs.h`".
It was not. At the sweep's own base that line was **the comment recording its
deletion**, which #643 had landed two days earlier — the precise trap described
four paragraphs above, committed by the person who wrote the description. The
row was also "re-verified" twice after later merges, both times by re-running
the same probe: **re-running a broken instrument is not verification**, and
those runs were reported as confirmation.

Two consequences worth stating rather than quietly fixing. Rick ruled B10
required-for-alpha.8 against the wrong status — harmless in effect, since the
work was already done, but a ruling made on a false input. And **the alpha.8
outstanding set was five, not six**: B6, B3, B3a and B4, plus B7's remainder.
#674 then landed that remainder, so the outstanding set was **four**: B6, B3,
B3a and B4. #677 landed B6, so the outstanding set was **three**: B3, B3a
and B4. This PR lands those three.

B6 and B3 were re-checked against the same failure before this correction was
written, by reading the sites rather than counting them; both held at that
date, and B6's evidence cell named live handlers instead of a reference count.
B6's handlers are now the compact path only (`NOTIFY_NEW_COMPACT_BLOCK` at
`cryptonote_protocol_handler.h:99` / `.inl:530`).

**A WARNING IS NOT A CONTROL.** The paragraph four above describes this exact
trap, and its author fell into it in the same commit. The defect has now been
met from both directions on this surface: an **empty** grep that proved a
*spelling* rather than the absence of a construct (a peerlist eraser wrongly
called dead code), and this one — a **non-empty** grep that proved a *comment*
rather than the presence of a mechanism. Same defect either way: the search
ran, the output was real, and the verdict was about the wrong subject.
**Neither a hit nor a miss is a finding until someone reads what matched.**

**The back-ping's real job is still gone, and that is a ruled reduction in
checking, not an oversight.** Its purpose was verifying an advertised port.
#643 removed that verification; the ruled answer is that verification returns
with PWD-E1/E2 in alpha.9, and until then **a node's advertised port is
operator-configured and unverified** — a state Rick has ruled testnet-acceptable
and which is recorded here so no reader mistakes it for something nobody
noticed.


**Note on B12 (as of 2026-11-20).** Ruled not-required for alpha.8. The
release is bounded since 2026-11-20, and that half **does** show on the wire:
a `NOTIFY_NEW_TRANSACTIONS` above 1 000 044 bytes is refused at its header and
the session closes. What is still unbounded is what a peer's queue **holds**; that half waits on PWD-B1 (§3.7,
PWD-B12) and is filed in `docs/FOLLOWUPS.md`.

**Two findings that are not statuses.** PWD-B5 was dispatched and never
dispositioned until 2026-09-10 — it existed in the brief and nowhere else.
It is now ruled and implemented (delete the field; see the B5 row). PWD-B3's
own text stated the inherited cap table has **13** arms while the tree has
**11**. That one is now explained rather than open: #643 removed
`COMMAND_PING` (arm 3 of B3's own table, `:2803`) and PWD-B6 removed the
2001 `NOTIFY_NEW_BLOCK` arm. The B3 ingress table matches those deletions:
11 defined commands; a Q/S-flagged 2001 or 1003 is unknown input. B5 is no
longer round residue.

## 1. Invariants — requirements in, not subjects

Restated from the brief §3 so no decision below reopens them.

1. **Ratified D++ / relay-privacy mechanisms are requirements-in** — the stem
   graph, `STEMS = 2`, the embargo backstop, the per-zone `hop`, and the
   arrival-is-stemmed rule (Q12-U2, landed).
2. **No authentication between unknown peers** (PW-19a), jointly entailed by
   three landed rulings. `XK`/`IK` are *inapplicable*, not declined: the `K`
   pre-message is the assumption that the parties are not strangers.
3. **Structural unlinkability.** Privacy is not a setting.
4. **PW-4/PW-5 are moot for gossip** (PW-7b) and carried as ground.
5. **The transport's adversary is the non-participant path observer.** The
   counterparty is conceded; arrival metadata is D++'s scope, taxed not
   eliminated.
6. **Clearnet gives confidentiality and integrity, not anonymity** (PW-3a).
   Anonymity is Tor's.

**The check that disposes of a whole family of proposals** (PW-19a, and it has
now killed four): *any mechanism that would let a node distinguish a legitimate
peer from a prober requires prior knowledge of that peer, and prior knowledge is
forbidden.* Test a proposal against that sentence **before** costing it.

**The second check, named after this round hit its second instance —
*inherited defences that advertise more than the code delivers*.**

> **A constant naming a defence is a claim about code, not a description of it.
> Before crediting the number, trace the path that consumes it.**

Two instances, both inherited, both flattering the defence, both of which would
pass a review that reads only the constant:

- **`ANCHOR_CONNECTIONS_COUNT = 2`** advertised two anchor-backed outbound
  slots. **Records-was: the constant and the whole anchor mechanism were
  deleted 2026-09-06** (amendment under PWD-I2); this stays as the record of
  the inherited defect that motivated the deletion. The dial path delivered
  **at most one** — zero if every persisted anchor
  fails to handshake — and destroys the rest of the persisted set on first use
  (PWD-I4). Found only because a review challenged the figure rather than the
  reasoning. *"At most one" is the honest form and this line said "one" through
  two rounds: the overstatement the check exists to catch reappeared in the
  check's own statement of it.*
- **`PER_BLOCK_CHECKPOINT`** was default-on (`set(PER_BLOCK_CHECKPOINT 1)`
  at its pin), but every consumer guarded on
  `blockchain_height < m_blocks_hash_check.size()` — with an empty hash corpus
  the fast check never fired, so the defence was compiled in and inert.
  *(The check's verdict was terminal: C2-R1a deleted the whole mechanism
  2026-09-02 — an inert inherited defence is not kept, it is ruled on.)*

The census's **`inherited-defensive`** evidence class was minted for exactly
this row type: *a defence the tree carries by lineage with no Shekyl record
examining it.* This check is how such a row is **found** rather than how it is
labelled once found. The failure direction is always the same — the constant
overstates — because a constant that understated would have been noticed by
whoever needed the capability.

**The third check, and unlike the first two it interrogates *our own* output
rather than the tree's — *a countermeasure must sit on the path the attacker's
action traverses*.**

> **Name the attacker's action; name the code path that action traverses; show
> the countermeasure sits on that path.** Three steps, each mechanically
> answerable, run *before* costing the countermeasure or arguing its merits.

It exists because everything else this round checks is a property of an
artifact's **form** — sum checks, falsifier presence, named blockers, evidence
pointers, option tables with adversary columns. **Every one of those reads green
on a countermeasure pointed backwards.** That is rule 47 turned on the review
process itself: a gate whose subject is *"is this well-formed"* cannot see
whether the mechanism faces the attack.

Two instances, both in PWD-I2, and the second was found only by running the
check deliberately on already-approved text:

- **The peerlist rule was adopted sender-side.** The attacker's action is
  *sending* trash records; the path is `handle_remote_peerlist`; the approved
  rule restricted what this node **discloses**. Caught in review, corrected
  receiver-side.
- **The white-list rule did not cover the second writer.** The attacker's
  action in Shi §III-B is *connecting inbound and answering a back-ping*; the
  path is `handle_handshake` (`net_node.inl:2766`), not
  `handle_remote_peerlist`; the adopted rule spoke of "peerlist **records**"
  and that path inserts no record. **Sub-attack ② was declared closed by a rule
  that never touched its channel** — and PWD-I6's own disposition table said so
  in the next screenful, deferring PWC-D11 (*the back-ping gate to the white
  list*) to cluster B while the prose above it called ② closed.

**The generalisable lesson is in that second one.** The census had described the
mechanism **correctly** — §5.2 records ② as *"1,000 IPs cycled as inbound
connections"* — and the countermeasure still missed it, because a correct
description and a correctly-aimed defence are independent properties. **Reading
the attack right is not evidence of having answered it.**

**The check has three rungs, not two, and the third is the strongest** (named
2026-09-02 after its third instance):

> **Prefer a *binding* that makes the lie impossible to a *check* that detects
> it.**

- **Worst — accept the claim and verify it.** Verification needs identity;
  identity is forbidden; so every such mechanism grows a guard, and the guard
  grows a guard. `peer_id` + `is_same_host` is the shape.
- **Better — replace it with your own observation.** Nothing is claimed, so
  nothing can be forged: the **same-host cap** (no value exists to spoof) and
  the **`session_established()` state** (this node watched its own Levin
  handshake finish).
- **Best — when the value *must* come from the peer, bind it into the
  transcript** so a false one cannot produce a working session.
  **`network_id` as a Noise prologue** is the instance, on clearnet's transport
  handshake: mixed into the handshake hash, a wrong network **fails to decrypt
  on the side that receives an authenticated field**, so a wrong-network peer
  never reaches a session. The Levin handshake's comparison
  (`net_node.inl:1260`, `:2853`) stays, because it is the network check on the
  zones that have no transport handshake of ours (§3.5, *Two handshakes*): the
  binding makes the comparison unreachable for such a peer on clearnet, not
  unnecessary on every zone.

**Tier two closes the forgery surface and is silent on the multiplication
surface (2026-09-09 — the statement PWD-E4 routed here).** The same-host-cap
example is correct as a tier-two instance: nothing is claimed, so nothing can
be forged. An observed property can still be cheap to produce — `is_same_host`
for ipv4 is exact IP equality (`net_utils_base.h:83`), so a /24 supplies 256
free hosts on `public_` as surely as a keypair supplies one onion on `tor`.
"Nothing to spoof" and "adversarially binding" are independent. The cap is a
correct observation and still bounds honest duplicates, not an adversary, in
any zone (PWD-E4). Stating it as overlay-limited is the framing that would
re-derive it as a sybil bound for clearnet.

> **The rung is directional, and PWD-T1 pays for saying so.** A binding only
> removes the check on the side that verifies something authenticated under it.
> In `NN` that is the initiator alone: message 1 carries no keyed field, so the
> responder learns nothing from the prologue and needs a separate,
> non-cryptographic answer (PWD-T5's prefix). **"A binding replaces the check"
> is true per direction, never per protocol** — ask which side verifies, at
> which message, before claiming the check is gone.

**Why the third rung is worth separating from the second.** An observation
removes the peer from the loop, which is not always possible — some values are
irreducibly the peer's. A binding keeps the value on the wire and removes the
*lie* instead, converting a comparison anyone can pass into a computation only a
conforming peer can complete. **On the verifying side it also deletes the error
path**: there is no "wrong network" branch to get wrong, only a handshake that
does not complete.

**The two failures are a pair, and the pair yields the standing form.** Both
countermeasures were scoped to *a named code path*; both defended that path and
nothing else. **A countermeasure scoped to a code path defends that path. A
countermeasure scoped to an invariant over the protected asset defends the
asset.** The first reads better in review — it is concrete, and it names
something greppable — which is exactly why it survives: it fails only when a
*second* writer exists, and nothing in its own statement can reveal one.

> **Standing form for every countermeasure decision in clusters T, B and A:
> state the invariant over the protected asset, then enumerate the asset's
> writers and show each is covered.**

The enumeration is the load-bearing half, and it is what makes the coverage
claim **falsifiable rather than assumed** — a reader can grep for writers and
find one the decision missed. PWD-I2's corrected rule is written in that form
for exactly this reason: *the white list may only be written for connections
this node initiated* constrains the asset, so it covers both existing writers
and any future one, where "peerlist records" covered one of two.

**The fourth check, and it is a *disposal* rule like the first rather than a
review step — *prefer a mechanism whose input is your own observation to one
whose input is the peer's claim*.** (Rick, 2026-09-02.)

> **Claims require verification; verification requires identity; identity is
> forbidden by PW-19a. Observations require nothing.**

That chain is why the inherited p2p keeps needing guards for its guards. It asks
*"is this peer the same node as that one?"* — a question about **identity**,
which here is self-asserted, unverifiable, public once gossiped, and forbidden as
durable state. So `peer_id` needs `is_same_host` to stop replay, and the
back-ping needs a `peer_id` echo to stop substitution, and each patch is a better
way to verify a claim that should never have been made.

**The consciously designed question is *"is my own outbound pool
over-concentrated?"*** — a property of state this node already holds. No
cooperation, no claimed value, nothing to spoof.

**This is the reframe `DAEMON_RELAY_PRIVACY.md` §12.10 already performed one
layer up** — *"bounding pool-share `g` was bounding the wrong quantity"* —
restated at the connection layer. The project has made this move before and it
held.

It disposes of a family the way PW-19a's check does: **PWD-I1's four jobs, and
with them `peer_id`, `peerlist_entry.id`, the back-ping and `COMMAND_PING`.**
Applied *before* costing a proposal, it is cheaper than any of the four rounds of
patching it replaces.

**The fifth check, and it is the one this round earned hardest — *a coverage
claim is only as wide as the frontier it enumerates, and the frontier is almost
always narrower than the claim*.** (Rick, 2026-09-02, naming it a class after the
third instance.)

> **Before asserting that something is covered, complete or unnecessary, state
> the frontier you enumerated — and check whether the claim is about a wider
> one.**

**Three instances in this cluster, failing at successively larger scope**, which
is why it is a class rather than a recurrence:

| Frontier enumerated | Frontier the claim was about | Result |
| --- | --- | --- |
| Callers of `append_with_peer_white` (**the setter**) | Writers of `m_peers_white` (**the state**) | Missed the persisted restore, which writes the container directly and through an index view |
| Writers of one **path** | Writers of the **asset** | Missed `handle_handshake`'s insert; sub-attack ② declared closed by a rule that never touched its channel |
| Consumers within the **p2p layer** | Consumers in the **system** | Nearly deleted self-detection, which the **relay** layer depends on without saying so |

**The third is the sharpest, because the reasoning that produced it was
correct.** The observation-over-assertion reframe killed the back-ping rightly
and would have killed self-detection wrongly — *identical argument, opposite
verdicts* — and the only thing separating them was a **cross-subsystem consumer
check**. So:

> **A reframe that finds a mechanism unnecessary has only checked the layer it
> reasoned about.** Before deleting, enumerate consumers in the *other*
> subsystems; a p2p-layer "costs one slot" was a relay-layer propagation defect
> (PWD-I1, stem selection).

**The four checks above all answer *"is this right?"*. This one answers *"is
this complete?"*** — and unlike the others it cannot be run by reading the
artifact at all, only by going back to the tree with a wider question. That is
why it is the one most easily skipped.

> **Sixth check — when a decision is already taken, both the argument for it
> and the argument against the alternative drift toward flattering it.**
>
> Named after PWD-T5, where the same eight bytes were mispriced **twice, from
> opposite sides**: PW-9 would have deleted the prefix for an anonymity
> property we cannot have, and T5's first draft kept it for a
> resource-exhaustion property it cannot have either. **The second error
> appeared inside the correction of the first.** The bias has a direction, and
> it does not care which way the argument runs — an overstated *hazard*
> justifies a ruling exactly as an overstated *benefit* does (PWD-B3a's first
> draft called an unknown command "unbounded" when the packet limit still
> bound it).
>
> **Mechanical form: name the adversary the property holds against, then ask
> whether an adaptive one is excluded by construction.** A value derived from
> public data cannot impose attacker work — that is a **non-property**, not a
> mitigation with a weak constant, and the two demand different responses:
> a weak constant invites tuning, a non-property demands re-routing.
>
> **It survives review because each argument is locally well-formed.** T5's
> first draft cited a real consumer at a real line and drew a plausible
> conclusion; nothing in the sentence was false, only its scope. So the check
> cannot be "read it again" — it has to be the question above, asked against
> the row's own adversary column.

**The seventh check — *a `file:line` citation has a dependency the diff does
not show, so it is verified after the merge or not at all*.** (Rick,
2026-09-04, naming it the third instance of the fifth check's family.)

> **A conflict-free merge proves the two branches did not edit the same lines.
> It proves nothing about whether one branch moved lines the other points at.**

**The instance:** C2-R1b's fork-choice work shifted `blockchain.cpp`, and
PWD-B3's citation for `m_current_block_cumul_weight_limit` — the whole argument
that a block cap cannot be static — came to point at unrelated code. **Neither
side of the merge had edited the citing document.** The symbol survived, so the
*claim* held and only the pointer broke, which is the failure mode that looks
like nothing: nothing turns red, and the citation still resolves to a real line
in a real file.

**So the ordering is the mechanism, not the diligence.** Verifying citations
*before* merging verifies an artifact that will not ship. Re-run them on the
**merged** tree, and check them **by content** — that the cited line contains
the symbol the claim rests on — because line-in-range is what a drifted
citation still satisfies. Where a citation is load-bearing, name the symbol
beside the line so the next drift is greppable rather than silent.

> **This is the fifth check's family, one artifact over.** There the frontier
> of an *enumeration* was narrower than the claim built on it; here the
> frontier of a *verification* is — it covered the pre-merge tree while the
> claim is about the merged one. Same shape in citations, in coverage
> inventories, and in sum checks, which is why they are stated together: **the
> frontier of a check is narrower than the claim it is taken to support.**

**Rider, because the pattern has now recurred inside its own fixes three
times:** correcting referring text tends to reproduce the defect in the
correction. A cell advertising 2026-09-04 currency against a 2026-09-03
verification is a stale-currency defect *inside the fix for a stale-currency
defect*; a sum check corrected from 9 to 8 kept a total that was already wrong;
a retired concept survived in the paragraph that retired it. **After correcting
a claim, re-read the correction as if it were the original text** — it is
subject to the same class it just repaired.

---


## 2. Cluster I — identity and Sybil resistance

Delivered first because **PWD-I5's cross-document obligation is scoped against
the relay lane**, so it carries the longest external latency and should run in
parallel with the remaining clusters rather than after them. *(It is the
**obligation** that is scoped there; there is no closure yet — the write-back is
gated on PWD-I4. An earlier wording said "closure", which is where PWD-I5's own
heading drifted from: the ordering rationale was written before the row's scope
was settled, and then the row was named to match the argument.)* (The *disposition* load runs
the other way — **cluster B carries all 28 remaining bucket-4 rows** to cluster
I's 10, because cluster A's only row cites `PWC-X5`, and `PWC-X` records carry
no bucket — so this ordering is about latency, not volume. *Corrected from
"~20" on 2026-09-03, with cluster A's zero verified rather than assumed.*)

### PWD-I1 — no peer identifier on the wire at all; the four jobs it served are replaced

**RULED — and amended 2026-09-02, reversing this row's original verdict.** The
transport carries **no peer identity, durable or ephemeral**: the specified
`basic_node_data` **has no `peer_id` field**, and `peerlist_entry` and
`anchor_peerlist_entry` **have no `id` field**.

> **Tense, deliberately: this row specifies a wire, it does not report one.**
> An earlier wording said the fields *"are removed"*, which is operation voice
> and reads as executed — and at the time of ratification the tree still carried
> every one of them (`p2p_protocol_defs.h:176`). **The rulings are landed; the
> wire is not yet changed.** P2P-3 performs the removals; the document's
> **status banner** (above §0) says so once, and this row says it again because
> a reader can arrive here directly.

**`m_peer_id` is removed entirely, and an earlier version of this ruling was
wrong to keep it.** It said a per-process identifier is *"retained internally for
connection tracking and rotation"*; **the tree does not support that.** Every
use is accounted for: generation (`net_node.inl:147`), the four self-comparisons
(`:1114`, `:1213`, `:1238`, `:2720`), wire emission (`:2153`), anonymity-zone
self-insertion into the gossiped list (`:2670`), the ping echo (`:2792`, deleted
with the back-ping), and a getter whose own comment says it exists *"so the
invariant in `init` has something a test can observe"* (`:2983`). **Connection
tracking already runs on `m_connection_id`** — 18 uses in `net_node.inl`. Once
the jobs below are replaced there is **no consumer left**, so retaining it would
instruct P2P-3 to preserve dead identity state: the `inherited-defensive`
failure committed forward rather than inherited.

**This row previously adopted the status quo** — keep the per-process random
`peer_id` — on the reasoning that its wire *durability* was already nil, with
each surviving use to be justified later in cluster B. **That deferral is what
the amendment removes.** The justification exercise was run (Rick, 2026-09-02)
and **no consumer survived it**, which is precisely the trigger this row's own
falsifier named.

**The falsifier fired, in this decision's disfavour, and that is recorded rather
than quietly rewritten.** It read: *"Name a mechanism the protocol requires that
cannot work without recognising a peer across sessions on the wire. If one
exists, this decision reopens."* The enumeration below is that challenge
executed. Four mechanisms read the identifier; none of them needs it **on the
wire**. A falsifier that fires and flips its decision is the artifact working —
a standing challenge nobody runs is decoration.

#### The four jobs, enumerated at the tree

| # | Site | What it decides | Why the wire field is not required |
| --- | --- | --- | --- |
| 1 | `:1114`, `:2718-2725` | Self-connection detection at handshake | **A handshake nonce does it.** Emit random `N`; a handshake arriving with an `N` you recently emitted is you |
| 2 | `is_peer_used` `:1213`, `:1238` | Don't dial an address whose stored id is my own | **Same job as #1, earlier.** Pure optimisation — losing it costs one wasted dial that #1 catches a moment later |
| 3 | `is_peer_used` `:1219`, `:1244` | Duplicate-connection avoidance | **Replaced by an address-based same-host outbound cap** — see below; the cap is *stronger* than the id |
| 4 | `:2585` / `:2792` | Back-ping: is this address the node that handshaked me? | **Deleted, not replaced** — its only job was gating whitelist promotion of an inbound peer, which PWD-I2 has already forbidden. Consumer inventory run below |
| **6** | `net_node.inl:1636`, `:1688-1691` | **Outbound retry set** — `make_new_connection_from_peerlist` keys `tried_peers` on `peer.id` so a failed candidate is not re-tried within a pass | **Replaced by an address-keyed retry set.** The address is what a dial targets; the id was standing in for it |
| **5** | `net_node.h:271`, `:2708-2712`, `:2072-2075` | **Handshake-complete sentinel** — `context.peer_id` starts at `0` and is read as a boolean: reject a second handshake, and *"do idle sync only with handshaked connections"* | **Replaced by an explicit local session-state flag.** Nothing here needs a *value*, only the fact that a handshake completed — which this node **observed** |

**Job 5 was missing from the first version of this table, and its absence is the
fourth instance of §1's fifth check — on the check's own round.** The
enumeration was run over the **identity** frontier: peerlist entries, handshake
fields, dial selection. `context.peer_id`'s use as a **connection-state**
sentinel is on a different frontier entirely, and nothing in the identity sweep
could reach it. **Had the field been removed as first ruled, every connection
would sit at `peer_id == 0`**: the double-handshake guard would never fire, and
`peer_sync_idle_maker` would exclude **every** peer from timed sync — a
network-wide liveness failure, not a degradation.

> **Ruled: the connection context carries an explicit session-established
> state, set locally when the Levin handshake completes —
> `session_established()`. Never on the wire.** It is session-layer state; the
> transport's channel-established state is a different fact and is never read in
> its place (§3.5, *Two handshakes*).

**This is the fourth check making the design better rather than merely
smaller.** An identifier doubling as a sentinel is the *assertion* pattern one
level in: the value's presence is being read as a claim about session state,
when session state is something this node **observes directly**. A boolean named
for its job cannot be zero-by-accident, cannot collide, and states its meaning at
every read site — three properties the overloaded identifier had none of.

**Job 5's consumers cross a subsystem boundary, and the first enumeration of it
stopped at the p2p layer.** `for_each_connection` (`net_node.inl:155-160`)
forwards `cntx.peer_id` as a **parameter** into every cryptonote-layer callback,
and two of them read it as the same boolean:

- `cryptonote_protocol_handler.inl:1790` — `if (!peer_id || context.m_is_income)`,
  excluding peers without an established session from **sync-search**.
- `:2701-2702` — `if (peer_id && …)`, excluding them from **block relay**,
  with the tree's own comment: *"peer_id also filters out connections before
  handshake"*.

**With the field gone both read zero and exclude *every* peer** — sync-search and
block relay stop network-wide, in a subsystem the identity sweep never touched.
So the replacement is **not** merely a local flag: **`for_each_connection`'s
signature carries the value across the p2p/cryptonote boundary**, and migrating
job 5 means changing that signature to pass `session_established()` (or having the
callbacks read it from the context). P2P-3 owns the signature change; it is
named here because a local-flag ruling alone would not have implied it.

**Job 6 was found in the same review as job 5, on a third frontier: outbound
selection.** `tried_peers` is a set of `peerid_type`; with the field gone it has
no key and the loop would re-try a failed candidate in the same pass. **Its
replacement is the fourth check again** — the address is what a dial targets, so
keying the set on it is both the fix and the more honest expression of what the
set was always doing.

Jobs 1–4 are public-zone-gated; **jobs 5 and 6 are not** — they run on every
zone, so their replacements are not optional on any of them.

**Six jobs, found across four sweeps, and the rising count was itself the
record.** Identity, connection-state, outbound-selection and persisted-schema
are four different frontiers; each sweep saw one and could not see the next.

#### The complete inventory, enumerated by *type* rather than by name

**The count stopped rising when the sweep changed shape.** Every previous sweep
searched for the *name* `peer_id`; this one enumerates every declaration of the
**type** `peerid_type`, which is what carried the value across a subsystem
boundary invisibly. It is recorded here so a later reader can check completeness
instead of re-deriving it, and so P2P-3 has one list rather than six findings.

**Structs declaring it — five, all accounted for:**

| Declaration | Disposition |
| --- | --- |
| `peerlist_entry_base.id` (`p2p_protocol_defs.h:73`) | **Removed** — gossiped and persisted |
| ~~`anchor_peerlist_entry_base.id`~~ (`:97`) | **Moot 2026-09-06 — the whole struct is deleted** with the anchor mechanism, so there is no field to remove and no address-keyed anchor tenure (PWD-I3 is superseded). Was: **Removed** — persisted; PWD-I3 makes anchors address-keyed |
| `connection_entry_base.id` (`:118`) | **Already dead** — PWC-F2, zero callers tree-wide since `68ba2887c` (2020); dies with the dead-struct deletion, not with this decision |
| `basic_node_data.peer_id` (`:176`) | **Removed** — the wire field |
| `COMMAND_PING::response.peer_id` (`:283`) | **Removed with the command** (PWD-B10) |

**The cross-subsystem vector is an interface, not a function.**
`for_each_connection` and `for_connection` are declared on **`i_p2p_endpoint`**
(`net_node_common.h:65-66`, with the null implementation at `:103,107`), so the
`peerid_type` parameter is part of the **p2p↔cryptonote contract**. That is why
a sweep inside `net_node.inl` could not see the consumers.

**Consumers reached through it — 22 callbacks take the parameter; *three* read
it:**

| Site | Kind | Disposition |
| --- | --- | --- |
| `cryptonote_protocol_handler.inl:1790` | **Boolean** — excludes peers without an established session from sync-search | Migrate to `session_established()` |
| `:2701-2702` | **Boolean** — same, for block relay (*"peer_id also filters out connections before handshake"*) | Migrate to `session_established()` |
| `:347` | **Display** — `print_connections`' peer column | Drop the column or show `connection_id` |
| `rpc_facts_ffi.h:315` / `.cpp:1050-1056` | **Display** — `get_connections` over RPC | Same: `connection_id` is already in the struct |

**The other 19 callbacks accept the parameter and ignore it**, which is the
useful part of the count: the interface change is largely mechanical, and the
parameter was already vestigial at most call sites. **P2P-3 changes the
`i_p2p_endpoint` signature once**; the three readers above are the only bodies
that need thought. **On anonymity zones the identifier does no work
at all**: self-detection is already a plain address comparison against
`m_our_address` (`net_node.inl:1291`, `:1697` — *"It's ourselves, obviously don't
take that"*), which is correct because a node on an anonymity network
definitionally knows its own address, having generated the keypair. The
`peer_id` half of the split exists **only** because a clearnet node behind NAT
cannot learn its public address.

> **The rule-16 shape in its purest form: the identifier exists because the
> session did not.** A single value serves an internal connection-tracking role
> and is announced on the wire as a side effect (`node_data.peer_id =
> zone.m_config.m_peer_id`, `:2153`), so the internal need appears to license the
> external exposure. They were never separable in the inherited design because
> there was no encrypted session to do the internal job. Once there is one, the
> internal job is the channel's and the wire field is residue.

#### The one job that is not nonce-shaped, and the correction it forced

**#3 is not subsumed by its own guard, and an earlier version of this amendment
said it was.** The condition is

```
(is_public && cntxt.peer_id == peer.id && peer.adr.is_same_host(cntxt.m_remote_address))
|| (!cntxt.m_is_income && peer.adr == cntxt.m_remote_address)
```

and `is_same_host` is `ip() == other.ip()` (`net_utils_base.h:83-84`) — **port-blind**.
So the second disjunct, which requires *exact* address equality and considers
only outbound connections, does **not** cover the first: disjunct A catches **the
same node at a different port on the same host**, and **a host we already hold an
inbound connection from**. The `is_same_host` conjunct is not redundant either —
it is what stops a remote party suppressing your dials by replaying a `peer_id`
it read out of gossip. **That guard exists because the identifier is public**,
which is a cost of the exposure, not an argument for it.

**But #3 needs the identifier at *connection* time, not at *selection* time**, and
that is what makes it removable. Losing it costs the pre-dial check, not the
detection.

**The replacement is not an identifier — it is an address-based same-host cap on
outbound slots**, and it is strictly stronger than what `peer_id` delivers:

- The id bounds the **multi-port** case and does **nothing** against multi-IP.
  A cap bounds multi-port identically and is the same shape as the outbound
  selection mechanism the residual in PWD-I2 already routes to.
- It needs no claimed value, so there is nothing to spoof and the `is_same_host`
  conjunct's job disappears with it.

**The amplifier this closes is real, and it lives in the gray list
specifically.** `append_with_peer_white` calls `evict_host_from_peerlist`
(`net_peerlist.h:374`), so the **white list already holds at most one entry per
host**. `append_with_peer_gray` has **no such call** — verified, zero
occurrences in the function — so **gray may hold many entries for one IP at
different ports**, bounded only by the 5,000 total. Remove `peer_id` with no
replacement and one adversary IP gossiped at N ports can occupy several outbound
slots through gray draws. **The cap is therefore not optional cleanup; it is the
condition under which removing the field is safe.**

#### The back-ping dissolves — consumer inventory, run rather than assumed

**The hypothesis was that the back-ping has no job left once PWD-I2 forbids
inbound whitelist promotion. It survives the inventory**, and the inventory was
run by the method the previous two rounds got wrong: enumerate what *consumes*
the mechanism, then check the state each consumer writes.

- **`try_ping` has exactly one caller** — `net_node.inl:2746`, inside
  `handle_handshake`, and its callback does one thing: `append_with_peer_white`.
- **`try_ping` writes no state of its own.** It opens a throwaway connection,
  invokes `COMMAND_PING`, checks `rsp.status` and the `peer_id` echo, and fires
  the callback. Delete the callback's job and nothing else observes it.
- **The only claim it verifies is `my_port`.** The IP is *observed* from the
  connection, never asserted — so a peer can lie about its own port and nothing
  else.
- **A wrong port now costs one failed dial.** Under PWD-I2 the inbound peer
  lands in **gray**, and `gray_peerlist_housekeeping` evicts an entry whose dial
  fails. The back-ping spends an extra TCP connection and a protocol round trip
  to learn eagerly what the ordinary dial establishes for free.
- **And a bad gray entry cannot propagate.** `get_peerlist_head` reads
  `m_peers_white` only (`net_peerlist.h:295-330`) and has exactly two callers,
  both on the wire path (`net_node.inl:2658` timed-sync, `:2778` handshake).
  **Nothing in gray is ever disclosed**, so an unverified entry poisons no
  peer's view but our own, for one dial.

> **Ruled: the back-ping is deleted. `COMMAND_PING` (1003) is deleted with it.**

**The command falls because the back-ping was its only user** — `try_ping` is
the sole invoker outside line 2690 of `tests/unit_tests/levin.cpp` at `e8838b0095`, and
`connection_context.cpp:46` merely carries its size limit. **Four p2p commands
become three** (PWC-B1).

**PWC-D11 dissolves rather than being decided.** It asked whether the back-ping
gate is kept; the gate's only purpose was a promotion that no longer happens.
**This is the shape worth noticing: the fix upstream removed the reason the
downstream question existed**, which is why it resolves to deletion and not to
the challenge protocol an earlier version of this decision proposed. **PWD-B10
inherits deletion as its answer**, not a design task.

#### Self-detection does *not* dissolve, and the reason is a finding

The same reframe invites folding self-connection into concentration — your own
address is one host, a cap already bounds it to one slot, so tolerate it. **That
does not hold, and the check is at the relay layer rather than the p2p one.**

`get_out_connections` (`levin_notify.cpp:232-233`) selects stem candidates on
`!context.m_is_income && context.m_remote_blockchain_height >= blockchain_height`
— **no self-exclusion**. An undetected self-connection is therefore an eligible
**stem peer**, and stemming to yourself advances the transaction nowhere: with
`STEMS = 2` a single self-edge **silently halves stem width** and leaves the
embargo to fire. That is a D++ propagation and timing consequence, not a wasted
slot, so **self-detection stays a real mechanism.**

**On the local socket-pair check** (a process connecting to itself holds both
endpoints, so one connection's local `address:port` mirrors another's remote):
**mechanically available but not a replacement.** The local endpoint is reachable
at the socket layer — `connection_basic::socket().local_endpoint()` is already
read at `abstract_tcp_server2.inl:1098-1099` — but is **not surfaced in the
connection context** the p2p layer iterates, so it would need plumbing. More
decisively, it **fails exactly where the identifier was needed**: on a NAT'd node
dialling its own *public* address, the local endpoint is the private address and
the mirror never matches. It covers the public-address node, which is the case
that least needed help. **Recorded as a possible optimisation for PWD-T1, not as
the mechanism** — the nonce covers both cases and the socket check covers one.

**Public-zone AVOIDANCE is a local-listen filter, not a second detector.**
Anonymity zones already skip outbound when `zone.m_our_address` equals the
candidate (they generated the keypair). Public zone typically binds
`0.0.0.0` and leaves that field unset, so a Foundation seed whose own IP is
in the hardcoded list kept dialling itself: TCP hairpin succeeded, the nonce
dropped the handshake, and the connector retried. `is_our_listen_address`
closes that loop: skip when the candidate port is our listen / IPv6 listen /
advertised-external port **and** the host is loopback or an address on a
local interface (collected after bind). The skip is port-sensitive so two
daemons on one host (mainnet + testnet) still reach each other. **The nonce
remains the detector** (PWD-T1 / stem width); this is the wasted-dial half
of PWD-E3 option (c), not a replacement for it. NAT'd nodes are not in the
hardcoded seed list, so a missing public IP on `getifaddrs` does not
re-open the seed loop.

> **Binding on PWD-T1: the clearnet nonce is load-bearing for D++ stem width,
> not for slot hygiene, and its failure mode is silent.** A nonce that is wrong,
> or whose per-zone window is too short to cover the handshake round trip, does
> not produce a wasted dial — it produces an **undetected self-edge**, which at
> `STEMS = 2` halves effective stem width and leaves the embargo to fire. **The
> p2p-layer symptom is the invisible one**, so PWD-T1 must state this and must
> carry a falsifier that trips on **stem width**, not on connection count:
> *reopen if measured effective stem width falls below `STEMS` on a node whose
> connection count is nominal* — the relay lane's own stem observation
> (`shekyl-relay` `stem_width()`, `record_stem`) is the instrument, and a
> connection-count trigger would read green throughout.

#### The nonce must be zone-scoped, and this is a requirement on cluster T

**The inherited design carries a warning that the nonce would otherwise
re-create verbatim.** `handle_handshake` (`:2719`) says: *"test only the remote
end's zone, otherwise an attacker could connect to you on clearnet and pass in a
tor connection's peer id, and deduce the two are the same if you reject it."*

A naive nonce reproduces exactly this: you dial an attacker over Tor, the nonce
travels inside that session, the attacker presents it on an inbound **clearnet**
connection to a suspected IP, and **your self-detection firing is the
confirmation**. The drop is the oracle.

> **Required: per-zone emitted-nonce windows; self-detection compares only
> within the zone the handshake arrived on.**

Within-zone correlation is already conceded below. **This is stated here rather
than left to PWD-T1 because a countermeasure designed without it would be
pointed the wrong way** — §1's third check, applied forward instead of in
review.

#### Options

| Option | Adversary / channel it answers | Verdict |
| --- | --- | --- |
| **No identifier on the wire; nonce + same-host cap + local session-state flag, and the back-ping deleted outright** | The peerlist-scraping observer correlating `(address, id)` pairs network-wide, and across zones | **Adopted.** No job requires the field; two are nonce-shaped, one is better served by an address cap, one is *weakened* by the exposure |
| Keep per-process random `peer_id` (the original verdict) | Self-connection and duplicate detection, locally | **Refused on amendment.** It is a node-scoped identifier broadcast to every peer and propagated in peerlists, bought with an occasional avoided dial. **That trade does not survive being written down** |
| Remove from `peerlist_entry`, keep in the encrypted handshake | The gossip-scraping observer only | **Refused as insufficient, though it is the safe fallback.** It closes the network-wide surface and preserves #3 exactly; it is recorded here because if the same-host cap proves unworkable in cluster B, **this is the position to retreat to** rather than reinstating gossip exposure |
| Durable node id | Sybil-resistance-by-identity | **Refused — PW-19a**, unchanged from the original verdict |

#### Conceded

- **The nonce needs state the identifier did not** — recently-emitted values per
  zone, over a short window. It is small, bounded, and **local**, which is the
  direction PW-18 already wants; an identifier avoids the state by publishing
  the value instead, which is the trade being reversed.
- **The same-host cap costs a legitimate multi-node host.** Honest nodes sharing
  an IP compete for one per-host allowance, so at a cap of `1` two of them
  together receive a single outbound slot from any given peer. **The concession
  scales with whatever value PWD-B9 sets; it is stated against the invariant,
  not against a number this row does not own.** Real, small, and the same
  concession the white list already makes silently via
  `evict_host_from_peerlist`. A session in either direction holds the host
  (Rick, 2026-11-09), so a node that holds a session with any one of them
  dials none of the others.
- **The cap sits near `DAEMON_RELAY_PRIVACY.md` §6.10's exclusion, and the
  distinction is argued rather than assumed.** §6.10 ruled the address family
  out — *"on clearnet it lies (Sybils spread across subnets cheaply, and
  subnet-diversity heuristics quietly punish legitimate home users)"* — **as an
  *admission* basis.** A cap is a third job, distinct from both admission and
  from PWD-I3's continuity bookkeeping: **it makes no judgement about the peer
  at all.** A diversity *heuristic* infers trustworthiness from an address, which
  the address cannot support; a cap bounds **this node's own pool** and applies
  the identical bound whoever is on the other end. Nothing is scored, nobody is
  ranked, and the input is local state rather than a claim — §1's fourth check
  is precisely what separates them.
  **What does carry over is the second half of §6.10's objection**, and it is
  conceded above: honest users behind shared NAT are affected. They are not
  *punished* — no inference is drawn about them — but they are **bounded**, and
  the bound is the same one an adversary gets. **What cluster I rules is that the bound
  exists and is keyed on the address; the numeric cap is PWD-B9's, informed by
  PWD-I4's eclipse bound.** An earlier draft stated the cap four different ways
  across this document — fixed at one slot in the concession above, deferred to
  PWD-I4 here, assigned to PWD-B9 in the routing table, and called both "ruled"
  and "not decided here" in PWD-I2 — leaving P2P-3 with no unambiguous number.
  **One invariant, ruled here; one value, owned by PWD-B9.**
- **Within-session and within-zone correlation remain**, unchanged: a peer is
  trivially correlatable across the connections *it* dialled. Cross-session and
  cross-zone linkage is the asset, and that is what removal denies.

#### What this supersedes, and the surfaces it must be swept across

- **`ANON_ZONE_SENTINEL_PEER_ID = 1`** (`net_node.h:180`) is **superseded, not
  retired for cause**: no identifier is strictly stronger than an identifier
  pinned to a constant. **`DAEMON_RELAY_PRIVACY.md` §91.4's unlinkability
  composition names the sentinel as one of three composed decisions**, and
  `rust/shekyl-relay/src/graph/mod.rs:182-191` builds a load-bearing argument on
  it. **Both must be re-grounded on "no identifier on the wire" rather than left
  citing a retired mechanism** — the composition gets stronger, but the text
  that states it becomes false.
- **There is a *third* disclosure surface, and it is the one the enumeration
  nearly missed.** `shekyl_rpc_connection_facts.peer_id`
  (line 315 of `src/rpc/rpc_facts_ffi.h` at `e8838b0095`, populated at `rpc_facts_ffi.cpp` lines 1050 to 1056)
  exposes the **peer's announced id** through `get_connections`. Gossip,
  handshake and RPC are three surfaces, and Rick's finding is precisely that an
  internal need licensed external exposure — so **the retained internal
  identifier must not leak here either.** When the field leaves the wire this
  struct member loses its source and is removed; `connection_id`, already
  present and locally generated, is the correct operator-facing handle.
- **`anchor_peerlist_entry.id` is persisted too, and also loses its source**
  (`p2p_protocol_defs.h:97,102,108` — in both the KV map and the binary
  serializer), populated from the handshake id at `net_node.inl:1358` and read by
  the anchor overload of `is_peer_used`. **Removed with the others**, which
  PWD-I3 already makes safe: anchor recognition is address-keyed and *"nothing
  about tenure reaches the wire"*. An earlier sweep named only
  `peerlist_entry.id` — **persisted schema is the fourth frontier, and it was
  swept last.**
- **`peerlist_entry.id` is persisted**, so its removal is a stored-format change.
  It rides **the same rule-142 version bump** as PWD-I2's store reset —
  **one bump, and no migration on either side of it**, since the bump drops the
  store rather than converting it. That is what makes carrying both changes on
  one bump free: neither needs a reader for the old schema.

#### Routing — named owners, because a cluster is not an owner

**Two of these have no owning row today, and that is a gap in the dispatch
brief rather than something to leave as "cluster B owns it."**

| Replacement | Owner |
| --- | --- |
| Zone-scoped handshake nonce | **PWD-T1** (it is a handshake token). **This amendment must land before T1 is drafted**, and T1 must carry the stem-width consequence below — the nonce is not slot hygiene |
| Same-host outbound cap | **PWD-B9 — new row**, outbound connection diversity. No existing B row covers outbound selection: B1 is command rate limiting, B7 is *drop* semantics by host |
| ~~Back-ping challenge~~ — **answered here: deleted**, with `COMMAND_PING` | **PWD-B10** carries the deletion and the command's removal from the wire surface (PWC-B1), not a design task |

**Falsifier.** The original standing challenge has been executed and answered, so
it is replaced by one with a measurable subject. **Reopen if any mechanism in
clusters T, B or A is specified that requires recognising a peer across
connections without an address**, or **if a fleet run shows outbound peer
diversity — distinct hosts per node's outbound set — falling below the diversity
achieved with `peer_id`-based dedup**, which the Q12-D6a rig can measure on both
configurations. The second is the one that would indict the same-host cap
specifically, and it is the replacement carrying the most new risk.

#### Correction (2026-09-05) — the address/port split is deliberate, and the gap is overlay-only

**A premise stated in review, and in an earlier draft of `fix/anon-zone-address-keying`,
was wrong: `basic_node_data`'s "port and no address" is not a missing field.** It was
called one, and the conclusion drawn — that peers should announce a full `IP:port`
endpoint — would have been a regression. Recorded here because the wrong version
travelled through comments, a queue row and a PR body before it was caught.

**UPDATE 2026-10-09 (Rick, the handshake-address ruling,
`P2P_3_SLICE_3_DIALER_BRIEF.md`):** after PR-3's cutover `COMMAND_HANDSHAKE`
carries no address field on any connector; a node's own dialable address is
one uniform member of that connector's disclosure population, and the
self-reported port goes with the field. The correction below is records-was
of the split as it stood on `dev`.

**On clearnet the split is correct and must stay (records-was).** The peerlist entry's address comes
from the connection; the port is the only self-reported field **because it is the only
one observation cannot supply**. An outbound dial's source port is an ephemeral NAT
mapping bound to that one 5-tuple: the peer observes it, but an unsolicited inbound
connection to the same `(IP, port)` from anyone else is dropped. Announcing `IP:port`
would replace an observed fact with a claim — strictly worse, and it is exactly the
dead-peerlist-entry problem the announcement exists to avoid.

**The claim is never trusted; it is a hint that triggers a reachability test.**
`net_node.inl:2747-2756` gates on `arg.node_data.my_port && zone.m_can_pingback` and
calls `try_ping`, whose callback runs *"only(!) if success pinged"* before appending to
the white peerlist. The gossiped fact is therefore "I personally reached this endpoint",
not "this peer said so". That mechanism is what a rewrite keeps.

**The gap is specific to anonymity zones**, where nothing is observed at all — so the
endpoint itself must be announced. Note `zone.m_can_pingback` is set true only for the
public zone (`net_node.inl:444`) and cleared when a SOCKS proxy is configured (`:818`),
so **an anonymity zone verifies nothing today** — which is why it is the sentinel's zone
and clearnet is not. The mechanism could not run there anyway: `try_ping` builds its
target from the **observed** `context.m_remote_address` plus the claimed port and
hard-refuses anything that is not IPv4/IPv6 (*"Only IPv4 or IPv6 addresses are supported
here"*), so there is no address to dial on an overlay even if the gate were open.

**A dial is NOT sufficient there, and an earlier draft of this correction said it was.**
That draft read *"dialling the `.onion` is the verification"*. It is not, and the
difference is the whole security content of this row:

- **On clearnet the binding comes from the socket.** The address is *observed*, so TCP
  already ties it to this peer; the ping only resolves the one field observation cannot
  supply, and a false port claim can mis-attribute at worst to another port on the same
  host.
- **On an overlay there is no observed half.** A successful dial to an announced
  `.onion` proves that *service* is reachable — **not that the peer on this inbound
  session controls it.** An attacker can announce a victim's live onion, pass the
  reachability check, and have its own misbehaviour scored and gossiped against the
  victim. Reachability without a binding converts the sentinel's problem into a
  **framing primitive**, which is strictly worse than an anonymous inbound remote.

**So the queued work carries a binding requirement, not just a field.** The announced
endpoint may be adopted only once the inbound session and the dialled endpoint are
proven to be the same party — a challenge the dialled service must answer with a secret
that only this session carried. **PWD-I1 already routes a zone-scoped handshake nonce to
PWD-T1**; that token is the natural carrier and T1 must be drafted knowing this consumer
exists. **Until such a binding exists, the inbound anonymity-zone remote stays
anonymous** and the `identifies_a_host` guard stays with it — the guard's deletion
trigger is a *verified* endpoint, and an unbound announcement does not meet it.
Found in review of #620.

**Consequence for the sentinel.** `unknown()` stands in for a field that overlays need
and clearnet does not. Until it carries one, `contrib/epee/src/net_utils_base.cpp`'s
`identifies_a_host` guard and the `drop_connections` early return exist only to stop a
zone-wide address from being read as a host key; both are marked for deletion at the
line. Not scheduled here — admission policy (no endpoint ⇒ not a peer) is a separate
ruling.

**The `--hide-my-port` consequence this row used to defer is settled, and it does not
travel with that ruling** (Rick, 2026-09-05; landed with the PR that deleted the flag).
The flag is gone **as an option and as a capability**: whether this node advertises a
port is now derived — announced only where a peer could reach us on it, meaning the zone
supports the back-ping that verifies the claim *and* we accept inbound connections at
all. **No dedicated advertisement flag remains**, so an admission ruling has no toggle
to interact with; it inherits a derived value rather than a configured one. Operator
influence is not gone and should not be described as gone -- `clearnet-listen` decides
whether the node accepts inbound at all, so an operator still controls the outcome, but by
changing the node's reachability rather than by asserting an answer that contradicts it.

Two consequences P2P-3 should carry rather than re-derive. An operator who wants not to
be advertised refuses inbound (`clearnet-listen none`) and the derivation follows; one who wants
no p2p participation does not run a daemon — the posture the flag nominally served has
no separate mechanism and needs none. `m_external_port` survives as the single
operator-supplied value in the announcement, kept because a manual static NAT forward is
not observable by the node and the claim is verified downstream by the peer's back-ping
before anything is gossiped.

### PWD-I2 — peerlist *acceptance* is restricted; disclosure is retained unchanged, and the Shi et al. amplifiers are closed

**The direction clause is RETIRED (Rick, 2026-10-13, PR-3 brief revision 2 §2.5).** Every peerlist exchange is an exchange: a received list is admitted on any session, inbound or outbound, under the limits that bind every session — D3 (at most `DISCLOSE_COUNT`, 12, per message), D-S1 (at most 24 distinct addresses per session in 24 hours), address validity and R4, the foreign-connector rule, random gray eviction, and white only through this node's own drawn dials. *Why:* the direction rule made discovery circular — a node's own address travels only in its own sample, and under the rule that sample was accepted only by peers that had already dialled the node, so a node named to no one could become known only through seeds or `--add-peer`; and the rule cannot be narrowed to "accept only the sender's own entry", because picking that entry out of the sample is what the uniform sample prevents. *What it was against:* Shi et al. §III-A's 250 entries per message, FIFO eviction and no per-connection cap — none survives; what remains, an attacker holding many inbound sessions, is bounded at 24 addresses per session per day and by the inbound ceiling. *Records-was:* the "accept only on connections this node initiated" row below, adopted 2026-09-04 and implemented as `Refusal::InboundSession` in `shekyl-peerlist` (PR-2); deleted in PR-3. **Reopen:** if `DAEMON_RELAY_PRIVACY.md` §99 PM-2a shows gray or outbound occupation beyond the attacker's share of honest addresses, the direction rule returns in some form. The per-connection ceiling stands, as D-S1. The rest of this section is the record of the ruling as made.

**What this node discloses, after PR-3 (the Rust lists, slice 1 brief §5 and §5a).** The reply to a handshake or timed sync is the connector's cached window sample: `min(DISCLOSE_COUNT, population)` drawn uniformly once per 24 hours over white plus this node's own address, served unchanged for the window (D3, F1), and **empty while the connector's white is below `white_diversity_floor` (48)**. **The one ruled exception is `--p2p-disclose-early` (Rick, 2026-10-13, PR-3 brief revision 4 §2.6; #1056 `3603dbace`):** with the flag a connector below the floor still discloses, with a fresh draw on every request and nothing cached, until 24 hours from startup (`P2P_DISCLOSE_EARLY_SPAN_NANOS`) or the first time that connector's white reaches the floor, whichever comes first, and once ended it stays ended for the run. The local operator triggers it, for the network's discovery while it boots; no remote party can set, extend or end it. Its costs are accepted and recorded in the slice 1 brief §5a: a flagged node is recognisable, and a peer that asks repeatedly can enumerate that connector's white, under 48 addresses, while the flag holds. Without the flag, discovery on a network smaller than the floor cannot start: that is what the first §4 run of PR-3 found.

**RULED.** **Disclosure is not reduced — it is retained exactly as it is**, and
**three changes are made to what this node *accepts*.**

**The heading said "disclosure is reduced" through three rounds, and it was the
original defect surviving in the title.** None of the three adopted rules
touches what this node sends: the anonymised head (PWC-D2) is kept unchanged,
the cross-zone refusal (PWC-D10) is kept unchanged, and "stop disclosing
entirely" is refused below. A decision named for the side it does not act on is
how the sender/receiver confusion got in, and leaving the name would keep the
door open for it.

The current shape (all verified): up to 250 entries per message (PWC-D1),
disclosed on **both** handshake and timed-sync (PWC-B4), sampled over the whole
white list then shuffled and `last_seen`-zeroed (PWC-D2, an explicit defence
citing Cao et al.), refused wholesale if any entry is from another zone
(PWC-D10), with white/gray capped at 1000/5000 (PWC-D3).

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| Status quo | — | **Refused.** Shi et al. §III-A fills the 5000-entry FIFO graylist from *timed-sync responses* alone; §III-B cycles 1000 IPs through the white list |
| **Accept peerlist records only on connections *this node initiated outbound*** | The graylist-filling adversary, over inbound connections it opened | **Adopted — and note this is *receiver-side*.** An earlier draft adopted the mirror of this (restricting what we *disclose*) and **it defends nothing**: see the correction below |
| **Cap records accepted per connection, not just per message** | The same adversary, amortising across many messages | **Adopted, and the ceiling is derived below** — 250/message with no per-connection ceiling is a cap on the wrong quantity |
| **The white list may be written only for connections *this node initiated*** | Shi §III-B's whitelist adversary, which inserts **itself** on an inbound connection and never sends a peerlist record at all | **Adopted — this is the rule that actually closes ②**, and the two rules above do not. See the second correction below |
| Stop disclosing entirely | Topology mapping | **Refused** — peer discovery on an open gossip network needs it; and PW-3a records that discoverability is *structurally* incompatible with clearnet node anonymity anyway, so paying liveness for a property that cannot be bought is a bad trade |

**Correction — the first version of this rule pointed the wrong way, and would
have shipped a countermeasure that defends nothing.** It said "restrict peerlist
**disclosure** to outbound-initiated exchanges," which changes what this node
*sends*. The attack does not consume what we send. Traced at the pin:
`peer_sync_idle_maker` (`net_node.inl:2063-2085`) iterates **every** handshaked
connection with no `m_is_income` filter, so the victim sends a timed-sync
*request* over the attacker's inbound connection; the attacker answers with a
response carrying 250 trash records; and the victim **accepts** them via
`handle_remote_peerlist` (`:1169`). **The poisoning channel is what we accept on
a connection the attacker opened, not what we disclose.** Restricting disclosure
leaves it fully open, and would additionally have cost peer discovery for
nothing.

The directional asymmetry is already established in that exact function, which
is what the rule should have followed: `set_peer_just_seen` at `:1175` is
guarded by `if(!context.m_is_income)` — whitelist *promotion* is already
outbound-only. **This rule extends the same guard to peerlist
*acceptance*.**

**Second correction — the same review question, asked once more, found a second
writer, and it is the one sub-attack ② actually uses.** The two rules above are
both scoped to *peerlist records*. **The white list has a writer that inserts no
record**, and the first version of this decision therefore closed ① while
leaving ② untouched — then PWD-I6 declared both closed.

The path, verified end to end:

- `handle_handshake` is **guarded to inbound connections only** — `if(!context.m_is_income)` drops
  and adds a host-fail (`net_node.inl:2700-2706`). Everything below it runs
  *exclusively* on connections the attacker opened.
- On a successful back-ping it writes the **counterparty itself** into the white
  list — `append_with_peer_white(pe)` (`net_node.inl:2766`) — **bypassing gray
  entirely**, gated only on the attacker's self-declared `my_port` and its own
  reachability.
- `pe.last_seen` is stamped `now` immediately above (`:2762-2764`).
- `evict_host_from_peerlist` (`net_peerlist.cpp:305-308`) filters on
  `is_same_host`, so occupancy is capped **per IP, at one** — and **not per
  subnet**; `is_host_allowed` rejects only loopback and local
  (`net_peerlist.h:282-292`), and subnet blocking is a manual operator ban list,
  not an automatic diversity cap.
- `trim_white_peerlist` (`net_peerlist.h:226-231`) erases
  `sorted_index.begin()` on the **`by_time`** index — **the oldest `last_seen`
  first**. Entries stamped `now` sort to the back; the honest peers seen longest
  ago are erased.

**That is Shi §III-B unmodified**: connect inbound → answer the back-ping → land
in white with a maximal timestamp → repeat until the 1000-entry cap
(`cryptonote_config.h` at `ac3836de90` (line 175)) trims the honest set out. The paper's cost — 1,000
IPs — is paid in **one inbound connection each**, and the per-connection record
ceiling above never applies, because no record is sent.

**The corrective rule is stated over the asset, not over a path**, which is why
it covers a writer the earlier wording could not reach.

**The inventory below is the third attempt, and the first two were short — the
reason is methodological and is recorded because it generalises.** The first
listed four entries, the second five; both enumerated **callers of
`append_with_peer_white`** rather than **writers of `m_peers_white`**, which are
different sets. Sweeping the accessor cannot see a path that writes the
container directly, and `peerlist_manager::init` does exactly that — through the
`by_addr` **index view** (`m_peers_white.get<by_addr>()`), so even a sweep of the
bare member name misses it unless index views are included. **Enumerate the
state, not the setter, and include its index views.**

So the honest structure is **two insertion paths**, one of which has five
callers:

| Writer | Direction | Under the rule |
| --- | --- | --- |
| `try_to_connect_and_handshake_with_new_peer:1353` | Outbound dial we chose | **Kept** — this is the rule's licensed case |
| `gray_peerlist_housekeeping:3135` → `set_peer_just_seen` | Outbound dial we chose, after `check_connection_and_handshake_with_peer` succeeds | **Kept** — it is the rule's existing implementation |
| `net_node.inl:1175` → `set_peer_just_seen` | Outbound timed-sync, already `!m_is_income`-guarded | **Kept** — unchanged |
| **`init():864-865`** — `m_command_line_peers` | **Neither: local operator configuration, before any connection exists** | **Kept as a named exemption** — see below |
| **`handle_handshake:2766`** | **Inbound, by construction** | **Changed: routed to `append_with_peer_gray`** |

**Insertion path 2 — `peerlist_manager::init`, the persisted restore**
(`net_peerlist.cpp:272-284`), which repopulates `m_peers_white` from the
on-disk store via `add_peers` and bypasses `append_with_peer_white` entirely.

**This one carries an obligation the other does not, and it is a real hazard
rather than a bookkeeping note.** The invariant is a property of *how an entry
got into the white list*, and the store does not record that. **Entries written
by the old inbound back-ping path survive an upgrade and would hold white-list
membership no outbound dial ever earned** — the fix would ship while the
violation persisted in every existing datadir, and nothing would signal it.

> **Ruled: the store-version bump drops the persisted peerlist wholesale, and
> the node re-bootstraps from seeds. No reclassification.**

**An earlier version of this ruling said white entries are "reclassified to
gray, anchor and gray unaffected", and cited #587 as precedent. Both halves were
wrong, and the second is what made the first look achievable.** `load_peers`
(`net_peerlist.cpp:79-85`) returns `{}` for **any** pre-current version, before
reading a single list — its own comment says *"A pre-current store is dropped
wholesale (the node re-bootstraps)."* #587 is precedent for **exactly that
mechanism**, not for a selective migration one list over. Selective
reclassification would need a **new backward-compatible reader for v7**, and
without one the ruling as written would have silently become a full peerlist
reset anyway — arriving as a surprise rather than as a decision.

**The drop is adopted rather than the reader, and pre-genesis is why.** Building
format-migration machinery on a persisted path, to preserve a peerlist across a
single upgrade, on a chain with no long-lived stores, is precisely the debt
[`15-deletion-and-debt`](../../.cursor/rules/15-deletion-and-debt.mdc) says not
to take on. **The invariant is then satisfied by construction — the list is
empty — rather than by a migration whose correctness would itself need
gating.**

**Conceded:** one cold bootstrap at upgrade, on the existing and already-tested
path. The discovery data that reclassification would have preserved is
re-acquired from seeds in the ordinary way.

**This is a persisted-state semantic change, so it takes a version-constant bump
under [`142-serialization-policy`](../../.cursor/rules/142-serialization-policy.mdc)** —
without one, an upgraded node cannot distinguish a pre-fix store from a post-fix
one and the drop has no trigger to fire on. **P2P-3 owns the bump. There is no
migration to own** — the bump *is* the operation, and its effect is a wholesale
reset of the persisted peerlist. The rule is stated here because it is a
property of the invariant, not of the implementation.

**The fourth row was missing from the first version of this table, and its
absence is the sharpest evidence for §1's third check that this round
produced.** The check's own operational form says *enumerate the asset's writers
and show each is covered* — **the enumeration is the load-bearing half** — and
the first enumeration listed four of five. The reviewer found the fifth by doing
exactly what the form prescribes. A rule stated over an asset is only as good as
the writer inventory behind it, and an inventory is a claim that must be
re-derived from the tree, never recalled.

**Ruling on the operator-configured writer: exempt, and the exemption is
narrow.**

> **SUPERSEDED 2026-09-06 — `--add-peer` now enters GRAY.** The later
> trust-is-earned ruling ("the only thing that moves a peer from gray to white
> is the daemon itself") carries no carve-out for operator input, and this
> exemption's two legs do not survive it.
>
> **The threat leg is true and no longer sufficient.** There is indeed no
> remote party in `--add-peer`'s path. But the invariant is no longer only
> *"deny a remote party the ability to insert itself"* — after the amendment
> below, white means *"this process dialled it and it answered"*. An
> operator-supplied address is a **claim about where a peer is**, and an
> operator can be wrong — a typo, a decommissioned host, a stale runbook —
> without being an adversary. Non-adversarial is not the same as verified,
> and this row conflated them.
>
> **The bootstrap leg is false as stated, and that was checkable.** Gray
> entries are dialled: `--add-peer` addresses are reached by the gray pass of
> the same refill cycle, and `has_no_known_peers()` counts gray, so a node
> holding only `--add-peer` entries does not detour to a seed either. Nothing
> the flag exists for breaks.
>
> **What the demotion buys, at the strength it actually holds.** An
> unreachable `--add-peer` entry in white sat there permanently *and was
> gossiped onward* — `get_peerlist_head` reads the white list only — so one
> operator's typo propagated to the network. **In gray it is never disclosed,
> so the propagation stops immediately.** Its removal, however, is **lazy and
> probabilistic**: a failed refill dial only records the address in the
> recently-failed cache; eviction waits for `gray_peerlist_housekeeping` to
> draw that entry (one random gray peer per zone per cycle) and fail its own
> probe, so the entry can outlive many failures and restarts. An earlier
> revision of this row claimed eviction "on the first failed dial" — the dial
> path does not do that, and making it do so would discard reachable peers
> during a transient local outage, which is exactly what the recently-failed
> retry window exists to prevent. **The propagation half is the load-bearing
> benefit; the cleanup half is eventual.**
>
> Retained below as records-was: the reasoning was sound for the invariant it
> was written against.

`--add-peer` entries are inserted by the node's **own operator, from
local configuration, before the network exists** — there is no remote party in
the path, so this writer is not a channel any adversary can reach, and the
invariant's purpose (deny a *remote* party the ability to insert itself) is
untouched. Requiring an outbound handshake first would also break the bootstrap
case the flag exists for. **The exemption is scoped to locally-configured input
and must not be widened to anything network-derived** — an operator-supplied
address is trusted because the operator supplied it, not because it was
supplied out-of-band.

**The deletion of the back-ping creates a new gray writer, and it must be
bounded in this decision rather than downstream.** With the back-ping gone an
inbound peer's advertised `my_port` is unverified until housekeeping dials it,
and **gray is keyed by full address including port** with **no same-host
eviction** — `append_with_peer_gray` (`net_peerlist.h:398-427`) has none, unlike
`append_with_peer_white`. So one IP could reconnect with varying ports and fill
all 5,000 gray entries **without sending a single peerlist record**, bypassing
both rules above and falsifying PWD-I6.

> **Ruled here, value included: a host holds at most *one* gray entry, the same
> bound `evict_host_from_peerlist` already enforces on the white list.**

**These are two different quantities, and an earlier draft conflated them.**
*List occupancy per host* is settled here at **1**, by **inheriting the white
list's existing behaviour** rather than minting a number — the same derivation
discipline as the 250 ceiling above. *Outbound connection slots per host* is a
different bound, and **that** is the one PWD-B9 owns and PWD-I4 informs.

**Why 1 is the right occupancy value and not a placeholder.** Under the outbound
same-host cap only one entry per host can ever be *dialled*, so holding N entries
for one host is amplifier surface with **no discovery value** — the extra entries
can never become connections. Inheriting white's bound also means the two lists
cannot drift apart, and it settles the number this closure depends on: **a cap
without a value is not a decision**, and PWD-I6's ② closure would otherwise rest
on one.

**This closes a gap that predates the deletion rather than one the deletion
invented** — gray has always been unbounded per host, including via the
peerlist-record path; the reroute merely makes it reachable without records.
Bounding occupancy is preferred to re-introducing reachability validation
(which is the back-ping) because it is **address-based and local**: §1's fourth
check, and it needs nothing from the peer. **The two rules above bound records
per connection; this one bounds *entries per host*, which is the quantity the
record cap never constrained.**

**The promotion rule is not a new mechanism — the tree already implements it on
the gray path, and that is the evidence this reroute costs nothing.** *(The
**occupancy** bound above is new: P2P-3 adds `handle_handshake` as a second gray
writer and must add the per-host bound with it. What follows describes only the
existing promotion path, and is not a claim that the gray path needs no
change.)*
`gray_peerlist_housekeeping` (`net_node.inl:3336`, interval
`net_node.h:756`, at `f317d979c4`) draws a random gray peer, dials it
with `just_take_peerlist`, closes, and on success writes white at
`:3363`. On failure it evicts from gray. *Records-was: this sentence
cited `net_node.inl:3108-3138` and `net_node.h:621`.* That probe is
what the C++ does until the dialer deletes the function. The settled
door is slice 1: a uniform gray draw, then `SessionAccepted` on a
session this node keeps, or `Confirmed` when outbound is already at
target and the session is closed. The draw is an arm of the fill. It
is not a harvest, and it is not this 60 s clock. So an inbound peer
keeps its whole route to white-list membership; **only the free pass
is removed**, and it is replaced by the verification every other
candidate already passes.

**Under the final ruling the peer is not verified at all when it enters gray** —
PWD-B10 deletes the back-ping, so its advertised port stands unchecked until
housekeeping dials it. That is the correct place for the check: **the outbound
dial is the verification**, and doing it lazily costs one failed dial where the
back-ping cost a whole extra connection and round trip to learn the same thing
eagerly. What qualifies a peer for the **dial pool** is being a candidate; what
qualifies it for the trusted list is a dial *we* made and *we* watched succeed.

**Gray needs no equivalent change, and this was checked rather than assumed.**
`append_with_peer_gray` has **exactly one caller**, `merge_peerlist`
(`net_peerlist.h:246-256`) — the ingestion path the first rule already covers.
The asymmetry was real and confined to the white list.

**Conceded — this reroute has a real cost on the producer side, and an earlier
version of this paragraph understated it with a bound that is not one.**
Disclosure samples the white list only (`get_peerlist_head`), so a node
reachable *only* inbound stops being advertised to third parties until some peer
draws it from gray and dials it successfully.

That paragraph said the latency is "bounded by the housekeeping cadence — one
random draw per zone per 60 s — not open-ended." **The cadence bounds how often
*a* draw happens, not how long *a given entry* waits, and the difference is
large.** `get_random_gray_peer` selects uniformly at random from the gray list,
so for a list of `G` entries the wait for any particular entry is geometric with
`p = 1/G`: **expected `G` draws, i.e. `G` minutes — about 83 hours at the
`P2P_LOCAL_GRAY_PEERLIST_LIMIT` of 5,000 — with no upper bound at all.**
*Records-was for the settled loop: that wait is the C++ probe, one
draw per 60 s.* The dialer deletes the interval. Residence time is
re-derived against the fill before it is quoted as the settled figure.
The C++ probe can also skip a cycle entirely: it returns early when
`m_offline` or when `m_exclusive_peers` is non-empty, and `continue`s per zone
when the payload handler needs new sync connections or the zone has no
connector. **Producer-side latency is therefore unbounded, and is conceded as
unbounded.**

**This does not change the ruling, and the reason is asymmetry of consequence.**
The cost falls on *advertisement* of a node that is reachable only inbound; the
benefit is denying an adversary the ability to place itself in a victim's white
list at will. A slow-to-be-advertised honest listener is a liveness
inconvenience that resolves itself on the first successful outbound dial from
anyone; a freely-writable white list is an eclipse primitive. **Cluster B should
consider an **oldest-first gray draw** in place of the uniform random one.**

**An earlier version proposed prioritising "back-ping-verified" entries, and
that class will not exist** once PWD-B10 deletes the back-ping; prioritising
*directly-inserted inbound* entries instead would prioritise exactly the
attacker-controlled unverified ports the occupancy bound above exists to
contain. **A remedy keyed on any signal the peer influences is an amplifier, not
a fix.**

Oldest-first uses **only local state** — insertion order, which no peer can
forge — and converts the unbounded geometric wait into a bounded FIFO one, since
housekeeping evicts an entry whose dial fails and the queue therefore drains.
Combined with the per-host occupancy bound, a flooder cannot hold the head of
the queue either. Recorded as input to **PWD-B1/PWD-B9**, which own the draw order and the cap's
value respectively. *(The per-host **invariant** is ruled above; only its number
and the draw order remain open.)*

**Zone scope:** this writer is `zone.m_can_pingback`-gated, so the defect and
the fix are **public-zone only**.

**This is a behavioural change to inherited code, not a documentation
correction**, and it changes white/gray composition and therefore dial
composition after a restart. **PWD-I4's sub-round must derive against the fixed
behaviour, not the current one** — the anchor finding recorded there means
persisted anchors yield one connection and the remainder refills from ordinary
draws, so white/gray composition is more load-bearing for the eclipse posture
than it appeared when that sub-round was scoped.

**The per-connection ceiling, derived rather than picked.** A cap without a
value is not a decision, and the security claim depends on the value: a ceiling
of 1000 still lets one connection cycle the entire white list.

> **One connection may contribute at most `P2P_MAX_PEERS_IN_HANDSHAKE`
> (250) accepted records in total, counted across handshake *and* timed-sync
> for the lifetime of that connection.**

**The constant is the *acceptance* one, and an earlier version named the
producer's.** `handle_remote_peerlist` enforces the per-message limit with
`P2P_MAX_PEERS_IN_HANDSHAKE` (`net_node.inl:2123`), while
`P2P_DEFAULT_PEERS_IN_HANDSHAKE` is what *this node discloses*
(`get_peerlist_head`'s depth, `send_peerlist_sz`). **They were both 250 and
independent constants** (`cryptonote_config.h` at `ac3836de90` (lines 186–187) at this round's pin; both deleted 2026-10-13 with the C++ peerlist — the one number on both sides is `DISCLOSE_COUNT`, 12, in `shekyl-peer-bounds`), so a ceiling
inheriting the producer default would silently stop matching the acceptance cap
the moment either moved. **If both survive the rewrite, a gate must assert they
are equal** — otherwise the inheritance this ceiling relies on is a coincidence,
not a derivation.

**The derivation this ceiling first carried was wrong, and the tree refutes it
directly.** It argued that 250 is already *the most a peer may disclose in one
message* and that **"a second disclosure from the same peer adds no discovery
value the first could not have supplied"** — the same peer's view, re-sent. Two
mechanisms make that false:

- **`get_peerlist_head` re-samples the whole white list on every call.** With
  `anonymize` set it takes `pick_depth = m_peers_white.size()`, shuffles with
  `crypto::random_device`, then resizes to `depth`
  (`net_peerlist.h:294-330`). Each call is a **fresh random 250-subset of up to
  1,000 entries**, not a repeat of the first.
- **Timed-sync explicitly filters what it already sent** —
  `if (!context.sent_addresses.insert(pe.adr).second) continue;`
  (`net_node.inl:2674-2681`). The protocol deliberately makes later responses
  carry *new* addresses, which is the opposite of the premise, and its existence
  is evidence the original designers expected repeat disclosures to be
  informative.

So a peer can honestly contribute up to its **whole white list** — 1,000 records
across four messages — and capping at 250 for the connection's lifetime **costs
real discovery**: at most a quarter of any one peer's view.

**The ceiling is kept, restated honestly as a policy choice with its cost
named.** 250 is the security-relevant quantity because it is the point beyond
which additional records are *amortisation over a single connection*, which is
precisely Shi §III-A's mechanism; the value **inherits the existing per-message
constant instead of minting a new one**, so it cannot drift away from the
per-message cap. What it is *not* is free: it trades a quarter-view of each peer
for a 20-connection floor on filling the graylist. **The steady-state discovery
cost is the falsifier's subject below**, and if a fleet run shows cold-start
discovery degrading past that trigger, the ceiling is the parameter to move.

Against the attack: the graylist holds 5000, so filling it **by peerlist
ingestion** now costs **20 distinct connections** rather than one connection
sending repeatedly — and each must be separately established, which is the cost
the paper's attack was designed to avoid paying.

**This ceiling does not price the white list, and an earlier version of this
paragraph claimed it did** — it read *"filling either now costs 4 and 20
distinct connections respectively."* The 4 was arithmetic on the wrong channel:
1000 ÷ 250. **Sub-attack ② inserts no peerlist records**, so no per-connection
record ceiling binds it; its cost is set by the *third* rule above, and it is
**1,000 distinct IPs each completing an outbound dial we chose to make** — not
250 records × 4 connections. The figure is corrected rather than recomputed
because the quantity it counted was never the one that bounds ②.

**Conceded.** Topology mapping by a patient participant. PW-3a's discoverability
leg means an adversary can enumerate candidates regardless; these changes raise
the *cost and rate*, and do not claim to close it. **The ceiling bounds
amortisation per connection; it does not bound an adversary willing to be
dialled many times.**

**And an earlier version named the wrong mechanism as that bound — the third
instance of this PR's own defect class, found by a reviewer applying §1's third
check to a paragraph I had only applied it to the *adopted rules*.** It said
"that is `has_too_many_connections`' job." That guard cannot do this job, in
three independent ways, all verified:

1. It counts **only `cntxt.m_is_income`** connections (`net_node.inl:3083-3104`).
2. Its **sole caller** is `is_host_limit` (`:241`), the **inbound admission**
   path — it is never consulted on an outbound dial.
3. It returns `false` immediately for any non-public zone (*"Unable to determine
   how many connections from host"*), which is PWC-E11's public-zone-only note.

**Under this decision's own corrected rules the adversary opens no inbound
connection at all** — records are accepted only on connections *we* initiate, so
the traffic that matters never passes the guard; and because the guard counts
**concurrent** connections, even sequential inbound reconnects from one host
reset the per-connection ceiling without ever tripping it. **A countermeasure
named for the residual, facing the opposite direction from the residual.**

**The real bound is outbound selection frequency**, which is a different lane's
question: how often the adversary can get itself drawn from white/gray and
dialled. **Routed to cluster B as a named mechanism rather than a named guard** —
PWD-B1 (rate limiting, currently absent) and the outbound churn/selection
decisions own it. This is a route with an owner and a mechanism, not a deferral:
if cluster B cannot bound outbound re-selection, this concession becomes an open
residual and PWD-I6's ② closure is re-argued.

**Falsifier.** Accepting records only on outbound-initiated connections, and
capping accepted records per connection, are expected to leave peer discovery
viable at the deployed out-degree. **Reopen if a fleet run shows median
time-to-`MIN_PROVISIONED_OUT_PEERS` on a cold node exceeding one hour** — the
Q12-D6a rig is the instrument.

**The threshold is absolute, and an earlier version made it a ratio it could not
resolve.** It read *"exceeding the current figure by more than 2×"* while never
stating the current figure, and Q12-D6a defines no such baseline — so a future
reader could not recognise the trigger without re-deriving the decision, which
is precisely what §0's fourth requirement forbids. **A ratio against an
unrecorded baseline is not a falsifier**; it reads like one because it contains a
number.

One hour is grounded in the **user-facing** failure rather than in a benchmark,
which is what makes it statable without a measurement: a node that cannot reach
its outbound floor within an hour of a cold start is a defect under
[`82-failure-mode-ux`](../../.cursor/rules/82-failure-mode-ux.mdc) *whatever*
the previous code did. **When Q12-D6a next runs it should record the measured
baseline**, at which point a tighter ratio trigger can replace this ceiling —
but the ceiling stands on its own until then, rather than deferring to a figure
that does not exist.

#### Amendment (2026-09-06) — trust is earned in-process, and the anchor mechanism is deleted

**RULED by Rick, in these words:** *"encryption is for privacy, verification is
for trust. demote both, and start clean from reboot."*

**The invariant.** The only thing that moves a peer from gray to white is this
daemon, by dialling it and seeing it answer. A persisted white list breaks that
quietly: it makes white mean *a file asserts that some earlier process observed
something*. That is an assertion standing in for an observation — the same
category error this cluster removed from the wire, relocated to disk.

**Both lists demote, and the "both" is load-bearing.** White and anchors are
restored by the same `peerlist_manager::init()` from the same datadir file, and
anchors are dialled **first**. Demoting white while keeping anchors would pay
the bootstrap cost while leaving the higher-priority pool exposed — strictly
worse than either extreme.

**What demotion costs is ordering, not addresses.** Every entry is still in the
pool and still dialled; it simply has no head start it did not earn this run.
You dial the same number of peers either way.

**The anchor mechanism is therefore deleted rather than fixed**, and the
drain defect (PWD-I4's `k <= 1`) is deleted with it rather than repaired. The
mechanism is **only** a restart-boundary device, and this was verified rather
than assumed:

- An entry is in `m_peers_anchor` *iff* an outbound connection to it is
  currently open — added on successful outbound handshake, removed in
  `on_connection_close`.
- `make_new_connection_from_anchor_peerlist` calls `is_peer_used` first, which
  matches every such entry. **So within a session the anchor dial arm cannot
  produce a connection at all.**
- The removal in `on_connection_close` is guarded `!is_stop_signal_sent()`,
  so anchors are deliberately *retained* at shutdown — the set exists to be
  persisted and re-dialled next boot. That is the job this ruling removes.

**Consequence, recorded because it is not obvious.** `m_anchor` on the
connection context was a **drop protection** with two readers in the
*cryptonote* layer, not the p2p one: an anchor connection was excluded from
sync-slot churn and short-circuited `should_drop_connection`. Deleting the
mechanism removes both, because the only path that set the flag is gone.
**What is removed is the *unconditional* anchor exemption, not connection
protection in general** — `should_drop_connection` still refuses to drop a peer
that is not striped, one carrying the stripe needed next, one usable for
pruned-block sync, or one holding the next unpruned block. Those are all
*sync-utility* protections, and after this ruling they are the only kind there
is to have.

**There is no durable peer class, by design — so nothing is missing here.** An
earlier revision of this paragraph said the anchor exemption was the only thing
protecting a connection for being a *durable relationship*, and left "whether
some class deserves that protection" open. **Both halves were wrong**, and the
error is worth naming because it is easy to repeat: it described the new design
in the deleted mechanism's vocabulary, and an open question phrased in that
vocabulary is an invitation to re-invent anchors under another name.

Trust is earned in-process and nothing survives a restart, so *durable* is not
a property a peer can have. The only compiled-in peers are the **seed nodes**,
and those are bootstrap data, not relationships — they carry no drop exemption
and never did.

**What the churn site actually does is narrower than "protection was removed",
and narrower still than an earlier draft of this paragraph said.** It drops
**an arbitrary already-synced connection** — every candidate is in
`state_normal`, and the one chosen is simply whichever the connection scan
visits last. (*Connection*, not *peer*: what is held and dropped is a
`m_connection_id`, which is the distinction `dev`'s half of the rename was
making.) That scan
walks `boost::unordered_map<uuid, …>` (`m_connects`), so the order is hash order
over random UUIDs: **not temporal, and not stable between passes.**

> The first version of this correction said "the peer that most recently reached
> `state_normal`", which is what the variable's inherited name implied and what
> the code does not do. Recorded because it is the same error the rest of this
> section corrects — trusting a name over the mechanism — committed while
> correcting it.
>
> The variable is now `some_synced_connection`. It was `last_synced_peer_id`
> when the misreading happened; `dev` renamed it to `last_synced_connection` in
> the same window (dropping `peer_id` from its subject, with the identifier's
> removal), and this change takes that correction and drops the false `last`
> as well. Both halves were real: one about *what* it holds, one about *which
> one* it holds.

The behaviour is nonetheless defensible and is left alone: every candidate has
already finished syncing, so there is no "mid-work" peer to spare and no ordering
among them that would be better. What matters for this section is that the
choice was **never tenure-based**, so nothing tenure-shaped was lost when the
anchor exemption went.

**The concern that motivated the exemption is real and lives elsewhere.** It was
eclipse resistance — do not let churn rotate this node onto an adversary's
peers. Under trust-is-earned that risk is not at the *drop* site at all: it is
at the **selection** site, in what refills the freed slot.

**And the refill order for this case, in the C++ that is still running,
is gray-first above the 70% share.** `connections_maker` branches on the
**total** outgoing count, not the white count: below the
`P2P_DEFAULT_WHITELIST_CONNECTIONS_PERCENT` (70 %) target it tries white
then gray, but **at or above that target it tries gray then white**. A
single churn drop from a full outbound set leaves the count above the
target, so the freed slot normally draws from **gray** — the list fed by
gossip and by `--add-peer`, and the one an adversary can populate cheaply.
An earlier draft of this paragraph said "white first, then gray", which is
the branch that does not apply to the case the paragraph is about, and it
understated the exposure it was routing.

That 70% schedule is what the binary does until P2P-3 slice 3 deletes
`connections_maker`. The settled loop is the dialer brief: exclusive, then
clearnet priority, then harvest, then `draw_white` up to the connector's
outbound target, then `draw_gray` only while white is under the refill
line. *Records-was: the gray-first order above 70% was the input PWD-I4
and PWD-B9 would derive against.*

Whether an adversary can bias that draw is the `g` bound, owned by
**PWD-I4 (Q-10)** and **PWD-B9**. It is routed, not unruled. PWD-I4
derives against the dialer loop. The adversary-populated list is still
gray.

**Encryption of the store is a separate, privacy-shaped mechanism.** Once the
loader believes nothing on disk, the file's integrity stops mattering; what
remains worth protecting is the **confidentiality of the peer graph**. Do not
design it as "encrypt the trust store" — there is no trust in it to encrypt.

**Store version 7 → 8.** `load_peers` already drops a pre-current store
wholesale, so the bump *is* the clean start for existing nodes. **The stream
now carries one list where it carried three:** the anchor section went with the
mechanism, and the white section went with the trust it used to assert.

**The invariant is typed, not commented.** `peerlist_types` has no `white`
member, so the restore path cannot write the white list — it has no white list
to write. An earlier revision kept the field and relied on the loader to demote
it, which is a convention a later implementer can drop; this cannot be dropped
without a compile error.

**One cost stated exactly, because "ordering, not addresses" is not true at
saturation.** White and gray had separate caps (1000 + 5000). One trust class
means one cap, so a node saturating both now persists up to
`P2P_LOCAL_GRAY_PEERLIST_LIMIT` rather than the sum. `trim_gray_peerlist`
erases from the `by_time` front, so what goes is the **least recently seen**,
and entries earned by a dial this session carry a fresh `last_seen` and survive
preferentially. That is one cap doing its job on one pool — not arbitrary loss
— but it is a real reduction in persisted capacity.

**Seed contact is keyed on having no candidates at all, not on having no
trusted ones.** `connections_maker`'s seed fallback previously tested the white
count; with white empty on every boot that would have sent every restarting
node to a seed ahead of a gray pool of thousands — showing seeds every restart,
letting a seed's handshake peerlist evict stored gray entries at cap, and
delaying dials that would have succeeded.

### PWD-I3 — tenure is recognised by address, never serialized, and ordered by `first_seen`

> **SUPERSEDED 2026-09-06 by the amendment above.** This row's mechanism *is*
> the anchor list: its recognition key, its `first_seen` ordering and its
> "never serialized" claim all describe a container that no longer exists.
> Cross-reconnect tenure is also forbidden on its own terms now — it lets a
> mechanism conclude that two observations involve the same party, which is
> what the endpoint-is-not-identity ruling rules out. **What survives is
> same-host concentration** (a fact about this node's own pool shape, asserting
> nothing about who a peer is). Retained unedited below as the record of what
> was ruled and why, per records-was: the reasoning about `first_seen`
> ordering is still the correct reading of the code it described.


**RULED**, and it ratifies what the tree already does rather than inventing a
mechanism.

- **Recognition key is the address.** Outbound continuity already matches on
  `peer.adr == cntxt.m_remote_address`, with `peer_id` only a secondary
  public-zone check (PWC-D6) — **and that secondary check disappears entirely
  under PWD-I1's amendment**, which strengthens this ruling rather than
  disturbing it: continuity was already address-keyed, and removing the
  identifier leaves the address as the sole key it already effectively was. The address family was ruled out as an *admission*
  basis (§6.10); it is **not** ruled out as *continuity bookkeeping*, and those
  are different jobs.

  **§6.10's "absent on Tor" does not apply to this mechanism, and an earlier
  draft repeated it here as though it did.** That phrase is about *inbound*
  anonymity peers, which carry `tor_address::unknown()`. Continuity here is
  **outbound** — this node chose the onion, so it has a perfectly good address
  key. The real concession on Tor is the one §33.5 and F-8 already state and
  which the rest of this row is built on: **onion keys are cheap to mint and the
  adversary reconnects rather than mints**, so the key exists but its
  *re-entry cost* tends to zero. Saying the key is absent would have made the
  mechanism look inapplicable when it is applicable and merely cheap to evade.
- **Nothing about tenure reaches the wire** (PW-18). The anchor list is
  persisted and its KV map is never sent (PWC-D5).
- **`first_seen` is an ordering input, not a log value** — it is the container's
  `by_time` index, and `get_and_empty_anchor_peerlist` drains through it while
  the dial loop stops at the first success. **It therefore decides which anchor
  is tried first, and — given the dial path yields at most one anchor-backed
  connection (PWD-I4) — effectively which single anchor is kept.** An earlier
  draft said "which anchors take the two slots"; that inherited the 2-slot
  premise the same review withdrew.

| Option | Adversary / channel it answers | Verdict |
| --- | --- | --- |
| **Recognise tenure by address (`peer.adr`)** — status quo | The re-rolling adversary that discards an identity to shed a bad record, over reconnection | **Adopted.** It is the only candidate that survives a restart, which is the whole job: tenure that resets on reconnect is not tenure. Costs what §6.10 already concedes — absent on Tor, cheap to rotate on clearnet |
| Recognise by `peer_id` | The same adversary | **Refused.** `peer_id` is per-process random and never persisted (PWC-D4), so it cannot recognise anything *across* restarts — it would silently degrade to session-scoped bookkeeping while reading as tenure |
| Mint a durable node identity for tenure | Sybil-resistance-by-identity | **Refused — PW-19a**, and PW-20 records that `peer_id` was never a Sybil defence. It is an enumeration key; §1's first check disposes of it without costing |
| Carry no tenure at all | — | **Refused.** Anchors are the anti-eclipse seed: a node with no memory of who it trusted refills entirely from the current peerlist, which is the state Shi §III-C engineers |

**The constraint this decision must not lose (`DAEMON_RELAY_PRIVACY.md` §39, F-8).** `forget`-on-close
resets tallies at **connection** granularity, so the convergence condition is
`warm-up ≪ mean outbound connection lifetime` — strictly stronger than the
process-uptime form, and it subsumes it. Its consequence is sharper still: *an
adversary clears its record by reconnecting rather than by minting an
identity*, and **"if anchors give a standing re-dial claim, reconnection is
nearly free and the defence is nearly nothing."** Any tenure scheme that pins on
address while leaving re-dial free is therefore self-defeating.

**Conceded.** The persistence double-edge (§7): a pinned honest peer is the
defence, a pinned adversary is durable. Pinning resists *active re-rolling*; it
does nothing structural against a patient peer that behaved well enough to get
pinned — the §6.9 concession, not a new caveat.

**A finding recorded here but owned elsewhere — and it is *conditional*, which
an earlier draft of this paragraph got wrong.** The re-entry-cost half of
§12.10's two bounds is **transport-sensitive**: §33.5 states that *"on an
anonymity network key-minting is free, so that wait is the entire cost"*, and
F-8 shows the adversary reconnects rather than mints. So on Tor, both halves of
re-entry cost tend toward zero.

**What this does and does not follow from.** The **transport** default is ruled
(PW-3a: Tor recommended and installed) and **does not** by itself put the
network on Tor — a node with Tor installed and default-on still runs a clearnet
zone; that is dual-network, and its clearnet peers retain a non-free identity
cost. The effect would become *total* only under a **Tor-only propagation-graph
default** — and **that option has now been declined** (Rick, 2026-09-01,
recorded at `DAEMON_RELAY_PRIVACY.md` §91.2): the graph stays flexible and
N-ary, clearnet *and* Tor *and* I2P. An earlier draft here wrote "defaulting
the network onto Tor" as though the graph default had moved; it never did.

**This was a cost of the declined option, and the decline resolves it.** It
was recorded as the **second cost** of moving the graph default, beside that
section's own quantified first cost — `F′` process-wide at the worst zone,
`ANON_ZONE_TRANSIT_ASSUMPTION_MS = 1625` against clearnet's `50`, with no
clearnet graph to take the *min* over. With the graph left flexible, the
weakness **stops being network-wide and becomes per-zone**: clearnet retains
whatever re-entry cost address-keyed tenure provides. **PWD-I4's sub-round
therefore reasons about both regimes rather than being handed the worst one**,
which is a materially easier problem than the one this paragraph first
described. **No decision in this cluster reasons from it.**

**Falsifier.** **Reopen if measured mean outbound connection lifetime falls
below the warm-up any admission mechanism requires** — F-8's own condition,
already stated as a comparison a measurement can settle.

### PWD-I4 — `ρ` / `g_max`: **DEFERRED to its own round, with the blocker named, and scheduled**

> **AMENDED 2026-09-06 — this row is an ACTIVE instruction for open work, so it
> is corrected here rather than marked records-was.** The anchor mechanism is
> deleted (amendment under PWD-I2), and the inherited task changes with it:
>
> - **There is no `k` left to measure.** The sub-round was to measure how much
>   stem-eligible outbound is *anchor-backed versus fresh-drawable*, with the
>   honest answer recorded below as "at most 1 of 12". It is now **zero of 12 —
>   there is no anchor-backed slot class at all**, so a bound of the form
>   "≥ `k` slots are anchor-backed and thus not re-rollable" has no subject,
>   rather than a small `k`.
> - **Selection is otherwise unchanged, and the distinction is load-bearing for
>   `g`:** `connections_maker` remains **white-first to the
>   `P2P_DEFAULT_WHITELIST_CONNECTIONS_PERCENT` (70 %) target, then gray**.
>   Only the anchor-reserved share disappeared; the two-class ordering did not
>   collapse into a single pool.
> - **The question is reframed, not closed:** `ρ` still needs a
>   non-re-rollable property, and the candidate this row and
>   `DAEMON_RELAY_PRIVACY.md` §12.11 both named no longer exists. The
>   sub-round must find another or record that none does.
>
> The body below is retained unedited as the record of the inherited defect and
> of how the withdrawn "2 of 12" figure was traced.

> **Rule 22 requires three things, not one: the blocker, a target, and the
> reopening criterion.** An earlier version of this row named only the blocker.
> **Target: pre-genesis**, queued as its own `FOLLOWUPS.md` item so the deferral
> is tracked outside the document that made it — *"no genesis deadline" is not a
> schedule*. The sub-round must derive against the **fixed** anchor and
> white/gray behaviour (PWD-I1, PWD-I2), not the current tree.

**NOT RULED.** Deferred under
[`22-no-lazy-deferral`](../../.cursor/rules/22-no-lazy-deferral.mdc), which
requires a named blocker rather than a decision postponed for convenience.

**The blocker is the owning document's own assessment, not this round's
reluctance.** §7 calls Q-10 *"a real blocker (its own grounding, likely its own
design round)"*, and the relay document's ledger calls it **"the single largest
blocker in this document"** — it gates `ρ`, §12.11's selection tier, the
cooldown/eviction threshold and `ε_explore`. §7 also hands this round the test
that decides the matter: ***"a bound that depends on a parameter owned further
down is not a bound — it is a lower bound wearing a costume"***, and warns the
seal may move again to address-manager behaviour or seed-node trust.

**Why deferring is cheap here, which is why it is honest rather than evasive.**
`g_max` is a **node-local selection-layer policy parameter** — not a wire
quantity, not consensus, **not genesis-frozen**. A node can change its
outbound-selection discipline without anyone's agreement, so this does not fork
the chain and carries no genesis deadline. That is a materially different
deferral from anything with a freeze date.

**What the sub-round inherits, so it does not restart cold:**

- **Its first task is a re-location, not a derivation.** §7 names the churn
  coupling as the non-obvious constraint and cites `dandelionpp.cpp:144,160` —
  **that file no longer exists**; the logic is in
  `rust/shekyl-relay-privacy/src/conformance/selection.rs`.
- **The load-bearing question — and the answer is NOT the one the constants
  suggest.** An earlier draft here recorded "2 of 12 outbound slots are
  anchor-backed" from `ANCHOR_CONNECTIONS_COUNT = 2` against
  `P2P_DEFAULT_OUT_PEERS = 12`. **That figure is withdrawn: it does not survive
  reading the dial path.** Traced at the pin:
  `get_and_empty_anchor_peerlist` (`net_peerlist.h:504-522`) copies **every**
  persisted anchor into a caller-local vector and then **clears the
  container**; `make_new_connection_from_anchor_peerlist`
  (`net_node.inl:1438-1470`) `return true`s after the **first** successful
  dial; and only that one peer is re-inserted, by `append_with_peer_anchor` at
  `net_node.inl:1361` on successful handshake. The rest of the local vector
  goes out of scope. **So on a cold restart the node gets *at most* one
  anchor-backed connection — zero if every persisted anchor fails to
  handshake — and every other persisted anchor is silently destroyed either
  way**, because the container was cleared before any dial was attempted — the second loop iteration sees only the peer it just connected
  to, `is_peer_used` is true, and the loop ends.

  The anchor set does regrow, because every successful outbound connect calls
  the same re-insertion — but that means **post-restart "anchors" are mostly
  fresh draws, not the persisted trusted set the defence assumes.** §7's
  question was *"how much of the origin's stem-eligible outbound is
  anchor-backed versus fresh-drawable"*, and the honest answer is **at most 1
  of 12 at restart, decaying to a set repopulated from ordinary draws** — not
  2. The sub-round must **measure this rather than inherit a constant**; a
  bound of the form §7 wants (*"≥ k slots are anchor-backed and thus not
  re-rollable"*) has `k = 1` at best, and the pool it draws from is destroyed
  on first use.

  **Recorded as a defect of the inherited code, not a parameter choice.** It is
  the anti-eclipse defence being materially weaker than its constant advertises,
  which is precisely the direction that flatters the defence — and it was found
  only because a review challenged the figure rather than the reasoning.
- **Two documents describe complementary halves** — see PWD-I5.
- **The defence shape is pre-narrowed** (§6.10): behavioural floor plus
  guard-pinning; the address/subnet/ASN family is ruled out on both transports.
- **A design constraint, not a free property** (§6.10): the economic deterrent
  reaches the diffuse passive observer *only if stem-eligibility is gated on
  pinned tenure*.
- **The only `ρ` number in existence is disqualified** — a provisional `≈ 2 %`
  evaluated at `g = f`, which §13.5 calls *"a placeholder squared"*.
- **If persistence becomes a requirement, its bounding is part of the spec**
  (§33.6): bucketed counts rather than event logs, bounded retention, no peer
  identifiers at rest — specified *at the same time* as the requirement.
- **Two symbol collisions to pin before substituting numbers:** the D++ paper's
  `f` is the fraction supporting D++, not our adversary reach; its `d` is
  **total** degree, so `STEMS = 2` is `d = 4`.

**A second, independent reason the deferral is right — and one that did not
exist when it was taken.** If the eviction floor's re-entry-cost bound is
**transport-dependent** (§33.5: key-minting is free on an anonymity network;
F-8: the adversary reconnects rather than mints), then a `g_max` derived before
the default-transport question settles would be **derived against the wrong
transport**. Both postures are now settled — the **transport** default is Tor
(PW-3a) and the **propagation graph** stays flexible and N-ary (§91.2, ruled
2026-09-01) — so the sub-round inherits a *stable* target. What it must carry
is that re-entry cost is now a **per-zone** quantity rather than a single
network-wide one, and both regimes have to be reasoned about.

**An obligation the sub-round inherits from that, to be argued rather than
assumed.** §6.10 deters *"the budget-constrained passive observer, by
economics"* and explicitly does **not** defend against the unconstrained one.
If Tor drives re-entry cost toward zero, **the economic deterrent is precisely
the thing that evaporates.** The sub-round must state plainly whether the
eviction floor retains *any* cost term on Tor, or whether it degrades to pure
behavioural exclusion with no whitewash penalty. §54.4(a)'s *"inert →
degraded"* softening is why that is survivable rather than fatal — but it is a
survivability argument that must be **made**, not inherited.

**Reopening criterion (this is the deferral's falsifier).** The sub-round opens
when the parameter-ownership question is settled — i.e. when it can be shown
that `g_max` does **not** depend on address-manager behaviour or seed-node
trust, or those are brought into scope. **If a later cluster produces a decision
that depends on a numeric `g_max`, that dependency is itself a finding and this
deferral is void.**

### PWD-I5 — the Q-10 write-back *obligation* is specified now; its discharge is gated on PWD-I4

**RULED** as an obligation on whoever closes Q-10, discharging PW-26's
requirement that the document declaring a dependency records its discharge —
*"do not let this be a one-way read."*

**What is ruled here is the obligation and its content, not the write-back.**
An earlier heading read as though the closure had happened; it has not, and it
cannot yet. `DAEMON_RELAY_PRIVACY.md:37-40` still records `ρ` as
*underspecified, blocked on Q-10*, and **PWD-I4 defers `g_max`** — so the
discharge is gated on that sub-round. This PR's edit to that document resolves
the propagation-graph question in §91, which is a different open item.

**It is nonetheless ruled rather than deferred with PWD-I4, deliberately.** The
reconciliation below is decidable *now* and is exactly what a later closer would
otherwise have to rediscover — reading either source alone specifies the wrong
thing, silently. Deferring the obligation with the number would put the
reconciliation in the same box as the thing it exists to protect.

| Option | Adversary / channel it answers | Verdict |
| --- | --- | --- |
| **Specify the obligation and its reconciliation now; gate discharge on PWD-I4** | Not an adversary — the failure mode is a **silent mis-specification** by a future closer reading one source of two | **Adopted.** The reconciliation is decidable today and is exactly what would otherwise be rediscovered, in a case where either source alone specifies the wrong thing *without erroring* |
| Defer the whole row with PWD-I4 | The same | **Refused.** It files the reconciliation in the same box as the number the reconciliation exists to protect — the closer who needs it is the one who would not receive it |
| Record only "write the closure back", content unspecified | The same | **Refused — this is the PW-26 failure verbatim**, a dependency declared in one direction and never discharged: *"do not let this be a one-way read."* An obligation with no content is not one |

**The closure must carry this reconciliation, because reading either source
alone specifies the wrong thing and both failures are silent:**

- **§12.10** reframes the deliverable *away* from a pool-share `g`: *"bounding
  pool-share `g` was bounding the wrong quantity"*, replacing it with two
  bounds — eviction responsiveness × re-entry cost, and eclipse-resistance as
  conscription cost.
- **§7** says Q-10 terminates on **one number**, `g_max` = the *sustained,
  churn-resilient* outbound-selection share, with the chain
  `ρ ← δ ← W3(g)+W3c(g) ← g_max`.

**They reconcile: §7's `g_max` is precisely §12.10's *full-eclipse* regime —
the one regime of three where pool-share survives.** Observation is out of
scope and partial disruption is backstop-dissolved. A round reading only §12.10
would decline to specify `g_max` at all; a round reading only §7 would specify a
pool-share `g` across all three regimes.

**Two further staleness hazards the closure must not step in:**

1. **§12.11's body is superseded in part.** The Exploit tier is D++ §4.5
   version-checking, which the paper **tests and rejects** — at low `β` it
   *"actually increases the likelihood of getting deanonymized."* The live
   mechanism is **uniform random selection over the non-cooled admissible set;
   reputation gates admission, it never orders the draw** (§54.1). Consequently
   **`ε` has disappeared as a parameter** and the ossification finding is *moot
   rather than mitigated* — a closure that derives `ε_explore` is deriving a
   parameter that no longer exists.
2. **`ρ` is not mentioned in §12.10 at all**; its canonical statement is §13.5.
   And §13.5's own scope narrowing applies: after §14, *"the only `δ` left to
   price is the W3 residual."*

**Conceded — and the shape of the concession is unusual, which is why it was
missing.** This row specifies the content of a closure it **cannot perform**,
so its correctness is not verifiable until Q-10 actually closes: the
reconciliation below is *this round's reading* of §12.10 and §7, and a reading
is exactly the thing that can be wrong. **If it is wrong, it is wrong in the
most expensive place** — handed forward as settled ground to a sub-round that
will not re-derive it, which is the failure this row exists to prevent,
arriving through the row itself. The mitigation is that both sources are
quoted verbatim rather than paraphrased, so a later closer can check the
reading against the text rather than trusting it.

**Falsifier.** **Reopen if the relay lane rules that §12.10's two bounds
replace `g_max` rather than containing it** — that would falsify the
reconciliation above, and it is a ruling a future reader can recognise.

### PWD-I6 — the Shi et al. graylist and whitelist sub-attacks are closed by PWD-I2

**RULED — absorbed, not separately specified.** The census established that
sub-attack ③'s two arms are already answered (private-transaction arm
structurally inapplicable since RT-9 removed `--public-node`; D++ arm refused
because a double-spend is a no-drop offense), while **sub-attacks ① and ②
remained unaddressed**. **PWD-I2's three adopted rules close both** — its
outbound-only *acceptance* rule and per-connection ceiling remove the
graylist-filling channel at the point the attack actually uses, and its
**white-list writer invariant** removes ②'s channel.

**Correction — this row previously closed ② by the wrong rule, and contradicted
its own table doing it.** It said the per-connection ceiling "removes the
amortisation the whitelist attack needs." **Sub-attack ② needs no
amortisation**: it inserts itself once per IP over an inbound connection and
sends no peerlist record, so a ceiling counted in *records* never binds it. The
contradiction was visible **inside this row** — the disposition table below
**deferred** *PWC-D11, the back-ping gate to the white list*, to cluster B while
the prose closed ②, and PWC-D11 is precisely ②'s channel. **That table now rules
PWC-D11's destination**, which is what removed the contradiction; this paragraph
records the state it corrected, in the past tense, and the table is the current
disposition. A row cannot close a sub-attack while
deferring the mechanism that sub-attack uses. PWD-I2's third rule is what closes
it, and PWC-D11's disposition changes accordingly.

**No option table, and that is the honest disposition rather than an omission.**
The brief requires a wargame table per decision because a decision has an option
space; **this row makes no independent choice.** Its content is entirely *"are
sub-attacks ① and ② closed by rules ruled elsewhere, and which ones"* — a
verification, not a selection. The options, adversaries and verdicts live in
PWD-I2's table, which is where a reader must go to argue with them; reproducing
them here would be the restatement this row's next paragraph exists to forbid,
and would create a second copy to drift. **The one thing this row does decide —
that the closure is real — is falsifiable below.**

**This row points at those rules rather than restating them, deliberately.**
Prose restating a contract is a defect generator, and this sentence proved it:
an earlier version paraphrased PWD-I2, then survived the correction that turned
that rule from sender-side to receiver-side, leaving the word "disclosure"
stranded in a sentence that no longer parsed — **in the row a later reader would
use to decide whether ① is closed.** The rule is stated once, in PWD-I2; if the
two ever disagree, PWD-I2 is the contract and this is the stale copy.

**One residue is *not* closed and is recorded rather than absorbed.** The
double-spend no-drop guard is **inherited** — `f7fd209ed`, upstream Monero,
2024-03-07 — and carries the census's `inherited-defensive` class: it works, and
no Shekyl record has examined it. **A rewrite that re-derives the tx-ingest path
from the census would drop it silently.** Cluster B owns that as PWD-B7.

**Conceded — this row's correctness is entirely borrowed.** It verifies rather
than selects, so it inherits PWD-I2's option space *and PWD-I2's risk*: if I2's
three rules are implemented **partially** — the acceptance rule without the
per-connection ceiling, say, or the white-list writer invariant without the
per-host gray bound — then ① or ② is open again and **this row still reads
closed**, because nothing in it observes the implementation. A verification row
cannot detect a partial implementation of the thing it verifies. That is the
price of pointing rather than restating, and it is worth paying for the reasons
the next paragraph gives — but it is a price, and PWD-B10's and PWD-B9's
FOLLOWUPS rows are where it is actually paid.

**Falsifier — one per sub-attack, because the two are now closed by different
rules and a single trigger would test only one of them.** The paper's own attack
is the test in both cases, and the Q12-D6a rig can run it.

- **①** — **Reopen if a fleet run reproduces graylist saturation under the
  outbound-only-acceptance rule.**
- **②** — **Reopen if a fleet run shows an inbound-only adversary occupying
  white-list entries under the white-list writer invariant.** The measured
  quantity is *white-list entries held by **network-derived** peers this node
  never dialled*, whose target value is **zero**: the invariant makes any
  non-zero reading a defect, not a threshold judgement.

  > **AMENDED 2026-09-06 — there are now ZERO permitted non-dial paths**, so
  > the qualifier below has nothing left to exclude and the metric is
  > structurally guaranteed rather than measured: `--add-peer` enters gray
  > (see the supersession above), and `peerlist_types` has no white member for
  > a restore to write. The instrument is worth keeping as a regression
  > detector on the *producers*, not as a threshold judgement.

  **"Network-derived" was
  load-bearing and excluded the two permitted non-dial paths** — operator
  `--add-peer` entries, which were placed in white before this node dialled
  them, and nothing else — an earlier version also exempted "not-yet-reclassified
  entries on a pre-bump store", which **cannot exist** now that the bump drops
  the store wholesale, and which would have made the falsifier appear to
  tolerate network-derived white entries the design says are impossible. Without
  the operator scoping the
  metric would report a violation for any fleet using `--add-peer`, i.e. it
  would falsify the ruling on nodes that are conforming to it.

**A third falsifier, on the producer side — and it exists because the reason
first given for omitting it was false.** PWD-I2's own falsifier measures the
**consumer** side — a cold node's time to `MIN_PROVISIONED_OUT_PEERS` — while
the reroute's conceded cost is on the **producer** side, where an inbound-only
listener waits to be advertised. An earlier version of this note declined to
extend the instrument on the grounds that producer-side latency was
*"analytically bounded by the 60 s housekeeping cadence."* **It is not bounded
at all**: the cadence governs how often *a* random draw occurs, not how long a
*given* gray entry waits, which is geometric with `p = 1/G` — expected `G`
minutes, ~83 hours at the 5,000 cap — and the housekeeping can skip cycles
entirely (PWD-I2 carries the derivation and the early-return conditions).

- **Producer side** — **Reopen if a fleet run shows median time-to-first-
  advertisement for an inbound-only reachable node exceeding one hour**, measured
  as the interval from its first accepted inbound handshake to its first
  appearance in a third party's disclosed peerlist. The Q12-D6a rig is the
  instrument. **This trigger is expected to fire**, which is why it is written as
  a measurement rather than a hope: cluster B's prioritised-gray-draw option is
  the intended remedy, and this falsifier is what tells it how much latency there
  is to recover.

---

### PWD-I7 — per-host **inbound** admission: the cap is the right mechanism pointed at the wrong noun

**Minted 2026-09-21** from a live testnet observation, and **not part of the
original P2P-2 decision set** — the mechanism is inherited Monero-lineage code
with an inherited default, and it had no row anywhere. Cluster I owns it
because per-host admission policy is this cluster's subject.

**Status: CLOSED 2026-10-14 (Rick).** The per-host mechanism is deleted, and
no inbound number is owed: the operator inbound cap is deleted
([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) IG-Q40,
[`DAEMON_CONFIG_CUTOVER.md`](DAEMON_CONFIG_CUTOVER.md) §1.1), so the
descriptor safety bound (`InboundCeiling`) is the only inbound bound. The
floor-device measurement of 2026-09-22 found 119 idle inbound connections
costing about 360 KiB in total on the Pi 4, with the daemon's memory peak
at startup and independent of connection count. Per-session cost under an
adversary, measured on the Rust path as Ruling B
([`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §97) requires, is
PWD-B12's and PWD-B1's. The unbounded cases (Windows, an unlimited or
unreadable limit, an unreadable count) are PWD-B1's. Which peers keep a
slot is PWD-I8's.

#### What this row is, in one paragraph

**The cap does not refuse connections — it PARTITIONS the network among
co-residents.** Nodes behind one address hold **permanently disjoint peer
sets**, network-wide and not only at bootstrap, because the cap applies at
every accepting node. Measured live: two daemons on one WAN address holding
**4 and 2 of six seeds with zero overlap**. The refusal that opened this row is
the boundary case — **the partition starves a node when the reachable set
falls below what it needs**, which is what happened when a seed went down. The
number was never the fix; the noun was wrong, which is PWD-I8.

#### The observation

Two daemons in two VMs behind one NAT, `v3.1.0-alpha.8`, testnet. Neither
joined over clearnet. **Changing the advertised port changed nothing** —
verified by moving the second node to 12022. `git diff v3.1.0-alpha.8..dev --
src/p2p` is empty, so this reproduces on `dev`.

**Correction, 2026-09-21, before this row was first written: Tor is NOT an
escape hatch, and the first filing of the FOLLOWUPS row said it was.** The
dispatch that opened this lane carried the same claim — that the same setup
over Tor "worked" — and it is withdrawn by the operator who made the
observation. Those 2741 blocks came from a **LAN peer in the public zone**
that happened to be connected; the attribution to Tor was a misattribution.
**Two mechanisms compose into a dead end**, and only the first is this row's:

1. **Admission** — this row. An onion peer *does* connect: the cap skips
   non-public zones at `:3238`.
2. **Sync** — `cryptonote_protocol_handler.inl:452-457`, verified at those
   lines: *"No chain synchronization over hidden networks (tor, i2p, etc.)"*
   sets every non-public-zone peer to `state_normal` and returns **before any
   block is requested**. Inherited with `0dd59b4cc`, whose subject is
   *broadcasting transactions* over Tor — not chain sync.

So a node sharing a WAN address with another node is refused by every public
seed, and the only transport left to it **cannot serve a chain**. Measured
after wiping the database to rule out storage: six onion peers at height 7131,
all `state=normal`, local height 1, `busy_syncing=false`, **zero blocks in nine
minutes on an empty database**. Competing explanations were ruled out by
measurement, not by argument — not storage (an empty DB fails identically), not
a fork (block 2740's hash matched the synced seed exactly before the wipe), not
connectivity (TCP to the seeds' 12021 succeeds).

**Why this correction is recorded here rather than quietly fixed.** The Tor
claim was the reason this row could have been priced as a degraded path with a
workaround. It is not one: it is a **hard blocker** for the affected
populations below. A row that inherited the wrong premise would have ranked
this wrong.

#### The mechanism, verified at `dev` `059aca264`

**Re-pinned 2026-09-21.** The first writing pinned `f6df3abc2`; `dev` has
since moved (#808, #810). **All eleven anchors below were re-verified line by
line at `059aca264` and every one still resolves** — the re-pin is a pin
refresh, not a correction. Line numbers are of the **inherited** state: this
PR's own edits shift `net_node.h` and `net_node.inl` below these points.

| Anchor | What is there |
| --- | --- |
| `src/p2p/net_node.cpp` line 191 (at the pin) | `arg_max_connections_per_ip`, default `1` |
| `src/p2p/net_node.h` line 449 (at the pin) | `max_connections(1)` in the constructor — the **second** copy of the number |
| `src/p2p/net_node.inl` line 678 (at `e8838b0095`; deleted since) | assignment from the argument |
| `net_node.inl:3236` (at this round's pin; deleted since) | `has_too_many_connections` |
| `net_node.inl:3238` (as above) | early `return false` for non-public zones |
| `net_node.inl:3245` (as above) | counts `cntxt.m_is_income && is_same_host` |
| `src/p2p/net_node.inl` line 241 (at `e8838b0095`; deleted since) | called from `is_host_limit` |
| `contrib/epee/include/net/abstract_tcp_server2.inl:950` | the refusal point, `is_income`-gated |
| `contrib/epee/include/net/net_utils_base.h:83-84` | ipv4 `is_same_host` is `ip() == other.ip()` only |

Three properties follow, and all three were confirmed at those lines:

- **(a) PORT-BLIND.** `is_same_host` compares `ip()` only. This is why changing
  the advertised port did nothing, and it is the observation's signature: the
  identity the cap tests does not include the port, so two daemons on distinct
  ports are one subject.
- **(b) PUBLIC-ZONE ONLY.** `:3238` exempts tor and i2p, which is why Tor
  worked.
- **(c) INBOUND ONLY.** It counts `m_is_income`.

**Not PWD-I1, and this row exists partly to stop that re-attribution.** PWD-I1's
same-host cap at `net_node.h:144` (**at the `dev` `059aca264` pin**, as with
the table above; this PR's own edits shift it by one) is `!connection_is_income && ...` — outbound-only
*by construction*, with a comment giving the reason (capping inbound there
would let any peer suppress this node's dials to a host simply by connecting to
us). P2P-2 did not cause this. The mechanism was first attributed to that cap
once already; the two are separate rules with separate reasons.

#### The tor exemption is a necessity, not a leniency

A future reader will meet `:3238` and read it as a gap. It is not.
`add_ephemeral_tor_zone` calls `set_default_remote(net::tor_address::unknown())`
(`net_node.inl:880`), so **every** inbound onion peer presents as the same
address, and `tor_address::is_same_host` is a `strcmp` of those host strings
(lines 181 to 184 of `src/net/tor_address.cpp` at `dc46e903f0`). An applied cap of 1 would therefore bound
the **entire tor inbound population** at one connection, not bound one host.
The exemption is the only correct behaviour given what an anonymity zone's
addresses mean.

#### The diagnosis: one quantity answering two questions (Rick, 2026-09-21)

**The cap is not mistuned, and it is not the wrong mechanism. It is the right
mechanism pointed at the wrong noun.** `is_same_host` is asked two questions
that happen to share a data type:

| Question | Is address the right key? | Where it is asked |
| --- | --- | --- |
| **Is this a distinct dialable endpoint?** | **Yes** — one per `(host, port)` is correct. There really is only one listener at an address, the peerlist really should hold one entry for it | `append_with_peer_gray` → `evict_host_from_peerlist` (`net_peerlist.h:384`, whose own comment reads *"A host holds at most ONE gray entry"*) |
| **Is this a distinct connection I should admit?** | **No** — for every reason in this row | `has_too_many_connections` |

**One quantity serves both, which is why no value of `k` works.** It is not
that the number is hard to pick — **the thing being counted is not the thing
being bounded**. That also explains why the fix kept looking like it needed a
measurement: *you cannot measure your way out of a category error.* Every
derivation attempted above (a ceiling, a fraction of it, a household figure)
was an attempt to price a quantity that does not answer the question being
asked of it.

**Only half of the categorisation has a row.** `P2P_2_ENDPOINT_ROUND.md` §5b is
**further along than §0.5's "NOT IMPLEMENTED" implies** — it is a *designed*
round waiting on implementation, not a blank one: PWD-E1 is **ruled (c)**,
sources propose and a verifier decides; PWD-E2 is **ruled (a) and (b)
together** — hairpin, plus dial-back read off our own socket — with the
2026-09-06 amendment fencing off the minted variant and stating (b)'s guarantee
as *conditional* (dial-back must be scoped to peers we dialled, in a session
where we announced exactly one candidate, and that scoping belongs in the
mechanism rather than the prose).

**But E1/E2 are entirely self-side: *what is my endpoint*.** They would have
stopped the two VMs advertising a port nobody can reach. **They would not have
let both VMs onto a seed**, because the accepting side's question is a
different one — *what is this inbound connection **to me**?* — and **no row
owns it**. That row is minted below as PWD-I8.

Once that is a category, **admission and peerlist identity stop being the same
decision**, and the two VMs become what they actually are: two connections from
a NAT with **zero dialable endpoints behind it**. Accurate, and nothing
contends for a slot.

#### Affected populations

Ordinary, not exotic: **NAT'd multi-node operators** (a second daemon beside a
miner), **CGNAT subscribers**, **VPN users sharing an egress**, and **shared
institutional egress** (an office, a university, a household). The cap keys on
the shape all of these produce — one public address, several honest nodes.

#### Pricing context

**`--in-peers` defaults to `-1`** (`net_node.cpp:181`, `int64_t`), and
`set_max_in_peers` assigns it straight into a `uint32_t`
(`net_node.inl:3074-3077`, `max_in_connection_count` at
`p2p_protocol_defs.h:109`). **Confirmed: it resolves to `0xFFFFFFFF`**, and the
comparison at `net_node.inl:235` is unsigned against an unsigned counter
(`net_node.h:403`). Inbound slots are therefore **effectively unbounded by
default**, and a sweep of the accept path found no other inbound
connection-count limiter — `get_connections_count()`
(`abstract_tcp_server2.h:433`) is an observer, not a bound. **So at DEFAULT
settings this per-IP cap is the only inbound resource bound the daemon has.**

**Stated at defaults deliberately, because the deployed fleet is not at
defaults.** Checked on the live testnet hosts rather than assumed: they set
`in-peers` explicitly rather than inheriting it. **As deployed, the inbound
bound is that explicit value and the per-IP cap is not the only one** — the
unbounded form is a property of the shipped default, not of this network. Both
statements are load-bearing and they are not interchangeable: the default is
what an ordinary operator inherits, and the configured value is what the hosts
this observation was made against were actually running. The per-host values
are deployment state and are in `shekyl-dev`, `docs/Q12_D6A_SEED_ESTATE.md`;
nothing in the argument turns on the number, only on it being set. *(Noted because the stronger claim — "the only inbound
bound", unqualified — is falsified by the maintainer's own seed config, and a
pricing argument that dies on contact with the deployment is worse than no
argument.)* There is no read-only RPC reporting `max_in_connection_count`; the
`in_peers` RPC on this lineage **sets** the limit, so it is not a read.

**Does PWD-E4's reasoning transfer?** PWD-E4, ruled 2026-09-06 and recorded at
`P2P_HANDSHAKE_ADDRESS.md` §1 row 3, says a host cap "bounds honest duplicates
and the single-IP-many-ports shape specifically — nothing adversarial beyond
that, in any zone," because a /24 gives 256 free hosts. **That reasoning was
minted for the OUTBOUND cap, and it transfers only in its negative half.** The
adversarial argument does carry: an attacker with address diversity routes
around a per-host inbound cap exactly as they route around a per-host outbound
one, so this cap buys no Sybil resistance. What does **not** carry is the
conclusion that the residual is therefore cheap. The outbound cap spends its
false positives on *our own dials*, which we can retry elsewhere; the inbound
cap spends them on *other operators' reachability*, on the passive side, where
the refused party has no move. Combined with unbounded `--in-peers` above, the
cap is bounding the population that cannot evade it while leaving unbounded the
one that can.

#### Nettype-uniform by construction (rule 171)

`has_too_many_connections` has no nettype branch, and rule 171 forbids adding
one on this surface. **Mainnet is therefore affected structurally and needs no
separate observation** — the testnet reproduction is the mainnet behaviour. The
Rust owner below takes `(zone, count, cap)` and cannot be handed a nettype at
all, which makes the uniformity structural rather than a convention a reviewer
has to police.

#### What this row lands now: the `RULE_20_RUST_VS_CPP` forward cut

**Superseded 2026-09-22.** The cap, `host_inbound.rs`, and the
`shekyl_host_inbound_*` exports below were deleted with the mechanism. The
paragraphs are the record of that cut. The safety bound that replaced it is
`InboundCeiling`.

Behaviour-preserving, value unchanged at `1`. Per-host inbound admission
**ownership** moves to Rust; the C++ keeps only the connection walk.

**The ownership move stands under the re-diagnosis, and its justification
improves.** It was defended above as giving a *number* one place to land. After
the category analysis it is better than that: **it is the seam a CATEGORY lands
on.** `HostInboundCap` / `InboundZone` are where PWD-I8's admission accounting
goes when it is ruled, and the C++ walk is already reduced to feeding it. The
cut was worth making for a constant; it is worth more for a category, and
nothing about it has to be redone:

- `rust/shekyl-peer-policy/src/host_inbound.rs` — `HostInboundCap` (the number,
  and `admits`) and `InboundZone` (the zone scope). The crate already owns peer
  admission verdicts; this follows `drop_verdict.rs`'s shape.
- `rust/shekyl-ffi/src/peer_policy_ffi.rs` — `shekyl_host_inbound_default_cap`,
  `shekyl_host_inbound_zone_is_capped`, `shekyl_host_inbound_admits`, matching
  the `shekyl_drop_verdict_*` naming.
- Both `1` literals are gone, each leaving a comment in the form
  `cryptonote_config.h` at `ac3836de90` (lines 177–182) uses for a deleted `#define`; the precedent for
  the value itself is `shekyl-relay-privacy/src/params.rs`'s
  `P2P_DEFAULT_OUT_PEERS` and `relay_zone_ffi/mod.rs`'s
  `shekyl_p2p_default_out_peers`.
- `has_too_many_connections` / `is_host_limit` are reduced to marshaling.

**Why the cut qualifies under `RULE_20_RUST_VS_CPP`.** It does not obviously match "Rust if
any of" — this is not a secret, a cryptographic contract, untrusted-input
parsing, or amount arithmetic. The cut rests instead on the **"when in doubt,
Rust" default** and on `RULE_20_RUST_VS_CPP`'s *advance the boundary, don't thicken it*
clause, which is the governing one here: this row is a **fix** to an inherited
default, and `RULE_20_RUST_VS_CPP` says a bug fix is **not** exempt — fixing it in C++ now and
re-fixing it in Rust at rewrite time is two chances to get it wrong. The number
was also *written twice* and compared against in a rule *written twice*, in the
language whose default the migration exists to remove. The forward cut gives the
ruling still owed below exactly one place to land. Stated openly rather than
asserted, per the dispatch's instruction not to proceed silently.

#### Falsifier (rule 21)

This row is **wrong, and should be closed**, if either holds:

- **Two daemons behind one NAT each hold a public-zone connection to the same
  seed** on an unmodified build at the shipped default — which would mean the
  mechanism is not what refuses them and the attribution above is wrong; or
- **`--in-peers` does not resolve to an effectively unbounded ceiling** at the
  shipped default, which would mean this cap is one bound among several rather
  than the only one, and the pricing argument above is re-run against whatever
  the real ceiling is.

A third, added with the correction: **if a NAT'd node reaches chain height over
a Tor-only transport** on an unmodified build, then `:452` does not do what its
own comment says and the "dead end" framing above is wrong — the row would
revert to describing a degraded path rather than a blocker.

#### Chain-identity divergence is RULED OUT, with the discriminator named

**Not "untested" — ruled out by two discriminators already present in the
captured data** (Rick, 2026-09-21; verified at `dev` `059aca264`; the handler
pins re-read 2026-10-09, after `top_version` and the pruning seed left
`CORE_SYNC_DATA`). Recorded because the obvious check ran the wrong way
round: the genesis comparison was made against the node that *worked*, and a
chain-identity mismatch would hide in the one that failed.

**Discriminator 1 — `white_list: 0 / gray_list: 0` rules out a genesis fork.**
A mismatched genesis lets the handshake **complete**; the divergence surfaces
later, at block validation. The chain, re-read 2026-10-09:

- peerlist entries arrive **only** through a `COMMAND_HANDSHAKE` response
  (`src/p2p/net_node.inl` line 1377 (at the pin), `handle_remote_peerlist`) or a
  `COMMAND_TIMED_SYNC` response (`src/p2p/net_node.inl` line 1461 (at the pin)) — both inside
  the *response* handler, so both require a completed exchange;
- `process_payload_sync_data`
  (`src/cryptonote_protocol/cryptonote_protocol_handler.inl` line 391 at this round's pin; the sync half went at CS-5) returns
  true on every path. It records the peer's height and top id. It does not
  compare genesis. `CORE_SYNC_DATA` carries no block version and no pruning
  seed, so the handshake's "returned false, dropping connection" arms
  (`net_node.inl:1387` and `:2796` at this round's pin; the outbound arm went with the C++ dial path 2026-10-13, the inbound arm is `src/p2p/net_node.inl` line 1598 (at the pin) today) do not fire;
- therefore a genesis-forked peer's handshake completes, `:1377` runs, and its
  lists fill.

**The refused node's lists are empty, so no handshake response was ever
processed.** That is the opposite of the genesis-fork signature.

**Discriminator 2 — the absence of `wrong network` is a POSITIVE result.** A
`network_id` mismatch is checked at `src/p2p/net_node.inl` line 1370 (at the pin) and logged at
`src/p2p/net_node.inl` line 1372 (at the pin)
— `"COMMAND_HANDSHAKE Failed, wrong network! … closing connection."` — in the
**dialing** node's own response handler, at `LOG_WARNING_CC`. **Unlike the per-IP
refusal, which is visible only on the refusing node**, this one is visible on
the side that is being refused. Its absence from the refused node's log is
therefore evidence, not a gap. (The accepting side logs its own variant at
`src/p2p/net_node.inl` line 1557 (at the pin) (at this round's pin `:2754` and `:2757`), `WRONG NETWORK AGENT CONNECTED!`, at **`LOG_INFO_CC`** — so the
two sides do **not** log at the same level, and "loud on both sides" would
overstate it. The half this discriminator needs is the **refused** side, and
that is the louder one: `LOG_WARNING_CC`, where the per-IP refusal reaches the
refused operator **not at all**. That asymmetry is what makes the absence
evidence rather than silence.)
falsifier runs, not after, because it is free and it would redirect the whole
lane.

#### What the falsifier can and cannot settle

**It re-sequences PWD-I8. It cannot close it.** Stated explicitly because the
cheap outcome is the dangerous one.

The cap is *already* demonstrated to be what **refuses** B: the refusal log
line, the port-move control, and A holding every seed's slot are all in the
record. What the falsifier settles is whether the failure cache is what makes
that refusal **unrecoverable** — which changes the remedy for *this incident*
and the urgency of the window row, and nothing else.

**PWD-I8 was minted because `is_same_host` answers two questions with one
quantity, and that is true whichever mechanism produced this particular dead
node.** If the falsifier shows that tier 1 plus a window fix restores the second
daemon, the result is **a fixed incident and an unfixed category error** — and
a working node is the single thing most likely to stop anyone looking at I8
again. A green falsifier is therefore a re-sequencing signal, never a closure.

**The run has ONE question, and it is not "do both daemons connect"** (Rick,
2026-09-21):

> **After the seeds stop refusing, does daemon B recover immediately, or only
> after its failure-cache window expires?**

Everything else is already settled. The cap is demonstrated as what *refuses*
B — the seed's refusal log line, the port-move control, A holding the slots,
and chain identity now ruled out below. **What is unseparated is whether the
cap alone accounts for the DEAD END, or whether the flat 3600s window is doing
independent work.**

**The discriminator is TIMING, not connectedness:**

| Observation | Reading |
| --- | --- |
| **B recovers within a retry cycle** | the cap alone accounted for it; the window row stays real but is **not load-bearing for this incident**, and its urgency drops |
| **B recovers 0–3600s later, lagging the seed change** | the cache is **independently load-bearing**; the window row moves up and the class-carry fix at `record_addr_failed` becomes near-term rather than queued |
| **B never recovers** | **the attribution is wrong** and both rows reopen |

**The predicted lag is bounded and specific.** `record_failure` re-arms on each
failure, and once every seed is suppressed B **stops dialling** — so no new
failures accrue and the clock runs down from B's *last* attempt. **Capture two
timestamps:** B's last refused handshake before the seed change, and its first
successful one after. **The delta against 3600 is the answer.**

#### Methodology — and the earlier version of this was WRONG

**DO NOT restart daemon B.** An earlier writing of this row instructed a
restart of both daemons to clear B's poisoned cache. **That is correct for
testing the cap in isolation and it destroys the evidence this run exists to
collect** — the restart is precisely what hides the thing being measured. The
instruction it replaced was defending against an observer checking at t+5min,
seeing "still broken", and wrongly concluding the cap raise had failed. **But
the lag IS the signal.** *Recorded as an inversion rather than silently
swapped, because the reasoning that produced the wrong instruction was sound
and would produce it again.*

1. **Raise `--max-connections-per-ip` on every seed in the live set** — cap 1
   already permits the two nodes landing on different seeds, so a partial raise
   reproduces the symptom and reads as a null result. **The live set is all SIX** as of the
   re-probe — `seedeu` recovered and its exclusion is lifted. **Re-probe
   immediately before the run anyway**: that is the whole lesson of the
   exclusion, since one sample cannot tell a standing block from a transient. **Restarting the
   SEEDS is fine** — it does not clear B's cache, which is the one that matters.
   **The live set is established below rather than assumed**, because a seed
   that is dialled and does not answer burns the same 3600s window and puts
   noise directly in the channel this run reads.

#### Fleet survey, 2026-09-21 — the live set, and a defect it found

**Six seeds are compiled in** (`net_node.inl:734-741` at `dev` `059aca264`).
Surveyed directly over SSH; every figure below is measured, not inherited:

| Seed | Address | `12021` external | Service | Height | Live for D2 |
| --- | --- | --- | --- | --- | --- |
| `seedaus` | 134.199.166.22 | **open** | active | 7408 | **yes** |
| `seeduse` | 45.77.147.65 | **open** | active | 7408 | **yes** |
| `seedusw` | 45.76.171.128 | **open** | active | 7408 | **yes** |
| `seedeu` | 45.77.66.189 | **closed at survey, OPEN on re-probe** | active | 7408 | **yes — see the recovery note** |
| `seedjp` | 139.162.71.114 | **open** | active | 7408 | **yes** |
| `seedbrz` | 104.64.59.31 | **open** | active | 7408 | **yes** |

**Record the systemd unit per host — THREE conventions are live on this
fleet**, and checking the wrong one reports a running daemon as down:

| Host class | Unit | Config |
| --- | --- | --- |
| the six seeds | `shekyld-testnet.service` | `shekyld-testnet.conf` |
| the testnet miner (A) | **`shekyld.service`** | `shekyld-miner-testnet.conf` |
| an internal node (B) | **`shekyld-testnet-rpc.service`** | `shekyld-testnet.conf` |

*This is not pedantry: "A's daemon is down" was reported and relayed on the
strength of `systemctl is-active shekyld-testnet` against a host that runs
`shekyld.service`, while A held four seed connections throughout.*

**`seedeu` is ingress-blocked, and this is worse than a down seed.** Its daemon
is **active and bound to `0.0.0.0:12021`**, so every health check that asks the
host passes. But `12021` is closed **from three independent seeds** while the
control (`seedjp:12021`) is open **from the same sources** — so the block is
`seedeu`'s ingress, not any prober's egress. Its established-connection count
is **5 against 10** on healthy seeds: outbound only, exactly the signature. The
host firewall reports `ENABLED=yes` and the rule set needs privilege to read,
so the cause is **not established here** — it is either a missing `ufw` rule or
a provider-level firewall, and both need access this lane does not have.

**Why it contaminates D2 specifically:** `seedeu` is *compiled into the seed
list*, so every node dials it, **fails at CONNECT** (`net_node.inl:1549`,
`:1609` — the connect-fail arms, not the handshake arms), and suppresses it for
the flat 3600s. That is an independent 3600s clock running inside the exact
channel the timing delta reads.

**RECOVERY, AND A CORRECTED CAUSE, 2026-09-21.** `seedeu` was excluded on the
strength of the survey above. Re-probed after the Frankfurt incident cleared,
it is **OPEN from all five vantage points that previously measured it closed**
— this box, `seedaus`, `seedjp`, `seeduse`, and an internal node. **It was a
transient provider outage, not the standing firewall misconfiguration the
survey inferred**, and the exclusion is lifted: the live set is **six**.

**A standing condition needs a sample count and an interval, or it is a
point-in-time reading.** Adopted as an idiom from this error (Rick,
2026-09-21): *a probe asserting that something **is** the case — blocked,
unreachable, down — states how many samples over what interval, or it is
written as "closed at HH:MM" rather than "is closed".* Cheap to apply, and it
would have flagged the firewall inference at the moment it was written.

**The survey's measurement was right and its CAUSE was wrong, which is worth
keeping.** Daemon-active, bound to `0.0.0.0`, and closed from several
independent sources is consistent with a standing block *and* with an
upstream outage. **A point-in-time reachability probe cannot separate them** —
the discriminator is *time*, and the survey had one sample and did not say so.
The seed-to-seed control correctly excluded *prober egress*; it could not
exclude *transience*, and those are different confounds.

**The exclusion is clean, because the contamination is separable in the log
rather than merely bounded.** `seedeu` is still compiled in, so B will still
dial it and still burn a suppression — but that failure lands on the
**connect-fail** arms (`:1549`, `:1609`, *"Connect failed to"*), while the cap
refusals land on the **handshake-fail** arms (`:1561`, `:1619`, *"Failed to
HANDSHAKE with peer"*). **Two different log strings, so the observer filters
`seedeu`'s noise out by arm rather than by guessing at timing.** The timestamps
that answer the run's question are taken from the *handshake* arm only.

*That separability is the same distinction the failure-cache row is built on —
the class is known at the call site and discarded crossing it. Here it survives
in the log line even though it is lost in `record_addr_failed`, which is why
the run is still readable with a dead seed in the list.*

**Two further measurements, both of which settle open questions:**

- **No seed sets `--max-connections-per-ip` at all.** All six run the compiled
  default, so **the cap is 1 fleet-wide** — the mechanism is live on every seed
  B dialled, which the attribution assumed and this confirms.
- **All six set `in-peers=128` and `out-peers=64`**, confirming the pricing
  paragraph's "unbounded at defaults, 128 as deployed" in both halves.
- All six run the **identical binary** (`sha256` `8a8b1db0…`) at the **same
  height**, so a binary or chain-identity divergence is dead **fleet-wide**,
  not merely between the two hosts previously compared.

**Two inherited facts corrected by this survey.** `skl-seedusw` is **up**,
against `Q12_D6A_PEER_DISCOVERY_RUN.md` §9's record of it being down with a
pristine `(example)` config — that snapshot is dated 2026-03-30 and is stale.
And `104.64.59.31` (`seedbrz`) **is a Foundation host**: it answers SSH on the
fleet key as `seedbrz` and runs the fleet binary. The address sits in space
that looks like a CDN allocation rather than a hosting provider, which is worth
knowing, but it is ours and it is reachable.
2. **Do NOT restart B. Watch for the full hour**, capturing the two timestamps
   above.
3. **Take the positive observation off the SEED** — two simultaneous
   connections from one address in its connection list. **This falsifies the
   cap attribution directly and does not depend on B's recovery timing at
   all**, so it is worth having even if the timing result is ambiguous.

**Ordering follows from the inversion.** Run the **no-restart observation
first**. Only if B never recovers do you restart it — which then separates *"the
cap raise did not work"* from *"cache plus something else"*.

#### LIVE CONFIRMATION 2026-09-21: the cap does not refuse — it PARTITIONS

**Measured on the two NAT'd hosts in steady state, nothing perturbed.**
Stronger evidence than the falsifier was built to produce, and it arrived
without touching production.

Both share one WAN address (`173.9.20.245`, confirmed on each). Their
established outbound connections to the six compiled seeds:

| | Seeds held |
| --- | --- |
| **A** (the testnet miner) | `seedaus`, `seedbrz`, `seedjp`, `seeduse` — **4** |
| **B** (an internal node) | `seedusw`, `seedeu` — **2** |
| **Overlap** | **ZERO** |
| **Union** | **6 of 6** |

Neither arm was outbound-capacity-limited: both had headroom for more seeds
than they held, which is what makes the zero overlap a partition rather than
an artefact of running out of slots. The per-host unit names and outbound
limits are deployment state and are in `shekyl-dev`,
`docs/Q12_D6A_SEED_ESTATE.md`.

**Reading the evidence in the right direction.** Zero overlap is *not* an
improbable coincidence — at cap 1 it is **forced**, because each seed holds
exactly one of {A, B} by construction. *(An earlier writing of this paragraph
argued from improbability-under-chance. That was backwards and is corrected
here.)* **The evidential weight runs the other way:** with no cap, both nodes
would accumulate seed connections independently from their peerlists — A alone
carries 12 default outbound against a six-seed set — and **overlap would be
near-total**. Observing zero across six independent hosts is therefore strong
evidence that **the cap is binding everywhere**, which the survey's *"no seed
overrides the default"* half implied statically and this confirms
behaviourally.

#### The partition is not over seeds — it is over the whole reachable network

**The cap applies at every accepting node, not only at seeds.** So co-residents
behind one address hold **permanently disjoint peer sets, network-wide** — not
merely at bootstrap. Seeds are where it bites *first*, because a fresh node's
reachable set is only six. **It never stops applying.**

**The security consequence, scoped honestly.** Each co-resident's effective
peer diversity is cut by roughly a factor of *N*, which **lowers the eclipse
threshold for all of them**. In a large network with thousands of reachable
peers the chance a co-resident holds the specific peer you wanted is small and
the effect washes out. **It bites when the reachable set is small relative to
`N × out-degree`** — which is precisely a **young** network, a **partitioned**
one, or one **under pressure**.

> **The mechanism's harm is anti-correlated with the network's robustness: it
> costs most exactly when the network can least afford it.**

**Set beside PWD-E4, the trade is not merely unfavourable — it is inverted.**
E4 ruled that a host cap buys no Sybil resistance because a /24 gives 256 free
hosts. So **the cost falls entirely on honest co-residents, who cannot
coordinate their way out of it, while the adversary who can afford addresses
pays nothing.** That is the opposite of what a defence is supposed to do, and
it is the strongest single argument in this row for PWD-I8's re-categorisation.

**The dead-seed multiplier composes with the failure cache.** `seedeu` cost a
**partition slot** *and* burned **an hour on every node that dialled it**
(sibling row). ***S* shrinks twice from one outage** — once because the seed is
gone from the partition, once because the cache holds it gone after it returns.

#### The falsifier, replaced: overlap-from-zero

**Strictly better than the timing question, which died with B's recovery.** B's
daemon restarted 2026-09-21 01:57 EDT, clearing `m_conn_fails_cache`, and
`seedeu` returned — so the dead end resolved by **availability, not by the cap
being fixed**. The cap is still 1 fleet-wide and still partitioning, which the
table above measures directly.

**The replacement has no timing dependence, no transient to catch, and a
deterministic prediction on both arms:**

| Arm | Prediction |
| --- | --- |
| **cap = 1** (today) | overlap **zero** |
| **cap ≥ 2** | overlap **substantial** — both nodes hold every seed they dial |
| **a seed dies mid-run** | it **drops out of the shared set on both sides**, rather than contaminating a delta |

**Method:**

1. **Raise `--max-connections-per-ip` on all six seeds** and restart them.
2. **Then restart B.** *This lapses the earlier "do NOT restart B"
   instruction rather than reversing it:* that prohibition was scoped to the
   **timing** question, and that question died with B's 01:57 recovery. **The
   prohibition lapses with the question it served.** The restart is now
   *required*, because B will not re-dial a seed its peerlist has aged out, and
   the test needs B **actively refilling**.
3. **Read overlap off the seeds**, as connections from one address in each
   seed's connection list.

**Re-probe every seed immediately before the run.** One sample cannot
distinguish a standing block from a transient — see the `seedeu` correction
above, which is the whole reason this sentence exists.

#### FALSIFIER RUN 2026-09-21 — PASSED, with an accidental control arm

**Run by Rick on the production estate. Verified independently here off the
seeds**, per the methodology's step 3. The cap was raised on **three of six**
seeds, which was not the plan and produced **better evidence than a full raise
would have**: the three unraised seeds are a **within-experiment control**,
measured on the same network at the same moment.

| Seed | `max-connections-per-ip` | Connections from `173.9.20.245` |
| --- | --- | --- |
| `seedaus` | **8** | **2** |
| `seeduse` | **8** | **2** |
| `seedusw` | **8** | **2** |
| `seedeu` | *absent → compiled 1* | **1** |
| `seedjp` | *absent → compiled 1* | **1** |
| `seedbrz` | *absent → compiled 1* | **1** |

**And the two connections are the two distinct daemons, not one daemon twice
— checked from the dialing side to close that reading:**

- **A** (the testnet miner) holds **all six**.
- **B** (an internal node) holds **exactly the three raised seeds**.
- **Overlap = {seedaus, seeduse, seedusw} = the raised set precisely. Zero on
  the unraised set.**

**That is the prediction, on both arms, simultaneously:** overlap goes from
zero to the full raised set where the cap was lifted, and stays at zero where
it was not. **PWD-I7 is confirmed on the production path.** Downstream
corroboration, offered as corroboration and not as the result: B went from
height 1 to **7496, `synchronized=true`**, `white=4`.

**It also re-demonstrates `:452` from the other side.** B held six healthy
onion peers throughout the dead period and they never moved it; it moved the
moment **public-zone** peers were admitted. Tor was present and useless, which
is what `cryptonote_protocol_handler.inl:452` says it must be.

#### Full coverage, 2026-09-21 18:14Z — three points on one curve

The cap was then raised on **all six**. Measured off the accepting side again:

| | cap = 1 | cap = 8 on **3 of 6** | cap = 8 on **all six** |
| --- | --- | --- | --- |
| Seeds held by **A** | 4 | 6 | **6** |
| Seeds held by **B** | 2 | 3 | **6** |
| **Overlap** | **0** | **3 — exactly the raised set** | **6** |
| Conns from `173.9.20.245` per seed | 1 | 2 raised / 1 unraised | **2 everywhere** |

**Overlap tracks the raised set exactly at every step.** B is at height
**7505**, `synchronized=true`, `white=6`.

**The middle column is still the most informative, and that is worth saying
while the full-coverage result is fresh.** The partial raise carried its own
control: the unraised seeds held everything else constant — same network, same
binaries, same instant — so the difference was attributable to the cap and
nothing else. **The full-coverage run confirms the effect at scale but cannot
distinguish the cap from any other change made at the same moment**, because
it has no untreated arm left. *A cleaner-looking result is not a stronger one;
the partial run is the one that carries the inference.*

#### Two corrections to this row's own methodology, from the run

**1. "A subset proves nothing" was WRONG, and the run proves it wrong.** That
requirement was written for the *timing* falsifier, where an unraised seed
injected an unattributable delay. **For the overlap falsifier a subset is
strictly better than a full raise**, because the unraised remainder is a
control arm on the same network at the same instant. *The requirement was
carried across a change of falsifier without being re-derived* — which is the
same defect this row records elsewhere about inherited claims.

**2. Requirement 2 held by LUCK, not design, and stays in the row for it.**
`m_conn_fails_cache` held **176** handshake failures on B. It was cleared
because B had been restarted during an unrelated database wipe *before* the cap
changed — **not because anyone sequenced it**. Had the cap been raised without
that restart, the poisoned cache would have suppressed retries for the full
hour and **the run would have falsified the fix rather than the hypothesis**,
exactly as this row predicted. **It nearly did not hold**, and that is the
reason to keep the requirement rather than retire it as satisfied.

#### The allocation is RACE-ASSIGNED, not merely unequal

Whichever co-resident dials a given peer first takes the slot. So the 4/2
split measured at cap 1 **was not a stable division — it was the residue of one
dial order**, and it **re-rolls on every restart**. Structural rather than
observed here (testable by restarting A and re-reading, if it is ever worth the
minute). It matters because "each node gets *some* peers" is a much weaker
guarantee than it sounds: **which** peers is arbitrary, and a co-resident can
lose a peer it depended on to a sibling's restart.

#### The estate works; the NETWORK does not — and the remedy decays toward success

**Six hosts were raised. The compiled default is still `1`, and the cap applies
at EVERY accepting node**, not only at seeds. So co-residents behind one
address **still hold disjoint peer sets across every ordinary node they ever
dial**. What the raise fixed is **bootstrap** — the symptom that was visible
precisely because a fresh node's reachable set is only six. **The network-wide
partition is untouched.**

> **And the remedy decays in the direction of success.** As the network grows,
> an ordinary node's peers come increasingly from the **peerlist** rather than
> the seed list, so a **shrinking fraction** of any node's connections
> terminate at the six treated hosts. **The masking is strongest today and
> weakens monotonically from here.**

**A fix whose coverage shrinks as the thing it protects grows is a fix with a
timer on it.** That — not *"8 is unprincipled"* — is the argument that belongs
in front of whoever decides PWD-I8's funding. The unprincipled-number point is
true and easy to shrug at while everything is green; **the decay argument
predicts that the green gets worse on its own**, which is harder to defer.

#### The estate's `8` is a recorded DEVIATION with a named expiry

**Valid until PWD-I8 rules. Not a ruling, not a precedent, and not a number
with anything behind it.**

| | |
| --- | --- |
| **What** | all six testnet seeds carry `max-connections-per-ip=8`; the compiled default remains `1` |
| **Why it works** | `N = 2` behind the one address that needed it — **empirically adequate for this estate** |
| **What invalidates it** | **CGNAT, or any address with more co-resident nodes than the cap.** `8` fails there exactly as `1` did; it is larger, not different in kind |
| **Expires** | **when PWD-I8 rules.** Whatever it rules replaces this, including if it rules the cap away entirely |
| **Recorded here so that** | the next person to find a seed config diverging from the compiled default learns *why* in the same place they learn *that* |

**One real cost of the asymmetry, noted rather than remedied:** the estate now
behaves differently from the network it seeds, so **nothing on testnet
exercises the shipping default any more**. A testnet earns its keep by running
what mainnet will run, and in this respect it currently does not. *(Leaving one
or two seeds at the compiled default would keep the stock path live and the
untreated arm available for any future measurement. Not done — it is an
operational choice for the maintainer, and it is a mitigation of the
measurement gap, not of the defect.)*

#### What the green result does NOT settle — stated plainly, because it is the dangerous outcome

**The node works, and that is precisely the outcome this row flagged as most
likely to stop anyone looking again.**

**PWD-I8 is re-sequenced, not closed.** The category error is untouched: **8 is
no more principled than 1.** It is merely larger than the number of nodes that
happen to sit behind one address in this deployment, and **under CGNAT it fails
exactly as 1 did** — hundreds of unrelated subscribers, one address, and a cap
that cannot tell them apart. The value is now *empirically adequate for this
estate* and *still wrong as a design*.

**The successful run makes the endpoint-categorisation argument harder to
fund, not easier**, and that is said here rather than left for a future reader
to discover: a working network is the strongest possible argument against
paying for PWD-I8, and it is not a good one. **The three unraised seeds are
still partitioning right now** — the table above measures it — which is the
defect continuing to operate inside the same estate that just declared the
problem solved.

#### Owed to the maintainer — questions, not decisions

1. ~~**The number.**~~ **CLOSED 2026-10-14 (Rick, IG-Q40).** There is no
   per-host `k` and no operator inbound count: the descriptor safety bound
   is the only inbound bound, and which peers hold a slot is the eviction
   design's (PWD-I8, question 4).
2. **Ratification of the posture: is Tor load-bearing for NAT'd inbound
   reachability?** **As of the correction above, it cannot be** — not because
   of a default, but because `cryptonote_protocol_handler.inl:452` refuses
   chain sync on exactly the zones the admission cap exempts. The question
   therefore changes shape and is worth re-asking as: *is `:452` to be
   changed?* **Tor-by-default cannot carry initial sync while that line
   stands**, so the intended end state is a change to that line, not only to a
   default — which is a larger commitment than "turn Tor on" and should be
   ratified as one. The other dependencies stand and are named: the six
   testnet seed onions are compiled in `shekyl-dialer`'s `seeds` (Q12-R1,
   landed 2026-10-21; `Q12_D6A_PEER_DISCOVERY_RUN.md` §9.3) and are the
   canonical Tor bootstrap. A testnet node does not hand-configure them.
   Mainnet has no onion seeds yet. *Records-was:* four testnet onions existed
   and were deliberately not in `get_seed_nodes` per Q12-R2, so Tor bootstrap
   was hand-configured, and the hidden-service backup was a single copy on
   one machine. A second copy exists; its location is in `shekyl-dev`.
   **`:452` is out of scope for this row** (different
   subsystem, different owner) and is flagged, not fixed, here.
3. **Whether visible refusal is wanted despite the oracle argument.** Rejected
   on analysis here: a reason code before the drop is a co-residency oracle over
   the whole NAT, and a wire addition before session established. The rule-82 remedy proposed
   below is local-only and needs neither.

4. ~~**Is PWD-I8's round opened now, and at which tier does it stop?**~~
   **RULED 2026-09-21: land PR #812, then run a real design round (or rounds)
   and a comprehensive fix.** Changing the compiled default is refused as a
   remedy — it hides the problem. The threat posture is ruled on the facts:
   testnet only, estate and test rigs only, **so this is not an urgent privacy
   or security threat** — but the defect is real, network-wide, and its masking
   decays as the network grows, so **the urgency is schedule pressure, not
   incident pressure.** The round's own first question is now
   [`LV3_CONNECTION_OBJECT.md`](LV3_CONNECTION_OBJECT.md) §2.5 — *does the fix
   reach the wire?* — because that answer, not this one, sets the schedule.
   *Original question retained for the record:* The
   sequencing below makes tier 1 answerable without any wire change and without
   the reflection surface that motivated question 3's rejection — so the round
   can deliver the diagnosis that would have identified this failure in minutes
   long before it has to rule on eviction. The question is whether to open it as
   a named round (`RULE_20_RUST_VS_CPP`: migrating a subsystem is a planning activity with its
   own design doc and review cycle) or to take tier 1 alone as a fix and defer
   the rest.

#### Proposed (not built): the rule-82 local diagnosis

The refused node has a **distinctive local signature**: TCP connect succeeds,
the handshake never completes, across several **distinct** seed hosts, with no
wrong-network response. That is diagnosable from the node's own state — no wire
change, no oracle, nothing the refusing peer has to send. **A log line is in
scope; a mechanism is not.** The shape proposed for a later lane: when N
distinct public-zone peers have each reached connected-then-destroyed without a
completed handshake and none returned a network-id mismatch, emit one warning
naming the pattern and the two things it is usually caused by (a per-host
inbound cap upstream, or an unreachable listener), and pointing at the Tor
bootstrap path. Not built here — it is a `--max-connections-per-ip` diagnosis
only by inference, and inferring a remote cause in a log line is how a wrong
diagnosis becomes folklore. It needs its own round.

---

### PWD-I8 — *what is this inbound connection to me?* — the accepting-side category, and the eviction subsystem it implies

**Minted 2026-09-21 (Rick), OPEN — routed to its own round, not ruled here.**
PWD-I7 establishes that `is_same_host` answers two questions with one quantity.
This row owns the half that has no other home: **the accepting side's
question.**

> Is this inbound connection **a peer with a verified dialable endpoint I could
> re-reach**, or **a peer with no reachable endpoint at all**?

**Why it is not PWD-E1/E2.** Cluster E is ruled and designed
(`P2P_2_ENDPOINT_ROUND.md` §5b: E1 **(c)**, E2 **(a)+(b)** with the 2026-09-06
enforcement amendment) — but it is **entirely self-side**: *what is my
endpoint*. E1/E2 would have stopped PWD-I7's two VMs advertising a port nobody
can reach. **They would not have let both VMs onto a seed.** The accepting
side's question is a different question about a different subject, and until
this row it had no owner.

**What the category buys.** Once it exists, **admission and peerlist identity
stop being the same decision**. Two daemons behind one NAT become what they
actually are — two connections from an address with **zero dialable endpoints
behind it** — which is accurate, and which contends for no slot. The peerlist
keeps address-keyed identity, because for *its* question (one entry per
dialable endpoint) address is the correct key.

#### The honest cost: this is a subsystem, not a fix

**There is no inbound eviction policy in the tree, and that is verified rather
than assumed.** Admission is **door-only** through `is_host_limit`, and all six
`drop_connection` call sites in `net_node.inl` (`:2800`, `:2850`, `:2858`,
`:2866`, `:2884`, `:2891`) are **protocol faults** — bad sync data, wrong
network id, a handshake arriving on an outbound, a duplicate handshake, a
self-handshake. **Not one is a capacity decision.**

So separating the nouns means **the door stops refusing**, and something has to
manage capacity at the far end: **a total ceiling plus an eviction policy with a
protection set.** That is a subsystem. **`RULE_20_RUST_VS_CPP` is explicit that migrating one
is a planning activity** — its own design document, its own review cycle, its
own test gates, its own PR — **not a fix folded into a lane.** This row is
therefore a *routing*, and PWD-I7's forward cut is deliberately the only code
that lands ahead of it.

#### The trade, stated rather than assumed

Moving the address heuristic from admission to eviction **moves the failure
mode**; it does not remove it:

| | Failure mode | Status |
| --- | --- | --- |
| **Today (door)** | honest nodes **cannot join** | **certain, and observed** — PWD-I7's testnet pair |
| **After (eviction)** | an attacker **may be able to choose who gets evicted** | the **eclipse precondition** |

**The trade is judged right — and the argument is made, not assumed** (Rick,
2026-09-21): *an unappealable door refusal has no recovery; an eviction
preference does.* That asymmetry is the whole case. It is also why Bitcoin's
inbound eviction carries a **protection set** rather than a simple policy, and
**the protection set here must be designed against a named adversary rather
than inherited on the strength of that precedent** — an inherited defence
overstates its constant.

#### The trap, named now because it is the mirror of one already ruled

**If the protection set is reachability-sorted — protect dialable peers, evict
non-dialable ones first — then NAT'd nodes are structurally second-class, and
an observer learns something from who survives.** That is
`DAEMON_RELAY_PRIVACY.md` §80.4's **hardware-sorted anonymity one axis over:
NAT-sorted connectivity.** §80.4's resolution was to provision the guarantee at
the floor so the sorting disappears, not to accept a graceful gradient; the same
shape of answer is what this round owes.

**The constraint that follows:** the category must **inform admission
accounting without becoming an eviction ranking.** A design that satisfies the
first by implementing the second has reintroduced the defect it was built to
remove, in a channel that is harder to see.

#### Sequencing — the cheap tiers do most of the work

Ordered so that the **diagnostic** value lands first and the **reflection
surface** lands last, if at all:

| Tier | What | Wire change | Failure direction |
| --- | --- | --- | --- |
| **1** | A node with a published endpoint that has received **zero inbound connections in `T`** classifies itself **probably-unreachable**, stops advertising, and **says so** (rule 82) | **none** | self-limiting |
| **2** | **E2(a) hairpin** — dial the candidate, recognise our own nonce | none beyond E2 as ruled | **under-reports** — the safe direction |
| **3** | **E2(b) dial-back** — the only tier carrying a reflection surface | E2(b) must specify its own mechanism (the back-ping it was written against is deleted, PWD-B10) | may amplify if unscoped; the 2026-09-06 amendment's scoping is the mitigation |

**Tier 1 is the one that matters most and costs least.** *The signal that would
have told PWD-I7's operator what was wrong in minutes needs no wire at all.* It
is also strictly local, so it does not re-open the co-residency oracle that
PWD-I7's question 3 rejected: the node is reporting on **itself**, to **its own
operator**, from **its own state**.

#### Falsifier (rule 21)

This row is wrong, and should be closed, if:

- **an inbound eviction policy already exists in the tree** — which would mean
  the "door-only" finding is wrong and the subsystem cost is already paid; or
- **the accepting side's question is answerable from PWD-E1/E2's outputs
  alone** — which would make this a consumer of cluster E rather than a
  category of its own, and the row folds into E.

**Reopening criteria if tier 1 alone is taken and the rest deferred:** reopen if
a fleet run shows nodes that tier 1 classifies probably-unreachable **still
holding inbound slots that dialable peers are being refused for** — that is the
door problem surviving its own diagnosis, and it is the point at which the
eviction subsystem stops being deferrable.

---

## 3. Cluster I disposition — the census rows this cluster accounts for

Ten bucket-4 `PWC-D` rows. **Ruled / absorbed / deferred must sum to 10.**

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-D1 (250-entry disclosure) | **Absorbed** | PWD-I2 |
| PWC-D2 (anonymised head) | **Ruled** — kept unchanged; it is a real defence, and PWD-I2 restricts *acceptance* rather than disclosure, so nothing in this cluster constrains it | PWD-I2 |
| PWC-D3 (1000/5000 caps) | **Absorbed** | PWD-I2 (the per-connection cap is the fix; the list caps are not) |
| PWC-D4 (`peer_id` per-process random) | **Ruled — verdict reversed on amendment, twice.** The field is removed from the wire entirely, not kept-but-ephemeral; and `m_peer_id` itself is **removed**, not retained internally, because the enumeration found no non-wire consumer — connection tracking already runs on `m_connection_id` | PWD-I1 |
| PWC-D5 (anchor keys; `first_seen` ordering) | **Ruled** | PWD-I3 |
| PWC-D6 (address-keyed continuity) | **Ruled** | PWD-I3 |
| PWC-D8 (dual-stack field parity structurally tested only) | **Deferred — named blocker: LV-3.** It is a *test-coverage* gap on the Rust/C++ parity surface, not an identity commitment; it lands when the read side migrates | LV-3 |
| PWC-D9 (`sanitize_peerlist` IPv4-only port-0) | **Ruled 2026-10-11 (Rick).** A network-learned address with port 0 is refused at `admit_gray` on every address type. `tor_address::unknown()` never enters from the network. The check is in flight until slice 1 increment 3 (PR-3); `sanitize_peerlist` stays until slice 4. *Records-was:* deferred, named blocker the tor port-0 semantics were disputed (named by #587). **Owner: PWD-B11**, minted because "cluster B" is not an owner | PWD-B11, slice 1 brief §2 |
| PWC-D10 (cross-zone peerlist refusal) | **Ruled** — kept unchanged | PWD-I2 |
| PWC-D11 (back-ping gate to white list) | **Ruled — and the mechanism is now deleted, which supersedes the split this row first recorded.** PWD-I2 ruled the gate's *destination* (gray, not white); PWD-I1's consumer inventory then showed the gate's only job was the whitelist promotion PWD-I2 had just forbidden, so **the back-ping and `COMMAND_PING` are deleted** rather than retained-and-redirected. **PWD-B10** carries the deletion. *An earlier version of this cell left retention "still cluster B's" beside the deletion, giving two verdicts at once; deletion is the single outcome.* | PWD-I1, PWD-I2 → PWD-B10 |

**Sum check: 7 ruled + 2 absorbed + 1 deferred = 10.** ✅ PWC-D9 moved deferred → ruled on 2026-10-11. PWC-D8 stays the one deferred row (LV-3).

*Row-movement history, kept as history rather than as a second disposition:*
PWC-D11 began **deferred**, moved to **ruled** when PWD-I2's white-list writer
invariant was adopted, and is now ruled **via PWD-B10's deletion** of the
back-ping — the mechanism it asked about no longer exists. The row count never
changed. The table above is the disposition; this note is only how it got there.
*(PWC-D11 moved absorbed → deferred in review: PWD-I1 leaves the back-ping to
cluster B, so PWD-I2 could not have absorbed it. The total is unchanged; the
claim about what this cluster ruled is not.)*

**PWC-D7** is bucket-2 (ratified by #587) and is excluded from the bucket-4
accounting, as are all `PWC-X` rows.

**Running total as of cluster T:** **18 of 46** bucket-4 rows dispositioned —
cluster I's 10 plus cluster T's 8. **This is a historical figure; the
authoritative running total is the one at the end of the most recent
sub-round.** Two live totals in one document is how the off-by-one below went
unseen, so only one of them is ever current. As of cluster T, 28 rows remained
for cluster B — enumerated, not estimated: `PWC-A6`, `PWC-A6a`, `PWC-A7`, `PWC-B1`, `PWC-B2`, `PWC-B4`, `PWC-B5`,
`PWC-B6`, `PWC-B7`, `PWC-C1`, `PWC-C3`, `PWC-C5`, `PWC-C6`, `PWC-C7`,
`PWC-C8`, `PWC-E1`, `PWC-E2`, `PWC-E3`, `PWC-E4`, `PWC-E4a`, `PWC-E5`,
`PWC-E7`, `PWC-E8`, `PWC-E9`, `PWC-E11`, `PWC-E13`, `PWC-E14`, `PWC-F4`.

> **Corrected 2026-09-03, from 19.** The old figure inherited cluster T's
> off-by-one. The remainder is now **listed** rather than given as "~20",
> because a count with no enumeration behind it cannot be checked by a reader —
> and the two independent derivations (46 minus the dispositioned rows, and the
> census's own bucket-4 set) agree on these 28.

---

## 3.5 Cluster T — the transport, concretely

**Eight decisions.** Where cluster I removed things from the wire, T specifies
what replaces the framing they lived in. **This section is normative**: P2P-3
implements from it, so it is written in state voice ("the transport handshake is…") and
swept for stranded phrasing before first review rather than after — §1's fifth
check applied to the artifact class where a stale sentence is *implemented*
rather than merely read.

### Two handshakes, at two layers

**Normative vocabulary for this cluster and for every row that cites it.** A
Shekyl p2p connection is established by **two handshakes at two layers**, and
they establish different things. In this cluster, and in every row that cites
these states, the word *handshake* is not used unqualified.

| Layer | Clearnet (`public_`) | Tor / I2P | Outcome |
| --- | --- | --- | --- |
| **Transport connection** | TCP | The overlay's stream: SOCKS to the local router, which builds its own circuit or tunnel | A byte stream. Neither TCP nor the overlay is redesigned here |
| **Transport handshake** | PWD-T5's prefix, then `Noise_NNhfs` (PWD-T1) | The overlay's own mechanism, taken as-is. Tor's is classical-only, and that is accepted: Tor is not re-derived here | **Channel established** — an encrypted byte stream. Nothing about the peer is known |
| **Levin handshake** | `COMMAND_HANDSHAKE` (1001), inside the channel | The same exchange, byte-identical, inside the overlay's stream | **Session established** — a p2p protocol session |

> **The transport handshake carries nothing of the p2p protocol.** Its payloads
> are empty. Its only inputs are the protocol name and `network_id` — the
> prologue (PWD-T1) and the prefix (PWD-T5) — which separate networks at the
> channel without carrying session content. **Everything a peer tells this node
> about the session rides the Levin handshake, on every zone.**

The Levin handshake's content, read at source (`src/p2p/p2p_protocol_defs.h`):
the request carries `basic_node_data` (`network_id` alone: the advertised
`address` and `support_flags` are deleted), the chain-sync payload, and the
self-detection nonce; the
response carries `basic_node_data`, the chain-sync payload, and
`local_peerlist_new`.

**Two states, and they are never read in place of each other:**

- **Channel established** — transport state. On clearnet the responder reaches
  it at `Split()` and the initiator on processing message 2; on an overlay it is
  the overlay's stream opening. Only the transport reads it.
- **Session established** — the Levin handshake has completed. It is the
  `Established` handle (`rust/shekyl-p2p-session/src/handle.rs:256`), the
  only form in which an owner is handed a session (it was
  `session_established()` on the connection context, line 92 of
  `src/p2p/net_node.h` at `e8838b0095`, before the host left in PR #1272;
  the name before that was `handshake_complete()`). Every owner reads this
  one: sync-search, block relay, timed sync, and the relay's session set.

A connection between the two states has a channel and no session, and may carry
exactly one thing: the Levin handshake (PWD-T6).

**What follows from the rule, each stated at the row that owns it:**
`network_id` stays in `basic_node_data` and is compared on every zone, because
the Levin handshake is the only layer that exists on every zone (PWD-T1); the
self-detection nonce rides the Levin handshake request (PWD-T1); PWD-T6's limits
are stated per state; and PWD-T5's **prefix** — once per connection, opening
the clearnet transport connection — is a different element from the
**signature field of the Levin bucket header**, which is session-layer framing
whose fate is PWC-A2's.

**Falsifier.** **Reopen if any value must be known about the peer before the
Levin handshake can run.** That would be session content with no layer to carry
it, and the answer is a change at the Levin layer, not a transport payload.

### PWD-T1 — the transport handshake is `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`

**RULED.**

```
Noise_NNhfs:
  -> e, e1
  <- e, ee, ekem1
```

#### Wire sizes, term by term

**Every term is counted, including the AEAD tags Noise adds once a key
exists.** PWD-T6 turns these totals into hard receive limits and PWD-T8 into KAT
lengths, so an incomplete figure here is a specification that rejects and
mis-tests its own transport handshake. Both payloads are empty: the transport
handshake carries nothing of the p2p protocol (*Two handshakes*).

**The composition rule is Noise's, stated so each term is checkable rather than
asserted:** `EncryptAndHash` **only hashes** while no key is established, and
**encrypts and appends a 16-byte Poly1305 tag** once one is. In `NNhfs` the key
appears at `ee`, in message 2.

| Message 1 (initiator → responder) | Bytes |
| --- | --- |
| `e` — X25519 ephemeral, plaintext | 32 |
| `e1` — ML-KEM-768 encapsulation key (`ML_KEM_768_EK_LEN`), plaintext | 1184 |
| payload — **empty**; no key yet, so **no tag** | 0 |
| **total** | **1216** |

| Message 2 (responder → initiator) | Bytes |
| --- | --- |
| `e` — X25519 ephemeral, plaintext (written before `ee`) | 32 |
| `ekem1` — ML-KEM-768 ciphertext (`ML_KEM_768_CT_LEN`), **encrypted after `ee`** | 1088 |
| `ekem1` AEAD tag | 16 |
| empty payload, encrypted — tag only | 16 |
| **total** | **1152** |

Both totals are **sums of named terms derived from our own constants**
(`shekyl-crypto-pq/src/kem.rs:24,30`), never quoted from a benchmark — PW-3's
correction history is exactly why the terms are shown rather than the totals
alone. **A reader who disagrees with a total can now say which term is wrong**,
and PWD-T8's vector 1 pins both.

> **These three rows move together: the token layout here, PWD-T6's limit
> before channel established, and PWD-T8's vector 1. Changing any one without
> the others produces a node that rejects its own transport handshake.**

#### The prologue's byte encoding

`MixHash` consumes bytes, so a normative wire contract must say *which* bytes.

> **The prologue is exactly the 16 raw bytes of `network_id`, in RFC-4122 field
> order as stored. No length prefix, no delimiter, no text encoding.**

Without this, two conforming implementations can share a network id and derive
**different transcript hashes** — and the failure is the one PWD-T8's vector 3
makes indistinguishable from an attack, so it would present as "the other node
is on a different network" with no way to tell a bug from a stranger.

**Chaining-key derivation, and the order is the hybrid claim.** `ck` is
initialised from the protocol name, then:

1. `MixHash(prologue)` — **the prologue is `network_id`** (see below).
2. `MixKey(ECDH(e, re))` — the classical secret.
3. `MixKey(ML-KEM-768 shared secret)` — the post-quantum secret.

**Both are mixed, in that order, and the order is not cosmetic.** A session is
secure if *either* primitive holds: an adversary breaking X25519 (a CRQC) still
faces ML-KEM, and one breaking ML-KEM still faces X25519. **Mixing ECDH first
means the KEM secret is folded into a chaining key that already depends on the
classical exchange**, so a passive recorder cannot precompute against the KEM
alone. This is the `00-mission` hybrid-PQC commitment expressed in a transcript.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **`NNhfs` — ephemeral-only, hybrid** | The non-participant path observer (§1.5); a CRQC harvesting today for tomorrow | **Adopted.** `NN` is entailed by PW-19a: no static keys exist to authenticate with. `hfs` puts the KEM in the *same* transport handshake rather than a later upgrade, which is what "PQC from genesis" means |
| `NN` classical-only, PQC later | The same | **Refused — `00-mission` §1.** Harvest-now-decrypt-later is not a future threat for a chain whose traffic is archived by design |
| `XX`/`IK` with static keys | Would answer peer authentication | **Inapplicable, not declined** (§1.2). The `K`/`X` pre-messages assume the parties are not strangers; on open gossip they are |
| KEM-only, no ECDH | A CRQC | **Refused.** It trades a well-understood primitive for a young one and loses the hybrid property in the direction we are least able to re-fix later |

**The prologue carries `network_id`, and this is the third rung of §1's fourth
check — at the channel, on the initiator's side only.** The Levin handshake
still carries `network_id` in `basic_node_data` and compares it at **two**
sites, on every zone: `net_node.inl:1260` (outbound, on the response) and
`:2853` (inbound, in `handle_handshake`). **The field stays**: under *Two
handshakes*, the network check that must hold on every zone lives in the one
layer that exists on every zone. On clearnet the prologue and PWD-T5's prefix
reject a wrong-network peer before a session can begin, so the Levin comparison
is unreachable there for such a peer; on Tor and I2P it is the network check.

> **The responder gets no key confirmation from `NN`, so the prologue cannot
> reject on its side. An earlier version of this row claimed it could.**

**Why, term by term, because the conclusion is not obvious from "it is bound":**
`MixHash(prologue)` moves `h` and **not `ck`**; `Split()` is `HKDF(ck, zerolen)`
and does not read `h`. So two nodes with **different** network ids derive
**identical transport keys** and differ only in `h`, which enters solely as AEAD
associated data during the transport handshake. Message 1 in `NN` carries no keyed field
(the key first exists at `ee`, in message 2), so:

- the **initiator** fails at message 2's first encrypted field, `ekem1`, whose
  tag was computed under the responder's `h`. It aborts. ✅
- the **responder** completes, `Split()`s, and has no failing operation to
  observe — now or later, because the transport keys match. ❌

**So the two-sided property is preserved by layering, not by the prologue
alone**, and the layers answer different adversaries:

| Layer | Side | Rejects | Against |
| --- | --- | --- | --- |
| **PWD-T5's 8-byte prefix, derived from `network_id`** | **Responder**, at byte 8, before the flight | A wrong-network peer that sends its own network's prefix | **Honest misconfiguration.** Unauthenticated and rewritable in transit — it is a filter, not a proof |
| **The prologue, bound into `h`** | **Initiator**, at message 2 | A response computed under a different network id | **The on-path rewriter.** Even if the prefix is corrected in flight, the honest initiator still aborts |

**That is the argument for keeping both**, and it is why PWD-T5's prefix is not
merely a cost optimisation — see the second job named there.

**Conceded, and it is capability-free.** An initiator that deliberately sends
the *correct* prefix with a *wrong* prologue holds a working channel the
responder cannot distinguish. It gains nothing: `network_id` is public, so the
same party could simply use the right prologue and be indistinguishable from a
legitimate peer. The state is reachable and gainless, which is why it is
conceded rather than closed.

**And this is what *channel established* means on each side.** The responder
reaches it at `Split()`; the initiator on processing message 2. An honest
wrong-network peer never reaches it — the prefix rejected it eight bytes in. The
deliberate divergent-`h` peer does reach it, and is the conceded case above; it
then meets the Levin handshake's `network_id` comparison like any peer.
**Channel established is not session established**: nothing outside the
transport reads it, and every consumer of peer state reads
`session_established()` (*Two handshakes*). Slot occupancy by peers that send a
well-formed flight and then nothing is **not** this row's — it is PWD-B1's rate
limiting and PWD-B9's per-host caps, where every unauthenticated-buffering
question is routed.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Prologue (initiator-side) layered over PWD-T5's network-derived prefix (responder-side)** | Honest misconfiguration on both sides; an on-path rewriter against the initiator | **Adopted.** Two-sided coverage at zero additional wire bytes and zero additional round trips, reusing a mechanism this cluster already rules |
| Add a third flight, or defer responder completion to a key-confirming record | Would give the responder authenticated network identity | **Refused on cost against a gainless state.** It charges every honest connection a round trip — the one thing a transport-handshake budget cannot absorb at the Pi-4 floor (rule 176) — to close a case an adversary has no reason to enter. Deferring completion to the first transport record does not even work: those records decrypt correctly under a mismatched prologue |
| Bind `network_id` into the **key schedule** rather than the transcript hash — a network-qualified protocol name, or `MixKeyAndHash` | The same, cryptographically | **Refused, but safe — record it as the retreat.** It would make transport keys diverge by network, giving the responder a genuine failure. It is refused because a network-qualified protocol name breaks the Noise name form that PW-7a's read-not-depend posture assumes a future implementer can parse, and `psk`-style mixing changes message 1's token rules and therefore PWD-T1's byte tables. **Reopen this option, not the third flight, if the concession above ever stops being gainless** |
| Drop the Levin handshake's `network_id` comparison, leaving network separation to the transport handshake | The same | **Refused.** Tor and I2P have no transport handshake of ours, so it would leave them with no network check; and moving the field out of the Levin handshake puts session content in the transport handshake, which *Two handshakes* forbids |

**Falsifier — narrow, because the concession is what would break.** **Reopen if
any feature binds semantics to the handshake hash `h` or to a channel value
exported from it** — channel binding, a session-scoped commitment, anything that
gives the divergent-`h` state a consequence — **or if responder-side
*authenticated* network identity is ever required.** Either event turns a
gainless reachable state into a capability, and the key-schedule option above is
the prepared answer.

**The self-detection nonce, inherited as a requirement from PWD-I1.** A random
`N` is carried in the Levin handshake request (`COMMAND_HANDSHAKE`,
`p2p_protocol_defs.h`); a request arriving with an `N` this node emitted **is**
this node. `N` is session content, so under *Two handshakes* it rides the Levin
handshake and never the transport handshake.

**"Recently" is not a duration, and specifying it as one would be the defect.**
A window shorter than a Levin handshake round trip silently permits a self-edge, and
PWD-I1's falsifier says what that costs: an undetected self-connection is an
eligible stem candidate, so at `STEMS = 2` it halves effective stem width. A
number chosen for that window would be a guess whose failure is invisible.
**Scope the nonce to its outbound attempt instead:**

> **A nonce is inserted into its zone's set immediately before the Levin
> handshake request is written, and removed when that outbound attempt
> terminates — session established, failed, or timed out — or when it matches,
> whichever comes first.**

**This covers detection by construction rather than by timing, and the reason is
an ordering property.** A self-connection is **one TCP connection**: this node's
outbound arm is the client and its own inbound listener is the server. The
responder must *read* the Levin handshake request to produce its response, so
**the inbound handler sees `N` strictly before the outbound arm can reach
session established.** There is no schedule
under which the attempt terminates first and the match is missed. The one edge
that looks like a race is benign: if the outbound times out while an inbound
read is still queued, the connection is already dead, and the stem-width hazard
needs a *live* edge.

**Two properties fall out, rather than needing rulings of their own.** The set
is bounded by in-flight outbound attempts, which `max_out_connection_count` and
the connect cadence already cap — so there is no size limit to choose and no
eviction policy to get wrong. And because `N` is session content, **any peer
this node dials learns it** — the channel hides it from the network observer,
not from the counterparty; attempt-scoped removal is what keeps the window in
which a dialed peer can replay `N` back at us equal to the attempt's own
lifetime, rather than to an arbitrary retention period. A within-zone replay
confirms only what the zone-scoping paragraph below already concedes.

> **`N` is 32 bytes of CSPRNG output, carried in the Levin handshake
> request.**

`N` carries nothing secret — its *only* job is to be recognised by the node
that emitted it. 32 bytes makes collision across any plausible emission window
unreachable.

> **Nonce windows are per zone, and comparison is within-zone only.**

`handle_handshake:2719` already warns why: *"an attacker could connect to you on
clearnet and pass in a tor connection's peer id, and deduce the two are the same
if you reject it."* A nonce reproduces that oracle exactly unless zone-scoped —
**the drop is the confirmation.** On anonymity zones `m_our_address` comparison
(`net_node.inl:1291`, `:1697`) already answers self-detection without any wire
value, so the nonce is the clearnet mechanism specifically.

**Conceded.** Recently-emitted nonces are per-zone local state the identifier
did not need — small, bounded, and never on the wire, which is the direction
PW-18 wants. And `NN` gives **no peer authentication whatsoever**: the
counterparty is conceded (§1.5), and a MitM on a first contact is
indistinguishable from the peer. That is not a gap this transport can close
without prior knowledge, which PW-19a forbids.

**Falsifier — on stem width, not connection count, because the p2p symptom is
invisible.** An undetected self-connection is an eligible stem candidate
(`levin_notify.cpp:232-233` filters only on `!m_is_income` and height), and at
`STEMS = 2` a single self-edge halves effective stem width and leaves the
embargo to fire. **Reopen if measured effective stem width falls below `STEMS`
on a node whose connection count is nominal** — the relay lane's `stem_width()`
and `record_stem` are the instrument. A connection-count trigger would read
green throughout.

### PWD-T2 — PW-3 is retired; no padding band is pinned

**RULED — and this row deliberately does not re-derive anything.** PW-3 asked
for a padding band to hide transport-handshake identity. **It is retired**, and the
argument is recorded rather than re-litigated:

- **The flight is already constant-size** — **1224 and 1160 bytes as an observer
  sees them**, from PWD-T1's 1216/1152 token layout plus PWD-T5's 8-byte prefix.
  This row is about what a *path observer* measures, so it must quote the wire
  totals and not the Noise-message ones. A band would relabel a constant.
- **Clearnet protocol identity is undefendable against active probing** (PW-3a).
  A passive defence cannot buy a property an active prober takes anyway.
- **Anonymity is Tor's** (§1.6), and Tor is the recommended and installed
  transport default.

**No option table, declared rather than omitted.** A retirement has no option
space: the question *"what padding band?"* is dissolved by the three facts
above, not answered by choosing among candidates. Manufacturing a table of
bands would imply one of them could be right. **The row that does carry an
option space is PWD-T5**, where the same eight bytes are decided on cost.

**Conceded, plainly:** on clearnet an observer learns that an IP speaks Shekyl.
That is a real disclosure, and PW-3a is the ruling that accepts it rather than
this row pretending otherwise.

**Falsifier.** **Reopen if the transport handshake ceases to be constant-size** — for
instance if a future token carries a variable-length field. The premise of the
retirement is the constancy, so the retirement dies with it.

### PWD-T3 — rekeying is BOLT-8-shaped: `ck', k' = HKDF(ck, k)`, per direction

**RULED**, carrying PW-8's ruling — **option (a)**, BOLT-8-style symmetric KDF
rotation — and the primary-source corrections that row records.

Each direction rekeys independently, deriving `ck', k' = HKDF(ck, k)` and
**resetting the nonce**; `sck` and `rck` are independent. **Zero bytes on the
wire**: both sides derive from state they already hold, so there is no rekey
message to forge, delay, or use as a marker.

**The interval is counted in *nonce increments*, not messages, and that
distinction is the correction PW-8 paid for at primary source.** BOLT-8 rotates
after **1,000 nonce increments**, which is **500 messages** in *its* framing
because each message there consumes two nonces — one for the encrypted length
prefix, one for the body. **The message-count equivalent is therefore a property
of our framing, not a number to copy**: a framing that spends one nonce per
message rotates at twice BOLT-8's message count for the same nonce budget.
Stating the interval in nonces makes it survive a framing change; stating it in
messages would silently halve or double the real budget when PWD-T6/PWD-B3 settle
the framing.

**Post-`Split` record framing. Direction RULED 2026-09-25**
(transport-layer design, D14 item 4). Fixed-window framing is the
wire. The window size is derived from the measured distribution of
record sizes. Until that measurement, the option keeps the BOLT-8
framing pinned 2026-09-24, quoted below as the interim, not as the
target. PWD-T8 vectors are re-minted when the window size is derived.
Rekey is every record if the Pi-4 benchmark shows three HMAC-BLAKE2s
per record are affordable beside seal cost; otherwise the interval is
derived from the measured record rates. Fixed windows spend one nonce
per record. Each window's plaintext starts with a 2-byte occupancy,
the count of stream bytes that follow, and the rest is padding. The
count is inside the AEAD. There is no cleartext length. The channel
frames itself; `fragment.rs` stays the message-level tool for cover
traffic, because the transport never sees a Levin command. The flush
policy — seal a partly filled window at once, or wait for more bytes —
is part of this framing decision. It is measured with the window size
and Nagle, and it is not chosen before that measurement.

**Interim, pinned 2026-09-24, BOLT-8, in force only while the option
is off the fixed window.** Each direction seals one
Levin write as one or more records. A record is an encrypted 2-byte
big-endian length (plus its 16-byte tag) then the encrypted body (plus its
tag). The length AEAD's associated data is the three bytes `len`. The body's
is the four bytes `body`. Empty associated data would let a length ciphertext
be replayed as a body. Two nonce increments per record.
Rekey is at 1,000 nonce increments. A length in the
clear would publish Levin bucket sizes to every path observer. The 2-byte
length cannot hold a 100 MB bucket, so a write larger than 65535 bytes is
chunked and the receiver concatenates; that does not change PWD-T6's inherited
session limit. Record sizes stay measurable from the packet. Padding is not
part of this framing.

**Rotation inherits the hybrid-PQ root, which is why it does not weaken T1.**
Every rotated key descends from the ML-KEM-mixed `ck`, so harvest-now-decrypt-
later resistance and forward secrecy survive rotation rather than being reset by
it.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Silent derived rekey, per direction** | A path observer correlating long-lived sessions; nonce exhaustion | **Adopted.** No wire event means no new observable and no new failure mode |
| Explicit rekey message | The same | **Refused.** It mints an observable that is *itself* a fingerprint, and an error path for a mechanism that cannot otherwise fail |
| No rekey | Nonce reuse under long sessions | **Refused.** Gossip sessions are long-lived by design; ChaChaPoly nonce space must not be a liveness limit |

**Conceded — and PCS is *ruled out on the merits*, not merely absent.** PW-8's
argument is stronger than "there is nothing to ratchet toward", and the ruling
rests on it: **PCS pays out only when an adversary obtains session keys, then
*loses* that capability, and the session still matters afterwards.** On an open
gossip network the dominant adversary never attacks the session at all — being a
peer is free, and every relay is a middle-man by construction, so stolen session
keys grant a view already available by dialling in. The adversary who *does*
hold keys (node owner, RCE, hypervisor) has **permanent** access, which PCS
cannot heal by definition. Recorded-ciphertext decryption is **forward secrecy's**
job, which option (a) provides. The property bought here is bounded key usage.

**Falsifier.** **Reopen if a session is specified that can outlive its rekey
interval without rekeying** — the interval's value is PWD-B3's, but the
mechanism's sufficiency is falsified by any such path existing.

### PWD-T4 — `e1` and `ekem1` are specified here, normatively

**RULED**, with `noise_hfs_spec` cited as **provenance only** — the semantics
are stated here so P2P-3 implements from this document rather than from a draft
that may move.

- **`e1` (initiator → responder, message 1, 1184 B)** carries the **ML-KEM-768
  encapsulation key** — the initiator's freshly generated KEM public key. It is
  hashed into the transcript when sent.
- **`ekem1` (responder → initiator, message 2, 1088 B)** carries the
  **ciphertext** produced by encapsulating to `e1`. The responder obtains the
  shared secret from encapsulation; the initiator obtains it by decapsulating
  with the private key it kept from message 1.
- **Mixing order is `ee` then the KEM secret**, per PWD-T1.
- **`e1` is written plaintext and hashed** — message 1 has no key, so
  `EncryptAndHash` degenerates to `MixHash`, and **no tag is emitted**.
- **`ekem1` is encrypted *and* hashed** — the key exists after `ee`, so
  `EncryptAndHash` applies in full and **appends a 16-byte Poly1305 tag**,
  which is a wire term and is counted in PWD-T1's message-2 total.
- **Transcript state**: each token is hashed **in the order written**, so
  message 2's hash covers `e` before `ekem1`'s ciphertext. **PWD-T8's vector 2
  pins the chaining key after each mix step precisely because this ordering is
  invisible in the message bytes** — two implementations can emit identical
  wire bytes and hold different transcript state.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **State the token semantics normatively here** | Not an adversary — the failure is a **silent implementation divergence** between two readings of a moving draft | **Adopted.** P2P-3 implements from a pinned document; `noise_hfs_spec` is provenance, not the contract |
| Incorporate `noise_hfs_spec` by reference | The same | **Refused.** The extension is unratified; a reference binds us to whatever it becomes, and the drift would be invisible until a KAT broke |
| Leave token layout to the implementation | The same | **Refused.** It is a wire format; leaving it out of the wire specification is where the swap below becomes possible |

**These are not interchangeable and the failure is silent if they are swapped.**
An implementation that sends the ciphertext where the encapsulation key belongs
produces a transport handshake that *completes* on one side and fails on the other, or —
worse with a lenient parser — completes with an unmixed secret. **Both lengths
are distinct (1184 vs 1088), so length is a usable discriminator in tests**, and
PWD-T8's vectors pin both directions.

**Conceded.** `hfs` is a Noise extension, not part of the ratified Noise spec.
That is a specification-stability risk, not a security one, and it is why the
semantics are written out here rather than incorporated by reference.

**Falsifier.** **Reopen if the `hfs` extension is ratified with different token
semantics** — a concrete, checkable future event.

### PWD-T5 — the 8-byte prefix stays, for two jobs, and neither is the fingerprint question PW-9 asked

**RULED**, and it **corrects PW-9's framing rather than answering its question.**

PW-9 (Survey A's L-1) priced `LEVIN_SIGNATURE` as a *scanning fingerprint* and
asked whether removing it was worth the anonymity gain. **Two things have moved
since.** PW-3a conceded that clearnet protocol identity is undefendable against
active probing, so removal buys less than that row assumed; and the prefix's
actual consumer was never named there — **epee compares the first 8 bytes as
they arrive, before a full header is buffered**
(`levin_protocol_handler_async.h:589,609`; `levin_protocol_handler.h:107,127`).
**That is cheap early rejection of unsolicited noise** — *not* a
resource-exhaustion defence, for the reason the concession below gives. PW-9 is
amended in the register accordingly.

**The prefix carries two jobs, and only the first was visible when this row was
first drafted:**

1. **Cheap rejection of non-adversarial noise** — port scanners, cross-protocol
   probes, misdirected clients, rejected at 8 bytes instead of at 1216 plus a
   decapsulation.
2. **Responder-side network separation.** PWD-T1's prologue binds `network_id`
   for the **initiator only**; `NN` gives the responder no key confirmation, so
   **this prefix is the responder's only network check at the channel.** The
   Levin handshake's inbound comparison (`net_node.inl:2853`) remains the
   session-layer check on every zone (*Two handshakes*).

> **Job 2 is load-bearing, and job 1's falsifier must not be read as licence to
> delete the prefix.** If the measurement below fires, it retires the *cost*
> rationale; the network-separation job survives it and would have to be
> re-homed first. Deleting a mechanism because one of its jobs expired is the
> failure rule 16 names — enumerate the jobs, not the name.

**The derivation is pinned here, completely, because "derived from
`network_id`" is not a wire contract.** An earlier version of this row said
"the first 8 bytes of a domain-separated hash" and left the rest for
ratification. That is not a derivation — it names no function, no separator and
no output convention, so two conforming implementations can produce different
eight bytes and neither is wrong.

> **`prefix = cSHAKE256(S = "shekyl/p2p-wire-prefix-v1", X = network_id)[0..8]`**
>
> - **Function:** cSHAKE256 with customization, NIST SP 800-185 semantics.
>   Mechanism 1 in [`CRYPTO_DOMAIN_REGISTRY.tsv`](CRYPTO_DOMAIN_REGISTRY.tsv);
>   cSHAKE and not raw Keccak because the job is **separation**, not identity.
> - **Customization `S`:** the exact ASCII bytes `shekyl/p2p-wire-prefix-v1`,
>   no NUL, no length prefix — the registry's `shekyl/<thing>-v<n>` form.
> - **Input `X`:** the **16 raw `network_id` bytes, RFC-4122 field order as
>   stored** — the same bytes and the same order as the prologue, defined once
>   in *The prologue's byte encoding* above and not restated here.
> - **Output:** bytes `[0..8]` of the 32-byte digest, in digest order, no
>   re-ordering and no endian conversion.

**The network id is the genesis.** The handshake refuses a peer whose id is
not this node's. What makes another network a different network is its
genesis block, so the id is that hash:

> **`network_id = cSHAKE256(S = "shekyl/p2p-network-id-v1", X = genesis_block_hash)[0..16]`**
>
> - **Function:** cSHAKE256 with customization, NIST SP 800-185 semantics.
>   Mechanism 1 in [`CRYPTO_DOMAIN_REGISTRY.tsv`](CRYPTO_DOMAIN_REGISTRY.tsv),
>   the row beside `shekyl/p2p-wire-prefix-v1`. Customization `S` is the exact
>   ASCII bytes `shekyl/p2p-network-id-v1`, no NUL, no length prefix.
> - **Input `X`:** the 32-byte genesis block hash, `genesis_hash_for` in
>   `shekyl-rpc-types` (the block-0 id, not `GENESIS_TX`). Fakechain's pin is
>   mainnet's genesis, so fakechain's id is mainnet's until fakechain has a
>   genesis of its own.
> - **Output:** bytes `[0..16]` of the 32-byte digest, in digest order.
> - **`shekyl_network_id(nettype)`** computes this from the pin the daemon
>   already holds, before any socket opens. C++ states no byte.

**The three prefixes, computed rather than promised.** `prefix_for` of the
id above is not `const`. Each network's id and prefix are recorded in one
place, the KAT `each_genesis_derives_its_recorded_id_and_prefix` in
`rust/shekyl-ffi/src/network_id_ffi.rs`, which checks
`network_id_from_genesis(genesis_hash_for(net))` and `prefix_for` of that id
against them. A regenesis moves the hash, both values move, and the KAT fails
until they are re-recorded with the new genesis. This document does not
repeat the bytes: it did once, and every regenesis left its copy behind.

**Pairwise distinct — observed, not assumed.** Truncating a 32-byte digest to 8
bytes cannot *guarantee* distinctness by construction, so the claim "different
networks get different prefixes" is discharged by computing all three and
comparing them, with the comparison exercised against a known-identical pair so
it can be seen to fail. **The KAT in `network_id_ffi.rs` is that comparison.**
A genesis hash that moves takes the id and the prefix with it, and the KAT
fails until both columns are re-recorded with the new genesis. PWD-T8's
vectors re-mint with them.

**The registry row landed with the call site (2026-09-24).** P2P-2 could not
add it: the domain gate requires a registered literal to have a defining file
and a `const` site, and that round implements nothing. `WIRE_PREFIX_DST` in
`rust/shekyl-p2p-transport/src/prefix.rs` is that site, and
`CRYPTO_DOMAIN_REGISTRY.tsv` carries `shekyl/p2p-wire-prefix-v1`.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Keep an 8-byte prefix, derived from `network_id`** | **Non-adversarial noise** — port scanners, cross-protocol probes, misdirected clients — **and, for job 2, honest cross-network dialling** | **Adopted, on those two only.** Rejection at 8 bytes rather than after a 1216-byte first flight and a KEM decapsulation, and the responder's network separation at the cheapest layer |
| Drop it; the fixed-size first flight is self-framing | The same | **Refused on cost, and now on job 2 as well.** A wrong prefix fails the initiator's AEAD anyway — but dropping it moves rejection of *unsolicited noise* from an 8-byte compare to a full flight plus asymmetric crypto, and leaves the **responder** with no network check at all (PWD-T1) |
| Keep the inherited fixed constant | — | **Refused.** It is a Monero-lineage value with no Shekyl meaning; deriving from `network_id` costs the same and does a second job |

**Conceded — and the first version of this row overclaimed the benefit, which
matters more than the cost it correctly named.**

**The prefix does *not* defend against an adaptive flooder, and this row
previously implied it did.** The value is derived from `network_id`, which is
public; **an attacker simply prepends the correct eight bytes** and reaches the
same buffering and KEM path at negligible extra cost. A deterministic,
publicly-derivable prefix **cannot** impose work on an adversary willing to
compute it — that is true of any such prefix, not a flaw in this one.

**So the adopted benefit is narrower than "DoS defence": it rejects
non-adversarial noise cheaply.** Port scanners, cross-protocol probes and
misdirected clients are a real and constant load on a public port, and they are
rejected at 8 bytes instead of at 1216 plus a decapsulation. That is worth
having; it is not resource-exhaustion protection.

> **Adaptive resource exhaustion is PWD-B1's (connection rate limiting) and
> PWD-B9's (per-host caps). Those impose cost on an attacker; a magic prefix
> never can.** Routed there rather than left implied here.

**And the cost is unchanged and still knowingly paid:** a stable per-network
prefix **is** a DPI fingerprint, accepted because PW-3a already concedes clearnet
protocol identity. **PW-9's original framing would have had us delete it for an
anonymity property we cannot have anyway; this row's first draft made the
opposite error and credited it with a security property it cannot have either.**

**Falsifier — and it reaches job 1 only.** **Reopen if measured
*non-adversarial* junk-connection cost with the prefix removed is within 2× of
cost with it present**, on the Q12-D6a rig. The adopted rationale is a cost
ratio **against unsolicited noise**, so that is the traffic the measurement must
use — **measuring it against an adaptive flooder would show no benefit and would
be testing a claim this row no longer makes.** **If it fires, the prefix does
not leave the wire**: job 2 is unaffected by any cost measurement, so the
outcome is a re-derived prefix, not a deleted one, unless PWD-T1 has by then
been given a responder-side check of its own.

### PWD-T6 — packet limits are derived per connection state, and the inherited 256 KiB is replaced

**RULED.** One limit per connection state (*Two handshakes*), each derived
rather than inherited. There is no separate plaintext ceiling: the protocol has
no compression (PWD-T7), so a payload is never larger than the bucket that
carried it:

| State | Limit | Derivation |
| --- | --- | --- |
| **Before channel established** — clearnet only | **exactly one first flight, plus its 8-byte prefix** — **1224 B** initiator, **1160 B** responder on the wire, from PWD-T1's **1216**/**1152** Noise-message tables plus PWD-T5's prefix | The only legal bytes are the transport handshake, and it is fixed-size. Anything larger is not a slow peer, it is not a peer |
| **Channel established, session not yet** — every zone | **PWD-B3's cap for `COMMAND_HANDSHAKE` (1001)** | The only legal message is the Levin handshake, so the largest legitimate message in this state is its cap. On Tor and I2P this is the first limit a connection meets |
| **Session established** | the largest legitimate message, from PWD-B3's per-command caps | Derived from what the protocol can legitimately send, not from a round number |

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Before channel established = exactly one first flight** | The memory exhauster — an unproven peer making this node buffer | **Adopted.** The only legal bytes are fixed-size, so any larger allowance is unearned buffer |
| **Channel established, session not yet = the Levin handshake's cap** | The same exhauster one state later; on Tor and I2P, the only bound before a session | **Adopted.** The only legal message in this state is the Levin handshake |
| Keep the inherited 256 KiB | The same | **Refused.** 256 KiB × concurrent junk connections is a memory amplifier with nothing legitimate on the other side of it |
| Session established: derive from the largest legitimate message | The bandwidth/memory exhauster once a session exists | **Adopted**, terminating on PWD-B3's per-command caps |
| Session established: keep 100 MB, or pick a round number | The same | **Refused.** An inherited round number is not a bound; it is a number that has not yet been questioned (§1's second check) |

**Replacing the inherited 256 KiB is the substantive change, and it was a
Levin-layer limit.** `LEVIN_INITIAL_MAX_PACKET_SIZE` (`levin_base.h:96`) holds
until the Levin handshake completes — `levin_protocol_handler_async.h:594`,
`:691` and `:729` lift it — so it is the limit of the *channel established,
session not yet* state, and it lets a peer with no session make this node
buffer a quarter-megabyte. Its replacement is that state's row, on every zone.
**The clearnet row before it is new**: the inherited code had no transport
handshake, and under a fixed-size first flight there is no reason for a single
byte more.

**The limit before channel established is stated over *wire* bytes, and the two numbers it
composes are owned by different rows.** PWD-T1 owns the Noise message sizes;
PWD-T5 owns the prefix. Stating only the Noise totals would leave every
conforming implementation rejecting its own first flight by eight bytes.
**These now move as four rows in lockstep — PWD-T1's tables, PWD-T5's prefix,
this limit, and PWD-T8's vector 1.**

**Two inherited constants disagree, and PWC-F3's disposition follows from this
row rather than waiting on anything.** `P2P_DEFAULT_PACKET_MAX_SIZE` (50 MB,
`cryptonote_config.h` at `ac3836de90` (line 185)) is **dead** — two sites, its definition and a write
into the never-sent `network_config` map (`net_node.h:388`), and
`packet_max_size` is **written and never read** anywhere in the tree — while the
live limit is `LEVIN_DEFAULT_MAX_PACKET_SIZE` (100 MB).

> **Ruled: `P2P_DEFAULT_PACKET_MAX_SIZE`, `network_config::packet_max_size`, and
> `network_config`'s KV serializer are deleted.** The struct stays as local
> config with its live fields (`max_out_connection_count`,
> `max_in_connection_count`, `connection_timeout`, `ping_connection_timeout`).

**Why this row can rule it, and why deferring it after this row could not.**
PWC-F3's hazard is a **2× disagreement between two candidate packet limits**;
before this row there was no ruling on which was authoritative, so the row had a
real dependency. This row supplies it — the limits above are the only enforced
ones — and once there is exactly one source, deleting the other is a deletion of
dead code (rule 15), not a derivation. **The KV serializer goes with it because
nothing can give it a consumer**: neither handshake exchanges `network_config` —
the transport handshake is a fixed-size Noise flight, and the Levin handshake
carries only the fields listed under *Two handshakes* — so a serializer for a
never-sent local-config struct cannot become live. *An earlier version of this
row deferred PWC-F3 on the grounds that "it is a deletion, not a derivation" —
that is a reason to keep the two **legible**, which the paragraph break above
does, and not a blocker (rule 22).*

**Not ruled here:** `handshake_interval`, `config_id` and `send_peerlist_sz` are
also written-and-never-read on that struct (`send_peerlist_sz` deleted 2026-10-13 with the C++ peerlist), but they are cadence and peerlist
questions owned by PWD-B1/PWD-B2 and PWD-I2. Deleting them alongside would be
this row disposing of another row's subject.

**Conceded.** The session-established limit is stated as a derivation, not a number,
because its input is PWD-B3's per-command caps — **which are cluster B's.** This
row is honest that it terminates on another row rather than pinning a value it
does not own; `DAEMON_RELAY_PRIVACY.md` §7's *"a bound that depends on a
parameter owned further down is not a bound"* is the reason to say so plainly instead of inventing a figure.

**Falsifier.** **Reopen if any legitimate message is specified that exceeds the
derived session-established limit** — a message the protocol must send and the limit
forbids falsifies the derivation directly.

### PWD-T7 — the protocol has no compression

**REJECTED (Rick, 2026-10-19).** Levin carries no compressed payloads. A cell's
flag byte has no compression bit, and the cell codec refuses any bit it does
not define (`rust/shekyl-link/src/cell.rs`). No crate carries a compressor. The measurement
is `docs/benchmarks/zstd_ruzstd_levin_20261020.md`.

The reasons, each sufficient on the blocks and transactions the protocol
carries:

- **It saved nothing.** libzstd level 1 enlarged all 76 block and transaction
  payloads measured, so none was ever sent compressed.
- **The pure-Rust alternative costs more than it saves.** ruzstd's `Fastest`
  encoder shrank the largest payloads by under 0.6 %, at 18–62 times
  libzstd's CPU on payloads of 13 KB and more.
- **Compressing before encrypting is a size side channel.** Compressed length
  follows content, so a path observer reads what the payload is from its frame
  size.
- **It undoes the padding buckets.** Padding quantizes a message's size so an
  observer cannot read volume from it; compression after padding puts the size
  back in step with the content.

The one class compression would shrink is the handshake and timed-sync peer
lists: a full list compresses to 41–58 % of its size, at most about 650 bytes a
message, a timed sync every 60 s. No send path compressed those commands, so
that saving needed code that did not exist. Their redundancy is the key names
the portable-storage encoding repeats in every entry, and the fix for it is a
compact P2P wire encoding, not a compressor (FOLLOWUPS).

**Reopen if** a message class shows a large measured saving that a compact
encoding cannot give, and compression for it can be applied without exposing
its size: after padding into fixed buckets, with no confidential material in
the compression context.

**Support flags are deleted with it (Rick, 2026-10-19).** The only flag a
Shekyl node advertised was zstd compression (`0x02`; `0x01` was already
retired). With compression gone the word negotiated nothing, and a field
always sent as zero is a sentinel. `basic_node_data` carries no
`support_flags`, the support-flags request (command 1007) is refused as
unknown dispatch, and the C++ re-ask of a peer that reported zero is gone.
The RPC `get_connections` and `sync_info` rows lose their `support_flags`
field, which had no other source. Testnet upgrades all at once. **Any
capability negotiation the protocol needs is designed at the genesis wire
freeze**, not carried as a vestigial word.

### PWD-T8 — Shekyl mints its own KATs, and pins both transport-handshake directions

**RULED.** There is no upstream oracle for this transport handshake: it is `NN` + `hfs`
with a Shekyl prologue and a Shekyl prefix. **The vectors are ours to mint**,
and the crate already carries the shape (`shekyl-levin/tests/notify_kats.rs`,
`payload_kats.rs`).

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Mint Shekyl's own vectors, pinning both directions and each mix step** | Not an adversary — **implementation drift and silent regression** | **Adopted.** No upstream oracle exists for `NN`+`hfs` with a Shekyl prologue and prefix, so there is nothing to differentially test against yet |
| Differential test against a second implementation (PW-7d) | A **shared misreading** of Noise, which self-minted vectors cannot catch | **Recorded, not decided.** It is the one thing our own vectors structurally cannot do; it becomes available when a second implementation exists, which is this row's falsifier |
| Rely on interop testing alone | The same | **Refused.** Two nodes built from one codebase agreeing proves the codebase self-consistent, not correct — `a-seal-is-not-coverage` in wire form |

The set, minimally — **six vectors**, and the rule they are built on is stated
after them because it governs every vector added later:

1. **Both transport-handshake messages, byte-exact**, from pinned ephemerals —
   **1216 and 1152 bytes**, per PWD-T1's term-by-term tables. **These are Noise
   message bytes and exclude PWD-T5's 8-byte prefix**; the wire allowance
   PWD-T6 states is 1224/1160, and a vector that conflates the two would pin the wrong
   number in the row that says it moves in lockstep with the other three.
   This also pins `e1`/`ekem1`
   **against being swapped** (PWD-T4), since their lengths differ, **and pins
   the tags**, which is the term the first draft of PWD-T1 omitted.
2. **The chaining key after each mix step**, so a wrong mixing *order* fails
   even when both secrets are present — the failure PWD-T1's ordering exists to
   prevent, which no message-level vector would catch.
3. **A prologue-mismatch vector** proving a wrong `network_id` fails
   **the initiator's** completion rather than being compared — and it is a
   **different kind of test from the others, which changes what it must
   assert.**

   > **This vector is initiator-side, and that is a property of `NN`, not a gap
   > in the vector.** Per PWD-T1, the responder derives identical transport keys
   > under a mismatched prologue, so there is no responder-side Noise failure to
   > pin. The responder's network rejection is PWD-T5's framing-layer prefix
   > compare — **vector 6 below**, which belongs to the framing surface rather
   > than to a transport-handshake transcript, and is minted from the three prefixes
   > PWD-T5 pins. **A vector asserting responder-side
   > prologue rejection would be asserting a property the protocol does not
   > have, and would pass only against an implementation that had invented one.**

   A negative-path vector normally proves *an error branch behaves correctly*.
   This one proves **there is no error branch on the side it covers**: a wrong
   network does not reach a comparison that returns a "wrong network" result, it
   produces a transcript whose AEAD does not verify — the same failure as any
   corrupted byte.
   **A branch that cannot be reached is a branch that cannot be implemented
   wrong**, which is the whole reason PWD-T1 binds the value instead of checking
   it.

   > **So the assertion is *indistinguishability*, not a return code: a
   > wrong-`network_id` transport handshake must fail in the same undifferentiated way as
   > random bytes.**

   That is also a security property and not only a tidiness one. **If a
   wrong-network failure were distinguishable from a corrupted one, the
   difference would be an oracle** — a prober could separate "you are Shekyl on
   another network" from "you are not Shekyl", which is exactly the class of
   distinction PW-19a refuses to hand out. A vector asserting a specific error
   code would have *locked in* that oracle while appearing to test the feature.
4. **A suite/version-mismatch vector**, asserting the same indistinguishability
   as (3). **The protocol name is a binding too**, mixed into `ck` at
   initialisation — which is exactly why PWC-A3 can refuse version negotiation
   rather than specifying it. A peer speaking a different suite therefore fails
   the same way a wrong network does, and the vector must pin that it fails
   *identically*, not that it reports a version error.
5. **A rekey vector** — `ck'`/`k'` after one rekey in each direction.
6. **A framing-prefix vector**, pinning the **responder-side** network
   separation that vector 3 structurally cannot cover. It asserts both
   directions of the check: a connection opening with another network's prefix
   is **dropped at the framing layer, before any Noise processing**, and one
   opening with this network's prefix **proceeds to the transport handshake**. Its inputs
   are the three derived prefixes, as the KAT in `network_id_ffi.rs` records
   them, so a cross-pair (dial mainnet with the testnet prefix) is a real,
   runnable case rather than a synthetic one.

   > **This vector asserts a *discriminated* early rejection, and that does not
   > violate the rule below.** The rule governs values moved into a **binding**;
   > the prefix is a **filter**, not a binding — it is unauthenticated, public,
   > and rewritable in transit, so it hands an adversary nothing it could not
   > compute. Discriminating there is the *point*: rejecting at eight bytes is
   > the entire benefit PWD-T5 adopts. **Without this paragraph the two rules
   > read as contradicting each other on the same page**, and the next reviewer
   > files that contradiction instead of the missing vector.

> **The rule the set is built on, stated generally because it will outlive these
> six vectors: for any value moved into a *binding*, the vector asserts
> *indistinguishability*, never a discriminated failure.**

**Otherwise the test reintroduces exactly what the binding removed.** The third
rung of §1's fourth check buys "there is no error path left to implement wrong";
a vector demanding an error code **requires** an implementation to build one,
and to make it distinguishable — quietly restoring the discrimination while
reading as a thorough negative-path test. **A test can put back what a design
decision took out, and this is the shape in which it does so.**

Two values are bound today — `network_id` (the prologue) and the protocol name
(the suite) — so the rule has two instances immediately. **Any future binding
inherits it without further argument**, which is the reason to state it as a
rule here rather than as a note on vector 3.

**PW-7d's differential-partner option is recorded, not decided.** Running a
second implementation as a cross-check is valuable and is *not* what this row
rules; it is noted so a later round does not read this as a rejection.

**Conceded.** Self-minted vectors pin *our* implementation to *our* reading of
the spec. They catch drift and regression; they do not catch a shared
misunderstanding of Noise. That is precisely what PW-7d's differential partner
would address, which is why it is recorded rather than dismissed.

**Falsifier.** **Reopen if an independent implementation of this transport
handshake exists** — at that point the differential option becomes available and the
self-minted set is no longer the strongest evidence obtainable.

### Cluster T disposition — the census rows this cluster accounts for

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-A1 (`LEVIN_SIGNATURE` fixed 8 bytes) | **Ruled** — kept, re-derived from `network_id`, repriced to two jobs: cheap rejection of non-adversarial noise, and the responder's network separation at the channel | PWD-T5 |
| PWC-A2 (29-byte bucket header, field order) | **Resolved by deletion (2026-12-25).** The bucket header is deleted with its codec, so no length field is left to size: a message's length is the declared length in the link layer's message header ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md)), whose width the wire size rulings settled ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md)). The FOLLOWUPS row is closed; the two cap inputs it also held have rows under their owners (the body response's byte budget, CS-Q11; the announce cap's `margin`, C2-R2) | PWD-B3 |
| PWC-A3 (one protocol version, never negotiated) | **Ruled** — the **protocol name** is mixed into `ck` at initialisation, so a suite mismatch fails on **both** sides; version negotiation is refused for the same reason PW-19a refuses identity: it is a claim, and the binding makes it unnecessary. *(The `network_id` prologue is the initiator-side binding and is a weaker instance — see PWD-T1.)* | PWD-T1 |
| PWC-A4 (256 KiB limit until the Levin handshake completes) | **Ruled** — replaced on every zone by the Levin handshake's PWD-B3 cap; clearnet adds a one-flight limit before channel established | PWD-T6 |
| PWC-A5 (100 MB once a session is established, inherited) | **Ruled** — replaced by a derivation terminating on PWD-B3 | PWD-T6 |
| PWC-A9 (noise/fragment padding to `noise_size`) | **Absorbed** | PWD-T7 (the padded path is where the length leak is already masked) |
| PWC-A10 (zstd level 1, floor 256) | **Rejected** — compression removed from the protocol (2026-10-19) | PWD-T7 |
| PWC-F3 (50 MB dead constant; never-sent `network_config` KV map) | **Ruled** — `P2P_DEFAULT_PACKET_MAX_SIZE`, `network_config::packet_max_size` and the struct's KV serializer are deleted; the struct keeps its live fields. Decidable *because* PWD-T6 names the authoritative limits; implementation is P2P-3 like every other ruling here, queued in FOLLOWUPS | PWD-T6 |

**Sum check: 6 ruled + 1 absorbed + 1 deferred = 8 rows.** ✅

> **Corrected 2026-09-03: this table has always held 8 rows, and the sum check
> claimed 9.** The original read *"6 ruled + 1 absorbed + 2 deferred = 9"* —
> arithmetically true and wrong about its subject, since the table held
> 5 ruled + 1 absorbed + 2 deferred = 8. **Ruling PWC-F3 then propagated the
> error rather than exposing it**: the ruled count went 6 → 7 and deferred
> 2 → 1, preserving a total that was already one too high. **A sum check that
> is internally consistent is not a check** — it verifies the total against its
> own addends, never against the rows. The pre-review sweep now compares each
> claimed count to the table above it, and cluster I's table is the control
> that shows the comparison discriminates rather than merely passing.

*PWC-F3 moved **deferred → ruled** in review: the recorded blocker — "it is a
deletion, not a derivation" — is a reason to keep the two legible, not a
dependency that prevents deciding (rule 22). The row count is unchanged; the
claim about what this cluster ruled is not.*

**Not decided here, and named so the boundary is legible:** per-command caps and
the rekey interval (PWD-B3), the unknown-flag question (PWD-B4), and every
behavioural cadence (cluster B). **PWD-T6's session-established and
channel-established limits and PWD-T3's interval all terminate on cluster B** — that is a real
dependency, stated rather than papered over with a placeholder number.

## 3.6 Cluster B, first sub-round — unrecognised input, and the command table

**Three decisions: PWD-B3a, PWD-B6 and PWD-B3.** Cluster B carries **28** bucket-4 rows
across four validation surfaces, which is more than one review can hold at the
attention each row deserves (rule 119). It is therefore split into sub-rounds,
following the consensus lane's R1a/R1b/R1c precedent, and **this one goes
first because PWD-B3 is a hub rather than merely a blocker.**

> **Three already-ruled commitments terminate on PWD-B3**, one of them in a
> merged PR: PWD-T6's session-established limit, PWC-A2's deferral (the bucket
> header's length field cannot be sized before the caps it must express), and
> PWD-B10's deletion of `COMMAND_PING` — which is *arm 3 of B3's own table*.

**PWD-B6 is in this sub-round because it decides B3's table membership, not
because it is convenient.** The two block-propagation commands have **byte-
identical request structs** — `block_complete_entry b; uint64_t
current_blockchain_height;`, same KV map (`cryptonote_protocol_defs.h:115-129`
and `:265-279`) — and inherited caps that differ by **32×** (128 MB vs 4 MB).
The cap is the *only* thing distinguishing the two paths, so deriving one
without deciding the other would set a limit for a command that may not exist,
exactly as it would have for `COMMAND_PING`.

### PWD-B3a — the unknown-input principle, ruled once for the whole cluster

**RULED, and stated at cluster scope deliberately.** The same question is asked
on two surfaces and today gets two different answers:

| Surface | Unrecognised input | Inherited behaviour |
| --- | --- | --- |
| Levin **flag bits** | bits outside the five defined | **preserved verbatim** through the codec (PWC-A6) |
| Levin **command ids** | any id not in the 13-arm switch | **`std::numeric_limits<size_t>::max()`** — **no *per-command* cap** (lines 49 to 50 of `src/cryptonote_basic/connection_context.cpp` at `e8838b0095`). In the inherited code the global packet limit still bound it, so an unknown command was bounded by `LEVIN_DEFAULT_MAX_PACKET_SIZE`, not unbounded; the Rust reader has no packet limit and refuses an unknown command at ingress (`Error::UnknownCommand`). |

*Landed 2026-09-09:* a Q/S-flagged command that is not a `DefinedCommand` is
`Error::UnknownCommand` at ingress; unknown flag bits are `Error::UnknownFlags`
on every bucket. The codec still round-trips unknown bits (PWC-A6). 2001 and
1003 are unknown dispatch. Live table: `rust/shekyl-levin/src/ingress.rs`.
2008 / 2007 keep their inherited 4 MiB envelopes; they do not take the packet
limit.

**One question, two answers, and neither was chosen.** That is the drift shape
that produced the 50 MB / 100 MB packet-limit pair PWD-T6 had to reconcile: two
rows deriving independently against the same underlying question.

> **Ruled: unrecognised input is rejected at ingress. A field this protocol
> does not define is not a field it forwards, stores, or sizes a buffer from.**

**The rule is scoped to the *dispatch* surface, and getting that wrong would
have deleted cover traffic.** `limit_for(head.command)` runs on **every** bucket
header as it arrives (`reader.rs`, deleted 2026-12-25 with the frame codec), *before* any
flag-based classification — and **`noise_notify` emits `command = 0`** with
`BEGIN|END` (`fragment.rs`, deleted with it), as does every fragment
carrier. A rejection keyed on "the id is not in the switch" therefore rejects
the white-noise and fragmentation paths **cluster T deliberately kept**, which
PWC-A9 records and PWD-T7's length-leak masking depends on.

> **So the discriminator is the flag class, not the id.** A bucket whose flags
> carry **neither `Q` nor `S`** is the noise/fragment class: it carries **no
> command at all** — the zero is a filler, not an identifier — and its bound is
> the framing bound (`noise_size`), never a command cap. A bucket that *does*
> carry `Q` or `S` is a dispatch, and **its command must be one this protocol
> defines**. The reassembled inner message is a dispatch too, and is checked the
> same way (`reader.rs:425`).

**This is the jobs-not-names rule again** (rule 16): "command id 0" has two jobs
— filler in a framing bucket, and a genuine id — and a check written against the
*field* rather than against the *job* silently takes out the first. **Carving
out the literal `0` would not have been the fix either**: it would admit a
`Q`-flagged bucket claiming command 0, which is a dispatch of an undefined
command and exactly what this rule exists to reject.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Reject unrecognised input at ingress** | The peer probing for a permissive path — an unknown command id that falls back to the **global** packet limit instead of a bound sized for what it claims to be, or an undefined flag bit accepted as uninterpreted semantics | **Adopted.** It is the only answer that is the same on both surfaces, and it makes the *defined* set the specification rather than a subset of what is tolerated |
| Fall back to the global limit (today's command behaviour) | The same | **Refused.** `DEFAULT_MAX_PACKET_SIZE` is a *framing* bound, not a statement about what the message is — using it as the cap for an unknown command means the only thing sizing the buffer is how big a bucket may be, which is precisely the derivation PWD-T6 refused |
| Accept uninterpreted semantics (today's flag behaviour) | The same | **Refused.** The codec round-trips unknown bits, and **PWC-A6a records that no relay carries them today** — the relay path re-frames rather than forwarding a received header — so this is a *latent* permission, not a live forwarding path. Closing it now costs nothing; leaving it means the next Shekyl extension collides with a bit some peer was already permitted to set |
| Ignore-and-drop the field, keep the message | The same | **Refused, and it is the subtle one.** It looks conservative and silently changes the message: a peer that sent `flags = REQUEST\|0x20` believes it sent something this node did not act on, and neither side can tell. **Silent divergence, which rule 171 forbids on the consensus surface and PW-18 dislikes everywhere** |
| Cap unknown commands at a per-command default | The resource exhauster | **Refused.** A default cap answers "how much of an unknown thing should I buffer", which is a question with no good answer; rejecting answers it with zero |

**Conceded.** This forecloses in-band extension without a version bump — a peer
cannot introduce a new command or flag and have old nodes tolerate it. **That is
intended**, and PWC-A3 already refuses version negotiation for the same reason:
tolerance is a claim about the future that the tolerating node cannot verify.
Extensions arrive by the same route consensus changes do.

**Falsifier.** **Reopen if any deployment scenario requires two Shekyl versions
with different command sets to interoperate on one network without a
coordinated cutover** — that is the property this ruling trades away, and it is
checkable against the release plan rather than against a benchmark.

> **PWD-B4 applies this rule; it does not re-derive it.** B4's remaining work is
> the *ingress check's* placement and its interaction with the framing rows
> (PWC-A6/A6a), not the policy. Recorded here so the two sub-rounds cannot
> reach different answers. PWC-A7 (`return_code`) is PWD-B5, not this row.

### PWD-B6 — one block-propagation path, not two

**RULED: `NOTIFY_NEW_BLOCK` (2001) is deleted; command 2008 is the sole block
path.** The surviving identifiers are `NOTIFY_NEW_COMPACT_BLOCK` (2008) and
`NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009). `FLUFFY` collides with Dandelion++
stem/fluff (2002 is the fluff notice and 2019 the stem notice) and names a Monero rollout this chain
has no history of. Compact, not "just block": 2008 is header-first (relay
clears `b.txs`); full blocks still travel on `NOTIFY_RESPONSE_GET_OBJECTS`
(2004) during sync. Command ids are unchanged.

*Records-was: before deletion, 2001 was already one code path.*
`handle_notify_new_block` built a compact request from its argument and
returned the 2008 handler. 2001 was a wire alias for 2008, not a second
implementation, so deleting it removed a name — not a behaviour. The trampoline
is gone; the live handler is `handle_notify_new_compact_block` at
`cryptonote_protocol_handler.inl:530`.

> **An earlier version of this row argued from `pruned`, and that was wrong.**
> It claimed `block_complete_entry`'s peer-controlled `pruned` bool lets either
> shape travel on either command. **`pruned` selects the transaction
> *encoding*** — which branch of the KV map serializes `txs`
> (`cryptonote_protocol_defs.h:76-95`) — and the announce path passes
> **`allow_pruned=false`** (`cryptonote_protocol_handler.inl:616`), rejecting
> pruned entries outright. **Compactness is not a struct property at all**: a
> compact announce is one that sends a *subset* of `b.txs`, which no field
> records. The correction strengthens the ruling — the two ids were never
> distinguished by shape, so there is even less to preserve.

**So the 32× cap gap enforces nothing about the message.** It is two different
caps on one handler, reachable by choosing an id.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Keep 2008 only** | The peer choosing the path with the weaker bound; and the bandwidth cost of full-block flood on a chain that has a compact path | **Adopted.** Shekyl is v3-from-genesis with **no fluffy transition to be compatible across** (rule 60) — 2001 exists only because Monero needed both during a rollout that is not our history |
| Keep 2001 only | The same | **Refused.** It is the *more* expensive path, and deleting the compact one to keep the verbose one inverts the reason both exist |
| Keep both, reconcile the caps | The same | **Refused.** Reconciled caps still leave two commands with one schema, so the choice of command carries no information and the receiver must handle both — cost with no property bought |

**Conceded — very little, and an earlier version of this row conceded
something that was not true.** It said deleting 2001 costs a missing-tx round
trip that the full-block path would have avoided. **It does not.** How much of
`b.txs` a sender includes is **sender policy, independent of the command id**,
and 2001 already dispatches into 2008's handler — so the round trip is a
property of what the sender chose to send, before and after this ruling alike.
*That concession was written under the `pruned`-based model this row has since
corrected, and it survived the correction.* What is actually given up is a wire
name; `NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009) is still the
mechanism for whatever the sender omitted.

**Falsifier.** **Reopen if measured block-propagation latency on the compact
path exceeds the full-block path by more than one round-trip time at the
95th percentile**, on the Q12-D6a rig — a figure that would mean the missing-tx
fetch is not the bounded cost this ruling assumes.

### PWD-B5 — delete `return_code` from every bucket

**RULED and IMPLEMENTED: the inherited RPC-over-Levin `i32` is gone.** The
header is 29 bytes. Flags follow command immediately. The slot is retired,
never reused.

Notifications always wrote `0`. The three remaining invokes (handshake /
timed-sync / support-flags) put the handler's `int` on the wire.
Application callbacks already tested `code < 0`, which also fires for
**local** epee errors (timeout `-4`, destroyed `-3`) that never hit the
wire. The epee invoke wrapper still treated `code <= 0` as failure
because it expected the handler's positive `1`; that `1` left with the
field. A `RESPONSE` now delivers `LEVIN_OK` (0) — a reply arrived — and
the wrapper fails only on `code < 0`. Handshake failures
`drop_connection` then `return 1` — Levin "success," then hang-up. Real
success or failure is the **payload or the close**.

The local invoke-callback `int` stays for timeout/destroyed. That is API,
not wire. C++ `invoke()` handlers may still return `int`; it is not
serialized. On receive of a `RESPONSE` bucket the async callback gets
`LEVIN_OK` (a reply arrived). Body parse is how the initiator fails.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Delete the field** | A peer reading implementation state from a header status; a port that has to carry four bytes nobody consumes | **Adopted.** Pre-genesis, cheaper than carrying the field into the Rust rewrite |
| Keep, zero, ignore | The same | **Refused.** Four bytes of always-zero is a fingerprint and a lie about a status that is not there |
| Park a NACK in the flag word | The same | **Refused.** The flag word is framing (Q/S/B/E). PWD-B4 rejects unknown bits. A later NACK is a **command body**, not a header `i32` |

**Conceded.** There is no header-level "understood, refused, stay up"
without hanging up or putting the refusal in a reply body. No
compatibility with 33-byte peers.

**Falsifier.** **Reopen if a live command must say "understood, refused,
stay up" and hang-up plus a reply body cannot.**

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-A7 (`return_code` on every bucket) | **Ruled** — deleted from the wire | PWD-B5 |

### PWD-B3 — per-command caps, and the bound that is not a number

**RULED as a derivation with a named dynamic input, because the honest answer
is not a table of constants.**

**The inherited table, read at source** (`src/cryptonote_basic/connection_context.cpp` lines 41–71 at ruling; the live table is `rust/shekyl-levin/src/ingress.rs`) —
13 arms, and after PWD-B10 and PWD-B6 it is **11**:

| Command | Inherited cap | Disposition |
| --- | --- | --- |
| `COMMAND_HANDSHAKE` (1001) | 1415 (*records-was* 65536) | Derived from `DISCLOSE_COUNT` (12) × the entry's pinned in-array encoding (98 bytes: the address alone; `last_seen` left the wire the same day, Rick's ruling) + the pinned fixed part (239 bytes: `basic_node_data`'s network id, `CORE_SYNC_DATA`, the list envelope, the request's nonce; `support_flags` left the wire 2026-10-19); `shekyl-levin/tests/handshake_bounds.rs` pins both (2026-10-13). *Records-was:* `P2P_MAX_PEERS_IN_HANDSHAKE` (250) × a 256-byte over-bound + 1536 |
| `COMMAND_TIMED_SYNC` (1002) | 65536 | Same derivation as 1001 |
| `COMMAND_PING` (1003) | 4096 | **Arm deleted** — PWD-B10 |
| `COMMAND_REQUEST_SUPPORT_FLAGS` (1007) | 4096 | **Arm deleted** — support flags removed with compression (2026-10-19, PWD-T7) |
| `NOTIFY_NEW_BLOCK` (2001) | 128 MB | **Arm deleted** — PWD-B6 |
| `NOTIFY_NEW_TRANSACTIONS` (2002) | 128 MB | **Not derivable yet — there is no relay batch bound.** See below |
| `NOTIFY_REQUEST_GET_OBJECTS` (2003) | 2 MB | **Arm deleted** — retired by chain sync's cutover (CS-5); 2013 replaces it |
| `NOTIFY_RESPONSE_GET_OBJECTS` (2004) | 128 MB | **Arm deleted** — retired by chain sync's cutover (CS-5); 2014 replaces it |
| `NOTIFY_REQUEST_CHAIN` (2006) | 512 kB | **Arm deleted** — retired by chain sync's cutover (CS-5); 2011 replaces it |
| `NOTIFY_RESPONSE_CHAIN_ENTRY` (2007) | 4 MB | **Arm deleted** — retired by chain sync's cutover (CS-5); 2012 replaces it |
| `NOTIFY_NEW_COMPACT_BLOCK` (2008) | 4 MB | **The dynamic one** — see below |
| `NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009) | 1 MB | **Derived** — 2,536 bytes: an index list of at most `MAX_BLOCK_TXS` = ⌊`block_weight_max_bytes` ÷ `MIN_TX_WEIGHT`⌋ = 303 (`CAP_REQUEST_COMPACT_MISSING_TX`) |
| `NOTIFY_GET_TXPOOL_COMPLEMENT` (2010) | 4 MB | **Derived** — 969,846 bytes: at most `MAX_POOL_TXS` = 30,307 hashes, CEN-M10's limit at `block_weight_max_bytes` ÷ `MIN_TX_WEIGHT` |
| `NOTIFY_REQUEST_HEADERS` (2011) | 1.2 MB | **Derived** — 2,391 bytes: at most `MAX_LOCATOR_IDS` = 74 block ids, the sparse locator at the highest tip a height can hold |
| `NOTIFY_REQUEST_BODIES` (2013) | 5,056 B (100 hashes, inherited count) | **Derived** — 65,494 bytes: at most `MAX_BODIES_REQUESTED` = 2,046 block hashes, as many as one cell holds (Rick, 2026-12-21) |
| `NOTIFY_NEW_BUNDLE` (2015) | — (new: `SO-D12` 4b, 2026-11-09) | The packet. A bundle relayed between queues (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, `SCS-P25`): `reference` (`BundleRef::encode`, `76 + ⌈count / 8⌉` bytes with its support bitmap) and `body` (`3,193 + 1,397 ×` set bits). The body's length grows with the count cap `⌊9·D / SEB⌋ + 1` (§7.4), and `D` is chain state with no compile-time bound, so the ingress bound is the packet and the receiver refuses any body whose length its own reference does not fix (`BundleRef::accept_body`) |
| `NOTIFY_REQUEST_BUNDLE_BODIES` (2016) | — (new) | `hash_list_request_len("hashes", 500)` = 16,020 bytes: `hashes`, prunable hashes as one POD blob. One request names at most one block's references, a section holds at most `W₂` of them (CEN-J31), and `W₂ ≤ W2_MAX_DEFENSIBLE_BLOCKS` (500) on every rule set `ArchivalParams::validate` admits; `MAX_BUNDLE_BODY_REQUEST_COUNT` is pinned to it by test |
| `NOTIFY_RESPONSE_BUNDLE_BODIES` (2017) | — (new) | The packet. `bodies`, an object array of `{hash, body}` in the order asked; a hash not held, or deferred by the byte budget, is absent. The first held body is sent whatever its size and the rest under `BODIES_RESPONSE_BYTES`, counting each body's own bytes (2014 counts its bodies as encoded). The asker accepts a body only for a hash it asked, once, at the length its reference fixes, and on hash equality; any other answer closes the session. **The asker (the switch's C3):** a node asks 2016 for a block whose section names bodies it was not sent — 2008 carries references only, and a 2014 server sends the bodies it holds — after answering what its own body store holds. The block waits, unoffered and unjudged (`shekyl-chain-sync` `runs/awaiting.rs`), bounded in count, `AWAITING_PER_SESSION` = 4 per session and `AWAITING_TOTAL` = 16 in all (a new wait past either drops the oldest), and in age, `AWAITING_AGE` = 30 s (an expired wait is dropped, not refused); all three are `Assumption`s, written down and not measured. Each waiting entry pins one block body, so the set holds at most sixteen. A session that announced the block and answers with nothing is closed (`SCS-P27`: a relayer serves the bodies of the blocks it relays); one asked because it served the block in a 2014 is not. An expired wait closes nobody: a 2017 that does not come closes its session by the link layer's reply deadline alone (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, amended 2026-12-22). A 2017 is matched to its 2016 by request id |
| `NOTIFY_STEM_TRANSACTION` (2019) | — (new, 2026-12-22) | **Derived** — `CAP_STEM_TRANSACTION` = `stem_transaction_len(TX_WEIGHT_LIMIT)`: one transaction at the weight limit in the notice's own encoding (`rust/shekyl-levin/src/payload/notifies.rs`). A pool admits no transaction over that weight and a transaction's weight is never under its size, so nothing a node may stem is refused for size. `tx`, one opaque blob. Every Dandelion++ stem travels as this command and 2002 is the fluff notice only: an arrival's kind is its command, and 2002's inherited `dandelionpp_fluff` member is deleted (Rick, 2026-12-22; `WIRE_SIZE_SYSTEM.md` `WSZ-6`). The relay's carrier sends it one window at a time, and its longest run is the windows this cap takes |

> **The block-carrying commands cannot take a static cap, and this is the
> finding, not a gap in the round.** A block's maximum weight is
> `m_current_block_cumul_weight_limit` — **dynamic, consensus-derived, and a
> function of chain state** (`src/cryptonote_core/blockchain.cpp`, `median_weight = m_current_block_cumul_weight_limit / 2` — cited with its symbol so a line drift is detectable by grep). A static number is
> therefore either **too small**, rejecting a legitimate block during a growth
> phase and partitioning the node, or **too large**, in which case it is not a
> bound. The inherited 128 MB is the second.

**Ruled: the block-carrying cap is computed from the receiver's own consensus
state**, as a fixed multiple of its current weight limit, so it tracks the chain
rather than a release.

**The formula, written out, because "a fixed multiple of the weight limit" is
not one.** A `block_complete_entry` is **not** bounded by block weight alone: it
also carries `bundle_references`, the block's section
(`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5), an array of undecoded references
capped **independently of `pruned` and of weight**: at most
`MAX_BUNDLE_REFERENCES` = `MAX_SECTION_REFERENCES` = 500 of them, `W₂`'s ruled
upper edge, refused past that at the codec on both sides
(`rust/shekyl-levin/src/payload/block.rs`). A reference is `80 + ⌈count / 8⌉
+ ⌈support count / 8⌉` bytes, and both counts are chain state (the economy
count is bounded by the count cap `⌊9·D / SEB⌋ + 1`, §7.4), so the section's
bytes, like the weight limit, are a function of the receiver's own chain
state: `section_max` = 500 × the longest reference that state admits.

> **`entry_max` = `margin` × `m_current_block_cumul_weight_limit`
> + `section_max` + KV encoding overhead.**
>
> - **2008** (one announce): `entry_max`.
> - **2004** (a batch): **the byte budget**, *not* `n × entry_max` — see the
>   correction below.

> **Corrected 2026-09-04: `entry_max`'s only consumer is 2008.** This block
> originally gave 2004 `n × entry_max`, and the ruling further down then showed
> that a cardinality-derived bound **exceeds the session packet limit** and
> replaced it with a byte budget. **Both forms were left standing**, so a reader
> could take either. The byte budget governs 2004; `n × entry_max` is retired.
>
> **Two things fall out, and the second is the one that matters to another
> lane.** The two-layer ingress/handler split **collapses**: with a byte budget
> the ingress cap is just that budget — **a static number, directly expressible
> in `fn(u32) -> u64`** — so the layering existed only to work around a
> cardinality bound that no longer exists. What survives at the handler is a
> *correctness* check (a response bigger than what we asked for is wrong), not a
> resource bound. And **`margin` is therefore needed only for the tip-adjacent
> announce path**, never for the sync horizon — which is a materially smaller
> derivation than "cover growth across an arbitrary lag".

**`margin` is the one term this round does not fix, and it is named as owed
rather than invented.** It exists to absorb the receiver being behind the tip,
so its value is a function of how fast the consensus weight limit can grow per
block — **a consensus parameter, and the consensus lane owns it.** Naming it as
a symbol with a stated job is the honest form; picking a number here would be
inventing a consensus constant from a p2p round.

> **The witness term dominates at batch size, and that is a design consequence,
> not a footnote.** At the inherited request bound of 100 blocks, the witness
> alone contributes 100 × 885,000 = **88.5 MB** — so **PWD-T6's session-established
> limit is set primarily by the attestation witness, not by block weight.** Any
> future change to `ARCHIVAL_MAX_ATTESTATION_RECORDS` moves the p2p packet
> limit with it.

> **`NOTIFY_RESPONSE_GET_OBJECTS` (2004) takes a different bound from
> `NOTIFY_NEW_COMPACT_BLOCK` (2008), because it is not a single block.** Its
> payload is `std::vector<block_complete_entry> blocks` plus a `missed_ids`
> list (`src/cryptonote_protocol/cryptonote_protocol_defs.h` lines 173–190 at ruling; the struct went with 2004 at CS-5) — a **sync batch**. A cap sized
> for one block plus a tip-lag margin either rejects legitimate multi-block
> sync responses or, if widened to fit a batch, hands the single-block announce
> path a batch-sized bound. *An earlier version of this table gave both
> commands the same disposition and would have done one or the other.*
>
> **Its resource bound is the byte budget; the requested cardinality survives
> as correctness.** `NOTIFY_REQUEST_GET_OBJECTS` (2003) carries
> `std::vector<crypto::hash> blocks`
> (`src/cryptonote_protocol/cryptonote_protocol_defs.h` lines 156–171 at ruling; the struct went with 2003 at CS-5), so the
> receiver **already knows the count it requested** — *the original form of
> this passage made that count times the per-block bound the cap; that form
> is retired by the dated correction above.* What the count still buys, at
> the handler: **a response carrying more entries than requested is wrong
> regardless of size**, and **a response to a request this node did not make
> has a requested count of zero**, which the same check rejects without a
> separate mechanism. §1's fourth check holds in its new role — the
> correctness check comes from this node's own record of what it sent, not
> from a claim in the response.

**One resource bound at ingress, one correctness check at the handler — no
longer two bounds.** `BucketReader`'s hook is `fn(u32) -> u64`
(`reader.rs`, deleted 2026-12-25 with the frame codec), command-only; with the byte
budget the ingress cap is static and needs no per-connection state, and the
requested cardinality — which does live in per-connection handler state —
survives only as a correctness rule. Nothing widens the framing seam to carry
connection state, which would push protocol policy into the framing crate
against `125-rust-architecture`. *The original two-layer split (two resource
bounds) is retired with the cardinality cap it existed to serve — the dated
correction above; what remains splits by KIND:*

| Layer | Bound | Why it fits there |
| --- | --- | --- |
| **Ingress** (`fn(u32) -> u64`) | **the byte budget** — a static value, since PWD-B3's cap for 2004 is byte-derived rather than cardinality-derived | Expressible in the existing signature *without* consensus state, and it bounds the allocation before any handler runs. *Originally stated as `CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT × entry_max`; that form is retired with the cardinality bound it came from* |
| **Handler** (per connection) | the **exact** requested cardinality | A **correctness** check — a response carrying more entries than we asked for is wrong regardless of size — and no longer a resource bound, which the ingress layer now carries alone |

**The static budget is what makes the bound safe**; the per-request check is
what makes over-delivery detectable. *An earlier version of this passage
asserted only a tight cardinality cap, which the framing seam cannot express
— it named a cap nothing could enforce at ingress — and its closing sentence
gave the tip-lag multiple a role in 2004's bound. Both are retired: `margin`
belongs to the announce path (2008) alone, per the dated correction above,
and nothing in 2004's byte budget is owed to the consensus lane — the budget's
own value is owed to sync measurements instead (FOLLOWUPS).*

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Derive from the receiver's own current weight limit × a fixed margin** | The oversize-block flooder, pre-validation | **Adopted — for the single-block announce (2008), where it is `entry_max`.** The only form that is a real bound at every chain height, and it uses state the receiver already has and the peer cannot influence — §1's fourth check, observation over claim. *Scope narrowed by the 2026-09-04 correction: 2004's batch does NOT take a cardinality multiple of this bound; it takes the byte budget of the Ruled block below* |
| A static ceiling picked to survive expected growth | The same | **Refused** — for the announce bound this table decides. It is a number that has not yet been questioned (§1's second check); it becomes wrong in one direction or the other and gives no signal when it does. *2004's byte budget (Ruled below) is static but is not this option: it is anchored at the transport's session packet limit with truncation semantics, and its value is named as owed to sync measurements — not a growth guess standing in for a per-block bound* |
| Keep 128 MB | The same | **Refused.** It is 32× the compact path's own inherited figure and bounds nothing a node would otherwise reject |

> **Two inputs this round does not have, and the ruling says so rather than
> implying a table of finished numbers.**
>
> **(a) `NOTIFY_NEW_TRANSACTIONS` (2002) has no batch bound to derive from.**
> `Zone::queue_fluff` appends every transaction to each peer's queue and
> `flush_fluff` releases the whole accumulated batch —
> `std::mem::take(&mut peer.queued)`, with no cardinality or byte cap
> (`rust/shekyl-relay/src/graph/mod.rs:565-598`, `:852-880`) — and the receive
> side checks no cardinality either. **So 2002's cap has no derivation input,
> and until one exists 2002 is not bounded below 2004.** *An earlier version of
> this table wrote "`CRYPTONOTE_MAX_TX_SIZE` × the relay batch bound" as though
> that bound existed.* Ruling it is cluster B's own work and belongs with the
> relay cadence rows (PWD-B1/PWD-B2), not here.
>
> **(b) The cardinality-derived batch bound exceeds the session packet limit,
> which contradicts PWD-T6.** The consensus weight limit **floors** at
> `2 × get_min_block_weight` = **600,000 bytes**
> (`src/cryptonote_core/blockchain.cpp` at `dev` `059aca264`; the
> median is clamped up to `full_reward_zone` at `:6150-6151` before the
> doubling at `:6153`. *Re-pinned 2026-09-21: the earlier `:6564-6567` /
> `:6543` anchors were written against a superseded tree and now land on a
> blank line and an unrelated statement — substance unchanged, citation
> refreshed.*). So even at `margin = 1`,
> `100 × (600,000 + 885,000)` = **148,500,000 bytes**, above the session
> packet limit `DEFAULT_MAX_PACKET_SIZE` = **100,000,000**
> (`rust/shekyl-levin/src/header.rs`). PWD-T6 requires the session-established
> limit to admit every legitimate message; this inverts it, so a conforming
> 2004 could be legal by cardinality and refused at ingress.

**Ruled, because the contradiction forces the shape even though it does not
fix the number: `NOTIFY_RESPONSE_GET_OBJECTS` is bounded in BYTES, not by
cardinality alone.** The responder fills a byte budget and **truncates the
batch**, leaving the requester to ask for the remainder.

> **Corrected 2026-09-04 (review finding, verified at source): the shipped
> requester does NOT already handle truncation.** An earlier version of this
> passage claimed it "already must handle" the remainder "since `missed_ids`
> exists" — but `missed_ids` is filled by the *responder*
> (`cryptonote_protocol_handler.inl:1053`) and never consumed by the response
> handler, which erases only the hashes actually delivered and **drops the
> peer whenever `m_requested_objects` is non-empty afterwards** ("returned
> not all requested objects", `:1174-1202`). A byte-budgeted responder would
> be disconnected on every truncated batch by today's code.
>
> **Continuation semantics are therefore an explicit implementation action
> riding this ruling into P2P-3** (FOLLOWUPS carries it), with two
> constraints ruled here: *(1)* the wire must distinguish
> **deferred-by-budget** from **genuinely unavailable** — `missed_ids` means
> "I do not have it" and budget truncation means "I have it and ran out of
> room"; conflating them poisons availability bookkeeping and re-request
> routing. *(2)* The not-all-returned drop is **narrowed, never deleted** —
> it is the withholding detector (a peer silently returning less than asked
> is the adversary it catches), and it must keep firing whenever a shortfall
> is not budget-marked. Deleting it to admit truncation would remove a
> load-bearing defence to fix a wire-shape problem.

A cardinality bound multiplies two
independent worst cases (every block at maximum weight *and* maximum witness
simultaneously), producing a buffer no honest exchange ever fills, and here it
produces one ingress is required to refuse.

> **The budget is chosen at or below the session packet limit, so PWD-T6's
> ordering holds by construction rather than by arithmetic that has to be
> re-checked whenever a consensus constant moves.** The budget's value is
> **owed**, with the same discipline as `margin`: it is a bandwidth/latency
> trade for initial sync, and picking it needs the sync measurements this round
> does not have.

**What this discharges — and what it does NOT, which is the correction this
round owes:**

- **PWD-T6's session-established limit** takes its *shape* from this table — the
  maximum over it, which is `NOTIFY_RESPONSE_GET_OBJECTS`'s byte budget and
  **not** the single-block bound a reader would take from the more visible row.
  **Its value is not discharged**: the budget is owed, and 2002 is unbounded
  until (a) above is ruled, so "2004 is the maximum" is a claim about shape,
  not yet a proven ordering.
- **PWC-A2** (bucket header length field) is **not** sized by this round. It
  must express 2004's byte budget, and that budget does not have a value yet.
  *An earlier version of this bullet declared it sized; that was premature, and
  premature-clear is the more expensive direction — nobody re-checks a gate
  that says it is closed.*
- **PWD-T7** needs no classification from this table: the protocol has no
  compressor (rejected 2026-10-19), so there is no route into one to gate.

**Conceded, and it is a real cost.** A dynamic cap means two nodes at different
heights admit different maxima, so a node far behind the tip rejects a block a
synced node accepts. **That is correct behaviour** — it will fetch the
intervening chain first — but it makes "the limit" a per-node quantity rather
than a protocol constant, which every implementation must reproduce identically
or interoperate poorly.

**Falsifier.** **Reopen if a legitimate block is ever rejected by the derived
cap at any reachable chain state** — the same falsifier PWD-T6 carries, now
with a computable subject rather than a static number to compare against.

### Cluster B first sub-round disposition — the census rows this sub-round accounts for

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-C7 (`get_max_bytes` unknown-command fallthrough to `size_t::max`) | **Ruled** — rejected at ingress, not defaulted | PWD-B3a, PWD-B3 |
| PWC-C3 (two block-propagation paths) | **Ruled** — 2001 deleted, 2008 is the sole path | PWD-B6 |
| PWC-A6 (codec round-trips unknown flag bits) | **Ruled** — the policy is set here; PWD-B4 places the check | PWD-B3a |
| PWC-A6a (no relay carries unknown bits today) | **Absorbed** | PWD-B3a (it is the reason the change is safe now) |

**Sum check: 3 ruled + 1 absorbed + 0 deferred = 4 rows.** ✅

> **UPDATE 2026-09-10 — PWD-B5 / PWC-A7.** B5 was dispatched and never sat in
> a sub-round. It is ruled and implemented in the same PR as this note:
> `return_code` is deleted. PWC-A7 leaves the remain list below; the
> historical 4-row sum of this sub-round is unchanged.

**Running total as of cluster B's first sub-round — historical:** **22 of 46**
bucket-4 rows dispositioned — cluster I's 10 + cluster T's 8 + this
sub-round's 4. **The authoritative total is at the end of the most recent
sub-round**; only one is ever current. **24 rows remain**, all in cluster B's later sub-rounds:
`PWC-A7`, `PWC-B1`, `PWC-B2`, `PWC-B4`, `PWC-B5`, `PWC-B6`, `PWC-B7`,
`PWC-C1`, `PWC-C5`, `PWC-C6`, `PWC-C8`, `PWC-E1`, `PWC-E2`, `PWC-E3`,
`PWC-E4`, `PWC-E4a`, `PWC-E5`, `PWC-E7`, `PWC-E8`, `PWC-E9`, `PWC-E11`,
`PWC-E13`, `PWC-E14`, `PWC-F4`.

> **Every id is spelled in full deliberately.** A bare `B1` in this document
> reads as **PWD-B1**, a decision id, not `PWC-B1`, a census row — two live
> families whose short forms collide. An enumeration exists to be checked
> mechanically, and an ambiguous id cannot be.

## 3.7 Cluster B, second sub-round — cadence, rate, and the batch nobody bounded

**Three decisions: PWD-B1, PWD-B2, and PWD-B12 (minted here).** The
validation surface is **connection cadence and rate** (rule 119). It goes second
because **PWD-B12 is what PWC-A2 is re-blocked on**: PWD-B3 ruled the header
field must express the largest value the command table can produce, and
`NOTIFY_NEW_TRANSACTIONS` had no bound at all when this round opened
(2026-09-04), so no maximum existed to size to. *As of 2026-11-20 it has one:
PWD-B12's release bound, 1 000 044 bytes.*

> **A premise this round had to correct before costing anything.** Earlier
> grounding recorded *"no jitter anywhere"*. That is true of the **node-server
> idle makers** and false of the tree: the relay layer draws fluff delays from
> `FluffScheduler::memoryless()` — deliberately memoryless rather than the
> inherited Poisson, which was the F-4 defect — and jitters the noise cadence
> as `min + U(0, jitter)` (in `rust/shekyl-relay/src/graph/mod.rs`; that
> cadence was deleted with the cover carrier, 2026-12-31). **So this round is not introducing randomised timing to a tree that
> has none; it is asking why one layer has it and the layer above does not.**

### PWD-B12 — the fluff batch is unbounded, and the census could not see it — RULED; release bound IMPLEMENTED 2026-11-20 (1 000 044 bytes); held bound NOT IMPLEMENTED (blocked on PWD-B1)

**RULED. Minted here rather than routed**, because "cluster B owns it" is not
an owner if no row names it (rule 22).

**As built (2026-11-20). The ruling below is two bounds; one is built.**

- **Release bound: IMPLEMENTED 2026-11-20.** A flush releases at most
  `CAP_NEW_TRANSACTIONS` = **1 000 044 bytes** to a peer. The figure is derived,
  not chosen: the encoded size of a `NOTIFY_NEW_TRANSACTIONS` that carries one
  transaction of `MAX_TX_SIZE` (1 000 000 bytes, `rust/shekyl-wire/src/transaction.rs`)
  as a stem. That is 1 000 000 of transaction, 4 of its length varint, and 40
  of envelope: 9 storage header, 1 member count, 4 for the empty padding
  member, 6 for the `txs` key, tag and count, 20 for the flag member a stem
  writes. So a notice of one transaction always fits and nothing a node may
  relay is refused for size. The constant and the size count
  (`NewTransactionsSize`) live in `rust/shekyl-levin/src/payload/notifies.rs`,
  tied to `MAX_TX_SIZE` by compile-time checks and to the encoder by
  `rust/shekyl-levin/tests/new_transactions_bound.rs`. The sender
  (`Relay::flush_fluff`, `rust/shekyl-relay/src/graph/mod.rs`) takes whole
  transactions from the front of the queue, in arrival order, while the notice
  stays within the cap, and always at least one; a peer that keeps a remainder
  draws a fresh deadline from the fluff scheduler, so the remainder leaves on a
  later flush with no arrival needed. The receiver's cap for 2002 is the same
  constant (`Command::payload_cap`, `rust/shekyl-levin/src/ingress.rs`).
- **Held bound: NOT IMPLEMENTED (as of 2026-11-20). Blocked on PWD-B1.** A
  byte cap on what a zone holds, with admission refused at the source, is a
  bound only if the source pays for what it sends. PWD-B1's per-connection
  token bucket is not implemented (§0.5, B1 row), so a
  `NOTIFY_NEW_TRANSACTIONS` still spends no token. Until B1 charges notify
  dispatch, `peer.queued` is unbounded as it was: the release bound limits what
  leaves a queue, not what it holds. The row is in `docs/FOLLOWUPS.md`.
- **Fragment trains: IMPLEMENTED 2026-11-20.** The same holding, on the
  receive side: an unfinished fragment train could hold the packet limit. The
  reader (`rust/shekyl-levin/src/reader.rs`) judges a train's inner header
  when its last byte arrives, refuses an inner length over its command's cap
  there, refuses a fragment that does not end the train and would leave the
  whole inner message buffered, copies the last fragment only as far as the
  inner message's end, and refuses an inner message that is not a request or a
  response. The reassembly buffer never holds more than one inner message its
  command admits. Each refusal has its own error and its own close
  cause (`InnerMessageOversize`, `FragmentTrainOverrun`,
  `InnerMessageNotDispatch`; `P2P_TRANSPORT_LAYER.md` D12).
  **Retired 2026-12-22:** a session reads the link layer's cells and no
  fragment train, so these three causes and the class rule below close
  nothing. The reader is deleted (2026-12-25, `WSZ-8` step 3) (`P2P_TRANSPORT_LAYER.md` D12, amended 2026-12-22;
  `DAEMON_RELAY_PRIVACY.md` §42.6).
- **The noise / fragment class: IMPLEMENTED 2026-11-21 (Rick's ruling of
  2026-11-20).** A bucket with neither the request nor the response flag is a
  dummy or a piece of a transaction notice, and nothing else. One such bucket
  claims at most `CAP_NOISE_CLASS`, a transaction notice and its inner header
  (`CAP_NEW_TRANSACTIONS` + 29 = 1 000 073 bytes), where PWD-B3a's class rule
  left it at the packet limit. A train whose inner header names any command
  other than the transaction notice is refused when that header is read, with
  its own error and close cause (`InnerMessageNotTransactionNotice`, 23). No
  path of the ingress check answers "unlimited" any more. **This is the
  interim bound:** the link layer ruled in the wire size system round (`WSZ-`; Rick,
  2026-11-21; its record is not yet in this repository) replaces Levin's
  fragment code. **Not bounded by this:** the unfinished
  bytes a node holds across all its sessions together (`WSZ-4` closes that;
  the row is in `docs/FOLLOWUPS.md`).

*The description that follows is the tree as ruled on 2026-09-04, at this
document's pin; the release it describes is the one the bound above replaced.*
`Zone::queue_fluff` appends **every** transaction to each peer's queue, and
`flush_fluff` releases the whole accumulation — `std::mem::take(&mut
peer.queued)` — with no cardinality or byte cap
(`rust/shekyl-relay/src/graph/mod.rs:565-598`, `:852-880`, at the pin). The
receive side checks no cardinality either.

> **Why no census row covers it, which is a finding about the instrument.**
> P2P-1's frontier was **the p2p wire and the connection management around
> it**. `queue_fluff`/`flush_fluff` are *relay-layer* code that decides what
> goes on that wire, so the bound sat one layer outside the enumeration — and
> a census cannot report the absence of something outside its own frontier.
> **This does not add a 47th row**: the completion gate stays at the census's
> 46, and this decision is recorded as reaching past it.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Bound the batch in bytes at release, and emit the remainder in the next flush** | The pool-flooder, who makes a victim emit one enormous `NOTIFY_NEW_TRANSACTIONS` — and the path observer, for whom an unbounded batch is a size signal proportional to arrival rate | **Adopted.** A byte bound is what PWD-B3's cap needs as its input, and splitting across flushes costs latency rather than correctness. **Bytes, not count**, for the same reason PWD-B3 rejected cardinality: transactions vary in size, so a count bounds nothing |
| Bound by transaction count | The same | **Refused, but not because it bounds nothing.** `CRYPTONOTE_MAX_TX_SIZE` is 1 MB, so `n` transactions admit at most `n` MB — a **finite** bound, just a loose one that varies by a factor of thousands with the traffic mix. Bytes are adopted because they are **tighter and a direct input to PWD-B3's cap**, not because count is unbounded. *An earlier version of this cell said the bound would be nominal, which overstates the refused option — §1's sixth check, pointed at an alternative instead of at the adopted rule.* |
| Leave unbounded; the packet limit catches it | The same | **Refused.** That is the fallback PWD-B3a already refused one surface over: a framing bound is not a statement about what the message is, and here it would make the *relay's* behaviour depend on a *framing* constant it never reads |

**Bounding the release does not bound the queue, and the ruling has to say
both.** `peer.queued` is a bare `VecDeque<TxBlob>`: `queue_fluff` extends it
(`rust/shekyl-relay/src/graph/mod.rs:597`) and `flush_fluff` empties it
(`:868`), with **no bound at either end**. If transactions arrive faster than
one capped batch per flush interval, the remainder simply accumulates — **once
per destination peer** — so a release-side cap alone converts the flooder's
attack from an oversized message into memory exhaustion, which is worse
because it is invisible on the wire.

> **So PWD-B12 is two bounds, not one: a byte cap on what a flush *releases*,
> and a byte cap on what a zone *holds*, with admission refused at the second.**

**Admission is refused at the source, not at the destination queue**, and that
placement is the whole point. `queue_fluff` fans one arrival out to every
destination, so a single flooding source fills *N* queues; dropping at the
destination discards transactions that other peers may never see, while
refusing admission pushes the cost back onto the connection that caused it —
where **PWD-B1's token bucket charges it** — which is true only because PWD-B1
covers the **notify** dispatch surface as well as the invoke one. *An earlier
version of this row asserted that composition while PWD-B1 was scoped to the
four node-server invoke routes; `NOTIFY_NEW_TRANSACTIONS` does not enter
through any of them, so a peer could have filled this queue without spending a
single token.* With B1 corrected, the two rows compose: B1 makes the flood
expensive per connection, B12 makes it bounded in memory.

**Conceded.** A bounded batch means a burst of transactions takes more than one
flush to propagate, which slightly lengthens the tail of propagation under
load. Refused admission is a real loss — a transaction this node never queued
is one it never relays — but it is bounded, attributable to the connection that
caused it, and preferable to unbounded growth that degrades the whole node. **That is the correct direction for D++ anyway** — the fluff delay is
already memoryless, so an extra flush is drawn from the same distribution
rather than adding a new observable.

**Falsifier.** **Reopen if the batch bound is reached during normal operation
at the design transaction rate** — that would mean the bound is shaping
ordinary traffic rather than catching a flood, and its value is wrong.

**Reopening criterion for the bound as built (2026-11-20): reopen if the cap,
1 000 044 bytes, is reached in normal operation at the design rate.** Not
tested by the change that built it. A measurement run's high-load segments
show how large flush batches get at that rate; a flush that fills the cap
there, with no flood in progress, is the observation that reopens this row.

> **This is the input PWC-A2 needs.** With it, `NOTIFY_NEW_TRANSACTIONS` has a
> derivable cap and the "largest value the table can produce" question becomes
> answerable. **The 2002 value exists as of 2026-11-20: 1 000 044 bytes.**
> `margin` and the response byte budget are still owed, in the FOLLOWUPS item
> PWD-B3 re-opened.

### PWD-B1 — rate limiting: adopted, and it is the mechanism PWD-T5 routed here

**UPDATE 2026-11-05 (the p2p remnant cutover).** The four invoke entry
points this row names, and the handler files that held them, are deleted.
Every command enters through `shekyl-p2p-session`'s dispatch table, and the
part of this row that is about *who may send what, when* is held there by
type: no command but a 1001 request before the handshake (`Established`
has no constructor an owner can reach), one 1002 outstanding per session,
one unread frame per session (`SESSION_QUEUE_DEPTH = 1`). The per-connection
token bucket on known commands after the handshake is still owed; its one
surface is now the dispatch `match`, so the frontier below (four handlers,
nine notify entries) no longer describes where it would go. §0.5 carries
the PARTIAL status. The text that follows is the ruling as made, at its pin.

**RULED.** PWC-E2 records the absence against an enumerated frontier: **no
token bucket, no per-peer counter, no minimum interval** guards any of the four
invoke entry points — `handle_get_support_flags`, `handle_timed_sync`,
`handle_handshake`, `handle_ping` (`src/p2p/net_node.inl` lines 2170, 2646,
`:2695`, `:2794` **as of this round's pin**; PWC-E2 cites the same four at the
line numbers its own pin had, and the handlers are named here so the next
drift is greppable rather than silent).

**Two earlier rows routed their adaptive-adversary case here, and this row
carries only half of it — which is stated rather than glossed.** PWD-T5
conceded that a publicly-derivable prefix cannot impose attacker work and sent
adaptive exhaustion to PWD-B1/PWD-B9; PWD-B3a rejected unknown commands but an
adversary may send *known* ones at any rate.

> **PWD-B3a's half is carried here. PWD-T5's is not, because it is a different
> phase.** T5's flooder prepends the correct eight bytes and reaches "the same
> buffering and KEM path" — **before channel established, and therefore
> before any of the four invoke entry points this bucket sits on.** A
> post-transport rate limit cannot bound a pre-transport cost.

**What does bound the state before channel established, and what does not —
and the first version of this paragraph named the wrong mechanism, in the wrong
direction.** PWD-T6 caps the allowance before channel established at exactly
one flight (1224/1160 B), so the *per-connection* buffer is bounded and small.

> **The decapsulation is forced by an *inbound* connection, so the bound that
> matters is the inbound one — and that is PWC-E11, not PWD-B9.** PWD-B9 is
> **outbound slot diversity** (`P2P_2_DISPATCH_BRIEF.md:502`), which says
> nothing about connections a peer opens *to us*. The inbound cap is
> `has_too_many_connections` (`net_node.inl:3089` **at this round's pin**; deleted since; PWC-E11 cites `:3083-3105` from its own, and the symbol is named here so the drift is greppable), which filters
> on `cntxt.m_is_income` — and **returns permit for every non-public zone**, so
> **on Tor there is no inbound per-host cap at all.**

**So two gaps, not one.** Even on clearnet, a per-host *concurrency* cap does
not bound **churn** — connect, force one decapsulation, disconnect, repeat —
and on anonymity zones there is no per-host bound of either kind. That is
precisely PWD-T5's adversary, and neither PWD-T6 nor PWC-E11 reaches it.

> **Given its own owner rather than folded into PWD-B9.** Widening B9 informally
> would leave the brief, the index and this document disagreeing about what B9
> means, and a row that means different things in different documents is worse
> than a missing row. Queued in FOLLOWUPS as **connection admission rate before
> channel established**,
> citing PWC-E11 for the current state — with the anonymity-zone gap named,
> because a cap that exempts Tor is the kind of "bound" that reads as one
> without being one.

> **Open, and it is *unruled* rather than blocked** — no decision waits on
> another, so nothing licenses deferring it beyond this sub-round's surface.
> Recorded in FOLLOWUPS with PWC-E11 as the current state and the
> anonymity-zone exemption named.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Per-connection token bucket charged at *every* dispatch — invoke and notify alike — before the request is decoded** | The adaptive flooder who sends well-formed, correctly-prefixed, known-command messages faster than they can be serviced — **and the one who sends malformed ones** | **Adopted.** It is the only mechanism here that imposes *cost* on the attacker rather than merely classifying it, which is what PWD-T5 could not do. Per-connection, so it needs no identity (PW-19a) |
| The same bucket, charged inside the handlers | The same | **Refused — it would not have bounded the work.** See the placement rule below |
| Global rate limit across all peers | The same | **Refused.** One peer's flood then throttles every honest peer — the attacker buys a shared outage with one connection |
| Rely on per-host connection caps | The same | **Refused as a substitute, and the cap is not PWD-B9's.** The inbound cap is **PWC-E11** (`has_too_many_connections`, public zone only); **PWD-B9 is outbound slot diversity** and does not face this adversary at all. Even taking E11 at its best, a *concurrency* cap says nothing about the **rate** on a connection a host is entitled to. *An earlier version of this cell named B9, contradicting the corrected paragraph above and making B9 mean two things in one document.* |

**Conceded.** A token bucket adds per-connection state, and a peer that is
merely fast — a well-connected node during a burst — is throttled the same as
an attacker.

> **The charge happens at dispatch, before decoding, and the placement is
> load-bearing rather than an implementation note.**

`HANDLE_INVOKE_T2` tests `COMMAND::ID == command` and then calls
`buff_to_t_adapter`, which runs `strg.load_from_binary(in_buff, …)` **and**
`in_struct.load(strg)` *before* it invokes the handler
(`contrib/epee/include/storages/levin_abstract_invoke2.h:250-252`, `:152-171`).
A bucket charged inside `handle_timed_sync` and its siblings would therefore
leave **two** things unmetered:

- **the portable-storage parse itself**, which is the expensive part of
  servicing a flood and happens before any handler runs;
- **every malformed request**, which returns `-1` from the adapter and **never
  reaches a handler at all** — so an attacker who sends deliberate garbage pays
  nothing against the bucket while still making the victim parse it.

**The command id is already in hand at dispatch**, which is what makes the fix
free: the same `COMMAND::ID == command` test that selects the handler can
charge the bucket first. *An earlier version of this row placed the bucket on
"the four invoke entry points", meaning the handlers — bounding the cheap half
and calling it resource exhaustion protection.*

> **And the surface is *every* dispatch, not the four p2p invokes.** `HANDLE_NOTIFY_T2`
> is structurally the same macro — `is_notify && NOTIFY::ID == command`, then
> the same `buff_to_t_adapter`
> (`contrib/epee/include/storages/levin_abstract_invoke2.h:269-271` at `dev`
> `059aca264`; *re-pinned 2026-09-21 from `:259-261`, which now lands on the
> `HANDLE_INVOKE2` macro two definitions earlier*) — so the
> command id is known at exactly the same point and the parse happens in
> exactly the same place.

**Scoping the bucket to the four invoke routes would have left the entire
cryptonote command family unmetered** — all nine `HANDLE_NOTIFY_T2` entries
(lines 94 to 102 of `src/cryptonote_protocol/cryptonote_protocol_handler.h` at `e8838b0095`), which carry
the blocks and the transaction batches, i.e. **the large payloads and the
flood vector PWD-B12 exists to bound.** *A second earlier version made that
mistake, and it is the same one twice: naming the surface I had been reading
rather than the surface the property needs.*

**Four parameters are owed, not one, because a bucket is not defined by its
refill rate.** Two conforming implementations given only a rate would diverge
on burst tolerance and on what a throttled peer experiences:

| Owed | Why it cannot be left to the implementer |
| --- | --- |
| **Refill rate** | the honest/attacker boundary; too tight and sync stalls, too loose and it is decoration |
| **Capacity, and the initial fill** | capacity *is* the burst allowance; a full-at-connect bucket and an empty one differ sharply for a peer that opens and immediately syncs |
| **Token cost per command** | a Levin handshake and a timed-sync are not the same work — a flat cost prices the cheap one like the expensive one, and an attacker picks whichever is mispriced. **Charged on the command id at dispatch**, which is the only point where the id is known and no work has been done yet |
| **Action on exhaustion** | throttle, or drop the connection? The two produce **different wire-observable behaviour**, so leaving it open means peers disagree about whether a slow peer is a hostile one |

**Falsifier.** **Reopen if honest initial sync ever exhausts the bucket** —
concrete, observable at the sync path, and the failure that would mean the rate
was chosen against the wrong traffic.

#### On Windows there is no bound for this to be a refinement of — measured on a live daemon, 2026-10-06

Everywhere else B1 is hardening on top of a derived safety bound. On Windows
it is the **only** inbound bound available, which makes it an **addition to the
p2p Rust migration rather than a transfer**: there is no C++ mechanism to port,
so a slice that moves the stack faithfully still lands Windows unbounded.

**Three absences, not one.** A Windows node today is bounded by nothing:

| route | state |
| --- | --- |
| by count | `InboundCeiling` resolves `NoPerProcessLimit` — no per-process descriptor quantity exists to read (200,000 sockets opened in one process, no refusal; the loop stopped at the harness's array cap). An unset `--in-peers` is `UINT32_MAX` in `set_max_in_peers`, so the derived ceiling is the only automatic bound and there is no default beneath it. |
| by source address | PWD-I7's per-host cap deleted 2026-09-22. |
| by rate | **this row**, ruled and unbuilt. |

**The warning that reports it does not reach an operator, and it no longer
names the consequence.** Both measured on `shekyld` built from `e0fb3eaa8`
(MSVC on a Windows 11 client SKU, Ninja rather than CI's `Visual Studio 18
2026` generator, which CMake 3.31.6 does not carry), run `--offline` at three
log settings:

| run | reached p2p init | WARN lines | ceiling warning |
| --- | --- | --- | --- |
| default (no `--log-level`) | yes | 3 | **absent** |
| `--log-level 1` | yes | 4 | present |
| `--log-level "*:WARNING,global:INFO,net.p2p:WARNING"` | yes | 4 | present |

`net_node.inl` logs under `net.p2p`, and level 0's default category set is
`*:WARNING` with `net.p2p` explicitly carved down to `FATAL`
(`contrib/epee/src/mlog.cpp` at `ac3836de90` (line 127)) — so the message is filtered three levels
below where it is emitted. `daemon` and `blockchain::db::lmdb` WARNs print at
default in the same run, so WARN is not globally off; the carve-out is
specific. It predates this use and is still right for suppressing
per-connection `net.p2p` chatter — startup operator guidance sharing that
category is the defect, so the remedy is the message's category, not the level.

The arm selected is still `NO_PER_PROCESS_LIMIT` after the connector rework,
so `001f9e957` moving enforcement to the Rust admission table did not change
which arm Windows takes.

**And the wording was softened a day after it was deliberately strengthened.**
`82b275f71` added *“this node will accept inbound peers without limit”*
on 2026-09-22; `0f2c37d58` removed it on 2026-09-23 during the Rust-decision
refactor, leaving *“the inbound ceiling is unbounded”*. The softening
was not argued, and the original reasoning stands: *unbounded* reads as
generous rather than as absent to anyone without this history.

**Why this is recorded here rather than fixed.** Both remedies — restoring
the clause, and moving the message to `global` — are changes to C++ the
migration is replacing, which `RULE_20_RUST_VS_CPP` makes the exception
rather than the default. The bound itself is this row's, in Rust.


### PWD-B2 — jitter, and the discriminator is observability

**UPDATE 2026-11-05 (the p2p remnant cutover): IMPLEMENTED.** The one
observable cadence, timed sync, is a per-session draw in
`shekyl-p2p-session` (`timing.rs`): `min + U(0, jitter)`, re-drawn only
when that session's own 1002 fires, `0` a valid draw, exactly the shape
ruled below. The constants are `TIMED_SYNC_MIN = 45 s` and
`TIMED_SYNC_JITTER = 30 s`, mean 60 s as this row requires; the split is
`P2P_3_REMNANT_CUTOVER_BRIEF.md` §7.6's `Assumption` (F2), posed for Rick's
ruling, not derived here. The shared idle makers this row contrasted with
are deleted with the C++ host. The text that follows is the ruling as
made, at its pin.

**RULED.** The five node-server idle makers are fixed-interval
(`src/p2p/net_node.h` lines 444 to 446 (at the pin); five at this round's pin, three since PR-3 deleted the connections maker, the gray housekeeping and the peerlist store, 2026-10-13) and the three protocol-handler timers likewise
(PWC-E4).

> **Ruled: a cadence a *path* observer can correlate across connections
> gets an independently drawn per-connection deadline; a cadence that is purely
> local scheduling stays a single fixed timer.**

**"Jitter the timer" would not have bought the property, and the distinction is
the whole ruling.** Timed-sync is driven by *one* shared idle maker that walks
every session-established connection. Randomising **when that timer fires** still sends
to every connection **simultaneously** — an observer sees N connections light up
at the same instant, which is *perfect* cross-connection correlation with a
randomised offset. The fix is not a jittered shared timer; it is **per-connection
deadlines, drawn independently**.

> **And the re-draw discipline comes with it, because the relay lane already
> paid for getting it wrong.** `NoiseSchedule` keeps one deadline per channel,
> **each drawn once and re-drawn only when *that* channel fires**; a foreign
> wake must leave every other entry untouched, because re-drawing on a foreign
> wake resamples `min + U(0, jitter)` and keeps the minimum, **biasing the
> effective interval short** — "a privacy defect no count assertion and no
> goodness-of-fit grade can see" (`rust/shekyl-relay/src/graph/mod.rs:223-228`).
> **PWD-B2 adopts that rule verbatim**: a connection's deadline is re-drawn
> only when that connection's own sync fires.

**Timed-sync (60 s, to every session-established connection at once) is the case that
matters.** A fixed network-wide period means every node's timed-sync traffic is
phase-locked to its own start time, and an observer watching two connections
can test whether they belong to the same node by comparing phase. **That is an
identity signal reconstructed from timing** — precisely the class PWD-I1 spent
the identity cluster removing from the wire, and it would survive the field's
deletion.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Per-connection independently drawn deadlines for the observable cadences; purely local timers stay a single fixed timer** | The path observer correlating two connections by phase | **Adopted.** It targets the cadences that produce a cross-connection observable and leaves the ones that do not, so the change is small and each part is justified by its own adversary |
| Jitter the existing **shared** timer | The same | **Refused — it does not buy the property.** One timer walking every connection still sends to all of them at the same instant; the offset moves and the correlation does not |
| Jitter everything on a timer | The same | **Refused.** The idle-peer kick and the standby check produce no cross-connection signal; jittering them buys nothing and makes every timing test in the tree probabilistic |
| Leave all fixed | The same | **Refused.** It preserves a correlation the identity cluster just paid to remove — the wire field goes and the timing tell stays |

**Conceded — and it is the reason this row is small.** Jitter reduces phase
correlation; it does not eliminate traffic analysis, and against an observer
who watches long enough the *mean* is still a fingerprint. **The claim is
narrow deliberately** (§1's sixth check): this is not an anonymity mechanism,
it is the removal of one cheap correlation.

**The mechanism is not invented here — but "the relay lane's mechanism" is
two mechanisms, and the row has to say which.** That lane draws **memoryless**
delays for *fluff* and **bounded-uniform** `min + U(0, jitter)` for the *noise
cadence*, and they are not interchangeable.

> **Adopted: the bounded-uniform form, `min + U(0, jitter)` — the
> `NoiseCadence` *shape*, explicitly not its shipped values.**

**Bounded, not memoryless, and the reason is liveness rather than taste.**
Timed-sync is how a node learns it has fallen behind; an exponential draw is
unbounded above, so a node could go arbitrarily long without one. Fluff can
afford that — memorylessness is exactly what defeats timing inference on
propagation — but a liveness cadence cannot.

> **The window is derived under a fixed constraint: the mean stays at
> `P2P_DEFAULT_HANDSHAKE_INTERVAL` (60 s).** This row buys decorrelation, not a
> load change, and preserving the mean is what keeps the two separable.

**The distribution is uniform, and the criterion is maximum entropy on a
bounded support — not that uniform is uniquely unbiased.** Two conditions
select it, in order:

1. **Bounded support**, from the liveness argument above: an unbounded family
   can delay a sync arbitrarily, and timed-sync is how a node learns it has
   fallen behind.
2. **Maximum entropy given that support.** Among bounded families with the same
   mean, the uniform is the one an observer learns least from per observation;
   a triangular or otherwise peaked draw has the same mean and a *recoverable
   shape*, so repeated observation converges on it faster.

> **The claim is that narrow deliberately.** Uniform is not shapeless — bounded
> support is itself a recognisable signature — and an earlier version of this
> row said "any other family biases the interval", which is not true of a
> bounded symmetric family at the same mean. §1's sixth check, on the row's own
> adopted option.

**What *is* unconditional is that the specified draw must not be distorted.**
Truncating it, re-rolling a value, or resampling on a foreign event all change
the distribution actually realised, and that change is a pattern even when the
family was chosen correctly. The relay lane records the cost when it happens by
accident, in the CV-3 note above: resampling on a foreign wake and keeping the
minimum biases the effective interval short, "a privacy defect no count
assertion and no goodness-of-fit grade can see".

> **`0` is a valid draw from `U(0, jitter)`, and must not be excluded.**
> Rejecting or re-rolling a zero truncates the distribution, which is exactly
> the bias flatness exists to remove — and it would be a live defect, since a
> conformance test asserting "a deadline is never exactly `min`" would both fail
> at random and, if an implementation were written to satisfy it, introduce the
> pattern.

**So the conformance condition is on the *window parameter*, never on an
individual draw**, and an earlier version of this row confused the two — it
required a "non-zero window" on the grounds that `jitter = 0` preserves the
fixed phase. **That was wrong, and it mis-stated this row's own mechanism.**
What removes the cross-connection correlation is the **per-connection
independent draw**: two connections established at different moments have
unrelated phases *whatever* the window is, because each deadline is set from
its own connection's clock and not from a shared timer.

> **What the window buys is narrower and more specific: it decorrelates
> connections established at nearly the same moment.** That is the common case
> rather than a corner one — `m_connections_maker_interval` runs every second
> (`net_node.h:619` at this round's pin; the C++ connections maker is deleted, 2026-10-13), so a node coming up opens several outbound
> connections in a tight cluster, and with a degenerate window they would tick
> together for the life of those connections.

**The `min`/`jitter` split is owed**, derived against that clustering rather
than against an abstract "non-zero" requirement — the trade is worst-case
staleness against how much establishment-time spread the window has to cover.

> **Copying `NoiseCadence::shipped()` would be the wrong reading and is
> refused explicitly:** it is `3.333 s + U[0, 3.334 s]`, a mean of **5 s**
> (`rust/shekyl-relay-privacy/src/schedule.rs:741-753`), which would change
> timed-sync's frequency by 12× while claiming to change only its phase.

**Falsifier — and "stays distinguishable" is not one, so it is made concrete
here.** A reopening criterion a reader cannot recognise is the shape §0
forbids, and the owed `min`/`jitter` split cannot be derived against an
undefined target.

> **Metric: the pairwise circular correlation of send phases, taken over the
> emission times of two connections of the same node, tested against the
> uniform null.** Reopen if that correlation is distinguishable from the null
> at the sample budget a path observer plausibly has.

**The threshold and the sample budget are owed together with the `min`/`jitter`
split, in one item and not two**, because they are one measurement: the window
is chosen so the correlation falls below the threshold, so neither number can
be picked without the other. Run on the Q12-D6a rig, whose establishment-time
clustering (`m_connections_maker_interval`, 1 s) is the condition the window
has to cover.

### Cluster B second sub-round disposition

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-E2 (no rate limit on the invoke entry points) | **Ruled** — per-connection token bucket | PWD-B1 |
| PWC-E1 (timed-sync fixed 60 s, no jitter) | **Ruled** — jittered; it is the observable case | PWD-B2 |
| PWC-E3 (five fixed, unjittered idle timers) | **Ruled** — jittered where observable | PWD-B2 |
| PWC-E4 (three protocol-handler timers, fixed) | **Ruled** — left fixed; no cross-connection observable | PWD-B2 |

**Sum check: 4 ruled + 0 absorbed + 0 deferred = 4 rows.** ✅

**Running total as of cluster B's second sub-round — historical:** **26 of 46**
bucket-4 rows dispositioned — cluster I's 10 + cluster T's 8 + sub-round 1's 4
+ this sub-round's 4. **20 rows remain**, all in cluster B: `PWC-A7`,
`PWC-B1`, `PWC-B2`, `PWC-B4`, `PWC-B5`, `PWC-B6`, `PWC-B7`, `PWC-C1`,
`PWC-C5`, `PWC-C6`, `PWC-C8`, `PWC-E4a`, `PWC-E5`, `PWC-E7`, `PWC-E8`,
`PWC-E9`, `PWC-E11`, `PWC-E13`, `PWC-E14`, `PWC-F4`.

## 3.8 Cluster B, third sub-round — drop semantics, and one dead timer

**Two decisions: PWD-B7 and PWD-B8.** The validation surface is **what we do to
a peer whose message we reject** — distinct from *whether we accept the
message*, which is the consensus lane's. That boundary was confirmed by
steering before this round drafted, and it is what keeps a p2p ruling out of
mempool acceptance.

> **Scope line, stated because the subject lives in `tx_pool.cpp`.** This round
> rules the **p2p consequence** only. It does **not** re-rule the acceptance
> rules, and it does **not** touch `kept_by_block`'s input-check tolerance —
> `add_tx` inserts transactions whose input check failed with
> `fcmp_verified = 0` (`src/cryptonote_core/blockchain.cpp`), contained by
> **CEN-M8's hash-gated skip**, which is cited here as already-decided and
> reasoned about nowhere.

### PWD-B7 — a rejection justifies a drop only when it is attributable to the sender

**RULED.** Today the answer is a **list** of four conditions that set
`tvc.m_no_drop_offense`; nothing states the principle behind it, which is why
nobody can tell whether a *fifth* condition belongs in it.

> **Ruled: drop the peer only when the rejection is *attributable to the
> sender's choice*. That requires two things together — the rejection must
> describe the INPUT rather than our own state, *and* the rule it fails must be
> UNIVERSAL rather than local policy.**

**Both conjuncts are load-bearing, and each catches two of the four sites.**
Steering's form of the test — *does the rejection describe the input, the
sender, or our own state?* — disqualifies the first pair. It does **not**
disqualify the second, which is why the universality conjunct is not
decoration:

| Site | What the rejection describes | Universal? | Verdict |
| --- | --- | --- | --- |
| **`:257` fee too low** | **Our own state.** The floor is computed by **`get_current_fee_per_byte`** (`src/cryptonote_core/blockchain.cpp`) from `m_current_block_cumul_weight_limit`, `m_db->height()`, `get_block_already_generated_coins(height-1)` and `m_long_term_effective_median_block_weight` — **our chain, at our height** — and `check_fee` (`:4388`) only compares against it | No — **CEN-M3 records there is no consensus fee floor**; it is relay-tier | **No drop.** A peer relaying below *our* floor may be entirely honest on a different valid policy |
| **`:291` double-spend** | **Our own state.** `have_tx_keyimges_as_spent` takes `m_transactions_lock` **and** `m_blockchain` and tests against our pool and chain (`src/cryptonote_core/tx_pool.cpp`) | No — node-local and **reorg-dependent**; our own view changes underneath us | **No drop.** A tx conflicting in our view can be fine in theirs |
| **`:267` oversized `tx_extra`** | **The input** — `tx.extra.size()` against a compile-time constant | **No.** The `!kept_by_block` gate says so outright: the same transaction is acceptable inside a block, so this is relay policy | **No drop.** Dropping here punishes configuration divergence |
| **`:276` non-zero `unlock_time`** | **The input** — `tx.unlock_time` | **No**, for the same reason and by the same gate | **No drop** |

**So all four are correctly no-drop, and the two pairs are correct for
*different* reasons.** A round that applied only the state-versus-input test
would have marked `:267` and `:276` as droppable and fractured the network
along policy lines — every node running a slightly different `tx_extra` limit
severing its neighbours.

**The droppable class exists and is implemented by omission.** Malformed,
unparseable and structurally invalid transactions **never set the flag**, so
they fall through
`if (!m_core.handle_incoming_tx(...) && !tvc.m_no_drop_offense) { drop_connection(...) }`
(`src/cryptonote_protocol/cryptonote_protocol_handler.inl` lines 909–913 at ruling). Nothing
special-cases them; they drop because the carve-out does not reach them.
**PWD-B7 states that as a rule** — form failures are context-free, universal,
and the sender chose to send those bytes — so a future condition is decidable
rather than inheriting whatever the default happens to be.

> **Corrected 2026-09-04 (review finding, verified at source): omission does
> not identify *form* — it identifies everything that is not one of the four
> carve-outs, and that set includes our own failures.** Two paths return false
> with the flag unset while the failure describes **our own state**, not the
> input: `insert_key_images`' pool-bookkeeping invariant
> (`src/cryptonote_core/tx_pool.cpp` — a `CHECK_AND_ASSERT_MES` whose
> message begins "internal error"; reached from `add_tx` at `:337`/`:496`) and
> `add_tx`'s catch-alls (`:344`, `:506-509` — "internal error: error adding
> transaction to txpool"). Both fall through the same
> `!tvc.m_no_drop_offense` gate
> (`src/cryptonote_protocol/cryptonote_protocol_handler.inl` lines 909–913 at ruling) and
> disconnect the sender — **our own storage throwing severs an innocent
> peer**, the exact outcome the rule forbids. The ruling stands; the
> mechanism does not satisfy it.
>
> **Implementation action — LANDED (P2P-3).**
> All three sites below now key on the typed verdict; `bool m_no_drop_offense`
> is gone from the tree. The type and the rule live in
> `rust/shekyl-peer-policy`, reached through `shekyl_drop_verdict_severs` /
> `..._is_internal_failure` / `..._classify`; C++ writes the
> `SHEKYL_DROP_VERDICT_*` bytes through `reject_form|state|internal` and never
> interprets them. Two things the implementation found that this ruling did
> not say, recorded because they changed the design:
>
> 1. **`Blockchain::check_tx_inputs` fails for both reasons.** Most of its
>    arms are form, but spent-key-image, missing/too-recent reference-block,
>    and other chain-state arms describe our view. Classification is at each
>    return (`reject_form` / `reject_state` / `reject_internal`). `add_tx`
>    does **not** fold ATTRIBUTABLE_FORM over an unclassified inner failure —
>    that promotion was the dual default this type exists to forbid. A new
>    arm that just `return false`s stays unclassified and does not sever.
> 2. **At the block-sync site the drop was also the recovery.** `drop_connection`
>    flushed the span as a side effect. With our own cancellation no longer
>    dropping the peer, nothing else would clear it and `get_next_span` would
>    serve the same failed span forever — sync stalling on our own bug instead
>    of recovering from it. `remove_spans` was already unconditional there and
>    is now asserted to stay so, in every verdict class.
>
> The original statement of the action follows, unchanged:
>
> the drop decision must key on an **affirmative**
> input-attributable verdict, not on flag-absence. The verdict surface is
> tri-state — *attributable form failure* (drop) / *policy-or-state
> rejection* (no drop) / *internal failure* (no drop, loud log) — typed so
> that an unset or newly added arm defaults to **no drop**: mis-classifying a
> form failure as internal keeps one hostile connection alive for PWD-B1's
> token bucket to charge, while the opposite default partitions the network
> on our own bugs. A boolean whose absence means "droppable" is the unsound
> surface; the type is the gate.
>
> **UPDATE 2026-09-10:** the remaining block-path drop on
> `bvc.m_verifivation_failed` set-ness is closed. `block_verification_context`
> carries `m_outcome` (`BlockIngest`) and `m_drop_verdict`; P2P asks
> `shekyl_block_announce_action` / `shekyl_block_sync_action`. A rejected
> block does not sever unless the drop slot severs. Missing-txs re-requests;
> DegradedKeep / AltStored / Orphaned / AlreadyExists are named arms, not
> both-false.
>
> **The announce path, checked rather than assumed (same review round).** The
> parse arm of `handle_notify_new_compact_block`
> (`cryptonote_protocol_handler.inl:551-562`) is genuine *form* —
> input-describing, universal — and its drop stands. The size arm
> (`check_incoming_block_size`, `:542-546`) is **state-describing**: it
> compares the blob against **our** current weight limit + 100
> (`src/cryptonote_core/cryptonote_core.cpp`), and the limit a few
> heights ahead can legally exceed ours (how fast is the consensus lane's
> derivation — the same `margin` question, owed above). The false-drop window
> is narrow in practice — the announce blob is header + tx hashes, far
> smaller than the weight the limit bounds — but the test is on the wrong
> axis for a drop under this rule, so the same implementation action carries
> it: decline to process, do not sever.
>
> **The block-sync path — a third site, and the one that proves the type is
> necessary rather than merely tidier (reviews of #620 and #628).** The
> `prepare_handle_incoming_blocks` failure arm severs and charges the span's
> origin. That call has **ten** syntactic `return false` sites but **fifteen
> distinct conditions**, because `SCAN_TABLE_QUIT`'s single return serves six
> of them. Classified by condition, not by return, they fall in **three**
> classes:
>
> | Condition | Count | Describes | Attributable? |
> | --- | --- | --- | --- |
> | `m_cancel` — our own shutdown or cancellation | 4 | our state | no |
> | thread-pool `!waiter.wait()` | 2 | our state | no |
> | unparseable block blob | 2 | the input | **yes** |
> | unparseable tx, duplicate tx, duplicate key image (via `SCAN_TABLE_QUIT`) | 3 | the input | **yes** |
> | empty span | 1 | the input | **yes** |
> | `tx_index is out of sync` ×2, `Tx not found on scan table` (via `SCAN_TABLE_QUIT`) | 3 | **an internal invariant of ours** | no — and this is the class PWD-B7 most clearly forbids charging for |
>
> **The third class was missed twice, and that is itself the lesson.** The
> first enumeration grepped for the reasons it expected and found six; the
> second counted syntactic returns and reported a two-way split. Both times the
> instrument shaped the result — `SCAN_TABLE_QUIT` hides six conditions behind
> one `return false`, so any census that counts returns undercounts conditions
> and any census that greps its hypothesis finds only the hypothesis.
>
> **The first reading of this site was wrong, and recording the error is the
> point of this paragraph.** #620 removed the id-drop's score here, and #628
> proposed removing the sweep's too, both on the premise that a prepare failure
> always describes our own state. It does not. **The boolean cannot say which
> of the fifteen fired**, so the caller cannot classify the failure at all — and
> declining to charge would let a peer feed malformed spans indefinitely,
> reconnecting each time with no score accumulating.
>
> **#628 therefore withdrew its own change rather than restoring anything.**
> The sweep charges as it always did -- that is the charge, and it is what
> makes the failure cost the sender. The id-drop below it keeps `add_fail`
> false, as `#620` left it and as the parse-failure sibling does, so the origin
> is not billed twice for one failure; an earlier revision of #628 restored
> that point and was reverted, because the redundant charge pinned a number
> rather than the invariant. On an anonymity zone the question is moot:
> `add_host_fail` refuses an address that names no host whoever calls it.
>
> **This is the concrete argument for the tri-state.** Under one bit both
> answers are wrong: charge, and our own shutdown punishes an honest peer;
> decline, and a hostile peer is never priced. Neither the sever nor the score
> is separable without a classified verdict, which is why the implementation
> action carries this site with the other two and why it belongs in Rust rather
> than in a wider C++ signature.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **State the attributability principle; derive the list from it** | The peer we would sever for our own state or our own policy — i.e. **an honest peer**, which is the adversary a drop rule creates rather than answers | **Adopted.** It makes the fifth case decidable by whoever adds it, which the enumeration cannot do |
| Keep the four-condition list | The same | **Refused.** It is correct today and cannot say why, so the next condition is added by resemblance |
| Drop on anything checkable, keep only the truly unknowable | The same | **Refused — this is the trap.** "It could have checked our rule, so drop it" punishes legitimate policy divergence and fractures the network along configuration lines |

**Conceded.** Attributability is a judgement at the margin: a peer that floods
us with transactions each individually below our fee floor is not answerable
under this rule, and **PWD-B1's token bucket is what charges that**, not the
drop rule. Separating them is the point — a drop rule doing rate limiting's job
is what severs honest peers.

**Falsifier.** **Reopen if a rejection class appears that is universal and
input-describing yet must not drop**, or one that is local yet must — either
would mean attributability is the wrong axis rather than a mis-scored site.

#### The inherited `TODO` is answered, not inherited

`// TODO: Investigate why not?` (`src/cryptonote_core/tx_pool.cpp`) asks why
block-borne transactions skip the key-image-spent check. **It is the same
question for all four conditions**, because all four are `kept_by_block`-gated
— `:267` and `:276` inline, `:291` by its enclosing `if`, and `:257` by
short-circuit (`fee_good = kept_by_block || m_blockchain.check_fee(...)`).

The call sites in the answer were re-read after the origin parameter was
removed, verified at `dev` `736fd998d0`.

> **Answer: there is no peer to punish. That is the whole of it, and it is
> verified at every call site rather than inferred from one.**
>
> `kept_by_block` **is** `(tx_relay == relay_method::block)`
> (`src/cryptonote_core/tx_pool.cpp`). **No block-owned caller passes a
> peer-origin parameter.** The pop path
> (`src/cryptonote_core/blockchain.cpp`), the alt-block pool supplement
> (`src/cryptonote_core/blockchain.cpp`), the return-taken-transaction
> path (`src/cryptonote_core/blockchain.cpp`), and the block importer
> (`src/blockchain_utilities/blockchain_import.cpp`) each pass
> `relay_method::block` and nothing about a network. **No connection exists
> to attribute an offense to, so an offense classification has nothing to
> classify.**

Citations below remain verified at `dev` `059aca264`.

**A leg this row previously rested on was wrong, and it is retracted rather
than quietly dropped.** It read: *"documented as 'from a previously-verified
block', so consensus has already ruled."* **`relay_method::block` does not
prove consensus has accepted the transaction.** The importer calls
`handle_incoming_tx(..., relay_method::block, ...)` at
`blockchain_import.cpp:156` and only reaches `handle_incoming_block` at `:181`;
the alt-block supplement admits before input validation
(`blockchain.cpp:2336-2348`). **Block connect still performs consensus
validation** — the transaction is not unvalidated, it is *not yet* validated at
pool-admission time — but that was never the load-bearing point. *The mistake
was trusting an inherited doc comment as a statement of invariant; the comment
describes the common case, not the contract.*

> **What makes this satisfying rather than merely correct: the inherited
> question is answered by PWD-B7's own rule.** "Drop only when attributable"
> disposes of it — a block-owned transaction has no attributable party, so the
> classification the four sites skip is a classification with no subject.

### PWD-B8 — the timer that is declared and never driven

**RULED: `m_bad_peer_checker` is deleted.** `once_a_time_seconds<43>` has
**exactly one occurrence tree-wide — its declaration**, at
`src/cryptonote_protocol/cryptonote_protocol_handler.h` line 189 **at this round's pin** (PWC-E4a cites `:186` from its own; #612 moved it, and the census records stale pointers rather than correcting them silently) — and `on_idle`
does not call it (PWC-E4a). A cadence constant no code reads is not a cadence; it reads
as one to anyone auditing the file, which is the whole cost.

| Option | Adversary / channel | Verdict |
| --- | --- | --- |
| **Delete it** | Not an adversary — **the next auditor**, who counts four timers where three run | **Adopted.** Rule 15: the mechanism does not exist, so the honest tree says so |
| Wire it up | — | **Refused.** There is no ruling that says a bad-peer sweep is wanted, and inventing one from a leftover constant is deriving a requirement from an artifact |

**Conceded, and it is small but not nothing.** If a periodic bad-peer sweep is
ever wanted, it must be **designed** — a requirement, a cadence derived like
PWD-B2's, and a definition of "bad" that PWD-B7 now constrains — rather than
resurrected by wiring up a leftover. **The 43 s carries no information worth
preserving**: it is unattributable to any Shekyl derivation, and treating it as
a starting point would be deriving a requirement from an artifact, which is the
option refused above.

**Falsifier.** **Reopen if a requirement is specified for periodic peer
re-evaluation that none of the three live timers can serve** — the idle-peer
kick (8 s), the standby check (100 ms) and the sync search (101 s) — because
that would mean the deletion removed a scheduling slot rather than a fossil.
Checkable against the requirement, not against a benchmark.

**Two lineage-dead structs go with it, and they are outside the round's gate.**
`network_address_old` (PWC-F1) and `connection_entry_base`/`connection_entry`
(PWC-F2, line 115 of `src/p2p/p2p_protocol_defs.h` at `e8838b0095`) have no callers — F1's only references are two lines in
`debug_utilities/object_sizes.cpp:91-92`, **which must be deleted with it or the
debug build breaks**. Both are **bucket 3**, not bucket 4, so they do not move
the 46-row counter; they are ruled here because this is the sub-round that owns
dead surface.

### Cluster B third sub-round disposition

| Row | Disposition | Where |
| --- | --- | --- |
| PWC-E7 (double-spend is a no-drop offense) | **Ruled** — no drop, and now for a stated reason: it describes our own state | PWD-B7 |
| PWC-E8 (the three other no-drop classes) | **Ruled** — fee is our-own-state; `tx_extra` and `unlock_time` are non-universal policy | PWD-B7 |
| PWC-E5 (idle kick 240 s; score floor `DROP_PEERS_ON_SCORE = -2`) | **Deferred — named blocker: both of its inputs are owed by rows this round did not close.** The **score floor** cannot be derived until it is known what increments the score: PWD-B7 decides *which rejections are attributable*, but the tri-state verdict that makes that operational is owed to P2P-3, and PWD-B1's bucket decides what a peer may do before scoring is reached at all — its four parameters are owed too. The **idle kick** is a liveness judgement whose 240 s has never been derived (`pinned-not-re-derived` in the census) and belongs with the cadence work. Target pre-genesis | PWD-B1, PWD-B7's P2P-3 action |
| PWC-E9 (`drop_connections(address)` severs every connection sharing a host, +5 host-fail) | **Deferred — and the original named blocker was wrong; the corrected one is stronger** (2026-09-04 review finding, verified at source). `is_same_host` does **not** need an IP: `network_address::is_same_host` dispatches to the concrete type (line 138 of `contrib/epee/src/net_utils_base.cpp` at `dc46e903f0`) and Tor compares hostname strings (lines 181 to 184 of `src/net/tor_address.cpp` at `dc46e903f0`). The I2P comparator left with the address type. The real blockers were: **(a)** every inbound anonymity-zone peer is recorded as the zone's `unknown()` sentinel (`net_node.cpp:336` (at this round's pin; `local_interface_hosts` went with the C++ dial path, 2026-10-13), `:340`) — an inbound anon peer's identity is unlearnable *by design* — so host-keying compared `unknown == unknown` and `drop_connections` would sever **every inbound anon peer at once**; **(b)** even a learnable onion identity is free to mint, so a per-host key prices nothing an adversary pays. **(a) is closed** by `fix/anon-zone-address-keying`: `is_same_host` no longer equates two addresses that name no host, and `drop_connections` returns early on one, so the sweep selects nothing rather than everything. **(b) is untouched and still defers this row** — the sweep is now safe on an anonymity zone, not useful there. Host-keyed severing therefore cannot be ported to anonymity zones for identity-policy reasons, not comparator reasons — it is the same *identity* problem as the anonymity-zone inbound cap (whose absence is `has_too_many_connections`' explicit non-public early return, `net_node.inl:3091-3092` (at this round's pin; deleted since), not a comparator gap), so both re-derive together, count- or work-based | PWD-I4 sub-round |
| PWC-E4a (the never-driven 43 s timer) | **Ruled** — deleted | PWD-B8 |

**Sum check: 3 ruled + 0 absorbed + 2 deferred = 5 rows.** ✅

*PWC-E5 moved deferred-from-ruled in review, recorded here rather than in its
own cell — a history note inside a verdict cell makes the cell parse as two
verdicts at once, which is how the sum-check sweep first read it. The earlier
version marked it ruled while the same cell said PWD-B7's rule does not reach
it: a disposition contradicting its own justification, with no option table and
no falsifier, which §0 requires of a ruling. The row count and the running
total are unchanged — a deferred row is still dispositioned — but the claim
about what this sub-round ruled is not.*

**Running total against the round's gate — authoritative:** **32 of 46**
bucket-4 rows dispositioned — cluster I's 10 + cluster T's 8 + B sub-round 1's
4 + B sub-round 2's 4 + this sub-round's 5 + PWD-B5's PWC-A7. **14 rows remain**, all in cluster
B: `PWC-B1`, `PWC-B2`, `PWC-B4`, `PWC-B5`, `PWC-B6`, `PWC-B7`,
`PWC-C1`, `PWC-C5`, `PWC-C6`, `PWC-C8`, `PWC-E11`, `PWC-E13`, `PWC-E14`,
`PWC-F4`.

## 4. What cluster I does not decide

- **`ρ` / `g_max`** — PWD-I4, deferred with the blocker named.
- **~~Whether `peer_id` is deleted outright~~ — DECIDED 2026-09-02 by PWD-I1's
  amendment: it is removed from the wire.** This line previously deferred it to
  cluster B *"once self-detection and the back-ping have their own answers"* —
  the enumeration showed that ordering was backwards. Neither replacement needed
  the identifier to be settled first; each of the four jobs was answerable on its
  own, and it was the **deferral** that made the field look load-bearing. What
  genuinely remains with cluster B is the two replacements, now owned by named
  rows: **PWD-B9** (same-host outbound cap) and **PWD-B10** (the back-ping).
- **The inherited double-spend no-drop guard** — cluster B, PWD-B7.
- **Anything about the transport itself** — cluster T.

**Carried forward to cluster B, so it is inherited rather than re-derived.**
PWD-I2's per-connection cap turned on a defect class worth naming: *250 records
per message with no per-connection ceiling caps the wrong quantity*, because the
attack amortises across messages. **PWD-B1's rate limits face exactly that
question** — a limit that bounds per-message volume while the adversary's budget
is per-connection or per-epoch is a limit on the wrong variable, and it will
measure green while the attack runs. Check each proposed limit against the
quantity the adversary actually spends.

**Also carried forward: `network_config` is a dead struct, not one dead
constant** (PWC-F3 records the map; this is the fields). Enumerated at the pin,
**four of its eight fields are write-only** — their only occurrence outside the
struct definition is the assignment itself at `net_node.h:387-392`:
`handshake_interval`, `packet_max_size`, `config_id`, `send_peerlist_sz`. The
other four have real readers (`max_out_connection_count` 17,
`max_in_connection_count` 5, `ping_connection_timeout` 2, `connection_timeout`
2), so this is a **partial cleanup, not a whole-struct delete.**

Two things make it worse than ordinary dead weight, and both belong in the row:

- **Three of the five fields the KV map serializes are among the dead four**
  (`handshake_interval`, `packet_max_size`, `config_id`). The map that *looks
  like* a wire commitment is majority dead, which is exactly the review-cost
  hazard the census exists to price.
- **Two of the dead fields are dead *copies of live constants*, which makes
  them traps rather than merely inert.** The 60-second cadence is driven by
  `once_a_time_seconds<P2P_DEFAULT_HANDSHAKE_INTERVAL>` (`src/p2p/net_node.h` line 444 (at the pin)) — a
  **template argument from the constant**, not from the field — and
  `send_peerlist_sz`'s value was read directly from
  `P2P_DEFAULT_PEERS_IN_HANDSHAKE` at `net_node.inl:2655` (both deleted 2026-10-13). So an engineer who
  changed the cadence by editing `m_net_config.handshake_interval` would
  observe **no behavioural change and no compiler complaint**. A dead field
  holding a stale duplicate of a live value is worse than an empty one.

`config_id` is the provenance tell: an identifier for *which config set is in
force* only makes sense if configs are exchanged, and that machinery is not
wired here. What remains is the vocabulary of a negotiation that does not
happen.
