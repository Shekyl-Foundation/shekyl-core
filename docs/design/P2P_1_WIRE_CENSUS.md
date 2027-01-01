# P2P-1 — the P2P wire census

**Status:** OPEN — the single live enumeration of Shekyl's peer-to-peer wire
surface and its behavioral commitments. Produced as the P2P-1 artifact the
[P2P-2 requirements register](P2P_2_REQUIREMENTS_REGISTER.md) sequences ahead
of the P2P-2 dispatch brief, and it absorbs that register's §7 open
verification tasks as census work rather than deferring them again. This is
the specification input for the P2P transport/protocol redesign; the inherited
C++ is a differential-test oracle only for rules this census marks ratified.
Bucket-4 rows record questions, never answers.

**Decision authority:** the census enumerates; it does not rule. Where a row
reads as a disposition ("delete this", "adopt that"), it is recording a
*candidate* and naming the rule that would authorise it — the ruling itself
belongs to P2P-2 or to the owning lane. This document changes no code.

**Pinned sha:** `30cd547e2e9146bd30d7313e644246a9794b57d3` (`dev` tip,
verified against `git ls-remote origin` at 2026-09-01T15:13Z). Every
`file:line` below was read at this sha.

The pin is **at or after** three merges that moved this exact surface after
the register was written, which is why the register's own pointers are
re-located rather than trusted:

| Merge | What moved | Effect on the register's pointers |
| --- | --- | --- |
| #587 (`cf3b13c29`) | `rpc_port` + `rpc_credits_per_hash` deleted from `basic_node_data` and every peerlist entry; peerlist store `6 → 7`; `BOOST_CLASS_VERSION(peerlist_entry) 3 → 4` | PW-14's `rpc_port` half is **gone at the tree** — see PWC-D7 |
| RK-5a (`d468625e0`) | `cryptonote::connection_info` and `t_cryptonote_protocol_handler::get_connections()` deleted | shifted every `cryptonote_protocol_handler.inl` line number the register cites — see PWC-E9 |
| #580 (`63d543103`) | carrier producer; `levin_notify.cpp` reworked, `i_core_events::pool_has_tx` added | the D++ emit path is Rust-owned; bounds this census's `levin_notify` decision (§2.3) |
| `feat/pruning-seed-wire-deletion` (2026-09-21, `PDM-Q7`) | `pruning_seed` deleted from `CORE_SYNC_DATA` and every peerlist entry, C++ and `shekyl-levin`; the ingest validator and stripe-aware peer selection with it; peerlist store `8 → 9`; `BOOST_CLASS_VERSION(peerlist_entry) 5 → 6` | PWC-C6's commitment is **gone at the tree** — see the UPDATE under §4.C; `net_node.inl` / `cryptonote_protocol_handler.inl` line numbers cited below shifted again |

**Identifier family:** `PWC-` (P2P wire census), form
`PWC-<letter><n>[letter]` following the registered `CEN-<letter><n>[letter]`
precedent. Uniqueness checked mechanically against every prefix in the index's
§2 table under the alphabetic-until-digit rule — `Bond- CB- CEN- census- CR-
CT- CT-ACT- CW- DQ- DRS- DS- F- GF- LV- M3a– MR- MS- MSW- OA- P- PC- PD- PR-
PW- Q12- RC- RF- RK- RP- RT- S- SA-R- SCE- SH- SJ-DQ- SM-DQ- SO- SP- TJ- VG-
WI- WI-RPC- WP- X-` — plus a tree-wide grep for `PWC-` returning zero hits.
`PWC` is distinct from `PW`, `PC`, `PD`, `PR` and `P`. Registered at birth
(rule 194 §1) in this document's landing PR.

**Scope boundary, re-verified at this pin:**
[`RPC_TRANSPORT_POSTURE.md`](RPC_TRANSPORT_POSTURE.md) §2.1 — "The
peer-to-peer layer talks to strangers by construction… RPC is
operator-to-operator; P2P is adversarial by design and hardened separately."
The register cites this at `:99-106`; **at this pin the paragraph is
`:101-107` and the subsection `:99-114`** (one line longer, same anchor line).
RT-4's pinned-mutual-TLS mechanism is not transferable here, per that
register's own framing.

**Mission hierarchy** ([`00-mission`](../../.cursor/rules/00-mission.mdc)):
this is priority-3 longevity work. A transport redesign cannot take
inherited-but-unexamined C++ as its specification
([`16`](../../.cursor/rules/16-architectural-inheritance.mdc),
[`60`](../../.cursor/rules/60-no-monero-legacy.mdc)); an unlisted rule is
ratified by silence, and this census exists to close that failure mode on the
p2p surface the same way the consensus census closed it on the acceptance
path.

---

## 1. Archaeology leg — what already landed on or beside this surface

Run **before** the wire walk, so the walk reads a surface whose history is
known rather than re-deriving it. Each entry is located at this pin; status is
as the owning doc states it, not as remembered.

| # | Workstream | Where | Status as stated | Bearing on this census |
| --- | --- | --- | --- | --- |
| 1 | **Q12-D6a peer-discovery run** | [`Q12_D6A_PEER_DISCOVERY_RUN.md`](Q12_D6A_PEER_DISCOVERY_RUN.md) `:1-35`; index row `Q12-R1…R14` | **RUN** — `{15,30,60}` sweep §§13-15 + Q12-R5 late-joiner control, 2026-08-14; §16 closes the distinctness question | Supplies the anti-ruling leg of the no-authentication constraint (`:2910-2917`, `:2979`, `:3013`) and the one-P-per-wallet-on-wire pin (§10.9) |
| 2 | **Q12-U1 / Q12-U2** | [`Q12_FORWARD_DELAY_AND_ZONE_FIELD.md`](Q12_FORWARD_DELAY_AND_ZONE_FIELD.md) `:8`, `:779-780`, as-built `:793+` / `:880+` | **LANDED 2026-08-12, both in PR #459** | **Corrects the dispatch premise.** The brief that opened this census carried them as *open*; they are landed, and U2's landing is visible in the tree at `cryptonote_protocol_handler.inl:885-904`. Recorded as PWC-X1 |
| 3 | **D++ / relay-privacy lane** | [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §6.10 `:1000-1097`, §12.10 `:2480-2542`, §12.11 `:2543-2773` | §12.10/§12.11 designed, **not built**; §12.11 carries two superseding banners (`:2545-2553`, `:2555-2574`) | Owns admission/eviction (PW-23…PW-26). §7 task 1 resolved against it — see §5.1 |
| 4 | **Network-posture proxy wiring (RT-W7)** | [`RPC_TRANSPORT_POSTURE.md`](RPC_TRANSPORT_POSTURE.md) `:561`, `:480-481`; index row `RT-1…RT-9, RT-O…, RT-P…, RT-W…` | **LANDED 2026-08-23 (PR #542)** | Confirms the RPC-side posture is settled and is *not* this lane's; one loopback predicate (`listen::is_loopback_ip`) for listen and outbound |
| 5 | **RT-lane boundary (§2.1)** | `RPC_TRANSPORT_POSTURE.md:99-114`; RT-9 `:333-373`; RT-W5 `:559` | RT-9 **RULED 2026-08-21**; RT-W5 **LANDED**, UPDATE 2026-08-31 records #587 finishing the P2P half | The scope boundary above, and the ratification PWC-B3/PWC-D7 lean on |
| 6 | **SP-T3 Tor guard-sharing** | [`SP_T3_SKELETON_MEASUREMENT.md`](SP_T3_SKELETON_MEASUREMENT.md) §21.1; the `SPIKE-F-1` and `SPIKE-F-12` rows of its §2 substrate table | SPIKE-F-1 **REFUTED AS STATED**; SPIKE-F-12 **CONFIRMS ACCEPTED RESIDUAL** — guard set is per-process/datadir | One tor process ⇒ one entry-guard set ⇒ a single guard sees every stem successor. Bounds any transport row that would claim Tor restores D++ independence |
| 7 | **P-transport / SP-T serving-loop arc** | `rust/shekyl-p-transport/src/lib.rs:134`; index rows `SP-T0…SP-T5`, `2d-2 P-isolated transport`, `BroadcastSubmitter / BroadcastPosture (SP-T4a)` | `derive_socks_user` **still at :134**, unmoved; lane **partially built** — `PTorClient` is wired in production (`engine/prpc.rs` holds one and calls `blocking_post`), and the gap is a posture selection, not dead code: no production caller selects `BroadcastPosture::OwnRemote` | The partial answer PW-22 rests on; §7 task 3 resolved against it — see §5.3 |
| 8 | **E′ transport (MS-5)** | [`V3_1_MULTISIG_RUST_ENGINE.md`](V3_1_MULTISIG_RUST_ENGINE.md) §0.5 `:310-357`, `:989-1060`; index row `MS-1…MS-8` | Round 1 **CLOSED**; MS-5 **S1 LANDED** | **Surfaced under PW-22 but out of scope here.** Every "transport blob" hit is a multisig file envelope or a consensus blob, not a p2p transport. Recorded as PWC-X2 so the next reader does not re-run the search |
| 9 | **Carrier / cover-traffic** | [`COVER_TRAFFIC_RESTORATION.md`](../completed/COVER_TRAFFIC_RESTORATION.md) §3.1a `:922-1028`; the index's `COVER_TRAFFIC_RESTORATION.md` build-status row | steps 1-4 landed; **step 5 BLOCKED** on a daemon/p2p cutover; #580 index stamp still says "not on `dev`" | The stamp is stale — #580 merged as `63d543103`. Recorded as PWC-X3 |
| 10 | **Levin Rust migration (LV-)** | index row `LV-1…LV-N`; [`LV2_PORTABLE_STORAGE.md`](LV2_PORTABLE_STORAGE.md) `:153`; FOLLOWUPS `:680-681` | LV-1 landed; compression + white-noise emit **production-live**; read side and plain builders **inert until LV-3** | Defines which half of the dual stack is authoritative per row (§2.2) |

**Two locate-level defects found during the sweep**, both inside
enumerate-don't-fix as *registration hygiene* rather than design changes, and
both fixed in this PR because the index is load-bearing (rule 194):

- **Broken link — repaired in this PR.** At the pin, the index's `PW-1…PW-28`
  row linked `P2P_REQUIREMENTS_REGISTER.md`, a path the `30cd547e2` rename had
  left dangling; the file on disk is `P2P_2_REQUIREMENTS_REGISTER.md`. That
  row now links the real file and records the repair.
- **Dangling status pointer — repaired in this PR.** At the pin,
  `SP_T3_SKELETON_MEASUREMENT.md`'s status line deferred to
  `IMPLEMENTATION_INDEX.md`, which carries no row for that spike. Its status
  is now stated in its own doc, where the spike's findings live.

Both are written in the past tense against the pin deliberately: this document
outlives the PR that carries it, and a reader who lands here after merge must
not be told the tree is still broken.

---

## 2. Method — the denominator, its sum check, and the inverse spot-checks

### 2.1 Subjects (named before the walk, per rule 47)

Rule 47 requires a gate to assert its own subject exists; the same discipline
applies to a census, because **absence of a signal is first evidence the
subject is absent, not evidence of a clean surface.** Six subjects were named
up front and each was required to be *found* — a walk that failed to locate
any of them would be reporting on the wrong tree:

| Inverse spot-check subject | Found at | Verdict |
| --- | --- | --- |
| `LEVIN_SIGNATURE` | `rust/shekyl-levin/src/header.rs` (`0x0101_0101_0101_2101`), wire bytes pinned by a test there | **FOUND**. UPDATE 2026-12-25: deleted with the frame codec; cells carry no signature |
| Handshake field set | `p2p_protocol_defs.h:172-185` (`basic_node_data`), `:198-223` (`COMMAND_HANDSHAKE_T`) | **FOUND** — four fields, post-#587 |
| The NOTIFY pair | `cryptonote_protocol_defs.h:115-130` (2001) and `:265-280` (2008) | **FOUND** — both still present |
| Timed-sync cadence | `cryptonote_config.h` at `ac3836de90` (line 184) (`P2P_DEFAULT_HANDSHAKE_INTERVAL 60`), driven by `net_node.h:618` → `net_node.inl:2023` → `:2063` | **FOUND** — and it is in `net_node.inl`, not the protocol handler |
| Fragmentation | `rust/shekyl-levin/src/fragment.rs` | **FOUND** — production-live via FFI. UPDATE 2026-12-25: deleted with the frame codec; a message longer than a cell is cut into cells (`rust/shekyl-link`) |
| Compression | — | **ABSENT** — the protocol has no compression (`SHEKYL_P2P_PROTOCOL.md` PWD-T7, rejected 2026-10-19); `0x10` is an undefined flag bit, refused at ingress |

> **UPDATE 2026-09-09 — PWD-B6 deleted 2001.** The pin found both; the live
> tree has 2008 only (`NOTIFY_NEW_COMPACT_BLOCK`). The row above is the census
> reading, not the present.

### 2.2 The denominator

Two parts, because they admit different kinds of check.

**(a) Mechanically countable schema surface** — arithmetic, and the sum must
close:

| Surface | Count at pin |
| --- | --- |
| `p2p_protocol_defs.h` — `BEGIN_KV_SERIALIZE_MAP` blocks | 14 |
| `p2p_protocol_defs.h` — KV field lines (excl. BEGIN/END) | 32 |
| `p2p_protocol_defs.h` — `BEGIN_SERIALIZE` blocks / `FIELD`+`VARINT_FIELD` lines | 3 / 10 |
| `cryptonote_protocol_defs.h` — `BEGIN_KV_SERIALIZE_MAP` blocks | 12 |
| `cryptonote_protocol_defs.h` — KV field lines (excl. BEGIN/END) | 40 |
| **C++ KV maps, total** | **26** |
| **C++ KV field lines, total** | **72** |
| `shekyl-levin` — `impl PortableMap` blocks | 22 |
| `shekyl-levin` — exported wire structs | 21 |
| Command-id constants — C++ (`4` p2p + `9` cryptonote) | 13 |
| Command-id constants — Rust (`4` commands.rs + `9` notifies.rs) | 13 |
| `shekyl-levin/src/header.rs` — `pub const` wire constants | 17 |

**Sum check — 26 C++ maps against 22 Rust impls, residual 4, fully
accounted:**

    26 C++ KV maps
     − 22 with a Rust twin
     =  4 unmirrored:  network_address_old        (PWC-F1)
                       connection_entry_base      (PWC-F2)
                       network_config             (PWC-F3)
                       anchor_peerlist_entry_base (PWC-D5)

and in the other direction, Rust's 22 impls = 21 exported structs + the
`NetworkAddress` enum, whose C++ counterpart (`epee::net_utils::
network_address`) lives in `contrib/epee/.../net_utils_base.h`, **outside both
defs headers** — a denominator boundary, recorded here so the residual is not
mistaken for a gap. At this pin `NewFluffyBlock` was a type alias over
`NewBlock` (`notifies.rs:44`), which is why 22 impls covered 23 nominal maps.
**PWD-B6:** the live type is `NewCompactBlock`; there is no alias.

**Command-id parity closes exactly: 13 = 13.** This is the strongest single
inverse check in the census — it is the axis #587's field-parity residual
lives on, and at this pin the *identifier* half agrees even though the *field*
half is only structurally tested (PWC-D8).

**(b) Behavioral frontier** — not countable the same way, so it is *enumerated*
and the enumeration is the denominator. Rows about absent behavior (no rate
limit, no jitter) are grounded against this frontier and nowhere else:

- `net_node.inl` — **97** qualified `node_server<t_payload_net_handler>::`
  member-function definitions over **94** distinct names; three names are
  overloaded (`is_peer_used`, `get_incoming_connections_count`,
  `get_outgoing_connections_count`). Counted as
  `grep -oE 'node_server<t_payload_net_handler>::[a-zA-Z_]+\(' | wc -l` and
  `| sort -u | wc -l`, which is stated because two earlier attempts at this
  number disagreed: a `bool|int`-only pattern undercounts (it drops `void`,
  `size_t`, `zone` and `peerid_type` returns), and counting
  `template<...>` headers overcounts (nested-template definitions carry two).
  The load-bearing set read for this census:
  `init_config:138`, `store_config:1012`,
  `do_handshake_with_peer:1059`, `do_peer_timed_sync:1153`,
  `is_peer_used:1205/1230`, `make_new_connection_from_anchor_peerlist:1438`,
  `connections_maker:1808`, `make_expected_connections_count:1882`,
  `idle_worker:2021`, `check_incoming_connections:2032`,
  `peer_sync_idle_maker:2063`, `sanitize_peerlist:2088`,
  `handle_remote_peerlist:2121`, `get_local_node_data:2151`,
  `handle_get_support_flags:2164`, `relay_notify_to_list:2177`,
  `drop_connection:2503`, `try_ping:2510`, `try_get_support_flags:2611`,
  `handle_timed_sync:2640`, `handle_handshake:2689`, `handle_ping:2788`,
  `has_too_many_connections:3083`, `gray_peerlist_housekeeping:3108`.
- `cryptonote_protocol_handler.inl` — **48** qualified
  `t_cryptonote_protocol_handler<t_core>::` member-function definitions over
  **46** distinct names; two names are overloaded (`drop_connection`, and
  `get_payload_sync_data` at `:497`/`:510`, the second of which is indented
  four spaces and is missed by a column-anchored pattern). Includes all nine
  notify handlers
  (`:519, 533, 718, 822, 852, 967, 1019, 1785, 2485`) and the drop family
  (`drop_connection_with_score:2811`, `drop_connection:2826/2832`,
  `drop_connections:2842`, `on_connection_close:2866`).
- The four levin **invoke** entry points (`net_node.h:476-479`) and the nine
  **notify** entry points (`cryptonote_protocol_handler.h:90-98`) — 13, matching
  the command-id count.
- The per-command payload cap table, `connection_context.cpp:38-72`.
- Idle/cadence timers: `net_node.h:618-622` (5, all driven from
  `idle_worker`) and `cryptonote_protocol_handler.h:183-186` (4 declared, but
  only **3 driven** — see PWC-E4; `m_bad_peer_checker` is declared and never
  called).

**What the frontier is for.** The totals above are the enumeration's extent,
not the evidence. An absence row rests on the **13 message-handling entry
points** — the four invoke handlers and nine notify handlers — because those
are the only places a per-message policy could sit, and that set is exact and
cross-checks against the command-id count. A total function count is the
weaker instrument: it has now been miscounted three ways (by me twice, and by
a review that proposed 101/98 and 49/47), which is itself the argument for
grounding absence on the entry points rather than on a headline number.

### 2.3 In-scope decisions recorded, not assumed

- **`net_node.inl` is IN.** The brief said "the protocol handler `.inl`",
  which is ambiguous between two files. The handshake, timed-sync, peerlist
  and connection-management commitments live in `net_node.inl`; excluding it
  would have made the timed-sync-cadence spot-check unable to find its
  subject.
- **`levin_notify.cpp` is OUT, as a recorded exclusion, not a gap.** Its
  emit-side policy was deleted to Rust in #515 and its enqueue path is
  `NoiseQueues::enqueue`; #580 then reworked what remains. The cover/carrier
  cadence is owned by [`COVER_TRAFFIC_RESTORATION.md`](../completed/COVER_TRAFFIC_RESTORATION.md)
  and `shekyl-relay-privacy`, and a second enumeration here would be a
  duplicate that drifts. **What this census does own** is the wire-visible
  consequence: the `_` padding field and `dandelionpp_fluff` on 2002
  (PWC-C2), and fragmentation/noise sizing (PWC-A9).
- **The persisted peerlist store is IN** — `net_peerlist.cpp`,
  `net_peerlist_boost_serialization.h` — because rule 142's version-constant
  discipline applies to it and #587 exercised exactly that.
- **`contrib/epee` levin transport is IN only where it enforces a wire
  bound** (`levin_protocol_handler_async.h:421-506, 619`); the rest of epee is
  LV-3's migration surface, not a wire commitment.

---

## 3. Buckets and the evidence-class column

Identical bar to the consensus census, deliberately — the two instruments feed
one rewrite, and a second, softer bar would let the p2p surface claim
ratification the acceptance path could not.

| Bucket | Meaning |
| --- | --- |
| 1 | Shekyl-designed; a written spec is the evidence |
| 2 | Ratified — a design round or decision-log entry examined this rule and kept it, **with a pointer** |
| 3 | Recorded deletion disposition that **names the subject** |
| 4 | Open — no locatable record, or a record that fails the bar |

| Class | Meaning | Bucket |
| --- | --- | --- |
| `spec` | Shekyl-designed, written spec | 1 |
| `ratified` | Design round / decision log examined and kept it (pointer required) | 2 |
| `ratified-premise-refuted` | A ratification exists but its factual premise is refuted at the tree | 4 |
| `examined-disposition` | Reviewed on one path only; the row states which path | 4 |
| `KAT-port` | Moved to Rust pinned by vectors. **A seal is not a ratification** | 4 |
| `pinned-not-re-derived` | Value frozen and documented but inherited without derivation | 4 |
| `inherited-defensive` | The tree carries a defence that happens to answer a known attack, but by **inheritance**, with no Shekyl record examining it | 4 |
| `none` | No locatable record | 4 |
| `—` | Bucket-3 rows | 3 |

`inherited-defensive` is **minted by this census** and is the one class the
consensus census did not need. The p2p surface has defences that arrived with
the Monero lineage and are load-bearing against published attacks. (PWC-E7 was
the class's founding example, and it and PWC-E8 have since been **examined and
kept** by PWD-B7, so both are now `ratified`; PWC-D2, PWC-D11 and PWC-E14 still
carry the class.)

> **Measured before the re-class was made, because it changes what the change
> IS:** of the rows marked **Ruled** in the deliverable's disposition tables,
> **none had left bucket 4**. Five sub-rounds of rulings changed no row's
> class. So the transitions below **introduce** a coupling between class and
> disposition rather than repairing an inconsistency — a choice, and recorded
> as one. The scope that governs them is stated next, in P2P-2's own words.

**Re-classification scope — what P2P-2 moves, and what it does not.**

This round re-classes a row from `inherited-defensive` to `ratified` when **the round examined an inherited defence and kept it**. Three rows meet that in this round: **PWC-E7** and **PWC-E8** (both under PWD-B7) and **PWC-D2** (under PWD-I2). The transition is stated as something the round *did*, not as something the row *was*: a justification phrased as "these were `inherited-defensive` and are now examined" describes a column value that this very edit overwrites, so it stops being checkable the moment it lands.

**This is a statement about a transition, not about the class.** The legend's `ratified` — "design round / decision log examined this rule and kept it (pointer required)" — is correct as written and is deliberately broader than this scope. The legend says what the class *means*; this note says which moves *into* it this round performs. They are not in conflict, and the legend must not be narrowed to match: six rows are already `ratified` (`PWC-B3`, `C2`, `D7`, `E6`, `E10`, `E12`) and none of them arrived from `inherited-defensive`, so a narrowed definition would make its own existing members fail it.

**Rows deliberately not moved, so the three do not read as arbitrary.** A ruled row whose disposition kept it but which is classed `none` is *not* re-classed here: it travels from "no locatable record" to "a record", which is a different journey to the same destination, and `inherited-defensive` exists precisely to mark a defence **nobody here chose** — so a round choosing one is the meaningful transition. At least three ruled rows beyond the three above state that they kept their subject; they are candidates identified by a keyword sweep of disposition cells, and the per-row judgement belongs to the round that ruled them, not to this note. Rows whose ruling *deleted* or *reversed* the subject (`PWC-D11`, `PWC-D4`) do not qualify at all — deleted is not kept.

**Scope is this round's practice, not a census-wide law.** A later round may perform different transitions for its own reasons; nothing here binds it. Cite this note as what P2P-2 did, never as what the census requires.

**Consequence for anyone counting.** Because class determines bucket, each such re-class moves a row out of bucket 4. The live bucket-4 count is therefore **expected** to diverge from the round's historical scope of 46 — that is the round working, not drift. The 46 is fixed at dispatch; the live count is not. Both are correct in their own frame, and neither should be "repaired" into the other. It discriminates rather than covering everything:
> PWC-D11 was ruled *and its mechanism deleted*, which is not keeping, and
> PWC-E14 is not ruled at all. Rows classed `none` or `pinned-not-re-derived`
> are outside it — a ruling that supplies a missing record is a different move
> from one that ratifies an inherited defence, and folding those together is
> how a class stops meaning anything.
>
> **One further row qualifies and is deliberately NOT re-classed here:**
> **PWC-D2**, whose disposition reads *"Ruled — kept unchanged; it is a real
> defence"* under **PWD-I2**. It meets the rule exactly. It belongs to cluster
> I, and re-classing another cluster's ruling from a drop-path PR is the scope
> reach this note exists to avoid. Named so it is picked up deliberately rather
> than found later as an inconsistency.
Rule 16's whole point is that inherited code is not inherited architecture: a
defence nobody here chose is a defence nobody here is committed to keeping,
and it is exactly the thing a rewrite silently drops. Folding these into
`none` would have lost the fact that the tree currently *does* refuse the
attack; folding them into `ratified` would have been a lie.

**The remembered-ratification rule carries over unchanged:** a rule whose only
support is that someone recalls deciding it is **bucket 4**, not bucket 2.

---

## 4. The census

### 4.A Levin framing

> **UPDATE 2026-12-25 — the frame these rows describe is deleted.** A p2p
> connection carries the link layer's cells
> ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md)): no signature, no bucket
> header, no fragments. The rows stand as the census of the frame that was
> replaced; its layout is in
> [`LEVIN_PROTOCOL.md`](../completed/LEVIN_PROTOCOL.md).

| ID | Commitment | Evidence | Class | B | Seeds |
| --- | --- | --- | --- | --- | --- |
| PWC-A1 | `LEVIN_SIGNATURE` is the fixed 8-byte constant `0x0101_0101_0101_2101`, first field of every bucket, connection-fatal on mismatch | `header.rs:14`, `:152-155`; wire-byte test `:189-195` | `none` | 4 | PW-9 |
| PWC-A2 | Bucket header is exactly 33 bytes, field order and little-endianness fixed; anchored by `static_assert(sizeof(bucket_head2)==33)` and the `levin-constant-parity` CI gate | `header.rs:17`, `:134-144`; `levin_base.h` | `KAT-port` | 4 | — |
| PWC-A3 | Exactly one protocol version is spoken (`1`), and it is **never negotiated and never echoed**: every emitted header hard-codes `LEVIN_PROTOCOL_VER_1`, while a *received* version is latched into sticky per-connection state used for one purpose only — deciding whether an incoming bucket counts as a response | `levin_base.cpp:63-73` (`make_header` fixes the field); `levin_protocol_handler_async.h:618` (latch), `:516` (sole read); Rust `header.rs:20`, `:121` | `none` | 4 | — |
| PWC-A4 | Packet limit 256 KiB until the Levin handshake completes, raised to the session limit only by that completion | `header.rs:23`; `reader.rs:147`, `:153-169` | `pinned-not-re-derived` | 4 | — |
| PWC-A5 | Packet limit once a session is established is 100 MB (`DEFAULT_MAX_PACKET_SIZE`), inherited, not derived from any largest-legitimate-message argument | `header.rs:27`; `levin_base.h:86` | `pinned-not-re-derived` | 4 | PW-10 |
| PWC-A6 | **Unknown header flag bits are preserved verbatim by the codec** — `BucketHead` decode/encode is byte-identical for any signed header, and a test asserts that as a *requirement*, so the bits are accepted rather than rejected on ingress | `header.rs:29-30`, `:46-50`; test `:214-229` | `none` | 4 | PW-11 |
| PWC-A6a | **The codec property does not currently constitute a relay-carried covert channel**, and the distinction is recorded so the redesign does not inherit a threat that is not there. Unknown bits reach no consumer: `BucketReader` yields `Received::{Notification,Request,…}` carrying only `command` and `payload`, with flags dropped; and the C++ relay path re-frames rather than forwards — `relay_notify_to_list` calls `finalize_notify`, which builds a fresh header via `make_header` with known flags. **What the census asserts is the ingress-acceptance surface (PWC-A6), not propagation.** The channel would become real if a future relay forwarded a received header instead of re-framing | `reader.rs:73-87` (`Received` has no flags field); `net_node.inl:2177-2206`; `levin_base.cpp:51-73` | `none` | 4 | PW-11 |
| PWC-A7 | `return_code: i32` rides every bucket, including notifications where it is always 0 — an RPC-over-Levin affordance | `header.rs:102-103`, `:119` | `none` | 4 | PW-12 |
| PWC-A8 | `expect_response` is carried as a raw truthy `uint8_t`, not narrowed to `bool`, so a sender's `0x02` re-encodes unchanged | `header.rs:96-99`, `:128-130` | `spec` | 1 | — |
| PWC-A9 | Noise/fragment emit pads every message to exactly `noise_size`; fragment headers claim a full body, command `0`, B/E on first/last, middles flagless | `fragment.rs:47-127` | `KAT-port` | 4 | — |
| PWC-A10 | The wire has no compression: `0x10` is not a defined flag bit, so a compressed bucket is refused at ingress like any undefined bit. Rejected 2026-10-19 (`SHEKYL_P2P_PROTOCOL.md` PWD-T7): libzstd level 1 enlarged every block and transaction payload measured, compression before encryption is a size side channel, and it undoes the padding buckets | `rust/shekyl-levin/src/ingress.rs` (`FLAGS_DEFINED`) | `spec` | 1 | PWD-T7 |
| PWC-A11 | The reader latches on framing error (`Error::Poisoned`), and verifies the inner reassembled fragment signature the C++ `memcpy`s unchecked — both **stricter** than the oracle | `rust/shekyl-levin/src/lib.rs` crate docs (divergence census entries 1-2, 4). UPDATE 2026-12-25: the reader and that census are deleted with the frame codec | `spec` | 1 | — |

> **UPDATE 2026-09-10 — PWD-B5:** `return_code` is deleted; the live header is
> 29 bytes (`static_assert(sizeof(bucket_head2)==29)`). PWC-A2's 33-byte
> figure is the pin. PWC-A7 is discharged (deleted from the wire, not zeroed
> and ignored).

### 4.B p2p command schemas (1001 / 1002 / 1003 / 1007)

| ID | Commitment | Evidence | Class | B | Seeds |
| --- | --- | --- | --- | --- | --- |
| PWC-B1 | Four p2p commands exist: 1001 handshake, 1002 timed-sync, 1003 ping, 1007 support-flags. **1004-1006 are unallocated** — an absence, verified by the gap in the ID sequence at both stacks | `p2p_protocol_defs.h:196, 232, 267, 299`; `commands.rs:18-24` | `none` | 4 | — |
| PWC-B2 | `basic_node_data` carries exactly four fields: `network_id`, `peer_id`, `my_port`, `support_flags` | `p2p_protocol_defs.h:172-185`; `rust/shekyl-levin/src/payload/types.rs:18-27` | `none` | 4 | — |
| PWC-B3 | `rpc_port` and `rpc_credits_per_hash` are **absent** from the handshake and from peerlist entries — deleted as contrary to RT-9's no-public-RPC-advertisement posture | #587 (`cf3b13c29`); `RPC_TRANSPORT_POSTURE.md:559` UPDATE 2026-08-31; absence confirmed at `p2p_protocol_defs.h:172-185` | `ratified` | **2** | PW-14 |
| PWC-B4 | Handshake response carries the peerlist; timed-sync response carries it again — two peerlist-disclosure surfaces, not one | `p2p_protocol_defs.h:214`, `:246`; `commands.rs:65`, `:119` | `none` | 4 | PW-16 |
| PWC-B5 | `support_flags` advertises `FLUFFY_BLOCKS(0x01) \| ZSTD_COMPRESSION(0x02)`; a peer reporting 0 is re-queried out-of-band via 1007. **Both halves are public-zone-only**, which the row states because it changes what an anonymity-zone peer looks like on the wire: only `public_zone` is assigned `P2P_SUPPORT_FLAGS` at init, so anonymity zones advertise `0`, and `try_get_support_flags` returns early for any non-public zone — so an anonymity peer advertises nothing and is never re-queried | `cryptonote_config.h` at `ac3836de90` (lines 257–259); `net_node.inl:145-147` (public zone only), `:2613-2614` (early return), `:2771-2775` | `none` | 4 | — |
| PWC-B6 | Ping response echoes the responder's `peer_id`, and the back-ping caller **requires it to match** the handshake-advertised id or closes | `p2p_protocol_defs.h:280-290`; `net_node.inl:2585-2590` | `none` | 4 | PW-19 |
| PWC-B7 | `my_port` is zeroed when `--hide-my-port` is set or the zone cannot pingback; the back-ping is skipped entirely when it is 0 | `net_node.inl:2151-2160`, `:2512-2513` | `none` | 4 | — |

> **Ruled 2026-09-02 — `SHEKYL_P2P_PROTOCOL.md` PWD-I1/PWD-B10: 1003 `COMMAND_PING` is deleted, so three commands survive, not four.** Its only invoker was `try_ping`, whose one caller gated the inbound whitelist promotion PWD-I2 forbids. The command did not need its own argument; it fell when its consumer did.
>
> **UPDATE 2026-09-09 — PWD-B6:** `PWC-B5`'s advertised aggregate is now
> `ZSTD_COMPRESSION` (0x02) only. `FLUFFY_BLOCKS` (0x01) fell with 2001; 0x01
> is unassigned. The public-zone-only half of the row is unchanged.
>
> **Ruled 2026-10-19 — `SHEKYL_P2P_PROTOCOL.md` PWD-T7: support flags are
> deleted, so two p2p commands survive (1001, 1002).** With compression gone
> `ZSTD_COMPRESSION` negotiated nothing and the word was a constant zero:
> `basic_node_data` (PWC-B2) carries `network_id` alone, 1007 is refused as
> unknown dispatch (PWC-B1), and PWC-B5's re-query is gone with it. Capability
> negotiation, if needed, is designed at the genesis wire freeze.

### 4.C cryptonote notify schemas (2001-2010)

| ID | Commitment | Evidence | Class | B | Seeds |
| --- | --- | --- | --- | --- | --- |
| PWC-C1 | Nine notify commands: 2001-2004, 2006-2010. **2005 was never allocated** — recorded in the Rust as an explicit comment, absent in the C++ | `cryptonote_protocol_defs.h`; `notifies.rs:23` | `none` | 4 | — |
| PWC-C2 | `NOTIFY_NEW_TRANSACTIONS` carries `_` (padding, always stored even when empty) and `dandelionpp_fluff` (OPT, default **true**) — the stem/fluff bit is **in the clear on the wire** | `cryptonote_protocol_defs.h:141-149`; `notifies.rs:70-100`; `DAEMON_RELAY_PRIVACY.md:10758-10787` | `ratified` | **2** | — |
| PWC-C3 | `NOTIFY_NEW_BLOCK` (2001) still exists alongside `NOTIFY_NEW_FLUFFY_BLOCK` (2008) — two block-propagation paths that must agree on validation, on a chain with **no fluffy-block transition to justify the legacy one**. Both present at this pin; both dispatched (`cryptonote_protocol_handler.h:90`, `:96`) | `cryptonote_protocol_defs.h:115`, `:265`; handlers `.inl:519`, `:533` | `none` | 4 | PW-27 |
| PWC-C4 | `block_complete_entry.attestation_witness` is bounded **at the codec**, not at callers, so no p2p ingress can bypass the cap; the Rust twin duplicates the constant `8 + 256*(32+8+32+3385) = 885_000` (`SF-D8`: per-pass nonce, anchor height and delivery digest ahead of the signature) with a `const _: () = assert!` and a test asserting equality with the retention crate's authority | `cryptonote_protocol_defs.h:97-105`; `rust/shekyl-levin/src/payload/block.rs:23-25`, `:73-82` | `spec` | 1 | — |
| PWC-C5 | `CORE_SYNC_DATA` stores `cumulative_difficulty_top64` **unconditionally on store, OPT on load** — an asymmetry both stacks must reproduce exactly | `cryptonote_protocol_defs.h:205-208`; `rust/shekyl-levin/src/payload/types.rs:52`, `:91-95` | `KAT-port` | 4 | — |
| PWC-C6 | ~~`pruning_seed` rides `CORE_SYNC_DATA` and every peerlist entry, and is validated on ingest against the stripe range~~ **DELETED 2026-09-21** (`PDM-Q7`; see UPDATE below) | `cryptonote_protocol_defs.h:200`; `net_node.inl:2105` (census pin) | `none` | 4 | — |
| PWC-C7 | Per-command payload caps are a 13-entry switch; **unknown commands fall through to `size_t::max`**, leaving only the packet limit. **Three** entries are 128 MB and exceed the 100 MB packet limit by design, as their own comments note — `NOTIFY_NEW_BLOCK`, `NOTIFY_NEW_TRANSACTIONS` and `NOTIFY_RESPONSE_GET_OBJECTS`, i.e. the response path as well as the two announce paths | `connection_context.cpp:38-72`, the 128 MB arms at `:51`, `:53`, `:57` | `pinned-not-re-derived` | 4 | — |
| PWC-C8 | `block_complete_entry` serializes `txs` two different ways — object array when `pruned`, blob array otherwise — and the unpruned load path fills `prunable_hash` with zeros | `cryptonote_protocol_defs.h:76-96`; `rust/shekyl-levin/src/payload/block.rs:92-125` | `KAT-port` | 4 | — |

> **UPDATE 2026-09-21 — PWC-C6 deleted (`PDM-Q7`).** The census found the
> field on both wire homes with a nine-valued ingest validator. It was a
> durable, address-keyed, self-asserted attribute gossiped in every peerlist —
> `PWD-I1`'s forbidden shape — and with a uniformly-zero fleet its eight
> accepted non-zero values were free markers for topology tracing that the
> C++ candidate selection acted on. Deleted from `CORE_SYNC_DATA`,
> `peerlist_entry_base` (KV and VARINT maps) and `shekyl-levin` in one PR,
> with the validator and the stripe-aware selection. Both homes were
> `KV_SERIALIZE_OPT(…, 0)`, so a mixed fleet interoperates in either
> direction — no framing change; a stale key decodes ignored (tested in
> `payload_kats.rs`). Gate: `scripts/ci/check_no_stripe_engine.sh`. The row
> above is the census reading, not the present.

> **UPDATE 2026-11-09 — three commands added: 2015–2017, the bundle
> transport (`SO-D12` 4b; `ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, `SCS-P25`,
> `SCS-P27`, `SCS-P28`).** Not inherited, so not census rows: recorded here
> so the enumeration stays the whole live surface. 2015
> `NOTIFY_NEW_BUNDLE` carries `reference` and `body`, both strings; 2016
> `NOTIFY_REQUEST_BUNDLE_BODIES` carries `hashes`, prunable hashes as one
> POD blob; 2017 `NOTIFY_RESPONSE_BUNDLE_BODIES` carries `bodies`, an
> object array of `{hash, body}`. All three are notifications owned by
> chain sync through the session layer's dispatch table
> (`rust/shekyl-levin/src/payload/bundles.rs`,
> `rust/shekyl-chain-sync-runtime/src/bundles.rs`). A bundle is fluffed:
> it has no Dandelion++ stem, because `0x0C` already makes its author
> public. Caps and their derivations are `SHEKYL_P2P_PROTOCOL.md` PWD-B3.
>
> **UPDATE 2026-11-09 — PWC-C4's field is `bundle_references` (the switch's
> C2; `ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5).** A block's sidecar is its
> section: an array of strings, one undecoded reference each, the key
> omitted when the block admits no bundle. It is bounded **at the codec**,
> as PWC-C4 required of the witness, by count: at most
> `MAX_BUNDLE_REFERENCES` (500, `W₂`'s ruled upper edge), refused past that
> on encode and on decode. The witness and its 885,000-byte cap are gone. The
> same key carries the references on the sync bodies (2014). A reference that
> does not parse is CEN-J29's refusal of the block, not a framing fault.
>
> **UPDATE 2026-11-09 — the sync bodies (2014) carry `bundle_bodies` too (the
> switch's C3).** Beside the references, a body carries the bundle bodies its
> server holds, as an array of strings in no set order; the asker matches each
> to its reference by the prunable hash it hashes to (§7.5). Bounded at the
> codec, by count, at the same 500 on encode and decode; the response's
> string and field limits are derived from the response's own length, each
> bundle string taking at least a reference's fixed fields
> (`MIN_BUNDLE_REFERENCE_LEN`), and their encoded bytes count toward
> `BODIES_RESPONSE_BYTES`.
> 2008 carries references only: a body the announcing node did not send is
> fetched by 2016.

> **Ruled 2026-09-09 — `SHEKYL_P2P_PROTOCOL.md` PWD-B6: 2001 `NOTIFY_NEW_BLOCK` is deleted, so eight notify commands survive, not nine.** Both were one handler at this pin; the command id was the only distinction. Live identifiers: `NOTIFY_NEW_COMPACT_BLOCK` (2008) and `NOTIFY_REQUEST_COMPACT_MISSING_TX` (2009). `P2P_SUPPORT_FLAG_FLUFFY_BLOCKS` (0x01) fell with 2001; 0x01 is unassigned.

### 4.D Peerlist, peer identity, persisted store

| ID | Commitment | Evidence | Class | B | Seeds |
| --- | --- | --- | --- | --- | --- |
| PWC-D1 | Peerlists are disclosed up to `P2P_MAX_PEERS_IN_HANDSHAKE = 250` per message; a peer sending more is refused as spamming | `cryptonote_config.h` at `ac3836de90` (lines 186–187); `net_node.inl:2123-2127` | `none` | 4 | PW-16 |
| PWC-D2 | The disclosed head is **anonymized**: sampled over the whole white list, shuffled, truncated to depth, `last_seen` zeroed — an explicit defence citing Cao et al. eprint 2019/411 | `net_peerlist.h:296-331`. **Examined and kept: PWD-I2** — *"Ruled — kept unchanged; it is a real defence, and PWD-I2 restricts acceptance rather than disclosure, so nothing in this cluster constrains it"*. Same re-class rule as PWC-E7, and the third and last row that meets it | `ratified` | **2** | PW-16 |
| PWC-D3 | White list capped at 1000, gray at 5000, both evicting by oldest `last_seen` | `cryptonote_config.h` at `ac3836de90` (lines 175–176); `net_peerlist.h:219-232` | `pinned-not-re-derived` | 4 | — |
| PWC-D4 | `peer_id` is a per-process random `uint64` regenerated at every start, **never persisted**; anonymity zones use the fixed sentinel `1` | `net_node.inl:147`; `net_node.h:180`, `:309` | `none` | 4 | PW-14, PW-19 |
| PWC-D5 | The anchor **record** carries `(adr, id, first_seen)`, but the container's **keys are not that tuple**: `anchor_peers_indexed` has one `ordered_unique` index on `adr` and one `ordered_non_unique` index on `first_seen`, and **`id` is not indexed at all** — it is carried data. The list is persisted, and its KV map is never sent, so anchors reach the wire through no command | `p2p_protocol_defs.h:93-112` (record); `net_peerlist.h:191-199` (indices); `net_peerlist.cpp:156` (load) | `none` | 4 | PW-18 |
| PWC-D6 | Outbound connection-continuity matching uses **address**, with `peer_id` only a secondary public-zone check — existing code already treats address as bookkeeping, distinct from trust-by-identity | `net_node.inl:1219`, `:1244` | `none` | 4 | PW-18 |
| PWC-D7 | Persisted store version is 7 with **drop-on-load** and no migration shim; `peerlist_entry` boost version is 4 with a local `ver < 4` throw. The drop includes the anchor list, so one bootstrap runs without anchor-set eclipse resistance | `net_peerlist.cpp:53`, `:84`; `net_peerlist_boost_serialization.h:44`, `:217-224`; #587 body | `ratified` | **2** | — |
| PWC-D8 | The dual stack's **field parity is structurally tested, not byte-pinned**: `payload_kats` asserts round-trips and the deleted-fields pin, but the C++ emitter half is covered only by the `#[ignore]`d live `dual_stack.rs` run | #587 body ("it does **not** cover the C++ emitter"); `rust/shekyl-levin/src/lib.rs:44-47` | `examined-disposition` | 4 | LV-3 |
| PWC-D9 | *Records-was:* `sanitize_peerlist` drops loopback/local, and for **IPv4 only** drops `ip == 0 \|\| port == 0`. The ipv6/tor port-0 asymmetry is pre-existing and tor's port-0 semantics were disputed (`tor_address::unknown()` is port 0). **RULED 2026-10-11 (Rick):** a network-learned address with port 0 is refused at `admit_gray` on every address type, so `tor_address::unknown()` never enters from the network. The check lands with slice 1 increment 3 in PR-3; `sanitize_peerlist` stays until slice 4 | `net_node.inl:2088-2118`; #587 body names it for this census | `examined-disposition` | 4 | — |
| PWC-D10 | A peerlist whose entries are not all from the sender's own zone is refused wholesale | `net_node.inl:2132-2140` | `none` | 4 | — |
| PWC-D11 | A peer is added to the white list **only after a successful back-ping**, which is the sole path from inbound contact to white-list membership | `net_node.inl:2741-2769`; `p2p_protocol_defs.h:262-266` | `inherited-defensive` | 4 | — |

### 4.E Connection management and cadence (behavioral)

| ID | Commitment | Evidence | Class | B | Seeds |
| --- | --- | --- | --- | --- | --- |
| PWC-E1 | Timed-sync fires on a **fixed 60 s** cadence with no jitter, to every handshaked connection at once | `cryptonote_config.h` at `ac3836de90` (line 184); `net_node.h:618`; `net_node.inl:2023`, `:2063-2085` | `none` | 4 | PW-28 |
| PWC-E2 | **There is no rate limit on Ping, Timed-Sync or handshake.** Verified as an absence against the enumerated frontier (§2.2b): no token bucket, no per-peer counter, no minimum interval guards any of the four invoke entry points | `net_node.h:476-479` handlers `net_node.inl:2640`, `:2689`, `:2788`, `:2164` — none consults a rate structure | `none` | 4 | PW-15 |
| PWC-E3 | Five node-server idle timers: handshake 60 s, connections-maker 1 s, gray housekeeping 60 s, peerlist store 1800 s, incoming-connections check 3600 s — all fixed, none jittered | `net_node.h:618-622` | `pinned-not-re-derived` | 4 | PW-28 |
| PWC-E4 | **Three** protocol-handler timers drive behavior — idle-peer kick 8 s, standby check 100 ms, **sync search 101 s** — all three driven from `on_idle` | `cryptonote_protocol_handler.h:183-185`; `.inl:1677-1683` | `pinned-not-re-derived` | 4 | — |
| PWC-E4a | A **fourth timer is declared and never driven**: `m_bad_peer_checker` (`once_a_time_seconds<43>`) has exactly one occurrence in the tree — its declaration — and `on_idle` does not call it. A cadence constant that no code reads is not a cadence; it reads as one to anyone auditing the header, which is how a 43-second period gets carried into a redesign that never had it | `cryptonote_protocol_handler.h:186`; tree-wide grep returns the declaration only | `none` | 4 | — |
| PWC-E5 | Idle peers are kicked at 240 s since last request (`IDLE_PEER_KICK_TIME`); peer score starts at 0 and a peer is dropped at `DROP_PEERS_ON_SCORE = -2` | `cryptonote_protocol_handler.inl:80`, `:85`, `:2715-2725` | `pinned-not-re-derived` | 4 | — |
| PWC-E6 | Outbound budget: `WHITELIST_CONNECTIONS_PERCENT = 70` white / remainder gray, with `ANCHOR_CONNECTIONS_COUNT = 2` filled first; the default out-degree itself is **Rust-owned** via `shekyl_p2p_default_out_peers()` | `cryptonote_config.h` at `ac3836de90` (lines 193–195 and 178–183); `net_node.inl:1828-1839` | `ratified` | **2** | PW-17 |
| PWC-E7 | **A double-spend is a no-drop offense**: a conflicting tx sets `m_verifivation_failed` *and* `m_no_drop_offense`, and `handle_notify_new_transactions` drops only when `!m_no_drop_offense`. The check is against the **pool's** `m_spent_key_images`, so it covers a pool-held conflict, not only a chain-spent one | `tx_pool.cpp:283-293`, `:1676-1696`; `cryptonote_protocol_handler.inl:926-931`; provenance `f7fd209ed` (jeffro256, 2024-03-07). **Examined and kept — PWD-B7 (`SHEKYL_P2P_PROTOCOL.md`), implemented P2P-3.** The ruling states the principle the four-condition list only exhibited, and the implementation makes it affirmative: `m_no_drop_offense` is gone, the drop keys on `shekyl_drop_verdict_severs`, and a double-spend classifies `SHEKYL_DROP_VERDICT_POLICY_OR_STATE` at the pool guard (`tx_pool.cpp:295`) **and** at the three `Blockchain::have_tx_keyimg_as_spent` arms inside `check_tx_inputs` (`blockchain.cpp:3620`, `:3649`, `:3679`) that this row did not reach. **The trigger's SCOPE is part of what is ratified, not only the verdict.** `tx_memory_pool::have_tx_keyimg_as_spent` consults the POOL's `m_spent_key_images` exclusively — a conflicting tx2 arriving while tx1 sits in our pool, which is the D++ arm below; it is a DIFFERENT function from `Blockchain::have_tx_keyimg_as_spent`, which consults the chain, and the two are covered by different sites. A verdict type preserves *that* a no-drop occurs but not *the scope of the condition producing one*, so the pool consultation is pinned by `scripts/ci/check_drop_verdict_classification.py` rather than left to the type. **Re-class rule, stated because it is invisible otherwise:** a row moves to `ratified` when a design round **examined an INHERITED DEFENCE and kept it**. The rule is written as an act rather than as a prior class value, because a justification citing the column this edit changes points at something the row no longer says. "Inherited defence" is what carries the scope: a ruling that merely supplies a missing record is a different act, so `none` rows a round kept (PWC-A1, PWC-A10, PWC-D10) are outside it. Examined-and-**deleted** does not qualify (PWC-D11), nor does unruled (PWC-E14). | `ratified` | **2** | §5.2 |
| PWC-E8 | **Three other** tx classes are also no-drop offenses: fee-too-low, oversized `tx_extra`, non-zero unlock time. The fourth `m_no_drop_offense` site in the file is the double-spend of PWC-E7 and is not re-counted here | `tx_pool.cpp:257`, `:267`, `:276` (double-spend at `:291` belongs to PWC-E7) — **examined and kept: PWD-B7 rules each of these three separately** (`:257` fee-too-low describes OUR state; `:267` and `:276` describe the input but fail a rule that is ours rather than universal — both conjuncts load-bearing, each catching two of the four sites). P2P-3 implements them as affirmative `SHEKYL_DROP_VERDICT_POLICY_OR_STATE` classifications rather than carve-outs from a droppable default. Same re-class rule as PWC-E7: examined and **kept** | `ratified` | **2** | — |
| PWC-E9 | `drop_connections(address)` drops **every** connection sharing a host and adds a host-fail score of 5. Four call sites, all on the block-sync path: prepare-failure, tx-parse failure, verification failure, orphaned block | `cryptonote_protocol_handler.inl:1467, 1494, 1528, 1548`, definition `:2842-2863` | `none` | 4 | §5.2 |
| PWC-E10 | Host blocking: 10 fails before block, 24 h block time; failed-address suppression is 1 h public / 240 s anonymity-zone, the latter **derived at the p90 of measured Tor post-restart recovery** with the derivation recorded beside the constant. *Superseded 2026-10-24 (the gray lifecycle): the failed-address memory is deleted; a failed test cools its address 2 min doubling to 1 h on every connector, and only proven misbehaviour drops it (`P2P_3_SLICE_3_DIALER_BRIEF.md`)* | `cryptonote_config.h` at `ac3836de90` (lines 199–255) | `ratified` | **2** | — |
| PWC-E11 | `has_too_many_connections` caps inbound per host at `--max-connections-per-ip` (default 1) and **only on the public zone** — it returns false, i.e. permits, on every anonymity zone | `net_node.inl:3083-3105`; `net_node.cpp:179` | `examined-disposition` | 4 | — |
| PWC-E12 | An arrival is stemmed **whatever transport it arrived on**; the inherited `forward` class and its clearnet-bridge delay were deleted with their mechanism | `cryptonote_protocol_handler.inl:885-926`; `cryptonote_config.h` at `ac3836de90` (lines 145–166); Q12-U2 (PR #459) | `ratified` | **2** | — |
| PWC-E13 | Relay-to-list compresses once and reuses the buffer across every recipient, choosing compressed only when strictly smaller | `net_node.inl:2177-2206` | `none` | 4 | PW-13 |
| PWC-E14 | Self-connection is detected by `peer_id` equality **on the public zone only** — deliberately, so an attacker cannot confirm a clearnet/tor co-identity by observing a rejection | `net_node.inl:2718-2725`, `:1114-1119` | `inherited-defensive` | 4 | PW-19 |

### 4.F Dead and latent wire surface

| ID | Commitment | Evidence | Class | B | Disposition candidate |
| --- | --- | --- | --- | --- | --- |
| PWC-F1 | `network_address_old` (`ip`, `port`) has **no caller** outside `debug_utilities/object_sizes.cpp` — a pre-typed-address fossil. Its last real caller died in `df6179b6c` *"p2p: remove backward compatible peer list"*, a lineage-era commit | `p2p_protocol_defs.h:58-67`; only refs `object_sizes.cpp:91-92` | `—` | **3** | Rule 60 dead-branch removal. Delete the two `object_sizes.cpp` lines with it or the debug build breaks |
| PWC-F2 | `connection_entry_base` / `connection_entry` has **zero callers tree-wide** — no producer, no consumer, not even the size printer | `p2p_protocol_defs.h:114-133`; tree-wide grep returns only the definition; last caller removed in `68ba2887c` *"p2p: remove old debug commands"* (2020-03-20) | `—` | **3** | Rule 60 dead-branch removal, **p2p-lane** work |

**Provenance checked, and it refuted this census's first guess.** An earlier
draft of PWC-F2 supposed the struct was stranded when RK-5a deleted
`connection_info` / `get_connections()`. `git log -S` puts the last caller's
removal at `68ba2887c` (2020-03-20) and `git show d468625e0` never mentions
`connection_entry` at all, so **RK-5a did not strand it: both structs have
been dead since the Monero lineage**, inherited that way and carried ever
since. The correction matters for routing as much as for accuracy — these are
rule-60 inherited-dead removals belonging to whoever owns
`p2p_protocol_defs.h`, not residue of the RPC cutover, and sending them to
the RK lane on the strength of the guess would have put them in a PR whose
validation surface has nothing to do with them. Recorded rather than quietly
amended, because "no callers, therefore *this* change killed it" is a
hypothesis that needs `git log -S` before it is written down as a cause.
| PWC-F3 | `network_config`'s KV map is **never sent** — the struct is local config (`net_node.h:313`). Latent, and it would advertise `packet_max_size = P2P_DEFAULT_PACKET_MAX_SIZE = 50 MB` while the **enforced** limit is `LEVIN_DEFAULT_MAX_PACKET_SIZE = 100 MB` — a 2× disagreement that is harmless only because nothing serializes it | `p2p_protocol_defs.h:152-170`; `cryptonote_config.h` at `ac3836de90` (line 185); `net_node.h:388`; `levin_base.h:86` | `none` | 4 | Delete the map, or reconcile the constants — **not both left as-is** |
| PWC-F4 | The KV map serializes 5 of `network_config`'s 8 members; `ping_connection_timeout`, `connection_timeout` and `send_peerlist_sz` are unserialized | `p2p_protocol_defs.h:154-169` | `none` | 4 | Subsumed by PWC-F3's disposition |

---

## 5. The register's §7 tasks, run as census work

### 5.1 Task 1 — PW-17's tenure split against §12.10's actual mechanism

**Verdict: the split is neither confirmed nor falsified by §12.10, because
§12.10 does not contain the mechanism PW-17 asks to be checked against.**

Read in full at this pin: §12.10 is `:2480-2542`. Its content is
work-based admission (`:2488-2500`), the two-`g_max` split (`:2502-2506`), the
three-regime eclipse table (`:2508-2512`), the pool-share consequence
(`:2514-2520`), a thin pinning-is-safe passage (`:2522-2532`), and Q4 reframed
(`:2534-2541`). **Anchors appear in exactly one line (`:2512`), inside the
full-eclipse row.** There is no inbound-vs-outbound tenure specification
anywhere in the section.

The material PW-17 actually needs is **outside** §12.10: §6.10 `:1009-1022`
(behavioural floor, guard-pinning, `ANCHOR_CONNECTIONS_COUNT = 2` as seed,
address family ruled out as an admission basis) and `:1024-1042` (the pinning
tax), plus §7 `:1333-1416` (pinning as structural lever; `:1380-1385`
pin-vs-epoch layering, `:1386-1394` the anchor relationship, `:1395-1399` pin
lifetime, `:1400-1403` re-draw at formation).

So PW-17's status is **corrected, not resolved**: it is not "verify against
§12.10", it is "verify against §6.10 + §7, which is where the mechanism lives."
Recorded as PWC-X4. The verification itself is P2P-2's, and it now has the
right pointers.

Two further cautions the read surfaced, both of which would have silently
corrupted a P2P-2 round that trusted §12.11 as current spec:

- §12.11 carries **two superseding banners** (`:2545-2553`, `:2555-2574`): the
  Exploit tier is **deleted** as D++ §4.5 version-checking, and the mechanism
  reduces to a **uniform random draw over the non-cooled admissible set**
  (§§52/53/54 at `:9484`, `:9607`, `:9713`). The body below the banners reads
  as live spec and is not.
- `ρ` is **not mentioned in §12.10 at all.** The register attributes the
  underspecified-blocked-on-Q-10 status to it; the actual statements are at
  `:37-41` (status header), `:1254-1265`/`:1286-1292`/`:1327-1332` (§7),
  `:1293-1308`, `:2080-2090` (§12.6) and the canonical `:2872-2890` (§13.5,
  "`ρ` is *underspecified*, not *undecided-pending-judgment*"). PW-25's claim
  survives; its citation does not.

### 5.2 Task 2 — `drop_connections` against the Shi et al. mechanism

The paper was **not in the local corpus** and the register cites it only by
paraphrase, so it was fetched and read at source rather than checked against a
summary: Shi, Peng, Lan, Ge, Liu, Wang, Wang, *Eclipse Attacks on Monero's
Peer-to-Peer Network*, NDSS 2025.

**The attack as the paper actually states it** (§III): 1,020 public IPs, no
target restart, minutes to completion, in three sub-attacks —
① **graylist attack** (§III-A): 20 inbound connections carry 250 trash peer
records each in delayed timed-sync responses, filling the 5,000-entry FIFO
graylist; ② **whitelist attack** (§III-B): 1,000 IPs cycled as inbound
connections so their records re-enter the whitelist with refreshed `last_seen`,
which is what makes them preferred for outbound selection; ③ **connection
reset** (§III-C): force the victim to drop its benign peers, whereupon it
refills outbound slots from the now-poisoned whitelist.

③ has two arms, and **the census verdict differs between them:**

- **Private-transaction arm** — requires the victim to expose RPC and accept
  `send_raw_transaction(do_not_relay=true)`, which the paper says means nodes
  started with `--public-node`. **Structurally inapplicable to Shekyl:** RT-9
  removed `--public-node` and `/get_public_nodes`
  (`RPC_TRANSPORT_POSTURE.md:333-373`, ruled 2026-08-21), and #587 finished the
  disposition by deleting the P2P-side advertisement. This arm has no entry
  point here. Class `ratified` — the removal was examined and recorded.
- **Dandelion++ arm** — transport-independent, applies to every node. Proxy
  sends stem `tx1` to the victim and simultaneously fluffs conflicting `tx2` to
  the network; the victim's neighbours forward `tx2` back, and **the
  double-spend conflict is what drops the connections.**

**Against the D++ arm, the tree currently refuses the drop.** `handle_notify_
new_transactions` drops only on `!tvc.m_no_drop_offense`
(`cryptonote_protocol_handler.inl:926-931`), and the pool sets
`m_no_drop_offense = true` on exactly the double-spend path
(`tx_pool.cpp:283-293`). **Superseded at the tree by PWD-B7's implementation
(P2P-3): the flag is gone.** The refusal stands and is now affirmative rather
than a carve-out from a droppable default — the drop keys on
`shekyl_drop_verdict_severs(tvc.m_drop_verdict)`, and a double-spend classifies
`POLICY_OR_STATE`. The census's reading of *why* it refuses is unchanged. The guard condition was checked rather than assumed:
`have_tx_keyimges_as_spent` consults the **pool's** `m_spent_key_images`
(`tx_pool.cpp:1676-1696`), which is the paper's case — `tx1` sitting in the
pool when `tx2` arrives — not merely a chain-spent image.

**This was `inherited-defensive`, and is now `ratified`.** The commit is
`f7fd209ed` — *"tx_memory_pool: make double spends a no-drop offense"*,
jeffro256, **2024-03-07**, i.e. upstream Monero's own response, predating the
paper's publication. When this census was written Shekyl had no record
examining it, so under rule 16 it was a defence we had inherited and not
chosen: **a rewrite that re-derives the tx-ingest path from the census would
drop it silently unless this row exists.**

**PWD-B7 is now that record, and P2P-3 implemented it.** The ruling states the
attributability principle the carve-out list only exhibited, so the refusal is
a decision rather than an inheritance, and the drop keys on an affirmative
`SHEKYL_DROP_VERDICT_ATTRIBUTABLE_FORM` instead of the absence of a flag.

**The scope above is part of what is ratified, and it needed its own pin.** A
verdict type preserves *that* a no-drop occurs; it does not preserve *the
scope of the condition producing one*. A port that faithfully inherited
`DropVerdict`, passed every verdict test, and narrowed this trigger to
chain-spent images would look discharged while removing the paper's case
entirely — and the fold cannot exclude that, because it governs verdict
transitions rather than trigger scope. So
`scripts/ci/check_drop_verdict_classification.py` asserts both halves: that
every double-spend rejection classifies itself `POLICY_OR_STATE`, and that
`tx_memory_pool::have_tx_keyimg_as_spent` still reads the pool's
`m_spent_key_images`. Note the two same-named lookups are **different
functions** — the pool's takes a txid and reads the pool's set, while
`Blockchain::have_tx_keyimg_as_spent` reads the chain — and both classes of
arm are covered, at different sites.

**What the gate does not prove**, so it is not read as more: it asserts the
pool consultation is *present*, not that it is *reached*. A refactor adding a
chain check in front and leaving this one dead would pass. Closing that needs a
live-pool behavioural test — tx1 admitted, conflicting tx2 submitted, assert no
drop — which needs a Blockchain and a DB, so it belongs in `core_tests` rather
than in a grep gate. That residue stays open and named.

Three residues stay open and are not closed by the above:

1. **Sub-attacks ① and ② are unaddressed.** The graylist is FIFO-5000 and
   accepts unvalidated records from timed-sync responses (PWC-D3, PWC-D10);
   the whitelist re-entry path is the back-ping (PWC-D11). The paper's
   countermeasures (§VII-A) — restrict timed-sync peerlists to outbound
   connections, or cap records per connection — are **unimplemented here**.

   > **Dispositioned 2026-09-02 — PWD-I2 (`SHEKYL_P2P_PROTOCOL.md`), three
   > rules; the tree is still as described above.** Recorded here because this
   > paragraph names ②'s channel correctly and the first version of that ruling
   > still missed it: **both countermeasures listed above are scoped to
   > *records*, and ② sends none** — its channel is the back-ping insert
   > (PWC-D11), which puts the connecting peer into the white list directly.
   > That framing is the likely provenance of the error, so anyone implementing
   > ②'s fix should read §VII-A at source rather than this paraphrase. PWD-I2's
   > third rule is stated over the **asset** — *the white list may be written
   > only for connections this node initiated* — for that reason.
2. **`update_sync_search()`'s 101 s random non-anchor disconnect**, which the
   paper names as an independent connection-dropping lever (§II-D3), is present
   at this pin as `m_sync_search_checker` (PWC-E4).
3. **`drop_connections` remains reachable on the block path** (PWC-E9): four
   sites, each dropping *every* connection sharing a host, with a host-fail
   score of 5. The paper's arms are tx-shaped, so these are not the same lever
   — but they are the same *shape* of lever, and no equivalent
   no-drop-offense analysis has been done for block-path failures.

### 5.3 Task 3 — PW-22's reading list: does the firewall cover submission?

**Verdict: the coverage gap is real and remains open; the reading closes the
question of where it is, not what it is.**

The reading list was worked at this pin. `derive_socks_user` is confirmed
**still at `rust/shekyl-p-transport/src/lib.rs:134`**, deriving a per-persona
SOCKS username by cSHAKE256 over the full canonical `P` id, with consumers in
`shekyl-p-transport/tests/circuit_isolation.rs:172, 450-453`. The GF-7 cover-blindness
finding is at [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md)
`:2004-2032` — worst-arm `r ≈ 1.86` flat across `N ∈ [2,16]`, `r < 2`
structurally blind to cover; **the finding stands, only the instrument was
made fail-closed** (2026-07-23). The cover-is-always-protocol-added ruling is
**not** in that document — it is
[`ARCHIVAL_BOND_CONSTRUCTION.md`](ARCHIVAL_BOND_CONSTRUCTION.md) `:410-427`,
maintainer-corrected 2026-07-22 (DS-PR-2). The SH arc's own doc
([`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md) §9.7
`:1720-1850`, custody anchors `:885`, `:969`) states the serving host receives
**derived bundles only** — it speaks to serving and is silent on submission.

So: the P-transport lane denies persona linkage **for the paths it covers**,
and no document in the reading list extends that to the serve-credit
submission path. The submission path itself is in the clear by design
(`blockchain.cpp:5314` reads `sc_p_id` straight off the vin). The gap is
therefore **located and confirmed open**, and it is a *design* question for
P2P-2, not a census finding — recorded as PWC-X5.

**What this census adds is a sharper boundary than "unbuilt".** Production
submission *does* exist: `BroadcastSubmitter::local` is a production
constructor that pre-binds `BroadcastPosture::Local`
(`engine/transaction_submitter.rs:537-539`, above the `#[cfg(test)]` boundary
at `:599`), and the index's own row records the lane as **Live (`Local`
posture)** with `PerP` awaiting 2d-2. The per-`P` arm exists in `for_posture`
(`:522`) but every selection of `BroadcastPosture::OwnRemote` in the tree is
inside tests. There is also no `#[allow(dead_code)]` anywhere in
`shekyl-p-transport`, and `PTorClient` is used in production by
`engine/prpc.rs`.

So the gap is **not** that submission is unbuilt — it is that the submission
that runs goes through the `Local` posture, and **no production caller selects
the per-persona arm**, which is precisely the arm PW-22 asks about. That is a
narrower and falsifiable claim: name a production call site selecting
`OwnRemote` and this row is refuted.

### 5.4 Task 4 — must guard-pinning survive a full reconnect?

**Answer at the tree: yes, and it already does — but by address, and only
across restarts, not within a session.**

Anchors are persisted (`net_peerlist.cpp:156`), reloaded at start, and dialled
before the general peerlist (`net_node.inl:1839`). Anchor selection
(`:1438-1469`) keys on `pe.adr` for the used/allowed/recently-failed checks —
`is_peer_used(anchor_peerlist_entry)` (`:1230-1252`) matches outbound
connections on `peer.adr == cntxt.m_remote_address`, with `peer.id` consulted
only on the public zone.

**`first_seen` is not merely a log value, and the correction matters to the
tenure question rather than being a detail.** It is the container's second
index (`net_peerlist.h:191-199`), and `get_and_empty_anchor_peerlist`
(`:504-517`) drains through `get<by_time>()` — i.e. in `first_seen` order —
while `make_new_connection_from_anchor_peerlist` returns after the **first**
candidate that connects. So `first_seen` decides *which* anchors get the two
slots when more than two survive, even though it never participates in
recognizing a peer. Recognition is by address; **ordering is by tenure age**,
and a redesign that keeps the former while dropping the latter would silently
change which peers get pinned.

So the cross-reconnect recognition key PW-17 wondered about **exists today and
is the address**, which is consistent with PW-18's rule that the recognition
key is never a wire field: nothing about anchor tenure is serialized to a peer.
`ANCHOR_CONNECTIONS_COUNT = 2` is the seed count, not a tenure duration.

> **Corrected 2026-09-02 — the constant is the *configured* seed count, and the
> dial path does not deliver it.** `get_and_empty_anchor_peerlist` drains every
> persisted anchor into a caller-local vector and clears the container;
> `make_new_connection_from_anchor_peerlist` returns after the **first**
> successful dial, and only that peer is re-inserted. A cold restart therefore
> gets **at most one** anchor-backed connection — zero if every anchor fails to
> handshake — and loses the rest of the persisted set. PWC-E6's `= 2` above
> reads the same way and carries the same correction. Recorded as
> `inherited-defensive`; owned by `SHEKYL_P2P_PROTOCOL.md` PWD-I4 and a
> FOLLOWUPS row.

The caveat that matters for P2P-2: **#587's store bump drops the anchor list
on first load after upgrade**, so anchor tenure does not survive a store
version change — one bootstrap runs without it (PWC-D7). Recorded as PWC-X6.

### 5.5 Task 5 — PW-3's pattern attribution

**Not runnable as census work, and recorded as such rather than guessed.** The
NoisePQC++ table (`2608.00954v1_Noise_PQC.pdf`) is not in the repository;
it is in the maintainer's local reference corpus
(`~/Nextcloud/Documents/`), outside this census's pinned subject. The register's
own instruction stands unchanged — re-read the table before quoting any
pattern's byte count in the P2P-2 brief; the ~14× magnitude is not what is in
doubt, the NN-vs-XX attribution of the 192 B classical figure is. Recorded as
PWC-X7, owner P2P-2.

> **DISCHARGED 2026-09-01 — forward pointer, not a rewrite.** The finding above
> is left as it was read at this census's pin, because that is what a pinned
> instrument is for. What has since changed: the paper **is** in the corpus
> (`shekyl-dev` `4cabe8ef2`; it was never in `shekyl-core`, which is what the
> census could see), and the attribution is now resolved. It was wrong twice —
> the source is **Fig. 4(c)**, not Fig. 6, and the `~14×` / 192 B pair belongs
> to **XX**, while `NN` is **80 B at 33.0×** (NoisePQC++ §6.2(e), stated in
> prose). Both are whole-handshake totals, not first-flight. **The requirement
> those figures were gathered for is retired** — see the register's PW-3 /
> PW-3a. So this row's own instruction, "re-read the table before quoting any
> pattern's byte count", is satisfied and no longer owed.

---

## 6. PW-row accounting — seeds, and where the tree does not confirm them

PW rows are **seeds, not substitutes**: every one is cited by id and none is
carried forward on the register's authority alone. All 28 resolve here.

| PW | Disposition at this pin |
| --- | --- |
| PW-1, PW-2, PW-6, PW-7 | **Off-tree** — literature/prior-art claims about Noise/PQC with no Shekyl code to census. Carried to P2P-2 unexamined by this instrument |
| PW-3 | **Not verifiable here** — see §5.5 (PWC-X7) |
| PW-4, PW-5 | **Off-tree**, and conditional on a pattern choice not yet made. See §7 note |
| PW-8 | **Ruled (gossip) in the register**, no tree surface yet — no rekey mechanism exists on this wire to census |
| PW-9 | **CONFIRMED** → PWC-A1 |
| PW-10 | **CONFIRMED** → PWC-A5, and **extended**: a second, disagreeing packet-size constant exists (PWC-F3) |
| PW-11 | **CONFIRMED** → PWC-A6; the preservation is asserted by a test, so it is a requirement, not an accident |
| PW-12 | **CONFIRMED** → PWC-A7; **discharged 2026-09-10 by PWD-B5** |
| PW-13 | **CONFIRMED** → PWC-A10, PWC-E13 |
| PW-14 | **HALF REFUTED AT THE TREE.** `rpc_port` is **gone** (#587) — the register's `p2p_protocol_defs.h:180-196` pointer no longer resolves to it. The `peer_id` half stands → PWC-D4 |
| PW-15 | **CONFIRMED as an absence** → PWC-E2, grounded against the enumerated frontier per rule 47 |
| PW-16 | **CONFIRMED and narrowed** → PWC-D1, PWC-B4; the disclosure is **anonymized** (PWC-D2), which the register's "full 250-peer list" phrasing understates |
| PW-17 | **RE-POINTED, not resolved** → §5.1, PWC-X4 |
| PW-18 | **CONFIRMED** → PWC-D5, PWC-D6; the register's `net_node.inl:1225` pointer is `:1219` at this pin |
| PW-19, PW-19a | **CONSISTENT with the tree** → PWC-D4, PWC-B6, PWC-E14. Citation block folded below |
| PW-20, PW-21 | **Off-tree** — Sybil-replacement scope and a rejected proposal; no wire surface |
| PW-22 | **LOCATED, still open** → §5.3, PWC-X5 |
| PW-23, PW-23a, PW-24, PW-25, PW-26 | **Designed, not built** — nothing to census; PW-25's `ρ` citation corrected in §5.1 |
| PW-27 | **CONFIRMED** → PWC-C3, at `:115` / `:265` (register said `:184` / `:334`, pre-#587 line numbers); **discharged 2026-09-09 by PWD-B6** |
| PW-28 | **CONFIRMED** → PWC-E1, PWC-E3; every cadence on this surface is fixed and unjittered |

**Fail-to-find is reported, not reconciled.** Three register pointers do not
resolve at this pin — PW-14's `rpc_port`, PW-27's line numbers, PW-18's
`:1225` — and one register claim is refuted outright (PW-14's `rpc_port` half).
The dispatch brief's own premise that **Q12-U1/U2 are open** is likewise
refuted (PWC-X1). None of these were silently corrected upstream.

### 6.1 PW-19a's citation block, folded in as this row's evidence

The no-authentication-between-unknown-peers constraint has **no single landed
sentence**; three independent rulings jointly entail it, and that is how it is
cited — jointly, which is stronger than one sentence and inoculates against
the "but no doc actually says it" form of re-litigation:

1. **Scope** — `RPC_TRANSPORT_POSTURE.md` §2.1 (`:101-107` at this pin; the
   register's `:99-106` is one line short): "The peer-to-peer layer talks to
   strangers by construction… P2P is adversarial by design and hardened
   separately."
2. **Mechanism** — `DAEMON_RELAY_PRIVACY.md` §12.10 (`:2480`, `:2498`):
   admission is "transport-blind (work, not identity)"; `:7396` confirms the
   toll is paid in work precisely so a fresh peer needs no cross-session
   identity.
3. **Anti-ruling** — `Q12_D6A_PEER_DISCOVERY_RUN.md` (`:2910-2917`): a stable
   p2p-layer identity "would hand back the linkage the transport layer is
   built to deny", with identity-as-signal rejected twice (`:2979`, `:3013`).

The tree is **consistent with all three**: `peer_id` is per-process random and
never persisted (PWC-D4), anchor tenure keys on address and is never
serialized (PWC-D5/D6), and self-detection is deliberately public-zone-only so
a rejection cannot confirm a co-identity (PWC-E14).

---

## 7. Cross-cutting rows and what this census does not cover

| ID | Record |
| --- | --- |
| PWC-X1 | Q12-U1/U2 are **LANDED (PR #459)**, not open as the dispatch brief assumed; U2 is visible at `cryptonote_protocol_handler.inl:885-926` |
| PWC-X2 | The E′/MS-5 lane is **multisig**, not p2p transport; every "transport blob" hit is a file envelope or a consensus blob. Searched so it need not be searched again |
| PWC-X3 | The index's `COVER_TRAFFIC_RESTORATION.md` build-status row still stamps #580 as "verified on `feat/carrier-producer`, NOT on `dev`". It merged as `63d543103`, so the stamp is stale. **Not repaired here** — that row belongs to the carrier lane, and this census enumerates rather than edits another lane's status |
| PWC-X4 | PW-17's verification target is **§6.10 + §7**, not §12.10 (§5.1) |
| PWC-X5 | PW-22's submission-vs-serving coverage gap is **located and open**. Production submission runs, through the `Local` posture; the gap is that **no production caller selects the per-`P` `OwnRemote` arm** (§5.3) |
| PWC-X6 | Anchor tenure survives restart but **not a store version bump** (§5.4) |
| PWC-X7 | PW-3's pattern attribution was not verifiable from **this repository** at the pin (§5.5). **Discharged 2026-09-01:** the paper is in the corpus (`shekyl-dev` `4cabe8ef2`), the source is Fig. 4(c) not Fig. 6, `NN` is 80 B at 33.0× (the `~14×`/192 B pair is **XX**'s), and the requirement they served is retired — register PW-3/PW-3a |
| PWC-X8 | §12.11's body is **superseded in part** by two banners; the live selection mechanism is a uniform draw over the non-cooled admissible set (§§52/53/54) |

**Deliberately out of scope**, each with a reason rather than by omission:

- **The future transport itself.** PW-1…PW-8 concern a hybrid-PQ Noise
  transport that does not exist in the tree. A census enumerates what is
  there; the transport's design is P2P-2's deliverable. Note for that round:
  PW-4 and PW-5 are both *conditional on statics existing in the chosen
  pattern*, so a pattern with no static keys leaves them without a subject —
  but that is a design consequence to be ruled on with the pattern, not a
  census finding, and this census does not rule it.
- **`levin_notify.cpp` / carrier cadence** — §2.3, owned by
  `COVER_TRAFFIC_RESTORATION.md` and `shekyl-relay-privacy`.
- **The epee `portable_storage` codec** — LV-2a's surface
  (`shekyl-portable-storage`), censused by its own lane.
- **RPC** — the §2.1 boundary; `RPC_TRANSPORT_POSTURE.md` governs.
- **Consensus rules reachable from a p2p message.** Block and tx *acceptance*
  is the consensus census's denominator
  ([`CONSENSUS_RULE_CENSUS.md`](CONSENSUS_RULE_CENSUS.md)); this census stops
  at the wire and at the connection-management behavior around it. The one
  deliberate crossing is PWC-E7/E8, where a *pool* verdict determines a
  *connection* outcome — recorded here because the drop is the p2p-visible
  half and the consensus census would have no reason to carry it.

---

## 8. Totals

**57 bucketed rows: 3 bucket-1, 9 bucket-2, 2 bucket-3, 43 bucket-4** — by
group, PWC-A×12, B×7, C×8, D×11, E×15, F×4. The eight `PWC-X` cross-cutting
records carry no bucket, so they are excluded from the totals rather than
padding them. (Three rows were split in from review: PWC-A6a, PWC-E4a, and the
PWC-E4/E8 recounts — see §9.)

The substantive result is the **bucket-1 + bucket-2 share: 12 of 57, 21 %.**

> **Moved 2026-09-08/09:** **PWC-D2, PWC-E7 and PWC-E8** re-classed
> `inherited-defensive` → `ratified`, so bucket-2 is 6 → 9 and bucket-4 is
> 46 → 43. Class determines bucket (§ the class table), so the re-class moves
> the rows by definition rather than by choice. **These three are the complete
> membership of the rule stated above** — every row whose inherited defence a
> design round examined and kept: E7 and E8 by PWD-B7, D2 by PWD-I2. PWC-D11
> was ruled and its mechanism **deleted**, and PWC-E14 is not ruled, so the two
> rows still carrying the class are the two the rule excludes. **The figures above were
> re-derived by COUNTING the rows, not by adjusting the previous numbers** —
> the first count read 55 because it split cells on every `|`, including the
> escaped `\|` inside two code spans (PWC-B5, PWC-D9); the rows were correct
> and the instrument was not. **The downstream completion gate now states a
> figure this table no longer produces, and that is OPEN rather than settled.**
> `IMPLEMENTATION_INDEX.md`'s PWD- row gates on "a disposition for each of the
> census's **46** bucket-4 rows, sum-checked". A reader counting bucket 4 here
> now gets **44**.
>
> **What is established:** both rows are already *dispositioned* — Ruled,
> attributed to PWD-B7, in the cluster-B third sub-round table
> ([`SHEKYL_P2P_PROTOCOL.md`](SHEKYL_P2P_PROTOCOL.md), the PWC-E7 and PWC-E8
> rows), inside the round's 31 of 46, with 15 remaining (A7, B1, B2, B4, B5,
> B6, B7, C1, C5, C6, C8, E11, E13, E14, F4). Ratifying a row does not
> un-disposition it, and the round states the principle itself: *a deferred
> row is still dispositioned.*
>
> **UPDATE 2026-09-10:** PWD-B5 dispositioned PWC-A7 (deleted). The
> deliverable's authoritative remain list is 14, without A7.
>
> **The gate's 46 must be read as HISTORICAL — the rows that were bucket 4 at
> dispatch — and the reason is structural rather than precedent.** A LIVE
> reading makes the gate circular: bucket 4 is defined as *Open* and bucket 2
> as *Ratified* (§ the bucket table above), so **ratifying a row is the
> round's own output**. A denominator defined by its output can be satisfied
> by re-classing instead of by dispositioning — ratify everything and it reads
> 0 of 0, passed. The numerator fails the same way: "31 dispositioned" counts
> rows the round ruled, and under the rule adopted above those leave bucket 4,
> so "31 of 43" would count rows outside its own denominator.
>
> **What is still owed is WORDING, not arithmetic**, and it is not this
> census's to write: the index and the deliverable both say "the census's 46
> bucket-4 rows", which reads as live and will diverge again at the next
> ratification. Whoever owns the P2P-2 status accounting should say *at
> dispatch* there. Why both figures are nonetheless correct, and why the
> divergence is the round working rather than drift, is stated once at the
> re-classification scope note above rather than restated here.
Set against the consensus census's 101 of 171 (59 %) at the same bar, that is
the census's one real finding about the surface as a whole — **the p2p wire is
the least-examined surface in the tree**, and the gap is concentrated in
bucket 1: the acceptance path is 51 % Shekyl-designed-with-a-spec, this wire is
5 %. Nearly everything here arrived with the lineage.

Two qualifications, so the number is not read as more than it is. It counts
rows, not risk — PWC-A6's ingress-acceptance surface and PWC-E2's absent rate
limit are one row each, as is `expect_response`'s raw byte. And every bucket-2
row on this surface was ratified within the last six weeks (#587, RT-9,
Q12-U2, the anonymity-zone retry constant, the D++ fluff bit), so the ratified
fraction is better read as *how recently anyone looked* than as accumulated
diligence.

---

## 9. Correction log

Claims this census asserted and then withdrew, kept as a record rather than
amended away. Every one was a statement about behavior that the tree did not
support, which is the exact failure mode the census exists to catch in others'
work; leaving only the corrected text would hide that the bar had to be
applied twice.

| Was asserted | Refuted by | Now |
| --- | --- | --- |
| `connection_entry_base` was stranded by RK-5a | `git log -S` puts the last caller's removal at `68ba2887c` (2020); `git show d468625e0` never names it | Lineage-dead, p2p-lane deletion (PWC-F2). The routing changed with the fact |
| A peer's protocol version is echoed back verbatim | `make_header` hard-codes `LEVIN_PROTOCOL_VER_1` (`levin_base.cpp:63-73`); the received value is read once, to classify responses | PWC-A3 — fixed emitter, sticky classification. **Codec round-trip fidelity was mistaken for wire behavior** |
| Unknown flag bits are a covert channel across an honest relay | `Received` carries no flags (`reader.rs:73-87`); `relay_notify_to_list` re-frames via `finalize_notify` | Split: PWC-A6 keeps the ingress-acceptance fact, PWC-A6a records that propagation does not follow from it. **Same error as above — a codec property promoted to a network behavior** |
| Four protocol-handler timers | `m_bad_peer_checker` has one occurrence tree-wide, its declaration; `on_idle` drives three | PWC-E4 (three driven) + PWC-E4a (one declared, never driven) — the split turned a wrong count into a finding |
| The anchor list keys on `(adr, id, first_seen)` | `net_peerlist.h:191-199` — `ordered_unique` on `adr`, `ordered_non_unique` on `first_seen`, `id` unindexed | PWC-D5 separates record fields from container keys |
| `first_seen` is purely a log value | `get_and_empty_anchor_peerlist` drains `get<by_time>()` and the dial loop stops at the first success | §5.4 — recognition by address, **ordering by tenure age** |
| Two 128 MB cap entries | Three arms at `connection_context.cpp:51, 53, 57` | PWC-C7 — the response path was omitted |
| Four other no-drop-offense classes | The fourth site is PWC-E7's own double-spend | PWC-E8 — three others |
| `support_flags` behavior stated as universal | Only `public_zone` is assigned them; `try_get_support_flags` returns early off-public | PWC-B5 — public-zone-only, both halves |
| No production submission path exists | `BroadcastSubmitter::local` is a production constructor above the `#[cfg(test)]` line; no `allow(dead_code)` in `shekyl-p-transport` | §5.3 / PWC-X5 — submission runs on `Local`; the gap is the unselected per-`P` arm |
| Behavioral frontier of 93 / 47 definitions | Both from patterns that dropped return types or indentation | 97/94 and 48/46, with the counting command stated — and absence rows re-grounded on the 13 entry points, which is the number that actually bears weight |

**The pattern worth carrying into P2P-2:** four of these were the same
mistake in different clothes — reading a *codec* or *declaration* fact as a
*behavioral* one. A round-trip that preserves bytes is not a channel that
carries them; a declared timer is not a cadence; a record's fields are not its
keys. Each needs the consumer traced before the behavior is claimed, which is
the discipline PWC-E2 already applies to absence and these rows did not apply
to presence.
