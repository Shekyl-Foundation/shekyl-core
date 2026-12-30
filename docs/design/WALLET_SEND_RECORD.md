# Wallet Send Record — W-D outgoing history + `abandon_tx` (design round 0)

**Status:** Round 0 opened 2026-08-05; **R1 pass 1 folded 2026-08-05**
(review on the round-0 text, findings R1-1..R1-6). Ratified at pass 1:
**C1** (premise corrected per R1-4's check — see §2), **C2** (reworded
to the R1-3 ownership form), **C3**, **C5**, **C7** (new, per R1-2),
the **§5 non-goals**, and the **PR-SJ-1/2/3 decomposition**.
**R1 pass 2 folded 2026-08-05**: **C1 REPLACED** (the envelope is the
boundary — the pass-1 form was wrong twice over, see §2), **SJ-DQ-1
DECIDED** (full row, addresses stored, no knob; the reduced-row GUI
mock and its gate are **withdrawn**, not downgraded — findings M-1..M-4
die with the instrument), **SJ-DQ-5 re-scoped** (user control, not
seizure defense), **SJ-DQ-7 widened by scope ruling** (the dormant
`tx_notes` annotation surface folds in and ships with PR-SJ-2), and
the `attributes` bag gets its **own disposition** (deletion-leaning,
below). **Pass-2 amendment (2026-08-05):** the §1 table gains the
FA-10 label row — payment-request linkage (`LABEL_KIND_REQUEST` rid in
`enc_label`) is **conditionally** replay-recoverable via the OUTBOUND
re-derivation chain given the retained tx key and a candidate
recipient address; checked against SJ-DQ-1 before its ratification
finalizes, and it does not disturb the decision (see the table's
amendment note). **Roadmap fold (2026-08-06):** the C++-retirement
roadmap review adds two edges — SJ-DQ-1 gains the R-4 fee-provenance
clause (realized fee of the built tx, never an estimator value), and
SJ-DQ-3's ratification is gated on the roadmap's A4 cold-bundle
decision (R-2). Still open for pass 3: SJ-DQ-4's remaining mechanics,
SJ-DQ-5's control design, SJ-DQ-6, and the `abandon_tx` force-path
sub-question (pulled up from SJ-DQ-8 at pass 1, R1-5).
**Pass 3 RATIFIED (2026-08-06; P3-1..P3-5 stamped inline, two
refinements at ratification):** P3-1a is **split, pre-committed** —
PR-SJ-1 lands the reclassification, the journal facts sufficient to
derive `awaiting_confirmation`, and a **both-agree equivalence
invariant** against the live field (making PR-SJ-1b a deletion, the
interim state redundant-but-consistent, and C7's exception provably
vacuous from PR-SJ-1); PR-SJ-1b lands the 91-reference retirement as
its own graded PR. P3-4's reopen criterion is tightened to match the
code: reopen if a blocked flow emerges **that discard cannot clear**
(the reservations half of `-29202` still refuses). Proposal record: P3-1 rescan re-application mechanics + the
`-29202` split (unconfirmed half retires, reservations half stays;
sub-question P3-1a poses the `awaiting_confirmation`
derived-cache/retirement scope call); P3-2 two-tier deletion with
independent `tx_keys` lifetime; P3-3 dedicated `send_journal` block
with append-only state enum (the A4 clause-(2) pin); P3-4 no force
path + abandon reframed to the retention-reference migration; P3-5
`attributes` deletion ratified as posed. Decisions stamp
into the section that carries them, dated, per the binding-record
convention (`DAEMON_SUBMIT_VERDICT.md` §1 shape). Per R1-6: any
deferral R1 creates carries named rule-21 reopen criteria at
ratification time, not at PR time.

**Identifier family:** `SJ-DQ-N` (send-journal design questions),
registered at birth in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2 (rule 194).

---

## 0. Why this round, and why now

Two open FOLLOWUPS share one validation surface — the **post-dispatch
send-record lifecycle** — and are bundled per rule 119:

- **W-D** (`../FOLLOWUPS.md` "Phase 4b: `get_transfers` OUTGOING filter
  is a no-op"): the Engine ledger holds only receive-side rows;
  `project::transfer_view` projects every row `INCOMING` with
  `fee: "0"`, so `direction: OUTGOING` silently returns an empty list.
  Reopening criterion: *Engine grows a spend-side transfer record*.
- **`abandon_tx`** (`../FOLLOWUPS.md` "Phase 4c rescan refusal needs an
  abandon escape"): `start_rescan` correctly refuses (`-29202`) while an
  in-flight spend record exists, but a broadcast-then-dropped tx keeps
  its `pending_tx_hashes` entry forever, so that wallet can never rescan
  again. Named blocker: an abandon must prove (or safely presume)
  non-exposure before touching the retention record. Reopening arm 2:
  *the retention design gains a "presumed-dead, keys retained" state* —
  which is precisely a state on the record W-D defines.

Both inputs this round needs landed in the last two merges:

- **The must-preserve partition exists in code** (#401,
  `engine/rescan.rs::reset_scan_derived_state`): rescan preserves
  payment-request rows, restore height, and bond records; the send keys
  are in the key actor's own `.wallet.txkeys` file, which a rescan does
  not touch. A send record is chain-unrebuildable (see §1) and joins that
  set — the wiring point is now a named function, not a design sketch.
- **The dispatch-side vocabulary exists** (#403): the dispatch-time
  persistence seam (the key actor's `store_tx_key`, then
  `record_pending_tx`, pin-1 "before the bytes can reach the daemon"), the identity-bearing `SubmitOutcome`, the F14
  awaiting-confirmation lock lifecycle, and the watchdog's
  confirmed-absent horizon — the states a journal row transitions
  through are already produced; today they are simply not recorded.

The GUI's transaction list already documents the gap from the consumer
side: "a faithful send/fee history cannot be reconstructed at this
layer; that waits on engine-side transaction journaling"
(`shekyl-gui-wallet` `engine_session.rs`).

## 1. Grounding (source-verified; R1-1 table verified 2026-08-05 at dev `dbf90ad7a`)

- Send side at dispatch: `ConsumerHeldEntry` already carries everything
  a history row could want — `request` (recipients + amounts), `fee`
  (via meta), `tx_bytes`, the content `fingerprint`, heights — and drops
  it all when the reservation resolves.
- Retention (WI-RPC-3; Rick, 2026-12-29): the send's key is in the key
  actor's own `.wallet.txkeys` file, which never drops a record
  (`WALLET_FILE_FORMAT_V1.md` §3.1). `sync_state.pending_tx_hashes` is
  dispatch-authored; a send leaves it when the chain confirms it
  (`retire_confirmed_pending`), on a definite refusal, or on abandon.
- **The envelope** (`../WALLET_FILE_FORMAT_V1.md` §1): every persistent
  wallet mutation outside the keys file lives in the AEAD-sealed
  `.wallet` container (Argon2id → wrap key → random file KEK → HKDF
  per-region keys; cross-bound to `.wallet.keys`). Stance Minimum-Leak:
  a sealed file discloses nothing — no balance, no history, not even
  network or capability mode. The journal lands inside this envelope by
  construction, beside the transfers cache; the companion file already
  holds the spend seed.
- **FA-10 labels** (`shekyl-crypto-pq/src/label.rs`; §5.7.11, adopted
  2026-05-31): every output carries a fixed 8-byte plaintext
  XOR-encrypted under per-output `k_label` + a 1-byte `label_tag`,
  same discipline as amounts. Sentinel `[0xFF; 8]` when nothing is
  said; on-wire bytes differ per output even for sentinel sends (no
  cleartext-constant path); slot presence is not optional on wire
  (`../POST_QUANTUM_CRYPTOGRAPHY.md` — gating means a wallet feature
  flag for meaningful tags, never slot absence). `LABEL_KIND_REQUEST`
  echoes a payment-request rid; `k_label` is one branch of the single
  per-output `OutputSecrets` HKDF tree the OUTBOUND proof already
  re-derives from the retained tx key.
- **A dormant annotation surface already exists**:
  `tx_meta.tx_notes: BTreeMap<[u8;32], String>` ("user-authored
  free-text notes, keyed by txid") and the untyped `attributes` bag
  (`shekyl-engine-state/src/tx_meta_block.rs:183–191`) — persisted,
  sealed, schema-versioned, rescan-preserved (`engine/rescan.rs`
  preserve list), and promised to clients in the published contract
  (`../api/wallet_rpc.yaml` `rescan_blockchain`: "user-authored
  records (retained tx keys, notes, …) survive") — with **zero
  production readers or writers** (verified: the only other mention
  deliberately excludes them from an invariant). The WI-RPC-3-F-1
  dormancy class: contract-referenced state no user can reach.

**Per-field recoverability under chain replay** (R1-1; replaces round
0's flat "replay is blind" claim, which overstated the loss — and whose
"the spending txid is dropped once the spend confirms" line was stale:
the WI-RPC-3 spend-quadruple already persists it, and replay re-derives
it).

| Field | Replay recovers? | Source (verified) |
| --- | --- | --- |
| Fact of spend (which of our outputs) | **Yes** | `TransferDetails.key_image` populated at ingest (`shekyl-scanner/src/ledger_ext.rs` `LedgerIndexesExt` doc; `shekyl-engine-state/src/transfer.rs:192`); spend observed by key-image match |
| Spending txid | **Yes** | `KeyImageObserved.containing_tx_hash` (`shekyl-engine-core/src/scan.rs:229`) → `td.spending_tx_hash` written at scan-time mark-spent (`shekyl-engine-state/src/ledger_indexes.rs:184`) |
| Spend height | **Yes** | `spent_height` on the funding row |
| Fee | **Yes** | cleartext varint on the CT wire — grammar `Ct(Fcmp) := 0x01 V(fee) referenceBlock[32]`, `fee: u64` (`shekyl-wire/src/transaction.rs`); readable for any tx identified as ours via the spending txid |
| Change output + amount | **Yes** | our own received output — ordinary receive-side scan |
| Total sent | **Yes (derived)** | Σ(our spent inputs' amounts — known, they are our outputs) − change − fee |
| Recipient addresses | **No** | one-time output keys; nothing on chain links an output to an address without the recipient's view material |
| Per-recipient split | **No** | CT commitments hide non-ours output amounts; without addresses there is no per-recipient attribution |
| Payment-request linkage (rid echoed in `enc_label`, FA-10 `LABEL_KIND_REQUEST`) | **Conditional** — retained `tx_key` ∧ candidate recipient address | every output carries the uniform 8-byte label slot (`shekyl-crypto-pq/src/label.rs`, §5.7.11/FA-10; sentinel or tag, wire-indistinguishable); the sender re-derives `k_label` exactly as the OUTBOUND proof does — `TxKey::rederive_combined_ss(recipient_x25519_pk, recipient_ml_kem_ek, idx)` over the opened stored key (`shekyl-engine-core/src/engine/proofs.rs`) → `derive_output_secrets(...).k_label` (`derivation.rs`) → decrypt + `classify_label_plaintext`. Needs the recipient's *address material* as input, so it is trial-derivation against known addresses (journal rows post-SJ-DQ-1, or the address book) — never blind |

**Consequence (load-bearing for SJ-DQ-4, and for honesty about what
the journal adds):** replay rebuilds txid, height, fee, total sent,
and change; the journal's *unique* content is counterparty identity,
the per-recipient split, and the non-chain-derivable states
(`PresumedDead`, the dispatched input set that must survive the rescan
wipe per the reframed SJ-DQ-4). At pass 1 this table was also carrying
SJ-DQ-1's retention question; pass 2 settled that on different ground —
the envelope frame (C1) — so the table no longer arbitrates a storage
default. It remains the authority on what must ride the journal versus
what replay provides for free.

**FA-10 amendment (2026-08-05, checked before SJ-DQ-1's ratification
finalizes):** the label row above was missing at pass 1. Two
consequences, neither disturbing the SJ-DQ-1 decision. (1) Honesty:
request-linkage is *not* journal-unique — it is conditionally
replay-recoverable, and the condition (a candidate address) is exactly
what the decided full row stores, so the decision is self-consistent
with its own recoverability story. (2) PR-SJ-1 ruled that the journal stores the
echoed rid **directly at dispatch** so surfacing "paid request #N" never
requires the trial re-derivation. The plaintext helper is
`outbound_label::label_plaintext_for_recipient`
(`encode_request_plaintext`); since 2026-09-28 the sign pass calls it for a
`TxRecipient` that carries a `rid` (the contract's `TxRecipient.rid`), and
every other output encrypts the sentinel. The dispatch writer exists the
same day: `SendRecipient::rid` (send-journal block version 4) stores the
echoed `rid` per recipient, so the derivation chain is the *replay* story
only, never the read path.

## 2. Binding constraints (inputs to the round, not open questions)

- **C1 — the envelope is the boundary** *(REPLACED at R1 pass 2; both
  pass-1 forms were wrong)*. Pass 1 called recipient addresses "the
  most sensitive artifact the wallet would write locally" and reasoned
  from a seized file. Neither premise survived §1's grounding: the
  journal lands inside the AEAD-sealed `.wallet` envelope by
  construction — the same container that holds the transfers cache,
  beside a keys file holding the **seed**, which is strictly more
  sensitive than any address — and the wallet already commits to
  user-authored counterparty-bearing records inside that envelope
  (`tx_notes`: an invoice number ties a payment to a named business
  relationship, an amount owed, and a date; rescan-preserved and
  contract-promised). A sealed file discloses *nothing* (Minimum-Leak);
  in the only world where the journal is readable — seized file **plus
  password** — the adversary holds the spend keys and the complete
  incoming history, and withholding a payee address protects no one.
  Privacy-by-omission also *displaces* rather than deletes: the record
  moves to a notes app or spreadsheet — no Argon2id, no AEAD, no
  anti-swap binding, likely cloud-synced — a measurable privacy loss.
  A rule that fires only against the feature under discussion is a
  preference, not a principle. **The binding constraint:** the journal
  inherits the envelope's guarantees and never leaves it except at
  named, disciplined boundary crossings, which is where the
  disclosure ledger points —
  - **the RPC wire**: `get_transfers` OUTGOING is where stored
    addresses would leave the envelope (it projects amount, fee, height
    and state today, no address), and the contract permits a TCP
    listener (`shekyl-wallet-rpc/src/server.rs` `ListenAddr`), not only
    the 0600-UDS spawn path. A stake's funding row (`stake`'s since 2026-12-09; `stake_in`'s before, now REJECTED) has no address to project:
    it records `SendDestination::OwnPersonaFunding`, and a projection of
    it names that kind, never a persona key. A payment to a multisig
    group records `SendDestination::Group`, the group address's
    fingerprint, and the block stores the group's address once beside
    the rows (R-37); a projection names the fingerprint;
  - **process memory** (rules 35/36): zeroize discipline, no `Debug`
    that renders addresses, no path into error strings (the
    WI-RPC-2a precedent that stopped internal errors echoing paths);
  - **logs, crash dumps, backups**: cheap at PR-SJ-1, expensive later.
- **C2 — one owner per fact; the journal owns dispatch facts**
  *(RATIFIED at R1 pass 1 in this wording, per R1-3)*. The journal
  **owns** what the wallet authored at dispatch — the selected input
  set, the realized recipients/fee, the dispatch height. Everything
  else it **references**: the F14 awaiting-confirmation state is
  *derived from* the journal's dispatch facts, never stored a second
  time; the send key's lifecycle is the key actor's file, which never
  drops a record, so `PresumedDead` never deletes proof material for a
  tx that later confirms (the FOLLOWUP's named hazard).
- **C3 — inform-never-drive** (`DAEMON_SUBMIT_VERDICT.md` §5). Journal
  states inform users and gate *user-initiated* actions (abandon,
  rescan); no journal state drives lock release or settlement. Refresh
  and the watchdog remain the only settlement authorities.
- **C4 — rule 142, with the placement exclusion named** *(reworded per
  R1-2)*. The row lives in a **dispatch-authored persisted block**
  (`tx_meta` / `bookkeeping` class) and is **excluded from
  `LedgerBlock` by C7** — `LedgerBlock` is reset wholesale by
  `reset_scan_derived_state` ("total reconstruction, not a
  field-by-field clear", `engine/rescan.rs`), so placing the row there
  is not a schema choice but data loss. Schema change ⇒
  version-constant bump + snapshot update, atomically in the landing
  PR.
- **C5 — v3-from-genesis (rule 60).** No backfill exists as a problem:
  pre-genesis there are no historical mainnet sends, and wallet2 import
  is out of scope permanently. Rows exist from feature-landing forward.
- **C6 — rescan contract (#401)** *(reworded per R1-2: the old "joins
  the preserve set" phrasing was vacuous-or-unsatisfiable depending on
  SJ-DQ-6's answer)*. The journal survives rescan **by construction**:
  it lives outside `LedgerBlock` (C4/C7), and reset reconstructs only
  `LedgerBlock` + its indexes — nothing needs to remember to preserve
  it. `-29202` keeps refusing on a live in-flight record until the
  user abandons (never auto); the reframed SJ-DQ-4 names what the
  journal must carry for the refusal's harm to stay closed across the
  wipe.
- **C7 — `LedgerBlock` holds only scan-derived types** *(NEW at R1
  pass 1, RATIFIED per R1-2)*. Enforced by a marker trait (named in
  PR-SJ-1), so a dispatch-authored row cannot be added to
  `LedgerBlock` without failing to compile — converting #401's
  reset-by-construction guarantee from comment-dependent to
  compiler-enforced. Honest current-state caveat: the trait bounds
  *types*, and one **field-level** exception exists today —
  `TransferDetails.awaiting_confirmation` (and the dispatch-time spent
  marking) are dispatch-authored state on a scan-derived row, safe
  only because `-29202` refuses to wipe while they are live. The
  R1-3 inversion (F14 state derived from the journal's dispatch facts,
  C2) is what retires that exception; PR-SJ-1 documents it at the
  trait until then.

## 3. Design questions

- **SJ-DQ-1 — DECIDED at R1 pass 2: full row, addresses stored, no
  knob.** The row records the send the wallet actually made:
  `recipients[{destination, amount, rid}]`, fee, change, heights,
  state. The destination is the address the user sent to, or for a
  stake's funding (`stake_in`'s when ruled; `stake`'s since 2026-12-09) it is the kind `OwnPersonaFunding` (send-journal block version 5):
  a persona has no address, and the row never holds a persona's keys.
  For a multisig group (block version 7, R-37) it is the group address's
  fingerprint: a group's address is a file of four kilobytes and more,
  so the block stores each paid group's address once, keyed by that
  fingerprint; undoing the last row that pays a group drops it. The
  ledger's load check `group-payees-stored` refuses a row whose group is
  not stored, and a stored address that does not parse or hashes to
  another fingerprint. A group
  payee is then as complete as a solo one: the wallet shows who was
  paid and holds what an outbound proof for the payment needs.
  Settled by C1's envelope frame, not by the §1 table: inside the
  sealed container that already holds the seed and commits to
  `tx_notes`, there is no coherent policy that admits the seed and
  excludes a payee address — and not writing the record displaces it
  to unprotectable storage. The pass-1 leaning (default-off) is
  reversed; the pass-1 "counter" was simply correct — an opt-in
  everyone enables is protection theater plus a knob, the exact
  rule-81 failure mode. **The reduced-row GUI mock and its
  ratification gate are withdrawn, not downgraded** (its findings
  M-1..M-4 die with the instrument): it was apparatus built to answer
  a question the envelope had already answered. The
  address-book-reference option is demoted to what it is —
  normalization (one place to rename a contact), evaluated on
  convenience merits in PR-SJ-2, carrying no privacy argument. The
  disclosure ledger's remaining work is C1's boundary crossings, not
  field selection. **Fee provenance (folded 2026-08-06, roadmap
  review R-4):** the recorded fee is the realized fee of the built
  transaction (`PendingTx.fee_atomic_units` — the same value the wire
  tx pays and the chain sees in cleartext, §1 table), never an
  estimator output. This keeps the row correct through the
  stub-estimator era: a stub-informed *choice* still yields a real
  on-chain fee, and the journal records what happened, not what was
  predicted — durable wrong data being worse than a display bug.
- **SJ-DQ-2 — write point and crash window.** Dispatch-time beside
  `record_pending_tx` under the same guard (record exists before the
  bytes can reach the daemon), vs. finalize-accept. What does a crash between dispatch and
  verdict leave, and is the residue reconciled by the same paths that
  reconcile retention?
  **Answered (A19, 2026-11-12):** at dispatch, **saved**, with the signed
  bytes. The row (`SendRecord::tx_bytes` beside the dispatch facts) and
  the retained secret are written and the whole ledger saved
  (`save_state`) under one write guard before the bytes can leave; only
  that save mints the `DurableTxBytes` the submitter takes
  (`dispatch_durability.rs`). A failed save undoes the record under the
  same guard and sends nothing (`-29120 SAVE_UNWRITABLE` when the
  wallet's folder, file or drive is not writable, and one code per other
  cause, `-29128` to `-29134`, a save Windows cannot confirm and a network
  drive among them). The verdict's
  changes are saved again before the submit returns. A crash between the
  dispatch save and the verdict leaves a `Dispatched` row with no
  baseline: open locks its inputs at its dispatch height
  (`lock_unverdicted_dispatches`), and since this session did not send
  it, the watchdog asks the user rather than resending (`tx_alarm`,
  `earlier-session`; `tx_resend` or `abandon_tx`). A definite verdict on
  the resend retires the record through the ordinary finalizer and
  release paths.
- **SJ-DQ-3 — state machine and per-edge authority.**
  `Dispatched → Confirmed{height} | TerminalRejected | PresumedDead |
  Abandoned | OutOfView { origin }`, plus reorg back-edges (`Confirmed →
  Dispatched`-class) and the return (`OutOfView { origin }` back to that
  origin, or to `PresumedDead` when a dispatched origin's coins come back
  spent by another transaction). `OutOfView` (Rick, 2026-12-23) carries
  `WatchOrigin`: `Dispatched` when the wallet stopped watching a send
  still in flight, `Abandoned` when the user had already given it up.
  Either origin holds no lock, keeps the tx key and the saved bytes, and
  is `unwatched` on the wire, whose words tell the user to ask the
  recipient before paying again. A later scan that holds a carried input
  again restores the origin. Until that scan the end date is not
  evidence, and the bytes stay, because the return re-enters the
  watchdog or restores the abandon.
  Produce the per-edge authority table (refresh / watchdog / submit
  verdict / user) and audit each edge against C3. **Pass-3 gate
  (added 2026-08-06, roadmap review R-2):** ratifying this machine is
  gated on the C++-retirement roadmap's **A4 decision** (air-gapped
  `UnsignedTxBundle`/`SignedTxBundle` in or out of scope). In scope ⇒
  the machine grows exported-unsigned / signed-elsewhere states and
  `build_pending_tx` grows an export path — the same function PR-SJ-1
  modifies; descoped ⇒ neither exists. Deciding A4 after ratification
  would mean reopening a ratified design, so A4 resolves before pass 3
  freezes this. **B2 is DECIDED (2026-08-06: delete the hardware-device
  C++ surface with Phase 5, rule-21 clause in `FOLLOWUPS.md` — and it
  touches no journal state, so it never gated this machine).**
  **A4 is DECIDED (2026-08-06: cold bundles DESCOPED from V3.0 —
  clause in `FOLLOWUPS.md` "A4 DECIDED"): the V3.0 machine ships
  WITHOUT `ExportedUnsigned`, and the GATE IS CLEARED — pass 3 is
  unblocked.** One obligation transfers into PR-SJ-1 from the A4
  clause, item (2): verify the persisted state-machine encoding
  admits a future `ExportedUnsigned` variant (a new variant and a
  field) **additively** — no version break, no schema migration —
  and pin that with a test while it is cheap.
- **SJ-DQ-4 — the spend marking survives the wipe; `PresumedDead` is a
  display state** *(REFRAMED per R1-3; round 0 asked the wrong
  question)*. Round 0 treated `PresumedDead` as an evidence threshold
  whose effect is "rescan unblocks" — which makes the evidence bar
  carry the entire `-29202` harm (wipe destroys the spend marking →
  inputs return to selection → two transactions provably spending one
  input self-link the wallet, §7.1), so the bar had to be near-proof,
  and without a daemon pool query no such evidence exists. That is why
  arm 2 felt unreachable. **Inverted:** the journal row carries the
  **dispatched input set** across the wipe (a dispatch fact the wallet
  authored — C2's ownership), and after rescan the spend markings are
  **re-applied from the journal**. A wrong `PresumedDead` is then not
  catastrophic: the inputs stay locked either way, and a late
  confirmation is a state flip, not a self-link. The evidence bar
  collapses from "prove non-exposure" to "good enough to show the
  user" (watchdog confirmed-absent horizon + F31 status-query
  outcome + breaker state), and abandon becomes fully self-contained
  — arm 2
  reached without a daemon feature. Remaining questions for pass 2:
  the re-application mechanics (post-rescan join of journal input sets
  onto replayed rows; what happens when replay already re-derived the
  spend via key image — idempotent re-mark), the crash ordering of the
  late-confirmation flip, and which `-29202` refusals this retires
  versus keeps.
  **P3-1 RATIFIED (2026-08-06).**
  *Re-application:* after `reset_scan_derived_state` + replay, for
  every journal row in a **non-terminal or `Abandoned` state**, for
  each input in its carried set: if replay already marked the funding
  row spent (key-image observed — confirmed evidence supersedes),
  skip; else re-derive the awaiting-confirmation lock from the journal
  facts. `Abandoned` is terminal for the display machine, but
  late-confirmation still flips `Abandoned → Confirmed` (P3-4); the
  wipe must re-lock those inputs or SJ-DQ-4's self-link defence fails
  for abandoned-but-still-landable sends. The re-application set
  therefore matches P3-4's I-2 reference list
  ("non-terminal-or-abandoned"), not "non-terminal" alone.
  Set-union semantics — deterministic and idempotent by construction;
  pinned by a test that runs re-application twice and diffs nothing.
  *Crash ordering:* every journal edge is written inside the same
  wallet-ledger guard as the state change that triggers it (the
  finalize / refresh / watchdog write sites), and persistence is a
  single atomic envelope replace (`engine-file` `atomic.rs`;
  `drive_persistence` under one exclusive hold — the rescan path's
  own comment pins the pattern), so a crash never splits a trigger
  from its edge. *`-29202` splits:* the check is
  `reservations > 0 || unconfirmed > 0` (`rescan.rs:213`). The
  **unconfirmed half retires** in PR-SJ-1 — journal re-application is
  strictly stronger than refusing. The **reservations half keeps
  refusing**: a pre-dispatch build has no journal row, its output
  locks are in-memory indices into the very rows the wipe destroys,
  and the remedy (discard, then rescan) is cheap and in-session. Code
  `-29202` stays allocated; its message narrows to the reservations
  case. *P3-1a RATIFIED AS SPLIT, PRE-COMMITTED (2026-08-06):* the
  conditional "iff proportionate" form was rejected at ratification —
  that judgment would be made mid-PR under momentum, and the measured
  surface says it will not stay proportionate: **91 references across
  27 files, 17 production** — the balance hot path (7 refs,
  iai-instruction-gated: a reclassification there carries a
  performance-gate risk unrelated to the journal), `shekyl-engine-rpc`
  (2 refs that evaporate for free when B1 lands), and two committed
  schema snapshots (whose delta would stack a third independent
  change onto a schema review already carrying
  `SEND_JOURNAL_BLOCK_VERSION = 1` and the C7 marker). So: **PR-SJ-1**
  lands the derived-cache reclassification, journal facts sufficient
  to derive `awaiting_confirmation`, and a **both-agree equivalence
  invariant** (journal-derived locks == live field, checked with the
  ledger invariants) — making the interim state
  redundant-but-consistent and C7's documented exception **provably
  vacuous from PR-SJ-1**; **PR-SJ-1b** (pre-committed, not
  conditional) lands the field's retirement as a deletion graded on
  its own, sequenced so PR-SJ-2 does not land before it.
- **SJ-DQ-5 — prune is user control over their own history** *(re-scoped
  at R1 pass 2; seizure defense is the envelope's job, C1)*. The
  honest, smaller question: what deletion the user gets — a row, a
  counterparty's rows, the whole journal — with the C2 rule intact
  (prune never cascades into `tx_keys` proof material; decide the
  shared-or-independent lifetime explicitly) and the boundary story
  stated: a pruned row is gone from wallet-controlled storage and
  backups; storage the user copied elsewhere is their own.
  **P3-2 RATIFIED (2026-08-06).**
  two-tier deletion, `tx_keys` lifetime **independent**. Tier 1
  (default): delete journal row(s) — one row, all rows for a
  counterparty (a filter over the same operation), or the whole
  journal. Never touches the key actor's `.wallet.txkeys` (C2: proof
  material has its own lifecycle; a deleted row's OUTBOUND proof still
  works, stated plainly in the UX). Tier 2 (explicit, rule-82 warned):
  full scrub — row plus the send's key, destroying the OUTBOUND-proof
  capability for that txid; requires the same class of explicit
  confirmation as seed display. The key file never drops a record
  (Rick, 2026-12-29), so tier 2 is not built. Honest
  boundary line in both tiers: a seized file after tier-1 deletion
  still shows `tx_keys` membership (txid-was-ours), only tier 2
  removes that — and neither reaches copies the user made outside
  the wallet's storage. No retention time-bound in V3.0 (no
  auto-expiry knob — rule 81; deletion is a user act).
- **SJ-DQ-6 — schema placement and migration** *(re-posed under C7)*.
  `LedgerBlock` is excluded by C7, so the candidates are a sibling
  dispatch-authored block beside `tx_meta`/`bookkeeping` vs. a new
  block; version bump + snapshot (C4); KAT for the persisted form; and
  PR-SJ-1 lands the C7 marker trait with the documented
  `awaiting_confirmation` field-level exception and its planned
  retirement.
  **P3-3 RATIFIED (2026-08-06).** a
  **dedicated block** — `send_journal` on `WalletLedger` beside
  `tx_meta`/`bookkeeping`, with its own `SEND_JOURNAL_BLOCK_VERSION
  = 1` (the `BOOKKEEPING_BLOCK_VERSION` precedent: per-block
  versioning, no coupling to `tx_meta`'s bump history), its own
  snapshot + KAT, preserved across rescan by construction (outside
  `LedgerBlock`). C7's marker trait lands in the same PR; the
  `awaiting_confirmation` exception follows P3-1a's resolution. The
  A4 clause-(2) pin lands here concretely: the row's state enum is
  **append-only** (a doc-pinned rule at the enum plus a
  discriminant-stability KAT), so the future `ExportedUnsigned`
  variant and its field are additive — old files read forward, no
  version break, no migration.
- **SJ-DQ-7 — projection contract, widened to cover annotations**
  *(scope ruling at R1 pass 2, run against rule 119)*. The journal
  half: OUTGOING rows have no output index — id scheme (`txid`-keyed
  vs. the receive rows' `txid:index`), fee population,
  INCOMING/OUTGOING interleave ordering in `get_transfers`, additive
  OpenAPI deltas, and the CLI/GUI enablement that closes W-D end to
  end. The annotation half: the dormant `tx_notes` surface (§1)
  shares exactly this projection surface — a note attaches to a
  transfer row of either direction — and none of the record surface
  (no lifecycle, no crash window, no state machine). Ruling: **fold
  annotation exposure in here and ship it with PR-SJ-2** — a
  `set_tx_note` / note-on-`TransferView` pair plus the OpenAPI delta,
  no engine work beyond read/write — so the projection contract is
  designed once. It is not gated on the journal; pull it into its own
  small PR only if wanted sooner than PR-SJ-2.

  **SJ-DQ-7 annotation half RESOLVED + shipped in PR-SA-4 (2026-08-11).**
  PR-SJ-2 shipped the journal half but not the annotation half; SA-4's
  dead-persisted-field sweep found `tx_notes` still dormant (a persisted
  field with no writer and no reader) and, rather than delete it, wired it
  per this ruling. Four rulings the "OUTGOING-only vs both" framing hid,
  each with a rationale rather than a toggle:

  - **Scope = the transaction, not the output (arm 1).** A note is keyed by
    the **bare txid** and surfaces wherever that txid appears — both the
    INCOMING change row and the OUTGOING row of a self-send carry the one
    note. This is *not* the `attribution` analogy: `attribution` is
    INCOMING-only because it is inherently about an output (who paid *this*
    receive); a note is inherently about a **payment**, which is the
    transaction. Seeing "rent" on both the send and its owned-change row is
    correct — it is one payment; the change output is your own money
    returning, with no counterparty and no distinct event to note
    differently. The **declined alternative (arm 2)** is re-keying
    `tx_notes` to `{txid}:{output_index}` for per-output notes — a
    `TxMetaBlock` schema change, cheap now and a migration later, hence the
    freeze-window question. It is declined **not as a cost trade-off but as
    the wrong seam**: the only case that would motivate per-output notes is a
    multi-recipient tx where one wants a note per *recipient*, but arm 2 keys
    on the output *index*, and output ordering is not something the user
    reasons about — so arm 2 delivers per-output-index notes, a different and
    less useful thing than the per-recipient notes anyone would actually
    want. Reopen criterion, sharpened accordingly: **not** "someone wants two
    notes on one tx" but "**a per-recipient note model emerges**" — and such
    a model needs recipient identity carried to the projection layer, a
    larger design than re-keying `tx_notes` (arm 2 is not the cheap path to
    it; it is not the path at all).
  - **Size bound (`TX_NOTE_MAX_BYTES` = 4 KiB UTF-8 bytes), enforced on the
    write path (`TxMetaBlock::set_note`) so every caller shares the ledger
    invariant.** RPC (and any future CLI) may pre-check the same constant
    before taking a write lock as a fast-fail, but that is not the sole
    enforcement — a second boundary that forgets the check cannot bloat the
    wallet file. 4 KiB is generous for a human note.

    *Amended in the PR-SA-4 review round (2026-08-12):* "shared invariant"
    is now **structural**. `TxMetaBlock::tx_notes` was public, so the bound
    was a convention any caller could assign around; the field is private
    and `set_note` is the only door in, which is what makes the sentence
    above true rather than aspirational. The boundary's pre-check was also
    re-pointed at the engine's own `TxNoteTooLong` instead of re-writing the
    message, so the fast-fail and the write path cannot refuse the same
    request *differently*. Note **count** stays uncapped, deliberately and
    on the same footing as `scanned_pool_txs`: a count policy belongs to the
    orchestrator that knows the wallet's transaction population, and the
    outer ceiling (`PAYLOAD_BODY_MAX`, refused on the write path) already
    bounds file growth.
  - **Boundary hygiene (rules 35/36).** A note is counterparty-bearing free
    text. The over-length refusal reports byte counts only, never the note;
    the persistence-failure path is category-only (`internal_detail`, no
    ledger content); the note is never logged. This is the actual privacy
    work — `tx_notes` is the wallet's first automatic-ish
    counterparty-bearing artifact, it lives inside the AEAD envelope, and
    the discipline is at the boundary crossings (the RPC wire this PR adds).
  - **Zeroize disposition, stated.** A note is a `String` in a `BTreeMap` —
    it does not zeroize, exactly like the send-journal's recipient
    addresses (the same not-a-key, disclosure-if-dumped class). In-memory
    disclosure is an **accepted residual**; the protection is the AEAD
    envelope at rest plus the boundary discipline above.
  - **Empty note clears (contract term, not an implementation detail).**
    `set_tx_note("")` removes the entry — "unset" and "set-empty" collapse,
    so there is no separate delete method. Stated in the OpenAPI
    description so a client sending `""` to mean "store nothing" is not
    surprised by a delete.

  Persist correctness confirmed (not inherited from `abandon_tx`):
  `save_state` writes via `atomic_write_file` (temp → fsync → `rename(2)` →
  parent fsync), so a failed save leaves the state byte-unchanged and the
  fail-closed in-memory rollback stays consistent with disk. CLI enablement
  remains optional (no CLI command exists for `abandon_tx` either); the
  load-bearing surface is the RPC method + these rulings. A future CLI note
  command inherits the write-path bound automatically; it should still
  pre-check and keep the no-echo discipline at its arg layer for UX.

  **Read-back pair (`get_tx_note`), added in the review round (2026-08-12).**
  `get_tx_note` gives `Engine::tx_note` its first caller so the wiring has no
  dead half. On the **read** side an unknown txid is **not** an error — it
  answers with the note omitted, exactly as a cleared one does; a note carries
  no existence claim about the transaction, and refusing would turn the read
  into an oracle for which txids the wallet has annotated.

  **Membership precondition (amended 2026-08-12, reversing the "any
  well-formed txid" stance).** The original ruling accepted a note on *any*
  well-formed txid — to allow annotating a payment before the scanner caught
  up — and called the residual "a note on a mistyped txid… bounded (a stray
  map entry, never a misdirected payment)." That "bounded" claim did not
  survive review: it assumed a human mistyping *one* txid, but with no
  membership check a client can set notes on unboundedly many arbitrary
  txids, driving the shared `WalletLedger` toward `PAYLOAD_BODY_MAX` — whose
  blast radius is *every* save (refresh, send), not notes. A byte budget would
  have been a cap slapped onto a capability that should not exist. **Ruling: a
  note attaches to a transaction the wallet is part of, one per transaction.**
  `WalletLedger::set_note` refuses a non-empty note for a txid the wallet has
  no relationship with (a received transfer or its spend, a send-journal row
  in any state, a pending send, a retained tx-key, or a mempool observation);
  clearing is always allowed so a note orphaned by a reorg can be removed. The
  amplification vector is gone by construction — the note count cannot exceed
  the wallet's own transaction population, which the payload already bounds —
  so no note-count or note-byte budget is needed. **What it costs:** the
  pre-scan annotation case (a txid learned out-of-band before the wallet has
  seen it); thin, and served by annotating once the scanner has the tx. The
  read-side oracle stance above is unchanged.

  **Dead-field connection (so the next audit reads this as deliberate).**
  With PR-SA-4, `tx_notes` now has a production writer (`Engine::set_tx_note`)
  and production readers (the `note` on every `get_transfers` /
  `get_transfer_by_id` row, plus the `get_tx_note` point read), so it moves
  from "persisted but inert" to
  "wired" — closing the second of the three inert-field findings the SA-4
  census surfaced: `attributes` **deleted**, `tx_notes` **now live**, and
  `AddressBookEntry.payment_id` **still pending its own disposition** (it
  rides with the deliberately-retained `address_book`, itself an open
  per-feature question — see the SA-4 kept-fields ruling). A future audit
  should see `tx_notes` as moved on purpose, not left inert by accident.
- **`attributes` — its own disposition, not a ride-along** *(posed at
  R1 pass 2; ratify at pass 3)*. The untyped `String → String` bag is
  wallet2-lineage shape by its own docstring ("Wallet2 used an
  `unordered_map<string, string>`"), with no reader, no writer, no
  defined semantics — an inherited forward-compat reservation that
  never earned a consumer. Rules 60/81 point at deletion, not
  exposure. Disposition to ratify: **delete in PR-SJ-2's schema
  touch** (the rule-142 bump is already being paid there); rule-21
  reopen criterion = a named, typed UX-state need that `tx_notes`
  cannot carry.
  **P3-5 RATIFIED (2026-08-06), as posed** — delete `attributes` in PR-SJ-2's schema bump, with the
  stated reopen criterion. No counter-argument surfaced across three
  passes; zero consumers verified twice.
- **SJ-DQ-8 — `abandon_tx` contract.** `-291xx` code allocation,
  idempotency, the crash-ordering test the FOLLOWUP names
  (drop-then-confirm window), and the `start_rescan` interplay (keeps
  refusing until the user abandons — never auto-abandon). **The force
  path is NOT deferred** *(pulled into R1 per R1-5)*: whether abandon
  requires `PresumedDead` or admits an explicit double-confirm force
  is a safety decision that rewrites SJ-DQ-4's calculus, and it will
  be exercised under support pressure, not in the happy path. Note for
  the R1 pass-2 decision: the SJ-DQ-4 inversion also defuses it — with
  the spend marking journal-carried and re-applied, a forced abandon
  bypasses only the display evidence, not the self-link safety; decide
  whether that makes a force path acceptable or merely tempting.
  **P3-4 RATIFIED (2026-08-06): no force path — and abandon's job
  reframes.** With P3-1 retiring the
  unconfirmed half of `-29202`, abandon is no longer load-bearing for
  rescan — the "support pressure" scenario that would exercise a
  force path dissolves, because nothing is blocked waiting on an
  abandon. The inversion defuses the *safety* half of force, but its
  only remaining product is hiding a row early, which SJ-DQ-5's
  tier-1 deletion already provides through the honest door — so a
  force path is a knob with no unique capability (rule 81): decline.
  Reopen criterion, worded to match what P3-1 actually delivers
  (the reservations half of `-29202` still refuses, with
  discard-then-rescan as the in-session remedy): reopen if a blocked
  flow emerges **that discard cannot clear**. *Abandon's remaining real job* —
  the pending wedge: a send leaves `pending_tx_hashes` only when the
  chain confirms it, so a dead tx's entry lives forever. `abandon_tx` becomes: the
  journal edge `Dispatched|PresumedDead → Abandoned` (user-authored,
  C3-clean) **plus taking the txid out of
  `sync_state.pending_tx_hashes`** — keys kept per C2 (in the key
  actor's file, which never drops a record; Rick, 2026-12-29), and the
  pending set stays a true live-work set. The crash-ordering test the
  FOLLOWUPS entry names (drop-then-confirm) pins the pending exit + the
  late-confirmation flip `Abandoned → Confirmed`
  (which un-abandons loudly rather than staying wrong).

## 4. Shape of the work (decomposition RATIFIED at R1 pass 1)

R1 pass 1 ratified the decomposition below and C2/C3/C5/C7 + §5; pass
2 replaced C1, decided SJ-DQ-1, re-scoped SJ-DQ-5, and widened
PR-SJ-2's scope with the annotation exposure and the `attributes`
disposition. Pass 3 ratifies what remains: SJ-DQ-4's re-application
mechanics, SJ-DQ-5's control design, SJ-DQ-6, the force-path
sub-question, and the `attributes` deletion. The rest of SJ-DQ-7/8
ratifies with its PRs. Per R1-6, every deferral carries named rule-21
reopen criteria at ratification. Then:

1. **PR-SJ-1** — journal record (`send_journal` block, own version,
   append-only state enum with the A4 clause-(2) additive pin) +
   state machine on the dispatch/verdict/refresh/watchdog edges plus
   rescan re-application (retiring the unconfirmed half of `-29202`)
   and the C7 marker trait; the `awaiting_confirmation`
   derived-cache reclassification + the both-agree equivalence
   invariant land here; field retirement is **PR-SJ-1b**
   (pre-committed; PR-SJ-2 does not land before it)
   (engine-core + engine-state; closes nothing yet, enables both).
   **PR-SJ-1b LANDED 2026-08-08 (`feat/wallet-sj1b-field-retirement`)**
   — out of the pre-committed order (PR-SJ-2 and PR-SJ-3 landed first;
   the I-5 both-agree invariant held the equivalence in the interim,
   exactly the job it was built for). The retirement shape:
   `SendJournalBlock::spend_locks` is the single owner of the
   derivation, consumers derive on demand (a maintained cache would
   re-create the deleted field), `held_submits` projects from the
   journal, and I-5 + I-2's F14-lock leg retired with the field.
   Graded on its own per this split's rationale: the balance hot
   path *improved* (instructions −14.5%, estimated cycles −19.5% at
   10k rows) — the per-row `Option` load cost more than the
   empty-map lookup that replaced it.

   **Review round (same PR).** Moving the lock from the row to a
   parameter dropped two properties the field had carried implicitly,
   both restored here rather than deferred:

   - *The projection lost its ledger-evidence bound.* `held_submits`
     became journal-only, and the merge reconciler's confirm edge is
     its only other exit — so a send the ledger can never witness sat
     in the held set forever (a permanent escape-horizon alarm plus a
     copy of the network-exposed tx bytes that nothing would release).
     Two shapes reach that state: a carried input observed spent by a
     *foreign* txid (a same-seed sibling instance), and a rescan floor
     raised above the funding blocks, which puts every carried input
     out of view. `reconcile_send_journal` gained a numbered **step 3**
     (`send_reconcile`), covering both and the return when a later scan
     holds the coins again. A row the ledger refutes (the foreign spend)
     is `mark_presumed_dead`. A row the ledger can no longer see is
     `mark_out_of_view`, which stores where the send left
     (`WatchOrigin::Dispatched`, or `Abandoned` when the user had already
     given it up). The wire of either is `unwatched` (Rick, 2026-12-23):
     nothing shows that send failed, and it may have been mined, so it
     is never reported as `dropped`. The saved bytes stay. A return
     re-enters the watchdog, or restores the abandon. Conservative by
     construction — the out-of-view leg is gated on
     `ledger.height() >= dispatched_at_height`, so a wiped-but-still-
     replaying ledger never reads as "gone," and a row with one input
     still in view keeps both its lock and its watchdog tracking. While
     the coins stay absent the row does not return, and an empty input
     list never does. When a carried input is present again and none was
     spent by another transaction, the row re-enters its origin and locks
     at its dispatch height: the accepting baseline was cleared on the
     way out, and dispatch height is the stamp a verdict-less row already
     uses. When another transaction spent one, a dispatched origin is
     `PresumedDead` and an abandoned origin returns to `Abandoned` with
     nothing locked. Step 3 runs before the end step, so a send still out
     of view is not ended by its end date: the end date is evidence only
     for a send the scan could have seen spent. A row step 3 restored to
     a locking state in the same pass is in flight for that end step.
   - *The §7.1 self-link defence became opt-in.* A `BTreeMap` type
     alias let any caller satisfy the parameter with
     `&Default::default()`. `InFlightSpendLocks` is now a newtype with
     no `Default` and no public constructor but
     `SendJournalBlock::spend_locks`, so a
     lock-blind call does not compile; the bare `LedgerBlockExt::balance`
     that made such a call natural was deleted, leaving
     `WalletLedgerExt::balance` — which derives the locks itself — as
     the only balance API.

   Also in the round: the bundle `format_version` gate moved *ahead of*
   the postcard body decode, so a wallet file written by an earlier
   build fails with `UnsupportedFormatVersion` (which names the remedy)
   instead of an opaque framing error — the version bump this PR makes
   was, until then, unable to fire on exactly the files it exists for.
2. **PR-SJ-2** — projections: `transfer_view` OUTGOING + fee, CLI, GUI
   list; the annotation exposure (`set_tx_note` + note on
   `TransferView`, both directions); the `attributes` deletion (if
   pass 3 ratifies it — the rule-142 bump is shared). Closes the W-D
   FOLLOWUP.
3. **PR-SJ-3** — `PresumedDead` entry + `abandon_tx` Engine API + RPC +
   crash-ordering test. Closes the abandon FOLLOWUP.
   **LANDED 2026-08-07 (`feat/wallet-abandon-sj3`)** — the
   `PresumedDead` entry had landed with PR-SJ-1's confirmed-absent
   release; this PR appended `SendState::Abandoned` (append-only pin
   held: v1 discriminants byte-identical), `WalletLedger::abandon_send`
   (edge + I-2 reference migration, journal leg added to I-2 and the
   retention reconcile), the P3-1 re-application extension to Abandoned
   rows, `Engine::abandon_tx_persisted`, RPC `abandon_tx` (`-29108`,
   idempotent, no force path per P3-4), and the drop-then-confirm
   crash-ordering test (`Abandoned → Confirmed` flips loudly, keys
   intact).

Rounds run standard (not rule-126 opt-in): no consensus surface, no FFI
widening, single-team.

## 5. Non-goals

- wallet2 history import (rule 60) and any Monero-compat history shape.
- Multi-device journal sync or export formats.
- Retroactive reconstruction of pre-journal sends (impossible under CT;
  C5 makes it moot).
- Any change to settlement authorities or the F14 lock lifecycle (C3).
