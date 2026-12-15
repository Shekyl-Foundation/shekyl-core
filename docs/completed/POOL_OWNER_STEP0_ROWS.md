# Pool owner, Step 0: the submit verifier against the pool door, row by row

**Status:** RECORD. Ruled with the Step 0 review, A to D (Rick, 2026-11-23), in [`POOL_OWNER_ROUND.md`](../design/POOL_OWNER_ROUND.md) §5b. Read at dev `a277bed759`; the verifier it reads (`shekyl-daemon-rpc/src/submit/verifier.rs`) is deleted by #1581. Kept as the record the submit engine's `classify` mapping was built from.


## Relay lane's reading, for Rick (2026-11-23, at dev `a277bed759`)

The tables below were drafted by a read-only agent. The relay lane checked the
no-counterpart rows and the collapse findings against the code. Individual
COVERED rows were not re-read one by one.

**No rule is lost except by the one row in 1.** Both checks the verifier "holds
itself" are enforced at the door, and the door's versions are stricter.

1. **Reinstate (B17k) is the one real gap.** The engine refuses it `Malformed`
   because it has no producer (rule-21 reopening criterion, `verifier.rs:243-264`);
   the door judges it and can admit it. Recommended: the refusal moves to the
   engine's parsing step, which stays. Same wire cause, same reopening criterion.
2. **I2, B2 and B3 are not gaps.** Parsing and byte-canonicality are in `phase_a.rs`,
   which the brief keeps.
3. **25 causes collapse at the door** (one refusal, several wire causes). The door
   decides; the cause can be named afterwards from the facts the owner reads when
   it applies the verdict, walking today's precedence (reference, depth, fee, then
   the row), as `reclassify` already does (`engine.rs:583`). No rule moves and
   nothing is added to `shekyl-chain-rules`.
4. **Timing-dependent causes need two readings.** The same missing fact is a
   different verdict by when it was seen (`verifier.rs:780-788`). Recommended: the
   owner reads the facts when it takes an RPC offer and again when it applies the
   result. The first reading replaces the certificate as the baseline, and the race
   suite (§10 item 2) keeps its verdicts.
5. **One leg cannot keep its cause.** A proof whose embedded depth differs from the
   declared depth is `StaleRoot` today (`shekyl-fcmp/src/proof.rs:1002-1004`) and
   would be `Malformed`. No honest wallet builds one, and both causes rebuild once.
   Recommended: accept.
6. **Cost change.** The engine refuses a low fee before any proof (`engine.rs:534`);
   the door runs proofs first. Without a fix, a low-fee transaction with a garbage
   proof buys a full verification on the RPC path. Recommended: the owner runs the
   policy step before it feeds a worker.
7. **Door refusals that today become an internal fault** (`rust_pool_shim.rs:760`:
   step 1, M4, M5) need a wire cause once the door is the only judge. Recommended:
   `Malformed`.
8. **The F39 gate can go.** The proof workers bound concurrency, and
   `rpc-connections-max` (default 25) bounds the RPC sources.

## Relay lane's answer to the design agent's Step 0 review (2026-11-23)

The review's points 1, 2, 4 and 6 and the gate's removal are agreed. Its point 2
condition (match on the door's refusal; facts only split it; unexplained is a
fault) is adopted. Running policy before the proofs (its 3 and 5) needs three
corrections, each read at `a277bed759`.

**A. Policy before identity would release a live transaction's inputs.**
The engine answers settled identity first, before any fee or proof: `AlreadyInChain`,
then `AlreadyInPool` where the caller may know (`engine.rs:384-403`). The wallet's
watchdog re-offers held bytes as its status query (contract §2.5). `FeeTooLow` is
terminal (`transaction_submitter.rs:233`, `:274` area), and the watchdog reads a
terminal verdict as "the bytes are in neither pool nor chain"
(`submit_lifecycle.rs:744-751`) and releases the inputs. The relay floor moves with
the chain. So under "policy first", a **mined** transaction whose fee is now below
the floor, re-offered by the watchdog, is answered `FeeTooLow`, and the wallet frees
inputs that are spent. The next send can reuse them.

Required order for an RPC offer: (1) in chain: answer; (2) in the pool and the caller
may know: answer; (3) policy; (4) proofs; (5) apply. Step 2's read is not a timing
leak: a `Conceal` falls through and costs what a fresh offer costs, as today.
So the review's "nothing that reads the pool before the proofs" needs this wording:
nothing whose **answer or cost** depends on what this node holds unpublished.

**B. A stale reference must outrank a low fee.**
Today's order is reference, age, depth, then fee (`engine.rs:480-536`). `StaleRoot` is
retryable with the locks kept; `FeeTooLow` is terminal with the locks released. A held
transaction that has aged out while the floor rose is `StaleRoot` today. So the M3 arm
of the mapping reads the reference facts: unknown, too recent, too old or depth out of
range keep their causes, and only an in-window reference is `FeeTooLow`. This is one
refusal covering several causes, so it fits the review's point 2.

**C. RV-7 and the brief disagree with the code on who pays.**
RV-7 and brief §6 say every RPC offer pays for its proofs. A2 and brief §6's previous
line say an outsider's duplicate skips them when the transaction is shown. The engine
today makes no in-chain answer, no shown answer and no operator answer pay
(`engine.rs:384-403`, `:201-208`); only a `Conceal` pays. Under "every RPC offer pays",
every watchdog probe of a held transaction costs a full verification
(0.18 to 1.65 s on a Pi 4) on each chain advance. Recommended: keep the engine's rule,
which is A2's rule. Only a `Conceal` pays.

**Point 4's row.** The door compares depth at the **reference**; `gather` reads it at
the **connecting** height (`rust_pool_shim.rs:555-560`). The facts must read it at the
reference. Then `(I15, declared != depth at reference)` is `StaleRoot`, and
`(I15, declared == depth at reference)` is `Malformed`, which includes a mismatched
embedded depth.

**Smaller.** An RPC caller is bounded by both figures: its per-source bound limits each
connection, and `rpc-connections-max` limits how many sources it can be. The floors
need reading once per tip, not per offer, so a flood costs the owner's thread no
chain reads.

---

Branch `feat/pool-owner` at `a277bed759`. Read-only research; nothing was built or run.

Path shorthands (all under `rust/`):

- `SUB/` = `shekyl-daemon-rpc/src/submit/`
- `CR/` = `shekyl-chain-rules/src/`
- `MP/` = `shekyl-mempool/src/`
- `DOC` = `docs/design/DAEMON_SUBMIT_VERDICT.md`

Conventions used below.

- **Wire enum.** The cause enum is `Rejection` (`shekyl-rpc-types/src/wire/tx.rs:102-119`; keywords `:121-129`), the verdict enum is `Verdict` (`:213-231`). **Name drift:** the code has `Rejection::ReferenceUnknown` / `"reference-unknown"`; DOC §2.1 (`:173`) and §8 rows K6/E3 say `ReferenceNotFound`. DOC gives no numeric codes; none are cited.
- **Door refusal types.** `Judged::{Admitted, Stateless(InvalidBlock), Chain(InvalidBlock), Policy(PolicyRefused)}` (`MP/door.rs:56-75`); `InvalidBlock { rule: CenRow, locus }` (`CR/verdict.rs:222-227`); `PolicyRefused { rule: PolicyRow }` (`CR/policy.rs:41-44`); `Admission::{Admitted, Duplicate(InPool|OnChain), Refused(Judged), PoolFull}` (`MP/pool.rs:75-100`); `DoorFault::{Chain(Fault), TipMoved}` (`MP/door.rs:88-103`). An `InvalidBlock` carries a census row and a locus and **nothing else** — no sub-reason.
- **Step class.** "Stateless" = step 1 (`CR/validate.rs:342-362`, `tx_form` `:785-833` + signatures + proofs + `H19::verify_lone`); "Chain" = step 2 (`tx_against`, `CR/validate.rs:865-941`); "Policy" = step 3 (`policy_form`, `CR/policy.rs:135-145`).
- **Statuses.** COVERED / COVERED-AMBIGUOUS / NO-COUNTERPART as defined in the brief. **N/A** = the engine performs no check for the row today (DEL rows, mechanism rows, pointer rows, shapes the wire cannot represent); counted apart.
- **The status rule, applied to every row the same way.** A row is COVERED-AMBIGUOUS when the door refusal that enforces it (variant + census row + locus, nothing else) is *also* the refusal for some leg whose wire cause today is different — whether or not this row's own cause is always the same. Hence every J16-backed, J14-backed, J25-backed, I7-backed, I11-backed, I15/J26/J27-backed and J21-backed row is ambiguous, even where the row itself is always `Malformed`. Where fresh `gather` facts could choose, column 4 says so.
- **Doc drift on P2.** DOC `:1383` describes the Phase-C fee gate as the snapshot *tip* floor alone; the code judges the whole relay-floor window (`SUB/fee.rs:21-26`; window read `SUB/rust_pool_shim.rs:570-576`).
- "Today (door-only)" = what the wire shows today when the engine's Phase C does *not* catch the condition and the door does, per `SUB/rust_pool_shim.rs:702-761` (section (i)).

---

## 0. The two checks `verifier.rs` says it "holds itself" (`SUB/verifier.rs:14-15`)

### 0.1 Commitment-mask non-triviality (O6) — ENFORCED on the door's path

- Engine: `check_commitment_masks` (`SUB/verifier.rs:913-922`) byte-compares each `base.commitments[i]` with the compressed identity (`:112-116`) and `ED25519_BASEPOINT_COMPRESSED`; refuses `Malformed`. Called for spend `:163`, bond-post `:269`, emission `:415`.
- Door: **CEN-H17** (`CR/rules/tx.rs:617-642`, `TxScope::All`), run by `tx_form` (`CR/validate.rs:826`), which `judge_slot_stateless` runs first (`CR/validate.rs:350`), reached from the door at `MP/door.rs:138` / `:163`. Body is `shekyl_ct_balance::check_commitment_masks` (`shekyl-ct-balance/src/lib.rs:284`): each mask is decompressed and `point.is_identity() || point == ED25519_BASEPOINT_POINT` returns `TrivialMask` (`:310-311`). Refusal: `Judged::Stateless(InvalidBlock{CEN-H17})`.
- Same or stricter: **stricter**. H17 additionally requires the mask count to equal the output count (`lib.rs:292-293`) and each mask to decode through `decompress_point` (`lib.rs:141-`), which rejects non-points and non-canonical encodings (comment `:146-154`). The remainder of the H17 body past `:311` (prime-order check named in the rule's doc, `tx.rs:609-611`) was not read line by line: "prime-order" is the doc's claim, not verified here.

### 0.2 Bulletproofs+ layout statics — ENFORCED on the door's path

- Engine: `verify_bpplus_leg` (`SUB/verifier.rs:944-963`) itself checks exactly two statics — `bulletproofs.len() == 1` (`:945-947`) and the wire conversion `to_bulletproof()` succeeding (`:948-950`) — then calls `shekyl_bulletproofs::verify_batch` over a batch of one (`:956-961`). Its doc says the L/R round-count statics are left to the verifier's own round check (`:932-935`).
- Door, layout half: **CEN-H19** `H19::canonical` (`CR/rules/tx.rs:498-512`): exactly one proof iff outputs exist, `|L| == |R|`, `6 ≤ |L| ≤ 6 + log2(MAX_OUTPUTS)`, padded count in `[n_out, 2·n_out)`. Run by `tx_form` through `run_tx_unrecorded::<H19>` (`CR/validate.rs:828`).
- Door, verification half: `H19::verify_lone` (`CR/rules/range_proof.rs:252-260`), called only at `TxSlot::Lone` (`CR/validate.rs:357-360`); `ListedProof::of` refuses more than one proof (`range_proof.rs:128-132`), carries `to_bulletproof()` as an `Option` (`:135`), and `verifies_alone` (`:152-157`) is `verify_batch` over a batch of one — a proof that did not reassemble fails (`entry()` is `None`).
- Same or stricter: **superset**. Both engine statics have a door twin (count: `tx.rs:500-510` and `range_proof.rs:131`; conversion: `range_proof.rs:135,155-156`), the verify is the same function, and the door adds the explicit round-count/padding predicate. Refusal: `Judged::Stateless(InvalidBlock{CEN-H19})`.

---

## 1. Findings that cut across rows (read before the tables)

1. **Reference rows collapse at the door.** `I11::window` returns one `Err(())` for too-recent and too-old (`CR/rules/tx_against.rs:334-342`), refused as one row (`:749-751`). Today these are two wire causes: `ReferenceTooRecent` (`SUB/engine.rs:488`) and `StaleRoot` (`:489`). On a bond post every reference step is **CEN-J27** and on an emission **CEN-J21** (`tx_against.rs:686-701`), so there lookup (today `ReferenceUnknown`), window (today `ReferenceTooRecent` / `StaleRoot`) and depth (today `StaleRoot`) are one indistinguishable row each.
2. **Proof-verify errors collapse.** `I15::verify` maps `Ok(false) | Err(_)` to `Err(())` (`tx_against.rs:549-552`); `judge_proofs` refuses under I15/J26/J27 (`CR/rules/proofs.rs:113-117,154-156`). The engine maps `VerifyError::TreeDepthTooLarge | InvalidTreeRoot` to `StaleRoot` and everything else to `Malformed` (`SUB/verifier.rs:1043-1046`).
3. **Record-state errors collapse.** J14 is `verify_join_market_bond_post(..).is_err()` (`CR/rules/tx_bond.rs:335-336`): `RecordExists` (today `DoubleSpendConflict`, `SUB/verifier.rs:744`) is the same row as every BP4 static (today `Malformed`, `:745`). J25 refuses its window (`CR/rules/tx_emission_against.rs:465`), claims (`:552`), backing (`:555`) and auth (`:559`) legs under one row: `BondMissing` / `EpochAlreadyClaimed` (today `DoubleSpendConflict`, `SUB/verifier.rs:659-661`) are indistinguishable from the `Malformed` legs. J16 is `release_terms_hold` returning a bool (`tx_bond.rs:443-444,511-520`).
4. **Observation-time asymmetry.** Several causes today depend on *when* the engine saw the fact: reference unknown at Phase C = `ReferenceUnknown` (`engine.rs:480-485`) but gone at the Phase-D re-check = `StaleRoot` (`:708-709`); Release record absent at C = `Malformed` (`verifier.rs:786-788`) but balance moved at D = `DoubleSpendConflict` (`engine.rs:664-690`). The door judges once; one refusal cannot carry the difference. The D-side drift test also reads the certificate as its baseline (`engine.rs:711-712`), and `certificate.rs` is in the deletion set.
5. **Operand differences (same rule, different input).** K10: the engine compares the declared depth with `depth_at(connecting)` (`SUB/rust_pool_shim.rs:560`, consumed `engine.rs:504`); CEN-I13 compares with the depth **at the reference height** (`tx_against.rs:440-451,766-769`). UB8: the engine uses `settlement_epoch_at_height(chain_height)` (`verifier.rs:861`); J16 uses `rule_set.settlement_schedule().epoch_at_height(connecting)` (`tx_bond.rs:507-510`).
6. **Order differences.** Door: duplicate (`MP/pool.rs:381-394`) → `PoolFull` rising minimum (`:398-403`) → step 1 crypto → step 2 chain → step 3 policy incl. fee (`MP/door.rs:163-212`). Engine Phase C: weight → reference → depth → fee → crypto (`engine.rs:470-552`). A transaction wrong in two ways can therefore be named by a different cause. Example: a declared depth above the tree's depth is verified by step 1 first (`proofs.rs:142-156`) and may be refused CEN-I15 before step 2 reaches CEN-I13.
7. **Rows the door has and the engine does not** (not rows of this table's sets; on record): CEN-J15 (`tx_bond.rs:338-339`), CEN-L7 for an unclassifiable bond kind (`:289-291`), CEN-J18 Reinstate terms (`:461,465`), CEN-I19 tx-extra PQC shape (`CR/rules/tx_extra.rs:69-89`), CEN-H7 output keys (`tx.rs:559-567`). Whether `shekyl-wire` `validate()` already covers I19/H7 for the engine: not determined (`validate()` body not read).
8. **`gate.rs` (F39) has no door counterpart.** The Phase-C semaphore is taken in `tx_submit` (`SUB/mod.rs:105-110`; `SUB/gate.rs:51-58,65-73`). Nothing in `MP/door.rs` or `MP/pool.rs` bounds concurrent step-1 verification. Whether another layer bounds it: not determined.

---

## 2. Part (a) — DOC §8 parity matrix, row by row

Column 3 gives rule, file:line and the `Judged`/`Admission` variant. Column 4 gives the wire cause the row must keep and whether the door's refusal alone can choose it.

### §8.1 RPC transport

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| T1 | none (DEL) | — | — | — | N/A — DOC `:1323` DEL |
| T2 | none in the engine: `tx_submit` receives bytes (`SUB/mod.rs:87-91`), `parse_submission(&[u8])` (`SUB/phase_a.rs:221`) | — | none (door takes a `Transaction`) | — | N/A — decode is the transport's |
| T3 | none (DEL) | — | — | — | N/A |
| T4 | none (DEL) | — | — | — | N/A |
| T5 | `shim.relay` after `Committed` (`engine.rs:427-431`; `rust_pool_shim.rs:774-789`) | none (latency nudge) | — | — | N/A — mechanism |

### §8.2 Core ingestion

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| I1 | blob `len > MAX_TX_SIZE` (`phase_a.rs:224-230`) | `Rejected{Malformed}` (`phase_a.rs:206-210`) | CEN-H1 `serialized_len() > 1_000_000` (`CR/rules/tx.rs:243-248`; const `:200`; wire const `shekyl-wire/src/transaction.rs:191`) → `Judged::Stateless(H1)` | Malformed; yes (row H1). Today door-only: `InternalFault` | COVERED — same bound; the door applies it after parse, so the pre-parse bound is the caller's |
| I2 | `Transaction::from_bytes` (`phase_a.rs:235-236`), txid `tx.hash()` (`:450`) | `Rejected{Malformed}` | none: the door takes a parsed `Transaction` (CEN-H23 "by construction", `CR/validate.rs:760-764`; registry `CR/census.rs:524`). The shim's commit parses with `parse_submission` (`rust_pool_shim.rs:667-669`) | Malformed; no door refusal exists for unparseable bytes | NO-COUNTERPART — parse is the caller's, not the door's (`phase_a.rs` is not in the stated deletion set) |
| I3 | `tx.weight()` (`phase_a.rs:451`) | (operand) | same function: H3 (`tx.rs:263`), M3 (`CR/policy.rs:97`) | — | COVERED — one weight function |
| I4 | pool identity, tier-gated (`engine.rs:396-403`; `disclose_pool_presence` `:199-208`; relay state `:188-197`) | `AlreadyInPool{publication}`; or concealed → falls through, later `Accepted` / `FeeTooLow` (`:738-746`) | CEN-M1 `Pool::duplicate` (`MP/pool.rs:349`) → `Admission::Duplicate(InPool)` (`:391`) | Same verdicts; **no**: `Duplicate::InPool` carries neither the public bit, the origin hold, nor the caller tier. Today the shim re-gathers facts (`rust_pool_shim.rs:712-743`) and the engine classifies (`engine.rs:605-613`) | COVERED-AMBIGUOUS — one door variant spans `AlreadyInPool{Held/Overdue/Public/Untracked}`, concealed `Accepted`, concealed `FeeTooLow`; fresh `gather` facts can choose |
| I5 | chain identity (`engine.rs:384-388`) | `AlreadyInChain{mined_height}` | `Pool::duplicate` → `Duplicate::OnChain` (`MP/pool.rs:351-355`) | AlreadyInChain; variant is distinct but carries **no height** — height comes from `tx_location` in `gather` (`rust_pool_shim.rs:547-550`) | COVERED — distinct variant; payload needs the fact read |

### §8.3 Non-input consensus battery

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| N1 | = I1 | Malformed | CEN-H1 | as I1 | COVERED |
| N2 | wire parse/`validate()` (`phase_a.rs:235,255`) | Malformed | CEN-H2/H13/I3 `by_construction(TX_VERSION)` (`CR/census.rs:502,513,536`) — no runtime rule; a parsed `Transaction` cannot carry another version | Malformed; no door refusal (parse-level) | COVERED — by construction per the census registry; the registry's named test was not read |
| N3 | `weight > facts.weight_limit` (`engine.rs:470-477`; limit = `TX_WEIGHT_LIMIT`, `rust_pool_shim.rs:588`) | Malformed | CEN-H3 (`tx.rs:262-267`, same const `:207-209`) → `Stateless(H3)` | Malformed; yes | COVERED |
| N4 | pointer to M1–M9 | — | — | — | N/A — pointer row |
| N5 | pointer to O1–O6 | — | — | — | N/A — pointer row |
| N6 | none: no serve-credit kind in `SubmitTxKind` (`phase_a.rs:43-55`); the wire `Input` enum has four arms (`CR/rules/tx.rs:128-137` matches them exhaustively: `Gen`, `ToKey`, `BondPost`, `ArchivalRewardEmission`) | — | — | — | N/A — shape not representable |
| N7 | bond CT balance + term exclusivity (`verifier.rs:281-298`); ≥1 funding input (`phase_a.rs:333-337`) | Malformed | CEN-H21 (`tx.rs:710-739`: counts `:728-734`, balance `:735-737`) → `Stateless(H21)` | Malformed; yes | COVERED — same `verify_bond_post_ct_balance` (`tx.rs:685-692`) |
| N8 | CT balance (`verifier.rs:177-185`), Bp+ (`:944-963`) | Malformed | CEN-H18 (`tx.rs:658-677`), CEN-H19 layout (`:483-512`) + `verify_lone` (`range_proof.rs:252-260`) → `Stateless(H18/H19)` | Malformed; yes | COVERED — §0.2 |

### §8.4 `check_tx_semantic`

Engine check for every row here is `tx.validate()` (`phase_a.rs:255-256`) unless stated; wire today `Rejected{Malformed}`. The door never calls `validate()` (`CR/rules/tx.rs:39-44` says the daemon's Rust does not, and that a conformance test holds the twin to the rows); which `validate()` arm backs each row was not read.

| # | 1. Engine | 3. Door counterpart | 4. Enough info? | 5. Status |
| --- | --- | --- | --- | --- |
| M1 | validate | CEN-H4 (`tx.rs:282-287`) → `Stateless` | Malformed; yes | COVERED |
| M2 | parse (dense tag) | CEN-H5 gen half (`tx.rs:144-146`); other variants unrepresentable (`:170-172`) | Malformed; yes | COVERED |
| M3 | validate | CEN-H7 `check_output_keys` (`tx.rs:562-567`) | Malformed; yes | COVERED — whether `validate()` checks the same key predicate: not determined |
| M4 | validate | CEN-H8 `by_construction(CtBase)` (`CR/census.rs:508`); H17 also refuses a mask-count mismatch (`shekyl-ct-balance/src/lib.rs:292-293`) | Malformed; yes | COVERED |
| M5 | validate | CEN-H9 (`tx.rs:335-361`) | Malformed; yes | COVERED |
| M6 | validate | CEN-H10 (`tx.rs:404-414`); CEN-I5 (`CR/rules/tx_inputs.rs:140-152`) | Malformed; yes | COVERED |
| M7 | none (DEL) | (CEN-I6 enforces empty offsets, `tx_inputs.rs:169-177`) | — | N/A — DOC `:1362` DEL |
| M8 | key-image domain (`phase_a.rs:429-446`: point, canonical, non-identity, torsion-free) | CEN-H11 `check_output_keys` over the images (`tx.rs:590-606`) | Malformed; yes | COVERED — H11's doc (`tx.rs:570-580`) states the same four properties; `check_output_keys` body not read |
| M9 | parse (one output tag) | CEN-H12 `by_construction(Output)` (`CR/census.rs:512`) | parse-level | COVERED — by construction |

### §8.5 `check_tx_outputs`

| # | 1. Engine | 2. Wire | 3. Door counterpart | 4. Enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| O1 | = N2 | Malformed | = N2 | — | COVERED |
| O2 | validate | Malformed | CEN-H14 (`tx.rs:379-387`; emission exempt `:380-382`) | yes | COVERED |
| O3 | validate; Null ct (`phase_a.rs:320-322`) | Malformed | CEN-H15 (`tx.rs:445-450`); type set CEN-I2 by construction (`CR/census.rs:533`) | yes | COVERED |
| O4 | `unlock_time != 0` (`phase_a.rs:270-275`) | Malformed | consensus CEN-H16 `< 500_000_000` (`tx.rs:305-310`); pool pin CEN-M5 `== 0` (`CR/policy.rs:143`) → `Judged::Policy(M5)` | Malformed; yes (PolicyRow M5). Today door-only: `InternalFault` (`rust_pool_shim.rs:760`) | COVERED |
| O5 | = M9 | Malformed | = M9 | — | COVERED |
| O6 | `check_commitment_masks` (`verifier.rs:913-922`) | Malformed (`VerifyFailure::Malformed`) | CEN-H17 (`tx.rs:625-641`) → `Stateless(H17)` | yes | COVERED — §0.1 |

### §8.6 Pool policy

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| P0 | none (DEL) | — | — | — | N/A |
| P1 | `phase_a.rs:270-275` | Malformed | CEN-M5 (`CR/policy.rs:143`) → `Policy(M5)` | Malformed; yes. Today door-only: `InternalFault` | COVERED |
| P2 | `fee_clears` over the snapshot window (`engine.rs:534-536`; `SUB/fee.rs:21-26`); re-run at D (`engine.rs:725-729`) | `Rejected{FeeTooLow}` | CEN-M3 `relay_floor_admits` (`CR/policy.rs:91-99,141`) over `relay_floor_window` (`MP/door.rs:193-204`) → `Policy(M3)` | FeeTooLow; yes. Today: `PrunedOnInsert` → `FeeTooLow` (`rust_pool_shim.rs:745-749`; `engine.rs:433-439`) | COVERED — same predicate, same window source (`rust_pool_shim.rs:572-576`) |
| P3 | `tx.validate()` (per `SUB/mod.rs:18` "tx-extra cap"; arm not read) | Malformed | CEN-M4 `extra.len() <= MAX_TX_EXTRA` (`CR/policy.rs:142`) → `Policy(M4)` | Malformed; yes. Today door-only: `InternalFault` | COVERED |
| P4 | pool key-image fact (`rust_pool_shim.rs:308-340`) classified only at D (`engine.rs:616-639`) | `DoubleSpendConflict` (class `Other`; class `Embargoed` for the owner); foreign + `Embargoed` → concealed `Accepted`/`FeeTooLow` (`:637,738-746`); `OwnTx`/`Free` → no conflict | CEN-I7 over `PoolView::has_key_image` = pool ∨ chain (`MP/view.rs:135-140`; `tx_against.rs:111-130`) → `Chain(I7 @ input)` | **No**: I7 does not say pool vs chain, public vs stem spender, or own transaction. Today the shim re-gathers and the engine reclassifies (`rust_pool_shim.rs:712-743`; `engine.rs:447-452`) | COVERED-AMBIGUOUS — one row spans `DoubleSpendConflict` and the concealed answers; `gather`'s `KeyImageConflict` classes can choose |
| P5 | none (mechanism) | — | pool write (`MP/pool.rs:434-`) | — | N/A |
| P6 | certificate (`SUB/certificate.rs:32-76`; minted `engine.rs:557-562`) | — | `StatelessPass` (`CR/validate.rs:376-383`) is the door's own witness; the shim ignores `_cert` (`rust_pool_shim.rs:664`) | — | N/A — attestation mechanism, in the deletion set |
| P7 | `CommitOutcome::PrunedOnInsert` (`engine.rs:433-439`) | FeeTooLow | CEN-M10 `Admission::PoolFull` (`MP/pool.rs:398-403,427-429`) → `PrunedOnInsert` (`rust_pool_shim.rs:753`) | FeeTooLow; yes | COVERED |

### §8.7 Input consensus (regular spend)

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| K0 | validate + kind classification (`phase_a.rs:280-310`) | Malformed | CEN-H5/H6 in `TxClass::derive` (`tx.rs:144-153`) → `Stateless` | yes | COVERED |
| K1 | validate | Malformed | CEN-I1 (`tx_inputs.rs:70-75`) | yes | COVERED |
| K2 | validate | Malformed | CEN-H15 (`tx.rs:445-450`), CEN-I4 (`tx_inputs.rs:113-118`), CEN-I5 (`:140-152`); version by construction | yes | COVERED |
| K3 | validate | Malformed | CEN-H5, CEN-I6 (`tx_inputs.rs:169-177`) | yes | COVERED |
| K4 | chain key-image fact (`rust_pool_shim.rs:314-317`) classified at D (`engine.rs:616-620`) | DoubleSpendConflict | CEN-I7 (`tx_against.rs:111-130`) → `Chain(I7)` | DoubleSpendConflict; I7 does not separate this from P4's pool legs | COVERED-AMBIGUOUS — same row as P4 |
| K5 | validate; K13 arity belt (`verifier.rs:1084-1086`) | Malformed | CEN-I8 (`tx_inputs.rs:193-205`), CEN-I9 (`:223-237`); H21/H22 for archival shapes | yes | COVERED |
| K6 | `facts.reference` is `None` (`engine.rs:480-485`; fact `rust_pool_shim.rs:556-569`) | `ReferenceUnknown` at C; `StaleRoot` if it vanished by D (`engine.rs:708-709`) | spend: CEN-I10 (`tx_against.rs:745-747`) → `Chain(I10)`; bond post: CEN-J27; emission: CEN-J21 (`:686-701`) | Spend: I10 is its own row but cannot say "never known" vs "was known" (finding 4). Bond/emission: the row also covers K7/K8/K10 | COVERED-AMBIGUOUS |
| K7 | `ref_age_window` TooRecent (`engine.rs:228-235,488`) | `ReferenceTooRecent` | CEN-I11 (`tx_against.rs:334-342,749-751`) → `Chain(I11)`; J27/J21 on the archival classes | **No** — one `Err(())` for both edges (finding 1) | COVERED-AMBIGUOUS — I11 cannot tell K7 from K8 |
| K8 | `ref_age_window` TooOld (`engine.rs:236-240,489`); at D (`:713-714`) | `StaleRoot` | CEN-I11 (same) | **No** | COVERED-AMBIGUOUS — same as K7 |
| K9 | root fact (`rust_pool_shim.rs:558-566`); D re-compare against the certificate (`engine.rs:711-712`) | `StaleRoot` (D) | claim read `ReferenceClaims::for_transaction` (`CR/block.rs:585-594`); proof verified against it (`proofs.rs:148-156`); `compare_claim` mismatch is `Fault::Stale(Reference)` (`tx_against.rs:876-899`), a fault, → `InternalFault` today (`rust_pool_shim.rs:760`) | A root the proof does not match is CEN-I15 (K12's row); a claim that moved between the door's two reads is a fault, not a refusal | COVERED-AMBIGUOUS — no door refusal names "root moved" apart from "bad proof" |
| K10 | `tx_depth == 0` or `tx_depth > reference.tree_depth` (`engine.rs:497-506`), operand = depth at **connecting** (`rust_pool_shim.rs:560`) | `StaleRoot` | CEN-I13 against depth at the **reference** (`tx_against.rs:431-433,766-769`) → `Chain(I13)`; J27/J21 on archival classes; step 1 skips the verify for depth 0 / > u8 (`proofs.rs:142-147`) | Spend: I13 is its own row, but a too-large depth is verified by step 1 first and may be refused I15 (finding 6). Archival: folded | COVERED-AMBIGUOUS — different operand (finding 5) |
| K11 | empty proof (`phase_a.rs:400-418`) | Malformed | CEN-I14 (`tx_inputs.rs:255-267`); H21 (`tx.rs:731`); H22 (`tx.rs:788`) | yes | COVERED |
| K12 | `proof::verify` (`verifier.rs:1025-1047`) | Malformed; `StaleRoot` for `TreeDepthTooLarge`/`InvalidTreeRoot` (`:1043-1045`), no reference (`:897-899`), depth+1 overflow (`:900-903`) | CEN-I15 (`tx_against.rs:493-553`) via `judge_proofs` (`proofs.rs:113-117,154-156`) → `Stateless(I15 / J26 / J27)` | **No** — error collapsed (finding 2) | COVERED-AMBIGUOUS — same verifier function, but the row cannot choose Malformed vs StaleRoot |
| K13 | `verify_pqc_auths` (`verifier.rs:1077-1097`), slot statics + `verify_pqc_auth` (`:1116-1172`) | Malformed | CEN-I16 statics (`tx_inputs.rs:293-315`), CEN-I18 `verify_pqc_auth` (`proofs.rs:242-277`) → `Stateless(I16/I18)` | yes | COVERED — same crypto function, same key-blob bounds constants |
| K14 | pointer to §8.7.1 | — | — | — | N/A — pointer row |

### §8.7.1 Bond-post rows

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| BP1 | wire parse/validate | Malformed | CEN-J11 length half (`tx_inputs.rs:367`) → `Stateless(J11)` | yes | COVERED |
| BP2 | id recompute (`verifier.rs:314-318`) | Malformed | CEN-J11 (`tx_inputs.rs:367-370`) | yes | COVERED — same function |
| BP3 | `verify_join_market_bond_post(vin, record_exists)` `RecordExists` (`verifier.rs:739-744`); D re-check (`engine.rs:682-689`) | `DoubleSpendConflict` | CEN-J14 (`tx_bond.rs:331-336`) → `Chain(J14 @ input)` | **No** — `.is_err()` hides `RecordExists` among BP4's failures (finding 3). Today door-only: `ChainRefused` → reclassified from fresh `bond_record_exists` (`engine.rs:683`) or `ConsensusRule("CEN-J14")` | COVERED-AMBIGUOUS — J14 cannot tell BP3 from BP4; the fresh record fact can |
| BP4 | same call, other errors (`verifier.rs:745`) | Malformed | CEN-J14 (same) | **No** (same row as BP3) | COVERED-AMBIGUOUS |
| BP5 | `bond_auth.hybrid_public_key != bond.hybrid_public_key` (`verifier.rs:706-710`) | Malformed | CEN-J13 `identity_signs` (`tx_bond.rs:341-342`, fn `:476`) → `Chain(J13 @ input)` | Malformed; yes (J13 is Malformed on both arms). Step class is Chain: today door-only it would read `ConsensusRule("CEN-J13")` | COVERED |
| BP6 | `from_receipt_sign_pk` (`verifier.rs:716-720`) | Malformed | CEN-J28 (`tx_inputs.rs:436-449`) → `Stateless(J28)` | yes | COVERED — same predicate |

### §8.7.1.1 Release rows

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| UB0 | `verify_debit_slot_possession` before the snapshot (`engine.rs:325-337`; `verifier.rs:1214-1280`): every slot's signature (`:1261`), then `release_vin_statics` (`:1276-1278`) | Malformed | Signatures: CEN-I18 in step 1 (`CR/validate.rs:355`), before step 2 reads any record. Vin statics: inside `verify_release_bond_post` (`shekyl-archival-retention/src/bond_post.rs:393`), called at `tx_bond.rs:511` → `Chain(J16)` | Malformed; I18: yes. J16: no — J16 is one bool (`bond_post.rs:393-420` returns typed errors, `tx_bond.rs:511-520` drops them) | COVERED-AMBIGUOUS — the signature half (I18) is distinguishable; the vin-statics half is J16, which also carries UB2's `DoubleSpendConflict` leg. **Ordering has no full twin:** at the door `release_last_served` runs at `tx_bond.rs:496` whenever a record exists and the J13 pin passed (`:424-439`), i.e. before the vin statics and before the zero-balance / debit-mismatch / full-log guards that the shim's gather skips on (`rust_pool_shim.rs:370-380`). Known-txid submissions never reach it (`MP/pool.rs:381-394`) |
| UB1 | wire type | Malformed (parse) | wire type: `BondPostKind::Other` carries no key (stated at `tx_inputs.rs:376-381`) | parse-level | COVERED — by construction |
| UB2 | record present (`verifier.rs:786-788`); D: balance vs `bond_debit` (`engine.rs:664-690`) | `Malformed` at C; `DoubleSpendConflict` at D | CEN-J16 (`tx_bond.rs:443-444`): `record == None` → `verify_release_bond_post(.., None, ..)` (`:494,511`), `RecordMissing` at `bond_post.rs:406` | **No** — J16 is a bool; absent-at-first-sight (Malformed) and moved-under-us (DoubleSpendConflict) are one row (finding 4) | COVERED-AMBIGUOUS — needs the fresh balance fact **and** a prior observation |
| UB3 | `cold_authority_pin` (`verifier.rs:794-801`) | Malformed | CEN-J13 same function (`tx_bond.rs:429-438`) → `Chain(J13)` | Malformed; yes | COVERED |
| UB4 | gathered by the shim with `release_last_served` (`rust_pool_shim.rs:384`); scan-kind echo pinned (`SUB/facts.rs:352-363`) | (`ShimFault` on mismatch) | same function called by the rule (`tx_bond.rs:496`) | no verdict | COVERED — one gather function; the echo check guards a seam the door does not have |
| UB5 | `whole_record_last_served` + cooldown inside UB9 (`verifier.rs:852,865-872`) | Malformed | `tx_bond.rs:500,511-518` → `Chain(J16)` | Malformed; no — J16 shared with UB2's D leg | COVERED-AMBIGUOUS |
| UB6 | watermark fact (`rust_pool_shim.rs:358-361`; `verifier.rs:870`) | Malformed | `tx_bond.rs:504-506,516` → J16 | Malformed; no (same) | COVERED-AMBIGUOUS |
| UB7 | `release_pre_cooldown_guards` (`verifier.rs:817-823`) | Malformed | inside `verify_release_bond_post` → `release_pre_cooldown_guards` (`shekyl-archival-retention/src/bond_post.rs:303`, called from the battery after the `RecordMissing` arm at `:406`) → J16 | Malformed; no (same) | COVERED-AMBIGUOUS |
| UB8 | `settlement_epoch_at_height(facts.chain_height)` (`verifier.rs:861`) | (operand) | `rule_set.settlement_schedule().epoch_at_height(connecting)` (`tx_bond.rs:507-510`) | — | COVERED — operand source differs (finding 5) |
| UB9 | `verify_release_bond_post` (`verifier.rs:865-880`) | Malformed (`RecordMissing` → DoubleSpendConflict at `:878`, stated unreachable `:874-877`) | same function (`tx_bond.rs:511-520`) → J16 | Malformed; no — the bool hides which leg, and UB2's leg is `DoubleSpendConflict` at D | COVERED-AMBIGUOUS |

Serve-credit rows SC1–SC8: **N/A (8 rows)**. The engine has no serve-credit kind (`phase_a.rs:43-55`) and the wire `Input` has no serve-credit arm (`CR/rules/tx.rs:128-137`), so neither the engine nor the door judges one.

### §8.7.2 Emission rows

| # | 1. Engine check today | 2. Wire today | 3. Door counterpart | 4. Cause after / enough info? | 5. Status |
| --- | --- | --- | --- | --- | --- |
| EV1 | validate | Malformed | CEN-H22 counts (`tx.rs:786-791`) → `Stateless(H22)` | yes | COVERED |
| EV2 | validate; belt `verifier.rs:424-434` | Malformed | CEN-H9 (`tx.rs:335-361`); H22 checked sum (`:773-778`) | yes | COVERED |
| EV3 | zero loud sum (`phase_a.rs:369-380`) | Malformed | CEN-H22 `filter(> 0)` (`tx.rs:779-781`) | yes | COVERED |
| EV4 | mint balance (`verifier.rs:438-449`), Bp+ (`:452`) | Malformed | CEN-H22 balance (`tx.rs:792-794`); H19 | yes | COVERED |
| E1 | vin read + exact length (`phase_a.rs:354-366`) and `vin.validate()` (`:367-368`) | Malformed | CEN-J19 `parse` = read + empty remainder (`CR/rules/tx_emission.rs:87-91`, refusal `:102`) → `Stateless(J19)`. `validate()` is **not** in J19: the only call found is inside `emission_vin_verify_claims_under` (`shekyl-archival-retention/src/emission_verify.rs:452,460`), reached at `tx_emission_against.rs:552` → `Chain(J25)` | Read/length: yes. `validate()` leg: no — it surfaces as J25, shared with the claim-slot legs | COVERED-AMBIGUOUS (the `validate()` half) |
| E2 | slot key == vin key (`verifier.rs:458-467`) | Malformed | CEN-J20, id equality (`tx_emission.rs:127-148`) → `Stateless(J20)` | yes | COVERED — engine compares keys, J20 compares derived ids |
| E3 | reference arm (`engine.rs:480-491`) | `ReferenceUnknown` / `ReferenceTooRecent` / `StaleRoot` | CEN-J21 for every step (`tx_against.rs:686-691,745-751`) → `Chain(J21)` | **No** — three causes, one row | COVERED-AMBIGUOUS |
| E4 | depth (`engine.rs:497-506`) | StaleRoot | CEN-J21 (`tx_against.rs:760,766-769`) | **No** (same row as E3) | COVERED-AMBIGUOUS |
| E5 | `tx_signable` (`verifier.rs:472`) | (operand) | CEN-J22 definition, consumed in J25 (`tx_emission_against.rs:536`) | — | COVERED |
| E6 | claim-slot: `BondMissing`/`EpochAlreadyClaimed` (`verifier.rs:659-661`); D bit (`engine.rs:694-698`; `rust_pool_shim.rs:433-440`) | `DoubleSpendConflict` | CEN-J25 claims leg (`tx_emission_against.rs:552-554`; errors raised at `emission_verify.rs:519,538`) → `Chain(J25)` | **No** (finding 3). Fresh `emission_claim_conflict` can | COVERED-AMBIGUOUS |
| E7 | expired epoch (`verifier.rs:490-497`); no budget row (`:499-507`) | Malformed | no budget / no Σwork: CEN-J23 (`tx_emission_against.rs:134,193-195`) → `Chain(J23)`; expired: `J25::window` (`:453-466`) → `Chain(J25)` | J23: yes. Expired: shares J25 with E6. Sub-case "budget frozen, Σwork not yet written": the shim marks it `BudgetFrozen` (`rust_pool_shim.rs:467-476`) and J23 refuses it; what the engine's verifier answers there is **not determined** (claims function body not read) | COVERED-AMBIGUOUS — the J23 leg is distinguishable; the expired leg shares J25 with E6 |
| E8 | `emission_vin_verify_claims_under` (`verifier.rs:584-585`) | Malformed (non-conflict errors) | CEN-J25 (`tx_emission_against.rs:552`) | **No** | COVERED-AMBIGUOUS |
| E9 | `emission_vin_verify_backing` (`verifier.rs:595-596`); `StaleRoot` for no reference / depth overflow (`:588-594`) | Malformed / StaleRoot | CEN-J25 (`tx_emission_against.rs:555-557`); no reference context → J25 (`:636-638`) | **No** | COVERED-AMBIGUOUS |
| E10 | `emission_vin_verify_auth` (`verifier.rs:613-614`) | Malformed | CEN-J25 (`tx_emission_against.rs:559-561`) | No (shared row) | COVERED-AMBIGUOUS |
| E11 | fee-input FCMP++ (`verifier.rs:630-647`); coupling (`phase_a.rs:407-415`) | Malformed / StaleRoot (K12 mapping) | CEN-J26 (`proofs.rs:115,154-156`) → `Stateless(J26)`; coupling CEN-H22 (`tx.rs:788`) | Coupling: yes. Proof: no (finding 2) | COVERED-AMBIGUOUS |
| E12 | `verify_pqc_auths` (`verifier.rs:650`) | Malformed | CEN-I18 | yes | COVERED |
| E13 | none (out of submit scope) | — | — | — | N/A |

### §8.8 `tx_sanity_check`

| # | 1. Engine | 2. Wire | 3. Door counterpart | 5. Status |
| --- | --- | --- | --- | --- |
| S1 | none (DEL) | — | — | N/A |
| S2 | `tx.is_coinbase()` (`phase_a.rs:260-264`) | Malformed | CEN-H5 refuses a `gen` input at `Lone` (`tx.rs:144-146`); a `Null` ct is CEN-H15 (`:445-450`) → `Stateless` | COVERED |
| S3 | none (DEL) | — | — | N/A |

**Part (a) totals (100 rows):** COVERED 49 · COVERED-AMBIGUOUS 26 · NO-COUNTERPART 1 · N/A 24.

- COVERED-AMBIGUOUS: I4, P4, K4, K6, K7, K8, K9, K10, K12, BP3, BP4, UB0, UB2, UB5, UB6, UB7, UB9, E1, E3, E4, E6, E7, E8, E9, E10, E11.
- NO-COUNTERPART: I2.

---

## 3. Part (b) — every cause the engine can return today

Definitions: `Rejection` (`shekyl-rpc-types/src/wire/tx.rs:102-119`); `VerifyFailure::{Malformed, StaleRoot, DoubleSpendConflict}` (`SUB/verify.rs:38-53`), mapped one-to-one by `From` (`:55-63`). Every `PhaseAReject` is `Rejected{Malformed}` (`SUB/phase_a.rs:206-210`; emitted `SUB/engine.rs:303-309`).

### `Rejection::Malformed`

| # | Producing check (file:line) | Door counterpart → refusal | Enough info? | Status |
| --- | --- | --- | --- | --- |
| B1 | size cap `phase_a.rs:224-230` | CEN-H1 → `Stateless` | yes | COVERED |
| B2 | parse `phase_a.rs:235-236` | none (door takes a `Transaction`) | — | NO-COUNTERPART |
| B3 | byte-canonicality `tx.serialize() != blob` `phase_a.rs:244-248` | none (door has no bytes to compare) | — | NO-COUNTERPART |
| B4 | `tx.validate()` `phase_a.rs:255-256` | the 4.H/4.I rows in `tx_form` (`CR/validate.rs:826-831`); per-arm mapping not read (the conformance test named at `CR/rules/tx.rs:41-44` was not read) | yes at row level | COVERED — in aggregate; per-arm parity not determined |
| B5 | coinbase `phase_a.rs:260-264` | CEN-H5 / H15 | yes | COVERED |
| B6 | `unlock_time != 0` `phase_a.rs:270-275` | CEN-M5 → `Policy(M5)` | yes | COVERED |
| B7 | gen input belt `phase_a.rs:291-298` (stated unreachable) | CEN-H5 | yes | COVERED |
| B8 | Null ct belt `phase_a.rs:320-322` (stated unreachable) | CEN-H15 | yes | COVERED |
| B9 | bond post without funding `phase_a.rs:333-337` | CEN-H21 `spends == 0` (`tx.rs:729`) | yes | COVERED |
| B10 | emission vin decode / trailing bytes `phase_a.rs:354-366` (and the stated-unreachable belt just above it, "emission kind without an emission input") | CEN-J19 | yes | COVERED |
| B11 | emission `vin.validate()` `phase_a.rs:367-368` | only under CEN-J25 (`emission_verify.rs:460`) | no | COVERED-AMBIGUOUS |
| B12 | emission zero reward `phase_a.rs:369-380` | CEN-H22 | yes | COVERED |
| B13 | proof emptiness coupling `phase_a.rs:400-418` | CEN-I14 / H21 / H22 | yes | COVERED |
| B14 | key-image domain `phase_a.rs:429-446` | CEN-H11 | yes | COVERED |
| B15 | Release possession pre-gate `engine.rs:325-337` → `verifier.rs:1214-1280` | CEN-I18 (signatures), CEN-J16 (vin statics) | I18 yes; J16 no | COVERED-AMBIGUOUS — as UB0 |
| B16 | weight `engine.rs:470-477` | CEN-H3 | yes | COVERED |
| B17a | O6 `verifier.rs:918` | CEN-H17 | yes | COVERED |
| B17b | CT balance `verifier.rs:184` | CEN-H18 | yes | COVERED |
| B17c | Bp+ `verifier.rs:946,949,960` | CEN-H19 | yes | COVERED |
| B17d | K12 legs `verifier.rs:1003,1008,1013,1037,1046` | CEN-I15 / J26 / J27 | no (vs B32) | COVERED-AMBIGUOUS |
| B17e | K13 legs `verifier.rs:1085,1090,1122,1129,1132,1141,1148,1152,1164-1171` | CEN-I8 / I16 / I18 | yes | COVERED |
| B17f | bond balance, both terms `verifier.rs:284,295` | CEN-H21 (`tx.rs:690,735`) | yes | COVERED |
| B17g | BP2 `verifier.rs:315` | CEN-J11 | yes | COVERED |
| B17h | BP5 `verifier.rs:707` | CEN-J13 | yes | COVERED |
| B17i | BP6 `verifier.rs:717` | CEN-J28 | yes | COVERED |
| B17j | BP4 statics `verifier.rs:745`; vin marshal `:735` | CEN-J14 (`tx_bond.rs:329,336`) | no (vs B22) | COVERED-AMBIGUOUS |
| B17k | **Reinstate has no submit battery** `verifier.rs:253-264` | none that refuses: the door classifies a Reinstate (`CR/archival/arm.rs:58`) and judges it — J18 terms (`tx_bond.rs:461,465`), J13 key (`:468`) — and can admit it | — | NO-COUNTERPART — the door judges what the engine refuses outright |
| B17l | UB2 record absent `verifier.rs:787` | CEN-J16 | no (vs B27) | COVERED-AMBIGUOUS |
| B17m | UB3 `verifier.rs:800` | CEN-J13 | yes | COVERED |
| B17n | Release guards + battery `verifier.rs:813,822,879` | CEN-J16 | no (J16 also carries B27) | COVERED-AMBIGUOUS |
| B17o | seam belts: missing fact bundles `verifier.rs:483,730,771`; unexplained skipped scan `:838-846`; shape belts `:157,230,235,322,392,398,408,460` | none needed as verdicts: they guard the `SubmitFacts` seam or shapes Phase A already fixed | — | N/A — seam belts |
| B17p | emission mint balance `verifier.rs:446` | CEN-H22 | yes | COVERED |
| B17q | E2 `verifier.rs:464` | CEN-J20 | yes | COVERED |
| B17r | expired epoch `verifier.rs:490-497` | `J25::window` (`tx_emission_against.rs:465`) | no (J25 also carries B24) | COVERED-AMBIGUOUS |
| B17s | no budget row `verifier.rs:504` | CEN-J23 | yes | COVERED |
| B17t | E8 claims, non-conflict `verifier.rs:585,662` | CEN-J25 | no | COVERED-AMBIGUOUS |
| B17u | E9 backing / E10 auth `verifier.rs:596,614,662` | CEN-J25 | no | COVERED-AMBIGUOUS |
| B17v | loud-sum overflow / zero `verifier.rs:431,436`; loud vout without a commitment `:612` | CEN-H9, H22; CEN-J24 (`tx_emission.rs:218,234` — body not read) | yes for H9/H22 | COVERED — J24's exact predicate not determined |

### `Rejection::FeeTooLow`

| # | Producing check | Door counterpart | Enough info? | Status |
| --- | --- | --- | --- | --- |
| B18 | Phase-C fee gate `engine.rs:534-536` | CEN-M3 → `Policy(M3)` | yes | COVERED |
| B19 | `PrunedOnInsert` `engine.rs:433-439` ← shim `rust_pool_shim.rs:745-749` (M3), `:753` (`PoolFull`) | M3; CEN-M10 `Admission::PoolFull` | yes | COVERED |
| B20 | D re-gate on fresh window `engine.rs:725-729` | CEN-M3 judged on the commit itself | yes | COVERED |
| B21 | concealed duplicate at a full pool `engine.rs:738-743` (`pool_refuses_for_room`, `rust_pool_shim.rs:734-735`; `MP/relay.rs:92`) | door answers `Duplicate(InPool)` before the room check (`MP/pool.rs:381-403`) | no — needs caller tier + the room read | COVERED-AMBIGUOUS (with I4) |

### `Rejection::DoubleSpendConflict`

| # | Producing check | Door counterpart | Enough info? | Status |
| --- | --- | --- | --- | --- |
| B22 | verifier `RecordExists` `verifier.rs:744` | CEN-J14 | no | COVERED-AMBIGUOUS |
| B23 | verifier `RecordMissing` `verifier.rs:878` (stated unreachable) | CEN-J16 | no | COVERED-AMBIGUOUS |
| B24 | `emission_reject` `BondMissing`/`EpochAlreadyClaimed` `verifier.rs:659-661` | CEN-J25 | no | COVERED-AMBIGUOUS |
| B25 | D: key image `Other` `engine.rs:616-620` | CEN-I7 | no (class not carried) | COVERED-AMBIGUOUS |
| B26 | D: key image `Embargoed`, owner `engine.rs:627-636` | CEN-I7 | no | COVERED-AMBIGUOUS |
| B27 | D: bond claim slot / Release balance `engine.rs:664-690` | CEN-J14 / CEN-J16 | no | COVERED-AMBIGUOUS |
| B28 | D: emission claim slot `engine.rs:694-698` | CEN-J25 | no | COVERED-AMBIGUOUS |

### `Rejection::StaleRoot`

| # | Producing check | Door counterpart | Enough info? | Status |
| --- | --- | --- | --- | --- |
| B29 | reference too old `engine.rs:489` | CEN-I11 / J21 / J27 | no (vs B34) | COVERED-AMBIGUOUS |
| B30 | depth out of range `engine.rs:504-506` | CEN-I13 / J21 / J27 | spend: own row, different operand; archival: no | COVERED-AMBIGUOUS |
| B31 | verifier: no reference `verifier.rs:590,899` (the engine returns `ReferenceUnknown` first, `engine.rs:480-485`); depth+1 overflow `:594,903` | CEN-I10; CEN-I13 (`tx_against.rs:766-769`) | no | COVERED-AMBIGUOUS |
| B32 | verifier `TreeDepthTooLarge`/`InvalidTreeRoot` `verifier.rs:1043-1045` | CEN-I15 / J26 / J27 | no (vs B17d) | COVERED-AMBIGUOUS |
| B33 | D drift: reference gone, height or root moved vs the certificate, window failed `engine.rs:704-722` | CEN-I10 / I11; `Stale::Reference` fault | no (finding 4) | COVERED-AMBIGUOUS |

### `Rejection::ReferenceTooRecent`, `ReferenceUnknown`, `ConsensusRule`, `Unrecognized`

| # | Variant / producing check | Door counterpart | Enough info? | Status |
| --- | --- | --- | --- | --- |
| B34 | `ReferenceTooRecent` `engine.rs:488` (young chain: `:231`) | CEN-I11 / J21 / J27 | no (vs B29) | COVERED-AMBIGUOUS |
| B35 | `ReferenceUnknown` `engine.rs:480-485` | CEN-I10 (spend); J21 / J27 | spend: own row but time-ambiguous with B33; archival: no | COVERED-AMBIGUOUS |
| B36 | `ConsensusRule(Text(row))` `engine.rs:447-452` ← `CommitOutcome::ChainRefused{row, fresh}` (`rust_pool_shim.rs:715-739`; `SUB/facts.rs:576`); text is `CenRow::as_str` = `"CEN-<row>"` (`CR/census.rs:313-316`) | `Judged::Chain(InvalidBlock)` itself | yes — it is the door's row verbatim | COVERED. Which rows reach it in practice today beyond the one DOC §2.5 names (CEN-J15): not determined |
| B37 | `Unrecognized` — never produced by the engine (read-side only, `tx.rs:117-118`; named only in the log match `engine.rs:110`) | — | — | N/A |

### Non-rejection verdicts and faults (for completeness)

| # | Variant / producing check | Door counterpart | Status |
| --- | --- | --- | --- |
| B38 | `Verdict::Accepted` `engine.rs:431` ← `Admission::Admitted` (`rust_pool_shim.rs:703-706`); concealed accept `engine.rs:744` | `Admission::Admitted{evicted}` (`MP/pool.rs:86-91`) | COVERED (the concealed form is I4/P4's ambiguity) |
| B39 | `AlreadyInPool{publication}` `engine.rs:396-403,605-610` | `Duplicate(InPool)` | COVERED-AMBIGUOUS (= I4) |
| B40 | `AlreadyInChain{mined_height}` `engine.rs:384-388,592-596` | `Duplicate(OnChain)` | COVERED (= I5) |
| — | `EngineFault::{SnapshotFault, CommitFault, ShimContract}` (`engine.rs:121-138`; raised `:364,453,512-530,576-578`) — never a verdict | `DoorFault` / `PoolFault` | not rows; listed so the set is complete |

**Part (b) totals (61 rows):** COVERED 31 · COVERED-AMBIGUOUS 25 · NO-COUNTERPART 3 · N/A 2.

- NO-COUNTERPART: B2 (parse), B3 (byte-canonical re-serialization), B17k (Reinstate refused by the engine, judged and admissible at the door).
- COVERED-AMBIGUOUS: B11, B15, B17d, B17j, B17l, B17n, B17r, B17t, B17u, B21, B22–B28, B29–B35, B39.

---

## 4. Final section

### (i) How today's code maps a pool-door refusal to a wire cause (RPC path)

`RustPoolShim::commit` (`SUB/rust_pool_shim.rs:659-772`), then `SubmitEngine::submit_phased` (`SUB/engine.rs:426-454`):

| Door answer | Shim outcome (file:line) | Engine verdict (file:line) |
| --- | --- | --- |
| blob does not pass `parse_submission`, or txid differs | `InternalFault` (`:667-672`) | `Err(EngineFault::CommitFault)` (`engine.rs:453`) |
| step 1 run before the pool lock (`stateless`, `:679-692`); a view fault **or a step-1 refusal** yields `prior = None` (`.ok().and_then(Result::ok).and_then(Result::ok)`) and the door judges again under the lock | — | — |
| `Admission::Admitted{evicted}` | `Committed` (`:703-706`); departure hook `:764-770` | `Accepted` + relay nudge (`engine.rs:427-432`) |
| `Admission::Duplicate(_)` | `gather` fresh facts + `pool_refuses_for_room` → `Raced(fresh)` (`:712-743`) | `classify_race` → `reclassify` (`engine.rs:440,570-748`); no premise moved → `ShimContract` fault |
| `Admission::Refused(Judged::Chain(refused))` | fresh facts → `ChainRefused{row: refused.rule, fresh}` (`:712-739`) | `reclassify(fresh)` first; else `Rejected{ConsensusRule("CEN-…")}` (`engine.rs:447-452`) |
| `Admission::Refused(Judged::Policy(M3))` | `PrunedOnInsert` (`:745-749`) | `Rejected{FeeTooLow}` (`engine.rs:433-439`) |
| `Admission::PoolFull` | `PrunedOnInsert` (`:753`) | `Rejected{FeeTooLow}` |
| `Err(PoolFault::Store)` | retire hook, `InternalFault` (`:754-759`) | `CommitFault` |
| `Admission::Refused(Judged::Stateless(_))`, `Refused(Judged::Policy(M4 or M5))`, any other `Err` (incl. `DoorFault::Chain(Stale)` / `TipMoved`) | `InternalFault` (`:760`; chain read failure `:763`) | `CommitFault` |
| gather fault while building fresh facts | `InternalFault` (`:742`) | `CommitFault` |

So today only `Judged::Chain`, `Policy(M3)`, `PoolFull`, `Duplicate` and `Admitted` reach the wire from the door; a step-1 refusal or an M4/M5 refusal is treated as two judgements disagreeing (module doc `:49-53`).

`gather` (`:530-624`) fills `SubmitFacts` from one snapshot and the pool: `in_pool` / `in_pool_broadcast` via `shown` (`:544-546`; `MP/relay.rs:42`), `in_chain` height (`:547-550`), key-image classes via `classify` (`:551-554`, fn `:308-324`, classes `:333-340`), `reference {height, root, tree_depth}` with `tree_depth = depth_at(connecting)` (`:555-569`), `fee_floor_window` (`:572-576`), `weight_limit` (`:588`), `chain_height = connecting` (`:590`), bond probe (`:597-616`), Release bundle (`release_facts`, `:348-400`), emission bundle and claim-conflict bit (`:617-622`; `emission_facts` `:426-523`). `identity_known = in_chain || in_pool_broadcast` (`:577`).

### (ii) Tests that drive the three-call seam

Phrases come from the test names and the verdict/outcome tokens in each body (extracted mechanically); bodies were not read line by line. The `Publication` values in `submit_engine.rs` were confirmed by grep (`:98,477,729,751,765,778,794,826`). Search scope: Rust files matching `SubmitStateShim|SubmitEngine|RustPoolShim|submit_fixtures|MockShim|tx_submit|engine\.submit`; non-Rust harnesses under `tests/` were not searched. Also matched and **not** examined: `rust/shekyl-daemon-rpc/tests/submit_phase_a.rs` and `rust/shekyl-daemon-rpc/fuzz/fuzz_targets/fuzz_submit_phase_a.rs` (Phase A only by name), and client-side callers of the `tx_submit` RPC in `shekyl-engine-core/src/engine/{regtest_e2e,regtest_e2e_rt_p5,regtest_e2e_bench_source,held_sends,transaction_submitter}.rs`, `shekyl-wallet-rpc/src/send.rs`, `shekyl-rpc-client`, `shekyl-rpc-stream` — whether any of those asserts a specific rejection cause end to end: not determined. Fixtures: `rust/shekyl-daemon-rpc/tests/submit_fixtures/mod.rs` — `MockShim` (`:289`, `impl SubmitStateShim` `:321`), `MockVerifier` (`:381`, `impl TxVerifier` `:409`, `passing` `:387`, `failing` `:394`, `call_count` `:404`), `admitting_facts` (`:222`), `spend_tx` (`:129`), `emission_tx` (`:180`).

**`rust/shekyl-daemon-rpc/tests/submit_engine.rs`** — all `SubmitEngine` over `MockShim` + `MockVerifier`:

| Line | Test | Inputs → expected |
| --- | --- | --- |
| 61 | `phase_a_failure_never_touches_the_shim` | bad bytes → `Malformed`, no shim call |
| 75 | `already_in_chain_outranks_in_pool` | in chain + in pool → `AlreadyInChain` |
| 92 | `already_in_pool_short_circuits` | in pool → `AlreadyInPool{Untracked}` (`:98`) |
| 106 | `snapshot_key_image_conflict_is_not_a_verdict` | snapshot KI `Other`, commit ok → `Accepted` |
| 125 | `unknown_reference_block_rejects_reference_not_found` | no reference fact → `ReferenceUnknown` |
| 138 | `too_recent_reference_rejects_reference_too_recent` | young reference → `ReferenceTooRecent` |
| 150 | `young_chain_rejects_reference_too_recent` | chain shorter than min age → `ReferenceTooRecent` |
| 164 | `aged_out_reference_rejects_stale_root` | old reference → `StaleRoot` |
| 176 | `age_window_boundaries_admit` | references at both edges → `Accepted` |
| 192 | `tree_depth_out_of_range_rejects_stale_root` | depth 0 / above fact → `StaleRoot` |
| 206 | `weight_over_limit_rejects_malformed` | weight above limit → `Malformed` |
| 221 | `fee_below_floor_rejects_fee_too_low` | fee under window → `FeeTooLow` |
| 238 | `a_fee_short_of_the_tip_floor_is_refused_before_the_commit` | fee under tip floor → `FeeTooLow`, no commit |
| 273 | `verifier_failures_map_to_their_causes` | mock verifier fails each `VerifyFailure` → `Malformed` / `StaleRoot` / `DoubleSpendConflict` |
| 300 | `committed_accepts_relays_and_binds_the_certificate` | commit ok → `Accepted`, relay called, certificate fields checked |
| 333 | `pruned_on_insert_rejects_fee_too_low` | `PrunedOnInsert` → `FeeTooLow` |
| 344 | `a_chain_row_refused_at_commit_is_a_consensus_rule_rejection_naming_the_row` | `ChainRefused`, nothing moved → `Rejected{ConsensusRule(row)}` |
| 366 | `a_premise_that_moved_under_a_chain_row_refusal_outranks_the_row` | `ChainRefused` + fresh KI `Other` → `DoubleSpendConflict` |
| 388 | `internal_fault_is_a_fault_not_a_verdict` | `InternalFault` → `Err(CommitFault)` |
| 400 | `snapshot_fault_is_a_fault_not_a_verdict` | snapshot fails → `Err(SnapshotFault)` |
| 449 | `raced_in_chain_wins_over_every_other_premise` | `Raced` in chain + KI `Other` → `AlreadyInChain` |
| 469 | `raced_in_pool_classifies_already_in_pool` | `Raced` in pool → `AlreadyInPool{Untracked}` (`:477`) |
| 486 | `an_embargoed_conflict_is_the_owners_alone` | `Raced` KI `Embargoed`: owner → `DoubleSpendConflict`, foreign → `Accepted` |
| 521 | `a_concealed_answer_is_the_fresh_answer_under_every_public_change` | concealed duplicate/conflict under each moved public premise → the fresh answer |
| 587 | `raced_key_image_conflict_beats_stale_root` | `Raced` KI `Other` + drift → `DoubleSpendConflict` |
| 603 | `raced_own_tx_key_image_is_not_a_conflict` | `Raced` KI `OwnTx` + drift → `StaleRoot` |
| 619 | `raced_reference_gone_classifies_stale_root` | `Raced`, reference gone → `StaleRoot` |
| 632 | `raced_root_mismatch_classifies_stale_root` | `Raced`, root differs from certificate → `StaleRoot` |
| 645 | `raced_reference_aged_out_classifies_stale_root` | `Raced`, window failed → `StaleRoot` |
| 658 | `raced_fee_floor_rise_classifies_fee_too_low` | `Raced`, floor rose → `FeeTooLow` |
| 671 | `raced_with_no_changed_premise_is_a_shim_contract_fault` | `Raced`, nothing moved → `Err(ShimContract)` |
| 694 | `foreign_embargoed_presence_is_concealed_at_phase_b` | foreign, in pool unpublished → full path, `Accepted` |
| 717 | `foreign_broadcast_presence_reveals_already_in_pool` | foreign, published → `AlreadyInPool{Public}` (`:729`) |
| 739 | `owner_embargoed_presence_reveals_already_in_pool` | owner, unpublished, origin `Held` → `AlreadyInPool{Held}` (`:747-751`) |
| 757 | `owner_without_an_origin_row_is_told_untracked` | owner, no origin row → `AlreadyInPool{Untracked}` |
| 770 | `owner_held_overdue_is_told_overdue` | owner, overdue hold → `AlreadyInPool{Overdue}` |
| 784 | `broadcast_outranks_a_stale_held_overdue` | published + overdue row → `AlreadyInPool{Public}` |
| 799 | `foreign_raced_embargoed_duplicate_conceals_as_accepted` | foreign, `Raced` unpublished duplicate → `Accepted` |
| 816 | `foreign_raced_broadcast_duplicate_reveals_already_in_pool` | foreign, `Raced` published duplicate → `AlreadyInPool{Public}` (`:826`) |
| 833 | `emission_snapshot_carries_the_probe_and_missing_facts_fault` | emission without bundle → `Err(ShimContract)` |
| 859 | `emission_claim_slot_race_classifies_double_spend_conflict` | `Raced`, `emission_claim_conflict` → `DoubleSpendConflict` |
| 893 | `with_the_window_the_engines_fee_gate_is_the_doors` | fees at/under the window minimum → `Accepted` / `FeeTooLow` |

**`rust/shekyl-daemon-rpc/tests/submit_verifier.rs`** — tests that build a `SubmitEngine` (seam driven; `DaemonTxVerifier` + `MockShim`):

| Line | Test | Inputs → expected |
| --- | --- | --- |
| 819 | `engine_accepts_the_spend_end_to_end_with_the_production_verifier` | valid spend → `Accepted` |
| 1078 | `engine_accepts_the_bond_post_end_to_end_with_the_production_verifier` | valid JoinMarket → `Accepted` |
| 1122 | `bond_race_at_commit_classifies_double_spend_conflict` | `Raced`, record now exists → `DoubleSpendConflict` |
| 1147 | `missing_bond_record_fact_is_a_shim_contract_fault` | bond post, no record fact → `Err(ShimContract)` |
| 1994 | `the_engine_asks_the_debit_arms_question_for_an_release` | valid Release → `Accepted`, Release probe asked |
| 2042 | `a_forged_debit_signature_never_reaches_the_fact_gather` | Release, bad bond-slot signature → `Malformed`, no snapshot |
| 2198 | `a_malleated_funding_signature_never_reaches_the_fact_gather` | Release, bad funding signature → `Malformed`, no snapshot |
| 2237 | `a_vin_the_static_guards_doom_never_reaches_the_fact_gather` | Release failing vin statics → `Malformed`, no snapshot |
| 2273 | `a_valid_signature_by_the_wrong_key_still_reaches_the_gather` | Release signed by a non-record key → snapshot taken, `Malformed` |
| 2310 | `a_missing_release_bundle_faults_the_engine_rather_than_rejecting` | Release, no bundle → `Err(ShimContract)` |
| 2330 | `a_competing_release_that_exits_the_record_is_a_terminal_conflict` | `Raced`, balance zeroed → `DoubleSpendConflict` |
| 2361 | `a_balance_that_moved_under_the_debit_is_also_terminal` | `Raced`, balance changed → `DoubleSpendConflict` |
| 2387 | `an_release_against_a_vanished_record_is_terminal_not_a_fault` | `Raced`, record absent → `DoubleSpendConflict` |

The other 36 tests in that file (49 in all) call `DaemonTxVerifier.verify` directly (verifier only, no seam): lines 808, 837, 863, 888, 906, 924, 941, 964, 985, 1002, 1019, 1036, 1068, 1108, 1166, 1193, 1214, 1232, 1256, 1308, 1327, 1346, 1366, 1725, 1736, 1761, 1782, 1810, 1830, 1846, 1876, 1897, 1925, 1953, 2119, 2164. The 13 / 36 split is by token match on each body and was not hand-verified. Each asserts a `VerifyFailure` — `StaleRoot` at 964 and 985, `DoubleSpendConflict` at 1108, `Malformed` elsewhere — except the passing cases at 808, 1068, 1725, 1736 and line 1953 (`a_complete_tree_record_cannot_carry_a_held_shards_gather`), where no `VerifyFailure` token matched and the expectation was not determined.

**`rust/shekyl-chain-ingest/src/pool_submit_tests.rs`** — `SubmitEngine` over the real `RustPoolShim` and `DaemonTxVerifier`:

| Line | Test | Inputs → expected |
| --- | --- | --- |
| 57 | `a_poisoned_pool_still_admits` | poisoned pool mutex → `Accepted` |
| 108 | `the_engine_submits_through_the_rust_pool_and_its_door` | real spends → `Accepted`, resubmit `AlreadyInPool`, under-fee `FeeTooLow` (CEN-M9's registry test, `CR/census.rs:749`) |
| 176 | `a_twin_of_an_accepted_spend_is_a_double_spend_conflict` | second spend of the same image → `DoubleSpendConflict` |
| 290 | `join_posts_are_accepted_through_the_rust_pool_shim` | JoinMarket → `Accepted` |
| 375 | `two_posts_by_one_persona_are_held_and_the_template_selects_one` | two joins, one persona → both held; calls `Pool::admit` directly, no engine (not a seam test) |
| 490 | `a_foreign_caller_is_told_nothing_the_stem_phase_holds` | foreign vs stem duplicate/conflict → `Accepted` / `FeeTooLow`; owner → `AlreadyInPool` / `DoubleSpendConflict` |
| 607 | `a_full_pool_answers_a_stem_duplicate_as_a_fresh_spend_at_its_rate` | full pool, foreign stem duplicate → `FeeTooLow` / `Accepted` by rate |
| 681 | `a_lone_nodes_own_transaction_is_listed_once_the_relay_shows_it` | own spend → `Accepted`, listed after fluff |

**`rust/shekyl-chain-ingest/src/scenario_emission_tests.rs:627`** `a_claim_verifies_after_the_epochs_complete_trees_are_released_and_slashed` — real shim + `DaemonTxVerifier` (`:706-744`): three emission claims → two `Rejected{Malformed}` (expired: reason "below claim window floor", `:750-763`) and one `Accepted` (`:764-768`).

Engine constructed but verdict-per-cause not the subject: `rust/shekyl-daemon-rpc/src/channel/tests.rs` (`:136-144`; `tx_submit` framing tests at `:573-631`) and `rust/shekyl-daemon-rpc/src/handlers/rpc_tests.rs` (`:83-91`; bad-params case near `:509`). Their expected verdicts were not determined (bodies not read).

### (iii) Contract items in §5.2, §7.3, §10 that the tables' rows do not cover

- **§5.2 item 1** (DOC `:952-971`): pool residence ends when the reference leaves the window (CEN-M10, `MP/evict.rs`) and "a resubmit after that is refused `StaleRoot`". That promised cause is K8/B29's — produced today by `engine.rs:489`; at the door it is the two-edged CEN-I11. Eviction/reconcile behaviour itself is outside the rows.
- **§5.2 item 2** (embargo fail-safe, `held` / `held_overdue` / `untracked` reporting): the status judgement rides `origin_publication` (`rust_pool_shim.rs:268-270`, `engine.rs:188-197`), not any door refusal. Row I4 touches it only as an ambiguity.
- **§5.2 items 3 and 4** (health context; pool-state honesty): no row.
- **§7.3** (resubmission as the status query, no txid oracle): rests on identity-first ordering and the tier-gated disclosure (I4/I5/P4). Not covered as its own row: the door's duplicate check returns before any verification (`MP/pool.rs:381-394`), while today a concealed duplicate pays the full battery in the engine's Phase C (`engine.rs:389-403`) and the shim's pre-lock `stateless` (`rust_pool_shim.rs:673-692`, comment "a concealed answer costs what a fresh accept does").
- **§10 item 2** (race suite i–vi): defined as events "during Phase C" over a mock `SubmitStateShim`; the tests are the `raced_*` set above. With Phase C deleted the interleaving these describe has no Phase-C window; no table row represents the suite.
- **§10 item 9(a)** (conceal constant-work, counted on the **mock verifier**) and **9(b)** (engine-entry counting): both are defined on the `TxVerifier` seam / engine entry. No row. Which test implements 9(a): not determined. `MockVerifier::call_count` (`submit_fixtures/mod.rs:404`) is asserted throughout `tests/submit_engine.rs` (e.g. `:69,87,101,118,133,202,217`); `foreign_embargoed_presence_is_concealed_at_phase_b` (`:694`) is the candidate by name, unconfirmed.
- **§10 item 6** (fuzz over Phase A `parse_submission`): Phase A is the subject of rows I1/I2/B1–B14, but the fuzz obligation itself is not a row.
- **§10 items 1, 3, 4, 5, 7, 8** (wire serde/skew tests, FFI round-trips, embargo arming, F22 legs, functional regtest, wallet projection): outside the engine-vs-door rows entirely.
- **Not in §5.2/§7.3/§10 but in the deletion set and uncovered by any row:** the F39 Phase-C concurrency cap (`SUB/gate.rs`, DOC §3.1) — finding 8; and the certificate's role as the D-side drift baseline (`engine.rs:711-712`) — finding 4.

### Not determined (collected)

- Whether `shekyl-wire` `validate()` arms map one-to-one onto the CEN rows cited for M1–M9, O2–O3, K0–K5, EV1–EV2 (neither `validate()` nor `tx_conformance_tests.rs` was read).
- The part of `check_commitment_masks` after `shekyl-ct-balance/src/lib.rs:311` and the body of `check_output_keys`.
- CEN-J24's body; what `emission_vin_verify_claims_under` returns for a budget-frozen, Σwork-absent epoch.
- Which census rows reach `ConsensusRule` in practice today.
- Whether any layer other than `gate.rs` bounds concurrent door verification.
- The exact engine/verifier split of `submit_verifier.rs` tests (token-matched, not hand-verified) and the expected verdicts in `channel/tests.rs` / `handlers/rpc_tests.rs`.
