# Consensus-rule census — merged instrument (C1)

**Status:** OPEN — the single live consensus-rule census. Produced by the C1
reconciliation pass (2026-08-31) over three independent enumerations of the
same surface plus one steering-side evidence-archaeology payload. This is the
specification input for the all-Rust consensus rewrite (ruled 2026-08-30/31:
census precedes rewrite; C++ is a differential-test oracle only for rules
ratified on record — **extended 2026-09-02 (CSR-3a): ratification is necessary
but not sufficient.** A bucket records that a rule is *specified and ratified*,
never that the C++ *implements* the spec it was ratified against. CEN-L11 was the
counterexample — bucket 1, ratified, and its implementation silently omitted an
accepted output from the curve tree. Oracle status therefore requires **both**
ratification **and** an **affirmative conformance record** for the row — a check
that the C++ implements the spec it was ratified against. **Absence of a recorded
divergence is not conformance:** it means *unreviewed*, and unreviewed rows are
regression-only. See [`CONSENSUS_STORE_RECONCILIATION.md`](CONSENSUS_STORE_RECONCILIATION.md)
§5.4.1 for the three states and the exception register. **DRS-P0f's row
coverage is complete over the 2026-09-02 set**, not the live one (P0f is the per-row conformance review
— *not* P0d, which is Digest v0): the **102** bucket-1/2 rows that existed on
2026-09-02 are disposed — 100 CHECKED-CONFORMANT, 1 DIVERGENT (CEN-B5's rule-171
FAKECHAIN skip — retired with the S1 fix on PR #623, 2026-09-05; **re-reviewed at `e54e5b983` and promoted 2026-09-11**, so no row is DIVERGENT today), 1 failed closed (CEN-L8; CEN-I12 failed closed the
same way until its anchor source was reconciled, and was promoted 2026-09-05). **The set has since grown:** C2-R1b promoted nine rows into bucket 2 on
2026-09-03 and C2-R1c ten more on 2026-09-04 (nine promotions plus the
CEN-K1 → K1a/K1b split), and CEN-I19 was minted into bucket 1 on 2026-09-06 with its implementation (**re-reviewed at `2ec553a3f` and promoted 2026-09-11**), and C2-R8 promoted CEN-L1 on 2026-09-14 with a minted intra-block rule (§7 #20), so the live bucket-1/2 count is **131** (counted from the rows, re-counted 2026-09-14: 87 b1 + 44 b2) and **three** of them are UNREVIEWED in the §5.4.1 register — CEN-L8 (failed closed), CEN-I19 (re-amended by `PL-D3`), CEN-L1 (born with its ruling) — the register's derived tally **126 / 2 / 3**, the figure that, from its landing at `0f8efdd5c` (2026-09-11), `scripts/ci/check_conformance_coverage.py` computes. *(Corrected 2026-09-14: from 2026-09-11 this sentence read "twenty-seven of them are UNREVIEWED until P0f reviews them". P0f slices 9 and 10 reviewed those twenty-seven at `eb1b60198` on 2026-09-11 — "the backlog closes", CSR §5.4.1 — and the register derived 126 / 2 / 2 from that day; the sentence was a quotation of the register that was not re-derived when the register moved. The register owns this figure; this header quotes it. The earlier correction on this sentence, 2026-09-11, stands as history: "twenty-eight" → "twenty-seven" was a set difference, and so is three.)* **The review's two S-graded findings are fixed and re-verified** — the S0 by
PR #602 (M8/G4/J26 promoted) and the S1 by PR #604 (CEN-D2/D1 promoted) — **and a third — CEN-B5's header-check timing, S1, found 2026-09-04 (§7 #17) — is fixed on PR #623 (2026-09-05, §7 #18) and **re-verified at its merged sha `e54e5b983`, the row promoted 2026-09-11** — the same event the clause above records, stated once here rather than twice with two outcomes;** **CEN-L11/L12 promoted at PR #609's merged fix** (2026-09-04); every other row is UNREVIEWED. Bucket-4 rows record
questions, never answers; the §10
queue is the design-round program that answers them.
**Pinned sha:** `ab3cc98e6eb73db2b309730ccc9853ba4ea95e7d` (`dev` tip,
2026-08-31 — the merge commit of PR #583). Inputs were read at
`8ba1aae3dbd1e3b03504d5d27c0471bb67f11b9d` / `0e6d340e`; `git diff
8ba1aae3d ab3cc98e6 --name-only` — a diff between two pinned commits,
immutable history that no later work (this reconciliation included) can
change — shows exactly six changed files, all docs (the three census
documents, at that sha still under `docs/design/`;
`IMPLEMENTATION_INDEX.md`; `FOLLOWUPS.md`; `CHANGELOG.md`), so every code
and non-census-doc `file:line` read at `8ba1aae3d` is byte-identical at
this pin. Additionally re-read at this pin:
every site a merged row **adds** relative to its CEN source (all minted and
split rows, every RC-sourced site appended to a CEN row), every Appendix-A
pointer folded in §8, and every pointer into the three changed non-census
files (re-located line numbers recorded in place).
**Identifier family:** `CEN-` is canonical (ruled in the C1 dispatch). Merged
rows keep their `CEN-` ids; rows minted during the merge continue each
subsystem's numbering and carry an `[m]` marker in the notes; rows split
during the merge take a letter suffix (`CEN-D1b`) per the registered
`CEN-<letter><n>[letter]` form. Every `RC-` id and Survey-A `U-`/`L-` item
resolves through the §9 accounting table; no input id vanishes silently.
**Supersedes** (archived per rule 95 / index §8 in the same commit, content
retained as the independent-walk records): the two superseded walks moved to
`docs/completed/` as CLOSED-as-record —
[`CONSENSUS_RULE_CENSUS_2.md`](../completed/CONSENSUS_RULE_CENSUS_2.md)
(`RC-`, 181 rows) and
[`CONSENSUS_RULE_CENSUS_3.md`](../completed/CONSENSUS_RULE_CENSUS_3.md)
(`CEN-`, 161 rows); Survey A
([`CONSENSUS_RULE_CENSUS_1.md`](CONSENSUS_RULE_CENSUS_1.md)) stays in
`docs/design/` as a mixed doc — its census content is closed but its §6
L-items are owned open residue.
**Cross-reference (CSR-6, added 2026-09-01).** The daemon chain-store program
([`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md), `DRS-*`) partitions the same
files this census enumerates — by **DB call surface** where this census cuts by
**rule** — and until 2026-09-01 neither document referenced the other.
**19 rows here cite a file under `src/blockchain_db/` as an enforcement
site** (2026-09-15: 8 bucket-1, 2 bucket-2, 7 bucket-3, 2 bucket-4 — a dated
snapshot; the figure is re-derived from §4 by
`scripts/ci/check_drs_e6_partition.py --describe` under the predicate
[`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §7.5.2 quotes, and that gate,
not this sentence, is the authority). History: at 2026-09-01 the set was
**18** (7 bucket-1, 1 bucket-3, 10 bucket-4) and that eighteen is R8's batch;
C2-R1c moved CEN-K3 to bucket 2 on 2026-09-04; **CEN-I19 joined 2026-09-06**
at `c72048125560c11112daaf464a6acfa65cc3e1da` with its at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` collector abort — outside R8's batch, its
belt dissolved by DRS-E3; after C2-R8, 2026-09-14, the bucket-3 seven are
CEN-L2…L6, L13, L15 and the bucket-4 two are CEN-B3 (R4's) and CEN-L14
(R8b's). The 2026-09-14 restatement here read "the same eighteen" — I19 had
already joined; corrected 2026-09-15. **§10's R8 batch is the same decision as
that program's schema design**: R8 is the ruling instrument, the DRS surface
map its input (CSR-1). **R8 RULED 2026-09-14**
([`CONSENSUS_C2_R8_STORE_PLACEMENT.md`](../completed/CONSENSUS_C2_R8_STORE_PLACEMENT.md)):
a standing three-arm category test (consensus rule / store invariant /
unspecified), a three-class error taxonomy with a gated conversion ban, and
the store-invariant register
([`STORE_INVARIANT_REGISTER.md`](STORE_INVARIANT_REGISTER.md), `SI-`) as the
home of what leaves this census. Rick's **2026-09-01 countermand** — the inherited C++ is not a
base; a complete rewrite gates release — vindicates this census's oracle clause
and propagates it outward. **The clause was then extended, not merely
propagated (CSR-3a, 2026-09-02):** CEN-L11 showed ratification alone is
insufficient, so the header above now carries the conformance condition too. Map, blast radius and work items:
[`CONSENSUS_STORE_RECONCILIATION.md`](CONSENSUS_STORE_RECONCILIATION.md).

Survey A's L-items (Levin/p2p wire) are **out of the consensus census**:
requirements input to the P2P protocol redesign lane (ruled 2026-08-31);
their accounting rows in §9 point there.
**Decision authority:** the census enumerates; it does not rule. The C1 pass
reconciled *walks*, it did not rule any bucket-4 question.
**Mission hierarchy** ([`00-mission`](../../.cursor/rules/00-mission.mdc)):
longevity work under priority 3, unchanged from the inputs — a rewrite
cannot take inherited-but-unexamined C++ as its specification
([`16-architectural-inheritance`](../../.cursor/rules/16-architectural-inheritance.mdc),
[`60-no-monero-legacy`](../../.cursor/rules/60-no-monero-legacy.mdc)). An
unlisted rule is ratified by silence; the census exists to close that
failure mode. It changes no code.

---

## 1. Inputs and merge method

Four inputs, equal standing, every pointer re-verified before use:

1. **Survey A** (`CONSENSUS_RULE_CENSUS_1.md`, read at `0e6d340e`) — directed
   survey: buckets S/R/D/U, items U-1…U-9 (consensus) and L-1…L-6
   (Levin/p2p wire), observations O-1…O-4.
2. **RC walk** (`CONSENSUS_RULE_CENSUS_2.md`, read at `8ba1aae3d`) — 181 rows
   RC-1…RC-155, RC-157…RC-182 (RC-156 never issued), 48 validation sites,
   17-item decision log.
3. **CEN walk** (`CONSENSUS_RULE_CENSUS_3.md`, read at `8ba1aae3d`) — 161
   rows CEN-A1…CEN-M11, 97-function frontier, seven-re-reader verified.
4. **Evidence-archaeology payload** (steering-side, embedded in the C1
   dispatch) — ratification records located for rules the walkers marked
   record-less, plus enforcement-status caveats and three broken-pointer
   corrections. Folded item-by-item in §8.

**Merge procedure (as ruled in the C1 dispatch).** The merged row set is
built from CEN. RC was then walked row-by-row: same rule ⇒ sites/notes
merged into the CEN row; RC-only rule ⇒ re-verified at the pin and a CEN id
minted; contradiction ⇒ the disagreement protocol below. Survey A's U-items
and the Appendix-A payload were walked the same way.

**Disagreement protocol (as ruled).** *Factual* disagreements (what the code
does) were settled by reading the tree at the pin — ground truth wins, and
the losing text is corrected with a note (§7 logs each). *Judgment*
disagreements (what counts as "ratified") were settled by the §2
evidence-class bar — never by picking a side.

**Bucket-3 posture (reconciled; the walks disagreed 16-vs-0).** RC carried
16 bucket-3 rows; CEN carried zero on principle ("examined-for-deletion
rules have been deleted; nothing live carries that disposition"). The merged
bar: bucket 3 requires a recorded disposition that **names the subject**.
Rule 60's text names ring/mixin residue and commands "delete the dead
branch" for Monero-era `hf_version` dispatch — two merged rows meet that
bar (CEN-H24, CEN-L15). Everything else RC had at 3 either merged into a
host row's notes, moved to the §5 dead-surface record, or sits at bucket 4
with a *rule-60 deletion candidate* note carrying RC's position. Whether the
hardfork **machinery** (as opposed to individual dead branches) is deleted
or redesigned is the §10 R4 round's call, not the census's. **Answered:**
deleted 2026-10-06 and executed 2026-10-08 (§10 R4,
[`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §5).

**Stale-figure corrections.** The C1 dispatch (and CEN's own header) cite
RC at 167 rows and an accounting range "RC-1…168"; RC's final landed form
is **181** rows (the miner-tx economics split and the DB-only connect
FATALS were added in-PR after those snapshots). Ground truth is the
document at the pin; §9 accounts for all of RC-1…RC-182 and explains
161-vs-181 row by row.

---

## 2. The evidence-class column (the unified bucket-2 bar)

The input walks disagreed on bucket 2 by an order of magnitude (RC 6, CEN
23). The gap was the *bar*, not the facts. The merged instrument replaces
the binary "bucket 2" judgment with a recorded class per row:

| Class | Meaning | Bucket it implies |
| --- | --- | --- |
| `spec` | Bucket-1 rows: Shekyl-designed, written spec is the evidence | 1 |
| `ratified` | A design round / decision-log entry examined the rule and kept it, with rationale (pointer required) | **2** |
| `ratified-premise-refuted` | A ratification exists but its factual premise is refuted at the tree (held only CEN-C2, which C2-R3 re-ratified on fresh ground into bucket 2 — the class is currently empty) | **4** |
| `examined-disposition` | A review examined it on one path (e.g. the `DAEMON_SUBMIT_VERDICT.md` §8 submit-path matrix) without a full ratification; the row states which path. Also the class of a row a round has examined and found **unspecified** rather than misplaced — C2-R8's arm C (CEN-L14: the write *mechanism* is ruled, the per-site semantic is routed to R8b as a named question) | **4** |
| `KAT-port` | Moved to Rust pinned by vectors. A seal is not a ratification; the right-for-Shekyl question is open | **4** |
| `pinned-not-re-derived` | The value is frozen and documented but inherited without derivation | **4** |
| `none` | Bucket 4 proper — no locatable record | **4** |
| `—` | Bucket-3 rows (recorded deletion disposition; class column not applicable) | 3 |

Bucket assignment is then mechanical. A design round that rules a bucket-4
row with a non-`none` class starts from that recorded partial examination
instead of from zero. Under this bar, nine CEN bucket-2 rows demoted to 4
(C2, F6, G6, H1, H3, H11, K8, M3, M4 — each keeps its class), one CEN
bucket-4 row promoted to 1 on located evidence (H5), and two rows split
where components landed in different buckets (D1/D1b, F14/F14b). §9 lists
every changed row.

---

## 3. Denominator (the completion claim over the merged set)

| Quantity | Count |
| --- | ---: |
| Entry points | 4 |
| Validation-site union (§3.3) | 98 functions |
| Rules (rows in §4) | **187** (CEN-L17 minted 2026-10-21 with its implementation, `SO-D12` increment 3 — the per-block draw count, bucket 1; 186 before it; CEN-J29–J37 minted 2026-10-12, `pending` — the serve-credit bundle's nine admission rows, bucket 1 — and `implemented` 2026-11-09 by the switch's C3; CEN-J28 minted 2026-10-12 with its implementation, FN-DSA increment 3 — a JoinMarket's receipt key parses as a canonical FN-DSA hybrid public key, bucket 1; 176 before either; CEN-J27 minted 2026-10-08 with its implementation, PR #1003 — the bond post's funding half, bucket 1; CEN-L16 minted 2026-09-23 by S-ARCH's pre-flight — an R8-class placement row for a store-evaluated predicate; CEN-I20 minted 2026-09-23 with its implementation; CEN-I19 minted 2026-09-06 with its implementation; C2-R1c split CEN-K1 → K1a/K1b — the row conflated the self-claimed and derived heights) |
| — consensus-flagged | 178 |
| — policy-flagged | 9 |
| Bucket 1 (Shekyl-specific, spec'd) | 98 |
| Bucket 2 (inherited, ratified on record) | 43 |
| Bucket 3 (deletion disposition recorded or executed) | 20 |
| Bucket 4 (inherited, not ratified — classes recorded) | 26 |

Sum check: `98 + 43 + 20 + 26 = 187 = 178 + 9` — **recounted 2026-11-09 from the §4 rows with the commands below**, and this line and the table above are what those commands print. CEN-B4, consensus, moved bucket 1 → 3 on 2026-11-09 (the switch's C3, `SO-D12` 4b: its successors CEN-J29–J37 judge the bundle section); `99 + 43 + 19 + 26 = 187` before it, recounted 2026-11-03. CEN-E2, consensus, moved bucket 2 → 3 on 2026-11-03 (S1, design review: no coded checkpoints); `99 + 44 + 18 + 26 = 187` before it, recounted 2026-10-28. CEN-L10, consensus, moved bucket 1 → 3 on 2026-10-28 (the C++ segment freeze is deleted; `PDM-Q12`, SAR-5); `100 + 44 + 17 + 26 = 187` before it, recounted 2026-10-21. CEN-L17 minted bucket 1, consensus, on 2026-10-21 (`SO-D12` increment 3); `99 + 44 + 17 + 26 = 186 = 177 + 9` before it, recounted 2026-10-18. CEN-A5, consensus, moved bucket 4 → 3 on 2026-10-18 (re-homed as the ingest router's admission, DRS-X PR 2); `99 + 44 + 16 + 27` before it. CEN-K10, consensus, moved bucket 2 → 3 on 2026-10-17 (deleted, DRS-E5 PR-b), and CEN-M11, policy, moved bucket 4 → 3 the same day; `99 + 45 + 14 + 28` before either. CEN-J28 and CEN-J29–J37 minted bucket 1, consensus, on 2026-10-12 — J28 with its implementation (FN-DSA increment 3), J29–J37 `pending` for the serve-credit bundle, STAGED. The rows gave `89 + 45 + 14 + 28 = 176 = 167 + 9` before either. The table and this line had read bucket 2 = 44 and bucket 4 = 29 (`89 + 44 + 14 + 29` before J28, `90 + 44 + 14 + 29` with it): a sum that closed over a bucket-4 → 2 promotion the rows had taken and the table had not — records-was, and the history that follows in this parenthesis is of that lagging table, kept as written (CEN-B7, consensus, moved bucket 4 → 3 on 2026-10-08, deleted with the hard-fork mechanism; CEN-J27 minted bucket 1 on 2026-10-08, PR #1003, `88 + 44 + 13 + 30 = 175 = 166 + 9` before both; CEN-J17, consensus, moved bucket 1 → 3 on 2026-10-04 — immutable-bond 2026-09-20, slice 8 Q1 ruled (a); the table caught up 2026-10-05. The table had read `89 + 44 + 11 + 31` while the by-flag line already counted consensus bucket 3 as 12, so that 11/31 pair lagged the 2026-09-23 recount by one and the sum was unchanged; the move takes the parser's bucket 1 from 89 to 88 and its bucket 3 from 12 to 13, and the table is brought to the parser. CEN-L16 added to bucket 1 on 2026-09-23 by S-ARCH's pre-flight; CEN-I20 the same day; before them `87 + 44 + 11 + 31 = 173 = 164 + 9`, recounted 2026-09-14 with the census's own commands below, after C2-R8 applied CEN-L1 4 → 2 and CEN-L2/L3/L4/L5/L6/L13 4 → 3 to the rows — §7 #20; the line had read `87 + 43 + 5 + 38` from the 2026-09-06 recount after R2's eight bucket-4 → 2 promotions, before that `87 + 35 + 5 + 46` the same day, and before that `86 + 25 + 5 + 55 = 171` since the C1 era while the table above it had already moved — records-was). **By flag** (the cross-tab C2-R8 §10 uses, because a consensus denominator that counts policy rows promotes them by proximity): consensus `[97, 39, 19, 23] = 178`, policy `[1, 4, 1, 3] = 9` (recounted 2026-11-09 from the rows, C/P column against bucket column; consensus `[98, 39, 18, 23] = 178` before CEN-B4's move; consensus `[98, 40, 17, 23] = 178` before CEN-E2's move; consensus `[99, 40, 16, 23] = 178` before CEN-L10's move; consensus `[98, 40, 16, 23] = 177` before CEN-L17; consensus `[98, 40, 15, 24]` before CEN-A5's move; consensus `[98, 41, 14, 24]` and policy `[1, 4, 0, 4]` before CEN-K10's and CEN-M11's deletions; `[89, 41, 14, 24] = 168` with CEN-J28 and before CEN-J29–J37; `[88, 41, 14, 24] = 167` before CEN-J28. The line had read `[87, 40, 13, 26] = 166` from the 2026-10-05 recount, taken after CEN-J17 left bucket 1 for bucket 3 and not moved for CEN-J27's minting, CEN-B7's move to bucket 3 or the bucket-2 promotion above — records-was; before that it had read `[88, 40, 12, 26] = 166` from the 2026-09-23 recount after CEN-I20 and CEN-L16 joined bucket 1 and CEN-F12 left for bucket 3 — records-was; before that `[86, 40, 11, 27] = 164` from the 2026-09-14 recount — records-was). Merged set = 160 CEN rows
+ 23 minted (`CEN-A7, B6, B7, F20, F21, H23, H24, L15`, `CEN-I19`
2026-09-06 with its implementation, `CEN-I20` 2026-09-23 with its implementation, `CEN-L16` 2026-09-23 as an R8-class placement row, `CEN-L17` 2026-10-21 with its implementation, `CEN-J27` 2026-10-08 and `CEN-J28` 2026-10-12 with theirs, and `CEN-J29`–`J37` 2026-10-12 `pending` — `161 + 23 + 3 = 187`; the line had read 22 minted, without L17, and before that 13 minted, without J29–J37, and before that 11, without J27 and J28) + 3 split (`CEN-D1b, F14b`, and
`CEN-K1 → K1a/K1b` on 2026-09-04 — that split was never carried into this
decomposition, so the line summed to 171 while the table above it said 172). Bucket-4 class split (recounted 2026-09-14 over the bucket-4 rows only,
after C2-R8): 2 `examined-disposition` + 1 `KAT-port`
+ 1 `pinned-not-re-derived` + 22 `none` = 26, the bucket-4 total (recounted 2026-10-18 from the rows; `23 none = 27` before CEN-A5's move; `24 none = 28` before CEN-M11's deletion; the line had read `… + 27 none = 31` from the 2026-09-14 recount — records-was) (the seven
R8 rows that left were all `none`; CEN-L14 stays and moves `none` →
`examined-disposition` — the mechanism ruled, the per-site semantic routed to
R8b; the 2026-09-06 line read `1 + 1 + 1 + 35 = 38`). The line had earlier read `… + 46 none = 55`,
which counted the bucket's own size as its `none` class and summed to a
figure no column produced (the C1-era
split additionally held 1 `ratified-premise-refuted` + 56 `none`;
C2-R3 ruled CEN-C2 and CEN-C3 into bucket 2, class `ratified` — §7.15;
C2-R1a ruled CEN-E3/E4 removed-and-executed and retired the bucket-1
belt CEN-G8, all three now bucket 3 — the bucket-3 label widens to cover
executed removals, incl. the first retired Shekyl-authored row).

Reproducible counts (run against this file):

```sh
f=docs/design/CONSENSUS_RULE_CENSUS.md
grep -c '^| CEN-' "$f"                                                          # rows = 187
grep '^| CEN-' "$f" | awk -F'|' '{gsub(/ /,"",$5); print $5}' | sort | uniq -c  # C/P
grep '^| CEN-' "$f" | awk -F'|' '{gsub(/ /,"",$6); print $6}' | sort | uniq -c  # buckets
grep '^| CEN-' "$f" | awk -F'|' '{gsub(/ /,"",$7); print $7}' | sort | uniq -c  # classes
grep '^| CEN-' "$f" | awk -F'|' '{gsub(/ /,"",$5); gsub(/ /,"",$6); print $5, $6}' | sort | uniq -c  # by flag × bucket
```

### 3.1 Per-subsystem breakdown

Recounted 2026-11-09 from the §4 rows (id letter against bucket; a policy row counts in its bucket column and again under Policy). CEN-B4 moved B's bucket 1 → 3 on 2026-11-09 (B was `2 / 2 / 1 / 2 / 0`). CEN-E2 moved E's bucket 2 → 3 on 2026-11-03 (E was `5 / 0 / 3 / 2 / 0`). CEN-L10 moved L's bucket 1 → 3 on 2026-10-28 (L was `17 / 8 / 1 / 7 / 1`). CEN-L17 minted into L's bucket 1 on 2026-10-21 (L was `16 / 7 / 1 / 7 / 1`). The 2026-10-18 recount follows. CEN-A5 moved A's bucket 4 → 3 on 2026-10-18 (A was `1 / 3 / 0 / 3`). CEN-K10 moved K's bucket 2 → 3 and CEN-M11 moved M's bucket 4 → 3 that day. The 2026-10-12 recount was 99 / 45 / 14 / 28; the table had totalled 173 since before CEN-I20, CEN-L16, CEN-J27, CEN-J28 and CEN-J29–J37 were minted and CEN-J17 and CEN-B7 moved to bucket 3.

| Subsystem | Rows | B1 | B2 | B3 | B4 | Policy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A topology | 7 | 1 | 3 | 1 | 2 | 0 |
| B header / version / attestation / root | 7 | 1 | 2 | 2 | 2 | 0 |
| C timestamps | 3 | 1 | 2 | 0 | 0 | 0 |
| D PoW / difficulty | 8 | 4 | 2 | 0 | 2 | 0 |
| E checkpoints / fast-sync | 5 | 0 | 2 | 3 | 0 | 0 |
| F miner tx / emission | 22 | 13 | 4 | 1 | 4 | 0 |
| G block body (connect) | 14 | 7 | 2 | 1 | 4 | 0 |
| H tx non-input consensus | 24 | 9 | 7 | 1 | 7 | 0 |
| I FCMP++ inputs / PQC | 20 | 16 | 4 | 0 | 0 | 0 |
| J archival tx families | 37 | 36 | 0 | 1 | 0 | 0 |
| K reorg / alt chains | 12 | 1 | 10 | 1 | 0 | 0 |
| L storage layer | 17 | 7 | 1 | 8 | 1 | 0 |
| M mempool admission | 11 | 2 | 4 | 1 | 4 | 9 |
| **Total** | **187** | **98** | **43** | **20** | **26** | **9** |

Recounted 2026-10-12 from the rows. Ten of J's rows were minted that day: CEN-J28 with its implementation, and CEN-J29–J37 `pending`. The table had stood at a total of 173 since before CEN-I20, CEN-L16, CEN-J27 and CEN-J28 were minted, CEN-J17 and CEN-B7 went to bucket 3, and one B row was promoted from bucket 4 to 2 — records-was.

### 3.2 Inverse spot-check (union of both walks' tables; all six MUST be present)

Both input censuses independently chose the same six subjects; the union is
therefore the same set, now resolved to merged ids:

| Expected subject | Merged row(s) | Was (RC / CEN) |
| --- | --- | --- |
| FCMP++ membership-proof verification | **CEN-I15** | RC-94 / CEN-I15 |
| PQC transaction auth | **CEN-I16–I18** | RC-108 / CEN-I16–I18 |
| Timestamp-median rule | **CEN-C2** | RC-31 / CEN-C2 |
| `validate_miner_transaction` emission check | **CEN-F13–F18** | RC-47 / CEN-F13–F18 |
| Key-image double-spend | **CEN-I7** (verify) + **CEN-L1** (connect) + **CEN-H10/I5** (intra-tx) | RC-85 + RC-144 / CEN-I7 + CEN-L1 |
| PoW check | **CEN-D1/D1b/D2** | RC-24 / CEN-D1/D2 |

### 3.3 Validation-site union

The union of the two walks' frontiers is CEN's 97-function visited list
(`CONSENSUS_RULE_CENSUS_3.md` §1.3, retained verbatim in the archived doc)
**plus one function RC walked that CEN's list does not name**:
`check_hash` (at `ac3836de90` `src/cryptonote_basic/difficulty.cpp` (lines 64–86), now a marshaling
wrapper over the Rust `shekyl_difficulty_check_hash`) — 98 functions. Every
one of RC's 48 listed sites maps into that union (RC's FFI-verdict entries
42–48 correspond to CEN's named Rust crates). CEN's frontier is strictly
at `c72048125560c11112daaf464a6acfa65cc3e1da` deeper on `src/checkpoints/checkpoints.cpp` internals, `HardFork` internals, and the Rust
verdict crates it crossed into.

### 3.4 Verdict-body scope statement (where the walk stops at a Rust verdict body)

| Rust verdict surface | Rows | Interior enumerated? | Spec it is enumerated/pinned against |
| --- | --- | --- | --- |
| `shekyl_fcmp::proof::verify` (`rust/shekyl-fcmp/src/proof.rs`) | CEN-I15, J21, J26 | **No** (boundary read; proof math not walked). The §7.13 y-normalization question is open | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7; [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) |
| `shekyl_crypto_pq::signature::verify_pqc_auth` (`rust/shekyl-crypto-pq/src/signature.rs`) | CEN-I18 | **No** (boundary read; pinned KATs) | [`POST_QUANTUM_CRYPTOGRAPHY.md`](../POST_QUANTUM_CRYPTOGRAPHY.md); [`PQC_MULTISIG.md`](../PQC_MULTISIG.md) |
| `shekyl-economics` (reward, split, burn, release) | CEN-F13–F17, F20 | **Yes** (CEN read `rust/shekyl-economics/src/emission.rs`, `rust/shekyl-economics/src/release.rs`; 81-vector cross-language KAT) | `config/economics_params.json`; [`ECONOMY_EXPLAINED.md`](../ECONOMY_EXPLAINED.md) |
| `shekyl-difficulty` (LWMA-1, `check_hash`, timestamp rule) | CEN-D1b, D4, C1, C2, C3 | **Yes** (`lwma1.rs` is a step-annotated transcription of the spec; `check_hash_vectors.rs`; `timestamp.rs` `check_timestamp_rule` is **production-live**: the validator calls it from `shekyl-chain-rules` `rules/timestamps.rs`; vectors `MTP_BOUNDARY_V1.json` pin it natively and end-to-end) | [`DAA_LWMA1.md`](../completed/DAA_LWMA1.md) §5.3; [`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md) §4.3/§7 |
| `shekyl-pow-randomx` (hash); `shekyl-difficulty` (seed epoch — the schedule moved there 2026-09-19, E6 slice 2, so the validator adopts it without the engine) | CEN-D2, D3 | **Yes** (`shekyl-difficulty/src/seed_epoch.rs` read) | [`RANDOMX_V2_RUST.md`](RANDOMX_V2_RUST.md) :393, :790–823; [`RANDOMX_V2_PLAN.md`](RANDOMX_V2_PLAN.md) |
| `shekyl-archival-retention` (bond, serve-credit, admission, emission, settlement) | CEN-J*, L7–L10 | **Partially** (CEN read bond_post, serve_credit_decisions, admission, failure_window, emission verify; RC did not cross) | gate-2 / [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) / E3 / [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md) / [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) |
| `shekyl-ct-balance` | CEN-H17, H18 | **Yes** (single-sourced with the builder) | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3 |
| `shekyl-wire`'s `check_tx_extra_shape` (called from `shekyl-chain-rules` `rules/tx_extra.rs`) | CEN-I19, CEN-I20 | **Yes** (the rule is `check_one` over the two field-length lists, plus the coinbase grammar; every arm has a KAT, and the daemon logs the error type's own `Display` rather than re-formatting it). The lengths-taking `shekyl_tx_extra_pqc_field_shape` and the C++ parser that fed it were deleted 2026-09-23 (`TX_EXTRA_RUST_CUTOVER.md`); this row records the walk, which stopped at that form. | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §9.6a |

The rewrite consumes this table as its oracle-scope map: where the interior
is not enumerated, the named spec — not the code's behavior — is the
specification of record.

### 3.5 Main-chain vs alt-chain rule application (carried from RC §1.2)

| at `c72048125560c11112daaf464a6acfa65cc3e1da` Check | Main (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:5810`, `handle_block_to_main_chain`) | Alt admission (`:2278`, `handle_alternative_block`) | On promotion |
| --- | --- | --- | --- |
| Hardfork | `HardFork::check` (current) | `check_for_height` (ideal at height) | re-run main |
| Attestation | yes | yes | re-run main |
| Timestamp FTL | yes (Rust rule via FFI; C++ shim `:5612`) | **yes** (same rule fn via `:2381` — C2-R3-Q3 closed the was-missing bound) | re-run main |
| Timestamp median | yes (strict, newest 11) | yes (strict, newest 11 after `:2376` truncation — was the whole alt chain; C2-R3-Q1a) | re-run main |
| PoW | RandomX v2 + `check_hash` | `get_altblock_longhash` + alt LWMA-1 | re-run main |
| `prevalidate_miner_transaction` | yes | yes | re-run main |
| `validate_miner_transaction` | yes | **no** | re-run main |
| `check_tx_inputs` / FCMP / PQC | yes (FCMP skippable if pool-cached) | **no** — txs pooled as `relay_method::block` | re-run main |
| `ver_non_input_consensus` | on supplement | on supplement | re-run main |
| Weight / reward / curve-tree root | yes | weight approximated; may zero | re-run main |
| Reorg trigger | n/a | cum. difficulty (S1, 2026-11-03: the checkpoint arm is deleted) | — |

Alt **admission** is a subset; consensus at connect is the main-chain path,
which promotion re-enters (CEN-K5). Rules enforced only at alt admission
stay in the denominator: they decide what is stored as alt and what can
trigger a reorg before promotion. This table is the R1 round's starting
exhibit (§10).

---

## 4. Rows

Columns: **CEN-id** | behavioral statement | enforcement site(s)
at `c72048125560c11112daaf464a6acfa65cc3e1da` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp` under `src/cryptonote_core/` unless another file is named)
| **C**onsensus / **P**olicy | bucket | evidence class (§2) | evidence |
notes. Sites are `file:line` at the pinned sha (see the header's
verification statement). `RC-nn ⇒` in notes records the RC rows merged in;
`[m]` marks a row minted in the C1 merge; a letter-suffixed id is a C1
split.

### 4.A Acceptance topology

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-A1 | A block whose hash is already known (main, alt, or invalid set) is recorded as `ALREADY_EXISTS` | 3060–3095 (`have_block_unlocked` three-store membership; `m_invalid_blocks` is process-lifetime memory); consumer 6626 (`block_already_exists`) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q3a (ratified/signed 2026-09-04) | RC-4 ⇒ merged. DB belt is CEN-L3. Ratified orchestration-with-belts; the invalid set consulted for dedup only (Q3a falsifier). Outcome byte, not the inherited bool, as of the PWD-B7 block twin. **Rust holder (DRS-X PR 2, 2026-10-18):** the ingest service's router, `held_by_store("shekyl-chain-ingest", "an_arrival_this_node_holds_is_already_held")`: a block on the main chain, or an alternative block off the tip, is `AlreadyHeld`. No invalid-id memory: `m_invalid_blocks` is a Removed row in `DRS_X_STORE_FLIP.md` §3.1 (PR2-Q2) |
| CEN-A2 | A block whose `prev_id` equals the current tail goes to the main-chain path; any other goes to the alternative path; main-chain connect re-checks `prev_id == top_hash` and fails closed. UPDATE 2026-10-12: in Rust the fail-closed re-check is `rules::topology::A2`, a `HeaderRule` (it reads the tip's hash and nothing else), and it is the first header predicate of **both** tiers — `validate`'s and the alt tier's (`alt_against`, `DRS_E5_POOL_ALT_PRUNE.md` §2.1): the alt view's tip is the candidate's parent by the store's construction, but the tier checks the link rather than trust it, so a view handed over for another block refuses here | 6631 routing; 5741–5745 fail-closed re-check | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q3a (ratified/signed 2026-09-04) | RC-5 ⇒ merged (fail-closed re-check site added from RC). Ratified orchestration |
| CEN-A3 | The witness-less 2-arg `add_new_block` refuses any block with a non-empty header root (`section_root`; a caller dropped the credit-wire witness) | 6619 | C | 1 | spec | [`ARCHIVAL_CREDIT_WIRE.md`](../completed/ARCHIVAL_CREDIT_WIRE.md) §3 | RC-11 ⇒ merged. Hard guard until the miner-local path is rewired (FOLLOWUPS). **Rust: subsumed by CEN-J29's root check** — the Rust validator has no reference-less entry: `Candidate::bundle_references` is one field, and `None` is the empty section, whose root J29 compares, so a non-empty root with nothing supplied refuses as J29. **Registry: `by_construction(crate::block::Candidate, "j29_a_non_empty_root_with_no_references_is_refused")`** — the one-field door makes a second guard unrepresentable, and the falsifier is J29's refusal of a non-empty root with nothing supplied |
| CEN-A4 | A block whose parent is in neither main nor alt storage is marked orphaned and **not stored**; the p2p layer must re-request ancestry | 2509–2517 (orphan marking, :2512); sync-arm consumer protocol_handler.inl (Q3b fix); live arm :695 | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q3b (ratified/signed 2026-09-04) | RC-6 ⇒ merged. **Q3b: the sync-path punish consumer was RULED A DEFECT and FIXED in-round** (orphan = our-store state; re-walk via `request_chain_history`; the `:1407` bookkeeping-mismatch drop keeps its teeth). One flag no longer means two things. **Rust holder (DRS-X PR 2, 2026-10-18):** the ingest service's router, `held_by_store("shekyl-chain-ingest", "an_arrival_whose_parent_is_unheld_is_unlinked_and_not_stored")`: such a block is `Unlinked` at the first hash neither table holds, and nothing is stored (no orphan store, DX-Q2 item 1) |
| CEN-A5 | **Retired from the consensus rows (2026-10-18, DRS-X PR 2; PR2-Q2, design review).** Was: an incoming block blob larger than the current cumulative weight limit + `BLOCK_SIZE_SANITY_LEEWAY` (100) was rejected before parse. It was the parse-cost bound, not validity, which CEN-G6b judges. The bound is re-homed as the ingest router's admission, size before parse: `shekyl_chain_ingest::admission::ArrivalBound`, the header bound plus twice the ceiling limit `2·S·LTEM` at the tip's successor, refused as `Refusal::Oversize` before acceptance and never a verdict | cryptonote_core.cpp:1408–1419, 1342 | C | 3 | none | — | RC-1 ⇒ merged. The 100 was a local `#define`, not `config/` |
| CEN-A6 | A block blob that fails `parse_and_validate_block_from_blob` is rejected | cryptonote_core.cpp:1355; parse cryptonote_format_utils.cpp:1457–1470 | C | 4 | none | — | RC-2 ⇒ merged. Wire-format boundary; the parse itself is [`BLOCK_TX_WIRE_FORMAT_PORT.md`](BLOCK_TX_WIRE_FORMAT_PORT.md)'s census subject **Rust (re-classed 2026-10-15, R4): `by_construction(shekyl_wire::Block, "a6_a_block_blob_the_wire_cannot_parse_is_refused")`** — `Block::from_bytes` is the holder (no parsed `Block` exists for a blob it refused): every proper prefix of a fixture block's blob, and the blob with a trailing byte, is refused (`rules/topology_tests.rs`) |
| CEN-A7 | `tx_hashes.size() > CRYPTONOTE_MAX_TX_PER_BLOCK` (`0x10000000` = 2^28) fails block (de)serialization — a structural bound enforced inside the serializer | at `ac3836de90` `src/cryptonote_basic/cryptonote_basic.h` (lines 902–903) | C | 4 | none | — | [m] RC-3 ⇒ minted. Bound frozen in the §10 bounds table (`GENESIS_TX_WIRE_FORMAT.md` :803 block-level bounds) but the *value* has no derivation record **Rust (re-classed 2026-10-15, R4): `by_construction(shekyl_wire::Block, "a7_a_transaction_hash_count_above_the_bound_is_refused_before_any_hash_is_read")`.** The wire refuses the count above `READ_LEN_CAP` = 10^6 (`shekyl-wire/src/block.rs:268`, `shekyl-wire/src/lib.rs:68`), before any hash is read — tighter than this row's 2^28, so the row's property holds a fortiori. The two bounds are one field's two undocumented values; the derivation is owed (FOLLOWUPS, *CEN-A7's per-block transaction-count bound*) |

### 4.B Block header: version, attestation, curve-tree root

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-B1 | Block `major_version` must equal `1` (`CURRENT_BLOCK_MAJOR_VERSION`), at every height. There is no height schedule: the hard-fork mechanism is deleted (2026-10-08), and a future consensus change is a design document first. `header_version_is_valid` holds this equality and CEN-B2's together | `header_version_is_valid` (src/cryptonote_core/blockchain.cpp), called on the main path (`handle_block_to_main_chain`) and the alt path (`handle_alternative_block`); Rust `rules/header.rs` `B1` | C | 2 | ratified | rule [`60-no-monero-legacy`](../../.cursor/rules/60-no-monero-legacy.mdc) ("Shekyl's minimum hard fork version is 1") | RC-8, RC-10, RC-162 ⇒ merged. **Was (until 2026-10-08):** the version the hard-fork schedule named at the block's height, which a one-row table made 1 everywhere |
| CEN-B2 | Block `minor_version` must equal `0` (`CURRENT_BLOCK_MINOR_VERSION`; Rust `shekyl_wire::block::HEADER_MINOR_VERSION`). The byte is reserved: it was Monero's hard-fork vote, Shekyl has no vote, and a byte that validates at any value is the block producer's to write. Both templates write the constant | `header_version_is_valid` (src/cryptonote_core/blockchain.cpp), main and alt paths; template `create_block_template`; Rust `rules/header.rs` `B2`, `shekyl-block-template` `build` | C | 2 | ratified | **RULED 2026-10-06 (Rick):** "pin it to one value and validate it, or the deletion leaves a covert channel where there used to be a mechanism." Zero is what genesis carries; the six captured chains carried 1 on every mined block, written by the fork table, and were re-captured. `rule_set_tests::the_header_version_pair_is_the_cxx_defines` holds the two sides equal | RC-9 ⇒ merged. **Was (until 2026-10-06):** effectively unconstrained — `do_check` required `vote ≥ current`, and the vote normalization (`minor 0` read as 1) with `current == 1` made the predicate unfailable, so any `minor_version` was accepted. The vote went with the ruling that deletes the hard-fork mechanism and supersedes R4's 2026-09-23 "activation mechanism KEPT" (§10 R4) |
| CEN-B3 | The store refuses to connect a verdict judged under a rule set other than the one in force at that height, and records the id of the set in force per height (redb `rule_set_in_force`, value `RuleSetInForce`). The C++ store has no such belt. **Was (until 2026-10-08):** `HardFork::add` recorded the scheduled version at each height and its reject verdict was discarded at the DB call site; the pool was re-validated when the schedule changed; the `HF_VERSION_*` constants (all 1) fed dead dispatch. That machinery is deleted with the hard-fork mechanism | `rust/shekyl-chain-store/src/store/connect.rs` (phases 1 and 7); the surface it attaches to is `BlockchainDB::add_block` (src/blockchain_db/blockchain_db.cpp), which carries no belt | C | 4 | none | — | RC-142, RC-163, RC-164, RC-165, RC-166, RC-168 ⇒ merged. **RULED 2026-10-06 (Rick): delete the mechanism** — "delete the fork table - when we need one, we will write a fresh one, not try to recycle Monero's." This supersedes R4's 2026-09-23 ruling that kept the vote window, confirmed as a supersession the same day. Executed 2026-10-08 ([`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §5). What remains under this row is the Rust store's rule-set belt, a Shekyl design (ruled 2026-10-08: it is not Monero's fork table and stays); it is bucket 4 because no round has ratified it as a rule, not because it is inherited **Rust registry: `held_by_store("shekyl-chain-store", "a_fakechain_verdict_is_refused_under_genesis_in_force")` (re-classed 2026-10-15, R4)** — the same form as CEN-K1a/K2/K3/K8 (`E5-18`): the rules crate imports no store, so the belt is the store's; the test connects a verdict judged under a Fakechain set (which reuses `RuleSetId::GENESIS`) with GENESIS in force and is refused, compared by value (`store/connect_ruleset_tests.rs`) |
| CEN-B4 | **Deleted (2026-11-09, the switch's C3, `SO-D12` 4b).** Was: the block's root equals the root recomputed from the credit-wire witness, and every pass record's countersignature verifies. The header's root is the bundle section's (`SCS-P34`), judged by CEN-J29–J37, the block-level successors (`SCS-P16`); the coinbase extra B4 also parsed is CEN-I19's, and the `0x0B` set it held empty is CEN-I20's, both in `form` | deleted (`rules::attestation::B4`, `AttestationWitness`) | C | 3 | — | [`ARCHIVAL_CREDIT_WIRE.md`](../completed/ARCHIVAL_CREDIT_WIRE.md) §3–§4; RF-D3; [`ARCHIVAL_SHARD_FETCH.md`](ARCHIVAL_SHARD_FETCH.md) `SF-D8` | CEN-E2 is the precedent: the census amendment and the registry deletion are one change. Was bucket 1 / class spec. Falsifiers of what moved: `j29_a_non_empty_root_with_no_references_is_refused`, `i19_an_unreadable_coinbase_extra_is_refused_in_form`, `i20_every_departure_from_the_grammar_is_refused_at_miner` (`rust/shekyl-chain-rules/src/rules/tx_extra_tests.rs`); `j29_…` and `i19_…` in `rust/shekyl-chain-rules/src/rules/bundle_admission_tests.rs` |
| CEN-B5 | At admission, before the block is added, the header's `curve_tree_root` must equal the tip root — the tree state at the block's own height, grown with every leaf that matured through its parent; mismatch rejects the block without connecting it *(wording corrected 2026-09-05 with the fix, §7 #18: the row previously said "after connect … grown with this block's outputs; mismatch pops", which was the defect, not the rule)* | 5885–5897 (at `a5c266125`) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) :264, :281; [`CURVE_TREE_CLIENT.md`](CURVE_TREE_CLIENT.md) | RC-14 ⇒ merged. FAKECHAIN skip retired 2026-09-05 (PR #623, §7 #18: the test generator computes real roots through the Rust client, so the check runs on every nettype); alt path defers to promotion (CEN-K5). **Second divergence found 2026-09-04 (§7 #17), graded S1:** the check compares the header against the root read *after* the add (`:6413`), but the template fills the header from the root *before* it (`:2006`) — the operands differ at every block where a leaf drains (observed on real LMDB: `archival_substrate_lmdb.cpp` `cen_b5_header_root_is_the_tip_root_before_add_block_not_after (renamed on PR #623 from `cen_b5_post_add_root_is_not_the_state_the_header_was_filled_from`, the name it carried when found)`), so on every non-FAKECHAIN nettype block index 60 is rejected and the chain halts; masked by the FAKECHAIN skip on the only chain type ever run past 59. Fixed on PR #623 (§7 #18). The rule's own wording is also loose — the tree grows with the leaves that *mature* at the block, never with the block's outputs, which are deferred |
| CEN-B6 | Block identity and the PoW hashing blob are `serialize(header) ‖ merkle(miner_tx_hash ‖ tx_hashes) ‖ varint(tx_hashes.size()+1)` — there is no separate merkle-root header field; tampering with `tx_hashes` retargets both identity and PoW | cryptonote_format_utils.cpp:1397–1403 (`get_block_hashing_blob`), 1515–1525 (`get_tx_tree_hash`) | C | 4 | none | — | [m] RC-7 ⇒ minted. CEN scoped identity definitions out (§1.6 of the archived doc); carried here because the PoW check consumes this construction directly. RC decision-log #5: a rewrite that adds an explicit `merkle_root` field is a wire change, not a missing check |
| CEN-B7 | **Deleted (2026-10-08, with the hard-fork mechanism).** Was: a `major_version` above the last scheduled one logged a one-time warning and did not reject. A higher version is refused by B1; there is nothing to warn about | — | C | 3 | none | — | [m] RC-17 ⇒ minted. Dropped on both sides: the C++ banner and the Rust `B7` rule, which evaluated and refused nothing |

### 4.C Timestamps

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-C1 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Block timestamp must not exceed local wall-clock + `SHEKYL_DAA_FTL_SECONDS` (540) — enforced at **both** block-store admission paths (main connect and alt admission). *[Amended 2026-09-19 (E6 slice 2 pre-flight F3, ruled a census amendment, not a conformance exception): **genesis (height 0) is exempt from the FTL leg as it is from the MTP leg** — `Blockchain::check_block_timestamp` returns before either arm when `m_db->height() == 0` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:5224`–`:5228`, "not a carve-out: there is no window to check"); block 0 is pinned by the compiled genesis identity and no peer-supplied block reaches the path at height 0. The row's text had stated the rule without the exemption C2-R3 ratified and the implementation carries; the implementation is conformant, the text was incomplete.]* | rust/shekyl-difficulty/src/timestamp.rs:145 (`check_timestamp_rule`, the ONE implementation; FTL half `is_timestamp_below_ftl` :66) via FFI `shekyl_difficulty_check_timestamp_rule` (difficulty_ffi.rs:365); C++ marshaling shim blockchain.cpp:5612; main 5870 via 5652; alt 2381; cached-template revalidation 1947; genesis-padding cache written at 535 and 938 (init + reset_and_set_genesis_block) (C2-R3-Q3 added this rejection site) | C | 1 | spec | `config/consensus_constants.json` (`daa_ftl_seconds`); [`DAA_LWMA1.md`](../completed/DAA_LWMA1.md) §4 :913–914 (values), :1008 ("the values Shekyl ships at genesis"); alt-admission placement: [`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md) §6/§8 (C2-R3-Q3, ratified 2026-09-01); constant-swap record `docs/CHANGELOG.md` :14858–14863 | RC-29 ⇒ merged. The main-path-only gap (a `now+541` block parked in the alt store until promotion) is **closed**: C2-R3-Q3 ruled FTL at alt admission — the promotion-only alternative would have ratified an unbounded clamp-saturation difficulty-decay alt-spam surface. Observed red-first (`gen_block_alt_ts_above_ftl`). FOLLOWUPS row closed |
| CEN-C2 | A candidate block's timestamp must be **strictly greater** than element index 5 (0-based) of the sorted window of the `SHEKYL_DAA_MTP_WINDOW` (11) timestamps immediately preceding it on its own chain — alt path: the **newest 11** of alt suffix + main prefix (the inherited whole-alt-chain median, with epee's even-window averaging, is deleted); windows shorter than 11 are right-padded per CEN-C3; miner templates floor their timestamp at `median + 1` | rust/shekyl-difficulty/src/timestamp.rs:145 (`check_timestamp_rule`; strict `>` has one site, `is_above_mtp` :103; median `mtp_median` :113) via FFI difficulty_ffi.rs:365; C++ shim blockchain.cpp:5612; main 5870 via 5652; alt 2381 after the newest-11 truncation 2376; template floor 1995 (edge-refusal revalidation arm) + cached-template revalidation 1947 | C | 2 | ratified | [`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md) §4/§8 (C2-R3-Q1 + sub-decisions a/b/c, ratified 2026-09-01); shared vectors `docs/test_vectors/MTP_BOUNDARY_V1.json` (consumed by the C++ unit test and the Rust predicate tests); [`DAA_LWMA1.md`](../completed/DAA_LWMA1.md) §5.5 refuted-premise correction note | RC-31, CEN §6.3 ⇒ merged. The C1 three-way split (§7.1) resolved on the merits: after the §5.5 "preserved unchanged" premise refutation, C2-R3-Q1 re-derived the boundary from zero and re-ratified **strict** (LWMA-1's pinned sources are boundary-indifferent; commitment 3 arbitrates). Spec aligned and the rule CROSSED to Rust (re-ratified 2026-09-01 after the round's original C++ owner was ruled a `RULE_20_RUST_VS_CPP` violation): `shekyl-difficulty::check_timestamp_rule` is the one implementation, consumed by the C++ shim via FFI beside the LWMA-1 entry point. Boundary observed red-first (`gen_block_ts_at_median`; window truncation: `gen_block_alt_ts_window_truncation`) |
| CEN-C3 | Below `SHEKYL_DAA_MTP_WINDOW` blocks of history the median window is right-padded with the genesis timestamp — the same rule runs from block 1; **there is no bootstrap carve-out** (the inherited any-timestamp-under-FTL acceptance below 11 blocks is deleted) | rust/shekyl-difficulty/src/timestamp.rs:155 (padding arm of `check_timestamp_rule` :145); C++ main window build blockchain.cpp:5652–5684 | C | 2 | ratified | [`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md) §5/§8 (C2-R3-Q2, ratified 2026-09-01) | RC-30 ⇒ merged. Replace ruled over keep-with-rationale: composition decided it (one sentence covers every height and both paths, and the padding dissolves the alt near-genesis short/even-window accident); the closed hazard is honestly recorded as small (genesis ts is 0). Observed red-first (`gen_block_ts_below_median_in_bootstrap`). The genesis-mint-timestamp question spun off to FOLLOWUPS, explicitly out of R3 scope |

### 4.D PoW and difficulty

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-D1 | The block's PoW longhash must satisfy the difficulty target (`check_hash(pow, diff)` must pass); FFI failure rejects. The alt path runs it at alt difficulty (CEN-D5); the former CEN-E3 `fast_check` skip is deleted (C2-R1a) | 5843 (main) / 2296 (alt) | C | 1 | spec | PoW-gate design: [`RANDOMX_V2_PLAN.md`](RANDOMX_V2_PLAN.md); difficulty values: [`DAA_LWMA1.md`](../completed/DAA_LWMA1.md) | RC-24 ⇒ split across this row and CEN-D1b: the *gate* is Shekyl design; the *comparison form* is D1b |
| CEN-D1b | The acceptance comparison is `hash · difficulty < 2^256` with the 32-byte hash read as a 256-bit little-endian integer — implemented in Rust (`shekyl_difficulty_check_hash`; the inherited 64/128-bit fast/slow split was deleted in the port, proven equivalent over a differential corpus) | at `ac3836de90` `src/cryptonote_basic/difficulty.cpp` (lines 52–86) (marshaling wrapper + contract comment); rust/shekyl-difficulty (`check_hash`); vectors rust/shekyl-difficulty/tests/check_hash_vectors.rs | C | 4 | KAT-port | vectors + the port record (difficulty.cpp:52–58 comment) | Split from CEN-D1 in C1 (RC-24's bucket-2 reading vs CEN's §5 residue note). The comparison is sealed by vectors, not ratified: whether 2^256-target semantics are right-for-Shekyl was never separately ruled |
| CEN-D2 | at `31a9d3a3039f8b9cdd62fe0b09bf09db47810bd9` The longhash function is RandomX v2 via Rust FFI unconditionally (height/version ignored); on FFI failure the verifier's returned bool is the fail-closed gate — every consumer (main connect, alt path, longhash precompute worker) rejects on it, at **every** difficulty. The `0xff…` hash written on failure is a **belt** for display-only callers that ignore the bool, not the gate: `check_hash(0xff…, 1)` **passes**, so at difficulty 1 the sentinel alone fails open (corrected 2026-09-03; see the note) | `cryptonote_tx_utils.cpp:257` / `:282` (were `:755/:791` before the 2026-09-23 tx_extra cutover deleted `construct_tx*` above them); `pow_randomx.cpp`; fail-closed :267–278; alt pre-seed blockchain.cpp:2201 — all at the row's pin, deleted with the C++ chain in DRS-X; the longhash is the Rust ingest's (`rust/shekyl-pow-randomx`) | C | 1 | spec | [`RANDOMX_V2_PLAN.md`](RANDOMX_V2_PLAN.md) ("C JIT for mining, Rust interpreter for verification — permanent") | RC-22 (hash half), RC-23 ⇒ merged. **P0f correction (round 4, 2026-09-03) — the fail-closed claim as written in this row was overstated, and the code has since been FIXED (PR #604).** `check_hash(0xff…, 1)` passes, and the validation paths *used to* ignore the verifier's returned bool, so with difficulty 1 reachable (`--fixed-difficulty` on any nettype; no organic floor above CEN-D6's zero-guard) the sentinel failed **open** there. The verifier's bool now gates all three consumers, and CSR §5.4.1 CEN-D2 — **CHECKED-CONFORMANT** as of the 2026-09-03 re-review — carries both the original divergence walk (recorded there as history, graded S1) and the post-fix verification. **UPDATE 2026-09-15:** `pow_registry` deleted; dispatch is `hash_pow_randomx`. |
| CEN-D3 | RandomX seed block: epoch 2048 with lag 64 — `seedheight(h) = 0 for h ≤ 2112, else (h−65) & ~2047`; seed hash is the block id at that height (alt path: resolved along the alt chain when the seed height is on it). The `SEEDHASH_EPOCH_*` env override is refused on public networks (fakechain-only lever, init-time) | rust/shekyl-difficulty/src/seed_epoch.rs:49 (`seedheight`; constants `:37`/`:40` — moved from `shekyl-pow-randomx` 2026-09-19, E6 slice 2); env clamps at the FFI, at `ac3836de90` `rust/shekyl-ffi/src/pow_randomx_ffi.rs` (lines 299 and 315); blockchain.cpp:6493, 2327–2345; env refusal 640–643 | C | 1 | spec | [`RANDOMX_V2_RUST.md`](RANDOMX_V2_RUST.md) :393, :790–823 (seed-epoch schedule spec — note it lives here, not in `RANDOMX_V2_PLAN.md` or `SPEC_ANCHORS.md`); [`RANDOMX_V2_PLAN.md`](RANDOMX_V2_PLAN.md) :171, :201 (non-tunable) | RC-22 (seed half), RC-25, RC-27 ⇒ merged |
| CEN-D4 | Next-block difficulty is LWMA-1 over the last N+1 (=91) blocks (Rust `lwma1_next_difficulty`); below N blocks of history the genesis difficulty constant applies — **`daa_genesis_difficulty` in `config/consensus_constants.json`, 400 since the 2026-09-11 testnet calibration** *[amended 2026-09-19, E6 slice 2 F13: this row read "(100)", the zawy12 historical pin `DAA_LWMA1.md` §2.6 records; the numeric value lives only in the JSON key and the row no longer repeats it. Distinct subject, already gated: the genesis **block's** own PoW difficulty is 1 (`shekyl-difficulty/src/consts.rs:94`–`:102` const-asserts `GENESIS_DIFFICULTY > 1` to keep the two apart; the validator judges block 0 at 1, `rules/difficulty.rs` `Target::GENESIS_BLOCK`)]*; target block time T = `SHEKYL_DAA_TARGET_SECONDS` (120) | marshal 130–200; callers 1190 (main) / 1512 (alt); rust/shekyl-difficulty/src/lwma1.rs | C | 1 | spec | [`DAA_LWMA1.md`](../completed/DAA_LWMA1.md) (ratified 2026-05-18); `config/consensus_constants.json` `daa_*` | RC-19, RC-20, RC-21 ⇒ merged. Bias 99/200, clamp 6, min-L 1/20 are deliberate bare literals per the Round-3 disposition |
| CEN-D5 | Alt-chain difficulty: the same LWMA-1 fed by a window stitched from main-chain prefix + alt-chain suffix, window ending at `bei.height−1`; a height-0 alt candidate sentinel-returns difficulty 0 (`CHECK_AND_ASSERT_MES` log-and-return at 1559–1563), which CEN-D6's zero guard then rejects | **Rust (as of 2026-10-11):** `rust/shekyl-chain-rules/src/rules/alt.rs` `D5::target` — D4's algorithm unchanged over the stitched `HeaderView` the store's `AltView` supplies, recorded at the one site that feeds D4 an alt view (`alt_against`); registry `enforced_at` (not per block), test `the_alt_target_follows_the_window_it_is_fed`. UPDATE 2026-10-11 (DRS-E5 `a4`): flipped from `pending`. **C++ (frozen, `DEL-009`):** 1544–1638 | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | Q1b: the window SELECTION crosses — `shekyl-difficulty::alt_window_plan` behind `shekyl_difficulty_alt_window_plan` (both regimes, one function; contiguity precondition fails closed to the D6 sentinel); C++ performs the fetches the plan names; vectors `FORK_CHOICE_V1.json`. Prior: RC-26 merged w/ recorded dissent |
| CEN-D6 | The next-block difficulty is **never zero**: LWMA-1 floors its output at one (`DAA_LWMA1.md` §5.3 step 10; Rick, 2026-11-07 — a difficulty is the expected number of hashes per block, and a block costs at least one). **Held by the type:** `shekyl_difficulty::Difficulty` is non-zero by construction, so no path builds a zero target and the row has no runtime refusal; the Rust validator records it at `D6::mint` / `D6::record` on every target. The C++ refused a zero target (`CHECK_AND_ASSERT_MES`, log-and-return-false, at `ac3836de90` `misc_log_ex.h` (line 396)), and LWMA-1 without the floor derives zero on a conforming slow chain (`avg_D ≤ 6` with every solvetime at the `+6T` clamp, DRS-E2 RD-F17), so that refusal refused every successor; the floor replaces it | 5766 / 2324 | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | Q1b: ratified as the marshaling belt on the FFI result at both call sites — a sentinel-eating shim would convert a difficulty-function failure into a silently accepted block; prior: C1 §7.14 correction |
| CEN-D7 | `--fixed-difficulty` overrides the DAA (regtest lever; height 0 forced to 1) — a test-only carve-out live in the production binary | 1084–1087, 1546–1548 | C | 4 | none | — | RC-28 ⇒ merged. §10 R9 (test-seam design) |

### 4.E Checkpoints and fast-sync trust

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-E1 | A block connecting at height 0 must be the genesis the release pins for its network; above genesis nothing is pinned. *[Re-keyed 2026-11-03 (S1, design review 2026-11-03): coded checkpoints are deleted — a checkpoint is a maintainer choosing the chain — and the row keeps its genesis arm, CEN-F11's "as configured" half.]* | **Rust:** `rust/shekyl-chain-rules/src/rules/genesis.rs` (`E1`, view-bound, in `validate`'s block list; recorded as evaluated above genesis); the pin from `Trust` (`trust.rs`), table `rust/shekyl-chain-rules/src/genesis_pin.rs` (`GenesisPin`, one `const` per network). A regtest run is unpinned in `validate` (harness chains mine their own genesis); its store is pinned at open (CEN-E5). | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b; existence and the anchor model: [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](ARCHIVAL_PRUNED_DAEMON_MODE.md) `PDM-Q5` (RULED 2026-09-18), `PDM-Q11`; Rust home: [`CHAIN_RULES_SLICE_3.md`](CHAIN_RULES_SLICE_3.md) | The pin is chain identity, not trust: every node that runs a network agrees on its genesis. Falsifiers: `rust/shekyl-chain-rules/src/rules/genesis_tests.rs` (`the_genesis_pin_judges_the_genesis_candidate`, `the_pinned_genesis_passes_with_e1_recorded`) and `genesis_pin_tests.rs` (the pins are the configured genesis blocks). |
| CEN-E2 | **REJECTED (S1, design review 2026-11-03).** Was: an alternative block rooted at or below the last release-carried anchor is refused, and — the second band, `PDM-Q11` — so is one popping more than `D_max` recorded blocks, the cap binding only when anchored. With no coded checkpoints there is no floor, and the cap, which never bound in production (every table was genesis-only), is not a consensus refusal: `D_max` stays the switch's local limit from the pruning horizon (`PopBeyondReorgCap`, `cache_window::spend`), which raises the following-degraded latch. A fork past it is not an invalid block. | deleted (`E2`, `AnchorBand`, `anchor_band`) | C | 3 | — | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b; `D_max` home: `PDM-Q11`; Rust disposition: [`CHAIN_RULES_SLICE_3.md`](CHAIN_RULES_SLICE_3.md) §2 | CEN-F12 is the precedent: the census amendment and the registry deletion are one change. Was bucket 2 / class ratified. `PDM-Q11`'s reversion clause (b) — the anchor model rejected — fired with S1; `a_fork_past_the_reorg_cap_is_not_a_consensus_refusal` (`rust/shekyl-chain-rules/src/alt_tests.rs`) holds the tier to it. |
| CEN-E3 | **Removed (C2-R1a, ratified 2026-09-02, executed same PR).** Was: compiled-in per-block hash list (`m_blocks_hash_check`, `PER_BLOCK_CHECKPOINT=1` by default) — inside its range a block's id had to equal the compiled hash, and PoW, pool-supplement NIC and per-tx input checks were **skipped** (`fast_check`); pruned-block weights came from the same table | deleted (mechanism, loader, p2p expansion, `--fast-block-sync`, `src/blocks/`, generator) | C | 3 | — | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §3 (ruling, wargame, reopening criterion — DRP §74.2's "unmade shipping decision" is made: not shipped) | RC-15 ⇒ merged. Every arm was unreachable with the shipped zero-byte data; mainnet's loader pin was stale-impossible; testnet/stagenet loaded unverified — rule 171's defining instance |
| CEN-E4 | **Removed (C2-R1a, ratified 2026-09-02, executed same PR).** Was: `check_tx_inputs` (pool wrapper) returned success unchecked when `kept_by_block` and the chain was below the hash-check size | deleted (same selector as CEN-E3's table; arm unreachable with the shipped empty table) | C | 3 | — | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §3 | RC-96 ⇒ merged |
| CEN-E5 | **At open, the recorded chain's block 0 must be the genesis this binary pins for its network**; a conflict is another network's file (or a remint), and the node does not run on it. Judged on the store's read-only open, so a clean refused file is left byte for byte. A file the engine must repair first is repaired in place, then refused, with its recorded blocks intact. *[Re-keyed 2026-11-03 (S1, design review 2026-11-03): the checkpoint walk and its pop remedy are deleted with the checkpoints; every network is pinned at open, regtest included (`GenesisPin::FAKECHAIN`, mainnet's configured block).]* | **Rust:** `rust/shekyl-chain-rules/src/rules/genesis.rs` (`E5::conflict` compares the pin to the block 0 the caller already read; `E5::conflict_with` reads a header view and calls it; public as `GenesisPin::conflict` / `conflict_with`; the finding is `GenesisConflict { expected, recorded }`); registry status `enforced_at`. The store's doors `ChainStore::with_genesis` / `open_read_only_with_genesis` admit on the read-only open and again under the writable open's lock (`StoreCannot::ForeignGenesis`). | C | 2 | — | **RULED C2-R1b (ratified 2026-09-03)** while the mechanism existed — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b; existence ruled by [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](ARCHIVAL_PRUNED_DAEMON_MODE.md) `PDM-Q5` item 3 / `PDM-Q-F23`; Rust home: [`CHAIN_RULES_SLICE_3.md`](CHAIN_RULES_SLICE_3.md) §2, Q4 | Falsifiers: `a_foreign_genesis_is_the_conflict_at_height_zero` (the registry's proof), `a_foreign_genesis_is_refused_with_the_file_untouched` (`shekyl-chain-store`), `a_regtest_node_refuses_a_testnet_store_and_leaves_it_unwritten` (`shekyl-node`). A mainnet store shares regtest's block 0; only the network marker tells those two apart. |

### 4.F Miner transaction (structure and emission)

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-F1 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase has exactly one input, of type `txin_gen` | `prevalidate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1393`–`:1394` (was `1642–1643`) | C | 4 | none | — | RC-33, RC-34 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F1` (form; slice 4) |
| CEN-F2 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase tx version ≥ 3 | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1395` (was `1644`) | C | 2 | ratified | rule 60 (v3-from-genesis); genesis blob is v3 (`033c…`, cryptonote_config.h:368) | RC-35 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: **by construction** — `shekyl_wire::Transaction::read` admits `TX_VERSION` only (`RowStatus::ByConstruction`, falsifier `f2_the_wire_admits_one_transaction_version`; slice 4 Q4) |
| CEN-F3 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase CT type is `CTTypeNull` (no FCMP++ signature material) | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1396` (was `1529`) | C | 2 | ratified | rule 60: "`CTTypeNull` for coinbase" | RC-36 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F3` (form) |
| CEN-F4 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase has exactly 1 output; genesis (caller-derived height 0) exempt; the height operand is caller-derived, not `txin_gen.height` (spoof closed by CEN-F5) | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1424`–`:1426` (was `1546–1560`) | C | 1 | spec | [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.3 (F-H); FOLLOWUPS "GENESIS-FREEZE: cap the coinbase output count" | RC-37 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F4` (validate; the height is `cx.connecting`) |
| CEN-F5 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  `txin_gen.height` must equal the block's chain position | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1428`–`:1433` (was `1561–1566`) | C | 4 | none | — | RC-38 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F5` (validate) |
| CEN-F6 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase `unlock_time` must equal height + `CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW` (60) | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1434` (was `1567`); constant `cryptonote_config.h:45` (not `config/`) | C | 4 | pinned-not-re-derived | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §13 :907 (frozen domain constraint); [`CT2_DRAIN_ORDER.md`](CT2_DRAIN_ORDER.md) :248 ("60, not 10"); [`MERKLE_TREE.md`](../MERKLE_TREE.md) :201 acknowledges the CryptoNote inheritance | RC-39 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar: the 60 is frozen and documented, never re-derived. The same 60 drives coinbase tree maturity (CEN-L12). §10 R5. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F6` over `RuleSet::mined_money_unlock_window` (60; pinned to the `#define` by `the_unlock_window_is_the_cxx_define`, slice 4 Q5) |
| CEN-F7 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase output amounts must not overflow when summed | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1437` (was `1686`) → `check_outs_overflow` `cryptonote_format_utils.cpp:885` (was `:899`) | C | 4 | none | — | RC-40 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F7` (form) |
| CEN-F8 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase outputs must be `txout_to_tagged_key` (view-tagged; sole output type) — same commitment as CEN-H12, enforced separately at the miner-tx surface (the coinbase never passes the H path) | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1443` (was `1692`) → `check_output_types` `cryptonote_format_utils.cpp:999` (was `:971`; the dead hard-fork arms deleted by the slice-4 precursor) | C | 2 | ratified | as CEN-H12 | RC-41 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: **by construction** — `shekyl_wire::Output::read` admits the tagged-key tag only (falsifier `f8_the_wire_admits_one_output_tag`) |
| CEN-F9 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Coinbase output keys must be canonical, prime-order, non-identity points (Rust batch check) | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1456` (was `1697`) → `check_outs_valid` `cryptonote_format_utils.cpp:816` (was `:837`) → `shekyl_check_output_keys` | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3 | RC-42 ⇒ merged. Miner tx never passes `check_tx_semantic`; this is the only site. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F9` (form; adopted `shekyl_ct_balance::check_output_keys`) |
| CEN-F10 | Coinbase commitment masks: **one mask per output** (`outPk.size() == vout.size()`), canonical prime-order, non-trivial (≠ identity, ≠ G), and ≠ `zeroCommit(amount)` (the amount-leaking fingerprint). *[Amended 2026-09-21 (E6 slice 4 §3.1 S25/S27): the arity clause was enforced at `check_commitment_mask_valid` but never stated here — and at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` cites the "four `outPk.size() != vout.size()` gates" as the ground for CEN-L11's unreachable grading, so an uncensused clause was load-bearing for a censused row. Also: whether the fingerprint gate applies was decided in C++ by `rv.type == CTTypeNull`; the selection is now Rust's (`shekyl_ct_balance::MaskSubject`), fed the type byte as a fact.]* | `prevalidate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1421` → `check_commitment_mask_valid` `:3240`–`:3295` (facts-only marshal); Rust `shekyl_ct_balance::check_commitment_masks_for` via `shekyl_check_commitment_masks(ct_type, n_outputs, masks, n_masks, amounts)` | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3; arity + selection: [`CHAIN_RULES_SLICE_4.md`](CHAIN_RULES_SLICE_4.md) §3.1 | RC-43 ⇒ merged. Sole mask gate for `CTTypeNull`. Pins were `1699 → 3287–3341` at `02c086f4b` |
| CEN-F11 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Genesis (height 0) emission is accepted as configured (`GENESIS_TX` blob per nettype); structure validated, amount not recomputed | `validate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1513`–`:1520` (was `1754–1761`); init `:381` (was `508–517`) | C | 1 | spec | genesis pipeline ([`GENESIS_TRANSPARENCY.md`](../GENESIS_TRANSPARENCY.md), [`GENESIS_ALLOCATIONS.md`](../GENESIS_ALLOCATIONS.md)) | RC-44 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F11` (definition — `Subsidy::Configured` at height 0) for the amount; the identity half is CEN-E1 at the height-0 anchor (`GenesisPin` carries each network's genesis, slice 4 Q3) |
| CEN-F12 | **Deleted (E6 slice 4 Q2, ruled (a) 2026-09-21).** Was: decomposed-denomination check on coinbase outputs — **dead code**: the gate was `if (version == 3)` where `version` is the *hard-fork* version parameter, always 1, so `is_valid_decomposed_amount` and its CryptoNote denomination table `valid_decomposed_outputs[]` never ran. Rule 60's instruction (*"when you encounter `if (version < N)` … delete the dead branch"*): the branch, the predicate, the table, its header declaration and the test that exercised only them (at `ac5bad744`, the deleting commit's parent: `tests/unit_tests/canonical_amounts.cpp`) are deleted in the same PR; the census amendment and the deletion are one change, so no reader can find a bucket-3 row with a live symbol behind it. Load-bearing dead: with the 1-output cap (CEN-F4) and exact payout (CEN-F18) the single output is `emission+fees`, essentially never a table denomination — a Rust port implementing this arm as live would reject nearly every block (which is why (c), a vacuous `implemented`, was refused: a fixture that cannot fire). | deleted with its selfsame PR (`92a1a5787`) — was, at `ac5bad744` (that commit's parent, the last tree that had them): `validate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1523`–`:1530` (gate); `is_valid_decomposed_amount` in `src/cryptonote_basic/cryptonote_format_utils.cpp` (line 1588 there; `:1547` at the P0f pin — the function moved before it was deleted. Path and line are written apart on purpose: `check_doc_claims.py` reads a rooted `path:line` at HEAD only and would count a correctly era-pinned records-was cite as rot); table `:55`–`:76` | C | 3 | — | [`CHAIN_RULES_SLICE_4.md`](CHAIN_RULES_SLICE_4.md) §8 Q2 | RC-45, RC-46, CEN §6.8/§6.10 ⇒ merged; adjudicated by C1 steering: **CEN-F12's demotion stands**, and #583 corrected RC-45's first-draft "always-on" reading in-PR ("keys off HF version"). Examined-and-mooted trail: `GENESIS_TX_WIRE_FORMAT.md` :454 (Q2) sheds the *chunking*, not this gate; `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` :973 + §12.3 F-H recommends the 1-output cap. Was bucket 4 / class `none` from the merge until the deletion |
| CEN-F13 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Base subsidy: `(MONEY_SUPPLY − already_generated) >> 22` (`emission_speed_factor_per_block`; the code shifted by 21 until 2026-10-04, the per-minute convention), floored at tail subsidy 600 000 000 atomic/block; computed in Rust (`shekyl-economics::block_reward_with_penalty`), C++ is a marshaling shim | at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1529` (was `1776`) → `cryptonote_basic_impl.cpp` → `rust/shekyl-economics/src/emission.rs:79` (`base_block_reward`; was `:142`) | C | 1 | spec | `config/economics_params.json`; [`ECONOMY_EXPLAINED.md`](../ECONOMY_EXPLAINED.md); 81-vector cross-language KAT | RC-48 ⇒ merged (curve legs split out as RC-169–172 map to F14/F15/F20). **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `rules::miner::F13` (definition, `Emission::derive`; recorded in coverage, off the verdict until F14b's paid reward) |
| CEN-F14 | Weight bound at the reward function: weight > 2·effective-median rejects (`BLOCK_TOO_BIG`); **exactly** 2·median is accepted at zero subsidy — the inclusive bound is a deliberate, recorded divergence from the inherited exclusive bound | emission.rs:150–176; reject surfaces 1776–1780; divergence recorded cryptonote_basic_impl.cpp:122–135 | C | 1 | spec | Stage-1 PR 7; the recorded divergence comment; 81-vector KAT | RC-169 ⇒ merged. The penalty *curve* between median and 2·median is CEN-F14b. Rust (E6 slice 7 row 5, 2026-09-28): `rules/reward.rs` `F14` in `price` — a block over twice the effective median refused at `Locus::Block`; the inclusive bound held live against the C++ daemon (§3.11: a Rust block at the bound accepted, one body over refused) |
| CEN-F14b | The subsidy penalty curve: median soft-raised to the 300 000-byte free zone; weight ≤ median ⇒ full subsidy; median < weight ≤ 2·median ⇒ quadratic penalty `base·(2m−w)·w/m²` in u128 (fail-closed on overflow) — the inherited ArticMine/CryptoNote curve shape, ported to Rust under KAT | emission.rs:150–176 | C | 2 | ratified | `docs/CHANGELOG.md` :1178 (81-vector KAT asserted from both languages); [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q4 (shape derived; identity to shipped formula shown) | Split from CEN-F14 in C1. Survey A claimed the penalty was "examined in the A3 fee round" — **no locatable A3-round record exists** (searched docs/completed/, docs/design/, decision log); the locatable trail is the KAT plus the submit-path fee exam (CEN-M3), so the class is KAT-port, not ratified. §10 R2. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition). Rust (E6 slice 7 row 5, 2026-09-28): `rules/reward.rs` `F14b` in `price` — the penalised reward is the verdict's (`PaidEmission::paid`); a definition row whose overflow arm refuses |
| CEN-F15 | Release-rate multiplier: subsidy scaled by `clamp(tx_count_sum·10⁶/(baseline·blocks), 0.8·10⁶, 1.3·10⁶)/10⁶` — one division, exact window mean (FL-R24) — then capped to remaining supply (saturating; defends uint64 underflow past the cap) | cryptonote_basic_impl.cpp (`get_block_reward` 6-arg shim); rust/shekyl-economics/src/release.rs; rust/shekyl-economics/src/volume.rs (`TxVolume::ratio_scaled`) | C | 1 | spec | `config/economics_params.json` (`shekyl_release_min/max`, `shekyl_tx_volume_baseline` 50); [`ECONOMY_EXPLAINED.md`](../ECONOMY_EXPLAINED.md); [`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §11.6 PR A, §11.7 (FL-R24 evidence) | RC-170, RC-171 ⇒ merged. **UPDATE 2026-09-10 (FL-R24, PR A):** operand was `tx_volume_avg·10⁶/baseline` with `tx_volume_avg` the *floored* window mean; the floor was a quantizer on `M_r` (one tick = 1/V) and is removed — mid-curve at mean 40.5 the reward moves 819 200 000 000 → 829 440 000 000 (KAT `fl_r24_exact_window_mean_moves_the_reward_off_the_truncated_value`). Rust: `rules::miner::F15` (definition — `effective_emission` over F20's window; slice 4) |
| CEN-F16 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Emission split: subsidy divides into miner and staker legs (`shekyl-economics::compute_emission_split`, **the one owner** — zero-emission arm, the effective share at the height from CEN-F21's epoch, and the split); the coinbase may pay only the miner leg. *[Amended 2026-09-21 (E6 slice 4 §3.1 S4/S6): the row said "Rust", but the zero arm and the share→split composition lived in the C++ shim `economics.h`, with the three constants marshaled from `cryptonote_config.h`; the shim decided the zero case before Rust ran. All three are the Rust function's now; the shim marshals one call.]* | `validate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1544` (was `1668–1674`); accrual `:5913`; template via `construct_miner_tx`; all through `shekyl::compute_emission_split` (`economics.h`) → `shekyl_compute_emission_split` | C | 1 | spec | [`ARCHIVAL_BUDGET_SCHEDULE.md`](ARCHIVAL_BUDGET_SCHEDULE.md) §2.2 (F-B1c operand discipline); [`CHAIN_RULES_SLICE_4.md`](CHAIN_RULES_SLICE_4.md) §3.1 | RC-49 ⇒ merged. Rust (E6 slice 7 row 5, 2026-09-28): `rules/reward.rs` `F16` in `price` — `PaidEmission::split`, the miner and staker legs; a definition row |
| CEN-F17 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Fee burn split: fees divide into `miner_fee_income` / staker pool / destroyed (`shekyl-economics::compute_fee_burn`, **the one owner** — zero-fee arm, percentage and escalated split; operands: fee sum, the exact volume window, **circulating supply = `coins_generated − total_burned`** (checked; `total_burned > coins_generated` is a store-invariant violation, never a zero), frozen segment count at parent state); the coinbase may pay only `miner_fee_income`. *[Amended 2026-09-21 (E6 slice 4 §3.1 S1/S3/S15): (i) the row said "circulating supply" without its definition, and the C++ defined it at two call sites as `already_generated_coins` — **gross** emission ignoring burn. That is **FL-R16c's ruled definitional defect** (`FEE_LADDER_DERIVATION.md` §8, review round 4, "binds the implementing PR"), rediscovered by the slice-4 sweep as a fresh finding because the ruling's line pins (`:1787`, `:2074`) had drifted to `:1534`, `:1821`. Built by the precursor: the definition is Rust's, derived once from two store facts. (ii) The zero-fee arm and the pct→split composition lived in the C++ shim `economics.h`, deciding the outcome before Rust ran; both are `compute_fee_burn`'s.]* | `validate_miner_transaction` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1551` (was `1675–1681`); accrual `:5916`; template via `construct_miner_tx`; all through `shekyl::compute_fee_burn` (`economics.h`, facts-only marshal) → `shekyl_compute_fee_burn` | C | 1 | spec | `config/economics_params.json` `shekyl_burn_*`; supply definition **RULED** FL-R16c ([`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §8); [`ECONOMY_EXPLAINED.md`](../ECONOMY_EXPLAINED.md); [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.11.1 | RC-50 ⇒ merged. The relay-floor ring and fee estimate still form `C` over the gross operand (no per-height cumulative-burn fact exists) — recorded on FL-R16c for the fee-ladder lane. Rust (E6 slice 7 row 9, 2026-09-29): `rules/reward.rs` `F17` in `price` over `compute_fee_burn` — operands read at parent state (`rules::miner::BurnOperands::read`: `ChainView::total_burned()`, `leaf_count_at` → `frozen_segments_at`, the volume window, `CirculatingSupply::derive` — FL-R16c's definition built); `total_burned > coins_generated` is `Corrupt::BurnExceedsEmission` and the store halts on the register; the verdict's burn matched the C++'s at every captured height (three non-zero) |
| CEN-F18 | The coinbase must pay **exactly** `miner_emission + miner_fee_income` — both overpay and underpay reject | 1794–1803 | C | 1 | spec | economics set above; exact-equality (vs ≤) is part of the split design | RC-47 ⇒ merged. Rust (E6 slice 7 row 9, 2026-09-29): `rules/reward.rs` `F18` in `judge_emission` after `price` — Σ coinbase outputs against `miner_emission + miner_fee_income`, refused at `Locus::Tx { slot: Miner }` in both directions; vacuous at height 0, where the subsidy is configured (CEN-G13); every C++ coinbase on the six captured chains connected under it |
| CEN-F19 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  `frozen_segment_count` (the D2 escalation operand) must be read at parent state: `m_db->height()` must equal the block's height at the read point or the node halts; verify's operand IS the accrual's operand (single-read discipline) | `parent_frozen_segment_count` at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1491`–`:1503` (was `1732–1743`); read once at `:5814` (was `6271`), shared by verify and accrual | C | 1 | spec | [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.12 :2121 (the read-point ruling — the "single asserting reader"; note it is §12.12, not §6.2) | RC-52 ⇒ merged. **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: **by construction** — `validate` runs inside the write transaction over a `ChainView<'id>` that *is* parent state; falsified by the `trybuild` brand programs in `shekyl-chain-rules/tests/trybuild/` (`trybuild:a_verdict_connects_under_the_view_it_was_judged_against_and_no_other`; *records-was:* `compile_fail` doctests on `validate`, `doctest:validate`, until 2026-10-10 — green on E0046 from 2026-09-29, `CHAIN_RULES_CRATE.md` §8.3) |
| CEN-F20 | The volume operand is the exact window `(tx_count_sum, blocks)`: `tx_count_sum` = Σ `tx_hashes.size()` over the prior `min(height, SHEKYL_TX_VOLUME_WINDOW)` (720) blocks, `blocks` that count; height 0 → `(0, 0)`; the pair crosses the FFI undivided and Rust forms `sum/(baseline·blocks)` once (FL-R24) | blockchain.cpp (`get_tx_volume_window`; callers `validate_miner_transaction`, `create_block_template`, fee estimate, accrual); src/shekyl/tx_volume_window.h; rust/shekyl-economics/src/volume.rs | C | 1 | spec | `shekyl-economics` activity spec; [`FEE_LADDER_DERIVATION.md`](FEE_LADDER_DERIVATION.md) §11.6 PR A; window 720 is a consensus-visible constant **not** in `config/` (RC decision-log #10 class) | [m] RC-172 ⇒ minted. **UPDATE 2026-09-10 (FL-R24, PR A):** was "`tx_volume_avg` is the integer mean … `tx_count_sum / blocks`"; the function is renamed `get_tx_volume_window` because it no longer returns a mean, and the C++ side is forbidden to divide the pair (comment at the scan). Rust: `rules::miner::F20` (definition — two `RecordedBlock.cumulative_tx_count` reads, never `W`; a decreasing prefix sum is `Corrupt::TxCountNotMonotone`, slice 4) |
| CEN-F21 | The staker emission share starts at block **1**: the genesis block (height 0) pays no staker share, and the share's decay is measured from block 1 (**RULED 2026-10-08, Rick**). One owner, `shekyl_economics::EMISSION_SPLIT_EPOCH`, closed over by `emission_share`; `emission_share_at` and `compute_emission_split` call that, and neither takes the epoch from a caller | `rust/shekyl-economics/src/emission_share.rs`; the C++ reaches it through `shekyl_compute_emission_split` and `shekyl_emission_share_at` | C | 1 | spec | v3-from-genesis table; economics.h deleted-gate comment (RC-182's evidence) | [m] RC-182 ⇒ minted. Independently ratifiable from "NG from genesis". **Pins re-resolved 2026-09-22 (E6 slice 4 landing; every 4.F pin had drifted from `02c086f4b`).** Rust: `shekyl_economics::EMISSION_SPLIT_EPOCH` is that constant, compile-pinned from `shekyl-chain-rules`, **by construction**, falsifier `the_staker_share_starts_at_block_one` (until 2026-10-08 the epoch was an argument, looked up in the hard-fork table by the C++ and pinned to it by a test that parsed the table's source file) (slice 4 Q5; amended 2026-09-23 — a `RuleSet` field when a schedule step names a different epoch, not before) |

### 4.G Block body (per-tx and block-level, main-chain connect)

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-G1 | No listed tx may already exist in the chain | 5936–5941 (belt: `TX_EXISTS`, CEN-L3) | C | 4 | none | — | RC-18 ⇒ merged. The **miner tx** is not in `tx_hashes` and is not covered here — its only uniqueness gate is the DB write (CEN-L3 note). Duplicate hashes *inside* `tx_hashes` are not uniquely rejected here either; the second insert hits `TX_EXISTS`. Rust (E6 slice 7 row 7, 2026-09-29): `rules/body.rs` `G1`, a `BlockRule` over `ChainView::has_transaction` run **before** the slot loop, refusing at the listed slot — the order is the pin (`cen_g1_refuses_a_relisted_spend_before_i7_can`: a re-listed spend is G1's row, not I7's). **Both arms are G1's** (Q3): *on the chain* through the view, and *earlier in this block* — the same identity listed twice, refused at the second occurrence — so the refusal does not depend on the duplicated class carrying a key image (I7/L1) or an archival key (G7/G9/G10). *Records-was (commit 10's clause as first written, corrected at closeout 2026-09-29):* "the intra-block duplicate is CEN-L1's arm beside it" — L1 also fires on a doubled spend, but G1 refuses it first and on its own predicate |
| CEN-G2 | Every listed tx hash must resolve from the mempool or the block's pool supplement; otherwise record `MISSING_TXS` and do not connect (taken pool txs are returned on any failure). Not a rejection and not a drop | 5992–6028 | C | 4 | none | — | tx content ↔ hash agreement is established here by lookup-under-computed-hash; the DB layer trusts it (§6, CEN-L4). Outcome byte, not the inherited bool, as of the PWD-B7 block twin. Rust (E6 slice 7 row 6, 2026-09-29): `rules/body.rs` `G2` in `form` — the Rust has no pool to resolve from (the bodies arrive with the block), so hash ↔ body agreement is judged before any body is read *as* its declared hash: list length at `Locus::Block`, the first mismatching index at `Locus::Tx { slot: Listed(i) }`, a refusal rather than the C++'s outcome byte |
| CEN-G3 | Pool-supplement txs must pass the full non-input consensus set before the block may connect | 5860 (main) / 2380 (alt) | C | 4 | none | — | the NIC set itself is CEN-H*. Rust: **by construction** — `validate` runs `tx_form` on every listed body whatever door the ingest brought it through; no pool path, no verified set (falsifier `h4_a_listed_transaction_with_no_inputs_is_refused`, through `validate`; E6 slice 7 row 8) |
| CEN-G4 | Every listed tx must pass `check_tx_inputs` at connect; failure marks the block invalid and rejects it. FCMP++ txs that verified at pool admission skip only the FCMP proof re-verify (structural checks re-run) | 6036–6064 | C | 1 | spec | skip placement: [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §71–§72.1 (`hop` is pool-admission-side verification; moving it re-derives the embargo) | cache: CEN-M8. Rust: **by construction** — `tx_against` on every slot, unconditionally; the M8 skip is a *cost* behaviour (a proof re-verified over identical bytes has the same verdict), recorded so no cache is built to match it (`CHAIN_RULES_SLICE_7.md` §3.2; falsifier `i7_at_a_listed_slot_the_refusal_names_the_slot`) |
| CEN-G5 | When syncing pruned blocks, the block weight must be available from the compiled hash-check table | 6073–6081 | C | 4 | none | — | Rust: **by construction** on `shekyl_wire::Transaction`, the full form — a storage-pruned spend is refused by `tx_form` at both sites before any block rule sums a weight, on **H18** (the balance whose pseudo-outs went with the prunable region; measured, `CHAIN_RULES_SLICE_7.md` §3.3; falsifier `g5_the_storage_pruned_spend_is_refused_before_any_block_rule_sees_it`) |
| CEN-G6 | Weight-limit frozen bounds: long-term window 100 000 blocks; short-term surge factor **ratified S = 2** (Q3 re-signed 2026-11-28 as an Assumption: the integer below the conservative `surge_max` at the deepest legal tree, depth 14, 2.02, from the floor sweep of CEN-I4's shapes, `gap7_block_verify_pi4_rust_20261128T062911Z.txt`; lowering S tightens the early-chain bound, so Q2 is not reopened — one generated key, `block_weight_short_term_surge_factor`, read by both languages; the register's DIVERGENT rows were re-reviewed and PROMOTED 2026-09-28, E6 slice 7 §3.8. *Records-was:* the shipped C++ constant was the refuted ×50) | 6580, 6593; constants cryptonote_config.h | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §10 :803 (block-level bounds table — a freeze, not a derivation); [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q2 (window) + Q3 (surge struck) | Demoted from CEN's bucket 2 under the §2 bar: the freeze record exists; no examination of the ×50 or the window value does. §10 R2. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition). **This row's ×50 surge factor is the value Q3 STRUCK — refuted by the GAP-7 floor measurement, re-derived and SIGNED at ×3 (d24 denomination, 2026-11-08), re-signed ×2 on 2026-11-28 at the deepest legal tree (depth 14); the 100 000 window is ratified, the ×50 is not ratified-as-was, it is REPLACED**. Rust (E6 slice 7 row 4, 2026-09-27): `rules/block_weight.rs` `EffectiveMedian::derive` over `ChainView::weights_window` — the two windows are one generated key each in `consensus_constants.json` (Q6); falsified by the ingest's weights oracle at 2 408 / 2 408 heights over six captured chains |
| CEN-G6b | Weight-limit remainder: effective median = clamp(short-term median, long-term effective median, S×long-term) with **ratified S = 2** (Q3 re-signed 2026-11-28 at the deepest legal tree; register PROMOTED 2026-09-28 — *records-was:* shipped 50, divergent until the port), floored at the parameter set's zone (shipped 300 000; `medians_from` reads `EconomicParams`, 2026-10-22). **Q1 leg 1 (the zone's transaction-capacity leg) OPEN at EUP-5 G.** **limit = 2 × median**; long-term weight = weight clamped to [median·10/17, median·1.7]. `get_min_block_weight()` returns the V5 zone (300 000) | 6440, 6568–6607, 6548–6566, 1809–1870; at `ac3836de90` `src/cryptonote_basic/cryptonote_basic_impl.cpp` (line 81) | C | 2 | ratified | —; [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q1 (zone; GAP-7 discharged on the floor) + Q2 (clamps) | RC-133, RC-181 ⇒ merged. The V5 reward-zone value's arbitration was explicitly punted "to the economics doc" (`GENESIS_TX_WIRE_FORMAT.md` :806–811, the "fossil flag") and never landed anywhere — no economics doc, decision-log entry, or (pre-#584) FOLLOWUPS row received it; 300 000 is consumed as given at [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) :130 and decision log :4686. The 1.7× clamps ride along unexamined. FOLLOWUPS row (owner: this doc). §10 R2. The reward-side 2·median rejection is CEN-F14. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition). Rust (E6 slice 7 row 4, 2026-09-27): `rules/block_weight.rs` `EffectiveMedian::derive` (the clamp, the V5 floor) and `Weights::derive` (weight; long-term weight clamped to `[LTEM·10/17, LTEM·1.7]`) — the values the store records are the verdict's, not composed twice (Q5) |
| CEN-G7 | **Deleted (2026-11-10, the switch's C7, `SO-D12` 4b).** Was: No two serve-credit vins in one block may carry the same (P, shard, E) — checked across txs against the `ArchivalPairEpochKey` byte encoding. No input carries a serve credit, so no block can repeat one. One bundle per `h` is CEN-J29's (strictly ascending `h`) and CEN-J31's (one per `h`, in its window) | deleted (`rules::body::G7`, `ArchivalKey::ServeCredit`, `BlockArchivalKeys`'s serve-credit set) | C | 3 | — | [`ARCHIVAL_SERVE_CREDIT_EQUIVALENCE_AUDIT.md`](../completed/ARCHIVAL_SERVE_CREDIT_EQUIVALENCE_AUDIT.md) D-SC-C; PC-D4 non-widening rationale at the site | Was bucket 1 / class spec. The census amendment and the registry deletion are one change (CEN-B4 is the precedent). |
| CEN-G8 | **Retired (C2-R1a, ratified 2026-09-02 — the first retired bucket-1 row).** Was: under the compiled-hash fast path, a debit-side bond post (bond_debit > 0) had to authorize against the record's committed `bond_spend_pk` (the GF-1 theft-shaped belt). Jobs enumerated and covered: the belt existed only because CEN-E3 skipped per-tx verify; with the fast path deleted, `check_archival_bond_post_input` (the primary pin, CEN-J13) is unconditional at block connect | deleted with its selector (`fast_check`); `check_debit_auth_single_source.sh` updated to three required sites | C | 3 | — | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §3.1; GF-1: [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §9.6; [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.5 step 5 | belt's one job subsumed by the now-unconditional primary |
| CEN-G9 | No two emission claims in one block may name the same (P, E) pair (Rust `shekyl_emission_block_claims_unique` over 40-byte P‖epoch_le entries) | 6210–6252 | C | 1 | spec | [`REWARD_EMISSION_E3_GATING_ROUND.md`](../completed/REWARD_EMISSION_E3_GATING_ROUND.md) §6.2 layer 2 | RC-130 ⇒ merged. Serve-credit + Unbond same-P same-block deliberately NOT rejected (ratified 2026-07-12, site comment 6147–6152). Rust (E6 slice 7 row 7, 2026-09-29): `rules/body.rs` `G9` over `ArchivalKey`'s `(P, E)`, beside G7 |
| CEN-G10 | At most one bond post per P per block (Rust `shekyl_archival_retention::bond_post_block_unique`, judged by `rules/body.rs` `G10`; the FFI export the C++ called is deleted, `DEL-008`) | 6253–6261 | C | 1 | spec | [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.5 | RC-123 ⇒ merged. Rust (E6 slice 7 row 7, 2026-09-29): `rules/body.rs` `G10` over `ArchivalKey`'s `P`, beside G7 |
| CEN-G11 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Per non-genesis block, staker inflow (staker emission leg + staker fee-pool share) is accrued to `archival_budget_accrual`, and the destroyed fee share is burn-recorded; operands are exactly `validate_miner_transaction`'s — `compute_emission_split(base_reward, height)` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/cryptonote_core/blockchain.cpp`; the epoch is `EMISSION_SPLIT_EPOCH`, not an argument) and `compute_fee_burn(fee_summary, tx_volume_avg, already_generated_coins, frozen_segment_count)` :6350; **neither takes a version** | 6282–6356, 6447–6460; tripwire `scripts/ci/check_archival_reward_gates.sh` | C | 1 | spec | [`ARCHIVAL_BUDGET_SCHEDULE.md`](ARCHIVAL_BUDGET_SCHEDULE.md) §2.2 (F-B1a/c; tripwire records F-B1b as RETIRED) | RC-131, RC-132 ⇒ merged. Consensus state write, not a check. The comment at :6293–6306 still narrates the retired `bl.major_version` operand — stale, contradicted by the calls below it (§7). Rust (E6 slice 7 row 9, 2026-09-29): `rules/reward.rs` `G11` in `price` — the accrual (`staker_emission + staker_pool_amount`) and the burn (the destroyed share) are `PaidEmission::{accrual, burned}` on the verdict, which `connect` writes; the operands are `price`'s own (`compute_emission_split`, `compute_fee_burn`), no version; the tripwire stays for the C++ until cutover |
| CEN-G12 | `already_generated_coins` advances by the full subsidy, clamped at `MONEY_SUPPLY` (single Rust entry point `shekyl_advance_already_generated`; the former two hand-written C++ copies were deleted as a drift pair) | 6374; alt bookkeeping 2303 | C | 1 | spec | site comment 6364–6373; `consensus_constants.json` division-one-site note | RC-51 ⇒ merged. Alt bookkeeping advances by coinbase-paid, not subsidy — CEN-K8. Rust (E6 slice 7 row 5, 2026-09-28): `rules/reward.rs` `G12` in `price` — `PaidEmission::coins_generated`, the parent's advanced by the paid reward; the ingest's emission oracle holds it against the C++ accumulator at 2 408 / 2 408 heights |
| CEN-G13 | Genesis (height 0) has no staker accrual: its emission is the configured blob, paid whole by the coinbase | 6337–6343 | C | 1 | spec | site comment; genesis docs (CEN-F11) | Rust (E6 slice 7 row 9, 2026-09-29): `rules/reward.rs` `G13` — `price`'s height-0 arm: a configured subsidy, no staker leg, no accrual; the producer side is `shekyl-block-template`'s genesis arm paying the priced reward whole (the miner-leg defect commit 5 found, closed here) |

### 4.H Transaction: non-input consensus, semantics, outputs

at `c72048125560c11112daaf464a6acfa65cc3e1da` All rows here are enforced at **both** pool admission (`ver_non_input_consensus` from at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/cryptonote_core/tx_pool.cpp`) and block connect (pool-supplement verify, CEN-G3) — one rule, two sites — except where noted.

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-H1 | Serialized tx size ≤ `CRYPTONOTE_MAX_TX_SIZE` (1 000 000 bytes) | tx_verification_utils.cpp:66; cryptonote_core.cpp:711; cryptonote_basic_impl.cpp:88–90 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §10 :790 (frozen limit); [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q6 (parse-bound job stated) | RC-53 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar: frozen, never derived. Constant hand-maintained (cryptonote_config.h:42), not `config/`. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition) |
| CEN-H2 | at `31a9d3a3039f8b9cdd62fe0b09bf09db47810bd9` Tx version must be exactly `CURRENT_TRANSACTION_VERSION` (3), re-enforced at CEN-I3. The two comparisons stay until they collapse (`docs/FOLLOWUPS.md`) | `tx_verification_utils.cpp:56` at the row's pin (deleted with the C++ chain in DRS-X; the Rust owner is the wire parser — `shekyl-wire` `transaction.rs` refuses `version != TX_VERSION` on read) | C | 2 | ratified | rule 60 v3-from-genesis; [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) :491, Q12 ruling :654–655 (deliberate keep; V4 = future lattice-only) | RC-68 ⇒ merged. The HF-dispatched 1..1/2..2 arms are deleted. Both locals are `CURRENT_TRANSACTION_VERSION` until the comparisons collapse (FOLLOWUPS) |
| CEN-H3 | Tx weight ≤ half the minimum block weight minus the derived coinbase reserve (= 148 614 at the inherited 300 000 B zone; reserve 1 386; **Q7 reopen CLOSED 2026-10-22**) | tx_verification_utils.cpp:82, 203–210 | C | 2 | ratified | [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row N3 :1271 — examined on the **submit path** only; [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q7 (formula + both paths on record) | RC-69 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar; the block-connect side of the same limit was never separately examined, and the limit formula is inherited scaling. §10 R2. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition) |
| CEN-H4 | Non-coinbase tx must have ≥ 1 input | cryptonote_core.cpp:757–763 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 4 | none | — | RC-57 ⇒ merged |
| CEN-H5 | Input-variant whitelist: `txin_gen` forbidden outside coinbase; only `txin_to_key` and the two archival variants (`bond_post`, `reward_emission`) are accepted; input tag `0x02` is unassigned and does not parse; `txin_to_script`/`txin_to_scripthash` rejected everywhere (incl. the double-spend visitor and the DB whitelist) | cryptonote_format_utils.cpp:513–574 (`check_inputs_types_supported` :490); blockchain.cpp:3379–3384 (classification), 3539–3544 (the non-FCMP reject); blockchain_db.cpp:398–402 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | archival vin taxonomy: [`REWARD_EMISSION_E3_GATING_ROUND.md`](../completed/REWARD_EMISSION_E3_GATING_ROUND.md) Q3/Q11; rule 60 "Accepted transaction types" | RC-58, RC-59 ⇒ merged. **Promoted from CEN's bucket 4**: the whitelist is the E3-ruled vin taxonomy (RC's reading, evidence located). The script-variant *type fossils* remain rule-60 deletion residue — §10 R5, and the double-spend visitor joins them. **P0f correction (2026-09-03):** the visitor cited here is **dead** (only call commented out at at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:6106` — as this census's own §5 item 3 and CEN-L1's row already record) and its body accepts `txin_gen`; live enforcement is site 1 (relay admission + pool-supplement connect via `ver_non_input_consensus`), `check_tx_inputs`' typed dispatch at connect, and the DB backstop for script variants — CSR §5.4.1 CEN-H5 carries the corrected walk **Amended 2026-11-10 (the switch's C7, `SO-D12` 4b):** the serve-credit response left the input set; a `0x02` input fails the parse, which is CEN-G2's at assembly and at body binding. |
| CEN-H6 | Archival vin mixing: ≤ 1 bond post; ≤ 1 emission; emission and bond-post never co-reside; key-imaged `txin_to_key` are the only permitted co-residents of a bond post or emission (single-sourced in `classify_archival_tx`) | cryptonote_format_utils.cpp:542–573; cryptonote_basic.h:353 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | E3 §2.1 (Q3 arity), §2.2 (Q11 mixing), §9.5 item 4 | RC-60, RC-61 ⇒ merged **Amended 2026-11-10 (the switch's C7, `SO-D12` 4b):** the serve-credit clause left with the input. |
| CEN-H7 | Every output must yield a canonical, prime-order, non-identity output key (Rust batch `shekyl_check_output_keys`) | cryptonote_format_utils.cpp:577–606 (`check_outs_valid` :554); via cryptonote_core.cpp:773 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3; output-point validity ratified 2026-07-22 (:404–408) | RC-62 ⇒ merged. Stricter than the inherited `check_key` |
| CEN-H8 | For v>1: `outPk` count == vout count (re-checked locally by the mask gate, and at parse/expand) | cryptonote_core.cpp:780–789; blockchain.cpp:3962 (emission arm); cryptonote_format_utils.cpp:137–140 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 4 | none | — | RC-55, RC-63 ⇒ merged |
| CEN-H9 | Output amounts must not overflow on summation; input-side sum covers only `txin_to_key.amount` — archival vins exempt (their value is CT-side/opaque) | cryptonote_core.cpp:808–814; cryptonote_format_utils.cpp:609–660 (`check_money_overflow` :593, `check_outs_overflow` :623) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 4 | none | — | RC-64 ⇒ merged. Amounts on `txin_to_key` are 0 under CT; a leftover overflow belt |
| CEN-H10 | No key image may repeat within one tx (archival vins skipped — no key image) | cryptonote_core.cpp:819 (`check_tx_inputs_keyimages_diff` :913–942) | C | 4 | none | — | RC-65 ⇒ merged with a recorded judgment disagreement: RC read this bucket 1 (FCMP nullifier uniqueness); the *requirement* is independently guaranteed by the ratified CEN-I5 (strictly-descending order forbids duplicates), and this site is the inherited belt — the I-family round that rules I5 sweeps it |
| CEN-H11 | Key images must be in the prime-order subgroup and not the identity (`ki ≠ identity`, `order·ki == identity`) | cryptonote_core.cpp:835 (`check_tx_inputs_keyimages_domain` :963–980) | C | 4 | examined-disposition | [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row M8 :1289 (thin-port ⚠, pinned vectors) — submit-path exam, not a ratification. The *output-point* torsion posture is ratified ([`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) :363 CT points, :404–408 output points; [`CT2_DRAIN_ORDER.md`](CT2_DRAIN_ORDER.md) :184) but those rulings cover outputs, not the KI domain check | RC-67 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar. §10 R6; couples to the open FCMP y-normalization question (§3.4) |
| CEN-H12 | Every output must be `txout_to_tagged_key` (view tag required; sole output type from genesis) | cryptonote_format_utils.cpp:717–747 (`check_output_types`); sites cryptonote_core.cpp:843, blockchain.cpp:3317, 1443 (miner) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.2 :308–309 ("`view_tag` becomes mandatory"; "The **sole** genesis output type"); [`FA-6_VIEW_TAG_ML_KEM.md`](FA-6_VIEW_TAG_ML_KEM.md) (S1–S9 closed: S1–S4/S6–S9 signed 2026-06-02, S5 ratified same date); DSV matrix M9/O5 | RC-78 ⇒ merged. Dead `hf > / < VIEW_TAGS` grace arms (cryptonote_format_utils.cpp:985–1001) are rule-60 deletion residue (RC-167 ⇒ merged here). The ML-KEM tag *derivation* is FA-6's wallet-side surface |
| CEN-H13 | Non-coinbase tx version < 3 rejected at output check (dup of CEN-H2, third site) | blockchain.cpp:3272–3277 (`check_tx_outputs` :3268) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 2 | ratified | as CEN-H2 | RC-73 ⇒ merged |
| CEN-H14 | All vout amounts must be 0 (confidential) — except a well-formed archival **emission** tx, whose non-zero ("loud") vouts are the reward commit set | blockchain.cpp:3286–3298 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | zero-amount base: [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §9.6 :769; loud-emission exemption: [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §5.5 :494–503 ("emission mint is not confidential") — NOT `REWARD_EMISSION_VIN_PLAN.md` §4 (PR sequencing; the in-code pointer is broken, §7) | RC-74 ⇒ merged. Uses `classify_archival_tx`, not a bare vin count |
| CEN-H15 | CT type must be `CTTypeNull` or `CTTypeFcmpPlusPlusPqc`; anything else rejected (again in the batch verifier; `CTTypeNull` re-rejected for non-coinbase at input check) | blockchain.cpp:3300–3306; tx_verification_utils.cpp:221–239 (`case CTTypeNull` :223, unconditional); blockchain.cpp:3550–3554 (`case CTTypeNull`, unconditional — the `m_nettype != FAKECHAIN` gate at :3396–3402 is CEN-I2's earlier refusal, and the `else` at :3539–3544 closes it for `Null` on Fakechain too) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 2 | ratified | rule 60 ("Accepted transaction types … Anything else is a consensus error") | RC-75, RC-70 (type half) ⇒ merged. **E6 slice 5 Q9 (RULED 2026-09-23): the Rust rule (at `4dc5194de`, the slice-5 merge that landed the file — the row's `d8ebfd18c` era predates it: `rust/shekyl-chain-rules/src/rules/tx.rs` `H15`) is unconditional. A same-day DIVERGENT grading was REFUTED at `d8ebfd18c`:** the `m_nettype != FAKECHAIN` gate at at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:3396–3402` is CEN-I2's earlier refusal, not this row's; this row's pinned site `ver_non_input_consensus` (`tx_verification_utils.cpp:223`) and `check_tx_inputs`'s `switch` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:3550–3554`) refuse `CTTypeNull` for a non-coinbase **unconditionally**, and the `else` at `:3539–3544` refuses a `Null` spend on Fakechain before either. Rust and C++ agree on every nettype — CSR-3a `CHECKED-CONFORMANT` (the gate was read, the belt below it was not; rule 16's corollary). The Fakechain gate itself is still rule 171's prohibition verbatim, owned by CEN-I2/I3/I4 ("FAKECHAIN exempt"), and TXE-Q1's builder deletion is what removes its reason to exist. The type-set half holds `by_construction` on `shekyl_wire::Ct` |
| CEN-H16 | `unlock_time` must be < `CRYPTONOTE_MAX_BLOCK_HEIGHT_SENTINEL` (500 000 000): timestamp-based unlocks are consensus-rejected; height form otherwise unconstrained for non-coinbase | blockchain.cpp:3308–3313 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) :888–891 (ratified creation cut); Decision 13 (`docs/CHANGELOG.md` :26409–26411); decision-log :4325–4327 (height-not-manipulable-time rationale) | RC-77 ⇒ merged. The unlock_time triple-divergence (consensus-legal / relay-illegal CEN-M5 / tree-inert CEN-L12) is a §6 finding |
| CEN-H17 | Output commitment masks (all txs): canonical prime-order, non-trivial; coinbase additionally ≠ `zeroCommit(amount)` | blockchain.cpp:3215–3266 (`check_commitment_mask_valid`; sites 3325, 1458 miner) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3; Rust `shekyl-ct-balance` | RC-79 ⇒ merged |
| CEN-H18 | CT cleartext balance: `sum(pseudoOuts) = sum(outPk masks) + fee·H`, canonical points, verified in Rust (`shekyl_verify_ct_balance`), single-sourced with the builder | at `ac3836de90` `src/fcmp/ct_semantics.cpp` (lines 160–186) (`verCtSemanticsSimple`; `shekyl_verify_ct_balance` :176) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.3; site comment | RC-70 (balance half) ⇒ merged |
| CEN-H19 | Bulletproof+ layout must be canonical (`nbp == 1`, length exact by `nout`, `L.size() ≥ 6`, max amounts ≥ vout count, V reconstructed as `mask·INV_EIGHT`) and the aggregate range proof must verify (batched across the block's txs) | ct_semantics.cpp:187–194 (`verBulletproofPlus` over the batch), 230–235 (the archival helper's layout check); ct_types.cpp:240 (`is_canonical_bulletproof_plus_layout`); src/fcmp/bulletproofs_plus.cc; expand-time structural half cryptonote_format_utils.cpp:170–192 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 4 | none | layout bound frozen: [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §10 (canonical-form corollary rows) | RC-56, RC-97, RC-70 (BP+ half) ⇒ merged. The verifier is the largest inherited-crypto implementation still on the acceptance path; [`CPP_INHERITANCE_INVENTORY.md`](../CPP_INHERITANCE_INVENTORY.md) :190 carries only a **tentative categorization pending re-verification** — no disposition. Serve-credit exempt (RF-D9). §10 R6. **Rust site (`implemented`, 2026-10-15):** the layout half is `rules::tx::H19` in `tx_form`, unrecorded; the verification half is `validate`'s block fold, landed at `7452a6ed5` in `shekyl-chain-rules/src/rules/range_proof.rs`: every listed proof in one `shekyl_bulletproofs::verify_batch` whose weights are derived from the batch (ruling R3), the row recorded once the batch decides, a failed batch re-verified proof by proof to name the transaction ([`CHAIN_RULES_CRATE.md`](CHAIN_RULES_CRATE.md) §4.6). The submit engine verifies a batch of one through the same body |
| CEN-H20 | **Deleted (2026-11-10, the switch's C7, `SO-D12` 4b).** Was: Serve-credit-only tx CT shape: no `pqc_auths`, no vouts, zero fee, no outPk/BP+/proof/pseudoOuts, type `CTTypeFcmpPlusPlusPqc`, the `RF-D1` prunable region present (a body without it fails the parse; its pass records are CEN-J2's), and the fee-only balance `sum(masks) + fee·H = identity` holds vacuously. No transaction has the serve-credit-only shape: input tag `0x02` is unassigned and does not parse (CEN-G2 at assembly and at body binding). The wire's no-prunable arm is CEN-H21's on the one value that reaches it, a storage-pruned bond post | deleted (`rules::tx::H20`, `TxClass::ServeCreditOnly`) | C | 3 | — | gate-2 §5 ([`ARCHIVAL_RETENTION_GATE2.md`](../completed/ARCHIVAL_RETENTION_GATE2.md)); [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md) | Was bucket 1 / class spec. The census amendment and the registry deletion are one change (CEN-B4 is the precedent). |
| CEN-H21 | Bond-post tx CT shape: `pqc_auths` == vin count, ≥ 1 spend (funding) input, pseudoOuts == spend count, non-empty FCMP++ proof, CT balance with (credit, debit) = (`bond_credit`, `bond_debit`); funding inputs: empty offsets, unspent KIs, FCMP++ over the spend subset (same ref-age/depth as CEN-I10–I15) | tx_verification_utils.cpp:132–148; ct_semantics.cpp:269–290 (`verCtSemanticsBondPost`; shared tail :221–267); funding blockchain.cpp:3465–3485, 3670–3797 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) | RC-119, RC-120 ⇒ merged. The funding-floor C++ copy is disclosed as pending a Rust single-source (:3772–3779). **Found 2026-10-06 (`CHAIN_RULES_SLICE_8.md` §5 row 9, at CEN-J21's commit): the funding clause's reference/proof half has no Rust rule.** The C++ bond arm judges the funding spends' reference (`:3871`), window (`:3880`/`:3887`), root at the reference (`:3744`), declared depth (`:3745–3748`), non-empty proof (`:3752`), PQC key scalars (`:3769`) and `shekyl_fcmp_verify` (`:3780`); the Rust `judge_reference` (`tx_against::proof_reference`) runs for `TxClass::Spend` and `Emission` only, so a bond post's funding spends reach the Rust validator with their reference and FCMP++ proof unjudged — CEN-I10–I13/I15 record vacuous on the `BondPost` class. Not patched at the row: it is the third class of the held I13/I15 Spend-class flip (the FOLLOWUPS I13/I15 rows; the fixtures that post bonds carry filler proofs, the same cascade), decided with that ruling. **RULED 2026-10-07: its own 4.J bond-post row** — not folded into I10–I15, not an H21 split; minted in the flip PR's first commit beside J21/J26, H21 keeping shape-and-balance, `judge_reference` gating on which inputs are `ToKey` and recording the row by class (the FOLLOWUPS I15 row). **Landed 2026-10-08 as CEN-J27** (`CHAIN_RULES_SLICE_6.md` §5 row 6): the `BondPost` arm of `judge_reference` runs the funding half; this row is shape-and-balance only. The row was minted in the PR's **last** code commit (`33c9703f1e`), with its rule, not its first — **accepted on review (2026-10-08) as satisfying the ruling's intent, not as a deviation to forgive:** born with its implementation is the CEN-I19/I20/L16 shape, and a row written before its rule would have sat `pending` through twelve commits and tripped the register gate for nothing. It is not precedent for minting rows late: born-with-implementation is one commit; born-after-implementation is a different thing. The "unjudged" finding above is records-was |
| CEN-H22 | Emission tx CT shape: reward total = checked sum of vout amounts, must be > 0; proof presence ⇔ fee inputs present; pseudoOuts == fee-input count; balance `sum(pseudoOuts) + total_reward·H = sum(masks) + fee·H` (mint rides the debit slot) | tx_verification_utils.cpp:149–181; ct_semantics.cpp:292–324 (`verCtSemanticsEmission`) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 1 | spec | E3 §2.2 (`verCtSemanticsEmission` KATs); [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) :1445 row EV4 | RC-127 ⇒ merged. Rust checked-sum shared with CEN-J24 |
| CEN-H23 | A tx must deserialize via `binary_archive` and `expand_transaction_1` must succeed; failure rejects | cryptonote_format_utils.cpp:178–200 (`parse_and_validate_tx_from_blob`), 202–209 (`…_base_from_blob`), 109–196 (`expand_transaction_1`) (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 4 | none | — | [m] RC-54 ⇒ minted. Wire-format boundary twin of CEN-A6; the format itself is [`BLOCK_TX_WIRE_FORMAT_PORT.md`](BLOCK_TX_WIRE_FORMAT_PORT.md)'s subject |
| CEN-H24 | Ring-members residue check: for each `txin_to_key`, no relative `key_offset` after the first may be 0 ("duplicate ring members"); archival vins skipped; the unused `hf_version` parameter is ring-era residue | cryptonote_core.cpp:945–961 (`check_tx_inputs_ring_members_diff`); semantic caller :827 (re-pinned at `d8ebfd18c`, E6 slice 5 row 9) | C | 3 | — | rule 60 **names mixin enforcement** in its deleted-from-construction list; FCMP++ requires empty `key_offsets` (CEN-I6), so this can only fire before CEN-I6 rejects the same tx | [m] RC-66 ⇒ minted at RC's bucket: a live-but-redundant mixin-era check with a named deletion disposition. §10 R5 executes. **Falsifier (E6 slice 5 Q7, amended 2026-09-23):** `h24_cannot_fire_on_an_input_i6_admits` (at `4dc5194de`, the slice-5 merge that landed the file: `rust/shekyl-chain-rules/src/rules/tx_tests.rs`) — the residue predicate is vacuous on the empty offset list and fires on a zero relative offset, and `tx_form` still accepts that fixture. The acceptance is the gap; the `expect` fails on its own the day a row refuses it. Bucket 3 keeps this row out of the registry and every count; that test and this cell are the only two things that index it |

### 4.I Transaction inputs — the FCMP++ spend path

at `c72048125560c11112daaf464a6acfa65cc3e1da` Enforced at pool admission (at `c72048125560c11112daaf464a6acfa65cc3e1da` `tx_pool.cpp:304` → `Blockchain::check_tx_inputs`) and at block connect (CEN-G4) — two sites per row unless noted.

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-I1 | Non-coinbase v≥2 txs must have ≥ 2 outputs | 3466–3474 | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) :167 (oracle pass 2026-06-21: "earlier 'exactly one' was over-strict"), §2.5 :469; [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row K1 :1321 | RC-72 ⇒ merged (RC labelled its keep-rationale "oracle fidelity — weak 2"; the located oracle-pass record clears the §2 bar) **Amended 2026-11-10 (the switch's C7, `SO-D12` 4b):** the serve-credit exemption left with the input. |
| CEN-I2 | Non-coinbase txs must be `CTTypeFcmpPlusPlusPqc` (ring-based inputs unrepresentable; non-FCMP/non-archival classified txs reject). **Not FAKECHAIN-exempt** — corrected 2026-09-26 (E6 slice 6 §3.4, read at `4dc5194de`): the gate at the carve-out only chooses *which* refusal fires; the `else` beneath it refuses a non-FCMP transaction on every nettype, so behaviour does not vary. The cell read "the FAKECHAIN carve-out at 3476 exempts this row **and** CEN-I3/I4"; of the three, only I4's behaviour varies by nettype (see its cell) — the guard variant of rule 16's corollary, a conditional check read as evidence of conditional behaviour | 3476–3483, 3615–3620 | C | 2 | ratified | rule 60; [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) | RC-76, RC-86 ⇒ merged |
| CEN-I3 | Tx version exactly 3 (min == max == 3, hardcoded independently of the HF dispatch). **Not FAKECHAIN-exempt** — corrected 2026-09-26 (E6 slice 6 §3.4): `ver_non_input_consensus` bounds the version unconditionally at both of its sites; the cell read "FAKECHAIN exempt" | 3493–3506 | C | 2 | ratified | as CEN-H2 (Q12) | RC-82 ⇒ merged. Drift pair with CEN-H2's table form — FOLLOWUPS row repointed here |
| CEN-I4 | ≤ `MAX_FCMP_INPUTS` inputs, `derive_input_cap()` (ICD-R1) — the cap covers total `vin.size()`, not just the key-image subset. **C++: FAKECHAIN exempt** (the check sits inside `if (m_nettype != FAKECHAIN)`); **Rust: unconditional** (`rules/tx_inputs.rs::I4`, E6 slice 6 commit 2, rule 171) — the one deliberate nettype divergence on the transaction path, graded DIVERGENT in `CONSENSUS_STORE_RECONCILIATION.md` with identity-on-Fakechain as the failure. The cap is derived (`derive_input_cap`, ICD-R1, ruled 2026-11-22): the most inputs the weight limit admits at the lightest legal shape, over every legal depth, checked before CEN-H3 (ICD-R11). *Records-was:* an inherited cap of 8, RingCT's *"bounds proof generation time and tx size"*, measured 2026-09-24 as binding by about 2.75× against the weight limit's 22 (`CHAIN_RULES_SLICE_6.md` §5.4) | `check_tx_inputs`, the `FCMP_MAX_INPUTS_PER_TX` compare inside the FAKECHAIN gate (was `3485–3491` at the P0f pin; the function anchor is the durable cite); at `ac3836de90` `cryptonote_config.h` `FCMP_MAX_INPUTS_PER_TX` (`:312` at `dev@a1159f1a2`, 2026-09-24; `:313` one rebase earlier, `:311` at P0f — the symbol is the cite) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §10 :788 (frozen), :165 (cap widened in the oracle pass); [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) :1155; embargo coupling [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) | RC-81 ⇒ merged. Hand-maintained constant, not `config/` |
| CEN-I5 | `txin_to_key` key images must be strictly **descending** by `memcmp` — one rule, two guarantees: rejects unsorted AND in-tx-duplicate key images; no-key-image archival vins exempt | 3509–3530 | C | 2 | ratified | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §12 :871 (strictly descending); the examination found and fixed a reversed-direction consensus bug against the oracle (:162–163); DSV matrix K2 :1322 | RC-83 ⇒ merged. Overlaps CEN-H10 for the duplicate half |
| CEN-I6 | `key_offsets` must be empty on every `txin_to_key` (no ring offsets exist under FCMP++) | 3599–3605 (also 3552, 3576 on archival co-resident spends) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 3a; rule 60 (decoy path deleted) | RC-84 ⇒ merged |
| CEN-I7 | No input's key image may already be spent on-chain (per-input DB lookup — the chain-wide half; the **intra-block** half, one image twice among a block's own inputs, is CEN-L1's, the validator's, C2-R8 Q6). *Corrected 2026-09-26 (E6 slice 6 commit 10): this cell read "the storage layer independently re-enforces at connect (CEN-L1)" — a belt named as a validator row's enforcement. The store's `spent_keys` set-ness is SI-1, a belt whose breach is a fault, never a verdict; naming it as L1's enforcement is how L1 went unbuilt while three documents agreed, and a block spending one image twice across two listed transactions passed `validate` into a fatal store halt (`CHAIN_RULES_SLICE_6.md` §5 row 4 (a)). Rust: I7 at `rules/tx_against.rs` via `ChainView::has_key_image`, L1 a `BlockRule` beside it, both E6 slice 6 commit 4* | 3607–3612 (also 3558, 3582) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 0 | RC-85 ⇒ merged. Inverse spot-check row. Pool twin is CEN-M6 |
| CEN-I8 | `pqc_auths` count == vin count | 3636–3643, 3656–3664 | C | 1 | spec | [`POST_QUANTUM_CRYPTOGRAPHY.md`](../POST_QUANTUM_CRYPTOGRAPHY.md); [`FCMP_SPEND_SIGNING_PREIMAGE.md`](FCMP_SPEND_SIGNING_PREIMAGE.md); gate-2 (vin-borne serve-credit signature) | RC-87, RC-100 (count half) ⇒ merged **Amended 2026-11-10 (the switch's C7, `SO-D12` 4b):** the serve-credit exception left with the input. |
| CEN-I9 | `pseudoOuts` count == input count (regular spend; archival shapes use their spend-subset counts, CEN-H21/H22) | 3645–3654 | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) | RC-88 ⇒ merged |
| CEN-I10 | `referenceBlock` must be an existing main-chain block | 4191–4198 | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 1a | RC-89 ⇒ merged |
| CEN-I11 | `referenceBlock` age window: ≥ `FCMP_REFERENCE_BLOCK_MIN_AGE` (5) and ≤ `FCMP_REFERENCE_BLOCK_MAX_AGE` (100) blocks old | 4200–4220 | C | 1 | spec | `config/consensus_constants.json`; [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 1 (MIN_AGE=5 reorg-margin rationale); value pin = Decision 14 (`docs/CHANGELOG.md` :26404–26407; `docs/audit_trail/2026-05-ffi-constant-drift-audit.md` :69) | RC-90, RC-91 ⇒ merged. **No docs/design pin for the values** — the CHANGELOG Decision-14 entry is the ruling record (enforcement-status caveat carried from §8) |
| CEN-I12 | The membership anchor is the curve-tree state **at chain height `ref_height`** — after `referenceBlock`'s parent connects, before `referenceBlock`'s own drain — a state property with two witnesses that CEN-B5 holds equal for every connected block: the header's `curve_tree_root` (filled from that state at template time, at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:2006`) and the node's per-height root record (key `ref_height`, post-add keying from the parent's connect, at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`); the wallet's `drained_through = ref_height − 1` and the CT-2 KAT at 61 name the same state. The C++ verifier reads its own computed record and verifies there — all three `check_tx_inputs` arms do (`:3810`, `:3959`, `:4217` at `667817d47`, the re-review anchor; identical at `d9d27c752`, where the ruling first cited them). The Rust validator takes the header witness as the caller's **claim** (`ReferenceClaims::from_headers`, the third claim, `CHAIN_RULES_CRATE.md` §4.6): `form` verifies the proof against the claim, and `validate`'s `judge_reference` reads the record (`ChainView::root_at`, `rules::tx_against::I12`) and compares — a disagreement is `Stale::Reference`, a fault the driver answers by forming again, never a verdict, and `validate` verifies no proof. The record is what the chain checks; the header is what the caller claims | 3810, 3959, 4217 (the three `get_curve_tree_root_at_height(ref_height)` reads at `667817d47`) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 2 — **reconciled 2026-09-04**: split from its first commit — the pseudocode named the record, the prose narrated the header read the code performed until `292c00aff7` (2026-04-13) | Ruled 2026-09-04 (§7 #16): state, not claim. The in-code FAKECHAIN comment states a consequence, not the rationale — the two witnesses differ only where CEN-B5 is skipped (R9), so the choice is observable only in tests. CSR register re-reviewed at the merged sha `667817d47` and promoted CHECKED-CONFORMANT (2026-09-05, PR #622). **Absent-key arm walked 2026-09-15 at `0aeb67619` (§7 #21, S-CHAIN-W SCW-19) — verdict stands:** the record is dense from key 1 (the write at at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` is outside the growth gate that closes at `:650`); only key 0 is unwritten; the reader returns zeros there (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/lmdb/db_lmdb.cpp`), which decode to the identity point — consequence-free (the empty tree has no members; forging against *O* is a DL break). What a reference to genesis should resolve to is routed to E6 slice 6. The Rust split (2026-10-16) moved where the proof is verified, not what the anchor is: the state is still the record, and the header witness enters only as the claim the record is compared with |
| CEN-I13 | `curve_trees_tree_depth` ∈ [1, current tree depth]; layers passed to verify are depth+1 | 4236–4244, 4291–4292 | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 2c; [`CURVE_TREE_CLIENT.md`](CURVE_TREE_CLIENT.md) | RC-92 ⇒ merged. **Found, not ruled (§7 #16):** step 2b/2c's pseudocode says equality with the depth *at `referenceBlock`*; the code range-checks against the *current* depth, and the FFI binds the claimed depth to the proof (`rust/shekyl-fcmp/src/proof.rs`: `proof.tree_depth != tree_depth` rejects; the root is deserialized at that layer count). Same internally-split shape as CEN-I12; the spec column still needs its own reconciliation. **2026-10-06 (`CHAIN_RULES_SLICE_8.md` §5 row 9): the predicate is live, the row is not flipped.** `tx_against::I13::admits(declared, depth_at(ref_height))` and `I13::depth_at_reference` landed with CEN-J21, which drives them on the Emission class; the Spend class still records I13 vacuous, **held for a ruling** — flipping it runs the predicate over every spend, and the store's, rules' and ingest's filler-spend fixtures declare a depth the empty tree does not hold (98 tests: 65 / 21 / 12, measured 2026-10-06; the FOLLOWUPS `MockChain` row's set). The bond post's funding spends are a third class the same flip covers (CEN-H21). **RULED 2026-10-07:** the migration lands at I15 per slice 6 §5.3 — fixtures replaced by scenarios, the flip in the last conversion's commit; denominator 115 with `tx_bond_tests` (the FOLLOWUPS I13 row); carrier the PR after #983, owner `CHAIN_RULES_SLICE_6.md` §5 row 6. **Rust rule implemented 2026-10-08** (PR #1003, `CHAIN_RULES_SLICE_6.md` §5 row 6): `SPEND_REFERENCE.depth = Some(I13::ROW)` — the Spend class records this row operating, the bond post's funding spends record CEN-J27; "held for a ruling" above is records-was. Fixtures that listed filler spends are scenarios driven over a real tree (`shekyl-harness-spender`) or moved to the crate whose verdict they assert |
| CEN-I14 | The FCMP++ proof must be non-empty | 4246–4252 | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) | RC-93 ⇒ merged |
| CEN-I15 | FCMP++ membership+spend-auth proof verifies in Rust (`shekyl_fcmp_verify`) over: proof bytes, all key images, all pseudoOuts, per-input PQC key scalars (`PqcKeyScalar::from_pqc_auth`: `k = H_ℓ(hybrid_pubkey)` for a solo slot, `k = H_ℓ(committed form)` for a multisig slot — the blob's leading `0x02 ‖ n ‖ m ‖ h_1 … h_n`, never the revealed signer keys, `PQC_MULTISIG.md` §7.5; the verifier derives `K = k·G_k` and the circuit opens the spent leaf's commitment `CM` to it — `PL-D3`, 2026-09-14; per-input derivation failure rejects), tree root, layers = depth+1, and the tx prefix hash; the proof bytes are **exactly** its canonical encoding — bytes past `proof_size(n, layers)` are refused (`SHT-10`, 2026-09-28: they verified before; `refuse_trailing_bytes`, `shekyl-fcmp/src/proof.rs`, on the full and the membership-only path) | 4254–4314 (leaf hashes 4265–4274) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 4; [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md); PQC leaf KATs | RC-94, RC-95 ⇒ merged. **Inverse spot-check row.** Skippable on block connect only via the pool cache (CEN-M8) — load-bearing for D++ `hop`. **2026-10-06 (`CHAIN_RULES_SLICE_8.md` §5 row 9): the body is live, the row is not flipped.** `tx_against::I15::verify(tx, spend_slots, reference)` — `shekyl_fcmp::proof::verify` over the proof, the `ToKey` key images, the pseudo-outs, a `PqcKeyScalar` per auth, I12's anchor at `tree_depth + 1` layers and the prefix hash — landed as CEN-J26's body and runs on the Emission class's fee inputs; the Spend class still records I15 vacuous, **held for a ruling** with I13 (the same filler-proof cascade; a flipped proof byte on a driven claim refuses at J26, the body's positive and negative witnesses). The bond post's funding spends are a third class (CEN-H21). **RULED 2026-10-07:** I15 is the collector (slice 6 §5.3); carrier the PR after #983, owner `CHAIN_RULES_SLICE_6.md` §5 row 8; the bond post's funding half gets its own 4.J row there (the H21 cell). Falsifier: zero tests assert a listed spend on a `MockChain` is accepted. **Rust rule implemented 2026-10-08** (PR #1003, `CHAIN_RULES_SLICE_6.md` §5 row 8): the Spend arm of `judge_reference` runs `I15::verify` over `to_key_slots` against the Spend-class context; the Emission class runs it as CEN-J26, the bond-post class as CEN-J27 — one body, three attributions; "held for a ruling" above is records-was **UPDATE 2026-10-16:** the verify runs in `form` (`judge_proofs`), against the caller's reference claim and the body's declared depth, before CEN-H19's batch; `validate` compares the claim (I12) and verifies nothing (`validate_verifies_no_proof_and_no_signature_and_form_verifies_both`). Order: a filler proof declared at a depth the verifier can size is this row's in `form`, ahead of I13; declared at `0` it is I13's |
| CEN-I16 | Per-input hybrid PQC auth structure: `auth_version == 1`; `flags == 0`; `scheme_id` ∈ {1 solo, 2 multisig} (cross-input scheme agreement NOT required — MSW-6 withdrawn); solo key blob exactly `PQC_HYBRID_SINGLE_KEY_LEN` (1996); multisig blob ∈ [`MULTISIG_KEY_BLOB_MIN` 4060 (a 2-of-2 revealing both keys; R-11, 2026-11-12, refuses `m < 2`), `PQC_MAX_PUBLIC_KEY_BLOB` 16384], the floor one `shekyl-crypto-pq` constant both verifiers import, with the exact parse CEN-I18's | `rust/shekyl-chain-rules/src/rules/tx_inputs.rs` (`I16`); the submit verifier's K13 (`shekyl-daemon-rpc/src/submit/verifier.rs`) | C | 1 | spec | [`POST_QUANTUM_CRYPTOGRAPHY.md`](../POST_QUANTUM_CRYPTOGRAPHY.md); [`PQC_MULTISIG.md`](../PQC_MULTISIG.md) §16.3 (MSW-6), MSW-1 | RC-101, RC-102, RC-103, RC-104 ⇒ merged. Inverse spot-check row |
| CEN-I17 | The PQC-signed payload binds, per input: full tx prefix ‖ CtSig base ‖ keccak256(prunable) ‖ that input's PQC header ‖ keccak256 of **every** input's hybrid pubkey — neither the FCMP++ proof nor any input's key can be swapped without invalidating signatures. Cross-input key hashes use Keccak, **not** `shekyl_fcmp_pqc_leaf_hash` (Blake2b-512 domain `shekyl-pqc-leaf`) | **Rust, the derivation of record since 2026-09-25 (E6 slice 6 commit 7):** `shekyl-wire/src/transaction/signing_preimage.rs` `PqcSigningPreimage` — `payload(i) = pruned ‖ prunable_hash ‖ header(i) ‖ key_hashes`, `signed_hash(i)` typed `SigningPayloadHash`; the daemon reads it through `shekyl_tx_pqc_signing_payload_hashes` (`verify_transaction_pqc_auth`, tx_pqc_verify.cpp:80) and daemon-rpc's K13 and the validator's I17 (`rules/tx_against.rs`) read the same body. Held to the specification's output by `pqc_signing_preimage_v1.json` (eight daemon-accepted shapes, 21 payloads, captured from the C++ before its deletion). *Records-was:* the C++ assembly `get_transaction_signed_payload` at tx_pqc_verify.cpp:62–158 (prunable bind :92–95; cross-input bind :133–143), deleted 2026-09-25 | C | 1 | spec | [`FCMP_SPEND_SIGNING_PREIMAGE.md`](FCMP_SPEND_SIGNING_PREIMAGE.md) §1.1 (exact formula) | RC-105, RC-107 ⇒ merged |
| CEN-I18 | The hybrid signature (Ed25519 **and** ML-DSA, or M-of-N multisig) over `signed_hash(i)` = frame64(`shekyl/fcmp-spend-signing-v2`, network_id, [tx_signable, header(i), key_hashes, prunable_hash]) must verify in Rust, per input; the network id is the validator's, from its genesis pin (`NETWORK_IDENTITY.md` §2.4.1, NI-Q4). A multisig slot (scheme 2) is `verify_multisig` over the container v`0x02` (`PQC_MULTISIG.md` §7.5): the key blob is the committed form, a signer bitmap of exactly `m` bits under `n`, and the `m` signers' keys; the signature blob's indices are exactly the bitmap's; each revealed key hashes (`shekyl/multisig-key-hash-v1`, under the same network id) to the committed hash at its index; no two revealed keys are equal; each signature verifies under `shekyl/pqc-auth-tx-multisig-v1`. Version `0x01` is refused (`PqcVerifyError::ContainerVersion`). The serve-credit form carries **no** `pqc_auths` (CEN-H20) — its hybrid countersignature is over the **pass record**, Ed25519 leg on the vin and ML-DSA leg in the pruned record (CEN-J10) — so the row is vacuous on it by construction, not by exemption. *Corrected 2026-09-26: this cell read "exempt (signature lives on the vin)" — half-true since RF-D2 split the legs, and "exempt" reads as unsigned* | `rules/proofs.rs` I18 — one body, `shekyl_crypto_pq::signature::verify_pqc_auth`, shared by daemon-rpc K13 and the validator | C | 1 | spec | [`POST_QUANTUM_CRYPTOGRAPHY.md`](../POST_QUANTUM_CRYPTOGRAPHY.md); [`PQC_MULTISIG.md`](../PQC_MULTISIG.md) | RC-106, RC-108, RC-100 (gate half) ⇒ merged. **Inverse spot-check row** **UPDATE 2026-10-16:** the signature sequence runs in `form` (`judge_signatures`, after `tx_form`, before CEN-H19's batch), so it precedes every view-bound row: a listed body wrong in both is this row's — a bond post whose slot key was swapped after signing refuses here at input 0 (the preimage binds every input's key), where it was J13's when `validate` ran the sequence after the post rows (`j13_refuses_the_same_mis_keyed_join_listed`, both shapes); the mutation family's `ForgedSignature` is `form`'s |
| CEN-I19 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  `tx_extra` PQC field shape: with `n = vout.size()`, a transaction carries **exactly one** `0x06` KEM-ciphertext field of `1120·n` bytes and **exactly one** `0x07` leaf-entry field of `64·n` bytes when `n > 0`, and **neither** when `n == 0`; `tx_extra` must parse; and (content, `PL-D3` 2026-09-14) every `0x07` entry's leading 32 bytes must be a canonical prime-order non-identity Ed25519 point (`check_pqc_leaf_entries`); and (multisig clause, `PQC_MULTISIG.md` §7.4, `check_pqc_multisig_shape`) **at most one `0x0D` field**, not empty, its entries strictly ascending by output index, each naming an output the transaction has, each entry's length exactly `2 + 1152·n + 16` for its `n ∈ 1..=5` (the last at the parse); and **no `0x02` nonce field off the coinbase** (`TXE-Q6′`, ruled 2026-09-23 — the clause sat under CEN-I20 until 2026-09-25; I20 is `Coinbase`-scoped and never sees a listed transaction, and the C++ and the crate both refuse it from this row's site, `check_tx_extra_shape(General)`). Enforced at relay and block (`core::check_tx_semantic`, no `kept_by_block` exemption) and on the coinbase (`prevalidate_miner_transaction`); the DB collector aborts on the same shape | `cryptonote_format_utils.cpp` `check_tx_extra_shape` (adapter → `shekyl_tx_extra_shape_of` over the codec's own parse; the lengths-taking `shekyl_tx_extra_pqc_field_shape` and the C++ parser it fed were deleted 2026-09-23, `TX_EXTRA_RUST_CUTOVER.md`); `cryptonote_core.cpp` relay; at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp` coinbase; at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` DB add (`shekyl_tx_extra_leaf_entries`, abort-unreachable) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §9.6a (both sentences corrected 2026-09-05); [`CT2_DRAIN_ORDER.md`](CT2_DRAIN_ORDER.md) §3.1 | **Born 2026-09-06 with its implementation (PR #630; §7 #19).** Ruled by Rick 2026-09-05: exactly one field per tx (first-match "is a choice among valid parses … the wire admits a transaction whose meaning depends on which implementation reads it"), and the `0x06` length is consensus, not policy (symmetry with `0x07`; a relay-only reject "leaves a miner free to include a malformed `0x06` … the funds are gone at connect"). Before: no admission-side check existed and at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` zero-filled a missing/short `0x07` into the leaf (anchors as found: `:519-521`, `:533-535`). The rule lives in `shekyl-wire` (`check_pqc_field_shape`, one home for daemon and port); the daemon passes its own parser's field lengths. Zero-output txs (serve-credit) carry neither field — the must-accept control |
| CEN-I20 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  **Coinbase extra grammar** (`TXE-Q6′`, ruled 2026-09-23): a coinbase's `tx_extra` is **exactly** `[0x01 pubkey(32), 0x02 nonce(8), 0x0C commitment(32), 0x06 KEM(1120·n), 0x07 leaf(64·n)]` in that order for `n = vout.size() > 0`, exactly the first three when `n == 0`, and nothing else — no padding, no `0x04`, no `0x0D` (a coinbase cannot pay a multisig group). (The ban on `0x02` **off** the coinbase is CEN-I19's clause — `TXE-Q6′`'s ruling is one, enforced at one adapter, recorded on the row whose scope sees a listed transaction; moved 2026-09-25, E6 slice 6 commit 3.) The whitelist is the rule, so an addition is a consensus amendment. The nonce is fixed at 8 bytes: `2^32 / 120 s ≈ 36 MH/s` exhausts the header nonce in one interval, ×256 per byte, 8 never binds and matches the pool convention; fixed so the length carries no signal (capacity 184 KB/day → 5.8 KB/day; the pool fingerprint an 8-byte field still allows is accepted, recorded as such). Enforced wherever CEN-I19 is (`check_tx_extra_shape` → `shekyl_tx_extra_shape_of`) and by the wallet's context-free validator. Genesis regenerated to carry eight zero bytes. | `rust/shekyl-wire/src/tx_extra/coinbase.rs` `check_coinbase_extra_shape` / `check_tx_extra_shape` (the file grew into the `tx_extra/` module under TXE; both live in `shekyl-wire/src/tx_extra/coinbase.rs`); `cryptonote_format_utils.cpp` `check_tx_extra_shape` (relay `cryptonote_core.cpp`, coinbase at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp`, DB add at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`); `shekyl_coinbase_extra` (the one writer) | C | 1 | spec | [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §9.6b; [`TX_EXTRA_RUST_CUTOVER.md`](TX_EXTRA_RUST_CUTOVER.md) §6 TXE-Q6′ | **Born 2026-09-23 with its implementation** (the tx_extra cutover, §7 #22). Closes the consensus-side hole CEN-M4 names: the largest grammar-valid coinbase extra is 18 994 bytes (`vout = 16`), below the 24 576 relay cap. Not yet applied by the Rust judge (`shekyl-chain-rules` applies neither I19 nor I20 — E6 slice 4 wires `check_tx_extra_shape`, not a second rule). **AMENDED 2026-10-10 (`SO-D12i`), in code from `SO-D12` increment 1:** the third field `0x0C · commitment[32]` (tag and 32 bytes, no length) is the secret draw's commitment to the block's witness key and seed. It is required in every coinbase, one with no outputs and genesis included, with no height gate, and refused off the coinbase. Its bytes are not judged: every 32-byte value is a commitment and none is read as absent; genesis commits to 32 zero bytes. Missing, duplicated and misplaced are named refusals (`CoinbaseGrammarError::DrawCommitmentMissing`, `DrawCommitmentDuplicate`, `FieldOrder`; `ExtraShapeError::DrawCommitmentOutsideCoinbase`). The three genesis transactions were regenerated with it ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.7 to §16.9). The largest grammar-valid coinbase extra is 19,027 bytes |

### 4.J Archival transaction families (all verdicts Rust-side; C++ marshals)

Serve-credit (per input; the whole-tx shape is CEN-H20):

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-J1 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: The serve-credit vin is an opaque blob; only the Rust codec parses it (key extraction must succeed) Its subject is CEN-J29's: the bundle reference parses (its bitmap is exactly its stated count's bytes, padding zero) and the header root recomputes from the references | 5273–5280, 3893 idiom | C | 1 | spec | [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md) RF-D10 :772 (opaque `canonical_bytes`; the in-code "RF-D1" label is the kept/pruned-boundary decision — pointer corrected, §7) | Registry `retired_by` names CEN-J29; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J2 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: One pruned pass record per serve-credit vin, in vin order; each within `SERVE_CREDIT_PRUNED_MAX_BYTES` Its subject is CEN-J32's: the reference's count equals `count(h)`, so its bitmap holds one bit per draw | 3724–3733, 5281–5285 | C | 1 | spec | [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md) RF-D1 :98 (kept/pruned boundary) | Registry `retired_by` names CEN-J32; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J3 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: Pair-epoch dedup: a (P, shard, E) with any existing pass row is rejected (one challenge per pair-epoch until the assignment issuer lands — reopen recorded) Its subject is CEN-J31's: one bundle per `h`, admissible only in its window | 5287–5312 | C | 1 | spec | [`ARCHIVAL_PER_CHALLENGE_RECORD.md`](ARCHIVAL_PER_CHALLENGE_RECORD.md) §5.3; PC-D4/PC-D7 site comment with rule-21 reopen | Registry `retired_by` names CEN-J31; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J4 | **Deleted (2026-11-10, the switch's C7, `SO-D12` 4b).** Was: The named P must have a bond record. The record a pass is credited to is a drawable pair's, and the drawable set is built from the bond records at `h_open(E)` (`SO-D8` Q3); CEN-J37 derives each pair from that snapshot | deleted (`rules::tx_bond::J4`, `judge_serve_credit_bond`) | C | 3 | — | gate-2 | Was bucket 1 / class spec. The census amendment and the registry deletion are one change (CEN-B4 is the precedent). |
| CEN-J5 | **Deleted (2026-11-10, the switch's C7, `SO-D12` 4b).** Was: Claimed epoch ≥ E_first (join epoch + 1). A persona is drawable only from its first full epoch: the `h_open(E)` snapshot holds no pair for a record that joined in `E`, so CEN-J37 derives none | deleted (`rules::tx_bond::J5`, `serve_credit_epoch_ok`) | C | 3 | — | gate-2 | Was bucket 1 / class spec. The census amendment and the registry deletion are one change (CEN-B4 is the precedent). |
| CEN-J6 | **Deleted (2026-11-10, the switch's C7, `SO-D12` 4b).** Was: P must be `good_through` the claimed epoch. A record with an open bad interval has no pair in the drawable set at `h_open(E)`, so CEN-J37 derives none | deleted (`rules::tx_bond::J6`) | C | 3 | — | gate-2 | Was bucket 1 / class spec. The census amendment and the registry deletion are one change (CEN-B4 is the precedent). |
| CEN-J7 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: The credit must land by the epoch's close height (`current_height ≤ H_close`), and the challenge seal block (`H_seal`) must already be on-chain Its subject is CEN-J31's: a bundle lands within `W₂` blocks of the block it answers for | 5337–5358 | C | 1 | spec | [`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md); [`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md); seal predicate Rust-authoritative | Registry `retired_by` names CEN-J31; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J8 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: P must hold the shard at the derived fire height `H_fire` (deterministic from seal hash, P, shard, E — WS-1 symmetric with the slash consumer), and the shard's frozen segment must exist at `H_fire` Its subject is CEN-J37's: each pair is derived as draw `j` at `h` from the `h_open(E)` snapshot | 5376–5402 | C | 1 | spec | [`ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md`](ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md) | Registry `retired_by` names CEN-J37; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J9 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: The challenged leaf index is **derived** (P, shard, E, prev-block-hash), never read off the vin; its chunk is read from the live consensus leaf table (frozen segments immutable); all-zero prev-hash refused; the serve-credit `prev_block_hash` binds the slot's parent (`block_hash(chain_height−1)`; pool records next-block-only, PC-D2) Its subject is CEN-J33, CEN-J37's: the draw is derived from the seed the coinbase committed (CEN-J33), never read off a vin (CEN-J37) | 5404–5450; PC-D3 binding 3689–3722 | C | 1 | spec | [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md) RF-D6 :447; [`ARCHIVAL_PER_CHALLENGE_RECORD.md`](ARCHIVAL_PER_CHALLENGE_RECORD.md) §5.3 PC-D3/PC-D2 | Registry `retired_by` names CEN-J33, CEN-J37; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |
| CEN-J10 | **Retired by ruling (`SO-D12g`; 2026-11-10, the switch's C7, `SO-D12` 4b).** Was: The full response verifies in Rust (`shekyl_archival_retention`'s serve-credit verifier, which the C++ reached through `shekyl_archival_verify_serve_credit_vin`, deleted with it, `DEL-008`; the Rust validator's rule is pending — FOLLOWUPS *Serve-credit acceptance (CEN-J8–J10) has no Rust rule*): record structure, P's hybrid countersignature over the pass record (Ed25519 leg on the vin, ML-DSA leg in the pruned record — split by RF-D2; *"vin-borne" until 2026-09-26*), retention-proof legs against the registry sub-root and leaf chunk; every branch layer of the path is non-empty and ends in a non-zero scalar (`SHT-11`, 2026-09-28: zero-padded layers verified before; `refuse_non_canonical_layers`, `shekyl-archival-retention/src/path.rs@bed4bc8043`, code 16 `ERR_NON_CANONICAL_PATH`) Its subject is CEN-J34, CEN-J37's: the witness's signature over the bundle and each persona's receipt verify | 5452–5474 | C | 1 | spec | [`ARCHIVAL_RESPONSE_FORMAT.md`](ARCHIVAL_RESPONSE_FORMAT.md); [`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md) | Registry `retired_by` names CEN-J34, CEN-J37; a successor must be enforced (compile-pinned in `census.rs`, checked by `check_chain_rules_coverage.py`). Not run; excluded from the per-block denominator. |

Bond post (per tx; whole-tx shape CEN-H21; spend-subset FCMP verify shares CEN-I15's binding):

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-J11 | Hybrid pubkey length canonical (`PQC_HYBRID_SINGLE_KEY_LEN`); `p_canonical_id` must recompute from it | 4808–4826 | C | 1 | spec | [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) | RC-117 ⇒ merged. **Rust rule implemented 2026-10-04** (`rules::tx_inputs::J11` over `p_canonical_id_from_hybrid_pubkey`, `CHAIN_RULES_SLICE_8.md` §5 row 4): the hint is the recompute, so the folds that key the record on it key it on the key |
| CEN-J12 | `bond_spend_pk` coupling: JoinMarket must commit one (canonical length); every other kind must not carry one | 5115–5128, 4838, 4906, 5054 | C | 1 | spec | gate-4 §9.11 | RC-118 ⇒ split across CEN-J12/J13. **Rust rule implemented 2026-10-04** (`rules::tx_inputs::J12`, `CHAIN_RULES_SLICE_8.md` §5 row 4) — the length half; the kind⇔presence half is the wire decoder's shape (`BondPostKind::JoinMarket { bond_spend_pk, .. }` vs `Other`) |
| CEN-J28 | JoinMarket receipt key: a JoinMarket (bond-post `post_kind` `5`, its one wire form) commits a `receipt_sign_pk` that **parses as a canonical Ed25519 + FN-DSA-1024 hybrid public key** — `FnDsaHybridPublicKey::from_receipt_sign_pk` succeeds: version 1, scheme byte 3, zero reserved field, both inner lengths exact, an Ed25519 half that is a curve point, an FN-DSA half the verifier decodes. **No JoinMarket is without one:** the key is a mandatory, fixed-length (1,837-byte) field of the post, so a join with no key or a key of another length is refused at parse and unrepresentable in the type — by construction on the wire; this row judges the key's content. Every other kind carries none and passes. The key is copied into the bond record at connect and never changes (Reinstate and Release do not touch it) | rust/shekyl-chain-rules/src/rules/tx_inputs.rs (`J28`); rust/shekyl-crypto-pq/src/fn_dsa_hybrid.rs (`FnDsaHybridPublicKey::from_canonical_bytes`); no C++ site — the C++ decoder has no `post_kind` `5` and refuses the post whole | C | 1 | spec | [`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) §6 (increment 3: "admission's *parses* is `FnDsaHybridPublicKey::from_canonical_bytes`"); [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §6.3 | **Minted 2026-10-12 with its implementation** (`rules::tx_inputs::J28`, FN-DSA increment 3; PR #1046, merged 2026-10-13) — born-with-implementation, the CEN-I19/I20/J27 shape; filed with the bond post's key-shape rows, not by number. Runs in `tx_form` after J11 and J12, so a post wrong in an older key is named by the older row. The wire parsers refuse a `receipt_sign_pk` of any other length, and the retired keyless `post_kind` `0`, before the rule (`shekyl-wire` `BondPost::read`, `bond_wire.rs` `ReceiptSignPkLenNotCanonical` / `InvalidPostKind`), and the in-memory type (`ReceiptSignPk`) holds exactly 1,837 bytes, so the row has no length arm and no wire-twin arm. **Ruled 2026-10-12 (review of PR #1046): the key is mandatory** — the row was minted that day with a keyless form that passed it vacuously, and the form is deleted. **Rust-only:** the C++ decoder has no `post_kind` `5`, and the Rust verify it calls for its own keyless kind refuses every call, so the C++ daemon admits no JoinMarket at all. **The byte is `5`:** `4` was `EndpointUpdate`, REJECTED 2026-09-13 ([`ARCHIVAL_ENDPOINT_UPDATE.md`](ARCHIVAL_ENDPOINT_UPDATE.md)), `3` was `HoldingsUpdate` (CEN-J17) and `0` was the keyless JoinMarket; all three stay unassigned |
| CEN-J13 | The debit arm is `Release`, and it authorizes only against the record's **committed** `bond_spend_pk`. The identity-key paths are `JoinMarket` and `Reinstate`; `Reinstate` is zero-money, so "credit arm" names the auth path (`bond_debit == 0`), not a positive credit. `requires_cold_authority` is `Release` only; `bond_debit` is unused — it selected HoldingsUpdate-drop against add, and that kind is **REJECTED 2026-09-20**. *Records-was:* debit arms were Unbond and HoldingsUpdate-drop; credit arms included HU-add. | `requires_cold_authority`; the `Release` arm's cold pin before `shekyl_archival_retention::verify_release_bond_post` (`rules::tx_bond::J13`; the FFI export is deleted, `DEL-008`) | C | 1 | spec | GF-1: [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §9.6 :799 (RESOLVED 2026-06-16); [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.5 step 5 :419 | RC-122 ⇒ merged. Amended 2026-10-05 (slice 8 Q1, line-local): the HoldingsUpdate arms are not a live selector. **Rust rule implemented 2026-10-04** (`rules::tx_bond::J13`, `judge_bond_post_key` ahead of `judge_signatures`, `CHAIN_RULES_SLICE_8.md` §5 row 4; the debit arm calls `cold_authority_pin` over the view's record, the credit arms compare the slot's key to the post's; the sequence became `judge_bond_post` at §5 row 5, J13 interleaved per kind with J14/J16/J18 in the C++ arm's order); a Release with no record is **J16's** since row 5 — *was* L7's at row 4, the C++ gating the pin on `have_record` |
| CEN-J14 | JoinMarket semantics (Rust `shekyl_archival_retention::verify_join_market_bond_post`, in `rules::tx_bond::J14`; the FFI export is deleted, `DEL-008`): kind/shard-set shape, no debit, credit == bonded_total == bond_floor(holdings), record must not already exist | 5130–5148 | C | 1 | spec | gate-4 §3.5; floor from `config/consensus_constants.json` `archival_bond_floor_atomic` | RC-121 ⇒ split across CEN-J14/J16/J17/J18. DB-side p_id uniqueness is NOT a constraint (flag-0 put) — verify is sole enforcement (CEN-L14). **Rust rule implemented 2026-10-04** (`rules::tx_bond::J14` in `judge_bond_post`, `CHAIN_RULES_SLICE_8.md` §5 row 5: `verify_join_market_bond_post` over one `bond_record` read, ahead of J13 on the JoinMarket arm as the C++ orders it); the fold's second-join arm under L7 is the belt beneath. The corpus's two joins both bond one floor, so the multiplier's witness is the driver's two-shard join and its one-floor negative |
| CEN-J15 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  JoinMarket admission: every held shard is **valid, closed and final** at the parent — `closed_and_final(view, shard, at, reorg_cap)` (ruled 2026-09-19, [`ARCHIVAL_BOND_ADD_ADMISSION.md`](ARCHIVAL_BOND_ADD_ADMISSION.md); shape named by SO-D8 §8.0 input 4, 2026-10-06, E6 slice 8 Q5: `at` is the last height whose state is read, J15 passing the admitting block's parent; *closed* is `shard < closed_shards_through(at)`, *final* is `shard_close_height(shard) + reorg_cap ≤ at` with `reorg_cap` the in-force `RuleSet::reorg_cap()` — the reorg-cap job, never the pass-anchor setting it inherits today (FOLLOWUPS `:208`); the predicate reads the archival fold alone, so a same-block slash has no side here; the body carries the view's fault, both operands being fallible reads) — then viability (D3/R3): per shard, `r_market` at the last settled epoch as of the parent — **absent refuses** (slice 8 Q4, ruled; the C++ scores a missing row `0` and admits, *permissive, not divergent*, `DAEMON_REDB_STORE.md` §12) — and the shard's age off its close height, through `shekyl-archival-retention`'s `check_admission`; a complete tree gathers nothing. *Records-was:* "freeze-height/presence facts at parent height" — the C++ gather's operand (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:4640–4680`); the ruled operand is the close height and the priced row. *Records-was:* "drops deliberately ungated" — the drop is **REJECTED 2026-09-20** (slice 8 Q1, line-local). | 5150–5201 | C | 1 | spec | [`ARCHIVAL_SIM_ECONOMICS_VERDICT.md`](../completed/ARCHIVAL_SIM_ECONOMICS_VERDICT.md); `shekyl-archival-retention::admission` | **Rust rule implemented 2026-10-06** (`rules::tx_bond::J15` in `judge_bond_post`, J14 → J15 → J13; `closed_and_final` in `archival/close.rs`; `CHAIN_RULES_SLICE_8.md` §5 row 6, PR #983): the predicate and the price are read off the view at the parent; the C++ admits a strict superset (no closure step, a missing price scored `0`), registered beside `DEL-008`. The corpus's one compact join (`emission-claim`, height 98) names a shard no chain had closed and is refused — recorded as predating the rule (`vectors_tests::PREDATES`), so J15's positive witness is the rules crate's and the driver's, not the corpus's **UPDATE 2026-10-09 (`SO-D11`):** in the Rust rule "the last settled epoch as of the parent" is the slash watermark `w` (`last_settled_slash_epoch`), the last epoch whose slash pass has run, and the price is `r_market(shard, w)`. It is not `epoch(parent) − 1`. Under the pinned schedule `w` is `P − 2` for a parent in epoch `P`, and `P − 1` for a parent that is `P`'s last block. The rows of epoch `w` are written by its slash pass (`Transition::gather`) for the shards closed and final as of that block (`gather_universe`). No settled epoch, or no row for the shard, refuses. The C++ gathers at the epoch close and is unchanged until `DEL-008` ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15) |
| CEN-J16 | Unbond semantics (Rust): full exit only (debit == record total, post-total 0, empty holdings), release cooldown elapsed from the P2B-8 last-served anchors, slash settlement current through the anchor | 4832–4897 | C | 1 | spec | gate-4 §3.5 debit path; `config/consensus_constants.json` `release_cooldown_epochs` | **Rust rule implemented 2026-10-04** (`rules::tx_bond::J16` in `judge_bond_post`, `CHAIN_RULES_SLICE_8.md` §5 row 5: `verify_release_bond_post` over the record, the whole-record last-served maximum — `last_served_epoch` per held shard on a compact record, `served_shards` on a complete tree, the C++'s two gathers — `last_settled_slash_epoch`, and the connecting height's settlement epoch; after J13's pin on the Release arm). A Release with no record is this row's refusal (`RecordMissing`), *was* L7's; the fold's wrong-debit arm under L7 is the belt beneath |
| CEN-J17 | **REJECTED (immutable-bond 2026-09-20; slice 8 Q1 ruled (a) 2026-10-04).** Was: HoldingsUpdate add arm = exactly one shard, +FLOOR credit, good-standing record; drop arm = exactly one shard removed, −FLOOR debit, grace-tail/age facts verified (unfrozen shard pinned to the longest horizon). The kind is unrepresentable (`BondPostKind::from_u8(3)` is `InvalidPostKind`, PR #808); verify, connect, and pop were deleted (E4 `ARW-14`). Holdings change by persona rotation: `Release`, then a new persona's `JoinMarket`. Rule 23: the name stays in the contract marked REJECTED; zero code symbols — `census.rs` has no `J17` entry, so the gate's denominator moved `152 → 151` the way CEN-F12's deletion moved it. Not by-construction: an absence a ruling created is not a property the code delivers (`CHAIN_RULES_SLICE_8.md` §3.2). | deleted with the kind | C | 3 | — | [`PRINCIPAL_STAKE_LIFECYCLE.md`](PRINCIPAL_STAKE_LIFECYCLE.md) §5.3; [`CHAIN_RULES_SLICE_8.md`](../completed/CHAIN_RULES_SLICE_8.md) §3.2 | CEN-F12 is the precedent: the census amendment and the registry deletion are one change, so no bucket-3 row sits behind a live `J17` symbol. Was bucket 1 / class `spec` (gate-4 §3.4–3.5) from the merge until the re-key; the register's CHECKED-CONFORMANT row (W-BP, `:5034`, `:5123`) left with it, and the FOLLOWUPS row on the drop arm's derivation closed as mooted |
| CEN-J18 | Reinstate (Rust): interval-log preconditions (single open interval, headroom bound), credit against identity key | 5049–5105 | C | 1 | spec | gate-4 §3.4 (P2B-9 pins 4–6) | **Rust rule implemented 2026-10-04** (`rules::tx_bond::J18` in `judge_bond_post`, `CHAIN_RULES_SLICE_8.md` §5 row 5: `verify_reinstate_bond_post` over the record's total, holdings kind, held shards and intervals, ahead of J13 on the Reinstate arm as the C++ orders it); the fold's no-open-interval and holdings-changed arms under L7 are the belts beneath |
| CEN-J27 | Bond-post funding half: the post's `referenceBlock` / curve-tree context as CEN-I10–I13 (a block of this chain, inside I11's window, the root **at** it, the declared depth admitted against the depth at it) and the FCMP++ proof over its funding spends — the `txin_to_key` subset, the post's own vin excluded by kind — exactly as CEN-I15 (key images, pseudoOuts, per-input PQC key scalars, the root, layers = depth+1, the prefix hash). One row for the funding half; the post's shape and balance stay CEN-H21's and its semantics against the record CEN-J13–J18's | blockchain.cpp:3654–3733 (lookup 3654, window 3661–3673, root 3677, depth 3678–3684, scalars 3702, `shekyl_fcmp_verify` 3713), after `check_archival_bond_post_input` 3616 | C | 1 | spec | [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md); [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 | **Minted 2026-10-08** per the H21 cell's ruling of 2026-10-07 (its own 4.J row, not folded into I10–I15, not an H21 split); filed with the bond-post family in census order, not by number. **Rust rule implemented 2026-10-08** (`rules::tx_against::J27`, `CHAIN_RULES_SLICE_6.md` §5 row 6): the bond-post arm of `judge_reference` — `reference_context` with every step attributed here (`BOND_POST_REFERENCE`) and `I15::verify` over `to_key_slots` against the context it yields, the row recorded only once the proof has passed; runs **after** `judge_bond_post` (J13–J18), the C++'s order within the arm, so a post refused against its record is those rows' refusal whatever its proof says. Until this row the Rust validator judged none of this on the `BondPost` class (found 2026-10-06, slice 8 row 9) **UPDATE 2026-10-16:** the verify half runs in `form` (`judge_proofs`, the BondPost arm) against the caller's reference claim; the reads (`reference_context` under this row) and the comparison stay in `validate`'s bond-post arm, which records the row only once the chain's context is the claim the proof was verified under (`j27_refuses_a_proof_the_yielded_context_does_not_verify`) |

Reward emission (per tx; whole-tx shape CEN-H22):

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-J19 | The emission vin's opaque blob must parse (Rust extract: claimant P id + claimed epochs, ≥ 1); failure rejects | 3888–3902 | C | 1 | spec | [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) | RC-124 ⇒ merged. **Rust rule implemented 2026-10-06** (`rules::tx_emission::J19`, `CHAIN_RULES_SLICE_8.md` §5 row 8): `J19::parse` is the one parse — `ArchivalRewardEmissionVin::read` with the cursor consumed exactly, as the FFI extractor's — and `ArchivalKey::of` reads the emission key through it; the positive witness is row 7's driven claim, the corpus's one emission claim predating J15 |
| CEN-J20 | The emission slot's hybrid key must derive the vin's `P_canonical_id` (so the tx-wide hybrid signature over the slot is P's) | 3904–3921 | C | 1 | spec | E3 §8.0.2 (C-1) | RC-125 ⇒ merged. **Rust rule implemented 2026-10-06** (`rules::tx_emission::J20`, `CHAIN_RULES_SLICE_8.md` §5 row 8): the slot at the vin's index derives the vin's `P_canonical_id` through `p_canonical_id_from_hybrid_pubkey`; no slot, or a slot deriving another id, refuses |
| CEN-J21 | referenceBlock/curve-tree context as CEN-I10–I13, required even with zero fee inputs (the vin's membership-only backing proof verifies against that root) | 3942–3980 | C | 1 | spec | [`FCMP_MEMBERSHIP_ONLY.md`](../completed/FCMP_MEMBERSHIP_ONLY.md) | **Rust rule implemented 2026-10-06** (`rules::tx_against::J21`, `CHAIN_RULES_SLICE_8.md` §5 row 9): the emission arm of `judge_reference` — I10's lookup, I11's window, the prunable body required (a storage-pruned claim is refused, not judged over a missing field), the root at the reference, and the declared depth judged against `depth_at(ref_height)` through `I13::admits` (slice 6 Q8's operand); the `ReferenceContext` it yields is J25's anchor and J26's. Witnessed by the driver's claim and the store's; C++ `3868–3905` at `d6db154d80` |
| CEN-J22 | The signable hash is the prefix hash of the tx **with the emission vin removed**; every property the exclusion loses is re-bound by the Q1 auth message and the reward commit set. The signable hash is `tx_signable`'s prefix field, so every authorization of the tx proves over it; the vin is covered by its two auths alone, which sign every byte of it but their own signatures (field 9 carries the backing) and are verified strictly | 3982–3994 | C | 1 | spec | E3 (F-C1c) | RC-129 ⇒ merged. **Rust rule implemented 2026-10-06** (`rules::tx_emission::J22`, `CHAIN_RULES_SLICE_8.md` §5 row 8): a definition row — `J22::signable_hash` is `TxPrefix::hash` over the prefix with the emission vin removed, the one hash `shekyl-wire` has; it runs in `tx_form` so the derivation is exercised where the claim is judged, and J25 (row 9) reads it |
| CEN-J23 | Every claimed epoch must have a frozen budget row (closed, unpruned epoch); the as-of-E snapshots are gathered per epoch | 3996–4034 | C | 1 | spec | [`ARCHIVAL_BUDGET_SCHEDULE.md`](ARCHIVAL_BUDGET_SCHEDULE.md); [`EMISSION_CLAIM_BUILDER.md`](EMISSION_CLAIM_BUILDER.md) | RC-128 ⇒ split across CEN-J23–J25. **Rust rule implemented 2026-10-06** (`rules::tx_emission_against::J23`, `CHAIN_RULES_SLICE_8.md` §5 row 9): one `archival::gather_epoch_snapshot` per claimed epoch, in claim order — the epoch close's own gather, factored out so verify and close read one assembly; an absent frozen budget row (an epoch not closed, or pruned) refuses here, before L7's window. Witnessed by the store's open-epoch claim (refused at J23, L7 the backstop); C++ `3925–3939` at `d6db154d80` **UPDATE 2026-10-09 (`SO-D11`):** the Rust rule refuses a claimed epoch with no frozen budget row **or no `Σwork` row**. The close of `E` freezes `budget(E)` only; the slash pass of `E` writes `Σwork(E)` and the `r_market(shard, E)` rows (`Transition::gather`), for every settled epoch, zeros included. `Σwork`'s row existence is the citing gate: `E` is claimable from connecting height `(E+2)·SEB`, the block after its slash pass, one epoch later than under the close-time gather. `MAX_CLAIM_AGE_W_EPOCHS` stays 26, so the claimable span is 25 epochs, `[C − 26, C − 2]` for a block in epoch `C`. The per-epoch gather is still `gather_epoch_snapshot`, now over the universe the pass read (`gather_universe`: the shards closed and final as of the slash-pass block) with the credits its Served settlement rows name (`ServedAt`), not any serve-credit pass. The C++ gathers at the epoch close on any pass and is unchanged until `DEL-008` ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15) |
| CEN-J24 | The reward commit set is the loud (non-zero) vouts in vout order (mask ‖ amount_le ‖ one-time key); zero-amount vouts are ordinary change; reward total is Rust-checked-summed (overflow rejects) | 4036–4084 | C | 1 | spec | E3 §8.0.2 field 7; [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md) §4 | **Rust rule implemented 2026-10-06** (`rules::tx_emission::J24`, `CHAIN_RULES_SLICE_8.md` §5 row 8): `J24::reward_commits` is the loud vouts in order as `RewardCommit { commitment, amount_plain, one_time_key }` with the checked sum; one commitment per output and overflow refuse here (H17 and H9 name both first through `tx_form`); J25 (row 9) reads the set and the sum |
| CEN-J25 | The coarse Rust verify (`shekyl_emission_vin_verify`) decides §7.1 claims 1–5 (claim-window/max-age, work arithmetic vs the frozen snapshots, reward total equality), the membership-only backing proof, and the hybrid auth gate — any non-OK rejects; `vout_reward_sum` is the inflation-audit operand | 4086–4118 | C | 1 | spec | [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §7.1; [`ARCHIVAL_REWARD_ARITHMETIC.md`](ARCHIVAL_REWARD_ARITHMETIC.md); `config/consensus_constants.json` | this branch mints coins — flagged load-bearing at the site. **Rust rule implemented 2026-10-06** (`rules::tx_emission_against::J25`, `CHAIN_RULES_SLICE_8.md` §5 row 9): the three retention legs the FFI marshals to — `emission_vin_verify_claims_under(schedule, …)` (the settlement schedule passed, not read off a process latch: `ARW-15`), `emission_vin_verify_backing` at `tree_depth + 1` layers over J21's anchor and J22's hash, `emission_vin_verify_auth` over J24's commit set — under `current_block_height = Tip::connecting_height`, the C++'s `chain_height = m_db->height()`; one function for connect and the shim. Found at the row: the fold's L7 window admits a claim at `h_close(E)` while this verify's F-E1 finalization is strict (`emission_verify.rs:498`), so a claim listed at `h_close` refuses here and connects at `h_close + 1` — the driver pins both. C++ `4011–4041` at `d6db154d80` **UPDATE 2026-10-09 (`SO-D11`):** in the Rust rule the finalisation bound `current_block_height > h_close(E)` stays true and no longer binds: CEN-J23 refuses `E` until its `Σwork` row exists, at connecting height `(E+2)·SEB`. The verify's recompute of `Σwork(E)` is over the Served settlement rows of `E` (`ServedAt`) and the universe the slash pass read (`gather_universe`), the operands `Transition::gather` froze the row from. The C++ is unchanged until `DEL-008` ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15) |
| CEN-J26 | Fee-input FCMP++ proof: absent ⇔ zero fee inputs; present ⇒ verifies over the `txin_to_key` subset exactly as CEN-I15; fee inputs: empty offsets, unspent KIs; pseudoOuts match spend count | 4120–4184, 3566–3588 | C | 1 | spec | E3 §7.1 step 7, Q11 | RC-126 ⇒ merged. **Rust rule implemented 2026-10-06** (`rules::tx_emission_against::J26`, `CHAIN_RULES_SLICE_8.md` §5 row 9): absent ⇔ no fee inputs (H22's shape), present ⇒ `I15::verify` over the emission's `ToKey` slots against J21's context — I15's body, run here on the Emission class (the Spend-class flip landed 2026-10-08, CEN-I15; the bond-post class is CEN-J27). Witnessed by the driver's claim with one proof byte flipped, which passes J21/J23/J25 and refuses here; C++ `4046–4105` at `d6db154d80` **UPDATE 2026-10-16:** the verify runs in `form` (`judge_proofs`, the Emission arm) against the caller's reference claim; J21's reads and the comparison stay in `validate` |

Serve-credit bundle (per block; the bundle is not a transaction). **STAGED 2026-10-12:** every row below is `pending` — the pure verifier is built and tested, and nothing on a connect path calls it until `SO-D12`'s cutover:

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-J29 | Bundle section form: a block's bundle references are in strictly ascending `h`, so no `h` repeats; each reference parses — its bitmap is exactly `⌈count / 8⌉` bytes for the `count` it states, padding bits zero; and the header root recomputes from them — `cSHAKE256_32("shekyl/archival-bundle-root-v1", n_le4 ‖ ref₁ ‖ … ‖ refₙ)` with `ref = seed ‖ h_le8 ‖ count_le4 ‖ bitmap ‖ prunable_hash`, unframed because a reference states its own count (*amended 2026-10-12 by `SCS-P39`: the row had read `n_le4 ‖ len₁_le4 ‖ ref₁ ‖ …` with `ref = seed ‖ h_le8 ‖ bitmap ‖ prunable_hash` — records-was*). Stateless: it reads no chain, so it runs on an alternative block at arrival | `rust/shekyl-chain-rules/src/archival/bundle_section.rs` `check_section` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §7.2, §7.3, §9.1 step 1 (`SCS-P17`, `SCS-P23`, `SCS-P39`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J29)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`SectionRefused::Malformed`, raised by `open_reference` where a section's references are decoded; `SectionRefused::OutOfOrder`; `SectionRefused::Root`; `SectionRefused::TooManyReferences`, a section the root's `n_le4` cannot count, refused where the old code panicked). First of nine rows J29–J37 for the bundle's admission checks, the block-level successors of CEN-J8–J10 and CEN-B4 (`SCS-P16`, `SCS-P34`); those rows are not retired here. **Numbering starts at J29:** J28 was minted by FN-DSA increment 3, then its own open change (merged 2026-10-13, PR #1046), and J17 stays REJECTED. **The section numbers these nine rows cite are those of the specification's bundle text (re-ruled 2026-10-11, §13.5–§13.6), which was in review as its own change** (merged 2026-10-12, PR #1040) ahead of the verifier (merged 2026-10-13, PR #1047). **Site amended 2026-10-14 (PR #1076):** `check_section` is defined in `rust/shekyl-chain-rules/src/archival/bundle_section.rs` and re-exported by the file module, so `crate::archival::check_section` is unchanged. The minted site named `rust/shekyl-chain-rules/src/archival/bundle.rs` — records-was. |
| CEN-J30 | Bundle section budget: each bundle one block admits is charged `max(count, 1)`, from the count its reference states, and the charges sum to at most `c · (⌊9·D / SEB⌋ + 1)`, `c = 2` (PROVISIONAL), `D` the largest among the epochs of the bundles in the section. The sum is taken from the references alone; it is compared where `D` is known, and on an alternative block above the fork point the comparison waits for the switch (*amended 2026-10-12 by `SCS-P39` and `SCS-P40`: the row had read "the `count(h)` of the bundles … sum to at most", under which a zero-draw bundle was free — records-was*) | `rust/shekyl-chain-rules/src/archival/bundle_section.rs` `check_section` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §7.4, §9.1 step 2 (`SCS-P20`, `SCS-P33`, `SCS-P40`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J30)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`SectionRefused::OverBudget`). **Site amended 2026-10-14 (PR #1076):** `check_section` is defined in `rust/shekyl-chain-rules/src/archival/bundle_section.rs` and re-exported by the file module, so `crate::archival::check_section` is unchanged. The minted site named `rust/shekyl-chain-rules/src/archival/bundle.rs` — records-was. |
| CEN-J31 | Bundle window and one per `h`: the bundle for block `h` is admissible only in a block `h_incl` with `h < h_incl ≤ h + W₂`, `W₂` read off the rule set's settlement schedule (an epoch too short to have a window admits none), checked of every reference in the section's form as well as of each bundle (`SCS-P41`); and no bundle for `h` is already admitted on it | `rust/shekyl-chain-rules/src/archival/bundle_section.rs` `check_section`; `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §7.1, §9.1 step 3 (`SCS-P14`, `SCS-P18`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J31)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`SectionRefused::OutsideWindow`, `BundleInvalid::OutsideWindow`, `AlreadyRevealed`). **Site amended 2026-10-14 (PR #1076):** `check_section` is defined in `rust/shekyl-chain-rules/src/archival/bundle_section.rs`; `verify_bundle` stays in `rust/shekyl-chain-rules/src/archival/bundle.rs`. The minted site named both functions in `rust/shekyl-chain-rules/src/archival/bundle.rs` — records-was. |
| CEN-J32 | Bundle count and record count: the `count` the reference states equals `count(h)`, so its pass bitmap — least significant bit first, already held to that stated count at J29 — is exactly `count(h)` bits (*amended 2026-10-12 by `SCS-P39`: the bitmap's length and padding were this row's until the kept part stated its count — records-was*); the prunable part is the witness key, the witness signature and whole 1,397-byte records; and the number of records equals the number of set bits | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` / `open_body` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §7.2, §9.1 step 3 (`SCS-P17`, `SCS-P35`, `SCS-P39`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J32)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::Count`, `RecordCount`, `BodyMalformed`); a reference that understates its count to pass J30 is refused here. |
| CEN-J33 | Bundle commitment: `cSHAKE256_32("shekyl/archival-draw-commit-v1", witness_pk ‖ seed)` over the bundle's witness key and seed equals `h`'s coinbase `0x0C`. Checked before either signature. The refusal is the mismatch; a view with no `0x0C` for a block it holds is not a verdict, since CEN-I20 puts one in every coinbase (`BundleUnanswered::DrawCommitment`, 2026-10-12) | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §4.2, §9.1 step 4 (`SCS-P1`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J33)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::Commitment`). |
| CEN-J34 | Bundle witness signature: the witness key's Ed25519 + FN-DSA-1024 signature (scheme 3, domain `shekyl/archival-witness-bundle-scheme-v1`) verifies over the bundle commitment `frame("shekyl/archival-serve-credit-bundle-v2", network_id, [kept, r₁ ‖ … ‖ rₙ])[..64]`, the network id the verifying node's (`Trust::network_id`). Checked before any receipt | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §6.2, §7.3, §9.1 step 5 (`SCS-P35`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J34)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::WitnessSignature`). |
| CEN-J35 | Bundle record `attempt`: every record's `attempt` is below `K = 3`, the reads the witness may make of one draw | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §3, §5.2, §9.1 step 7 (`SCS-P13`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J35)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::Attempt { draw }`). |
| CEN-J36 | Bundle record anchor: every record's `anchor_height` is below `h`, so nothing above `h` enters a bundle's validity | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.1 step 8 (`SCS-P32`, amending `SCS-P7`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J36)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::Anchor { draw }`). |
| CEN-J37 | Bundle receipt: for each set bit `j`, the pair `(P, s)` is derived as draw `j` at `h` (§4.4) at the issued counts visible at `h`, and `P`'s Ed25519 + FN-DSA-1024 receipt (scheme 3, domain `shekyl/archival-receipt-scheme-v1`) verifies under `P`'s receipt key from the `h_open(E)` snapshot over `nonce ‖ anchor_height_le8 ‖ block_hash(anchor_height) ‖ shard_id_le8 ‖ delivery_digest`, the nonce recomputed from `(seed, block_hash(h), j, attempt)` | `rust/shekyl-chain-rules/src/archival/bundle.rs` `verify_bundle` | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §4.4, §5.2, §6.1, §9.1 steps 6–8 (`SCS-P19`) | **Implemented 2026-11-09 (the switch's C3, `SO-D12` 4b, PR #1327):** `validate` runs it through `rules::bundle_admission::admit`, registry `implemented(crate::rules::bundle_admission::J37)`. Minted 2026-10-12 (PR #1047, merged 2026-10-13): the refusal is typed and tested against a fixture view (`BundleInvalid::Receipt { draw }`). |

### 4.K Reorg / alternative chains

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-K1a | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Alt-chain DERIVED height must be ≥ 1 (alternative genesis structurally impossible) | **Rust (as of 2026-10-11):** the store's construction — `AltChain::build` (`rust/shekyl-chain-store/src/store/alt_view.rs`) walks the alt entries to a **recorded** root, so an alt chain's connecting height is `root + 1 + entries ≥ 1` and the alt tier reads it from the view's tip; registry `held_by_store("shekyl-chain-store", "a_chain_through_two_alt_entries_reaches_a_recorded_row")` (DRS-E5 `E5-18`). UPDATE 2026-10-11 (DRS-E5 `a4`): flipped from `pending`. Also `alt_window_plan` (`rust/shekyl-difficulty/src/alt_window.rs:52`, R1b crossing). **C++ (frozen, `DEL-009`):** belt at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1209` ahead of the FFI call at `:1244` (re-pinned 2026-10-11 from `:1449`, which predated the hard-fork deletion) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q1b(i) (ratified 2026-09-04) | Split from CEN-K1: the original row conflated the self-claimed and derived heights (two conditions wearing one row — §5.3). Rust owner + fail-loud belt; falsifier = any second C++ re-spelling of the comparison |
| CEN-K1b | at `c72048125560c11112daaf464a6acfa65cc3e1da`  An alt block whose miner-tx CLAIMS height 0 is rejected first (cheapest exit, before checkpoints/attestation/PoW) | **Rust (as of 2026-10-11):** `rust/shekyl-chain-rules/src/rules/alt.rs` `K1b` (a `FormRule`: the claim is about the input, not the chain — `reject_block_form`'s ground kept), the first step of `alt_against` before any header is read; registry `enforced_at`, test `a_height_zero_claim_is_refused_before_anything_is_read`. UPDATE 2026-10-11 (DRS-E5 `a4`): flipped from `pending`. **C++ (frozen, `DEL-009`):** at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:1982`–`:1988` (re-pinned 2026-10-11 from `2153–2158`, which predated the hard-fork deletion) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q1b(ii) (ratified 2026-09-04) | Split from CEN-K1. An ORDERING arm: the full rule is prevalidate's claimed-equals-derived equality; `reject_block_form` is CORRECT (a height-0 claim is about the input, not our state — stated against the mechanism's opposite instances). Falsifier = the arm acquiring any job beyond ordering |
| CEN-K2 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Alt-chain linkage: the stored alt chain must connect to the main chain at the claimed height with matching hashes (asserted while rebuilding) | **Rust (as of 2026-10-11):** `rust/shekyl-chain-store/src/store/alt_view.rs` `AltChain::build` — walks `previous` from the candidate's parent through `alt_blocks` to a hash `block_heights` holds, or refuses with `AltCannot::Unlinked { at }` naming the first hash neither table holds (the C++'s orphan branch, at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:2350`–`:2355`, `SHEKYL_BLOCK_INGEST_ORPHANED`, as a typed refusal); a stored row that does not decode, hash to its key or sit at its height is SI-7, a fault. Registry `held_by_store("shekyl-chain-store", "the_orphan_is_unlinked_at_the_first_unheld_hash")` (DRS-E5 `E5-18`). UPDATE 2026-10-11 (DRS-E5 `a4`): flipped from `pending`. **C++ (frozen, `DEL-009`):** 2083–2135 (`build_alt_chain` rebuild asserts) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q3a (ratified/signed 2026-09-04) | Ratified orchestration: parse, height-sanity, connection, parent-in-main asserts, all fail-closed |
| CEN-K3 | An alt block already stored as an alt block is rejected | **Rust (as of 2026-10-11):** `rust/shekyl-chain-store/src/store/alt.rs` `insert_alt_block` refuses a hash the store already holds with `AltCannot::AlreadyHeld` — the C++'s three layers (add-path assert, routing leg, `MDB_NODUPDATA` belt) re-specified as the one typed refusal (SAL-4); registry `held_by_store("shekyl-chain-store", "insert_of_a_held_hash_and_remove_of_an_absent_one_are_refusals")` (DRS-E5 `E5-18`). UPDATE 2026-10-11 (DRS-E5 `a4`): flipped from `pending`. **C++ (frozen, `DEL-009`):** 2410 add-path assert; A1 routing leg :3075; DB belt `MDB_NODUPDATA` db_lmdb.cpp | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q3a (ratified/signed 2026-09-04) | RC-148 ⇒ merged (DB belt site added). Ratified: triple-layer duplicate rejection, belts named |
| CEN-K4 | Alt blocks are accepted into storage after: version (CEN-B1/B2), linkage to the main chain (CEN-K2), timestamp FTL + strict median over the newest-11 window (CEN-C1/C2 per C2-R3), checkpoint, PoW at alt difficulty (CEN-D1/D5), and **prevalidate**-only miner-tx checks; `validate_miner_transaction`, `check_tx_inputs` and the curve-root check are deferred to promotion. The C++ ladder additionally runs attestation (CEN-B4) after PoW and before prevalidate — behind PoW since `4932b769b` (2026-09-13); the row previously listed it second, which was the order at ratification. **The Rust alt tier has no attestation step** (`DRS_E5_POOL_ALT_PRUNE.md` `E5-Q4`, ruled β 2026-10-11): the cheap tier makes no chain-state read, and CEN-B4's bond-key read is chain state — promotion-tier on CEN-B5's ground (an unexecuted alt chain cannot answer it; promotion validates against executed state), so the alt block's bundle section is judged at promotion (CEN-J29–J37, CEN-K5b), as B4 judged its witness until the switch's C3 deleted it; the C++ step is frozen with the path (`DEL-009`) *(row amended 2026-10-11 with the E5 `a4` census commit)*. UPDATE 2026-10-12: the Rust tier's header ladder opens with the parent link (CEN-A2) before C1/C2 — the C++ ladder has no such step because `build_alt_chain` is driven from the candidate's `prev_id`, and the Rust store's `AltChain::build` is too, but `alt_against` judges a view it did not build, so it checks the link as `validate` does (`DRS_E5_POOL_ALT_PRUNE.md` §2.1, review finding 2026-10-12) | 1974–2254 (`handle_alternative_block`, the admission ladder in execution order: `:1993` checkpoint gate, `:2001` version, `:2019` linkage, `:2067` timestamp, `:2075` checkpoint, `:2116` PoW, `:2135` attestation, `:2141` prevalidate, `:2254` store; re-pinned 2026-10-11 — the earlier pin `2152–2427` predated the hard-fork deletion) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q1a (ratified/signed 2026-09-04) | The two-tier admission contract RATIFIED as deliberate defense economics: PoW-at-alt-difficulty inside the cheap tier prices the attacker's staging at the fork point's own difficulty while bounding the victim's per-block cost (§5.1 intervals-not-averages constraint). §3.5 table. Falsifier = a demonstrated cheap-tier cost asymmetry (share-sampling shape) |
| CEN-K5 | Promotion re-validates every block through the full 4-arg main-chain path (all §4.B–§4.J rules); any failure rolls back to the pre-switch chain and discards the failing alt suffix | **Rust (as of 2026-10-15):** `rust/shekyl-chain-ingest/src/switch.rs` `switch` — every alt entry through `validate` → `connect` inside the switch's one `store.write`; a verdict aborts the transaction (the pre-switch chain is the store) and the failing alt suffix is removed in a write of its own; registry `held_by_store("shekyl-chain-ingest", "a_promoted_block_that_fails_validate_rolls_back_and_removes_its_suffix")` (DRS-E5 a5). **C++ (frozen, `DEL-009`):** 1425–1462 | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | Q1a: promotion re-validation ratified as the containment for the admission subset; prior notes: RC-138 merged |
| CEN-K5b | Each promoted block's credit-wire attestation witness is re-supplied from the hash-keyed alt table (and each demoted block's is captured off its height row before the pop), so the witness survives reorgs in both directions | **Rust:** the sidecar is the block's bundle references (`SO-D12` 4b, C2). Promoted — the plan carries the alt row's references and `switch` refuses a formed block whose references are not its row's, so promotion's `validate` (CEN-J29–J37) judges the row's; demoted — `ReadSnapshot::candidate_at` reads the references off the height row before the pop and the demoted row is written from the tier's verdict over that candidate (`rust/shekyl-chain-ingest/src/switch.rs`, `rust/shekyl-chain-store/src/store/read.rs`); registry `held_by_store("shekyl-chain-ingest", "tampered_references_on_an_alt_row_fail_promotion_k5b")`. The scenario's blocks admit no bundle, so no test carries a non-empty honest section both ways; the test plants one and J29 refuses it. **C++ (frozen, `DEL-009`):** 1436–1438, 1411–1418, 2469–2477 | C | 1 | spec | [`ARCHIVAL_CREDIT_WIRE.md`](../completed/ARCHIVAL_CREDIT_WIRE.md) §3 (CW-2) | |
| CEN-K6 | Reorg trigger: alt cumulative difficulty **strictly greater** than main (equal stays). **Ruled**: strictly greater switches, equality keeps. *[Re-keyed 2026-11-03 (S1, design review 2026-11-03): the checkpoint-forced arm is deleted; work is the only input.]* | **Rust:** `rust/shekyl-difficulty/src/fork_choice.rs` `fork_choice(current, alternative)`, the comparison's one implementation (`KeepCurrent` / `Switch`), matched in `rust/shekyl-chain-ingest/src/switch.rs` (`offer`, and re-derived on the actor in `switch`). Vectors `docs/test_vectors/FORK_CHOICE_V2.json`. Registry `held_by_store("shekyl-chain-ingest", "a_heavier_branch_switches_and_equals_the_branch_connected_directly")`. | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | Q1a/Q1b: the comparison's ONE implementation is `shekyl-difficulty::fork_choice` behind `shekyl_difficulty_fork_choice`; C++ marshals and consumes the verdict; shared vectors `FORK_CHOICE_V1.json`. Prior: RC-136/137 merged |
| CEN-K7 | Demoted main-chain blocks re-enter as alt blocks (witness carried); a demoted block the cheap tier refuses is SI-27, which halts the writer | **Rust:** `rust/shekyl-chain-ingest/src/switch.rs` `switch` — each demoted block judged by the cheap tier (`alt_against`) over the chain below it on a snapshot taken before the write, and its row written from that verdict (AL1). **The failure arm differs from the C++, by ruling (2026-10-15, `DRS_E5_POOL_ALT_PRUNE.md` §2.3):** a refusal is SI-27, a store whose chain fails its own rules, not a block to log and drop. Registry `held_by_store("shekyl-chain-ingest", "a_heavier_branch_switches_and_equals_the_branch_connected_directly")` (the demoted blocks are alt rows afterwards); SI-27's fixture is `a_demoted_block_the_tier_refuses_halts_the_writer_si27`. | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | Q1a: demote-re-entry on difficulty switches, discard on checkpoint-forced switches — ratified as intentional mechanism (the flip-flop terminator); prior: RC-139 merged |
| CEN-K8 | Alt bookkeeping's `already_generated_coins` is a documented approximation (coinbase-paid, not subsidy); nothing consensus-bearing reads it; promotion re-reads the ledger, and the post-reorg miner notification reads DB cumulative supply, not the alt copy | 2277–2303, 1504–1524 | C | 2 | ratified | **RULED C2-R1b (ratified 2026-09-03)** — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b | UPDATE 2026-10-11 (DRS-E5 a4, [`DRS_E5_POOL_ALT_PRUNE.md`](../completed/DRS_E5_POOL_ALT_PRUNE.md) §2.1 "K8"): **the Rust alt row carries no supply word** — `AltBlock`/`AltBlockFacts` lose `coins_generated` at `SCHEMA_VERSION` 24; the ratified reason for keeping it ("deleting the field would change the persisted `alt_block_data_t` layout, rule 142 fence") was about the C++ store, now frozen (`DEL-009`), and for the Rust store rule 142's fence is the version bump, so the disposition is re-anchored (rule 21) from *kept* to *deleted*; the row holds as a layout pin (`codec::alt_tests::an_alt_row_has_no_supply_word`), registered `held_by_store` in the census-arms commit. Q1a (C2-R1b, as ruled): ratified-and-kept — approximation by construction, nothing consensus-bearing reads it, deleting the field would change the persisted `alt_block_data_t` layout (rule 142 fence); prior: RC-140/141 merged |
| CEN-K9 | Alt-block pool-supplement txs must pass NIC and enter the main pool (`relay_method::block`) or the alt block is rejected | 2329–2376 supplement gate; tolerance producers :870 (pop-return), :2347 (supplement), :5932 (return-taken, trusted-prior-verification) | C | 2 | ratified | [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5.5 Q1c (ratified/signed 2026-09-04) | Ratified NIC-or-reject, with the tolerance fixed to THREE in-daemon producers each with its own meaning (the amendment: :5932 re-enters on trusted prior verification, dependency armed in Q2a); import feeder named; falsifier = any NEW feed site — and the gate is RUN, not cited **Rust (DRS-E5 PR-b, 2026-10-17):** `form` judges every listed body on its bytes at its slot before the cheap tier runs, so a body that fails NIC refuses the alternative; AL1 stores the bodies beside the alt row (`alt_block_bodies`) and the switch promotes from them (AL8), whatever the pool decided; `shekyl_mempool::Pool::supplement` offers the stored bodies to the pool door for relay only. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-K10 | **Deleted (2026-10-17, DRS-E5 PR-b; maintainer ruling on #1102).** Pool `add_tx` with `kept_by_block` stored a block- or reorg-sourced transaction whose input check failed, as `verification_impossible`, because a further reorg might make it valid again. The flag meant the pool was doubling as the chain's body store, inherited from the 2014 CryptoNote code, not a Monero patch: that chain stored an alternative block as its header and transaction hashes only, so every block's bodies, main and alternative, passed through the pool, and a popped block's were pushed back into it. Every special case followed from that (conflicting spends, held despite failing, fee and policy skipped, never shed for space, a longer life). The Rust chain store holds every alternative and demoted block's bodies (`alt_block_bodies`, AL1–AL3, AL8; the review of #1102, B1), so a switch in either direction never asks the pool. What retention had left was a returned transaction the current chain refuses: never relayed, never selected, its fee possibly unverified, recoverable only by a switch back, which now connects it from the store. A returned transaction runs the whole door like any arrival and is dropped if refused; `Standing::Kept`, the kept cap and the kept lifetime are deleted, and so is the `ConsensusRow` entry. Supersedes `E5-Q1`'s 2026-10-11 retention clause | tx_pool.cpp:304–357 | C | 3 | — | [`DRS_E5_POOL_ALT_PRUNE.md`](../completed/DRS_E5_POOL_ALT_PRUNE.md) decision log (2026-10-17, the rulings on #1102) | |

### 4.L Storage layer (constraints that reject chain data at write time)

[SANITY]-class corruption guards and IO-error guards are counted once as CEN-L13, not row-per-throw; rows here are chain-rule enforcement. All paths `src/blockchain_db/`.

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-L1 | **Rule (as minted by C2-R8 Q6): no key image may appear twice among one block's inputs** — the intra-block half of key-image uniqueness; the chain-wide half is CEN-I7's clause, both evaluated by the validator against the same `ChainView`. **At the pin the tree enforces it only here:** `add_spent_key`'s `MDB_NODUPDATA` put throws `KEY_IMAGE_EXISTS` (covers chain-wide and intra-block duplicates in one txn), caught at blockchain.cpp:6115 → block rejected. The pre-DB `check_for_double_spend` is dead (§5) | lmdb/db_lmdb.cpp:1429–1440 (census cited :1411–1425 and blockchain.cpp:6397 at `ab3cc98e6`; re-located at `c405fac0a`) | C | 2 | ratified | [`CONSENSUS_C2_R8_STORE_PLACEMENT.md`](../completed/CONSENSUS_C2_R8_STORE_PLACEMENT.md) §7.1 (rule minted, arm A + B), §7.2 (the intra-block table); belt `SI-1` in [`STORE_INVARIANT_REGISTER.md`](STORE_INVARIANT_REGISTER.md) | RC-144, RC-150, RC-99 (enforcement note) ⇒ merged. Recorded judgment disagreement: RC read this bucket 1 (FCMP nullifier); the *commitment* is CEN-I7's (bucket 1). Inverse spot-check row. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 2.** The placement question is ruled: the storage flag is a **belt** (`SI-1`, fatal, never a verdict) and the rule is the validator's. Register row born UNREVIEWED (CSR §5.4.1); the negative fixture (a block with a sibling-tx duplicate key image, asserting `InvalidBlock { rule: CEN-L1 }`) is the deliverable with the implementation |
| CEN-L2 | A connecting block's `prev_id` must exist and sit at height−1 — wrong-height throws `BLOCK_PARENT_DNE` (:962); missing parent throws `DB_ERROR` (:959); genesis exempt. Block blobs are appended at `m_height` (`MDB_APPEND`) so stored height is strictly increasing | lmdb/db_lmdb.cpp:951–963, 973–978 | C | 3 | — | C2-R8 §7.1: the rule is CEN-A2's (bucket 2, R1c); the store keeps the parent-at-height−1 / one-block-per-height constraint as `SI-2` (fatal). `BLOCK_PARENT_DNE` ceases to be a consensus outcome | RC-145, RC-146 ⇒ merged. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** — absorbed into CEN-A2; belt registered |
| CEN-L3 | Duplicate block hash (`BLOCK_EXISTS`) and duplicate tx hash (`TX_EXISTS`) reject at write | lmdb/db_lmdb.cpp:948–949, 1071–1074 | C | 3 | — | C2-R8 §7.1: main-chain block-hash uniqueness follows from `SI-2`; listed-tx uniqueness is CEN-G1's (R5); **miner-tx uniqueness is a corollary of CEN-F5** (coinbase height binding — two main-chain miner txs cannot share a hash while F5 holds; alt blocks are stored whole under K3's idempotent put, so `txs` never sees an alt miner tx). Belt `SI-3` (fatal). **Reversion clause: if R5 rules F5 other than as-is, the miner-tx half is re-derived and a validator rule minted** | RC-143, RC-147, RC-174 ⇒ merged. Belt behind CEN-A1/G1 — and for the **miner tx** (absent from `tx_hashes`, uncovered by CEN-G1) `TX_EXISTS` is the *only* connect-time uniqueness check at the pin. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** with the F5 reversion clause; `SI-3` holds regardless of how R5 rules |
| CEN-L4 | The base `add_block` recomputes the block hash (identity never trusted) but stores contained txs under the header's claimed hashes verbatim — content/hash agreement lives upstream (CEN-G2); `blk.tx_hashes.size() == txs.size()` is asserted at store time | blockchain_db.cpp:459, 477–480; count belt :455–456 | C | 3 | — | C2-R8 §5 (Q4): identity is CEN-B6's; the validator derives every hash once and a `ValidatedBlock` carries `(TxHash, Tx)` pairs, so the count belt is the type. The store-side recompute is **deleted, not moved** | RC-175 ⇒ merged. Recorded absence, §6. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** |
| CEN-L5 | DB input-type whitelist duplicates CEN-H5 at write time; unknown bond-post kinds fatal | blockchain_db.cpp:398–402, 363–366 | C | 3 | — | C2-R8 §7.1: dissolves — `ValidatedBlock`'s inputs are a Rust `enum`, the whitelist is match exhaustiveness; CEN-H5 remains the rule. A check you can delete beats a check you relocate | **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** |
| CEN-L6 | Every stored output must carry an outPk commitment and yield an output pubkey; coinbase/emission loud amounts store as amount-0 plus the real commitment | blockchain_db.cpp:424–434; lmdb/db_lmdb.cpp:1274–1277, 1361–1368 | C | 3 | — | C2-R8 §7.1: presence is by construction — the typed output carries a `Commitment` (CEN-H8 count, CEN-H17 canonicity remain the rules). **The amount-0 indexing of loud amounts is arm C → R8b-2** (§10): named as a question, not ruled | RC-149 ⇒ merged with a recorded judgment disagreement: RC read the amount-0 indexing bucket 1 (amount-0 CT design); no record names the indexing choice. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** — the store constraint leaves; R8b may mint a new row if the indexing is ruled consensus-visible |
| CEN-L7 | Archival connect-writers are fatal verify-backstops (never soft-skip): emission claim requires the bond record, re-runs the claimed-epochs dedup and claimability (already-claimed or unclaimable epoch aborts the connect); bond folds' Rust verdicts abort on failure (missing record, fold fail, holdings invariant breach) | blockchain_db.cpp:301–395; lmdb/db_lmdb.cpp:6428–6484, 6541–6597, 6746–6789 | C | 1 | spec | WS-2 journaled check-and-set (E3); [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) (pinned 2026-06-07) | RC-176, RC-179 ⇒ merged. Checkpoint-fast-path belt. Rust (DRS-E4 commit 4, 2026-09-30): `shekyl-chain-rules/src/archival` `L7`, the archival transition in `validate` — a serve credit, post or claim the folds cannot apply (unparseable vin, no record, second join, wrong debit, no open interval, unknown kind, unsettled or already-claimed epoch) **refuses the block at its input** rather than aborting a write (since E6 slice 8 rows 3–5, 2026-10-04, the bond-state arms — no record, second join, wrong debit, no open interval — are belts beneath J4 and J14/J16/J18, which refuse first on their own rows; L7 fires on them only for a kind no rule names); a record-shaped fold failure (floor, ordering, log cap, counter range) is `Corrupt::BondRecordInvariant` → SI-7, the store's belt, not a refusal. The delta it derives (`ArchivalDelta`) is what the store writes and is constructible nowhere else (`ARW-Q1`). Witness (amended 2026-09-30): the single-block arms on redb through `ChainStore::connect` with builder-made posts riding a real spend — `shekyl-chain-ingest/src/scenario_archival_tests.rs` (`pipeline` feature); the arms over a persisted record (release, reinstate, second join, claim) are E4 commit 5's, since CEN-G10 refuses the same-block route to them |
| CEN-L8 | Two hooks at each settlement boundary, both inside `BlockchainDB::add_block` and therefore in one write txn: **epoch close** — Rust fold freezes budget(E), r_market and sigma-work rows, accrual-sum overflow aborts (never mints); and **settlement** — a `(passes, issued)` fold refusal aborts the same `add_block` write txn. The settlement clause is homed in the **slash scheduler's per-epoch pass**, NOT at the epoch-close event (`SO-D7`) | epoch close: at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/lmdb/db_lmdb.cpp` `BlockchainLMDB::process_archival_epoch_close_at_height` (:8385–8506; `shekyl_archival_epoch_close_compute` (deleted, `DEL-008`) :8411, accrual-overflow abort :8477); hooks: at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` `process_archival_slash_at_height` (:696) one line above `process_archival_epoch_close_at_height` (:697), both in `BlockchainDB::add_block` (:435–702) — **site column re-resolved at `ba4b3c73a` (2026-09-12); the previous anchors (`:8326–8442`, `hook :654–655`) had drifted onto live curve-tree code, so the probe succeeded on the wrong subject** | C | 1 | spec | [`ARCHIVAL_BUDGET_SCHEDULE.md`](ARCHIVAL_BUDGET_SCHEDULE.md); [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md); [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §3.5 | RC-177 ⇒ merged. **The DB is the enforcement site.** Settlement-clause locus corrected 2026-09-12 (`SO-D7`): a refusal thrown from the slash pass reaches `Blockchain::handle_block_to_main_chain`'s `catch` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/cryptonote_core/blockchain.cpp`) → `m_batch_success = false`, which gates `batch_stop()` (:6692), so the clause holds verbatim at that home. The clause's **production caller is ruled-blocked on `SO-D8`** (`ARCHIVAL_SETTLEMENT_WRITER.md` §5.1), not missing. Rust (DRS-E4 commit 4, 2026-09-30): **by construction** — the close is a derivation `archival::transition` performs at the height it is due and carries on the delta (`EpochClose`), not a per-block predicate; the accrual fold `archival::accrue` returns the overflow the C++ aborted on as `Corrupt::AccrualOverflow` → SI-8 (falsifier `l8_an_accrual_that_overflows_is_a_corrupt_view`) **UPDATE 2026-10-08 (`SO-D10`):** the settlement clause has a Rust home and no C++ one. Rust: the slash pass settles each epoch before it slashes on it (`Transition::settle`, in the rules crate's archival transition) and the rows ride the delta (`Settlement`). A fold refusal is **not** an abort of the block's write as a verdict: by `SO-D8d` it is `Corrupt::SettlementIntegrity` → SI-25, a halt of this node's writer, and the block is not invalid (falsifiers `an_index_that_does_not_fold_to_its_digest_halts_the_slash_pass`, `a_settlement_integrity_fault_is_si25_under_the_check_it_failed`). C++: `set_archival_settlement` is deleted (`SO-D10e`); the store has no settlement writer, so the clause's C++ caller is not blocked, it is absent **UPDATE 2026-10-09 (`SO-D11`):** the Rust close freezes `budget(E)` and nothing else (`Transition::close`). The `r_market` and sigma-work rows of `E` are written by the slash pass of `E`, at `slash_deadline_height(E)`: it settles `E`, slashes on its Missed rows, then gathers (`Transition::gather`, called from `scan_epoch`), and the gather rides the delta beside the settlement rows. A pair is credited iff its settlement row for `E` is Served. `SI-21` is two write sets: the close freezes the budget, the slash pass settles whole, each insert-once on `E`. With no draw issued no pair is Served and the Rust sigma-work row is zero for every epoch, so the Rust validator does not become consensus (`DEL-008`) before the draw is live. The C++ epoch-close hook is unchanged and freezes all three rows until `DEL-008` ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §15) |
| CEN-L9 | Slash processing at each height: missed-baseline slashes apply via Rust interval verdicts; no-bond / shard-not-held / interval-decision-fail / bonded-underflow / burned-overflow is FATAL | lmdb/db_lmdb.cpp:6193, 5911–6042 | C | 1 | spec | [`ARCHIVAL_FAILURE_CONFIRMATION_PIN.md`](../completed/ARCHIVAL_FAILURE_CONFIRMATION_PIN.md) §1 (m=11/n=13, genesis-frozen); [`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md); `config/consensus_constants.json` | RC-178 ⇒ merged. Rust (DRS-E4 commit 4, 2026-09-30): **by construction** — the scan is `archival::transition`'s over the view's records and its result rides the delta (`Slash`); the fold `archival::apply_slash` returns shard-not-held and bonded-underflow as `Corrupt::BondRecordInvariant` → SI-7 (falsifier `l9_slashing_a_shard_the_record_does_not_hold_is_a_corrupt_view`); the interval-decision failure is unrepresentable (`slash_open_interval_to_append` returns an `Option`) and burned-overflow is the `total_burned` accumulator's fold, SI-8 where the phase body sums the delta's `Slash.burned` (commit 5). A persona with no record is not scanned, so "no-bond" has no site **UPDATE 2026-10-08 (`SO-D10`, `ARCHIVAL_SETTLEMENT_WRITER.md` §14):** the Rust scan decides on settlement rows. A pair is a candidate only if its row for the epoch is Missed (fewer than 2 passes among 3 draws selected by beacon); the window passes over an unobserved epoch (`SO-D10b`) and stops at the record's standing, at `n` observations and at the retention horizon (`SETTLEMENT_RETENTION_EPOCHS`, ruled 2026-10-09). With no draw issued — every chain until the secret draw lands — it slashes nothing (`SO-D10a`; falsifier `an_empty_index_settles_nothing_and_slashes_nothing`). **The C++ scan is unchanged and stays consensus until `DEL-008`:** any pass, on the one-challenge beacon. The two differ by ruling, not by defect |
| CEN-L10 | Segment freezes at each height: first-crossing rule over the append-only leaf count; a frozen segment's layer-2 sub-root must exist in the tree; the registry row is CREATE-only (`MDB_NOOVERWRITE` — a second freeze of the same shard is FATAL, the O-2 overwrite adversary refused) | lmdb/db_lmdb.cpp:8035–8085; CREATE-only :8588–8592 | C | 3 | — | [`ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md`](ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md) §5.2; O-2 CREATE-only; `PDM-Q12`; `DRS_E1_SARCH.md` SAR-5 | RC-173 ⇒ merged. **DB-only** — no Blockchain duplicate check. **UPDATE 2026-10-28 (the store flip): 1 → 3.** The C++ freeze and its table are deleted. The Rust side never ports the freeze, and `census.rs` drops the entry |
| CEN-L11 | Curve-tree growth per block: every accepted output becomes a leaf (`shekyl_construct_curve_tree_leaf` over key ‖ commitment ‖ the `0x07` entry's commitment point, whose x-coordinate is the 4th scalar — `PL-D3`), added **pending** with a maturity height. The tree-**grow** verdicts abort on failure, and since 2026-09-04 so does the leaf-**construct** verdict (it previously did not) — a false return at :586–589, and the two `continue` arms beside it, used to drop the output from the tree with no verify-time twin. All three now abort (2026-09-04); they were unreachable through admission even before, so this was a latent surface rather than the live loss the row implied — CSR §5.4.1 CEN-L11 carries the walk; **re-reviewed CHECKED-CONFORMANT at `ab4693d0e`** (2026-09-04, containing PR #609's merge) | blockchain_db.cpp:500–617; lmdb/db_lmdb.cpp:8964–9166 | C | 1 | spec | [`CURVE_TREE_CLIENT.md`](CURVE_TREE_CLIENT.md); [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) | soft-skip = a deterministic but permanently unspendable output; FOLLOWUPS row **closed 2026-09-04** when the arms were made fail-closed (owner repointed here) **Rust (re-classed 2026-10-15, R4): `by_construction(crate::drain::tree_after, "l11_an_accepted_output_left_out_of_the_tree_is_a_different_root")`.** Growth has no rule type (DRS-E3 Round 1; the module docs of `shekyl_chain_rules::drain`) — and the row still binds, because CEN-B5 judges the next header's root against the root `tree_after` derives from every output the chain recorded: a drain that left one out is another root, refused at B5. The falsifier drops each output in turn and the root moves each time (the drain module's tests) |
| CEN-L12 | Deferred-insertion maturity IS the spend-maturity rule: coinbase leaves enter the tree at height+60, all other outputs at height+`CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE` (10); `tx.unlock_time` plays **no** role in when an output becomes spendable | blockchain_db.cpp:531–575; drain :583 (impl lmdb/db_lmdb.cpp:8589) | C | 1 | spec | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) §7 step 1 ("Maturity is enforced by universal deferred tree insertion") | the spec's "staked: max(effective_lock_until…)" arm does not exist in code (claim-era, retired) — §7. Third leg of the unlock_time triple-divergence (§6); CHECKED-CONFORMANT with CEN-L11 since 2026-09-04 (CSR §5.4.1) **Rust (re-classed 2026-10-15, R4): `by_construction(crate::drain::tree_after, "l12_a_coinbase_leaf_joins_at_sixty_and_a_listed_leaf_at_ten_and_neither_earlier")`** — by the same reasoning as CEN-L11: maturity is the drain's source arithmetic (`drain::sources`), the root B5 judges is derived from it, and `unlock_time` is not an input. The falsifier connects every height from h to h+70 and finds the coinbase leaf only at h+60 and the listed leaf only at h+10 (`drain_tests.rs`) |
| CEN-L13 | Corruption/desync guards throughout the write and pop paths (serve-credit re-parse, bond-counter overflow, journal-vs-tip belts, trim bounds, pruned-pop refusal, …) abort the operation rather than storing inconsistent consensus state | blockchain_db.cpp / lmdb/db_lmdb.cpp per traversal | C | 3 | — | C2-R8 §7.1: not chain rules — arm B, classed into the register: cell decode `SI-7`, accumulator arithmetic `SI-8`, journal-vs-tip `SI-6`, trim bounds `SI-5`; **pruned-pop refusal is `StoreCannot`** (a capability, misfiled as a guard) | counted as one row: sanity class, not independently ratifiable chain behavior. **UPDATE 2026-09-14 (C2-R8, §7 #20): 4 → 3** — [`STORE_INVARIANT_REGISTER.md`](STORE_INVARIANT_REGISTER.md) owns them |
| CEN-L14 | DB-absent uniqueness (deliberately verify-side only): serve-credit pass bits, bond records (JoinMarket p_id), budget accrual rows, witness rows, curve-root heights are flag-0 overwrites | lmdb/db_lmdb.cpp:5168–5181, 5591–5615, 4916–4928, 9663–9672, 9618 | C | 4 | examined-disposition | C2-R8 §7.3 ruled the **mechanism** (every keyed write is a declared `insert` or `upsert`; silent overwrite unrepresentable) and found each of the five semantics **unnamed by any document — arm C**, routed as R8b-3…R8b-7 (§10) | recorded absences; the PC-D4 comment at blockchain_db.cpp:775–786 records the bug class this tolerance once masked. **UPDATE 2026-09-14 (C2-R8, §7 #20): stays 4, class `none` → `examined-disposition`.** R8 examined; R8b names — one word per site once ruled. **Walked 2026-10-18 (DRS-X PR 2, `DX-Q9`):** the three sites that outlive SO-D12 are named against their Rust write. **Bond records (R8b-4):** `insert` at the JoinMarket and `replace` of a present row for every later change (`archival_write.rs` `write_bond_records`); a second join is fatal (`SI-19`) and a change to an absent persona is fatal (`SI-20`), so the record's p_id uniqueness is CEN-J14's verify with the store's belt beneath it. **Budget accrual rows (R8b-5):** `upsert`, intended: the row is the open epoch's running total, rewritten by every connect of epoch `E` (`write_accrual`), held to one row by `SI-23` and removed in the closing connect. **Curve-root heights (R8b-7):** `insert` (`store/connect.rs`, `curve_tree_roots[h + 1]`), Q4's ruling confirmed at the site; no rewrite case exists (`SI-4`). The other two sites, serve-credit pass bits (R8b-3, an `upsert` today) and witness rows (R8b-6), are deleted by SO-D12's merged increment (`ARCHIVAL_SETTLEMENT_WRITER.md` §16.3: the attestation path and the serve-credit table), the lane of #1113 and #1114. **L14 closes on the later of this walk and that deletion** |
| CEN-L15 | `bi_cum_rct` holds this block's RCT count only. The cumulative arm (`blk.major_version >= 4`) was deleted 2026-10-05; the field stays, written and unread | lmdb/db_lmdb.cpp:1019 | C | 3 | — | rule 60: `RCTType*` named in the deleted-from-construction list; "delete the dead branch" for Monero-era version dispatch | [m] RC-180 ⇒ minted at RC's bucket. **UPDATE 2026-10-06:** §10 R5 executed 2026-10-05 — the arm is gone. The field remains a per-block write with no reader. Bucket stays 3 until the schema bump or the store replacement deletes the field |
| CEN-L16 | **A consensus predicate evaluated inside the store layer (R8-class placement, minted 2026-09-23 by S-ARCH's pre-flight):** the as-of-height holdings fold — *did `P` hold shard `s` at height `h`* — the operand of CEN-J8 (serve-credit acceptance at `H_fire`) and of the slash writer's eligibility check (CEN-L9), is computed by `BlockchainLMDB::archival_bond_holds_shard_of`: held at tip ⇒ held from the shard's add-epoch + 1 (P2B-7 Pin 5) or back to join for a complete tree; not held at tip ⇒ held at `h` iff a logged slash strictly above `h` removed it, by a **range scan over `archival_slash_log`** (`archival_slash_removed_holding_after`) — the pop-reversal journal read forward as consensus history; a `held_shard_ids` / `shard_add_epochs` desync is FATAL. **C2-R8 did not census it:** R8's eight L-rows were drawn from `add_block` / `pop_block` (the write paths); this is a *read*, and the sweep did not cover reads (`DRS_E1_SARCH.md` SAR-2, SAR-7; the census-lane question in `FOLLOWUPS.md`, third ground) | lmdb/db_lmdb.cpp:4889–4950 (the fold), :4804–4870 (the slash-log scan), :4943 (the FATAL); consumers blockchain.cpp:4874 (serve-credit verifier, `PDM-Q3`), lmdb/db_lmdb.cpp:5381 (slash eligibility) | C | 1 | spec | [`DRS_E1_SARCH.md`](../completed/DRS_E1_SARCH.md) §6 SAR-2 / SAR-7, `SAR-Q7` (RULED: the *port* travels with E4's journal ruling — the fold to `shekyl-archival-retention` as `holds_shard_at(&BondRecord, ShardId, BlockHeight, &[SlashLogEntry])`, the reads as A1 + A2; the *row* lands now). **UPDATE 2026-10-02 — the port landed (DRS-E4 commit 2, PR #914; plan closed as record, [`DRS_E4_ARCHIVAL_WRITER.md`](../completed/DRS_E4_ARCHIVAL_WRITER.md)):** `holds_shard_at(schedule, &BondRecord, ShardId, BlockHeight, &[SlashLogEntry]) -> bool` in `shekyl-archival-retention/src/held_at_height.rs`, called from the rules crate's `ChainView` (`shekyl-chain-rules/src/archival/slash.rs`) over A1 `bond_record` + A2 `slash_log_after` plus the block's own in-flight slashes — the predicate evaluated in the rules crate, where the R8 discriminator said it belonged, not in the store. The C++ fold and its slash-log scan are now the C++ walker's only readers of that history; their deletion is `DEL-008`'s, the cutover's (`DAEMON_REDB_STORE.md` §12 / §12.1); twin **CEN-J8** (the rule); [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](ARCHIVAL_PRUNED_DAEMON_MODE.md) `PDM-Q3` (the C++ verifier deletes at the cutover, `DEL-008`, gated `SCV-Q5`; *was* "dies at E4", re-tensed 2026-10-10) | Store-bound (`DAEMON_REDB_STORE.md` §7.5 table 2: **E4 S-ARCH**) — **Rust (DRS-E4 commit 2, 2026-09-29, merged in PR #914)**. Not a new rule — J8 is the rule; this row is where the tree evaluates it, and the R8 discriminator (*would this survive a rule change?*) says the store is the wrong home. UNREVIEWED by construction in the reconciliation register. **Registry: `by_construction(shekyl_archival_retention::holds_shard_at, "l16_the_slash_the_verdict_logs_is_what_the_held_at_height_fold_reads")` (re-classed 2026-10-15, R4).** The fold is `held_at_height.rs:104`; the store reads the log rows (A2) and folds nothing. The falsifier holds the slash row the verdict logs (`apply_slash`) to what the fold reads back: held below the slash and after the add epoch, not at or above it, not for another shard (`shekyl-chain-rules/src/archival_tests.rs`) |
| CEN-L17 | **The per-block draw count** (`SO-D12` increment 3, minted 2026-10-21 with its implementation). Every connecting height records one `BlockDraws`: `count`, the 32-bit fractional `carry`, the visible shortfall the count was computed from, `issued_short` (zero until admission writes the block's own reduction) and `revealed` (false until a bundle is admitted). A schedule with no response window records a zero row and draws nothing; the count is not run and no stand-in window is passed. Otherwise the count of `h` reads the row at `h − 1`, and a missing row is `Corrupt::DrawCount`. At `h_open(E)` the visible shortfall is `COUNTED_DRAWS` times the size of `D` and the carry is zero; the size of `D` is the post-state set the transition built. At every later height that size is the memo entry keyed by `(E, hash of the block at h_open(E))`, or a rebuild from the journals checked against the recorded digest (SI-30). In flight is the `count` of unrevealed rows in `[max(h − W₂, h_open(E)), h)`. A reduction larger than the stored shortfall, a count past `u32`, or an overflow of the flight or the shortfall is the same `Corrupt`, and the writer halts (SI-33). The store writes the row insert-once and undoes it with the block. The boundary retires rows strictly below `BlockDrawsFloor` (SI-34), unjournaled. The same pass, over the same epoch snapshot, writes the block's support seats (`SO-D12q`, 2026-11-01): the snapshot's support members the schedule puts on `h` (`scheduled_seats`), in persona order. A windowless schedule, or an epoch with no member (none while the archive at `h_open(E)` is empty), writes the empty row; a seat carried from an unfiled block joins with admission at the switch. The store writes that row insert-once (SI-40) and the bundle view checks a roster against the schedule (SI-43) | rust/shekyl-chain-rules/src/archival/count.rs (`L17`, `block_draws`); rust/shekyl-chain-rules/src/archival/support_seats.rs (`scheduled_seats`); rust/shekyl-chain-store/src/store/archival_write.rs (`write_block_draws`, `write_support_block`) | C | 1 | spec | [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §4.3, §10; [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.3 item 3, `SO-D12k`, `SO-D12l`, `SO-D12o` | **Minted 2026-10-21 with its implementation.** `census.rs` `L17 implemented(crate::archival::L17)`. The falsifiers are the count module's: a windowless schedule records a zero row without a set, and a memo entry under another opening hash does not answer the size of `D`. The store's are the windowless chain, which retires below `(B − 1)·SEB` and does not restore a retired row on pop, and the windowed chain, whose opening block starts from a zero shortfall whatever the row before it stored |

### 4.M Mempool admission (the `kept_by_block` axis)

`kept_by_block = (tx_relay == relay_method::block)` (tx_pool.cpp:229) — rows it exempts are **policy**. The discriminator itself is the census's classification instrument (RC-151's meta-rule), stated here once rather than as a row.

| id | rule | site(s) | C/P | b | class | evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CEN-M1 | A tx already in the pool (broadcasted) or chain is accepted idempotently without re-verification | cryptonote_core.cpp:999–1009 | P | 4 | none | — | **Rust (DRS-E5 PR-b, 2026-10-17):** `shekyl_mempool::Pool::admit` answers a transaction the pool or the chain holds as a `Duplicate` before the door: nothing is judged again and nothing changes. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M2 | at `c72048125560c11112daaf464a6acfa65cc3e1da`  Pool admission runs the full NIC set (CEN-H*). `add_tx` skips `ver_non_input_consensus` when the caller passes `nic_verified`. The pool supplement stores that verdict in the boolean `nic_verified` (`tx_verification_utils.h:70`), set after a successful check (`tx_verification_utils.cpp:279`) — both at the row's pin; the `.cpp` was deleted with the C++ chain in DRS-X. There is no per-fork cache. Startup revalidation runs the check again, and a tx returned from a popped block is handed back with the flag set because this node already accepted it | at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/cryptonote_core/tx_pool.cpp` | C | 4 | none | — | RC-71, RC-161 ⇒ merged. Consensus rules, pool site **Rust (DRS-E5 PR-b, 2026-10-17):** the pool door is the validator's own per-slot judgement at `TxSlot::Lone` (`judge_slot_stateless`, then `tx_against`), so the full NIC set holds by construction; witnessed door == validator over scenario spends and the captured chains. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M3 | Relay fee floor (FL-R20 / FL-R23, PR B 2026-09-11; FL-R27, PR C 2026-10-16): admitted at tip `h′` iff `fee ≥ quantized_fee(weight, min{F(h′−k) : 0 ≤ k ≤ G})` — `weight · min F` rounded up to the fee lattice `shekyl_economics::FEE_QUANTIZATION_MASK` (1 000 atomic units, a Rust constant the wallet shares; the predicate `relay_floor_admits(fee, weight, floors)` takes neither the mask nor the slack as arguments) — `G` = 5, slack `RELAY_ADMISSION_SLACK_BP` = 0, where `F(h) = R(h)·C(h)·w_ref/M(h)²` floored at 1 with **raw** `C = (1−σ)·M_r/(1−b)`, `b` priced on the **net** circulating supply `coins_generated − total_burned` at parent state (FL-R16c, the validator's operand), and `M` the un-graced long-term effective median; the 0.95 and the 2 % buffer are **deleted** (the same fudge for the same gap, which the lookback closes by identity); unpayable-reward state refuses; `kept_by_block` exempt — **no consensus fee floor**. **`w_ref` re-derivation OPEN at EUP-5 G (2026-10-22); the re-read beside it is CEN-H3, not FL-R16c.** | shekyl-economics `relay_floor_admits`, `relay_floor_from`, `checked_relay_fee_floor`; shekyl-chain-rules `relay_floor_window`, `relay_floor_at`, `fee_operands_at` (built, wired in at the DRS-X store flip) | P | 2 | ratified (policy) | [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row P2 :1309 (examined on the **submit path**: C + D re-gate F34, KAT against `check_fee`); the **wallet-side** fee ceiling is `absolute_fee_rate_cap()` = 88,746,666 (FL-R28, `shekyl-engine-core` `fee_policy.rs`), the exact structural maximum of the priority rung — it is not a daemon acceptance rule (no such constant in `src/`), so it bounds this row's *machinery* without ratifying it; [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q8 + Q9 (fee floor RULED: none) | RC-152, RC-153 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar: the 0.95 factor, quantization mask, reference weight and 2% buffer have no examination record as choices. **UPDATE 2026-09-11 (PR B):** two of the four now have one, and it is a deletion — the 0.95 and the 2 % buffer went under FL-R20/FL-R23 (`FEE_LADDER_DERIVATION.md` §11.2). **UPDATE 2026-10-16 (PR C):** the mask has one — FL-R27 makes it a Rust constant off the wire, one lattice for every daemon; `w_ref` remains unexamined as a choice (FL-R13, EUP-5 G). §10 R2. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition) **Rust (DRS-E5 PR-b, 2026-10-17):** `policy_form`'s `M3` over `relay_floor_window` (`shekyl_economics::relay_floor_admits`), applied to every transaction the door judges — a returned one below the floor is refused (`E5-Q1`, reopened in part 2026-10-11): no `kept_by_block` exemption. `implemented(crate::policy::M3)` |
| CEN-M4 | Relay cap on `tx.extra`: ≤ `MAX_TX_EXTRA_SIZE` (24 576); `kept_by_block` exempt — consensus side had no tx_extra bound beyond CEN-H1 until CEN-I20 (2026-09-23) bounded the coinbase extra by grammar (≤ 19 027 bytes since the `0x0C` field, 2026-10-10); non-coinbase extras remain relay-capped only | tx_pool.cpp:261–269; cryptonote_config.h:353 | P | 2 | ratified (policy) | bound frozen [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §10 :791; [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row P3 :1310 (submit path); [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q10 (headroom computed; canonical-form stays credit-wire) | RC-154 ⇒ merged. Demoted from CEN's bucket 2 under the §2 bar. Canonical-form arbitration deferred to the credit-wire lane (per the SA index row) — deferred, not done. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition) **Rust (DRS-E5 PR-b, 2026-10-17):** `policy_form`'s `M4`, applied to every transaction the door judges, returned ones included. `implemented(crate::policy::M4)` |
| CEN-M5 | Relay ban on any nonzero `unlock_time`; `kept_by_block` exempt (a height-locked spend can still be in a block) | tx_pool.cpp:271–278 | P | 2 | ratified | [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §8 row P1 :1308; [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) :888–891 (the two-layer unlock ban); decision-log :4325–4327 (rationale) | RC-155 ⇒ merged (RC's bucket-3 reading — "a relay ban on height-locks too" — is superseded by the located two-layer ratification). Second leg of the unlock_time triple-divergence (§6) **Rust (DRS-E5 PR-b, 2026-10-17):** `policy_form`'s `M5`, applied to every transaction the door judges, returned ones included. `implemented(crate::policy::M5)` |
| CEN-M6 | Relay-side double-spend pre-check against the chain (`have_tx_keyimges_as_spent`); `kept_by_block` exempt | tx_pool.cpp:283–294 | P | 4 | none | — | RC-157 (chain half) ⇒ merged. Consensus enforcement is CEN-I7 + CEN-L1; the `kept_by_block` skip is the popped-block path (TODO comment :282) **Rust (DRS-E5 PR-b, 2026-10-17):** CEN-I7 through `shekyl_mempool::PoolView` over the chain — the chain half of one `has_key_image` read. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M7 | Pool-side key-image conflict tracking (`insert_key_images`) prevents two pool txs spending one image in the same relay category | tx_pool.cpp:337, 496 | P | 4 | none | — | RC-157 (pool half) ⇒ merged **Rust (DRS-E5 PR-b, 2026-10-17):** CEN-I7 through `PoolView`'s pool half; `KeyImages` holds one spender per image, and a kept entry spends none. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M8 | FCMP++ verification cache: pool stores `H(proof ‖ referenceBlock ‖ key images)`; block connect skips only the proof re-verify when the hash still matches | tx_pool.cpp:485–494, 1735–1743; blockchain.cpp:4592–4625 | C | 1 | spec | [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §71–§72.1 (embargo-load-bearing placement) | **Rust (DRS-E5 PR-b, 2026-10-17; the review of #1102, S1):** the pool's cache is the whole stateless judgement, `shekyl_chain_rules::StatelessPass` — only `judge_lone_stateless` constructs one — keyed by the transaction's hash (which commits to every byte), its rule set and the `(reference, height, root)` claim its proof verified against. While all three hold, a judgement verifies nothing again — no signature, no range proof, no FCMP++ proof — and a connect re-runs only `tx_against` and the policy; the submit shim computes the pass before taking the pool's lock. Held in memory only: an open judges every entry afresh (S2). `form` never consults it (`E5-Q8`): the C++ connect-time skip has no Rust counterpart. `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M9 | Engine-attested local submit (`insert_attested_tx`): a tx the Rust engine verified enters the pool without C++ re-verification; the certificate gate lives in the submit FFI; consensus still re-validates at block connect | tx_pool.cpp:550–640; src/rpc/daemon_submit_ffi.cpp | P | 1 | spec | [`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) §3–§4 | **Rust (DRS-E5 PR-b, 2026-10-17):** `shekyl_daemon_rpc::RustPoolShim`, the engine's `SubmitStateShim` over the Rust pool, prepared and not routed; its commit is the pool door, not the certificate (`DRS_E5_POOL_ALT_PRUNE.md` §9). `held_by_store("shekyl-chain-ingest", …)` |
| CEN-M10 | Pool lifetime/eviction: non-`kept_by_block` txs expire at `CRYPTONOTE_MEMPOOL_TX_LIVETIME` (3 days), `kept_by_block` at the longer alt-block lifetime; stale-reference and weight-cap pruning (`m_txpool_max_weight`) evict lowest fee/byte first | tx_pool.cpp:1040–1059, 532 | P | 2 | ratified (policy) | the 3-day livetime is consumed as given by the submit round ([`DAEMON_SUBMIT_VERDICT.md`](DAEMON_SUBMIT_VERDICT.md) :942–943 re-relay bound) — consumption, not examination; [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q11 (couplings stated; cap stored as derivation) | RC-160 ⇒ merged. Pool weight cap and livetime never ratified as policy choices. §10 R2/R7. **R2 SIGNED** — [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md); GAP-7 verification-cost condition DISCHARGED passing: zone-point worst cold block 7.23 s ≈ 6.0 % of T, measured on the Pi 4 floor (the floor figure, per the signature's condition) **Rust (DRS-E5 PR-b, 2026-10-17):** `shekyl_mempool::Pool::evict`: the template's refusals at once, and over the weight limit the least fee per weight first. No entry has a timer — its reference leaves CEN-I11's window and the reconcile removes it on that refusal (the review of #1102, S4/B3) — and there is no reorg retention (CEN-K10, deleted). The limit derives from the chain (`Limits::at`), superseding C2-R2 Q11's 3 d / 7 d / 648 MB for the Rust pool (ruled 2026-10-17): the pool holds `REFERENCE_BLOCK_MAX_AGE` blocks at the block weight limit in force, the hard limit (60 MB at genesis). The basis changed with it: Q11's cap was its three-day lifetime at the **penalty-free** block size (2 160 × 300 000 = 648 MB); the lifetime is gone, so the horizon is the reference window, and the block size is the **hard limit**, the most a block in that window may weigh (100 × 600 000). The bound holds at admission: `Pool::admit` evicts in the same write as its insert, and refuses before the door's crypto a candidate paying no more per weight than the cheapest entry (`Admission::PoolFull`, a rising minimum). `held_by_store("shekyl-mempool", …)` |
| CEN-M11 | **Deleted (2026-10-17, DRS-E5 PR-b b1).** Zero-fee transactions were never flagged for relay (`m_relay` set only when fee > 0). Redundant with CEN-M3: a zero-fee transaction is below every relay floor, so the one pool door refuses it before anything could flag it, and the zero-fee carrier family the row existed for is gone (the Slice C bundle redesign). One mechanism, one job (`05-system-thinking.mdc`); the `PolicyRow` entry is deleted with the row | tx_pool.cpp:519–521 | P | 3 | — | [`DRS_E5_POOL_ALT_PRUNE.md`](../completed/DRS_E5_POOL_ALT_PRUNE.md) §3 (the M11 row, 2026-10-11) | |

---

## 5. Dead validation surfaces (outside the §3 denominator)

Caller-less **functions** are recorded here, not as rows; dead **branches
inside live functions** are rows (CEN-F12, CEN-L15) because a rewrite
walking the live function will meet them. Rule-60 material throughout.

1. **The whole ring-spend validation path is caller-less.**
   `Blockchain::check_tx_input` (:4532) — with `scan_outputkeys_for_indexes`
   (:256) and the spend-side `is_tx_spendtime_unlocked` gate inside it — has
   zero call sites. Ring/unlock spend validation survives as text only.
   *(RC-98 ⇒ this record; rule 60 names the ring path.)*
2. **`is_tx_spendtime_unlocked` (:4505) and `get_adjusted_time` (:5480) are
   off the acceptance path.** Verified at the pin: the only live caller of
   `is_tx_spendtime_unlocked` is the RPC-serving
   `get_output_key_mask_unlocked` (:2681); the other caller is dead
   surface #1. **UPDATE 2026-09-18 (S-OUT-KI pre-flight, SOK-7):**
   `get_output_key_mask_unlocked` itself has **no caller** at `51d7f2416`
   (`rg get_output_key_mask_unlocked src tests` → its declaration and
   definition only), so `is_tx_spendtime_unlocked`'s live-caller count is
   **zero**; the conclusion below is unchanged and stronger. RC rowed these (RC-80, RC-32) as consensus; the merge
   resolves them here — the unix-time arm and the `+(WINDOW+1)*T/2`
   time projection constrain nothing a block or tx can do. The *stored*
   `unlock_time` semantics they would have interpreted are inert by
   CEN-L12. *(RC-32, RC-80 ⇒ this record.)*
3. **`check_for_double_spend` (:3124) is dead** — its only call site is
   commented out (:6024–6030); live enforcement is CEN-L1.
   *(RC-99 ⇒ CEN-L1 note + this record.)*
4. **The 2-arg `handle_block_to_main_chain` (:3100) is caller-less.** Every
   path uses the 4-arg form (`add_new_block` :6655, promotion :1438,
   rollback :1370). Both walks converged: one live rule set, one dead
   forwarder.
5. **HF version-dispatch arms deleted 2026-09-24.** At the seven-re-reader
   pass all eleven `HF_VERSION_*` constants were 1, every `>=` arm was
   always taken, four constants were unreferenced, and
   `should_ask_for_pruned_data` refused pruned spans because
   `HF_VERSION_SMALLER_BP+1` overflowed. That function is already gone.
   The unreferenced macros and the unreachable transaction-version and
   weight-limit arms are deleted. **UPDATE 2026-10-06:** the
   `major_version >= HF_VERSION_FCMP_PLUS_PLUS_PQC` guards were removed
   2026-10-05, and the curve-tree block runs on every connect.
   **UPDATE 2026-10-09:** nothing of that dispatch remains. The
   `HF_VERSION_*` constants, the height lookups that read them, and the
   miner-vote window are deleted with the fork mechanism
   ([`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §5).
6. **`txin_to_script` / `txin_to_scripthash`** exist only to be rejected
   (CEN-H5) — variant fossils. **Unused ring-era locals** in
   `check_tx_inputs` (`sig_index` :3444, `pubkeys` :3532) ride along.

---

## 6. Cross-cutting findings (union of the walks; design-round input, not rulings)

1. **Enforcement placement is part of the spec.** The block-connect KI
   double-spend check lives only in the storage layer (CEN-L1, an LMDB
   exception caught two frames up); the DB stores txs under claimed hashes
   verbatim (CEN-L4, agreement argued at CEN-G2); five archival uniqueness
   rules have no DB constraint at all (CEN-L14); `HardFork::add`'s reject
   verdict is discarded at the DB call site (CEN-B3). The rewrite must
   *decide* where each rule lives; today's placement is an accident of the
   write path. (§10 R8.) **UPDATE 2026-09-14: decided by C2-R8** — the
   decision is a *standing test*, not a per-row verdict: would the statement
   still have to hold if the consensus rules changed? Yes → store invariant
   (`SI-` register, fatal, never a verdict); no and a document names it →
   consensus rule (validator); no and nothing names it → arm C, a named
   question for a spec round. Applied here to L1–L6/L13/L14 (§7 #20) and
   binding on any rule on any surface thereafter.
2. **The unlock_time triple-divergence.** One field, three stories:
   consensus accepts any height-form value < 500 000 000 (CEN-H16, ratified);
   relay refuses any nonzero value (CEN-M5, ratified); the curve tree
   ignores the field entirely and applies fixed maturities 60/10 (CEN-L12).
   Each layer is individually recorded; the *composition* — a field that is
   consensus-legal, relay-illegal, and semantically inert — has no single
   owner. Survey A's U-2 ("two spendability mechanisms") resolves to this:
   the tree is the enforcer; the inherited per-output unlock check survives
   only on dead surfaces (§5.1/§5.2). The rewrite should carry **one**
   story. (§10 R5.)
3. **Fees are pure relay policy** — a block may include a zero-fee tx
   (CEN-M3 `kept_by_block` exempt); serve-credit txs rely on this
   (CEN-M11). Whether a consensus fee floor is wanted is R2 material.
4. **Checkpoint machinery is live with empty data** (CEN-E1/E2/E5); the
   compiled-hash fast path that skipped PoW + FCMP when populated
   (CEN-E3) was **deleted by C2-R1a** (2026-09-02) together with the
   GF-1 belt (CEN-G8) that existed because of the skip. (§10 R1;
   [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §3.)
5. **The reorg acceptance design has no examined-decision record
   anywhere** — steering searched decision log, docs/design, docs/completed
   (terms: reorg, alternative chain, alt block, switch_to_alternative,
   cumulative difficulty, prevalidate); peripheral records only:
   [`CT2_DRAIN_ORDER.md`](CT2_DRAIN_ORDER.md) :422 (reorg engine as test
   vehicle), [`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md)
   :290–293 (archival-leg `ARCHIVAL_REORG_DEPTH_BLOCKS = 720` + revert-order
   pins), and a deliberately-preserved RPC alt-block quirk
   ([`DAEMON_RPC_KV_CUTOVER.md`](../completed/DAEMON_RPC_KV_CUTOVER.md) :563). Meanwhile
   the path is interleaved with Shekyl-specific state (CEN-K5b witness
   re-supply, archival pop-side belts). Survey A U-3's question — what a
   reorg does to serve credit, challenge assignment, slash watermarks
   across an epoch boundary — is unanswered on record. (§10 R1.)
6. **Two-site drift risks, recorded so the rewrite collapses them
   deliberately:** tx-version bound stated twice in different machinery
   (CEN-H2 table vs CEN-I3 hardcode — live FOLLOWUPS row); `CTTypeNull`
   rejection at three sites (CEN-H15); the pool-vs-connect halves of the
   weight limit (CEN-H3). Not drifted today.
7. **`verify_block_attestation` runs before PoW on both paths**
   (5738 < 5818; 2253 < 2347) — free pre-cutover (empty witness), a DoS
   surface post-cutover; the Phase-5 ordering constraint (attestation
   behind PoW before population activates) is pinned at both sites and has
   a live FOLLOWUPS row (owner repointed here).
8. **FAKECHAIN/regtest levers compiled into consensus paths** (the
   carve-out block, which is **CEN-I4's** — I2's and I3's behaviour does
   not vary under it, E6 slice 6 §3.4, corrected 2026-09-26; CEN-B5's
   root-check skip, retired 2026-09-05; CEN-D7, `RuleSet` data in Rust;
   CEN-D3's env override, a fail-closed lever): enumeration input for the
   rewrite's test-seam design. (§10 R9.)
9. **`docs/MERKLE_TREE.md` documents the curve tree, not the block tx-hash
   tree its name implies** (grounded negative, confirmed by both CEN and
   the Appendix-A pass; its :201 still narrates the retired staked-arm
   maturity). Known residue (pruning-taxonomy bucket-1 list); census
   cross-reference only.
10. **The staking consensus is interleaved, not layered** (Survey A O-1:
at `c72048125560c11112daaf464a6acfa65cc3e1da`     256 archival/bond/shard references inside at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp`). A rewrite
    plan that assumes it can port the "Monero part" and keep the "Shekyl
    part" separately is wrong at the outset.
11. **Bucket asymmetry is the argument for the census** (Survey A O-2,
    quantified by the merged set): 87 rows are Shekyl-spec'd; 14 are
    ratified inherited; 70 carry open questions. Most of the inherited
    consensus surface has no specification other than its own source.
    Survey A's O-4 counterweight also stands: the bucket-1/2 surfaces
    (DAA, economics KATs, FCMP++/PQC, archival) are in good shape and the
    census *closes* them rather than reopening them.
12. **Every bucket-4 item is cheapest now** (Survey A O-3): pre-genesis
    they are free; post-genesis they are permanent. This deadline applies
    whether or not the rewrite happens — it is what sequences §10.

---

## 7. Decision log — where the C1 merge met the tree

The RK convention: what an input claimed vs what the pinned tree contains.
Behavioral statements in §4 follow the code; divergences are design-round
input, not fixes.

1. **MTP is a three-way split, worse than either input recorded** (CEN-C2).
   CEN §6.3 found doc-strict vs code-nonstrict; the C1 pass additionally
   found the spec-conformant **strict** Rust predicate
   (`is_above_mtp`, timestamp.rs:64) exported with zero production callers.
   Ratification premise refuted at :5519 (`b.timestamp < median_ts` is the
   only reject). Adjudicated by steering; class `ratified-premise-refuted`;
   FOLLOWUPS row added; early R3 ruling + boundary test flagged. Nothing
   fixed here — not the code, not the doc, not the unwired predicate.
2. **F12/RC-45 dead-branch reading confirmed at the pin** (CEN-F12): the
   caller passes `m_hardfork->get_current_version()` at :6272; the
   `version == 3` arm cannot run. CEN's demotion stands; #583's in-PR
   correction of RC-45 ("keys off HF version") cited.
3. **RC-9 vs CEN-B2 resolved as both-half-right** (CEN-B2): `do_check`
   did contain `voting_version >= current` (RC's predicate), and the
   0→1 vote normalization plus current==1 made it unfailable (CEN's
   effect). Verified at the time at hardfork.cpp:41–50, 109–113.
   **UPDATE 2026-10-06:** that conjunct and the decoder are deleted.
   `accepts_header` requires the scheduled major version and the reserved
   minor version.
4. **RC-32/RC-80 are not on the acceptance path** (§5.2): the only live
   `is_tx_spendtime_unlocked` caller is the RPC-serving
   `get_output_key_mask_unlocked` (:2670–2682) — **UPDATE 2026-09-18 (SOK-7):
   which is itself uncalled at `51d7f2416`; zero live callers**. RC's
   consensus flag on those rows does not survive contact with the caller
   graph.
5. **The Fh = 14,000,000 ceiling is wallet-side** (CEN-M3): the decision-log
   :4684–4690 ruling covers the fee-tier cap "on every tier including
   Custom"; no such constant exists in `src/` (grepped). It is evidence
   about the fee machinery's examination, not a daemon acceptance rule —
   so no consensus/policy row was minted for it.
6. **Survey A's "A3 fee round" has no locatable record** (CEN-F14b, CEN-M3):
   searched docs/completed/, docs/design/, the decision log. The locatable
   trail is the scaling KAT + the DSV submit-path exam + the Fh derivation.
   A remembered round without a findable record does not clear the §2 bar.
7. **DAA_LWMA1.md names the alt-difficulty consumer but does not ratify the
   stitch** (CEN-D5): :1758–1769 warns on the consumer's off-by-one;
   the main-prefix++alt-suffix window construction itself has no keep
   record. RC's bucket-1 reading recorded as the dissent.
8. **checkpoints.cpp verified as steering described** (CEN-E1): zero
   compiled-in checkpoints (`init_default_checkpoints` empty on all
   networks), the single `ADD_CHECKPOINT` (:223) is the JSON-loader loop,
   no DNS machinery in the file.
9. **CEN-K10's flag disagreement kept at C** with RC's P reasoning recorded
   in the row: the arm participates in alt acceptance (CEN-K9 rejects the
   alt block when pool insertion fails).
10. **Three broken pointers fixed in merged rows** (from the Appendix-A
    payload, matching CEN §6.5): loud-vout rule lives in
    `REWARD_EMISSION_LEG.md` §5.5 :494–503, not `REWARD_EMISSION_VIN_PLAN.md`
    §4 (CEN-H14); the opaque-vin-blob ruling is RF-D10 :772, RF-D1 :98 is
    the kept/pruned boundary (CEN-J1/J2); the frozen-segment read-point is
    `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.12 :2121, not §6.2
    (CEN-F19).
11. **CHANGELOG pointers re-located at the pin** (that file changed between
    the walkers' sha and the pin): MTP/FTL constant swap :14858–14863
    (was cited :14844/:14849); penalty 81-vector KAT :1178 (was
    :1152–1160); Decision 14 :26404–26407 (was :26390); Decision 13
    :26409–26411.
12. **FA-6's sign-off is S1–S4/S6–S9 signed + S5 ratified** (2026-06-02) —
    the payload's "S1–S9 signed" shorthand holds in effect; recorded
    precisely in CEN-H12's evidence.
13. **Stale in-code narrations carried, not fixed** (from CEN §6.10,
    re-confirmed): the F-B1b `bl.major_version` comment at :6293–6306
    contradicted by the version-less calls below it (CEN-G11); the
    `if (version == 3)` gate reading as a tx-version check (CEN-F12);
    `ARCHIVAL_CREDIT_WIRE.md` §3's stale enforcement-status paragraph
    (CEN-B4); `FCMP_PLUS_PLUS.md` §7's three drifts — header-vs-table
    root read (CEN-I12), the un-evidenced key-image y-normalization step
    (open question, §3.4), the retired staked-maturity arm (CEN-L12).
14. **"Assert" language on the difficulty guards corrected against the
    macro** (PR-586 review round). `CHECK_AND_ASSERT_MES` is
    log-and-return-false (at `ac3836de90` `contrib/epee/include/misc_log_ex.h` (line 396)): the
    zero-difficulty guards at 5766/2324 **reject the block**, and the
    height-0 alt-difficulty arm at 1559–1563 **sentinel-returns
    difficulty 0** into that guard — no process abort exists on this
    path (the :5763 FIXME's "can also assert" is the same loose usage).
    CEN-D5/D6 and CEN-K1's site note were reworded; CEN-D1 gained the
    CEN-E3 fast-path cross-reference. Behavioral content of the rows is
    unchanged.
15. **C2-R3 ruled the timestamp batch — the first C2 rulings land in the
    census** (2026-09-01, [`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md),
    ratified by Rick). Entry #1's three-way MTP split is resolved on the
    merits: strict `>` re-ratified on fresh ground (the pinned LWMA-1
    sources are boundary-indifferent; commitment 3 arbitrates), the alt
    window truncated to the newest 11 (the whole-alt-chain median with
    epee even-window averaging is deleted), the miner-template floor is
    `median + 1`, the bootstrap carve-out is replaced by genesis-timestamp
    window padding, and FTL now runs at alt admission. CEN-C2/C3 →
    bucket 2 `ratified`; CEN-C1 gained the alt rejection site (§11.2);
    counts updated in §3/§3.1. Two surfaces the C1 rows had not named
    were found and folded by the round: the Jagerman template bump
    (self-consistent only under non-strict; now `median + 1`) and the
    alt path's uncapped window. Four losing-leg behaviors observed
    red-first in `core_tests`; the shared vectors
    `docs/test_vectors/MTP_BOUNDARY_V1.json` pin C++ and Rust to one
    rule. The pre-change stressnet was measured **genesis-only** (all
    estate peers at height 1, 2026-09-01), so the consensus change
    invalidates no chain with a future.
16. **CEN-I12's anchor source reconciled — the §7 step-2 prose was stale
    narration of a dead read path** (2026-09-04; ruled by Rick on merge).
    Entry 13 carried "header-vs-table root read" as a drift. `git log -S`
    settles which side was the spec: the section was split from its first
    commit (`fb047fdc20`, 2026-04-03 — pseudocode 2a named the per-height
    record, the prose two paragraphs below narrated the
    `get_block_header(rv.referenceBlock).curve_tree_root` read the code
    performed then); `292c00aff7` (2026-04-13) moved the code to the record
    because FAKECHAIN test blocks carry placeholder headers without touching
    the doc, and none of the later doc edits — four through the 2026-04-15
    banner, twenty-nine to date (`git rev-list --count 292c00aff7..d9d27c752 --
    docs/FCMP_PLUS_PLUS.md`) — reconciled the two, so the prose narrated
    dead code for five months. **Ruling:** the
    anchor is the curve-tree state *at chain height `ref_height`* — after
    `referenceBlock`'s parent connects, before `referenceBlock`'s own drain
    — a state property, of which the header field and the per-height record
    are two witnesses; the verifier reads its own computed record, the
    prover reads the header (`CURVE_TREE_CLIENT.md` §3.3). **Boundary
    corrected on review (Copilot, this PR):** the first draft said "after
    `referenceBlock` connects", one block late; every keying agrees on the
    parent-connected state — header filled from the current root at
at `c72048125560c11112daaf464a6acfa65cc3e1da`     template time (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:2006`), record under key `ref_height`
at `c72048125560c11112daaf464a6acfa65cc3e1da`     written by the parent's connect (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`, post-add
    keying), the wallet's `drained_through = ref_height − 1`
    (`rust/shekyl-curve-tree/src/client.rs:908`), and the CT-2 KAT at height 61. The rejected alternative — the header as
    the normative source — would make the verifier anchor on a claim it has
    itself verified against the fact, and would need every block's header
    checked on every nettype, which B5's FAKECHAIN skip denies today. The
    in-code FAKECHAIN rationale is a consequence, not the reason, and
    carrying it as the reason is what made P0f slice 7's promotion
    rule-171-adjacent: the witnesses differ exactly where B5 is skipped, so
    R9 was the only thing that made the choice observable (retired 2026-09-05, #18), and only in
    tests. Nothing in C++ changes; the comment stays as a true statement of
    a consequence. **Found, not ruled, one row over:** step 2b/2c's
    pseudocode says `curve_trees_tree_depth ==` the depth at
    `referenceBlock` while the code (CEN-I13, CHECKED-CONFORMANT)
    range-checks `[1, current depth]`; at the FFI boundary the claimed
    depth must equal the proof's embedded depth (`rust/shekyl-fcmp/src/proof.rs`,
    `proof.tree_depth != tree_depth` → reject) and the root is deserialized
    at that layer count, so the depth is bound to the proof and the anchor
    — interior not walked (§3.4). Routed to I13's row; no ruling here.
    **Also corrected in the same doc:** step 1's design rationale still
    listed the retired claim-era "staked" maturity arm (CEN-L12's row
    already records it as never existing in code). The CSR register's
    CEN-I12 row stayed failed-closed until re-reviewed at a sha containing
    this reconciliation — done 2026-09-05 at `667817d47`, PR #622; that re-review must walk all three read sites and
    rest on the state definition plus B5, not on slice 7's placeholder
    rationale.
17. **CEN-B5 has a second, live divergence — the header check compares the
    wrong state; graded S1, ruling owed** (2026-09-04; found on PR #618's
    review while correcting entry 16's boundary). The post-connect check
at `c72048125560c11112daaf464a6acfa65cc3e1da`     reads `get_curve_tree_root()` *after* `add_block` (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:6413`)
    and compares it to the header, but `create_block_template` fills the
    header from `get_curve_tree_root()` *before* the block is added
    (`:2006`) — the state at chain height N, which every other keying names
    (entry 16). The two operands are equal only when nothing drains at block
    N. **Observed, not inferred** (at `eb5be7767`): `archival_substrate_lmdb.cpp` `cen_b5_header_root_is_the_tip_root_before_add_block_not_after` connects a leaf-creating block on
    real LMDB through the production `add_block`, advances to the drain
    block, and shows the pre-add root equals the record under key N while
    the post-add root does not (leaf count 0 → 1). **Consequence:** on every
    nettype except FAKECHAIN the check rejects block index 60 — the genesis
    coinbase's stored maturity is `0 + 1 + 60 = 61`, draining when block 60
    connects — and every block after it; the chain halts at height 60.
    Not observed until the fix's own regression (entry 18) because every Blockchain-level test was FAKECHAIN (the
    check is skipped, `:6411`), `--regtest` sets `FAKECHAIN`
    (at `8466b7a6a9`, `cryptonote_core.cpp:423–426`), and every real network is at height 1.
    **That is rule 171's strongest evidence to date:** `m_nettype !=
    FAKECHAIN` gating a *check* is nettype selecting control flow, so the
    entire test surface took the arm without the check and was structurally
    blind to a defect that halts every real network at 60 — the skip R9
    owns did not risk masking something, it masked this. R9 is therefore on
    this S1's critical path: the fix's regression cannot be FAKECHAIN.
    **Grade S1** (`DAEMON_REDB_STORE.md` §7.2: consensus correctness,
    non-reorg; blocks DRS-0; fix-or-accept is Rick's). **Direction
    recommended, not ruled:** the header commits to the state the block was
    built on (chain height N), as the template, the per-height record, the
    wallet client (`drained_through = H − 1`) and the CT-2 KAT already
    assume; so the check should compare the header against the root
    *before* the add — the record under key N, available before the write
    transaction opens, which is where the register's existing REWRITE-NOTE
    on this row already puts the check. The alternative — make the template
    predict the post-drain root so the header commits to the post-state
    `FCMP_PLUS_PLUS.md` §5 currently describes — would invalidate the CT-2
    KAT and the wallet's contract. §5's sentence describes neither the
    template nor the client and is flagged open, not rewritten, pending the
    ruling. Nothing in C++ changes here; FOLLOWUPS carries the item with
    the fix sketch and the red-first test it needs (a non-FAKECHAIN
    core_test, i.e. the R9 work of a generator that produces real roots).

18. **CEN-B5's S1 is fixed — the check runs at admission, before the add,
    against the tip root; connect-then-pop is gone** (2026-09-05, PR #623;
    Rick authorized the scoped edit as the fix-or-accept ruling of entry 17).
    The compare moved into `handle_block_to_main_chain`'s header-check
    sequence, after proof-of-work and before the miner-tx prevalidation
    (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:5885–5897` at `a5c266125`, the compare block — no nettype
    wrapper; the caption above it is `:5867–5884`): the prev_id check above it guarantees the
    tip is the block's parent, so `get_curve_tree_root()` read there *is* the
    state at chain height N that the template filled from and the per-height
    record stores under key N (entry 16). A mismatch is `reject_block_form`
    and returns before any write; the post-add
    compare and its `pop_block_from_blockchain` / `return_txs_to_pool` arm
    are deleted (net −17 lines in that block, 32 added with the caption). The
    `new_height > 0` condition went with it, and it was never a genesis skip:
    `new_height` is assigned only by a successful `add_block` (1 after
    genesis), so genesis was always checked on real nettypes; the condition
    guarded the failed-verification path where `add_block` never ran, which
    a compare that precedes the add no longer needs. The TESTNET fixture
    exercises genesis through the new check via `Blockchain::init`. *(This
    entry's first wording, and the fix commit's message, called it a genesis
    skip — records-was, corrected in the same PR.)*
    **Observed red → green** by the first non-FAKECHAIN Blockchain fixture in
    the tree (at `e54e5b983`), `curve_tree_header_root_check.cpp` (TESTNET, `fixed_difficulty
    = 1`, real LMDB, real `add_new_block` through the RandomX light-cache
    verifier): before the edit blocks 1–59 connected and block 60 was rejected
    with `curve_tree_root mismatch`; after it block 60 connects, the leaf
    count goes 0 → positive, the header of block 60 equals the record under
    key 60, and block 61 connects. **Alt/reorg walk (Rick's condition):**
    every path that adds a block to the main chain is one function —
    `handle_block_to_main_chain` has three callers, connect (`:6653`, via
    the `:3103` wrapper), promotion in `switch_to_alternative_blockchain`
    (`:1326`) and restore in `rollback_blockchain_switching` (`:1251`) — so
    the admission check covers promotion and restore identically: each
    re-added block is checked against the post-pop tip, which the prev_id
    check pins as its parent. `handle_alternative_block` still carries no
    root check of its own; alt blocks defer to promotion (CEN-K5, unchanged).
    **The FAKECHAIN skip is retired in the same PR, and entry 17 misjudged
    what that needed.** Entry 17 expected the fix to retire the skip by
    making the core_tests generator self-consistent with its fake DB; that
    reading was wrong — core_tests replay every generated block into a real
at `c72048125560c11112daaf464a6acfa65cc3e1da`     LMDB-backed `core` (`chaingen.h`, `c.init(vm, test_options_)`), and ten
    of those chains rewind through the 60-block maturity window across five
    files, so placeholder headers would be rejected at every drain once the
    check ran. The generator therefore now computes real roots: it replays
    its own recorded chain through the Rust `CurveTreeClient`, exposed to
    C++ as `shekyl_curve_tree_replica_*` in `shekyl-ffi` (ingest per block,
    rollback to the common prefix on a fork, `next_block_root` — the state
    at `tip + 1`, the one-past-tip read a header *producer* needs, which the
    verifier-shaped `root_at` refuses; added to the client and pinned to the
    recon fixture at every height). The fake-DB test doubles report the
    empty-tree sentinel instead of zeros. The `m_nettype != FAKECHAIN` wrapper
    is deleted and the check runs on every nettype; the client's parity with
    the daemon's store was KAT-pinned at fixed heights, and every generated
    block that connects is now a live cross-implementation check at every
    height. Cost, disclosed: `shekyl-ffi` gains `shekyl-curve-tree`, which
    brings `redb` into the daemon image ahead of the daemon redb store that
    needs it anyway — Rick's ruling (2026-09-05) over a C++-LMDB generator
    oracle that the store rewrite would have deleted. Rule 171's
    counter-example is retired; R9 keeps the D7/I2/D3 levers. The keying is
    pinned in Rust, holding the two reads apart so it cannot drift back
    silently: `rust/shekyl-chain-rules/src/rules/header_tests.rs`
    `cen_b5_reads_the_state_at_the_connecting_height_not_the_tips_own` refuses
    the tip's own root, and `rust/shekyl-chain-ingest/src/rpc_store_reads_tests.rs`
    `the_tree_after_each_block_is_the_root_the_next_block_was_built_on` reads
    each block's root as the next header's, past the first drain.
    §5 of the spec is rewritten to the state the header commits to (the
    "after processing all transactions" sentence is retired, records-was);
    register row was DIVERGENT until re-reviewed at the merged sha; both
    divergences were fixed on PR #623 and the row was **re-reviewed at
    `e54e5b983` and PROMOTED 2026-09-11** per the M8/D2/L11 precedent.

19. **CEN-I19 minted: the `tx_extra` PQC field shape is a consensus rule, and
    the storage fail-open that hid its absence is retired** (2026-09-05 ruled,
    2026-09-06 landed, PR #630). **Found** (steering, on shekyl-core-12's
    Copilot round, verified at source): a transaction whose `0x07` leaf-hash
    field was missing, short, long or unparsable was ACCEPTED at connect and
    the DB zero-filled `h_pqc` for every output past the blob's end
at `c72048125560c11112daaf464a6acfa65cc3e1da`     (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`, `:533-535` as found); `0x06` had the identical
    gap. No admission-side check existed anywhere. **Pre-flight, verified:**
    every producer emits both fields at one per transaction and the full
    length — both C++ builders (the general one was gated on
    `HF_VERSION_FCMP_PLUS_PLUS_PQC = 1`, so always; the macro was removed
    2026-10-05 and that encapsulation runs unconditionally), the genesis tool and all
    four engine output paths (through `Extra::for_hybrid_transfer`); all three
    `GENESIS_TX` constants decode to five outputs with `0x07` = 160 B and
    `0x06` = 5600 B; serve-credit transactions have no outputs and an empty
    `extra` (wire parity fixture), so the rule's zero-output arm is what keeps
    them admissible. **Spend side:** the verifier hashes the input's spend-auth
    public key itself and passes it into `shekyl_fcmp_verify` as the leaf's
    fourth scalar (`shekyl-fcmp-proofs/src/lib.rs:433-470`), so a zero-`h_pqc`
    leaf is spendable only by a Blake2b preimage of zero — unspendable, not
    stealable; and a short `0x06` leaves the recipient unable to see the
    payment (`rust/shekyl-scanner/src/scan.rs:644-648` skips the output). **Grade S1** on the
    consensus-divergence axis (a faithful port rejects what this node stored);
    not S0. **Rulings (Rick, relayed verbatim by steering):** (1) exactly one
    field per transaction — first-match "is a choice among valid parses …
    the wire admits a transaction whose meaning depends on which
    implementation reads it"; (2) the `0x06` length is consensus, on symmetry
    with `0x07` and because a relay-only reject "leaves a miner free to
    include a malformed `0x06` … the funds are gone at connect". Both
    `GENESIS_TX_WIRE_FORMAT.md` §9.6a sentences were spec errors in mirrored
    directions (`0x06` "per output" — both implementations emit one field;
    `0x07` "not self-describing" — both serializers length-prefix it) and are
    corrected under refuted-not-superseded with their file:line refuters.
    **Fix shape, per `RULE_20_RUST_VS_CPP`:** the rule lives in `shekyl-wire`
    (`tx_extra::check_pqc_field_shape(n_outputs, kem_lens, leaf_lens)`, KATs
    over every vector) and reaches the daemon through
    `shekyl_tx_extra_pqc_field_shape`; the C++ `check_tx_extra_pqc_field_shape`
    is an adapter over the daemon's OWN parser's field lengths — and over the
    rule's own words: the call writes `PqcFieldShapeError`'s `Display` into a
    caller buffer and the daemon logs that string, so the verdict and its
    sentence have one author (round 1 on PR #630 retired a nine-arm C++
    formatter that had promised to say the same thing). Called from
    `check_tx_semantic` and `prevalidate_miner_transaction`. Admission was
    deliberately NOT routed through the Rust parser: it lacks three legacy
    tags the C++ parser knows (`0x03` merge-mining, then still emitted by
    the inherited `add_aux_pow` RPC method; `0x0B`; `0xDE`), so that route
    would have tightened consensus beyond the two sentences — the merge-mining
    path is a rule-60 deletion candidate, FOLLOWUPS. *(Round 4 resolved all
    three; see below. The emitter was named here as the block-template path,
    which was wrong: it was `on_add_aux_pow`.)* The DB collector's three fallback arms and the zero-fill are
    `DB_ERROR` aborts (CEN-L11 pattern). **Red-first, observed:** at
    `core::check_tx_semantic` — duplicate `0x07`, duplicate `0x06`, `0x07` at
    `32·(n±1)`, `0x06` at `1120·(n±1)`, both absent with `n = 1` — seven of
    seven accepted before the rule; on a TESTNET Blockchain over real LMDB a
    template whose coinbase carried two `0x07` fields connected; the DB
    collector zero-filled a one-output-short `0x07`. Controls accepted before
    and after: the conforming spend fixture and the serve-credit transaction.
    **Round 3 (PR #630) closed the rule's two remaining gaps and revealed a
    third thing.** (a) `check_pqc_field_shape_of` had NO non-test caller, so
    the port's own validators — `validate_context_free_pruned`, on the daemon
    RPC submit and engine block-fetch paths — still accepted missing,
    duplicate and wrong-length fields while this entry claimed one rule
    governed both: a correct mechanism with no consumer, not a missing one.
    It is now called there, at the time applied only whenever `extra` parsed
    (this parser rejected `0x03`/`0x0B`/`0xDE`, which the C++ one accepted, so
    rejecting on a parse failure would have refused transactions the daemon
    accepts — a divergence in the reject direction; deleting them was named as
    what would make it unconditional, which round 4 did). (b) The DB backstop re-derived parts of the rule
    instead of applying it and disagreed three ways — a zero-output early
    return that accepted forbidden fields, first-match on `0x07` that accepted
    duplicates, and no `0x06` check at all; it now calls the same shared
    check. (c) **Twenty-one wire fixtures encoded transactions that could
    never exist:** outputs with an empty `tx_extra`, a shape no builder has
    ever produced, since every producer emits both fields per output. The rule
    did not invalidate those fixtures; it revealed that the corpus had been
    asserting parser behaviour over transactions the network cannot carry. The
    real-data controls held throughout — a pinned REAL daemon coinbase
    validates unchanged, and the serve-credit vector (zero outputs, empty
    `extra`) is accepted as the must-accept case — so only the synthetic
    fixtures were wrong. The pinned cross-language hash vector
    (`pruned_tx_hash_parity_v1.json`) was regenerated deliberately for the same
    reason: a parity pin that fixes agreement on a transaction consensus
    rejects pins agreement about nothing that can happen. C++ recomputes both
    hashes over the regenerated bytes rather than trusting the recorded ones,
    so the pin's property is unchanged.

    **Round 4 closed the parser divergence itself.** The three tags round 3
    named as the reason the check could not be unconditional are resolved:
    `0x03` and `0xDE` are deleted from the C++ variant (rule 60 — the `0x03`
    producer was `on_add_aux_pow`, an RPC method with no C++ caller and no
    functional-test coverage, deleted whole with its schema, dispatch entry,
    python client and `merge_mining.{h,cpp}`), and `0x0B` is modelled in
    `shekyl-wire` rather than deleted. **`0x0B` was the finding:** FOLLOWUPS
    had grouped it with the other two on a "no producer found" basis, but it
    has a live consensus reader — `parse_archival_attestation_from_extra`
at `c72048125560c11112daaf464a6acfa65cc3e1da`     deciding `headers_readable` in at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp` — and what it lacks is a
    *producer*, an unfinished feature rather than inherited dead code. Deleting
    it would have removed a consensus reader. With the tag sets now equal,
    `validate_context_free_pruned` refuses an unparseable `extra` outright.
    **Red-first, observed:** both rejection vectors parsed before the C++
    deletion and fail after (the merge-mining vector was corrected after first
    passing for the wrong reason — written without its body's length prefix it
    failed on trailing garbage, not on the tag); the unconditional flip has a
    falsifier that goes red if the tolerance is restored, and a positive limb
    asserting an attestation-bearing spend still validates. The flip exposed
    one more fixture that could never exist: a two-output spend whose `extra`
    was a truncated varint, tolerated only because the parse was conditional.

    Register: born UNREVIEWED with its implementation; review at the merged
    sha owed. Live bucket-1/2 set 122.
20. **C2-R8 ruled — storage-layer enforcement placement is a standing test,
    not eight verdicts** (2026-09-14; ruling doc
    [`CONSENSUS_C2_R8_STORE_PLACEMENT.md`](../completed/CONSENSUS_C2_R8_STORE_PLACEMENT.md),
    C++ read at `c405fac0a`, Rust store at `943592a61`). **The premise held
at `c72048125560c11112daaf464a6acfa65cc3e1da`     at the pin and was worse than the row said:** at `c72048125560c11112daaf464a6acfa65cc3e1da` `db_lmdb.cpp:1438`'s
    `MDB_NODUPDATA` put is the *only* intra-block key-image rule on the
    connect path (CEN-I7's per-input lookup cannot see a sibling tx of the
    same block; `check_for_double_spend` is dead; `prepare_handle_incoming_blocks`
    :6761–6787 dedups an incoming *batch* as a drop verdict), and the same
    fusion sits in two places no row named — `add_block` computes the
at `c72048125560c11112daaf464a6acfa65cc3e1da`     curve-tree root CEN-B5 compares against (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`),
    and `pop_block` (`:724–927`) reverts six order-dependent journals with no
    validator at all. **Rulings:** Q1 a three-arm category test (store
    invariant / consensus rule / unspecified → spec round), binding on any
    rule on any surface, so a row the test cannot decide goes to arm C and
    not to an R9; Q2 three error classes — `InvalidBlock` (validator only),
    `StoreInvariantViolated` (fatal, internal), `StoreCannot` (capability) —
    with conversion between them **banned and gated**
    (`check_store_error_conversion_ban.py`, landed with the ruling); Q3 the
    validator's `ChainView` is projected from the write batch that applies
    the block, `ChainValid<'id>` invariant-branded through a higher-ranked
    `connect` closure, one-live-write recorded as liveness not soundness; Q4
    the store computes nothing consensus-visible — the curve-tree transition
    is a consensus-owned function handed to `connect`, and L4's store-side
    recompute is deleted not moved; Q5 pop is reverse replay of one LIFO undo
    log, the trim the only computed inverse and checked against the recorded
    root; Q6 per-row (below) plus the intra-block table and declared
    `insert`/`upsert` writes; Q7 `RuleSet` an explicit input, `AdmissionPolicy`
    separate; Q8 one validation crate with no store handle, replay-that-
    validates as D11's mechanism, the C++ oracle *graded* through
    (at `43fadfb65e6d191cb3606e8ea1177c6c6942cd22`) `rust/shekyl-chain-store/src/conformance.rs`, a negative fixture per rule (replay catches
    over-rejection only), `RuleCoverage` persisted so a partial validator
    cannot mint parity evidence, and a completeness gate that **partitions
    by flag first** (`implemented / 130` would have counted five relay-policy
    rows toward consensus coverage). **Row moves (all C-flagged):** CEN-L1
    4 → 2, class `ratified`, with an intra-block rule minted and `SI-1` as
    its belt; CEN-L2/L3/L4/L5/L6/L13 4 → 3 (absorbed into A2 / F5-corollary
    with a reversion clause / deleted / dissolved into the type / presence by
    construction with amount-0 indexing to R8b-2 / classed into the
    register); CEN-L14 stays 4, `none` → `examined-disposition`, its five
    semantics routed as R8b-3…7. Denominator `87 + 44 + 11 + 31`; by flag
    consensus `[86, 40, 11, 27]`, policy unchanged. **New artifacts:** the
    store-invariant register (`SI-1…SI-8`,
    [`STORE_INVARIANT_REGISTER.md`](STORE_INVARIANT_REGISTER.md)) with its
    bijection gate at birth, and batch **R8b** in §10 (seven arm-C
    questions). **Stale figure corrected in the same pass:** §1's
    "twenty-seven UNREVIEWED" had been false since P0f slices 9–10 closed the
    backlog on 2026-09-11 (register 126 / 2 / 2); re-derived to 126 / 2 / 3
    with CEN-L1's row. **Handed on with named carriers, not deferred:**
    DRS-E1 increment 2.5 (brand, `StoreError::class()`, `StoreInvariant`,
    `insert`/`upsert`, `StoreCannot`) before any consumer of `WriteBatch`;
    the DRS plan amendment (validation crate ahead of S-CHAIN-W; DRS-E6 for
    surface-free rules; `ChainTip.connect` in `get_info`). Rule 21 reopeners
    in the ruling's §13: a store constraint a rule *cites* as its mechanism;
    one-live-write relaxed.

21. **CEN-I12's absent-key arm walked — the per-height root record is dense
    from key 1, only key 0 is unwritten, and the zero-root read there is
    consequence-free; the verdict stands** (S-CHAIN-W pre-flight SCW-19,
    2026-09-15, C++ read at `dev` (all at `0aeb67619`) — the pin governs this
    item's cites; item 23 below carries its own). **UPDATE 2026-10-06:** the
    `HF_VERSION_FCMP_PLUS_PLUS_PQC` gate named below was removed. The write
    is unconditional at at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp`, outside
    `if (new_output_count > 0)` (closes at `:598`). The reader is
    at `c72048125560c11112daaf464a6acfa65cc3e1da` `db_lmdb.cpp:8943`–`:8958`. The line numbers in the walk are the pin's.
    **What was walked.** The
    2026-09-05 CHECKED-CONFORMANT (#16's re-review) rested on "record key
    `ref_height` holds the state after blocks `0..ref_height − 1`
    connected" and did not say what happens when the key is absent. (a) The
    write: `store_curve_tree_root_at_height(prev_height + 1, …)` at
    at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/blockchain_db.cpp` is inside the
    `blk.major_version >= HF_VERSION_FCMP_PLUS_PLUS_PQC` gate (`:493`;
    the constant is `1`, so every Shekyl block) and **outside** the
    `if (new_output_count > 0)` block, which closes at `:650` and guards
    only `grow_curve_tree` and the segment-freeze hook. Every connect writes
    its row whether or not the tree grew; **the only key never written is
    0.** (b) The reader zero-initialises `std::array<uint8_t, 32> root{}`
    and returns it silently on `MDB_NOTFOUND`
    (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/lmdb/db_lmdb.cpp`). (c) `ref_height` is
    bounded by `block_exists` and `FCMP_REFERENCE_BLOCK_MIN_AGE = 5` /
    `MAX_AGE = 100` only (at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/cryptonote_core/blockchain.cpp`,
    `src/cryptonote_config.h` (lines 158–159)), so `ref_height = 0` is
    selectable while `chain_height ≤ 100`, and all four consumers
    (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:3767`, `:3916`, `:4178`; `src/rpc/daemon_submit_ffi.cpp`)
    then hand zeros to `shekyl_fcmp_verify`. (d) Zeros are not rejected at
    decode: `deserialize_tree_root` (`rust/shekyl-fcmp/src/proof.rs:1184`)
    goes through `shekyl_helioselene`'s `from_bytes`, which maps `x = 0` to the
    **identity point** (at `1a7ae09f18`, where the crate had moved, `rust/shekyl-helioselene/src/point.rs:383`–`:418`),
    so a proof anchored at genesis is verified against root = *O*.
    **Why this is consequence-free and the verdict stands:** the state at
    height 0 is the empty tree, which has no members, so no honest proof
    can anchor there; a forged proof against *O* needs `Σ cᵢ·Gᵢ =
    −HASH_INIT`, a discrete-log break; every node computes the same result.
    Fail-closed on an input no honest spender uses is not a divergence from
    #16's ruled state — it is the ruled state (an empty tree) rendered as a
    value nobody can open. **Routed, not ruled here:** what a reference to
    genesis *should* resolve to — the empty-tree root `HASH_INIT` (which,
    unlike *O*, is the Pedersen hash of an all-zero layer and so has a
    trivially constructible "member"), or a refusal of `ref_height = 0` —
    is CEN-I12's own rule to close, E6 slice 6, with this entry as the
    citation; the rewrite's store returns key `h`, treats a missing row at
    a recorded height `≥ 1` as corruption (`Fault`), and does not decide
    the genesis anchor. **Record of the walk, kept because the register
    must be able to show its own corrections:** a pre-flight draft misread
    the `:639`–`:650` brace scope as enclosing `:664`, concluded the record
    was sparse over keys `0..60` (every height where no leaf matured), and
    flipped the CSR row to DIVERGENT for a few hours on 2026-09-15; a
    Copilot re-read of the source caught the scope error the same day and
    the flip was reverted before it merged. The correction is the useful
    residue: `LMDB_SCHEMA.md`'s `curve_tree_roots` row now states the
    density, the key-0 exception and the reader's zero substitute, none of
    which any document carried before.

22. **CEN-I20 minted with its implementation — the coinbase extra grammar
    (2026-09-23, `TX_EXTRA_RUST_CUTOVER.md` TXE-Q6′).** The cutover that made
    `shekyl-wire` the one `tx_extra` codec first ruled the coinbase `0x02`
    nonce shed (TXE-Q6, 2026-09-22, the fingerprint ground); the maintainer
    reversed it the next day on the arithmetic: the 32-bit header nonce
    exhausts a template at ≈ 36 MH/s, each nonce byte multiplies that by
    256, so a *fixed* 8-byte field costs mining nothing while a fixed width
    removes the length channel and a closed whitelist bounds the coinbase
    extra for the first time (CEN-M4 had named the hole). What the row
    does not claim: bounding closes the pool fingerprint — 8 bytes hold a
    pool id, and the row says so. Genesis was regenerated to carry the
    field as eight zero bytes on all three networks (new ids; the regtest
    coinbase corpus recaptured, the daemon's h0 equal to geblock's). The
    row is enforced everywhere I19 is and by the wallet's context-free
    validator, and — the same gap I19 has — not yet by `shekyl-chain-rules`.

23. **CEN-L16 minted — an R8-class placement row for a store-evaluated
    consensus predicate (2026-09-23, `DRS_E1_SARCH.md` SAR-2 / SAR-7,
    ruled on PR #840).** S-ARCH's pre-flight read, at `d8ebfd18c`, at `c72048125560c11112daaf464a6acfa65cc3e1da` `src/blockchain_db/lmdb/db_lmdb.cpp`:
    `archival_bond_holds_shard_of` folds `held_shard_ids` against
    `shard_add_epochs`, calls `shekyl_archival_settlement_epoch_at_height` (deleted, `DEL-008`),
    range-scans `archival_slash_log` to reconstruct a slashed-away tenure,
    and throws FATAL on desync at `:4943` — CEN-J8's operand, evaluated
    inside the store. **C2-R8 established that the store computes nothing
    consensus-visible and never censused this:** its eight L-rows were all
    drawn from `add_block` / `pop_block`, the write paths; `holds_shard` is a
    read, and the sweep behind R8's row set did not cover reads. So the
    category test applies and the enumeration behind it does not reach here.
    The maintainer's ruling: *defer the port, not the row* — the fold's move
    to `shekyl-archival-retention` travels with E4's journal ruling
    (`SAR-Q7`), but the finding lands in the census now, because carried
    only as an E4 deferral the R8 gap travels with it and nobody sees the
    pattern. **The pattern:** third instance this month of a sweep whose
    subject excluded the surface the finding sat on — `src/shekyl/*.h` shims
    (slice 4, S25), `shekyl-wire`'s constants (slice 5, the shard-set bound),
    and now R8's store reads — each found by enumerating something else for a
    different reason. The census lane is asked one question rather than
    three (`FOLLOWUPS.md`, the sweep-subject row): *what was each sweep's
    file and call-direction subject, and which of them excluded reads?*

    **A fourth ground, recorded 2026-09-26 (DRS-E3, `DRS_E3_CURVE_WRITER.md`
    CTW-9 / `CTW-Q7`):** *which library constants would refuse a shape
    independently of any censused rule?* The curve-tree chunk arities
    (`fcmps::LAYER_ONE_LEN` 38 / `LAYER_TWO_LEN` 18) arrived from a library
    re-exported and unratified; a different arity is a different chain, yet
    no row names them because no rule *reads* them — every proof simply
    stops verifying. Disposition: Shekyl-named, const-asserted constants in
    `shekyl-fcmp` (`SELENE_CHUNK_WIDTH`, `HELIOS_CHUNK_WIDTH`), **not**
    `consensus_constants.json` keys (the JSON's second membership test:
    nameable-differently by a schedule, network or operator — a
    proof-system parameter is not). No census row: growth is an operand of
    F17 / I12 / I13 / I15, not a rule; the behavioural pin is E2's root
    oracle (a wrong arity is a wrong root on the first grown chunk, at every
    height of every captured chain).

    **A fifth ground, recorded 2026-09-28 (E6 slice 7 commit 5,
    `CHAIN_RULES_SLICE_7.md` §3.11; refutes slice 6 §3.4's conclusion):**
    *which per-nettype data — not branches — carries a consensus value?*
    Slice 6 swept every `m_nettype … FAKECHAIN` gate in the consensus C++
    and concluded one nettype-conditional behaviour remained (I4). A
    second existed the whole time and no gate was near it: the regtest
    hard-fork table (`cryptonote_core.cpp:618`, `{(1, 0), (latest, 1)}`)
    lost its second row to `HardFork::add_fork`'s version guard, so
    `get_earliest_ideal_height_for_version(HF_VERSION_SHEKYL_NG)` — CEN-F21's
    epoch, read at six sites — was 0 on regtest and 1 on the issued
    networks. Slice 6's own table saw the construction and filed it *"data,
    not a check"*. The sweep was correct about its subject (gates) and its
    conclusion named a larger set (behaviour). The enumeration that would
    have found it: hard-fork tables, genesis blocks and nonces,
    `original_version_till_height`, seed-epoch and constant overrides,
    anything a nettype indexes — read for the *value* each network gets,
    then asked which of those values a rule reads. Found by the Rust
    producer's block at the consensus bound being refused for its coinbase
    (F18's check, F21's cause); fixed in the C++ table in #889.
    **UPDATE 2026-10-09:** that table, and
    `get_earliest_ideal_height_for_version`, are deleted. The epoch is
    `shekyl_economics::EMISSION_SPLIT_EPOCH` (CEN-F21).

---

## 8. Evidence-archaeology payload — disposition of every item

Every pointer in the C1 dispatch's Appendix A, re-verified at the pin and
either folded or rejected with reason. (Line references into `CHANGELOG.md`
re-located per §7.11; all other files are unchanged between the walkers'
sha and the pin.)

| # | Payload item | Verified | Disposition |
| --- | --- | --- | --- |
| 1 | MTP/FTL: DAA §4 :913–914, :1008; §5.5 :1511/:1515; CHANGELOG constant swap | ✅ (swap re-located :14858–14863) | Folded: CEN-C1 evidence; CEN-C2 is the adjudicated off-by-equality row |
| 2 | Block-weight SPLIT: bounds frozen GTWF §10 :803; fossil flag :806–811; 300k consumed ASW :130 + decision log :4686; penalty KAT-port CHANGELOG (re-located :1178); 1.7×/×50 no record | ✅ | Folded: CEN-G6 (`pinned-not-re-derived`), CEN-G6b (fossil flag + FOLLOWUPS), CEN-F14b (`KAT-port` split) |
| 3 | Dynamic fee: P2 :1309 examined-disposition; Fh ruling :4688; 0.95/mask/ref-weight no record | ✅ | Folded: CEN-M3 (`examined-disposition`); Fh adjudicated wallet-side (§7.5) |
| 4 | ≥2 outputs ratified: GTWF :167, :469; DSV K1 :1321 | ✅ | Folded: CEN-I1 (`ratified`) |
| 5 | KI sort order deeply examined: GTWF §12 :871, bug-fix :162–163; K2 :1322 | ✅ | Folded: CEN-I5 (`ratified`) |
| 6 | KI domain/torsion: M8 :1289 examined-disposition; output-point torsion ratified :363/:404–408; CT2 :184 | ✅ | Folded: CEN-H11 (`examined-disposition`; the ratified torsion rulings cover outputs — CEN-H7 — not the KI check) |
| 7 | Coinbase unlock 60 pinned-not-re-derived: GTWF §13 :907; CT2 :248; MERKLE :201 | ✅ | Folded: CEN-F6 (`pinned-not-re-derived`) |
| 8 | unlock_time bans ratified two layers: GTWF :888–891; P1 :1308; decision log :4325–4327 | ✅ | Folded: CEN-H16 + CEN-M5 (`ratified`) |
| 9 | Decomposed amounts examined-and-mooted: GTWF :454; AWPE :973 + §12.3 F-H ("Recommended", no ratified marker) | ✅ | Folded: CEN-F12 notes (combined with the dead-branch adjudication; class stays `none` — a recommendation is not a ratification) |
| 10 | View tags ratified: GTWF :308–309; FA-6 signed; M9/O5 | ✅ (S5 nuance, §7.12) | Folded: CEN-H12/F8 (`ratified`) |
| 11 | tx_extra: bound frozen :791; P3 :1310; canonical-form arbitration deferred to credit-wire lane | ✅ | Folded: CEN-M4 (`examined-disposition`; deferred-not-done note) |
| 12 | Checkpoints SPLIT: compiled-hash shipping decision open DRP :12574–12589; hardcoded checkpoints no record, only RELEASE_CHECKLIST :73; steering tree-facts | ✅ (tree-facts re-verified, §7.8) | Folded: CEN-E3 (`examined-disposition`), CEN-E1 (`none` + tree-facts) |
| 13 | Mempool constants: livetime consumed-as-given DSV :942–943; pool weight cap + relay floor never ratified | ✅ | Folded: CEN-M10, CEN-M3 |
| 14 | Alt-chain/reorg: no examined-decision record (search terms listed); peripheral CT2 :422, ACS :292 (720), RPC quirk RKC :563 | ✅ | Folded: §6.5 + K-family rows |
| 15 | MERKLE_TREE.md misnames its subject | ✅ | Folded: §6.9 (cross-reference only) |
| 16 | Broken pointers: REL §5.5 :494–503 not VIN_PLAN §4; RF-D10 :772 not RF-D1; AWPE §12.12 :2121 not §6.2 | ✅ | Folded: fixed in CEN-H14, CEN-J1/J2, CEN-F19 (§7.10) |
| 17 | Attestation: ratified in full, empty-root slice enforced pre-cutover (ACW :214–223) | ✅ | Folded: CEN-B4 enforcement-status note |
| 18 | PC-D3 load-bearing interim, deletion at cutover (2026-08-26 disposition) | ✅ (:134) | Folded: CEN-J9 note |
| 19 | FCMP ref ages MIN=5/MAX=100: no design-doc pin; Decision 14 = the value event (re-located :26404–26407) + 2026-05 audit trail | ✅ | Folded: CEN-I11 evidence |
| 20 | RandomX seed-epoch spec lives in RANDOMX_V2_RUST.md :393/:790–823, not PLAN or SPEC_ANCHORS | ✅ | Folded: CEN-D3 evidence |

---

## 9. Accounting — every input id resolved

Legend: **merged-into CEN-x** (same rule; sites/notes folded);
**split-into CEN-x, CEN-y** (components landed in different rows);
**dead-surface §5.n** (not a live rule; recorded there);
**rejected-as-nonrule (reason)** (outside the consensus-validation
denominator; routed where stated). `[m]` = the RC row minted a new CEN id.

### 9.1 RC-1…RC-182 (181 issued ids + the unissued RC-156)

Summary of the 161-vs-181 arithmetic: of RC's 181 issued ids, **8 minted
new CEN rows**, **4 resolved to dead-surface records** (RC-32, RC-80,
RC-98, RC-99), **1 is the §4.M axis definition** (RC-151), **1 was
rejected as non-rule** (RC-159), and the remaining **167 merged or split
into existing CEN rows** (RC's finer granularity — e.g. four PQC-structure
rows onto CEN-I16 — accounts for the compression; CEN's deeper frontier
accounts for the CEN-only rows RC never had).

| RC id → disposition | | | |
| --- | --- | --- | --- |
| RC-1 → merged-into CEN-A5 | RC-2 → merged-into CEN-A6 | RC-3 → minted CEN-A7 [m] | RC-4 → merged-into CEN-A1 |
| RC-5 → merged-into CEN-A2 | RC-6 → merged-into CEN-A4 | RC-7 → minted CEN-B6 [m] | RC-8 → merged-into CEN-B1 |
| RC-9 → merged-into CEN-B2 (predicate corrected, §7.3) | RC-10 → merged-into CEN-B1 | RC-11 → merged-into CEN-A3 | RC-12 → merged-into CEN-B4 |
| RC-13 → merged-into CEN-B4 | RC-14 → merged-into CEN-B5 | RC-15 → merged-into CEN-E3 | RC-16 → merged-into CEN-E1 |
| RC-17 → minted CEN-B7 [m] | RC-18 → merged-into CEN-G1 | RC-19 → merged-into CEN-D4 | RC-20 → merged-into CEN-D4 |
| RC-21 → merged-into CEN-D4 | RC-22 → split-into CEN-D2, CEN-D3 | RC-23 → merged-into CEN-D2 | RC-24 → split-into CEN-D1, CEN-D1b |
| RC-25 → merged-into CEN-D3 | RC-26 → merged-into CEN-D5 (dissent recorded) | RC-27 → merged-into CEN-D3 | RC-28 → merged-into CEN-D7 |
| RC-29 → merged-into CEN-C1 | RC-30 → merged-into CEN-C3 | RC-31 → merged-into CEN-C2 (adjudicated) | RC-32 → dead-surface §5.2 |
| RC-33 → merged-into CEN-F1 | RC-34 → merged-into CEN-F1 | RC-35 → merged-into CEN-F2 | RC-36 → merged-into CEN-F3 |
| RC-37 → merged-into CEN-F4 | RC-38 → merged-into CEN-F5 | RC-39 → merged-into CEN-F6 | RC-40 → merged-into CEN-F7 |
| RC-41 → merged-into CEN-F8 | RC-42 → merged-into CEN-F9 | RC-43 → merged-into CEN-F10 | RC-44 → merged-into CEN-F11 |
| RC-45 → merged-into CEN-F12 (adjudicated) | RC-46 → merged-into CEN-F12 | RC-47 → merged-into CEN-F18 | RC-48 → merged-into CEN-F13 |
| RC-49 → merged-into CEN-F16 | RC-50 → merged-into CEN-F17 | RC-51 → merged-into CEN-G12 | RC-52 → merged-into CEN-F19 |
| RC-53 → merged-into CEN-H1 | RC-54 → minted CEN-H23 [m] | RC-55 → merged-into CEN-H8 | RC-56 → merged-into CEN-H19 |
| RC-57 → merged-into CEN-H4 | RC-58 → merged-into CEN-H5 | RC-59 → merged-into CEN-H5 | RC-60 → merged-into CEN-H6 |
| RC-61 → merged-into CEN-H6 | RC-62 → merged-into CEN-H7 | RC-63 → merged-into CEN-H8 | RC-64 → merged-into CEN-H9 |
| RC-65 → merged-into CEN-H10 (dissent recorded) | RC-66 → minted CEN-H24 [m] | RC-67 → merged-into CEN-H11 | RC-68 → merged-into CEN-H2 |
| RC-69 → merged-into CEN-H3 | RC-70 → split-into CEN-H15, CEN-H18, CEN-H19 | RC-71 → merged-into CEN-M2 | RC-72 → merged-into CEN-I1 |
| RC-73 → merged-into CEN-H13 | RC-74 → merged-into CEN-H14 | RC-75 → merged-into CEN-H15 | RC-76 → merged-into CEN-I2 |
| RC-77 → merged-into CEN-H16 | RC-78 → merged-into CEN-H12 | RC-79 → merged-into CEN-H17 | RC-80 → dead-surface §5.2 |
| RC-81 → merged-into CEN-I4 | RC-82 → merged-into CEN-I3 | RC-83 → merged-into CEN-I5 | RC-84 → merged-into CEN-I6 |
| RC-85 → merged-into CEN-I7 | RC-86 → merged-into CEN-I2 | RC-87 → merged-into CEN-I8 | RC-88 → merged-into CEN-I9 |
| RC-89 → merged-into CEN-I10 | RC-90 → merged-into CEN-I11 | RC-91 → merged-into CEN-I11 | RC-92 → merged-into CEN-I13 |
| RC-93 → merged-into CEN-I14 | RC-94 → merged-into CEN-I15 | RC-95 → merged-into CEN-I15 | RC-96 → merged-into CEN-E4 |
| RC-97 → merged-into CEN-H19 | RC-98 → dead-surface §5.1 | RC-99 → dead-surface §5.3 (+ CEN-L1 note) | RC-100 → split-into CEN-I8, CEN-I18 |
| RC-101 → merged-into CEN-I16 | RC-102 → merged-into CEN-I16 | RC-103 → merged-into CEN-I16 | RC-104 → merged-into CEN-I16 |
| RC-105 → merged-into CEN-I17 | RC-106 → merged-into CEN-I18 | RC-107 → merged-into CEN-I17 | RC-108 → merged-into CEN-I18 |
| RC-109 → merged-into CEN-H20 | RC-110 → merged-into CEN-J2 | RC-111 → merged-into CEN-J9 | RC-112 → merged-into CEN-J3 |
| RC-113 → merged-into CEN-G7 | RC-114 → split-into CEN-J4, CEN-J5, CEN-J6, CEN-J7 | RC-115 → split-into CEN-J8, CEN-J9 | RC-116 → merged-into CEN-J10 |
| RC-117 → merged-into CEN-J11 | RC-118 → split-into CEN-J12, CEN-J13 | RC-119 → merged-into CEN-H21 | RC-120 → merged-into CEN-H21 |
| RC-121 → split-into CEN-J14, CEN-J16, CEN-J17, CEN-J18 | RC-122 → merged-into CEN-J13 | RC-123 → merged-into CEN-G10 | RC-124 → merged-into CEN-J19 |
| RC-125 → merged-into CEN-J20 | RC-126 → merged-into CEN-J26 | RC-127 → merged-into CEN-H22 | RC-128 → split-into CEN-J23, CEN-J24, CEN-J25 |
| RC-129 → merged-into CEN-J22 | RC-130 → merged-into CEN-G9 | RC-131 → merged-into CEN-G11 | RC-132 → merged-into CEN-G11 |
| RC-133 → merged-into CEN-G6b | RC-134 → merged-into CEN-K1 (dissent recorded) | RC-135 → merged-into CEN-E2 | RC-136 → merged-into CEN-K6 |
| RC-137 → merged-into CEN-K6 | RC-138 → merged-into CEN-K5 | RC-139 → merged-into CEN-K7 | RC-140 → merged-into CEN-K8 |
| RC-141 → merged-into CEN-K8 | RC-142 → merged-into CEN-B3 | RC-143 → merged-into CEN-L3 | RC-144 → merged-into CEN-L1 (dissent recorded) |
| RC-145 → merged-into CEN-L2 | RC-146 → merged-into CEN-L2 | RC-147 → merged-into CEN-L3 | RC-148 → merged-into CEN-K3 |
| RC-149 → merged-into CEN-L6 (dissent recorded) | RC-150 → merged-into CEN-L1 | RC-151 → the §4.M axis definition (meta-rule, not a row) | RC-152 → merged-into CEN-M3 |
| RC-153 → merged-into CEN-M3 | RC-154 → merged-into CEN-M4 | RC-155 → merged-into CEN-M5 | RC-156 → never issued (RC's own record: draft duplicate of RC-53) |
| RC-157 → split-into CEN-M6, CEN-M7 | RC-158 → merged-into CEN-K10 (flag dissent recorded) | RC-159 → rejected-as-nonrule (relay-privacy class, not tx-validity — RC's own reclassify note; owned by the [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) Q12 lane) | RC-160 → merged-into CEN-M10 |
| RC-161 → merged-into CEN-M2 | RC-162 → merged-into CEN-B1 | RC-163 → merged-into CEN-B3 | RC-164 → merged-into CEN-B3 |
| RC-165 → merged-into CEN-B3 | RC-166 → merged-into CEN-B3 | RC-167 → merged-into CEN-H12 | RC-168 → merged-into CEN-B3 |
| RC-169 → merged-into CEN-F14 | RC-170 → merged-into CEN-F15 | RC-171 → merged-into CEN-F15 | RC-172 → minted CEN-F20 [m] |
| RC-173 → merged-into CEN-L10 | RC-174 → merged-into CEN-L3 | RC-175 → merged-into CEN-L4 | RC-176 → merged-into CEN-L7 |
| RC-177 → merged-into CEN-L8 | RC-178 → merged-into CEN-L9 | RC-179 → merged-into CEN-L7 | RC-180 → minted CEN-L15 [m] |
| RC-181 → merged-into CEN-G6b | RC-182 → minted CEN-F21 [m] | | |

### 9.2 CEN-A1…CEN-M11 (all 161 input ids)

Every CEN id from `CONSENSUS_RULE_CENSUS_3.md` appears in §4 **under the
same id**. A range row below asserts every id in the range carried at its
input bucket and flag (notes/sites possibly enriched by the merge); ids
whose classification changed are excluded from ranges and listed
individually.

| CEN id(s) | Disposition |
| --- | --- |
| `CEN-A1…A6` | carried |
| `CEN-B1…B5` | carried |
| `CEN-C1` | carried |
| **CEN-C2** | **bucket 2 → 4**, class `ratified-premise-refuted` (adjudicated; §7.1) |
| `CEN-C3` | carried |
| **CEN-D1** | carried at bucket 1; **split** — comparison mechanics moved to new CEN-D1b (bucket 4, `KAT-port`) |
| `CEN-D2…D7` | carried |
| `CEN-E1, E2, E4, E5` | carried |
| `CEN-E3` | carried at bucket 4; class formalized `examined-disposition` |
| `CEN-F1…F5` | carried |
| **CEN-F6** | **bucket 2 → 4**, class `pinned-not-re-derived` |
| `CEN-F7…F13` | carried |
| **CEN-F14** | carried at bucket 1; **split** — penalty curve moved to new CEN-F14b (bucket 4, `KAT-port`) |
| `CEN-F15…F19` | carried |
| `CEN-G1…G5` | carried |
| **CEN-G6** | **bucket 2 → 4**, class `pinned-not-re-derived` |
| `CEN-G6b…G13` | carried |
| **CEN-H1** | **bucket 2 → 4**, class `pinned-not-re-derived` |
| `CEN-H2` | carried |
| **CEN-H3** | **bucket 2 → 4**, class `examined-disposition` |
| `CEN-H4` | carried |
| **CEN-H5** | **bucket 4 → 1** (E3 vin-taxonomy evidence located; RC-59's reading) |
| `CEN-H6…H10` | carried |
| **CEN-H11** | **bucket 2 → 4**, class `examined-disposition` |
| `CEN-H12…H22` | carried |
| `CEN-I1…I18` | carried |
| `CEN-J1…J26` | carried |
| `CEN-K1…K7 (incl. K5b)` | carried |
| **CEN-K8** | **bucket 2 → 4**, class `examined-disposition` |
| `CEN-K9, K10` | carried |
| `CEN-L1…L14` | carried |
| `CEN-M1, M2` | carried |
| **CEN-M3** | **bucket 2 → 4**, class `examined-disposition` |
| **CEN-M4** | **bucket 2 → 4**, class `examined-disposition` |
| `CEN-M5…M11` | carried |
| *(new in the merge)* | CEN-A7, B6, B7, F20, F21, H23, H24, L15 (minted); CEN-D1b, F14b (split) |

Bucket-2 reconciliation total: CEN's 23 → 14 merged (nine demotions above);
RC's 6 bucket-2 rows all land at merged bucket 2 or carry their class
(RC-24 → D1b `KAT-port`; RC-31 → C2 `ratified-premise-refuted`; RC-56 →
H19 `none`; RC-72 → I1 `ratified`; RC-83 → I5 `ratified`; RC-151 → axis
definition). RC's 16 bucket-3 rows: 2 survive at bucket 3 (H24, L15), the
rest resolve per §1's bucket-3 posture.

### 9.3 Survey A (U-items, L-items, buckets S/R/D, O-items)

| Item | Disposition |
| --- | --- |
| U-1 hardfork machinery | merged-into CEN-B1/B2/B3 + §5.5 (dead dispatch); the collapse-vs-redesign question is §10 R4's, with the V4-activation question attached (rules 175/21) |
| U-2 `unlock_time` residue / "two spendability mechanisms" | resolved as finding §6.2: the curve tree is the sole enforcer (CEN-L12); the inherited per-output unlock check survives only on dead surfaces (§5.1/§5.2); rows CEN-H16, M5, L12, F6. §10 R5 |
| U-3 alt-chain / reorg | merged-into the CEN-K family + finding §6.5. §10 R1 |
| U-4 tx pool relay decisions | validity/policy half merged-into the CEN-M family (§10 R7); the pool-vs-Dandelion++ relay-*timing* question is relay-privacy material for the [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) lane, recorded in R7's stake statement |
| U-5 `rpc_credits_per_hash` in the handshake | rejected-as-nonrule (p2p wire field; no acceptance-path check) — routed to the P2P protocol redesign lane with the L-items; Survey A's free-deletion-pre-genesis observation carried there |
| U-6 `NOTIFY_NEW_BLOCK` alongside fluffy | rejected-as-nonrule (block propagation above the acceptance entry points) — routed to the P2P protocol redesign lane, **which discharged it: PWD-B6 deleted 2001** |
| U-7 output histogram / distribution RPC | rejected-as-nonrule (RPC read surface; no acceptance-path check) — deleted 2026-10-05 with its reader (`get_output_distribution`); the `HF_VERSION_DYNAMIC_FEE` lookup went with it |
| U-8 timestamp validation | merged-into CEN-C1/C2/C3; the algorithm-vs-spec question U-8 asked is answered and sharpened by the C2 adjudication. §10 R3 |
| at `c72048125560c11112daaf464a6acfa65cc3e1da` U-9 at `c72048125560c11112daaf464a6acfa65cc3e1da` `miner.cpp` audit | rejected-as-nonrule for this census (block *production*, not validation). The open audit question — the miner-chosen coinbase-revealed challenge origin, and whether an in-daemon miner should exist on a node holding staking keys — is recorded here as adjacent-surface input; it has no owner yet and any future round touching at `c72048125560c11112daaf464a6acfa65cc3e1da` `miner.cpp` starts from Survey A §5 U-9 |
| L-1…L-6 (Levin wire) | out of the consensus census: requirements input to the **P2P protocol redesign lane** (ruled 2026-08-31); `CONSENSUS_RULE_CENSUS_1.md`'s banner carries the forward pointer |
| Bucket S list | maps onto merged bucket-1 families (FCMP++, PQC, RandomX v2, LWMA-1, archival, deferred insertion, fee-scaling KATs) — closed, not reopened (O-4) |
| Bucket R list | 2021 fee scaling → CEN-M3 (`examined-disposition`; the claimed "A3 fee round" record was not locatable, §7.6); weight penalty → CEN-F14/F14b; LMDB `pop_block` reversal atomicity (Phase 4 audit) → evidence context for CEN-B5/K5/L-family pop-side belts |
| Bucket D list | rule 60's named-deletion list; discharge state recorded in Survey A §4 (partially discharged) — §5/§10 R5 carry the residue |
| O-1…O-4 | folded into §6.10–§6.12 |

---

## 10. The C2 design-round queue

Every bucket-3/4 row **as of C1 close** (70 = 68 + 2 — the queue
denominator is frozen at dispatch; rulings are tracked per batch row and in
the per-row bucket/class columns, so this table is a dispatch record, not a
live bucket count, and is not renumbered as rows leave bucket 4). Grouped
into dispatchable subsystem batches, one stake statement per batch: **what
becomes permanent at genesis if the batch goes unruled.** Proposed order:
R3 → R1 → R2 → R4 → R5 → R8 → R6 → R7 → R9 — the early R3 slot is the
steering-flagged MTP ruling; after it, batches run in descending
(permanence-risk × interconnection) order. This queue is what makes C2
dispatchable the day C1 lands; batch membership below is exhaustive over
the bucket-3/4 rows at C1 close (counts sum to 70).

| Batch | Rows (count) | Stake at genesis if unruled |
| --- | --- | --- |
| **R3 — Timestamps** — **RULED 2026-09-01** ([`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md): Q1 strict `>` + newest-11 alt window + `median+1` template floor, Q2 genesis-padding replaces the carve-out, Q3 FTL at alt admission; CEN-C2/C3 → bucket 2, §7.15) | CEN-C2, C3 (2) + CEN-C1's alt-FTL placement note | The MTP boundary shipped three-way split (strict ratified spec / non-strict live C++ / strict unwired Rust predicate) — a consensus-forking discrepancy the rewrite would have had to *choose* silently; LWMA-1's security assumptions rest on timestamp validation. Was flagged for an early ruling + a boundary test (adjudicated ground already in CEN-C2) |
| **R1 — Reorg / alt-chain + checkpoints + topology** — **COMPLETE 2026-09-04** ([`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md); three sub-rounds all ruled: R1a 2026-09-02 — CEN-E3/E4 removed-and-executed, CEN-G8 retired, rule 171 minted; R1b 2026-09-03 — merged PR #603; R1c 2026-09-04 — all seven rulings signed, the Q3b sync-orphan defect fixed in-round, K1 split K1a/K1b, nine rows → bucket 2, the line re-anchor executed with a forward-validation instrument) | CEN-K1–K10, E1–E5, A1, A2, A4, D5, D6 (20) | The fork-choice rule (strictly-greater + checkpoint-forced), the prevalidate-only alt-admission subset (§3.5), checkpoint trust surfaces (incl. the PoW/FCMP-skipping compiled-hash path), and reorg semantics across staking-epoch boundaries — none examined on record (§6.5) — freeze as the permanent reorg contract of a chain whose archival state is epoch-scoped |
| **R2 — Block-weight / reward-zone / fee constants** — **SIGNED (Rick, 2026-09-06)** ([`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md), C2-R2-Q1…Q11 with Q5 recorded as dissolved into §6). **UPDATE 2026-10-22: Q7's reserve reopen is CLOSED** (derived, margin 0, `TX_WEIGHT_LIMIT` 148 614 on the inherited zone). **Q1 leg 1 stays OPEN at EUP-5 G.** Q1/Q2/Q4/Q6/Q7/Q8/Q9/Q10/Q11 ratified (Q1's GAP-7 condition discharged in the passing direction — the census notes carry the FLOOR figure; Q9 = NO consensus fee floor, rule-21 reopeners; Q10 with corrected headroom + the 0x0A no-producer rule-15 row); **Q3 AMENDED: the 100-block window + 51-block hysteresis RATIFIED, the ×50 surge factor REFUTED-NOT-SUPERSEDED by GAP-7's floor measurement** (surge-ceiling cold block ≈ 316 % of T on the Pi 4) — Q2 COUNTERSIGNED on the corrected two-regime rationale (its mandated trace refuted the first reason's early-chain half; **coupling: any future loosening of surge_max reopens Q2, not just Q3** — rationale owned by the round doc's §3 Q2/Q3 and deliberately not restated here: an earlier restatement compressed it to "the sole early-chain weight guard", hardening the countersigned "structurally weak" long-term governor into an absent one — the 17/10 per-block stored-weight clamp still yields the ×1.7-per-chain-doubling ramp-in law and the penalty curve prices saturation; the reopening rule is the operative content and is conservative under either reading); **the re-derived surge factor is SIGNED: ×3, the d24 consensus-max figure** (bound `surge × count × verify_floor ≤ T/3`; d2/d7 tiers sit higher — the difference is the decay a today's-depth constant would suffer silently). Reopen conjuncts were verified at the artifacts and both landed on dev with #614. **UPDATE 2026-11-08 — the bound's Bp+ term measured (BA-Q9, #1319):** the shipped verifier evaluated `Â` per proof, so its batch did not amortise as the C++ one did; it now folds `Â` into the batch, and the floor device measures the batched term at 3.659 ms per proof (C++ 1.745). With it verify_floor ≈ 130.68 ms/tx and the depth tiers are ≈ 6.42 / 5.61 / **3.93** at d2 / d7 / d24; the conservative bracket, the folded lone proof (18.84 ms) in place of the batched term, gives **3.67** at d24. **Q3 RE-SIGNED 2026-11-08 (Rick): S = 3, the integer below the conservative d24 bracket — an Assumption**, because the other terms are the 2026-09-05 capture's; BA-T10 (BA-Q10) re-runs the full sweep, the depth sweep included, and re-derives S. Basis and arithmetic: `block_connect_verify.rs`, FLOOR RESULTS; the round doc's §3 Q3. | CEN-G6, G6b, F14b, H1, H3, M3, M4, M10 (8) | The 300 000 reward zone (an explicitly punted "fossil flag" arbitration), the 1.7× clamps, ×50 surge, the ArticMine penalty curve, the 1 MB tx cap, and every fee-formula constant fossilize as Shekyl economics without ever having been derived for Shekyl |
| **R4 — Header identity + hardfork collapse** — **activation mechanism DELETED 2026-10-06, superseding KEPT 2026-09-23** | CEN-B2, B3, B6, B7, A5, A6, A7, H23 (8) | The wire-identity binding (no explicit merkle field — B6) stays open with the rest of the batch. **The V4 activation half is answered:** miners decide when a pre-specified upgrade turns on, by the existing `HardFork` vote window stepping the table (rule 175). Humans still specify the next row. Collapse of the voting machine is rejected. `HardFork::add`'s ignored reject remains the open CEN-B3 defect. **SUPERSEDED 2026-10-06 (Rick):** the fork table is deleted and the vote with it; `minor_version` is reserved at 0 (CEN-B2). Shekyl ships with no activation mechanism. A future consensus change is a design document first, and nothing is left behind to activate one. That design reads rule 175's preference for on-chain signalling of *when* against C9's objection to a hashrate vote ([`C2_R0_PHASE1_CANDIDATES.md`](C2_R0_PHASE1_CANDIDATES.md)); neither is settled by deleting Monero's machinery. The 2026-09-23 text is kept as the record of what was ruled then. **Executed 2026-10-08:** the class, its table and every read of them are gone; CEN-B1 is `major_version == 1`, CEN-B7 is deleted, and CEN-B3 names the Rust store's rule-set belt ([`CXX_VERSION_GATES.md`](../completed/CXX_VERSION_GATES.md) §5) |
| **R5 — Coinbase + tx structural residue (incl. bucket-3 executions)** | CEN-F1, F5, F6, F7, F12, H4, H8, H9, H10, G1, G2, G3, G5 + H24, L15 (15) | The coinbase contract (pinned-not-re-derived unlock window 60, the load-bearing-dead decomposed arm a naive Rust port would implement as live), the structural belts, and the rule-60 deletions (H24, L15) become permanent — dead branches are the cheapest deletion pre-genesis and a port hazard forever after |
| **R8 — Storage-layer enforcement placement** — **RULED 2026-09-14** ([`CONSENSUS_C2_R8_STORE_PLACEMENT.md`](../completed/CONSENSUS_C2_R8_STORE_PLACEMENT.md), C2-R8-Q1…Q8; §7 #20): Q1 a standing three-arm category test binding any rule on any surface; Q2 three error classes with a gated conversion ban; Q3 `ChainView` from the applying write batch, `ChainValid<'id>` branded; Q4 the store computes nothing consensus-visible; Q5 pop is reverse replay of one undo log; Q6 per-row — **CEN-L1 → bucket 2** (intra-block rule minted, `SI-1` belt), **L2/L3/L4/L5/L6/L13 → bucket 3**, L14 stays 4 as arm C; Q7 `RuleSet` explicit; Q8 one validation crate, replay-that-validates, graded oracle, negative fixture per rule, `RuleCoverage`, flag-partitioned completeness gate. Store-invariant register `SI-1…SI-8` minted with its gate; the conversion-ban gate landed with the ruling) | CEN-L1–L6, L13, L14 (8) | "Validation completed by a side effect of the write path" (KI uniqueness as an LMDB exception, verbatim-hash storage, verify-side-only uniqueness) becomes the rewrite's implicit spec — the rewrite must place each rule deliberately or inherit the accident. **Discharged:** the test, not the eight rows, is what the rewrite applies |
| **R8b — Unnamed write semantics (arm C of the R8 test)** — *routed 2026-09-14 by C2-R8 §12; not a deferral: no blocker, seven named questions, each answered by one word at a declared `insert`/`upsert` site or by one new census row* | **0 census rows at dispatch** (does not change the frozen 70); questions R8b-1 output-public-key uniqueness (§7.2 of the ruling; Monero permits duplicates), R8b-2 amount-0 indexing of loud amounts (from CEN-L6), R8b-3…7 the five CEN-L14 sites — serve-credit pass bits, bond records, budget accrual rows, witness rows, curve-root heights (R8b-7 confirms Q4's `insert` / `SI-4`; a rewrite case reopens SI-4) | Each site ships as whichever verb the porter reaches for; a behaviour nobody decided becomes a behaviour nobody can change. **Falsify by:** every R8b id carrying a ruling pointer in the ruling doc's §12, and CEN-L14's class leaving `examined-disposition` |
| **R6 — Inherited crypto verifiers on the acceptance path** | CEN-H11, H19, D1b (3) | The KI-domain check (submit-path-examined only, coupled to the open FCMP y-normalization question), the inherited C++ BP+ verifier (inventory disposition still *pending*), and the KAT-sealed PoW comparison ship as cryptographic consensus surfaces whose right-for-Shekyl was never ruled — a seal is not a ratification |
| **R7 — Mempool admission semantics** | CEN-M1, M2, M6, M7, M11 (5) | Pool idempotency, NIC caching, and relay-side spend pre-checks freeze as the de-facto admission contract; U-4's open question rides here — whether the pool makes any relay-timing decision independent of the Dandelion++ layer (a privacy-leak channel no relay round examined, because the rounds examined the relay layer and not the pool) |
| **R9 — Test levers in production consensus paths** | CEN-D7 (1) + the §6.8 carve-out finding (I2/B5/D3-env notes) | Regtest seams compiled into consensus functions fossilize; the rewrite needs a designed test seam, not inherited `FAKECHAIN` branches. **On an S1's critical path 2026-09-04 → 2026-09-05 (§7 #17, #18):** the CEN-B5 fix's regression could not run on FAKECHAIN, and landed as the first non-FAKECHAIN Blockchain fixture instead; the CEN-B5 skip itself was retired on PR #623 (2026-09-05) by a generator that computes real roots through the Rust client (§7 #18); R9 keeps the D7/I2/D3 levers |

The 87 bucket-1 and 14 bucket-2 rows are **closed by this census** (Survey
A O-4): the rewrite consumes their specs and ratification records directly;
reopening them requires new evidence, not a new walk.

---

## 11. Re-running and diffing this census

1. Re-pin `git rev-parse HEAD`; diff the tree against
   `ab3cc98e6eb73db2b309730ccc9853ba4ea95e7d`.
2. Re-walk the §3.3 frontier from the four entry points. New callee that
   can reject ⇒ new row (next free id in its family). Deleted callee ⇒
   strike the row with a disposition note. Line shifts without behavioral
   change are a census update, not a new rule.
3. Re-run the §3 count commands; §3/§3.1 must be updated in the same edit
   as any row change (the counts are load-bearing).
4. Inverse spot-check the six §3.2 subjects. Absence is evidence the walk
   broke, not that the rule went away.
5. The archived input documents are frozen: a correction discovered later
   lands **here**, with a §7-style decision-log entry, never in the
   archived walks.

**Out of scope (restated from the inputs and the C1 dispatch):** no code
changes, no FFI work, no differential tests, no rulings on whether any
bucket-4 rule is right for Shekyl. The project's fix-don't-defer discipline
was deliberately suspended for the census passes: the row is the work unit;
defects noticed are FOLLOWUPS one-liners, not fixes.

---

## 12. Negative space — the C2-R0 GAP register

This register is the census's complement: rows for consensus rules that
**ought to be considered and have no site** — either the rule is absent from
the tree, or the defect lives in a relation between sites that are each
individually correct. A site-anchored census structurally cannot carry
either kind: every §4 row is born from a `file:line`, so a missing rule has
nowhere to appear. The C2-R0 round (dispatched 2026-09-03) exists because of
that blindness. GAP rows sit **outside the §3 denominator** — the
denominator is site-anchored by construction and its sum checks must not
absorb rows whose defining property is having no site. Two sums are
therefore stated separately: §3's **171** site-anchored rows, and this
register's **8** GAP rows. Neither counts the other.

**Grounding pin:** dev `920a7d788` (2026-09-03, the PR #606 merge — after
the C2-R1b landing). **Provenance rule:** every GAP row's first column
cites its phase-1 candidate id (C1–C13 of
[`C2_R0_PHASE1_CANDIDATES.md`](C2_R0_PHASE1_CANDIDATES.md), landed with
this register) or names itself a steering-routed carry — two id spaces meet
at this handoff, and a row without the mapping would strand its evidence.

**The worked example — why a row-per-site instrument cannot see this
class.** Two supply clamps ship, each individually correct, each accurately
described at its own site, and the defect exists only in the relation
between them. at `ac3836de90` `src/shekyl/shekyl_ffi.h` (lines 333–335) documents them as
complementary halves of one mechanism:

> "Cap a block reward at the supply headroom still unminted. The
> emission-side **twin** of `shekyl_advance_already_generated`: that one
> stops the running total at the cap, this one stops a single block from
> exceeding what remains."

at `c72048125560c11112daaf464a6acfa65cc3e1da` while the comment above the advance call (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:6350–6353` at the
pin) states the opposite terminal policy as a consequence:

> "the number of coins will eventually exceed MONEY_SUPPLY … cap
> already_generated_coins at MONEY_SUPPLY … MONEY_SUPPLY yields a subsidy
> of 0 under the base formula and therefore the minimum subsidy >0 in the
> tail state."

The header's "twin" asserts one mechanism distinguished only by scope; the
tail comment encodes emission-continues-forever; the cap function pays
**zero** at exhaustion. Each comment is true about its own function and
silent about the other's policy — a reader holding both in mind could not
have written either sentence, so **the tree's own prose is the evidence
that the composition was never examined** (the code alone could be an
accident; the documentation proves nobody looked). "Which side did the code
take" was malformed: it took both. GAP-8 carries it.

**External-evidence spot-check (run before any external claim entered a
row, 2026-09-03).** The load-bearing quantitative claims trace to arXiv
2512.01437 ("Inside Qubic's Selfish Mining Campaign on Monero"),
re-fetched at the primary source: 23.38% average share / 28.33% during
withholding periods, ten periods (P1–P10), 3,239 accepted blocks, the
3.22-percentage-point target-rate shortfall, and the tie-break race-win
rates 0.49 at α=0.35 (P1) and 0.60 at α=0.34 (P3) all verify verbatim.
One decompression the rows carry: the **+461.8 block-equivalents**
difficulty-adjustment spillover and the **−460.0 block-equivalents (4.0%)**
aggregate deficit are *separate ledger lines* of near-equal magnitude —
phase 1's "after crediting … still 460 below" chained them causally; they
must not be read as one number netted. The 51% claim verifies as scoped:
short intervals briefly exceeded 50%, daily/weekly **aggregates never
reached 51%**, and no stable majority was held. The Monero 18-block reorg
(height 3,499,659, 118 transactions, ~36 minutes, 2025-09-14/15,
attributed to Qubic's withheld chain) confirms across multiple independent
outlets. Phase 1's two marked non-primary claims (ETC Jan-2019 *secondary*;
Horizen ~10× *self-reported*) keep their markings in any row that touches
them.

### 12.1 GAP rows

| Id | The absent rule (recorded as a QUESTION) | Source | Grounding at `920a7d788` | Disposition / owner |
| --- | --- | --- | --- | --- |
| GAP-1 | Maximum reorganisation depth (finality bound): should any depth bound exist, and in what form? | C1 | ABSENT — `fork_choice` (`rust/shekyl-difficulty/src/fork_choice.rs:46–59`) is checkpoint-match ∥ strictly-greater, nothing else; `ARCHIVAL_REORG_DEPTH_BLOCKS` (720) has zero consensus-side hits (engine scan ceiling `pscan/start.rs:93` + economics-sim reach only); the R1b prune watermark is a node-local storage floor, explicitly not a protocol bound ([`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b) | **R1c input — question only, per the round's standing hand-off; no disposition here.** R1c inherits as *evidence, not conclusions*: the corpus (Vertcoin 307/603-deep; BTG's self-financing ≈0.2 BTC/reorg; ETC 3,693–7,000+ blocks, $5.6M; Monero 18-block 2025-09), the retrofit record (BCH-ABC 10-block rule; ETC MESS shipped → disclosed-vulnerable → deactivated by ECIP-1110), the real-time attack-vs-accident misclassification dilemma (ETC 2020-08-01's first read was wrong, in the reassuring direction), the permanent-split trade (a depth limit converts a reversible attack into an irreversible one), the no-principled-`R` problem, and the sunset-criterion requirement |
| GAP-2 | Late-block penalty / publish-or-perish weighting in fork choice: should receive-time influence the verdict? | C2 | ABSENT — the fork-choice signature carries two cumulative difficulties and a checkpoint flag; no timing input exists anywhere in the verdict path | Own design-round question (R1c-adjacent). Measured exploitation of first-seen tie-breaking is real (spot-checked race-win rates above); the counter-record is real too (MESS's subjectivity → partition vulnerability; RandomX verify cost disqualifies share-sampling designs, research-lab#144). Phase-1 confidence medium — not pre-empted here |
| GAP-3 | Stake-quorum block finality (a ChainLocks-shaped rule), given staking already exists | C6 | ABSENT — the staking system exists; nothing consumes it as a finality quorum | **Rule-21 REJECTED** (steering ruling, 2026-09-03): incompatible with the privacy constitution as currently constructible. Two OR'd reopeners: (a) a standardized **signer-hiding** PQ threshold signature, or (b) a design where quorum participation is statistically indistinguishable from sparse challenge traffic (flagged *may be impossible in principle*). The reopening event **convenes a round, never clears a build** — a signer-hiding threshold signature fixes tier 1 only, and tier 2 survives it intact: first-relay correlation against a *scheduled* per-height emission, priced strictly easier than the sparse unscheduled target D++ already spends embargo tables and fragmentation windows defending. [`docs/FOLLOWUPS.md`](../FOLLOWUPS.md) "Threshold signatures: one missing primitive, two named customers" agrees in its own words — the event "reopens both customers at once". Carries the tier-1 caveat verbatim: a fat k-of-n certificate is an **attested, gap-free, permanent** persona-linkage oracle — absences are recorded, not merely unobserved |
| GAP-4 | Anti-DoS sync: minimum cumulative work and bounded header acceptance (not checkpoints) | C7 | ABSENT — `minimum_chain_work`/`min_chain_work`: 0 hits in `src/`; no `assumevalid` analogue; `BLOCKS_SYNCHRONIZING_MAX_COUNT` (at `ac3836de90` `cryptonote_config.h` (line 95)) is a batch size, not a work gate; R1a deleted the compiled-hash fast path, removing the checkpoint-shaped trust surface without replacing its anti-DoS role | Design-round question; couples to R1c's cheap-deep-fork seeds (`build_alt_chain` re-walks the entire alt ancestry per admission — [`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §5) |
| GAP-5 | Cross-window constraint: every maturity/bond/lock window must state its relation to the finality bound | C8 | Structurally ABSENT — no finality bound exists (GAP-1), so no coupling constraint can; the windows themselves are site-anchored (CEN-F6's 60, CEN-L12's 10, the staking/unbond windows) with no cross-window row anywhere | Conditional on GAP-1's resolution: whatever R1c rules — a bound, or explicitly none — the windows inherit a *stated* relation to it (the Bittrex-600-cleared-by-603 case is the canonical cost of leaving the relation unstated) |
| GAP-6 | Launch-phase emission ramp (slow start) | C10 | ABSENT — emission runs full-rate from the first block (`emission_speed_factor_per_block: 22`, `config/economics_params.json`, standard right-shift curve; per-minute key until 2026-10-04); a genesis *allocation* exists (`config/genesis_recipients.*.json`) but no block-subsidy ramp | Economics-lane design question. The terminal end of the same curve is R2-deferred territory (FL-R12′, §10); this row is the LAUNCH end and must not ride that deferral silently — if the lanes merge it, the merge is a decision, not a default |
| GAP-7 | A bounded worst-case block **verification cost** — a cost model on the provisioning floor, not only size caps | C13 | PARTIAL — the caps exist as R2 rows (CEN-H1's 1 MB, CEN-H3, CEN-G6/G6b) but nothing binds weight to verification time on the rule-176 floor (Pi 4); the RandomX constraint is already on record (research-lab#144: share-sampling designs disqualified — ~1.5 s verify for 100 shares) and applies to Shekyl identically. **Factual update: the instrument now exists** (at `ac3836de90` `rust/shekyl-ffi/benches/block_connect_verify.rs` + pins + `scripts/bench/gap7_pi4_gate.sh` + at `ac3836de90` `tests/unit_tests/gap7_bp_bench.cpp`) **and floor captures are archived** (`docs/benchmarks/gap7_block_verify_pi4_*.txt`) — measurements, not a binding: **the row's disposition does not move here**; the consensus-side binding is the R2 round's ruling to make | R2 input, rides the R2 deferral (§10): when R2 resumes, the caps' derivation must include the verification-cost leg, not only the economics |
| at `c72048125560c11112daaf464a6acfa65cc3e1da` GAP-8 | The two supply clamps encode **opposite terminal emission policies** — tail-forever vs pays-zero-at-exhaustion | Steering-routed carry (found in Rick's fee-ladder-round review, 2026-09-03) | Grounded at the pin: advance = at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:6360` (main) / `:2233` (alt), saturating with the tail-forever rationale in its comment; cap = `cryptonote_basic_impl.cpp:168`, zero headroom at exhaustion; `shekyl_ffi.h:333–335` names them "twins" — both prose quotes above, the worked example | **Resolution IS FL-R12′** (§10 R2 deferral, conjunct (a)) — this row records the question; the ruling lands in the fee-ladder lane and R2 consumes it. This row must not propose its own answer |

### 12.2 Present-already results (a result, not a null)

A candidate that turns out already considered is *recorded*, with the
pointer — a later reader asking "did anyone consider X" needs "yes, and
here is where," never a silence that reads as "nobody looked."

| Candidate | Verdict | Where |
| --- | --- | --- |
| C3 (timestamp discipline) | present-and-ruled | R3 ([`CONSENSUS_C2_R3_TIMESTAMPS.md`](../completed/CONSENSUS_C2_R3_TIMESTAMPS.md)): strict MTP, newest-11 window, FTL 540 s co-tuned with the DAA and static-asserted (`shekyl-difficulty/src/consts.rs:79–83`); bounded past-drift = the MTP window itself. Per-block monotonicity is deliberately absent; the negative-solvetime clamp is the compensator (phase-1-verified as surviving the port) |
| C4 (time-locks vs MTP) | present-and-examined | The `unlock_time` triple-divergence is already census-carried: CEN-H16 (timestamp unlocks **consensus-rejected**), CEN-L12 (maturity = deferred tree insertion; `unlock_time` inert), CEN-M5 (relay ban, `kept_by_block` exempt) + the §6 finding; `is_tx_spendtime_unlocked` is §5-recorded as RPC-serving. The candidate's demanded property holds by construction |
| at `c72048125560c11112daaf464a6acfa65cc3e1da` C5 (local clock, no peer time) | present-by-absence | No peer-time mechanism exists: all 9 `adjusted_time` hits enumerated at the pin — chain-median projection (at `c72048125560c11112daaf464a6acfa65cc3e1da` `blockchain.cpp:5493`) + RPC surfacing; no NTP, no peer delta. A reintroduction-guard is a rule-21 reopening criterion, not a gap |
| C9 (no hashrate-vote activation) | ruled 2026-10-06: no activation mechanism | §10's R4 batch IS this question: the inert voting machinery (CEN-A5/A6/A7, B2/B3/B6/B7, H23) and the V4 activation question, recorded-not-answered by design. **UPDATE 2026-10-06:** the voting machinery is ruled deleted and the vote byte reserved (§10 R4; CEN-B2, CEN-B3), which is C9's demand that a voting mechanism be unreachable, met by removal. How a future change activates is not ruled |
| C11 (genesis bootstrapping) | two arms ruled, one routed | Difficulty: the LWMA §5.3 genesis short-circuit (`lwma1.rs:67–70`). Timestamps: R3's genesis-padding ruling. Weight-median bootstrap: R2-owned (CEN-G6/G6b), rides the R2 deferral |
| C12 (work-based fork choice + explicit tie-break) | present-and-ruled | R1b Q1a ([`CONSENSUS_C2_R1_REORG.md`](../completed/CONSENSUS_C2_R1_REORG.md) §4b): cumulative difficulty only — heights are never compared at the ruled site; equality-keeps-incumbent is the explicit deterministic tie-break; the discard asymmetry is the flip-flop terminator. The measured tie-break-exploitation numbers (GAP-2's evidence) are recorded as R1c wargame input |

### 12.3 Completion claim

15 dispositions = the 13 phase-1 candidates (**7** GAP rows: C1, C2, C6,
C7, C8, C10, C13 → GAP-1…7; **6** present-already records: C3, C4, C5, C9,
C11, C12) + the 2 steering-routed carries (**1** GAP row: GAP-8; **1**
queue edit: the §10 R2 deferral). Register total: **8** GAP rows. The §3
denominator is untouched (171; buckets 86/25/5/55, re-derived from the row
column at the pin). A GAP row leaves this register only by a dated
disposition note — a design-round ruling, a rejected-with-reopening-criteria
record (rule 21), or promotion to a site-anchored row when a rule lands.
