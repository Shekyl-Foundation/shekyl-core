# Curve choice before mainnet genesis

**Status: OPEN, Round 0. CMV-Q1, CMV-Q2 and CMV-Q4 RULED 2026-12-30 by Rick.**

Mainnet genesis requires a decision on the spend proof. The per-input hybrid
signature authenticates the key presented at spend time. The live link between
that key and an output, and the binding of committed amounts, depend on the
curve proof. The separate hash record supports a future transparent ownership
claim. Shekyl has no hard-fork activation mechanism to replace the live rule.
[PL-D2 §§4.3–4.5](FCMP_SPEND_LINKABILITY.md) · [Upgrade policy](../UPGRADE_POLICY.md)

The brief used `578575746f`. This round checked the implementation and release
documents at `d6cdc0f803` on 2026-12-30. Rules 00 (mission), 21 (reopening),
30 (cryptography), 48 (one owner), 60 (pre-genesis formats), 65 (addresses),
107 (atomic consensus cutover), 126 (design evidence), 142 (serialization)
and 176 (floor device) govern the decision.

## Rulings

| ID | Rick’s ruling on 2026-12-30 |
|---|---|
| CMV-Q1 | Genesis waits for Rick’s explicit choice on the evidence considered under CMV-Q3. A ruling to keep 255 bits also closes the condition. |
| CMV-Q2 | Open both studies below. The selection of a launch proof remains open. |
| CMV-Q4 | Reopen the 2026-08-13 address layout sign-off as provisional. Hold the four-scalar leaf audit and the four counted stressnet weeks until the choice. Trial runs, alpha.14, the remaining OKC slices and the X25519 composition review proceed. The SLH-DSA-192s choice and closed 192f timing question stand. |

[Release checklist](../RELEASE_CHECKLIST.md) · [Audit scope](../AUDIT_SCOPE.md)

## Studies opened by CMV-Q2

**383-bit curves.** Enumerate widths, generator derivations, proof relations
and persisted encodings. Measure full-block verification across legal depths
and proving at the input cap on a Raspberry Pi 4 Model B at the 4 GB floor.
Record proof sizes and the rule 107 cutover boundary.

**Hash-based proof.** Specify the Shekyl statement, including membership,
recipient-only authorization, double-spend prevention, ranges and balance.
Test CMV-F10 and CMV-F11. Measure one candidate on the same floor with a
Shekyl transaction. Both reports come back to this round for CMV-Q3.

## Findings

| ID | Finding and evidence |
|---|---|
| CMV-F1 | The output curve’s base field is the first tree curve’s scalar field. Each tree curve’s base field is the other’s scalar field (`FcmpCurves` bounds in `rust/shekyl-fcmp-membership/src/lib.rs`). The output key, key image and SAL, leaf commitment and membership proof, amount commitments, range proofs and balance check share these representations. The cutover also reaches reserve proofs, outbound proofs that reconstruct outputs, and the classical multisig SAL. See [FCMP++](../FCMP_PLUS_PLUS.md) and `rust/shekyl-proofs/src/tx_proof.rs`. |
| CMV-F2 | The hybrid signatures can retain Ed25519 alongside their PQ signatures. Hybrid KEM and the node and wallet channels can retain X25519 alongside ML-KEM. These operations have an independent PQ component. Which stay is open under CMV-Q5. [Spend and KEM contract](../POST_QUANTUM_CRYPTOGRAPHY.md) · [Wallet RPC channel](RPC_CHANNEL.md) |
| CMV-F3 | With the existing hybrid KEM, only the address spend point widens in option B. Its 32 bytes become 48, bringing the payable classical segment from 161 to 177 bytes. The current 145-byte display segment contains the version, spend and view keys, 48-byte signing key and 32-byte claim anchor. The payable form adds a 16-byte binding tag (`rust/shekyl-address/src/address/mod.rs`). The view key serves key exchange and inbound proof signing. [V3.0 has no subaddresses](SUBADDRESS_UNDER_PQC.md). |
| CMV-F4 | **Model, two inputs at depth 4.** The full proof is 7,488 bytes today. With 48-byte elements and three words each per discrete-log and divisor opening, the model yields 14,112 bytes. Keeping today’s padded rows (512 and 128), the two commitment counts change from 17 and 19 to 24 and 27. Including the two SAL legs, tuples and root proof gives 234 × 32 or 294 × 48 bytes. These are proof bytes only. The study must measure rows and serialized bytes. Sources are `Fcmp::proof_size` and `FcmpPlusPlus::proof_size` in the membership and proofs crates. |
| CMV-F5 | The 2026-11-28 Pi 4 sweep gives maximum surge factors of 5.80, 4.90, 3.30 and 2.02 at depths 2, 4, 7 and 14 within 40 seconds. The deepest tree leaves just 0.02 above the provisional S = 2. Block verification is the tightest measured budget. No 383-bit Shekyl measurement on any device was available to this round. [ICD floor sweep and ICD-F22](CEN_I4_INPUT_CAP_DERIVATION.md) |
| CMV-F6 | Stake funding at the input cap took 81 seconds on the Pi 4, almost all in proving. Wider arithmetic is expected to take longer. Its cost needs a floor run. [OW-R5, package 3](OWNERSHIP_ROUND.md) |
| CMV-F7 | The membership proof sizes elements at 32 bytes and allocates two words per opening. Its tape fits 255 scalar bits in two 128-slot words (`rust/shekyl-fcmp-membership/src/tape.rs`). Its field conversion takes 64 uniform bytes. Revisit generators, hash-to-field, hash-to-point, the verified field backend and the constant-time evidence against the new implementation. [Current audit record](CRYPTO_AUDIT.md) |
| CMV-F8 | Monero’s proposal specifies Helios-383 and Selene-383. The public monero-oxide `fcmp++` branch still pointed to Shekyl’s reviewed `676a83a1cd` on 2026-12-30. Its `crypto/` tree has the existing helioselene implementation. This establishes the state of the watched branch only. [Candidate cycle](https://github.com/monero-project/research-lab/issues/170) · [Upstream tree at the pin](https://github.com/monero-oxide/monero-oxide/tree/676a83a1cdcc574241025cca099c560e2899b498/crypto) |
| CMV-F9 | Hinoki has public experimental code for Zcash circuits. Independent implementation and circuit reviews began 2026-12-28. Its combined soundness and zero-knowledge analysis still needs completion. The payment statement differs from Shekyl’s, so its timings and size do not price the proposed spend. [Project announcement](https://zakura.com/announcements/hinoki/) · [Public implementation](https://github.com/zakura-core/common) |
| CMV-F10 | **Inference for the hash study.** PL-D4 places the proof transition at V4 with lattice threshold or mature isogeny signatures. V3 supplies the hybrid key point to membership and verifies the signature outside the circuit. This suggests the proof transition can be evaluated separately. PL-D4 still targets V4. [Spend composition and PL-D4](FCMP_SPEND_LINKABILITY.md) |
| CMV-F11 | The sender derives the per-output ML-DSA key from the same KEM secret as the recipient. A hash-based live spend must also establish control of a recipient-only secret. The address claim anchor is a candidate input to that design. [OKC-Q1](PQ_OUTPUT_KEY_CUSTODY.md) |

## Options for the genesis ruling

| Choice | Benefit | Cost |
|---|---|---|
| A. Keep 255 bits | Existing implementation, sizes and schedule | A discrete-log break compromises live ownership and amount binding. Changing the live chain has no prepared activation path. |
| B. Move to 383 bits | Larger classical parameters and a concrete Monero curve pair to review | One coordinated cutover, larger transactions and slower checks. The PQ proof transition is still owed at V4. |
| C. Move to 448–521 bits | A larger classical parameter choice | This round identified no reviewed compatible pair or shared implementation. Additional engineering, review and floor-device costs are unpriced. |
| D. Adopt a hash-based proof | Could address live ownership and supply under post-quantum assumptions in one cutover if the full statement, including F10 and F11, is met | New circuits, a new audit, larger transactions and an immature proof stack. |

## Open questions

| ID | Decision still open | Recommendation for Rick |
|---|---|---|
| CMV-Q3 | What evidence settles the choice? | Rule after both studies, taking account of the curve review, published claims and independent assessments, and Hinoki reviews available then. If neither candidate is ready, hold genesis and revisit. |
| CMV-Q5 | Under B, which classical components stay on Curve25519? | Keep the hybrid components in CMV-F2. Moving them adds review and implementation work. |
| CMV-Q6 | Under B, how should the address change? | Widen the spend key at version `0x01`, following OKC-D1. Version `0x02` is the alternative. Either requires new testnet addresses and vectors. |
| CMV-Q7 | Design the break switch before genesis? | Design it early, including activation under the no-fork ruling and a cap at public minted supply. A cap bounds total claims but cannot establish rightful ownership or prevent claims from crowding one another out. The standing target is V4. |
| CMV-Q8 | Who settles the block budget? | Bring both floor studies to EUP-5 G, which owns the zone, surge factor, tree depth and 40-second budget together under ICD-F22. |

**Release tooling question (open).** Should a final release tag check for the
curve ruling? `scripts/ci/check_fn_dsa_genesis_gate.py` is a precedent. CMV-Q1
creates the checklist condition only.

## Alternatives rejected for this round

| ID and alternative | Reason | Reopen when | Re-evaluate |
|---|---|---|---|
| CMV-A1. Require both 255-bit and 383-bit proofs | Both consume bandwidth and verification time and share a curve assumption. | Independent review identifies a 383-specific problem that spares the existing curves. | Price both proofs together against the 40-second floor budget. |
| CMV-A2. Move only the tree curves | The field constraints in F1 couple the tree to the output. Amount binding would still depend on the old curve. | A reviewed proof links the unrelated fields at acceptable cost. | Check the amount commitments and balance rule in the same cutover. |
| CMV-A3. Adopt 448–521 bits now | No suitable reviewed pair was identified for this proof. | A reviewed pair becomes available, or independent evidence calls for a larger parameter set and supports a specific candidate. | Measure full-block verification on the Pi 4 first. |
| CMV-A4. Let wallets or nodes select curves at runtime | A local choice divides the anonymity set and duplicates a consensus fact. | A ruled, time-bounded transition requires two proof systems. | Specify the dated consensus rule and its activation. |

## Owners and prior rulings

The selected curve set belongs to one crate at build time. Its types own their
widths. Under B the existing responsibilities have the following costs.
[Ownership round](OWNERSHIP_ROUND.md)

| Owner | Consequence under B |
|---|---|
| KeyActor | Holds the wider spend key, makes the secret SAL step and needs a new floor measurement for its longest scan step. |
| ProverActor | Runs membership on its own thread. Measure proving time and queue delay at the existing eight-message inbox. |
| CurveTreeActor | Four 48-byte leaf fields occupy 192 bytes per output, up from 128. Land its own-thread move before the cutover. |
| LedgerActor | Stores wider keys and key images under its present duties. |
| Pool owner and block ingest | Retain their verification responsibilities. Reprice the OW-R7 processor budget. |
| Chain store writer | Versions the affected row schemas and encodings under rule 142. |

Under D the owners keep those responsibilities and CurveTreeActor owns the hash
tree. The decision could reopen PL-D3’s leaf commitment, PL-D4’s V4 target,
the ICD input cap and generator counts, rule 30’s 64-byte hash-to-field
prescription, the constant-time rulings and the four-scalar audit scope.
CMV-Q4 has already reopened SM-R-8 layout finality.

Round 0 built and ran nothing at 383 bits, did not check any attack paper’s
mathematics, and did not price a hash proof of Shekyl’s own statement. The
December 30 claim, December preprints and agency notices were not used as
primary-source evidence here. The [crypto lane’s watch](../FOLLOWUPS.md)
tracks publication and reviews ahead of CMV-Q3.
