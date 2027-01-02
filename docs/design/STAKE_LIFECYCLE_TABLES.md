# The stake lifecycle cells

**Status:** RULED 2026-12-27. These are §6.1 through §6.6 of
[`STAKE_LIFECYCLE.md`](STAKE_LIFECYCLE.md). That document owns the
rulings, the admission, the two parks and spawn. This file is the
per-state cells those sections name. A citation `§6.1`–`§6.6` is a
heading here.


## How to read a cell

Each cell is the next state, the effects, and the answer. "Refuse X" answers
the ask with refusal X and changes nothing. "Drop" ignores the event and
logs it once. "Cannot arise" names the invariant that keeps the event away;
`step` treats it as a defect: it changes nothing, raises an alarm, and the
table test asserts it is unreachable.

`step` draws nothing. Every random draw a cell needs (a plan's delay
`draw`, an admission draw, an entry gap, a send's dispersal delay) arrives
in the event that needs it, drawn by the actor from the OS (`T1`, `E1`,
`F1`), so the table test replays a cell exactly. `G1` carries whether
earlier stakes' coins are still returning, including coins still on the
exit keys, so that wait stays the gather's fact and not a stage.

### 6.1 The open stake (`O`)

The `U1` refusals read every persona's state: a persona in `P1` to `P7`
refuses `BondInFlight`; one in `P12` or `P13` with a persona drain still
owed, or `P14`, refuses `EndedStakeReturning` (today `in_flight_refusal`,
`bond_orchestrator.rs:229-237`, and `returning_funds`). `P11` holds nothing
of its own. Coins still on the exit keys wait at `G1`, in the fact that
event carries. The other `U1` refusals (`WrongSlot`, `AmountCannotBond`,
`NotSynced`, the fee and shard refusals) are the request's own checks and
do not depend on the state.

**`O0`, no open stake**

| Event | Decision |
| --- | --- |
| `U1` | Refuse as above, or save the unfunded stake; on `S1` start the gather round, answer, `O1{approved}`. `S2`: refuse `Persist`, `O0`. |
| `U2`, `U3` | Refuse `Stage` (no stake to confirm or cancel). |
| `L1` | The file holds an unfunded stake: start its gather round, `O1{approved: false}` (approval is not saved, `SL-D19`). Otherwise stay. |
| `L2`, `L3` | Stay. |
| `G1`, `G2` | Drop: a late result of an ended opening (`SLO-C4`). |
| `F1`, `F2`, `F5` | Discard the built funding (its inputs go back to the pending-tx owner) and drop. |
| `S1`, `S2` | Cannot arise: `O0` saves nothing. |

**`O1 Gathering{approved}`**

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2` | Another opening than the one shown: refuse `Superseded`. An amount below the need: refuse `AmountCannotBond`. Otherwise save the agreed amount; on `S1` set `approved`, show the stake as agreed (`GatherShows::Agreed`: it reads as gathering, and no longer as ready for the agreement), poke the gather, answer. `S2`: refuse `Persist`. |
| `U3` | No synced height: refuse `NotSynced` (`SLO-F10`). Otherwise end the gather round, save the ending (`Cancelled`, its outcome written); on `S1` answer, `O0`. `S2`: refuse `Persist`, start the gather again, stay. |
| `U4` | Refuse `Stage`: a stake not funded is ended by `stake cancel`. |
| `L1` | Cannot arise (open is the owner's first event). |
| `L2`, `L3` | End the gather round; the stake stays saved; `O0` until the next open resumes it. |
| `poke` | Poke the gather (today `ScanSwept`). |
| `G1` | Not approved, or the need rose above the agreed amount: clear `approved`, show the new quote, gather again. Earlier stakes still returning funds: wait (`FundsReturning`). Otherwise start the funding round, `O2{approved}`. |
| `G2` | Save the ending (`Unheld`); on `S1` `O0`. |
| A `G*` or `F*` of another opening | Drop (`SLO-C4`); a built funding is discarded. |
| `S1`, `S2` | As the cells above that saved. |

**`O2 Building{approved}`**

| Event | Decision |
| --- | --- |
| `U1` | Refuse `BondInFlight`. |
| `U2` | As `O1`, and end the funding round: the funding was built for the old terms, and the gather prices it again (today `end_funding(.., Again)`). `O1{approved: true}` on `S1`. |
| `U3` | End the funding round (the built funding is discarded when it arrives), then as `O1`. This is the race "cancel while a funding builds". |
| `U4` | Refuse `Stage`. |
| `L2`, `L3` | End the funding round; `O0`. |
| `G1`, `G2` | Cannot arise for this opening: its gather waits for the funding's answer. |
| `F1` | Ask the ledger owner to record the bond (`record_bond`). The draws ride on the event. Park that ask (§6.0). Its commit starts the plan's file save; its undo returns here to `O1{approved}`. |
| `F2` | Save the ending (`BalanceShort`). The save's commit is `O0`. |
| `F5` | As the bond park refused (`D2`): end the funding round, show the build's reason (`GatherShows::Waiting`), and start the gather again, `O1{approved}`, so the next funding is priced anew. Nothing is saved. No limit: nothing is reserved while it gathers, and the owner can cancel (Rick, 2027-01-01). |

`F3` and `F4` are not delivered to `O`. The plan's save has already
returned the open stake to `O0`.

### 6.2 A persona's stake (`P`)

An event §5.6 does not deliver to `P` is not a cell. That includes `U5`,
`U6`, `G*`, `F1`, `F2`, `F5`, and the service exchanges. `L1` is the
reconstruction in §6.0. `L2` and `L3` end the persona's rounds, and the
stage falls back to the saved stage §5.2 names. `S1` and `S2` go to the
file-save slot.

**`P1 Unresolved`**

| Event | Decision |
| --- | --- |
| `U4` | A submit still in flight: end that funding round. The send journal settles a submit already under way, so the withdrawal never lands between the record and the send. Then withdraw: end the plan `Withdrawn`, keeping its funding transaction as `awaiting_funding`; save; the save's commit answers and is `P12`. |
| `fates` | No submit in flight: ask the funding fates (`D3`). A submit still in flight: ask nothing; its funding has no journal row yet, and its settlement (`F3`) is its fate. |
| `C4` | Reserve the output the funding paid, save, `P2`. |
| `F4` | Save the plan's new funding transaction. The submit waits for that save's commit. The undo is `F3` not sent. |
| `F3` sent, or in flight | Answer the gather. Leave the persona where it is, its submit no longer in flight: the send journal holds the send, and the next `fates` asks (`D3`). `C4` may already have moved it to `P2`, and this event does not move it back. |
| `F3` not sent, or not followed | End the plan `Unfunded`, save, `P12`. The save's commit answers the gather. |
| `D3` | Pending: resend the saved funding once a session (`resend_funding`; its bytes are the journal's). Landed: stay; `C4` is what finds it. Unfunded, and no output is reserved: end `Unfunded`, save, `P12`. Unfunded after `C4`: cannot arise. |
| `C5`, `C6`, `C7`, `C9`, `C11`, `E1` | Stay: none can name a persona with no reserved funding. |
| `K*`, `N*`, `D1`, `D2`, `D4` | Cannot arise: no round, no post, no ledger ask. |

`admit` mints three deliveries from a tick, after `C5` and before `C8`,
and only for a plan or a post that delivery did not end. `due` is the
plan's time check. `aged` is an unsent post whose reference has aged.
`select` is this tick's one send: the lowest reference, then the persona
(`stake_lifecycle/admit.rs:858-860`), among the posts whose persona's onion
the tick confirms (SV-Q4). A post whose onion is down is not offered, first
or again. The send asks the onion again after its dispersal delay: a post
whose onion is down then is not sent, and the send answers `N5`.

**`P2 Planned`**

| Event | Decision |
| --- | --- |
| `U4` | Withdraw: end the plan `Withdrawn`, save. The save's commit is `P12`. The funding is drained next. |
| `C5` | Funding spent, once scanned past `funded_through`: end `SpentElsewhere`, `P12`. |
| `due` | A limited wait past the maximum: end `WaitedOut`, `P12`. Not due: stay. Due, and another persona serves: set the wait `PredecessorServing` and the entry gap `AwaitingDrop`, save, stay. Due, entry gap reached, and no other persona serves: begin serving this persona, ask the reference block (`D4`), start the post's round, `P3`. |
| `E1` | The entry gap is `AwaitingDrop` and no persona serves: set it to `Until(tip + gap)`, the gap drawn in the event, and clear the wait `PredecessorServing` (the plan waits only on its own later due); save; stay. Otherwise stay. |
| `D3` | Stay (the funding is found). |
| `C6`, `C7`, `C9`, `C11` | Cannot arise: the persona is not bonded, stopped, drained or retired. |
| `K*`, `N*`, `D1`, `D2` | Cannot arise. |

**`P3 Proving`** (the due round: the shard fill, the fee, the post's assembly and its proof)

| Event | Decision |
| --- | --- |
| `U4` | End the round, end the plan `Withdrawn`, save. The save's commit is `P12`. The prover skips the proof if it has not started; a late answer is dropped (`SLO-C1`, `SLO-C4`). |
| `K1` signed | The tip moved since the round started: drop the post, `P2`, and the next tick signs again (today `Raced`, `bond_due.rs:443-449`). Otherwise the post takes the plan's place and keeps its reservation. That file save's label is `P4`; its commit is `P5` and its undo is `P2` (§6.0). |
| `K1` wait | Set the wait (and `AwaitingDrop` for `PredecessorServing`). A limited wait past the maximum ends `WaitedOut`. Save. `P2` or `P12`. |
| `K1` unbondable | End `Unbondable`, save, `P12`. |
| `K2` | Set the wait `AssemblyFailed`, save, `P2`. |
| `D4` | Hand the reference to the round. |
| `C5` | End the round, end `SpentElsewhere`, `P12`. |
| `E1`, `D3` | Stay. |

**`P4 Signing`** is the file-save slot's label (§6.0). `U4` refuses
`BondConfirming`: the post is signed (BD §3.6, ending 3). No tick delivery
is admitted while the slot holds this save. The next tick reads `P5` or
`P2`.

**`P5 Unsent`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `BondConfirming`. |
| `C5` | End `SpentElsewhere`, `P12`. |
| `C3` | Its end date passed unsent: end `NeverLanded` (expired), `P12`. |
| `aged` | Ask `D4` and start the re-sign round, `P6`. |
| `select` | Mark it offered. That file save's commit submits after the dispersal delay drawn in the tick, and the persona is `P7`. Its undo sends nothing and stays `P5`. |
| `K*`, `N*` | Cannot arise. |

**`P6 Resigning`**

| Event | Decision |
| --- | --- |
| `K1` signed | The tip moved since the round started: drop, `P5`. Otherwise replace the unsent post's bytes and save. The save's commit is `P5`. |
| `K1` wait, `K2` | Set the wait on the post, save, `P5`. A limited wait past the maximum ends `WaitedOut`, `P12`. |
| `U4` | Refuse `BondConfirming`. |
| `C5` | End the round, end `SpentElsewhere`, `P12`. |

**`P7 Sent`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `BondConfirming`. |
| `N1` | Note it admitted (session): no resend. A later answer this session is an older offer's and does not undo the admission. A later `N3` records its terminal cause and saves, once: the post stays admitted, and the cause is its ending's should it not land. Any other later answer changes nothing. |
| `N2` | Unjudged: the next `select` may offer it again. |
| `N3` | Record the terminal cause, save. The post is held to its end date. |
| `N4` | The node refused the post as another persona's. Nothing was admitted. The post is held to its end date, and `C3` ends it. This is the post's own cell. `SLO-C6` is the claim, the drain and the release. |
| `N5` | The transport refused before the wire, or the onion was not confirmed at the send. The next `select` may offer it again, as `N2` does. |
| `C1` | Remove the post and save. The save's commit is `P8`, and serving begins unless the persona is stopped. A post the file kept past the ledger's stop, or past the release the scan saw, lands at `P9` or `P10` as the load read them, and does not serve. |
| `C3` | By the end-date judge (`StakeScan`'s `Judge`, once the scan reaches the end date): every input spent, held, and no event (the scan has not matched the block yet); some spent, end `SpentElsewhere`; otherwise end `NeverLanded`, expired or rejected. The event carries the judge's outcome. Save. `P12` when it ends. |
| `select` | Offered again, still unjudged and still able to land: attempts + 1, then the re-offer save. Its commit submits. Its undo sends nothing and stays `P7`. Past its end date it is not offered again, and `C3` ends it once the scan reaches the end date. |

A post loaded at `P7` is unjudged: the session's answers are gone, and the
mark is saved before the bytes leave, so a post marked sent may never have
left. The next `select` offers its bytes again
(`ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4). The rule for a loaded record is
§6.3's, and differs.

**`P8 Bonded`**

| Event | Decision |
| --- | --- |
| `U4` | Stop: park the ledger ask that records the stop (§6.0). The persona shows `P9` while it is parked. Claim rounds run on until the commit (`SLO-C2`). |
| `C11` | A final zero while serving: `SLO-C11`. Stop serving, note the slashed exit, `P13`. |
| `C13` | The ledger holds this persona's stop, and the owner did not hear it saved (the write was not confirmed, or its answer was lost). Stop serving. `P10`. Nothing is saved and nothing answers: the ledger owns the stop, and a load reads it the same way. |
| `E1` | Stay. |

A claim start is `C8` delivered to the claim `R`, not a cell of `P8`.

**`P9 Stopping`** is the ledger park's label for the stop (§6.0). A tick is
admitted as `P8`.

**`P10 Stopped`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `ExitInProgress`. |
| `C11` | Note the slashed exit, save, `P13`. |
| `C10` | The release confirmed. `P11`. The release paid the exit keys, so no persona drain starts. |
| `C12` | The serving host is down and gone, and the ledger does not record when serving ended: ask the ledger owner to record it at the tick's tip. Nothing parks, and nothing answers. The next tick carries the record, or asks again. A release held for the record (`ServingEndNotRecorded`) starts once the tick carries it. |

A claim start is `C8` on the claim `R`. A release start is `C9` on the
release `R`, and claims-first (§6.6) is what keeps it from starting early.

**`P11 Exited`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `ExitInProgress`. |
| `C7` | No coin of its own left: `P14`. |

**`P12 Ended`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `ExitInProgress`. |
| `C4` | Resolve `awaiting_funding`. |
| `fates` | `awaiting_funding` set: ask its fate (`D3`). None set: nothing. |
| `D3` | Unfunded: clear `awaiting_funding`. |
| `C10` | No drain record yet: start the background persona drain (`R`). This is the ended-plan witness #2126 keeps. |
| `C7` | Nothing awaited and no coin of its own left: `P14`. |

**`P13 Slashed`**

| Event | Decision |
| --- | --- |
| `U4` | Refuse `ExitInProgress`. |
| `C10` | No drain record yet: start the background persona drain (`R`). This is the slash witness #2126 keeps (`NoExitOwed::for_slashed`). |
| `C7` | No coin of its own left: `P14`. |

`U1` while a `P12` or `P13` drain is owed, or the persona is `P14`, refuses
`EndedStakeReturning` through `O` (§6.1).

**`P14 Drained`**

| Event | Decision |
| --- | --- |
| `C7` | Retirable (not active, no coin of its own live, no ask in flight, and the scan's last verified block final in the wallet's chain at the session's reorg depth): park, and order the persona scan to record the retirement (§6.0, "Retirement"). That block not reached or not buried: stay. Another block at its height: stay, and the owner raises the beyond-finality alarm. |
| `D5` recorded | Park the ledger's retirement of the slot. The persona shows `P15` while it is parked. |
| `D5` not recorded | Un-park. The next tick judges it again. |
| `C6` | The scan holds a retired record for it: a crash came after the scan's seal. Park the ledger's retirement of the slot, on `C7`'s judgment of the scan's last verified block. |
| `U4` | Refuse `ExitInProgress`. |

**`P15 Retiring`** is that ledger park's label (§6.0). `D1` wipes the
slot's keys and drops the persona with the file save's commit. `D2`
returns it to `P14`.

### 6.3 A persona's records (`R`: claim, drain, release)

The rules between machines (§6.6) gate every start, inside `admit`: one
live record per kind, disjoint reservations, and claims first for a
release and for a `P12` or `P13` drain. A background claim never meets a
user request on the same persona's inputs: that cell cannot arise
(`SLO-C3`). `U5` is not a start.

**`R0`**

| Event | Decision |
| --- | --- |
| `C8` (claim), `C9` (release), `C10` (the `P12` or `P13` drain) | Ask the reference (`D4`), reserve the inputs, start the round, `R1`. |
| Anything else naming this record | Cannot arise. |

**`R1 Proving`**

| Event | Decision |
| --- | --- |
| `K1` | Seal the record (`Pending`), keeping its reservation. That file save's commit submits and the record is `R3`. Its undo releases the reservation and the record is `R0`. |
| `K2` | Release the reservation; `R0`. The next tick that owes it starts again. |
| `U4` (the stop) | The round runs on (`SLO-C2`). |
| `L2`, `L3` | End the round, release; `R0`. |

**`R3 Offered`**

| Event | Decision |
| --- | --- |
| `N1` | `R4`. |
| `N2` | Stay. The next tick may mark it offered again. |
| `N3` | Record the terminal cause, save, `R5`. |
| `N4`, `N5` | Not admitted. Remove the record, release its inputs, save, `R0`. The claim, the drain and the release do this alike (`SLO-C6`). |
| `C2` | Remove the record (settled); save; `R0`. |
| `C3` | By the disposition, remove with its outcome (expired, rejected, spent elsewhere, ended unconfirmed); save; `R0`. |
| `select` | Unjudged, offered this session, and still able to land: the re-offer save. Its commit submits and the record is `R3`. Its undo sends nothing and the record stays `R3`. Offered in an earlier session: never again; its end date settles it. |

**`R4 Admitted`**, **`R5 Refused`**

| Event | Decision |
| --- | --- |
| `C2` | Remove, save, `R0`. |
| `C3` | Remove with its outcome (`R5`: rejected), save, `R0`. |
| `N3` at `R4` | Record the terminal cause, save, once. An older offer's refusal does not undo the admission: the record is not offered again, and its ending, should it not land, is rejected with that cause. |
| any other `N*` | Drop: the record is no longer offered. |

Sealing and re-offering are the file-save slot (§6.0). Their labels are
not stages.

**At `L1`** every loaded `R3` or `R4` is held to its end date and never
offered again: the session's answers are gone, and the open's one save
(§3, `SLO-5`) comes before any offer.

### 6.4 The staking service has no rows in this match

§5.7 cites the ruled constraints. `SLO-C12` names the cells that are still
open. Neither is a delivery `step` matches.

### 6.5 The wallet's own facts (`W`)

| Event | Decision |
| --- | --- |
| `U6` | Clear the outcomes of that kind through that height (`spent_elsewhere` included), save; on `S1` answer the count. Idempotent; any state. |
| An ending in any machine | Write its outcome in the same save as the ending (today `write_ending`). |

### 6.6 The rules between machines

Each is its own exhaustive `match` in `admit` over the machine states it
reads (`SLO-Q3`), and each has a test.

| Rule | Reads | Decision |
| --- | --- | --- |
| Claims first | the persona's `P`, its claim `R`, the settled epoch, the epoch the claims were read in | A release, or a `P12` or `P13` drain, does not start while an epoch is settled and unclaimed or a claim record is live. No epoch served and not yet settled exists when either can start (`STAKE_LIFECYCLE.md` §4). A release does not start on claims read in an earlier epoch than the one it connects in. `U5` is not this rule: it reserves no persona output. |
| One live record per kind per persona | the persona's `R` of that kind, including a file save whose subject is that record | A second round of the kind does not start. |
| Disjoint reservations | every `R`, `P2` to `P5`, and the plan save | A round takes its inputs in the step that starts it, from outputs no record holds, and releases them in the step that ends it. A file in which two reservations hold one output does not load (`LoadError::ReservedTwice`). |
| A background claim's inputs against a user request on the same persona | the persona's `P` and `R`, the user ask | Cannot arise (`SLO-C3`). A claim is owed only from `P8` on. `U1`, `U2`, `U3` act on the open stake. `U4` at `P8` is the stop and spends no input (`SLO-C2`); at `P9` to `P13` it refuses `ExitInProgress`. `U5` is not delivered to a persona, so it reserves nothing here. `U6` acts on the outcomes. In PR B a delivery that would reserve a persona input for that ask raises an internal-fault alarm, a refusal and not a panic, and implements no yield. |
| The prover's order | every round waiting on the prover | A user's proof is queued ahead of background claim proofs not yet started; a running proof is not interrupted (`SLO-C3`). |
| The exit-key sweep | the send journal | `U5` starts no record in this owner (`SLO-C5`). |
| One serving persona | every `P8` | At most one persona serves. |

