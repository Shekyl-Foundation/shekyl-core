# Follow-ups

Open residue only. Per `.cursor/rules/95-documentation-lifecycle.mdc` and
`.cursor/rules/15-deletion-and-debt.mdc`, every item is a one-liner with a
`Target:` of **pre-genesis**, **post-genesis**, or **V4**. Essays live in the
owning plan doc. Resolved items are removed — git history is the archive.

Acceptances that are not work items: [`audit_trail/FOLLOWUPS_ACCEPTANCES.md`](audit_trail/FOLLOWUPS_ACCEPTANCES.md).

There is no V3.1 / V3.2 / V3.x release train.

## Pre-genesis

- **The retired set moves into the ledger's staking block (`STAKE_LIFECYCLE.md` `SLO-Q4`; Rick, 2027-01-01).** The owner orders every retirement, and the persona scan seals the retired record before the ledger retires the slot (`STAKE_LIFECYCLE.md` §6.0, "Retirement"). The scan still keeps the retired set, and is still handed the personas of slots already retired. Once the set is the ledger's, the scan is handed only the slots still live, and drops the rows of a slot it is no longer handed. *Falsifier:* after a retirement, the scan state still holds a `RetiredPersonaRecord`, or the scan is still handed the retired slot's persona.
  - Owner: package 14 ([`STAKE_LIFECYCLE.md`](design/STAKE_LIFECYCLE.md) `SLO-Q4`)
  - Target: pre-genesis

- **An alarm when an owed reward nears the end of its claim window (Rick, 2027-01-01).** An expired claim does not lose its reward: an epoch stays claimable for `max_claim_age_w` epochs (26, about a year), the wallet claims it again on its own, and a stopped stake's release waits for its claims ([`WALLET_RPC_STAKING_OUTCOMES.md`](design/WALLET_RPC_STAKING_OUTCOMES.md)). Nothing tells the user when an owed epoch is close to the end of that window, the one case where a reward could still be lost. *Falsifier:* a wallet whose oldest owed epoch is within a few epochs of `max_claim_age_w` raises no alarm.
  - Owner: wallet lane, with the input grammar lane for the alarm's name ([`STAKE_LIFECYCLE.md`](design/STAKE_LIFECYCLE.md))
  - Target: pre-genesis

- **Watch the evidence for the [curve margin round](design/CURVE_MARGIN_ROUND.md).** Check monero-oxide’s `fcmp++` branch for its first public 383-bit curve or proof code, the external curve review report, publication or independent verification of the December 30 claim, and the Hinoki reviews. The weekly watch reports only mapped paths. Inspect the branch’s `crypto/` directory by hand for a new sibling of `crypto/helioselene`. Close when the new `[[upstream]]` entry exists or the round closes.
  - Owner: crypto lane, [curve margin round](design/CURVE_MARGIN_ROUND.md)
  - Target: pre-genesis

- **A challenge read after the holder's Tor restarts, `SF-D14`; it gates alpha.14 (Rick, 2026-12-28 and 2026-12-29).** A requester whose Tor still holds the descriptor the holder's earlier Tor published is refused at its introduction points until it fetches the descriptor again. A challenge read's dials can all go to that old descriptor, so an honest holder can lose a challenge read after a restart. RULED (d) (Rick, 2027-01-01): after a failed dial or a stall the requester's Tor fetches the holder's descriptor, then the read redials with its username and a new password, and closes no circuit; every redial takes a new password; a 400 and this node's own Tor down fetch nothing; the fetch's limit is counted in `READ_CEILING`. Its text is in [`ARCHIVAL_SHARD_FETCH.md`](design/ARCHIVAL_SHARD_FETCH.md). The build is in one pull request with the Tor lane's supervisor half. Merged (#2193, 2027-01-02). Its live test, `a_challenge_read_recovers_after_the_holders_tor_is_replaced`, passed in #2193 on Tor 0.4.9.11, and again on the pinned Tor, 0.4.9.18 (expert bundle 16.0.4, hash-checked against `config/tor_pins.json`), at `dev` `fd5b53c03e` with #2200 in it: 1 passed, in 138 s (Rick, 2027-01-02, asked before the alpha.14 cut). What is left is the stake rehearsal's Tor-kill step, which the release lane runs on the cut's rehearsal. *Falsifier:* a stall redial that presents the first dial's password, or that follows no descriptor fetch on the managed Tor.
  - Owner: serving lane, [shard fetch](design/ARCHIVAL_SHARD_FETCH.md) (`SF-D14`)
  - Target: pre-genesis (due: before alpha.14)

- **List every channel that can drop messages, and whether each reader takes a gap for an absence (Rick, 2027-01-02).** `SF-D14`'s descriptor fetch reads the Tor control client's event queue, which drops events when it is full (`TSR-F2`); the fetch answers `NotLaunched` only from a window that lost none ([`TOR_SUPERVISOR.md`](design/TOR_SUPERVISOR.md) §4.13). List every channel in our code that can drop messages and every reader of each, and say whether that reader treats a gap as an absence. Nothing wider. *Falsifier:* after alpha.14, a reader that concludes something is absent from a channel that dropped messages is not on the list.
  - Owner: serving lane, [shard fetch](design/ARCHIVAL_SHARD_FETCH.md) (`SF-D14`)
  - Target: pre-genesis (after alpha.14)

- **Repeat `SH-14`'s check under the staking service's own Windows account (Rick, 2026-12-25).** On Windows the serving host serves only the Tor it launched, found by the owning process of each connection's other end ([`SERVE_TARGET_SOCKET.md`](design/SERVE_TARGET_SOCKET.md) §4.2). It was verified under a user account and as `LocalService`. The staking service's install test repeats it under the serving half's own virtual account, `NT SERVICE\shekyl-shardd`, named per network as the node's is (STS-Q17; Rick, 2027-01-01). `shekyl-service-install` makes no staking service on Windows yet, so the repeat is the staking service lane's Windows install slice's, and waits for that slice (Rick, 2027-01-01). *Falsifier:* the Windows staking service installs under a named account and its install test has no check of the serving host's Tor.
  - Owner: serving lane, with the staking service lane for the account ([`SERVE_TARGET_SOCKET.md`](design/SERVE_TARGET_SOCKET.md) §4.2)
  - Target: pre-genesis

- **The GUI says nothing when the serving socket is refused (Rick, 2026-12-29).** A host that cannot make its socket raises `serve-socket-refused {cause}` on the wallet's alarm board ([`SERVE_TARGET_SOCKET.md`](design/SERVE_TARGET_SOCKET.md) §4.6), and the GUI shows no alarm for it. The refusal's advice, in `shekyl-cli`'s alarm words (`serve_socket_cause`) and the host's start error, names `rpc-socket-file`, which a GUI user cannot set.
  - Owner: GUI lane, with the serving lane for the advice ([`SERVE_TARGET_SOCKET.md`](design/SERVE_TARGET_SOCKET.md) §4.6)
  - Target: pre-genesis

- **Run the e2e tests on Windows (Rick, 2026-12-29).** The regtest harness (`shekyl-engine-core`'s `regtest_e2e`) gives each daemon its own owner's socket directory with `--rpc-socket-dir`, which `shekyld` refuses on Windows, where the owner's leg is a pipe named in the one rendezvous directory (`shekyl-daemon-config`'s `owner_socket.rs`; Rick, 2026-11-14). So no e2e test runs on Windows, and CI runs the live-daemon gates on Ubuntu only. Give the harness a way to start a test daemon on Windows that keeps one daemon's owner leg from meeting another's, so the e2e tests run on a Windows host. *Falsifier:* at the alpha.14 cut, the harness still passes `--rpc-socket-dir` on Windows, or `e2e_fcmp_spend_reorg_restores_pool_and_fee` cannot start its daemon there.
  - Owner: RPC lane; [RPC channel](design/RPC_CHANNEL.md) §7.1
  - Target: pre-genesis (trigger: before the alpha.14 cut)

- **The wallet's daemon identity check refuses a daemon on another settlement schedule (Rick, 2026-12-31).** On regtest a wallet server takes its settlement schedule from its own `dev-settlement-epoch-blocks` and `dev-archival-reorg-depth` rows (SL-D15, #2165), and nothing compares them with its daemon's. A wallet server whose rows differ from its daemon's works out every epoch, quote and claim window on a schedule the chain does not run, and says nothing. The identity check (`VC-4`, `DaemonEngine::verify_identity`) refuses such a daemon, and its refusal names the settlement schedule. *Falsifier:* a regtest wallet server started with `--dev-settlement-epoch-blocks 300` against a daemon on 400 opens a wallet and answers `stake_quote`.
  - Owner: RPC lane; [market stake entry](design/MARKET_STAKE_ENTRY.md) §3.15
  - Target: pre-genesis

- **Correct the comment on `Owner::drain` in the next sync-owner PR (Rick, 2026-12-29).** It says "Only the loop publishes" and gives a refused offer and its room sample as the line a publish between them would get wrong. The warnings wake also publishes the view, from the input loop, between loops; and a refusal for room holds the arrival, so the stall line published between the two reads the same as the one published after both. `SESSION_OWNER_ROUND.md` §9 was corrected in #2145; the comment carries the same sentence and example. *Falsifier:* `rg -n 'Only the loop publishes' rust/shekyl-chain-sync-runtime/src/owner.rs` still matching after the next PR that changes `owner.rs`.
  - Owner: DRS chain lane; [`SESSION_OWNER_ROUND.md`](design/SESSION_OWNER_ROUND.md) §9
  - Target: pre-genesis

- **Type the remaining raw heights and counts in `shekyl-engine-core`'s internal signatures (Rick, 2026-12-28).** #2130 typed the cadence path: `DaemonHealth::count` and `CadenceLeg::fire` take a `ChainCount`, and the connecting epoch is defined once over `ChainCount::next_height`. Elsewhere a raw `u64` still stands for both, and a count read as a tip is off by one block. Known: the body-store leg hands its runner the count, and `Engine::reconcile_bodies` names it `tip` and takes its epoch and its checked height from it; `EmissionClaimSource::chain_height` holds a `ChainCount`; the engine's callers of `settlement_epoch_at_height(u64)`. Falsify by: a sweep listing every `u64` parameter, field and return in the crate's internal signatures that holds a height or a count, each typed `BlockHeight` or `ChainCount` or named as a reason it stays raw.
  - Owner: wallet lane, [height semantics](design/HEIGHT_SEMANTICS.md)
  - Target: pre-genesis

- **A rustdoc failure must not hide the test results (Rick, 2026-12-28).** In `rust-audit-test.yml`'s "Rust: audit, test, determinism" job, the rustdoc step (and the lint steps before it) runs before the test steps, so a failure there skips them. On #2118 a broken doc link stopped the job, and two failing `shekyl-harness-wallet` tests went unseen until the link was fixed. Run the test steps whatever the docs and lint steps decide: the job still fails on either, and no step is added or run twice. Falsify by: one run of a PR with a broken doc link and a failing test reports both.
  - Owner: the CI lane — [`CHAIN_FORGE.md`](design/CHAIN_FORGE.md) (`CF-R30`: where each check runs, and its cost)
  - Target: pre-genesis

- **A group address takes the address classes when multisig has a user surface (Rick, 2026-12-27).** A refused address string answers one code per class, -29135 to -29142 (`INPUT_GRAMMAR.md` §16.15, IG-Q140). A group address is no Bech32m string and has no `AddressError`, so one for another network, or with keys no output can be built to, answers `-29100 INVALID_RECIPIENT`. When a person can enter a group address in a wallet, it takes the same classes and codes: another network is `-29136 ADDRESS_OTHER_NETWORK`, and so on for each class that applies to the group payload.
  - Owner: crypto lane, [OKC-Q1](design/PQ_OUTPUT_KEY_CUSTODY.md) slice 2
  - Target: pre-genesis (trigger: multisig gains a user surface)

- **Hold the node's keywords to the wallet's check (Rick, 2026-12-27).** The wallet RPC publishes its keyword sets to its names table, and the walk gate refuses one that is not lower-case and hyphenated or has one of IG-4's terms as a word ([INPUT_GRAMMAR.md](design/INPUT_GRAMMAR.md) §16.14, #2102). The node's keyword sets (a shard fetch's attempt outcomes, `tx_submit`'s causes and the rest) publish nothing to `docs/generated/rpc_wire_schema.tsv`, so the same check does not reach them. Publish them there as `keyword` rows, and run the form and IG-4 checks over both tables. Falsify by: a node keyword with an underscore or a `not` segment planted in the node's table fails the walk gate.
  - Owner: RPC wire lane, [RPC wire](design/RPC_WIRE.md)
  - Target: pre-genesis

- **Page `shard_coverage`, and select from it as it streams (Rick, 2026-12-26).** Its lists (`shard`, `unfinal`) grow with chain state, not with anything the request names. Until it is paged, the wallet reads it under the shards its own scans allow ([OWNERSHIP_ROUND](design/OWNERSHIP_ROUND.md) package 3), which for a wallet that has not staked grows with the chain's length. Page it, and choose a stake's shards from the pages as they arrive.
  - Owner: DRS chain lane; [RPC wire](design/INPUT_GRAMMAR.md) §17
  - Target: pre-genesis (trigger: before mainnet genesis)

- **Bound every daemon read in the RPC client, not only the wallet's (Rick, 2026-12-26).** The wallet's client offers no unbounded read ([OWNERSHIP_ROUND](design/OWNERSHIP_ROUND.md) package 3); the RPC client's other users still read whole. Before `Rpc` loses its unbounded calls: a cap or paging for the seven replies no client can bound (`chain_alt`, `peer_connections`, `sync_status`, `relay_stats`, `ban_list`, `rpc_client_list`, and `option_show`'s values); caps for `peer_list` and `txpool_list` that a client can know; the CLI console's call by method name; chain-ingest's fetch; the `wss-q1b` bench; and the tunnel, which forwards bodies it does not read.
  - Owner: RPC lane; [RPC wire](design/INPUT_GRAMMAR.md) §17
  - Target: pre-genesis

- **The settling block's zero `R_market` rows (CVP-Q4).** Keep ARW-Q4's row for each closed shard, including zero, through the claim floor. Measure the settling block on the floor device before genesis. If it is too slow, drop the zero rows and give CEN-J15 a typed price result that distinguishes a shard with no stakers from one never priced. [CVP-Q4](design/CLAIM_VERIFY_PERSONA_VIEW.md) was ruled 2026-12-30.
  - Owner: [settlement writer](design/ARCHIVAL_SETTLEMENT_WRITER.md) with [CVP-Q4](design/CLAIM_VERIFY_PERSONA_VIEW.md)
  - Target: pre-genesis

- **One wire name for a shard's close: `closing_height`.** The claim source's old shard element and `shard_coverage`'s shard element still call it `freeze_height`, while `shard_fetch`, `shard_coverage`'s `unfinal` and the claim source's new epoch view (#2132) call the same height `closing_height`: one fact, two names (rule 83). Rename both to `closing_height`, rule `frozen_count`'s name with them, and delete the glossary's `freeze` row under `shard` once nothing uses it ([INPUT_GRAMMAR](design/INPUT_GRAMMAR.md) §18, §19; Rick, 2026-12-28). Falsify by a wire `freeze_height` on `dev`.
  - Owner: RPC wire lane, [RPC wire](design/RPC_WIRE.md)
  - Target: pre-genesis

- **Sweep every glossary word with more than one row; each extra row may only narrow (Rick, 2026-12-31).** A term's later rows (§19's gains table, or a row in another glossary section) add a parent and say what the term names there; none may give the term a second meaning, as `failure` under `bond` and `claim` did beside `slash`'s, renamed to `interval` in #2171. Falsify by: each term with more than one row read against its defining row, and every second meaning renamed or ruled, or a walk-gate check that holds it.
  - Owner: grammar lane, [input grammar](design/INPUT_GRAMMAR.md) glossary
  - Target: pre-genesis

- **Say what stops a bond record's interval log reaching `MAX_BOND_BAD_INTERVALS` while it still has a bond to release (Rick, 2026-12-31).** The release verify refuses `IntervalLogFull` once the log holds 256 entries, and each failed interval appends one, so a record that fails that often while still bonded could never release its bond. Name the bound that keeps a bonded record below the cap, or a release that needs no room in the log. Falsify by: that bound stated in §3.5 with a test at the cap.
  - Owner: DRS lane, [archival bond gate 4](design/ARCHIVAL_BOND_GATE4.md) §3.5
  - Target: pre-genesis

- **Take the holdings and constant serve credit byte off the emission claim in the STS-Q3 round.** Before genesis remove both from the claim wire and signed messages. This PR removes only the Rust credit field. The encoder and signing messages write `1` and the parser requires it. Rick ruled the holdings round on 2026-12-26 and added the credit byte on 2026-12-30 ([CVP-Q5](design/CLAIM_VERIFY_PERSONA_VIEW.md)). [STS-Q3](design/STAKING_SERVICE.md) asks whether a claim can be a credit rather than a spend. Nothing but CEN-J23's equality check (`HoldingsMismatch`) decides on the claim's holdings: the parse bounds them, the encoder writes them and the hybrid auth signs their bytes; no other code reads them. Four builders write them (the wallet's and the stake engine's from the record, chain-ingest's assembly from its terms, the chain forge from its held shards), and the round changes all four ([CVP §10](design/CLAIM_VERIFY_PERSONA_VIEW.md)).
  - Owner: the claim's shape round, [STS-Q3](design/STAKING_SERVICE.md) with [CVP-Q1](design/CLAIM_VERIFY_PERSONA_VIEW.md)
  - Target: pre-genesis

- **Bound unpaid organic service (2026-12-19).** Anyone can raise a holder's costs with repeated fetches that look like market challenges. Bound sustained load without requiring holders to identify challenges, and test whether challenges still complete under load.
  - Owner: serving lane with settlement, [serve-credit wargames](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) §17 and request rule §5.1
  - Target: pre-genesis

- **Derive stuffing capacity before the design round changes the zone.** Replace the fixed year 1, 10 and 30 limits in `stuffing.rs::in_scope` with [§5.52’s heavier-block bound](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#552-a4-archive-stuffing-on-market-observations) from the run’s medians, block limits and retained honest archival bytes. Reproduce 18,709, 19,132 and 80,475 additional shards on the published baseline and test that changing the zone changes the campaign exclusions.
  - Owner: economics sim lane, [input ruling 6](design/ECONOMICS_SIM_INPUTS.md#input-rulings)
  - Target: pre-genesis

- **Check whether per-bond work precision is sufficient for small portfolios.** [L’s regrouping of H](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#554-bond-grouping-and-rounding-loss) measures singleton losses of 21.68–22.14%, 0.617–0.666% and 0.098–0.126% of pooled credit in years 1, 10 and 30. No honest bond rounded to zero. These pending readings split ten-shard portfolios after fresh yearly placement with zero operating cost. They leave the precision decision open.
  - Owner: settlement lane and Rick, [input ruling 9](design/ECONOMICS_SIM_INPUTS.md#input-disposition-sequence) and [reward arithmetic](design/ARCHIVAL_REWARD_ARITHMETIC.md)
  - Target: pre-genesis

- **Set the fee-rate unit before freezing the wire format.** In [#2067's extended grid](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#549-fee-feedback-over-longer-traces), all eight served exceptions still above 50 bp spanned one floor step (four Standard atomic units per byte). Check the reachable rates and wire precision separately from the minimum fee.
  - Owner: economics and wire lanes with Rick, [floor basis](design/FEE_LADDER_DERIVATION.md) FL-R13 and FL-V12
  - Target: pre-genesis

- **Apply the sim input rulings (2026-12-22).** The eleven groups are ruled. Rick cleared the [outside-value audit](design/ECONOMICS_SIM_INPUTS.md#outside-value-audit-before-removal) on 2026-12-23. Row 10 now [reports residual movement](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#549-fee-feedback-over-longer-traces). Complete the remaining input dispositions and entry-policy comparison before assessment preparation. Keep conditional readings separate from assessment findings.
  - Owner: economics sim lane with Rick, [input decisions](design/ECONOMICS_SIM_INPUTS.md#input-rulings)
  - Target: pre-genesis

- **Include yearly wallet placement in assessment preparation.** Carry the [fresh market draws](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#547-entry-on-the-yearly-free-entry-population) through each history's last valid year after the remaining input dispositions. Both budget targets stay unset. Following incumbents between years and feeding coverage back into entry await Rick's ruling.
  - Owner: economics sim lane, assessment-run preparation, [umbrella §4](design/ECONOMY_UMBRELLA_PLAN.md#4-the-assessment-set-written-before-eup-4-runs)
  - Target: pre-genesis

- **Measure unpaid organic service on market personas (2026-12-19).** At each epoch boundary subtract the persona's chain-issued challenge draws from the change in its existing served total. Report the residual and reconcile retries and failed service before pricing it. Exclude seeds.
  - Owner: serving lane, [alpha.14 staking plan](design/ALPHA_14_STAKING_PLAN.md) and [bond sizing](design/ARCHIVAL_BOND_SIZING.md) §9
  - Target: pre-genesis (after market personas run on alpha.14)

- **Disclose exit funding before posting (updated 2026-12-20).** Quote the Principal's send, post, release and drain at Standard and disclose the margin if rates rise. Count claimed proceeds toward exit. Quote the mint-funded claim in SL-D13 (#1908). Reserving a separate backing coin first would leave at most 1.665764500 SKL for a 3.363032 SKL fee in the [one-floor comparison](design/ARCHIVAL_BOND_SIZING.md#market-claim-design-input). **SUPERSEDED** as defaults are both the bond-only check and prefunding both exit legs without rewards. Under #1920's historical shapes the year-one inherited release cost 0.885672 SKL against 0.75 and 76 of 80 one-floor wallets could not drain at year ten.
  - Owner: wallet lane, [market stake entry](design/MARKET_STAKE_ENTRY.md) SL-D10 and SL-D13 and [bond sizing](design/ARCHIVAL_BOND_SIZING.md) sections 11 and 13
  - Target: pre-genesis (market entry)

- **Check that the wallet can claim rewards before they expire.** At 4,096 shards the wallet's maximum proof reservation allowed one epoch per claim in [A3](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#551-a3-stranding-on-market-observations) and none in [87 positive-reward cases in L](design/ECONOMICS_SIM_PRODUCTION_REBASE.md#554-bond-grouping-and-rounding-loss). When even one epoch exceeds the reserved budget, production `size_claims` returns `SizeBoundExceeded` and that reward expires. Address the single-epoch refusal and test one claim per wake every 12 epochs across several 26-epoch windows, counting paid, pending and expired rewards separately.
  - Owner: staking service and wallet lanes, [staking service](design/STAKING_SERVICE.md) STS-F6 and STS-Q14 and [claim capacity](design/ARCHIVAL_BOND_SIZING.md#claim-capacity-at-4096-holdings)
  - Target: pre-genesis

- **Reconcile the 15-epoch wire ceiling with the 26-epoch claim window (2026-12-19).** Record why the structural limit was chosen, distinguish it from the byte limit on an encoded claim and check the drain invariant before selecting a wallet schedule. In the reward emission leg, decide whether to budget the backing at its actual proof depth or its 65,536-byte maximum. At 4,096 holdings the sim fits three fully credited epochs at the snapshot depths and one at the maximum. Check that the selected spends, proof depth at assembly and oldest-first claim still fit, then verify the attainable cadence with 4,096 credited holdings.
  - Owner: settlement lane, [reward emission leg](design/REWARD_EMISSION_LEG.md) and [bond sizing](design/ARCHIVAL_BOND_SIZING.md) §§11 and 13
  - Target: pre-genesis (market claims)

- **Measure whole-shard Tor response time at 3, 12, 30 and 100 MB (2026-12-20).** Repeat the deadline and sustained egress checks on the floor device. The [W₂ and U1b runs](completed/ARCHIVAL_SHARD_T_DERIVATION.md) §§9.3a, 10.5 and 10.8 covered 831,744, 1,663,488 and 3,326,976 bytes. They cannot establish the upper bound for the larger lengths.
  - Owner: settlement lane, [serve credit](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) and [bond sizing](design/ARCHIVAL_BOND_SIZING.md) §13
  - Target: pre-genesis (before ruling on shard length)

- **Bound market challenge traffic and reconcile bundle retention (SCS-P44, 2026-12-17).** At three market holders per pruned shard in the inherited zone, the year-10 ten-floor model with SL-D13 shapes and a one-year life offers 349 kB of sections outside weight per block. Persona transactions add 48 to 60 kB of weight on the keyed schedule or 327 kB under Covered. See [bond sizing](design/ARCHIVAL_BOND_SIZING.md) §13. The store sweeps bodies but omits their lengths from the shard partition ruled in SCS-P38. Settlement must specify how sampled or unissued shards earn pay and how omissions are detected before the sim can compare a persona draw with the pair control. Return the traffic and retention envelope to the zone and maximum block weight derivations.
  - Owner: the settlement lane, with the store, shard and economics lanes — [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) §13.10
  - Target: pre-genesis (before the zone and maximum block weight are fixed)

- **A reference outside the age window still pays for its proofs before the door refuses it.** The window (CEN-I11) reads only public chain facts, but it is judged inside the chain-bound step, after the proofs (`rust/shekyl-chain-rules/src/rules/tx_against.rs`). Named blocker: moving it before the proofs splits a consensus step in `shekyl-chain-rules`, which is its own round (rule 126); the Step 0 review recorded it as a finding (Rick, 2026-11-23).
  - Owner: the chain-rules lane, as its own round — [`CONSENSUS_RULE_CENSUS.md`](design/CONSENSUS_RULE_CENSUS.md) (CEN-I11; recorded by the Step 0 review, `docs/design/POOL_OWNER_ROUND.md` §5b)
  - Target: pre-genesis

- **The GUI wallet's checks on core block a merge again at beta.** Until beta, `gui-drift.yml`'s wallet build and pin checks (manifest pin, shared lock, crypto closure) are advisory on pull requests and pushes: a failure warns and the job succeeds (Rick, 2026-12-07: while the daemon settles, the two repositories keep landing out of step, and a red there held every core merge). The nightly still fails and opens its tracking issue, and the wallet's own CI still fails on a break. At beta, `advisory: true` and the pin steps' `continue-on-error` come out, together.
  - Owner: the CI lane — [`CHAIN_FORGE.md`](design/CHAIN_FORGE.md) (`CF-R26`: the shipped crate set includes the GUI's pinned edges)
  - Target: pre-genesis (trigger: the beta release cut)

- **Most of core's lint allows carry no reason the compiler can check.** Rule 45 has each lint allow carry its reason in a `// CLIPPY:` comment or the attribute's `reason = "…"` field. On dev at d7aa08a4d5, `cargo clippy --workspace --all-targets --keep-going -- -W clippy::allow_attributes_without_reason` in `rust/` (Linux, default features) reports 647 attributes with no `reason` field, counted once per site: 643 `allow` and 4 `expect`; 335 name a clippy lint, 61 `unsafe_code` and 251 another rustc lint. The fix is that lint in the workspace's lints, with a real reason at each site (Rick, 2026-12-11). The lint accepts only the `reason` field, not a `// CLIPPY:` comment, and it flags `unsafe_code` allows and every other rustc lint, and `expect` as well as `allow`. Adopting it therefore reopens rule 45's two-form sentence and its `unsafe_code` exemption in the same round; that choice is open.
  - Owner: the structural lane, after its structure and ownership report — [`RANDOMX_V2_RUST.md`](design/RANDOMX_V2_RUST.md) §21 (the workspace's toolchain and lint enforcement; the rule is `45-rust-lint-checks`, Suppressing warnings)
  - Target: pre-genesis
- **The wallet file's Argon2id bounds are bare literals, and most have no stated source.** `KdfParams::validate` (`rust/shekyl-crypto-pq/src/wallet_envelope.rs`) checks the three parameters a `.wallet.keys` header carries against six literals: `m_log2` from 8 to 22 (256 KiB to 4 GiB of memory), `t` from 1 to 64 passes, `p` from 1 to 16 lanes. Its comment calls them the ranges the `argon2` crate accepts, with the lower memory bound loosened for test fixtures. The crate (0.5.3) accepts 8 KiB to `u32::MAX` KiB, 1 to `u32::MAX` passes and 1 to 0xFFFFFF lanes, so only `t ≥ 1` and `p ≥ 1` come from it; the memory floor is the fixture profile's (`WALLET_FILE_FORMAT_V1.md` §2.4 calls `m_log2 = 0x08` fixture-only); and the three upper bounds have no stated source. The open path reads the parameters from the file and validates them (`parse_header_view`), so production accepts a wallet file asking for 256 KiB and one pass, and one asking for 4 GiB and 64 passes. Rule 44 cites these parameters as its precedent for a range the format defines. The fix names the six bounds, states where each comes from, and corrects the comment; the wallet lane decides whether production keeps the fixture-level floor and the 4 GiB, 64-pass ceiling (Rick, 2026-12-11).
  - Owner: the wallet lane — [`WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md`](design/WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md) (the envelope's reference implementation; the Argon2id parameters are its parent spec's, `WALLET_FILE_FORMAT_V1.md` §2.4)
  - Target: pre-genesis
- **RandomX's 1,024 canonical hashes are re-checked only beside the C reference.** `shekyl-randomx-differential`'s `canonical_pins_full.rs` walks the committed pins, and that crate needs the C library, so the workspace test lane excludes it. A replay test over the same 1,024 pinned pairs in `shekyl-pow-randomx`, needing no C reference, would run on every target the release builds (Rick, 2026-12-05).
  - Owner: the hashing lane — [`RANDOMX_V2_RUST.md`](design/RANDOMX_V2_RUST.md) §3 (the spec and its vectors are the source of truth)
  - Target: pre-genesis
- **The rustc 1.97.1 pin is revisited when upstream fixes the two miscompiles the review checked for.** The pin's miscompile review found neither rust#165204 (a stack probe away from function entry) nor rust#166733 (an `f64` vector phi fed by a scalar load) in a shipped binary. The pin moves to a stable release whose point release fixes both, or sooner if an upstream report matches code Shekyl ships.
  - Owner: the structural lane — [`RANDOMX_V2_RUST.md`](design/RANDOMX_V2_RUST.md) §21 (the workspace's toolchain pin)
  - Target: pre-genesis (trigger: a stable point release fixes rust#165204 and rust#166733, or an upstream report matches shipped code)
- **The harness network id outlives the chains that need it unless `CF-5` deletes it.** `HARNESS_NETWORK_ID`, the all-zero id that chains which mine their own genesis sign under (`Trust::UNPINNED`), stays beside regtest's identity from `CF-1a` on. It is test-only: since `CF-1b` it sits behind the `TEST_ONLY` `harness` feature on `shekyl-network`, which the test-only feature gate holds to dev edges and the production graph check holds off in every shipped build, and `Spender::over`, which signed under it implicitly, is gone. `CF-5` deletes it, with `Trust::UNPINNED`, `GenesisPin::NONE` and `Persona::at`'s mainnet derivation, once every chain judged under `Trust::UNPINNED` is held to a genesis (`CHAIN_FORGE.md` §12.2). Falsify by: a build of the workspace at `CF-5`'s merge in which the name does not resolve.
  - Owner: the chain forge lane — [`CHAIN_FORGE.md`](design/CHAIN_FORGE.md) (`CF-R15`, `CF-5`)
  - Target: pre-genesis
- **The corpus reader still reads layout 4 unless `CF-5` deletes the path.** `shekyl-corpus` reads a layout-4 corpus as layout 5 with no offers, read-only (`LAYOUT_4`, its arm in `header.rs` and `reader.rs`; no layout-4 writer), for the five committed corpora under `shekyl-chain-ingest/tests/vectors/`. `CF-5` deletes them when their last consumer has moved, and the same change deletes `LAYOUT_4`, its arm and its tests, and the vector manifests' `trace_rebaseline_decision` with its two-way check in `vectors_tests.rs` (the field records the five traces' re-baseline at trace version 2, `CF-4b`, #1500); the trigger is named at the constant (`CF-R7`, `CF-3`).
  - Owner: the chain forge lane — [`CHAIN_FORGE.md`](design/CHAIN_FORGE.md) (`CF-R7`, `CF-5`), [`CORPUS_CODEC.md`](design/CORPUS_CODEC.md) §5
  - Target: pre-genesis (trigger: `CF-5` deletes the five committed corpora)
- **`CHAIN_FORGE.md` §9 names shekyl-test-chains' publish workflow as running the re-forge procedure once shekyl-test-chains #13 lands.** Until then whoever re-forges runs the procedure by hand, the producer audit included; #13 makes `publish.yml` run both halves before it forges. Falsify by: §9's re-forge procedure naming `publish.yml` as its runner.
  - Owner: the chain forge lane — [`CHAIN_FORGE.md`](design/CHAIN_FORGE.md) (`CF-R33`, §9)
  - Target: pre-genesis (trigger: shekyl-test-chains #13 merges)
- **The block path's gated benches have no multisig shape: nothing builds a scheme-2 spend a validator admits.** `DAEMON_REDB_STORE.md` §1.3a.7's shape 3 is the multisig container at its maximum signers, the heaviest post-quantum signature kind. `shekyl-harness-spender` signs single-signer inputs only, so `shekyl-chain-ingest`'s block-path fixtures (`bench_fixture_tests.rs`) cannot list one. Named blocker: a builder of a scheme-2 spend (the multisig completion's spend path). When it exists, the shape is one `Shape` entry and two regenerated fixtures.
  - Owner: the daemon benchmarks — [`BENCHMARK_ALIGNMENT.md`](design/BENCHMARK_ALIGNMENT.md) (BA-T2)
  - Target: pre-genesis (trigger: a scheme-2 spend builder lands)
- **The floor device's `RssAnon` with three caches resident during an initial sync is not taken, and the hashing actor's contract banner waits on it.** A syncing node holds a third place once its proven-header frontier names a seed the body window does not, which needs a chain past height 4,161. The alpha.12 testnet is the first chain a release `shekyld` can sync that will be that long, about six days after its genesis. A regtest sync of 4,300 empty blocks on x86 held three places from body tip 2,112 to 2,825 with `RssAnon` up to 899,612 kB, so the method is settled. Falsify by: `RANDOMX_CACHE_ACTOR.md` §5.10 carrying the floor device's figure from an alpha.12 sync from empty, and that document's banner reading `LIVING CONTRACT`.
  - Owner: the hashing actor — [`RANDOMX_CACHE_ACTOR.md`](design/RANDOMX_CACHE_ACTOR.md) (§6 step 4)
  - Target: pre-genesis (trigger: the alpha.12 testnet passes 4,200 blocks)
- **The store's long-lived-reader mitigations are picked and not built.** `DAEMON_REDB_STORE.md` §3.6.1 picked three mechanisms on the store API (2026-09-12): a deadline carried by the read transaction, a store-owned semaphore over reads whose cost no key range bounds, and full-domain scans reachable only from the restricted surface. `shekyl-chain-store` has none of them, so a slow or hostile reader can pin a redb snapshot and grow the file without bound. PB-S5 is the row that sets their constants and gates them.
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §3.6.1 (PB-S5, §1.3a.2)
  - Target: pre-genesis
- **PB-R1's store-cache share is unmeasured.** The 2 GiB row's sum, 1,946 MiB, counts the store cache at its 1 GiB cap. No reading has it full: regtest's store holds a few megabytes of it, and a 4,200-block testnet would not fill it either. Chain P at design load is the first chain that can. Falsify by: the floor device's peak `RssAnon` with the store cache full and three RandomX cache places resident, on Chain P, recorded against PB-R1's 2 GiB.
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §1.3a.4 (PB-R1); [`RANDOMX_CACHE_ACTOR.md`](design/RANDOMX_CACHE_ACTOR.md) §5.10
  - Target: pre-genesis (trigger: `CF-6` builds Chain P)
- **The clearnet reconnect throttle is registered and not built, and the evidence check's forced-rebuild bound waits on it.** After `N` completed handshakes from one host within `T`, refuse that host's new inbound handshakes for a cooldown; throttle only, keyed by prefix on IPv6. `N` and `T` are measured on the Rust transport. Until it exists a host's next session is free, so the past-cap evidence check, one per session, is bounded only by running serially (`RANDOMX_CACHE_ACTOR.md` §5.9). On the mainnet launch checklist (`RELEASE_CHECKLIST.md`). Falsify by: a host that completes `N + 1` handshakes inside `T` and is refused the last.
  - Owner: the transport layer — [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md) ("Clearnet reconnect throttle", D-S1)
  - Target: pre-genesis (trigger: before mainnet genesis)
- **A p2p accept loop that ends on its own is silent, and nothing rebinds the listener** (rule 125: a long-lived task the node starts reports its end through `Node::ended()`). `shekyl-clearnet` and `shekyl-tor` `drive.rs` (`accept_inbound`) leave the loop on any `accept` error outside the transient list (`shekyl-capped-stream` `accept_error_is_transient`: aborted, reset, interrupted, would-block, too many open files), so `EPERM`, `ENOBUFS` or `ENOMEM` ends it. The only trace is the `debug` line every socket close writes (`shekyl-p2p` `Connectors::on_cause`), and `shekyl-p2p` `network.rs` drops the task's handle. The node then takes no inbound session on that listener and says nothing. Owed: the end is logged at `error` in its own words, and it either rebinds or reports through `Node::ended()` with a `NodeEnd` variant; which of the two is the transport layer's to rule. Falsify by: a listener whose `accept` returns a non-transient error, and the error line plus the rebind or the daemon's failed exit.
  - Owner: the transport layer — [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md)
  - Target: pre-genesis
  - Owner: the managed Tor supervisor — [`TOR_SUPERVISOR.md`](design/TOR_SUPERVISOR.md)
  - Target: pre-genesis
- **The pop round trip's boundary exemption is still per table, so it can pass a pop that keeps a rewrite the prune never made.** `shekyl-chain-ingest` `chain_drive.rs` lets every row of the 18 tables in `RETIRED_AT_A_BOUNDARY` (and five archival families) keep the connect's value after a boundary pop. A pop that wrongly kept a connect's ordinary rewrite in one of them passes: in a reorg test that is the dangerous direction. `properties` failed the other way and was made per cell in #1286 (`pop_keeps_the_floor`). The fix has the same shape: derive the allowed differences from what the boundary batch retired (the `Pruned` record `prune_at_boundary` returns, or the batch's own deletions), not from a table list. Falsify by a red edit that keeps one connect-written, unretired row of an exempted table after the pop, and the round trip failing.
  - Owner: the DRS-X pins — [`DRS_X_STORE_FLIP.md`](design/DRS_X_STORE_FLIP.md) (PR 3e, e2: the archival pop round trips)
  - Target: pre-genesis
- **`Following` has no producer yet: the backward fill that would move its frontier is the bootstrap lane's background verification.** Chain sync's owner sends `Event::Fill` only once, at genesis (`owner.rs`), and the model's checkpoint is genesis, so `Sync::following()` is always `None`. `SyncState::Following`, its `verified_to`, the RPC's `busy_syncing` arm for it and `is_synchronized`'s Synced-not-Following distinction all wait on that fill (CS-Q2 step 8; Rick, 2026-10-31). They are not dead code: delete none of them while the fill is owed. Falsify by: a fill that publishes a frontier above genesis, and a model test that reads `Following` until it reaches the checkpoint.
  - Owner: the bootstrap lane — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §1.3a.5 (PB-B2) and `PDM-Q5`
  - Target: pre-genesis
- **The stake engine's tip poller explains its sync predicate by a C++ flag that no longer exists.** `stake_engine/serving/daemon_tip.rs` (the reading's docs, and the F2 test block's comment) says `synchronized` is sticky because `m_synchronized` is written once and never cleared. CS-5 (#1237) deleted that flag: `synchronized` is now chain sync's `Synced` (`shekyl_node_is_synchronized`), which drops to `Behind` or `NoView` when the node falls behind or loses its peers. The predicate's other checks may still be wanted; the rationale must be rewritten against the new source, and the F2 cases re-read against it.
  - Owner: P's tip poller — [`DAEMON_RPC_KV_GET_INFO.md`](design/DAEMON_RPC_KV_GET_INFO.md) (the `daemon_tip.rs` row)
  - Target: pre-genesis
- **The long-lived secret types are not locked in memory or excluded from core dumps (rule 35's OS-level section is unmet).** The locked arena exists (`shekyl-locked-pages`) and no long-lived type is held in it yet; the binaries' `harden_process` covers core dumps at process scope, not swap. Ruled 2026-12-28 (`LS-R2`): every long-lived secret is held in one shared type whose storage is locked and dump-excluded, on every platform, before genesis; the 60 long-lived fields are `docs/ci/inline-secret-fields.tsv`'s `long` rows. The same PR set moves the two key reductions the rule-36 inventory still lists behind `derive_output_secrets` (`x = ho + b`, `SSR-Q4`), which empties the inventory. Rules 35 and 135 carry their ruled text, and `check_binaries_start_first.py` holds every release-matrix binary to rule 135's first bullet (`SECRET_STORAGE.md` §12). Next: Round 1 (`SECRET_STORAGE.md` §16, `LS-Q10`…`LS-Q15`) was ruled on 2027-01-01, and the secret types move onto the arena in `LS-Q15`'s order, from step 2a (the crate's reservations). Crypto Audit builds those steps and the staking service lane reviews them; this row stays open until the last binary lands (step 5). The tunnel's lock check (`LS-Q9`, §8) runs in CI when `contrib/packaging/` or the arena's Linux calls (`shekyl-locked-pages/src/os/unix.rs`) change (`check_unit_filter_locks.py`, whose probe makes every one of those calls), and on systemd 251 in the real-systemd install run owed on #2111, from the next release build.
  - Owner: `LS-R2` — [`SECRET_STORAGE.md`](design/SECRET_STORAGE.md)
  - Target: pre-genesis
- **No gate holds rule 44's "Bound a count before it sizes an allocation".** A source scan refuses an allocation sized by a count decoded from untrusted bytes with no bound before it. The `unsafe` scoping the 2026-11-08 ruling paired with it landed in #1629, ahead of the secrets-storage PR (Rick, 2026-12-05). Blocker: ruled to follow the secrets-storage PR (Rick, 2026-11-08).
  - Owner: `SSR-R2` — [`SECRET_STORAGE.md`](design/SECRET_STORAGE.md)
  - Target: pre-genesis
- **A node that returns to a heavier chain forking deeper than `D_max` cannot follow it by switching and has to re-bootstrap.** `D_max` is the switch's local limit from the pruning horizon, not a consensus refusal (CEN-E2 REJECTED, S1, design review 2026-11-03): the node raises the following-degraded latch and stays on its chain. A fresh or returning node is where that cost lands, and the bootstrap mechanism is what pays it. The skeleton offer that mechanism needs covers bundles too, by §8's kept-bytes rule (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §8, `SCS-P22`, `SCS-P36`): chain sync has none yet, so a block whose bundle bodies no node holds any more waits for them and expires (`shekyl-chain-sync` `runs/awaiting.rs`, the switch's C3).
  - Owner: the bootstrap lane — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §1.3a.5 (PB-B1, PB-B3)
  - Target: pre-genesis
- **`daemon_status` should show the most recent deep reorganization.** A switch that pops more blocks than the lock window (S1) logs a warning and replaces the connector's most recent record (`shekyl_chain_ingest::DeepReorg`: depth, fork height, the tips it left and connected; `WatchDeepReorg`). It is an event, not the following-degraded latch, and nothing that decides whether the node is following reads it. No RPC carries it yet; once `daemon_status` does, the wallet's operator alarm channel is where a person sees it.
  - Owner: [`RPC_WIRE.md`](design/RPC_WIRE.md); the field is `daemon_status`'s ([`DAEMON_RPC_KV_GET_INFO.md`](design/DAEMON_RPC_KV_GET_INFO.md))
  - Target: pre-genesis
- **The BA-T5 session scripts (`scripts/bench/ba_t5_session2_run.sh`, `ba_t5_session3_run.sh`) still call the REST paths `/get_info` and `/mining_status`, which a 4.0 daemon answers with a 404.** A re-run first moves them to `daemon_status` and `mine_status`.
  - Target: pre-genesis
  - Owner: [`BENCHMARK_ALIGNMENT.md`](design/BENCHMARK_ALIGNMENT.md) BA-T5
- **The renamed live regtest gates (`handlers_apply_their_own_request_caps`, `chain_coinbase_sum_refuses_a_range_past_the_tip` and the rest of `scripts/ci/run_live_daemon_gates.sh`) owe their red checks against a running 4.0 daemon.** #1344 merged the rename on 2026-11-12 without them; a 4.0 daemon is on `dev`, so they can run now.
  - Target: pre-genesis
  - Owner: [`RPC_WIRE.md`](design/RPC_WIRE.md) RW-Q8 (the rename)
- **An older chain layout is still removed at open, and the rebuild that replaces the removal is unbuilt.** `open_chain` refuses a newer layout and keeps it; the older-layout removal is the alpha wipe, marked temporary in the code. The replay is the migration (Rick, 2026-10-21): no migrator is written (§11.1(a)); a layout change is answered by a rebuild that replays the local corpus through the production pipeline into a fresh file, and the old file is moved aside, never removed. The daemon deletes nothing: a store it cannot rebuild is refused and kept. The pool file follows the same rules, which first needs a way to tell a pre-v1 pool seal (the chain's layout number, 12 to 27) from a newer pool version, since today's comparison would read the old seal as newer. The rebuild is tested on a store of the previous layout. Its design is the store rebuild round (`RB-Q`), whose Round 1 settles what a rebuild verifies below the body horizon.
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §11.1 (S3, design review 2026-11-03); [`DRS_X_REBUILD.md`](design/DRS_X_REBUILD.md) (`RB-Q`)
  - Target: pre-genesis (trigger: before mainnet genesis)
- **`dev_chain_pop` leaves the RPC and becomes "rewind N blocks" in the operator store tools, on every network including mainnet** (NI-R8). The S3 change that ships the rewind removes the RPC lever in the same change. Testnet and stagenet have no rewind until then: `dev-rpc` turns regtest-only in NI PR 1, so their operators lose `dev_chain_pop` at PR 1, not at S3, and recover through the alpha wipe meanwhile. The callers that move with the lever, to a real heavier fork (as the crash harness tests switches) or to the new tool: the regtest e2e harness (`shekyl-engine-core/src/engine/regtest_e2e.rs`), the daemon observability tests (`daemon_observability.rs`), the node's mining tests (`shekyl-node/src/tests/mining.rs`), the console tests (`shekyl-daemon-rpc/src/console/tests.rs`), and the launcher gate (`scripts/armed_lever.py`, `scripts/ci/check_armed_lever_launchers.py`).
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §11.1 (S3); [`DRS_X_REBUILD.md`](design/DRS_X_REBUILD.md) (`RB-Q`: the rewind and the operator's rebuild are one tool); [`NETWORK_IDENTITY.md`](design/NETWORK_IDENTITY.md) NI-R8
  - Target: pre-genesis
- **The chain store still orders five hash-keyed tables the way LMDB did, and native key order is unbuilt** (S2, design review 2026-11-03). `shekyl-chain-store`'s `lmdb_order` module carries LMDB's `compare_hash32` order into redb: `LmdbHashKey` orders a 32-byte hash as a little-endian 256-bit integer, where redb's own `[u8; 32]` order is byte 0 first. Its tables are `alt_block_bodies`, `alt_blocks`, `block_heights`, `spent_keys` and `tx_indices` (`schemas/tables.snap`). Nothing outside the store needs LMDB's order any more, so the store keys those tables in redb's native order and `lmdb_order` goes, with its `LmdbHashKey` users in `shekyl-chain-ingest`'s tests. The change reorders keys on disk, so it is a layout change, and it lands after the rebuild machinery as the rebuild's first real use: a testnet store at the previous layout rebuilt to the new one.
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §6.4 (S2, design review 2026-11-03)
  - Target: pre-genesis (trigger: the store rebuild lands)
- **Mainnet's genesis recipients are confirmed by the custodians, each confirming their own address, and mainnet's table row is pinned from the files they deliver.** Until then mainnet's row is PROVISIONAL (NI-R11). Its recipients file holds the addresses the custodians' seeds derive under today's derivation, written by `geblock rederive` from the held custody files; a change to the derivation or to what an address carries runs it again. The seeds don't change, only the addresses derived from them.
  - Owner: the genesis ceremony — [`NETWORK_IDENTITY.md`](design/NETWORK_IDENTITY.md) NI-R11
  - Target: pre-genesis (trigger: the genesis ceremony)
- **The engine's regtest harness hands its daemons an empty configuration file in a directory its account owns the whole way up, because its mixed-version arm starts alpha.11, which predates `--config-file none`.** Every other test daemon reads no host file: `--config-file none` for a spawned binary, `load_default_file_unread` in process. `RegtestDaemon::spawn` gives the current tree and the released peer one argument list, so its `private_config_dir` and `config_base` stay until the released peer knows `none`; then the harness passes `none` and both go.
  - Owner: the engine regtest harness — `rust/shekyl-engine-core/src/engine/regtest_e2e.rs` (`private_config_dir`); [`INPUT_GRAMMAR.md`](design/INPUT_GRAMMAR.md) §5 (`config-file`)
  - Target: pre-genesis (trigger: the mixed-version test's released peer moves to alpha.12 or later)
- **The performance budget's tooling is missing one piece: the adversarial-block builder** (`DAEMON_REDB_STORE.md` §1.3a rule 7). What exists, under `scripts/bench`: the fsync probe as a harness channel (`fsync_probe.py`, artifact schema v2), the catch-up mode (`drs_catchup.py`), the crash harness's `SIGKILL` trials over all four of PB-S1's points (`drs_crash.py`), and the transaction source its pool point needs (`drs_txsource.py` over `regtest_e2e::bench_source`, real wallet spends through the subject's RPC). The power-loss harness (`drs_powerloss.py`, PB-S2): a `dm-log-writes` capture of a sync and a switch, a mark written right after each tip `get_info` reports and every point after it held to that tip (§1.3a.8), replayed to every flush and FUA boundary and between them, each point reopened by the daemon and judged as PB-S1. The crash and power-loss oracles share one regtest session and one baseline digest walk per chain (`drs_regtest.py`). The builder builds shapes 1–7 of PB-D1's set (§1.3a.7, ruled 2026-11-01); shape 8, the serve-credit bundle, is SO-D12 4b's. The proof-of-work share read (§1.3a.6 item 8) is what the catch-up mode records, and it is required before PB-D2's first run. The power-loss harness runs on a disposable VM with root, claimed in `USAGE.md`, with no fleet daemon on it (design review, 2026-11-01). One PR on the DRS line after the flip, so the first gated release cut after CS-5 has it.
  - Owner: the DRS line — [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §1.3a
  - Target: pre-genesis

- **The GUI sidecar stops its daemon with `taskkill /F`, not the Ctrl-Break stop path.** Observed 2026-10-22: `shekyl-gui-wallet` dev `479fa1e`, built against this repository's dev `11f8fd1f0`, kills the bundled `shekyld` with `taskkill /F`. The daemon's one stop path is Ctrl-Break (and `stop_daemon`); a forced kill skips it. The edit is in `shekyl-gui-wallet`. Falsify by the GUI sending Ctrl-Break to the daemon's process group and the daemon logging `stop requested by Ctrl-Break` before exit 0.
  - Owner: [`DAEMON_CONFIG_CUTOVER.md`](design/DAEMON_CONFIG_CUTOVER.md) §5.1
  - Target: pre-genesis
- **The GUI sidecar with no network word is a mainnet node listening on `0.0.0.0:11021`.** Observed 2026-10-22 on the DC-Q8 run (`shekyl-gui-wallet` dev `479fa1e`, built against this repository's dev `11f8fd1f0`): the argv was the view listener and `--data-dir` only, so the daemon took the mainnet default and bound P2P on all interfaces at 11021. Whether that listener is the operator's choice is the GUI's to close. The edit is in `shekyl-gui-wallet`. Falsify by the spawn's network and listen address being that choice, and by the spawn not binding `0.0.0.0:11021` unless the operator asked for it.
  - Owner: [`DAEMON_CONFIG_CUTOVER.md`](design/DAEMON_CONFIG_CUTOVER.md) §5.1
  - Target: pre-genesis
- **What the relay does with the pool's `unpublished()` entries at open.** Stem-phase entries persist across a restart (ruled 2026-10-17 on #1102, `DRS_E5_POOL_ALT_PRUNE.md` §2.2), and after a restart nothing tells this node's own submissions from arrivals still in stem, so the relay treats them alike. Whether it re-stems, fluffs or waits on them is the relay's to decide. **Unblocked:** #1272 wired the relay to the pool (`PoolDoor`, `shekyl-relay/src/owner/pool.rs`), and no production code calls `Pool::unpublished` (`shekyl-mempool/src/relay.rs`) yet.
  - Owner: the relay lane — [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md) (`shekyl-relay`, DX-F6)
  - Target: pre-genesis
- **Windows log rotation: a rename refused by another process's open handle is retried on every write, and said nowhere (Rick's review of #1069, 2026-10-14).** On Windows a file another process holds open without delete sharing cannot be renamed, so `SizeRollingWriter::rollover` fails, the byte count stays over the bound and the next write tries again. The rolling writer swallows the failure itself, so the queue's write-error report (#1069) does not see it. Make the failure reach that report, and decide whether a refused rename backs off instead of retrying per write. Falsify by: a test whose rename is refused shows the failure in the sink's report, and the retry policy it rules.
  - Owner: the logging owner, through [`INPUT_GRAMMAR.md`](design/INPUT_GRAMMAR.md) (IG-Q19: rotation inside `log-size-max` is the logging owner's)
  - Target: pre-genesis
- **The wallet's remaining Part B names (`INPUT_GRAMMAR.md` §12.3 and §14.2, ruled 2026-10-14).** The option tables are in place; the command words are not. `wallet status`, `wallet password set`, `wallet rescan --hard`, `fee --input-count`/`--output-count`, `address --file`, `tx list --direction`, `tx note set`, `request create`, `shard list held`, `shard fetch --png-file`/`--png-pixels`, `stake status` and the end of `quit` take their §12.3 forms; `tx decode` lands and `shekyl-utils-deserialize` is deleted with its consumer comments (`check_log_blob_dumps.py`, `mlog.cpp`); `geblock` takes §14.2's names with no path defaults; the development binaries the gate enumerates (IG-Q27) get their tables. Open while `rg -n '"--out"|"--inputs"' rust/shekyl-cli/src/catalog.rs` still matches.
  - Owner: [`INPUT_GRAMMAR.md`](design/INPUT_GRAMMAR.md) §12
  - Target: pre-genesis

- **`a_never_settling_workload_is_reported_unconverged_not_looped_forever` fails under a loaded machine.** The test (`rust/shekyl-wss-q1b-bench/src/timing_tests.rs`) sleeps a workload that grows 6 % a step from 5 ms and asserts the harness reports it unconverged at the 5 % grading tolerance. Sleep overshoot is additive, so when the machine is busy it flattens the ratio between the two disjoint windows' medians below 5 %, and the run is honestly `converged`. On 2026-10-17 it failed 2 of 2 full-workspace runs on the dev host while passing 3 of 3 alone, and it passes in CI. The fix keeps the overshoot small against the step: a larger base, or a workload that does not sleep. Falsify by: ten consecutive full-workspace `cargo test` runs on a loaded host with the test green.
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md)
  - Target: pre-genesis


- **The T2 measurement, redefined (ruled 2026-10-12): block-verify time beside serving, with and without the daemon's slice weight.** Set-up: the daemon as the installed system unit in `shekyl.slice` (`CPUWeight=400`, shipped by #1054; needs root), synced and following the tip; the wallet probe in a user session serving at N = 64 with the shipped per-thread nice. Measure: the time to verify a block, idle against serving, with and without the slice weight. Its result decides whether 400 stays, moves, or the slice goes; the ledger row for the weight is estimated until it lands. Not the sync rate: `BA-T5` session 3 measured the per-thread nice against a *syncing* daemon in two scheduler topologies (one cgroup 91 to 93 %, split cpu cgroups 65 %), a stress case production prevents — a daemon that is not following the tip serves nothing (`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.8, "What the syncing arms are"). A wallet-as-system-service is rejected (per-user custody, as `WP-D7`); the wallet stays per-user and the defence beyond the slice is the nice-19 mechanism plus the serving gate, with no adaptive back-off. Falsify by a measurement in that set-up showing block-verify time unmoved by the weight.
  - Owner: [`ARCHIVAL_CHALLENGE_MECHANISM.md`](design/ARCHIVAL_CHALLENGE_MECHANISM.md)
  - Target: pre-genesis

- **`shekyl-cli`'s shard commands print a value that did not arrive as `0`.** `show_fetch` (`rust/shekyl-cli/src/commands/chain.rs`) reads `shard_id`, `block_count`, `tx_count` and the shard's other counts, and the saved image's `size`, with `unwrap_or(0)`. A shard id of `0` is a real shard and a count of `0` is a real count, so a missing key reads as an answer (rule 43, RK-D23). RK-5c's reader sweep fixed the same shape in `chain_health` (`height`, `tx_count`) and in `tests/stressnet/monitor.py`, and left these because they are not `get_info` readers. They belong to the archival CLI lane, which owns the shard commands and their output; that lane fixes them when it next touches those commands, showing "unreadable" as `chain_health` does.
  - Owner: [`CLI_USABILITY.md`](design/CLI_USABILITY.md) (the shard commands; archival CLI lane)
  - Target: pre-genesis

- **Re-derive `fluff_return_ms` with Tor transit on production `EveryPeer`.** It waits for the next relay-privacy round, on the item that already carries replacing 3250. Blocked on the Rust cutover — falsify by a converged 512-node `EveryPeer` per-connector reading (`DAEMON_RELAY_PRIVACY.md` §96 item 2). 3250 stays provisional pending the operational test named there.
  - Owner: [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md)
  - Target: pre-genesis

- **Measure estimator precision for clearnet-only origins, as a function of the clearnet-only fraction, against the paper's all-clearnet baseline.** The aware estimator's names in `DAEMON_RELAY_PRIVACY.md` §95.3 are the class of the node named, not this precision. It waits for the next relay-privacy round. Blocked on the Rust cutover — falsify by a recorded sweep of that precision against the clearnet-only fraction, compared with the all-clearnet baseline, in §95.3.
  - Owner: [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md)
  - Target: pre-genesis

- **Retire the plaintext `captured_chunks` table for sealed persistence in the wallet's sealed proving state (`CT-6` Q3), deleting it rather than migrating it** (why it is plaintext now, and why no nettype branch may stand in: `CT6_PROVING_STATE.md` §11.8; the persona's rows are part of that one proving state: §11.12). Dropping a spent output's capture rows at confirmed depth is CA-7's storage fix, not this row's (Rick, 2026-12-04, `CRYPTO_AUDIT.md` §7). Falsify by `captured_chunks` being absent from `redb_backend.rs` with the path set riding the sealed file Q3 names.
  - Owner: [`CT6_PROVING_STATE.md`](design/CT6_PROVING_STATE.md)
  - Target: pre-genesis

- **Name the stake-in's output to the curve tree before it drains, as `CT-6` §11.13 does for the transactions the persona builds** (the principal builds it and keeps no record of its output key — the send journal holds recipients and inputs — so it alone of the wallet's own transfers to the persona is still registered from the scan seal, about 710 blocks late: `CT6_PROVING_STATE.md` §11.13). Falsify by the stake-in's output being `AlreadyHeld` at the sync its spend makes, with no reconciliation, in a test that never offers it by pair.
  - Owner: [`CT6_PROVING_STATE.md`](design/CT6_PROVING_STATE.md)
  - Target: pre-genesis

- **Account for the identities the wallet still owes itself before `CT-6` increment 7 retires in-memory `entries`** (named, in this order, in `CT6_PROVING_STATE.md` §11.11: the open leaf chunk, kept until the prover API carries x-coordinates and an accessor returns the open leaf scalars `Frontier::encode` already stores; the owned positions `drained_sorted` still supplies; the registration key `held_output` reads from `entries`; and the persona's drained leaf rows, which are not a reader of `entries`). Falsify by that account existing with each case either supplied or refused.
  - Owner: [`CT6_PROVING_STATE.md`](design/CT6_PROVING_STATE.md)
  - Target: pre-genesis

- **Move the remaining inline secrets in moved structs to the heap (`HeapSecret<N>`, `rust/shekyl-heap-secret/src/lib.rs`).** A `Zeroizing<[u8; N]>` or a `ZeroizeOnDrop` array wrapper held inline is copied at every move of the struct that holds it, and only the last copy is wiped (`FN_DSA_HYBRID.md` `FND-13`, `FND-15`). Done for `FnDsaHybridSecretKey` and the onion keypair's expanded secret (`shekyl_onion_key::OnionKeypair`, which `ArchivalPKeys` holds): both are `HeapSecret` values, borrowed with `as_array` (the keypair's public borrow is `expanded_secret() -> &[u8; 64]`). `HeapSecret` is public, because `shekyl-crypto-pq` and `shekyl-onion-key` both hold one. There is no `Deref`, because `[u8; N]` is `Copy` and a deref would be an unwiped stack copy. Still inline, by struct field: in `ArchivalPKeys` itself, `spend_sk` (`SpendSecret`, 32 B), `view_sk` (`ViewSecret`, 32 B) and `ml_kem_dk` (`MlKem768DecapKey`, 2,400 B), which are the wallet-wide typed wrappers of `shekyl-crypto-pq/src/keys.rs`; `shekyl-crypto-pq`: `KeyImageResult::spend_secret_x` (`output.rs`), `file_kek` (`wallet_envelope.rs`); `shekyl-engine-core`: `spend_key_x`, `spend_key_y` and `commitment_mask` (`engine/traits/key.rs`), `DerivedSpendParts::combined64` (`engine/stake_engine/helpers.rs`); `shekyl-scanner`: `x25519_sk` (`view_pair.rs`) and `InternalScanner::spend_secret` (`scan.rs`); `shekyl-engine-file`: `wrap_key_region_2` (`handle.rs`), `master_seed_64` (`secrets_transitional.rs`); `shekyl-p2p-transport`: `ck`, `k` and `ck_after_ee` (`noise.rs`), `ck`, `k`, `send_k` and `recv_k` (`channel.rs`); `shekyl-harness-wallet`: `spend_secret` (`lib.rs`). The same class by return value: the `derive_p_*` seed functions return `Zeroizing<[u8; N]>` by value, so the array is still copied when the wrapper moves. `p_expand_32` / `p_expand_64` write the HKDF output into that wrapper; what remains open is the return move, not a bare array filled and then wrapped. `ml_kem_chacha_seed_from_d_z` returns the same wrapper (it returned a bare array until 2026-10-10). `HeapSecret` is the public type of `shekyl-heap-secret`. [`35-secure-memory`](../.cursor/rules/35-secure-memory.mdc) prefers the inline shape and the by-value return today, so the rule is amended with the first of these. Each move is per site, not per crate: a field in a struct that is never moved after construction can stay. Falsify by `rg 'Zeroizing<\[u8;' rust --type rust` listing no field of a struct that is moved, the three typed wrappers holding their bytes behind a pointer, and rule 35 saying which shape is preferred where. The long-lived ones among these are `docs/ci/inline-secret-fields.tsv`'s `long` rows, which `SECRET_STORAGE.md` `LS-Q2` proposes to hold in one locked arena; the one-computation ones stay this row's.
  - Owner: [`FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md)
  - Target: pre-genesis

- **`SeededRng::from_seed` still materializes one ChaCha20 cipher on the stack.** `ChaCha20Legacy::new` returns the cipher by value and the crate exposes no constructor that writes into caller memory (`FN_DSA_HYBRID.md` `FND-14`). The generator we own is a pointer (`Box<ChaCha20Legacy>`): a move of `SeededRng` copies that pointer, and drop wipes the heap cipher. The constructor return is moved into the box and its stack slot is not wiped. Closing it needs that upstream constructor. Unsafe placement is refused (`#[deny(unsafe_code)]` in `shekyl-crypto-pq`). Falsify by `from_seed` constructing the cipher without a by-value `ChaCha20Legacy` return, with `size_of::<SeededRng>()` still equal to `size_of::<usize>()`.
  - Owner: [`FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md)
  - Target: pre-genesis

- **Move `fn-dsa` to its FIPS 206 release and regenerate every scheme-3 vector.** The pinned crate (`=0.4.0`, with its four sub-crates) is pre-standard, and its keys and signatures will change when FIPS 206 is final. Blocked on NIST publishing FIPS 206 and the crate reaching 1.0. Until then a genesis-tagged build is refused by `scripts/ci/check_fn_dsa_genesis_gate.py` (`FN_DSA_HYBRID.md` §4). If the final standard defines key generation from a seed, use it, and delete the ChaCha20 step in `HybridEd25519FnDsa::keypair_from_seeds` that today turns the 32-byte seed into the stream the crate's key generator draws from: that expansion is ours, not the standard's, and a receipt key derived through it is reproducible only by this code. The upstream watch's five `fn-dsa` entries (`rust/UPSTREAM_WATCH.toml`, `[[dependency]]`) fail the weekly run on that release. Falsify by the five packages locked at 1.0 or later, `FN_DSA_HYBRID_V1_KAT.json` regenerated and re-pinned on x86_64 and aarch64, `keypair_from_seeds` either calling the standard's seeded key generation or recording that the standard defines none, `CA-3` §3.1's registered signing-time run passing at the new version on the floor device and on x86 (`CRYPTO_AUDIT.md`), and that gate passing on a genesis tag.
  - Owner: the structural lane (Rick, 2026-12-11) — [`FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md) §4 (the genesis gate; the watched releases are §2)
  - Target: pre-genesis

- **The wallet RPC shows a staker no terminal bond rejection and no stalled reservation, and gives no way to release one (rule 82).** A terminal rejection of a bond post, `ConsensusRule` (a chain row such as CEN-J15) included, reaches the user only as a wallet log line and as `staking_info`'s pending amount dropping to zero. A post whose submission keeps faulting is resubmitted until `DISPATCH_ALARM_HORIZON_BLOCKS` (900 blocks) and then held, with its funding reservation, past the horizon; nothing releases it while the outcome stays ambiguous, and no RPC lets the user see or release it (`rust/shekyl-engine-core/src/engine/pscan/dispatch.rs`). The operator alarm board (`OA-1`) has its reader, `wallet_alarm` (and `wallet alarm` in the CLI), but no condition on it carries a terminal rejection or a held post yet, and nothing releases one. Ruled 2026-10-14 on PR #1075.
  - Owner: `WI-RPC` — [`wallet_rpc.yaml`](api/wallet_rpc.yaml); the reader is `wallet_alarm` (`OA-1`)
  - Target: pre-genesis

- **Re-measure reshape's recovery latency with the real re-stem wiring.** `DAEMON_RELAY_PRIVACY.md` §14.8 priced reshape's recovery on a simulated re-stem; the flip built it (`rust/shekyl-relay/src/graph/embargo.rs`: first fire re-stems to the alternate, the second fluffs; the origin at 1,148 s). The floor run measures a dropped successor's recovery, origin and relay positions, against §14.5's bound.
  - Owner: RD's floor run — [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md) §14.8
  - Target: pre-genesis

- **Stamp the revision when cross-building a bench binary for a remote rig.** `shekyl-wss-q1b-bench`'s `build.rs` watches `HEAD`, `packed-refs` and the branch ref, but a `.rs` edit is none of those, so Cargo reuses the cached script output: the stamp goes stale **and** loses its `-dirty` suffix, reporting a clean build of a dirty tree. `AssembleEdgeRecord` carries only that build-time stamp, and runtime capture (`report::ProverPin::capture`) cannot help on a rig with no repo — the case the cross-build exists for. `assemble_edge_20261002T052942Z.json` reads `1ab4664cb` for a binary built from `11a0c8451`. `build.rs` already honours a `SHEKYL_GIT_REVISION` override, so the remedy is to set it in the cross-build recipe rather than to add a rerun trigger Cargo does not offer. Falsify by a record from a copied binary naming the revision it was built from.
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md)
  - Target: pre-genesis


Default. Lands before genesis if it should exist at launch.

- **The chain-rules harness fixture builds identical leaves, so no synthetic-chain root can see a drain-order defect.** `harness::fixture::coinbase` is `O = G`, `C = 2G` at every height; `spend(_, n)` is `O = k·G`, `C = (k+1)·G` in every transaction; `shekyl_wire::tx_extra::conforming_pqc_leaf_blob` is `CM = J` for every output. `shekyl-chain-store` (`connect_fixtures.rs`) and `shekyl-chain-ingest` (`test_support.rs`) build their chains from these, so a whole corpus holds two leaf values, or three across a reorg fork. `leaf_read_tests.rs` pins the drained output indices, not the leaf bytes at those positions. What remains is keying the three generators by `(height, index)`, as `shekyl-curve-tree`'s `client/test_fixtures.rs` does. Falsify by reversing the gindex tie-break in `shekyl-chain-rules`' drain and finding a `shekyl-chain-store` or `shekyl-chain-ingest` synthetic-chain test that fails.
  - Owner: [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md)
  - Target: pre-genesis

- **The two-producer root oracle never drains a listed output.** `a_real_spend_against_the_grown_tree_is_admitted_and_the_two_trees_agree` (`shekyl-chain-ingest/src/scenario_tests.rs`) compares the wallet-side `CurveTreeClient` root with the store's, over real distinct leaves, through height 72. The spend it lists at 71 matures at 81, so every compared drain appends one coinbase leaf and the maturity-then-gindex order is never exercised across the two producers. What remains is mining past the listed outputs' maturity, with two or more leaves draining in one block. Falsify by reversing the gindex tie-break in one producer and this test failing.
  - Owner: [`CT2_DRAIN_ORDER.md`](design/CT2_DRAIN_ORDER.md)
  - Target: pre-genesis

- **Name the saturation classes, who assigns one, and their order.** The cutover writer takes a class on each send and serves connections in turn under the operator's bucket while one class exists (`P2P_TRANSPORT_LAYER.md`, "Rate limit is four jobs"). What remains is the class list, the assigner, and the order, including that relay-lane conformance holds under saturation. Falsify by: that section names the three and the writer schedules them. Reopen if adding a class means replacing the bucket.
  - Owner: [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md)
  - Target: pre-genesis

- **Delete the staking sim's last two retired mechanisms when their triggers fire.** Rick ruled the retirement list 2026-11-08 ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §6.2 item 1); D3 and D6–D10 are deleted, and D5 had no code. Two stay: D1, the registered arm, while the five-seed L11/L13 regression pin uses its abstract purse to reproduce the pre-coupling control (§6.5); and D2, in-place holdings with its per-shard drop escrow, until a participation model built on `Release` and `JoinMarket` replaces it. Falsifier: each is deleted in the change that fires its trigger, or the trigger is restated at its site with the reason it has not fired.
  - Owner: [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §6.2
  - Target: pre-genesis

- **The lowest bond floor that clears its lower bound.** The floor is the cost of a claimed replica. A Sybil replica pays the same bond as a real one, and a shard's storage is negligible, so splitting is not an advantage on storage. The lower bound is claim spam and squatting, holding without serving until the 11 of 13 window trips net of what the challenge path and credit-onset delay already catch, and the outsourcing attack's residual after response timing. The upper bound is A1's burden and the marginal archiver's yield at L11's knee. "Best" is the lowest floor that clears the lower bound with a stated margin. Criteria are written before the sweep. A complete-tree holding is not this hole: it posts one floor (`bond_floor_of`) and it lists no shard (CEN-J14), so no economy row credits it and it earns no per-shard reward. With every held shard bonded, as production does, the oldest band is uncovered on every seed at the lean point and the L13 knee, at the floor and at 2.0 (`a7_bond_scope`, 2026-11-08); the sweep reads that band. EUP-3 supplies the purse and the failure-domain reference in §6.5 of the rebase record. The floor sweep still needs its criteria before it runs. Falsifier: the sweep names that floor and the four readings (participation, coverage under the failure-domain arm, A1 onset, free-ride and outsourcing return).
  - Owner: EUP-5 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §1)
  - Target: pre-genesis

- **Whether a complete-tree support role must see a hole the 2-of-3 misses.** The support PR settles the tree through `settle_pair`: three counted draws, Served at two passes, 11 Missed epochs to slash (`ARCHIVAL_SUPPORT_DRAW.md` §3). At a per-draw failure rate of 0.25 the chance of a slash in one window is about `10^{-7}` (§4). Whether that is enough is open. Triggered after EUP-4. Falsifier: the question is ruled, and any new rate is written before the scenario that measures it.
  - Owner: [`ARCHIVAL_SUPPORT_DRAW.md`](design/ARCHIVAL_SUPPORT_DRAW.md)
  - Target: pre-genesis

- **Replace the gate-7 locked-supply figures in [`ECONOMY_EXPLAINED.md`](ECONOMY_EXPLAINED.md) from EUP-4's run.** Gate 7 reads the byte fold since 2026-12-03 ([`STAKER_ARCHIVAL_SIM.md`](design/STAKER_ARCHIVAL_SIM.md), *Gate 7 on the byte fold — results*): the lean arm locks 1 034 388 coins at year 10, against the section's 117 and ~3,546. The section stays under its DRIFT banner (since 2026-10-02) until the assessment run produces its figures, and they are replaced then, not patched before.
  - Owner: EUP-4 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)); the row is [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §4, Appendix A2
  - Target: pre-genesis

- **Re-derive the readings of the escalation doc's §12.13–§12.14 on the assessment run.** Both sections are dated runs on the flat `0.1 SKL` fee (`c0e5704b4`, `235c2b841`), and neither arm of today's `--stage2` reproduces them: on the production fee the late-chain tail fails A1, and the baseline's onset at 10 % is y31 flat / y34 best against their y24 / y28. Their readings (the three eras, the onset band, the lever table, and what §12.14's ruling rests on) are re-derived from EUP-4's run. Until then no live sentence cites them as the current state (ESR-9).
  - Owner: EUP-4 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)); the sections are [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.13–§12.14
  - Target: pre-genesis

- **Re-derive the component constants on the corrected sim.** Burn base and cap, pool share, staker share and decay, the release rails and `tx_volume_baseline` are "Resolved" by the April sweep (`DESIGN_CONCEPTS.md` §11), which ran on the flat 0.10 SKL fee and the deleted stake-ratio term (umbrella finding E). They are inherited values with open derivations. The parameter sweep (ESR-16), run on the production fee after ESR-15 and ESR-10 and graded at EUP-4, re-derives them; their values do not change until then. The ESF is the ruled design curve and is excluded. Ruled 2026-10-24.
  - Owner: EUP-5 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)); the instrument is ESR-16 ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §2)
  - Target: pre-genesis

- **The template's fill compares the gross coinbase, and a miner is paid net.** `Fill::admit` (`shekyl-block-template` `fill.rs`) lists a body past the median when its fee covers the penalty on the whole coinbase: the reward before the staker split and the fees before the burn. Its header leaves that to the fee design. A miner keeps only its legs of both (`EmissionSplit`'s miner leg, `BurnSplit::miner_fee_income`). The whole-economy table measured a miner's-net arm beside the production rule on every economy (2026-11-21). The two part wherever the zone binds, because under the miner's net the median does not grow past it. **On the baseline that is the inherited zone at `w_ref` 3 000.** There the miner's net rests at 338 KB against the gross rule's 1 041 KB, carries 22 of 50, pays no penalty from y10, and charges 7.1 times the gross rule's fee per byte at y30. The chain writes 0.200 GB a day at y30 against the gross rule's 0.453, 44 % of the bytes, so less than half the demand is carried. Miner income is 0.83 of the gross rule's at y20 and 1.38 at y60. In every other baseline zone the two rules carry honest demand alike: the median and the GB a day at y30, the archive at y135, miner income and the year-one Standard fee agree within 1.5 %. Only the tail-era reward over the 95th-percentile block's fees parts, higher under the miner's net at `w_ref′` 13 235 by up to 10.5 % in the inherited zone and 2.5 % in the re-derived. **Growth makes the zone bind everywhere at `w_ref` 3 000.** Under sustained growth the gross rule's median reaches 164 565 to 168 138 KB at y30, and the miner's net rests at 338 KB in the inherited zone, 1 346 in the re-derived, 1 927 at N = 90 and 3 195 at N = 150, writing 0.200 to 1.900 GB a day against about 85.6. At `w_ref′` it rests 2 to 8 % lower. **A boom and a stuffer move it too.** In boom-bust at `w_ref` 3 000 the honest archive at y135 is 66 to 71 % smaller under the miner's net in the inherited zone, 36 to 37 % in the re-derived and 12 to 14 % at N = 90 (N = 150 alike). In the re-derived zone at `w_ref` 3 000 the stuffer's median is 1 346 KB against 1 606 on the baseline and 1 361 against 4 785 in boom-bust. A miner that patches its template to its own net therefore caps the median wherever the zone binds, and growth makes it bind in every zone at `w_ref` 3 000; the fee design rules which comparison the default template makes. Falsify by: `fill.rs`'s header citing that ruling in place of "a question for the fee design".
  - Owner: EUP-5 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)); the measurement is [`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md) §5.37.1 (WE-7)
  - Target: pre-genesis

- **The hashrate floor on emission is parked until the existing economics series is finished.** Below a threshold difficulty `D*` the block reward would scale with difficulty, so a quiet launch or a spike earns no more per hash than broad mining (Rick, 2026-11-19). Nothing is built and no `HF-` identifier is minted. Named blocker: EUP-4 prep, EUP-4 and the J, G, F and I rulings; then Rick reopens the note, and its §9 sets the order. Falsify by: Rick's ruling on the note's shape and §5's open questions, recorded in the note.
  - Owner: `HF-` — [`HASHRATE_FLOOR_EMISSION.md`](design/HASHRATE_FLOOR_EMISSION.md)
  - Target: pre-genesis (trigger: EUP-4 and the J, G, F and I rulings are done)

- **Archival bond sizing is unruled; it comes after alpha.14 (reopened 2026-12-16; after alpha.14, Rick 2026-12-26).** Alpha.14 ships the 0.75 SKL market bond and the 100 SKL tree bond as they are on `dev`. The per-shard bond is a flat 0.75 SKL, mapped from the staking sim's dimensionless `bond_rate*` and never set against what the chain pays stakers: early a seat repays it in weeks, late the purse supports a few holders a shard (Rick, 2026-11-22). ABS-D1 fixes the complete-tree guard at 100 SKL. Its build is tracked in the alpha.14 staking plan. The market bond remains open. The sampling correction and model inputs in §9 precede the sweep. Challenge cost is computed, and market personas check the serving prediction after the cut. Falsify by: Rick's ruling on the bond's shape, recorded in the note, and its build merged.
  - Owner: `ABS-` — [`ARCHIVAL_BOND_SIZING.md`](design/ARCHIVAL_BOND_SIZING.md)
  - Target: pre-genesis (a release after alpha.14)

- **`--secret-draw-production` runs the shipped count rule only.** The mode is EUP-5 H's instrument (the challenge doctrine), and it reads `archival_params()`. A `--set` is accepted in `--stage2` alone, and there the count-rule fields (the catch-up share, the horizon floor, the cap multiple and the section multiple) are refused as having no reader. Before H runs, the mode takes the run's `ArchivalParams`, so H's cells are overrides on the baseline like every other sweep. Falsifier: `--secret-draw-production --set archival.count_cap_multiple=4` prints a count table that differs from the default run's.
  - Owner: EUP-5 ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md)); the mode is `rust/shekyl-economics-sim/src/secret_draw_production.rs`
  - Target: pre-genesis

- **Re-derive the escalation knee band, then the shipped knee.** ESR-6 moved the band's low anchor (the baseline's closed shards at 10 y) from 523,841 to 229,864: under the production fill rule the baseline carries 22 of its 50 transactions a block for eighteen years. The knee is not re-pinned to that, since the all-Standard demand it rests on moves again at ESR-10 (rung mix) and in the reading pass. On the design's emission curve (ESF 22 per block, 2026-10-04) the band's high, the largest final count, fell to 2,079,614, and the shipped knee, 2,250,000, is OUT-OF-BAND. It is held, not re-pinned (2026-10-04): a band swept now would be derived from the capacity the inherited zone and `w_ref` allow rather than from demand, and with the asymptote at the floor the escalation is flat, so the knee changes nothing in consensus. Until ESR-10 `stage2::an_out_of_band_knee_is_held_only_while_the_escalation_is_flat` prints the band and the knee's standing on every run, fails if the shipped knee leaves `KNEE_BAND[1]`, and fails if the asymptote leaves the floor over an out-of-band knee. The in-band requirement fails hard again at ESR-10. Waits on ESR-10 and the reading pass. Falsifier: the shipped knee equals the band's middle under the fee arm the reading pass settles on.
  - Owner: the GF-7 ceremony ([`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §11.4) pins it; the re-derivation is the sim lane's (`SCC-Q2`)
  - Target: pre-genesis

- **Move `shekyl-p-transport` onto `shekyl-socks`.** The handshake there already requires `Isolation::Principal` or `Isolation::Persona`, offers a persona only username/password, and fails closed if the proxy selects anything else. What remains is ureq's `socks` 0.3.4 connector, which is that crate's HTTP client. Falsify by `shekyl-p-transport` dialing through `shekyl_socks::connect` with `Isolation::Persona` and no longer enabling ureq's `socks-proxy`.
  - Owner: [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md)
  - Target: pre-genesis

- **Measure the anonymity hop on the floor, and split the node-local term.** One Tor stem (`bd4392985`) took 658 ms in transit, under the 1 625 ms assumption, and 1.36 s from `Including transaction` to pool add, about eleven times the modal Pi 4 verification cell (124.5 ms, `verify_cost.rs`, still the pre-`PL-D3` millis). Under-estimating the hop fluffs stems early (D-5). The distribution is that same shape. Each sample records input count, tree depth and bytes, so it maps to a `SPEC_VERIFY_COST` cell, and splits the node-local interval into verify and pool admission. If verify alone is near 1.3 s for the modal shape, the owed floor re-measurement is the input that re-derives the anonymity embargo. If the time is the pool write, the embargo inputs stay and aarch64 admission latency is the finding. Not #909. The rerun's command sequence is [`D5_TOR_STEM_RUNBOOK.md`](benchmarks/D5_TOR_STEM_RUNBOOK.md). Falsify by the owner doc naming which of the two the distribution showed.
  - Owner: [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md) D-5
  - Target: pre-genesis

- **Run the D5 thread-budget legs once the conditions are pinned.** The ledger prints before the p2p loop. The conditions (D5, 2026-09-30) are the smallest worker count, blocking cap and executor count that meet each leg's duty, summed against four cores on the floor device with the miner off. The floors now on the ledger (transport and daemon-RPC 2/1, Tor-control 1/1) are unmeasured. The pin is the draft of those conditions, and it comes before any leg. Falsify by one record per leg, each naming its count and the ledger line it was read from.
  - Owner: [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md) D5
  - Target: pre-genesis

- **Measure a proxied clearnet dial and replace the borrowed Tor dial clock.** `clearnet-socks` reaches a clearnet peer through SOCKS. `dial_one` arms the Tor dial clock (120 s) on that path, the worst measured SOCKS path, because the three clearnet legs had no proxy and a Tor-exit dial is 3–6 s. The owed leg is the floor through a local Tor SOCKS port to a clearnet seed, n=100. A too-long deadline costs only the dialer, so the borrow holds until that leg. Falsify by that distribution recorded and the proxied clock equal to 2× its p99, rounded up. Reopen if that p99 exceeds 60 s.
  - Owner: [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md) D9
  - Target: pre-genesis

- **A stalled in-flight write after a local close holds the fd.** #909's `Hub::record` discards the queued tail on a caused close, so a banned or refused peer no longer holds our connection task through *queued* frames. It does not bound the frame the writer already popped: `write_all` on that frame blocks the task (and the fd) for as long as the peer refuses to read, and `overfull` trips only on queue growth, not on a stalled tail (`capped-stream/src/copy.rs`). The bound is the shape ruled out of #909 in favour of discard (this box, 2026-09-29): an `AfterChannel` stall deadline (the variant exists in `cause.rs`, nothing arms one) derived like the other transport deadlines. Those other deadlines are written by `transport_spans`. The samples are LV-3 (`LV3_CONNECTION_OBJECT.md`, 2026-10-03): a span on the Rust writer loop, both connectors, no threshold. Not a C++ arm on the connection writer. The samples are how the deadline is derived. They do not release the fd, and this row stays open until it is. Falsify by those samples, and by a test in which a peer stops reading after a local close and the connection task and its fd are released within an `AfterChannel` deadline taken from that distribution.
  - Owner: [`P2P_TRANSPORT_LAYER.md`](design/P2P_TRANSPORT_LAYER.md)
  - Target: pre-genesis

- **The NNhfs rekey ratchet's forward secrecy, and responder-side network binding, are unmodelled.** The PWD-T1 model (#1025) stops at `Split` and the first length-and-body record. `into_directions` gives each `Direction` its own copy of `ck` (`shekyl-noise/src/direction.rs`). That rekey chain has no query. The extension adds a claim whose phase leaks one direction's state at epoch `j` and whose query is the secrecy of epoch `j − 1`'s records, flipped by an edit that rekeys from the initial `ck` instead of the chain. It also records responder-side network binding as a stated non-property: the responder completes message 2 on its own network id without confirmation from the initiator, so a responder on B and an initiator on A can leave the responder done while the initiator fails. The binding query in the current model is the initiator's. #1025, the library and the claim table this extends, merged 2026-10-11, so nothing blocks it. Falsify by a `rekey` claim in `docs/formal/proverif/nnhfs/run.py` whose leak-at-`j` query is pinned holding and whose edit is pinned failing, and a `responder_binding` row pinned as the non-property.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) (PWD-T1), with [`docs/formal/proverif/README.md`](formal/proverif/README.md)
  - Target: pre-genesis

- **`shekyl-peerlist` still depends on `shekyl-relay-privacy`, for `ConnectionId` alone.** The RNG half of F4 (Rick 2026-10-09) landed 2026-10-12: `RelayRng`, `bounded_uniform`, `bernoulli` and `SplitMix64` are `shekyl-draw-rng`, `shekyl-relay-privacy` keeps no `rng` module or re-export, and `SplitMix64` compiles only under `cfg(any(test, feature = "splitmix"))`. The row's falsifier did not go green with it: the peer lists also key sessions by `shekyl_relay_privacy::ConnectionId` (`peerlist.rs`, `partition.rs`, `outcome.rs`, and the `lib.rs` re-export), a type the stem map defines. What remains is placing `ConnectionId` below both crates (rule 118) and dropping the edge. `shekyl-transport-layer`'s edge is not this row's: it reads `DerivationMs` and the measured transits, which are relay-timing facts. Falsify by: `rg -n shekyl-relay-privacy rust/shekyl-peerlist/Cargo.toml` returns nothing and the crate's tests still run. Reopen the RNG half if a crate adds the relay-privacy dependency to reach a draw primitive again.
  - Owner: [`P2P_3_SLICE_1_PEERLIST_BRIEF.md`](design/P2P_3_SLICE_1_PEERLIST_BRIEF.md) §16.1 (the substrate row that took the dependency)
  - Target: pre-genesis

- **C2-R2 Q9 is reopened: is a consensus fee floor wanted?** Q9 (RULED 2026-09-06: no consensus fee floor) was reopened by the design owner on 2026-10-02, on a ground outside its two written reopeners: the ratified analysis held that miner self-dealing is "priced twice", and neither price reaches the miner. The block-weight penalty is zero up to the effective median, and the storage bond is carried by the archivers who hold the bytes; since `SHT-Q2` those bytes close shards whatever fee they paid, so a miner can grow the archival corpus from its own blocks at no cost. The other cost in that analysis stands and constrains any answer: a reward-indexed floor in consensus makes transaction validity depend on the fee climate. The analysis's third, that the zero-fee archival families rely on the `kept_by_block` exemption, no longer holds: those carrier families are gone (the Slice C bundle redesign; CEN-M11 deleted), and the Rust pool has no such exemption (`DRS_E5_POOL_ALT_PRUNE.md` `E5-Q1`) and no reorg retention (CEN-K10 deleted, 2026-10-17). No mechanism is chosen and the code is unchanged. **Owed:** a miner-stuffer adversary in `shekyl-economics-sim`, run with the floor unenforced (zero fee, bounded only by the weight penalty) and enforced, so the current system is measured before a rule is designed; then the ruling, taken with the fee-floor basis (FL-R13). **Falsifier:** `--stage2` prints a stuffer row at zero fee beside the fee-path one.
  - Owner: [`FEE_LADDER_DERIVATION.md`](design/FEE_LADDER_DERIVATION.md) FL-R13, with the record at [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) §5 Q9
  - Target: pre-genesis

- **Bond sizing vs per-shard reward: does a working escalation band exist under the current fixed-per-shard bond, and under a reward-proportional one?** Run to 60 y, the shipped staker budget fails A1 in every constant-traffic world at 10 % (onset y18–24) and no flow clears the settled case — share of burn tops out +11 % over the band, the whole perpetual tail funds 0.35 M shards at 10 % against a corpus that keeps growing (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.14). **Ruled 2026-10-01 (design owner):** no flow funds a bond that is a fixed amount per shard, held forever, on a corpus that grows forever; the burden model is the thing to question. If the bond is the slash deterrent (`cartel.rs`: `free_epochs × reward` vs `bond_at_risk + friction`; TJ-4 couples the `(m, n)` re-pin to `BOND_FLOOR`), a bond proportional to expected reward makes A1's ratio `≈ 1/rate` at every age and traffic with no escalation; a fixed `0.75 SKL`/3 MB is justified only by a second, separately priced job (admission, anti-sybil). Under the current bond, "archivers on a dead chain" is honestly **no** and the Foundation `CompleteTree` is the posture by design — to be stated as such, with scenario 9 the backstop case, not a FAIL. **Owed:** the sim pass that holds A1 fixed and swaps the burden's principal — fixed-per-shard vs `k × expected reward per shard` — reporting whether a band exists under each; and the bond-floor ruling that names the bond's job(s). **Falsifier:** `--stage2` prints an A1 row with a reward-proportional principal beside the fixed one; or `ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md` §10.4's Round-2 derivation sizes `BOND_FLOOR` against the cartel inequality and names the second job or its absence.
  - Owner: [`ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md`](design/ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md) §10.4 (TJ-4), with [`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`](design/ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md) §12.14 *Ruling* as the measurement home
  - Target: pre-genesis

- **Gate 4/5 budget sizing: paid whole-shard challenge egress at a low SKL price outruns the archival budget (F34's funding finding).** Every calibrated cell that breaches has holding cost 2.9–29× the whole archival budget (`STAKER_ARCHIVAL_SIM.md` §L19i): paid egress (AWS-rate reads, three whole-shard reads per pair per epoch), years 5–10, SKL ≤ $0.01. No partition or price shape fixes a network that cannot pay its archivers, so this stands independent of `SHT-Q2`. The analysis is done: §L19h/§L19i give the break-even budget per era, and the fiat budget per epoch for the fee era. **Blocker: a design decision, the design owner's and Rick's.** Either re-size or re-shape the archival budget, or make challenges cheaper, since the three whole-shard reads per pair per epoch are what drive paid egress. The shard lane builds whichever is ruled.
  - Owner: [`STAKER_ARCHIVAL_SIM.md`](design/STAKER_ARCHIVAL_SIM.md) §L19i
  - Target: pre-genesis

- **Gate 4/5 participation floor: one Pi 4 sustains challenge reads for up to 18,229 drawable pairs per settlement epoch (`U1b` reading B, 2026-10-03).** Measured with one read in flight on the floor device carrying reader and server, so it is a floor on capacity; the list bound (4,096 pairs) is 22.5 % of it, and the remainder is what is left for organic and band-2 reads, which have no rate in the tree (`ARCHIVAL_SHARD_T_DERIVATION.md` §10.8, archived). An input to the participation floor beside the funding finding above, not a bound on `W`. Measured before `SF-D8`'s 2026-10-04 amendment, under which `P` digests the shard it serves. On the single-pass serve path that adds 43 ms of CPU per response on the floor device, 0.3 % of `U1b`'s median read, measured over loopback with a warm cache (`docs/benchmarks/sfd8_serve_cost_floor_device_20261005.md`, run 3; the two-read path it replaced added 78 ms); reading B was not re-run on the new path.
  - Owner: [`STAKER_ARCHIVAL_SIM.md`](design/STAKER_ARCHIVAL_SIM.md) §L19i
  - Target: pre-genesis

- **`a_dialing_node_hands_its_tip_to_the_peer_it_dials` mined one block more than asked on a CI runner.** The first height check failed (`regtest_e2e_sync.rs:221`, "A mined 20 blocks on genesis": left 22, right 21, so `MINED + 1` came out one high) in the Ubuntu 24.04 job at #1372's head `af44244379` ([attempt 1](https://github.com/Shekyl-Foundation/shekyl-core/actions/runs/43653058850/job/132627605047)); the re-run of that job passed, as did three local runs. Look first at the test's opening loop, which reads a `mine.syncing` refusal of `dev_block_generate` as "no block mined" and asks again: a refusal returned after its block was made mines one extra. The harness's transport does not resend (its only retry is on the digest-authenticated path, and the regtest listener is unauthenticated).
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q2 step 8 (the opening the loop waits out)
  - Target: pre-genesis

- **The sync owner's relay is RD's, sent from the owner until RD's relay entry exists.** `Command::Relay` names a block the model relays (a block that connected as the new tip while the node is not `Behind`, however it arrived; `P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q2 step 7), and the owner encodes it as 2008, compact, and sends it to every established session but its supplier through `relay::fan_out`. When RD's relay entry lands, the owner's send moves behind it and this row closes. *Falsifier:* `rg -n 'fn relay' rust/shekyl-chain-sync-runtime/src/owner.rs` still calling `relay::fan_out` once RD's relay entry exists.
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q10 (CS, with RD's relay entry)
  - Target: pre-genesis

- **Derive `HEADERS_PER_PROOF_JOB` from the floor device's hash time.** The cap on a header proof job (256, `shekyl-chain-sync` `model.rs`) is an `Assumption` (Rick, 2026-12-20, shekyl-dev #65): about 85 s at 1.33 s of CPU per header (`HASH_CPU_NANOS`, `shekyl-daemon-rpc`) on the floor device's 4 permits. It sets how long a new node waits for its first verified headers and HA-R8's worst wait for a cache place. Named blocker: a floor-device reading of a header proof job's wall time under the node's own hasher, taken on a chain long enough to fill one (past height 320). Falsify by: the constant's doc citing that reading and the value derived from it, still dividing the 2,048-block seed epoch.
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q2 step 3
  - Target: pre-genesis

- **A relocate remembers its missing parent at height zero.** When the entry answers `Unlinked`, `Sync::locate` (`rust/shekyl-chain-sync/src/runs/mod.rs`) asks the supplier for headers from the missing parent and remembers that request's point as `(height, hash)`. The parent is in neither `T` nor the local tip, so its height is not known and the point is written with `BlockHeight::ZERO`: an in-band stand-in (rule 43). `place_parent` (`runs/headers.rs`) then answers zero for a reply whose first header names that parent, and the reply's headers are judged from height one. It was found beside the three stand-ins #1991 removed (Rick, 2026-12-23, ruling E.7) and is not a local change: the point's height is a plain `BlockHeight` in `HeaderRequest::points`, read by the locator, by `place_parent` and by the continuation, so making it optional changes each of those and needs a ruling on what a reply at an unplaced parent is (today's other unplaced parent closes the session, `HeadersFormFault::ParentUnplaced`). Named blocker: that ruling. Falsify by: `rg -n 'unwrap_or\(BlockHeight::ZERO\)' rust/shekyl-chain-sync/src/runs/mod.rs` finding nothing in `locate`, and a test in which a reply above a parent of unknown height is not judged at height one.
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q2 step 7 (the relocate after an unlinked body)
  - Target: pre-genesis

- **The store-backed harness never serves the proof paths a tampered `tx_list` reply.** The wallet binds each served transaction to the txid it asked for by recomputing the identity from the served skeleton (`bind_served`, `shekyl-engine-core/src/engine/block_fetch.rs`, called from `proofs_chain_facts.rs`); the substitution refusal is unit-tested (`block_fetch_tests.rs`, `a_valid_body_under_the_requested_label_is_refused`), and the store-backed below-horizon test (`shekyl-chain-ingest/src/rpc_store_facts_tests/below_horizon.rs`) tampers only the block-fetch replies, while its proof fetch is the honest one. *Falsifier:* that test serving a tampered `tx_list` reply for the pruned spend, and the proof fetch refusing it by the binding.
  - Owner: [`ARCHIVAL_SHARD_COUNT_CUTOVER.md`](design/ARCHIVAL_SHARD_COUNT_CUTOVER.md) §F
  - Target: pre-genesis

- **State the rule for a peer-exchange address type this node does not recognise.** The union is closed (`ADDR_IPV4`, `ADDR_IPV6`, `ADDR_TOR` in `shekyl-levin` `payload/address.rs`) and freezes at genesis. A future network's address type belongs to that network's connector, so an unrecognised type needs a stated rule before then. Not decided in the transport-layer round.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md)
  - Target: pre-genesis

- **`claim.rs:157` logs per-epoch `AlreadyClaimed` skips at `debug`, which correlates a persona against the public bond record.**
  - Owner: [`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §5.3
  - Target: pre-genesis

- **The principal's lag at signing time is not measured.** The wallet now refreshes on the cadence driver's sync leg, on each new tip (`ENGINE_CADENCE_DRIVER.md` §3 leg 7), and §6.7.2 owes the distribution of lag that cadence leaves when a challenge is signed.
  - Owner: [`WALLET_SIDE_STORE.md`](design/WALLET_SIDE_STORE.md) §6.7.2
  - Target: pre-genesis

- **A wallet of many small outputs cannot pay more than its largest `MAX_INPUTS` outputs cover; it has no automatic consolidation.** Since 2026-11-22 such a send is refused at selection as `-29123 TOO_MANY_INPUTS`, naming the count and the cap (`V3_WALLET_DECISION_LOG.md`, 2026-11-22), and the user's remedy is to send part of the balance to themselves first. Every solo miner and staker holds such a wallet. The round: the wallet consolidates for the user. It decides how many transactions the cap forces, when they are sent, and what a burst of merging transactions in one window discloses. It reads the cap from the constant, so the derived cap (`CEN_I4_INPUT_CAP_DERIVATION.md`, ruled) changes how many transactions, never the design. Falsify by a wallet that pays an amount its outputs cover but `MAX_INPUTS` of them do not, without the user consolidating by hand, with the privacy cost stated in the design.
  - Owner: [`PHASE_2A_SEND_PATH.md`](design/PHASE_2A_SEND_PATH.md) (input selection; the ruling is `V3_WALLET_DECISION_LOG.md`, 2026-11-22)
  - Target: pre-genesis

- **A transaction's age when first seen tells an observer how fast the sender's device proves (found 2026-11-28).** Every wallet anchors at `tip − REF_ANCHOR_AGE` (6) when it starts building ([`CURVE_TREE_CLIENT.md`](design/CURVE_TREE_CLIENT.md) §5.1), so the reference age is uniform on the wire. But the transaction leaves after its proofs are made, so its age when first seen is 6 plus its proving time in blocks. Its input count and depth are on the transaction, so an observer who times first sight against the reference height reads the sender's proving speed: a device-class fingerprint, under commitment 2. BD-Q3's "the first send carries reference age 6" ([`ARCHIVAL_BOND_POST_DELAY.md`](design/ARCHIVAL_BOND_POST_DELAY.md)) holds only while proving takes under a block. Today's largest spend, 8 inputs at depth 24, signs in 173 s on a Pi 4, more than one 120 s block (an ARM reading, 2026-11-28, not the floor device). At CEN-I4's derived cap the largest spends are 22 inputs on a shallow tree and 18 at depth 14, and their proving time on the floor device is the measurement this needs first. Falsify by: those two floor measurements, and a ruling that states how the send path equalizes the age at broadcast or accepts it with its cost stated.
  - Owner: [`PHASE_2A_SEND_PATH.md`](design/PHASE_2A_SEND_PATH.md) (the send path; the uniformity it qualifies is [`CURVE_TREE_CLIENT.md`](design/CURVE_TREE_CLIENT.md) §5.1, and the bond post's case is BD-Q3)
  - Target: pre-genesis

- **The validator's remaining `unreachable!` arms: one structural, two type-carried.** Nine sites were read on #852's branch at its scenario-driver commit (E6 slice 6 review, 2026-09-24; the branch SHA first written here died in a rebase — the era of record is #852's merge into `dev`, and the falsifier below re-reads the tree at any era). Four were SI-7-deferred — a store invariant defending a validator panic — and were converted in the slice to `Corrupt::HoleBelowTip`, the halting class (`rules/mod.rs::recorded`, `pow.rs` D3's seed read, `timestamps.rs` C3's two window reads). One is compiler-proven (`difficulty.rs` `const ONE`, evaluated at build). One is priced-out by parameters with the analysis written at the site (`miner.rs::priced`). **Three remain, and none is remote-reachable today:** (1) *structural* — `timestamps.rs` C2 reads `cx.mtp_window: Option<_>` whose `None` is legal only at genesis and panics on the illegal pair; the fix is the type (a non-optional window above genesis, or a genesis-shaped context — the `connecting.is_zero()` early return is half the split); (2) *local-construction* — `timestamps.rs` `MtpWindow::is_above_median`'s FTL/width arms (the candidate is its own clock; C3 built the window at most eleven wide); (3) *local-construction* — `difficulty.rs` D4's `lwma1_next` `Count | Window | Overflow` arms (a monotone N+1 window past N; the walk refused a decrease before the fold). (2) and (3) would be carried by a `BoundedWindow` type; nothing external reaches either arm. The standard is `miner.rs:477`'s: a `unreachable!` in the validator is a panic a peer can trigger unless the argument is the type or the compiler. Falsify by `rg -n 'unreachable!' rust/shekyl-chain-rules/src --glob '!*tests*' --glob '!harness*'` returning only const-eval and type-carried sites.
  - Owner: [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) §8
  - Target: pre-genesis

- **Measure the market pull latency for a fresh shard, now that no operator can incrementally add one.** The immutable-bond ruling leaves new-shard coverage **market-pulled**, with the Foundation complete-tree floor as backstop — so a newly frozen shard is covered when some operator next rotates or bonds, never by an existing persona adding it. This is the one place the ruling has a measurable open question rather than a settled answer: **one `shekyl-economics-sim` row** measuring how long a fresh shard waits for market coverage under the rotation-only path, against the floor that is meant to make the wait survivable. Named in [`design/PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §5.3.3. Note the ruling claims **no** credit against TJ-7 (sybil-per-shard), which is orthogonal and separately owned. Falsify by the sim carrying a fresh-shard pull-latency measurement with a stated backstop comparison.
  - Owner: [`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §5.3.3
  - Target: pre-genesis
  - Owner: [`STAKER_ARCHIVAL_SIM.md`](design/STAKER_ARCHIVAL_SIM.md) — the sim that would carry the row; the measurement is a sim row, not a lane's side task


- **Count-versus-height: Phase 2g — retype the daemon-store and archival surface under the gate that already holds it at 167.** Wire table and inland/wire convention are in [`HEIGHT_SEMANTICS.md`](design/HEIGHT_SEMANTICS.md) §3; Phases 2a–2f RULED there (wallet side; no numeric change; wire/FFI stay `u64` per C1). Phase 2g (§3.5, ruled 2026-10-01 as its own slice from [`DRS_E4_ARCHIVAL_WRITER.md`](completed/DRS_E4_ARCHIVAL_WRITER.md) `ARW-Q16`, three one-apart defects as evidence): `SettlementSchedule`, `storage_ids_through`, the chain-rules archival module and the store's archival reads/writes carry heights **and counts** as bare `u64` against C2/C7. The gate landed first — `scripts/ci/check_inland_height_u64.py`, exact-hit grandfather over five crates, ceiling that only lowers — so the work is a burn-down: retype each site as `BlockHeight` / `ChainCount` / `BlockCount`, add the one named `ChainCount` bridge for *the count of a chain whose tip is `h`* with its C9 pin, delete the record, lower the ceiling. Remainders: stamp-clock COUNT→ORDINAL conversion is optional-not-owed; `get_version` `target_height` wire `0` retired at `CORE_RPC_VERSION` 3.40 (`get_info` still uses the C++ convention). Falsify Phase 2g's open state by `scripts/ci/inland_height_u64_grandfather.txt` holding no records; falsify the stamp remainder by a production stamp compared as a count against an ordinal from a different clock.
  - Owner: [`HEIGHT_SEMANTICS.md`](design/HEIGHT_SEMANTICS.md)
  - Target: pre-genesis
  - Owner: [`HEIGHT_SEMANTICS.md`](design/HEIGHT_SEMANTICS.md) §3 — the wire table and the inland/wire convention; it outlives each phase's PR

- **Twelve crates meet the feature-governance trigger ungoverned** (declare a Cargo feature another workspace crate enables, directly or by forwarding) and sit in the exact-hit, shrink-only grandfather list of [`scripts/ci/check_test_only_features.py`](../scripts/ci/check_test_only_features.py), whose docstring owns the detail; two are normal-edge test-feature findings that go first (`shekyl-p-serve`'s `test-signer`, `shekyl-pow-randomx`'s `test-internals`). (`shekyl-crypto-pq` joined governance with `CF-1b`, `CHAIN_FORGE.md`, its `test-utils` and `seeded-rng` TEST_ONLY rows.) (`shekyl-curve-tree` joined governance 2026-11-02, #1261, when a second crate enabled its `test-tamper`.) Falsify by the gate reporting `trigger met and grandfathered (shrink-only): 0`.
  - Target: pre-genesis

- **`PL-D4` — a proper hash-commitment mechanism for the leaf's 4th scalar, succeeding the `PL-D3` Pedersen commitment.** A hash over the leaf field chosen on measured gates and published cryptanalysis, with generated parameters, pinned vectors, a registry row and one shared Rust implementation; it makes the leaf commitment binding beyond discrete log and is what a post-quantum-sound membership leg would prove over ([`design/FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md) §6.5). Ruled 2026-09-14: designed with the V4 lattice-only transition (itself gated on lattice threshold signatures or mature isogeny signatures such as PRISM) as one leaf-format cutover; until then `PL-D3a`'s record beside the point is the post-quantum ownership record for every v3 output. CMV-F10 asks whether the proof can move separately. The target remains V4. See the [curve margin round](design/CURVE_MARGIN_ROUND.md).
  - Target: V4

- **CEN-A7's per-block transaction-count bound is `10^6` (`shekyl_wire::READ_LEN_CAP`), a parser length cap with no derivation.** The C++ `2^28` (`CRYPTONOTE_MAX_TX_PER_BLOCK`) went with the C++ tree; `shekyl-levin/src/ingress.rs` still names it in a comment. A knowingly-reproduced deviation in the DRS §7.6 three-field form — *reproduced:* a structural bound on one field, not derived; *why:* parity first, and no real block approaches either; *correct:* one constant with a derivation record (a count bound derived from the block-weight limit, or ruled unbounded-below-weight), typed as a count rather than a bare integer so a bytes/count misreading is a compile error. Owner: the wire-format port ([`BLOCK_TX_WIRE_FORMAT_PORT.md`](design/BLOCK_TX_WIRE_FORMAT_PORT.md)), where A6/A7's wire-side invariant register also lands. Falsifier: one constant with a derivation record, or the divergence ruled. Found at [`CHAIN_RULES_SLICE_1.md`](completed/CHAIN_RULES_SLICE_1.md) F2; migrates into the E2 repair-backlog query when minted.
  - Target: pre-genesis


- **The replay's burn oracle has three non-zero witnesses in 2 408 heights; nobody chose that distribution.** CEN-F17's burn (E6 slice 7 wave B, 2026-09-29) is compared against the C++'s `block_burn` at every captured height and matches, but the six captured chains burn at exactly three heights (`limit-full` one, `median-full` two — the fee-bearing spends the near-full bodies carry); the other 2 405 are zero against zero. The burn is an operand CEN-F16's split and CEN-G12's accumulator both read, so a leg this thin is the `DoubleSpend` shape again (`CHAIN_RULES_SLICE_7.md` §3.7): the oracle applies, it passes, and the subject population was whatever the shape captures happened to carry. The scenario driver can mine burn-bearing blocks now (`fixture::paying_fee`, the store's `connect_chain_burning`), so a captured chain whose fee volume, supply ratio and frozen-segment count each move the burn across `compute_fee_burn`'s arms costs one capture. Falsify by a vector under `shekyl-chain-ingest/tests/vectors/` whose trace carries a non-zero `burned` at a stated fraction of its heights (tens, not three) with the zero-fee arm, the percentage arm and the escalated arm each witnessed, named in `CAPTURED_SHAPES`.
  - Target: pre-genesis
  - Owner: [`DRS_E2_REPLAY_DRIVER.md`](design/DRS_E2_REPLAY_DRIVER.md) §3.10 (the mutation/reorg corpus family)


- **Split `archival_reorg_depth_blocks`: one setting doing two jobs (rule 05).** The key is the **pass-anchor depth** (how far back a requester anchors so an admitted pass survives any legal reorg; `pass_anchor.rs` `PASS_ANCHOR_DEPTH_BLOCKS`; requirement `≥ reorg cap + L`) — the job it was tuned for — *and* the **reorg cap** `D_max` (`PDM-Q11`, `CEN-E2`; `shekyl_chain_rules::D_MAX` / `RuleSet::reorg_cap` **inherit** it; a detectability boundary on Q11's own requirement). Owed: **`SO-D12`** (Rick, 2026-11-13: the lane working this code; Slice C's serve-credit admission, which held it before, was deleted by #1327) — derives the depth's own value from pass admission's requirement (it may equal 720; it is not the same number), gives it its own key and home, and lands the assertion `PASS_ANCHOR_DEPTH_BLOCKS ≥ reorg_cap` on the production pair (const) and at arm on every nettype (the `SEB > D_MAX` shape) — a fakechain with a shortened cap needs a check that its pair is valid, not a depth that tracks the cap. Until then the inheritance is recorded as inheritance (the key's comment, `reorg.rs`, `DRS_E1_SPRUNE.md` SPR-6). Surfaced by the S-PRUNE review (PR #861, 2026-09-25; SPR-Q1 resolved by this split). Falsify by: `git grep -n 'from_raw(ARCHIVAL_REORG_DEPTH_BLOCKS)' rust/` returning both `D_MAX` and `PASS_ANCHOR_DEPTH_BLOCKS` — two constants still inheriting one key — or a levered regtest that arms a cap with no `depth ≥ cap` check firing.
  - Owner: `SO-D12` — [`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md) §16; pass admission's requirement is [`ARCHIVAL_SHARD_FETCH.md`](design/ARCHIVAL_SHARD_FETCH.md) SF-D8
  - Target: pre-genesis

- **Shard partition: production `W` (archival bytes per shard; `SHT-Q2` RULED 2026-09-29, re-keying `PDM-Q6` item 5's `T`) has one const-asserted home — `shekyl_types::SHARD_LENGTH`, generated from `consensus_constants.json`'s `archival_shard_length_bytes` — and the retention prune reads `⌊C/W⌋` off `block_info.cumulative_archival_len` and the `txs_archival_len` rows (built with the `SHT-Q2` build); the verifier reads the same cell (`shekyl_chain_rules::closed_shards_before` = `shard_of` the parent's `cumulative_archival_len`; `shard_close_height` searches it — E4 commit 4, on the merge of `SHT-Q2`'s build); the leaf partition's tie is LANDED (#780) — not an interim assert: one home in `shekyl_fcmp::tree` (`SEGMENT_LAYER_J`, `leaves_per_segment`), consensus-side `SEGMENT_LEAF_COUNT == leaves_per_segment()` compile-time in `shekyl-archival-retention`'s production lib, red-checked by `segment_leaf_count = 26030` (alignment-preserving, so it clears the chunk assert) failing at that pin — and lives until E4 / S-ARCH deletes the freeze (wallet lane; the CT-1 row closed with #780's dedup).** Re-keyed 2026-09-18 from #775's leaf-unit row (`PDM-Q-F33`), and again 2026-09-29 from `T` to `W` (`SHT-Q2`). Falsify by a second home for a production `W` — a literal in any shipped crate beside the authority — or shipped Rust deriving a shard boundary from anything but the cumulative archival-length cell, the length rows and `W`. The spike/sim model constants are out of scope by design; the staking sim no longer holds the retired `T = 200` (its composition axis was deleted 2026-11-08, last at `40f98fc44`). *Falsifier history:* the original "a production `T` in `consensus_constants.json` is red" was inherited from `SHARD_BYTES`'s not-a-tune rule, and `SHARD_BYTES` was retired as consensus 2026-09-23 — the inheritance lapsed, not merely the wording (S-PRUNE SPR-10, 2026-09-25/26). The 2026-09-25 falsifier's "a byte length in particular" named exactly what `SHT-Q2` then ruled in: it fired by ruling, not by defect. The reason of record for `W`'s home is the JSON's discriminator (`DRS_E3_CURVE_WRITER.md` §3.9): a value goes in iff a schedule, a network or an operator could legitimately name it differently, which an archival policy unit can and a proof-system arity cannot.
  - Owner: [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](design/ARCHIVAL_PRUNED_DAEMON_MODE.md) Q6 item 5 (the partition), F33 (dispositions i–iii)
  - Target: pre-genesis

- **Operator visibility of serving attacks and slash risk.** The design's answer to a sustained flood against a persona's onion is that the operator sees it and has months to respond (the failure window needs 11 missed epochs of the last 13 observed). That holds only if the data and a warning exist, and neither does. The data is the RPC lane's and the presentation the GUI lane's; [`82-failure-mode-ux`](../.cursor/rules/82-failure-mode-ux.mdc) applies. **Data**, local only, never published, and no request contents (`shekyl-p-serve` logs no requests and that stands): (1) *onion load* — the persona onion's proof-of-work suggested effort and its history, the INTRODUCE2 rate, rendezvous circuits built, intro-queue drops, read from the wallet's Tor (a `MetricsPort` bound to localhost, or the control port); (2) *serving outcomes* — `shekyl-p-serve`'s counters (served, 400, 404, 503, lookup failures, sign and late-sign failures) as rates over time; (3) *slash distance, per pair* — observed epochs, misses in the current failure window against `m` ("8 of 11 misses; slash at 11"), and the NonObservation count, derived from chain settlement rows, which the wallet can read. **Warnings**, thresholds owned by the lane: sustained non-zero proof-of-work effort on the persona's onion; a serve failure rate above a set level; any pair within N misses of `m`. Each warning says what to do: add capacity, move, or release. **Falsify by** a pair reaching `m` misses with no warning raised beforehand. **Carrier:** the RPC lane's next archival-status endpoint, then the GUI staking view. Blocked on: the settlement rows item (3) reads have no production writer yet ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) §2, §11); items (1) and (2) are not blocked.
  - Target: pre-genesis
  - Owner: [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) §17 (the flood wargame rests on it); built by the RPC lane, then the GUI lane

- **`PRINCIPAL_STAKE_LIFECYCLE.md` §4a PR-row table: the dated UPDATE / Corrected chains accrete instead of resolving; PR-P4's row is the extreme case.** Hygiene, owner the PSL lane — explicitly *not* the `PDM` propagation sweep (#795 left the chains under its charge). Each row leads with its current status per rule 194 §3, but the load-bearing corrections buried mid-chain (the "dangerous direction" note on `bond_spend_pk`) deserve a current-tense sentence in the row body, with the chain contracted to the ruling dates that still govern. [Owning doc](design/PRINCIPAL_STAKE_LIFECYCLE.md).
  - Target: pre-genesis

- **The leaf-era archival data-scope schema (sets A/B/C, "B + C") survives outside its owner after `PDM-Q6` re-keyed `V3_STAKER_ARCHIVAL.md` §*Archival data scope* and its two declared consumers (`PUBLIC_NARRATIVE_FAQ.md`, `FOUNDATION_ARCHIVAL_DISCLOSURE.md`; #797).** Remaining sites at the 2026-09-19 census: `FOUNDATION_GENESIS_IDENTITY_SET.md:111` (retired to `completed/` 2026-12-09 and reduced to the rejection record, so that line is gone and the site is no longer living), `DAEMON_REDB_STORE.md:2362`, `ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md:584`, `ARCHIVAL_RETENTION_PROOF_8C_FEASIBILITY.md:66-169`, `ARCHIVAL_CORPUS_FOSSIL_SWEEP.md:94` (`STAKER_ARCHIVAL_SIM.md` is sealed and stays). Owner the `PDM` lane, which owns the good / skeleton / shard vocabulary: re-key each living site or mark it line-locally superseded. [Owning doc](design/ARCHIVAL_PRUNED_DAEMON_MODE.md).
  - Target: pre-genesis

- **The archiver's serving store needs a retention rule for a departed shard, and an enforcing site.** How long `P` keeps a shard after it leaves the bond record — by slash erasure (one shard, bond continues) or by a whole-bond `Release` — and what enforces it. *(As written: "after a `HoldingsUpdate` drop or a bond release"; the voluntary drop is REJECTED 2026-09-20 and the rule's remaining causes are the two above — `PRINCIPAL_STAKE_LIFECYCLE.md` §5.3.2 row 5.)* Owner: [`ARCHIVAL_SERVING_ROUTE.md`](design/ARCHIVAL_SERVING_ROUTE.md) for the **rule**; the **enforcing site and its test** are [WALLET_SIDE_STORE.md](design/WALLET_SIDE_STORE.md) `WSS-Q8` — in `P`'s serving store, a separate file owned by the `StakeEngine` (§6.1), **not** `rust/shekyl-curve-tree/src/store/`. **The rule has a builder, and it is landed:** `EngineServeSetPinner` releases a pin only after the shard has been absent from the bond record at **two consecutive epoch opens** (`EPOCHS_BEFORE_PIN_RELEASE = 2`, `rust/shekyl-engine-core/src/engine/stake_engine/departure_ledger.rs:82`; the argument is on `DepartureLedger::observe`, `:202`). The gate moved out of `serve_set_source.rs` into its own module with the two evidence hazards it guards — a sync gap and a rollback under the daemon's sticky `synchronized` flag — since both are statements about the *observer's* timeline rather than about the chain (PR #792). It covers the recovery-fetch consumer — `SF-D10` draws uniformly over the epoch's drawable snapshot and `SO-D8` Q3 §7.4 keeps `D` unfiltered at tip, so *"a dropped pair stays in `D` for `E`"* (`ARCHIVAL_CHALLENGE_MECHANISM.md:197-203`), and the pair stops being drawable before release. It names **no underived operand** (`W₂` is deliberately not an input; rule-21 reopening criterion if `W₂` ever reaches one epoch) and sits far deeper than `ARCHIVAL_REORG_DEPTH_BLOCKS`. `P`'s store **erases on this gate and nothing earlier** — `StoreShardProvider` has no serve-set notion and answers for any present bytes, which is what keeps the obligation met while the pair is still drawable ([WALLET_SIDE_STORE.md](design/WALLET_SIDE_STORE.md) §6.2.6). **Discharged when** the serving route carries the rule and `P`'s store has a test for the serving reader's answer past the horizon. Ruling: [`V3_WALLET_DECISION_LOG.md`](V3_WALLET_DECISION_LOG.md) (2026-09-17, two stores); re-keyed off the leaf-era *"path-assembly serving purpose"* by `PDM-Q6`.
  - Owner: [`ARCHIVAL_SERVING_ROUTE.md`](design/ARCHIVAL_SERVING_ROUTE.md) — the rule; the enforcing site is `WSS-Q8`
  - Target: pre-genesis


- **`CEN-L8`'s settlement clause has no production caller; census home is already the slash pass.** DRS-P0f slice 3 (2026-09-02) failed CEN-L8 closed to UNREVIEWED: `set_archival_settlement` has **no production caller**. **SUPERSEDED 2026-09-12:** "census row names the wrong hook" — `CONSENSUS_RULE_CENSUS.md` CEN-L8 already homes settlement in the slash scheduler's per-epoch pass (`SO-D7`); the production caller is ruled-blocked on `SO-D8`, not missing-from-the-row. Remaining (SO-D8 Slice C, authorized 2026-10-04; [`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md`](design/ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md) §8.0): the R-B admission rows in `shekyl-chain-rules` — deadline (`h < h_incl ≤ h + CHALLENGE_RESPONSE_BLOCKS`, the constant's **first code reader**; `SO-D8a`), membership against `assignment(h)`, dedup `(P,s,E,h)` exact-get (`SO-D8b`), witness authentication, `SO-D9` (i) — plus writer + gather (`SO-D8c`) and the `SO-D8d` `SI-` row land on the Rust apply/slash path, then `DRS-P0f` re-reviews. Digest is regression-only until then. Owner: [`CONSENSUS_STORE_RECONCILIATION.md`](design/CONSENSUS_STORE_RECONCILIATION.md) §5.4.1. **UPDATE 2026-10-08 (`SO-D10e`):** `set_archival_settlement` is deleted; the writer that lands is the Rust slash pass's, over `settlement_select::settle_pair` ([`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md) §14, `SO-D10`), and the C++ table keeps only its revert and prune until `DEL-008`.
  - Target: pre-genesis (event-driven: SO-D8 Slice C wires the writer, then DRS-P0f)
- **A prunable-weight discount for archival bytes in transactions — what is left of the fee-and-weight round.** The round was filed for three items. Two are dissolved by the serve-credit bundle, which is not a transaction and sits outside the fee median and the penalty curve (`ARCHIVAL_SERVE_CREDIT_SPEC.md` `SCS-P21`, 2026-10-11): unpaid inclusion of zero-fee carriers, and the cap raise for a block's records. What remains is the discount: a transaction's prunable archival bytes count toward its weight in full, and at maturity those bytes set the long-term median every fee is priced against. Whether they should weigh less is undecided, and it no longer has serve-credit inclusion as its reason. Blocked on: an economics-sim run of the fee ladder and median with archival-heavy transactions at maturity. Falsify by that run showing fees and the median behave acceptably at full weight; then close this row as won't-fix.
  - Target: pre-genesis
  - Owner: [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md) §13.5

- **A stopped persona's exit has no readiness view (`release_readiness`, frozen §2 surface) — blocker: a wire ruling.** Since SV-Q5 (2026-12-10) `unstake` stops the persona and sends nothing; the wallet sends the exit itself once CEN-J16 admits it ([`ENGINE_CADENCE_DRIVER.md`](design/ENGINE_CADENCE_DRIVER.md) leg 6). The premise this row was written on, that `unstake`'s refusal carried the readiness operands (`-29517 data.detail`, now retired), is refuted: nothing on the wire says when a stopped persona's exit will be sent until it is sealed and shows in `staking_info.in_flight`. The old blocker, persona addressing, no longer holds by itself: `unstake` resolves its persona engine-side with no parameters, and a readiness view could too. What remains is the view's wire shape, which is the maintainer's to rule (rule 83). Falsify by `rg 'release_readiness|exit_due' docs/api/wallet_rpc.yaml` returning a SPECIFIED method or field. [`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §2, [`SINGLE_STAKE_ENTRY.md`](design/SINGLE_STAKE_ENTRY.md) SV-Q5.
  - Owner: [`SINGLE_STAKE_ENTRY.md`](design/SINGLE_STAKE_ENTRY.md)
  - Target: pre-genesis

- **The single-stake walk's tail has no test yet: unstake, the cooldown, the Release, the drain — blocker: two production epochs of the alpha.13 testnet chain.** Ruled 2026-12-14 ([`SINGLE_STAKE_ENTRY.md`](design/SINGLE_STAKE_ENTRY.md) §5): it runs on the alpha.13 testnet, where block producers read the persona and it serves, so the CEN-J16 cooldown runs from a served epoch. The run checks that the wallet posts the Release itself, never before the cooldown's end and within one dispatch tick after it, then that the exit keys are drained back to the wallet and `collect_unstaked` answers that nothing is left, through `shekyl-wallet-rpc` and the desktop wallet. A stake that serves the new chain's first epoch is released from block 20 000, about 28 days after genesis. Falsify by §5's tail bullet giving the run's Release height beside the cooldown's end, (L+2)·SEB.
  - Owner: [`SINGLE_STAKE_ENTRY.md`](design/SINGLE_STAKE_ENTRY.md)
  - Target: pre-genesis (due: before alpha.14)


- **`LmdbHashKey::from_bytes` / `Key::compare` still `expect` on redb's fixed-width promise.** The `Tagged<V>` retrofit that folds that expect is the named landing; RTN-7's `From<BlockHash>` / `From<TxHash>` on `Hash32` is the signature it lands against ([`completed/RTN_7_WIRE_HASH_TYPES.md`](completed/RTN_7_WIRE_HASH_TYPES.md) §2). Falsify by `rg 'Tagged<' docs/ rust/` returning a row that names this expect. Owner: [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) (`shekyl-chain-store`, the DRS lane).
  - Target: pre-genesis

- **Collected-total earmark warning (§12.3 carve UX, ruled 2026-09-04 with the carve countersign).** The terminal sweep's total is per-`P` predictable (collateral public via the record delta, rewards derivable via §18.10), so an outgoing principal transfer whose amount falls within the cover-draw range of a collected total *this wallet itself built* re-exposes exactly the off-chain amount-match channel the carve concedes. Owed: a **context-bearing warning** at the send surface — rule 82 shape: say *why* (the figure is a per-`P` fingerprint), proceed on acknowledgment. **Warning, never an armed refusal**: a user may deliberately disclose their own amount (they could as easily post it); the duty is to the *unaware* user who earmarks the lump without knowing. Owner: [`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §12.3.
  - Target: pre-genesis

- **§12.3 carve UNMEASURED bound — rule-21 measurement obligation with a named expected resolution.** The carve's third bound (the cover draw's range blurring the amount-match against the population of predictable per-`P` totals) is recorded as assumed, not established. The measurement that would settle it: draw range against the spacing of realizable per-`P` totals, **reward component included** (it de-clusters what collateral tiers cluster). **Expected resolution is NOT this measurement**: the dust-tolerant retirement gate — letting retirement proceed over a sub-floor residual instead of pinning the pool to exact zero — would retire the total-shaped sweep's necessity and this bound with it. The measurement happens **only if that gate does not ship pre-genesis**; whoever closes the retirement-gate question inherits this row (that decision's owner is the trigger, not a calendar). Owner: [`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §12.3.
  - Target: pre-genesis

- **Release-asset manifest signing owed before the first non-RC release tag (added 2026-08-14, SA-6 CBOM close; CORRECTED 2026-08-15 — a wiring task, not an open decision).**
  - Target: pre-genesis


- **GENESIS ADDRESS FORMAT: PQ signing anchor decision (address v2) — [`design/WALLET_MESSAGE_SIGNING.md`](./design/WALLET_MESSAGE_SIGNING.md)** CMV-Q4 reopened layout finality on 2026-12-30. SLH-DSA-192s stands. See the [curve margin round](design/CURVE_MARGIN_ROUND.md).
  - Target: pre-genesis

- **TJ-1 (was CRITICAL) — leaf-index beacon MITIGATED 2026-08-24 (`PC-D3`); still closes by TJ-B deleting the vin-carried opening.** [`ARCHIVAL_RESPONSE_FORMAT.md`](design/ARCHIVAL_RESPONSE_FORMAT.md)
  - Target: pre-genesis

- **TJ-2 — `CHALLENGE_RESPONSE_BLOCKS` is PINNED (2026-08-15); the freeze item is discharged, one dependent fix remains.**
  - Target: pre-genesis

- **TJ-3/TJ-4 (HIGH, `(m, n)` re-pin inputs)** (added 2026-07-29, §10.3–§10.4).
  - Target: pre-genesis

- **TJ-7 (HIGH, sweep input) — sybil-per-shard has NO uniqueness constraint, and the cartel attack is DILUTION not multiplication.**
  - Target: pre-genesis

- **TJ-8 (briefing constraint on the Round-2 re-pin) — do NOT credit the witness-binding MAC against the window.**
  - Target: pre-genesis

- **TJ-5 (MEDIUM, fix-in-place)** (added 2026-07-29, §10.5–§10.6).
  - Target: pre-genesis

- **TJ price premise — NOT codeable, tracked here with its falsifiers as reopen triggers (added 2026-07-29, `design/ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md` §5.3).**
  - Target: pre-genesis

- **Superseded-section cross-reference sweep (docs hygiene, split out by the batching rule — added 2026-07-28).**
  - Target: pre-genesis

- **Live-pin index, independent of doc status (process-structural — added 2026-07-28, from the reopen-(d) Round-0 review).**
  - Target: pre-genesis

- **Daemon chain store (`DRS-*`) — gap-close pass landed in design.** SoT: [`docs/design/DAEMON_REDB_STORE.md`](./design/DAEMON_REDB_STORE.md)
  - Target: pre-genesis

- **DRS-BENCH — resource/privacy/IBD/pop suite (not throughput).** File
  - Target: pre-genesis

- **DRS-D3c — root-and-frontier parity, daemon vs wallet.** **Re-scoped 2026-09-19** by `WSS-Q1`(b) ([`WALLET_SIDE_STORE.md`](design/WALLET_SIDE_STORE.md) §10, §12): the wallet's proving state is **not a leaf store**, so this is no longer a cross-store leaf/position KAT — the subject is parity between the wallet's frontier at `F` and DRS-E3's `curve_tree_*`. It lands with the proving-state increment. Original leaf/position framing (superseded by the re-scope): daemon vs wallet LeafStore, same fixture chain, output index *N* → identical tree position and 128-byte leaf encoding, encodings single-sourced, stores deliberately separate.
  - Target: pre-genesis

- **Round-2 stressnet re-pin of the failure-window `m`/`n` — must be JOINT with reopen (d)** — sliding-window m-of-n is built (`failure_window.rs`; pin [`ARCHIVAL_FAILURE_CONFIRMATION_PIN.md`](completed/ARCHIVAL_FAILURE_CONFIRMATION_PIN.md)); numerics remain Round-1 provisional. Cannot be sized against honest miss alone: gate-4 grace and `m`/`n` are one surface (`slash_prob(q, m, n)`), and pinning for false-slash alone invalidates reopen (d) (`ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.6). Falsify by the re-pin recording both false-slash and reopen-(d) inputs, not only an honest-failure CDF.
  - Target: pre-genesis

- **`sweep_all` — deleted in WI-RPC-2b, no Shekyl-native surface; decide whether a sweep primitive returns.**
  - Target: pre-genesis

- **Forfeited-claim record does not survive a wallet restart.** The cadence driver's evaluate-and-forfeit (`ENGINE_CADENCE_DRIVER.md` §4) raises `ClaimForfeited` as a session-lifetime alarm; nothing re-detects the forfeit after a restart, so it is the `AlarmLifetime::LatchedRederived` reopening criterion's named third-class candidate — durable acknowledgment state the channel deliberately does not have yet.
  - Target: pre-genesis


- **A signed stake that comes back after a power loss is sent at its due.** The stake lifecycle's owner sends a record only on the commit of the save that marks it sent, and that save needs a confirmed write (`STAKE_LIFECYCLE.md` `SLO-4`), so on storage that never confirms a save nothing is sent. A claim, drain or exit read back from disk is held to its end date and not offered again (`STAKE_LIFECYCLE_TABLES.md` §6.3). A signed post whose own save was unconfirmed is undone to its plan and the stake stays open; if a power loss then brings the signed post back, the next open sends it at its due as it sends any signed post. The 2026-11-19 ruling (a returned seal is sent on the user's decision, never a driver's) was made for the dispatch driver, where an unconfirmed seal gave the stake up. Whether it asks more of the owner than this is not decided.
  - Owner: [`STAKE_LIFECYCLE.md`](design/STAKE_LIFECYCLE.md) (`SLO-4`)
  - Target: pre-genesis

- **The claim's value gate rests on the fee floor following the block reward (ruled 2026-11-28).** A claim is made when its reward exceeds its own fee at the current rate (`ENGINE_CADENCE_DRIVER.md` §4); the fixed hold is deleted. That fee stays a small share of the reward only while the floor is reward-proportional, `F = R·C·w_ref/M²`. The floor's decoupling from the reward is ruled in direction and open in derivation (`ECONOMY_UMBRELLA_PLAN.md` §3.2 item 4, FL-R13's round). When the decoupled basis is chosen, the claim rule is re-checked against it: the claim's fee as a share of a late-chain staker's per-epoch reward, and how often the window floor forfeits. Falsify by: the decoupled-basis ruling, stating the claim rule's re-check and its result.
  - Owner: [`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §1 — EUP-5 G (FL-R13's round)
  - Target: pre-genesis

- **Enumerate the greenfield pending set: items whose only callers are tests** (`cargo clippy -p <crate>` vs `--all-targets`).
  - Target: pre-genesis

- **The GF-7 dispersal tripwire has no harness on the owner's send path.** The grader is kept (`shekyl-staking-sim` `--gf7-seal`; [`ARCHIVAL_BOND_WI4_MEASUREMENT.md`](design/ARCHIVAL_BOND_WI4_MEASUREMENT.md) §19.10.3), and nothing in the tree writes the receipts it grades: every staking send is the stake lifecycle owner's ([`STAKE_LIFECYCLE.md`](design/STAKE_LIFECYCLE.md) `SLO-3`), and the owner's bond post reports to no observer (`BondPostDispatched` has no emitter). A harness there is a design round of its own: §19.8's geometry was the dispatch driver's. *Falsifier:* a run of the production bond post on the owner's path writes a receipts artifact that `--gf7-seal` grades.
  - Owner: `GF-7` — [`ARCHIVAL_BOND_WI4_MEASUREMENT.md`](design/ARCHIVAL_BOND_WI4_MEASUREMENT.md) §19.10.3
  - Target: pre-genesis

- **GF-7 `stake` change-co-presence residual — shipped with a warning, not closed.** The `stake` funding carries the principal's change beside the persona's output, the shape `stake_in` had (`SINGLE_STAKE_ENTRY.md` §3.4). Falsify by a `stake` funding with no change output, or a ruling that it keeps one.
  - Owner: `GF-7` — [`ARCHIVAL_FIREWALL_GATE6.md`](design/ARCHIVAL_FIREWALL_GATE6.md)
  - Target: pre-genesis

- **Staking stops with the wallet on macOS and Windows: nothing reopens a staking wallet there after a reboot or a wallet-server crash, and the staking service that replaces it is not built.** On Linux the per-user unit `shekyl-wallet-rpc@<network>` opens the wallet its account names at every start (SWR-Q1, SWR-Q2; Rick, 2026-12-13). macOS and Windows have no per-user start yet, so a closed wallet's scan, serving, bond post, claims and exit stop there until a person opens it (SWR-F1…SWR-F4). The ruling shipped Linux alone for alpha.13, and staking on every platform is a goal of the alpha.14 cut (Rick, 2026-12-16). On Windows the server's owner-only listener and the CLI's dial of it are built (`rpc-pipe`, `wallet-rpc-pipe`); the task and the agent were held (STS-Q2; Rick, 2026-12-23) and are superseded: the staking service replaces the wallet as staker in alpha.14 (STS-Q1, ruled 2026-12-23), and until it is built staking on macOS and Windows stops with the wallet. What a user is told is answered for the service by STS-Q8. Falsify on each platform by a persona's serving, claims and release going on with every wallet closed, and again after the machine restarts.
  - Owner: `STS-Q` — [`STAKING_SERVICE.md`](design/STAKING_SERVICE.md)
  - Target: pre-genesis (due: before the alpha.14 cut)

- **Wallet RPC and CLI history name a returned stake** (Rick, 2026-12-25). The history row carries the send's key set, and a send signed by a stake's exit keys reads as `STAKE_RETURNED`: one row of what arrived, with the fee beside it, the word the graphical wallet shows. When core has it, the graphical wallet drops its own copy of the history projection (`shekyl-gui-wallet` `src-tauri/src/transfer_history.rs`) and uses core's, so the console and the graphical wallet cannot disagree.
  - Owner: `STS-Q` — [`STAKING_SERVICE.md`](design/STAKING_SERVICE.md) §8, slice 7
  - Target: pre-genesis

- **A release output's record binds the exit keys' anchor once the release pays the exit keys.** A release pays the persona's own base today (`construct_vouts_to_base`), so OKC-Q1 slice 2 binds the persona destination's anchor in its records (ruled 2026-12-26). Whichever of the registered exit outputs build (REO-D4) and OKC-Q1 slice 2 lands second makes each release output's record bind the exit keys' anchor (`derive_exit_claim_public_keys`, `PQ_OUTPUT_KEY_CUSTODY.md` §12.4). Falsify by a release on `dev` whose outputs pay the exit keys and whose records bind their anchor.
  - Owner: `REO-` — [`REGISTERED_EXIT_OUTPUTS.md`](design/REGISTERED_EXIT_OUTPUTS.md) §3
  - Target: pre-genesis

- **A join that registered other outputs raises an alarm the person sees (STS-F26).** The wallet detects such a join at each sighting and at every open, logs it at warn with the slot, and sends no release for it (`REGISTERED_EXIT_OUTPUTS.md` REO-D4, #2097); the person is not yet told. The next PR builds the alarm condition, its wallet RPC view and the GUI half, before the alpha.14 cut (Rick, 2026-12-28). The condition does not clear by itself: the record is permanent, so it stays until the person acknowledges it or the bond is gone. Its text says the bond will pay keys this wallet does not hold and the machine that posted it is not to be trusted. Its name is `ExitRegistration` (Rick, 2026-12-28); the grammar lane confirms its wire keyword. Falsify by a wallet RPC reply on `dev` that names the slot of such a join.
  - Owner: `REO-` — [`REGISTERED_EXIT_OUTPUTS.md`](design/REGISTERED_EXIT_OUTPUTS.md) REO-D4
  - Target: pre-genesis
- **The open derives the expected exit-outputs hashes only for the slots the sighting watch covers.** `ExpectedExitOutputs::derive` runs over every slot of the probe-id cache, which is filled once per slot and never pruned, so the open's cost grows with every slot the wallet has ever watched: 7.9 ms a slot on a Pi 4, 261 ms at 33 slots (`REGISTERED_EXIT_OUTPUTS.md` REO-D4, #2097). Derive the hashes only for the slots the sighting watch covers, and state what bounds that set. To do after the open PRs land (Rick, 2026-12-28). Falsify by an open whose derived set is the watch's, with its bound stated in the design.
  - Owner: `REO-` — [`REGISTERED_EXIT_OUTPUTS.md`](design/REGISTERED_EXIT_OUTPUTS.md) REO-D4
  - Target: pre-genesis

- **Workspace-wide `deny_unknown_fields` on the remaining wallet-RPC params structs — the F-1 out-of-scope half.**
  - Target: pre-genesis

- **Wallet thin-market entry disclosure — the §13.2 re-disposition's build item.**
  - Target: pre-genesis

- **Solo address registry: decide (a registration tx type is genesis-only)**
  - Target: pre-genesis

- **Release verify: record-floor belt (the `ReinstateRecordFloorBroken` twin)**
  - Target: pre-genesis

- **Reinstatement's shape is not fixed.** SL-D13 fixes the post (two outputs), the claim and the release (two spends, two outputs each), and consensus refuses any other count. A reinstatement is unchanged: its spend and output counts are whatever its builder chose, so one reinstatement can differ from another by shape (Rick, 2026-12-18: "add one open row naming it, rather than an unmarked gap"). Falsify by: a ruling fixing the reinstatement's shape, or one recording that it needs none.
  - Owner: the archival consensus lane — [`MARKET_STAKE_ENTRY.md`](design/MARKET_STAKE_ENTRY.md) (SL-D13, fixed shapes)
  - Target: pre-genesis

- **Daemon Axum: onion-as-remote-RPC docs + operator story** (added 2026-07-10, epee HTTP listener deletion).
  - Target: pre-genesis

- **Windows: a low-integrity process running as the user can read an exported seed file.** `create_owner_only_file` sets no no-read-up label (WP-D8, reopened 2026-10-09). Blocked on a ruling and on a Windows run that observes the low-integrity read refused.
  - Owner: [`WINDOWS_WALLET_SUPPORT.md`](design/WINDOWS_WALLET_SUPPORT.md) WP-D8
  - Target: pre-genesis





- **Phase 4c: no way to abandon an unconfirmed submitted transaction, so a never-mined tx can wedge `rescan`**
  - Target: pre-genesis

- **Phase 4b: build concurrency permit stays 1 — raising it is a rule-21 reopen gated on anonymized segment fetch.**
  - Target: pre-genesis

- **Block-height representation unification at the WI-2 anchoring seam** (surfaced 2026-07-11, WI-2 orchestrator review).
  - Target: pre-genesis

- **External cryptographic review of the `FcmpMembershipOnly` soundness [`completed/FCMP_MEMBERSHIP_ONLY.md`](./completed/FCMP_MEMBERSHIP_ONLY.md)**
  - Target: pre-genesis

- **Emission leg: verify reward→identity binding is structural, not [`design/ARCHIVAL_FIREWALL_GATE6.md`](./design/ARCHIVAL_FIREWALL_GATE6.md)**
  - Target: pre-genesis

- **Corpus-freeze guards: align `address_derivation_freeze` error message [`rust/shekyl-crypto-pq/src/archival_p_freeze.rs`](../rust/shekyl-crypto-pq/src/archival_p_freeze.rs)**
  - Target: pre-genesis

- **Block-height-only `unlock_time`: native `Timelock`, a pruned-safe context-free ingestion validator, and daemon-side enforcement (flagged 2026-06-23, `feat/scan-refresh-wire-migration`).**
  - Target: pre-genesis

- **Repo-wide `RingCT`/`rct`/`RCT` → `CT` semantic sweep — a Shekyl tx is simply a confidential transaction (flagged 2026-06-22).**
  - Target: pre-genesis

- **Store-backed / pruned-tree path assembly (CT-3 pre-flight F5, [`docs/completed/CT3_SYNC.md`](./completed/CT3_SYNC.md)**
  - Target: pre-genesis

- **`get_curve_tree_leaves` daemon endpoint + KAT (CT-3 R1-Q1 deferral [`docs/completed/CT3_SYNC.md`](./completed/CT3_SYNC.md)**
  - Target: pre-genesis

- **Rollback-adjacent frozen-`R_k` recheck on plain resume (CT-3c C1 disposition, 2026-06-12).**
  - Target: pre-genesis

- **Full all-segment frozen-`R_k` recheck (CT-3c bounded-check deferral, 2026-06-12).**
  - Target: pre-genesis

- **Watchdog probe bytes — the durability axis REOPENED by A19 (alpha.11 bug hunt) and built (#1362): the bytes are saved on the send record at dispatch. The auto-versus-confirm axis stays CLOSED: after a restart a resend is the user's (`tx_resend`), never the watchdog's; it reopens only on a ruling that a cross-restart re-offer is privacy-neutral (provably the same daemon the bytes went to).**
  - Owner: the submit lifecycle — [`DAEMON_SUBMIT_VERDICT.md`](design/DAEMON_SUBMIT_VERDICT.md) §5.3
  - Target: pre-genesis

- **The embargo follows the transaction's shape, derived once with the lane wait (`POOL_OWNER_ROUND.md` `RV-Q1`, A6; ruled 2026-11-29), and alpha.14 waits for it (Rick, 2026-12-15: alpha.13 ships the budget change without it).** Every embargo timer is priced at the 1-input genesis shape. Each hop prices its embargo from the transaction's inputs and depth, from `shekyl-relay-privacy`'s per-shape verification table, and the floor's verification term takes the wait in the owner's relayed lane at design load. Under `OW-R7` the pool's proof workers draw permits from the one processor budget below the chain's classes, the relayed lane at `PoolRelayed`, so that wait is the worst of the pool timings `OW-R7` measures on the floor device: a pool batch while a block is being formed, and while the miner runs. Everything derived from the embargo moves with it: the wallet's failed-send wait (2,411 s today) first. One derivation from one floor-device session. Named blocker: those timings are taken on the built budget (`OWNERSHIP_ROUND.md` `OW-R7`, the structural lane's build).
  - Owner: `RV-` — [`POOL_OWNER_ROUND.md`](design/POOL_OWNER_ROUND.md) §5e
  - Target: pre-genesis (due: before the alpha.14 cut; blocks that cut until done)

- **CT-2 Tier B reconstruct-root KATs (staked / non-coinbase maturity [`docs/completed/CT2_ROUND1_CLOSEOUT.md`](./completed/CT2_ROUND1_CLOSEOUT.md)**
  - Target: pre-genesis

- **CT-5 real-tree FCMP++ verify — deeper-tree + pin validation (depth-2 case [`docs/completed/DEPTH3_CURVE_TREE_CUTOVER.md`](completed/DEPTH3_CURVE_TREE_CUTOVER.md)**
  - Target: pre-genesis

- **Output-class numbering-equivalence re-verification (CT-5c X3 standing [`docs/completed/CT5C_ASSEMBLER_CUTOVER.md`](./completed/CT5C_ASSEMBLER_CUTOVER.md)**
  - Target: pre-genesis

- **CT-5d reselect: content-changing re-anchor (lock-transplant), tracked [`docs/completed/CT5D_REANCHOR.md`](./completed/CT5D_REANCHOR.md)**
  - Target: pre-genesis

- **CT-5d background opportunistic re-anchor + the eager reorg mark, tracked [`docs/completed/CT5D_REANCHOR.md`](./completed/CT5D_REANCHOR.md)**
  - Target: pre-genesis

- **CT-5d broadcast-but-unmined reference orphan, tracked 2026-06-18.** A send-path money-loss hazard; pre-genesis.
  - Target: pre-genesis

- **CT-5d re-confirm UX: handle accessor + `(fee, change)` delta on `ContentChanged`, tracked 2026-06-18.**
  - Target: pre-genesis

- **CT-5d: retire the vestigial `SnapshotId` / `SnapshotInvalidated` submit path, tracked 2026-06-18.**
  - Target: pre-genesis

- **Full-segment freeze + prune-retention KAT at production `j=2` leaf count [`docs/completed/CT1_ROUND1_CLOSEOUT.md`](./completed/CT1_ROUND1_CLOSEOUT.md)**
  - Target: pre-genesis

- **Wallet-local `O.x → position` match index (`CurveTreeClient` §4.3 scan [`docs/design/CURVE_TREE_CLIENT.md`](./design/CURVE_TREE_CLIENT.md)**
  - Target: pre-genesis

- **Anonymized (Tor/I2P) routing for non-forward segment fetch (CT Round 0 [`docs/design/CURVE_TREE_CLIENT.md`](./design/CURVE_TREE_CLIENT.md)**
  - Target: pre-genesis

- **Gate-6 synchronized-exit wargame round (swan-2/W8, 2026-06-11).** A black [`design/F1_TA3_TA7_LIFETIME_WINDOW.md`](./design/F1_TA3_TA7_LIFETIME_WINDOW.md)
  - Target: pre-genesis

- **Foundation treasury diversification — floor capacity must not be pro-cyclical (swan-2/W4, 2026-06-11; re-scoped swan-3/W12–W13; re-anchored swan-4).**
  - Target: pre-genesis

- **Re-derive genesis-sealed redundancy params against the integer backend (+1 deep-tail margin) before seal (tail-margin finding, 2026-06-13).**
  - Target: pre-genesis

- **Funding-seam entry-standoff: consensus surface, wallet conformance, and the [`15-deletion-and-debt.mdc`](../.cursor/rules/15-deletion-and-debt.mdc)**
  - Target: pre-genesis

- **Wallet bond-funding/standoff call site (tracks the `shekyl-standoff` importable surface; 2026-06-16).**
  - Target: pre-genesis

- **`shekyl-stats` `Z_ALPHA_1E6` provenance vs. the `enc_label` test's sensitivity need (separate question; 2026-06-16).**
  - Target: pre-genesis

- **Emission-path micro-efficiency cluster — address with C-1 wiring / the schema round (post-build tuning).**
  - Target: pre-genesis

- **Staker-archival settings are FROZEN; the remaining work is the operator experience, not [`docs/STAKER_OPERATOR_GUIDE.md`](STAKER_OPERATOR_GUIDE.md)**
  - Target: pre-genesis

- **Wallet-side archival bond-post construction (design + JoinMarket, PR 0-2a [`docs/design/ARCHIVAL_BOND_CONSTRUCTION.md`](design/ARCHIVAL_BOND_CONSTRUCTION.md)**
  - Target: pre-genesis

- **StakeEngine Model D wiring — deferred work + rule-21 reopens (PR 2c-2a, [`ARCHIVAL_BOND_SP_R0_PLAN.md`](design/ARCHIVAL_BOND_SP_R0_PLAN.md)**
  - Target: pre-genesis

- **Archival bond request path — deferred items (PR 2c-2b, landed inert 2026-06-19).**
  - Target: pre-genesis

- **Genesis ceremony tooling: `generate-genesis-address` CLI (2026-06-11 derivation-freeze closeout).**
  - Target: pre-genesis

- **Stage 1 trait-extraction chain — closeout audit (2026-05-29, [`V3_ENGINE_TRAIT_BOUNDARIES.md`](./V3_ENGINE_TRAIT_BOUNDARIES.md)**
  - Target: pre-genesis

- **Refresh bandwidth tradeoff under α — round-trip-bound block [`docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md`](./completed/STAGE_1_PR_4_REFRESH_ENGINE.md)**
  - Target: pre-genesis

- **F11-S Windows-midrange-PC measurement revisit at stressnet [`docs/design/STAGE_1_PR_4_REFRESH_ENGINE.md`](./completed/STAGE_1_PR_4_REFRESH_ENGINE.md)**
  - Target: pre-genesis

- **Stage 1 PR 3 engine-property test re-location (trigger: the unified `KeyEngine` / `LedgerEngine` / `DaemonEngine` `pub(crate) → pub` visibility-promotion bundle per `STAGE_1_PR_3_KEY_ENGINE.md` §7.7; pre-RC1).**
  - Target: pre-genesis

- **`RecoveredWalletOutput.key_image`: promote to `Option<KeyImage>`.**
  - Target: pre-genesis

- **The `KeyEngine` and `EconomicsEngine` bench pairs have no captured baseline: the capture script lists none of the three.** `engine_trait_bench_key_account_public_address`, `engine_trait_bench_economics_base_emission_at` and `engine_trait_bench_economics_parameters_snapshot` are registered `[[bench]]` pairs in `shekyl-engine-core`, but `scripts/bench/capture_rust_baseline.sh`'s `BENCHES` names none of them, so no CI capture has recorded their figures ([`PERFORMANCE_BASELINE.md`](PERFORMANCE_BASELINE.md), the three bench sections). Falsify by: the three in `BENCHES` and their captured figures in `PERFORMANCE_BASELINE.md`.
  - Target: pre-genesis

- **Revisit `rust/hard-coded-cryptographic-value` CodeQL suppression when the Rust extractor gains `cfg(test)` awareness.**
  - Target: pre-genesis

- **Stage 2 — `KeyEngine` migration to actor.** Migrate key material + [`STAGE_1_PR_3_KEY_ENGINE.md`](./completed/STAGE_1_PR_3_KEY_ENGINE.md)
  - Target: pre-genesis

- **Subaddress mechanism under PQC — dedicated design round (2026-05-31, [#112](https://github.com/Shekyl-Foundation/shekyl-core/pull/112)**
  - Target: pre-genesis

- **FA-6 — PQ-safe view-tag pre-filter (T6 closure, genesis).**
  - Target: pre-genesis

- **Phase 2b planning session — stake state-machine shape (gate for [`design/PHASE_2B_FSM_RETOOL.md`](design/PHASE_2B_FSM_RETOOL.md)**
  - Target: pre-genesis

- **Stage 3 — `StakeEngine` native actor build.** Build the Phase
  - Target: pre-genesis

- **Consolidate hand-copied `10^9` / decimal-point constants onto the `shekyl-units` single source (spawned 2026-06-05 by the `AtomicUnits` interim PR).**
  - Target: pre-genesis

- **JSON-RPC large-amount precision — string-amount serde at the RPC edge (spawned 2026-06-05 by the `AtomicUnits` interim PR).**
  - Target: pre-genesis

- **Confidential stake-UTXO transfer (privacy-compatible; compounds (C)).** [`design/PHASE_2B_FSM_RETOOL.md`](design/PHASE_2B_FSM_RETOOL.md)
  - Target: pre-genesis

- **Stage 4 — Remaining-subsystem migrations.** Migrate
  - Target: pre-genesis

- **RPC boundary refinements — idle eviction, `engine_lock`, multi-engine registry, snapshot reads, multi-peer archival routing.**
  - Target: pre-genesis

- **`Hybrid*` secret types: `Vec<u8>` for fixed-size scalars — refactor to `[u8; N]` (sequencing trigger: Cluster 2 PR A lands `from_zeroizing` constructors; Lens D ml-dsa upstream API check informs idiomatic landing).**
  - Target: pre-genesis

- **`fips204` features-list discipline: drop `default-rng` and [`rust/shekyl-crypto-pq/Cargo.toml`](../rust/shekyl-crypto-pq/Cargo.toml)**
  - Target: pre-genesis


- **RandomX v2 SHA-256 digest of the 7-symbol `randomx.h` surface** beside `fork-pin-sha` in `randomx-v2-sys`. Reopen: pin-bump of `external/randomx-v2` or a tarball-CI need (checkout-hygiene conjunct fired in PR #754). [`RANDOMX_V2_PLAN.md`](./design/RANDOMX_V2_PLAN.md)
  - Target: pre-genesis

- **RandomX v2 algorithm-review gate (genesis release checklist)** — Monero production observation window **and** funded v1→v2 delta audit, both recorded with no `00-mission` #1 contraindication. YAML `algorithm-review-gate` stays pending until then. Fallback: `RANDOMX_V1_FALLBACK.md`, not an unpin. [`RANDOMX_V2_RUST.md`](./design/RANDOMX_V2_RUST.md) §1.4
  - Target: pre-genesis

- **RandomX v2 mining floor-vs-ceiling asymmetry — Phases 1–3 parked after Phase 0.** Falsify parked status by Appendix B from a source-verified run. The never-link claim is the §7.1 10-symbol C-ABI list (isolation check 1), not “any miner code under any name.” [`RANDOMX_V2_MINING_ASYMMETRY.md`](./design/RANDOMX_V2_MINING_ASYMMETRY.md)
  - Target: pre-genesis

- **Why one aarch64 RandomX source costs different amounts on the floor of record built on the device and cross-built is not established.** There, the two builds of unchanged code differ by 4.5 %, and the rounding fix costs +13.2 % built on the device against +3.8 % cross-built ([`RANDOMX_ROUNDING_DECISION.md`](design/RANDOMX_ROUNDING_DECISION.md) §6; [`rt_w10_hash_series_20261129.md`](benchmarks/rt_w10_hash_series_20261129.md)). The device is ruled out, and turning address-space randomization off did not remove it. `HASH_CPU_NANOS` was set from the on-device build, the higher of the two. Establish the cause. Then time the gitian-built aarch64 release binary, the build nodes run ([`RELEASING.md`](RELEASING.md)), on the floor of record before and after the fix. Falsify by: the decision record's §8 carrying the cause and the release binary's before-and-after figures.
  - Owner: the RandomX rounding decision — [`RANDOMX_ROUNDING_DECISION.md`](design/RANDOMX_ROUNDING_DECISION.md) (§8)
  - Target: pre-genesis (trigger: the rounding fix merges)

- **Running one iteration's RandomX floating-point instructions as one `asm!` block per mode is not measured.** The rounding fix runs each instruction in its own block and writes the control register twice per instruction ([`RANDOMX_ROUNDING_DECISION.md`](design/RANDOMX_ROUNDING_DECISION.md) §1). A block per run of same-mode instructions would write it once per run. First confirm from the v2 loop (`vm.rs` `execute_iteration`, and the C reference's interpreter) that no integer instruction reads a float register mid-iteration. Then time it on the floor of record against the per-instruction blocks, repeating each build: same-source builds differ by 4.5 % there (`RANDOMX_ROUNDING_DECISION.md` §6). It waits on the row above: the build difference's cause first (Rick, 2026-11-29). Falsify by: the decision record's §8 carrying that measurement and a ruling on it.
  - Owner: the RandomX rounding decision — [`RANDOMX_ROUNDING_DECISION.md`](design/RANDOMX_ROUNDING_DECISION.md) (§8)
  - Target: pre-genesis (trigger: the build-difference row above closes)

- **RandomX v2's performance targets are withdrawn and not restated.** `RANDOMX_V2_RUST.md` §8's 36 ms per-hash ceiling, its 200 ms cache-derivation target and the four hours of sync they implied were withdrawn on 2026-11-29 (Rick): they were set against a C light-VM-JIT path that no longer exists, and the floor of record measures 1.33 s per hash and 2.16 s per cache derivation ([`RANDOMX_ROUNDING_DECISION.md`](design/RANDOMX_ROUNDING_DECISION.md) §7). Meanwhile the ratio gate holds: `LATENCY_RATIO_BUDGET` = 4.0 (re-derived from 3.0 on 2026-12-13; derivation on the constant), the Rust verifier against the C reference's interpreter (`shekyl-randomx-differential` `mode_latency.rs`). Restated targets are Rick's ruling. Its input is the sync time: 600,000 blocks at the floor of record's four-core rate with the rounding fix, 3.07 hashes per second, is about 2.3 days of PoW. Falsify by: §8 stating the restated targets with Rick's ruling, and the ledger's `randomx_cache_derivation_target_ms` row carrying the new target's needle.
  - Owner: [`RANDOMX_V2_RUST.md`](design/RANDOMX_V2_RUST.md) (§8)
  - Target: pre-genesis

- **Miner template conformance vector (bless the interface, not a miner).** Publish a versioned `get_block_template` → blob framing → `submitblock` + seed-epoch vector before genesis seal. Falsify by a third-party miner passing it against `dev`. [`RANDOMX_V2_MINING_ASYMMETRY.md`](./design/RANDOMX_V2_MINING_ASYMMETRY.md) §6.3
  - Target: pre-genesis


- **`rust/shekyl-consensus` fold** — six live Cargo consumers; DRS-E* is not the round that removes them. Falsify by `rg -l 'shekyl-consensus' rust/*/Cargo.toml` returning only the crate itself.
  - Target: pre-genesis

- **Promote 2c-emergent sub-PR design disciplines to project-level [`.cursor/rules/126-sub-pr-design-discipline.mdc`](../.cursor/rules/126-sub-pr-design-discipline.mdc)**
  - Target: pre-genesis

- **CL-7 forward-compat audit of trait-owned value/error types [`engine/error/send.rs`](../rust/shekyl-engine-core/src/engine/error/send.rs)**
  - Target: pre-genesis

- **`shekyl-tx-builder::SpendInput` derives plain `#[derive(Debug)]` over [`rust/shekyl-tx-builder/src/types.rs`](../rust/shekyl-tx-builder/src/types.rs)**
  - Target: pre-genesis

- **Migrate residual consensus-parity Keccak (`keccak256`) call sites to cSHAKE256 / [`shekyl_crypto_hash::keccak256`](../rust/shekyl-crypto-hash/src/lib.rs)**
  - Target: pre-genesis

- **Multisig FROST spend path needs the single-sig spend-path consensus fixes.**
  - Target: pre-genesis

- **Market-bond wallet entry — `stake`'s genesis posture cannot earn an emission.**
  - Target: pre-genesis

- **F5 pruning inherits two constraints from the CompleteTree round** (recorded 2026-08-16; `COMPLETETREE_ACTIVATION.md` §10 item 2).
  - Target: pre-genesis

- **The wallet-RPC server parses every request into a `serde_json::Value`**
  - Target: pre-genesis

- **Raw-import archival/burn bookkeeping parity** (surfaced 2026-07-09,
  - Target: pre-genesis


- **Remove or retain the orphaned `ActivityMetric.total_staked` observable (spawned Stage-1b `stake_factor` delete, commit `7256962`, 2026-07-24).**
  - Target: pre-genesis

- **Wallet file backup-exclusion markers (PR 6 lessons canvass §5.12 F1).** [`STAGE_1_PR_6_PERSISTENCE_ENGINE.md`](./completed/STAGE_1_PR_6_PERSISTENCE_ENGINE.md)
  - Target: pre-genesis

- **Argon2 stack-resident secret copies — cryptographer review (PR 6 §5.12 F3).**
  - Target: pre-genesis

- **Async `Engine::close` / `change_password` lifecycle (PR 6 PR #83).** [`V3_ENGINE_TRAIT_BOUNDARIES.md`](./V3_ENGINE_TRAIT_BOUNDARIES.md)
  - Target: pre-genesis

- **RandomX v2 — Guix reproducible-build obligation pickup (trigger: Guix integration design pass lands).** (trigger: the first Guix-built `shekyld` that vendors `external/randomx-v2`; the daemon Rust rewrite does not substitute for it) [`docs/design/RANDOMX_V2_RUST.md`](./design/RANDOMX_V2_RUST.md) §22
  - Target: pre-genesis

- **Rules-queue: reconcile the priority-ordering statements across [`00-mission.mdc`](../.cursor/rules/00-mission.mdc)**
  - Target: pre-genesis

- **Rules-queue: no unpaid work proportional to the payload before the first byte.** The invariant `BA-Q3`'s ruling created for the archival serve path (`P` does no work that scales with shard size until the requester has received the bytes that work is for) is general. Check daemon RPC, Levin block and transaction requests, and the fetch client's handling of large responses against it, and encode the one that survives as a rule. Falsify by a surface that must do payload-proportional work before its first byte and says why.
  - Owner: [`BENCHMARK_ALIGNMENT.md`](design/BENCHMARK_ALIGNMENT.md) `BA-Q3`
  - Target: pre-genesis

- **Rules-queue: elevate per-gate reviewer-discipline calibration [`RANDOMX_V2_RUST.md`](./design/RANDOMX_V2_RUST.md)**
  - Target: pre-genesis

- **Rules-queue: elevate the public-material typed-wrapper exclusion [`docs/completed/STAGE_1_PR_3_KEY_ENGINE.md`](./completed/STAGE_1_PR_3_KEY_ENGINE.md)**
  - Target: pre-genesis

- **Rules-queue: elevate the plan-vs-state-divergence pattern into a [`15-deletion-and-debt.mdc`](../.cursor/rules/15-deletion-and-debt.mdc)**
  - Target: pre-genesis

- **Rules-queue: encode the rule-15 trinary reading [`15-deletion-and-debt.mdc`](../.cursor/rules/15-deletion-and-debt.mdc)**
  - Target: pre-genesis

- **Rules-queue: consolidate the rules-queue itself into 1–2 PRs.** [`STAGE_1_PR_3_M3E_PREFLIGHT.md`](./completed/STAGE_1_PR_3_M3E_PREFLIGHT.md)
  - Target: pre-genesis

- **Rules-queue: encode the pre-flight-FOLLOWUP-scope discipline.** [`docs/completed/STAGE_1_PR_3_CLOSEOUT_PREFLIGHT.md`](./completed/STAGE_1_PR_3_CLOSEOUT_PREFLIGHT.md)
  - Target: pre-genesis

- **Non-`Clone` ban on `TransferDetails` — post-M3d structural [`docs/completed/STAGE_1_PR_3_M3D_PREFLIGHT.md`](./completed/STAGE_1_PR_3_M3D_PREFLIGHT.md)**
  - Target: pre-genesis

- **`fips203` interior `into_bytes()` Copy on the ML-KEM-768 decap-key [`docs/completed/STAGE_1_PR_3_KEY_ENGINE.md`](./completed/STAGE_1_PR_3_KEY_ENGINE.md)**
  - Target: pre-genesis

- **`derive_output_handle` Python reference script.** Stage 1 PR 3
  - Target: pre-genesis

- **`Engine::ledger()` accessor cleanup.** Stage 1 PR 2 (commit [`15-deletion-and-debt.mdc`](../.cursor/rules/15-deletion-and-debt.mdc)
  - Target: pre-genesis

- **PQC Multisig : Rust engine integration design (carrier).** [`docs/design/V3_1_MULTISIG_RUST_ENGINE.md`](design/V3_1_MULTISIG_RUST_ENGINE.md)
  - Target: pre-genesis

- **Term hygiene: "rotation" is a §11.8 defect on a noun — rename to "activation" (read-per-site, NOT grep-and-replace).**
  - Target: pre-genesis

- **PQC Multisig: MSW-6 landing residue.** The scheme_id relaxation landed subtractively; three items it deliberately did not fold in (each named blocker + target, rule 22 clause 3):
  - Target: pre-genesis
  - **Cross-model co-spend is a BLOCKING E′ ship gate, not a soft item** — MSW-6 removed the consensus refusal of a solo+multisig co-spend on no-externality grounds; correct only if the spend-time binding holds.
  - **`tx_extra` tag `0x05` — reserve-vs-free decision.** RULED 2026-09-22 (PR #825): REJECTED, the tag is deleted and the byte retired.
  - **C-2 (the P0-n gate is a literal denylist).**

- **PQC Multisig : external adversarial review (Phase 5).**
  - Target: pre-genesis

- **Threshold signatures: one missing primitive, two named customers (ruled 2026-09-03).** PQC multisig and quorum-style attestation (C2-R0 candidate C6's decisive constraint) wait on the **same external event**: a practical, standardized threshold construction for the **ML-DSA leg**. The classical half is not the problem — FROST-style Schnorr thresholds are mature for the Ed25519 leg — but hybrid signing means the PQ leg cannot be waved off: a threshold classical signature bolted to k-of-n individual PQ signatures inherits the fat certificate's size *and* its signer-naming (the C6 tier-1 persona-linkage oracle: an **attested, gap-free** presence/absence ledger — absences are *recorded*, not merely unobserved, so the adversary reads a ledger the chain maintains for them — and a **permanent** one: personas that ever signed stay linkable from history even after any later format fix). Whoever notices NIST or the research community shipping a practical lattice threshold scheme reopens **both** customers at once — one row so they cannot be reopened separately. Realistic horizon: years (interactive round complexity; security-analysis maturity). Owner: crypto lane; the V4 row below is the *transition* consumer of the same event.
  - Target: post-genesis

- **PQC Multisig : cryptographer review (Phase 6).**
  - Target: pre-genesis

- **PQC Multisig : headless co-signer service.**
  - Target: pre-genesis

- **Test-deviation register: every deviation from production configuration is a named row with a reason and a reopening criterion, and the set is gated** (program principle ruled 2026-09-19 on E6 slice 2; owner **the DRS program** — E2's comparator is where "what did this test prove" is judged). Four instances share the shape *the condition that would expose the defect cannot occur in the test*: W12 (`BaseTestDB` overrides 0 of 15 archival hooks, tests green), CEN-I12 / SOK-10 (the e2e's `[0]` on a coinbase-only mine, position ≡ index), the `curve_tree_roots` zero-root regime (permanent below ~160 blocks on FAKECHAIN, self-healing on a real chain). Unavoidable deviations exist (a 10 000-block settlement epoch, a 25 992-leaf freeze), so the form is a register — `docs/design/TEST_DEVIATION_REGISTER.md` + `scripts/ci/check_test_deviations.py`, the `RUST_ONLY_TABLES` / `held_by_store` shape — not a ban. First rows named in [`CHAIN_RULES_SLICE_2.md`](completed/CHAIN_RULES_SLICE_2.md) §6 F12 and §4.5 (`drs_bench.py`: real RandomX at a non-production target — a partial with one real half; `--fixed-difficulty=1` at every harness; `SEEDHASH_EPOCH_*`; `SHEKYL_SETTLEMENT_EPOCH_BLOCKS`). Falsifier that **fires** rather than waits: a program-level register proposed from inside a slice is the kind of item that stays proposed, so the trigger is an event that will happen — **the first DRS-E2 pre-flight opened after 2026-09-19 must either carry a test-deviation section for its comparator harness (the register's first live consumer) or reject this row with reasoning — FIRED GREEN 2026-09-19: PR #788's `docs/design/DRS_E2_REPLAY_DRIVER.md` §5 carries four rows in the register's shape and names itself the register's first import.** Next trigger, re-set 2026-10-15 because DRS-E2's commit 7 (grading) landed 2026-09-20 with neither the register nor a rejection: **the DRS-X Round 0 brief (the store flip's design round, opening 2026-10-15) carries a test-deviation section for the configurations the flip changes under every test — or rejects this row with reasoning.** **That trigger fired unmet:** the DRS-X flip landed (#1212, 2026-11-01), and neither `DRS_X_REBUILD.md` nor `DRS_X_STORE_FLIP.md` carries a test-deviation section or a rejection; nothing blocks building the register now. Closure: `ls docs/design/TEST_DEVIATION_REGISTER.md && python3 scripts/ci/check_test_deviations.py --selftest` succeeding.
  - Target: pre-genesis
  - Owner: [`DRS_E2_REPLAY_DRIVER.md`](design/DRS_E2_REPLAY_DRIVER.md) §5 — the register's first live section and its first import

- **Recover the BP+ range proof's rejected half as committed vectors: refused proofs and their verdicts.** `7e6361fb4` (`TX_EXTRA_RUST_CUTOVER.md` TXE-Q1) deleted `tests/core_tests/bulletproof_plus.{cpp,h}` with the C++ transaction builder and captured nothing: no vector file, no pointer to standard vectors. The Rust fold is landed (CEN-H19 `implemented` 2026-10-15, [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) §4.6), and the captured chains hold it to the accepted proofs; the rejected half, valid and mutated-invalid proofs with their verdicts, now comes from that commit's parent or from BP+'s standard vectors, which exist independently of this tree. Falsify by: a committed vector file under `rust/shekyl-bulletproofs/tests/vectors/` holding C++-refused proofs and their verdicts, or a stated pointer to the standard vectors used instead.
  - Target: pre-genesis
  - Owner: [`TX_EXTRA_RUST_CUTOVER.md`](design/TX_EXTRA_RUST_CUTOVER.md) — the deletion (`7e6361fb4`); the consumer is CEN-H19's fold ([`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) §4.6), named for the slice by [`CHAIN_RULES_SLICE_5.md`](design/CHAIN_RULES_SLICE_5.md) Q3 (b)

- **Every crate that constructs block or transaction fixtures owns a sanity gate against `validate` at current coverage; today one of three does.** `shekyl-chain-rules` gained `fixture_sanity_tests` (E6 slice 5, 2026-09-23) after CEN-H5 refused three of the crate's own fixtures: the gate walks the closed `TxShape` enum and judges every well-formed shape at every slot it names, so a bad fixture fails when written and a new shape without a gate arm does not compile. `shekyl-chain-store` and `shekyl-chain-ingest` build their own fixtures (`connect_fixtures.rs`, `test_support.rs`) and rely on their connect tests as a de facto gate — which caught a fourth illegal fixture the same hour, but only because the rule that landed happened to touch a test that validates; a fixture used only by a test that does not validate is invisible to it. The asymmetry is known, not discovered. **Preferred end state: delegation** — the store's and ingest's fixtures built from `shekyl_chain_rules::harness::fixture`'s shapes (the coinbase already is), so "valid" is defined once, gated once, and the three crates' fixtures cannot drift into impossibility independently; a private gate in each crate over a private vocabulary is the fallback for what genuinely cannot delegate, and three gates over three vocabularies is the version that reproduces this problem twice more. Falsify by: every `Transaction`-constructing fixture in `rust/shekyl-chain-store` and `rust/shekyl-chain-ingest` calling into `harness::fixture` (grep the two `test_support` / `connect_fixtures` files for `TxPrefix {` literals → zero), or, for a shape that cannot delegate, a `fixture_sanity` module beside it. **UPDATE 2026-10-08 (PR #1003):** the store's and ingest's listed spends and bond posts are no longer fixtures at all — they are driver-built through `shekyl-harness-spender` (`Spender`, `Persona`) against the chain they list on, and the rules crate's `fixture_sanity_tests` now states that its gate covers the stateless half only (a fixture spend or join is refused by I13/I15/J27 on any view; the one well-formed `MockChain` block is coinbase-only). What the two crates still list from fixtures delegates to the harness (`fixture::coinbase`, `fixture::listed` for the artifact tests that judge nothing, `fixture::serve_credit_only_with` under the padded records): the `TxPrefix {` literal count in both files is zero. The residue this row keeps is the gate half — neither crate has a sanity module over the fixture shapes it *does* list, and a delegated fixture used only by a non-validating test is still invisible to its connect tests.
  - Target: pre-genesis
  - Owner: [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) — the harness contract (§8); the slice that lands the next rule touching those fixtures carries it, [`CHAIN_RULES_SLICE_5.md`](design/CHAIN_RULES_SLICE_5.md) commit 5 first

- **`shekyl_wire::Transaction` conflates a wire transaction with a pruned node's skeleton; give the two constructors, so a skeleton is unbuildable by accident.** Found by E6 slice 5's H19 layout rule (2026-09-23): every spend fixture in three crates was `Ct::Fcmp { pqc_auths: [], prunable: None }` — the storage-pruned form, whose txid `hash_from_components` (`txid.rs:257`) builds three-part with a zero-mix prunable slot (`txid_parts` `:79–84`) — and every layer accepted it: the codec must (both fields have legitimate empty states for storage and relay), the hasher takes the three-part branch, and the value parses, hashes, round-trips and cannot exist on the wire. The discriminator between "no prunable region" and "the prunable region was discarded" is whether two optional fields happen to be populated — the absence-as-value class at the type level, one layer up from `hash_init` meaning both empty-tree and missing-key. `txid_parts`' own doc (`:72–74`) warns against *reading* a skeleton as a 4-part txid; the fixtures hit the trap by *writing* one, a direction a comment cannot cover. The structural fix, the `RawBlockBytes` / `ChainValid` / `SegmentAvailability` move: `Transaction::full(prefix, base, auths, prunable)` requiring per-input auths and a prunable region, `Transaction::pruned(prefix, base, retained_component_hashes)` taking the discarded regions' hashes explicitly; parsing still yields both (it has to), but nothing constructs a skeleton without naming it. Falsify by: `Transaction {` struct literals outside `shekyl-wire`'s own parser and tests → zero, or the struct's fields private with the two constructors the only way in. TXE landed on `dev` at `50256487f` (2026-09-23); this is the wire lane's design item now, not a slice-5 edit. **First measured consequence (slice 5 commit 8, 2026-09-23):** of the wire twin's 59 refusal arms, **two** (`fee-only ct (no prunable) must have no outputs` / `… must carry empty pqc_auths`) are reachable **only** by a value the C++ cannot hold — a `prunable: None` non-serve-credit — and the crate refuses those same values on CEN-H21 for a different reason; a third arm in the same match is dead by ordering. Two consensus refusal arms guarding a value that cannot exist on the wire is evidence for the constructors, not reasoning (`CHAIN_RULES_SLICE_5.md` §3.1.1). **Second measured consequence (#839 review, 2026-09-23):** the validator's CEN-H23 `by_construction` entry holds that *bytes* cannot reach the rules unparsed; it cannot hold that the value *was* parsed, because the struct is freely constructible — and a hand-built `BondPostKind::Other(BOND_POST_KIND_JOINMARKET)` (the writer's `:666` refusal) makes `serialize()` / `serialized_len()` `.expect` and **panic** inside `tx_form`'s H1. No production caller hand-builds (ingest and pool parse bytes), so the path is test-only today; the parsed-witness constructor is what makes it unrepresentable, and `BondPostKind::Other(u8)` admitting the JoinMarket tag is the same absence-as-value class one level down.
  - Target: pre-genesis
  - Owner: [`GENESIS_TX_WIRE_FORMAT.md`](design/GENESIS_TX_WIRE_FORMAT.md) — §4 (the typed-view boundary, `into_full` / `FullTransaction`) is where the pruned/full distinction is already specified as a *conversion*; this makes it a *construction*. Consumer: [`CHAIN_RULES_SLICE_5.md`](design/CHAIN_RULES_SLICE_5.md) §5 row 4.

- **The view-bound rows of slices 2–4 are fixtured against `MockChain` serving computed state, which `50-testing.mdc` now names a false test; audit which have an ingest-side replay witness and give the rest one.** Slice 6's review (2026-09-24) established that a mock *told* a root, a depth or a spent set and *serving* it to the rule proves only that the rule reads what it was handed — none of the evidence about production behaviour a green check implies. Slice 6 fixtures its own view-bound rows (I7, I10–I13, I15, I17, I18, H19-verify) through the ingest replay of captured blocks (`CHAIN_RULES_SLICE_6.md` §5.2). The same shape already exists for the earlier view-bound rows — CEN-D1/D4/D6 over `MockChain` windows, CEN-B5 over a pushed root, CEN-E1 over anchors, CEN-A2/C1/C2 over pushed tips — and `shekyl-chain-ingest`'s pipeline tests replay *some* of those paths against a real store, not all. Enumerate every `implemented` view-bound row, name its ingest-side witness or its absence, and land the missing witnesses as mutations of captured blocks. `MockChain` keeps the two jobs its charter allows (predicate logic on plain values; the faulting view). **The witness is a SCENARIO, not a replay (slice 6 §5.3, ruled 2026-09-24):** the store's and ingest's ~fifty tests that run `validate` over a filler spend migrate to the scenario driver — `mine(n)`, `spend(shape)`, `reorg(depth)` over the production stack (`shekyl-block-template`, `shekyl-tx-builder`, `validate`, `connect`), facts composed from their owners — not to a replayed corpus; the frozen corpora stay for the cases where a specific historical chain is the subject. Owned by the store and ingest lanes; the driver is this row's dependency and E6 slice 6 lands it. **UPDATE 2026-10-08 (PR #1003):** the migration is done for the spend and bond-post classes — 115 filler-spend tests (12 ingest / 31 rules / 72 store) and 37 fixture-join tests now run over chains the driver grew (`shekyl-harness-spender`; `CHAIN_RULES_SLICE_6.md` §5 row 6), the rules crate's own tests partitioned by verdict (refusals before I13 stay on the mock; acceptance witnesses are the ingest's scenarios), and I13/I15 on the Spend class and J27 on the bond post are `implemented`. The prune and slash-scan tests run on a captured chain of real spends (`rust/shekyl-harness-spender/vectors/shard-fill.bin`). What this row still owes is unchanged: the table of view-bound rows against their witnesses. Falsify by: a table in `CHAIN_RULES_CRATE.md` §8 with one row per view-bound census row and the scenario test that is its witness, no cell empty.
  - Target: pre-genesis
  - Owner: [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) §8 — the test-plan contract; the instance and the charter are [`CHAIN_RULES_SLICE_6.md`](completed/CHAIN_RULES_SLICE_6.md) §5.2

- **The census does not record which library-crate constants a consensus rule's value depends on.** A constant in a wire, prover or type crate can refuse the same shape a census row decides, and become the rule by accident if the row moves and the constant does not. Known instances, each found while enumerating something else (`CHAIN_RULES_SLICE_4.md` §3.1, `CHAIN_RULES_SLICE_5.md` §3.1.1, slice 6 §5.4): `shekyl_wire::READ_LEN_CAP` (`shekyl-wire/src/lib.rs`), `MAX_HOLDINGS_SHARDS` (`shekyl-types/src/archival/mod.rs`, enforced by `ShardSet::new`), `PQC_MAX_SIGNATURE_BLOB` (`shekyl-wire/src/transaction.rs`, `shekyl-crypto-pq/src/multisig.rs`) and `shekyl_fcmp::MAX_INPUTS` (`shekyl-fcmp/src/lib.rs`, const-asserted equal to CEN-I4's cap by `shekyl-tx-builder`); nothing says they are the only ones. The C++ shim half of this row went with the C++ tree (#1299). A second ask for the same owner: a doc-cited Rust identifier that does not exist is invisible to the citation gate, which resolves paths and ranges ([`CHAIN_RULES_SLICE_7.md`](completed/CHAIN_RULES_SLICE_7.md) §8 Q8). Falsify by: the census naming, beside each implemented row whose value is a constant, the library-crate constants that would refuse the same shape independently, or recording none; and a `scripts/ci` gate resolving backticked `Type::Variant` / `path::item` tokens in `docs/design/` against the workspace's public symbols, or a stated reason none is wanted.
  - Target: pre-genesis
  - Owner: [`CONSENSUS_RULE_CENSUS.md`](design/CONSENSUS_RULE_CENSUS.md) §3.4 — the census lane; the discriminator and the first sweep are [`CHAIN_RULES_SLICE_4.md`](design/CHAIN_RULES_SLICE_4.md) §3.1's

- **The other half of `TXE-Q6′`: a listed transaction's `tx_extra` has no closed grammar, so `0x04` keys ride to the tx size limit with no consensus bound below CEN-H1.** `TXE-Q6′` ([`TX_EXTRA_RUST_CUTOVER.md`](design/TX_EXTRA_RUST_CUTOVER.md) §6, RULED 2026-09-23) closed the coinbase's extra as a whitelist — `[0x01, 0x02(8), 0x06, 0x07]` and nothing else — for one stated reason: *bounding one tag while the rest stayed admissible would bound the door somebody noticed*. Off the coinbase the same door is open. CEN-I19 shapes the two PQC fields and bans the nonce; the `0x04` additional-pubkeys tag parses on any transaction to the parser's `READ_LEN_CAP` (1 MB) (`0x0D`, the multisig entries, is bounded by CEN-I19's clause), so a spend can carry arbitrary bytes up to CEN-H1's size limit and CEN-M4's relay cap is policy. Found 2026-09-25 re-cutting the M4 conformance trip (E6 slice 6 commit 3): the trip has to carry exactly such a blob to reach the twin's cap arm through I19. The fix already exists in shape — the ruling's whitelist generalised to the non-coinbase grammar, which is smaller (`[0x06, 0x07]` iff outputs, `0x0D` under CEN-I19's multisig clause, nothing else) — which makes this a census question with a consensus answer, not a fresh design round. Cite `TXE-Q6′` from the I19 and I20 census cells when it lands so the two halves read as one ruling (commit 10 of the slice does this for the nonce clause). Falsify by: `check_tx_extra_shape(General)` refusing any tag outside the whitelist, with CEN-I19's census cell stating the grammar and the conformance trip `m4_extra_over_the_relay_cap` no longer constructible as a consensus-admissible transaction.
  - Target: pre-genesis
  - Owner: [`TX_EXTRA_RUST_CUTOVER.md`](design/TX_EXTRA_RUST_CUTOVER.md) §6 — the ruling this is the other half of

- **Reopen C2-R2 Q1 leg 1 (the 300 000-byte zone's transaction-capacity leg) with the measured corpus as input.** The leg was ratified on an estimate of 4–8 kB per typical spend ([`CONSENSUS_C2_R2_WEIGHT_FEES.md`](completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q1, SIGNED 2026-09-06) with no falsifier on that leg; slice 6's I4 round measured 13.6 KB, so the zone holds ≈ 22 typical spends, not 35–75 (evidence: [`CHAIN_RULES_SLICE_7.md`](completed/CHAIN_RULES_SLICE_7.md) §3.9). Legs 2–3 and the signature stand; `TX_WEIGHT_LIMIT` moves with the outcome (CEN-H3's re-read; the reserve's derivation does not wait on this leg). Before genesis. Falsify by: an `UPDATE` on Q1 leg 1 recording the re-run with the corpus figures, and `consensus_constants.json` gaining `_comment_block_weight_zone` citing it. **UPDATE 2026-10-03 (ESR-6): the leg now has an economic consequence.** Under the production fill rule and Standard rung, a block at the zone carries 22 of 50 baseline transactions for eighteen years and grows in year 19 (re-measured 2026-10-17; the 2026-10-03 run grew in year 11, §5.7), and its median cannot grow until `ρ` reaches `θ = w/(4·w_ref)` at equal medians, or `θ/(m/M)²` when the medians differ ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md), reading-pass findings 1–2). Re-derive it with `w_ref` (the row below), since the condition reads both.
  - Target: pre-genesis
  - Owner: [`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §1 — EUP-5 G; the census home is [`CONSENSUS_RULE_CENSUS.md`](design/CONSENSUS_RULE_CENSUS.md) §10 R2; found by [`CHAIN_RULES_SLICE_7.md`](completed/CHAIN_RULES_SLICE_7.md) §3.9

- **Re-derive the fee ladder's reference weight `w_ref` from the post-quantum ordinary transaction.** `w_ref` is `shekyl_economics::RELAY_FLOOR_REFERENCE_TX_WEIGHT` = 3 000, Monero's reference weight, never derived for Shekyl; CEN-M3 finds no examination record of it as a choice. A Shekyl ordinary transaction weighs 12.6–15.3 KB, and the penalty is quadratic in weight while the fee is linear, so a Standard-rung transaction cannot buy one more transaction's room past the median until `ρ = (1 − σ)/(1 − b)` reaches about 1.22 at equal medians (`w ≤ 4ρ·w_ref·(m/M)²` when they differ): year 19 on the 2026-10-17 baseline, with 22 of 50 transactions a block carried until then (the 2026-10-03 run was year 11) ([`ECONOMICS_SIM_PRODUCTION_REBASE.md`](design/ECONOMICS_SIM_PRODUCTION_REBASE.md), reading-pass findings 1–2). Rule it together with the zone's capacity leg (the row above), since the growth condition reads both. Until the ruling, the value stays 3 000, owned by `shekyl_economics::RELAY_FLOOR_REFERENCE_TX_WEIGHT`; the sim, the wallet cap and the FFI read that constant, and ESR-10 runs a second arm with the pair re-derived. Falsify by: a ruling on `w_ref` that records its derivation from the measured ordinary weight. **UPDATE 2026-12-21.** The [decision table](design/ZONE_DECISION_TABLE.md) answers the measurement question. Rick's usability direction supersedes the assumption that the weight must match a spend. The ordinary weight is a comparison alongside 1,000, 1,500 and 3,000. Close on Rick's joint choice of zone and reference weight.
  - Target: pre-genesis
  - Owner: [`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §1 — EUP-5 G, ruled with Q1 leg 1; the ladder's text is [`FEE_LADDER_DERIVATION.md`](design/FEE_LADDER_DERIVATION.md), and CEN-M3 carries the floor that reads it



- **Measure BP+ verification across padded output counts (2, 4, 8, 16) and set it against `bp_plus_weight_clawback`'s curve — the dimension the clawback prices is unmeasured.** The I4 round varied inputs at two outputs, where the clawback is zero, so it shows BP+ is input-independent and nothing about the output dimension (evidence: [`CHAIN_RULES_SLICE_7.md`](completed/CHAIN_RULES_SLICE_7.md) §3.10). Then one of three: keep with a recorded reason, replace with a term that prices what Shekyl's verifier pays, or delete. Falsify by: the measurement recorded and a sentence at `bp_plus_weight_clawback`'s doc stating the reason, or the clawback's removal, either with the census H-row that owns tx weight updated.
  - Target: pre-genesis
  - Owner: [`CONSENSUS_RULE_CENSUS.md`](design/CONSENSUS_RULE_CENSUS.md) — tx weight is a census operand (CEN-H1, CEN-F14); found by [`CHAIN_RULES_SLICE_7.md`](completed/CHAIN_RULES_SLICE_7.md) §3.10

- **A plan row blocked on a named artifact that is COMPLETE should go red — the `DEFERRED_DOCS` self-expiry applied to plan-row blockers.** `DAEMON_REDB_STORE.md` §5's S-ARCH row read "gated on the P0b journal audit" for eighteen days after P0b was RECONCILED (2026-09-05 → read 2026-09-23, `DRS_E1_SARCH.md` §0); rule 22's "a condition that has expired and a condition that is still pending read identically" has now happened four times over in the tree. The precondition for a gate is that blockers cite **rows, not prose** — measured 2026-09-23 over table rows in `docs/design/*.md` matching *gated on / blocked on / waits on*: **119 blockers, 45 name an identifier token a gate could resolve (`P0b`, `PDM-Q3`, `#NNN`, `SI-n`, a family token), 74 name prose** (heuristic scan; `IMPLEMENTATION_INDEX.md` alone holds 20 / 31). So today it is mostly a wish: the gate exists once blockers are written in rule 22's own form — *"blocked on `<ID>` — falsify by `<check>`"* — and the first cut is a phrasing lint on new rows, not a resolver over old ones. Falsify by: a gate that, given a row whose blocker names an index / census / FOLLOWUPS identifier with a status cell, fails when that status is LANDED / RECONCILED / RULED and the row still says blocked; run on the four known instances, it names all four. **UPDATE 2026-10-02 — second named instance, and the first in FOLLOWUPS itself:** the journal-horizon row (carried by `ARW-Q19`, [`DRS_E4_ARCHIVAL_WRITER.md`](completed/DRS_E4_ARCHIVAL_WRITER.md), re-homed 2026-10-02 to `SLK-Q1`, [`DRS_E4_SLASH_LOG_ROUND.md`](completed/DRS_E4_SLASH_LOG_ROUND.md)) was blocked on *"when those writers land"*; the slash-log writer (`write_slashes`) landed 2026-09-30 with DRS-E4 commit 5b and the row read pending until the lane that landed the writer re-read it at commit 8 — prose fired silently where `rg write_slashes rust/shekyl-chain-store/src/` would have gone red on its own. The lint's first cut (phrasing on new rows) is what would have caught this at write time; the resolver form is what would have caught it at commit 5b.
  - Target: pre-genesis
  - Owner: [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) §5 — the surface table whose blocker cells are the first population; the lint's home is `scripts/ci/` beside `check_landed_rows_stamped.py`

- **`check_chain_rules_coverage.py` should hold `CHAIN_RULES_CRATE.md`'s figure line as a snapshot and fail when the doc's number is not what it measured — the paired-bump check's shape applied to a figure.** The gate already parses the census and the registry to derive `implemented / validator-enforced / … / enforced` and `ratified / enforced`; the document then repeats those numbers in prose, and nothing checks the pair. Every stale figure this month landed the same way — a number in prose that nothing read: the DRS doc's "46", §9.1's "twenty-seven", FL-R16c's pins losing a ruling, the CEN-D4 three-way, and S-ARCH's `implemented 34` quoted from a tree slice 5 had already moved past (PR #840, `5dd7fae5b`). **Scope:** (1) the gate parses the *latest* dated figure line in `CHAIN_RULES_CRATE.md` (the `**After …:**` paragraph's backticked `consensus:` string) and fails on inequality with its own derivation — a stale figure goes red instead of being noticed; (2) as a byproduct, `--describe` prints the tree it measured as `git describe --always --dirty`, **never bare `rev-parse HEAD`**: a drifted worktree (seven instances recorded in rule 08) would stamp a figure with a commit whose tree is not what was measured — confidently wrong provenance, the failure this lane spent a week on from the other direction; the `-dirty` suffix is the warning. A sha tells a careful reader which tree a figure came from; the equality check means the figure cannot be wrong in the first place, so the check is the subject and the stamp is not a substitute for it. Falsify by: editing the doc's figure by one and watching the gate go red; running in a worktree with an uncommitted change and reading `-dirty` in the stamp.
  - Target: pre-genesis
  - Owner: [`CHAIN_RULES_CRATE.md`](design/CHAIN_RULES_CRATE.md) — the figure's owner and the gate's (`scripts/ci/check_chain_rules_coverage.py`); rule 142's paired-bump gate is the shape to copy


- **Resolution: FCMP++ historical-reference cutover via Stage 5 `ArchivalEngine`.**
  - Target: pre-genesis

- **Audit FCMP++ integration for paired computations.**
  - Target: pre-genesis

- **Expose FCMP++ verification cache stats via daemon RPC (stressnet F14).**
  - Target: pre-genesis

- **Rust replacements for chaingen-deleted validation invariants.**
  The chain-switch / fee / key-image arm on the live daemon is `e2e_fcmp_spend_reorg_restores_pool_and_fee` (`rust/shekyl-engine-core/src/engine/regtest_e2e.rs`), armed in `scripts/ci/run_live_daemon_gates.sh`. It covers one tx-conserving pop: key image 1 → 2 → 1, and `get_coinbase_tx_sum`'s fee leg moves by the spend's fee and back. Integer overflow and an alt-chain split remain. Falsify the discharged arm by that test missing from the gate list.
  - Target: pre-genesis

- **Coordinated `TestLedgerBuilder` test-infrastructure substrate [`LedgerHandle::for_test` and `with_state`](../rust/shekyl-engine-core/src/engine/ledger_owner.rs)**
  - Owner: wallet lane, the ledger owner's test hooks ([`OWNERSHIP_ROUND.md`](design/OWNERSHIP_ROUND.md) `OW-R5` package 1)
  - Target: pre-genesis

- **`WALLET_REWRITE_PLAN.md` systemic broken relative-link sweep.**
  - Target: pre-genesis

- **Retire the iai-callgrind→gungraun bench-flake bisect harness (spawned by the gungraun 0.19 migration, 2026-06-16; cause closed 2026-08-14).**
  - Target: pre-genesis

- **rand 0.9 migration and curve25519-dalek 5 cascade.** [GHSA-cq8v-f236-94qc](https://github.com/advisories/GHSA-cq8v-f236-94qc)
  - Target: pre-genesis

- **Two `unmaintained` advisories surfaced by `cargo audit` [`docs/design/STAGE_0_HARNESS.md`](./completed/STAGE_0_HARNESS.md)**
  - Target: pre-genesis

- **Chore #3: retire every 32-bit target — leading with the security argument (`v3.1.0-alpha.5`, landed on `chore/retire-32bit-targets`).**
  - Target: pre-genesis

- **Relay: a transaction mined while its stem notice is in flight still has its remaining windows sent.** A transaction that leaves the pool while it waits for a lane is never sent: it leaves its lane's queue with its hold (`a_transaction_the_pool_drops_while_it_waits_is_never_sent`, `shekyl-relay/tests/carrier.rs`). One whose notice the lane has already opened finishes: up to `LONGEST_RUN` (8) × `WINDOW_BYTES` (20 480) for the largest stem, less what went out. Its verdict records nothing (`a_verdict_for_a_transaction_the_pool_dropped_records_nothing`). Named blocker: a session holds one unfinished stem notice and an abandoned one closes the session (`Pacing`'s drop), so stopping mid-notice costs the successor's session. Bounded per transaction, and it is cover carrying something peers already hold. §3.1c (2026-09-12) did not show a material share. Reopen if the link layer gains a way to end an open message short [`COVER_TRAFFIC_RESTORATION.md` §3.1e](design/COVER_TRAFFIC_RESTORATION.md)
  - Owner: cover-traffic lane, [relay privacy](design/DAEMON_RELAY_PRIVACY.md) §42 and the `WSZ-` rulings ([wire size system](design/WIRE_SIZE_SYSTEM.md))
  - Target: pre-genesis

- **Relay: the carrier's pool gates NARROW the false-`Silent` window but cannot close it.** `pool_has_tx` releases the txpool lock before returning, so a removal between the second check and `record_stem` still arms an F-10 observation for an absent transaction. Named blocker: closing it needs the txpool to cancel in-flight observations on removal, or `StemWatch::expire` to re-ask membership before counting a `Silent` — the better place, since expiry is where the `Silent` is decided — and both are new plumbing across the FFI into the layer the daemon cutover replaces. Latent: §12.11, the tier that reads these tallies, is unbuilt. The ordinary stem arm does not check at all, so the carrier is the only path that narrows it. **Unblocked:** the cutover landed (#1272, #1299). The pool is Rust (`PoolDoor`), and the relay already hears a departure (`Cmd::Departed`, `shekyl-relay/src/owner/actor/mod.rs`), but `release` (`graph/embargo.rs`) does not clear `StemWatch.pending` and `StemWatch::expire` (`stem_watch.rs`) does not re-ask membership [`COVER_TRAFFIC_RESTORATION.md` §3.1e](design/COVER_TRAFFIC_RESTORATION.md)
  - Target: pre-genesis

- **Relay: a carrier verdict of `sent` means the transport ACCEPTED the bytes, not that they reached a peer.** `connections::send` queues an asynchronous write, so a socket failing after acceptance still resolves `CarrierOutcome::Sent` and charges the relay record and the F-10 observation. Named blocker: epee exposes no write-completion signal, and adding one thickens inherited C++ directly beneath the layer the daemon Rust cutover replaces (`RULE_20_RUST_VS_CPP`); socket completion would still not be peer receipt. **Unblocked:** the cutover landed (#1272); the write path is Rust (`Pacing::send_next`, `shekyl-p2p-session/src/handle.rs`) and still only queues. Contracts state the gap today, and the exposure is latent — §12.11, the consumer of those tallies, is unbuilt [`COVER_TRAFFIC_RESTORATION.md` §3.1d](design/COVER_TRAFFIC_RESTORATION.md)
  - Target: pre-genesis

- **§56.5 ruled the cadence memoryless; the shipped law is still bounded uniform, and nothing tracked it.** Carries §57's three exits and §58.2's admission threshold `θ`, both priced at the retired 12.5 s mean [`DAEMON_RELAY_PRIVACY.md` §56.7](design/DAEMON_RELAY_PRIVACY.md)
  - Target: pre-genesis

- **Relay: the `t_core` arrival harness — the witness this path has never had.**
  - Target: pre-genesis

- **Relay: `on_relay_tx` and a missed submit nudge re-decide the zone after origination.**
  - Target: pre-genesis

- **Relay: the zone-route decision family moves to Rust** (in flight,
  - Target: pre-genesis

- **Relay: re-derive `fluff_return_ms` once, when a degree distribution exists.**
  - Target: pre-genesis

- **Relay: the `F'` region and §15's launch condition are one condition, and neither section says so.**
  - Target: pre-genesis

- **Fleet: arm readouts must record the per-sample series, not a pooled summary — an instrument fix, not a data gap.**
  - Target: pre-genesis

- **Relay: `full_travel_probability`'s cross-check holds `fluff_return_ms` fixed, and `F'` is the axis the region derivation moves.**
  - Target: pre-genesis

- **Relay: `F'` may be per-POSTURE even though §89.2 correctly refused per-ZONE.**
  - Target: pre-genesis

- **Relay: the embargo timer follows the transaction's shape (ruled 2026-11-29, `RV-Q1` (a)); its derivation is owed.** Every timer is priced at the 1-input genesis shape (`DandelionParams::adopted`); at the derived cap the floor table prices the largest spend's embargo at about twice that (`CEN_I4_INPUT_CAP_DERIVATION.md` §8.1), so on a slow stem a large consolidation's stem is cut short more often than designed. Rick ruled that each hop prices its embargo from the transaction's inputs and depth, from `shekyl-relay-privacy`'s per-shape verification table. Everything derived from the embargo moves with it, the wallet's failed-send wait (2,411 s today) first. The shape term and A6's lane-wait term are derived once, together, from one floor-device session on the built pool owner. Named blocker: the pool owner (#1581), which records the ruling in its round (`RV-Q1`); that round's row replaces this one when it lands. Falsify by: every hop's embargo priced from the shape table, derived in that one session.
  - Owner: the relay lane's verification round — [`CEN_I4_INPUT_CAP_DERIVATION.md`](design/CEN_I4_INPUT_CAP_DERIVATION.md) `ICD-R4`
  - Target: pre-genesis

- **PWD-I2's direction clause is RETIRED, not closed as implemented (Rick, 2026-10-13, PR-3 brief revision 2 §2.5).** A received peerlist is admitted on any session, inbound or outbound, under D3, D-S1, address validity and R4, the foreign-connector rule, random gray eviction and white-by-own-dial-only; `Refusal::InboundSession` and the session's direction field are deleted from `shekyl-peerlist` (PR-3, #1056). The rule made discovery circular: a node's own address travels only in its own sample, which only peers that had already dialled it would accept. What it was against (Shi et al. §III-A: 250 entries per message, FIFO eviction, no per-connection cap) is gone; what remains is bounded by D-S1 and the inbound ceiling. **Reopen:** if `DAEMON_RELAY_PRIVACY.md` §99 PM-2a shows gray or outbound occupation beyond the attacker's share of honest addresses, the direction rule returns in some form. The record is `SHEKYL_P2P_PROTOCOL.md` PWD-I2.
  - Owner: [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md) §99 (PM-2a, the reopen measurement)
  - Target: pre-genesis

- **RESOLVED 2026-10-13 (PR-3, #1056): the dial runs on the Rust dialer's own thread, an owner of the timing engine; `idle_worker` dials nothing.** *Records-was:* **`idle_worker` dials on the p2p io pool, so `get_connections` can report claims unknown while a dial is in flight.** The operator posts onto that pool and waits two seconds. One of two workers blocked in a dial leaves the other to run every strand. Unknown is the honest answer until the dialer moves the dial off that pool. Reopen when a dial no longer runs on the p2p io pool. Carrier: P2P-3 slice 3.
  - Target: pre-genesis
  - Owner: [`LV3_CONNECTION_OBJECT.md`](design/LV3_CONNECTION_OBJECT.md)


- **RESOLVED 2026-10-13 (PR-3, #1056, Rick's ruling of the same day): the handshake and timed-sync frame bound is `DISCLOSE_COUNT` × the entry's pinned in-array encoding plus the pinned fixed part (1415 bytes; `shekyl-levin/src/ingress.rs`, `tests/handshake_bounds.rs`), `DISCLOSE_COUNT` lives in `shekyl-peer-bounds` so the frame layer reads it without depending on the lists, and both C++ defines and the parity leg are deleted.** *Records-was:* **`P2P_MAX_PEERS_IN_HANDSHAKE` (250) still sizes the Levin ingress byte bound, though no receiver accepts more than `DISCLOSE_COUNT` (12).** PR-3 deleted the constant's check in `handle_remote_peerlist`: Rust refuses a received list over 12 entries (D3). The define remains in `cryptonote_config.h` only because `shekyl-levin/src/ingress.rs` derives the handshake and timed-sync frame bounds from it and `check_levin_constant_parity.sh` holds the two copies equal, so a peer may still send a frame sized for 250 entries before it is refused. What remains is deriving that bound from `DISCLOSE_COUNT` and deleting the define and its parity leg. Falsify by: `rg -n P2P_MAX_PEERS_IN_HANDSHAKE src rust scripts` returns nothing.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) (PWD-B3, the ingress table)
  - Target: pre-genesis

- **Give the P2P wire a compact encoding for peer-list messages: portable storage repeats every key name in every entry, so a handshake or timed-sync peer list carries about twice its information.** Rick, 2026-10-19, on #1134: a full 12-entry list compresses to 41–58 % of its size because each entry wraps 6 to 64 bytes of address in the same keys (`adr`, `addr`, `type`, `m_ip`/`addr`/`host`, `m_port`/`port`). The fix is a compact P2P wire encoding, not a compressor: compression left the protocol (`SHEKYL_P2P_PROTOCOL.md` PWD-T7). Measurement: [`zstd_ruzstd_levin_20261020.md`](benchmarks/zstd_ruzstd_levin_20261020.md) §6.
  - Target: pre-genesis
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-T7
  
- **Measure the body response's byte budget on the floor device.** `BODIES_RESPONSE_BYTES` is 8 MiB as an `Assumption` (`P2P_3_CHAIN_SYNC_BRIEF.md`, constants table): what a body response adds after the first held block. The measurement is bodies per second and peak memory during an initial sync on the floor device; it confirms the figure or moves it.
  - Target: pre-genesis
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q11

- **Check the compact-block announce cap against C2-R2's signed `margin`.** The consensus round signed `margin(k) = min(2^k, S·LTEM/EM)` for announce lag `k`, both operands receiver-local, with S the ratified surge factor ([`CONSENSUS_C2_R2_WEIGHT_FEES.md`](completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) §6). Its one consumer is 2008's cap (`new_compact_block_cap`, `rust/shekyl-levin`), which is sized from the largest block a compact block may carry and the tip's section sizes and names no `margin`. The check is whether that cap admits every block `margin` allows at the assumed lag, or whether the function is still owed there; a literal multiplier is not the answer.
  - Target: pre-genesis
  - Owner: [`CONSENSUS_RULE_CENSUS.md`](design/CONSENSUS_RULE_CENSUS.md) CEN-G6, CEN-G6b (the consensus lane), with the record at [`CONSENSUS_C2_R2_WEIGHT_FEES.md`](completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) §6

- **Carry an anonymity-zone peer's endpoint in the handshake, and delete the `unknown()` sentinel with it.** Scoped to overlays: clearnet's observed-address / claimed-port split is deliberate and stays. **This deletes work, it does not add it:** the sentinel goes, and with it `identifies_a_host()` in `contrib/epee/src/net_utils_base.cpp`, the `drop_connections` early return, and their comments. Rationale and the verification story are in the owning row; admission policy (no endpoint ⇒ not a peer) is a separate ruling with Rick. — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-I1, PWD-B10
  - Target: pre-genesis

- **Sweep the tree for comparison tests built only from separately-constructed operands, adding an alias limb where one is missing.** A test that constructs both sides independently never creates the aliasing condition, so it cannot exercise a short-circuit that fires on *identity* — structurally incapable, not weak. **Measured:** with the anon-zone guard misplaced, the separately-constructed limbs (lines 255 to 256 of `tests/unit_tests/net.cpp` at `dc46e903f0`) pass while the alias limbs (lines 268 to 269) fail. Any equality, ordering or identity check with a pointer short-circuit has the same blindness available. Found by `fix/anon-zone-address-keying` — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B7
  - Target: pre-genesis


- **Extend PWD-B1's bucket to *every* dispatch — invoke and notify — and derive its four parameters.** The coverage half is not optional bookkeeping: `NOTIFY_NEW_TRANSACTIONS` is a `HANDLE_NOTIFY_T2` route, so a bucket on the four node-server invoke routes alone leaves transaction floods spending **no tokens**, and **PWD-B12's memory bound assumes B1 is charging that connection**. Closing this item without the coverage change would leave B12's composition claim false in the code while true in the design. Parameters, all four, since a refill rate alone does not define a bucket: *(1)* refill rate; *(2)* capacity and initial fill, which *is* the burst allowance and decides whether a peer that connects and immediately syncs is throttled; *(3)* per-command token cost, since a handshake and a timed-sync are not the same work and an attacker picks whichever is mispriced; *(4)* **the action on exhaustion — throttle or disconnect**, which is **wire-observable**, so leaving it open means conforming peers disagree about whether a slow peer is a hostile one. **Unruled, not blocked.** Needs the honest-sync measurements PWD-B1's falsifier names. PWC-E2 — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B1
  - Target: pre-genesis

- **Build PWD-B12's held bound: a byte cap on what a zone's fluff queues hold, with admission refused at the source.** The release bound landed 2026-11-20 (a flush releases at most `CAP_NEW_TRANSACTIONS`, 1 000 044 bytes); `PeerFluff::queued` (`rust/shekyl-relay/src/graph/mod.rs`) is a `VecDeque` with no bound, so a flood now accumulates in memory, once per destination peer, where it used to leave as one oversized notice. **Blocked on PWD-B1 charging notify dispatch** (the row above): refusing admission pushes the cost onto the connection that caused it only if that connection pays, and a `NOTIFY_NEW_TRANSACTIONS` spends no token today. Falsify the block by the session layer's dispatch charging a per-connection token for a 2002 before it reaches the relay owner (`rust/shekyl-p2p-session/src/session.rs`, the `Command::NewTransactions` notification arm); when that charge exists this row is buildable. Reopening criterion for the cap's value is PWD-B12's own falsifier. — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B12
  - Target: pre-genesis
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B12

- **Bound the unfinished bytes a node holds across all its sessions together.** PWD-B12 bounds one session: a transaction notice, a fragment train and a bucket of the noise class each stop at about 1 MB (2026-11-20 and 2026-11-21). Nothing bounds the sum over sessions, so many peers can each hold their bound at once. **Closed by the link layer, not by a patch to Levin:** `WSZ-4`'s two pools and per-session share charge every admitted message against a node-wide budget (the wire size system round, Rick, 2026-11-21; its record is not yet in this repository); Levin's fragment code is deleted when that lands.
  - Target: pre-genesis
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B12, until the wire size system's record (`WSZ-4`) is in this repository

- **Derive PWD-B2's timed-sync `min`/`jitter` split.** The distribution is ruled — bounded uniform `min + U(0, jitter)`, per-connection, re-drawn only on its own fire — and the constraint is fixed: **the mean stays at the inherited handshake interval, 60 s**. The draw is **uniform** on the criterion of **maximum entropy over a bounded support** — bounded for liveness, max-entropy because a peaked family at the same mean has a recoverable shape (uniform is not *shapeless*; bounded support is itself a signature). **`0` is a valid draw and must not be excluded**: re-rolling truncates the distribution actually realised, which is a pattern even when the family was chosen correctly. The condition is on the **window parameter**, never on a draw. Decorrelation comes from the **per-connection independent draw** — connections established at different moments have unrelated phases whatever the window is — so the window's job is narrower: **decorrelating connections established at nearly the same moment**, which `m_connections_maker_interval` (1 s) makes the common case at startup. Derive the split against that clustering, as a **measurement** — **together with the falsifier's threshold and sample budget, in this one item**, since the window is chosen so the pairwise circular correlation of send phases falls below that threshold: neither number can be picked without the other. Q12-D6a rig. **Unruled, not blocked.** PWC-E1, PWC-E3 — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B2
  - Target: pre-genesis

- **Re-derive initial-sync verification cost at the Pi-4 floor now that C2-R1a has deleted `PER_BLOCK_CHECKPOINT`.** `DAEMON_RELAY_PRIVACY.md` §74.2 concluded *"the 11-day figure is the worst case"* because the checkpoint skip rescued historical blocks; `fast_check` and `m_blocks_hash_check` no longer occur in `blockchain.cpp`, so the un-checkpointed case is now the only case. Blocker: the replacement figure needs a measurement, not an argument. Rule 176 — [`DAEMON_RELAY_PRIVACY.md`](design/DAEMON_RELAY_PRIVACY.md)
  - Target: pre-genesis

- **Measure address volatility for ephemeral-per-boot onion endpoints (PWD-E8), then rule the acceptable dead fraction.** **DEFERRED — and the dependency runs the other way from how this row first read it.** `T` is the mean uptime between restarts of *real nodes*; it cannot be derived or assumed, and until PWD-E7 ships there is no fleet running the thing whose volatility `T` describes, so **the measurement has no subject**. Building E7 first is the only order that can produce `T` at all (Rick, 2026-09-08). **Derived and statable as derived, from the C++ probe:** `D = P2P_LOCAL_GRAY_PEERLIST_LIMIT × 60 s ≈ 3.5 days`, the mean time a gossiped overlay address sits in a saturated peer's gray list, because `gray_peerlist_housekeeping` draws one random gray entry per zone per 60 s from a 5000-entry pool. *Records-was for the settled loop: that 60 s draw.* The dialer deletes the function. Gray is then an arm of the fill, and only while white is under the refill line, so `D` is re-derived against that loop before it is quoted as the settled residence time. Do not add a probe whose purpose is to shrink `D`. **Conjecture until the fleet reports:** the dead fraction `1 − e^(−D/T)` — every figure is conditional on an assumed `T` and may be quoted only as "assuming `T` = <value>, the model gives <x>", never as a property and never in a summary line where the assumption can be dropped. **Falsifier chain, every link a real precondition:** E7 ships → nodes run it → **the fleet is stressed** → `T` is measured under those conditions → the threshold becomes Rick's. Q12-D6a is the *instrument*, not the source; the source is nodes restarting in the wild under load. **A `T` is admissible only with duration (longer than the restart interval it estimates), a stressor (load is what causes the restarts), and heterogeneity (a fleet of identical healthy hosts measures operator discipline, not the network)** — a quiet fleet reports a `T` that flatters the design, and an inadmissible `T` that gets quoted is worse than none because it reads as measured. Do **not** shorten `D` by probing gray harder, do **not** infer an acceptable aggregate from the clean per-case failure, and do **not** substitute a convenient `T`. *(2026-09-09: the chain's first link is discharged — PWD-E7 landed, `shekyl-tor-control-daemon` + `add_ephemeral_tor_zone` — so the measurement now has a subject; the remaining links — fleet runs it, stressed, `T` measured admissibly — stay owed.)* — [`P2P_2_ENDPOINT_ROUND.md`](design/P2P_2_ENDPOINT_ROUND.md) PWD-E8, PWD-E7
  - Target: pre-genesis

- **Carry the pinned Tor bundle in the GUI wallet's installers (`TB-12`).** Linux, Windows and macOS artifacts carry it (macOS since `TB-11` pinned it at 15.0.26, with the Developer ID-signed pair as what ships). `shekyl-gui-wallet`'s installers, the Windows setup and the macOS `.dmg` among them, ship `shekyld` as a sidecar with no tor beside it. Blocker: the installer work is in another repository (`shekyl-gui-wallet` #47 and #48 add its tracked rows). Until it lands, those daemons follow TB-2 (the posture table). — [`TOR_BUNDLE_DISTRIBUTION.md`](design/TOR_BUNDLE_DISTRIBUTION.md) §5 step 2
  - Target: pre-genesis
  - Owner: [`TOR_BUNDLE_DISTRIBUTION.md`](design/TOR_BUNDLE_DISTRIBUTION.md) `TB-12`

- **Report a held send as held.** The send flow reads `daemon_status`'s Tor status (4.2) through its one accessor, `TorStatus::own_tx_hides_address`, which fails closed on a value it does not know, and reports a held send as held and a `clearnet-only` send as sent, falsified by §11's two cases. **Unblocked:** the status is on the wire at 4.2 (#1357, #1347); no wallet code reads it yet, with the GUI's display tracked in `shekyl-gui-wallet`. `shekyl-cli`'s `status` already speaks the status through the one renderer (`TSR-Q13`). — [`TOR_SUPERVISOR.md`](design/TOR_SUPERVISOR.md) §11
  - Target: pre-genesis
  - Owner: [`TOR_SUPERVISOR.md`](design/TOR_SUPERVISOR.md) §11

- **Measure `TSR-M4`'s set-`MaxMemInQueues` arm once increment 3 proposes a value.** The pre-flight measured Tor's memory at the §10 load at Tor's default cap (91.0 MiB on the floor device, 2026-10-19), not under a set one, because there is no candidate value to set yet. Blocker: increment 3, which proposes the value. Falsify by `TOR_SUPERVISOR.md` §10's `TSR-M4` row carrying the floor device's figure under the proposed `MaxMemInQueues`.
  - Owner: [`TOR_SUPERVISOR.md`](design/TOR_SUPERVISOR.md) §10 (`TSR-M4`)
  - Target: pre-genesis

- **Run the `ρ`/`g_max` sub-round (Q-10) deferred by PWD-I4.** **Its inputs changed 2026-09-06: the anchor mechanism is deleted, so the `k ≤ 1` anchor-backed-connection cap this sub-round was to derive against no longer exists — there are no anchor-backed connections at all.** **Unblocked:** the dialer's draw loop is live (`shekyl-dialer/src/owner/wake.rs`) and #1272 deleted the C++ `connections_maker`. The derivation input is the dialer fill in [`P2P_3_SLICE_3_DIALER_BRIEF.md`](design/P2P_3_SLICE_3_DIALER_BRIEF.md): exclusive, then clearnet priority, then harvest, then `draw_white` up to the connector's outbound target, then `draw_gray` only while white is under the refill line, one dial per jittered wake. It derives against that settled loop; the reopening criterion and the §12.10/§7 reconciliation it must carry are in the owning doc — [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-I4, PWD-I5
  - Target: pre-genesis

- **Daemon PQC phase-1 payload assembly duplicates [`RULE_20_RUST_VS_CPP`](completed/RULE_20_RUST_VS_CPP.md)**
  - Target: pre-genesis

- **FCMP++ sender-side output verification — inherited `wallet2::sanity_check` [`16-architectural-inheritance`](../.cursor/rules/16-architectural-inheritance.mdc)**
  - Target: pre-genesis

- **`shekyld` `fee_policy_version` daemon-side exposure.** Surfaced [`docs/SHEKYLD_PREREQUISITES.md`](SHEKYLD_PREREQUISITES.md)
  - Target: pre-genesis

- **`ActivityMetric` producer actor (wallet-side coherent bundle).** Surfaced by [`docs/design/STAGE_1_PR_7_ECONOMICS_ENGINE.md`](completed/STAGE_1_PR_7_ECONOMICS_ENGINE.md)
  - Target: pre-genesis

- **Daemon atomic activity snapshot RPC (conditional on RPC upstream).** Same G4 [`docs/WALLET_RPC_RUST.md`](WALLET_RPC_RUST.md)
  - Target: pre-genesis

- **The GUI dials its daemon with nothing said — and a dial that says nothing is constructible.**
  - Target: pre-genesis

- **`atomic_write_file` power-loss crash-injection tests.** PR 6 cites existing unit tests in `shekyl-engine-file/src/atomic.rs` (overwrite semantics, no stray temps) but not simulated crash mid-fsync.
  - Target: pre-genesis

- **Wallet file metadata obfuscation (PR 6 §5.12 F5–F6).** File size and mtime leak wallet presence and activity without decryption.
  - Target: pre-genesis

- **`WalletFile` handle slimming (post–PR 6 `PersistenceEngine`).**
  - Target: pre-genesis


- **Chore #4: platform-gate audit sweep — reduced scope after Chore #3 (V4 pre-audit).**
  - Target: pre-genesis

- **Restore semantic thread labels in the Rust subscriber ().**
  - Target: pre-genesis

- **MSVC / Windows build-debt cluster (migrated from `STRUCTURAL_TODO.md`, 2026-05-30).**
  - Target: pre-genesis

- **P-drain mechanism re-walk — CryptoNote holdover audit (rule 16; method note 5: "carry from X" is a re-walk trigger, not an exemption).**
  - Target: pre-genesis

- **`P`-lane fee uniformity — implementation rider (ratified 2026-07-19, `V3_WALLET_DECISION_LOG.md` "P-lane fees"; rides the `Unbond` wallet constructor, the SP-R0 arm-#2 production-discharge family).**
  - Target: pre-genesis

- **Principal-side default-on Tor — flip `--proxy` from opt-in to default, opt-out loud.**
  - Target: pre-genesis

- **Principal-side `IsolateSOCKSAuth` — give the principal's `DaemonClient`s isolated circuits [`ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md`](design/ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md)**
  - Target: pre-genesis

- **2d-2 SP-R0 — reconcile GC of phantom `bonded_slots`/`p_slot` over the per-`P` transport [`ARCHIVAL_BOND_SP_R0_PLAN.md`](design/ARCHIVAL_BOND_SP_R0_PLAN.md)**
  - Target: pre-genesis

- **2d-1 WI-2 — durable removal of SPENT funding outputs from `PScanState::funding_outputs` [`ARCHIVAL_BOND_SP_R0_PLAN.md`](design/ARCHIVAL_BOND_SP_R0_PLAN.md)**
  - Target: pre-genesis

- **2d-1 SP-3 — borrow the block in the dual extractor instead of cloning per bonded scanner (perf, non-gating; own PR).**
  - Target: pre-genesis

- **2d-2 SP-T0 — DQ-T0.4 circuit-isolation measurement has no CI binary source (BLOCKED, not deferred-by-choice).**
  - Target: pre-genesis


- **Segment-freeze pipeline — design round required (opened by `ARCHIVAL_REWARD_GATE_M1.md` [`ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md`](design/ARCHIVAL_SEGMENT_FREEZE_PIPELINE.md)**
  - Target: pre-genesis

- **M1 reward gate — pre-flight process BREACH (PF-1, recorded 2026-07-06; a breach, not a precedent).**
  - Target: pre-genesis

- **2d-2 SP-T4a — GF-7 principal-timeline timing correlation is a GENESIS GATE (measure [`ARCHIVAL_BOND_2C_GF7_HOOKS.md`](design/ARCHIVAL_BOND_2C_GF7_HOOKS.md)**
  - Target: pre-genesis

- **Wallet UX: thin-cover exposure disclosure at bond/claim time (registered 2026-07-19, PR #337 review thread).**
  - Target: pre-genesis

- **2d-2 2c-2a — submit-outcome handling: the wallet CONSUMES `SubmitVerdict`; the partition is [`DAEMON_SUBMIT_VERDICT.md`](design/DAEMON_SUBMIT_VERDICT.md)**
  - Target: pre-genesis

- **2d-2 2c-2a — posture→submitter dispatch shape: FROZEN 2026-07-04 (user-ratified) — [`ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md`](design/ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md) §3.1 is the binding record.**
  - Target: pre-genesis

- **2d-2 2c — `DaemonUrl` newtype: validate `base_url` at construction + house the S1 disclosure.** [`DAEMON_SUBMIT_VERDICT.md`](design/DAEMON_SUBMIT_VERDICT.md)
  - Target: pre-genesis

- **2d-2 2c — the `OwnRemote` config-point disclosure is a mandated duty with no home yet.** The S1
  - Target: pre-genesis

- **2d-2 SP-T3 — onion-route end-to-end validation (the property DQ-T0.4 *cannot* prove).** [`ARCHIVAL_BOND_2D2_SP_T0_TOR.md`](design/ARCHIVAL_BOND_2D2_SP_T0_TOR.md)
  - Target: pre-genesis

- **2d-2 SP-T3 — inbound onion serving-side hardening (the implementation threat model).** The onion [`ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md`](design/ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md)
  - Target: pre-genesis

- **Wallet-locked-during-`in_flight` coordination [`STAGE_1_PR_5_PENDING_TX_ENGINE.md`](completed/STAGE_1_PR_5_PENDING_TX_ENGINE.md)**
  - Target: pre-genesis

- **`LedgerEngine` candidate-fetch maturity-filter [`21-reversion-clause-discipline.mdc`](../.cursor/rules/21-reversion-clause-discipline.mdc)**
  - Target: pre-genesis

- **`run_refresh_task` holds the engine read-guard across [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`](V3_ENGINE_TRAIT_BOUNDARIES.md)**
  - Target: pre-genesis

- **Stage 4 lifecycle async cutover requires `CHANGELOG.md` [`V3_ENGINE_TRAIT_BOUNDARIES.md`](V3_ENGINE_TRAIT_BOUNDARIES.md)**
  - Target: pre-genesis

- **Stage 5 — `ArchivalEngine` native actor build (simulation- gated).**
  - Target: pre-genesis

- **[Shard-visual floor re-run trigger](V3_SHARD_VISUALIZATION.md) — STANDING, never "done".** The amended
  performance targets are regression bounds enforced by a named trigger (option (a) of *Where the bound is
  enforced*), because nothing else re-runs them.
  - Target: pre-genesis
  - **Trigger conditions — a change anywhere in the TIMED PATH obliges a floor re-run BEFORE merge.** The
    measured operation is `render_candidate_png_from_params` end to end (render **plus** PNG encode), so the
    trigger is its whole call graph, not just the renderers: `src/render/*.rs`, `src/candidate.rs`,
    `src/compositor.rs`, `src/palette.rs`, `src/entropy.rs`, the encode path in `src/lib.rs`, and a version
    change in the `image`/`imageproc`/`png` dependencies. Naming a subset would let a regression enter through
    the part that was left out.
  - **How:** cross-compile `--example budget_matrix` for `aarch64-unknown-linux-gnu`, run the `floor` profile on
    the floor device — ping the board first, no sudo — and commit the capture under `docs/benchmarks/`.
    **The method is unchanged; its stated reason was wrong and is corrected (2026-09-28).** This read *"the floor
    device has no Rust toolchain"*, which stopped being true on 2026-09-27: the `WSS-Q1`(b) rig session installed
    rustup **1.94.0** for the `shekyl` user on the floor device and built the bench crate natively there
    ([`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §7.3). **Cross-compiling is still right, for two
    reasons that outlive the toolchain's absence and are worth stating so nobody "simplifies" this into a native
    build:** *(1)* [`V3_SHARD_VISUALIZATION.md`](V3_SHARD_VISUALIZATION.md) §8.2 requires the x86 and aarch64
    binaries to come **from the same commit** — that is what makes the raster-parity claim (RMS = 0 across
    architectures) mean anything, and two independent builds cannot assert it; *(2)* a release build on the floor
    device **heats the board it is about to measure**, which a thermally-bracketed benchmark cannot absorb — the
    `WSS-Q1`(b) session used its own 18-minute build as deliberate thermal conditioning and still settled 180 s
    before timing. A premise that is merely stale invites exactly the wrong repair; these two do not go stale.
  - **Verdict discipline:** over-budget cells are a REGRESSION to record against the 2026-09-06 baseline.
    **Never a quiet retune** — moving a number so the matrix passes is the one response that is always wrong.
    A threshold moves only by a *recorded amendment* citing the measurement and ratified by the decider (the
    spec's amendment discipline; that path was exercised 2026-09-06), which is also the reopening path in the
    fallback's reversion clause. Regression first: the default is that the change caused it and the change is
    fixed or reverted. CI's `shard-visual-x86-smoke` does NOT discharge this trigger: it cannot bound the floor
    in either direction.

- **Transport selection for the staker-archival path (gate 6 / networking; forward consideration, NOT yet scheduled).**
  - Target: pre-genesis

- **Soundness pass step 0: pin retrieval SLA per class (gate 4–6; soundness pass — upstream of L15).**
  - Target: pre-genesis

- **The Foundation archival disclosure needs counsel's review before genesis.** Its subject is the seed nodes' role as ordinary bonded archivers, and their genesis funding, whose amount lives only in [`GENESIS_ALLOCATIONS.md`](GENESIS_ALLOCATIONS.md). The genesis identity set the disclosure was first written for is REJECTED (Rick, 2026-12-09). Blocker: counsel, outside the repository.
  - Owner: the Foundation, with counsel — [`FOUNDATION_ARCHIVAL_DISCLOSURE.md`](design/FOUNDATION_ARCHIVAL_DISCLOSURE.md) §10
  - Target: pre-genesis

- **Archiver seeding-path transport relaxation (gate 6 / firewall; soundness pass step 2).**
  - Target: pre-genesis

- **L14 read-credit soundness: per-(holder, shard), never shard-global (gate 4 / consensus crypto; soundness pass step 3).**
  - Target: pre-genesis

- **L15 diversity under location-hiding (gate 4–6 / architecture; soundness pass step 1 — conditional on step 0).**
  - Target: pre-genesis

- **Permanent fee-era backstop must be a trustless terminal subsidy, not the foundation floor (gate 7 / consensus monetary policy; GENESIS-CLASS decision).**
  - Target: pre-genesis

- **Age-stratify the foundation floor AND the terminal subsidy toward the irreplaceable oldest band (gate 5 + gate 7; shape derived, magnitude post-testnet).**
  - Target: pre-genesis

- **L12 floor-decay schedule should be coupled to the growth↔entry crossover, not a free constant (gate 5 / economics; substrate note).**
  - Target: pre-genesis

- **Bootstrap APR overshoot is a purse-efficiency note, not a correctness one (gate 5 / economics; substrate note).**
  - Target: pre-genesis

- **Vanguard eligibility flag set is a provisional pin, unseated only by operation (VG-2 / transport; rule-21 reopen record).**
  - Target: pre-genesis

- **Restate `ARCHIVAL_CHALLENGE_MECHANISM.md` to the secret draw.** The document still describes the public exact-min urn as fork 1's ruled mechanism, on more than forty lines, and the derived-assignment lifecycle built on it. The secret per-block draw replaced the urn (`ARCHIVAL_SERVE_CREDIT_SPEC.md` R1) and the urn's code was deleted 2026-10-10; its sim reproduction went 2026-10-15. #1087 marked only the fork-1 ruling. The archival lane decides which parts still apply (the 2-of-3 argument of §3 and the parameter discipline of §9 do) and replaces the rest. The serve-credit spec's reading guide, which describes the challenge document as holding "its record of the urn as landed code", is restated with it.
  - Owner: [`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md)
  - Target: pre-genesis

- **Wargame: can miners force a multisig signing session to re-run, by moving the fee floor during it?** FL-R23 admits a quote against the lowest floor of the last `G` = 5 blocks. A session longer than that, such as a multisig waiting on a second signer or a cold signing round, meets the floor as it is at broadcast, and a floor that has risen makes the transaction bounce ([`FEE_LADDER_DERIVATION.md`](design/FEE_LADDER_DERIVATION.md) §11.1 item 8). For multisig the fee is inside the signed transaction, so a bounce means the whole signing session again. The floor scales as `1/M²`, so miners who shrink the median raise it. The question is whether that lets miners force bounces on in-flight multisig, at what cost, and what the wallet does about it. The deleted FL-R18 race's 25- and 100-block lags were the only place the design named sessions longer than `G`; nothing in the multisig design addresses it.
  - Owner: [`V3_1_MULTISIG_RUST_ENGINE.md`](design/V3_1_MULTISIG_RUST_ENGINE.md)
  - Target: pre-genesis

- **Disclose the fee-tier privacy trade in the wallet/CLI tier picker** — rule-81 obligation created by FL-R17's signature; carrier is the engine tier-mapping change. [FEE_LADDER_DERIVATION.md](design/FEE_LADDER_DERIVATION.md) §7.
  - Target: pre-genesis

- **Block-weight penalty and fee floor price the same expansion off different medians during a surge.** The penalty uses the **effective** median (up to `S·LTEM`); the fee floor and ladder use the **long-term effective** median `LTEM`, which the surge clamp never touches — so during a surge the two paths price the same block against operands that differ by up to `S`. Conservative (the floor over-charges relative to the penalty, up to 3× at `S = 3`). Same class as FL-V1: two paths, two operands. Owner: the fee lane; [FEE_LADDER_DERIVATION.md](design/FEE_LADDER_DERIVATION.md). Found implementing C2-R2 Q3 (`S = 4`). **Restated 2026-09-12 on the FL-R20 merge:** the original row derived the fee-side operand from the ladder taking `Mfw = min(Mnw, Mlw)` with `Mnw ≥ Mlw`; FL-R20 deleted that two-median computation, and the estimate now reads `LTEM` directly. The divergence survives the deletion — it is the same two operands — but the reason is the operand, not a min, and the factor is `S` rather than the 16× the min-based reading gave.
  - Target: pre-genesis

- **Repair backlog as one query (DRS §7.6 item 1)** — one gate script over the four homes a knowingly-reproduced deviation lands in (CSR DIVERGENT rows, `STORE_INVARIANT_REGISTER.md`, inline schema notes such as R8b-2, surface-plan finding lists), returning every entry with its ratified state on one denominator with the census's bucket-4 rows; carrier: DRS-E2's pre-flight. Rationale: [DAEMON_REDB_STORE.md](design/DAEMON_REDB_STORE.md) §7.6. Falsify by `scripts/ci/check_repair_backlog.py` (or the name E2's pre-flight picks) printing that denominator.
  - Target: pre-genesis

- ~~**Measure boundary-cell occupancy**~~ — **DONE at round 18**: occupancy 741‰, mean residence 637 blocks, max 13 597; it selected `P` = 720. [FEE_LADDER_DERIVATION.md](design/FEE_LADDER_DERIVATION.md) §10.10 (the figures) and §9 FL-D8 (row closed).
  - Target: pre-genesis

- **Daemon shard-fetch client (`SF-` round): sub-PR 1 BUILT 2026-09-13 as one PR stacked on #734; §9.1 (c) DONE 2026-09-16 (`N = 8`) — what remains** — `shekyl-p-fetch` (dial, `shekyl-pass-request` header, envelope, SOCKS5h reuse, `MAX_INFLIGHT = 8` pinned, `SF-D6` taxonomy, countersignature verify via the shared `verify_pass_transcript`, `Vec<u8>` body, `ContentVerify` hole), the serve-side `SF-D8` countersignature and pre-sign gate, the `PassSigner`/`PassKey` seam, the `serving_route` home, the `RF-R1` update, and `check_p_fetch_dep_cut.py` all landed in that PR plus #746 ([ARCHIVAL_SHARD_FETCH.md](design/ARCHIVAL_SHARD_FETCH.md) §9.1). Open, each with its carrier:
  - Target: pre-genesis
  - **Sub-PR 2 — LANDED 2026-10-08 (`SV-D` §4 steps 2a–2b, [SHARD_VIEW_FETCH.md](design/SHARD_VIEW_FETCH.md)):** the tx-range frame codec and the streaming per-tx `ContentVerify` (one transaction resident; `txid_parts()` against `txs_prunable_hash` / `txs_pqc_auth_hash`; membership against the boundary pair; maximum response length derived from the range) in `shekyl-p-fetch`, `ServedFrameHeader` and `recompute_segment_r_k` deleted from the client path; `shekyl-archival-fetch-sched` is the one `fetch()` scheduler (holder draw from `DrawableSet::at_epoch_open`, `SF-D10`; per-need exclusion; in-flight cap `N = 8`; typed outcomes) that challenge, organic and view callers enter identically, filling the view aggregate (counts + `SV-D1` `shard_hash`) from the verified body and the skeleton rows, cached per closed shard on its close-height block hash. What remains of this sub-bullet is the serve side (step 2c, the serving-store row below, `WSS-Q1`) — until it lands every fetch is a typed content miss. *Records-was:* **UNBLOCKED 2026-09-17 (`PDM-Q6` items 1–3 RULED; was blocked on it since PR #723):** the frame codec and the content-verify are **per-tx** over a **byte-bounded `tx_id`-range** body `[b_k, b_{k+1})` (`PDM-Q-F32`; fixed `T` superseded): each fetched tx is re-hashed with `Transaction::txid_parts()` and its components checked against what the node retains — `txs_prunable_hash` (exists) and `txs_pqc_auth_hash` (**both rows landed**, DRS §7.7 item 3 / S-CHAIN-W A3, PR #772). **That per-tx verifier** is what plugs into `ContentVerify`. The leaf-shard scheme — `ServedFrameHeader` (`RF-D4`) + `recompute_segment_r_k` — **does not survive** (`PDM-Q-F25`, ruled) and is deleted, not adapted. Then the scheduler that constructs `PFetchClient` (challenge and organic callers, `SF-D1`, `SF-D10`); `max_body_bytes()` re-derived as `SHARD_BYTES + MAX_TX_SIZE` (F32; ~~`T × max_tx_size`~~ superseded) (the ruling's pricing falsifier). **Q6 item 4 RULED 2026-09-18:** `SF-D8`'s content half reopened → this seam, `expected = (txs_prunable_hash, Option<txs_pqc_auth_hash>)` per `tx_id` in `[b_k, b_{k+1})`, membership against the boundary pair (F32); `SF-D7` re-keyed to `N × (SHARD_BYTES + MAX_TX_SIZE)` with `N = 8` and the `L` candidate **standing as measured** (F32 keeps `SHARD_BYTES` at 3.33 MB as the boundary metric); `SF-D1`'s addressing clause re-keyed (conclusion stands on `RF-R1` alone). Line-local edits in `ARCHIVAL_SHARD_FETCH.md` owed by the `SF-` lane. **UPDATE 2026-10-03 (`SHT-3`):** `PDM-Q6` item 5 (2026-09-23, after this row) requires the client to verify **as it reads**, one transaction resident — its falsifier is a fetch client materialising more than one transaction to verify. The `&[u8]` `ContentVerify` seam and the `SHARD_BYTES + MAX_TX_SIZE` body bound above predate it: the seam this sub-PR builds verifies per transaction while streaming, and the tx-range unit arrives with it, never as a buffered body. Two consequences it has to carry: `SF-D7`'s memory leg is `N` times one fetch's peak (one transaction of at most `MAX_TX_SIZE`, its parse, the envelope and the read buffer); and `SF-D6`'s pre-read refusal of a hostile `content-length` needs a valid maximum response length, which `W` does not give (it counts archival bytes only, and each transaction also carries its prefix and base) — derive one from the range's bounds or frame each transaction under its own (`ARCHIVAL_SHARD_FETCH.md`, `SF-D7` amendment 2026-10-03).
  - **§9.1 (c) DONE 2026-09-16 (PR #746):** W₂ on `PFetchClient` (daemon→wallet, 3.33 MB shard-0): cold n=200 p99=48.27 s; warm n=200 p99=12.26 s; soak n=1774 p99=86.06 s; widths 1/2/4/8 all valid, zero sheds; pin `shekyl_p_fetch::MAX_INFLIGHT = 8`. Falsify by `rg SPIKE-PIN rust/shekyl-p-fetch/src` returning nothing.
  - Organic draw bound `k` is `TJ-D`'s. This file stays in `docs/design/` while `L` is PROVISIONAL and Sub-PR 2 remains; the "archive when (c) pins `N`" criterion expired 2026-09-16.

- **`ChainView` has no recorded-body accessor (`PDM-Q3`'s instrument)** (`PDM-Q-F29`, 2026-09-16; [CHAIN_RULES_CRATE.md](design/CHAIN_RULES_CRATE.md) §13, DRS-E6 row). `PDM-Q3`'s instrument is the trait surface: no `ChainView` method returns recorded transaction bytes without a `CenRow` and an above-horizon marking — true by construction at `645d09dc3`, held as a standing property. Falsify by a `ChainView` method whose return type carries a `Transaction` or tx byte slice with no row named in its doc comment. The row's other two parts closed with S1 (design review 2026-11-03): a below-anchor `RuleSet` has nothing to serve once no checkpoint exists, and the census re-key of CEN-E1/E2 is done (E1 genesis-only, E2 REJECTED).
  - Target: pre-genesis

- **Skeleton block payload grows `pqc_auth_hash` — the type and its KAT landed in CS-1 (2026-10-21); the height rule is enforced in CS-2** (`PDM-Q-F28`, 2026-09-16; owner **CS**, chain sync, `P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q3, ruled 2026-10-18). **CS-1:** `shekyl_wire::SkeletonTx` carries the unprunable bytes, `prunable_hash`, `pqc_auth_hash` and the archival length, and every non-coinbase transaction of the six captured chains rebuilds its txid from those components (`sync_wire_tests`). The height rule lands with DRS-SB and is enforced in CS-2. This row closes when CS-2 enforces it. `tx_blob_entry { blob, prunable_hash }` (`cryptonote_protocol_defs.h:49-58`) and its KAT-pinned mirror `shekyl-levin::payload::block::TxBlobEntry` carry the one txid component a pruned receiver cannot compute; under `PDM-Q6` item 2 the skeleton also drops the `pqc_auths` slice, so a band-1 receiver needs **two** to rebuild the 4-part txid and verify the block's tx list — **and a third, the archival length, since `SHT-Q2`'s mixer term landed** (RULED 2026-09-29, `ARCHIVAL_SHARD_T_DERIVATION.md` §8.6: the archival length is a txid operand a pruned receiver cannot compute, supplied "exactly as it supplies its prunable hash"). **The txid-length cutover did not grow this entry, and says why:** no reader accepts a pruned entry on this wire today — the one C++ arm that rebuilt a txid from it was unreachable and is deleted with `get_pruned_transaction_hash` (§10.3) — so the transports that cutover carried are the ones with a reader (the store's skeleton rebuild, the daemon RPC reply, the wallet's block fetch, the console). The skeleton wire is built with chain sync's wire (CS-Q3: each transaction is served full or as a skeleton), and it owes both fields at once. Entry grows an `Option`-shaped field on the identity's predicate — **one field, as first ruled** (a 2026-09-22 amendment adding two length fields was retracted 2026-09-23: `PDM-Q6` item 5 RULED shards fixed-cardinality, no lengths anywhere) — **and a second, the archival length** (*not* the retracted A4 pair: one computed length, bound through the txid, not two declared ones); the receiver side is ready for both — `Transaction::hash_with_supplied_components` (`transaction/txid.rs`) takes the digest pair and the length; a `PWC-` census row records the growth; the levin KATs move. **UNGATED 2026-09-17** — `PDM-Q6` item 2 RULED: the `pqc_auths` slice is discardable, so the field exists. Owed by CS, with the CS wire; nothing upstream blocks it. Falsify by `TxBlobEntry` in `rust/shekyl-levin/src/payload/block.rs` still carrying one hash field and no length when `SF` sub-PR 2's per-tx verify lands, or by no `PWC-` row naming the growth.
  - Owner: [`P2P_3_CHAIN_SYNC_BRIEF.md`](design/P2P_3_CHAIN_SYNC_BRIEF.md) CS-Q3
  - Target: pre-genesis

- **Rename the curve tree's own segment so it cannot read as a shard: `SEGMENT_LAYER_J` → `TREE_SEGMENT_LAYER`, `leaves_per_segment()` → `leaves_per_tree_segment()`, `SegmentId` → `TreeSegmentId`, the freeze tier's names following the prefix, with `check_segment_freeze_sites.sh` and `check_consensus_invariants.sh` updated in the same commit (names approved 2026-10-04; behaviour-identical, tests unchanged; falsify by `rg 'SEGMENT_LAYER_J|leaves_per_segment\b' rust/ scripts/` returning a hit after it lands).**
  - Owner: [`ARCHIVAL_SHARD_COUNT_CUTOVER.md`](design/ARCHIVAL_SHARD_COUNT_CUTOVER.md) §B family 2, class C
  - Target: pre-genesis (event-driven: its own PR once the curve-tree worktrees open on 2026-10-04 have merged; Rick names the window)

- **The curve tree still holds a persona's pin messages and posture tables, read only by the serving witness's staleness check** (`WSS-Q18`; [WALLET_SIDE_STORE.md](design/WALLET_SIDE_STORE.md) §6.7.4 PR 5). The body-store fill is built (§6.5.10, §6.7.1). PR 5 retires the witness's curve-tree staleness reading (`store_facts`, `pruned_frozen_segments`) and deletes the pin messages (`pin_serve_set`, `pin_complete_tree_prefix`), the posture tables, and the already test-only `LeafStore::open_frozen_segment_body`, `LeafStore::prune_frozen` and `PinnedServeSet::dropped_pins`. Falsify by `shekyl-curve-tree` carrying no persona state (`WSS-18`).
  - Owner: [`WALLET_SIDE_STORE.md`](design/WALLET_SIDE_STORE.md) §6.7.4 PR 5
  - Target: pre-genesis

- **`WSS-Q1`(b) row 2 is ungraded and row 3 is unrun — the *physical-rig* blocker this row was opened for is DISCHARGED, and two different blockers stand in its place** (opened 2026-09-20; **rig blocker cleared 2026-09-27**). [WALLET_SIDE_STORE.md](design/WALLET_SIDE_STORE.md) §6.3.4 adopts `WSS-Q1`(b) **subject to** four measurements; rows 2 and 3 are the timed ones. **What is now settled:** the pinned-rig session ran 2026-09-27 on a Pi 4 Model B with a Verbatim USB-SSD, and the harness **accepted the rig** — `rig.grading: true`, with arch, userland, RAM and device enforced and the storage/thermal attestations recorded ([WSS_Q1B_BENCH_SPEC.md](design/WSS_Q1B_BENCH_SPEC.md) §7.3, records in `docs/benchmarks/wss-q1b/`). The original blocker — *"grading requires the §6.3.4 rig and the harness refuses to emit a verdict anywhere else"* — is gone, and this row no longer claims it. **What replaced it, and they are not the same blocker:** *(1) Row 2 cannot converge at its own ruled density.* `MIN_ITERATIONS` is 6, one worst-case replay iteration is ~389 s, and `MAX_WALL_SECONDS` is 1 800 — the committed record holds **five** samples, so the convergence test never ran, and §5.2's contract reports an unconverged series rather than substituting for it. The grade is arithmetically unreachable at that density, not merely slow. *(2) Row 3 has not run at all* — the open edge needs a live daemon and none was up. **The Cortex-A72 figures, which do not change:** proving **6.052 s** converged (against 1.105 s on x86, a 5.5× processor penalty, irreducible); the worst-case spend delta **388.829 s** against the **2.000 s** absolute floor, a **194×** miss whose direction is reproduced to 0.15 % across two sessions on different storage. So §6.3.4 row 2's pre-registered response — *amortized replay first* — is the landing, and `WSS-Q1`(b) reopens only if the amortized form also fails. **Rows 1 and 4 are not this row's** — `rollback_to_fork`'s refusal semantics and the `build_layers` property tests are behavioural and ride the proving-state increment. **Falsify** by **two** `schema_version`-**2** run records with `rig.grading: true`, one per edge, each cited from §6.3.4: the spend record at `budget.verdict` and the open record at the top-level `verdict`, both reading `pass` or `miss`. *The spend half now has `rig.grading: true` and reads `ungraded`, so the rig leg of the falsifier is satisfied and the verdict leg is not — which is precisely the distinction the replacement blockers name. The schema is `2`, not the `1` an earlier form of this row required: `SCHEMA_VERSION` moved when `stopped_because`'s value domain changed, and a v1 record can no longer be produced. The two schemas differ because the measurements do — the spend edge grades a ratio against a denominator and carries a `budget` object, the open edge grades an absolute and does not.*
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §7 — the spec that defines the run and holds its record schema. **Row 2's remaining blocker is no longer the maintainer's**: the rig is reachable and accepted, and what stands is a convergence limit inside the harness's own wall cap, which this lane owns. **Row 3's is the maintainer's** — it needs a daemon running on the rig.
  - Target: pre-genesis

- **The Pi 4 is the conservative interim baseline for everything; the *staker* reference class is owed, and its trigger is the settled software package structure** (doctrine recorded 2026-09-20; owner **the maintainer**, discharged at the P-store lane's cutover decision). **The doctrine:** rule 176's [Raspberry Pi 4 floor](../.cursor/rules/176-device-provisioning-floor.mdc) is the absolute conservative baseline for **all** provisioning — works-there-works-anywhere — and that is the right call to make by default. **The annotation that keeps it honest:** for **serving-path** design the Pi is a deliberate **over**-conservatism, not a deployment recommendation. An archiver runs a bonded persona with a Tor service and multi-gigabyte holdings; nobody is claiming that box is a Pi. Budgeting against one anyway is conservative and correct; what was stretched is the **authority cited**, since rule 176's floor is argued from the privacy charter (everyone must be able to run a node, so the floor is a mission commitment) and a staker's box is not that argument's subject. **So the re-grounding is a change of word class, not of design** — *"conservative interim baseline, staker class TBD"* in place of a bare rule-176 citation — applied **at next touch**, not as its own sweep, at: `shekyl-p-fetch/src/client.rs:45` (*"`8 × ~6.7 MB ≈ 53 MB` on the Pi 4 floor (rule 176)"* — the only one that names the rule), and `shekyl-sp-t3-spike/bins/pd_f2_measure.rs:40`, `:145` and `:180`, which read the Pi as the memory fit the `SF-D7` pin is taken against. The numbers stand; only their warrant moves. **The TBD, with a trigger that will arrive on its own (rule 21 shape):** the staker reference class is owed **when the final software package structure is settled**, because *what one box runs is what sizes the box*. Today an archiver's box runs `shekyld` plus the wallet process — `StakeEngine`, the serving task and Tor all co-resident. The Tier 2 `P`-store lane ([WALLET_SIDE_STORE.md](design/WALLET_SIDE_STORE.md) §6.2, §6.7) and the C++→Rust cutover together decide whether that co-residency is the shipped shape or whether `P`'s serving splits out. The moment that is settled the class is named **against a known load**, so the reference hardware is a **measurement, not a guess** — which is exactly the discipline that produced the Pi floor in the first place, applied at the staker tier once the machine has a job description. **Rides this row's discharge:** rule 176 gains a scope clarification separating the universal node floor from a staker reference class. Deferred deliberately — nothing needs it sooner, and writing it before the class has a load would invent the number the trigger exists to measure. Falsify by `rg -n 'Pi 4' rust/shekyl-p-fetch rust/shekyl-sp-t3-spike` returning a site that still cites rule 176 as the warrant for a serving-path budget after that file's next substantive edit, or by a named staker reference class existing anywhere while this row is open.
  - Owner: [`WALLET_SIDE_STORE.md`](design/WALLET_SIDE_STORE.md) §6.2
  - Target: pre-genesis
  - Owner: [`WALLET_SIDE_STORE.md`](design/WALLET_SIDE_STORE.md) §6.3.4 — where the rig pins are stated; the doctrine discharges at the P-store lane's cutover decision, which that section's questions carry

- **The open-edge bench has no corpus with realistic block weights, so its volume term is untested rather than measured** (2026-09-20, found by running it; owner **the `WSS-Q1`(b) bench**, [WSS_Q1B_BENCH_SPEC.md](design/WSS_Q1B_BENCH_SPEC.md) §7.2). The first live run against `shekyld --regtest` projected **0.197 s** over the 790-block buffer against a 5 s threshold. **Its `round-trip bound` attribution has been withdrawn** (2026-09-20): it came from clamping `floor × round_trips` to the total, and at the measured values the floor term *exceeds* the projection, so the clamp manufactured a 100 % round-trip share out of two instruments disagreeing. What survives is the **measured** half — `2.0` round trips per block, read from each block's shape — which is the empirical support §6.3.4 row 3's amendment actually needs. It does not go far enough to read as headroom, for a reason the record states in its own numbers: **regtest blocks are coinbase-only**, so the fetch makes exactly `2.0` round trips per block instead of three (`get_transactions` is never called), and each block carries **1 432 B** decoded. A worst-case block is three orders of magnitude larger and pays the third call, so the measured attribution is as much an artifact of an empty corpus as a finding about the path. **What is owed:** a regtest corpus whose blocks carry non-miner transactions at realistic weights, which coinbase mining cannot produce — it needs a wallet spending into the blocks, the machinery `fcmp_spend_e2e` and the regtest e2e suite already have. **The harness no longer lets a thin corpus read as a pass:** `open_edge` measures the sampled blocks against the graded density and **withholds its verdict** below half of it, so the live run reports *"1432 B/block measured vs 300000 graded (0.5 % — TOO THIN TO GRADE)"* instead of 0.19 s and a green tick. **What the corpus is now for (amended 2026-09-20 with `WSS_Q1B_BENCH_SPEC.md` §4.4's density ruling):** not to grade the adversarial window — that is an accepted rule-80 long-tail, because 790 blocks at the 2 400 000 ceiling is ≈ 1.9 GB decoded and no hardware refetches it in 5 s — but to **locate the crossover**: the per-block density at which the 5 s budget stops holding. The ruled grading point is the full-reward zone (300 000 weight, ≈ 237 MB over the buffer, ~47 MB/s decoded), chosen because the measurement there can still surprise; the crossover says how much margin that choice actually has, and is the evidence that would reopen the nominal under rule 21. Falsify by an `open_edge` record whose `projected_round_trips / blocks_projected` is 3.0 and whose `density.sufficient` is true, or by a recorded crossover density.
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §7.2
  - Target: pre-genesis
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §7.2 — the bench's own spec; the untested volume term is a gap in its corpus, not in a consumer

- **Lift the "grade where the measurement can still surprise you" criterion out of the `WSS-Q1`(b) bench spec once a second bench needs it** (2026-09-20; owner **whichever bench picks a corpus point next**). [WSS_Q1B_BENCH_SPEC.md](design/WSS_Q1B_BENCH_SPEC.md) §4.4 states it in general terms with its checkable shape — a table showing both rejected rungs are foregone — but it lives in a **lane** document, where a future bench author has no reason to look. **Deliberately not minted as a cursor rule now** (rule 21, and the reason is rule 15's): a rule with one instance has no oracle, and this criterion has been applied exactly once. **Trigger, and it will arrive on its own:** the next bench that must choose a corpus point, input size or load level either cites §4.4 — in which case the criterion has two instances and earns a home that is not a lane doc — or does not, in which case the miss is the evidence that it needed one. Ratified as the general form by the maintainer 2026-09-20, above the UX argument that originally selected the same value. Falsify by a second bench citing §4.4's criterion, or by a numbered rule stating it.
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §4.4
  - Target: pre-genesis
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §4.4 — the criterion's current home; it lifts out of this doc when a second bench needs it, and until then this is the doc that states it

- **Standing lesson, home unresolved: a gate that exists but does not bite its graded subject** (ratified 2026-09-20 on three instances; owner **the maintainer**, because the ledger is outside this repo). **The defect class:** the gate is real, the test is real, review signs it off — and the artifact whose correctness the verdict rests on is untouched by any of it. **Three instances, all in the `WSS-Q1`(b) bench, all found by its own author auditing what the claims rested on rather than by review:** the `--grade` rig refusal enforced arch, userland and RAM while `cpu_model` was captured and never compared, so any aarch64 host with 7.5 GB passed as the pinned Pi 4; `prover_pin.revision` compiled as `None` and its `.git/HEAD` watch named nothing in a worktree, where `.git` is a file; and the `proof::verify` red-bite covered the control arms and the depth-3 unit tests while `proof::verify` appeared **nowhere** in either binary, so the depth-6 graded path went unchecked and `paths_verified` came from `prove()` returning. **Why it survives review:** each looks like coverage from outside — there *is* a gate, it *does* pass — and the subject it misses is invisible from the gate's own side. **The test that catches it at birth, in one sentence:** *point at the graded artifact and ask which check touches **it**, by `file:line`* — not "is there a check", but which check on which object; an answer naming a sibling (the control arm, the fixture, the crate version) is the defect. **Two follow-through disciplines that make a fix hold:** *refuse, don't annotate* (an unverified graded path produces no record; a failed byte read produces no bytes, not `(0, 0)` — so a clean exit means what a reader assumes), and *keep the claims separate* (verification earns *well-formed*, a control earns *cost-equivalent*; good news must not launder an adjacent claim). It generalizes the tautology-gate note — a gate surviving as a tautology displays green forever — and is the bench-side twin of a map row asserting a state the territory left. **In-repo home if it graduates:** [`47-gate-subject-assertion`](../.cursor/rules/47-gate-subject-assertion.mdc), which today says a gate must assert its **subject exists**; this adds that the subject must be the **graded** one. Not minted as a rule edit here — the cursor rules are the maintainer's, and the same deferral applies as to rule 176's scope clarification. Falsify by the lesson appearing in rule 47 or in whatever artifact the citation row below resolves `principles-and-learnings` to.
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md)
  - Target: pre-genesis
  - Owner: [`WSS_Q1B_BENCH_SPEC.md`](design/WSS_Q1B_BENCH_SPEC.md) §6 — **an interim carrier, not the lesson's home.** The three instances were found here, and this row's subject *is* that no lessons ledger exists in-repo to own it; it moves the moment one does

- **`principles-and-learnings` is cited as a genesis-frozen authority and resolves to nothing** (found 2026-09-20 while filing the lesson above; owner **the maintainer**, because only they know the referent). [ARCHIVAL_PRUNED_DAEMON_MODE.md](design/ARCHIVAL_PRUNED_DAEMON_MODE.md):1137 — and its copy at [ARCHIVAL_PRUNED_DAEMON_MODE_ROUND.md](completed/ARCHIVAL_PRUNED_DAEMON_MODE_ROUND.md):2365, both introduced 2026-09-12 — open §4 *"Do not re-derive: read, cite, build on"* with **"Genesis-frozen decisions in `principles-and-learnings` and the consensus census."** **The list has seven entries; six carry working links to real documents. This one is the exception, and it covers the highest-stakes category in it.** `principles-and-learnings` exists nowhere in `shekyl-core` (no file, and **no deletion in git history** — it was never here), nor in `shekyl-dev` or `shekyl-web`. Its sibling in the same sentence, *the consensus census*, does resolve — `CONSENSUS_RULE_CENSUS_1/2/3.md` — it is merely unlinked. **Why this matters beyond tidiness:** a reader is instructed **not to re-derive** these decisions and is sent to an authority they cannot open, which is the one instruction that cannot be followed safely — the alternative to reading it is re-deriving it, which §4 exists to forbid. **Not repaired here, and the blocker is named** (rule 22): the referent is unknown to this lane. The name reads like a Cursor-side memory or rules artifact rather than a repo document, in which case the fix is to say so at the citation — an external authority named as external is followable, a broken repo link is not — or to replace it with the in-repo document that actually holds the genesis-frozen decisions. Guessing between those would mint a wrong citation in a ruled charter. Falsify by §4's first bullet naming an artifact a reader can open, or by `principles-and-learnings` existing at a stated path.
  - Owner: [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](design/ARCHIVAL_PRUNED_DAEMON_MODE.md) §4
  - Target: pre-genesis
  - Owner: [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](design/ARCHIVAL_PRUNED_DAEMON_MODE.md) — the document carrying the dangling citation; the referent is the maintainer's to name, but the broken cite lives here and the fix lands here

- **RULED BY MEASUREMENT 2026-09-22 — Windows exposes no per-process socket ceiling, so UNKNOWN there is a CORRECT report, not an unimplemented port. macOS remains a port.** `--in-peers` unset is a Rust decision (`InboundCeiling`): POSIX `getrlimit`, a Linux `/proc/self/fd` count, and a named no-per-process-ceiling on Windows. A soft limit of zero is a ceiling of zero. An unreadable limit or count, an unlimited rlimit, or headroom past the admission counter is unbounded, and the daemon warns with that reason rather than substituting a number. **Measured natively on Win11 23H2 (10.0.22631.7517), MSVC, by the Windows seat:** a single process opened **200,000 sockets with no failure and no error** — the loop stopped at the harness's array cap, not at a refusal. **`_setmaxstdio` is unrelated in both directions**: run 1 passed 200,000 with the CRT limit at its 512 default, and raising it to 8192 produced an identical count. Handles tracked sockets 1:1 (100,000 sockets → 100,724 handles, returning to 723 on close). **So there is no per-process quantity to read**, and the helper returning 0 reports the platform accurately. **The Windows warning now says so** — *"exposes no per-process descriptor limit"* rather than *"cannot read"*, because a failed-read framing would send the next maintainer hunting for an API that does not exist; the non-Windows arm keeps the failed-read wording, since there it is true. Both arms now also name the risk (*"will accept inbound peers without limit"*), since *unbounded* reads as generous rather than as absent to anyone without this row's history. **A CORRECTION TO THIS ROW'S OWN DECODING TABLE, and it would have produced a false finding.** The probe brief said *"`WSAENOBUFS` (10055) → non-paged pool, a SYSTEM resource."* **On the measured box that was wrong.** A connected-socket run failed at 15,306 with `WSAENOBUFS`, exactly as predicted — but instrumenting instead of reading the error off the table showed non-paged pool had moved **8.5 MB across 15,310 connections (~580 B each), with 2.6 GB already in use and 35 GB RAM free**, nowhere near exhaustion, while **15,422 of 16,384 ephemeral ports were consumed (94%)**. The error was the **client** side running out of source ports. Taking the table at face value would have filed *"system pool bounds connections at ~15k"* — a loopback artifact that says nothing about inbound capacity. **A loopback test cannot measure inbound capacity at all**, because every connection burns a local ephemeral port; an accepted socket's uniqueness comes from the remote side, so inbound consumes none. **This also rules the `MaxUserPort` question: the dynamic range bounds OUTBOUND, not inbound.** **And it invalidates loopback as an instrument for this class of question on EVERY platform, not just Windows** — an accepted socket is distinguished by its remote endpoint, so accepting consumes no local ephemeral port, but with both sides on `127.0.0.1` the client's range binds first and nothing about accepting is exercised. Recorded in the rig's own header (`inbound_cost_bench.rs`) so the next person sweeping it does not read a port stall as a daemon property; the ranges are ~28k on Linux and ~16k on Windows, and a real capacity measurement needs multiple source addresses. **Dispositions, with what was measured versus read marked as the seat marked it:** CRT stdio limit — **ruled out, verified both directions**. Ephemeral ports — **outbound only, verified**. Non-paged pool — real but very distant (~580 B per established connection, measured), and **system-wide rather than per-process, so it cannot yield a per-process ceiling**. Per-process handle table — not reached at 200,000; the commonly cited ~16M figure is **unverified and not asserted**. Desktop heap — **not tested, no guess offered**. **Scope, stated as the ruling rather than as a footnote: this is "no per-process ceiling ON THIS BUILD", not "on Windows."** One machine, one build (Win11 23H2 10.0.22631.7517, client SKU). **Server SKUs differ in non-paged pool sizing and sometimes in dynamic-port configuration**, so a Server measurement could move the distant bounds even though it is unlikely to mint a per-process ceiling that does not exist on client. Neither `MaxUserPort` nor `TcpNumConnections` was set on the measured box — both at OS defaults — so a deployment that sets them has not been measured either. **CONSEQUENCE — this promotes `PWD-B1`.** With no *count* available on a shipped platform, a **rate is the only inbound bound Windows offers**, which moves the token bucket from a policy refinement to the only available mechanism there. That is a materially stronger claim on B1's priority than the framing it carries today, and B1's row should inherit it. **STILL OPEN:** *(a)* **macOS is a port and remains one** — `getrlimit` works; only the descriptor count needs `proc_pidinfo` / `PROC_PIDLISTFDS`. *(b)* **DISCHARGED 2026-10-06 — read on a live Windows daemon; the arm is still `NO_PER_PROCESS_LIMIT` and the text fires as reviewed, but it does not print at the shipped default and the risk clause recorded here was removed a day after it landed.** Record and evidence: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) §PWD-B1. *(c)* Offered and not taken up: a desktop-heap arm, and a multi-source-IP run to push past the 16k loopback ceiling and put a real number on concurrent **accepted** sockets.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B1 (the safety bound's unbounded cases, `INPUT_GRAMMAR.md` IG-Q40)
  - Target: pre-genesis

- **A Windows node's inbound connections are bounded by rate only, not by count.** Windows has no per-process descriptor limit, so the inbound ceiling resolves `Unbounded(NoPerProcessLimit)` (`shekyl-p2p/src/descriptors.rs`, `shekyl-peer-policy/src/inbound_ceiling.rs`); the per-connector and per-host accept-rate bound (#1226, `shekyl-transport-layer/src/accept_rate.rs`) covers clearnet accepts on every platform, and Tor accepts take no rate bound by design: they rely on the onion service's proof-of-work (`accept_bound` is `AcceptBound::OnionPow` for Tor). Whether a count bound is owed on Windows is PWD-B1's; evidence is in [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) §PWD-B1.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B1
  - Target: pre-genesis

- **The inbound-cost rig has an unexplained ceiling at 119 of 128 requested peers, reproducible across two dissimilar machines.** `rust/shekyl-levin/tests/inbound_cost_bench.rs` requested 128 simulated inbound peers and held exactly **119** on both arms: x86-64 (i9-11950H, binary `sha256:b6ef828bff7be8ba…`) and aarch64 (Pi 4 Model B, binary `sha256:56581fd3930fae10…`), both built from the tree at `ae88638d7`. **It is not the per-host cap** — verified directly in both binaries: the refusal string and the `has_too_many_connections` symbol are absent, and the one `max-connections-per-ip` string is the `REMOVED_FLAGS` retirement row. **It is not `--in-peers`**, which resolved to `UINT32_MAX` on those runs. **Identical on two machines with different core counts, memory hierarchies and architectures rules out timing and resource pressure and points at something structural** — in the harness's peer threads, or in the connection path itself. **Not chased**, because it does not move the slope the measurement's conclusion rests on (per-connection cost, which the marginals compute against the *live* count, not the requested one). **A CANDIDATE CLASS, now demonstrated rather than hypothesised:** *the harness constrains the measurement in a way unrelated to the daemon.* On 2026-09-22 a loopback run on Windows stalled at 15,306 with `WSAENOBUFS`, and the cause was the **client's** ephemeral-port range (15,422 of 16,384 consumed) rather than the buffer exhaustion the error names — an instrument artifact that would have been filed as a daemon property. **Source-port exhaustion is the wrong magnitude for 119 and is NOT this cause**, but the class it belongs to is no longer speculative, and the harness — peer threads, per-thread sockets, a 500 ms read timeout, `is_finished()` as the liveness test — is where to look first. **Recorded so the next person to reuse the rig starts from the observation rather than rediscovering it as a bug.** Discharge by naming the mechanism, or by the rig reporting a per-peer failure reason instead of a bare count.
  - Owner: [`SHEKYL_P2P_PROTOCOL.md`](design/SHEKYL_P2P_PROTOCOL.md) PWD-B1 (per-session inbound cost, `INPUT_GRAMMAR.md` IG-Q40)
  - Target: pre-genesis

- **`notify-reorg` and `notify-block-rate` have no pusher; their rows are judged and their commands never run.** The Rust notify runner (`rust/shekyl-daemon/src/notify.rs`, DC-Q14) owns all three commands, but only `notify-block` has a source: the chain's tip watch. The C++ event sites DC-Q14 named for the other two never called the exports (nothing in the tree ever did), and they are deleted with the C++ host (the p2p remnant cutover, 2026-11-05). Ingest's deep-reorg watch carries a different shape (it fires only past the lock window), and no Rust monitor measures the block rate. Blocked on a ruling of what each event *is* in the Rust node (which reorg depth, which rate window) — falsify by a `drive_reorgs` / `drive_block_rate` beside `drive_blocks` whose test spawns the row's command from a Rust event. Until then an operator who sets either row gets a silent no-op, which rule 82 refuses: the alternative, deleting the two rows from the grammar, is the same ruling's other arm.
  - Owner: [`DAEMON_CONFIG_CUTOVER.md`](design/DAEMON_CONFIG_CUTOVER.md) §2.10 (DC-Q14)
  - Target: pre-genesis

- **`dev-pow-seed-epoch-blocks` and `dev-pow-seed-epoch-lag` are judged and arm nothing.** `shekyl-daemon`'s `levers.rs` parses both regtest rows, but the Rust validator pins the seed epoch (`SEEDHASH_EPOCH_BLOCKS` and `SEEDHASH_EPOCH_LAG` in `shekyl-difficulty`, CEN-D3) and reads no lever, and the C++ seed-height export that read the recorded pair is deleted with the C++ host (the p2p remnant cutover, 2026-11-05). An operator who sets either row on regtest gets a silent no-op, which rule 82 refuses. Blocked on a ruling: arm the pair in the validator's regtest schedule, as the settlement-epoch row is, or delete the two rows from the grammar. Falsify by a regtest test whose seed height moves with `dev-pow-seed-epoch-blocks`, or by `rg dev-pow-seed-epoch` finding no row.
  - Owner: [`INPUT_GRAMMAR.md`](design/INPUT_GRAMMAR.md) "Environment levers (regtest only, IG-8)"
  - Target: pre-genesis

- **A compiled-in seed that goes unreachable costs every node a connect-failure and a suppression (a flat 3600s on the C++ host; the Rust dialer's ladder since 2026-11-05), and nothing on the fleet notices.** Observed 2026-09-21: `seedeu` (45.77.66.189) was closed on `12021` from five independent vantage points while its daemon was **active and bound to `0.0.0.0`** — every host-side health check passed throughout. It has since **recovered**, so the cause was a transient provider outage and not the standing misconfiguration first inferred; **the impact claim survives the cause being corrected**. It also **composed with a sibling row** (the flat-hour refusal window, closed 2026-11-05 when the Rust dialer's cooldown ladder — two minutes doubling to one hour, `shekyl-transport-layer`'s `profile::COOLDOWN` — replaced the C++ host's flat hour): a dead seed costs a partition slot *and* a suppression that grows per failure, so the reachable set shrinks twice from one outage. **What is owed is DETECTION, not a firewall fix.** Related: three systemd unit conventions are live on the fleet (`shekyld-testnet.service`, `shekyld.service`, `shekyld-testnet-rpc.service`), so a health check keyed on one name reports a running daemon as down — which happened during this survey. **The survey data and the sampling lesson are in the owning plan doc** (PWD-I7, fleet survey). Falsify by a fleet probe finding every compiled seed reachable from off-fleet, or by any existing alarm having fired on this.
  - Target: pre-genesis
  - Owner: [`P2P_3_IMPLEMENTATION_ROUND.md`](design/P2P_3_IMPLEMENTATION_ROUND.md) — fleet reachability is the round's operational surface

- **curve25519-dalek moves to 5.x when the stack can take it; until then RUSTSEC-2026-0620 is ignored (`CA-6`).** No shipped build compiles the advisory's AVX-512 backend in. The blocker (2026-12-08): 5.x's `Scalar` does not implement `PrimeFieldBits`, which `Ciphersuite::F` and multiexp need on the Ed25519 scalar, and the ecosystem's replacement is unsettled (upstream monero-oxide issue 219; curve25519-dalek issue 937).
  - Owner: the structural lane (from the crypto-audit lane, 2026-12-08) — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §6 (exposure, the four reopen triggers; the ignores are in `rust/.cargo/audit.toml` and the fork's `deny.toml`)
  - Target: pre-genesis

- **The GUI wallet's release job refuses to run unless its core pin contains `a7a45540c0`, so the spend path is gated from the next GUI release on.** #1728 (merged as `a7a45540c0`) made the branch gate's spend subject, `ca7-spend`, required in the GUI wallet's executable (`CRYPTO_AUDIT.md` §2.2). The GUI's release job runs core's gate from its pinned core, so a pin before that merge builds a release whose spend path the gate does not require. The job checks `git merge-base --is-ancestor a7a45540c0 <pin>` before it builds and refuses otherwise. Falsify by the GUI release job carrying that check and refusing a core pin that does not contain `a7a45540c0`.
  - Owner: the GUI sync lane, in `shekyl-gui-wallet` (Rick, 2026-12-11) — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §7 (`CA-7`: the spend path's branches, gated in every binary that holds them)
  - Target: pre-genesis

- **Retire `HybridX25519MlKem`'s public `KeyEncapsulation` impl (`rust/shekyl-crypto-pq/src/kem.rs`), a test fixture no production path calls (Rick, 2026-12-11).** Its `keypair_generate` and `encapsulate` draw an `OsRng` scalar that is not wiped, and its comment names the deleted C++ `generate_pqc_key_material`. The production DH is `output.rs`: `construct_output` (the ephemeral DH in `encapsulate_from`) and `x25519_shared_secret`, which the scan's decapsulation runs (`AUDIT_SCOPE.md`'s DH review). Its users today: the tests of `shekyl-crypto-pq` and `shekyl-block-template`, which move to a test-support fixture; `shekyl-crypto-pq`'s `pqc_rederivation` bench and `shekyl-chain-ingest`'s `block_template_iai` bench; and the fuzz targets `fuzz_kem_decapsulate`, `fuzz_construct_output` and `fuzz_scan_malformed_ct`. The benches and the fuzz targets run the production functions (`construct_output`, the scan's decapsulation and `x25519_shared_secret`). Its own pull request. Falsify by no non-test caller of `KeyEncapsulation` remaining, and the fuzz targets calling the production path.
  - Owner: the structural lane (Rick, 2026-12-11) — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) (the crypto audit's follow-up; the production DH path is [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md)'s)
  - Target: pre-genesis

- **Constant-rate ownership work in sync, so T8's attacker cannot time which blocks pay the wallet (`CA-8a`, `CA-8b`, `CA-8d`; Rick, 2026-12-08).** The scan only queues a recognised output. Every block runs a fixed number of slots doing the full owned-output work on a queued output or on random inputs. The curve tree's writes for owned outputs, the final-spend commit and the held set's publish go out on the same cadence in a fixed shape. Catch-up sync runs the slots per scanned block, then drains at the fixed rate. The slot count is sized, and its CPU measured, on the floor device. The design states the queue's bound, the drain's stop rule, and when recovered funds become visible. Falsify by (Rick, 2026-12-10): equal public histories run through wallets with different ownership, over an empty queue, a backlog, catch-up, a restart and a reorg, measured through the last write and the readiness publish, read flat in registered sessions on the floor device and the x86 host.
  - Owner: the wallet lane — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §8 (`CA-8a`, `CA-8b`, `CA-8d`: findings, close criteria)
  - Target: pre-genesis

- **The staking persona scan's discovery work becomes fixed-work (`CA-8c`); SP-1a's deferral of constant-time scanning is reopened by its own criterion (a) (Rick, 2026-12-08).**
  - Owner: the wallet lane, with the persona scan's design — [`ARCHIVAL_BOND_2D1_PSCAN_PLAN.md`](design/ARCHIVAL_BOND_2D1_PSCAN_PLAN.md) (SP-1a) and [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §8 (`CA-8c`)
  - Target: pre-genesis

- **ML-KEM decapsulation in sync can follow ownership where CA-4's gap shows (`CA-8e`).** On the Tiger Lake laptop an invalid ciphertext decapsulates slower, and in sync every output not addressed to the wallet is one, so CA-4's acceptance on the RPC channel's bounds does not carry over to sync. Falsify by: a registered dynamic run of owned against not-owned outputs in the release profile, on x86 hosts that include the Tiger Lake family, with its minimum detectable effect registered before it runs (Rick, 2026-12-10), read against the owned-output work the constant-rate slots carry.
  - Owner: the RPC connection security lane — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §8 (`CA-8e`)
  - Target: pre-genesis

- **CA-4's band re-baselined at rustc 1.97.1.** The band (8 runs of H3, reopen above 43.18 ns at crop 30) was read from a binary built at rustc 1.94.0; on a toolchain change the band is re-baselined (Rick, 2026-12-10): H3 rebuilt at the new toolchain, 8 runs on the laptop by the band's protocol, the new SHA-256 and band recorded. The laptop's RT-P4 run at 1.97.1 (`|t|` 2.08 on `valid-vs-invalid`) is information, not a band reading. Falsify by: `CRYPTO_AUDIT.md` §4 naming a 1.97.1 H3 binary's hash and its band.
  - Owner: the RPC connection security lane — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §4 (`CA-4`: the band and its re-baseline)
  - Target: pre-genesis (due: before the next release cut; the release checklist reads the harness against the band)

- **The multisig receive path does extra work for an owned output, and nothing in sync calls it yet (`CA-8f`).** The pull request that calls it from sync shows it adds no owned-only time signal, on the constant-rate cadence.
  - Owner: the wallet lane — [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §8 (`CA-8f`)
  - Target: pre-genesis

- **One surge factor at every tree depth: how is the surge bound derived dynamically, so it is not a constant signed at the deepest legal depth? (Rick, 2026-11-28 and 2026-11-29; gated before genesis).** S = 2 (C2-R2 Q3, re-signed 2026-11-28) is a placeholder held by ruling until this round. It is set for the deepest legal tree: verification cost per weight byte rises about threefold from depth 2 to depth 14 while weight barely moves (floor `surge_max` 5.80 at depth 2, 2.02 at depth 14, `gap7_block_verify_pi4_rust_20261128T062911Z.txt`; 2.012 at depth 14 with #1575's RandomX, `gap7_zone_recheck_pi4_rust_20261129T061205Z.txt`). So one weight limit is set for the worst depth, and today's chain is charged for a depth it will not reach for decades, if ever. S is not re-swept before this round (ruled 2026-11-29). The round's question is how the bound follows the chain rather than being signed once. One candidate is that weight carries a membership-proof verification charge, as it does for range proofs, so that one S holds at every depth (`ICD-Q6`); it is a candidate, not the round's scope. Whatever the round chooses must cover what it does to fees as the tree deepens, and to the input cap, the generator counts and the exit reserve, which all recompute from the weight model. It is not a table of S by depth (rejected 2026-11-08). Falsify by: a surge bound derived from the chain's own state and ratified, or a ruling that keeps S a constant signed at the deepest legal depth. CMV-Q8 proposes bringing both studies to EUP-5 G. See the [curve margin round](design/CURVE_MARGIN_ROUND.md).
  - Owner: EUP-5 G ([`ECONOMY_UMBRELLA_PLAN.md`](design/ECONOMY_UMBRELLA_PLAN.md) §1), with `ICD-Q6` ([`CEN_I4_INPUT_CAP_DERIVATION.md`](design/CEN_I4_INPUT_CAP_DERIVATION.md)) as one candidate
  - Target: pre-genesis

## Post-genesis

Exceptional deferral with a named blocker. This list stays tiny.

- **Hardware-offload wallet capability.** Signing offload to a hardware device, as a wallet capability. Named blocker: no vendor ships firmware that signs hybrid ML-DSA-65 + Ed25519 over FCMP++ witnesses. Zero code exists by design (rule 23 DEFERRED): the v1 envelope layout will be designed against a real device, not guessed in advance. Unused v1 capability bytes are RESERVED in [`WALLET_FILE_FORMAT_V1.md`](WALLET_FILE_FORMAT_V1.md) without naming this feature.
  - Target: post-genesis

- **PQC multisig hardware-wallet integration / BIP-39 derivation parity.** Named blocker: vendor SDK availability and outreach; `HARDWARE_WALLETS.md` authoring is the prerequisite.
  - Target: post-genesis

- **Offline schema-aware prune/copy tooling (rule-21 reversion clause).** `shekyl-blockchain-prune` retired (inert since LMDB v6: version guard pinned at 5; copy list held 16 of 49 tables), and `shekyl-mdb-copy` went with LMDB. Reopen on post-genesis operator demand for an offline compact the daemon's own discard cannot serve, or when S-PRUNE reaches execution in [`DAEMON_REDB_STORE.md`](design/DAEMON_REDB_STORE.md) — then rebuild in Rust with the table set derived from the schema source of truth, never hand-maintained (precedent: the `SHEKYL_LMDB_TABLES` X-macro, rule 47).
  - Target: post-genesis

- **Horizontal scaling via stateless actor pools / signed actor-patch over staker P2P.** Named blocker: no production load or staker P2P distribution surface at genesis; not a lattice/V4 item.
  - Target: post-genesis

- **Transaction replacement / fee-bump (RBF/CPFP-equivalent).** Named blocker: fee-bump only matters under fee competition, and genesis launches on the adaptive floor with empty mempools; the submit lifecycle already keeps a stuck transaction funds-safe (it is offered again until judged, and ends at its end date). Reopen on observed stuck-transaction incidence on the live network.
  - Target: post-genesis

- **MFA / hardware-token integration for wallet file decryption.** Named blocker: same vendor/device class as the hardware-offload deferral above — no token decision exists to design against, and the wallet file already ships Argon2 passphrase encryption at genesis.
  - Target: post-genesis

- **Wallet on network filesystems (NFS / SMB): advisory lock + atomic-rename semantics.** Named blocker: lock and rename guarantees are filesystem-implementation-specific and need real deployments to test against; no pre-genesis user has network-filesystem wallet state to protect.
  - Target: post-genesis

- **Multisig: an online mailbox for ceremony files.** DEFERRED (rule 23, R-9 ruled 2026-11-12): files are the only transport and the wallet moves no bytes; the three-relay, operator-directory and heartbeat design is removed from `PQC_MULTISIG.md` §12.4. Named blocker: evidence that file-based sessions are what stops groups from spending. Reopen from an outbound-only mailbox over Tor with a per-intent drop-box address. Zero code exists.
  - Target: post-genesis
  - Owner: the multisig protocol — [`PQC_MULTISIG.md`](PQC_MULTISIG.md) (§12.4, R-9)

- **Multisig: a rate limit on proposals.** DEFERRED (rule 23, R-19 ruled 2026-11-15): `PQC_MULTISIG.md` §11.6's per-signing-key limit is deleted; under file transport a proposal costs work only when a human imports it, files are size-capped and inputs are reserved by one live intent at a time. Named blocker: a transport that delivers files without a human (a mailbox or relay), where unattended verification work is the cost again. Zero code exists.
  - Target: post-genesis
  - Owner: the multisig protocol — [`PQC_MULTISIG.md`](PQC_MULTISIG.md) (§11.6, R-19)

- **Multisig: 1-of-N with provable attribution.** DEFERRED (rule 23, R-11 ruled 2026-11-12): either of two people can spend with separate keys, and it is provable which one did. E′ refuses `m < 2` and cannot deliver this honestly: the dealer generated every member's keys, and whoever built an output (for change, a group member) can derive every member's per-output signing key for it, so the attribution is forgeable by either party. Named blocker: per-output keys only the recipient can derive (the sender-known-seed round in core: [`PQ_OUTPUT_KEY_CUSTODY.md`](design/PQ_OUTPUT_KEY_CUSTODY.md), `OKC-Q1` ruled 2026-12-23, its multisig group anchor owed by Round 1). Zero code exists.
  - Target: post-genesis
  - Owner: the multisig protocol — [`PQC_MULTISIG.md`](PQC_MULTISIG.md) (§5.1, R-11)

- **Cover traffic on Tor rests on Tor's classical encryption.** An adversary who records a node's guard connections now and holds a quantum computer later can peel Tor's layers and tell the carrier's real windows from its dummies, which names past senders. Clearnet is not exposed this way, since its Noise layer is hybrid with ML-KEM. Wrapping the carrier's Tor sessions in Noise would close this, at a latency cost nobody has measured; Tor adopting a post-quantum handshake would close it without us. Traffic sent before a fix stays exposed. Named blocker: Tor's encryption holds for now, and the Noise-over-Tor latency has to be measured against the carrier on Tor, which the cover-traffic lane has not built (Rick, 2026-11-15).
  - Target: post-genesis
  - Owner: the Tor cover posture — [`TOR_COVER_POSTURE.md`](design/TOR_COVER_POSTURE.md) (TRC)

- **A channel onion published by the daemon.** DEFERRED (rule 23, Rick 2026-12-10): `shekyld`'s managed Tor publishes an onion for P2P alone, and its channel listener has none. An operator who wants the channel over Tor forwards an onion from their own Tor to the listener and gives wallets `daemon-socks`, the documented path, which stays supported. Named blocker: no demand for it; it reopens only on a real user's request. Zero code exists.
  - Target: post-genesis
  - Owner: the RPC channel — [`RPC_CHANNEL.md`](design/RPC_CHANNEL.md) (RT-W12's onion leg)

## V4

Lattice-only transition, 2–5 years, gated on NIST (or successor) actually
approving primitives such as lattice threshold signatures.

- **Lattice-only spend / drop hybrid classical half** once a NIST (or successor) lattice signature and (if needed) lattice threshold scheme are actually approved and implemented. Not a parking lot for unrelated work.
  - Target: V4

- **A v3 output's post-quantum key is not its recipient's alone, so no V4 rule may let that key decide by itself.** The key and the record's blind derive from the KEM shared secret, which the output's creator holds, as does anyone shown an outbound proof of its transaction, every holder of a multisig intent, and everyone for a genesis output. Under `PL-D5` as named, or a lattice-only spend that keeps the per-output key as the authorisation, each of them can take the output. Ruled as `OKC-Q1` (Rick, 2026-12-23): the record binds an anchor of two recipient-held claim keys and the amount, built before genesis. This row is what V4 inherits: a claim requires a claim key's signature, and an output created before that build binds none. A claim also reveals the output's shared secret and its `x`, and the verifier computes the key image itself and refuses a spent one: after a break an output key splits many ways, so a key image is otherwise not unique (`OKC-F9`, `PQ_OUTPUT_KEY_CUSTODY.md` §12.7). The switch's own design must also move, before it takes effect, every output whose record its recipient did not build and that its wallet has not yet swept: until the switch such an output is harmless; after it its recipient could not claim it, and a sender who wrote its own anchor into the record could (`PQ_OUTPUT_KEY_CUSTODY.md` §12.5).
  - Target: V4
  - Owner: the output key custody round — [`PQ_OUTPUT_KEY_CUSTODY.md`](design/PQ_OUTPUT_KEY_CUSTODY.md) (`OKC-Q1`)

- **The break switch: how the chain stops accepting v3 spends and accepts only claims** (Rick, 2026-12-23). Binding a recipient-held key into the record protects claims, not live spends: after a break, an output's creator with a discrete-log oracle reads `b` from `B` and already holds the per-output ML-DSA key, so a v3 live spend stays open to it. V4 designs the switch: its trigger or a scheduled sunset, and what happens to transactions in flight. CMV-Q7 asks about earlier design. The target remains V4. See the [curve margin round](design/CURVE_MARGIN_ROUND.md).
  - Target: V4
  - Owner: the output key custody round — [`PQ_OUTPUT_KEY_CUSTODY.md`](design/PQ_OUTPUT_KEY_CUSTODY.md) (§5.2)
