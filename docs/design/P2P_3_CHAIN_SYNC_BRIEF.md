# Chain sync — headers-first sync in Rust: Round 0 (`CS-`)

**Families (registered in `IMPLEMENTATION_INDEX.md` §2, rule 194):** **`CS-Q`** (questions, ruled here) and **`CS-F`** (findings). Grep surface: `rg -n -e '\bCS-[QF]'`, because the serve-credit findings family `SCS-F` contains `CS-F` as a substring. `CSR-` is a separate family.
**Ground:** `dev` at `24961a9a8` (2026-10-19), after #1101 (DRS-X Round 0), #1088 (the daemon-config cutover) and #1102 (the Rust pool); DRS-X PR 2 (#1123, open) read at `e3180b665` for the door's `BeyondCap`. The handler is 2,669 + 228 lines; `block_queue` is 651 (`.h` 115 + `.cpp` 536); `cryptonote_protocol_defs.h` is 300.
**Status:** **CS-5, the cutover, is implemented (2026-11-01, #1237):** live sessions sync through the Rust owner, which the node owns and the seam's bind attaches; the C++ handler keeps RD's transaction routes only; `sync_info` is the owner's view (3.68); 2003, 2004, 2006 and 2007 are retired (§ CS-5 below). CS-1 implemented (2026-10-21); CS-2 model and its §5 harness are in `shekyl-chain-sync` (2026-10-22); CS-3 implemented (2026-10-23): the runtime half and CS-Q11's loopback harness. CS-4 (pre-cutover, pure Rust): the inbound claim tap, the relay, the state handle's publisher and the cutover's deletion table. The cutover follows the DRS-X flip. Round 0 RULED, Rick 2026-10-18: CS-Q1…CS-Q12 as recommended, with four amendments: the complement request is chain sync's (CS-Q1, CS-Q10); `Synced` reads verified headers only (CS-Q2 step 8); the long-run slot is paid for in PoW and goes to the most verified work (CS-Q2 step 3); `following_degraded` gets a Rust producer (§A, coupling 4). Three corrections to CS-Q2 and CS-Q3, confirmed 2026-10-19 (Rick): a body, with its attestation witness, is bound to its header before the offer, so a substituted body or witness never invalidates an honest header (CEN-G2, CEN-B4); `Synced` waits for PDM-Q5's backward fill, with `Following` until then; and the body form is per transaction. The objects response follows PWD-B3's continuation (Rick, 2026-10-20): every requested block is sent, deferred by the budget, or marked unavailable, and only an unmarked shortfall closes the session (CS-Q3.2). Ruled 2026-10-19 (Rick), from DRS-X PR 2's design review: `following_degraded` is set by ingest's three refusals and by the sync owner, all through the connector, its one writer (§A items 7 and coupling 4); header PoW follows the earned-seed rule; and a past-cap branch is checked as evidence under `Class::Evidence` (CS-Q2 step 3). **Amended 2026-10-22 (Rick):** CS-Q2 step 1 refuses a block count of 0, or cumulative work below that count. **Amended 2026-12-20 (Rick), shekyl-dev #65:** the opening's deadline bounds the peers' delivery, not this node's proving, so headers in hand and being proved there hold it until proven (CS-Q2 step 8 (b)); and a header proof job holds at most `HEADERS_PER_PROOF_JOB` (256) headers (CS-Q2 step 3). **Amended 2026-12-21 (Rick):** a node whose tip is the last header a run has proven stays `Behind` while more of that run is being proved (CS-Q2 step 8). **Amended 2026-12-31 (Rick), #2141:** a node whose best verified header is its tip's child, with nothing more being proved above it, is `Arriving`, not `Behind`; the wire reports it as `synced`, the miner keeps its job, and the relay and the pool read it as on the best chain (CS-Q2 step 8). **CS-1 is implemented (2026-10-21):** `form_header`, `judge_header`, `judge_header_cheap` and `bind_body` in `shekyl-chain-rules`; `PowBlob` and `BlockBody` in `shekyl-wire`; commands 2011–2014 in `shekyl-levin`, not admitted at ingress; the handler files are shrink-frozen (CS-Q9). CS-2, the sync model, is in `shekyl-chain-sync` (2026-10-22): the branch view, runs, the long-run slot, bodies, entry outcomes and close causes. **CS-3 is implemented (2026-10-23),** in `shekyl-chain-sync-runtime`, layered over the pure model in `shekyl-chain-sync` (Rick, 2026-10-23: ingest and the node depend on the model, the runtime on them): the router (the seam's post sink, attached to the node's owner since CS-5), the sync owner on its `chain-sync` row, the executor with `Class::Evidence`, serving 2011–2014 from the store, `Door::offer_bound` (formed with `form_judged`), the latch through the connector (`RaiseAlarm`, `WatchLatch`), and CS-Q11's loopback harness in `shekyl-p2p-harness` (`sync`).
**Parent:** [`P2P_3_IMPLEMENTATION_ROUND.md`](P2P_3_IMPLEMENTATION_ROUND.md) §4.2, row **CS**. [`DRS_X_STORE_FLIP.md`](DRS_X_STORE_FLIP.md) carries §A below as chain sync's Round 0 requirement.

## Constants (CS-1)

Values this PR introduces that are not derived. Each began as an
`Assumption` (Ruling B): written down, not measured. The two the table
marks **measured** were read on CS-5's §10 fleet (2026-11-03; #1237's §12
report is the public record, the captures are in `shekyl-dev`
`infrastructure/captures/cs5-s10/`), and the table after this one gives
the host-role figures that reading rests on.

| Name | Value | Basis | Replaced by |
| --- | --- | --- | --- |
| `HEADERS_RESPONSE_BYTES` | 2 MiB | A header response's preimage budget. About ten thousand headers, past the tip case (~144 KiB) and short of a whole initial-sync run. A preimage shorter than a PoW preimage is refused, so the encoded cap's two-byte length-prefix allowance holds. | CS-Q11: headers per second and peak memory on the floor device, after the cutover |
| `BODIES_RESPONSE_BYTES` | 8 MiB | How much a body response adds after the first held block, which is sent whatever its size. Each body counts as it is encoded, framing included (`encoded_body_len`). Charged when the response is stored and when it is decoded. Not derived from the block-weight limit. | CS-Q11: bodies per second and peak memory on the floor device, after the cutover |
| `SYNC_RATE_FLOOR` | 8 KiB/s | The deadline of a header request and of a body request. A full header response (`HEADERS_RESPONSE_BYTES`, 2 MiB) takes 256 seconds. A body deadline is `BODIES_RESPONSE_BYTES` at this rate, the same construction as the header deadline. The request names hashes; the bytes the peer may send are the body budget, which is known when the request is made. One rate: the two streams are not different measurements. Slow for one Tor stream, and not a clearnet rate, so an honest Tor peer is not declared late. | **Measured 2026-11-03 (CS-Q11), kept at 8 KiB/s.** Over the managed Tor on the §10 fleet, 122 body responses of 3–46 KiB arrived in 0.4–8.2 s: responses of 4–32 KiB at p10 6.8 / p50 13.4 KiB/s, of 32–262 KiB at p10 25 / p50 48 / max 74 KiB/s; the two under 8 KiB/s were sub-second round trips of small responses, not slow streams. The slowest transit, 8.2 s, was 1/125 of its deadline. The 26 header responses took 0.3–1.9 s, the large ones at p50 57 KiB/s. Clearnet bodies ran at p50 818 KiB/s. Nothing in the measurement separates the two streams: one floor stands. |
| `BODY_REQUESTS_IN_FLIGHT` | 4 | How many body spans may be outstanding at once, before the entry's room is the limit. | **Measured 2026-11-03 (CS-Q11), kept at 4.** One node on the public host syncing 1,200 blocks over the managed Tor from eight servers, on builds capped at 2, 4 and 8 (4 is the tree's build): spans in flight at each request p50 / max 2 / 2, 4 / 4, 5 / 8; requests made at the cap 54 of 59, 35 of 63, 11 of 39; seated spans 53, 49, 39, none of them waited (`waited=true` 0, door refusals 0 at every cap: the door drained a 31-block span in about 0.6 s on that host, so its 32 seats never bound); body throughput 23.4, 36.7, 37.6 blocks/s, per-response p50 24, 28, 34 KiB/s. The reading rule written before the first run — the smallest cap at which the seats limit before the cap does — returned no cap up to 8, which is the most eight sessions can hold; the throughput knee is at 4 (+57% from 2, +2.5% from 4 to 8), and a request on a dead Tor circuit holds the apply line whatever the cap, with the exposure growing in the count (#1237 §12). Over clearnet the question did not arise: bodies at p50 818 KiB/s drained faster than they were asked for. |
| The clock warning: `PEERS`, `MARGIN_SECONDS`, `EVIDENCE_AGE` | 3, 60 s, 1 h | When refusals by the clock name it (CS-Q2 step 3, 2026-12-21). Three dialed peers: one can lie, and two can be one operator's. A minute past the limit: a miner may date a block right at the limit, and a clock kept by a time service is well within a minute. An hour bounds a false warning; a slow clock refuses again at each new block, so a true one does not lapse. | Nothing planned: no rule reads them, and a wrong value costs a warning said late or for nothing |
| `HEADERS_PER_PROOF_JOB` | 256 | The most headers one header proof job holds (CS-Q2 step 3, amended 2026-12-20, Rick). A job answers all at once, so its size is how long a node waits for its first verified headers. At 1.33 s of CPU per header on the floor device's 4 permits a job is about 85 s: a node is `Behind` at most about a minute and a half after its first headers arrive, and HA-R8's worst wait for a cache place, one job plus one build, is about 87 s. It divides the 2,048-block seed epoch. | A derivation from the floor device's measured hash time (`docs/FOLLOWUPS.md`) |

### What the §10 fleet measured, by host role (2026-11-03)

The figures the two measured constants rest on, and the one finding that
bears on them. The store commit is the connector's apply per block read
from the profile deltas between consecutive `sync reached the best chain`
lines over the 60-minute stale-rate takes; propagation is the finder's tip
move to this node's, net of both stores; fsync is 40 × 4 KiB `pwrite` +
`fsync` 250 ms apart with the hosts idle.

| Host role | Honest sync, 400 blocks (clearnet / Tor) | Store commit per block (p50 / max; clearnet, Tor) | Propagation to this node (p50 / p90 / max; clearnet, Tor) | fsync (p50 / max) |
| --- | --- | --- | --- | --- |
| The public host (4 vCPU, KVM) | served the chain | 0.01 / 0.1 s; 0.01 / 0.02 s | 0.81 / 0.93 / 1.05 s; 1.31 / 1.52 / 35.0 s | 5 / 23 ms |
| The lab miner host (8 vCPU, KVM) | 79.1 s / 197.4 s | 0.46 / 20.9 s; 0.30 / 33.3 s | 1.67 / 2.15 / 22.1 s; 1.95 / 17.7 / 39.8 s | 133 ms / 23.5 s |
| The staging staker host (8 vCPU, KVM; a testnet daemon beside it) | 170.6 s / 144.9 s | 7.76 / 38.1 s; 7.12 / 40.1 s | 9.5 / 43.3 / 55.9 s; 2.46 / 32.1 / 49.3 s | 107 ms / 962 ms |
| The floor device (rule 176) | not in the fleet: derived | — | — | — |

The learn latencies the stale-rate takes report (#1237 §12: p50 3.0 s
clearnet, 3.7 s Tor; p90 29–36 s) are the finder's commit, the wire and
the receiver's commit, because the relay fires on the tip event after the
local commit; 51 of the 54 clearnet learns over 10 s and 50 of the 54 Tor
ones land on a commit of more than 5 s for the block on one of the two lab
hosts, whose virtual disks stall (the fsync column). Net of the store the
wire is the public host's row. The store is redb at `Durability::Immediate`
with two-phase commit, two fsyncs a batch; CS-5 did not change it or its
policy (`DAEMON_REDB_STORE.md`), and the figures are recorded for that
document's ruling, not acted on here.

The floor device was not in the fleet (`cs2-long-run.yml`'s aarch64 runner
does not exist), so its row is derived: its light-mode hash is slower than
the public host's 0.76 s, so an honest sync there runs at the verifier's
rate (§8), and neither constant depends on it — both bound the wire and
the door, and were read where the store did not stall.

## CS-2 rulings (Rick, 2026-10-21)

- **CS2-Q1.** One proof per block. The proof is the value `form_header` produces and `HeaderJudged` carries. `form_judged` consumes it and does not hash.
- **CS2-Q2.** One header request per frontier, drawn uniformly. A run on its own fork continues with that run's locator, outside the draw.
- **CS2-Q3.** The executor, the owner task, serving, the reply conversion and the loopback harness against a real store are CS-3 (implemented 2026-10-23; status line).

**Subject.** Moving chain sync (`cryptonote_protocol_handler`, `block_queue`) from C++ to Rust.

**What is not in this document.** The block-arrival entry into Rust ingest
belongs to DRS-X (R2, 2026-10-15; `626cadea2` renames "E3's p2p feed" to
DRS-X). §A states what chain sync needs from that entry. **DRS-X has
adopted it, landed on `dev`:** `DRS_X_STORE_FLIP.md` takes it up in DX-Q2
items 2, 3, 5 and 6 (`:58-73`), "carried here", and assigns CS-F5's doc
fix to its PR 2 (`:330`). §A records the couplings that remain.

---

## Findings that shape the questions

- **CS-F1. The handshake sync payload can never be refused.**
  `process_payload_sync_data` (`.inl:399-474`) returns `true` on every
  path. So the dialer's `PayloadRefused` (PR-3) is unreachable today.
  Chain sync owns what "refuse" means (CS-Q2).
- **CS-F2. Chain work is never consulted.**
  - The handshake's `cumulative_difficulty` is passed through by
    `on_outbound_handshake` (`net_node.inl:857-864`) and never read.
  - `RESPONSE_CHAIN_ENTRY.cumulative_difficulty` is never read either.
  - The sync target is the highest *claimed height* (`.inl:456`,
    `:1052`, `:2475`).
  - `m_synchronized` is a latch: it is set once (`:2244`) and never
    cleared.
- **CS-F3. Body-first sync plus the reorg cap can strand a fresh node.**
  - The C++ downloads and connects bodies along whatever hash list a
    peer sends, before any chain-work comparison.
  - The Rust alt tier refuses any switch deeper than `D_max`:
    `Offered::BeyondCap` and `Switched::BeyondCap` (`switch.rs:123`,
    `:338`). `D_MAX` takes `archival_reorg_depth_blocks`, which is
    provisional at 720 blocks (`config/consensus_constants.json`). That
    is 24 h at `daa_target_seconds = 120`.
  - Consequence: a node eclipsed during initial sync connects the
    attacker's chain. Once that chain is more than `D_max` deep, the
    node can never follow the honest heavier chain, even after it sees
    it.
- **CS-F4. Two outbound-composition levers survive PR-3.**
  - `needs_new_sync_connections` (`.inl:2546`) has had no caller since
    `gray_peerlist_housekeeping` was deleted.
  - `update_sync_search` (`.inl:1695`, `on_idle`, every 101 s) still
    drops a synced outbound peer whenever outbound is full and fewer
    than 2 peers are syncing. The dialer then refills the slot. So C++
    still drives composition beside the dialer.
  - **The two comparisons are in Rust; the levers are still C++.**
    - `rust/shekyl-ffi/src/sync_ffi.rs`: `shekyl_sync_room_for_syncing_peer`
      and `shekyl_sync_wants_more_outbound`, read against the dialer's
      target (`DAEMON_CONFIG_CUTOVER.md` §4.2, "the reverse pulls").
    - `SYNC_SEARCH_CONNECTIONS = 2` there duplicates
      `P2P_DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT`
      (`cryptonote_config.h` at `ac3836de90` (line 197)), which still exists.
- **CS-F5. The ingest docs disagree with the landed switch.**
  - `source.rs:28` says "DRS-X's p2p source computes the heavier-chain
    switch". `:43` says the p2p feed "emit[s] `Rewind`".
  - The landed `switch.rs` puts the fork choice and the pops inside
    ingest's alt tier (`OfferAlt` → `SwitchPlan` → `Reorganize`).
  - **CS-Q2 below follows the code.** The doc fix belongs to the DRS-X
    lane, which has taken it into its PR 2.
- **CS-F6. The wire can be headers-first with no new primitive.**
  - `Block::pow_blob()` is `header ‖ tx_tree_hash ‖ V(count)`.
    `identity_of_pow_blob()` names the block from that alone
    (`shekyl-wire/src/block.rs:322-356`).
  - Difficulty is `lwma1_next` over timestamps and cumulative
    difficulties only.
  - `GenesisPin` is each network's genesis hash and nothing above it
    (`shekyl-chain-rules/src/genesis_pin.rs`; S1, 2026-11-03: no coded
    checkpoints).
  - So a header chain can be checked for linkage, PoW, difficulty,
    timestamps and anchors without any bodies.
- **CS-F7. Validation runs on the p2p I/O pool.**
  - `try_add_next_blocks` validates on the strand that holds
    `m_sync_lock`.
  - The executor has 2 workers (`net_node.inl:495-500`), and one of them
    is blocked by `idle_worker`.
- **CS-F8. A session that never served a header never served a body.**
  Found by CS-3's loopback harness (2026-10-23). **Ruled (Rick,
  2026-10-23).**
  - A body source is a session whose frontier covers the span. A session
    is asked for headers only when its claim exceeds `work(H*)` (CS-Q2
    step 1). So an honest session holding exactly `H*`, which served no
    header, was never a source, and once the one session that supplied
    `H*`'s headers was closed (a substituted body or witness) or excluded
    (a missed body deadline), the node stayed `Behind`.
  - **Ruled:** a claim names its tip. `PeerClaim` carries the handshake's
    `top_id`; when it names a block in `T` or on main, that block is the
    session's frontier, never lowering one learned from served headers.
    A response's `tip_work` carries no hash and leaves it. No header
    request is drawn for an equal-work session: CS-Q2 step 1 stands.
  - It trusts nothing new: a frontier only decides whom to ask for a
    body. A false one meets `unavailable` or a missed deadline, both
    already handled, and a body that arrives is bound to its header
    before the offer. A session that names our tip and answers every body
    unavailable is the withholder (CS-Q4).
  - Inbound sessions post no claim until slice 4 (CS-Q10).
---

## CS-Q1. The boundary

**Problem.** The handler mixes four jobs:
- getting blocks we don't have (sync);
- propagating new blocks at the tip;
- transaction relay;
- connecting blocks to the store.

Three lanes touch it (RD, slice 4 and DRS-X), and none is named as the
owner of block propagation.

**Question.** Who owns which function, and what is each function's fate?

**Ruled (Rick, 2026-10-18):** the table below.
- **Block propagation is chain sync's.** That covers the compact-block
  announce, `relay_block` and the missing-tx pair. The reasons:
  - An announce is the event that drives sync at the tip: an `Unlinked`
    reply to an announce *is* the start of a sync.
  - D++ privacy, which is RD's scope, is about transactions; blocks
    carry no origin to protect.
  - The alternative splits "blocks arriving from peers" across two
    owners who share the ingest entry and the handling of failures.
- **What is relayed (amended, Rick, 2026-10-24).** A block is relayed
  when it connects as the new tip and the node, with it, is not
  `Behind`, whichever path it arrived by: an announcement or a block
  fetched by sync. Nothing is relayed while the node is `Behind`, and the
  supplier is left out of the fan-out (CS-Q2 step 7).
  - The reason is the alpha.10 testnet fleet's fork rate: 20 stale blocks
    at 19 of 191 heights, **9.9%**, against about 2.4% expected for two
    equal miners at 3.7 s propagation. Seven of the forks had gaps of
    15–58 s: a block that reached a node by the sync path was never
    relayed, so the other miner learned of it only at timed sync, a
    median 29 s late (`shekyl-dev`,
    `docs/plans/ALPHA10_FLEET_TROUBLESHOOTING_REPORT.md`, problems 5 and
    12).
- **The transaction routes are RD's,** and so is serving the pool
  complement: they are transaction movement. **The complement request is
  chain sync's:** it is sync's own event (the transition to `Synced`)
  and its own Levin send (CS-Q10). `DRS_X_STORE_FLIP.md` §4 item 6 is
  amended to match (§A, coupling 1).

| C++ function | Owner | Fate |
| --- | --- | --- |
| `handle_request_chain`, `handle_response_chain_entry` | CS | Redesign (headers, CS-Q3) |
| `handle_request_get_objects`, `handle_response_get_objects` | CS | Redesign (byte budget, per-transaction body form, CS-Q3) |
| `request_missing_objects`, `should_download_next_span`, `skip_unneeded_hashes`, `request_chain_history`, `calculate_dynamic_span`, `block_queue` | CS | Redesign as the sync owner's scheduler (CS-Q2, Q8) |
| `try_add_next_blocks` (the add loop), `make_*_connect_supplement` | DRS-X | Deleted here. Arrivals go to the DRS-X entry; formation is `form`'s |
| `process_payload_sync_data` | CS | Redesign as the session's claim. Sources: the dialer's result (landed) and, until slice 4 posts the inbound handshake's result, the router's claim tap on inbound handshakes and timed sync |
| `get_payload_sync_data` | — | Delete. The dialer already reads `shekyl_core_publish_tip`; slice 4 reads the same snapshot |
| `on_connection_synchronized`, `is_synchronized`, `is_busy_syncing`, `m_synchronized` | CS | Redesign as one derived, published sync state (CS-Q2). The edge it fired into the pool complement is replaced as in CS-Q10 |
| `on_connection_close` | CS | Keep the job (a closed session's requests are re-queued). The target recompute is deleted |
| `kick_idle_peers`, `check_standby_peers`, `on_idle`, `on_callback` | — | Delete. They become per-request deadlines on the timing engine (CS-Q4); no polling |
| `update_sync_search`, `needs_new_sync_connections`, and their Rust verdicts in `rust/shekyl-ffi/src/sync_ffi.rs` (landed Rust) | — | Delete at the CS cutover (CS-Q7), the landed Rust half included |
| `handle_notify_new_compact_block`, `relay_block`, `handle_request_compact_missing_tx` | CS | Redesign: announce → entry; a block that connects as the new tip while the node is `Synced`, or `Following` in front of `Synced`, is relayed, however it arrived (amended 2026-10-24; the one-block line, 2026-12-31, did not change who is relayed) |
| `handle_notify_new_transactions`, `relay_transactions` | RD | Untouched by CS |
| `request_txpool_complement` | CS | Redesign: the sync owner sends the request from Rust at its transition to `Synced`; the reply, `NOTIFY_NEW_TRANSACTIONS`, goes through RD's route (CS-Q10) |
| `handle_notify_get_txpool_complement` | RD | Serving the complement stays RD's |
| `hit_score`, `drop_connections` | — | `hit_score` still drops the session at `DROP_PEERS_ON_SCORE`. That counter goes with the handler (CS-Q5). `drop_connection_with_score` was deleted with the automatic ban (#1250): a drop carries no weight |
| `shekyl-peer-policy`'s `BlockIngest`, `BlockAnnounceAction`, `BlockSyncAction` and their FFI predicates (`peer_policy_ffi.rs`, `block_ingest.h`; landed Rust, PWD-B7) | CS | **Keep and extend additively.** CS-Q2's mapping from the entry's reply to an action is built in this crate, under PWD-B7's tri-state verdict (CS-Q4). `Drop` and `DropBadPow` stay, so that mapping can name a PoW refusal. `heavier_score` had no production caller and existed only to pick a ban weight; it was deleted with the automatic ban (#1250). The C++ predicates go with the sync half |
| Sync-time estimate pair, `cumulative_block_sync_weight` | CS | Redesign. Progress is read from the header chain (rule 80). The Monero mainnet size table is deleted (rules 60, 171) |
| `log_connections` | console | Delete. The console reads the board |
| `safesyncmode`, the `pause_mine`/`resume_mine` coupling | — | Delete. `safesyncmode` is an LMDB knob and leaves with DRS-X; the miner reacts to tip changes, not to sync |
| `dev-sync` (was `--no-sync`; `INPUT_GRAMMAR.md:262`, "the chain-sync lane owns it"; regtest only) | CS (data) | Keep as the grammar has it: with `dev-sync = off` the sync owner requests nothing (`Requesting::Off`; CS-5). The node reads it from the configuration (`rust/shekyl-node/src/lib.rs:369`); the snapshot carries no field for it |
| `prep-blocks-threads`, `block-sync-size`, `span-limit`, `block-download-max-size` (`INPUT_GRAMMAR.md:272`, **X**), and the hardcoded `m_block_download_max_size = 0`, `m_span_time = 2` (`.inl` `init`) | CS | Per CS-Q12: refused; the constants stand until the cutover |
| Constructor and `deinit` (found by CS-4's read, as are the rows below) | CS | Shrink: the sync half's members and their initialisers go with it; what RD's routes use stays until the file goes (CS-Q9) |
| `set_p2p_endpoint` | RD | Stays: the transaction routes send through the endpoint |
| `drop_connection(context, flush)` | RD | Stays as the plain drop RD's routes call. `add_fail` was deleted with the automatic ban (#1250): a drop carries no weight |
| `drop_connection(uuid)` | CS | Delete: its one caller is `try_add_next_blocks` |
| `stop` | RD | Stays while the handler does (`net_node.inl` calls it at shutdown) |
| `post_notify` | RD | Stays for 2002; its sync uses (2004, 2006, 2007, 2008, 2009, 2010's request) go with their callers |
| `describe_peer_blob` | CS | Delete: only the sync and announce paths log with it |
| `sync_connector_of` | CS | Delete with `sync_ffi.rs` (CS-Q7) |
| `get_avg_block_size`, `m_avg_buffer` | CS | Delete with the span estimate |
| `cryptonote_protocol_handler_base` (`-base.cpp`) | CS | Delete whole: block history and span sizing |
| `get_block_queue` | CS | Delete with `block_queue`; its RPC reader takes the owner's published state |
| `get_core` | RD | Stays while `net_node.inl` reads the core through it (slice 4) |
| The sync macros (`.inl` block-queue sizes, `CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT`) | CS | Delete with their users |
| The test-seam friend declarations | CS | Delete with the tests of the sync half |

**Wargame.**
- **Remote trigger or benefit.** None. This is an ownership question.
- **Risk.** A gap between owners. The table is total over the handler's
  surface, and the deletion `rg` (CS-Q9) asserts nothing is left.

---

## CS-Q2. The model: the sync state machine

**Problem.**
- The C++ protocol is "trust the claimed height, download a hash list,
  fetch bodies, connect".
- Sync state is spread across `m_state` on each connection (which also
  serves as the session-lifecycle flag), a latch, and a target that is
  the maximum claim.
- Ruling B makes the model, not the C++, the reference the
  implementation is tested against.

**Question.** What state machine does Rust sync implement?

**Ruled (Rick, 2026-10-18): headers-first, select by verified work, with
ingest deciding forks.**

**State.**
- **Global.**
  - The local tip `L`, from the store.
  - A header tree `T` of verified headers.
  - The best chain `H*`: the most cumulative work among the
    **reachable** chains in `T`, meaning those whose fork point with `L`
    lies within `D_max`. `T` hangs off main: a header main connected
    leaves `T`, one whose block connected while its proof ran does not
    enter it (`HeaderTree::insert`), and when main pops a block (a chain
    switch demotes it), every branch anchored at it leaves `T` with it
    (`HeaderTree::drop_orphans`, one `header_at` per branch on each
    tip). The peers on that chain serve those headers again, above a
    parent the node then holds. **Amended 2026-11-03 (#1237, the
    three-miner rehearsal):** before, the children stayed as a branch
    anchored off main and a re-served parent adopted them (the
    2026-11-02 form). That held only while the page stopped at the
    parent. A page that walked the demoted chain — new to the node —
    and reached the orphan met a held header after new ones
    (`HeadersForm(HeldAfterNew)`), so a node that switched once closed
    every later session from that peer and mined alone
    (`switch_orphan_tests`). The close causes name the form rule they
    failed (`HeadersFormFault`), which is how the 47 closes were read.
- **Per session.**
  - the peer's claim (height and cumulative work, a hint only);
  - its verified frontier in `T`;
  - its **run**: headers received but not yet PoW-verified, held within
    a per-session byte budget;
  - at most one outstanding request with its deadline;
  - the ids of frontier requests to it that a new `H*` **withdrew**
    before they were answered (`Peer::withdrawn`). **Amended 2026-11-03
    (#1237, the three-miner rehearsal):** a new `H*` is a new locator,
    so the frontier request in flight is withdrawn; its answer is still
    owed, arrives in request order, and is this node's doing. Before,
    the request was forgotten and its answer, matching no request,
    closed the session at `HeadersForm(ParentUnrequested)` — a fault
    charged to a peer that did what it was asked; or, when the
    replacement request to the same session had the same fork point,
    the stale answer was taken as the replacement's and the real one
    then closed it. A miner's own block connecting, or a proof landing,
    moves `H*`, so a request in flight across either cost the session
    (`abandoned_request_tests`). Now the answer to a withdrawn request
    is discarded unjudged and its deadline, if it passes first, drops
    the id. A follow-up sent before the withdrawn request is answered
    before it and is judged as before. **Amended 2026-12-22 (the
    session on cells):** every request carries an id and its reply names
    it, so a reply is matched to what was asked and nothing rests on
    arrival order. `Peer::withdrawn` is deleted; a reply to a request the
    model no longer wants is discarded by its id. "At most one
    outstanding request" above is each command's capacity in the
    session's request table (`LINK_COMMANDS`).

**Steps.**
1. **Hint.**
   - A handshake payload (from the dialer, or from slice 4 inbound) or
     an announce is a *claim*.
   - A claim whose work exceeds `work(H*)` makes that session a header
     source.
   - **Refuse the payload only if it is structurally impossible**
     (amended Rick, 2026-10-22):
     - a block count of 0 (`current_height`; every chain has genesis,
       so the count is at least 1);
     - cumulative work below the block count. The genesis block's target
       is 1 under every rule set (`Target::GENESIS_BLOCK`), and every
       block's target is at least 1 (CEN-D6), so a chain of `n` blocks
       has at least `n` work. `GENESIS_DIFFICULTY` is the difficulty
       algorithm's value for heights 1 to `N`, not genesis's
       (`shekyl-difficulty/src/consts.rs:101` keeps the two apart); a
       bound of that constant refused every genesis-only node.
   - That is the whole meaning of `PayloadRefused` (CS-F1).
   - There is no height ceiling: no protocol maximum exists, and a bound
     derived from the clock is weak, because the MTP rule lets timestamps
     advance slowly.
   - A claim is never a target.
2. **Common ancestor.**
   - Send a sparse locator from our main chain.
   - The peer answers with headers starting at the child of the first
     locator hash it holds. The first preimage's parent is that hash.
   - The first header's parent must be in the store (main or alt) or in
     `T`. If not, the response is a protocol violation.
   - **Amended 2026-11-02 (#1237, the CS-5 §10 rehearsal):** the
     locator is sparse below its dense prefix, so a page routinely opens
     with headers the node already holds: on main between the locator
     point and the fork, then in `T`. Those are the page's *held
     prefix*; the new headers follow it and are judged above its last
     header, which is where the branch view starts. A held header after
     a new one is a chain rejoining what it left, a form the peer cannot
     have: `HeadersForm`. Before the amendment a main-held header counted
     as new and the `T`-held stretch was dropped from the page, so the
     first new header was judged above the wrong parent and CEN-A2
     refused it on every page; three miners at target 1 never converged
     (`page_overlap_tests`).
3. **Verify headers: cheap checks per response, then the work test on
   the run, then PoW.**
   - **Cheap checks, on each response as it arrives, at almost no
     cost.** Any failure closes the session.
     - linkage;
     - timestamp rules (MTP from the chain, FTL against the local clock).
       **A refusal by the clock is also told to the operator (Rick,
       2026-12-21).** A header past the limit and a local clock that is
       behind are one observation, so the session closes as for any other
       failure, and the node does no more about it: the header is not
       marked invalid, the address is not blamed, and a session opened
       once the clock is right syncs the chain. What was missing is the
       reason. The owner logs the refusal at `warn`, at most once a
       minute, with how far ahead of the clock the header was. When three
       peers this node dialed have each shown a header at least a minute
       past the limit, it says once that this computer's clock appears to
       be behind, and by about how much: the smallest figure among those
       peers, each read from the newest header it sent. `daemon_status`
       carries it as `clock_behind`, and the stall line names the clock
       instead of the peers. It ends when the clock is set right, or an
       hour of awake time after the last such refusal.
       **Every standing warning the owner gives is one type
       (`Warning`, the crate `shekyl-warning`; Rick, 2026-12-21, and
       2026-12-23 for the node's other warnings;
       [`STANDING_WARNINGS.md`](STANDING_WARNINGS.md))**, which is not made
       without its ending, and the ending is the type parameter. One that
       time can end (`WithTime`) is weighed again at least once a minute
       while it stands, by a wake armed in one place for all of them
       (`Warnings`), from the interval that weighing returned, so it ends
       on a node no peer talks to. The clock warning is such a one; the
       stall is not, being read from what the model holds.
       *Refused: keeping such a session, and reading "not synced" from
       it.* The header is refused before its proof, or costs one block's
       work, and can be dated a year ahead. A session kept for it is one
       the node never cuts, and a state that followed it would let whoever
       surrounds the node turn off its mining and its relay. No state,
       relay or template reads the warning
       (`clock_refusal_tests`, `clock_tests`, `warning_tests`);
     - the genesis pin (`GenesisPin`, CEN-E1);
     - each header's difficulty from `lwma1_next`, which needs only the
       chain's timestamps and work.
     - Headers that pass are added to the session's run. So the run's
       cumulative work is exact before any hash.
     - A past-cap run keeps only the window the branch view reads (the
       LWMA window, the median, and the seed headers those heights
       name), not every header it was sent. It ends after
       `L.height − fork.height + reorg cap` headers, or when the peer
       says the chain ended.
   - **The work test is on the run, not on one response.** Responses
     are byte-budgeted (CS-Q3.1), so an honest first response is only a
     prefix of the peer's chain.
     - **The run's work exceeds `work(H*)`:** go to PoW.
     - **The peer says it has no more headers, and the run's work falls
       short of its claim:** the session is closed, with zero hashes.
       This is the liar.
     - **The peer has no more, and the run's work is at most
       `work(H*)`:** the run is dropped and the session is kept. This is
       an honest lighter fork, or a peer that is behind. **Amended
       2026-11-02 (#1237, the CS-5 §10 rehearsal):** the session is then
       *spent* for this `H*` (`Command::HeadersSpent`, a record the
       owner logs): it is not drawn to extend `H*` again until its claim
       or `H*` changes, because the same locator would get the same
       answer. The same gate closes on a response that names no header
       `T` lacks and says the chain ends there, and on a run whose
       headers could not be judged where they were placed; a response
       that names only headers `T` holds *with more to come* continues
       from the last header served instead of from `H*`. Before the
       gate, a node whose `H*` was reachable by no heavier tip re-sent
       the same request every millisecond. **A proof whose seed the
       cache slots did not hold is not a spend (amended 2026-11-02,
       #1237's `a_main_seed_not_held_asks_again_when_the_window_changes`;
       defect 8; a dated record, superseded 2026-11-14: the slots, the
       record and the event it names are deleted, and the note that
       closes this item says what runs):** the gate as first written
       closed on it too, and a
       joiner whose one source was idle then stood at height 1 for ever,
       because neither the source's claim nor `H*` would move while the
       ingest attendant was still deriving the genesis seed's cache (a
       startup race a 4-vCPU host loses and a 16-thread one does not).
       The slots are the window's state, not the peer's answer: the run
       is dropped (`Command::SeedNotHeld`, a record the owner logs) and
       the session is closed to header draws only until the window's
       published pair changes (`Event::Seeds`, raised by the owner off
       the door's seed watch, and again by the owner itself when the
       pair already holds the seed by the time the record is handled),
       its claim changes, or `H*` does. **The
       liar is judged first (amended 2026-11-02, #1237's
       `the_liar_closes_at_claim_unmet`):** a response that names only
       held headers, or none, and says the chain ends there is read
       against the work of the chain it served (the last held header's
       record, or `H*` for an empty page), and a claim above that work
       closes the session as the liar's; the gate spends only a claim at
       or below it. Until that day the gate spent the liar too, and it
       kept its session.
     - **The run fills its per-session budget without exceeding
       `work(H*)`:** the run is dropped with zero hashes, and the
       session is not asked again until its claim changes.
       - Until then, the most the session costs us is the budget.
       - The budget's value is an `Assumption` (CS-Q11).
     - **What the budget must cover.** A run has to reach from its fork
       point to past `H*`'s tip before its work can exceed `work(H*)`.
       - **At the tip,** that is at most `D_max` headers: about 144 kB at
         200 B each.
       - **In initial sync,** it can be the whole chain. Example: one
         session has already filled `T` with 100k headers, and an honest
         heavier chain forks from it near genesis. That is about 20 MB,
         and it is exactly the case CS-Q4 (c) defends.
       - A per-session budget of `D_max` headers would drop that honest
         run, so it is not enough. One the size of `T` for every session
         would be too much on a Pi 4: 64 sessions × 20 MB is about
         1.3 GB.
     - **The rule: PoW deferred within the budget, paid to grow past it.**
       - **Within its own `D_max` budget,** a session's run defers PoW
         as above. An honest lighter fork costs zero hashes.
       - **One shared long-run slot** lets a single run grow past
         `D_max`, up to the size of `T`. A run that fills its budget
         without exceeding `work(H*)` may claim the slot. To take it,
         it verifies the PoW of its deferred prefix. Once in the slot,
         it pays PoW on **each response as it arrives**.
       - **The slot goes to the run with the most verified work.** A
         waiting run takes the slot over when its verified work exceeds
         the holder's verified work **at the same height**, the waiting
         run's verified frontier. A displaced run is dropped back to its
         budget, and its session is kept.
       - The comparison is at equal height because a waiting run is
         capped at `D_max` headers and could never out-total a holder
         that keeps extending.
       - So holding the slot costs real PoW. A run of cheap,
         low-difficulty headers loses the slot to an honest run that is
         heavier at the same height. A holder that is not displaced
         still ends: within the size of `T`, or at a missed deadline.
       - Headers in the slot join `T` only when the run's work exceeds
         `work(H*)`, so verified but lighter headers never grow `T`.
       - The memory bound is about `2 × |T|`, plus `D_max` headers per
         session.
       - **Not taken: Bitcoin Core's presync and redownload,** which
         keeps a small commitment per header and fetches the run again
         once its work is proven. It needs less memory, but it is a
         second protocol pass. *Reopen if* the Pi 4 figures (CS-Q11)
         show `2 × |T|` does not fit.
   - **PoW, last.** RandomX on each header of the run, in order.
     - The first failure closes the session.
     - Headers that pass join `T`, and the run is cleared.
   - **Which seed, and when a cache may be derived.** A header at height
     `h` hashes under the seed named by the header at `seedheight(h)` on
     its own branch (`SEEDHASH_EPOCH_BLOCKS` 2048, `SEEDHASH_EPOCH_LAG`
     64; `shekyl-difficulty/src/seed_epoch.rs:37-40`). This is DRS-X's
     earned-seed rule, applied to headers (B2, DRS-X PR 2 review): a
     cache is derived only for a seed the chain has earned.
     - **A seed on our own chain, at or below the fork,** is used as
       is. For a fork inside the cap it is one of the one or two seeds
       the ingest's window names, which head the node's ranked list
       ([`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md) §5.1), so its
       cache is resident. A run past the cap is not hashed at all, apart
       from the evidence check below.
     - **A seed on the run's own branch is earned once (Rick,
       2026-10-24).** It is earned when the seed header and the lag after
       it are PoW-verified on that branch: every header before the first
       one that names the seed, 65 headers in all, each paid for at its
       claimed difficulty. This is the header form of B2's "65 or more
       stored blocks". Then the cache is built, and the later headers
       under that seed are hashed in jobs, each spread across the budget's
       permits and answered in item order, stopping at the first refusal.
       **A job holds at most `HEADERS_PER_PROOF_JOB` (256) headers
       (amended 2026-12-20, Rick).** It also ends where the seed changes,
       and 256 divides the 2,048-block epoch, so an epoch proved from its
       first height is eight whole jobs. A job answers all at once and
       nothing in it is verified until it does, so a whole epoch in
       one job (2,112 headers, about 12 minutes on the floor device) kept
       a new node without a verified view, and past the opening's bound,
       for that long (shekyl-dev #65).
       Initial sync is this case: each seed on `H*` past `L` is earned by
       the headers `T` already verified.
       - **What a forged run costs now.** Before the first refusal is
         seen, a job may already have hashed up to one header per permit
         (4 on the floor device). The results after the refusal are
         discarded and the session closes. That is accepted: B2 bounds
         *cache builds*, and batching builds no further cache, since the
         cache exists once the seed is earned; the extra hashes are
         bounded by this node's own permit count and paid once per
         session; and the reconnect throttle prices the next session.
         Hashing one header at a time would make a 50,000-header sync
         take hours on one slot (4.8 h measured on a 16-thread x86 host,
         far longer on the floor device).
     - **Its cache is the node's one hasher's, and chain sync holds
       none** ([`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md) §5.3). A
       header proof is a `lend` job on its seed: the hasher builds the
       cache when it is not warm, inside its cap of three places, and
       each header's hash takes one permit of `Class::HeaderPow`
       (`shekyl-processor-budget`). What keeps the cache between one response's
       headers and the next's is the ranked list, not the job: the owner
       publishes the run's seed and proven work as the header frontier,
       and the list takes it as its third place when the window does not
       already name it (§5.1 there). When the run ends the frontier is
       withdrawn, and the cache is freed once no job holds it.
     - **Any other seed is not derived.** That is an old main-chain seed
       below the window, named by the first headers of a branch that
       forks deeper than the window reaches. Those headers are not
       hashed, so a header that names an unearned seed costs zero cache
       builds. That keeps B1, the old-cache derivation attack (one cache
       build bought with one block nobody worked for), closed.
     - **The past-cap evidence check (Rick, 2026-10-19).** A branch that
       forks deeper than `D_max` is checked as evidence for the alarm
       (CS-Q4, the `D_max` trap). Only the first seed it names is built
       without being earned. That seed is a block on our own chain, below
       the fork.
       1. **Its own hasher class, `Class::Evidence`, below `CalcPow`
          and above the pool's relayed lane and `Miner`** (the pool's
          classes: `OWNERSHIP_ROUND.md` `OW-R7`).
          - A class is granted only while no higher class waits
            (`shekyl-processor-budget`, `grantable`), and miner workers wait
            whenever fewer than two permits are free (`free_needed`).
            So a class below `Miner` would never run on a mining node,
            which is the node most likely to be mining on an attacker's
            chain.
          - Above `Miner`, the miner yields at most one permit while a
            check runs.
          - **When it lands:** with chain sync's first caller, not
            before (rule 21). `shekyl-processor-budget` is DRS-X's crate.
       2. **Its own cache, as a job inside the hasher's cap** (since
          the hashing actor's cutover, 2026-11-14,
          [`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md) HA-R3; as
          ruled here it was a cache outside the cache store's two
          slots, and the bullets below state that ruling).
          - Held only while that check runs; never canonical, never
            pinned.
          - It never evicts the ingest window's seed pair or an in-cap
            branch's seed, so B2's thrash bound stands as ruled.
          - Live memory rises by one cache, only while a check is in
            flight.
       3. **One check at a time, drawn uniformly.**
          - **Candidates:** sessions offering a past-cap run whose cheap
            checks pass and whose computed work exceeds `work(L)`.
          - **The draw:** one candidate, uniformly at random. Never by
            computed work, which timestamps raise for free. This is the
            dialer's rule: an honest chain served by many honest sessions
            is reached in proportion to their share.
          - **At most one check per session.**
          - **When the draw runs (Defect 11, §10's partition regtest,
            2026-11-03):** a header response records its candidate and
            does not draw, so responses of one round are drawn over as
            a set; the draw runs at the next event. That event is not
            promised — a peer that has served its chain may send nothing
            more, and the regtest's heavier-chain node sat with its
            peer's 841 headers and never began the check. The response
            therefore arms a wake (`Command::ArmDraw`) one declared
            transit out, the bound on the draw when nothing else
            arrives; one is armed at a time.
          - **While the check runs (Defect 12, the same regtest):** a
            page from the session that does not continue the drawn run
            is discarded and the run stays. The page is the branch asked
            for again — the peer's claim moved while the check ran, and
            this node's locator holds nothing of the branch, so the peer
            answered from the fork — and it adds nothing the check
            needs. The branch counts as followed until the claim moves
            again. Until 2026-11-03 the page dropped the run, and with
            the session's one draw spent nothing drew again: the heavier
            node that kept mining was never latched against.
       4. **In order from the fork, and stop at proof.**
          - Every later seed on the run is earned under B2's 65-block
            rule (above).
          - All the run's hashes take `Evidence`.
          - The first proof-of-work failure closes the session.
          - When the fork point's work plus the run's verified work
            exceeds `work(L)`, the sync owner sets the latch through the
            connector (§A item 7).
          - While the latch is set, no evidence check runs until a
            resync.
       - **Wargame.**
         - **A false alarm needs real work:** more than the network's own
           since the fork, over more than `D_max` blocks.
         - **What a free session buys:** one cache build at `Evidence`
           priority, one at a time. The floor device has one incidental
           reading of 2.19 s per derivation
           (`docs/benchmarks/measurement_ledger.toml:859`), not a
           protocol run; the figure is an `Assumption` until CS-Q11
           measures it.
         - **B1's harms do not arise:** the canonical cache is not
           evicted, the miner does not abandon its job, and there are no
           parallel builds.
       - **Not taken: checking only forks whose first seed is in the
         window**, because the eclipse attacker chooses the duration. A
         fork older than the window's older seed point (roughly 784 to
         2,800 blocks: `D_max` and the 64-block lag, plus up to one
         2048-block seed epoch; 1 to 4 days) would stay silent until a
         release anchor contradicted it, and anchors ship about every 195
         days (`ARCHIVAL_PRUNED_DAEMON_MODE.md:371`).
4. **Select.** `H*` = the most work among the reachable chains in `T`.
   - A liar who claimed more work than its headers deliver is caught at
     the end of its run (step 3) and its session is closed.
   - The claim is never trusted.
5. **Bodies.**
   - Request bodies along `H*` only, in spans.
   - A span goes to any session whose verified frontier covers it.
   - One request is outstanding per session, under a global byte budget.
   - Arrivals go to the DRS-X entry in chain order.
6. **Before the offer, sync binds each body to its header.** A delivered
   block must match the header in `T` it was requested for:
   - its identity (`identity_of_pow_blob`) equals that header's hash,
     which binds the header, the miner transaction and the declared
     transaction hashes;
   - every carried transaction hashes to its declared hash (CEN-G2's
     check, `rules/body.rs:123-139`, run by sync first; a skeleton's
     txid is computed from its supplied components);
   - the bundle references beside the block rebuild to the header's
     `section_root`: each reference parses, the references ascend, and
     each names a block whose window the including block is inside. The
     references travel beside the block and are not covered by its
     identity. This is the section's stateless half, CEN-J29 and J31's
     (`bind_section`, `rules/bundle_admission.rs:204-217`), which reads
     no view. The budget (J30) and the bundles themselves (J32 to J37)
     stay `validate`'s.
   - A mismatch is the supplier's form failure: its session is closed and
     the span is requested elsewhere. **The header is not touched:** a
     peer cannot invalidate an honest header by substituting or
     reordering its bodies, or by swapping its bundle references.
   - Implemented by `shekyl_chain_rules::bind_body` (CS-1). It returns
     the `CenRow` `validate` would name. What the session does with that
     row is CS-2's.
7. **Verdicts** from the entry's reply (§A):
   - `Connected { height }`: advance. **The relay (amended, Rick,
     2026-10-24; the one-block line of 2026-12-31 did not change who is
     relayed).** The block is relayed when it connected as the new tip,
     not beneath the local tip the model has seen, and the node, with it
     as the local tip, is `Synced` or `Following` standing in front of
     `Synced`. Beneath is a lower height that also has less work than
     that tip. A shorter chain whose work meets or exceeds it is a
     replacement: the entry reply can arrive before the tip watch, and
     the height alone would then refuse the relay.
     - The path it arrived by does not enter. An announced block and a
       block fetched by sync are the same connect. A switch is that
       connect when the owner finds this arrival is the new tip
       (`promoted` ends on the arrival's hash); otherwise the owner
       reports `Noted` and nothing of this arrival is relayed.
     - Nothing is relayed while the node is `Behind`, `NoView` or
       `Arriving`, nor while `Following` stands in front of `Arriving`.
       That includes the block that meets the best verified header in the
       middle of a sync, while more of its run is being proved (step 8's
       derivation, 4), and a block that connects with heavier headers
       already proven.
     - The supplier is left out of the fan-out (`Command::Relay` names
       it).
     - The state is judged as of the connect. A synced node that fetches
       the next block is `Arriving` until it connects, and it relays it.
       `Following` carries `at_checkpoint`, the state the fill stands in
       front of, so the relay reads that field and does not compare work
       again.
   - `Refused`: the body matched its header (step 6), so the refusal is
     about the block the header commits to. Mark that header and its
     subtree in `T` invalid and close the session that served the body.
     A new `H*` follows.
   - `Unlinked{at}`: re-locate from `at` (a tip announce whose parent we
     lack).
   - `NoRoom`: the entry refused before acceptance. Sync keeps the span
     within its byte budget and offers it again when the entry reports
     room, and the owner reports room after every `NoRoom` whether or
     not the door's count moved. It is never a fault of the peer. The
     door seats a bound span as solicited however each body reached the
     owner (since 2026-11-02; `BoundArrival` in `shekyl-chain-ingest`),
     so a span within the room the door reported is seated, and
     `NoRoom` arises only from the race between asking for room and
     offering. *Premise refuted, 2026-11-02, by #1237's three-miner
     rehearsal: the brief said the race was the only source while the
     door still seated a bound announcement as unsolicited (Rick,
     2026-10-25), so a span of more announced bodies than the
     unsolicited share was `NoRoom` in an empty window, the owner's
     room sample read the count it had last reported and sent no
     `Room`, and a node that had learned its peers' chain from
     announcements sat `behind` for good with its seats frozen at
     zero.*
   - `Held` and the switch outcomes are ingest's. Sync reads the new
     `L`. The owner translates `Reply::Switched` before the model sees
     it: `Connected { height }` when the arrival is main's new tip, and
     `Noted` otherwise (Rick, 2026-10-24: the rule is path-independent).
     Only that tip block is relayed; a peer that lacks the promoted
     ancestors learns of them through the announcement, whose `Unlinked`
     starts its sync. An announcement whose parent is not in `T` and is
     not the local tip cannot be judged, so it does not wait for that
     reply. That session is asked for headers from this node's locator,
     once, until the follow-up is answered. A claim that already beats
     `H*` stays on the one extending request.
   - `BeyondCap`: the door's hint (DRS-X PR 2, #1123). Nothing was
     stored or hashed, so it **never raises the alarm**. Sync treats it
     as a hint: it requests headers, and a verified run can raise the
     alarm through `T` (step 8).
   - `CannotFollow { BeyondCap | BelowFloor }`: ingest stored the block,
     its proof of work passed, and the fork choice said heavier, but the
     node cannot follow. The connector has already set
     `following_degraded` (step 8). Sync only reads the latch. These
     arise only on the announce path, because bodies are requested only
     along reachable `H*`.
8. **State, published as one source.** **A claim never grants a state
   and never demotes a node that has a view; only verified headers do.**
   A higher claim starts a header request (step 1), and it may hold the
   opening `NoView`, for a bounded time (below).
   - **The inputs** (Rick, 2026-11-01): verified work, the sessions, and
     **the operator's declaration of the node's network**, read from the
     resolved configuration once at open and never from the network type
     (rule 171):
     - **`Offline`**: both connectors off (`DaemonConfig::offline`);
     - **`Closed`**: the peer list is closed (`p2p-closed-peer` rows), so
       the operator has named the node's whole network;
     - **`Open`**: everything else.
   - **The derivation**, in this order, which `state()` and the relay
     decision both read:
     1. **No session open:** `Offline` and `Closed` give `Synced`, subject
        to the backward fill (`Following`), which is local; `Open` gives
        `NoView`.
     2. **Verified headers heavier than `L`** give `Behind`, whatever else
        holds: a verified view exists. **One block is the exception
        (amended 2026-12-31, Rick):** when `H*`'s parent is `L`, the
        opening is resolved, and no run's proven headers end at `H*` with
        more being proved, the state is `Arriving`, or `Following` while
        the fill is short of `C`. A run still proving above `H*` is a long
        sync whose proof job has reached only the next block, and an `H*`
        two blocks up is a catch-up: both stay `Behind`.
     3. **The opening is unresolved:** `NoView`.
     4. **A run's proven headers end at `L`, and its next headers are
        being proved:** `Behind` (amended 2026-12-21, Rick). A long run is
        proved a job at a time, and its blocks can connect faster than its
        headers are proved, so `L` meets `H*` in the middle of the sync.
        The run is one within the reorg cap with a proof in flight.
        - It speaks only through its proven headers. A run with nothing
          proven moves no state, so the rule above stands: a header nobody
          mined costs its sender nothing, and holding the node on one
          would let anyone stop its mining and relay.
        - The run is compared with the tip being judged, not with `H*`. A
          block that outweighs `H*`, as one this node mined does, is
          judged for relay before `H*` is selected again, and it relays.
     5. **Otherwise** `Following` or `Synced`.
   - **The opening** starts when a session opens while none was open. It
     resolves at whichever comes first:
     - **(a)** every open session whose claim exceeds `work(L)` has
       resolved its header request: verified, refused, or past its
       deadline. A session whose claim has not arrived has not resolved:
       the outbound handshake's claim is posted just after the session
       opens, so that wait is one post, and reading an absent claim as
       not exceeding `work(L)` would bring the flash back;
     - **(b)** the first session's header deadline has passed: its transit
       plus `HEADERS_RESPONSE_BYTES / SYNC_RATE_FLOOR`, armed when that
       session opens (whether or not a request is ever sent) and fired
       through the owner's timer like the other deadlines. No new
       constant. **Amended 2026-12-20 (Rick): the deadline bounds the
       peers' delivery, not this node's proving.** When it passes, each
       session's delivered headers still to prove are recorded (the last
       of them, `Peer::owed`), and the opening resolves once those are
       proven, cut from their run, or their session has closed. **Only
       headers with a proof running hold the opening**: a run nobody is
       hashing (past the reorg cap, or a prefix below `H*` kept only for
       its continuation) could be ended only by a later page, and headers
       delivered later and sessions opened later never extend the
       opening. A proof job ends at the recorded header, so no later one
       shares its job.
       A proven run heavier than `L` gives `Behind` first, in the
       derivation's order. Before the amendment the deadline resolved the
       opening outright, so a new node whose first headers were still
       being proved there reported `Synced` at height 0 (shekyl-dev #65).
       **Since the hashing actor's cutover (2026-11-14,
       [`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md)) there is no
       slot to miss:** a header proof is a job on its seed and always
       gets its cache, so `Proved::NotHeld`, `Command::SeedNotHeld` and
       `Event::Seeds` are deleted, and the idle-joiner startup race this
       item's 2026-11-02 amendment names cannot arise.

     Two readings of (a) are accepted as built (Rick, 2026-11-01): a
     session whose claim has not arrived is unanswered, and a header
     response counts only once its headers are verified (headers still
     waiting for their proofs have not resolved the request). An answered
     proof job resolves it only when the run holds no header still to
     prove: a job is at most `HEADERS_PER_PROOF_JOB` headers, and one
     answered job says nothing of the next.

     Once resolved, the opening stays resolved until the last session
     closes. A later claim never moves the state. Nothing is relayed while
     the node is `NoView`.
   - **`NoView`**: no verified view of the network.
   - **`Behind { have, best }`**: `work(L) < work(H*)`, over verified
     headers, but for the one block `Arriving` names; or the two are equal while more of the run that ends at `L`
     is being proved (4). `have` equals `best` there, and the target is
     still the best verified chain's count: headers in hand are not
     counted until they are proven.
   - **`Following { verified_to, at_checkpoint }`**: PDM-Q5's backward fill
     has not yet reached the checkpoint `C` (genesis under
     `assumevalid = 0`). `at_checkpoint` is the state published when the
     fill arrives there: `Synced` when `work(L) ≥ work(H*)` over verified
     headers, `Arriving` when the next block is the only header ahead
     (Rick, 2026-12-31). The node follows the chain, but the proofs in
     `(C, verified_to]` are unchecked, so it does not report synced and
     does not act as a validator for anyone else
     (`ARCHIVAL_PRUNED_DAEMON_MODE.md:549-576`). `verified_to` is the
     fill's descending frontier, which the RPC shows as progress (rule
     80). The fill is local work, so no claim affects this state. A stall
     and the relay of a connected block read `at_checkpoint`; every other
     reader treats both fills alike.
   - **`Arriving`** (Rick, 2026-12-31; #2141): on the best verified chain
     but for its next block, as (2) defines it. The relay and the pool
     read it as `shekyl_types::SyncPosition`, chain sync's state without
     its payloads, and share one stance of that word. A reader whose
     table differs matches the position:
     - **the wire** reports `synced`, not a new value, so `synchronized`
       does not read `false` each time a peer announces a block
       (`get_info`'s `synchronized` is `true` and `busy_syncing` `false`);
     - **the miner** keeps its job: a block arriving withdraws no
       template;
     - **the pool and the relay** share [`shekyl_types::SyncStance`]:
       `Arriving` and `Synced` are `Synchronised`. The pool judges
       relayed offers, the relay keeps a session's permit until its
       batch is answered, and local origins are not held, so none wait
       to leave together at the connect. The other three positions are
       `Unsynchronised`;
     - **the turns** the relay acts on (a refill round, held origins
       due) are [`shekyl_types::StanceTurn`]: a change of stance, never a
       change inside one. A block arriving and connecting costs no
       refill. Permits follow the stance itself: every unsynchronised
       observation gives back every permit held, and a batch taken while
       unsynchronised gives its permit back before the pool takes it
       (Rick, 2026-12-31);
     - **the relay of a connected block** keeps its earlier answer (step
       7);
     - **a stall** (CS-5 F5) counts: `H*` is still wanted.
   - **`Synced`**: not `NoView`, `work(L) ≥ work(H*)` over verified
     headers with no more of the run that ends at `L` being proved, and
     the backward fill has reached `C`.
   - **Why no "a peer agrees" condition.** Reading it as "peers name our
     tip" would stop mining during an ordinary equal-work tip race.
     Reading it as "a higher claim means we are behind" would let anyone
     rotating sessions halt mining and transaction intake.
   - **The opening's wargame** (Rick, 2026-11-01).
     - **Honest node at the tip, peers claiming equal work:** no request
       is sent, so (a) holds once the claims arrive: `NoView → Synced`.
     - **Honest node behind:** `NoView → Behind → Synced`, with no
       `Synced` before the first verified headers. Headers in hand at the
       deadline hold the opening until they are proven (b), and the first
       job is at most `HEADERS_PER_PROOF_JOB` headers, so on the floor
       device it is `Behind` about a minute and a half after they arrive.
       It stays `Behind` from then to the end of the run it holds, also
       where its blocks catch up between two jobs (4). Two gaps
       remain, both ending with the next proven header: the session it
       syncs from closes and another's run has proven nothing yet (one
       job, about 85 s on the floor device), or the peer has said more
       follows and has not delivered it.
     - **A liar claims more and stalls:** it delays a restarting node's
       first `Synced` by at most one header deadline (b), about 4 minutes
       at `SYNC_RATE_FLOOR`. Until then the node acts as `NoView`: no
       template, no relay of its tips, no transaction intake. A node that
       has not checked the network should do none of those.
     - **Rotating liars** do not extend it: (b) is fixed from the first
       session, and a resolved opening is not reopened by a claim. Past
       the deadline only the headers delivered by then are waited for, so
       a session opened later, or a page sent later, holds nothing.
     - **A liar that delivers headers to hold the opening.** Only the
       headers delivered by the deadline count, and the first that fails
       its proof closes the session and frees what it owed, so headers
       nobody mined hold the opening for one hash (about 1.3 s of CPU on
       the floor device, plus its wait for a permit). To hold it longer
       they must pass: at the tip, headers forking within the reorg cap
       carry real network difficulty, each a mined block. Deeper forks
       are past the cap, checked as evidence only, and owe the opening
       nothing, and so does a fork the node is not yet hashing, however
       slowly its pages arrive. On a new node, proving what peers
       delivered is its sync, and it is `Behind` after the first job.
     - **A liar that delivers headers to hold a synced node `Behind`**
       (4) needs a proven header at the node's tip first: a real block
       whose header its run delivered before the node had it from anyone
       else. Its next page may then be headers nobody mined, and the node
       is `Behind` until the first one's hash answers and the session
       closes: one hash per session, for each new block it delivers first.
       For that hash the node mines nothing, and if the block connects
       within it, the node does not relay that block. A block it mines
       itself still relays.
     - **`Closed` with its peers down** mines alone on its own tip, by the
       operator's declaration. Its blocks may fork from the wider chain;
       that is the declared network's business, and the audit accepts
       local configuration.
     - **`Offline`** has no sessions, so no claim can reach it.
   - **`Diverged { fork_at }`**: an **alarm** carried beside the state,
     not a state of its own.
     - **Primary source:** `T` holds a verified chain that is heavier
       than `L` and forks deeper than `D_max`. Those headers pass the
       same step-3 run, so raising the alarm costs no more than any
       other header chain. A claim alone never raises it.
     - **Secondary source:** ingest's three refusals of a heavier chain:
       the store's `Offered::BeyondCap` and the switch's
       `Switched::BeyondCap` and `Switched::BelowFloor`. Each comes after
       the block is stored and its proof of work has passed. They are set
       in the connector, where they are produced, never from a reply
       (§A, coupling 4). The door's `BeyondCap` never sets it: one free
       block would otherwise turn off a staker's serving until a resync.
     - It never withholds `Synced`, and it never stops the miner or the
       relay gate (CS-Q4).
     - **Its wire is the existing `following_degraded`** (C2-R1b F-1(a);
       `get_info.health.following_degraded`, `CORE_RPC_VERSION` 3.26).
       That flag is set today by a switch refused at the prune watermark
       (`m_following_degraded`, `blockchain.h:1071`, set at
       `blockchain.cpp:2288`).
     - It already has a wallet-side consumer:
       - the stake engine reads it as `NotFollowing::Degraded`
         (`shekyl-engine-core/src/engine/stake_engine/serving/daemon_tip.rs:276`);
       - that file records that it relies on the flag being one-way:
         "this refusal latches until a resync; that is the direction we
         want".
     - **Reused, not a second alarm** (ruled). Two consequences:
       - (a) **The field's meaning widens,** from "a switch refused at
         the prune watermark" to "a heavier chain refused at either cap:
         the undo floor (`Switched::BelowFloor`) or `D_max`
         (`Offered::BeyondCap`, `Switched::BeyondCap`, or a verified run
         in `T`)". Both mean the node knows it is not on
         the heaviest chain it has seen, which is what the wallet
         consumer acts on.
       - (b) **The latch stays.** The alarm latches until a resync, as
         C2-R1b ruled and the wallet relies on. `NoView`, `Behind` and
         `Synced` stay derived.
         - A derived alarm would also clear on restart, because `T` is
           held in memory, until the heavier chain is seen again. That
           is the wrong direction for a fault that needs an operator.
         - The latch lives in the chain store and survives a restart;
           only a resync clears it (`DRS_X_STORE_FLIP.md` DX-Q2 item 8,
           #1123). C2-R1b's C++ latch was process-lifetime.
     - **Its producer is Rust:** a latch in the chain store, written only
       by the connector. Ingest sets it from the flip, and the sync owner
       sets it from the CS cutover by sending the connector its evidence
       (§A item 7, coupling 4).

   **The consumers:**
   - the RPC (`synchronized`, plus `target` as `null` when unknown, per
     RK, plus `following_degraded` for the alarm);
   - RD's relay gate;
   - the miner;
   - the sync owner's own complement request (CS-Q10);
   - **the wallet (rules 81, 82).** An eclipsed node under the alarm
     still reports `Synced`, so the alarm must reach the person whose
     funds ride on that chain, not only the operator's console.
     - The stake engine already reads `following_degraded` (above).
     - Outside the stake engine, no wallet code reads it. Its other
       hits, `synced_chain_facts.rs:542` and `shekyl-cli/src/daemon.rs:450`,
       only build a response with it set to `false`.
     - Showing it to the person in plain terms is the wallet lane's. The
       engine's `AlarmBoard` (`shekyl-engine-core/src/lib.rs:102`) is
       the obvious place, but this document does not choose. It is named here
       as a consumer.

**Who decides a rewind.** Ingest decides, not sync (CS-F5). Sync never
emits `Rewind`; it offers blocks, and the alt tier switches.

**Wargame.**
- **Termination.**
  - Every request completes, times out, or its session closes.
  - Each closure removes a session.
  - A run either reaches PoW, is dropped, or fills its budget.
  - `T` grows only with verified PoW.
  - `H*` changes only on more work.
  - So the walk to `L = H*` terminates unless no session can serve,
    which is surfaced as stalled (rule 82), not looped on.
- **Tiny network.**
  - A lone genesis node on an open network has `NoView`, so it is not
    `Synced` and does not mine.
  - Mining alone is the operator's declaration (`clearnet = off` and
    `tor = off`, or a closed network through `p2p-closed-peer`): local
    configuration, which the exception audit accepts. **Built** (CS-5,
    Rick 2026-11-01): `shekyl_chain_sync::Declaration`, read by the node
    from the configuration; `an_offline_testnet_node_is_synced_at_open`,
    `an_offline_regtest_node_mines` (the mining half runs on regtest under
    `dev-difficulty`: a testnet block is real proof of work whose time is
    a draw, 5 s to past 180 s on one runner) and
    `a_closed_node_whose_peer_is_down_mines_and_opens_when_it_arrives`.
- **Large network.** `T` holds headers only, about 150-200 B each (CS-F6),
  so a full header chain is held in memory. Runs add one byte budget per
  session.
- **What an attacker can do with `NoView` and `Behind`.** Nothing. Both
  are derived from verified work, except `NoView`, which only withholds
  `Synced`.

---

## CS-Q3. The wire

**Problem.**
- `RESPONSE_CHAIN_ENTRY` returns up to 10,000 bare hashes
  (`BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT`, `cryptonote_config.h` at `ac3836de90` (line 97)),
  which carry no proof of work. So a peer can make us reserve spans for
  junk.
- It also carries fields no receiver reads: `first_block`,
  `m_block_weights`, `cumulative_difficulty`.
- Messages that need no flag still carry one:
  - `prune` is set to false everywhere, yet the responder still honours
    it (FOLLOWUPS:242).
  - `missed_ids` has no reader.
- `RESPONSE_GET_OBJECTS` has no byte budget (FOLLOWUPS:1098). Its
  ingress cap is the 100 MB packet.
- Once DRS-SB discard lands, peers will hold no prunable bytes below the
  discard frontier. So full-body sync from genesis stops being possible,
  and the skeleton wire (F28, which needs `pqc_auth_hash` and the
  archival length) is owed by someone.

**Question.** Keep the four messages as they are, or redesign them while
the wire can still change?

**Ruled (Rick, 2026-10-18): redesign, with three changes, and F28 taken in.**

1. **Headers response.** It carries `pow_blob`s from the fork point,
   bounded by a byte budget, not a count.
   - The ids are derived (`identity_of_pow_blob`); nothing restates them.
   - It carries one claim: the responder's tip work.
   - It says whether more headers follow, which is what lets the step-3
     work test run at the end of a run.
   - Delete `first_block`, `m_block_weights`, `start_height` and
     `total_height`. A height is the index along the chain.
2. **Objects request and response.**
   - The request names hashes, as now.
   - **The response accounts for every requested block, in request
     order, in exactly one of three ways** (PWD-B3's continuation,
     `SHEKYL_P2P_PROTOCOL.md` §PWD-B3; the FOLLOWUPS row "Implement 2004
     byte-budget truncation continuation"):
     - **sent**;
     - **deferred**: held, but it did not fit the remaining byte budget.
       Deferral is a suffix: after the first deferred block, every later
       block the responder holds is deferred too. The first block it
       holds is always sent, whatever its size, which is bounded by
       consensus (the block weight limit) and by the packet cap. So a
       response always makes progress;
     - **unavailable**: the responder does not hold it. `missed_ids`
       keeps this meaning, "I do not have it". A peer that is still
       syncing may hold a header without its body, so this is honest.
   - Deferred and unavailable blocks travel in separate lists, so the
     receiver's availability bookkeeping and re-request routing never
     confuse "ran out of room" with "does not have it". `prune` is
     deleted.
   - **What the receiver can attribute.**
     - It cannot see a deferred block's size or a peer's holdings, so a
       deferred or unavailable block is never a fault. Deferred blocks
       are re-requested from that session or another. Unavailable ones
       are recorded against that session and requested from one that
       holds them.
     - **An unmarked shortfall closes the session:** a requested block
       that is neither sent, deferred nor unavailable. So does a
       response that defers the first block it holds. This is the
       not-all-returned drop, narrowed and never deleted (PWD-B3): it is
       the withholding detector (CS-Q4).
3. **The form is per transaction, not per block or per request flag.**
   - Each transaction is served either **full** or as a **skeleton**:
     - the unprunable part;
     - `prunable_hash`;
     - `pqc_auth_hash`;
     - the archival length.
   - Every node holds every skeleton (PDM-Q5: headers, every tx prefix,
     `CtSigBase` and both hash rows), so a skeleton is always servable.
     The responder serves full where it still holds the prunable bytes.
   - **Peers differ, honestly.** A boundary block is mixed: the shard
     boundary falls mid-block (`DRS_E1_SPRUNE.md:274-278`). Peers at
     different tips have different discard frontiers. And discard is
     irreversible, so after a reorg across an epoch boundary a node may
     hold only skeletons where the rule would now retain bytes
     (`ARCHIVAL_PRUNED_DAEMON_MODE.md:233-238`).
   - **So the form is never a session-closing fault.** The receiver
     binds every transaction to its declared txid, whatever its form
     (CS-Q2 step 6); a binding mismatch is the only fault.
     - A skeleton where the receiver's own discard rule keeps the bytes
       is not a fault: that transaction's full form is requested from
       another session.
     - A full transaction where a skeleton would do is accepted, and the
       receiver's own rule discards it.
     - No shared reference context is needed: each side applies its own
       discard state.
   - This takes **F28 into this slice**: the `PDM-Q-F28` row
     (FOLLOWUPS:1413) is owned by CS.
4. **Encoding.** Keep Levin portable storage for these messages. A move
   to canonical binary is a P2P-wide decision, not this slice's.

Commands get new ids and the old ones are retired. The testnet upgrades
all at once, so there is no mixed-version arm.

**Allocation bound.** What a malicious peer can make us hold:
- `T`: headers PoW-verified one at a time;
- one run budget per session, plus at most one long run up to the size of `T` (CS-Q2 step 3);
- one byte budget, plus one block at the consensus limit, per
  outstanding objects request;
- the ingest window.

All four are fixed by our own constants, not by what peers claim. The
~200 MB log amplifier (`.inl:97-103`) is already closed by
`describe_peer_blob`; the Rust port keeps digest-not-bytes.

**Wargame.**
- **Junk hashes.** Gone: there are no unproven ids on the wire.
- **Inflated tip claim.** It costs the liar its session at the end of
  its own run, with zero hashes.
- **Partial bodies.** Explicit, as deferred or unavailable, and
  re-requested. **Withheld bodies:** an unmarked shortfall closes the
  session.
- **Substituted bodies.** Bound to the header before the offer (CS-Q2
  step 6); the supplier is closed and the header stays valid.
- **Tiny network.** No change.
- **Budget values.** `Assumption`s until measured on the Rust path
  (Ruling B, CS-Q11).

---

## CS-Q4. Adversarial sync, and what closes a session

**Problem.** The C++ gives a peer's failures assorted, ad-hoc
treatments:
- drop the connection, with a score or without;
- flush spans;
- "drop all connections from this host".

There is no model of which failures are attributable to the peer.

**Question.** For each attack, what does Rust sync do?

**The ruled principle this sits under: PWD-B7** (`SHEKYL_P2P_PROTOCOL.md`
§PWD-B7, RULED; landed as `rust/shekyl-peer-policy`):

> Drop the peer only when the rejection is *attributable to the sender's
> choice*. That requires two things together — the rejection must describe
> the INPUT rather than our own state, *and* the rule it fails must be
> UNIVERSAL rather than local policy.

PWD-B7's sites are transaction rejections. It does not rule on timeouts,
slow peers or withholding. Each arm below is tested against its principle,
not against a ruling it never made.

**Ruled (Rick, 2026-10-18).** One rule:

> A session is closed, with a typed cause, when its peer sends input that
> fails a universal rule: bytes that fail verification, or a response that
> breaks the wire's own obligations. Missing a deadline reassigns the
> work. It does not close the session.

Nothing persists beyond the close (CS-Q5). The three candidate arms,
tested against PWD-B7:
- **Bytes that fail verification:** input, universal (consensus and the
  wire). This arm is consistent with PWD-B7, and it is the droppable
  class PWD-B7 names.
- **Withholding** is attributable only if the wire makes it a universal
  rule. CS-Q3.2 does: every requested block is sent, deferred or marked
  unavailable (PWD-B3's continuation).
  - An unmarked shortfall is a form failure, and the session is closed.
    So is a response that defers the first block it holds.
  - A deferred or unavailable block is never a fault: the receiver cannot
    see a block's size or a peer's holdings. It re-requests, and
    repeated non-delivery is a missed deadline, handled under (i).
  - A transaction served as a skeleton where the receiver needs it full
    is not withholding either (CS-Q3.3).
- **A missed deadline** fails PWD-B7's second conjunct. The deadline is
  derived from our **local** rate floor, an `Assumption`, so it is local
  policy, not a universal rule. A slow honest peer on a thin link, or a
  path attacker delaying packets, would be severed. That is what PWD-B7
  warns of: "a drop rule doing rate limiting's job is what severs honest
  peers". Two options:
  - **(i) Reassign without closing (ruled).** The span goes to
    another session. The slow session stops being a body source for the
    rest of that run, a local scheduling choice, not a drop. It stays a
    relay peer and a header source.
    - What it costs: a slow-drip attacker keeps its slot.
    - Who bounds that: the dialer's composition and PWD-B1's per-peer
      bucket (CS-Q5), not sync.
  - **Not taken: (ii) close on a missed deadline,** which would have
    been a named exception to PWD-B7.

**Where the verdicts live.** The mapping from the entry's reply (CS-Q2
step 7) to a session action is built in `shekyl-peer-policy`, beside
`BlockAnnounceAction` and `BlockSyncAction`. It uses PWD-B7's tri-state
`DropVerdict`, whose unset arm does not sever (CS-Q1). It is additive:
the existing types are extended, not replaced.

| Attack | What happens | Cost to attacker / cost to us |
| --- | --- | --- |
| Eclipse during initial sync | Sync cannot detect a total eclipse; defence is the dialer's uniform draw and `ReleaseAnchors`. Headers-first means that when one honest session appears, its heavier headers win before bodies are connected deep (CS-F3) | — |
| Long low-work fork | Its claim is below `work(H*)`, so it is never asked. A liar claiming more is caught at the end of its run: the run's computed work falls short of the claim | Zero hashes if the work falls short; at most one run budget held. If the headers carry inflated work, the first PoW check fails: at most one hash per session |
| Withholding | An unmarked shortfall (a requested block neither sent, deferred nor marked unavailable), or a deferred first held block, is a form failure, and the session is closed. Deferred and unavailable blocks are re-requested, from that session or another. An explicit unavailable cannot be checked: the receiver cannot see the responder's holdings. A peer that marks every block unavailable is never closed. Those blocks are recorded against the session and requested elsewhere, and the peer keeps its slot. Deliberate withholding is held to the same limits as slow drip: the dialer's peer mix and PWD-B1's token bucket. The drop catches unmarked or malformed shortfall, not withholding | Bounded by the sessions holding the span |
| Substituted or reordered bodies under an honest header | Caught before the offer by the header binding (CS-Q2 step 6): the supplier is closed, the span is requested elsewhere, and the header is not invalidated | One session per attempt; no header is ever lost |
| Slow drip | Each request's deadline = the connector's transit (from its declaration, `transit_ms`) plus bytes asked over a rate floor. Late means the span is reassigned and the session stops being a body source for that run. It is **not** closed, under option (i) above (PWD-B7) | The rate floor is an `Assumption` until measured. The slot it keeps is bounded by the dialer and PWD-B1, not sync |
| Body passes framing, fails `validate` | The header's PoW is on the selected chain, so the attacker mined it at honest difficulty; subtree invalidated, session closed | Attacker: one real block's mining. Us: one block's validation |
| Invalid-PoW announce | The cheap checks run first (parent known, timestamps, difficulty); then PoW; a failure closes the session | One RandomX hash per announce that passes the cheap checks, and one session spent by the attacker. Unsolicited work is capped (CS-Q5) |
| Cost asymmetry on a Pi 4 | Every expensive check is gated on PoW the attacker paid for at selected-chain difficulty; the checks that need no store run in parallel in `form` (Rick's 2026-10-16 ruling, #1082) | Not estimated here; measured in CS-Q11 |

**The D_max trap (CS-F3) is a decision on its own.**
- It is consensus's cap, not sync's to change.
- Options:
  - (a) Accept it, surfaced: raise the `Diverged { fork_at }` alarm, a
    rule-82 failure that is loud and persistent. RPC shows it, and the
    wallet's sync view carries it (CS-Q2 step 8). The remedy is the
    operator's (a resync).
    - It is an **alarm only**. It does not withhold `Synced`, and the
      miner and the relay gate keep running on our chain.
    - **Why not withhold `Synced`:** anyone who outworked the network
      for `D_max` blocks could then halt honest mining everywhere just by
      showing headers, which is a remote halt.
    - An honest node cannot tell "I was eclipsed" from "they attacked".
      Refusing that reorg is the cap's purpose, and stopping the miner
      would hand the attacker a second win.
  - (b) Let `D_max` not bind during initial sync. That is a special
    case, and a remote party benefits: an eclipser's chain is exactly
    what sits there.
  - (c) Make the window small instead: headers-first collects headers
    from every session before committing bodies past the deepest point
    any session disputes.
    - **When the wait starts.** It starts when the body scheduler is
      about to commit the first span past a fork point that some
      session's claim disputes, meaning a session whose claim exceeds
      `work(L)` and whose run has not ended. The sessions established
      at that moment form the set the wait covers.
    - **The wait is bounded.** It ends when every session in that set
      has finished its run (step 3) or missed its request deadline.
      That deadline is the connector's declared transit plus the bytes
      over a rate floor, an `Assumption` until measured.
    - Sessions established after the wait starts are not waited for. A
      heavier chain they bring within `D_max` reorganizes normally.
    - If no session holds `H*`'s bodies, that is a stall: surfaced, not
      waited on.
- **Ruled (Rick, 2026-10-18): (a), with (c) as the normal behaviour.** Headers-first
  makes the trap need a total eclipse, then a heavier chain appearing
  after more than `D_max` blocks.
- **Why the alarm exists, and what it is not.** The cap trades a
  network-wide attack for a per-node one. Without it, a majority attacker
  on rented RandomX hashpower rewrites history on every node. With it,
  the attacker cannot rewrite more than `D_max` blocks on any node that
  saw the honest chain, and a node eclipsed for longer is stranded
  instead of healing. The store strands a node anyway at its undo floor
  (`BelowFloor`); the cap makes that depth one consensus number instead
  of a per-node storage accident. The alarm adds no security. It turns
  "stranded and silent" into "stranded and told", which ends an
  exploitation window the cap would otherwise leave open. It never heals
  the node automatically: that would be the deep reorg the cap refuses,
  and an honest node cannot tell an eclipse from a majority attack. A
  person decides.
- **Tiny network.** Two halves of a testnet that mine apart for more than
  24 h never rejoin. That is `D_max`'s design. (a) makes it visible
  instead of silent, and both halves keep mining.

**Wargame for the closing rule.**
- **Who can trigger a close.** Only the peer, of its own session, by
  sending input that fails a universal rule.
- **The exception: on clearnet an active MITM can forge any failure,
  because NN is unauthenticated.** What that buys it:
  - The close of a session it already controls.
  - No forgetting, no ban, no score. The dialer redraws uniformly, and
    it may redraw the same address.
  - This is the R2 reasoning applied to sync.
- **Termination.** Every close removes one session; the dialer's fill
  is the only path back.

---

## CS-Q5. Scoring: rebuild `add_host_fail` in Rust, or delete it?

**Problem** (as posed at this brief's ground; the automatic ban is deleted, #1250).
- `add_host_fail` (`net_node.inl:349`) added weights (1, 5, 10)
  into an un-decaying per-host map. At more than
  `P2P_IP_FAILS_BEFORE_BLOCK` (10, `cryptonote_config.h` at `ac3836de90` (line 200)) it banned the
  host for 24 h through the transport ban list.
- It was fed from:
  - this handler (`:2570`, `:2615`), with the weight picked by
    `shekyl-peer-policy`'s `heavier_score` predicate:
    `P2P_IP_FAILS_BEFORE_BLOCK` or 1 (`.inl:649`, `:1512`);
  - slice 4's inbound handshake (`net_node.inl:941`, `:949`);
  - the outbound timed-sync peerlist refusal (`net_node.inl:582`).
- The dialer brief routed `PeerlistRefused` to "the score owner"
  (`P2P_3_SLICE_3_DIALER_BRIEF.md:504`).

**Question.** Does Shekyl keep an automated, persistent per-host
misbehaviour score, and if so, who owns it?

**Options.**
- **(a) Port it** as a Rust score owner that subscribes to the outcomes.
- **(b) Redesign it** with decay and attribution classes.
- **(c) Delete automated scoring.** Misbehaviour closes the session with
  a typed cause (CS-Q4). Bans stay operator configuration only (the RPC
  `set_bans`, the transport `BanList`).

**Ruled (Rick, 2026-10-18): (c).**

What a persistent ban is *for*: making a host that has proven malicious
stop costing us resources. Against Shekyl's actual inputs, it buys
nothing:
- **Clearnet misbehaviour is not attributable to an IP.** NN is
  unauthenticated, so an active MITM can forge any failure. A ban then
  forgets an honest host for 24 h, which is the R2 harm ("forgetting
  shrinks the dial set, favours whoever feeds us addresses").
- **Onions are authenticated but cannot be banned** (D7).
- **IPv6 addresses and onions are equally free** (Rick's 2026-09-30
  ruling), so a per-address ban does not stop a determined sender.
- **What does bound the cost** is protocol ordering (cheap checks before
  PoW, one outstanding request per session, byte budgets) and the
  transport's inbound ceiling (`admission.rs`). Those hold whatever the
  address.

**The bound that remains, and who owns it.**
- Today nothing limits how fast inbound sessions turn over. An attacker
  can close and reopen sessions, and each new session can cost us one
  RandomX hash for an unsolicited announce.
- A ban would not change this, since the addresses are free, so it does
  not argue for (a) or (b).
- The answer has two parts:
  - **In this slice: solicited work comes first.**
    - Header and body verification for responses *we requested* draw
      from the shared hasher budget ahead of unsolicited announces.
    - Unsolicited announces get a capped share. Beyond the cap they are
      dropped unverified.
    - The key is "we asked", not the session's direction, so the rule
      is the same on inbound and outbound sessions.
    - A remote party cannot make its work solicited, because we choose
      what to request.
    - Dropping an honest announce is safe. The next announce's
      `Unlinked` reply, or a hint from another session, starts a
      solicited sync.
    - **Amended 2026-11-02 (#1237, the CS-5 §10 rehearsal):** one hash
      per *block*, not per announcing peer. An announce of a header
      already in `T` is not proved; its body is bound if none is held.
      A proof that lands after another peer's copy entered `T`, or
      after main connected the block, is dropped: a header main holds
      is judged by nobody. An announced header whose parent is on main
      below the tip (main moved on while the proof ran) is judged above
      the parent at its own height. Before the amendment the second
      peer's proof was judged against a view of main at height zero and
      a copy of the connected block entered `T` anchored at its parent;
      every later announce was judged above the copy, and a node that
      heard each block from two peers connected the first relayed block
      and no later one (`announce_connected_tests`).
    - So an inbound flood can delay how fast we learn a new tip, but it
      cannot stall a sync in progress.
    - The cap's value is an `Assumption`.
  - **Outside this slice: the registered clearnet reconnect throttle.**
    - `P2P_TRANSPORT_LAYER.md`, "Clearnet reconnect throttle —
      REGISTERED 2026-10-09, not built" (D-S1).
    - It refuses a host's new inbound handshakes for a cooldown after
      `N` completed handshakes within `T`. It throttles only: no score,
      no ban.
    - The IPv6 key is a prefix (Rick's 2026-10-11 ruling). `N`, `T` and
      the prefix length are measured on the Rust transport after the
      cutover.
    - Its Tor residual: an onion peer's reconnect is bounded only by
      D-S1's per-session cap and Tor's rendezvous PoW.
    - **What this means for sync.** An invalid-PoW announce closes its
      session (CS-Q4). So each starved slot in the unsolicited share
      costs the attacker one reconnect, and the throttle prices that
      reconnect on clearnet.
    - Until the throttle is built, the residual is an inbound flood
      that delays tip learning, bounded by the unsolicited share.
  - **Outside this slice: PWD-B1's per-peer token bucket** (RULED, NOT
    IMPLEMENTED; `SHEKYL_P2P_PROTOCOL.md` §PWD-B1, FOLLOWUPS:1117,
    "Extend PWD-B1's bucket to *every* dispatch").
    - Its surface is every dispatch, including the nine
      `HANDLE_NOTIFY_T2` routes in this handler
      (`cryptonote_protocol_handler.h:94-102`).
    - The rate of one session's unsolicited announces is B1's. The
      share those announces get of the hasher is CS's. They compose,
      and neither stands in for the other.
    - **The CS cutover adds new dispatch routes** (CS-Q3). They fall
      inside B1's ruled surface.
    - **Ruled:** CS's routes carry B1's charge point, a call ahead of
      every handler. B1's four parameters, and the bucket itself, stay
      B1's owner's.
    - If B1's bucket has not landed by the CS cutover, the charge point
      is the one place it attaches. That is not a second mechanism.
    - **Not taken:** B1 adding the charge to CS's routes when it lands.
  - **Not taken: priority for dialer-drawn outbound sessions.** Keying on
    solicitation gives the same protection without a rule keyed on
    direction.

**What goes:**
- `hit_score` and `m_score` (still live: the counter drops the session
  at `DROP_PEERS_ON_SCORE`, and it goes with the handler);
- the dialer brief's "score owner" sentence (deleted in #1250);

**Deleted with the automatic ban** (Rick, 2026-11-01; #1250), ahead of
the cutover:
- `add_host_fail`, its five calls, its declarations,
  `m_host_fails_score` and its lock, `P2P_IP_FAILS_BEFORE_BLOCK`, and
  the test override. Every site already dropped the connection before
  the call, so only the score went.
- The handler's score arguments: `drop_connection`'s `add_fail` and
  `drop_connection_with_score`. The drop that remains is
  `drop_connection(context, flush_all_spans)`.
- `heavier_score` on `BlockAnnounceAction` and `BlockSyncAction`, its
  two FFI predicates, and the C++ wrappers. It had no production
  caller. It existed only to pick a ban weight. `Drop` and
  `DropBadPow` stayed then: CS-Q2 maps an ingest outcome onto an
  action, and the bad-PoW arm is that action, not a score. CS-5 then
  deleted `BlockAnnounceAction` and `BlockSyncAction` whole with the
  handler's sync half, their only consumer (§9); `BlockIngest` and the
  rest of the crate stay and are extended (CS-Q1, CS-Q4).

**What stays:** operator bans and their expiry, and the registered
reconnect throttle, which is not a ban.

What CS cut at its cutover, with the sync half: `hit_score` and
`m_score`.

**Wargame.**
- **Invalid-PoW spam from rotating IPv6 addresses.**
  - It costs one hash per announce, and the attacker one session per
    announce.
  - It is bounded by the unsolicited share of the hasher budget, a
    property this design adds; the C++ has no such bound.
  - Once the throttle is built, it is also priced per IPv6 prefix.
  - A ban would not change it.
- **Valid-PoW invalid blocks.** The attacker mines at network
  difficulty. Self-limiting.
- **Tiny network.** Nothing changes. Scoring never helped a network of
  three.

---

## CS-Q6. Tor

**Problem.**
- The C++ refusal is gone (`aebe4c5cc`, 2026-10-01), and Rick's 2026-09-30
  ruling makes a Tor-only node first-class.
- What is left is the privacy cost, and the timing.

**Question.** What does syncing over Tor expose, and does any of it need
a mechanism?

**What is exposed, by property.**
- **To a peer, while we are behind:** our tip.
  - The locator names it, and the handshake payload claims it.
  - A tip that lags is a rare value. So a peer that sees us over both
    clearnet and Tor can link the two sessions while we catch up.
  - At the tip, every node shows the same value, so there is no
    linkage.
  - Removing the handshake payload would not close this: the locator
    must name our chain to find the fork point.
- **To a peer: the request volume and pattern of a bulk download.** These
  are the same for every node, carry no wallet information, and reveal
  only "this node is catching up".
- **To a local observer of our Tor guard:** volume and timing. That is
  TRC-1's domain (relay cover), not this slice's.

**Ruled (Rick, 2026-10-18).**
- No sync mechanism keyed on the connector.
- Record the lag-window linkage as a named, accepted property:
  - adversary: a peer present on both networks;
  - what is exposed: our tip while behind;
  - window: until `Synced`.
- Request deadlines read the connector's declared transit (CS-Q4), which
  is data and needs no Tor branch. The Tor gap is 37.4 s, `RustPath`
  (`BENCHMARK_ALIGNMENT.md:352`).
- The round doc's §6 carries this ruling.

**Wargame.**
- Linking our onion to our IP during catch-up needs the adversary in
  both peer sets. Their benefit is posture inference, not funds or
  transaction origin. D++ origin protection rides other edges.
- If the window is to be closed, the one mechanism that does it is "a
  node behind on both connectors syncs over one". That is a connector
  branch and a special case, so it is not taken.

---

## CS-Q7. Peer demand

**Problem.**
- The C++ had two levers that shaped outbound composition from sync
  (CS-F4).
- PR-3's rule is that peers come from the dialer, and there must be no
  second dial path.

**Question.** How does sync's need for peers reach the dialer?

**Ruled (Rick, 2026-10-18): it doesn't, because sync needs no demand channel.**
- Sync downloads from every established session, inbound and outbound.
  The data's trust comes from PoW and validation, not from who sent it.
- Sync closes a session only when its peer fails an obligation (CS-Q4).
- A close lowers the dialer's `Keep` count, and the dialer's ordinary
  fill (rule (b)) redraws uniformly.
- So "I need better peers" is expressed as data the dialer already
  reads: the count of kept sessions.

**What is deleted:**
- `update_sync_search`;
- `needs_new_sync_connections`;
- `P2P_DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT` (`cryptonote_config.h` at `ac3836de90` (line 197));
- **landed Rust:** `rust/shekyl-ffi/src/sync_ffi.rs`
  whole, meaning `shekyl_sync_room_for_syncing_peer`,
  `shekyl_sync_wants_more_outbound`, `SYNC_SEARCH_CONNECTIONS = 2` and
  its tests.
  - Its only consumers are the two C++ functions above. It moved their
    comparisons into Rust without ruling on the levers themselves.

Both halves, the C++ and the landed Rust, are deleted at the CS cutover.
The Rust half was raised on its own and ruled with the C++.

**Wargame.**
- **What it buys an attacker.** It cannot make us close an honest session
  except by MITM (CS-Q4). What that gets it: one uniform redraw.
- **A peer that is merely behind** is not closed. It is a fine relay
  peer.
- **Being behind with no session holding `H*`'s bodies** is surfaced as
  stalled, not looped on.
- **Tiny network.** Peers that are all equal close nothing.
- **What `update_sync_search` was for.** Exploring for other chains while
  synced. The dialer's confirm dials and churn already bring new tips:
  a kept honest session's announce is enough to learn a heavier chain.

---

## CS-Q8. Concurrency

**Problem.**
- Sync runs on whichever strand holds `m_sync_lock`, on the 2-worker I/O
  pool, and it is driven by three polls (8 s, 100 ms, 101 s).

**Question.** Where does Rust sync run, how much is in flight, and how
does it meet ingest's backpressure?

**Ruled (Rick, 2026-10-18): as written.**
- **One sync owner task,** on its own runtime row in the thread ledger,
  like the dialer's owner.
  - It owns all sync state: `T`, `H*`, the runs and the per-session sync
    state. Sync state stays out of `Connection`, which keeps `m_state`'s
    session-lifecycle job on the seam (CS-F7, "one mechanism, one
    job").
  - Sessions deliver decoded sync messages to it as events.
  - Deadlines are timing-engine owners, so nothing polls.
- **In flight:**
  - one request per session;
  - bodies capped by a global byte budget;
  - headers capped by a per-response byte budget, and unverified headers
    by the per-session run budget, with at most one long run at a time.
- **Header PoW** runs on the same bounded hasher budget as ingest's
  `form` workers (DX-Q2 item 6, landed in #1101). So headers and bodies never
  together exceed the RandomX scratchpads a Pi 4 can hold. Solicited
  work comes before unsolicited work within that budget (CS-Q5). Sync's
  classes:
  - `HeaderPow`: header proof of work on runs sync requested;
  - `Unsolicited`: blocks a peer announced unasked;
  - `Evidence`: the past-cap evidence check, below `CalcPow` and above
    the pool's relayed lane and `Miner`, so the miner yields one permit to
    it and it never starves on a mining node (CS-Q2 step 3).
- **Backpressure.** Sync requests bodies only when the entry reports
  room. A requested body is never dropped for lack of room.
- **Built (CS-3).**
  - The owner is `shekyl_chain_sync_runtime::owner`, one task on the `chain-sync`
    runtime row (`owner::ROW_NAME`). Each event reads a fresh store
    snapshot as `main`. Its deadlines are one timing-engine owner of
    class `OwnerClass::Sync`: it arms the earliest and keeps the rest.
  - It serves 2011 and 2013 one request at a time per session, in
    order, on a blocking thread. A delivered chunk that carried only
    chain-sync messages is finished after its requests are answered, so
    a peer's further requests wait in the transport, not in the owner.
  - The executor is `shekyl_chain_sync_runtime::executor`. A `Prove` job's items
    are spread across the hasher budget's permits, each under one permit
    of the job's class, and answered in item order; the answer ends at
    the first item not formed, and no later item is hashed once that is
    known. `Class::Evidence` is in `shekyl-processor-budget`, above the miner,
    and needs one free permit. The executor's parallelism is the
    budget's, and so is the owner row's blocking-thread cap: no constant
    of its own.
  - The router is `shekyl_chain_sync_runtime::router`. It reads bucket headers
    only, admits 2011–2014 and, attached, 2008 with their caps, and
    forwards everything else to the C++ handler unchanged
    (`P2P_TRANSPORT_LAYER.md`, the seam's post sink). Its claim tap
    copies the payload of an inbound handshake request and of either
    direction's timed sync to the owner, which decodes it and takes the
    session's claim; the bytes still reach the C++ handler unchanged. A
    copy and a kept message that share a chunk leave it in arrival order,
    including a copy whose payload is empty.
  - The owner publishes its derived state into the node's one sync
    sender, `shekyl_node::Node::sync()` (`OwnerParts::state` is that
    sender, cloned; DX-Q3 Q13), which the RPC's facts, the miner's
    follower and the relay gate read (CS-Q2 step 8). `Behind` carries
    the target, the best verified chain's block count, and the facts
    answer `target_height` from it. The node keeps its sender, so the
    watch does not close when the owner task ends. The task publishes
    `NoView` on every exit, including cancellation: otherwise facts and
    the follower would keep the last state, and their closed-watch
    reading of `NoView` would not fire.

**Wargame.**
- **Termination.** Every wait is a deadline or an event.
- **Tiny and large networks.** One owner scales with sessions; the
  budgets are ours.
- **Attacker trigger.** None, beyond the per-session bounds above.

---

## CS-Q9. The deletion table and the freeze

**Problem.** The handler files are not frozen. `dial_path_freeze.tsv`'s
only `cryptonote_protocol` row is `levin_notify.cpp`. DRS-X's flip will
edit `try_add_next_blocks` to call its entry.

**Question.** Should these files join `scripts/ci/dial_path_freeze.tsv`
as shrink-only rows now?

**Ruled (Rick, 2026-10-18): yes.** Add shrink rows for:
- `cryptonote_protocol_handler.{inl,h}`;
- `cryptonote_protocol_handler-base.cpp` and `_common.h`;
- `block_queue.{h,cpp}`;
- `cryptonote_protocol_defs.h`.

One DRS-X PR edits the handler before the CS cutover: **the flip**,
where `try_add_next_blocks` calls the entry. It carries its own
`UNFREEZE` line. DRS-X PR 2 (#1123) touches no handler file.

That is the existing mechanism, and Rick's 2026-10-15 correction allows a
C++ seam.

The C++ handler lives on under these rows until the flip and then the CS
cutover (CS-Q10).

`cryptonote_protocol_handler.{inl,h}` are rows that are expected to
**shrink**, not to disappear, at the CS cutover, because the CS-Q1 ruling
keeps the transaction routes in the same invoke map as RD's (CS-Q10). A
shrink row retires only when its file is deleted. That happens at RD's
cutover or at CS's, whichever lands second.

The function-by-function `rg` before and after (rule 47, `rg -n -e` only)
goes in the brief, one row per CS-Q1 line. The cutover's gate is that
every pattern in the table returns nothing.

### The cutover's deletion table (CS-4 §3.5)

What the cutover (CS-5) deletes against, read from the code at CS-4's
head (`dev` `34397ac08` with #1166 and CS-4 merged in). `.inl` and `.h`
are `src/cryptonote_protocol/cryptonote_protocol_handler.inl` (2,668
lines) and `.h` (228 lines); `_common.h` is
`cryptonote_protocol_handler_common.h`. Line numbers move with every
PR; the cutover re-reads them, and a row whose subject is gone is
checked by its name.

**Findings from the read.**
- Fifteen handler items had no CS-Q1 row (table 1c); CS-Q1's table now
  carries them with their owners.
- **`on_idle` (1a #24) also drives the core's idle loop**
  (`return m_core.on_idle();`, `.inl:1665`), registered at
  `net_node.inl:493`. Deleting it would stop the miner's and the pool's
  idle calls, so its deletion is sequenced after the DRS-X flip, which
  takes the core's idle work to Rust (Rick, 2026-10-23).
- `needs_new_sync_connections` (1a #27) has no caller: dead code now.
- The handler map has eight `HANDLE_NOTIFY_T2` routes (`.h:94-101`), not
  nine; `END_INVOKE_MAP2` is `.h:102`.
- `cryptonote_protocol_defs.h` and `_common.h` only shrink: their structs
  and the relay interface have users outside the handler (table 1d).
  `block_queue.{h,cpp}` and `cryptonote_protocol_handler-base.cpp` are
  deleted whole.

**1a. The handler's items CS-Q1 assigns to CS, to deletion (—) or to DRS-X.**

| # | Item | Definition | Decl. | Owner | CS-Q1 |
| --- | --- | --- | --- | --- | --- |
| 1 | `handle_request_chain` (2006) | `.inl:1776-1805` | `.h:151` | CS | :151 |
| 2 | `handle_response_chain_entry` (2007) | `.inl:2323-2478` | `.h:152` | CS | :151 |
| 3 | `handle_request_get_objects` (2003) | `.inl:925-960` | `.h:149` | CS | :152 |
| 4 | `handle_response_get_objects` (2004) | `.inl:977-1211` | `.h:150` | CS | :152 |
| 5 | `request_missing_objects` | `.inl:1901-2236` | `.h:162` | CS | :153 |
| 6 | `should_download_next_span` | `.inl:1807-1878` | `.h:164` | CS | :153 |
| 7 | `skip_unneeded_hashes` | `.inl:1880-1899` | `.h:174` | CS | :153 |
| 8 | `request_chain_history` | `.inl:1263-1283` | `.h:173` | CS | :153 |
| 9 | `calculate_dynamic_span` | `.inl:257-268` | `.h:177` | CS | :153 |
| 10 | `block_queue` (both files) | `block_queue.h:1-115`, `block_queue.cpp:1-536` | member `.h:189` | CS | :153 |
| 11 | `try_add_next_blocks` | `.inl:1284-1657` | `.h:172` | DRS-X | :154 |
| 12 | `make_block_connect_supplement_from_block_entry` | `.inl:116-174` | — | DRS-X | :154 |
| 13 | `make_full_block_connect_supplement_from_block_entry` | `.inl:176-207` | — | DRS-X | :154 |
| 14 | `process_payload_sync_data` | `.inl:397-473` | `.h:109` | CS | :155 |
| 15 | `get_payload_sync_data(CORE_SYNC_DATA&)` | `.inl:475-484` | `.h:111` | — | :156 |
| 16 | `get_payload_sync_data(byte_slice&)` | `.inl:486-493` | `.h:110` | — | :156 |
| 17 | `on_connection_synchronized` | `.inl:2238-2321` | `.h:163` | CS | :157 |
| 18 | `is_synchronized` | `.h:114`; `_common.h:43`, stub `:54-57` | — | CS | :157 |
| 19 | `is_busy_syncing` | `.inl:2556-2561` | `.h:142` | CS | :157 |
| 20 | `m_synchronized` | `.h:184`; initialised `.inl:221` | — | CS | :157 |
| 21 | `on_connection_close` | `.inl:2624-2658` | `.h:138` | CS | :158 |
| 22 | `kick_idle_peers` | `.inl:1668-1691` | `.h:169` | — | :159 |
| 23 | `check_standby_peers` | `.inl:1761-1774` | `.h:170` | — | :159 |
| 24 | `on_idle` | `.inl:1659-1666` | `.h:104` | — | :159 |
| 25 | `on_callback` | `.inl:285-332` | `.h:112` | — | :159 |
| 26 | `update_sync_search` | `.inl:1693-1759` | `.h:171` | — | :160 |
| 27 | `needs_new_sync_connections` (no caller) | `.inl:2544-2554` | `.h:141` | — | :160 |
| 28 | `handle_notify_new_compact_block` (2008) | `.inl:495-666` | `.h:153` | CS | :161 |
| 29 | `relay_block` | `.inl:2480-2506`; `_common.h:44`, stub `:58-61` | `.h:158` | CS | :161 |
| 30 | `handle_request_compact_missing_tx` (2009) | `.inl:668-770` | `.h:154` | CS | :161 |
| 31 | `request_txpool_complement` | `.inl:2516-2529`; its trigger in #17, `:2286-2310` | `.h:175` | CS | :163 |
| 32 | `hit_score` | `.inl:2531-2542` | `.h:176` | — | :165 |
| 33 | `drop_connection_with_score` | deleted in #1250. The drop is `drop_connection(context, flush_all_spans)` | deleted in #1250 | — | :165 |
| 34 | `drop_connections` | `.inl:2591-2622` | `.h:168` | — | :165 |
| 35 | `get_estimated_remaining_sync_seconds` | `.inl:1213-1241` | `.h:207` | CS | :167 |
| 36 | `get_periodic_sync_estimate` | `.inl:1243-1260` | `.h:208` | CS | :167 |
| 37 | `log_connections` | `.inl:334-395` | `.h:115` | console | :168 |
| 38 | `safesyncmode` / `pause_mine` / `resume_mine` coupling | `.inl:440`, `:2284`, `:537-538`, `:1303`, `:1308` | — | — | :169 |
| 39 | `dev-sync`: `no_sync`, `set_no_sync`, `m_no_sync` | `.h:139-140`, `:186`; set `net_node.inl:427` | — | CS (data) | :170 |
| 40 | The refused options' hardcoded values | in `init`, `.inl:251-252` | — | CS | :171 |

**1b. Handler items CS-Q1 assigns to RD (they stay).**

| # | Item | Definition | Decl. | CS-Q1 |
| --- | --- | --- | --- | --- |
| 1 | `handle_notify_new_transactions` (2002) | `.inl:802-923` | `.h:148` | :162 |
| 2 | `relay_transactions` | `.inl:2508-2514`; `_common.h:45`, stub `:62-65` | `.h:159` | :162 |
| 3 | `handle_notify_get_txpool_complement` (2010) | `.inl:772-800` | `.h:155` | :164 |

**1c. Handler items CS-4's read added to CS-Q1, with their owners there.**

| # | Item | Location |
| --- | --- | --- |
| 1 | Constructor | `.inl:217-232` |
| 2 | `deinit` | `.inl:270-274` |
| 3 | `set_p2p_endpoint` | `.inl:276-283` |
| 4 | `drop_connection(ctx, flush)` | `.inl` (definition). `add_fail` was deleted with the automatic ban (#1250) |
| 5 | `drop_connection(uuid)` | `.inl:2582-2589` |
| 6 | `stop` | `.inl:2661-2666`; called `net_node.inl:554` |
| 7 | `post_notify` | `.h:214-223` |
| 8 | `describe_peer_blob` | `.inl:110-114` |
| 9 | `sync_connector_of` (only the two `sync_ffi` calls use it) | `.inl:211-215` |
| 10 | `get_avg_block_size`, `m_avg_buffer` | `.inl:964-975`; `.h:211-212` |
| 11 | `cryptonote_protocol_handler_base` (all of `-base.cpp`) | class `.h:68-81`; `handler_request_blocks_history` called `.inl:1276`, `:2201` |
| 12 | `get_block_queue` | `.h:116`; used `src/rpc/rpc_facts_ffi.cpp` |
| 13 | `get_core` | `.h:113`; used `net_node.inl:476` |
| 14 | Sync macros | `.inl:81-90`; `.h:57-59` |
| 15 | Test-seam friend | `.h:61-63`, `:136` |

**1d. `cryptonote_protocol_defs.h` (300 lines), by struct.** CS-Q1 rules on
no struct; only `NOTIFY_REQUEST_COMPACT_MISSING_TX` has no user outside the
handler.

| # | Struct | Lines | ID | Users outside the handler |
| --- | --- | --- | --- | --- |
| 1 | `tx_blob_entry` | 49-59 | — | blockchain, json_object, import, tests |
| 2 | `block_complete_entry` | 60-109 | — | core, blockchain, json_object, bootstrap, import, `block_queue`, tests |
| 3 | `NOTIFY_NEW_TRANSACTIONS` | 114-131 | 2002 | `levin_notify`, rpc, core, `net_node.h` (RD) |
| 4 | `NOTIFY_REQUEST_GET_OBJECTS` | 135-150 | 2003 | core, blockchain, tests |
| 5 | `NOTIFY_RESPONSE_GET_OBJECTS` | 152-169 | 2004 | core, blockchain, tests |
| 6 | `CORE_SYNC_DATA` | 172-191 | — | `net_node.inl` (handshake), object sizes, tests |
| 7 | `NOTIFY_REQUEST_CHAIN` | 193-208 | 2006 | `blockchain.cpp`, tests |
| 8 | `NOTIFY_RESPONSE_CHAIN_ENTRY` | 210-238 | 2007 | core, blockchain, tests |
| 9 | `NOTIFY_NEW_COMPACT_BLOCK` | 243-258 | 2008 | `cryptonote_core.cpp`, tests |
| 10 | `NOTIFY_REQUEST_COMPACT_MISSING_TX` | 263-280 | 2009 | none |
| 11 | `NOTIFY_GET_TXPOOL_COMPLEMENT` | 285-298 | 2010 | none, but RD serves it |

**2. `rust/shekyl-ffi/src/sync_ffi.rs` (74 lines, deleted whole, CS-Q7).**

| # | Item | Location |
| --- | --- | --- |
| 1 | `fn target` | `sync_ffi.rs:17-25` |
| 2 | `SYNC_SEARCH_CONNECTIONS` | `:30` |
| 3 | `shekyl_sync_room_for_syncing_peer` | `:36-44` |
| 4 | `shekyl_sync_wants_more_outbound` | `:48-51` |
| 5 | Its tests | `:53-74` |
| 6 | C++ caller, in `update_sync_search` | `.inl:1747` |
| 7 | C++ caller, in `needs_new_sync_connections` | `.inl:2553` |
| 8 | Declarations | `src/shekyl/shekyl_ffi.h` (deleted by CS-5) |
| 9 | Module | line 184 of `rust/shekyl-ffi/src/lib.rs` at `e8838b0095` |
| 10 | FFI signature gate's registration | `scripts/ci/check_ffi_signatures.sh` at `34397ac08` (lines 87–88) |
| 11 | `sync_connector_of` | 1c #9 |
| 12 | `P2P_DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT` (no C++ user) | `src/cryptonote_config.h` at `34397ac08` (line 200) |

**3a. Score arguments (CS-Q5).** Deleted with the automatic ban (#1250),
in the same change as `add_host_fail`: `drop_connection_with_score` and
`drop_connection`'s `add_fail`. The drop that remains is
`drop_connection(context, flush_all_spans)`. `hit_score` still drops
the session at `DROP_PEERS_ON_SCORE`; that counter goes with the handler.
Falsifier: `rg -n 'drop_connection_with_score|add_fail' src tests` returns nothing.

**3b. `heavier_score` (CS-Q5).** Deleted in the same change. It had no
production caller on `dev` either (the old cites `.inl:649` and `:1512`
did not call it). It existed only to pick a ban weight. `Drop` and
`DropBadPow` stay for CS-Q2's action mapping.
Falsifier: `rg -n heavier_score rust src tests` returns nothing.

**4. CS-Q12's hardcoded values.**

| # | Option | Value | Use sites |
| --- | --- | --- | --- |
| 1 | `block-download-max-size` | `m_block_download_max_size = 0`, `.inl:251` (member `.h:197`) | `.inl:1918`, falling back to `BLOCK_QUEUE_SIZE_THRESHOLD` (`.inl:82`) |
| 2 | `span-limit` | `m_span_time = 2`, `.inl:252` (constructor `:226`; member `.h:198`) | `.inl:263` → `m_span_limit` (`.h:199`), read `:261`, `:266-267`, `:1919`, `:1948`; floor `BLOCK_QUEUE_NSPANS_MINIMUM` `.inl:81` |
| 3 | `prep-blocks-threads` | `blocks_threads = 4` in `src/cryptonote_core/cryptonote_core.cpp` (deleted by CS-5) | `:401` → `Blockchain::set_user_options` `src/cryptonote_core/blockchain.cpp` → `m_max_prepare_blocks_threads` (`blockchain.h:1076`; read `blockchain.cpp:6230-6231`) |
| 4 | `block-sync-size` | `block_sync_size = 0`, `cryptonote_core.cpp:417` (member `cryptonote_core.h:900`) | `core::get_block_sync_size` `cryptonote_core.cpp:610-634`, defaulting to `BLOCKS_SYNCHRONIZING_DEFAULT_COUNT` (`cryptonote_config.h:103`); its one production caller `.inl:2029` |

**5. The router's forwarding list, and what the cutover does to each row.**

| # | ID | C++ handler | Today | At the cutover |
| --- | --- | --- | --- | --- |
| 1 | 1001 handshake | `net_node.inl:893-962` (sync payload at `:940`, hint at `:938`) | C++ | stays (slice 4) |
| 2 | 1002 timed sync | `net_node.inl:870-891` (sync payload at `:875`, hint at `:873`) | C++ | stays (slice 4) |
| 3 | 2002 new transactions | 1b #1 | C++ | stays RD's |
| 4 | 2003 get objects | 1a #3 | C++ | retired: the router drops the route, the handler is deleted |
| 5 | 2004 objects | 1a #4 | C++ | retired |
| 6 | 2006 chain request | 1a #1 | C++ | retired |
| 7 | 2007 chain entry | 1a #2 | C++ | retired |
| 8 | 2008 compact block | 1a #28 | C++ in the daemon; the owner when attached (CS-4) | moves to the owner: attaching the router does it |
| 9 | 2009 missing transactions | 1a #30 | C++ | moves to the owner, which serves it |
| 10 | 2010 pool complement | 1b #3 | C++ | stays RD's (the request is the owner's, CS-Q10) |

**6. Freeze rows, and the UNFREEZE lines the cutover carries.** The lines
go in `P2P_3_SLICE_3_DIALER_BRIEF.md` (the gate's brief), dated and in
the exact form the gate reads. A file deleted whole needs none (no
rename, no successor keeping half its code); a file that only loses
lines needs none; a file with an edited line needs one naming its path.

| # | Freeze row | The cutover | UNFREEZE line |
| --- | --- | --- | --- |
| 1 | `src/p2p/net_node.inl` | shrinks: the `process_payload_sync_data` and payload-handler calls | one, if a call is edited rather than deleted |
| 2 | `src/p2p/net_node.h` | shrinks | none expected |
| 3 | `…/cryptonote_protocol_handler.inl` | shrinks; RD's routes stay | one: the constructor's initialiser list is edited |
| 4 | `…/cryptonote_protocol_handler.h` | shrinks | one: the base-class list (`.h:84`) is edited |
| 5 | `…/cryptonote_protocol_handler-base.cpp` | deleted; row removed | none |
| 6 | `…/cryptonote_protocol_handler_common.h` | shrinks; `relay_transactions` stays | none expected |
| 7 | `…/block_queue.h` | deleted; row removed | none |
| 8 | `…/block_queue.cpp` | deleted; row removed | none |
| 9 | `…/cryptonote_protocol_defs.h` | shrinks (1d) | none expected |

A deleted file's row leaves with the file, in the cutover (rows 5, 7, 8).
The gate reads the list at the base revision, so a row whose file the base
no longer has is a rule-47 failure for every PR after the one that deleted
it; the cutover is judged by the list it started from, where the three
files are present at base and deleted at head, which passes.

**The claim tap is slice 4's to delete (Rick, 2026-10-24).** Once the hub
posts `HandshakeResult` for inbound sessions, as it does for outbound
ones, the inbound claim arrives as that post, and the tap goes. It is not
the cutover's, and it touches no C++:

| # | Item | Where |
| --- | --- | --- |
| 1 | `Routed::Tap`, `Tapped`, `Fed::taps` | `rust/shekyl-chain-sync-runtime/src/router.rs` |
| 2 | The split's tap copy and `tapped` | `rust/shekyl-chain-sync-runtime/src/router.rs` |
| 3 | The owner's `tap` | `rust/shekyl-chain-sync-runtime/src/owner.rs` |
| 4 | Their tests: `an_attached_router_taps_the_messages_that_carry_a_claim`, `an_inbound_session_serves_the_sync_after_its_handshake_request` | `router_tests.rs`, `shekyl-p2p-harness/tests/chain_sync_loopback.rs` |
| 5 | The install slot (CS-5 §2): `chain_sync_ffi::install`'s router sender and hub one-shot, taken by `shekyl_seam_bind`. When the hub is the node's, the node hands its owner the hub | `rust/shekyl-ffi/src/chain_sync_ffi.rs`, `seam_ffi.rs` |
| 6 | The one handshake-tip export (CS-5 F4), `shekyl_p2p_handshake_tip`, and `net_node`'s `handshake_tip`: they go with the C++ handshake | `rust/shekyl-ffi/src/dialer_ffi.rs`, `src/p2p/net_node.inl` |

**Wargame.** A shrink row cannot block a deletion. It only makes an
addition visible.

### CS-5's disposition of the table (2026-11-01)

Each row's gate was `rg -n -e <name>` over `src/`, `rust/` and `tests/`
before and after; the counts are in #1237's report.

| Table | Rows | Fate |
| --- | --- | --- |
| 1a | #1–10, #14–36, #39–40 | deleted |
| 1a | #11–13, #38 | gone before CS-5 (DRS-X's) |
| 1a | #37 `log_connections` | stays (the console's), without its state column |
| 1b | #1–3 | stay, RD's: 2002 reads the shell's `is_synchronized`; 2010 answers a session past its handshake on the seam's flag |
| 1c | #1–4, #6, #7, #13 | stay, RD's: the constructor and `deinit` shrunk to the core and the endpoint; one plain `drop_connection(context)` |
| 1c | #5, #8–12, #14, #15 | deleted |
| 1d | #4, #5, #7–10 (2003, 2004, 2006–2009) | deleted with their last users |
| 1d | #1, #2, #3, #6, #11 | stay: `json_object` reads #1 and #2; 2002, `CORE_SYNC_DATA` and 2010 are live |
| 2 | `sync_ffi.rs` and its rows | deleted whole |
| 3a | #2, #3, #11 | deleted with scoring; #4–#6 stay slice 4's |
| 3b | all | deleted with the peer-policy block family |
| 4 | #1, #2, #4 | deleted; #3 went with DRS-X |
| 5 | #4–7 | retired at the Rust ingress too (`DefinedCommand`) |
| 5 | #8, #9 | the owner's |
| 6 | UNFREEZE lines | the handler's `.inl` and `.h`, `net_node.inl` (F4), `net_node.h` (F3) |

---

## CS-Q10. Sequencing

**Problem.** This slice depends on four other pieces of work:
- PR-3, which has landed;
- slice 4, unbuilt;
- RD, unbuilt;
- the DRS-X entry, ruled in Round 0 (#1101). PR-b, the pool door, has
  merged (#1102); PR 2, which builds the entry, is "briefed after PR-b's
  door lands" (`DRS_X_STORE_FLIP.md:324`).

**Question.** What can start now, and does the cutover land whole or in
increments?

**Ruled (Rick, 2026-10-18): as written.**
- **Now, pure Rust, no FFI:**
  - (1) the header-chain verifier (over `shekyl-difficulty`, RandomX and
    `GenesisPin`), tested against the captured chains;
  - (2) the sync model as a crate with property tests (CS-Q11);
  - (3) the new payload types in `shekyl-levin` with KATs.
- **The cutover's horizon.** The cutover follows the DRS-X flip, whose
  prerequisites are DRS-X's record (`DRS_X_STORE_FLIP.md` §4, the flip's
  item): PR-b, PR 2, PR 3, PR 3n, PR 3b and #1088, of which PR-b and #1088 have
  merged. Where DEL-008's gate sits is DRS-X's too; chain sync needs only
  the flip. So the CS cutover is the far end of this work. What starts now
  (above) stands, and the freeze rows (CS-Q9) carry the C++ until then.
- **The cutover is one PR, after the DRS-X flip.** The owner, the
  executor, serving and the wire are built (CS-3). The cutover does two
  things at once:
  - route the live sessions to the owner: the daemon builds the router
    attached (`Router::attached`) and starts the owner;
  - delete the **sync half** of the handler and `block_queue`.
  - What it needs from the owner is built (CS-4). **An inbound session's
    claim arrives by a Rust tap, not an FFI entry (Rick, 2026-10-24):**
    the attached router forwards a copy of every 1001 request and both
    1002 messages to the owner, which decodes them with `shekyl-levin`
    and calls `Sync::claim`. The router still parses no payload, and the
    C++ handler gets every byte unchanged. No C++ is edited, so no
    `UNFREEZE` line sits in the frozen handler; slice 4 deletes the tap
    when the hub posts `HandshakeResult` for inbound sessions (CS-Q9).
    The attached router routes 2008 to the owner as `Event::Announce`.
    The owner sends what the model relays (CS-Q2 step 7): compact, to
    every established session but the supplier, through `hub.send`. When
    RD's relay entry lands, that send moves behind it.
  - Its deletion table is CS-Q9's (CS-4 §3.5).
- **Only the sync half,** because the transaction routes in the same
  `BEGIN_INVOKE_MAP2` are RD's under CS-Q1: `handle_notify_new_transactions`,
  `relay_transactions` and complement serving
  (`handle_notify_get_txpool_complement`).
  - **`DRS_X_STORE_FLIP.md` says the opposite.** `DRS_X_STORE_FLIP.md` §4
    item 6 (`:328`): "Chain sync's cutover follows the flip and deletes
    the shell's protocol-handler half. **RD** deletes `levin_notify` and
    the relay entry." That gives the handler's transaction routes to CS.
    It is §A's coupling 1, settled by the CS-Q1 ruling, and needs a docs
    PR against that text.
  - If RD has not landed by the CS cutover, a shrunken C++ handler
    survives holding only those routes.
  - **The complement request moves to the sync owner.**
    - Today, `on_connection_synchronized` (`.inl:2240`) fires
      `request_txpool_complement` once, when sync completes, guarded by
      a `compare_exchange` ("One ask", `.inl:2289-2305`). CS deletes
      that function.
    - After the cutover, the sync owner sends its own Levin requests
      from Rust, and the pool is Rust (#1102). So the request is the
      sync owner's own send, at its own transition to `Synced`.
    - The reply is `NOTIFY_NEW_TRANSACTIONS`. It goes through RD's
      route, C++ or Rust at the time, into the Rust pool.
    - Serving a peer's complement request
      (`handle_notify_get_txpool_complement`) stays RD's.
    - No callback, and no new C++. Until the cutover, the C++ trigger
      stays as it is.
  - Whichever of RD and CS lands second deletes the file.

  Increments that wired the C++ handler into Rust only to delete it a
  PR later are joined, as in the PR-3 precedent.
- **Slice 4.** Until it lands, an inbound session's claim reaches the
  owner through the router's claim tap, in Rust. When slice 4 posts the
  inbound handshake's result, as the dialer posts the outbound one, the
  tap is deleted.
- **RD.** Independent. It reacts to `Synced` and owns transactions.

**Wargame.** Nothing here is remotely triggerable. The risk is a
half-cut, and one cutover PR avoids it.

---

## CS-Q11. Tests and measurement

**Question.** What is the reference, and what is measured?

**Ruled (Rick, 2026-10-18): as written.**
- **Property tests against the model (CS-Q2), not against the C++:**
  - `H*` is always the most verified work among reachable chains;
  - no body is requested off `H*`;
  - every request ends;
  - no RandomX hash is spent on a run whose computed work does not
    exceed `work(H*)`, except by a run taking or holding the long-run
    slot (CS-Q2 step 3), which pays PoW on its deferred prefix and on
    every later response;
  - an honest chain longer than one response is never refused;
  - a refusal invalidates exactly its subtree, and only for a body that
    matched its header; a body that fails the header binding closes its
    supplier and never changes `T`;
  - `PayloadRefused` fires only on structurally impossible claims;
  - `NoView`, `Behind`, `Following` and `Synced` are derived, never
    latched; `Synced` never holds while the backward fill is short of
    `C`;
  - a claim's value never changes the sync state;
  - the long-run slot goes to the most verified work at equal height;
  - header PoW never derives a cache for a seed its branch has not earned
    (CS-Q2 step 3); a branch-earned cache is transient and never pinned;
  - a substituted bundle section never marks its header invalid;
  - on a mining node an evidence check runs, and the miner yields;
  - a free fake run costs at most one cache build and closes its session;
  - after the latch is set, no evidence build runs;
  - an evidence check never evicts either ingest slot;
  - the `Diverged` alarm latches until a resync and sets
    `following_degraded`;
  - `Diverged` never withholds `Synced`;
  - a missed deadline reassigns the span and never closes the session;
  - an objects response closes the session only for an unmarked shortfall
    or a deferred first held block; a deferred or unavailable block, or a
    skeleton where full was needed, never does;
  - deferred and unavailable blocks are re-requested along separate
    paths: a deferred block from any session that holds it, an
    unavailable one from another session first.
- **Adversarial harness.** Scripted peers over the link layer's cells on
  loopback (`shekyl-p2p-harness`): honest, liar, withholder, slow-drip,
  low-work fork, invalid body, and an unsolicited-announce flood during
  a solicited sync.
  - They drive the real sync owner against a real store and real ingest,
    using `chain-ingest`'s captured chains.
  - That is a production pathway with adversarial peers, not mocks.
- **Regtest.** Multi-node, including a partition held for more than
  `D_max` blocks with unequal work on the two halves. On rejoining:
  - the **lighter** half raises the `Diverged` alarm (it sees a verified
    heavier chain past `D_max`), and the heavier half does not;
  - with equal work, neither raises it;
  - both halves keep mining.
  - A second scripted overtake, where the other half becomes heavier,
    exercises the latch on the other side.
- **The floor job (`.github/workflows/cs2-long-run.yml`, Pi 4), what
  loopback can measure (Rick, 2026-10-24):**
  - the owner's cost per header, apart from RandomX, at 5,000 to 50,000
    headers, for the header sync and the connect; the flat-cost test
    holds its shape in every build (`owner_cost_per_header_is_flat_across_sizes`);
  - the hash rate per slot: header proofs through the executor under one
    slot and under every slot, after the branch cache is built;
  - the body phase: each captured corpus synced over loopback, bodies
    and bytes per second, the requests, peak memory.
- **Regtest over a real Tor path, after the cutover:** `SYNC_RATE_FLOOR`
  and `BODY_REQUESTS_IN_FLIGHT`. They are a network's figures, and
  loopback cannot produce them.
- **Pi 4, after the cutover, each figure labelled `RustPath`:**
  - headers per second and bodies per second, over clearnet and over
    Tor;
  - peak memory;
  - writer idle %;
  - per-request transit by connector.

  These figures set the byte budgets, the run budget, the rate floor,
  the unsolicited share and the deadlines, which are `Assumption`s until
  then. They also discharge FOLLOWUPS:1123 (the initial-sync cost at
  the floor) and :1098 (the response byte budget).

---

## CS-Q12. The four lane-owned sync options

**Problem.**
- The input grammar hands four daemon options to this lane:
  `prep-blocks-threads`, `block-sync-size`, `span-limit` and
  `block-download-max-size` (`INPUT_GRAMMAR.md:272`, legend **L**,
  "lane-owned (not ported; IG-Q4)").
- The daemon no longer reads them. Today's defaults are hardcoded "until
  that lane decides":
  - the handler's `init`: `m_block_download_max_size = 0`,
    `m_span_time = 2` (`.inl:248-251`);
  - `cryptonote_core.cpp:304-311`: `blocks_threads = 4`
    (`prep-blocks-threads`);
  - `cryptonote_core.cpp:414-415`: `block_sync_size = 0`, adaptive
    through `get_block_sync_size` (`:608`) over
    `BLOCKS_SYNCHRONIZING_DEFAULT_COUNT` (20, `cryptonote_config.h` at `ac3836de90` (line 100)).

**Question.** Does any of the four survive as an operator option?

**Ruled (Rick, 2026-10-18): none survives.** Each becomes an **X** row, refused
with its reason, under IG's REJECTED convention:
- **`span-limit`, `block-sync-size` and `block-download-max-size`** are
  replaced by protocol constants: the per-response, objects and global
  byte budgets, and the deadlines (CS-Q2, CS-Q3, CS-Q8).
  - They are provisioned at the floor device (rule 176) and measured on
    the Rust path (CS-Q11).
  - An operator setting would only let a node mis-provision itself
    against the floor.
  - Metered links are IG-Q40's reopening (a byte quota). The link budget
    is already `p2p-download-max`.
- **`prep-blocks-threads`** is the shared hasher budget's (DRS-X DX-Q2
  item 6, CS-Q8). That budget is derived from what the floor device's
  scratchpads hold, not chosen by the operator.
- The hardcoded values die at the cutover: the handler's two with
  the sync half, and the core's two with what replaces their callers.
  Until then they stand as today's defaults.

**Wargame.**
- **Remote trigger.** None: these are local options.
- **What refusing them costs.** An operator who tuned spans has nothing
  to tune. The budgets are ours, sized at the floor, which is rule 176's
  point.

---

## CS-5. The cutover

Implemented 2026-11-01 (#1237), against the design review's brief. What
it decided beyond the rows above:

- **The node owns the owner.** `Node::open` spawns it on its
  `chain-sync` row with everything but the hub, and leaves the router's
  sender and a hub one-shot in one process slot, and holds the lease for
  that sender. A later install does not drop an earlier owner's sender:
  that owner keeps publishing on its own watch until its own node stops.
  The seam's bind takes the latest owner still waiting, once, builds
  `Router::attached`, mints the hub and sends it. The owner handles
  nothing until the hub arrives; the router precedes every session.
  `Node::stop` asks it to stop before its lease drops the hub it is
  waiting on, then joins it before the service. The daemon's
  teardown asks the same stop before it shuts the seam down, so a stop
  is recorded as a stop. A bind with no owner and a second bind are both
  refused (`Refused::NoOwner`, `Refused::SecondBind`); the daemon does
  not start without its owner. The owner's end on its own is a fatal
  stop of the daemon.
- **A stall is a fact, not a state.** `Sync::stalled()` is a node that
  wants `H*` (`Behind`, `Arriving`, or `Following` in front of
  `Arriving`) with nothing moving toward it: no header or body request
  in flight, no 2009 out, no proof running, nothing with the entry, and
  no block waiting for its bundle bodies. The entry's own refusals (an
  unreadable store, seats not yet reported) are not a stall. It is
  derived on every read. The owner logs it once when it sets and once
  when it clears, and acts on nothing: new sessions clear it (CS-Q7).
- **The view.** `Sync::view()` copies out one row per session (claim,
  mode, header request and body spans with when they were sent and are
  late, transit, rate) and the overall state, stall and target. A
  session with no header run is `idle`. The rate is the last response's
  bytes over the time since its request was sent. The owner publishes
  the view on a watch after every event; `sync_info` renders it and
  `get_connections` joins it to the board (3.68).
- **Our own blocks.** The model relays a new tip it neither accepted nor
  still awaits from the entry, from the tip event, to every session
  (`Command::Relay::from` is `None`). The first tip observed relays
  nothing.
- **`dev-sync = off` is `Requesting::Off`:** no header, body, complement
  or missing-transaction request; the owner still serves, relays and
  publishes. Its state is derived as any node's: synchronized at the tip,
  and `Behind` once its peer mines ahead, since it follows by
  announcements alone and cannot fetch the chain. The e2e harness's sink
  relies on that second half (a sink behind its origin ignores the stem
  transaction); its comment said the sink is never synchronized, and is
  corrected to this.
- **"Established" is the seam's flag.** `p2p_connection_context_t`
  answers `session_established()` from it, which timed sync, the
  double-handshake refusal and epee's post-handshake packet limit read.
- **A session opens when its handshake has completed, not when it is
  attached.** The hub posts `Opened` for an outbound row when the
  dialer marks it established, having read the reply, and for an
  inbound row when the handler finishes the delivery that carried the
  handshake, so the handler's reply is already queued. The owner opens
  the model's session on `Opened`, relays only to opened sessions, and
  closes a session that sends chain-sync traffic before it. A session
  opened at attach would send ahead of the reply, and the dialing peer
  refuses that frame (`LevinHandshakeRejected`).
- **The per-block cost is the verifier** (§8, measured 2026-11-01 on the
  qualified external host and accepted as measured by Rick the same day, the DRS re-take's chains, the data in
  `shekyl-dev`). F-B 150.2 s and 152.2 s for 761 blocks, F-A 396.6 s and
  392.6 s for 2,000: about 197 ms a block. Each block costs one
  light-mode RandomX hash of its header, about 0.76 s, with the host's
  four hasher permits busy (hash time over wall time about 3.9), which is
  about 190 ms of each block's wall time; `form_judged` is under 1 ms,
  the connector's apply 5–7 ms, the body transit under 0.2 ms. The sync
  path has nothing left to tune at that cost: the hash is one per block
  by ruling, and it already runs on every core. At that rate PB-D2's
  5,040 blocks (a week offline) take about 16 minutes of proof of work
  on the qualified host (5,040 × 0.76 s ÷ 3.9), against its 15-minute
  reference.
- **The per-block profile is one sink.** The node's measurement sink
  (`shekyl-chain-ingest`'s `Metrics`, schema `shekyl_e2_metrics_v4`),
  which the substrate already hashes into, also takes the entry's
  `form_judged` and the connector's apply (through `Follow::metrics`)
  and the owner's body transit and offer-to-answer time (through the
  executor). The owner logs it as one line of JSON each time a sync
  reaches the best chain; `drs_bench.py` records the subject's last such
  line as `sync_profile`. The door's own wait is the answer time less
  `form_judged` and the apply. For §10's two constants the sink also
  records, from `v4`, each body response's bytes (`transit_bytes`), the
  header responses' count, bytes and round trip (`header_*`), and the
  door's seat wait per body span (`seated_spans`, `seat_waits`,
  `seat_wait_ns_*`: a span counts as waiting from the door's first
  `NoRoom` refusal to the offer it admitted; a `Throttled` refusal is
  the session's bucket, not the door's room, so the model takes the
  seat back and asks for the body — until 2026-11-02 the owner reported
  it as `NoRoom`, and a node `behind` with every unsolicited offer
  throttled held its bodies for a seat report that never came; since
  the same day a bound span takes no token and is seated as solicited,
  so the door answers no bound offer `Throttled`), all as
  totals; and the owner logs each response (`a sync response`: its kind,
  bytes, blocks and request-to-response time) and each seated span (`a
  body span seated`: its blocks and wait) at `debug`. `SYNC_RATE_FLOOR`
  is throughput after the round trip, which only the per-response lines
  separate, so the sink carries no derived rate; `BODY_REQUESTS_IN_FLIGHT`
  reads as the cap at which spans wait for seats. Not timed: the model's
  own gate on planning while it reads zero seats (`plan_bodies`), which
  the per-response lines show as fewer requests in flight than the cap.
- **§10, measured (2026-11-03, #1237's §12 report).** Three CS-5 nodes on
  the public host, the lab miner host and the staging staker host, clearnet
  then the managed Tor, with a fourth daemon for the stall case. Honest sync
  of 400 blocks: 79–197 s. §4's relay reached every node that held a
  session; the stall case recovered on the redial (clearnet: a fresh node
  at 156 of 417 when its only peer stopped, back to 417 26 s after that
  peer returned; Tor: a fresh node holding its only peer's 400 headers
  when that peer was frozen for 300 s, its connection closed by the
  120 s timed-sync bound during the freeze, back at 400 30 s after the
  thaw, on the redial). The stale-rate take (60 min at a 30 s
  interval, calibrated from the fleet's measured hash rate): clearnet 85
  heights, 7 forks (8.2%; alpha.10 9.9%), learn latency p50 3.0 s / p90
  28.8 s / p99 52.4 s, 54 of 170 over 10 s; Tor 84 heights, 13 forks
  (15.5%), p50 3.7 s / p90 36.3 s / p99 46.5 s, 54 of 168 over 10 s
  (alpha.10's sync-path median: 29 s). The learns over 10 s are the store's,
  not the wire's: 30 + 21 of the clearnet 54 and 32 + 18 of the Tor 54 land
  on a receiver's or the finder's connector apply of more than 5 s for a
  block (the relay fires on the tip event, after the local commit), and the
  two lab hosts' commits — redb at `Durability::Immediate` with two-phase
  commit, two fsyncs a batch — stalled for 20–49 s at a time on their
  virtual disks, twice on both hosts at the same moment. Net of the store,
  propagation to the public host was p50 0.81 s, p90 0.93 s, max 1.05 s
  over clearnet and p50 1.31 s, p90 1.52 s over Tor. The store and its
  durability policy are not CS-5's; the measurement is recorded here for a
  ruling (`DAEMON_REDB_STORE.md`). One convergence take over Tor was void
  (the harness restarted a node against a peer onion the peer's own
  restart had retired, so the node held no session; a node with no
  session learns nothing, which is §4's rule, not a defect); rerun on
  fresh onions, that node — 35 blocks down its own fork, 177 behind —
  reached the best chain 198 s after its start. The `D_max` partition
  regtest (CS-Q11) passed every leg between the public host and a lab
  host over clearnet (a common chain of 100, branches of 900 and 830,
  fork depth 730 past `D_max` 720): the lighter half latched 122 s after
  the rejoin, the heavier half stayed clear for 60 s and at equal work for
  120 s, and the overtaken half latched 91 s after the other passed it,
  then kept mining — each latch all proof, read on the 2 s `get_info`
  poll. Its first two runs found Defects 11 and 12 in the evidence check
  (CS-Q2, the past-cap evidence check, item 3); the third, on the fixed
  head, is the measurement. The two constants: the table above.

## §A. What chain sync needs from the DRS-X entry

DRS-X adopted these in #1101, landed (DX-Q2 items 2, 3, 5 and 6,
`DRS_X_STORE_FLIP.md:58-73`). They are kept here as the requirement that
document says it carries.

1. **One reply per arrival, tagged with the arrival.** The variants:
   `Connected`, `Refused(verdict)`, `Unlinked{at}`, `AlreadyHeld`,
   `Held`, `BeyondCap` (the door's hint), `CannotFollow { BeyondCap |
   BelowFloor }`, `NoRoom`, and the switch outcomes.
   - `Source` is a pull trait with no path back, so it cannot carry
     this.
2. **Capacity.** The entry reports room before sync requests bodies. An
   accepted arrival is never dropped.
3. **A shared hasher budget,** so that header PoW (sync) and `form`
   (ingest) share the RandomX scratchpads. Sync orders its own share,
   solicited work first (CS-Q5).
4. **Tip publication.** `shekyl_core_publish_tip` moves from
   `Blockchain` to the connector's commit, after every connect, pop and
   switch, as one source. The dialer and sync both read it.
5. **`BeyondCap` reaches sync** as a reply. A door refusal, before proof
   of work, is a hint to request headers and never raises the alarm
   (CS-Q2 steps 7 and 8).
6. **A doc fix:** `source.rs:28` and `:43` (CS-F5). DRS-X assigned it to
   its PR 2.
7. **One latch, one writer.** `following_degraded` lives in the chain
   store, and the connector is the store's only writer. The sync owner
   sets it by sending the connector one message carrying its evidence:
   the fork point, and the verified run's tip and work. The connector
   writes the latch in its own transaction. The sync owner never holds a
   second flag.

**Couplings 1, 2, 4 and 5 are carried** in DRS-X PR 2 (#1123): the
record in `99542387b`, and the latch's reply split, `CannotFollow`, in
`b6b3a5d95`. DX-Q2 item 8 there is the latch's spec.

1. **Carried.** **§4 item 6, the order of work (`:328`),** has chain sync delete the
   whole protocol-handler half of the shell. Under CS-Q1, the
   transaction routes in that handler are RD's.
   - Wording: "Chain sync's cutover deletes the protocol handler's sync
     half, the complement request included. RD deletes its transaction
     routes, complement serving, `levin_notify` and the relay entry.
     Whichever lands second deletes the handler file."
2. **Carried.** **DX-Q2 item 4 (`:64`)** says "Only `Refused(InvalidBlock)` is about
   the peer… never punish". Under CS-Q5 (c) the wording becomes: "`Refused(InvalidBlock)` is the only outcome that closes the
   serving session (PWD-B7); nothing scores".
3. **The carried requirement.** DRS-X says "chain sync's Round 0
   requirement, ruled 2026-10, carried here" (`:60`, `:73`).
   - Ruled 2026-10-18, with §A as written, so the carried text stands.
   - `:330` cites "chain sync CS-F5"; the family is registered with this
     document.
   - The carried text can name this document now: chain sync is row
     **CS** of the §4.2 register, beside **TE** and **RD**, not a
     numbered slice.
4. **Carried (DX-Q2 item 8).** **`following_degraded` loses its producer at the flip.**
   - The flip deletes `Blockchain` (DEL-010, `:143`), which holds
     `m_following_degraded` and sets it (`blockchain.cpp:2288`).
   - The field is landed RPC (3.26), and the wallet engine reads it
     (CS-Q2 step 8).
   - **Ruled: a Rust-held latch in the chain store, not shell state.**
     After the flip the switch is Rust ingest's. Three outcomes prove a
     heavier chain the node refused:
     - the store's `Offered::BeyondCap` (`switch.rs:502`), reached only
       after the fork choice says heavier, with the block stored and its
       proof of work passed;
     - the switch's `Switched::BeyondCap` (`D_max`) and
       `Switched::BelowFloor` (the undo floor) (`switch.rs:338-342`).

     The connector sets the latch where these are produced, never from a
     reply. They reach sync as one reply, `CannotFollow`. #1123 carries
     this as DX-Q2 item 8, from Rick's design review of 2026-10-19.
   - **Not from the door.** DRS-X PR 2 (#1123) refuses a past-cap
     alternative at the door, before its proof of work is checked or it
     is stored, and answers `BeyondCap`. That reply never sets the latch.
     A chain that becomes heavier only after its fork has passed the cap
     never reaches ingest at all. So from the CS cutover, the sync
     owner's verified headers are the source for that case (CS-Q2 step 8),
     within the seed rule of CS-Q2 step 3.
   - The RPC reads it in Rust (`info_facts.rs:88`, DX-Q3, #1106). The
     latch semantics are C2-R1b's: one-way until a resync.
   - Without this, the flip silently retires a field the wallet acts
     on. Rule 82 puts that in scope.
5. **Carried.** **The flip's `UNFREEZE`.** The flip PR edits `try_add_next_blocks`
   and carries its own `UNFREEZE` line under CS-Q9's rows (§4 item 5).
6. **`NoRoom`** is in CS-Q2's verdicts and in §A.1. #1101 names it
   (DX-Q2 item 3, `:62`), so this coupling only needs the two to stay in
   step.

---

## What follows the ruling

**Landed with the ruling:**
- the round doc's §4.2 register has row **CS**, and its §6 carries
  CS-Q6;
- the `PDM-Q-F28` FOLLOWUPS row is owned by CS (CS-Q3);
- the index rows read ruled.

**Relayed:**
- to the DRS-X lane, by Rick: for `DRS_X_STORE_FLIP.md` DX-Q2 items 6 and
  8, the sync owner sets `following_degraded` through the connector (§A
  item 7), and the evidence check's `Class::Evidence` with its own cache
  is built with chain sync's first caller (CS-3), not in PR 2;
- the `INPUT_GRAMMAR.md:272` row is **X** (#1142), with CS-Q12's reason.
  The daemon table refuses the four names with that reason: the three
  budget options name `p2p-download-max` and the IG-Q40 reopening, and
  `prep-blocks-threads` names the shared hasher budget.

**Next:** the cutover (CS-Q10): route the live sessions to the owner and
delete the C++ sync half.
