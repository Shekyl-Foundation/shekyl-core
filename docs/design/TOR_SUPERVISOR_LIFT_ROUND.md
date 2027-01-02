# TSR-W2 Round 0: the Tor supervisor's driver in a shared crate

**Status:** RULED 2026-11-28, Round 0 (rule 126). Rick ruled the five open
questions on 2026-11-28, how the node layer's announcements reach the
cap on 2026-11-29, and how the instance's reports reach its host and what
it starts with on 2026-12-04 (§0.3). It settles the eight items and the five
wargames that the `TSR-W2` brief (Rick, 2026-11-28) sets, under the rulings
listed in §0.2 and §0.3. The lift lands as two PRs, L1 and L2 (§9.1), and
implements what is ruled here for the daemon as the only host. `TSR-W3` then
adds the persona host.

**Decision authority:** this document proposes; Rick rules. Each ruled row
lands in [`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md) (§4, §5, §11.1) in the lift
PR. The `TSR-W1…TSR-WN` row of
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) is the work item's
index row.

**Pinned sha:** `0dcd2327762ca369333bc961e928b86a2cfa999f` (`dev` tip,
2026-11-28). Every `path:N–M` below was read at this sha. Paths are relative to
`rust/`.

---

## 0. How to read this

### 0.1 Identifiers

Decisions use the existing `TSR-Q` family. Findings, from the wargames and the
rule 126 A3 pass, use the existing `TSR-F` family. Both families are already
registered, so this document adds no prefix.

| ID | Item |
| --- | --- |
| `TSR-Q16` | The host interface (brief item 1) |
| `TSR-Q17` | The persona's probe proof (item 2) |
| `TSR-Q18` | Managed and unmanaged by type (item 3) |
| `TSR-Q19` | The daemon-shaped parts of the core (item 4) |
| `TSR-Q20` | Isolation, as tests (item 5) |
| `TSR-Q21` | The differences between the two hosts (item 6) |
| `TSR-Q22` | Who hears "unreachable" (item 7) |
| `TSR-Q23` | The crates (item 8) |
| `TSR-F19`…`TSR-F27` | The wargame and A3 findings (§10) |

### 0.2 Binding rulings this round works under

From the brief (Rick, 2026-11-27 and 2026-11-28) and his answers in session
(2026-11-28):

1. The Tor agent owns this work, and the wallet lane reviews it.
2. The supervisor is one actor that owns Tor's state. There is no shared cell
   and no second actor deciding about Tor. (The daemon's node layer fits it,
   §0.3 item 1.)
3. The supervisor is shared as code, never as an instance. There is one Tor per
   identity domain, no shared directory cache, no joined status or logs, and
   separate respawn timing (§11.1).
4. Each instance is an island. It answers "can this onion be reached?" from its
   own probe, its own directory fetches and its own dial results. Nothing comes
   from a peer, another instance or an outside service. In production, a second
   node of ours is only a test rig's answer key.
5. Managed and unmanaged are split by type.
6. The guard manager is shared, as one off-loop request, and a persistent
   onion's publish needs the guards' witness (`TSR-W1`).
7. Production code only. There are no test switches.
8. **The host trait may land in the lift with one implementer**, under a rule 21
   reversion clause. The condition is that this round shows the persona host's
   implementation, method by method, against code that exists today. A method
   only the daemon can fill means the trait is wrong. The reversion: if
   `TSR-W3` is dropped, or re-scoped so that no persona host implements the
   trait, one PR folds the trait back into the daemon's concrete host and
   changes nothing else. **`Beside` lands under the same condition** (Rick,
   2026-12-04; §11 item 2): if `TSR-W3` is dropped or so re-scoped, the same
   PR folds `Beside` back into the node layer's reports and drops `Alone`.
   **So does `DataDirs::Durable`** (Rick, 2026-12-05; §6): it lands in `L2`,
   tested on real Tor, STAGED under rule 23 with `TSR-W3` as its consumer.
   If `TSR-W3` is dropped or so re-scoped, the same PR deletes the
   variant.
9. **There is no principal Tor.** A wallet's own traffic goes through its
   daemon, and there is one persona per wallet process. The topology is the
   daemon and one or more persona processes on one host (§1).
10. **The wallet lane builds the operator alarm board's reader** (brief
    `WALLET_ALARM_READER`, 2026-11-28). The record carried by the onion row is
    the one item agreed between the two lanes in this round (§7).
11. **The per-instance root, required by type, is accepted** as part of the
    design (§5.2).

### 0.3 Rick's rulings on this round (2026-11-28)

1. **The node layer fits ruling 2** (`TSR-Q19`, §3.3). Ruling 2 meant one owner
   of Tor's state. The node layer owns the node's facts and sends Tor nothing.
   It has two conditions:
   - the node layer reaches the instance only through messages, never a
     shared read;
   - `daemon_status` composes two answers, the node layer's and the
     instance's. Each part carries its own age, and nothing presents them as
     one moment.
2. **Probe recognition sits after the cap** (`TSR-Q17`, §4.2). The brief's
   "before the cap" is withdrawn. A challenger that meets a full cap is
   refused, so a probe that went around the cap would report "reachable"
   exactly when the answer is no.
3. **The daemon's root is (a), `<data-dir>/tor/`** (`TSR-Q20`, §5.2). The
   one-time cost is a refetched directory cache and, for a persistent onion,
   guards drawn again once, seeds included. That is acceptable before genesis.
   It is the one visible change in a lift whose contract is "no behaviour
   change", so the lift PR that moves the root names it.
4. **The lift is two PRs**, L1 and L2 (§9.1, rule 119). L1's proof is the
   action trace against today's core.
5. **For `TSR-W3`:**
   - **A verdict past `VERDICT_FRESH` is a live alarm with the `unchecked`
     cause** (§7 item 8). A verdict older than a bound derived from the core's
     own constants means the supervisor has stopped doing its job for a
     bonded persona, which the staker must act on (rule 82). The disk check
     differs: there a broken probe says nothing about the disk, and here a
     check that stopped running is itself the risk to the bond. The words say
     reachability is unknown, never that the onion is unreachable.
   - **`refused` joins `ServeHealth` as its own cause** (§7 item 9). That row
     means "requests are being answered", and a full cap means they are not,
     so no new row (rule 21). Its own cause keeps the words apart, so an
     operator under load is not sent to look at Tor.
   - **A shared trigger was `TSR-W3`'s to settle** (`TSR-F27`, §10). Host
     boot is the trigger that matters: it puts a new daemon onion beside
     the persona's republish, and every boot repeats it. `TSR-W3`'s
     Round 0 settled it (`TSR-Q29`; Rick, 2026-12-11): the daemon gets no
     delay, the persona keeps its launch standoff, and a persona and a
     node on one host sharing uptime is a stated limit with a reopening
     condition ([`TOR_PERSONA_HOST_ROUND.md`](TOR_PERSONA_HOST_ROUND.md)
     §6.2).

6. **The node layer's announcements go through the instance's one cap**
   (Rick, 2026-11-29). The cap limits what the daemon says as a whole; two
   caps would each limit their own source, and one moment could say two
   lines. L1's trace keeps the cap where it is. Two conditions:
   - **The ask carries the cadence only, never node content.** The relay
     verdict's history stays in the node layer; the instance hears a
     cadence for its posture line and learns nothing about the relay
     (`SayAsk`, §3.3).
   - **The ask is an input any host may send**, like `CheckWanted`. Only the
     daemon sends it. The persona never needs it, and it is no placeholder
     for one.

   Where the cap should live in the end is §11's open item.

7. **Reports reach the host through `Beside`, a second trait** (Rick,
   2026-12-04; §11 item 2). The shape L2's first commit put in its PR body is
   approved as it stands, and the move builds on that signature. `Beside`
   joins ruling 8's reversion clause.

8. **The values `Start` adds, and where the root is claimed** (Rick,
   2026-12-04):
   - **`fixes` moves into the node layer, and the core drops
     `clearnet_on`.** The fixes are the daemon's settings advice, which
     only the node layer holds (§3.3); the wire is unchanged. L1's trace
     cannot prove it, since none of its worlds reaches an install cause, so
     a table test does: for each install cause, with clearnet on and off,
     the wire's fixes equal what the core computed before. The trace
     digests pass without being re-pinned.
   - **`socks_timeout: SocksTimeout` is a `Start` value.** The daemon fills
     it from `TOR_SOCKS_TIMEOUT`, the constant its dialer reads as its
     window, so the two stay one computation. A persona with no dial
     deadline passes `TorDefault`.
   - **The root is claimed inside the instance, before a spawn.** `Start`
     takes the unclaimed root; only the driver claims it, beside the space
     check, and nothing is written in it until then. `Held` and `Exposed`
     end the instance (`SupervisorEnd`); `Exposed`, a directory another
     account can write, is its own refusal. `Unusable` keeps §5.2's row:
     `DirectoryUnusable`, Tor held and retried at the cap, the node running
     on. The lift keeps its one visible change.
   - **Lines said in spawned tasks reach `say` through the inbox.** A task
     that already posts a result carries its line in that message, so its
     order is exact; the others may land one pass later. A full inbox never
     blocks a task.
   - **`loop_tests.rs` splits** (§9.1): the tests that reach the driver
     move with it and change only their host; the tests that run through
     the node layer and a real network stay in the daemon.

9. **The onion-address line and `note_own_onion` go through
   `Beside::published`** (Rick, 2026-12-05; §3.1). `Beside` gains
   `fn published(&mut self, mark: RouteMark, onion: &ServiceId)`, and
   `Alone`'s body is empty. The driver calls it at every successful
   `ADD_ONION`, before the core folds `Input::OnionPublished`: today's
   order, and within `Beside`'s ordering promise. The node layer's body runs
   `note_own_onion` and writes the line. It is what `Beside` is for: a fact
   only the node keeps, which a persona fills with nothing. The core's
   reports and actions are unchanged, so L1's trace is not re-pinned. The
   ruling's four conditions:
   - the address is never a `Said` field (§3.5 item 1, `WSS-20`);
   - the host is told the `ServiceId` on every successful publish, not only
     when the verdict changes;
   - `note_own_onion` stays on that same path, as it is today;
   - a loop test with a recording `Beside` shows a republish while
     `Reachable` still writes the line and calls `note_own_onion`, and a
     respawn tells nothing before the new Tor's `ADD_ONION` is answered.

   The options it was chosen over are in L2's PR body: a `Said` with no
   address in it, a seventh `InstanceHost` method, the `inbound` trigger
   §3.1 first named, and `inbound` widened with the publish as a second
   cause.

The rule numbers in this document are the renumbered ones (#1563): 125, 126,
142, 176 and 194 for what the brief cites as 25, 26, 42, 76 and 94.

---

## 1. The topology

On one host there is one `shekyld`, holding at most one Tor instance (the
daemon's managed Tor, or none under `off` or an operator's Tor), and zero or
more wallet processes. Each of those serves at most one persona, and each
persona holds one Tor instance:

- `shekyl-p-host`'s `Predecessor` (`TSR-W3`): one persona's Tor is admitted
  in a process at a time, so a second persona is a second wallet process.
- `shekyl-engine-core/src/engine/stake_engine/serving/tor_config.rs:40–50`:
  the residual of two staking wallets on one machine, and the recommendation of
  one per machine.

Today the only production Tor launches are:

- the daemon's, through `shekyl-tor-supervisor/src/ephemeral/spawn.rs:245` (`shekyl-tor-control-daemon` until the fold);
- the persona host's, through `PersonaServingHost::start`
  (`shekyl-p-host/src/host.rs`), which starts one instance of the shared
  driver (`shekyl-p-host/src/tor/mod.rs`; `TSR-W3`).

So no process holds two instances. The crate's source gate (§5.1) keeps two
instances in one process possible, so that this stays a choice of topology,
never a constraint of the code. Isolation is tested across processes
(§5.1–§5.4), because that is the topology that runs.

The persona's serving chain, re-read at the pin, runs in this order:

1. `StakeFacade::start_serving_if_staker`
   (`shekyl-engine-core/src/engine/stake_facade.rs:178`);
2. the serving start
   (`shekyl-engine-core/src/engine/stake_engine/serving/start.rs:134`), which
   takes the onion identity at `start.rs:193` from
   `StakeEngineHandle::persona_onion_identity` (`handle.rs:276–284`, an
   `OnionIdentity` and never the seed);
3. `spawn_serving_task` (`serving/task.rs:304`);
4. `PersonaServingHost::start` (`shekyl-p-host/src/host.rs:422–481`);
5. `Instance::start`, for the persona's instance
   (`shekyl-p-host/src/tor/mod.rs`).

The virtual port is `SERVING_VIRTUAL_PORT` (`start.rs:247`).

---

## 2. The audit: what the driver depends on today (A2)

The driver is `shekyl-daemon/src/tor/`: 5,569 lines in `mod.rs`,
`requests.rs`, `probe.rs`, `guards.rs`, `onion_key.rs`, `inbox/` and
`loop_tests.rs`. The table lists every outside dependency and its proposed
disposition:

- **H**: a host method (§3.1);
- **S**: a value at start;
- **N**: the daemon's node layer (§3.3), outside the shared driver;
- **M**: moves into the shared crate;
- **Out**: stays out of the crate.

| Dependency | Where the driver uses it | Disposition |
| --- | --- | --- |
| `Network::engine()` | `mod.rs:807–810`: registers the driver's timing owner (`network.rs:606`) | **S**: a `Handle<MonotonicClock>` handed in |
| `Network::probe_delay_draw()` | `probe.rs:122, 148, 165, 189`, `requests.rs:513, 558`, `mod.rs:662`. It is `SecureRelayRng.next_u64()` (`network.rs:729–737`) | **S**: each instance's own draw source (§5.3). The draw at `mod.rs:662` (a path want) is **N** |
| `Network::managed_route(pair)` | `probe.rs:64`: the probe's SOCKS route, read back against the link (`network.rs:746–753`, `tor.rs:109–118`) | **H** `probe_route` |
| `Network::mint_probe()` | `probe.rs:67`: a 1001 handshake frame and its nonce (`network.rs:695–700`, `shekyl-p2p-session/src/layer.rs:537–556`) | **H** `mint_probe` |
| `Network::publish_managed_running(socks)` | `mod.rs:1398` (`network.rs:704–722`) | **H** `route_up` |
| `Network::publish_tor_down(id, cause)` | `mod.rs:1408` (`network.rs:762–767`) | **H** `route_down` |
| `Network::publish_tor_inbound(id, facet)` | `probe.rs:171–181` (`network.rs:755–760`) | **H** `inbound` |
| `Network::note_own_onion(id, port)` | `requests.rs:783–790`, beside the onion-address log line. The brief's list omits it (`network.rs:769`) | **N**, through `Beside::published` (§3.1, §0.3 item 9) |
| `Network::publish_onion_path(reading, at)` | `mod.rs:1207–1214`, the `Action::PathReading` arm (`network.rs:691–694`) | **N** |
| `SupervisorFeeds`: tally, verdict, sessions, path, probes, `reading_wait` | `inbox/mod.rs:128–154` makes them; `shekyl-p2p/src/tor.rs:47–67` declares them | Probes: **M**, behind a crate-owned arrival type (§3.4). Tally, verdict, sessions and path: **N** |
| The inbox's `Changed` cells: tally, verdict, sessions, forward | `inbox/mod.rs:97–107` | Forward: **M**. The other three: **N** |
| `Arrival::Probe(ProbeArrival)`, `Arrival::Path(PathFact)` | `inbox/mod.rs:60–93` | Probe: **M**, with the crate's own `ProbeArrival`. Path: **N** |
| `shekyl_node::free_bytes(path)` | The pre-spawn space check (`space_short`). The audit missed it; found at L2 | **S**: the host's own free-space probe, `Start::free_space`. Each host already owns one (the daemon's is this, the wallet's is `shekyl-engine-core`'s serving-store probe), so the instance keeps no copy |
| `shekyl_daemon_config::sections::Tor` | `mod.rs:513–533`: picks `Supervises` | **Out**. The daemon reads its settings and starts either an instance or the node layer alone (§3.2) |
| `shekyl_daemon_rpc::tor_facts` (`TorFacts`, `TorFuture`, `TorHandle`, `FactsFault`) | The status and `hiding` asks | **Out**. The daemon's node layer answers them (§3.2, §3.3) |
| `shekyl_tor_control_daemon`: the control wrapper, spawn, data directories, the probe dial, `TorDeath`, `IsolationPair` | Throughout `requests.rs` and `probe.rs` | **M**: the whole crate folds into the shared one (§8) |
| `shekyl_tor_status` | `mod.rs:59`: the status words | **Out** of the driver: the hosts render (§7) |
| `shekyl_onion_key`, `shekyl_options`, `shekyl_os_account::key_file` | `onion_key.rs`: loads the operator's persistent key file | **Out**. The daemon loads the key and hands an `OnionIdentity` in (**S**) |
| `tracing`: 48 lines on `tor` and 12 on `global`, all with explicit targets | The whole driver | **H** `say` (§3.5). The brief counts 47 on `tor`; the 48th is #1571's `took_ms` line |

**Every dependency has a disposition.** One finding is more than a
disposition. `requests.rs:785–790` logs this node's onion address at `info`
on `global`. For the daemon that is the operator's own fact. For a persona it
is a P-correlated identifier, which `WSS-20` forbids in any log
(`shekyl-logging/tests/p_correlated_ids_absent_from_logs.rs:5–60`). It is the
reason `say` and the onion-address line are host-side (§3.5).

---

## 3. `TSR-Q16`: the host interface

### 3.1 The trait

The trait has six methods, and both hosts fill each of them. Nothing in it is
daemon-only, so the trait meets Rick's condition. What only the daemon has
(its relay verdict, sessions, dial tally and onion-path reading) is not in the
trait. Those are the node layer's (§3.3).

```rust
/// One instance's domain: where its route, verdict and words go.
pub trait InstanceHost: Send + 'static {
    /// The host's hold on a probe's nonce, dropped when the probe ends,
    /// before its dial is aborted (§4.4).
    type Held: Send + 'static;
    /// The instance's Tor is running with SOCKS at `socks`.
    /// Returns the mark the host's later calls name.
    fn route_up(&mut self, socks: SocketAddr) -> RouteMark;
    /// The route `mark` fell, for `cause`.
    fn route_down(&mut self, mark: RouteMark, cause: RouteDown);
    /// The SOCKS route the probe dials, isolated by `pair`.
    /// `None` while there is none.
    fn probe_route(&self, pair: &IsolationPair) -> Option<Proxy>;
    /// A probe: the bytes to write, and the host's hold on the nonce.
    fn mint_probe(&mut self) -> Option<ProbeTicket<Self::Held>>;
    /// The onion's reachability verdict, on route `mark`.
    fn inbound(&mut self, mark: RouteMark, onion: &ServiceId, verdict: Inbound);
    /// Something the instance says.
    fn say(&self, said: Said);
}
```

Each body, daemon beside persona:

| Method | Daemon (lift) | Persona (`TSR-W3`) | Persona rests on |
| --- | --- | --- | --- |
| `route_up` | `Network::publish_managed_running` (`network.rs:704–722`), as `mod.rs:1397–1410` does now | Records `socks`, and publishes `TorPosture::Ready` on the host's posture watch | `TorPosture` in `shekyl-p-host` (`src/tor/posture.rs`) |
| `route_down` | `Network::publish_tor_down` (`network.rs:762–767`) | Publishes `Starting` on the same watch, or `Stopped` when the instance was stopped | The same `TorPosture` |
| `probe_route` | `Network::managed_route` (`network.rs:746–753`) | `Proxy::authenticated_shared(socks, pair)` over the recorded `socks` (`shekyl-socks`, as `tor.rs:109–118` builds it) | Today's code |
| `mint_probe` | `Network::mint_probe` (`network.rs:695–700`): the 1001 frame, with the nonce in `HandshakeNonceSet` (`shekyl-p2p-session/src/nonce.rs:136–146`) | Mints into the serving endpoint's probe table (§4) and returns the HTTP request bytes | **`TSR-W3`-new**: the table in `shekyl-p-serve` |
| `inbound` | `Network::publish_tor_inbound` (`network.rs:755–760`) | Writes the onion row on the wallet's alarm board (§7). `onion` is its own derived id; it is never written anywhere | **`TSR-W3`-new**: the alarm variant and its producer (§7). The board is today's |
| `say` | Renders each `Said` to today's target, level and text (§3.5) | Renders the allowed subset to the wallet's log under the `WSS-20` gate. The onion address is never a `Said` field | **`TSR-W3`-new**: the persona's rendering table |

The trait has three `TSR-W3`-new persona bodies (`mint_probe`, `inbound`,
`say`). Each rests on a type this round names (§4, §7, §3.5), and on nothing
that only the daemon has. `TSR-W3` implements the trait without editing any
signature the lift lands (rule 126 A1). The A1 reopening criterion stays as
rule 126 states it.

**The nonce's hold is the host's own type.** The daemon's `Held` is the
session layer's in-flight nonce. The persona's is its serving endpoint's
table slot (§4). The driver's `Flight` keeps the hold while the probe is in
flight and drops it before it aborts the dial (§4.4), whatever the type.

**Reports are not a seventh method.** They go through `Beside` (§11 item 2),
which the daemon's node layer fills and a persona fills with `Alone`. So does
each successful publish's onion (`published`, §0.3 item 9).

**The onion-address line is not `inbound`'s** (§0.3 item 9). Today
`note_own_onion` and the line run on every successful `ADD_ONION`
(`requests.rs` `added`). `inbound` cannot carry them, because it is called only
when the verdict changes:

- the core moves to `Publishing` from `NotOffered` alone
  (`shekyl-tor-control-client/src/supervisor/core/mod.rs:1451`), so a
  republish while `Reachable` or `Unreachable` calls no `inbound`;
- a respawn sets `Publishing` when the new Tor is running, before its
  `ADD_ONION` is sent (`core/running.rs:41–42`), so the line would come before
  the publish, which may still fail.

The driver calls `Beside::published(mark, onion)` where `added` runs today,
before the core folds `Input::OnionPublished`. That keeps today's order,
inside `Beside`'s promise that its calls reach the node layer in the core's
order. The node layer's body runs `note_own_onion` and writes the line, and
`Alone`'s does nothing. A loop test with a recording `Beside` pins it (§9.1):
a republish while `Reachable` is told the onion again, and across a respawn
nothing is told before the new Tor's `ADD_ONION` is answered. The verdict
reads `Publishing` from the new route's install, which is right: it means
offered and not yet proven on this Tor (`TOR_SUPERVISOR.md` §4.1,
`shekyl-transport-layer/src/link.rs:253`). Only the address line waits for
the answer.

### 3.2 Values at start

| Value | Daemon | Persona |
| --- | --- | --- |
| `root: InstanceRoot` (§5.2) | Its root under the data directory (§5.2 asks where) | `<wallet>.tor` (`shekyl-engine-file/src/paths.rs:192–196`) |
| `onion: OnionSource` | `PerBoot`, or `Persistent(key file)` (`mod.rs:700–707`) | `Persistent(derived)` (`handle.rs:276–284`) |
| Guards | Follows `onion`: persistent means managed (`mod.rs:771–790`) | Always persistent, so always managed. The `ServingPosture` rule (`service.rs:415–430`) is kept by construction |
| `pin: PinSource` | `Discover(binary)` (`mod.rs:710–717`) | `Discover(tor-file)` (`tor_config.rs:190–196`) |
| `ports: OnionPorts { virtual_port, max_streams }` | The configured port and `MAX_STREAMS = 8` (`mod.rs:81–82`) | `SERVING_VIRTUAL_PORT`, and the spec's `max_streams` (`onion_service.rs:128–139`) |
| PoW | On (`requests.rs` publish, `OnionPow`) | On by default (`onion_service.rs:137–150`) |
| `dirs: DataDirs` (§6) | `PerBoot` | `Durable` |
| `engine: Handle<MonotonicClock>` | `network.engine()` | An `EngineService` the serving task starts for its host (§8) |
| `draws: Box<dyn RelayRng + Send>` (§5.3) | `SecureRelayRng` | Its own draws from the operating system's random source |
| `free_space: FreeSpace` (§2's audit, found at L2) | `shekyl_node::free_bytes` | `shekyl-engine-core`'s serving-store probe |
| `policy: Policy` | `Policy::provisional()` (`mod.rs:78–80`) | The same |

The forward listener stays a cell. The daemon's zone host binds after the
start and posts it (`inbox/mod.rs:163–167`). The persona posts its serving
endpoint's address once, at start (`host.rs:451–466`).

### 3.3 The node layer (`TSR-Q19`, and the second actor)

What the core folds today that only a node has:

- **The relay's verdict** (`core/mod.rs:658`, `origin_verdict`
  `core/mod.rs:1671–1685`). It feeds `health`, `own_tx` and an announcement's
  cadence.
- **Sessions** (`core/mod.rs:663–664, 1057–1060`). They feed `sync`.
- **The dial tally** (`core/mod.rs:659–661`, `dials.rs:123–139`). It is display
  only (`TSR-Q14`) and feeds the quiet line (`SayProgress`, `tor_quiet`). It
  drives no remedy and no respawn.
- **The onion-path facts and wants** (`core/mod.rs:683–704`,
  `onion_path.rs:127–166`). The reading is published to the Tor connector's
  judge (`mod.rs:1207–1214`). This runs under every setting, `off` and
  `operator` included: `path_fact` has no managed test, and the driver
  publishes the reading whatever the setting.
- **`own_tx` and `fixes`** (`posture.rs:592–616`). They read the verdict and
  the daemon's connector settings.

Each of these is **status or the connector's input; none is a remedy for the
instance's Tor**. The one coupling the other way is a path want. It asks for a
reachability check, which is the instance's probe (`onion_path.rs:151–166` →
`probe.rs:266–284`). Under a persona these facts do not exist. A persona has
no relay, no peer sessions, no dialer and no connector judge. Each one is
**absent by type** (§3.4), never a default.

The proposal is a **node layer** in `shekyl-daemon`. It is a small actor that
owns the verdict, sessions, tally, the onion-path state and the connector
settings. It answers `daemon_status` and Health's `hiding`.

- **Under a managed Tor** it holds the instance's handle. It reads the
  instance's status (phase, cause, inbound, bootstrap, clock, rounds, respawn
  count, and the latest probe verdict with its time). It sends the instance
  `CheckWanted { after, draw }` when the connector wants a reading.
- **Under `off` or an operator's Tor** it runs alone. That is item 3's
  unmanaged answerer (§3.2).

**This is a second actor in the managed daemon**, beside the instance's
driver. It owns no Tor state, sends Tor nothing, and holds no cell the
instance reads. **Rick ruled that it fits ruling 2** (§0.3 item 1): the
ruling is about one owner of Tor's state. The alternative, keeping these facts
inside the shared core behind an `Option<NodeSide>`, is a runtime check, which
ruling 5 refuses, and the persona's `None` would be a dummy.

The ruling's two conditions bind L1:

- **Messages only.** The node layer reaches the instance through the
  instance's messages, and the instance answers in its own. It never holds a
  shared read of the instance's state, and the instance holds none of the
  node layer's. As L1 built them (`shekyl-daemon/src/tor/node/`):

  | Way | Message | What it carries |
  | --- | --- | --- |
  | node → instance | `Input::CheckWanted { after, draw }` | a failure's instant and a delay draw: a reading is wanted after it. The instance keeps the want's spacing and gates, and retires it on its own verdict |
  | node → instance | `Input::CheckAnswered { at }` | a fact the node learned (a dial that opened, an inbound session, Tor's own statement as an impaired reading): the instance retires the waiting failures before `at` |
  | node → instance | `Input::Say(SayAsk)` | a cadence for the posture line, never content: `Once` for a loss; `ForgiveElseNow` for a recovery, one request because whether a once is armed is the instance's to know; `Progress` for the quiet line, in its turn behind a request in flight, as the progress line always was |
  | node → instance | a status ask (`Arrival::View`) | the instance's part of the status, `ManagedTor`, its ages taken by the instance when it answers |
  | instance → node | `Report::Checked { reading, tor }` | a check's verdict, a fact about the onion path, with the instance as the verdict found it |
  | instance → node | `Report::Standing(tor)` | the gate state changed: running, a cause named, Tor saying it cannot reach its network. Only when it changed |
  | instance → node | `Report::Unreachable` | an input fold ended with Tor saying it cannot reach its network: an impaired reading. A deadline does not say it |
  | instance → node | `Report::Running { at }` | this Tor reached Running: the quiet line starts again, before the route is published |
  | instance → node | `Report::Woke { at }` | the machine woke. The node layer's actor also sees a wake itself and folds it before that pass's dial results; this report covers a composition with no actor, and a wake that actor's own deadline did not call late |
  | instance → node | `Report::Alive(tor)` | the live check fired: the quiet line is read again |
  | instance → node | a line to say, with the instance's part as it read it then | the posture or the progress line, which the node layer renders beside its own part |

  The instance reports what happens at its folds because the reading and the
  quiet line are gated on them as they happen; a status read later would
  miss the instant. A persona host has no node layer, and nothing it needs
  rests on a report it would have to fake.

  Two actors lose the single pass's order between their inputs. Where that
  mattered it is restored, and where it is cheap it is accepted (Rick,
  2026-11-30):
  - **A wake is the node layer's own to see.** Its actor keeps a deadline
    armed (`WAKE_WATCH`) and reads its own lateness by the instance's rule,
    and each pass folds the wake before the dial results it finds. So a
    sleep never stands the quiet line on failures it caused, as the single
    pass ensured. With no managed Tor the node layer also says the wake.
  - **A want can reach the instance just before Tor's own statement that it
    cannot reach its network.** The instance may then start one check that
    statement would have pre-empted; the reading still ends impaired, and
    checks stay at least `CHECK_SPACING` apart, so the cost is one check.
    Accepted.
- **Two answers, each with its age.** `daemon_status` and Health's `hiding`
  are composed from two answers, the node layer's facts and the instance's
  status. Each part carries the time it was read, and no field presents the
  two as one moment. L1 keeps the wire as it is: the managed Tor's part is
  the instance's `ManagedTor`, aged by the instance when it answered, and
  the node layer ages its own part (the quiet line) when it composes. The
  wire has no field that names one moment for both.

### 3.4 What crosses into the shared crate

- **A probe's arrival.** The crate owns `ProbeArrival { minted_at, arrived_at }`
  (two `Tick`s) and the poster that takes it. The daemon adapts
  `shekyl-p2p-session`'s `ProbeSink` (`owners.rs:207–220`) onto that poster in
  `shekyl-daemon`. The persona's serving endpoint calls the poster directly
  (§4). The shared crate never names `shekyl-p2p`.
- **`CheckWanted { after, draw }`, `CheckAnswered { at }` and `Say(SayAsk)`**,
  as inputs any host may send. Only the daemon's node layer sends them.
- **`Report`**, what the instance says happened at a fold (§3.3). The daemon's
  node layer consumes it; a host with no node facts reads none of it.
- **The status**, as the instance's own typed read. It has no relay, session or
  dial fields. The daemon composes it with the node layer's (§3.2). The
  persona's host reads it for the onion row (§7).

### 3.5 Who speaks (`say`)

The driver gets no logging dependency. Each of its 60 lines becomes a `Said`
variant carrying typed fields. Errors are carried as their types, not their
text. The daemon host renders each variant to today's target, level and words.
The posture and progress lines are the exception in where they are
rendered: since L1 the node layer renders them beside its own part of the
status (§3.3), so the daemon host's body for them hands the instance's part
to the node layer. The lift proves this:

- a table test, one row per variant, compares the rendered line with today's
  literal;
- the daemon's existing `crate::logged` assertions pass unchanged.

As built in L2, `Said` has 47 variants, which the table test indexes by an
exhaustive match: 45 logged lines, and the posture and progress lines the
node layer renders. The two lines that name the onion are the daemon's host
bodies, not variants (§3.1, §0.3 item 9). The tests that moved with the
driver assert on the `Said` the recording host was handed, not on the
daemon's log: the guard test reads the pin round's time from
`Said::PinAnswered`, whose words the table test pins.

The shared crate joins `WSS-20`'s `P_PATH_CRATES_WITHOUT_LOGGING`
(`shekyl-logging/tests/p_correlated_ids_absent_from_logs.rs:190–195`) in the
lift. Nothing in it can log, and that check can fail.

Four lines in today's driver need care:

1. **The onion-address line** becomes the node layer's `Beside::published`
   body (§3.1, §0.3 item 9). `Said` has no variant carrying a `ServiceId`.
2. **Tor's own log lines** (`say_tor_log`, `mod.rs:554–561`) become
   `Said::TorLog(LogEvent)`. The daemon relays them as now. Under `TSR-W3`,
   the persona host does not relay them to the wallet's log. They stay in
   Tor's notice log inside the instance's root (`LOG_FILE_NAME`). `TSR-M9`
   showed no onion address at `notice` under the daemon's configuration, not
   the persona's.
3. **Errors whose `Display` can carry an onion id.**
   `AddOnionReplyError::ServiceIdMismatch { expected, .. }`
   (`shekyl-tor-control-client/src/control/onion.rs:488–495`) prints the
   expected id. The persona's rendering table names each error-bearing variant
   and renders its kind, never its `Display`. `TSR-W3`'s `WSS-20` row checks
   this.
4. **The probe's delay draw** is never said, as now (`probe.rs:195–198`).

---

## 4. `TSR-Q17`: the persona's probe proof

The ruled design: the instance mints a nonce, the serving path recognises it
before anything that serves, and the signer is kept from it by type.

### 4.1 The bytes

The probe's request is one fixed-length head:

```text
GET /shard/18446744073709551615 HTTP/1.1\r\n
shekyl-pass-request: <146 lowercase hex>\r\n
\r\n
```

The 73-byte header (`stream[1] ‖ nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32]`;
`shekyl-curve-tree/src/serving_route.rs:63–76, 107`) is filled as follows:

| Field | Value | Why |
| --- | --- | --- |
| `stream` | `0` | Never read. Recognition looks only at the nonce |
| `nonce` | 32 bytes from the instance's draw source, one per probe | The recognition key (§4.3) |
| `anchor_height` | `u64::MAX` | Never inside the pre-sign gate. `anchor_within_gate` admits `[p−720−L, p−720+L]` (`shekyl-p-serve/src/countersign.rs:191–206`), and its top is at most `p − 716`. A probe that recognition failed to catch gets the bare 400 before the store is consulted (`serve.rs:470–476`): nothing is served and nothing is signed |
| `anchor_hash` | 32 zero bytes | Carries nothing |
| shard id | `u64::MAX` | Carries no meaning. The gate refuses first, so the id is never consulted |

Only this process ever sees these bytes, because the probe runs end to end
inside the instance's own Tor to its own onion. Matching a challenger's request
byte for byte would buy nothing. What matters at the cell level is the length,
and the head fits in one cell either way.

### 4.2 Where recognition sits: after the cap

The brief's wargame line had the check before the connection cap. The code
argues for after it, and **Rick ruled after it** (§0.3 item 2), withdrawing
the brief's line.

- **Today the cap is decided at accept, before any byte is read.**
  `try_acquire_owned` either takes one of `MAX_INFLIGHT = 64` permits or drops
  the stream (`serve.rs:180, 328, 349–353`). Recognising a probe before the cap
  means reading heads from connections the cap would have dropped. That needs
  a new stage with its own count, time and byte bounds, and an attacker can
  fill that stage. Filling it either drops the probe or, if the stage is
  uncapped, turns it into a free resource.
- **"Reachable" is a statement about challengers.** The row reads
  "challengers can reach this persona's onion". While the cap is full, a
  challenger is refused. A probe that went around the cap would report
  reachable in exactly the state where the challenger is not. Behind the cap,
  the probe's answer is the challenger's answer.
- **The daemon's probe is recognised the same way.** Its nonce is taken in the
  handshake, after the session's permit (`inbound_request`, `shekyl-p2p-session/src/session/mod.rs`).

So recognition is the connection task's **first step after `read_head`**
(`serve.rs:512–514`; bounded at 8 KiB, `serve.rs:158`, and 30 s,
`serve.rs:183`). It comes **before `parse_request`, `resolve`, the gate, the
store, the counters and the signer.** A probe that meets a full cap is refused
like any caller, and `refused` counts it. The connection is one, and the
counter's meaning, the operator's capacity signal, is kept.

### 4.3 The check

- **Bounded parsing.** The head must be exactly the probe's fixed length, with
  the fixed request line and header name. If it is, the 146 hex characters at
  the fixed offset are decoded, with no scanning, and bytes `1..33` are the
  nonce. Anything else falls straight through to `parse_request` with the head
  untouched.
- **Constant-time lookup.** The probe table is a fixed array of slots. Every
  slot is compared over all 32 bytes with `subtle::ConstantTimeEq` (`subtle`
  is already a workspace dependency of `shekyl-crypto-pq` and
  `shekyl-rpc-channel`). The scan never exits early, so the time is the same
  whether or not any slot matches.
- **A miss falls through.** A head that is not the probe's shape, or whose
  nonce is in no slot, takes the normal path: the 400/404/503/200 classes of
  `serve.rs:460–505`.
- **The type.** Recognition returns `Recognised::Probe(ProbeArrival)` or
  `Recognised::Request(Head)`. `resolve` and the `PassSigner` take only a
  `Head`, and only the fall-through arm can build one. A probe cannot reach the
  signer by construction, not by a check.

### 4.4 Nonce lifetime: the `Flight` discipline

There is one nonce per probe. It is in the table before the request bytes are
written. It leaves the table on arrival (the take erases it) or when the
instance's `Flight` drops at the bound. The drop erases first, then aborts the
dial, on the driver's task (`shekyl-tor-supervisor/src/driver/probe.rs:37–47`). This is
the same order as `InFlightNonce` (`nonce.rs:192–212`). A replay finds an empty
slot and falls through. A nonce taken at or after the bound is not evidence:
the core judges the take against the bound
(`core/probe.rs:785–800`).

**Where the nonce exists in plaintext, and nowhere else:**

1. the probe table's slot;
2. the `Flight`'s ticket;
3. the dial task's request buffer;
4. the loopback SOCKS connection to the instance's own Tor;
5. that Tor's memory, client side and service side;
6. the onion's loopback forward to the serving listener;
7. the connection task's head buffer.

It is never logged, never in a status, and never on the wire outside Tor's
encryption.

### 4.5 What a probe never counts as

- **Served traffic.** No counter except `refused` moves (§4.2). `served`,
  `not_held`, `lookup_failures` and `sign_failures`
  (`serve_counters.rs`) are reached only through `resolve`.
- **A challenge answered.** The signer never sees a probe (§4.3).
- **Anything a third party could have sent.** A third party cannot know a live
  nonce, since one guess is 2⁻²⁵⁶ per live slot. A replay finds nothing. A head
  in the probe's shape with an unknown nonce is an ordinary request.

### 4.6 What a forced miss triggers

Two misses make the verdict: a refetch, then `Unreachable(ProbeTimedOut)` or
`(DescriptorNotFound)` (`core/probe.rs:741–757`). The verdict then does three
things:

- republishes under the republish hold (`TSR-M14`; `core/probe.rs:897–913`);
- announces the verdict, through the host's `inbound`, which writes the alarm
  row;
- **never respawns Tor by itself.**

A respawn follows only when Tor refuses the republish's `ADD_ONION`, which is
a process fault (`core/probe.rs:919–926`). An attacker who fills the cap at
each probe gets misses, republishes on the hold's backoff, and a true
"unreachable" row. They already know the onion, so the republishes tell them
nothing new (`TSR-F23`).

---

## 5. `TSR-Q20`: isolation, as tests

### 5.1 Isolation: two processes on real Tor

Production runs one instance per process (§1). So isolation is tested as it
runs: two processes on one machine, each with its own real Tor and its own
root. An in-process test of two instances against a stand-in Tor would check
a configuration that never runs, against a Tor that answers as the test
expects, so there is none (Rick, 2026-12-05).

**The isolation test.** It is
`two_instances_in_two_processes_share_nothing`
(`shekyl-tor-supervisor/src/isolation_live_tests.rs`), an ignored live test
listed in the `tor-pin-verify` live job. The test starts each instance as a
child process and drives it through its standard input and output. In `L2`
the instances are daemon-style: a per-boot onion, per-boot directories, and
a host that recognises its probe in the daemon's own nonce table on the Tor
connector. `TSR-W3` runs the test again with the daemon and a persona.

- **Its subject (rule 47).** Both Tors bootstrap, both onions are published,
  and each instance recognises its own probe and judges its onion
  reachable. The test fails unless all of this happens.
- **Recognition stays with its instance.** A writes a nonce it minted
  through Tor to B's onion. B's listener reads it, and B's table refuses
  it. A's table recognises the same bytes.
- **A's churn leaves B alone.** A's Tor is killed and respawns. A is then
  stopped and started again, and that start's sweep runs in A's root.
  Throughout, B's root does not change: B's directory, its cache, and an
  entry planted there under the sweep's prefix all stay. B's route never
  falls, and B's onion still carries B's own nonce to B.
- **One root, one claim.** A third process started on A's root while A runs
  ends with `RootRefused::Held`, refused by the real lock. A does not
  notice.

**The gate** (Rick, 2026-12-05). The test runs outside CI wherever CI
cannot carry it: on the build VMs (Linux and Windows) and on the Windows
host, each claimed first in shekyl-dev's usage ledger. Each run is recorded
in shekyl-dev with the commit SHA and the logs. A PR body links the record
and names no host (rule 37).

- **Merge gate.** #1615 leaves draft only with a recorded run at its head.
  The same holds for any later PR that touches the crate's root, its sweep,
  its probe recognition or `DataDirs`: it merges only with a recorded run
  at its head.
- **Release gate.** Every alpha cut has a run. From `TSR-W3` on, the run is
  with the daemon and a persona.

The crate's README states the gate beside the code it guards.

**The source gate.** The shared crate declares no `static`, no
`thread_local!` and no `OnceLock`/`LazyLock` outside `const`, and registers
no actor by name (`shekyl-tor-supervisor/src/share_nothing.rs`). The gate
fails on the first one added. It keeps two instances in one process
possible, so that the topology stays a choice and never a constraint of the
code. It is no evidence about the topology that runs: only the isolation
test is.

**Stand-ins remain where a real Tor cannot be made to fail.** The loop
tests' frozen and quiet stand-in Tors inject faults on command (a Tor that
stops answering, a Tor that never bootstraps). A real Tor cannot be made to
produce those faults. Those tests are about the driver's handling of the
faults, not about isolation.

Process-wide state outside the crate, which a second instance in the same
process would meet, each with a disposition:

| State | Where | What it holds | Disposition |
| --- | --- | --- | --- |
| `PROCESS_ORIGIN` | `shekyl-timing-engine/src/lib.rs:134–136` | The first clock reading in the process. Read-only after that | **Allowed.** It holds no instance's state, and every instance in the process reads the same epoch |
| `IdSource`'s `NEXT` | `shekyl-timing-engine/src/lib.rs:380–383` | A counter of id *sources*, one per `EngineService` | **Allowed.** It counts engines, not instances. The wallet process starts one engine (§8). Owner ids are per source |
| `LEDGER` and `NEXT_ID` | `shekyl-thread-ledger/src/lib.rs:418–419` | The process's dedicated threads | **Allowed.** The rows are per process, and one instance per process makes them single-domain |
| kameo's `ACTOR_COUNTER` | `kameo-0.20.0/src/actor/id.rs:13` | A process-sequential `ActorId`, carried in kameo's own lines (`actor/spawn.rs:183, 424, 427`, target `kameo::actor::spawn`) | **Named.** It shows how many actors a process spawned, not which domain. `TSR-W3` shows that the wallet process's log filter excludes `kameo::*` at the levels it keeps, or that those lines carry no domain identifier (`TSR-F21`) |
| kameo's `ACTOR_REGISTRY` | `kameo-0.20.0/src/registry.rs:18` | Name-registered actors | **Unused.** No Tor crate registers an actor by name. The source gate refuses `.register(` in the shared crate |
| `SPAWN` | `shekyl-spawn/src/spawn_lock.rs:44` | The process's spawn lock: one launch at a time, so on Windows no child inherits another launch's end of its pair | **Allowed.** It holds no instance's state. It orders launches across instances, and every launch in the process has to take it (`scripts/ci/check_spawn_sites_take_the_lock.py`) |

### 5.2 Roots, across processes

`sweep_stale_data_dirs(parent, spare)` removes every entry under `parent`
whose name starts with `ephemeral-tor-` (`shekyl-tor-control-daemon/src/data_dir.rs`, lines 31 to 104 at `a77fbb4af8`, before the fold).
Two instances under one parent would delete each other's live directories.
There is also a contrived case today: a wallet file named `ephemeral-tor-…`
placed in the daemon's data directory would have its `.tor` directory, its
`.keys` and the wallet itself swept.

**The root.** `InstanceRoot::claim(dir) -> Result<InstanceRoot, RootRefused>`
is the only constructor.

- It creates `dir` at `0700`, or refuses a directory that exists with group or
  world write, as `establish_data_dir` does today (`tor_config.rs:238–260`).
- It takes an exclusive OS lock on `dir/instance.lock` with `fd-lock` (already
  a workspace dependency, `shekyl-engine-file/Cargo.toml:26`). The lock is
  held until the root drops.
- The sweep, the per-boot directories, the kept logs, the directory cache and
  the guard state all take `&InstanceRoot` and resolve inside it. **Nothing an
  instance writes or removes is outside its root.** There is no API that takes
  a bare parent path.

**Platform semantics**, as read in `shekyl-engine-file/src/lock.rs:28–40`:

- **POSIX:** `flock(2)`, which is advisory. A process of the same account can
  ignore it, and that is host compromise for this purpose.
- **Windows:** `LockFileEx` locks byte 0 of the file, and the lock is
  mandatory. `instance.lock` is a dedicated empty file that nothing reads, so
  mandatory locking only stops it being opened through another handle.

**The roots are disjoint by derivation**, and the lock covers the rest. The
persona's is `<wallet>.tor`, already exclusive per wallet because the keys
file's lock allows one handle per wallet (`lock.rs:1–20`). For the daemon,
**Rick ruled (a)** (§0.3 item 3). The two options were:

- **(a) `<data-dir>/tor/`, a directory of its own.** The per-boot directories,
  kept logs, `tor-directory-cache` and `tor-guard-state-*` move into it. This
  is pre-genesis with no migration code (rule 60). On first start, a running
  node refetches the directory cache once, and a persistent onion re-draws its
  guards once. That is a visible change in a lift whose contract is "no
  behaviour change", so the lift PR body would name it.
- **(b) `<data-dir>` itself, as today.** It is already held by `shekyld.lock`
  for the process's life (`shekyl-daemon-config/src/lock.rs:1–25`, taken at
  `shekyl-daemon/src/run.rs:247`, before `tor::begin` at `run.rs:547`). The
  root would claim `instance.lock` inside it. The contrived wallet-in-data-dir
  case stays, but no instance can sweep it.

(a) is ruled. An exclusive root is what the type promises, and (b) would keep
a root that holds other owners' files. The lift PR that moves the root names
the one-time refetch and guard draw in its body.

**The failure row** (rule 82):

- `RootRefused::Held` means another process holds this instance's root. For
  the daemon it cannot occur while `shekyld.lock` is held. For a persona it
  cannot occur while the keys file is locked. If it does occur, the start is
  refused with "Tor's directory `<root>` is in use by another process; stop
  that process or pick another directory". The daemon reaches its stop through
  the supervisor's end (#1557).
- `RootRefused::Unusable(io)` maps to the existing `DirectoryUnusable` row.

### 5.3 Jitter: each instance's own draws

Each instance owns the draw source its host hands it at start (§3.2). The
probe's delay, the path check's delay and the clock-jump probe draw only from
it. The source is a value the instance holds (`Start::draws`), and the source
gate (§5.1) refuses a process-wide one in the crate, so no two instances
draw from one source. Independent draws make
the delays independent. They do **not** make two co-located instances
unlinkable (§10, `TSR-F20`).

### 5.4 Logs, across processes

The daemon logs to its own file or stream. A wallet process logs to its own.
Nothing in the shared crate opens a file or a stream (§3.5), so one process's
lines cannot reach another process's file through this code.

- **Under systemd,** the journal is one store, with a stream per unit. A
  reader of the journal is on the host. What that reader can link is bounded
  by the lines' contents. The daemon's stream names the daemon's onion (§2).
  A persona's stream never names its onion (§3.5). So the journal ties the
  host to the daemon's onion, as it does today, and never to the persona's
  onion.
- **Co-occurrence** across the two streams (both Tors lose the network at the
  same moment) is shared fate, not a joined stream (`TSR-F20`).

---

## 6. `TSR-Q21`: the differences between the two hosts

| Difference | Daemon | Persona | Disposition |
| --- | --- | --- | --- |
| **Data directory** | A new directory per boot. One kept for a respawn inside the boot (`TSR-Q1`). The directory cache as a sibling (`TSR-Q8`), guard state as a sibling (`TSR-Q15`, `TSR-Q2` as amended). Retired by tombstone (`data_dir.rs:1–25`) | One durable directory, reused across incarnations and sessions (`service.rs:394–400`, DQ-T0.7) | `DataDirs::PerBoot` or `DataDirs::Durable`, a value at start (`Start::dirs`). Both live in the shared crate under the root (§5.2). The durable directory is `tor-data` in the root, outside the sweep's prefix. Every launch reuses it, including the one the core would give a fresh directory after a run of failed launches, because a fresh directory would redraw the guards Tor keeps in it. Nothing retires it. It takes the directory cache only when a launch makes it. The persona's cache is its own directory, never shared (§11.1). `Durable` is the persona host's, from `TSR-W3` (§0.2 item 8); its tests run on real Tor (`durable_live_tests.rs`) |
| **Bootstrap** | The core's bootstrap judgment and its progress window | A 300 s kill (`service.rs:279, 305, 770`) | The 300 s kill goes at `TSR-W3`. The persona takes the core's judgment |
| **The binary's source** | `Action::CheckPin` before the first launch and before every respawn (`core/mod.rs:759–762`, `shekyl-tor-supervisor/src/driver/mod.rs:602`) | A re-check on every spawn (`service.rs:17–23`) | One mechanism already: the core's `CheckPin`. `TSR-W3` deletes the wallet's re-check |
| **SOCKS** | `SocksPort auto`, discovered (`ephemeral/spawn.rs:249`, `parse_socks_listeners`) | The same (`service.rs:35–42`) | The same shape. The address goes to `route_up` |
| **Key and guards** | Per boot or persistent. Guards managed only when persistent | Always persistent (seed-derived), so guards always managed | The value at start (§3.2) |
| **Stream cap and PoW** | `MaxStreams = 8`, PoW on | The spec's value with close-circuit on, PoW on | The value at start |
| **Respawn timing** | The core's backoff, per instance | The wallet's own backoff (`service.rs:24–28`) | The core's backoff, per instance. `TSR-W3` deletes the wallet's |

---

## 7. `TSR-Q22`: who hears "unreachable"

The persona's verdict reaches the operator through the wallet's own surface.
That surface is the wallet lane's reader, as built on its branch
`feat/operator-alarm-reader` (not yet a PR, and not on `dev` at the pin).
The names below are that branch's: the one-board `Engine`, the reader's
methods, `DisarmedReason::Unreported`, `CheckGuard`, `report_not_serving`,
and Part M's `IG-Q115` and `IG-Q119`. This round cites them as proposals and moves with them if they
change in review.

- **Producer.** The instance's host `inbound` method (§3.1).
- **Board.** One `OperatorAlarms` per wallet, held on the `Engine` for the
  wallet's open span. The cadence driver and serving starts write to the same
  board.
- **Readers.** The wallet lane's reader: the wallet RPC methods
  `wallet_alarm` and `wallet_alarm_acknowledge`, and the CLI command
  `wallet alarm` (`wallet_rpc.yaml` 0.68.0; `operator_alarm` from 0.28.0).
  Their names are `IG-Q115` in [`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) Part M,
  ruled by Rick on 2026-12-29.

**The record, agreed between the two lanes (2026-11-28):**

1. **The condition.** `AlarmCondition::OnionReachability` ("challengers can
   reach this persona's onion") is separate from `TransportLiveness`.
   - Every row starts disarmed as `DisarmedReason::Unreported` (wire
     `unreported`: no check is reporting). The onion row stays there until
     `TSR-W3` arms it.
   - After that, the board's other reasons apply. Their wire names are
     proposed in Part M, `IG-Q119`: `transport-unready`, `TransportStopped`
     and `host-down`.
2. **The detail.** It is `shekyl_tor_status::Onion` (state, age in awake
   seconds, cause; `shekyl-tor-status/src/lib.rs:678–686`). That is the same
   vocabulary as `daemon_status`, and the wallet RPC carries the same object.
3. **The words.** They come from a persona renderer in `shekyl-tor-status`,
   beside `onion_sentence`. It speaks of challengers and the bond, never "this
   node" or "peers". The CLI writes no Tor sentence of its own.
4. **The payload.** It is a `Copy` core of the known causes, carried in the
   alarm. `OperatorAlarm` stays `Copy` with no `String` (the crate's
   memory-amplifier closure). `OnionCause::Unknown { tag }`
   (`lib.rs:549–553`) stays an arm of the wire type that only decoding can
   produce.
5. **The causes.** All seven known causes apply to a persona as written:
   `probe-missed`, `uploads-refused`, `descriptor-missing`, `clock-behind`,
   `published-elsewhere`, `guards-refused` and `guards-unfilled`. An
   eighth, `network-down` (`TOR_SUPERVISOR.md` §4.5; Rick, 2026-12-11),
   applies the same way, with the persona's own words.
   - For a persona, `published-elsewhere` means a second process holds this
     wallet's seed and serves its onion. The persona's words say so.
   - A probe that could not be dialed is not a cause. It returns the core's
     probe to idle with no verdict (`core/probe.rs:776–783`), and the verdict
     stands as it was.
6. **The lifetime.** `AlarmLifetime::WhileWatched`. It ends when the onion
   is reachable again, or on a disarm reason: no route, the first check
   pending, the host down, the check stopped. An `Episode` stays live
   across a disarm, so it cannot be this row's class: a finding whose age
   no longer moves would read as a standing fault beside the reason the
   row is not being checked.
7. **No identifier, on any surface.** The record and its words carry no onion
   address, no service id, and no time on any clock but the age. The wallet
   lane holds every row on the board, and its RPC object, to that.

The wallet lane's review on #1578 raised three more points. The proposals
below answer them, and **Rick ruled the first two** (§0.3 item 5).

8. **`publishing`, and a verdict that has gone stale (`TSR-F25`).** An alarm
   is live only while the onion is unreachable, so `publishing` had no place
   on the row. A host that is alive but never probes would keep its last
   verdict armed. The board's `CheckGuard` sees a producer that ends, not one
   that has gone silent.
   - **The bound.** The proposal is one bound, `VERDICT_FRESH`, derived from
     the core's own constants, never a literal:
     - `DESCRIPTOR_LIFETIME`, 3 h (`core/mod.rs:231`). A healthy instance
       begins a round within it, or the core republishes to force one
       (`core/probe.rs:315–335`);
     - plus `WAKE_FLOOR`: after a sleep the overdue check waits it for
       Tor's own round first;
     - plus one whole check, `CHECK_LONGEST`: the first attempt held by
       the young round (`PROBE_AFTER_MAX`, `ROUND_WAIT`, `PROBE_WITHIN`)
       and the second with a delay drawn anew (`PROBE_AFTER_MAX`,
       `PROBE_WITHIN`);
     - plus the refetch between the two attempts (`REPLY_BOUND`).

     In a healthy instance a verdict is older than that only when a check
     runs past `CHECK_LONGEST` (its directory fetches wait their turn behind
     the request queue), and it then reads `unchecked` until the check
     lands: the side that withholds a confirmation.
   - **The row**, by state:
     - **Armed and clean:** only a `Reachable` verdict younger than
       `VERDICT_FRESH`.
     - **Live:** `Unreachable`, at any age, while the row stays armed.
       `WhileWatched` (item 6): it ends when the onion is reachable again,
       or when the row is disarmed.
     - **Disarmed**, with a new reason (proposed "the first check is
       pending"): a route's stretch with no finding (no verdict yet,
       `NotOffered`, or `Publishing`) younger than the bound. The stretch
       runs from the route's rise, or from the moment a finding gave way to
       a publish, and counts the sleep since, as evidence does.
     - **Past the bound** (that stretch, or `Reachable` with no newer
       verdict): a **live alarm** that reachability is unknown.
     - Neither unknown state is ever the clean one.
   - **The new names are `TSR-W3`'s.** The pending reason and the cause below
     belong to `TSR-W3`, which brings them to the grammar's rows. They are not
     in the wallet lane's Part M, which covers what its PR ships.
   - **Unknown: an alarm. Rick ruled the alarm** (§0.3 item 5), with the
     `unchecked` cause. Its words say reachability is unknown, never that
     the onion is unreachable. The two cases he weighed:
     - **The case for an alarm.** For a bonded persona, reachability unknown
       for longer than the healthy maximum is a failure mode the staker must
       act on (rule 82), and that should not read as a quiet "not checked".
       The live alarm needs one new cause beside the seven, proposed
       `unchecked`. That is an addition to `shekyl-tor-status`'s wire type,
       so a minor version bump.
     - **The case for a disarm**, from the wallet lane. The board already has
       this shape for the disk check: `DisarmedReason::DiskUnreadable` is
       deliberately not an alarm, because "a broken probe is not evidence the
       disk is filling" (`shekyl-operator-alarm/src/lib.rs:230–235`). A stale
       verdict is likewise no evidence that the onion is unreachable. If
       disarmed, the row's "not checked" says in the persona's words that the
       staker must act. Rick's answer: here a check that stopped running is
       itself the risk to the bond, which a broken disk probe is not.
9. **A full serving cap.** Recognition sits behind the cap (§4.2), so a full
   cap shows on this row as unreachable (`probe-missed`) with no capacity
   reading beside it. `refused` is on no alarm today. `serve_health` raises on
   signing, lookups and accepts, not on the cap.
   - `TSR-W3` adds `refused` to `ServeHealth`, as a capacity reading with a
     cause of its own.
   - The persona's words for `probe-missed` name both causes: the onion path,
     and a serving cap that is full. When the capacity reading is live, they
     point to it, so an operator under load is not sent to look at Tor.
   - **Rick ruled that `refused` joins `ServeHealth` as its own cause**
     (§0.3 item 5). No new row (rule 21); the separate cause keeps its words
     apart from the onion row's.
10. **Guard and teardown.** `TSR-W3`'s producer holds
    `OperatorAlarms::check_guard(&[AlarmCondition::OnionReachability])` for
    the instance's life. The serving task's not-serving report
    (`report_not_serving`, `serving/task.rs`) also takes the onion row, so a
    stopped host reads `host-down` on it, as on the board's other rows.

**A correction to what I told the wallet lane.** I said "the bound decides"
for a probe that was not dialed. It does not. A probe that was not dialed
gives no verdict either way. For a persona, the persistent causes of an
undialed probe are no SOCKS route, no onion yet, or a mint refused. Each of
those comes with a Tor that is not `Running`. Leaving `Running` resets the
verdict (`core/running.rs:38–44`), and the transport's disarm reasons cover
the row. One case is left: a hostile host whose `mint_probe` always returns
`None` while Tor runs. No type forbids it (`TSR-F25`). Item 8's bound turns
its stale verdict into a value on the board, instead of something a reader
has to work out from the age.

**The split between the PRs.** The wallet lane's PR adds the condition and its
disarmed row, with no variant and no payload. `TSR-W3` adds three things
together, so that no symbol lands before it is used:

- the alarm variant carrying the `Copy` core;
- the persona renderer;
- the producer.

---

## 8. `TSR-Q23`: the crates

**A new crate, `shekyl-tor-supervisor`** (rule 126: a new crate is its own
design, review, gates and PR; this round is the design). The lift fills it
with three things:

- the driver, moved from `shekyl-daemon/src/tor/` with its tests;
- the `InstanceHost` trait and `InstanceRoot`;
- the whole of `shekyl-tor-control-daemon`:
  - the control wrapper and spawn (`ephemeral/`);
  - the per-boot directories (`data_dir.rs`);
  - the probe's dial (`probe.rs`).

The lift folds `shekyl-tor-control-daemon` into the new crate and deletes it
(rule 15).

**Its dependencies** (rules 125 and 17). Each is already in the workspace, so
nothing new needs vetting:

| Dependency | What for |
| --- | --- |
| `shekyl-tor-control-client` | The core, control, binary and guard manager |
| `shekyl-timing-engine` | Clocks and owners |
| `shekyl-socks` | The probe's `Proxy` |
| `shekyl-onion-key` | Onion keys |
| `fd-lock` | The root's lock |
| `subtle` | Only if the probe table lives here. §4 puts it in `shekyl-p-serve`, so it is not |
| `tokio` | Runtime, with the features `-daemon` uses now |
| `kameo` | Actors |
| `zeroize` | Wiping secrets |
| `getrandom` | Random bytes |

It names no `tracing` (§3.5), no `shekyl-p2p`, no `shekyl-daemon-*` and no
`shekyl-engine-*`.

**`shekyl-tor` (the connector)** uses `DaemonTorControl`'s publish
(`shekyl-tor/src/publish.rs:24`). It follows the type into the new crate.
`shekyl-wss-q1b-bench` names `-daemon` in a comment only.

**After `TSR-W3`:**

- **`shekyl-tor-control-wallet` is deleted.** Its supervisor (backoff, 300 s
  kill, re-pin) is replaced by the shared driver.
- **`OnionServiceSpec`, `TorPosture`, `ServiceFailure` and `ServiceWarning`**
  move to the persona host's own module in `shekyl-p-host`. They are the
  persona host's posture watch, which `route_up` and `route_down` publish.
- **`shekyl-operator-alarm`'s mapping**
  (`shekyl-operator-alarm/src/tor_posture.rs:39–51`) follows `TorPosture`.
- **`shekyl-crypto-pq`** names `-wallet` only in a `Cargo.lock` comment
  (`shekyl-crypto-pq/Cargo.toml:256`). The comment is corrected there.
- **`shekyl-tor-control-client`'s module doc** ("the launch path for a second
  Tor instance", `service.rs:73–78`) is corrected. Its consumers are the
  daemon and the wallet's persona, not a principal.

**What the wallet process supplies for the timing engine.** One
`EngineService::start(MonotonicClock::new())`
(`shekyl-timing-engine/src/service/mod.rs:395–423`) per wallet process, held by
the engine for the wallet's open span. The persona host takes a `Handle` from
it. This is `TSR-W3`-new in the wallet process, built from today's types.

---

## 9. The lift PR(s)

### 9.1 What lands, and the proof of no change

The lift has two validation surfaces, so it is **two PRs** (rule 119; Rick,
§0.3 item 4):

- **L1: the node layer and the unmanaged split**, inside today's crates.
  - The relay, session, dial and path state leave the core for the daemon's
    node layer (§3.3).
  - `off` and `operator` run the node layer alone. `Drive::boot_for`,
    `SupervisorEnd::NoTorToRun` and `TorAsk` are deleted
    (`shekyl-daemon/src/tor/mod.rs:230–260, 875–881, 1111–1114, 1368`).
  - The proof is an **action trace**, not only `Status`. For `off`, `operator`
    and `managed`, a generated input stream (verdicts, sessions, tallies, path
    facts and wants, probe arrivals, deadlines) is fed to today's core and to
    L1's composition. The emitted host-visible effects must be equal, in
    order: `PathReading`, announcements, `SayProgress` and inbound publishes.
    So must `Status` and `hiding` after every input.
  - Under `off` and `operator`, the path reading still reaches the connector
    (§3.3).
  - The node layer meets §3.3's two conditions: messages only, and a composed
    status whose two parts each carry their age.
- **L2: the move.** The driver moves into `shekyl-tor-supervisor` behind
  `InstanceHost`, together with `InstanceRoot`, `Said` and the fold of
  `-daemon`.
  - The daemon's root moves to `<data-dir>/tor/` (§5.2). The PR body names
    its one visible change: a running node refetches the directory cache
    once, and a persistent onion draws its guards again once.
  - The proof is the moved tests passing with their assertions unchanged:
    the `loop_tests.rs` tests that reach the driver (on a recording host in
    place of the daemon's network), `inbox/tests.rs`, and the unit tests of
    `guards.rs`, `probe.rs` and `requests.rs`. The `loop_tests.rs` tests
    that run through the node layer and a real network stay in the daemon,
    unchanged (§0.3 item 8).
  - The `Said` table test, the source gate (§5.1), the isolation test across
    two processes (§5.1) and the durable directory's tests (§6) are new
    tests.

### 9.2 Acceptance, as the brief sets it

- **The floor-device re-run, as on 2026-11-16.** A control node and a slow
  node, each with a second node of ours dialing its onion as the answer key.
  The mark is agreement between each node's own answer and the dialer's.
- **The pinned-Tor live tests pass on the Pi.**
- **Documents:**
  - `TOR_SUPERVISOR.md` §11.1: the principal is out, the topology of §1, the
    driver's crate, and the host;
  - the driver sections (§4, §5);
  - the index row;
  - `FOLLOWUPS`: the `TSR-W2` part removed;
  - a `changelog.d` fragment.

  The crate doc's "no vanguard `SETCONF` … vanguards stay the wallet's"
  (`shekyl-tor-control-daemon/src/lib.rs`, lines 41 to 43 at `a77fbb4af8`)
  went stale at `TSR-W1`. The fold moves it and corrects it
  (`shekyl-tor-supervisor/src/lib.rs:38–41`).

---

## 10. Wargames and the A3 pass

Attacker objectives:

- **O1:** link the persona's onion to the daemon's onion, or to the host;
- **O2:** a false "reachable", masking the unreachability that leads to a
  slash;
- **O3:** a false "unreachable", or making the persona's republishes visible;
- **O4:** use recognition as an oracle;
- **O5:** learn the persona from its logs or RPC (the `WSS-18` adversary);
- **O6:** leak state between instances.

| Wargame | Finding | Route |
| --- | --- | --- |
| **W1: the daemon and a persona process on one host** (it replaces the brief's principal case, Rick 2026-11-28). Roots, logs, timing | **`TSR-F19` roots.** The sweep crossing processes is closed by `InstanceRoot` (§5.2). **`TSR-F20` timing.** The shared triggers are listed below; one is enough to link | Roots: absorbed (§5.2). Logs: absorbed (§3.5, §5.4). Timing: see `TSR-F20` |
| **W2: a reader of the wallet's log or RPC links onions** (O5) | **`TSR-F21`.** The persona's onion never appears in a `Said`, a status, the alarm record or the RPC. Three surfaces need checking at `TSR-W3`: Tor's relayed lines, error `Display`s and kameo's id lines (§3.5, §5.1) | Absorbed: the `Said` design and the `WSS-20` gate. Forward action: `TSR-W3`'s `WSS-20` row and log-filter check |
| **W3: two personas on one schedule** | **`TSR-F22`.** Two wallet processes have two roots, two engines and two draw sources, so their probe delays are independent. They are still not separable from the shared triggers of `TSR-F20`. One persona per machine stays the recommendation (`tor_config.rs:40–50`) | Absorbed as a discipline note, already stated in code. No mechanism closes shared fate |
| **W4: a forged or replayed probe** (O2, O4) | **`TSR-F23`.** A forgery needs a live 256-bit nonce: 2⁻²⁵⁶ per guess per live slot. A replay finds an empty slot (§4.4). The comparison is constant time over fixed slots (§4.3). A miss falls through to the normal path, so an observer sees no probe-shaped oracle. Flooding the cap forces misses: the row reads a true "unreachable", and republishes follow on the hold (§4.6). There is no capacity reading beside it until `refused` is on an alarm (§7 item 9) | Absorbed. Capacity: forward action to `TSR-W3` (§7 item 9) |
| **W5: a hostile host** (O6). Publish before a pin, skip a probe, share an instance | **`TSR-F24` publish before a pin.** Forbidden by type. A persistent onion's publish takes `VanguardsActive` (`TSR-W1`), and a persona is always persistent. **`TSR-F25` skip a probe.** **Not** forbidden by type. A host whose `mint_probe` returns `None` while Tor runs keeps a stale verdict, which only its age shows. **`TSR-F26` share an instance.** Forbidden: the instance takes its host by value, is not `Clone`, and owns its root, whose OS lock refuses a second claim (§5.2) | F24 and F26: absorbed. F25: forward action to `TSR-W3`, through §7 item 8's `VERDICT_FRESH`. Past that bound the row is a live alarm with the new cause `unchecked`, a wire addition (Rick, §0.3 item 5) |

**`TSR-F20`: the shared triggers**, for a daemon and a persona on one host.
The probe draws are uniform over 15–60 s
(`core/mod.rs:140–175`: `probe_after_min = 15 s`, `PROBE_AFTER_MAX = 60 s`).

| Trigger | What both instances do | Against the draws |
| --- | --- | --- |
| Host boot | Both Tors bootstrap and publish within the same window. The daemon's onion is new; the persona's is republished | The draws place each probe within 15–60 s of its own round. They hide where in that window it falls, not that both followed the boot |
| Loss and return of the host's link | Both lose the network together. On recovery both re-upload, on Tor's own schedule, and probe after their rounds | As above |
| Resume from suspend | Both see a clock jump. Each draws its own jump probe (`probe.rs:186–191`) | As above. The shared moment is the jump |
| A wall-clock step | Both may judge the clock and hold republishes (`TSR-M14`) | As above |
| One process's restart | Only that instance acts | None. This one is separable |

Route, by trigger:

- **Host boot: a stated limit** (`TSR-F27`; `TSR-Q29`, Rick, 2026-12-11).
  It is the one trigger that creates a new onion. The daemon's per-boot onion
  is minted once per start and kept across its respawns
  (`shekyl-tor-supervisor/src/driver/mod.rs:179–193`). So on a boot, a new daemon onion
  publishes in the same window as the persona's long-lived one, and every
  boot repeats it.
- **Link loss, resume and a clock step: a stated residual** (shared fate),
  written into §11.1 at the lift. None of them mints an onion. The only
  answer is separate hosts or links, which the operator chooses.

**`TSR-F27`, as `TSR-W3`'s Round 0 settled it**
([`TOR_PERSONA_HOST_ROUND.md`](TOR_PERSONA_HOST_ROUND.md) §6.2, `TSR-Q29`;
Rick, 2026-12-11):

- **The daemon waits for nothing.** Its Tor starts at once and its onion
  publishes when Tor is ready. No delay is added and `Start` gains no value.
- **The persona keeps its launch standoff**, the draw it already makes
  before every start. The wallet lane's reading of the challenge schedule
  (`TSR-F30`) gives no reason to shorten it.
- **A persona and a node on one host share uptime, and that is a stated
  limit, not a mechanism.** They start after the same boot and stop at the
  same shutdown (`TSR-F31`). An observer cannot time an onion's drop to
  minutes by dialing it, so only long outages correlate between two
  addresses, and slowly; the exact time of a publish is visible only to a
  directory that holds both descriptors.
- **Reopening condition:** evidence that an onion's liveness can be polled
  reliably at minute resolution.
- **A daemon with a persistent onion** (`TSR-Q15`) is under the same limit:
  two long-lived onions on one host share uptime.

---

## 11. Open questions

None that blocks L1 or L2. Rick ruled the five that this round asked (§0.3,
2026-11-28) and how announcements reach the cap (2026-11-29). `TSR-F27`
is settled in `TSR-W3`'s Round 0 (§10).

Two open items, to be decided on purpose rather than left by accident, and
one that L2 answered:

1. **Where the posture line's cap lives** (Rick, 2026-11-29). The daemon's
   log line arguably belongs to whoever composes `daemon_status`, which
   since L1 is the node layer, not the shared Tor instance; the persona
   speaks through its alarm board, not through announcements. If that holds
   up, the cap moves to the node layer in a later PR. Not in L1, whose
   trace keeps the cap where it was.
2. **How the instance's reports reach its host once the driver is lifted:
   answered** (L2's first commit; Rick, 2026-12-04, §0.3 item 7). Through a
   second trait, not a seventh `InstanceHost` method:

   ```rust
   pub trait Beside: Send + 'static {
       fn report(&mut self, report: Report);
       fn published(&mut self, mark: RouteMark, onion: &ServiceId);
   }
   pub struct Alone;                  // its bodies are empty
   ```

   - **Why not a seventh method.** L1's reports (`Checked`, `Alive`,
     `Running`, `Woke`, `Standing`, `Unreachable`, §3.3) gate the
     onion-path reading and the quiet line, facts only a node keeps. A
     persona's body for that method could only be empty, and a method only
     the daemon can fill makes the trait wrong (ruling 8).
   - **Who fills it.** The daemon's node layer implements `Beside`. A
     persona starts its instance with `Alone`. Whether anything keeps facts
     beside the instance is chosen by type in `Start<H, B>`, never by an
     `Option` in the driver.
   - **One sequence.** The driver calls both traits from its one loop, in
     the order the core produced them. The daemon's `report` body and its
     `say` bodies for the posture and progress lines post to the node
     layer's one inbox, so the node layer hears reports and lines in L1's
     order: `Report::Running` before the `route_up` that follows it. The
     moved loop tests and L1's action trace hold this unchanged.
   - **`TSR-W3`** implements `InstanceHost` and passes `Alone`, editing no
     signature L2 lands (rule 126 A1). `Beside` reverts with the host trait
     (ruling 8).
   - **`published`** (§0.3 item 9) is the onion-address line's and
     `note_own_onion`'s path, on every successful publish.
3. **A wake leaves the verdict and its windows on awake time** (found
   building L2, 2026-12-04). Not in L2, whose trace is pinned: one small
   core PR after L2, pending Rick's ruling. The core restarts its windows
   and reports `Woke` (`core/resume.rs`), but leaves the published
   `Inbound` alone, and the engine clock leaves the sleep out. A pre-sleep
   `Reachable { evidence_at }` therefore reads as fresh after the wake,
   until the next probe. Under `Alone` a persona never hears `Woke`, and
   the daemon's RPC answer is stale in the same way. The PR's shape, as
   proposed (Rick, 2026-12-05):
   - **Evidence age counts sleep:** a boot-time clock on each OS. Timers
     stay on the engine clock.
   - **A wake pulls the next check forward** to the wake plus
     `Policy::probe_after_min`. `probe_resumed` (`core/probe.rs:398–399`)
     only ever moves a scheduled probe later.
   - **The descriptor's lifetime stands for the directories' wall-clock
     expiry.** The overdue check (§4.5 of `TOR_SUPERVISOR.md`, "Overdue")
     fires when no round has begun within `Policy::descriptor_lifetime`
     (3 h, Tor's `HS_DESC_DEFAULT_LIFETIME`) of the last round's first
     upload: the moment the directories start to drop that upload, on their
     own clocks, which run through the sleep. The count is on awake time,
     and `probe_resumed` restarts it from the wake (`core/probe.rs:413`). A
     sleep therefore moves the check later by the sleep and by the awake
     time already counted before it. After a 3 h sleep the directories may
     already have dropped the descriptor, and if Tor starts no round, the
     republish waits another 3 h. Tor's own upload schedule is on the wall
     clock (`hs_service.c:3321`), so it usually starts a round soon after a
     wake, which moves the anchor itself. The overdue check is the backstop
     for when it does not. The awake-time count follows the windows rule
     (§5 of `TOR_SUPERVISOR.md`, "Resumed from suspend"), which is right
     for a wait of the supervisor's own and not for a lifetime the
     directories keep. **Ruled (Rick, 2026-12-05):** the lifetime counts on
     the boot-time clock, a wake leaves its anchor where it is, and a floor
     after the wake lets Tor's own post-wake upload go first.
   - **The floor is measured on the floor device** (rule 176): the time
     from a wake to Tor's first upload round, after a short sleep and
     after one longer than 3 h (a stale consensus, new introduction
     points). The floor is twice the worst measured time, recorded in the
     measurement ledger. A floor that is too short costs only a duplicate
     round, which the tracker's drop of the first-seen descriptor already
     handles. One that is too long matters only when Tor uploads nothing.
   - **Every timestamp `probe_resumed` resets is checked by what it stands
     for** (`core/probe.rs:405–420`), in the same PR. A round's
     `started_at` is the round's own wait, so restarting it at a wake is
     right. A round's `first_at` is when the directories received an
     upload: if the lifetime or the descriptor drop counts from it, it
     must not move at a wake either. As of L2 it is read only for
     `Policy::round_wait` (`core/probe.rs` `round_due` and
     `on_round_deadline`). The lifetime has its own anchor, and the drop
     goes by order of first sight, not by time. The PR records its
     reading of each reset.
   - **Built.** The process clock reads the machine's sleep total beside
     its awake tick (`Clock::asleep`, `P2P_TIMING_ENGINE.md` §8); the
     driver stores it (`Core::hear_asleep`) before the pass answers, and a
     move past 10 s is a wake. The
     core keeps the evidence and the lifetime's anchor with the sleep
     total at each (`core/resume.rs`, `Marked`); a probe's take brings
     the total read at the take, since its fold can follow a sleep the
     take was before (`Input::ProbeArrived`). `probe_resumed`
     carries the table of what each moment stands for. The floor's
     measurement is `TSR-M17`, owed (`TOR_SUPERVISOR.md` §10).
