# The managed Tor supervisor — the link under the Tor connector

**Status: RULED 2026-10-15 — ratified as a whole by Rick. Increments 1, 2, 3
and 3b of §12 are implemented. Increment 1 is the link the dialer reads
(#1092). Increment 2 is the control client's groundwork (#1091). Increment 3
is the supervisor: sans-IO core, timing-engine driver, respawn, and the
managed route published only from `Running`. `TSR-M2` is recorded
(2026-10-22, the floor device); the driver's base stays 1 s and its cap
stays 60 s. `TSR-M8` is recorded (Windows and macOS, §10): only Windows
counts a sleep in `Instant`. The process clock does not read `Instant`
there (`P2P_TIMING_ENGINE.md` §8), and the supervisor counts awake time
on every platform (§5, "Resumed from suspend").
Increment 3b is the public directory cache (`TSR-Q8`). Increment 4 is the
probe of this node's own onion and the link's inbound facet (#1220).
Increment 5's route publishing is absorbed into increment 3 (2026-10-22).
Increment 6 is not.** The C++ managed-Tor path and the
`shekyl_daemon_tor_*` exports are deleted (§9; Rick, 2026-10-17). Increment 6
is the supervisor's acceptance, and it remains open. Every question is ruled:
`TSR-Q1` to `TSR-Q4`
and `TSR-Q6` on 2026-10-14, `TSR-Q5` and `TSR-Q7` on 2026-10-15, `TSR-Q8` and
`TSR-Q9` on 2026-10-19. The brief was the
daemon-configuration lane's, carrying Rick's rulings of 2026-10-14; those and
the rulings on this round's questions are §1. Implementation follows §12's
increments, after §10's pre-flight measurements and the prerequisites
`TSR-F12` (DC-F12) and `TSR-F17` (#1083).
Identifier families (registered at birth, rule 194): `TSR-F1…TSR-FN` findings,
`TSR-Q1…TSR-QN` questions, `TSR-M1…TSR-MN` the measurements that set every
bound. Rule 126 is cited: the round changes a process lifecycle every connector
depends on, an FFI boundary, and the threat posture of the node's Tor identity.

**Read at:** `shekyl-core` `dev` `bd444b715`, the merge of PR-3 (#1056),
which carries the dialer this design binds to. Every code anchor is rooted
(`rust/…`, `src/…`) and current at ratification. An anchor into #1066, still
open, names the PR beside the path. Tor's control specification is the torspec book's *Commands* and
*Replies* chapters, cited by section name.

This round amends, and restates none of (each amended at ratification,
2026-10-15):
[`P2P_2_ENDPOINT_ROUND.md`](P2P_2_ENDPOINT_ROUND.md) PWD-E7's seam rows
"Restart" and "tor control unavailable" (`:605-606`);
[`TOR_BUNDLE_DISTRIBUTION.md`](TOR_BUNDLE_DISTRIBUTION.md) `TB-3`; PWD-E7's
*Tor is the onion key's only holder* (`DiscardPK` custody), which `TSR-Q1`
reverses for the life of a boot; and the no-respawn disposition in `rust/shekyl-tor-control-daemon/src/lib.rs`, lines 40 to 46 at `c3482bcf73`.

---

## 0. What "integrated" means here

The managed Tor is not a service beside the P2P stack. It is the **link**
under one connector. The connector system already has every seam a supervisor
needs, so the supervisor adds no path around it:

| The supervisor needs to… | The seam that already exists (PR-3, #1056) | What changes |
| --- | --- | --- |
| tell dials where to go | `Connectors::dial_tor` reads the Tor link's route at each dial (`TSR-F1`, `rust/shekyl-p2p/src/dial.rs:173-176`) | the supervisor becomes the link's publisher |
| stop the dialer drawing while Tor is down | `Dialer::choose` plans, then draws (`rust/shekyl-dialer/src/owner/mod.rs:574-601`, the draw at `:685-686`) | the plan reads the connector's link before it draws; the owner loop parks on the link |
| learn whether outbound works | every dial ends in a `CloseCause` that keeps the SOCKS reply (`CloseCause::proxy_refused`, `rust/shekyl-transport-layer/src/cause.rs:133-151`) | each outcome is also evidence to the supervisor; no separate client probe |
| prove the onion is reachable end to end | the self-connection nonce: an inbound handshake carrying a nonce this node put in flight on this zone is recognised and dropped (`NonceTake::SelfConnection`, `inbound_request` in `rust/shekyl-p2p-session/src/session/mod.rs`) | a probe nonce kind; the probe is a dialer dial of our own onion |
| tell peers our address | `Dialer::set_own_addresses` (`rust/shekyl-dialer/src/owner/mod.rs:237`) → the partition's own member of the disclosure sample (`rust/shekyl-peerlist/src/partition.rs:521-535`) | called once per boot: the onion does not change at a respawn (`TSR-Q1`) |
| keep inbound working across a respawn | the forward listener is bound by the network on loopback, not by Tor (`Network::bind_tor`, `rust/shekyl-p2p/src/network.rs:421-423`) | nothing: a republished onion targets the same port |

The relay is deliberately absent from that table; see `TSR-F9`.

## 1. Rulings this round is built on (Rick, 2026-10-14)

| Ruling | Content |
| --- | --- |
| Supervisor | One Rust owner holds the managed Tor's state; its inputs are the child, Tor's status and descriptor events, and an end-to-end probe of our own onion; *usable* is defined by the probe; every other component reads this owner and none reads Tor state on its own |
| Start is iteration one | No separate bootstrap-failure path; capped backoff from the first launch; never gives up. While Tor is down, a Tor-only node and a node with clearnet on behave as the posture table (`TSR-Q10`, `TSR-Q11`) |
| Respawn (as amended by `TSR-Q1` and `TSR-Q3`) | On a process fault (§4.4): reap; the `DataDirectory` and the onion are kept; republish the same onion; the connector parks and resumes on the new route; each death and recovery announced; a crash loop reaches the cap loudly. Backoff with resume for an operator's Tor |
| Teardown (as amended by `TSR-Q1`) | One routine for stop and respawn: close the owning control connection, wait within `SHUTDOWN_GRACE` (5 s), kill and reap. `SIGTERM` and `DEL_ONION` dropped. The directory's disposition follows why it ran: at boot end it is tombstone-renamed **after** the reap, deleted off the runtime under a bound, and swept at the next start; at a respawn it is kept |
| Launch (as amended by `TSR-Q7`) | Tor starts with `__OwningControllerFD`: an inherited socket that is already an authenticated, owning control connection (§4.7) |
| Disk | `AvoidDiskWrites 1` on every platform; no memory-backed `DataDirectory` |
| Requirements | The brief's items 3 to 7 (operator-fixable states, one log stream, suspend and resume, floor-device bounds, Windows first-class) are requirements of this round |
| Acceptance | §7's matrix on Linux, Windows and macOS, then a seven-day soak on each, a Pi 4 as the Linux host. Nothing is called "24/7" before that |
| `TSR-Q1`: a respawn is a repair | The `DataDirectory` is kept across respawns within a boot, so guards and the consensus cache survive. The daemon holds the hs-id seed for the boot in secure memory (rules 35, 36) and republishes the **same** onion; `ADD_ONION` still sends `Flags=DiscardPK`, since Tor need not hand back a key we hold. After a run of consecutive launch failures on a kept directory, the next launch uses a fresh one; the run length is set from `TSR-M2`'s failure distribution, not chosen |
| `TSR-Q2`: guards are per boot for a per-boot onion, and persist with a persistent one (amended by Rick, 2026-11-21) | A per-boot onion's guards do not persist across boots; the public directory cache does (`TSR-Q8`). Persisting them gains no reduction in expected exposure: a hostile guard exposes *f*·*B* boots in expectation either way, and persistence changes only the spread; the harm is per boot. It costs a guard file on disk and lets one hostile guard link every boot's onion. The one real re-roll attack, forcing respawns, is closed by `TSR-Q1`. A persistent onion (`TSR-Q15`) keeps its guards: both reasons fail for it. The harm is no longer per boot, since one hostile guard draw exposes a long-lived service's location for good and fresh guards at every boot draw again each time; and a kept guard links nothing the onion does not already link |
| `TSR-Q3`: remedy by cause | §4.4, with the SOCKS reply classification of §4.2: only a process fault respawns |
| `TSR-Q4`: Tor status in RPC | The `health` grant (`RPC_CHANNEL.md` §6.1, in the `view` preset) carries one boolean, as `has_peers` does: an outbound session hides this node's address now, the class part of the relay's hop-0 verdict. The pin part, whether this node's own transaction leaves now, is `OwnTx`'s under the `status` grant: it moves when the node's own-edge peers disconnect, which a `health` caller must not be able to watch (`GS-Q3`, review 2026-10-23). State, cause, since and the respawn count are `status` fields; `TSR-Q12` (2026-10-20) lists every one, and the RW round names them. Tor's state and timing stay off `health` (§8, "Link the RPC endpoint to the onion") |
| `TSR-Q5`: one probe per descriptor upload round (2026-10-15) | The `HS_DESC UPLOADED` events of one upload round are coalesced into one trigger, and after a jittered delay the probe runs once (§4.5). Each of the service's two descriptors has its own rounds, and the probe goes out, and its check's list is drawn, once every open round is `round_wait` old (Rick, 2026-11-15). Outside a round, a republish when no round has begun within the descriptor's lifetime, and one probe after a clock jump while Running; each probe also asks the round's directories (Rick, 2026-10-31, §4.5 "Overdue", "The directory check") |
| `TSR-Q7`: `__OwningControllerFD` on every platform (2026-10-15) | The launch hands Tor one end of a connected socket pair as its owning control connection; no control port, port file, cookie, `TAKEOWNERSHIP` or `RESETCONF` (§4.7) |
| `TSR-Q8`: the public directory cache persists across boots (Rick, 2026-10-19) | The daemon keeps Tor's public directory cache across boots; for a per-boot onion, guards, keys and the onion stay per boot (a persistent onion keeps its key and its guards, `TSR-Q15`). A daemon-owned cache directory (mode 0700) holds `cached-microdesc-consensus`, `cached-microdescs`, `cached-microdescs.new` and `cached-certs`. At launch, only those exact names are copied into the fresh per-boot `DataDirectory`, each a regular file, never reached through a symlink, and under a size limit. At a clean stop the same names are copied back; after a crash the previous cache stays as it was. `state`, keys, `lock` and every other file are never kept in the cache, and Tor is never pointed at the cache directory itself; a persistent onion's `state` is kept apart, in a directory of that onion's own (`TSR-Q15`). The per-boot rule becomes: for a per-boot onion, nothing identity-bearing (guards, keys, the onion) joins one boot to the next. Why: a node that bootstraps cold at every boot looks to its directory guard like a new install each time, and with a cache it looks like every other Tor client; each restart stops loading the fallback mirrors and directory authorities; and the cold-bootstrap tail, which is directory fetching (§10, `TSR-M1`), goes. What a consensus-diff request reveals, roughly how long the node was offline, adds little to a directory guard that already sees the node's address. Tor verifies the whole cache itself, so a bad cache costs one cold boot and cannot steer path selection. `tor-pin-verify`'s live tests start from a seeded cache, and one cold-start test remains. The step-8 removal (§12, increment 3) stands: a first install, and a boot after a long time offline, are still cold |
| `TSR-Q9`: the managed Tor looks like every other Tor client (Rick, 2026-10-19) | Every choice the supervisor makes about Tor's behaviour is tested against this, increment 3's included. It bears on `TSR-M6`'s open question, how to keep a crash before Tor's first `state` write from re-picking guards. Of the two answers, `AvoidDiskWrites 0` until that first write is the more ordinary behaviour, because a stock client writes its `state` promptly, and Rick expects it to be chosen. The other, counting respawns before that write, changes nothing Tor does. Increment 3 settles it with evidence, including whether switching `AvoidDiskWrites` on the owning connection after the first write is reliable |
| `TSR-Q10`: a managed Tor that is absent or fails is announced, never refused (Rick, 2026-10-19) | The daemon starts. A pin failure does not execute the binary (`TSR-F6`). What the node does, which `OwnTx` applies, and which `ManagedTorFix` values the message offers, is the posture table in this section. Health is false meanwhile (`TSR-Q4`). A failed start is a Process cause (§4.4), not this row. TB-2 matches this row |
| `TSR-Q11`: no automatic fallback (Rick, 2026-10-20) | A fallback that gives up privacy happens only by the operator's own act: whoever can block or break the node's Tor would otherwise choose its transport. The `Clearnet::Off` row of the posture table is that rule. `ClearnetOn` and `ClearnetOnly` are the operator's act, and the node does not apply them |
| `TSR-Q12`: the operator sees the reason through RPC (Rick, 2026-10-20) | The `status` grant (`RPC_CHANNEL.md` §6.1; outside the `view` preset, so the node's own CLI and GUI) carries: the posture, which is the `tor` and `clearnet` settings; the Tor state, as §4.3's projection (Restarting, Restarting (held), Bootstrapping, Usable, Degraded); the cause, as a typed §5 value, and that cause's detail, not English text; since when, and the respawn count; whether the node is syncing, and over what; `OwnTx`, from the posture table; and the fixes that apply, as `ManagedTorFix` values from the posture table. Cause advice and those fixes are typed values, never sentences: clock, directory, file-limit and upgrade advice are the cause's detail, not `ManagedTorFix` variants. The `health` grant keeps `TSR-Q4`'s one boolean: Tor's state and timing would let an outsider tie the RPC endpoint to the onion's lifetime (§8). One rendering: a single Rust function in a shared crate turns the typed values into words, under rule 81; `shekyl-cli` uses it, the GUI uses it or its exact strings, and the daemon's posture log line renders from it, so the log and both clients say the same thing. The wallet's send flow reads `OwnTx` from Status before broadcasting, as the posture table defines. Health is not that signal. Who builds what: increment 3 exposes all of it as one typed read and renders the posture line from the same values (§12); the RW round ([`RPC_WIRE.md`](RPC_WIRE.md)) names the Status and Health fields. The GUI's daemon, running as the same user, is RT-15's owner case, and no leg carries that grant yet: `RPC_CHANNEL.md` RT-15's owner-only socket or pipe is RT-W10's to build and is not authorized (§13), so the sidecar reaches Status over the owning connection the GUI launches it with (`GS-Q1`, Rick 2026-10-22; core increment `GS-C3`, the GUI sync lane), and RT-W10's leg follows for every other same-user client. A GUI pointed at a service-mode daemon, another user's or another machine's goes over the channel and sees Status only if its enrollment grants it; the plaintext loopback listener carries only the `view` preset, which has no Status; `shekyl-cli` and `shekyl-gui-wallet` display it, the GUI's item tracked in that repository |
| `TSR-Q13`: polling, and typed values on the wire (Rick, 2026-10-20) | Clients read Status on their normal refresh: state changes are rare and already announced in the log. Pushed events wait until the RW round has a subscription mechanism. The wire carries typed causes, their detail, `OwnTx`, and `ManagedTorFix` values, never sentences: sentences would be reworded differently by each client and could not be translated, while typed values keep the meaning fixed and leave the words to the one renderer (`TSR-Q12`) |
| `TSR-Q14`: Tor does Tor (Rick, 2026-10-25) | The managed Tor's own judgment governs everything Tor already does: circuits, path selection, guard and network liveness, retries. The supervisor reads Tor's statements and reports them; it never infers a Tor-domain verdict from its own traffic. Our evidence covers only what Tor cannot see: our process, our control connection, and our own onion's reachability. Consistent with it: the liveness sample (a wedged process is ours), backoff and respawn (ours), and `SocksTimeout`, `ExtendedErrors` and `IsolateSOCKSAuth` (configuring Tor, not replacing it). Withdrawn under it: an External verdict from this node's dial replies, and counting `CIRC`/`ORCONN` events. The probe (§4.5) answers one question, whether the node is reachable at its own onion, and grows into no circuit-health monitor. **Restated 2026-11-15 (Rick):** the probe is not a monitor of each circuit; when asked, the manager is the best-placed component to say whether the onion path works, and it answers (§4.5a). The dialer asks it through the Tor connector and no longer infers that from its own traffic; no Tor-domain verdict is inferred from this node's traffic |
| `TSR-Q15`: a persistent onion, the operator's key (Rick, 2026-11-21) | A managed Tor may publish the operator's onion at every boot: `tor-onion-key-file` names Tor's own `hs_ed25519_secret_key`, as a seed node's compiled onion needs, so the Tor that serves it is the one the daemon supervises rather than one run beside it. The walk loads the key once, opened and judged before any byte is copied (on Unix the open handle is judged first, and only this account and the superuser may reach it, so a systemd credential qualifies; on Windows the open handle is judged too: the open shares reading only, so the name cannot be renamed, replaced or written while it is held, a reparse point at the name is refused, a directory is refused, and the handle's own descriptor is judged in one read (owner, access list, and no-read-up label together)) and parsed where onion secrets live, and the start hands that identity to Tor; a key named and not usable refuses the start, never a fallback to a new onion. Its guards persist (`TSR-Q2`): Tor's `state` file, copied into a fresh directory at launch and back after a clean stop of a Tor that bootstrapped, in `tor-guard-state-<service id>` beside the directory cache, so a key changed or removed never starts with another onion's guards. Stock Tor keeps its second-layer guards in memory only, so the daemon pins and keeps them with the guard manager the wallet's Tor uses (`TSR-W1`): its state file is in the same directory, and the onion is not published on a Tor until its guards are pinned there (§4.4, guard pinning). With them kept, a persistent onion suits an operator with clearnet off as well. A second Tor on the same key is named, never raced: §4.5, "Another publisher". Moving a host from a Tor run beside the daemon to this stops that Tor first, or the host is its own second publisher |
| `TSR-Q6`: the private-network cases | Best effort, not a gate. The private network is chutney or a hand-built `TestingTorNetwork` from the pinned bundle, at the implementer's choice; it runs §7's two cases if it can be made to work, is never a latency source, and its absence blocks nothing |

### Posture while the managed Tor is down — RULED 2026-10-20 (`TSR-Q10`, `TSR-Q11`)

The daemon starts. Two facts stay separate. A pin failure does not execute
the binary: discovery found nothing, or the pin gate refused the spawn, and
no spawn is attempted (`TSR-F6`, §4.4 Install). A start that fails after a
good pin is a Process cause (§4.4). It is announced the same way, and it is
not an install cause.

What the node does is fixed by the connector settings. The message offers
`ManagedTorFix` values. Increment 3 defines that enum next to the typed
Status read (§12). Each variant names a `Tor` or `Clearnet` setting from
`shekyl-daemon-config`; the enum is not a config key and not a second way
to set those types. The wire carries the variant. One renderer turns it
into words (`TSR-Q13`).

| `ManagedTorFix` | The settings it names |
| --- | --- |
| `RestoreManaged` | Stay `Tor::Managed`. Restore the pinned bundle, or set `tor-file` to a bundle that passes the pin |
| `SystemPackage` | Stay `Tor::Managed` on a target that runs the system's tor (FreeBSD, `TOR_BUNDLE_DISTRIBUTION.md` TB-14). Install or upgrade the system's tor package, or set `tor-file` to a tor that passes its check. Offered in place of `RestoreManaged` there |
| `UpgradeShekyl` | No setting: a release that updates the bundled Tor. Offered only with the version flag, on a pinned target |
| `Operator` | `Tor::Operator`. Bridges are this route, not a managed-Tor option |
| `ClearnetOn` | `Clearnet::On`, and Tor stays `Tor::Managed` |
| `ClearnetOnly` | `Tor::Off` and `Clearnet::On`. Its words name both settings, since `Tor::Off` alone under `Clearnet::Off` is offline, and say that the peers the node connects to will see the person's address and that someone watching their network line may tell when they send (Rick, 2027-01-02) |

`Tor::Off` with `Clearnet::Off` is offline. The message does not offer that pair.

`OwnTx` is what happens to the node's own transactions. Increment 3 defines
that enum next to `ManagedTorFix` and the typed Status read (§12). It
projects the relay's hop-0 verdict for a local origin and the connector
settings (`GS-Q3`, Rick 2026-10-22). Health is that verdict's class part, an
outbound session hides this node's address now; `OwnTx` adds the pin part,
so Health can be true while `OwnTx` is `Held` (`RPC_CHANNEL.md` §6.1). It is
not a config key. The
wire carries the variant (`TSR-Q13`). The send flow reads it from Status.
A caller whose preset has no Status does not receive it, and Health false
is not a hold. `OwnTx::Held` is the transaction. The Tor state Restarting
(held) is the spawn waiting out the cap (§4.3).

| `OwnTx` | When | The send |
| --- | --- | --- |
| `AddressHiding` | `OriginVerdict::Routable`: a local origin leaves on a session that hides this node's address (`GS-Q3`). Health is true (`TSR-Q4`) | Broadcasts over that connector |
| `Held` | The verdict is not `Routable` and Tor is `Tor::Managed` or `Tor::Operator`. Health is false (`Absent`), or true (`Connected`) while the pin is exhausted: the pin stays off `health` (`RPC_CHANNEL.md` §6.1) | Reported held, not sent. Stays off clearnet (`TSR-Q11`) |
| `ClearnetOnly` | `Tor::Off` and `Clearnet::On` | Broadcasts over clearnet. Health stays false |
| `Offline` | `Tor::Off` and `Clearnet::Off` | Not sent |

| Connectors, managed Tor down | What the node does | Fixes offered |
| --- | --- | --- |
| `Clearnet::On` | Syncs over clearnet. `OwnTx` is `Held`. Health is false. Announces once per backoff cap | `RestoreManaged` (`SystemPackage` on a system-tor target), `Operator`, `ClearnetOnly` |
| `Clearnet::Off` | Waits for Tor. Syncs nothing. `OwnTx` is `Held`. Does not set `Clearnet::On`: whoever can block or break the node's Tor would otherwise choose its transport (`TSR-Q11`). Health is false. Announces once per backoff cap | `RestoreManaged` (`SystemPackage` on a system-tor target), `Operator`, `ClearnetOn`, `ClearnetOnly` |

The link being usable is not Health (`GS-Q3`, the GUI sync lane's `GS-F3`):
after a Tor boot the link is usable before any address-hiding peer has
handshaken, and the relay holds a local origin until one has. The relay
publishes `OriginVerdict` after every session change, epoch rebuild and plan,
into the node layer's verdict cell (`SupervisorFeeds::verdict`, the relay's
`VerdictSink`), and the daemon's node layer folds it
(`rust/shekyl-daemon/src/tor/node/mod.rs`; `TOR_SUPERVISOR_LIFT_ROUND.md`
§3.3). Health is `hides_address`, every state but `Absent`. `OwnTx` reads
`Routable`. A loss is said once under the announcement cap. A recovery is
said at once, but only as the pair of a loss the operator saw, or as the
first posture line after a start; a recovery from a loss still held under
the cap says nothing and forgives it, so session churn says nothing (Rick,
2026-11-08). The node layer asks for each as a cadence (`SayAsk::Once`,
`SayAsk::ForgiveElseNow`), and the managed Tor's one cap decides when the
line is said (Rick, 2026-11-29); under `off` or an operator's Tor no
posture line is said. Whether
the node is waiting for Tor is what the link carries (`Status::carriage`):
the core reads it from the phase and the outbound facet, never from the
§4.3 projection, which shows an onion peers cannot reach, or any cause, as
degraded. A cause that is not an outbound one, such as `DangerousVersion`,
leaves a usable link carrying; an outbound cause leaves only the
connections already open; a Tor restarting or bootstrapping a new process
carries nothing. What
the node syncs over (`Syncing`) is the sessions each connector holds, read
live from the session layer (`SupervisorFeeds::sessions`, folded by the node
layer), never the configuration: alpha.11's posture line said "syncing over Tor and
clearnet" on nodes whose clearnet held nothing (finding 9).

Clearnet-only is the operator's `ClearnetOnly` act, never a default
(`TSR-Q11`). The node warns on every boot. TB-1 states the consequence,
including that peers can see the node's address. The send in
that posture is `OwnTx::ClearnetOnly`.

`TSR-F9` and `TSR-F10` propose amending parts of the brief's rulings; each
says which and why.

## 2. What the code does today

| Fact | Anchor |
| --- | --- |
| The supervisor starts with the daemon and step 8 does not wait for Tor. A process fault respawns into the kept data directory; the onion key is held for the boot: a new one, or the operator's (`TSR-Q15`). There is no bootstrap deadline | `rust/shekyl-daemon/src/run.rs` `supervise` (its `tor::begin`); `rust/shekyl-tor-supervisor/src/driver/requests.rs` `Drive::send_launch` (the kept directory); `rust/shekyl-tor-supervisor/src/driver/mod.rs` `ManagedBoot::mint` (the seed, minted once); `rust/shekyl-tor-control-client/src/supervisor/core/mod.rs` `Policy` (no bootstrap deadline among its fields) |
| A managed Tor's death takes that incarnation's route down and the supervisor respawns. A shutdown takes an installed route down and does not announce. An operator's Tor is not watched here | `rust/shekyl-tor-supervisor/src/driver/mod.rs` (the death and the stop reach `InstanceHost::route_down`); `rust/shekyl-daemon/src/tor/host.rs` `NodeHost::route_down` (`Network::publish_tor_down`) |
| The supervisor sends one `SETEVENTS` and reads the parsed events. Bootstrap readiness is still the actor's `GETINFO` poll | `rust/shekyl-tor-control-client/src/control/events.rs` `Command::supervisor_events`; `rust/shekyl-tor-control-client/src/control/actor.rs` `bootstrap_poll_loop` |
| The event sink holds `EVENT_QUEUE_EVENTS` (256); an event past it is dropped and counted, and the read loop never waits (`TSR-F2`) | `rust/shekyl-tor-control-client/src/control/actor.rs` `EVENT_QUEUE_EVENTS`, `EventSink` |
| Death has two signals: a watcher waits on the child beside the control connection's end, and either stops the actor (`TSR-F16`) | `rust/shekyl-tor-control-client/src/control/actor.rs` `watch_child` and the `ChildExited` handler |
| Teardown closes the owning connection, waits 5 s, kills and reaps; then the tombstone (§4.7). `DEL_ONION` goes only to an attached Tor, and no signal is sent. A read-side fault still closes the write half before the wait | `rust/shekyl-tor-control-client/src/control/actor.rs` `ProcessOwnership::teardown_lines`, `end_owning_connection`, `SHUTDOWN_GRACE`, `shut_down`, `kill_and_reap`; `rust/shekyl-tor-supervisor/src/ephemeral/mod.rs` `shutdown` |
| The managed tor inherits its owning control connection (`__OwningControllerFD`); it opens no control port and writes no cookie. The launch surface is a closed, tested option list | `rust/shekyl-tor-control-client/src/control/launch.rs` `managed_tor_command`, `tor_end`, and its test `launch_option_names` |
| `SocksPort` is `auto ExtendedErrors`, so onion failures come back as `0xF0`–`0xF7` | `rust/shekyl-tor-control-client/src/control/actor.rs` `SocksPort` (`Auto` renders `auto ExtendedErrors`) |
| The pin is checked before every spawn, including a respawn, and each launch carries the witness its own check accepted (`TSR-F6`): the driver holds no binary, so it cannot be asked to launch without one. `LaunchDirectory` is the policy; `DirectoryPlan` is that policy read against the directory actually held (Rick, 2026-11-12) | `rust/shekyl-tor-supervisor/src/driver/mod.rs` `Drive::pin`; `rust/shekyl-tor-control-client/src/supervisor/core/mod.rs` `Input::PinAccepted`, `Launch`, `LaunchDirectory`, `DirectoryPlan`, `Action::Spawn` |
| A persistent onion's second-layer guards are pinned on each Tor before its onion is published, by the guard manager the wallet's Tor also uses; the manager goes with the pin request and comes home with its answer, and a publish goes only through the pin confirmed on that Tor (`TSR-W1`) | `rust/shekyl-tor-control-client/src/vanguard_rotation.rs` `VanguardManager`; `rust/shekyl-tor-control-client/src/supervisor/core/guards.rs` `guards_allow_publish`; `rust/shekyl-tor-supervisor/src/driver/guards.rs` `send_pin`, `guards_answered`; `rust/shekyl-tor-supervisor/src/ephemeral/asker.rs` `ControlAsker::pinned` |
| The persona's Tor is an instance of this supervisor (`TSR-W3`): the pin is re-verified at every spawn, it never gives up, and the SOCKS route is handed to its host as data, read at use time | `rust/shekyl-p-host/src/tor/mod.rs`, `PersonaHost::route_up` and `probe_route` |
| The dialer checks the connector's readiness before it draws (`TSR-F1`); a failed dial is the judge's to decide, and leaves the lists only on proof of misbehaviour (`Verdict::Drop`), otherwise it is counted or excused | `rust/shekyl-dialer/src/owner/mod.rs` `Dialer::choose` (`readiness` first); `rust/shekyl-peerlist/src/peerlist.rs` `Peerlist::apply` (`DialOutcome::DialFailed`) |
| The Tor owner loop wakes every 0.5–1.5 s | `rust/shekyl-transport-layer/src/profile.rs` `WAKE`, drawn by `rust/shekyl-dialer/src/pace.rs` `next_wake_nanos` |
| Our onion reaches peers only as one uniform member of the disclosure sample; the sample is fixed for its window | `src/p2p/net_node.inl` lines 1896 to 1904 (at `d26148535e`); `rust/shekyl-peerlist/src/partition/disclose.rs` `disclosure_population` (F1, Rick 2026-10-09) |
| `daemon_status` (4.2): `hiding` is Health's and told to every caller; the Tor status is a part shown to Status, asked of the supervisor only for a caller shown it, in `shekyl-tor-status`'s shape | `rust/shekyl-daemon-rpc/src/tor_facts.rs` `TorFacts`, `read`; `rust/shekyl-daemon/src/tor/mod.rs` `TorAsks`; `rust/shekyl-rpc-types/src/wire/daemon.rs` `DaemonStatus` |

## 3. Findings

Severity-ordered. Each names who owns the fix.

**TSR-F1 (high; P2P lane). A down link erodes the gray list at the wake
rate.** `choose` draws before `attempt` checks for a tip, a network id or a
proxy. Every such attempt is `DialFailed(LocalClose)`, and the ruled list
transition drops the drawn address. Two live cases on `dev`: (i) every
connector, at every start, until the core publishes a tip; (ii) the Tor
connector after the managed Tor dies, because the proxy stays installed at a
dead port and the loop keeps drawing, about one gray onion per second for the
rest of the boot, including every address the address file restored. The
supervisor makes case (ii) routine, so it is closed first. **Proposed fix,
without touching the list rule:** the preconditions are part of the plan. No
draw happens unless the connector's link is usable and the tip and network id
are known; while the link is down the owner loop waits on the link's change,
not on a timer. A local failure that races the link's fall cools one address
for one rung per incident: a `DialFailed` whose cause proves no misbehaviour
cools its address on gray, and only proof drops it (the gray lifecycle, Rick,
2026-10-24; the dialer brief, "The fill"). *Records-was (Rick, 2026-10-16,
#1092): the drop stayed, costing one draw per incident; implication decided the
failed-address memory, not list membership, and on clearnet nothing implicated,
so the drop was what cleared dead hosts.*

**TSR-F2 (high; Tor lane). Subscribing to events makes the sink a memory
channel an outsider can fill.** `EventSink` wraps an unbounded `mpsc`. Once
`NOTICE`/`WARN` and status events flow, a burst of Tor warnings grows the
daemon's heap without bound, and anyone who can make Tor log can cause the
burst, including a peer misbehaving at our onion. The sink becomes bounded with
counted drops, and the count is itself reported, matching #1069 (every sink is
queued, and a log call never blocks).

**TSR-F3 (medium; brief correction). The event inputs are misfiled and
incomplete.** In the control specification's Status events, `CLOCK_SKEW`,
`DANGEROUS_VERSION`, `CLOCK_JUMPED`, `DIR_ALL_UNREACHABLE` and
`TOO_MANY_CONNECTIONS` are `STATUS_GENERAL`, not `STATUS_CLIENT`.
`CIRCUIT_ESTABLISHED` fires only when Tor "changed its mind", and
`CIRCUIT_NOT_ESTABLISHED` implements only `REASON=CLOCK_JUMPED`, so "no
circuit" cannot be read from `STATUS_CLIENT`. Missing from the brief and
needed: `NETWORK_LIVENESS UP|DOWN` and the `BOOTSTRAP` problem form (`WARNING=`,
`REASON=`, `COUNT=`, `RECOMMENDATION=`), which is where "outbound blocked"
appears. Consequence: *usable* rests on dial evidence (§4.5), and events name
causes.

**TSR-F4 (medium; brief correction). "DNS failure" is not a state of this
Tor.** An onion-only client resolves no names, and bootstrap dials directory
authorities and fallbacks by address; IG-Q6 already removed hostnames from peer
endpoints. The operator-facing cases are "outbound to Tor is blocked"
(`BOOTSTRAP` warn with a connection `REASON`, `NETWORK_LIVENESS DOWN`) and "no
directory is reachable" (`DIR_ALL_UNREACHABLE`).

**TSR-F5 (medium; brief correction). A wall-clock jump is the wrong suspend
detector.** It also fires on NTP steps and manual changes, and misses a suspend
on a correct clock. For the managed posture Tor says so itself: `CLOCK_JUMPED
TIME=` is emitted when Tor "spent enough time without CPU cycles that it has
closed all its circuits". The timing engine's clock does not advance across a
suspend on Linux or macOS, nor across S3 sleep or hibernation on Windows
(`MonotonicClock` in `P2P_TIMING_ENGINE.md` §8). On Windows it reads the
unbiased interrupt time, because `Instant` counts through every sleep
(`TSR-M8`). Modern Standby, the only sleep most current Windows laptops
offer, is S0: that count leaves out most of its time in DRIPS, the deep
idle, and counts its active time (`TSR-M8`). A standby whose active time
passes the resume check's 10 s is found by it (§5, "Resumed from suspend");
one spent almost all in DRIPS is not, the way a Linux suspend is not. For the operator posture
(no control port), compare a suspend-inclusive clock with the monotonic one; a
growing difference is suspended time.

**TSR-F6 (medium; Tor lane). A respawn through a held witness re-runs a binary
verified hours earlier.** The wallet closed this gap (`service.rs:17-22`): the
daemon re-runs discovery and the pin gate at every spawn. A failed pin at
respawn does not spawn that binary, and the daemon still starts (the posture
table, `TSR-Q10`): the state is `InstallDefect`, retry at the cap.

**TSR-F7 (medium; brief correction). A fixed bootstrap deadline plus a fresh
directory can never converge on a slow link.** If bootstrap needs longer than
the deadline, each respawn discards the partial consensus and starts again.
Bootstrap is never killed: neither on elapsed time nor on stalled progress
(Rick, 2026-10-19, §4.4). In the pre-flight every stalled bootstrap ended on
its own, none reaching the harness's 600 s limit (§10, `TSR-M1`). The kept directory
(`TSR-Q1`) and the public directory cache (`TSR-Q8`) remove most of the rest. PR-3's cold-first-contact run A (fresh data
directory per sample, pinned 15.0.24 bundle, the measurement host) had 5 of 100
managed Tors not bootstrapped within 120 s, with nothing in the log
(`docs/benchmarks/p2p_tor_gap_cold_20261014.md`; `docs/FOLLOWUPS.md`, the
row "A managed Tor that does not bootstrap leaves the node silent").

**TSR-F8 (low; config lane). `SHEKYL_TOR_BINARY` is an environment input**
(`rust/shekyl-tor-control-client/src/binary.rs:491`); IG-13 allows no
environment input. It becomes a config key or goes.

**TSR-F9 (design; amends the ruling's "hop-0 subscribes"). The relay does not
subscribe to the supervisor.** Hop 0 draws from sessions whose connector
declares `address_hidden_from_peer` (ruled 2026-10-01; stem candidates come
from the session registry). When Tor is down there are no such sessions and
hop 0 holds; when it returns, sessions return. A second input would be a second
source for one fact, and the two disagree in the window where the link is
usable but no session exists yet. The supervisor's job toward the relay is to
*explain* a hold (posture line, RPC), not to gate it. One consequence moves
from open review point to required: a dead own-edge is replaced by a fresh draw
when a hidden-address session exists again (review of `0fe22d39f`, "relay:
draw the own-edge from the hidden-address pool").

**TSR-F10 (design; amends the ruling's "resumes on the new SOCKS address").
The dialer never sees a SOCKS address.** The dialer is policy; it reads one
fact, whether this connector can dial now. The route is the connector's, read
at each dial, as the wallet already does (`service.rs:36-42`: read at use
time, never cached).

**TSR-F11 (medium; Tor lane). Today's only death notice is invisible at the
default log level** (§2). Every state change of §4.3 is an announcement in
IG-14's sense: it reaches the log and standard error whatever the level. A
state change is said when it happens; the once-per-cap limit (§4.4) applies
only to repeats of the same cause.

**TSR-F12 (high; daemon-configuration lane, a prerequisite). The daemon cannot
reap its own children while `tools::spawn` ignores `SIGCHLD`.**
`signal(SIGCHLD, SIG_IGN)` makes the kernel reap every child, the managed Tor
included: tokio's wait fails with `ECHILD` on Linux and never completes on
macOS and FreeBSD. Respawn needs the reap. DC-F12's fix ("the Rust runner reaps
its own children and never changes a signal disposition") lands first
(`docs/design/DAEMON_CONFIG_CUTOVER.md` line 800 (#1066)).

**TSR-F13 (medium; daemon-configuration and P2P lanes). The stop is slow, and
the dialer outlives Tor.** PR-3's rerun measured the managed Tor's teardown at
p50 0.1 s, p90 20.5 s, max 54.9 s over 99 stops; `REAP_TIMEOUT` (15 s) bounds
the graceful stop and reap, and nothing bounds `kill()` or the wipe. The dialer
is stopped after that teardown and redials through the dying proxy (up to 56
`LocalClose` dials in one stop) (`docs/FOLLOWUPS.md`, the row "A daemon stop is
slow, partly unbounded, and silent while it waits"). The
ruled teardown (§4.7) takes the wipe off the stop path; the dialer stops before
the Tor teardown. The brief's "stopped in step 9 in parallel with the core
stop" holds only after the dialer stop; #1066's step 9 is sequential today.
The Tor side is built: the wipe is off the stop path (§4.7,
`TOMBSTONE_DELETE_BOUND`). The dialer's order stays with the
daemon-configuration and P2P lanes.

**TSR-F14 (low; Tor lane). The start sweep removes directories only.**
`data_dir.rs` matches the `ephemeral-tor-` prefix and removes with
`remove_dir_all`, which leaves a plain file. The kept log (§4.10) and anything
else the routine leaves beside the directory are named under that prefix, and
the sweep removes files as well as directories. **Built:** the sweep removes
every entry under the prefix, a symlink as a link (§8).

**TSR-F15 (medium; TB lane). macOS has a managed Tor; §7's macOS cases are
the supervisor's acceptance tests there.** Both macOS rows are pinned
(TB-11, Rick 2026-10-23), at 16.0.4 since 2026-12-15, with the Developer
ID-signed `tor` and
`libevent` as what ships (`TOR_BUNDLE_DISTRIBUTION.md` §4). TB-11's launch
test on both platforms is `tor-pin-verify`: its Windows entry and its two
macOS entries, which run the live tests on the exact signed bytes. §7's
Windows and macOS cases are the supervisor's acceptance tests, not the pin's
gate.
**Runs 2026-11-08 and 2026-11-09** (§7, Windows and macOS; macOS's cases
that need `sudo` on 2026-11-09): every case each host could stage passes,
with two findings: `TSR-F18` (macOS, fixed by #1310) and the repeated clock
line (Windows and macOS, fixed: §4.4, §5 "Clock skew"). The cases neither host
could stage are named in §7.
Windows run of 2026-10-15 (the Windows development host): the pinned
`tor.exe` imports 21 libraries, all the operating system's (8 System32
libraries and 13 UCRT apisets), with no delay-loads; the pin's `imports`
list is that set, re-derived from the 15.0.25 `tor.exe` and again, unchanged,
from the 16.0.1 and 16.0.4 ones.

**TSR-F16 (medium; Tor lane). A leaked copy of Tor's socket end hides Tor's
death.** Measured on Windows (case C6b, 2026-10-15): with the handle leaked
into a concurrent child, killing Tor left our read on the owning socket blocked
for 30.3 s, until that child exited. EOF on the owning socket is therefore
never the sole death signal: the supervisor also waits on Tor's process (the
reap on Unix, the process handle on Windows). That is §4.2's "child exited"
input, which §2 records as missing today. Both inputs stay, and either one is
a process fault. Tor holds its own end inheritable, so a child Tor spawned (a
pluggable transport) could inherit it; that is moot while bridges are out of
scope (§5), and it reopens with them. Reproduced on Linux (2026-10-15, the
pinned 15.0.24 `linux-x86_64` bundle): Tor's end carries no close-on-exec flag
inside Tor (`fdinfo` flags `04002`); with a copy leaked into a concurrent child
that lived 5 s, the wait on Tor's process returned within 12 ms of the kill and
our read saw EOF only after 5.0 s; a concurrent spawn that was not handed the
socket held neither end, and EOF followed the kill within 7 ms.

**TSR-F17 (high; Tor lane; fixed in its own change).** Two defects in landed
launch code, found by the same Windows run: the default torrc is not
foreclosed, so a `torrc` in Tor's default location is read; and the cleared
environment (TB-7) kills `tor.exe`, which needs `SystemRoot`. Both are fixed by
the launcher fix, a separate change, #1083; this round depends on it.
§4.7's launch passes `--torrc-file` (`-f`'s long form) and `--defaults-torrc`, each naming an
empty file, and on Windows sets `SystemRoot` from the operating system, never
from our environment. **On Linux the default location is world-writable.** The
pinned Linux bundle's compiled-in defaults sit under `/var/tmp/dist/tor/`: with
no `-f`, Tor reads `/var/tmp/dist/tor/etc/tor/torrc` and `torrc-defaults`, and
`/var/tmp` is writable by every local user, so any of them can supply our
Tor's configuration. With `-f` and `--defaults-torrc` foreclosed, Tor still
tries to open `GeoIPFile` and `GeoIPv6File` at their compiled-in defaults,
`/var/tmp/dist/tor/share/tor/geoip` and `geoip6`, and would parse a file
planted there. The launch therefore also passes `GeoIPFile` and `GeoIPv6File`,
each naming the empty file; with them, Tor opens only that file (measured
2026-10-15). This joins the launcher fix's scope.

**TSR-F18 (high; Tor lane; fixed).** On macOS the hardened runtime kills Tor
when it runs a proof-of-work puzzle. Measured 2026-11-08 on the macOS build
host (macOS 27.0.1, arm64; the signed 15.0.26 `tor`; `shekyld` at
`8d78bbacfb`): 61 s after a cold start, the node's first probe of its own onion
made Tor solve a puzzle, and Tor ended with `SIGKILL (Code Signature
Invalid)`, `CODESIGNING` "Invalid Page", in `equix_solver_solve` under
`hs_pow_solve` (shekyl-dev `data/tsr-acceptance/2026-11-08-macos/`). HashX
compiles each puzzle's hash to machine code in a page it maps writable and
then makes executable, without `MAP_JIT`; the hardened runtime forbids
executing that page. A client solves at any nonzero effort, either the
onion's suggested effort or its own after a failed introduction, and a
service under load verifies the same way, so on macOS Tor would end
whenever either happened. The daemon publishes its onion with
proof-of-work on, and the probe dials that onion. Why this probe solved and
later ones did not is not pinned down. Tor's `auto` is no fallback: the compile succeeds and the kill
comes at execution. The launch passes `CompiledProofOfWorkHash 0` on macOS,
Tor's interpreter, about 20 times slower per hash; it covers the wallet's
Tor too, which has the same launch. Rejected: signing with
`com.apple.security.cs.allow-unsigned-executable-memory`, which gives up
most of what the hardened runtime protects (`allow-jit` would not help:
HashX does not use `MAP_JIT`). `tor-pin-verify`'s macOS entries read the
option back from the signed bytes. The missing `MAP_JIT` is upstream's;
whether to report it to the Tor Project is Rick's.

## 4. Design

### 4.1 The link

A connector-generic value in `shekyl-transport-layer`, published by whoever
owns the connector's route and read by everyone else:

```text
Link {
    incarnation: u64,          // bumps on every new route
    route: Option<Route>,      // Tor: the SOCKS address; None while there is none
    outbound: Facet,           // can this node open streams through it
    inbound: InboundFacet,     // can peers reach this node's address through it
}
Facet        = Unknown | Usable { since } | Down { cause, since }
InboundFacet = NotOffered | Publishing | Reachable { evidence_at } | Unreachable { cause, since }
```

Two facets, because they are two facts with two consumers. A Tor-only node
whose onion is unreachable can still originate (hop 0 needs outbound only);
collapsing them into one *usable* would hold transactions that could go.
`NotOffered` covers a posture with no onion (an operator Tor without
`tor-onion`).

One source per fact:

| Fact | Owner | Readers |
| --- | --- | --- |
| route | the supervisor (managed) or configuration (`tor-socks`, operator) | the connector, at each dial |
| outbound facet | the supervisor | the dialer's plan; the posture line; RPC |
| inbound facet | the supervisor | the posture line; RPC |
| own onion | the supervisor | `Dialer::set_own_addresses` (the peerlist's own member) |
| hidden-address sessions | the hub's board | the relay (hop 0) |

The supervisor publishes the inbound facet for the route's incarnation
(`Links::publish_inbound`). It never bumps the incarnation or touches the
outbound facet, and it calls no link watcher: the watchers are the
dialer's, which parks on link changes, and inbound never reaches the
dialer (`TSR-F9`). `Reachable` ends when its Tor leaves Running (a death, a
wedge, a hold, a stop): the onion is `Publishing` from that fold until the
next Tor's own probe arrives, and an `Unreachable` stands until the next Tor
runs. The link does the same when its route goes down
(`Links::publish_down`). A new route keeps whether an onion is offered and drops the
evidence. An operator's Tor reads `NotOffered` until its probe through
`tor-onion` lands (§4.9).

Clearnet's link is constant (`route = direct`; both facets follow the
transport layer). A proxied clearnet connector (`clearnet-socks`) has the same
shape as an operator Tor; that is noted for the clearnet lane, not designed
here.

### 4.2 Inputs

| Input | Source | Effect |
| --- | --- | --- |
| child exited | a wait on Tor's process: the reap on Unix, the process handle on Windows (`TSR-F16`) | process fault |
| control connection EOF, desync, or a reply past the reply bound (the core's deadline for the request in flight, `Policy::reply_bound` after the send in awake time, restarted at a wake, §4.11 and §5 "Resumed from suspend") | the control actor; while Running, a liveness sample every 30 s (provisional, `Policy::alive_every`) gives the bound a question to time out on, since a wedged Tor sends no event and closes nothing | process fault (a wedged Tor is a dead Tor) |
| `BOOTSTRAP PROGRESS=` | `STATUS_CLIENT` | progress: the phase and when it was reached, which §5 shows; never a fault |
| `BOOTSTRAP` with `WARNING`/`REASON` and `RECOMMENDATION=warn` | `STATUS_CLIENT` | named external cause (outbound blocked and kin). Tor sends `warn` from the tenth problem at a phase, so a few refused connections at startup raise nothing |
| `ENOUGH_DIR_INFO` / `NOT_ENOUGH_DIR_INFO` | `STATUS_CLIENT` | outbound facet cause |
| `NETWORK_LIVENESS UP/DOWN` | `NETWORK_LIVENESS` | external cause on or off: `UP` clears `ExternalBlocked` and `DirectoryUnreachable`, the causes about reaching the network (`TSR-Q14`); no other kind |
| `CIRCUIT_NOT_ESTABLISHED REASON=` / `CIRCUIT_ESTABLISHED` | `STATUS_CLIENT` | `NOT_ESTABLISHED`: `REASON=DIR_ALL_UNREACHABLE` is the directory cause, `CLOCK_JUMPED` is the general event's, any other reason or none is the blocked link. `ESTABLISHED` clears as `NETWORK_LIVENESS UP` does |
| `network-liveness`, `status/circuit-established` | `Input::NetworkView`, from the liveness sample's `GETINFO` while Running. The driver omits both keys unless the phase is Running; the core also ignores a view folded before Running | Tor's current view, read even when Tor sends no event (`TSR-Q14`): `network-liveness=down` names the blocked link when nothing else is named; both `Reported::Yes` clears it. `Reported::Unknown` says nothing. `status/circuit-established=0` is display only: Tor drops its circuits on purpose after a clock jump and says why (`CLOCK_JUMPED`), and the sample after a resume named a block that was not there (§7, the VM suspend of 2026-10-30), while in the refuse block of 2026-10-25 Tor reported a circuit established throughout (Rick, 2026-10-30) |
| `CLOCK_SKEW SKEW=` | `STATUS_GENERAL` | named cause with the offset; the source is unauthenticated, so the message says Tor reports it, never "your clock is wrong" |
| Tor's log text: "Received a bad CERTS cell: At least one certificate expired." and "Certificate already expired." / "Certificate not yet valid." "Either their clock is set wrong, or your clock is wrong."; and a `BOOTSTRAP` problem with `REASON=DONE` and a `HOSTID` | `WARN`/`NOTICE` log events; `STATUS_CLIENT` | the certificates' clock cause (§5, "Certificates out of date"; Rick, 2026-10-30), named only when, within `Policy::clock_evidence_within` (60 s), Tor logged a certificate line at least three times **and** its `DONE` problems named at least three distinct relays. A wrong clock makes every relay's certificate look out of date, and one relay presenting a bad certificate is one relay. The certificate line names no relay (`torcert.c`), so the relays come from the problems: `DONE` means the TLS handshake completed and Tor closed the connection, which a blocked network cannot produce. Once named, it stands for the rest of the bootstrap: until Running, a respawn, or Tor's `CLOCK_JUMPED`, which also drops the lines logged before it (`ClockHold`; Rick, 2026-12-23). Tor logs the certificate lines at `warn` only for a directory authority's handshake (protocol-warn, `info` by default, for any other relay, `channeltls.c`), so the lines heard come from authorities. **This is the one place Tor's free log text is read**: `TSR-Q14` applied to free text on purpose. The strings are pinned by `the_certificate_lines_are_tors_own_text` (`supervisor/events.rs`) and re-checked at every re-pin (`RELEASE_CHECKLIST.md`). While the evidence stands, a blocked link from the same problems keeps the clock cause; fewer leaves the blocked link's wording, which names the clock first |
| `CLOCK_JUMPED TIME=` | `STATUS_GENERAL` | resume: re-evaluate now (Tor closed its circuits) |
| `consensus/valid-after`, and the wall time | `Input::ConsensusClock`, at each liveness sample while Bootstrapping or Running: a `GETINFO` of its own, since before Tor holds a consensus the key fails and one failing key fails the whole command (`control_getinfo.c:1760`); the driver reads the wall time beside it and passes both as values | this computer's clock named (§4.5, "The clock"): the wall time behind `valid-after` by more than §10 `TSR-M13` (360 s). Only behind counts. Nothing legitimate makes a consensus from the future, and a majority of the directory authorities signed this one, so only this machine's clock can trip it; a consensus older than the clock is a node that was offline. Cleared at the first sample inside the tolerance |
| `DANGEROUS_VERSION` | `STATUS_GENERAL` | announcement; a release question, not a runtime fault |
| `DIR_ALL_UNREACHABLE` | `STATUS_GENERAL` | named external cause |
| `TOO_MANY_CONNECTIONS` | `STATUS_GENERAL` | named local cause (the open-file limit), with the count |
| `HS_DESC UPLOAD` / `UPLOADED` / `FAILED REASON=` for our address | `HS_DESC`, coalesced into rounds by `UploadRounds` (`TSR-Q5`), one round at a time per descriptor | the end of a round in which an upload succeeded schedules the round's probe (§4.5). A round in which more than half of its uploads ended `FAILED REASON=UPLOAD_REJECTED` is refused: those directories hold a copy numbered above this one (tor 0.4.9.14 `hs_cache.c:185`), the facet says so, and nothing is republished (§4.5, "Refused rounds"). The share is taken over every upload the round began, unfinished ones included: a refusal comes back within seconds, so an unfinished upload is unknown, not refused. A round with no upload that succeeded, refused or not, is not Service-class evidence: Tor retries its own uploads. One `FAILED` in a round that also succeeded is not evidence (`TSR-M7` saw 1 of 13). A sink that dropped events ends every open round, so the next can trigger |
| `HS_DESC_CONTENT` for our address | `HS_DESC_CONTENT` | the directory check's answer (§4.5): the copy one directory returned to a fetch, and its `revision-counter`. Tor sends it right after `HS_DESC RECEIVED` for every copy it decoded (`hs_client.c:1685-1689`), also one its client cache then discards for a lower counter (`hs_cache.c:837-842`), so each directory's own copy is seen |
| `NOTICE` / `WARN` / `ERR` | log events | the `tor` log category (§4.10) |
| every Tor dial's outcome | the connector's dial path → the dialer's per-connector tally, the Tor connector's copy (`LinkTally`, into the node layer's tally cell through `SupervisorFeeds::tally`, `rust/shekyl-p2p/src/tor.rs`) → the daemon's node layer | display only, never a cause (`TSR-Q14`). It carries what the quiet line needs from the dialer: the census (`LinkCensus`: pending until the first Tor wake, empty when no address is held, or the seat count and the time the non-empty run began; white and gray seats, cooling included; every wake that plans publishes it, a retry's included) and `failed_attempt_began`, the latest launch among Tor dials that ended without a stream (`DIALER_OUTAGE_EVIDENCE.md` §6.1). The quiet line stands only when the manager's own onion-path reading is impaired (§4.5a), the census holds peers, and a Tor dial launched at or after the later of the first impaired reading with no working one after it and the run's start has failed; a reading or a failure from before this Tor reached Running, or before a wake, does not stand it. It says "Peers are known, but Tor has not been able to reach them for N.", N the time since that first impaired reading (a later failed check leaves the line and N alone), once when it begins, and only while no cause is named (Rick, 2026-11-15). When it ends, on a working reading or a census with no peer, the progress line is said once more, the same status without the quiet sentence; a restart ends it with the start's or the wake's own line. The line is a standing warning on the node's one type (`shekyl-warning`, [`STANDING_WARNINGS.md`](STANDING_WARNINGS.md); Rick, 2026-12-23). No line stands while no peer is known |
| a stream accepted at our forward listener | the Tor connector's inbound accept (`Network::spawn_tor_accept`, `rust/shekyl-p2p/src/network.rs:461`) | display evidence only (posture line, RPC): a peer fetched the descriptor and completed introduction and rendezvous. Once its handshake has finished it is a new inbound Tor session, a working fact for the onion-path reading (below). A handshake still open is not a session: the probe of this node's own onion is dropped before the session is established, so it is never one (§4.5). It is not a dial. It neither arms nor defers the probe |
| an outbound onion dial that completed | the Tor connector's dial path (`dial_tor`, `rust/shekyl-p2p/src/dial.rs`), when the stream to the onion opened, into the supervisor's queue through `SupervisorFeeds::path` | a working fact for the onion-path reading, at the instant the stream opened (§4.5a). The connector reports it; the dialer is not involved |
| a new inbound Tor session | the session layer's `EstablishedSink` (`rust/shekyl-p2p-session/src/owners.rs`), once the handshake finished, through `SupervisorFeeds::path` | a working fact for the onion-path reading (§4.5a) |
| a failed dial's want for a reading | the Tor connector's path source (`OnionPathSource`, `rust/shekyl-p2p/src/path.rs`), once per failure that has no reading after it, through `SupervisorFeeds::path` | the manager answers it from a fact after the failure, from Tor's own statement, or by its check (§4.5a) |
| a probe nonce arrived | the inbound handshake's one nonce lookup (`NonceTake::Probe`, `inbound_request` in `rust/shekyl-p2p-session/src/session/mod.rs`), into the supervisor's queue through `SupervisorFeeds::probes` (`rust/shekyl-p2p/src/tor.rs`) | inbound evidence: `Reachable`, when it names the probe in flight and the handshake took the nonce before that probe's bound (§4.5). The evidence time is that take, so a fold that runs later does not move it. A nonce taken at or after the bound is not evidence, and the deadline still misses the probe |

Tor's own warning when it numbers a descriptor on a clock that went back,
`set_descriptor_revision_counter: Non-fatal assertion now >= srv_start
failed` (`hs_service.c:3215-3270`), is not read: the consensus comparison
names the same clock first, from a value rather than free text. It is
corroboration in the logs. In the clock VM run of 2026-11-01 it fired at each
descriptor rebuild after the clock went back, 37 times, each followed by
`rev_counter < CRYPTO_OPE_ERROR failed`, and Tor sent no `CLOCK_SKEW`
(shekyl-dev `data/tsr-acceptance/2026-11-01-linux-vm-clock/`).

A SOCKS reply to an onion dial says less than it seems to. Measured on a
healthy link (shekyl-dev `data/tsr-acceptance/2026-10-25-socks-reply-sources`):
a live service whose target port refuses answers `0x01` within a second,
every time; one whose target blackholes answers `0x06` at `SocksTimeout`;
an onion with no descriptor answers `0xF0`, or `0x06` when the fetch runs
long; a dead service with a published descriptor answers `0xF2`; and real
peers that are down answer `0x06`. A blocked link answers `0x06` too (§7,
case A on 2026-10-25). So no reply is a verdict on the link, which only
Tor can judge (`TSR-Q14`). Each reply is stamped with what it is evidence
of by the Tor connector's `stamp_reply` (`shekyl-tor/src/replies.rs`;
`DIALER_OUTAGE_EVIDENCE.md` §3.2, `OE-D4`, the source of record for this
table), and the dialer's judge decides: a Destination reply counts at
once, a Local one never counts, and an Uncertain one counts only on a
working onion-path reading taken after it, which the Tor connector asks the
manager for (§4.5a; `DIALER_OUTAGE_EVIDENCE.md` §3.3).

| Reply | Evidence (§3.2) | Goes to |
| --- | --- | --- |
| `0x00` | — | a stream opened: a working fact for the onion-path reading (§4.5a) |
| `0x01`, `0x04`, `0x05`, `0xF0`, `0xF1`, `0xF2` | `0x05`, `0xF1`: Destination; `0x01`, `0x04`, `0xF0`, `0xF2`: Uncertain | the judge (`DIALER_OUTAGE_EVIDENCE.md` §3.2). *Records-was:* until #1235 all six named the destination and went to the lists as a failed test (the gray lifecycle, 2026-10-24); `0x01` is Uncertain: Tor sends it for many endings (`reasons.c:109-155`), and a circuit destroyed after the stream joins it comes back as a plain `0x01` (`connection_edge.c:400-411`). `0x01` is final. A live service whose target port refuses answers it (measured, above), and the blocked link of 2026-10-25 answered `0x06`, not `0x01` (§7, case A). Tor's source does not make `0x01` rendezvous-only, so its finality rests on that measurement. `0x04`, `0xF0` and `0xF2` are worth a retry within the test while they come inside the window. At or after it each is Tor's own timeout: with `ExtendedErrors` on, Tor answers an expired onion stream with the code it last recorded on it (Tor 0.4.9.14 `src/core/or/connection_edge.c:3894`), `0xF0` after a descriptor fetch came back not found and Tor tried another directory (`src/feature/hs/hs_client.c:1725`), so it is final within the test like `0x06`; the short floor series saw `0xF0` at 104 to 110 s (2026-10-26). `0x05` and `0xF1` are final. None proves misbehaviour, so the address cools (2 min, doubling to 1 h) and is never dropped for them. **Residual** (`LV3_CONNECTION_OBJECT.md:1829`; `IMPLEMENTATION_INDEX.md:798`): an attacker on the directories responsible for a target's key can force reply `0x04`, and with `ExtendedErrors` on it forces `0xF0` (descriptor not found) instead; either fails one test and buys one rung of the cooldown. That attacker already makes the onion unreachable for everyone, and our cooldown only reflects it. **Residual, seen in the refuse block of 2026-10-25 (§7):** a descriptor fetch that cannot leave this machine also answers `0xF0`, so a blocked link cools the address it was dialing one rung; after the unblock that address waits out its first rung (2 min) while the others are dialed. *Records-was: the address memory, 240 s doubling to an hour, `shekyl-dialer/src/memory.rs`* |
| `0x02`, `0x03`, `0x06`; our SOCKS port refusing or closing without a reply (`ProxyUnavailable`) | `0x02`, `0x06`: Uncertain; `0x03` and `ProxyUnavailable`: Local | the judge, never a link verdict. `0x06` does not name the destination: a blocked link answers it for every peer. Before `SocksTimeout` it is worth a retry within the test (a lost circuit, or the service's own connect timing out). From the earliest `SocksTimeout` can expire, measured over the attempt's own run, it is final within the test, and the address cools as normal: **Tor retried inside its own window** (Rick, 2026-10-26). Tor counts a stream's age in whole seconds (`time(NULL)` against a `time_t` stamp, `src/core/or/connection_edge.c:1194`, `:1210`), so a 105 s timeout's `0x06` can arrive from 104 s; the floor device saw one at 104.97 s (2026-10-26), and the dialer reads the window from 104 s (`SocksTimeout::earliest_expiry`). In Tor 0.4.9.14 `0x06` is the stream-end reason `TIMEOUT` (`src/core/or/reasons.c:128`), set when `SocksTimeout` runs out on an onion stream (`src/core/or/connection_edge.c:1222`, `:1250`) or when the service's connect to its target times out, which Tor does not retry on an onion stream (`src/core/or/relay.c:892`); inside the window Tor moves to another introduction point (`src/feature/hs/hs_client.c:1246`) and refetches the descriptor from another directory (`:1717`, `:1739`, `:1758`). Its stamping is `Retry::AgainInsideWindow`, as the dial deadline's own `TransportTimeout` and every other reply worth a retry are, and the dialer reads it against the attempt's run time. **Residual, seen in the refuse block of 2026-10-25 (§7; shekyl-dev `data/tsr-acceptance/2026-10-25-linux-tsr-q14`):** on a silently blocked link every Tor attempt ends at `0x06` at 105–106 s and Tor states nothing about its network, so each attempt is final and its address cools; with five in flight the candidates the dialer reaches cool within minutes, and a redrawn one climbs a rung. Bounded by the dialer's judge (`DIALER_OUTAGE_EVIDENCE.md` §3.3, §3.4): `0x06` is uncertain evidence, so a failure is excused unless the onion-path reading taken after it is working (§4.5a). It neither climbs nor demotes white; an address with no counted failure waits its outage retry (10–15 s) and one with counted failures holds its rung, and at the unblock the first working reading clears the excusals of addresses with no counted failure. *Records-was:* until #1235 a quiet stretch bounded it (Rick, 2026-10-26), which needed 13 unopened attempts and 364.5 s and never engaged on the floor device |
| `0xF3`, `0xF7` | Uncertain | the judge, and worth a retry within the test while they come inside the window; at or after it, Tor's own timeout reported with the code it recorded (`src/feature/hs/hs_client.c:1209`, `:1235`), final within the test. They are not a rate and not a link verdict |
| `0x07`, `0x08`, `0xF4`, `0xF5`, `0xF6` | `0x07`, `0x08`: Local (this node's own request); `0xF4`, `0xF5`, `0xF6`: Destination (the onion's own descriptor demands client authorization, or Tor cannot parse the name, which is validated before the dial) | the defect log at error, and the judge; never a link verdict |

What a Tor dial's close tells the supervisor is one fact, how far it got
(`Reached`, stamped by the connector with its `DialFailure`): whether a
stream opened before the close. A proxy reply is before the stream, and so
is any close of this node's own before one opened; each is a dial that
ended without a stream, and the tally keeps the latest launch among those.
A payload refusal is a kept session the payload owner declined, not a
failed dial. The node layer reads the tally beside its own onion-path
reading for the quiet line, never an address or a reply code.
A process fault comes only from the process and the control connection.

The supervisor sends one `SETEVENTS STATUS_GENERAL STATUS_CLIENT HS_DESC
HS_DESC_CONTENT NETWORK_LIVENESS NOTICE WARN ERR` as its first command, and nothing else sends
`SETEVENTS` on that connection. SP-T0 §3b withdrew a `STATUS_CLIENT`
subscription for the wallet because `SETEVENTS` is "a shared, replace-not-add
resource the consumer also uses"; on the daemon the supervisor is the only
reader, so it is the only writer, and the objection does not arise. The
retraction stands for the wallet. A sans-IO parser beside `stream.rs` reads
each event, pinned by known-answer tests and tolerant of unknown actions,
arguments and order, as the specification requires.

### 4.3 State

Per incarnation: `Absent { attempt, next_at } → Launching → Bootstrapping {
progress, last_progress_at } → Running → Stopping`. The brief's four names are
a projection of that phase and the two facets, which is what the posture line
and the Status read (`TSR-Q12`) show:

| Shown | When |
| --- | --- |
| **Restarting** | phase is `Absent`, `Launching`, or `Stopping` for a respawn |
| **Restarting (held)** | phase is `Absent` and no spawn is attempted before the cap, because a precondition of the spawn failed: the pin gate, no Tor found, or the data directory unusable (§5) |
| **Bootstrapping** | phase is `Bootstrapping` |
| **Usable** | `Running`, outbound `Usable`, inbound `NotOffered`, `Publishing` or `Reachable` |
| **Degraded** (cause) | `Running` and either facet is down, the facet and its cause named |

`Publishing` shows as Usable: Usable is the outbound link, and an onion not
yet proven is not one found unreachable. The inbound cause is carried in
the Status's inbound facet, beside the outbound cause and never in its
place: a blocked link and an unreachable onion can stand together. What the
node syncs over, and the backoff's usable cap (§4.4), read the outbound
facet, so an unreachable onion changes neither.

### 4.4 Remedies by cause

Ruled (`TSR-Q3`): the remedy is chosen by cause class. A respawn fixes only
faults in the Tor process, so only those respawn:

| Class | Causes | Remedy |
| --- | --- | --- |
| External | Tor's own statements only (`TSR-Q14`): outbound blocked, `NETWORK_LIVENESS DOWN`, `CIRCUIT_NOT_ESTABLISHED`, the sampled view (§4.2), `DIR_ALL_UNREACHABLE`, clock skew | none but waiting; Tor retries itself; announce with the fix; **never respawn** |
| Service | a probe that does not complete within the §10 `TSR-M2` bound (60 s) while outbound is usable, twice, the second after `HSFETCH`, or a directory check that misses twice (§4.5); and the overdue upload (§4.5). A round's failed uploads are not this: Tor retries its own uploads, and a refused round is the clock's. One `HS_DESC UPLOADED` round can leave that dial unfinished until the next round (`TSR-Q5`, §4.5). The 2026-10-22 miss returned no SOCKS reply by the bound, and the nonce was never sent | republish on the running Tor: `DEL_ONION`, then `ADD_ONION` with the held seed, the same onion. Tor answers `550` (address collision) to an `ADD_ONION` for a service it still holds, so the delete comes first; its `552` (no such service) is no failure. Escalate to Process only if the control command itself fails. Not while a republish cannot help (the clock named, or the latest round refused), and no sooner than the republish backoff allows (§4.5) |
| Process | child exit; control EOF or desync; reply past bound; outbound dead past a bound with no external cause standing; a bootstrap stranded by a clock jump (§5, "Stranded after a clock jump"): Tor reported `CLOCK_JUMPED`, then neither the percent nor the bytes moved for the bound, so its retries sit on the clock that was wrong; a slow mirror always has bytes arriving (Rick, 2026-10-30) | respawn |
| Install | pin fails at spawn, or discovery finds nothing (`TSR-F6`) | no spawn, so the binary is not executed; the daemon starts (the posture table); announce; retry at the cap |
| Local resource | data directory unwritable or out of space (a fresh spawn sweeps what earlier incarnations left, then checks; a directory kept for an in-boot respawn is not swept); `TOO_MANY_CONNECTIONS` | no spawn (or, for the open-file limit, no respawn); announce; retry at the cap |
| Guard pinning | a persistent onion's second-layer guards (`TSR-W1`; Rick, 2026-11-27), pinned on each Tor after it reaches Running and before its onion is published, and again at each expiry. The pipeline (consensus, compute, `SETCONF`, save) is one request, held by the reply bound (30 s) from its send: on the floor device the worst of 20 pins took 8.9 s and a typical one 0.8 s (`TSR-M16`). Tor refuses the pins' `SETCONF`; Tor's view cannot fill the set (too few eligible relays, too few entries decoded, or no consensus to read); the random source refuses the draw. A control failure or a reply past its bound is a Process fault, as for any request | the first pin on a Tor fails closed: no `ADD_ONION` until the guards are pinned, and the onion's facet names why (`guards-refused`, `guards-unfilled`). A later Tor does not keep the previous offer: until its pin is confirmed the facet is not offered, and a failed pin names itself there. A clock already named keeps its cause; when that clock clears, the pin's cause stands. A refusal is a defect to report: never respawn (a new Tor refuses them again); retry at the cap. An unfilled set waits: never respawn; retry when the consensus clock reads a new `valid-after`. A refused random source ends the supervisor. A rotation that fails on a Tor already pinned keeps serving on the confirmed set, which Tor still holds; it is said, and retried the same way. A save that fails after a confirmed pin is a warning, never an end: the set is right and held in memory, and only a restart would draw again |

A stalled bootstrap is not a cause in any class (Rick, 2026-10-19). In the
pre-flight's 300 cold runs every stall ended on its own, with no problem event
and nothing in Tor's log while it waited. Sampling Tor's CPU and sockets through
150 more showed what the wait is: Tor idle on its CPU, and in nearly every case
mid-transfer from a slow directory source (§10, `TSR-M1`). A respawn would have
discarded a transfer already megabytes in. The supervisor shows the phase and how long Tor has
been in it (§5) and waits.

Backoff applies to respawns and to Install and Local-resource retries; it never
gives up and reaches its cap with a loud announcement, repeated once per cap
interval and never more often (ruled). The once-per-cap limit is on repeats
of one announcement: a state change (a death, a refused binary, a recovery)
is a new fact and is said at once (`TSR-F11`); only its repeats wait for the
cap. The announcement key is the shown state, the cause's kind and the inbound
facet's kind; a change of detail within a kind is a repeat (Rick,
2026-10-24), including the lag the consensus check rewrites at every
liveness sample. The clock is said once while it stands (Rick, 2026-11-10). A skew report,
the consensus check, or the certificate count, arriving while the clock is
already named, keeps the latest figure and records the announcement key
without speaking, so a later say does not treat that kept figure as a new
kind. While Tor bootstraps, a skew report or the consensus check keeps a
bootstrap problem and an unreachable directory from naming the blocked link,
for as long as that clock stands, and when the consensus check names the
clock a block named before it gives way, so the line says the clock alone.
The certificate count does the same once it names the clock: its window
decides only the first naming, and the named clock stands for the rest of
the bootstrap, until Tor reaches Running, Tor is respawned, or Tor reports a
clock jump (Rick, 2026-12-23; F-3 of the alpha.13 acceptance). Setting the
clock right is a jump, so a link still blocked after it is named; the
lines Tor logged on the old clock are dropped at the jump. The consensus check's lower bound
clears when `valid-after` is no longer ahead of the wall by more than the
tolerance. Tor's own report stays until Tor reaches Running, which clears
every cause: the check cannot tell the clock set right from a fixed
consensus aging into the tolerance, or from a sleep. That clear is the same
event on every OS. The supervisor's clock counts awake time, so a sleep
moves the wall and not the supervisor, on Linux (`CLOCK_MONOTONIC`), on
macOS (`CLOCK_UPTIME_RAW`), and on Windows (the unbiased interrupt time,
#1352; `Instant` there counts through a sleep, `TSR-M8`), where a Modern
Standby's active time still moves it. The hold does not
read the OS, and the clear does not let a block take the line.
Tor's `CLOCK_JUMPED` after the report is what lets a block take the line. From then on a block is
its own and is named, so an operator who set the clock right while something
else still blocks Tor is told what that is. Tor repeats the same figure at
every handshake. A repeat inside one handshake stretch
(`Policy::clock_evidence_within`, the stretch the certificate evidence
already uses) is a handshake that was already open: it does not put the
clock back, and it does not hide the block, whichever of the two arrived
first. A repeat after that stretch means Tor still sees the figure. A wake
reports `CLOCK_JUMPED` too, and the clock may still be wrong, so the report
owns a block again. A different figure owns it at once and is said once.
The report itself stays until Running either way, and nothing is said of
the correction until a block or a new figure arrives. The macOS run
of 2026-11-09 said the clock 18 times in four minutes (§7). A detail that would
change the operator's fix is a different kind, so such a cause splits its
variant rather than keying on the payload. The backoff starts again from its base after the outbound facet has
been usable for one full cap (Rick, 2026-10-24): tied to the cap rather than a
new constant, so a crash rate that keeps the backoff pinned without the reset
still keeps it pinned, and an adversary who can crash Tor gains no faster
re-roll of the respawn cadence. A cap already served is kept when the facet
leaves usable before the fault, so a block after that cap still restarts the
backoff. Time spent blocked does not itself serve the cap.

### 4.5 The probe

The self-dial is the supervisor's **dial of our own onion** through the
managed Tor's SOCKS port, carrying a handshake whose nonce is minted as a
probe nonce (`Dialer::mint_probe`). It is not a peer dial: it bypasses
`choose`, touches no list, no attempt count, no failure memory and no
target, is not counted in the in-flight bound or the Tor tally, and so
never moves the quiet line. It holds one descriptor while in flight, which
the daemon reserves for a managed Tor. The inbound path already recognises
our own nonce and drops the session; the nonce set holds both kinds in one
map, so the C++ caller keeps its one lookup and its `!= 0` drop (no C++
change), and `shekyl_dial_take_handshake_nonce` answers 2 for a probe. The
supervisor hears the arrival, named by the probe's mint tick and by the
process time the handshake took the nonce. It is evidence when that time is
before the probe's bound; a fold that runs later does not move it, and a
nonce taken at or after the bound leaves the probe in flight so the deadline
still misses it. One from a probe it gave up on, or from before a respawn,
is stale. Arrival proves
descriptor, introduction, rendezvous, the forward listener and the Levin
accept, end to end; it cannot be forged by anyone who has not seen the
nonce, and only our own Tor carries it. A self-connection nonce matches
only on its own connector, because a peer is handed it. A probe nonce is
never handed to a peer, so one presented on another connector is found,
logged as this node's defect, dropped, and never evidence.

An in-process consumer reads the managed route at each use and never
caches it (`TSR-F10`). The publication record lives on the network's Tor
link (`TorLink`, `rust/shekyl-p2p/src/tor.rs:53`), beside the operator's
proxy and never in its place, and dies with the network. It answers only while the Tor link is usable on the route the
managed Tor published, so an operator's Tor, a fallen route, or a route
from before a respawn is not a route. There are two readers.
`Network::managed_socks` (`rust/shekyl-p2p/src/network.rs:656`) is the address alone. The
settlement fetch takes that: each of its reads presents credentials from
its own nonce (`SF-D3`), a fresh circuit per read, apart from the other
reads, from the peer dials, and from the probe. `managed_route` is that
same address presented with the caller's own fixed isolation pair and
nothing else, never the operator's pair (DC-Q7). The probe is that
reader. Its pair is a random per-boot username minted from the OS CSPRNG
beside the onion seed and held with it (`IsolationPair`, wiped on drop,
redacted in `Debug`). Tor isolates streams by SOCKS credentials
(`IsolateSOCKSAuth`, its default), so the probe's circuits are its own,
apart from the peer dials, which offer no authentication. Isolation
separates circuits; it cannot change what the guard sees (below).

What the probe's own dial sees, a SOCKS reply or a close, is logged and
moves nothing (`TSR-Q14`). The probe answers one question, whether this node
is reachable at its own onion; it never sets or clears an outbound or
network cause. No probe runs while the outbound facet is not usable, while
the onion is owed, during a stop, or while one is in flight, and a probe
whose bound passes while outbound is not usable is dropped without a
verdict.

**What fires it (`TSR-Q5`, ruled 2026-10-15): one probe per descriptor
upload round, and, since 2026-11-15, a failed dial that needs a reading
when the last check began at least 15 minutes ago (§4.5a).** Tor re-uploads our descriptor on its own schedule, every 60 to
120 minutes at random (`HS_SERVICE_NEXT_UPLOAD_TIME_MIN` and `_MAX`,
lines 34 and 36 of Tor's own `hs_service.h`, in its `feature/hs` directory, at tags `tor-0.4.9.13` and `tor-0.4.9.14`), and at once when it
picks new introduction points, when the proof-of-work effort changes, or when
the HSDir ring changes. Each upload reaches us as `HS_DESC UPLOADED`, one per
HSDir. The events of one round are coalesced into one trigger (Rick,
2026-10-29): **the round's end, or 60 s after its first upload, whichever
comes first**. The first upload means one HSDir has the descriptor, and
the probe's own fetch picks its own HSDir, which may not have it yet
(`0xF0`), so the probe waits for the round. Most rounds end on their own
in 7 to 12 s and keep that trigger; a round still open 60 s after its
first upload (five times the longest round measured to end, §10) has had
time to reach most directories, and its hung uploads do not hold the
probe until the next round. A probe whose directory still lacks the
descriptor is the two-miss rule's to recover (below). Then, after a delay
drawn uniformly from 15 to 60 s (a CSPRNG draw the driver supplies; §10
records the range), the probe runs once; a round that ends after its wait
has run out adds no second probe.

**Each descriptor has its own rounds (Rick, 2026-11-15).** A service holds
two descriptors, the current time period's and the next one's, and Tor
uploads each on its own clock: each has its own `next_upload_time` and its
own introduction circuits, the upload event walks the current one and then
the next and uploads each that is ready, and after an upload Tor draws that
descriptor's next upload alone (tor 0.4.9.14 `hs_service.c:3446-3490`,
`3556-3594`, `3320-3322`; the walk's order at `89-96`). So the two go up
together or minutes apart, and a round is one descriptor's pass
(`UploadRounds`). A round opens at a descriptor's `UPLOAD` while none of
that descriptor's is open, and ends when its uploads have all ended. An
`UPLOAD` of that descriptor ends it early once its uploads have begun to
end, or when it repeats a directory: either is the next pass, which first
closes the pending uploads, unreported (`hs_service.c:3293`), and one pass
never names a directory twice (`hs_common.c:1316`). One descriptor's
`UPLOAD` never touches the other's round. An `UPLOADED` names no
descriptor, and closes the upload to that directory that began first, across
both rounds. Two rounds close together still bring one probe: a probe
already in hand is each round's one probe. A scheduled probe goes out only
once every open round is `Policy::round_wait` old, and the check's list is
drawn then (`Action::CheckDirectories`), not when the probe was scheduled,
so it holds what both descriptors' rounds did. **For each descriptor the
list holds its open round once that round has a success or is
`Policy::round_wait` old, and otherwise its last round with a success**
(Rick, 2026-11-16): one rule for every descriptor. An open round that old
is where the descriptor is now, though none of its uploads confirmed: a new
pass can go to other directories than the last good one, and a descriptor
whose every upload hangs is the case the check must see. A younger round
with no success may yet land and says nothing, so the last good round
stands for it. The driver reads which rounds are young in the same turn as
the list (`OpenUploads::young`), since the list's request can queue behind
another and a pass can begin in between. On the floor device's slow node
(2026-11-16, start 3) the asked descriptor's eight uploads all hung on the
48 kbit link and it had no earlier round: listing only rounds with a
success, the check held only the other descriptor and counted nothing
(`the_slow_nodes_blind_check_replayed_lists_the_asked_descriptor`). On the floor device's runs
of 2026-11-15, 6 of 14 checks counted nothing: one descriptor's pass had
ended the other's round, and the list drawn at that end held only the
descriptor clients were not asking for (`shekyl-dev`
`data/tsr-acceptance/2026-11-15-pi-upload-cut/`).

**Which descriptors are kept.** At most two, in the order the round tracker
first saw them, a `CREATED` or an `UPLOAD`. The driver starts the tracker
before `ADD_ONION`, so it sees Tor build the current descriptor before the
next (`hs_service.c:2138-2139`, `CREATED` at `2082`). At a time-period
rotation Tor frees its current descriptor, promotes the next one without
uploading it, and builds a new next one (`hs_service.c:2860-2876`, `2169`).
When a third descriptor is seen, the one seen first is dropped (Rick,
2026-11-16): that is the one Tor freed. The promoted one is the descriptor
clients ask for until the next time period begins, and each descriptor
re-uploads on its own clock, so dropping the one whose latest upload is
oldest would often drop it. A drop in the wrong order heals on the dropped
descriptor's next upload, which sees it again and drops the other. A
dropped descriptor is forgotten (`Input::UploadRoundForgotten`), whether
or not its round is still open: an open round is neither a success nor a
failure, and its refusal no longer stands. A refusal names a key this
publication still holds. The same blinded id seen again after a drop is a
new key, so a refusal left on the old one would stand with no round that
can clear it. `ADD_ONION` retires the publication the same way: the
driver starts the next publication's rounds afresh, so the core forgets
the rounds open then and every refusal of those keys, and the next
publication's own rounds note a refusal again if the directories refuse
them. The core keys rounds by the order of first sight (`DescriptorKey`),
which continues across publications, so no mark of one publication is read
as another's. Tor's descriptor ids stay in the control layer and the
directory check.

**A round that never ends is counted, not hidden.** A descriptor's round
still open five minutes after it began (uploads with neither `UPLOADED` nor
`FAILED`) is counted in Status (`stuck_upload_rounds`, telemetry, never a
cause) and said once at debug with the event sink's drop count. The driver
then ends that descriptor's round in the coalescer
(`Action::RoundStuck`, which names it): a pass in which no upload ever
ended cannot be told from its own late uploads by the next pass's `UPLOAD`
alone, unless the next pass repeats a directory, and would absorb it. A
sink that dropped events ends every open round. If the soak confirms such rounds with no events lost on our
side, they are Tor's own behaviour and go with the blackhole-block data to
the Tor Project. The
delay keeps a hostile HSDir from seeing "upload, then an immediate fetch of
the same descriptor" as a self-probe signature. There is no deadline of our
own and no evidence-age bookkeeping: inbound accepts are display evidence
only, and a round's failed uploads are not Service-class evidence (§4.4).

**The onion is unreachable after two consecutive probe misses, the second
preceded by `HSFETCH`** (Rick, 2026-10-29). One miss is not a verdict: a
single probe can miss on a healthy Tor, and after a miss the same Tor's
client state for its own address can carry the miss into the next probe
(§10, `TSR-M3`). So a probe that has not arrived by the §10 bound is
followed by `HSFETCH` of this node's own onion, which refreshes Tor's client
view of that one address and touches no other stream (`TSR-Q14`: Tor does
Tor), and by one more probe after a fresh delay from the same range. Its
miss is the Service-class verdict, and the republish it asks for waits on
the backoff (below); its arrival is `Reachable`, and the facet was never
down. A round that ends meanwhile adds no probe. The fetch
reports itself as `HS_DESC` `REQUESTED`, `RECEIVED` and `FAILED` for our
address; the round coalescer counts only the upload actions. Both an
upload's `FAILED` and a fetch's carry the descriptor id (tor 0.4.9.14
`dirclient.c:2815`, `hs_client.c:1719`); an upload ends only as `UPLOADED`,
`FAILED REASON=UPLOAD_REJECTED` or `FAILED REASON=UNEXPECTED`
(`dirclient.c:2803-2827`). One line has one consumer. `UPLOAD_REJECTED` is
the round's even when no upload is open, and then it closes nothing.
`UNEXPECTED` is the round's only while an upload of that descriptor is open
to that directory; otherwise it is a fetch's and says nothing about whether
the directory holds the descriptor. A `FAILED` that names no descriptor is
the round's as well: a fetch's failure names the descriptor it asked for.
`NOT_FOUND` and any other `FAILED` that names a descriptor are the directory
check's, and a failed fetch never ends a round. `SIGNAL NEWNYM` would also clear the
client state, but it purges Tor's client state for every onion and moves
every new peer stream onto new circuits, and is not used. The bound is not
a respawn. The floor-device soak measures both miss rates; if the
second-miss rate is near zero, the rule is settled. It also counts how often
a first miss is followed by Held (Rick, 2026-11-16): an upload Tor never
confirmed can land later (the floor device's control node, 2026-11-16,
start 3), so unfinished is not absent, and a high count means
`Policy::round_wait` is short for the network. It is not tuned before then. The 2026-10-31 soak
(§12, increment 6) had one first miss in 322 probes, and its second probe
arrived 19 s later: no second miss.

**Overdue: a republish outside a round (Rick, 2026-10-31).** Tor gives the
descriptor a 3 h lifetime (`HS_DESC_DEFAULT_LIFETIME`, line 30 of Tor's
`hs_descriptor.h` in its `feature/hs` directory at `tor-0.4.9.14`, set at
`hs_service.c:1942`) and schedules its next upload on the wall clock
(`hs_service.c:3321`). When a clock that ran fast is corrected (by NTP, or
by hand), the clock is right and Tor's upload schedule sits a day out: Tor
has broken its own lifetime, and repairing that is not second-guessing Tor.

- **The upload is overdue.** No round has begun within the descriptor's
  lifetime (`Policy::descriptor_lifetime`) of the last round's first upload.
  The onion is published again from the held seed (`DEL_ONION`, then
  `ADD_ONION`, `Action::RepublishOnion`), which forces a fresh upload, and
  that round's probe judges the facet. Inbound is not marked down: nothing
  shows peers cannot reach the onion yet. A refused republish is a process
  fault, as the Service remedy's is. The lifetime is the directories', and
  their clocks run through this machine's sleep, so the count adds the
  machine's sleep since the anchor to the supervisor's awake time, and a
  wake leaves the anchor where it is (Rick, 2026-12-05). After a wake the
  check is not due before the wake plus `Policy::wake_floor`: Tor's own
  upload schedule is on the wall clock, so its round usually begins first
  and moves the anchor, and the check is the backstop for when it does not
  (`TSR-M17`). The count is disarmed while a round is open. A round that ends with no upload
  leaves the old anchor standing, so the republish can be due at once. The
  next lifetime counts from the republish, from the moment it is handed to
  the driver, including one the overdue check did not ask for, so the
  previous descriptor's remaining life does not judge it. No upload ever
  having succeeded still starts that count. A hand-over the driver then
  does not send puts the anchor back. One that brings no round does not
  ask again at every tick; a republish still waiting for its round a whole
  lifetime later never got one, which is its failed judgment, and the
  backoff holds the next. Only an upload shows how old the descriptor is,
  so no probe's arrival moves the anchor. Not while a republish cannot help
  (below): the overdue check then stands down and says nothing.
- **Why not a probe at the lifetime.** The VM run of 2026-10-31 (§7) probed
  at 3 h and the probe arrived: a directory serves a descriptor without
  checking its age (`hs_cache.c:233`) and drops expired ones only at a
  cache cleanup every 30 minutes (`hs_cache.c:350`, `mainloop.c:2064`), so a
  descriptor fades out between 3 h and 3 h 30 min, and a probe at 3 h nearly
  always passes.
- **Tor reported a clock jump while Running.** One probe
  (`Action::ProbeAfterJump`), only while Running with no probe scheduled, in
  flight or being refetched. The driver says so at info and answers with a
  CSPRNG draw (`Input::JumpProbeDrawn`); the probe then waits the usual 15
  to 60 s and takes the same path as a round's: a miss is followed by
  `HSFETCH`, a second probe, then a republish. The suppression rules are
  unchanged, and the probe stays outside the dial tally and the in-flight
  bound (`TSR-Q14`).

**The node answers from its own evidence only (Rick, 2026-11-16).** The
probe and the directory check answer one question for this node's callers:
can this node be reached at its onion? The answer comes from this node's own
evidence alone: its own probe, its own directory fetches, its own dials.
Never from another peer, and never from an outside service, in production. A
peer's word would be a trust dependency: a node that can be told it is
unreachable can be talked into republishing or into silence; and asking
reveals the node, since whoever is asked learns which onion wonders whether
it can be reached. In testing, another of our nodes may dial the onion as
the answer key: it grades the node's answer and never feeds it, and no
daemon code reads it.

**The directory check (Rick, 2026-10-31).** The rendezvous probe never
fetches from the directories: this node's Tor answers it from its own copy
of the descriptor, which a client keeps until the next time period (tor
0.4.9.14 `hs_cache.c:618`). So the probe alone cannot see a directory lose
the descriptor, even on a correct clock. With each probe, the check also
asks every directory the latest round sent an upload to, confirmed or not
(Rick, 2026-11-15), one
`HSFETCH <onion> SERVER=<directory>` each (`Action::FetchFromDirectory`;
one per command because Tor refuses the whole command, 552, at the first
`SERVER` missing from its consensus). `HSFETCH` ignores the client cache and
fetches from each named directory (`control_cmd.c:1464-1494`,
`hs_client.c:504-507`); with no `SERVER` it asks one directory at random
from the responsible set (`hs_client.c:480-493`), which is the refetch after
a first miss. Tor's answers are its own statements: the copy a directory
returned, as `HS_DESC_CONTENT` once it decoded (`hs_client.c:1685-1689`),
and `FAILED REASON=NOT_FOUND` when that directory does not have it. Every
fetch `FAILED` comes from an HTTP answer (404 `NOT_FOUND`, 400
`QUERY_REJECTED`, any other status `UNEXPECTED`, an undecodable copy
`BAD_DESC`; `hs_client.c:1660-1763`); a fetch whose circuit or connection
fails says nothing (`dirclient.c:713-727`), and its answer window decides
it.

- **Unconfirmed uploads are asked (SO-D12's run 4, 2026-11-14).** An upload
  ends `UPLOADED`, `FAILED` or `UPLOAD_REJECTED` only on a directory's HTTP
  answer (`dirclient.c:2803-2827`); one whose connection fails reports
  nothing, and a service closes its pending uploads, unreported, before it
  uploads again (`hs_service.c:3293`). In run 4, onion C's round left four of
  its eight current-period uploads unfinished. A check that asked only the
  confirmed four found our copy at each, and C read Reachable at 07:57:44Z;
  from 07:59:40Z to 08:04:23Z peers dialling C gave up three times after
  105 s waiting for its descriptor. Tor's own refetch asked one of the four,
  which never answered.
  So the round
  keeps every upload in one record (`UploadRounds::directories`,
  `RoundUpload`, `UploadEnd`), and the check asks them all. An upload still
  open is asked only once its own round is older than `Policy::round_wait`
  (§10 `TSR-M3`), the age at which the round's own probe goes ahead without
  it: younger, it may yet land. The probe waits for that before the list is
  drawn (above), but the list's request can queue behind another, and a pass
  that begins in between leaves its uploads in flight. So the driver reads
  which descriptors' rounds are still young in the same turn as the list
  (`Core::open_uploads`), and the check keeps that reading with the list
  (`OpenUploads` on `Input::DirectoriesDrawn`): a round may end while the
  descriptor is being read, and a later reading would be a different round.
  Tor starts a pass's uploads in one turn of its main loop, so the round's
  start is each upload's.

  **What has been shown, and what has not (Rick, 2026-11-15).** The
  condition, an upload left unfinished, has never been produced against a
  live daemon. The managed Tor has no control port (`launch.rs`: the owning
  controller's descriptor only), so nothing can cut its uploads without a
  hook in production code, and this design takes none. It is replayed
  instead: run 4's own lines, the daemon's debug lines, since the run kept
  no raw `HS_DESC` (`run_four_replayed_from_its_own_lines_is_a_miss`); and a
  rig's raw lines through the real parser: tor 0.4.9.14 on the floor device,
  one controller publishing a fresh onion and a second closing its upload
  circuits (`PURPOSE=HS_SERVICE_HSDIR`) to four directories of each
  descriptor (`a_cut_round_from_tors_own_bytes_is_a_miss`). In five trials
  no cut upload reported an end. A cut directory mostly answered the
  check's fetch `NOT_FOUND` and sometimes not at all; once, one returned
  our copy, its upload having landed before its circuit closed, which the
  check counts as found (`shekyl-dev`
  `data/tsr-acceptance/2026-11-15-pi-upload-cut/`).
  `ExcludeNodes` cannot make the cut: Tor uses a pre-chosen last hop on an
  upload circuit even when excluded (`circuitbuild.c:2180-2184`).

- **The copy must be ours (Rick, 2026-11-01).** A directory counts as
  holding the descriptor only when its copy's `revision-counter` is ours,
  read with the check from `GETINFO hs/service/desc/id/<onion>`
  (`control_getinfo.c:569`; `Input::DirectoriesDrawn`'s `ours`). A counter
  below ours is a stale copy and a miss for that directory: a later upload
  never reached it. A counter above ours is a newer copy, its own verdict
  ("Another publisher", below). A copy with no readable counter is excluded. That key gives the
  service's `desc_current` only (`hs_service.c:4222-4242`). A client asks
  for the current time period's descriptor (`hs_client.c:232`), and from the
  period's start to the next shared-random run, 12:00 to 00:00 UTC on the
  public network, that is the service's `desc_next`
  (`hs_service.c:2127-2139`), whose counter no control command gives. So
  ours carries its blinded key, read from the signing-key certificate's
  signed-with-key extension (`hs_service.c:1794-1796`), and only a copy of
  that descriptor is compared; a copy of the other counts by being there.
  Comparing every copy with `desc_current` made a healthy node miss twice
  and republish at 17:00Z on 2026-11-01 (§7). **A limit that stands:** from 12:00
  to 00:00 UTC any stored copy of `desc_next` counts as found, an older
  one included, since no counter of ours can be compared with it. With
  unconfirmed uploads now asked, a directory holding an earlier upload's
  copy reads as found in that half of the day, though clients may get an
  out-of-date descriptor there. The control port giving `desc_current`
  only is one more item for the Tor Project report. `GETINFO hs/client/desc/id`
  cannot answer this: the client cache holds one copy and discards a fetched
  one with a lower counter (`hs_cache.c:837-842`), so it cannot say which
  directory held what; `HS_DESC_CONTENT` carries each directory's copy.
  Without our own counter (Tor gave no descriptor) the check counts nothing
  and the probe alone decides.

- **Which directories count.** The check is the fetches it has sent. A
  line for any other directory, and an answer that arrives before the
  send, is not evidence: the rendezvous probe and the unscoped refetch are
  answered from this node's own cache and from a directory this check did
  not choose. The list holds, for each descriptor kept, the round the
  listing rule above names (`UploadRounds::directories`), each directory
  with the descriptor its `UPLOAD` named, so it holds the descriptor clients
  ask for whenever Tor has begun to upload it. Once a sent fetch's `REQUESTED`, or its
  answer, names the descriptor Tor's client asks for, a directory whose
  upload was a different descriptor is excluded, including one not yet
  sent, whatever its upload. A command Tor refuses, or a fetch
  the request queue withheld, is this node's failure to ask and is excluded
  whatever the upload: counting it would republish on a control hiccup.
  Otherwise the answer counts by the upload (Rick, 2026-11-15). After an
  upload Tor confirmed, an answer that says nothing about the copy (another
  `FAILED` reason, a counter that cannot be read) is excluded. After one it
  never confirmed, anything but our copy is missing: nothing shows the
  directory took it. Silence counts by the rule below. Each judged check
  says every directory at debug, one line each
  (`Action::DirectoriesSettled`): the directory, how its upload ended, what
  Tor said, and how it counted (`Counted`, `Exclusion`). The draw is part of the
  check: until the driver folds the list the verdict waits, including after
  the probe is already in hand. No list, because the check was dropped, is
  not an empty list and decides nothing.
- **Silence counts only when the fetch path is shown working (Rick,
  2026-11-16).** A fetch with no answer in its window says nothing about
  the directory when this node's own circuits are failing. The directories
  whose upload Tor confirmed are the control group: each was reachable
  minutes ago and stored the copy. Silence counts as missing only when more
  than half of the check's fetches of confirmed uploads of the descriptor
  clients ask for were answered, an answer being a copy or a `FAILED` that
  names the descriptor. Otherwise every silent fetch is excluded
  (`Exclusion::Silent`), confirmed or not. With no confirmed upload of that
  descriptor, silence never counts, and only an explicit `NOT_FOUND` does.
  An answer from a directory of the other descriptor proves nothing about
  the path to the asked one's. This is decided once, when the check
  settles, so an answer that comes late counts for the silent ones. On the
  floor device's control node (2026-11-15, start 2) the probe arrived, Tor
  reported a guard failing a large share of its circuits, one fetch at the
  other descriptor's directory answered, and the eight fetches of the asked
  descriptor's directories were silent, three of them confirmed: counted as
  missing, that check read Lost; the rule leaves it to the probe
  (`the_control_nodes_lost_check_replayed_reads_no_directory`). A rule that
  weighed answers against silent fetches would read a round worse than run
  4 (three found, five silent) as Held: the more directories lacked the
  descriptor, the less the check would see it. The confirmed directories do
  not move with how many lack it. **Stated costs.** A hostile directory can
  already answer `NOT_FOUND` for itself; it cannot turn other directories'
  silence into misses unless most confirmed directories answer, and honest
  ones decide that. The weak spot is a small control group: with one
  confirmed upload, that one directory decides whether silence counts. One
  confirmation in eight already deserves a republish, and the two-miss
  rule and the backoff bound what it buys. An attacker who silences every
  fetch leaves the check counting nothing, as before the check existed:
  the probe decides.
- **The verdict.** Reachable needs both: the descriptor at more than half of
  the counted directories (§10 `TSR-M12`), and the rendezvous probe
  arriving. Anything else is a miss, into the two-miss rule above; a second
  miss in which the probe arrived is `DescriptorNotFound`, one in which it
  did not, `ProbeTimedOut`. A check that counts no directory (the list is
  empty, every upload it reached was a descriptor no client asks for, or
  every fetch of the asked one was silent while the fetch path was not
  shown working) is decided by the probe alone and said once at info
  (`Action::DirectoriesUnmatched`), not a miss: it is the signature of
  uploads under a key no client asks for, and a republish would not change
  it. Outbound dropping while the check is open discards it, as a probe in
  flight is dropped at its bound: no refetch, and no inbound verdict.
- **Timing.** Each fetch draws its own 15 to 60 s delay
  (`Input::DirectoriesDrawn`, one CSPRNG draw per directory), counted from
  when the probe was scheduled. The list is drawn when the probe goes out,
  and a fetch already due then, because the probe waited for a round, goes
  out at once; a check is longer than before by at most that wait,
  `Policy::round_wait`. Its answer
  window is `Policy::probe_within` from the moment Tor accepts that
  `HSFETCH` (`250`, `Input::DirectoryFetchAccepted`). The send arms a
  provisional window, so a command that is never accepted still ends. A
  fetch that has come due waits its turn in the request queue (§4.11): until
  it is sent no window runs, and nothing Tor says about that directory
  counts. The
  window is the supervisor's wait for the `HS_DESC` line on the control
  connection. It is not the connector's dial deadline, not Tor's SOCKS
  timeout, and not the dialer's outage backoff
  ([`DIALER_OUTAGE_EVIDENCE_BRIEF.md`](DIALER_OUTAGE_EVIDENCE_BRIEF.md)).
  A fetch at every directory straight after each upload is the signature
  this section's jitter exists to hide.
- **It runs through this node's own Tor, so it shares this node's clock.** A
  descriptor this node uploaded under a key a correct-clock client would not
  ask for is found by these fetches as well. The clock is named from the
  consensus instead (below); what the check sees of a clock that went back
  is this node's own earlier copy above its counter, a newer copy whose
  cause the clock or the refused round names ("Another publisher", below).

**The clock (Rick, 2026-11-01).** Tor numbers each descriptor with the
seconds since the start of the shared-random run it uses, from its own
clock (`hs_service.c:3215-3270`), and a directory refuses a counter that is
not above the copy it holds (`hs_cache.c:185`). With this computer's clock
behind, every upload is refused and the directories keep serving the copy
from before, until it expires; Tor itself says nothing about its clock (the
VM run of 2026-11-01: no `CLOCK_SKEW` and 283 `UPLOAD_REJECTED`). So at each
liveness sample, Bootstrapping or Running, the consensus's `valid-after` is
compared with this machine's wall time (§4.2). Behind it by more than §10
`TSR-M13` names the clock: inbound is `Unreachable` with `ClockBehind`, said
as "This node's clock is at least N behind the Tor network's. Others may
not be able to reach this node. Check the date and time on the computer it runs on.", N
being `valid-after` minus the wall time, a lower bound. Outbound and `OwnTx`
are unchanged: outbound carried traffic throughout that run. A new Tor keeps
it, since its uploads come from the same clock. The first sample inside the
tolerance clears it, and nothing else is done: Tor's next rebuild takes a
counter above anything the directories hold, and the overdue rule covers a
schedule that stalled. The facet is then unknown until a probe judges it.

**Refused rounds.** A round of either descriptor in which more than half of
the uploads were refused (§4.2) is the clock's signature even when the
clock reads inside the tolerance: inbound is `Unreachable` with
`UploadsRefused`, said as "The Tor network is not accepting this node's
address right now. Others may not be able to reach this node." A round of
that same descriptor in which an upload succeeded, and which was not
refused, clears it, and its probe judges the facet. A round of the other
descriptor does not: its directories may hold no newer copy to refuse
against. A round in which no upload succeeded leaves refused uploads
standing: it is not a round of uploads, and Tor retries its own.

**Another publisher (Rick, 2026-11-21).** A directory that returns this
onion's descriptor at a counter above ours holds a copy this node did not
publish: Tor returns only a copy it decoded, which the onion's key signed, so
one such copy is proof that another holder of the key published it (a second
host on a persistent onion's key, `TSR-Q15`), or that this node did before its
clock went back. The check's verdict is then contested, whatever the other
directories hold, and the judge decides it at once, probe in or not: a named
clock or a standing refused round keeps its cause, since either is why this
node's own earlier copy sits above its counter, and a refused round names
itself over this cause. Otherwise inbound is `Unreachable` with
`PublishedElsewhere`, said as "Another computer is using this node's Tor
address and key, so peers may reach it instead of this node. Stop the other
one, or give this node its own key." No refetch and no republish: clients
reach whichever copy is newest, and a republish would only race the other
host's. A later check that finds no newer copy judges the facet again.
Our counter is the one read for the check, and this node's own Tor may
upload a newer revision of that descriptor after it: a newer copy of a
descriptor whose round began after the check was asked names no one
(`Exclusion::Republished`). That includes a round
that began while the counter was being read, since the read runs off the
loop and its reply is not ordered against Tor's events. The copy is not
counted, and the next check reads the counter afresh. Tor reports a round's
upload before any directory can return what it uploaded, so no answer of
the check's can come ahead of the round that explains it.

**No republish while it cannot help.** While the clock is named, or either
descriptor's latest round was refused, nothing is republished: a republish
replaces the introduction points, and the directories go on advertising the
old ones (the VM run's 36 republishes, each tearing down the points the
served copy named, so every stranger's dial failed at introduction). The
overdue check stands down, and no probe is scheduled or judged: the facet
already says what a probe could not change, and a probe's verdict would
overwrite it. Standing down does not move the descriptor's lifetime anchor,
so a check that came due while a republish could not help runs when one
can. A remedial republish already handed to the driver is not sent once
standing down; the anchor it moved is put back, and a hold it cleared stays
due when a republish can help. A probe or directory fetch already handed
over is dropped, and the open rounds can still schedule their probe once
standing down has cleared.

**Another publisher holds the send and the overdue check.** While another
publisher is named, nothing is republished, for the same reason a clock or
a refused round withholds it: a republish would only race the other host.
The overdue check stays hidden and its anchor stays where it is, so the
check does not treat a lifetime the directories have not broken as a failed
upload, and does not slide that anchor forward every lifetime. The probe
and the directory check keep running. Standing them down would leave
`PublishedElsewhere` with no later check that could clear it. A clock or a
refused round, once it names itself over this cause, stands the probe down
as above.

**Tor's network down (Rick, 2026-12-11).** A `Reachable` is the evidence of
a probe that came back. While Tor runs and says it cannot reach its network,
or that no directory answers (§4.2: `ExternalBlocked`,
`DirectoryUnreachable`), that evidence is from before Tor was cut off, and
inbound is `Unreachable` with `NetworkDown`, said as "Peers cannot reach this
node through Tor until Tor reaches its network again." after the outbound
cause's own sentence. Nothing is republished and no probe is sent: nothing is
wrong with the descriptor, and no probe is judged while outbound is not
usable. A facet already down for its own cause keeps it, and one still
`Publishing` stays so. When Tor's statement ends, which is when Tor clears
it, another cause replaces it or Tor leaves Running, inbound is `Publishing`
and a check is put at `probe_after_min` as at a wake (§5, "Resumed from
suspend"): a scheduled probe that can run moves there and none is stacked on
it. A probe in flight that can finish is that check. A judgment or a refetch
is evidence from before the statement ended: it is dropped, and the check is
a new one, so a directory answer held across the clear does not restore
`Reachable`. A check that cannot run yet — outbound is not usable, or the
cause that replaced the statement still stands a probe down — is owed, and
goes out once a probe can, at this end's own floor. A statement that begins
again drops that owed check. Arming it while it cannot run would have the
deadline drop it. A fetch a dropped check already sent is still Tor's to
answer, whatever dropped the check: the clear, a probe's bound passing under
the statement, a republish, or a probe that could not be dialed. That
answer does not count for the next check, and the next check does not ask
that directory until the answer arrives or its window ends; the window runs
from Tor's acceptance of the old fetch when that came later, and from the
wake when it was still running at a sleep. A window that ended is forgotten
at its end, with or without a check open, so a later wake does not start it
again. The next check's fetch then goes at its own drawn
moment, never earlier. `Reachable` returns with that check and not before.
No republish is sent while the statement stands, whatever asks for one: the
overdue check, a retry the backoff owes, or a send already queued, which is
withheld and its anchor put back. A lifetime that ran out during the
statement is due when the statement ends, not a lifetime after it, and a
retry is still owed. A clear with no such
statement standing is not that edge and schedules nothing: Tor says
`CIRCUIT_ESTABLISHED` often.

**The limit: an outage shorter than Tor's own detection is not seen.** Tor
handles Tor. The only signal is Tor's report, and its timing is Tor's own
tuning for an uncertain network; this node adds no timer and no probe to see
an outage sooner. On the floor device, with its link taken down under a
running Tor, Tor spoke 61 s later in one run and 991 s later in another
(2026-12-11): how soon depends on what Tor was doing when the link went.
Until Tor says so the facet stays `Reachable` on the last probe's evidence,
and its age says how old that is. This is the daemon's limit. A persona's
host also asks for a check of its own when nothing has come in through its
onion for `CHECK_SPACING` (`TOR_PERSONA_HOST_ROUND.md` §5; Rick,
2026-12-12), since Tor sometimes never speaks.

A republish has two triggers only: the overdue upload and the two-miss
rule.

**Republish backoff.** A republish uploads both descriptors. It waits for
its rounds, and the probe the first round with a success schedules, with
the directory check, judges it: that probe arrives only through the
descriptor clients ask for. A second ask meanwhile is owed, not sent. A
round with no upload fails it only when no other round is open and no
probe is judging it. A failed judgment (the two-miss rule again, its rounds
with no upload, a refused round, or no round within a lifetime) holds the next
republish for the current wait, which then doubles, from §10 `TSR-M14`
(300 s) up to the descriptor's lifetime (3 h). A confirmed Reachable resets
it. While a republish is waiting for its own round, only that round's probe
confirms it; an older probe, or the probe after a clock jump, can still find
the onion reachable and does not clear the republish's wait. A republish
owed while held runs when the hold ends. The gap stood with
a correct clock too: two misses republished at once, every time.

**Stated costs.** A failure Tor does not notice, and that causes no re-upload,
is caught at the next scheduled upload, at most two hours later; when no
upload comes, the overdue republish forces one at the descriptor's lifetime.
The cadence and the lifetime are Tor implementation constants, not
specification: the re-pin procedure (`RELEASE_CHECKLIST.md`, "Bundled Tor pin
current") re-checks both on every re-pin. The seven-day soak is the evidence
on whether the two-hour window matters.

Its timeout is not the dialer's 9.1 s Tor dial deadline:
26 of 100 cold dials on the measurement host exceeded it in PR-3's run A.
Residual, stated and accepted (Rick, 2026-10-23): our guard carries both
ends of the probe's rendezvous, since one Tor process draws one guard set
([`SP_T3_SKELETON_MEASUREMENT.md`](SP_T3_SKELETON_MEASUREMENT.md) SPIKE-F-12);
a guard that watches circuit shapes can correlate the probe's client
rendezvous with the service's, and learns this client hosts an onion, which
service-side circuit shapes already tell it. The only removal is a second
Tor, which is worse. The isolation pair does not change it. Checks now also
run after a failed dial, at most one per 15 minutes (§4.5a): at most four
more an hour than the scheduled one per upload round (every 60 to 120
minutes, about 0.7 an hour), so the guard sees up to about seven times as
many probe-shaped circuit sets. What it learns from each is the same.

That a Tor client can reach an onion hosted by the same Tor is the
expectation; `TSR-M3` verifies it before anything depends on it.

### 4.5a The onion-path reading (Rick, 2026-11-15)

The Tor Manager owns whether the onion path works. The dialer's judge asks
the Tor connector, and the connector's readings come from here. The reading
is the daemon's node layer's (`rust/shekyl-daemon/src/tor/node/mod.rs`,
`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3): it holds one reading, working or
impaired, and publishes it to the connector each time it changes
(`NodeEffect::Reading` → `Network::publish_onion_path`), under every `tor`
setting. The check is the managed Tor's
(`rust/shekyl-tor-control-client/src/supervisor/core/onion_path.rs`): the node
layer asks for it (`Input::CheckWanted`), tells it a fact it learned
(`Input::CheckAnswered`), and hears its verdict and whether Tor says it
cannot reach its network as the managed Tor's reports (`Report::Checked`,
`Report::Unreachable`).

| Reading | From |
| --- | --- |
| Working | a check in which the probe came back and the directory check passed (§4.5); an outbound onion dial that completed; a new inbound Tor session (§4.2) |
| Impaired | Tor's own statements that it cannot reach its network or that no directory answers (`ExternalBlocked`, `DirectoryUnreachable`); a failed check, which is the two-miss verdict, not a single miss |
| Never | a failed peer dial, a byte on a held session, or a session merely held. A check decided by the probe alone (`DirectoriesUnmatched`) is answered from Tor's own cached descriptor and is no fact either |

**On demand.** Asked for a reading after an instant it has no fact for,
the manager runs its check (§4.5, the same check, under the same gates) if
the last one began at least `CHECK_SPACING` ago; otherwise the answer waits
for the next check or the next fact, and the check is due when the spacing
has passed. One check runs at a time. A fact answers every failure before
its own instant, and the open want is the latest failure still unanswered,
so a fact between two failures answers the earlier and leaves the later one
waiting. A check is judged when it ends, after every failure already
waiting, so that result answers all of them. While Tor says it cannot reach
its network, the answer is impaired at once and no check runs. An on-demand check confirms no
republish: only a republish's own round does. Whenever a want waits and no
check starts, the next chance is due: a check in hand that ends with no
fact (the probe alone decided, or the check was dropped) leaves the want
asked again once the spacing from that check's start has passed. A want whose
own check ends without a fact waits out the reading wait: that check began
the spacing, so the next could rarely answer in time. A later failure's want
asks again.

**When the check cannot run.** While the clock is named, or the latest
round was refused, the probe stands down (§4.5), and the manager cannot
answer from a check. That is not impaired: this node's own onion is
unusable, which says nothing about its dials to others. A completed dial or
a new inbound session still answers; otherwise the failure is excused when
the wait runs out. The want is asked again one check's span later, so a
check runs once standing down clears.

**Values** (each an `Assumption` until the floor device measures it,
`DAEMON_RELAY_PRIVACY.md` §97):
- **`CHECK_SPACING`, 15 minutes** (Rick, 2026-11-15), "On-demand check
  spacing". Tor itself imposes no spacing on the check. At the pin, tor
  0.4.9.14, the client does not ask one directory for one onion again
  within 15 minutes (`REND_HID_SERV_DIR_REQUERY_PERIOD`,
  `hs_common.h:263`), but a fetch that names its directory,
  as the check's do, skips that memory and is not recorded in it
  (`hs_client_launch_v3_desc_fetch`, `src/feature/hs/hs_client.c:499`); a
  successful connection to the service clears it (`hs_client.c:384`); and
  tor never emits `QUERY_RATE_LIMITED`: a fetch fails only as `BAD_DESC`,
  `NOT_FOUND`, `QUERY_REJECTED` or `UNEXPECTED` (`hs_client.c:1700`,
  `:1720`, `:1744`, `:1763`). The memory binds only the refetch after a
  miss, which lets Tor choose the directory, and which then launches
  nothing, silently, once every directory was asked within 15 minutes
  (`hs_client.c:486-489`). The basis is the check's cost: each check asks
  every directory its round reached, and builds the probe's introduction
  and rendezvous circuits and one circuit per directory through this node's
  guard. At the spacing, no directory is asked for this onion more often
  than Tor's own client would ask it.
- **`CHECK_LONGEST`, 300 s**: one check from its schedule to its verdict.
  The probe's delay is armed when the check is scheduled. A round still
  young when that delay ends holds the launch for up to `ROUND_WAIT`
  (`HELD_PROBE_LONGEST`: the longest delay, then that hold, then the
  bound). The second probe is unheld (`PROBE_LONGEST`: its longest delay
  and its bound). A round already open at the schedule overlaps the first
  delay, and the check is shorter. A round that opens again for the second
  probe holds that one too (two held probes, 360 s); this span does not
  count it. A typical bound, not a hard one: a directory fetch's answer
  window runs from Tor's acceptance, and fetches wait behind the request
  queue's replies, so a check can run longer. The wait errs toward
  excusing, so a reading after it is not waited for. `REPUBLISH_AFTER` is
  the other clock: the round ages, then two unheld probes, measured from
  the round about to be judged.
- **`READING_WAIT`, 20 minutes**, "Tor path-reading wait": the Tor
  connector's declared wait, the spacing plus one check. A failure just
  after a check began waits out the spacing, then one check. With no
  reading by then, the judge excuses the failure.

**An operator's Tor.** There is no control port, so there is no directory
check, and no check can show the path working. The reading comes only from
completed dials and new inbound sessions, so on a settled node a dead
address's failures are excused until a dial completes or a peer dials in:
dead addresses fade slowly there (Rick, 2026-11-15).

**What a peer gains by dialing in.** A new inbound Tor session is a working
fact, so a peer can make the reading working at will, at the cost of a
full onion connection and handshake for each. That counts this node's
failed dials against their addresses during an outage of the onion path a
peer can still dial through: narrower than before 2026-11-15, when any
byte on any held Tor session, inbound included, counted.

### 4.6 The dialer

- `choose` reads the connector's outbound facet, the tip and the network id
  **before** it draws (`TSR-F1`). `dial`, the named draw, reads the same three
  before it draws. The owner loop draws through `choose`.
- While the facet is not `Usable`, the owner loop waits on the link, not on its
  wake timer.
- A Tor dial's failure goes to the lists by §4.2's reply table. An
  uncertain one asks the Tor connector for a reading taken after it; the
  connector's readings are the manager's (§4.5a), and it posts a want once
  per failure that has no reading after it. The Tor connector, not the
  dialer, reports completed onion dials and new inbound Tor sessions to the
  manager. The dialer publishes the Tor connector's tally, display only,
  for the quiet line (`TSR-Q14`). This node's own defect is never
  evidence.
- After a respawn the white list is intact (peers' onions did not change), so
  recovery is white re-contact, not discovery.

### 4.7 Launch and teardown

Launch (`TSR-Q7`, ruled 2026-10-15): Tor starts with `__OwningControllerFD`
naming its end of a connected socket pair. Tor treats that socket as an owning
control connection that is already authenticated, so the launch has no
`ControlPort auto`, no port file, no cookie authentication, no `TAKEOWNERSHIP`
and no `RESETCONF`, and no window between spawn and ownership. Parent death
closes the socket, which covers what `__OwningControllerProcess` was for.
Measured on Windows (2026-10-15): the inherited socket answered `GETINFO
version` (`250-version=0.4.9.13`) with no `AUTHENTICATE` sent; Tor opened no
control port of its own (`net/listeners/control` empty); closing our end
exited Tor in about 20 ms (C4); and the parent's `abort()` exited Tor cleanly
through the same path (C5).

The pair, its spawn window and the spawn lock are `shekyl-spawn`'s
(`rust/shekyl-spawn`: `pair.rs`, `spawn_lock.rs`, `inherit.rs`), a leaf crate
the managed launch shares with a GUI's launch of the daemon holding its owning
connection (`GUI_SYNC_LANE.md` GS-C3). Its contract: one lock per process, and
a holder only spawns under it. The Tor launcher (`control/launch.rs`) adds
Tor's control halves and errors around it.

- **Unix:** a `socketpair`. Tor's end is marked inheritable in the child only,
  in `pre_exec` (clearing `FD_CLOEXEC`), so no concurrent spawn can inherit it.
  The parent's copy keeps close-on-exec, and is closed before the spawn returns.
- **Windows:** a connected loopback pair. The parent's copy of tor's end is
  inheritable only inside the spawn lock, and that copy is closed before the
  lock is released, including when the spawn fails. Closing the handle is what
  ends the window: a failed inherit-bit clear still drops the socket while the
  lock is held, so the bit cannot outlive the guard.
  Every other Rust spawn in a process that itself launches a managed tor takes
  the same lock. A process that does not launch tor does not. The socket is not
  in its address space.
  `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` would name the handles one `CreateProcess`
  may inherit. It would not stop a different `CreateProcess` in this process,
  still passing `bInheritHandles` and still omitting a list, from inheriting a
  handle that is inheritable at that moment. The lock is that closure.
  Stabilising the list in `std` does not retire it. The C++ `tools::spawn`
  residual (DC-F12) stays outside the lock until that lane is gone.

The launch also passes `--torrc-file`, `--defaults-torrc`, `GeoIPFile` and
`GeoIPv6File`, each naming an empty file, and on Windows sets `SystemRoot`
from the operating system (`TSR-F17`).

Measured on Linux (2026-10-15, x86_64, the pinned 15.0.24 bundle staged to its
four pinned files, cleared environment with the loader path only): the
inherited socket answered `GETINFO version` (`250-version=0.4.9.13`) with no
`AUTHENTICATE`; `net/listeners/control` was empty; `config-file` and
`config-defaults-file` named the empty file; over three runs, closing our end
exited Tor in 2–19 ms (C4) and a parent's `abort()` left Tor gone within
6–28 ms of the parent's reap (C5). The harness is
`scripts/tor/validate_owning_fd_launch.py` in the Foundation's development
repository: it verifies the staged files against `config/tor_pins.json`
first, and runs on Linux and macOS. macOS is measured with it once a host is
set up.
`AvoidDiskWrites 1` and these join the closed option list, whose test fails
first, which is its purpose. Discovery and the pin gate run at every spawn
(`TSR-F6`).

The daemon's launch also passes `SocksTimeout`, 15 s inside the Tor dial
deadline (`TOR_DIAL_WITHIN_NANOS`, 120 s, so 105 s; typed as
`SocksTimeout::Below`, set from that constant, never a second number). Tor's
default equals the deadline, so a dial on a blocked link ended as Tor's
`0x06` or as the deadline's own timeout by race (§7, case A on 2026-10-25),
and the two classes count differently (§4.2). Inside it, Tor's reply always
comes first. Tor applies it locally; nothing on the network changes
(`TSR-Q9`). The wallet's tor keeps Tor's default. It joins the closed list
with its test (`the_managed_launch_surface_is_the_typed_options`).

Teardown, as ruled: close the owning control connection (Tor exits on its
close and, in the specification's words, "does not wait a while for circuits
to close"), wait within `SHUTDOWN_GRACE`, kill (`TerminateProcess` on
Windows), reap. No `DEL_ONION` precedes the close and no `SIGTERM` follows
it (Rick, 2026-11-08): the owned Tor's onions end with it, Tor raises
`SIGTERM` in itself when its owning connection closes, and Windows has no
signal to send. `DEL_ONION` follows `ProcessOwnership`, not the caller: an
attached Tor, which is not ours to end, still gets one per published onion
(`ProcessOwnership::teardown_lines`). A read-side fault records a death while
the write half is still open; that half is closed before the wait, and the
recorded death only classifies the exit. On Windows a copy of Tor's socket
end leaked into another child keeps the connection open (`TSR-F16`); the
grace's kill bounds that.
The routine is one; the directory's disposition follows from
why it ran. At a respawn the directory is kept (`TSR-Q1`), and after the run
of consecutive launch failures §1 names the next launch takes a fresh one. At
boot end it is renamed to a tombstone in the same parent (one metadata
operation, after the reap, so on Windows no Tor handle holds a file inside
it), handed to a blocking task that deletes it under the bound `TSR-M10`
sets, and swept at the next start. The bound is `TOMBSTONE_DELETE_BOUND`,
130 ms: ten times `TSR-M10`'s floor-device maximum. A delete that outlives it
costs only disk until the next start, and the daemon's runtime ends without
waiting for it. If the rename fails (a scanner holding a file
on Windows), the directory stays under its live name and the next start's
sweep removes it, with the failure logged. A directory the daemon drops
without a teardown is renamed the same way, and its tombstone is left to the
sweep. What a respawned Tor reads is the kept directory's `state`; when Tor first
writes it, and what a kill loses, is `TSR-M6`.

The public directory cache (`TSR-Q8`) is the one thing that outlives a boot,
and, with a persistent onion, that onion's guards (`TSR-Q15`).
The instance keeps a cache directory (mode 0700) in its root, beside the
per-boot ones. At
launch into a **fresh** directory, the launch copies in
`cached-microdesc-consensus`, `cached-microdescs`, `cached-microdescs.new` and
`cached-certs`, and nothing else, refusing any that is not a regular file,
that is reached through a symlink, or that is over its size limit; a refused or
missing file means that file starts cold. A respawn into the kept directory
copies nothing, because the directory already holds what this boot's Tor
fetched. At a clean stop, after the reap and before the tombstone rename, the
same four names are copied back, each written to a temporary name and renamed
over the old one, so a stop interrupted midway leaves either the old file or
the new one. A crash copies nothing back, and the previous cache stays. Tor's
`DataDirectory` is never the cache directory. The directory is
`tor-directory-cache`, which is not a name the per-boot sweep removes. The
limits are Tor 0.4.9.14's own, not a multiple of a measured size:
`MAX_DIR_DL_SIZE` (`(1<<24)-1`, in `src/feature/dirclient/dirclient.c`) is the
largest directory object Tor will download, and the consensus and certificate
files are twice that. The microdescriptor store and journal are eight times
that, because Tor appends every microdescriptor and rebuilds the store only
every 30 minutes (`CLEAN_CACHES_INTERVAL`), once the journal is at least
16 KiB and larger than half the store (`should_rebuild_md_cache`). Copy and
save read the opened file: a symlink, anything that is not a regular file, or
a file over its limit counts as missing and is not truncated. The copy into
the fresh directory is not synced: Tor reads the files at startup, and a
failed launch wipes the directory. The sync is the save's, before its rename. On Windows the
cache directory of a node its operator runs, or of a persona, is created
with an owner-only access list. Under the Windows service manager it takes
the service home's list instead (RT-W14 D3: Administrators, SYSTEM and the
service's own SID), as the guard state does, so the administrator who
removes the service with its data can delete them.

**The instance's root** (`TOR_SUPERVISOR_LIFT_ROUND.md` §5.2; Rick,
2026-11-28). Everything an instance writes or removes is inside its root:
the per-boot directories, the kept logs, the directory cache and a
persistent onion's guard state. The daemon's root is `<data-dir>/tor/`; a
persona's is `<wallet>.tor`. The host names the root (`InstanceRoot::at`,
or `InstanceRoot::in_service_home` for a node the Windows service manager
runs), and only the driver claims it, once, at its first launch, beside
the space check. On Unix the claim creates the root private (0700), or
refuses one that exists and another account can write. On Windows the root
takes the access list its parent passes down: an operator's data
directory, or a service home's (Administrators, SYSTEM and the service).
The claim takes an exclusive lock on its `instance.lock`, held while the
instance runs. On Unix the root unlocks it before it closes the file: a
child forked on another thread holds a copy of the lock file until it
execs, and a close alone would leave the lock held through that copy, so a
claim just after it would be refused as held. An unlock through any copy
releases it for all
(`a_dropped_root_is_free_while_a_copy_of_its_lock_file_is_open`). Nothing
is written in the root before the claim: a persistent onion's guard state
is read at the claim, not at the start. The sweep and every directory take
the claimed root, so no instance's sweep reaches another's directories. A
root another process holds, or one another account can write, ends the
instance (§5). One that cannot be made holds Tor as an unusable directory,
and the next launch claims again.

### 4.8 Identity across a respawn

The onion does not change across a respawn (`TSR-Q1`): the daemon republishes
it from the key it holds for the boot, minted at the start or, for a persistent
onion, read from the operator's file (`TSR-Q15`), which also keeps it across
boots. Nothing is republished to the peer
lists, and the brief's item 8 (identity churn on each respawn) is deleted.

### 4.9 Operator posture

No child and no control port. The route comes from configuration. Outbound
evidence comes from dial outcomes only. While outbound is down, the recovery
probe is a white re-contact at the backoff cadence (a failed white re-contact
leaves white unchanged, so the probe costs the lists nothing); with no white, a
seed. Inbound with `tor-onion` uses the same probe nonce through the operator's
Tor to the operator's onion. With `tor = off` there is no supervisor.

### 4.10 Log stream

`SETEVENTS` adds `NOTICE WARN ERR` beside the status and descriptor events.
They reach the instance through the bounded sink (`TSR-F2`), and it hands
each to its host as a `Said::TorLog`; the daemon writes them to its log
under `tor`, at Tor's own severity (`NOTICE` at `info`), prefixed `Tor:`,
with any control character replaced. The daemon's log is where Tor's account of a respawn
survives a restart.
The previous incarnation's file log is kept until the next start sweep (ruled):
it moves out of the `DataDirectory` to `ephemeral-tor-<id>.log` in the parent,
under the sweep's prefix (`TSR-F14`), so a crash loop keeps the last dead
incarnation's evidence and no Tor log survives into another boot's run. A
respawn into the kept directory appends to the same file (Tor opens its log
with `O_APPEND`), so the log of every incarnation in a directory's life is
in it. The
pinned Tor writes no onion address at `notice` or `info` (measured for the
wallet, `WALLET_SIDE_STORE.md:634`); the daemon's instance is re-measured once
(`TSR-M9`). The launch passes `SafeLogging 1`, Tor's default, so that the
scrubbing `TSR-M9` measured does not rest on the default (Rick, 2026-11-08):
operators paste the daemon's log into bug reports.

### 4.11 Runtime and timers

A host has one scheduler (Rick, 2026-10-13). Backoff, probe and evidence
bounds are timing-engine deadlines on one owner, which the instance
registers on its host's engine (`Start::engine`). The control actor runs on
a runtime built where every runtime is built; the instance's crate,
`shekyl-tor-supervisor`, builds none of its own. The policy core is written
sans-IO (events in, actions and the next deadline out), so it is testable on
`ManualClock`. The wallet's own supervisor is replaced by the shared driver
at `TSR-W3` (§11.1). Where the two need the same arithmetic until then
(backoff, the failure classes), that code lives in
`shekyl-tor-control-client`, which both already name; PWD-E9 forbids sharing
an instance, not a library.

The instance's driver waits on one queue and one doorbell (Rick,
2026-11-05; `rust/shekyl-tor-supervisor/src/driver/inbox/`). Discrete inputs
go to its queue, in the order they happened: Tor's events, a process's
death and its bootstrap transitions (one producer per process, tagged with
its generation), a probe's arrival, what the host asks of it
(`HostInput`: a want for a check, a fact that answered one, a cadence for
the posture line), the deadline, and the stop. State goes to a latest-value
cell, which rings the doorbell: the forward listener. The node's own facts
(the dial tally, the relay's verdict, the sessions each connector holds)
are the daemon's node layer's, in its own inbox (§4.5a). Producers never
wait. A host makes the instance's inbox and its ends before anything that
posts exists (`instance_inbox`): the daemon's network takes the probe sink
through the `SupervisorFeeds` the daemon hands it at start
(`NetworkParts::supervisor`), so the inbox is made before the network. A
producer that ends stops posting and ringing, and nothing in the loop waits
on its end, so a closed source cannot spin the loop (`TSR-M15`'s fault).
Only the host's owner (`InstanceOwner`) keeps the queue open; the queue closing is the stop, said once, and a
closed queue is not read again. The deadline has a producer too: it keeps
the engine armed for the deadline the loop wants and posts it, tagged with
the generation the loop gave it, when the clock reaches it. A deadline the
loop has since replaced carries an old generation and is ignored, so no arm
is cleared and armed again. Each pass folds the sleep the wait observed,
then every cell that changed, then the one arrival; an event posted before
a deadline is folded before it, and so is every arrival already queued
behind the deadline when the loop takes it. A deadline carries no fact: it
is judged at the moment it is folded, and what is queued behind it happened
before that moment, so a probe's nonce taken inside its bound is folded
before the deadline that would time it out, however long the loop took
over the pass before. Only what is queued when the deadline is taken goes
ahead, so a stream of events cannot hold it back
(`a_deadline_goes_after_the_arrivals_already_queued_behind_it`). Tor's
events are bounded in the queue at `EVENT_QUEUE_EVENTS` not yet taken
(`TSR-F2`); one past that is dropped and counted, and the count is the
round resync's.

**The loop never waits on Tor** (Rick, 2026-11-10). Every request to Tor
(the reap of an incarnation that ended, the launch, the event subscription,
the sample with its consensus clock,
`SETCONF AvoidDiskWrites`, a republish's `DEL_ONION` and `ADD_ONION`, the
refetch, the directory check and each directory fetch) is sent and the loop
goes back to its inbox. A task holding a clone of the control actor
(`ControlAsker`) runs it and posts the answer as an arrival, tagged with
the number the core gave the request (`Core::in_flight`); the loop folds
the answer's inputs and then `Input::Replied` with that number. The core
sends one request at a time, as when the loop awaited each one, so no
decision changes: the list is the whole decision, in the order the awaits
gave (a launch, then its subscription, then its first sample; `DEL_ONION`,
then `ADD_ONION`, and no add after a refused delete). A probe, a route
publish, and a progress line ordered after a request stay behind it until
that reply is folded
(`a_sample_is_folded_before_the_probe_the_publish_and_the_draw_it_queues`).
The reply's own decisions run before that tail, and a deadline that comes
due while a request is out joins the tail. A request, or a probe, that no
longer stands when its turn comes is withheld there. The reply bound is a core
deadline per request in flight, `Policy::reply_bound` (30 s) after the send
in the core's clock (awake time, restarted at a wake like every other
window); past it is `Cause::ReplyLate`, a process fault. An answer the core
no longer waits on is not folded, and what it holds is ended: a Tor
stopped, a directory retired. So
a status ask (`Supervisor::status`) and the stop are taken in the next pass
whatever Tor is doing, which is when an operator asks what is wrong
(`a_status_ask_and_the_stop_are_taken_while_tor_does_not_answer`). The
inbox wait is the only wait classified for a sleep.

The binary check is the drain's own wait, not a control request and not
that inbox wait (`driver/pin.rs`). It hashes a pinned directory, or runs a
system tor's `--version` and `--list-modules` up to their bound (TB-14).
Either one on the driver's task would hold the runtime's worker. The check
runs on the blocking pool; the loop awaits it and folds its input before
the drain continues, so a launch the check queues still follows it in that
pass. A stop posted during the check is taken when the drain returns to
the inbox. The check takes no in-flight number.

Three orderings the awaiting loop gave are the queue's own. The onion's
service and its upload rounds are set when `ADD_ONION` is sent, since Tor
uploads as soon as it takes the service and its `HS_DESC` events can reach
the inbox before the reply (`an_upload_before_the_add_onion_reply_is_read`).
One publication is out at a time: the onion stays owed until the add is
answered, and a sample deadline meanwhile asks for the one already out
(`a_publication_spanning_a_sample_deadline_is_sent_once`). A directory fetch
is open from its send (§4.5,
`a_queued_fetch_is_not_open_and_its_window_runs_from_its_send`).

The reap is a request like the others. A fault, or a hold, that ends an
incarnation that had launched sends `Action::Reap` after the take-down, and
the next launch waits behind it in the queue
(`an_ended_tor_is_reaped_before_the_next_launch`,
`a_late_reply_reaps_the_tor_it_was_asked_of`). The task closes the
owning connection, waits Tor's grace (`SHUTDOWN_GRACE`, 5 s), kills what is
still alive (the whole stop under `REAP_TIMEOUT`, 15 s), saves the directory
cache after a clean exit, and answers with the kept directory. A frozen Tor
that ignores the close holds the reap for the whole grace, and status asks
and the stop are taken meanwhile
(`a_status_ask_and_the_stop_are_taken_while_a_frozen_tor_is_reaped`). A
reap past the reply bound is late like any request; its directory is
retired when its answer arrives, and the next launch takes a fresh one.

The launch request covers everything between the send and Tor's first
control reply: the old directory's retirement when the launch takes a fresh
one, the stale-directory sweep, the space check, the copy of the directory
cache (`TSR-Q8`), the process start, and `GETINFO version`. It has no clock
of its own: the core's reply bound holds all of it from the send, in awake
time. The launch waits for Tor's first reply until the driver abandons it
(`HandshakeWait::Until`), which the driver does when the core gives up on
the request and at the stop. A Tor that has not answered is then killed and
reaped at once, and the launch's own task retires its directory
(`a_launch_the_core_gives_up_on_ends_its_tor`). The process start and the
wait for the first reply run before the control actor exists
(`TorControlClient::launch`): kameo logs every failed actor start as a
panic, so a launch that fails or is abandoned comes back with its own cause
and logs no panic beside it (`an_abandoned_launch_is_not_logged_as_a_panic`).
On the floor device, a cold
start with a fresh data directory, while the node generated its genesis
block, reached Tor's first event (after the version reply and the event
subscription) 1.4 s and 2.8 s after the daemon's first log line
(2026-10-31, `ffb7259051`, runs 0 and 1; shekyl-dev
`data/tsr-acceptance/2026-10-31-pi-floor/`). Those runs had no cache to
copy; the copy the launch makes took at most 0.063 s on the same device
(§10, the seeded start, 2026-10-22, not synced). So the reply bound holds a
cold launch on the floor device with an order of magnitude to spare.

Work that holds a Tor or a directory (a launch, a reap, and the end of what
a stale answer held) runs in order, each after the one before it has
finished. The next launch's sweep therefore never meets a directory a late
launch still holds. The stop is taken at once: it abandons a launch still
waiting, waits for the last of that work, and ends what any answer still
queued holds, so no Tor and no directory outlives it. A Tor that answered
and then froze keeps the stop for Tor's grace
(`a_status_ask_and_the_stop_are_taken_while_tor_does_not_answer`,
`a_status_ask_and_the_stop_are_taken_while_a_frozen_tor_is_reaped`).

One 30 s deadline (provisional, `Policy::alive_every`) does two jobs, and
they are different actions. While Running it is `Action::Sample`: one
`GETINFO` on the owning control connection. With the driver's 30 s reply
bound, a wedged Tor is a process fault within about a minute. A command
already in flight, such as `SETCONF AvoidDiskWrites=1`, is in flight, and that
sample waits behind it in the core's queue, each under its own bound. While bootstrapping it is
`Action::SayProgress`, logged as news. It is not `Action::Announce`. A named
cause keeps the cadence of its own events, and an origin-hold stays a
posture warning. The line names the percent, how long that percent has held,
and the bytes Tor read over a window that slides with every sample: it opens
on the newest sample at least `alive_every` old (the oldest, until there is
one) and runs to the moment the line is read, so its span is longer when a
pass held the loop. The line begins at the first progress deadline
and from then on is current at every directory sample (`sample_every`,
5 s), so a client polling Status reads it to within one sample, while the
log says it once per deadline. `traffic/read` rides the directory sample.
A count that moves backwards starts the window again.

Beside the line, Status carries the bootstrap's pace (Rick, 2026-10-24), a
typed word for a client to show: `Advancing` when the percent moved within
the window, `SlowButNormal` when it held and bytes arrived (a slow directory
mirror, normal), `Stalled` when a full window of samples brought nothing.
No word when the evidence cannot tell: no count, or less than a full window
of nothing. The pace is a description, never a cause. It stands beside the
cause, never instead of it, and the renderer composes both: a bootstrap
that stalls while Tor reports outbound blocked says the cause, its fix, and
the stall, so a client reading only the pace cannot hide the fix. The actor's bootstrap poll, every
500 ms, is `Input::BootstrapNoted`: the percent moves, and the sample
deadline does not. A notice that reset the sample would say "Nothing
arrived" through a download the sample never counted. Every ask goes over
the owning control connection only. The Tor connector reads the published
route and is not on this path (`TSR-Q9`).

A stop that arrives while a control ask waits drops the ask and folds
shutdown. The asks are the directory sample, the `SETCONF`, an onion
republish, and the `SETEVENTS` subscription once the child is up. The fork
itself is not dropped. `SHUTDOWN_GRACE` (5 s, then the kill) still bounds
the teardown. The 2026-10-23 run stopped in 5.2 s with Tor frozen.

### 4.12 C++

Nothing is added to C++. The probe reuses the existing self-detection call. The
route moves from the FFI-installed `tor_proxy` to the published link inside
Rust. The C++ managed-Tor path is gone: the daemon-configuration cutover
deleted `add_ephemeral_tor_zone` and `check_ephemeral_tor_liveness`, and the
four `shekyl_daemon_tor_*` exports, their header declarations and the blocking
facade they wrapped are deleted (Rick, 2026-10-17; §9). The Rust `main()` starts
and stops the managed Tor (#1088).

### 4.13 A host's descriptor fetch (`SF-D14`)

Rick ruled the rule (2027-01-01, `ARCHIVAL_SHARD_FETCH.md` `SF-D14`):
after a failed dial or a stall, the requester's Tor fetches the holder's
descriptor, under the requester's own time limit, and the redial goes
ahead whatever the fetch returns. An ask that ends `Failed` is asked
again within that limit, which counts every ask (amended the same day).
What follows is how this supervisor
carries it out, built by the Tor and Shard lanes; it is not part of the
ruling. The host asks
through `InstancePoster::fetch_descriptor(onion, done)`. This is not one of
the core's host inputs (LIFT_ROUND §3.4): the core does not see it, and it
is answered beside the status read. The driver sends `HSFETCH <onion>` off
the loop and answers `done` with one of four ends:

- `Received`: that fetch's `HS_DESC RECEIVED`.
- `Failed`: that fetch's `HS_DESC FAILED`.
- `NotLaunched`: Tor launched no fetch. An `HSFETCH` with no `SERVER=`
  launches at most one fetch, to one directory (tor 0.4.9.18
  `hs_client.c:499-510`). Tor launches none, and says nothing, when every
  directory it would ask was asked for this onion in the last 15 minutes,
  or when it holds no consensus (`hs_client.c:486-490`).
- `NotAsked`: no Tor is running, Tor refused the `HSFETCH`, or the
  incarnation ended before the answer. A closed `done` is the instance
  stopped.

Tor's own fetches of the same onion (a dial that found no descriptor)
write the same `HS_DESC` events, and one may be under way when the host
asks. Read as this fetch's end, its `FAILED` would end the ask early and
spend one of the requester's asks. The next ask may then launch nothing,
every responsible directory having been asked lately by this fetch and
Tor's own, and the redial would go on the old descriptor before its
limit. This fetch's events are told from another's by where the stream
carries them. Once the `HSFETCH` reply is read, the
task asks a fence, `GETINFO version`. Tor sends the `HSFETCH` reply before
it launches (`control_cmd.c:1496-1499`) and flushes the `REQUESTED` from
its main loop before it reads the next command (`control_events.c:449-492`),
so this fetch's `REQUESTED` falls after the `HSFETCH` reply and before the
fence's. The control read loop stamps every event and every command reply
with the number of events it routed before it (`ControlReply::events_before`),
and the task posts both replies' stamps: the window is the stream's own
order, not the order the arrivals reach the loop. The fetch's end is the
first `RECEIVED` or `FAILED` after its `REQUESTED` from the directory that
`REQUESTED` names. A `REQUESTED` outside the window, an end before it, and
an end from another directory are another fetch's. No `REQUESTED` in the
window is `NotLaunched`. A fetch Tor itself launched inside the window
cannot be told from this one, and its end is as good an answer: a fetch of
that onion, by this Tor, after the host asked. Tor chains such fetches
after a failure: when a fetch's directory connection closes, it launches
one at another directory unless one is pending or a usable descriptor is
cached (`dirclient.c:2889`, `hs_client_refetch_hsdesc`), and when no
directory is left it clears its record of the directories asked for that
onion (`hs_client.c:2265`, `purge_hid_serv_request`). So for an onion no
directory holds, asks after the first read `Failed` or `NotLaunched` by
timing alone. The fence is never pipelined
with the `HSFETCH`, since Tor answers both before it flushes the event. A
second ask for an onion whose fetch is open waits on that fetch.

The driver keeps no clock for a fetch. The host bounds its own wait, and
the redial does not depend on the answer. An ask whose host stopped
waiting is dropped at the next ask. A `REQUESTED` or an end dropped by the
full event queue (`TSR-F2`), or held past the fetch's own event cap, leaves
the fetch open until the host gives up or the incarnation ends.
`NotLaunched` is a window whose every event was delivered and whose hold
did not fill, with no `REQUESTED`. The other onion's events are not said in this
node's log: the holder's address stays out of it.

## 5. Rule-82 states

Each row is one typed cause the Status read carries (`TSR-Q12`). The cause's
detail is typed data: the skew as `ReportedSkew` (`SKEW` or `MIN_SKEW`),
the file the pin rejected,
whether the data directory is not writable or out of space, the open-file
limit and the count, and, when a restart repeats, the last exit. The
"Rendered from the cause" column is the one renderer's words for that cause
and its detail (`TSR-Q13`). `ManagedTorFix` is a separate field, the
connector acts from the posture table, and only a row where the managed Tor
is down carries any, with two exceptions. The version flag carries the
remedy for where this node's Tor comes from (Rick, 2026-12-24). Tor's own
statement that it cannot reach its network ("Outbound blocked", "No
directory reachable") carries `Operator` and `ClearnetOnly`, after the
version flag's remedy when the flag stands: once the connections Tor has
open are gone, an own transaction is held (`OwnTx`) until Tor reaches its
network, a blocked network and a Tor outage alike, and these are the
person's two ways to send before then. Both are the
person's act; the node applies neither (Rick, 2027-01-02; `TSR-Q11`).
Clock, directory and file-limit advice are that detail, not variants of
`ManagedTorFix`.

| State | Source | Shown as | Rendered from the cause | `ManagedTorFix` | Remedy |
| --- | --- | --- | --- | --- | --- |
| Outbound blocked | `BOOTSTRAP` warn with a `REASON` other than `CLOCK_SKEW`, `NETWORK_LIVENESS DOWN`, `CIRCUIT_NOT_ESTABLISHED`, or `Input::NetworkView` reporting `network-liveness=down` while Running (§4.2) | Degraded (outbound) | this node cannot reach the Tor network; check the date and time on the computer it runs on, then its firewall or network. The clock comes first: a wrong clock stops every handshake, Tor may name nothing more specific than the handshake (`DONE`, §7, the clock-ahead VM run of 2026-10-30), the date takes ten seconds to check, and NTP is unauthenticated, so a path attacker can move it. Bridges are `Operator`, not a managed-Tor option. The fixes follow this advice | `Operator`, `ClearnetOnly` (Rick, 2027-01-02) | wait; the person may take either fix |
| No directory reachable | `DIR_ALL_UNREACHABLE` | Degraded (outbound) | as above | `Operator`, `ClearnetOnly` (Rick, 2027-01-02) | wait; the person may take either fix |
| Clock skew | `CLOCK_SKEW SKEW=±s` (`ReportedSkew::Measured`), or `MIN_SKEW=±s` (`ReportedSkew::AtLeast`). A `BOOTSTRAP` problem whose `REASON` is `CLOCK_SKEW` comes with it and names nothing else: mapped to the blocked link, it overwrote this cause at every problem (§7, the clock-behind VM run of 2026-10-30). Cleared when Tor reaches Running. The consensus check clearing does not clear it, and does not let a block take its place: the check cannot tell the clock set right from a fixed consensus aging, or from a sleep, on every OS (`TSR-M8`; the process clock counts awake time, #1352). A `CLOCK_JUMPED` after the report does let a block take its place. A repeat of the same figure inside one handshake stretch (`Policy::clock_evidence_within`) leaves it there; a repeat after that stretch, or a different figure, names the clock again, once. Otherwise, with Tor stuck before Running, the sentence stays until Running or a respawn | Degraded (outbound) | one clock sentence (Rick, 2026-11-10): this node's clock is [at least] N behind, or ahead of, the Tor network's, N in days and hours from Tor's figure; while "Clock behind the network" stands too, others may not be able to reach this node; check the date and time on the computer it runs on | none | wait |
| Certificates out of date | §4.2's certificate lines, three or more, and `DONE` handshake problems naming three or more distinct relays, within `Policy::clock_evidence_within` (60 s), during a bootstrap. A measured `CLOCK_SKEW` stays named in its place. Once named it stands until Running, a respawn or `CLOCK_JUMPED`, however slowly Tor's lines come after (Rick, 2026-12-23) | Degraded (outbound) | Tor reports that the date or time on this node's computer looks wrong, so it cannot connect; check the date and time on the computer it runs on. While "Clock behind the network" stands too, its sentence is the one clock sentence, since it carries a figure | none | wait |
| Waiting on the Tor directory | the last `BOOTSTRAP PROGRESS` phase and when it was reached | Bootstrapping (the phase, and since when); the pace beside it (§4.11) | none; Tor is fetching the network's directory, and a slow mirror can hold it for minutes. With the pace: advancing, slow but normal, or stalled, with the bytes over the window | none | wait |
| Resumed from suspend | `CLOCK_JUMPED`; and, on every platform, the machine's sleep total (`Clock::asleep`, `P2P_TIMING_ENGINE.md` §8) moving more than `control::RESUMED_AFTER` (10 s) across the loop's wait, or that wait returning more than 10 s past the deadline it was armed with, whatever woke it; nothing else on the loop waits (§4.11). The process clock leaves a sleep out, so a wait is not late by one: the sleep total is what shows a suspend on Linux and macOS and an S3 sleep on Windows, and the late wait shows a stalled process and a Modern Standby's active time. The driver stores the total on the core (`Core::hear_asleep`) whenever it moved, however little, and before the pass answers: the core ages what other clocks age by it. The total is not an input. At a wake the dialer's timers fire too, so a dial result can be in its cell with the late deadline; the wait is classified, not what woke it (Rick, 2026-10-31). The queue keeps the order things happened in (§4.11): a control event posted before the deadline is folded before it, and one posted after waits its turn, so events cannot hold the deadline off. The driver folds `Input::Resumed` before what the wait returned (Rick, 2026-10-30) | Bootstrapping, briefly | none | none | re-evaluate now: one sample at once, and on `CLOCK_JUMPED` while Running one probe (§4.5, "Overdue"). Windows count awake time: at the wake the bootstrap's stall window and the stranded check's byte mark, the probe's bound, the quiet stretch, an open round's waits and the reply bound of the request in flight start again from the wake, and the sample and liveness cadences re-arm from it, so nothing that came due in the sleep fires. The next check is at the wake plus `probe_after_min` (Rick, 2026-12-05): a scheduled probe moves there, earlier or later than it stood, and with none in hand one is scheduled there under a round's gates, so the verdict from before the sleep is checked at once and `CLOCK_JUMPED` asks for no second one. Two things are not this node's own waits and do not restart: the age of a `Reachable`'s evidence, which adds the sleep since the probe came back (§4.1, `TOR_STATUS_CRATE.md` §5), and the descriptor's lifetime (§4.5, "Overdue"). A respawn backoff and a repeated announcement are left as they are. `Instant` counts through a sleep on Windows and stops on Linux and macOS (`TSR-M8`), so a waited timer is late on Windows and not on the other two; the windows follow the timer on all three. A sleep that ends within 10 s of a deadline is not seen; it adds at most that to a window |
| Stranded after a clock jump | `CLOCK_JUMPED` during the bootstrap, then neither the percent nor a known `traffic/read` moving for `Policy::jump_stall_after` (5 min), judged at a sample (a count Tor did not give is unknown, not a stall) | Restarting | Tor stopped making progress after this node's clock changed, and is being started again | none | respawn into the kept directory (§4.4) |
| Onion unreachable | two consecutive probes past their bound, the second after `HSFETCH`, or a directory check that misses twice (§4.5) | Degraded (inbound) | peers cannot reach this node through Tor right now, and its address is being published again; no fix, after the outbound cause and its fix when one stands | none | republish (`DEL_ONION`, then `ADD_ONION`) when the backoff allows; a refused republish is a process fault |
| Clock behind the network | `consensus/valid-after` ahead of the wall time by more than `TSR-M13` (360 s), at a liveness sample, Bootstrapping or Running (§4.2). Clears when a sample is inside the tolerance, including a fixed consensus that aged there. That clear does not retire a standing "Clock skew" | Degraded (inbound) | this node's clock is at least N behind the Tor network's; others may not be able to reach this node; check the date and time on the computer it runs on (N from `Status::clock_behind`). Beside "Clock skew" it is that row's one sentence, with Tor's figure. The bootstrap's progress line is not said while it stands, since it would carry the clock again | none | none: no republish and no probe until it clears |
| Uploads refused | a round in which more than half of the uploads ended `UPLOAD_REJECTED` (§4.2) | Degraded (inbound) | the Tor network is not accepting this node's address right now; others may not be able to reach this node | none | none: no republish and no probe until a round in which an upload succeeded is not refused |
| Tor's network down | Tor says it cannot reach its network, or that no directory answers, while the onion stood `Reachable` (§4.5) | Degraded (inbound, with the outbound cause) | after the outbound cause's words: peers cannot reach this node through Tor until Tor reaches its network again | the outbound cause's | none: no republish and no probe while the statement stands, and the overdue republish waits without moving its anchor; when the statement ends, `Publishing` and one check at `probe_after_min`, owed until a probe can run |
| Guards refused | a persistent onion's first guard pin on this Tor, its `SETCONF` refused (§4.4, guard pinning) | Degraded (inbound) | Tor refused this node's guard settings, so its address is not published; a fault in this release, to report; the node keeps trying | none | no publish; retry the pin at the cap; never respawn |
| Guards unfilled | a persistent onion's first guard pin on this Tor, its set not filled from Tor's view (§4.4, guard pinning) | Degraded (inbound) | Tor does not yet know enough of the network to choose this node's guards, so its address is not published yet | none | no publish; retry the pin at the next consensus; never respawn |
| Tor exited or wedged | exit, EOF, reply bound | Restarting | none unless repeated; then the count and the last exit, and where the previous log is | none | respawn |
| Tor install defect | the pin gate at spawn, or on a system-tor target the system tor's check (TB-14) | Restarting (held) | the file that failed the pin or the check, and why. The binary is not executed | `RestoreManaged` (`SystemPackage` on a system-tor target), plus the fixes the posture table offers | retry at the cap; the message repeats once per cap |
| No Tor installed | discovery finding nothing | Restarting (held) | No Tor was found. `tor-file` may name a bundle that passes the pin, or on a system-tor target a tor that passes its check | `RestoreManaged` (`SystemPackage` on a system-tor target), plus the fixes the posture table offers | retry at the cap; the message repeats once per cap |
| Data directory unusable | the root's claim at a launch (the directory cannot be made or opened), the launch's own directory (it cannot be made in the root), or the pre-spawn check | Restarting (held) | the path is not writable, or out of space: the path, the free space and what Tor needs (its write headroom, 32 MiB from §10's microdescriptor set, plus the bytes the directory-cache copy would write when the spawn takes a fresh directory) | none | retry at the cap |
| Tor's directory in use | the root's claim at the first launch: another process holds its `instance.lock` | the node stops (`SupervisorEnd::TorRoot`) | Tor's directory, named, is in use by another process | none | stop that process, or pick another directory |
| Tor's directory open to other accounts | the root's claim at the first launch: the directory exists, and its group or world can write it | the node stops (`SupervisorEnd::TorRoot`) | Tor's directory, named, can be written by other accounts on this machine, with its mode | none | remove group and world write from that directory, or pick another directory |
| Open-file limit reached | `TOO_MANY_CONNECTIONS` | Degraded | the limit and the count; raise it, in the platform's terms | none | wait; retry at the cap |
| Tor version flagged | `DANGEROUS_VERSION` | announcement, the `flagged` fact beside any cause (IG-Q70) | The Tor network no longer recommends this Tor version. | `UpgradeShekyl`: a release re-pins Tor (TB-10), never Tor itself; `SystemPackage` on a system-tor target, whose Tor the system's packages update (TB-14) | none |

A fresh spawn sweeps what earlier incarnations left before that space check:
their directories, tombstones and kept logs. A directory kept for an in-boot
respawn wears the same prefix and is spared. When a run of failed launches
replaces it with a fresh one, the sweep runs first and the replaced directory
is retired after it, so its log stays (§4.10). The cache figure is the bytes
the copy would write: the four public names, each a regular file within its
limit. A staging partial is already on the disk the probe reads. A file over
its limit is refused whole, so it adds nothing.

Rule 81 applies to every message: the words name what the operator sees and
can do, not Tor's vocabulary. While the managed Tor is not running, the
renderer composes this row's words with the `ManagedTorFix` values the
posture table offers (`TSR-Q10`); while Tor says it cannot reach its
network, with `Operator` and `ClearnetOnly`. It says "clearnet-only" only
for the operator's `ClearnetOnly` act. Bridges are `ManagedTorFix::Operator`:
Shekyl supports a bridge in the operator's own Tor and neither builds nor
bundles one, so no setting names a bridge (Rick, 2027-01-02).

## 6. Rejected alternatives

Every question of this round is ruled (§1).

### Ruled out (Rick, 2026-10-14 and 2026-10-15)

- **A new identity per respawn** (fresh directory and fresh onion): a guard
  re-roll on demand for whoever can cause a respawn, a livelock on a slow
  link (`TSR-F7`), and churn in every peer's lists.
- **Guards persisted across boots, for a per-boot onion:** no reduction in
  expected exposure; a guard file on disk, and one hostile guard linking every
  boot's onion. A persistent onion keeps them (`TSR-Q2`, `TSR-Q15`).
- **Respawn on a degradation bound:** a respawn fixes only process faults, and
  hands the cause of any other degradation a re-roll.
- **Tor state, since and count in Health:** links an RPC endpoint to the
  onion's lifetime.
- **A probe on a deadline of our own** (evidence age): bookkeeping that Tor's
  upload rounds make unnecessary.
- **`__OwningControllerProcess`, `TAKEOWNERSHIP` and `RESETCONF`:** a
  control port, a cookie and a window between spawn and ownership, all of
  which the inherited owning socket removes.

## 7. Acceptance

Linux, Windows, macOS; the Pi 4 is the Linux host for the soak. Each case
asserts the announced transitions, the recovery, the RPC fields, **and that the
gray list is unchanged by the outage**. TB-11's launch test is
`tor-pin-verify`'s Windows and macOS entries; on both platforms these cases
are the supervisor's acceptance tests (`TSR-F15`). The respawn case runs in
the Windows CI job beside the boot-and-stop smoke test (#1072), and in
`tor-pin-verify`'s macOS entries.

**Linux run, 2026-10-23** (the development workstation, `shekyld` from `dev`
`34397ac08` with the pinned bundle beside it, testnet, a managed Tor):

- **Cold start:** Tor bootstrapped in 314 s, past the old 300 s deadline, and
  the route and onion were published within a second of 100 %.
- **Kill the Tor child:** route withdrawn at once, Tor respawned with its
  directory kept, the route back and the same onion republished 5 s after
  the kill.
- **Wedged Tor:** undetected for five minutes. In steady Running nothing asked
  Tor anything, so the reply bound never armed. The liveness sample (§4.11)
  is the fix; with it, the route was withdrawn 70 s after `SIGSTOP` (the pending
  `SETCONF` held the queue for its own bound), and Tor respawned with the
  same onion 3 s later.
- **Daemon stop:** one stop path, Tor torn down 0.33 s after `SIGTERM`, no
  orphan, the per-boot directory swept, the directory cache saved.
- **Seeded start:** the next boot had Tor up 4.1 s after start, with a new
  per-boot onion.
- **Seen, not a case:** during the five-minute cold bootstrap the daemon's
  log said only that the dialer waits; nothing named Tor's progress. The
  progress line (§4.11) fixes it.
- **Stop while Tor is frozen,** with the fix: `SIGTERM` six seconds into a
  liveness sample's wait stopped the daemon 5.2 s later (the teardown's
  grace), with no fault recovery first.

**Linux run, 2026-10-24** (the same workstation, #1170's build; `pasta` and
`unshare` namespaces, no root):

- **Outbound blocked while Running (10 min):** no respawn; dials resumed 5 s
  after the unblock; **nothing announced** while blocked. Tor sent no
  `NETWORK_LIVENESS DOWN` (connects failed at once and Tor's liveness reads
  circuit-build timeouts), and §4.2's dial-outcome input was not wired.
  Under `TSR-Q14` the dials stay display: Tor's statements, now including
  `CIRCUIT_NOT_ESTABLISHED` and the sampled `network-liveness` and
  `status/circuit-established`, name the cause, and when Tor says nothing
  the posture line states only that no Tor connection is open or opening.
- **Tor down at start, restored address file:** the cause announced, no
  respawn, all six onion entries in gray through the outage.
- **Disk filled while Running, then a kill:** the respawn into the kept
  directory came up in 3 s. That was the build before the pre-spawn space
  check. Since that check, a respawn into the kept directory needs Tor's
  write headroom too (32 MiB, §5, "Data directory unusable"), and on a full
  disk it is held at each cap until space returns (the Windows and macOS
  runs of 2026-11-08, below).
- **Boot on a full disk:** held, then the retry launched Tor anyway (no space
  check), which stuck at 40 % until killed. The pre-spawn space check above
  is the fix.
- **Crash loop:** backoff 1, 2, 4, 8, 16, 32, 60, 60 s; never gave up;
  recovered. A death right after a recovery waited a minute to be said; the
  backoff never reset. Both fixed as §4.4 now says.
- **Binary replaced on disk:** the running Tor unaffected; after its death
  nothing unverified spawned and the refusal named its fixes; restoring the
  file recovered at the next retry.
- **Slow link:** needs `tc`; run on the floor device (below).

**Re-run, 2026-10-24** (the fixes' build, 4f90d40b7):

- **Boot on a full disk:** held at once with the path, 16.4 kB free and
  69.7 MB needed (headroom plus the directory cache); no Tor launched. After
  the space was freed, the retry at the cap brought Tor up in 3 s.
- **Crash loop:** four quick deaths took the backoff to 8 s. A repeat of the
  same cause waited for the cap; each change was said within 15 ms. A death
  after 70 s of usable outbound respawned after 1.2 s (the backoff started
  again). A death 5 s after a recovery respawned after 2.2 s (no reset
  inside a cap).

**Refuse block under `TSR-Q14`, 2026-10-25** (#1188's build; the default
route deleted for 10 minutes, so every connect fails at once):

- **What Tor said:** nothing. No `NETWORK_LIVENESS`, no
  `CIRCUIT_NOT_ESTABLISHED`, no bootstrap problem, and its sampled view
  stayed `network-liveness=up`, `status/circuit-established=1` throughout.
- **What the operator saw:** the neutral line only, 4 min 28 s into the
  block ("No connection through Tor is open, and none has opened in 5 min
  23 s"). No cause, no respawn.
- **Dials:** every Tor dial in the block ended at Tor's `0x06` at 105–106 s,
  never at the dial deadline; the first got `0xF0`, the descriptor fetch
  failing locally. A dial opened 6 s after the unblock.
- **A silent drop** cannot be made with `pasta`; it ran on the floor device
  with `tc` (below), and Tor was silent there too.

**Clock skew and suspend, a Linux VM, 2026-10-30** (a throwaway KVM guest,
Debian 13; `shekyld` at `176b9d751` with the pinned 15.0.25; testnet,
clearnet off; shekyl-dev `data/tsr-acceptance/2026-10-30-linux-vm-clock/`):

- **A day ahead:** Tor bootstrapped cold in about 19 s and stated nothing
  about its clock; no cause was named. The node synced testnet through
  Tor, and the first probe in a real daemon arrived through the C++
  inbound handshake in 8.2 s.
- **Three days ahead:** Tor stated only handshake failures (`DONE`); its
  log said "Received a bad CERTS cell: At least one certificate expired."
  with no relay named. The blocked link's words told the operator to
  check the firewall; they now put the clock first, and three such lines
  with three relays' closed handshakes name the clock (§5, "Certificates
  out of date"). After the clock was
  set back, Tor reported the jump, moved from 14 % to 15 %, and sat with
  no connection for 25 minutes; a respawn into the kept directory
  bootstrapped in 7 s. That case is now a Process fault (§4.4,
  "Stranded after a clock jump").
- **Three days behind:** Tor named the skew outright (`CLOCK_SKEW
  SKEW=-259200` and `REASON=CLOCK_SKEW` problems). The supervisor named
  the clock, and the problem's `warn` overwrote it with the blocked link
  at every problem; a `CLOCK_SKEW` reason no longer does.
- **Suspend, five minutes in S3:** Tor reported the clock jumped 305 s
  forward and rebuilt its circuits in 7 s; no respawn and no late reply.
  The sample after the jump read no circuit and named a block for those
  7 s, in a sentence that also said Tor carried the traffic. "No circuit"
  no longer names a block, and the renderer no longer says the link
  carries traffic beside a cause that says it cannot.
- **Set back a day while Running:** Tor reported the 86 399 s backward
  jump, rebuilt its circuits in 1.6 s, and carried the traffic for the
  next 4 h 40 min with no respawn and no cause. A backward jump while
  Running needs no stranded trigger of its own. Tor's next descriptor
  upload came 4 h 39 min after the jump, against its 60 to 120 min
  cadence: it was scheduled on the clock that ran ahead. The probe
  follows rounds, so the inbound facet rested on the evidence from before
  the jump until then; the next probe arrived.
- **Set back a day while Running, with the probe at the lifetime,
  2026-10-31** (#1232 at `d1501ac1a`; shekyl-dev
  `data/tsr-acceptance/2026-10-31-linux-vm-overdue/`): the jump's probe ran
  18 s after Tor reported the jump and arrived. The lifetime check fired 3 h
  after the last upload, and its probe arrived too: a fresh client on a
  correct clock still connected at 3 h 15 min and got `0xF0` (not found)
  from 3 h 27 min to the end of the watch, the directories' 30-minute
  cleanup (§4.5, "Overdue"). That is why the check publishes the onion
  again instead of probing. From 3 h 27 min the onion stayed unreachable to
  that client after two uploads made on the clock a day behind, while every
  probe this node ran arrived: the cause is the clock investigation's (§4.5,
  "The directory check").
- **Set back a day while Running, then set right, under the clock ruling,
  2026-11-01** (#1249 at `dcad16f7c`; shekyl-dev
  `data/tsr-acceptance/2026-11-01-linux-vm-clock-ruling/`).
  - The node was Reachable on its first probe at 17:29:33. The directory
    check counted copies of `desc_next` by presence (§4.5).
  - The clock was set back at 17:31:12. In the same second the node said
    "This computer's clock is at least 23 h 28 min behind the Tor
    network's. Others may not be able to reach this node. Check this
    computer's date and time.", with inbound `Unreachable(ClockBehind)`.
  - For the next 4 h there was no republish, no probe and no overdue. A
    stranger on a correct clock connected at every try until 21:00. It got
    `0xF0` from 21:10, when the copy expired at the directories' cleanup,
    not `0xF2`: no introduction point was torn down.
  - The clock was set right at 21:32:50. The name cleared at once, the
    next round's upload was accepted at 21:33:01, Reachable followed at
    21:33:59, and the stranger connected again from 21:40.
  - Earlier the same day, on a correct clock at 17:00Z, the check had
    compared every copy with `desc_current`. It missed twice and the node
    republished, with the next republish held 300 s by the backoff. That
    is the finding behind §4.5's "The copy must be ours".
  - A round of eight `UPLOAD_REJECTED` at 19:47 stayed open five minutes:
    the coalescer read an upload's `FAILED`, which carries the descriptor
    id, as a fetch's (§4.5, the two-miss rule's paragraph). This run's
    facet stood on the clock throughout.
- **Seen in the stop path, not this round's:** the C++ remnant's
  teardown threw `std::out_of_range` from `on_connection_close` on most
  stops, caught. Its FOLLOWUPS row closed with the remnant
  (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §3; the stop now ends with the Rust
  node's close, timed in the log).
- **The stop after a clock set back (2026-11-01, shekyl-dev
  `data/tsr-acceptance/2026-11-01-linux-vm-stops/`).** Every stop that
  never exited on the VM followed a backward change of the wall clock
  while the daemon ran. The stop was polled through
  `epee::misc_utils::sleep_no_w`, a 100 ms sleep to a deadline on the wall
  clock, and `Daemon::run` joined that poller: with the clock a day back,
  the poll slept a day. The hung threads waited in `futex` with
  `FUTEX_CLOCK_REALTIME`. Now the stop signals the one daemon `run` has
  registered, and that registration is dropped on every exit before the
  daemon is destroyed. No thread under `src/` or `contrib/` sleeps until a
  wall-clock deadline: `scripts/ci/check_wall_clock_waits.py` fails on
  `sleep_no_w`, `get_system_time`, `deadline_timer`, and `timed_wait`.
  Elapsed-time comparisons still read `universal_time` (FOLLOWUPS); a clock
  set back stalls those comparisons and does not block a thread. On the VM,
  before: 3 untouched stops exited in 3.1 to 12.0 s and 3 of 3 after the
  clock was set back a day hung past 120 s. After: 3 untouched stops took
  1.0 to 2.0 s and 5 of 5 set-back stops 1.0 to 4.0 s, inside the unit's
  90 s stop timeout.

**Slow link and silent drop, the floor device, 2026-10-31** (Pi 4, Ubuntu
26.04.1 aarch64; `shekyld` built natively at `ffb7259051`, the build the
seven-day soak runs, whose supervisor, Tor crates and dialer are unchanged
in the merged #1222; the pinned 16.0a14 aarch64 bundle; testnet, clearnet
off; faults on a network namespace's link only; shekyl-dev
`data/tsr-acceptance/2026-10-31-pi-floor/`):

- **Baseline:** a cold bootstrap took 9 s and about 2.0 MB.
- **Slow link, 40 kbit both ways, cold start:** bootstrap took 548 s, past
  the old 300 s, with no respawn and no Tor warning. Tor's percentage held
  for 3 min 1 s on the consensus and 3 min 35 s on relay descriptors; every
  30 s the operator saw the percentage, the bytes that arrived, and "a slow
  directory mirror can hold this for minutes". A slow bootstrap is not a
  fault in any class (`TSR-F7`), so no slower rate needs its own run.
- **Silent drop, 10 minutes while Running and synced:** Tor stated nothing
  about its network (no `NETWORK_LIVENESS`, no `CIRCUIT_NOT_ESTABLISHED`,
  no warning); its only lines were "Rend stream is 105 seconds late" as
  each dial reached `SocksTimeout`. Every session closed 2 min 10 s in;
  the neutral line came at 5 min 41 s; no respawn. Twelve dials in the
  block, all ending at Tor's `0x06` at 105 s. Traffic was carried again
  2 min 44 s after the unblock: every candidate was waiting out its first
  cooldown. With the refuse block this is the data for a Tor Project
  report.
- **The lists through the drop:** no address was lost, but all six white
  entries were demoted to gray during the block and returned 10 minutes
  after it. The quiet guard never engaged (it needs 13 unopened attempts
  on Tor; the block made 12), so each failed white test demoted. That is
  the dialer lane's, in its outage-evidence round (Rick, 2026-10-31); this
  supervisor's behaviour is unchanged.
- **Stops:** both exited 1.1 s after `SIGTERM`, one after 67 minutes
  including the drop.

**macOS, 2026-11-08** (the macOS build host, Mac mini M2 Pro, macOS 27.0.1,
arm64; the signed 15.0.26 bundle; `shekyld` built there; testnet, clearnet
off; shekyl-dev `data/tsr-acceptance/2026-11-08-macos/`, commits `042ef17`,
`9a48388` and `a3c0f9c`):

- **The first run found `TSR-F18`:** 61 s after a cold start the node's first
  probe of its own onion made Tor solve a proof-of-work puzzle, and the
  hardened runtime killed Tor in the compiled hash (§3). Every later case ran
  on #1310's build, which passes `CompiledProofOfWorkHash 0` on macOS.
- **Kill:** respawned 1.1 s after `kill -9`; the next probe arrived.
- **Wedge (`SIGSTOP`):** "Tor stopped answering" 66 s after the stop; a new
  Tor was up 3 s later.
- **Crash loop:** respawns 1.1, 2.1, 4.2 and 8.2 s after each kill; a death
  after 70 s of usable outbound respawned after 1.1 s (the backoff started
  again), one 5 s after a recovery after 2.1 s (no reset).
- **Binary replaced, then a kill:** refused by the pin 1 s after the kill,
  again at the cap; nothing unverified ran; restored, up 3.7 s later.
- **Disk:** filled while Running then a kill, held at each cap ("has 7.2 MB
  free and Tor needs 33.6 MB"); a boot on the full disk started no Tor, and
  Tor started 16 s after space returned.
- **Stops:** `SIGINT` and `SIGTERM` in 0.16 to 0.17 s, no Tor left, Tor's log
  kept; after `SIGKILL` of the daemon Tor ended on its own within 31 ms, and
  the next start swept what was left.
- **Not run that day:** outbound blocked, Tor down at start, the slow link
  and the clock, which need `sudo` (`pf`, `dnctl`, `date`): they ran on
  2026-11-09 (below). Suspend, because another session on the host holds a
  sleep assertion (`TSR-M8` measured the clock
  across a sleep there). Upload failure and the introduction flood are best
  effort.

**macOS, 2026-11-09: the cases that need `sudo`** (the same host; the
signed 15.0.26 bundle; `shekyld` built there at `91135efd5`, which holds
#1310 and #1318; testnet, clearnet off; `sudo` only for `pfctl`, `dnctl`,
`date`, `systemsetup` and `sntp`, granted for the run and removed after;
shekyl-dev `data/tsr-acceptance/2026-11-09-macos-sudo/`, commit `862cec2`):

- **Outbound blocked 10 min while Running (a `pf` anchor dropping every
  outbound packet beyond the LAN):** no respawn, no cause named, the neutral
  line once (the build's "Nothing has come through Tor for 2 min 16 s …",
  now split by what the dialer knows, §4.2). Tor's network liveness did not
  change: no `NETWORK_LIVENESS` event in the whole four-hour run (its only
  network statements were the two at the bootstrap that cleared), and the
  liveness sample never read `network-liveness` down, which with no cause
  set would have named the blocked link. Tor logged failed connections
  (95 by 4 min in, 136 by 11 min) and nothing else. With the Linux refuse
  and blackhole blocks this is the data for the Tor Project report, which
  keeps the request for a liveness statement during a silent block (Rick,
  2026-11-10). A descriptor round ended 2 min 39 s after the unblock and a
  probe arrived 3 min 32 s after it.
- **Tor down at start (blocked before the start, for 4 min):** no respawn,
  gray intact (six onion entries at 1 and 4 min); "This machine cannot reach
  the Tor network …" named once, 3 min 47 s after the start, at Tor's tenth
  failed connection. Tor was up 1.1 s after the unblock and a probe arrived
  2 min 4 s after it.
- **Slow link (two `dnctl` pipes at 40 kbit/s, measured 3.8 kB/s), cold
  start on a fresh data directory:** up after 21 min 40 s; one Tor
  throughout, no respawn and no kill. The progress line every 30 s carried
  the percentage and the bytes, and while a percentage held, "a slow
  directory mirror can hold this for minutes."; no cause named.
- **Clock a day ahead at start** (network time off, the clock moved with
  `date -u`): up, a probe arrived, nothing named, as on Windows and the
  Linux VM.
- **Clock three days behind at start:** not up in 4 min; no respawn.
  **Finding (Windows's, again; fixed, §4.4):** the line was said 18 times in 4 min, 2 to
  42 s apart, as Tor's skew reports arrived with -258357, -259201 and
  -259202 s. Each carries the cause's sentence with the raw seconds beside
  "at least 2 d 23 h behind"; five also add "cannot reach the Tor
  network", set off by one `NOROUTE` among the skew reports.
- **Set back a day while Running, then set right after 5 min:** named once
  (inbound `ClockBehind`, "at least 22 h 39 min behind"); no respawn. Set
  right, the name cleared in the same second, a descriptor round ended 14 s
  later and a probe arrived 52 s later.
- **A slow link while Running (seen, not a case):** with 40 kbit/s pipes on
  for 29 min under a node that had been Reachable, Tor reset its circuit
  timeout, a descriptor round reached 4 of 8 directories, and a probe
  missed. The node said "Peers cannot reach this node through Tor right
  now. Its address is being published again."; the next probe arrived
  2 min 25 s after that line, with no respawn.
- **Stops:** `SIGTERM` in 0.15 to 0.17 s, no Tor left, Tor's log kept. The
  acceptance script started each node in the background, so the node
  inherited `SIGINT` ignored, said so at start and kept ignoring it, as
  ruled: the first try's `SIGINT` stop left a node running, and `SIGTERM`
  stopped it 3 h 43 min later in 0.15 s.

**Windows, 2026-11-08** (Windows Server 2025 Datacenter VM, x86_64; the
pinned 15.0.25 `tor.exe`; `shekyld` built there at `8d78bbacfb`; testnet,
clearnet off; shekyl-dev `data/tsr-acceptance/2026-11-08-windows/`, commits
`6610555`, `bb9c456` and `53f6fec`):

- **Kill (`taskkill /F`):** respawned 1.3 s later, the same onion published
  6.6 s after the kill; the next probe arrived.
- **Outbound blocked 10 min (a Windows Firewall rule on `tor.exe`):** no
  respawn, no cause named, the neutral line once; Tor stated nothing about
  its network, as on Linux under `TSR-Q14`. A probe arrived 4 min 32 s after
  the unblock.
- **Wedge (`NtSuspendProcess`):** "Tor stopped answering" 44 s after the
  suspend; a new Tor was up 9 s later.
- **Crash loop:** respawns 1.3, 2.3, 4.3 and 8.4 s; the reset after 70 s of
  usable outbound and none 5 s after a recovery, as on macOS. The line names
  the exit code `TerminateProcess` gives ("The last exit code was 1").
- **Binary replaced, then a kill:** refused 1.2 s after the kill; restored,
  up 5 s later.
- **Tor down at start:** no respawn, gray intact (six onion entries at 1 and
  3 min), Tor up 2 s after the unblock.
- **Disk (a 300 MB VHD):** as on macOS: held while full, Tor started 17 s
  after space returned at boot.
- **Stops:** Ctrl-Break and closing the window in 1.3 to 1.4 s, exit 0, no
  `tor.exe` left; after `taskkill /F` of the daemon, Tor ended on its own.
- **Ctrl-C and an inherited ignore:** the acceptance driver's process chain
  (ssh, then PowerShell) ignored Ctrl-C, and Windows passes that to
  children. The daemon it started in a console of its own ignored Ctrl-C
  three times, for 120 s each, and so did Tor, which shares that console.
  With the attribute cleared in the launcher before the start, Ctrl-C
  stopped it in 1.2 to 2.1 s, exit 0, no `tor.exe` left. Ruled (Rick,
  2026-11-08): the node honours an inherited ignore on every platform and
  says so at start (`DAEMON_CONFIG_CUTOVER.md` §2.2 step 9). Windows has no
  documented call that reads the attribute, so every Windows start names the
  stops that work.
- **Clock a day ahead at start** (`w32time` stopped, the clock moved with
  `Set-Date`): Tor stated nothing about its clock and nothing was named, as
  on the Linux VM; no respawn.
- **Clock three days behind at start:** Tor named the skew (`CLOCK_SKEW`,
  -259200 s) and the supervisor named the clock; no respawn. **Finding:**
  the line was said 11 times in 3 min 30 s, three of them inside 12 s, as
  Tor's skew events arrived with -259200, -259201 and -259094: the cap held
  some events and not others. The line also carries the cause's sentence
  with the raw signed seconds ("The clock is off by -259200 seconds. Check
  time sync.") beside the inbound facet's readable one ("at least 2 d 23 h
  behind"). Both are fixed (§4.4, §5 "Clock skew").
- **Set back a day while Running, then set right after 5 min:** named in the
  second Tor reported the backward jump (inbound `ClockBehind`, "at least
  22 h 52 min behind"); no respawn. Set right, the name cleared in the same
  second and the onion returned to Publishing. Tor's descriptors from before
  the jump were still current, so it uploaded nothing in the 45 min watched
  (its cadence is 60 to 120 min) and no probe ran: the next upload was not
  waited for. The outside watcher of the Linux VM run was not repeated.
- **Not run:** the service-control stop, because `shekyld` has no Windows
  service mode; suspend, which on a Server VM is the hypervisor's (`TSR-M8`
  measured Modern Standby on a laptop); the slow link.

**Seen on both hosts, both days, not a case:** no outbound session handshook. The testnet
fleet runs alpha.11, and `dev` is alpha.12's, a regenesis with new network
ids, so "gray unchanged" in these runs says less than it reads, and no
run here held a peer session through an outage. That case runs on the
private `dev` network before the alpha.12 cut (Rick, 2026-11-10). The
seven-day soaks run after the alpha.12 fleet deploy (Rick, 2026-11-08).

| Case | Expected | Apparatus |
| --- | --- | --- |
| kill the Tor child | respawn; the same onion republished; the dialer resumes; no draws while down | a kill by PID (`kill -9`, `taskkill /F`) |
| block outbound, then unblock | Degraded (outbound, blocked); **no respawn**; Usable on unblock | Linux: an unprivileged network namespace; Windows: a firewall rule (CI runners are administrators); macOS: a `pf` anchor under `sudo` |
| skew the clock | the clock message with the offset; no respawn | Linux: a VM or container with its own clock: Linux time namespaces do not offset the real-time clock, and TB-7's cleared environment refuses `LD_PRELOAD`-based fakes. Windows and macOS: the host's clock with network time off (`w32time` stopped; `systemsetup` and `date` under `sudo`) |
| fill the data directory's disk | the named state; no spawn while full; recovery when space returns | Linux: a small `tmpfs` in an unprivileged mount namespace; macOS: a small `hdiutil` image; Windows: a small VHD |
| descriptor upload fails | no verdict from the uploads: Tor retries them, and the next probe judges the facet; respawn only if a control command fails | the private Tor network with its HSDirs stopped, best effort (`TSR-Q6`); not an acceptance gate if it cannot be built |
| this computer's clock set back a day while Running | named within one liveness sample (Degraded, inbound, the clock's line); no republish; outsiders reach the onion until the copy from before expires. Set right: it clears, the next upload is accepted, outsiders reach the onion again | the clock VM with a correct-clock outside watcher (Rick, 2026-11-01) |
| introduction flood with PoW | inbound may degrade; **no respawn**; guards unchanged | the private Tor network, best effort (`TSR-Q6`); not an acceptance gate if it cannot be built |
| crash-looping binary | the backoff cap; the loud announcement; never gives up | a test binary that exits at once, through the test-only unchecked witness |
| binary replaced on disk, then the child killed | `InstallDefect`; nothing unverified spawns | replace a pinned file between spawns |
| wedged Tor (stopped process) | the reply bound; respawn | `SIGSTOP`; a suspended process on Windows |
| slow link (rate-limited) | bootstrap completes past the old 300 s; no kill while progress advances | Linux: a rate limit on the namespace's link; macOS: `dnctl` pipes through a `pf` anchor under `sudo` |
| suspend and resume | `CLOCK_JUMPED` handled; no respawn unless a process fault follows | a laptop or VM suspend |
| daemon stop under each trigger | the one stop path; the dialer stopped before Tor; teardown within its bound; the tombstone swept at the next start | each platform's stop signals and console events, the SCM stop on Windows, and `SIGKILL` of the daemon (the owner window) |
| Tor down at start with a restored address file | gray intact when Tor comes up | start with outbound blocked |

Then the seven-day soak per platform, the posture line and the RPC fields as
the record. The floor device's soak also counts every guard pin that took
over 10 s, from the pin's `took_ms` line (`TSR-M16`; Rick, 2026-11-28). PR-3's hundred-stop rig is not an acceptance basis.

## 8. Threat-model addenda (rule 126 A3)

| Objective | How | Route |
| --- | --- | --- |
| Re-roll our guard on demand | cause respawns from outside (introduction flood, descriptor refusal) so each draws fresh guards | §4.4; `TSR-Q1` (ruled): the directory, and its guards, are kept across a respawn; `TSR-M6` sizes the window before Tor's first `state` write |
| Exhaust the daemon's memory through Tor | make Tor log in bursts | `TSR-F2`: bounded sink, counted drops |
| Read the probe as a signature | a hostile HSDir sees an upload followed at once by a fetch of the same descriptor; the guard sees both ends of the self-dial | §4.5: one probe per upload round, after a jittered delay, and outside a round only after a clock jump, after the same delay; the guard residual is stated |
| Link the RPC endpoint to the onion | read respawn timestamps and counts over RPC; or hold `health` while being the node's own edge, and watch the boolean on one's own disconnect | `TSR-Q4` (ruled): the `health` grant carries one boolean, the class part of the relay's verdict; the pin part is `status`'s (`OwnTx`) |
| Plant in the parent directory | a symlink named under the sweep's prefix | `std::fs::remove_dir_all` does not follow a symlink; the parent is daemon-owned and the `DataDirectory` 0700; a test plants a symlink to an outside directory and asserts the target survives |
| Outlive the daemon | the daemon dies, including under `panic = "abort"` | parent death closes the owning socket (C5, measured 2026-10-15); §7's `SIGKILL` case |
| Hide Tor's death | hold a copy of Tor's socket end, so our read never sees EOF | `TSR-F16`: the supervisor also waits on Tor's process; the Windows inheritance window admits no other spawn (§4.7) |
| Learn the onion from the log | Tor's log events in the daemon's log | `TSR-M9`; the launch pins `SafeLogging 1`, so the scrubbing does not rest on Tor's default (§4.10) |

## 9. What this deletes

| Deleted | Where | Replaced by |
| --- | --- | --- |
| The no-respawn disposition | **Deleted.** `rust/shekyl-tor-control-daemon/src/lib.rs` lines 40 to 46 (at `c3482bcf73`) | §4.4 |
| `DEL_ONION` on stop of an owned Tor (the attached posture keeps it) | **Deleted** (Rick, 2026-11-08): `on_stop` writes it only for `ProcessOwnership::Attached` | §4.7 |
| `SIGTERM` in the managed shutdown | **Deleted** (Rick, 2026-11-08): `request_graceful_stop` is gone; closing the owning connection is the one graceful route | §4.7 |
| The per-publish seed, minted and dropped inside `publish` so that Tor is the key's only holder | **Deleted.** `rust/shekyl-tor-control-daemon/src/ephemeral.rs` lines 298 to 304 (at `c3482bcf73`) | the boot's seed in secure memory, republished on each respawn (`TSR-Q1`) |
| The synchronous wipe in teardown and on drop | **Deleted.** `rust/shekyl-tor-control-daemon/src/ephemeral.rs` lines 395 to 415, and `data_dir.rs` `wipe` and `Drop` (at `c3482bcf73`) | the tombstone (§4.7) |
| `EventSink::unsubscribed()` on the daemon's path | `rust/shekyl-daemon/src/tor/mod.rs:282` | §4.2 |
| The zone host's Tor route and the managed Tor's death edge | `zone_ffi::start_tor`, `zone_ffi::dial_through_tor`, `zone_ffi::watch_managed_tor` (`TSR-F1`) | the supervisor publishes the link (§4.1) |
| The control port, its port file, cookie authentication and `TAKEOWNERSHIP` on the daemon's managed launch (the wallet's attached posture keeps its authentication) | gone from the managed launch (`rust/shekyl-tor-control-client/src/control/launch.rs:203-204`); the attached handshake stays (`rust/shekyl-tor-control-client/src/control/actor.rs:1068-1076`) | the inherited owning socket (`TSR-Q7`, §4.7) |
| The C++ start, liveness poll and teardown, and their FFI exports | **Deleted.** `src/p2p/net_node.inl` lines 756 to 810 and 1209 to 1232 (at `d26148535e`) by the daemon-configuration cutover's commit (c); the four `shekyl_daemon_tor_*` exports with their `shekyl_ffi.h` declarations, `daemon_tor_ffi.rs` and the crate's `blocking.rs` (Rick, 2026-10-17, `DAEMON_CONFIG_CUTOVER.md` residue item 5) | the Rust `main()` starts and stops the managed Tor (#1088); the supervisor replaces that start |

## 10. Bounds to measure (FOLLOWUPS rows)

Each on the Pi 4, which sets the value (rule 176), and on one x86 host as a
diagnostic. No figure is set before its row lands. The pre-flight rows were
measured on 2026-10-19 on the floor device (Pi 4, Ubuntu 26.04.1 aarch64) with
tor 0.4.9.14 (16.0a14), launched as `TSR-Q7` rules (an inherited owning control
socket, the torrc and GeoIP defaults foreclosed, a cleared environment,
`AvoidDiskWrites 1`), and beside it on an x86 dev box with tor 0.4.9.14
(15.0.25) as the diagnostic. The raw rows, the harness revision and each
run's conditions are in `shekyl-dev`, `data/tsr-preflight/2026-10-19*/`.

| Row | Measures | Sets |
| --- | --- | --- |
| `TSR-M1` | bootstrap time, cold directory and kept directory. **Measured 2026-10-19.** Cold, n=100: p50 11.3 s, p90 17.0 s, p99 127.1 s, max 380.8 s; 1 run over 300 s. Kept, n=30: p50 3.54 s, max 3.81 s (a respawn into its kept directory, `TSR-Q1`). x86: cold max 42.7 s, kept max 2.36 s. **Where the cold tail comes from** (300 more cold runs with each phase's time, 03:38Z to 06:45Z): of the 31 over 60 s, 26 spent their time loading relay descriptors and 5 loading the consensus; circuits took a median 0.86 s, as in fast runs. A slow run sits at one directory percentage, often for about five minutes, with nothing in Tor's log, and then completes; none reached the 600 s limit. Tor raised a `BOOTSTRAP` problem event in 1 of the 31, a `NOROUTE` at its first relay that it passed within 3 s, long before its stall. In 6 of the 31 Tor re-sent a status event during the stall, so its event loop was running; the other 25 show nothing either way. **The tail is not one machine's, and its size moves over time**: the x86 host on the same office network had no cold run over 43 s in 100 from 03:16Z to 03:35Z on 2026-10-19, but 4 of 10 over 60 s (max 145.1 s) at 14:14Z on 2026-10-20, while 3 % of the floor device's runs were over 60 s in the record and 9 % in the tail run. What holds it, from 150 more cold runs sampling Tor's CPU and sockets: in the 17 clean runs over 60 s Tor used at most 3 s of CPU per stall, and in 16 of them one connection was moving directory data throughout, 0.2 to 8.7 MB at a median 79 KB/s (the percentage holds while a large batch arrives). A slow cold bootstrap is a slow directory source, with Tor waiting on it; one run waited on a connection that moved nothing. | §5's Bootstrapping display, not a bound: no bootstrap is given up (`TSR-F7`), and a stalled one is not a fault in any class (§4.4; Rick, 2026-10-19). A stalled directory fetch usually raises no problem event, so problem events alone cannot carry §5's operator message for it. Because the tail is directory fetching, the kept directory cache (`TSR-Q8`) removes most of it |
| `TSR-M2` | respawn to outbound usable, and to inbound reachable. **Measured 2026-10-22** on the floor device (tor 0.4.9.14, n=10; the supervisor's repair — close the owning connection, wait up to 5 s, kill what is still alive — against the pinned Tor; the daemon binary was not in the path). Raw rows in `shekyl-dev`, `data/tsr-m2/2026-10-22-floor/`. Reap on the close: 0.064 s, and the grace kill was 0 of 10. Outbound usable (bootstrap 100 and a SOCKS listener): p50 2.65 s, max 2.93 s. Descriptor upload: p50 4.63 s, max 5.34 s. Inbound reachable (the same onion republished and one probe nonce arrived): 9 of 10, p50 14.86 s, max 26.44 s. The miss (`probe_code` -4) was a SOCKS CONNECT that returned no reply by 60 s. The nonce was never sent, so the dial had not completed and it was not a rendezvous that reached the service. The nine successes are a different case: p50 14.86 s, max 26.44 s. Guards were the same 20 across the early kill and every respawn. `SETCONF AvoidDiskWrites=1` returned 250 and left the SOCKS listener unchanged. No launch failed, so this run does not size the fresh-directory run length | the backoff base and cap, and the probe bound. The base stays 1 s: it is the pause before the next spawn, and the repair above is the spawn itself. The cap stays 60 s: it is the crash-loop ceiling and the announcement gap, and a repair that reaches inbound in 15 to 26 s sees two or three of those intervals. The probe bound is 60 s (§4.4 Service), with the successful inbound returns beside it: p50 14.86 s, max 26.44 s, 9 of 10 |
| `TSR-M3` | self-probe latency, and that it works at all. **Measured 2026-10-19**: 40 of 40 succeeded, the probe nonce arriving each time; p50 2.35 s, p90 7.39 s, max 12.29 s. x86: 40 of 40, max 46.15 s, with five probes in one cluster at 42.9 to 46.1 s. Those probes offered no SOCKS authentication; the shipped probe presents its own isolation pair, which puts it on rendezvous circuits of its own. Its latency under that isolation is re-recorded with the floor-device soak (increment 6). **x86 diagnostic, 2026-10-29** (tor 0.4.9.13, the isolated probe; shekyl-dev `data/tsr-acceptance/2026-10-29-probe-x86/`): the first probe after a first publish answered `0xF0` (descriptor not found) although the round's uploads had ended; after a republish, 3 of 4 follow-up probes arrived without `SIGNAL NEWNYM` (the miss right after that `0xF0`) and 4 of 4 with it, at 6.6 to 30.7 s. A single probe soon after a publish can miss on a healthy Tor, and after a miss the same Tor's client state for its own onion can carry it into the next probe. `TSR-M3` above probed after a 300 s upload window; `TSR-M2`, probing at the first `UPLOADED`, missed 1 in 10. That is why one miss is not a verdict (§4.5): the second probe follows `HSFETCH`. The live tests follow the same rule and allow at most one republish; needing more is a finding. Under the rule, on the same x86 box: after a deleted onion was restored, the first probe and the probe after `HSFETCH` both missed, and the probe after one republish arrived (n=1, the case most likely to leave client state behind); each probe's own descriptor fetch showed as `REQUESTED` and `RECEIVED` between rounds, and no round counted them | the probe's delay range and timeout. A timeout below about 46 s would have failed the x86 cluster's probes, each of which succeeded, so the bound is `TSR-M2`'s 60 s. **The trigger is the round's end or 60 s after its first upload** (`Policy::round_wait`), whichever comes first; outside a round, a clock jump while Running (§4.5, "Overdue"). **The 60 s is derived, not chosen**: rounds that ended took 7 to 12 s on the x86 diagnostic (shekyl-dev `data/tsr-acceptance/2026-10-29-probe-x86`), and five times the longest is 60 s; the soak re-measures round durations, and the wait follows them. A fresh publish's first round took 103.8 s there, and `tor-pin-verify` on five platforms saw rounds still open at 300 s with no events dropped (runs 40989973358 and 40992104909, mostly a fresh publish's first round): those are counted as stuck at `Policy::round_stuck_after` (300 s, where they were found) and the soak records how often. **The delay range is 15 to 60 s after the trigger** (`Policy::probe_after_min`, `probe_after_max`), drawn uniformly, and the same range again after the refetch that follows a miss; the 15 s floor covers the descriptor's arrival at the directory the probe's own fetch asks. The spread keeps a directory from seeing the upload followed at once by a fetch of the same descriptor (§4.5). The arrival rate over the soak is recorded with it, as both miss rates: the first probe's, and the second's after the refetch |
| `TSR-M4` | Tor's resident memory at 12 outbound plus inbound load, default and set `MaxMemInQueues`. **Measured 2026-10-19 at Tor's default**, under a synthetic load (no fleet daemon could supply one; Rick, 2026-10-19): 12 outbound and 12 inbound rendezvous streams, each carrying 512 bytes every 10 s, for an hour. Resident memory **91.0 MiB**, flat once the streams were up; idle baselines 85.7 and 92.3 MiB. x86: 82.5 MiB. A set `MaxMemInQueues` was not measured | `MaxMemInQueues` |
| `TSR-M5` | Tor's file descriptors at load; the limit the child inherits. **Measured 2026-10-19** under `TSR-M4`'s load: **36 to 38** open; soft limit 524288 as launched; idle 13 to 15 | the descriptor budget |
| `TSR-M6` | when Tor first writes `state` after bootstrap under `AvoidDiskWrites 1`, and whether a kill loses guard changes made since. **Measured 2026-10-19**: the first write came 603.8 s and 601.9 s after bootstrap, then about every 610 s. A clean exit saved all 20 guards; a kill wrote nothing at exit, leaving the last periodic write's 20. x86: 602.1 and 603.7 s. A Tor killed before its first write leaves a respawn to sample new guards: that window is the re-roll still open to an attacker who can crash Tor early | whether the kept directory needs more than `TSR-Q1` gives it |
| `TSR-M7` | descriptor upload time after `ADD_ONION` and after a republish. **Measured 2026-10-19**: the first `UPLOADED` 4.43 s after `ADD_ONION`, 3.53 s after a respawn into the kept directory republished the held key; 1 of 13 uploads in the republish round failed, the case `TSR-Q5`'s rounds absorb. x86: 3.11 and 4.58 s | the upload bound |
| `TSR-M8` | the monotonic clock across suspend on Windows and macOS (both measured). **Windows, measured 2026-10-30** (Rick's laptop, bare metal, Windows 11 23H2 build 22631.7652; Modern Standby, the only sleep its firmware offers; one run, on mains; shekyl-dev `data/tsr-m8/2026-10-30-windows/`): `std::time::Instant` (`QueryPerformanceCounter`) kept counting through a 206.5 s standby, and wall and monotonic time agreed to 30.5 µs across it, with no step over the run. So on Windows every deadline armed before a sleep comes due at once on wake, and a window that included the sleep would misfire: a reply outstanding at the sleep would be late, a stall window held across it past its bound, a probe in flight past its own. The supervisor therefore counts awake time on every platform (§5, "Resumed from suspend"; Rick, 2026-10-30): a timer it was waiting on that fires more than 10 s late is a resume, and every window starts again from the wake. A deadline left late because the driver was inside another ask is overdue work, not a resume. On Linux `Instant` is `CLOCK_MONOTONIC`, which stops during suspend: a timer the driver was waiting on is not late, and the windows stay where they stood (the VM suspend of 2026-10-30, §7). Not covered on Windows: S3 (absent there), hibernate, a standby long enough to fall into hibernate, battery. **Windows, the unbiased interrupt time, measured 2026-11-11** (the same laptop and build; the process clock reading `QueryUnbiasedInterruptTimePrecise`; a recorder that waits as the supervisor's driver does; shekyl-dev `data/tsr-m8/2026-11-11-windows-awake/`): two Modern Standby periods, 203.3 s and 454.9 s (Kernel-Power 506 to 507), the second with 30.3 s in software DRIPS and none in hardware DRIPS. Across each, the process clock moved as wall time and `Instant` did, 199.9 s and 452.6 s on the row after the wake, and the resume check fired. Neither standby reached more than 30.3 s of DRIPS. **Windows, long Modern Standby, measured 2026-11-12 to 2026-11-15** (the same laptop and build, on mains; the same recorder; shekyl-dev `data/tsr-m8/2026-11-15-windows-awake-standby/`): four standbys the laptop entered on its own. Three were long, 9,147.9 s, 22,846.4 s and 57,932.4 s, and the process clock left out 3,671.5 s, 11,274.6 s and 30,821.1 s of them, against 3,671.5 s, 11,439.9 s and 31,330.1 s logged in software DRIPS (Kernel-Power 507); the rest, the standby's active time, it counted. The fourth, 138.3 s with no DRIPS, it counted in full. DRIPS began 3,670 s to 5,623 s into each long standby. `Instant` counted every standby in full, and the resume check fired at every wake. So the count leaves out a Modern Standby's DRIPS time, most of it in the two standbys with 150 and 277 DRIPS transitions and all of it in the one with 49, and none of a 30 s stretch on 11-11; it counts the active time. S3 and hibernation it leaves out as Windows documents, not measured here (this laptop has no S3). Not covered: hardware DRIPS, battery. **macOS, measured 2026-10-31** (the Foundation's macOS build host, a Mac mini M2 Pro, macOS 27.0.1; on mains; the same program; shekyl-dev `data/tsr-m8/2026-10-31-macos/`): `Instant` stopped during a 302 s sleep (`pmset sleepnow`, woken by a scheduled RTC alarm): wall time advanced 301.747 s and `Instant` 1.007 s. macOS behaves as Linux does: a waited timer is not late, and the windows stay where they stood. Not covered on macOS: battery, standby (off on that host), Intel Macs | suspend handling |
| `TSR-M9` | no onion address in the daemon Tor's log events at `notice`. **Measured 2026-10-19**: 0 of 36 `NOTICE`/`WARN`/`ERR` events carried one, across a publish, 40 probes and a republish. x86: 0 of 33 | the log category |
| `TSR-M10` | the delete time of a used `DataDirectory` on the floor device's storage. **Measured 2026-10-19**: 100 used cold directories, p50 11 ms, max 13 ms each. x86: max 7 ms | the tombstone delete bound |
| `TSR-M12` | the directory check's threshold. **Derived 2026-10-31** from tor 0.4.9.14's defaults: each descriptor is stored at `HS_DEFAULT_HSDIR_N_REPLICAS` (2) times `HS_DEFAULT_HSDIR_SPREAD_STORE` (4) directories, 8 (lines 112 and 114 of Tor's `hs_common.h` in its `feature/hs` directory); both are consensus parameters (`hsdir_n_replicas`, `hsdir_spread_store`), not constants, and a client asks up to `HS_DEFAULT_HSDIR_SPREAD_FETCH` (3) per replica (line 116), six of the eight, and stops at the first that has it (`hs_common.c:1291-1325`, `hs_client.c:440-470`). The VM run of 2026-11-01 uploaded each of its two descriptors to 8 directories, 16 uploads in all, so a check counts about 8. A strict majority must hold the descriptor: one hostile directory that withholds it, or any number up to half, cannot make the check a miss on its own, so cannot drive a republish loop; a descriptor gone from more than half is gone from most of the directories a client would ask | the directory check's verdict (§4.5): found more than half of counted |
| `TSR-M13` | how far behind the consensus this computer's clock may be before it is named. **Derived 2026-11-01** from tor 0.4.9.14's defaults: the authorities publish a consensus `V3AuthDistDelay` (5 minutes, `config.c:713`) before its `valid-after`, so a correct clock can hold one up to 5 minutes early, and Tor's own early-consensus notice allows 60 s on top (`EARLY_CONSENSUS_NOTICE_SKEW`, `networkstatus.c:1891-1899`). 360 s; NTP's slop is far inside it, and the clock run's day is far outside. `V3AuthDistDelay` is an authority setting, re-checked at every re-pin | `Policy::clock_behind_after` (§4.5, "The clock") |
| `TSR-M14` | the republish backoff's base. **Derived 2026-11-01**: one judgment's worst case, so no republish lands inside the previous one's: the round's wait (60 s, `TSR-M3`), the probe's longest delay (60 s) and bound (60 s, `TSR-M2`), then the refetch's probe, its delay (60 s) and bound (60 s): 300 s. It doubles at each failed judgment up to the descriptor's lifetime (3 h, `HS_DESC_DEFAULT_LIFETIME`) and resets on a confirmed Reachable | `Policy::republish_after` (§4.5, "Republish backoff") |
| `TSR-M11` | on Windows, whether a killed and reaped `tor.exe` has released its `DataDirectory` files (`lock`, `state`, `tor.log`) when the reap returns. **Measured 2026-10-16** (Windows 11 23H2, Defender real-time protection on; the pinned 15.0.24 `tor.exe`, launched as #1083 does): 0 failures in 400, by kill and by owner-close, each followed at once by the tombstone rename and by a recursive delete. Every file is released by the time `WaitForSingleObject` returns | a respawn into the kept directory (`TSR-Q1`) and the tombstone rename (§4.7) do not wait for the directory's files once the reap has returned |
| `TSR-M15` | a managed-Tor daemon's idle cost on the floor device, after the driver-spin fix (§4.2: a closed channel leaves the wait). **Measured 2026-11-06** (a native build at `f904a87694`; testnet, clearnet off, managed Tor from the 16.0a14 bundle, tor 0.4.9.14; each thread's CPU read from `/proc/<pid>/task/*/stat` before and after the window; shekyl-dev `data/tsr-spin/2026-11-06-floor/`). The onion was Reachable 61 s after start. Over 300 s, `shekyld-signals` used 0.00 % of a core and `shekyl-timing` 0.01 % (0.00 % and 0.02 % over the first 60 s). The whole daemon used 0.05 % and Tor 0.65 %. Resident memory: the daemon 580 MiB, Tor 38 MiB. Load average 4.5, with the soak's unfixed daemon and the host's fleet node running beside it. dev's testnet genesis is not the alpha.11 fleet's, so the node had no peers: its outbound Tor dials connected, and it synced nothing. The fault does not depend on peers, because the bootstrap watch closes when Tor reports Ready. **Repeated at `f67380dc54`** (the same branch with dev merged), 300 s that began 31 s after start and so took in the onion going Reachable 44 s into the window: 0.01 % and 0.01 %, the daemon 0.07 %, Tor 0.89 %. **Under the queue-and-doorbell wait** (§4.11; #1283 at `d9e5cfa249`, 2026-11-06, after #1272 a cargo build of the all-Rust `shekyld`), 300 s that began after the onion went Reachable: 0.00 % and 0.01 %, the daemon 0.05 %, Tor 0.71 % (shekyl-dev `data/tsr-spin/2026-11-06-doorbell/`). **Before the fix**, the same two threads on the soak's daemon (`ffb7259051`, synced, with peers) used 99.3 % and 75.6 % over one minute, 2026-11-05 20:49:19Z | the idle a managed-Tor daemon is held to: `shekyld-signals` and `shekyl-timing` each under 2 % of a core over a minute |
| `TSR-M16` | the guard pin's two control round trips on the floor device (`TSR-W1`): `GETINFO ns/all`, then the `SETCONF` of the pinned set, against the 30 s reply bound that holds the whole pin. **Measured 2026-11-27** (the 4 GB Pi 4; the release's pinned tor 0.4.9.16, Expert Bundle 16.0.1; two runs of ten passes, each from an empty data directory, straight after bootstrap, which is when the daemon pins; shekyl-dev `infrastructure/captures/tsr-w1-pin-floor-20261127/`). The listing is about 1.8 MB, and reading it is nearly all of a pass; the `SETCONF` took 4 to 54 ms. A typical pass took about 0.8 s; the worst took **8.9 s**, eleven times that. The slow passes (4.1 to 8.9 s) all fell in the first half-minute after bootstrap. A liveness request queued behind the listing on the same control connection waited as long as the listing, at most 8.9 s, inside its own bound. **Sets:** nothing moves. The worst is under a third of the bound, but only just, so the floor device's seven-day soak counts every guard pin over 10 s (Rick, 2026-11-28); each pin's answer logs its awake time as `took_ms` on the `tor` target. **Not established:** why the passes just after bootstrap are slow, and whether a node that has run for days is faster or slower |
| `TSR-M17` | from a wake to Tor's first upload round of its own, on the floor device: after a short sleep, and after one longer than the descriptor's lifetime (3 h: a stale consensus, new introduction points). **75.646 s** after a freeze of 11,400 s, one wake (2026-12-11, `docs/benchmarks/tor_wake_floor_20261211.md`; ledger row `tor_wake_floor_ns`, `FLOOR_RUN_SHEET.md` §15). The short sleep gave no reading: Tor began no round of its own in three wakes of five, and the supervisor published first in two | `Policy::wake_floor`: twice the worst measured time (Rick, 2026-12-05). A floor that is too short costs a duplicate round, which the tracker's drop of the first-seen descriptor handles; one that is too long matters only when Tor uploads nothing. `WAKE_FLOOR` is 152 s |

**`TSR-M6`, what is established (2026-10-16; mechanisms from an x86 diagnostic
and the floor device's dry run; the floor's timings, 2026-10-19, are in the
table).** Under
`AvoidDiskWrites 1` Tor defers its periodic `state` write: none within 240 s of
bootstrap while it reported 20 entry guards; with `AvoidDiskWrites 0` it wrote
them within 34 s. Every clean exit saves `state` with every guard, under either
setting: `SIGTERM`, `SIGNAL SHUTDOWN`, and the end of the owning connection
(Tor's `lost_owning_controller` raises `SIGTERM`, and `tor_cleanup` saves
`state`; measured at 0.1 s to exit). A kill does not. So the teardown §4.7
rules keeps a live Tor's guards in its kept directory, and the re-roll this row
measures is a Tor that crashes before its deferred write: the respawn then
samples new guards. The same exit-time save explains the macOS run's leftover
temporary directories holding only `state`: kameo 0.20's
`ActorRef::wait_for_shutdown` returns when the mailbox closes, before the run
loop calls `on_stop` and reaps Tor, so a test's `TempDir` could drop while Tor
was still saving on its way out. The client's live tests now wait for the reap
before the drop.

The Windows and Linux stop-path figures (closing our end, and the parent's
`abort()`, each exiting Tor within about 20 ms; C4, C5) are evidence for the
stop path, not a bound.

**Pre-flight (rule 126).** `TSR-M1`, `TSR-M3` to `TSR-M7`, `TSR-M9` and
`TSR-M10` need only today's managed Tor and a SOCKS self-dial, and are measured
before increment 3 (§12), the first increment whose code uses a bound they set;
increment 2 uses none. They were taken on 2026-10-19, after the re-pin, on the Tor that ships
(0.4.9.14), the Pi 4 setting each value (the table above); `TSR-M11` is measured
(above). `TSR-M2` is measured (2026-10-22, above). `TSR-M8` is measured on
Windows (2026-10-30) and macOS (2026-10-31, §10).

**Seeded start (`TSR-Q8`), measured on an x86 dev box 2026-10-19 and
2026-10-20** (tor 0.4.9.14; raw rows in `shekyl-dev`,
`data/tsr-q8q9/2026-10-19-x86/`). A seed minutes old, n=20: p50 2.38 s, max
3.31 s, against a cold arm p50 11.03 s, max 24.94 s. The same seed at about
3 h (n=10, 2026-10-19 17:06Z): p50 2.38 s, max 2.77 s. At about 24 h (n=10,
2026-10-20 14:14Z): p50 2.39 s, max 2.87 s. **The floor device, 2026-10-22,
with the copy fsynced** (tor 0.4.9.14, n=10, 35,555,271 bytes on the SD card;
raw rows in `shekyl-dev`, `data/tsr-q8q9/2026-10-22-floor/`). Copy: p50 2.10 s,
max 5.18 s. Bootstrap after the copy: p50 3.84 s, max 4.13 s. The start with
the copy included: p50 6.01 s, max 8.98 s. Against the cold median of 11.3 s
the gain is in the median and in the tail (`TSR-M1`'s cold p99 was 127 s).
That copy synced every byte before Tor was spawned. The launch path does not.
**The floor device, 2026-10-22, with the copy not synced** (tor 0.4.9.14,
n=10, 35,079,292 bytes on the SD card; raw rows in `shekyl-dev`,
`data/tsr-q8q9/2026-10-22-floor-nosync/`). Copy: p50 0.041 s, max 0.063 s.
Bootstrap after the copy: p50 3.85 s, max 4.02 s. The start with the copy
included: p50 3.89 s, max 4.08 s. The cold seed for that run bootstrapped in
20.95 s. This is the launch-path cost: the copy is not synced.

## 11. Interfaces

- **P2P:** `TSR-F1` (plan preconditions, the owner loop parks on the
  link) lands before the supervisor; the probe nonce kind in the nonce set; the
  own-edge redraw (`TSR-F9`); the dialer stops before the Tor teardown
  (`TSR-F13`).
- **Daemon configuration (#1066):** starts the supervisor at step 6 and stops
  it at step 9, after the dialer; step 8 does not wait for Tor, since the
  connector starts parked on the link, which also removes the SCM start's
  dependence on bootstrap time; `tor = managed | operator | off` is the
  supervisor's input; `tor-socks` is the operator route; `TSR-F8`; DC-F12 is a
  prerequisite (`TSR-F12`).
- **RPC:** `TSR-Q4` (ruled): one Health boolean, an outbound session hides
  this node's address now, every `OriginVerdict` but `Absent`. The pin is
  `OwnTx` under `status`. `TSR-Q12` lists the `status` grant's fields, as
  typed values (`TSR-Q13`). The RW round names the Status and Health fields.
  No leg carries Status to the GUI yet: RT-15's socket or pipe is RT-W10's,
  not authorized; the sidecar reaches Status over the owning connection it
  is launched with (`GS-Q1`; core increment `GS-C3`).
- **TB:** TB-11's launch test is `tor-pin-verify`'s Windows and macOS
  entries; §7's cases on both platforms are the supervisor's acceptance
  tests (`TSR-F15`).
- **Relay:** the hop-0 verdict for a local origin (`shekyl-relay`
  `Relay::origin_verdict`: `Absent`, `Connected`, or `Routable`,
  `DAEMON_RELAY_PRIVACY.md` §98.12) is the supervisor's input for Health and
  `OwnTx` (`GS-Q3`). The link is not.
- **Wallet and clients:** the send flow reads `OwnTx` from Status before
  broadcasting (§1). `Held` is reported held, not sent. `ClearnetOnly` is
  sent over clearnet and is not reported held, and Health stays false.
  `Offline` is not sent. Health is not this signal. Falsify by a managed Tor
  that is down, reported held, and by `Tor::Off` with `Clearnet::On`, sent
  with Health false. `shekyl-cli` and the GUI show Status through the one
  renderer (`TSR-Q12`). The wallet's own Tor can adopt the sans-IO core,
  under the constraints below.

### 11.1 The wallet's Tor on the shared driver (Rick, 2026-10-24; owner and order 2026-11-26)

The wallet's Tor moves onto the shared driver. The managed Tor
supervisor's owner moves it, and the wallet lane reviews (Rick,
2026-11-26). Until `TSR-W3`, the persona host runs
`shekyl-tor-control-wallet`'s own supervisor. It watches a running Tor only for its death, the stop and guard rotation; it
never probes its own onion, watches uploads, republishes or asks the
directories; it kills a bootstrap at 300 s; and it reports only
`Connecting { progress }`, ready, degraded or restarting. A persona whose
onion drops out of the directories while that Tor looks healthy misses
challenges and says nothing. The manager is lifted into shared code; the
missing checks are not added to the wallet's supervisor. Three work items,
in this order, all done before any outside staker runs a persona:

- **`TSR-W1`:** the guard manager (`vanguard_rotation.rs`) is in shared
  code (`shekyl-tor-control-client`), lifted, not written a second time, and
  the daemon's persistent onion uses it (`TSR-Q15`; §4.4, guard pinning).
  The pipeline is one request off the loop; the manager's state goes with
  it and comes back with the answer; the core pins before it publishes
  (Rick, 2026-11-27, option B). Expiry is wall time: each host checks it
  after a wake, and the wallet's old supervisor sleeps no longer than the
  manager's re-check bound. Until `TSR-W3` the wallet's old supervisor keeps
  its own remedy, ending the incarnation on any failed pin.
- **`TSR-W2`:** the driver moves to a shared crate, after a Round 0 design
  PR (rule 126) that settles the host interface, what stays out of the crate,
  one instance per identity domain, and three additions to the constraints
  below: each instance's log lines kept apart, each instance's own jitter,
  and who hears a persona's "unreachable". Round 0 is ruled
  (`TOR_SUPERVISOR_LIFT_ROUND.md`, 2026-11-28), and the lift is two PRs.
  L1 split the node's facts into the daemon's node layer, and a managed Tor
  from an unmanaged setting by type: under `off` or an operator's Tor the
  node layer runs alone, and no core exists to ask for a Tor action (Rick,
  2026-11-27). L2 moved the driver into the shared crate,
  `shekyl-tor-supervisor`. One instance's driver runs behind two traits:
  `InstanceHost`, the instance's domain (its route, its onion's facet, its
  probe's route and bytes, its lines), and `Beside`, whoever keeps facts
  beside it (its reports, and each publish's onion). A host starts an
  instance from `Start` and its inbox, and the instance ends with
  `InstanceEnd`, which carries no words. The daemon is the first host:
  `rust/shekyl-daemon/src/tor/` keeps the node layer, the host and `Beside`
  bodies, the words of every line, and the supervisor that starts the
  instance and maps its end.
- **`TSR-W3`:** the persona host runs its Tor on the shared driver, and the
  wallet's old supervisor is deleted in the same PR.

**The topology** (`TOR_SUPERVISOR_LIFT_ROUND.md` §1; Rick, 2026-11-28).
There is no principal Tor: a wallet's own traffic goes through its daemon.
On one host there is one `shekyld`, holding at most one instance (the
managed Tor, or none under `off` or an operator's Tor), and zero or more
wallet processes, each serving at most one persona, and each persona
holding one instance. So no process holds two instances. The crate's
source gate refuses any process-wide state in it, so that this stays a
choice of topology and never a constraint of the code. Isolation is tested
as the topology runs: two processes, each with its own real Tor and root
(the round's §5.1, which also holds the gate a PR touching the crate's
root, sweep, probe recognition or data directories must pass).

The driver serves several Tor instances, the daemon's and each persona's,
so it is the place where identity domains could leak into each other.
These constraints are fixed before the work starts:

- **One instance per identity domain, and no state shared between
  instances.** Each instance has its own Tor process, data directory,
  guards, onion seed and SOCKS isolation username. The core is shared as
  code, never as an instance ([`P2P_2_ENDPOINT_ROUND.md`](P2P_2_ENDPOINT_ROUND.md)
  `PWD-E9`).
- **No directory cache is shared across domains.** The cache's content is
  public, but sharing it links the domains in two ways. Both Tors would ask
  their directory guards for diffs from the same consensus, so the
  "offline since" signal would match. The file times on disk would also tie
  their activity together. Each domain keeps one cache of its own.
- **Status and logs never join domains.** A posture line or a Status read
  that names a persona's onion beside the daemon's, or reports both Tors in
  one record, links them for anyone who reads the log or the RPC. Each
  domain reports on its own. A persona's onion never appears in the
  daemon's log stream. The instance renders no words: it hands its host a
  `Said`, which carries no onion address, and the host's renderer writes
  the line.
- **Backoff and respawn timing stay per instance.** An observer could tie
  two domains together by timing if one domain's Tor dying triggered
  another's respawn, or if they shared a backoff schedule.

## 12. Increments (rule 126)

1. P2P lane: `TSR-F1`. The link replaces the zone host's `tor_proxy` slot
   here (Rick's TSR-F1 brief, 2026-10-16): the zone host publishes it, the
   managed Tor's death edge takes it down, and the connector reads its route
   from it. The daemon watches only the Tor it manages
   (`DaemonTorControl::death`), and the down names the incarnation installed
   when the watch began. An exit and a shutdown both take the link down;
   only an exit is reported. **Implemented** (#1092).
2. Control client: the bounded sink; parsers for `STATUS_GENERAL`,
   `STATUS_CLIENT`, `NETWORK_LIVENESS`, `HS_DESC` and log events; the launch
   recipe and `AvoidDiskWrites` in the closed list; the process wait as the
   second death signal. **Implemented** (#1091).
3. The supervisor core (sans-IO) and its timing-engine driver; the pin gate per
   spawn; the respawn routine per the `TSR-Q1`/`TSR-Q2` rulings. **Implemented.**
   Step 8 does not wait for Tor (`rust/shekyl-daemon/src/run.rs` `supervise`), and the
   300 s bootstrap deadline is gone. A managed route exists only as
   `ManagedRunning`, built on the transition into `Running`
   (`rust/shekyl-tor-control-client/src/supervisor/core/mod.rs` `ManagedRunning`). The public
   directory cache is increment 3b, not this one. `ManagedTorFix`, `OwnTx`
   and the one typed read and renderer are `shekyl-tor-control-client`'s
   `supervisor` module. `TSR-M2` is recorded (2026-10-22); the driver's base
   stays 1 s and its cap stays 60 s. `TSR-M8` (the monotonic clock across
   suspend) is recorded on Windows and macOS (§10). Health and `OwnTx` project the relay's
   hop-0 verdict (`OriginVerdict`), which the daemon's node layer folds
   (`GS-Q3`, the GUI sync lane's `GS-C1`); the link is the phase.
   `Syncing` is the sessions each connector holds (§1). The teardown's
   tombstone, the sweep of every leftover, the kept Tor log and Tor's log
   lines in the daemon's log (§4.7, §4.10, `TSR-F13`'s Tor side, `TSR-F14`)
   are built.
3b. The public directory cache (`TSR-Q8`, §4.7). **Implemented.** At launch
   into a fresh directory the daemon copies `cached-microdesc-consensus`,
   `cached-microdescs`, `cached-microdescs.new` and `cached-certs`, each only
   when the opened file is a regular file under Tor's own size limit, and
   never by hard link. A clean stop after bootstrap writes them back by
   renaming a temporary over the previous file. A crash writes nothing back.
   The cache directory is `tor-directory-cache`, outside the per-boot sweep.
   `tor-pin-verify` seeds its later live tests from that job's one cold boot.
4. The probe nonce and the probe. **Implemented** (#1220). The link's
   inbound facet; the probe kind in the nonce set; one probe per upload
   round, 15 to 60 s after the round ends or 60 s after its first upload,
   whichever is first, bound 60 s; a round open five minutes counted as
   stuck in Status and ended in the coalescer; on a miss `HSFETCH`
   and one more probe, and unreachable only after two misses in a row; its
   own isolation pair; the Service remedy as `DEL_ONION` then `ADD_ONION`;
   `HS_DESC` coalesced into rounds in the driver, counting only upload
   actions. Its live cases run in
   `tor-pin-verify`'s daemon-crate step: a cold start reachable on a circuit
   of its own, a respawn reachable again on the same onion, and a deleted
   onion missed and restored.
5. Absorbed into increment 3 (2026-10-22): the supervisor is the Tor link's
   publisher. The zone host still publishes an operator Tor from configuration.
   A managed route is `ManagedRunning` only.
6. Acceptance of the supervisor. The C++ deletions this increment used to
   sequence after acceptance are already cut (§9; Rick, 2026-10-17): the four
   `shekyl_daemon_tor_*` exports, their `shekyl_ffi.h` declarations,
   `daemon_tor_ffi.rs` and the blocking facade. **Linux (§7):** cold start,
   kill, wedge (after the liveness-sample fix), stop and seeded start pass
   (2026-10-23); outbound blocked (refused, under `TSR-Q14`), disk full at
   boot and while running, crash loop, binary replaced and Tor down at start
   pass (2026-10-24 and 2026-10-25, after their fixes). Clock skew and
   suspend ran on a VM (2026-10-30; `TSR-M8` measured on Windows and
   macOS) and their findings are fixed; the slow link and a silent drop
   (under `TSR-Q14`) pass on the floor device (2026-10-31). Windows and
   macOS ran on 2026-11-08, and macOS's cases that need `sudo` on
   2026-11-09 (§7, `TSR-F15`); the cases they could not stage are named
   there. Open: the VM cases on a build with the fixes. The
   floor-device soak ran from 2026-10-31 06:17Z to
   2026-11-08 00:01Z at `ffb7259051` (shekyl-dev
   `data/tsr-acceptance/2026-10-31-pi-soak/`):
   - **Tor:** one Tor process the whole week, no respawn and no late timer;
     321 of 322 probes arrived (p50 3.4 s, max 45.8 s); all 316 upload rounds
     ended `Uploaded`.
   - **The stall:** from 2026-11-01 the node was stuck one block behind on
     the C++ Levin handler's 256 KiB limit (deleted by #1272), and Tor carried
     about 75,000 session opens a day.
   - **CPU:** the driver spin (#1274) was running, so its CPU and load are
     not the device's baseline (`TSR-M15` is).
   - **Ruled (Rick, 2026-11-08):** this soak does not count. The seven-day
     soaks on Linux, Windows and macOS run on the alpha.12 fleet after its
     deploy, with the node's own criteria beside Tor's: height within a few
     blocks of the network's in at least 99 % of samples, bounded session
     churn, and the CPU and load baseline recorded. Before the cut, a private
     network of three or four `dev` nodes shows handshakes over clearnet and
     over Tor, one node mining and the others syncing, and gray entries
     moving with real sessions.

## 13. Review denominator

Read for this round, at the pins above: the three Tor crates' public surfaces;
`actor.rs`'s launch, handshake, shutdown, event routing and readiness poll; the
wallet supervisor's loop and policy; `ephemeral/`, `data_dir.rs`,
`blocking.rs`; `daemon_tor_ffi.rs`; `net_node.inl`'s managed-Tor start,
liveness poll, teardown, self-connection check and announced address;
`mlog.cpp`'s default categories; the dialer's `choose`, `plan_wake`,
`exchange`, pace and memory, the peerlist's outcome transition and disclosure population,
the zone host's proxy slot and `cause.rs`'s attribution; #1066's §2.2 and
DC-F12; PWD-E7, PWD-E9, TB-1 to TB-13, SP-T0 §3b and §3c; `RPC_CHANNEL.md`
§6.1; `INPUT_GRAMMAR.md` IG-13, IG-14 and its Tor rows; the control
specification's `TAKEOWNERSHIP`, `__OwningControllerProcess`,
`__OwningControllerFD`, Status, `HS_DESC`, `NETWORK_LIVENESS` and `LOG`
sections. Every rooted `dev` anchor (`rust/…`, `src/…`) is under
`check_doc_claims.py`'s dead-citation ratchet, and every one was re-read at
ratification on `dev` after #1056's merge; the #1066 anchor and the
continuation forms (`:1306-1313`) were read by hand.
Examined and found nothing to change: the pin gate and TB-7's launch
environment; the `shekyl-socks` client, which keeps the reply byte the
evidence attribution needs. Not examined, and next round's scope: the Windows
and macOS process and filesystem behaviour this design assumes (rename after
reap, kill semantics), which only §7 can settle (the monotonic clock across
suspend is settled, `TSR-M8`); and the wallet's Tor under the same standard, which is
outside this brief.
