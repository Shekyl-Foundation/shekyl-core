# RPC channel — one authenticated, encrypted channel for every RPC leg

**Status:** R1 — **RULED 2026-10-09** (Rick). Design of record. It
authorizes no implementation; slices are authorized one at a time (§13).
**The series is closed (Rick, 2026-12-24): every slice of §13, RT-W8 to
RT-W16, has landed, each row with its pull requests.** `RT-O38`, the
node's progress record, is **RULED 2026-12-21** (§10) and built by
`RT-W16`. What the round refused is in §12, each with its reopening
criterion.
§3's rulings were given on 2026-10-08 and 2026-10-09; §4–§8 (mechanism,
failure modes, keys, authorization, listeners, tunnel) were ratified whole
on 2026-10-09. §9 registers the probes, which are measurements, not open
design. RT-P7 (the model, 2026-10-10) and RT-P4 (constant-time
decapsulation, 2026-10-11) were run in RT-W8 and are met. RT-P5's sizes
part was measured on 2026-10-17, and its record boundaries were observed
with the stream adapter in RT-W9 step 5b on 2026-10-20 (§4.4). RT-P6 was
measured on 2026-10-19 on the floor device, and its stranger was
re-measured with mac1 on 2026-10-20. RT-P9, the handshake's round trips
on an onion leg and a LAN leg to the floor device, ran on 2026-10-20, and
the handshake's deadlines come from it: message 1 within 4 s of `accept`,
the whole handshake within 11 s (§4.3). RT-P8's items 5, 6 and 8 ran on
2026-12-13 on an installed service, elevated, and item 7 on 2026-12-14 on
Windows and Linux (§9.1); the other items are the Windows lane's report of
2026-10-08, not reproduced.
**Verified against:** `shekyl-core` @ `a86ba6d13f` (`dev`). Every
`file:line` into this repository was read at that commit. Citations into
clatter name their own commit (§4.1).
**Token family:** continues `RT-` from
[`RPC_TRANSPORT_POSTURE.md`](RPC_TRANSPORT_POSTURE.md) (R0): rulings
`RT-10…RT-16`; open items `RT-O5…RT-O15`, every one now ruled (RT-O5 and
RT-O5′ into RT-15; RT-O9 in four parts, `RT-O9.1`…`RT-O9.4`); probes
`RT-P4…RT-P9`; slices `RT-W8…RT-W16`. RT-O11…RT-O15 are the RT-W8
pre-flight's. `RT-O16…RT-O22` are the RT-W9 pre-flight's
([`RPC_CHANNEL_RT_W9_PREFLIGHT.md`](../completed/RPC_CHANNEL_RT_W9_PREFLIGHT.md)),
ruled 2026-10-11. `RT-O16`, `RT-O18`, `RT-O20` and the sequencing half of
`RT-O21` were re-ruled 2026-10-12 (PR #1034); the re-rulings are what is
built. `RT-O23…RT-O27` are the runtime option requests' (§6.4), posed
by the daemon-configuration cutover and ruled 2026-10-14. `RT-O28` and
`RT-O29` are RT-W9 step 5's, ruled 2026-10-20 (the pre-flight's §4a).
`RT-O30…RT-O36` are the RT-W10 pre-flight's
([`RPC_CHANNEL_RT_W10_PREFLIGHT.md`](RPC_CHANNEL_RT_W10_PREFLIGHT.md)),
ruled 2026-10-25. `RT-O37` is RT-W11's (§6.3), ruled 2026-11-15. `RT-O38`
is the progress record (§10), ruled 2026-12-21, with its probe `RT-P11`
and its slice `RT-W16`.
Slice `RT-W15` is the daemon console's move to `shekyl-cli` (§13). No new
family (rule 194).
**Decision authority:** Rick.
**Relationship to R0:** R0's §1 premise (every RPC leg is
operator-to-operator; the adversary is the path, never the peer) and §3
threat model are unchanged. This round re-rules R0's *mechanism* (RT-4,
pinned mutual TLS) on new ground (RT-11), replaces the restricted-listener
model, and restricts RT-1 to plaintext listeners. §11 lists what was swept
from the design corpus with the ratification and what each later slice
still removes.

---

## 1. Why this round exists

The daemon RPC cannot be reached from another machine the operator owns
without routing around the daemon.

- **Every daemon listener refuses every non-loopback address.**
  `bind_listener` → `refuse_non_loopback`
  ([`bind.rs:66-82`](../../rust/shekyl-daemon-rpc/src/bind.rs)); main and
  restricted, IPv4 and IPv6; no override (`--confirm-external-bind` was
  retired in RT-W2).
- **The remedy it names is unbuilt.** The refusal offers "its onion
  service, a reverse proxy, or a forward of this loopback port". No daemon
  RPC onion exists (RT-W6 open, and scoped to the wallet-RPC leg); RT-4
  pinned mutual TLS is unbuilt on every leg (RT-W4 open); the daemon client
  ([`http_client.rs:240-254`](../../rust/shekyl-rpc-transport/src/http_client.rs))
  speaks native-roots HTTPS only, with no pinning.
- **So the working configuration is a forwarder, and a forwarder is worse
  than what the refusal prevents.** The daemon sees every forwarded request
  as loopback, so the per-IP caps in `conn_limit` go blind; the forwarder is
  an unauthenticated hop the daemon cannot see. The refusal did not remove
  the exposure. It moved it out of view.

The incident that surfaced this: an internal node could only serve a
Foundation web host, across a private peer-to-peer VPN between them,
through such a forwarder.

**What the daemon must not do about it.** The daemon does not inspect,
classify, or certify the network it is attached to — no interface-type
probe, no "trusted link" declaration, no verdict on the operator's VPN,
LAN, or tunnel (§12, rejected). Configuring the network is the operator's
job, as configuring Tor is (`TOR_BUNDLE_DISTRIBUTION.md`: Shekyl ships the
Tor Expert Bundle rather than writing a Tor client). The daemon owns one
thing: **its own channel**, authenticated and encrypted end to end, so that
what lies underneath does not matter.

**The recommended posture (advice, ruled 2026-10-25).** §4.3's replay
residual is absent where no path can read the handshake. Those postures are:

- **Same host:** the same-user socket or pipe (RT-15). There is no network leg.
- **Between machines:** a tunnel that ends on the daemon's host, such as
  host-to-host WireGuard, or an onion service whose forward to the daemon
  stays on that host. The onion is reachability (§7); the channel runs
  inside it, and the forward is not a second leg a path can read.

Any other leg leaves the handshake readable. That includes the open
internet, a clear LAN, a Tor exit onto a public listener, and a VPN that
ends before the daemon. The ruled channel listener accepts that bind
(RT-14): the operator's network is the operator's. It is strongly
discouraged, because on that leg the operator owns the residual in §4.3.

This is advice to operators. Nothing in the daemon detects which posture
it is in, and nothing depends on it.

---

## 2. Scope

The three legs of R0 §2 — L1 (CLI/GUI → `shekyl-wallet-rpc`), L2
(`shekyl-wallet-rpc` → `shekyld`), L3 (remote wallet → `shekyld`) — plus
**third-party consumers of the daemon RPC** (a web front end, an explorer,
a pool), which R0 did not name and which are the incident's case, plus
**the local leg** (RT-15), and **how the daemon runs** (RT-16).
Out of scope, unchanged from R0 §2.1: P2P (governed by
`P2P_TRANSPORT_LAYER.md`), and an already-compromised endpoint.

---

## 3. Rulings (decision authority, 2026-10-08)

### RT-10 — One channel: hybrid post-quantum Noise, mutually authenticated

Every RPC leg that leaves the host runs inside one Shekyl-owned channel:
a Noise handshake, mutually authenticated, hybrid X25519 + ML-KEM-768,
then an AEAD record layer carrying the RPC's HTTP. It replaces RT-4 (pinned
mutual TLS). The pieces exist: `shekyl-p2p-transport` implements
`Noise_NNhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`
([`noise.rs:6`](../../rust/shekyl-p2p-transport/src/noise.rs)), its
symmetric state, AEAD, and interim record layer. RT-W9 step 1 extracted
the symmetric state and `Direction` into `shekyl-noise` and left that
interim framer where it is (§4.4, re-ruled 2026-10-12).

*Why Noise and not RT-4's pinned mutual TLS — the ground is RT-11, and
only RT-11.* TLS 1.3 authenticates a peer by a certificate signature. A
hybrid identity in TLS needs composite (or paired) certificates and
verifier plumbing on both ends, which the chosen stack does not ship as a
supported path. Noise authenticates by key agreement, so a hybrid identity
is two static keys whose shared secrets both feed one transcript (§4.1).

Two things are deliberately **not** the ground:

- *Not the provider.* RT-4 runs classical ECDHE on the `ring` provider
  (rustls 0.23.45, `rust/Cargo.lock`), but that is a default: rustls
  accepts a caller-supplied key-exchange group, so a hybrid key exchange
  is reachable in TLS. A reader who reopens on that fact is not reopening
  this ruling.
- *Not RT-4's reopen clause.* That clause reads: "a practical PQ or hybrid
  TLS path in the chosen stack (rustls, or whatever RT-W4 lands on)", with
  the re-evaluation shape "a new RT-P probe row in §7.1 demonstrating the
  hybrid handshake under the served stack, then RT-4 re-ruled". It concerns
  the channel's key exchange. RT-11 asks for something the clause did not
  contemplate — hybrid peer authentication — so RT-4 is re-ruled on new
  ground, and the probe it prescribes would not decide this question.

*Rule-21 reopen:* a TLS stack shipping hybrid peer authentication
(composite certificates or equivalent) as a supported path. Interop would
then be the only remaining argument for TLS, and RT-12 already answers it.

### RT-11 — Authentication is hybrid too

Both parties' static identities are hybrid: an X25519 key **and** an
ML-KEM-768 key, each authenticated in the handshake (§4.1). Not
classical-static authentication with hybrid forward secrecy only. Reason:
rule 30 (`30-cryptography.mdc:14-20`: hybrid is non-negotiable on the
wallet path), and enrollment is the expensive step — moving to hybrid
statics later would re-enroll every device.

### RT-12 — Interoperability is a Shekyl-shipped client adapter, not a second protocol

Consumers that cannot speak the channel (a web stack, curl, a script) run
`shekyl-rpc-tunnel` (§8) on their own host: it holds that host's channel
identity, listens on the host's loopback, and carries traffic to the
daemon over RT-10. The consumer speaks plain HTTP to its own loopback and
needs no change. **No TLS listener is offered beside the channel** — two
mechanisms is two provisioning flows, and one of them weaker (R0 RT-8's
warning).

### RT-13 — Authorization is per connection, not per port

An enrolled key carries a **ceiling**; each connection **requests** a
grant within it in the handshake. The daemon returns the ceiling, and both
sides compute the effective grant, the request clamped to the ceiling
(§6.2, RT-O30). An admin-enrolled workstation opens view sessions by default and
asks for more when it needs it. This replaces `--restricted-rpc` and
`--rpc-restricted-bind-port`.

*Drift discharged.* R0 RT-9 is titled "`--public-node` and the
restricted-RPC listener are removed", but only the first half was
executed: the restricted listener is live
([`daemon.cpp:168-206`](../../src/daemon/daemon.cpp),
[`core_rpc_server.cpp:100-101`](../../src/rpc/core_rpc_server.cpp)), and
`DAEMON_RPC_RUST.md` ("Restricted RPC stays") and the
`removed_flags.cpp:189-190` message say it stays. RT-13 settles the
contradiction: the listener goes, and its job (the operator's own
view-only access) becomes a grant.

### RT-14 — Wildcard binds: refused on plaintext listeners, permitted on the channel listener

R0 RT-1 continues to bind every **plaintext** listener — the tunnel's
loopback side (§8) and anything else that carries the RPC unencrypted.
There the refusal is the daemon declining to offer an unauthenticated
service beyond the host: a property of the daemon, not a judgment of the
operator's network.

The **channel listener** may bind a wildcard. Its security does not depend
on which interface it is reached through, so refusing the wildcard there
would be the daemon judging the operator's diligence — the stance §1
forbids. The refusal would also cost real deployments: a container does not
know its address before start; a tunnel interface that is not yet up when
the daemon starts fails a specific-address bind; and the P2P listener
already binds the wildcard by default
([`net_node.cpp:93-94`](../../src/p2p/net_node.cpp)).

*Residual, named and accepted:* §4.3's pre-authentication surface is
reachable on every interface the wildcard covers — the same exposure class
as the P2P listener.

### RT-15 — The local leg splits by caller identity; every client has one target

**Ruled 2026-10-08.** Who the caller is, relative to the daemon, decides the
leg:

- **The same OS user as the daemon:** an owner-only socket on Unix, an
  owner-only named pipe on Windows — authenticated by OS identity. The
  owner is the host's administrator: every grant, plus the two host-only
  classes of §6.1, which are not grants and which no ceiling can contain.
  There are no keys to provision. This is R0 §1.1's
  ratified end-state transport for the daemon, and it covers the default
  install: the GUI running `shekyld` as its child, same user, same session.
- **Anyone else** — a service-mode daemon's callers (RT-16), another user,
  another machine: the channel, on loopback or across hosts.

**One target per client, never a ladder** (the requirement: an operator
must not meet errors merely from connecting). A client is configured with
exactly one target — **"this computer"** (the default) or an explicit node
address — and connects to that target or reports why it cannot. It never
falls back from one leg or node to another. "This computer" resolves to the
single local daemon — the **default instance** (a deliberately named second
instance is reached only by naming it, §7.1). Its uniqueness is what
RT-16's start-up exclusion provides. "This computer" resolves through that
daemon's **rendezvous** (§7.1): a per-user rendezvous for a run-as-me
daemon (the socket or pipe), a machine-wide one for a service (its loopback
channel address and public bundle). There is never a choice between two
live nodes, and never a silent switch to a different one.

**"Nothing there" and "the wrong thing there" are different failures.** A
missing rendezvous, or one naming a listener that no longer exists, means
the daemon is not running — a plain message (§4.5). A listener that answers
and **fails the peer check** is a hard stop: reported as a security
failure, never retried, never routed around (R0 RT-6: a fallback after a
failed check is a downgrade oracle).

**One latch per target (Rick, 2026-12-08).** "Never retried" is a latch on
the target: a failed peer check, or a service found at this computer, is
kept by the client, and every later call on that target by any holder of
the client returns it without a dial
(`shekyl-rpc-transport` `local::LocalRpc`). A program that reads the target
from more than one place, such as the GUI's node manager and the engine it
opens, shares one client, so a refusal met by either stops the other. The
program's own looks at whether its node answers (`LocalRpc::dial`) meet
the latch as a call does and never clear it. Only the program's node
manager clears it (`local::LatchKeeper`), and only through a passing peer
check on a fresh dial to the same target: after it has started its node
again, or on the person's "Connect again". Never the engine, never a timer,
never a state change alone. Dials end in no set order. Every dial that
ends spends its place: a refusal is stored only when no later dial has
already finished, a keeper's pass clears only then, and a dial that ended
without a refusal leaves a standing refusal while stopping an older
refusal from landing after it. A re-check whose own refusal lost to a
newer pass reports the clear latch. A client with no keeper (the wallet
RPC, the CLI) keeps its latch for its life.

**A service that starts after the wallet (Rick, 2026-12-14).** A wallet
session opened on "this computer" while no service record was there opens
on the owner's leg (`shekyl-rpc-transport` `OwnerUntilService`). Its door is
decided again once, in the transport, and only when the record appears: a
call on the owner's leg that finds the service reads the record through the
checks a resolve runs, and when the record names a channel, makes that call
and every later one on the channel. This is not a ladder: until the record
there was no node to reach, so nothing is switched away from. A record that
names no channel is the service's refusal, latched as above. A record that
fails a check, or an account key the switch cannot use, is that call's
fault, and a later call reads the record again. A failed peer check on the
owner's leg is never the service: it is latched and the record is never
read, so a swapped record or socket cannot win by a retry. Once on the
channel, nothing reads the record again. Every fault is then the channel's
own, and a node restarted under the running wallet is reached on the same
channel, with no reopen. Nothing switches on a timer. The service's unit
does not wait for its record before the wallet starts: that would miss a
node restarted under a running wallet, and a wallet must open while its
node is down. A named owner's rendezvous and a program's kept client (the
GUI's) never switch. The CLI's shell makes the same one switch on its
connection.

**A wallet that starts its own daemon (GS-C3, ruled 2026-11-12).** The
GUI's child holds an **owning connection** for its life
([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) IG-Q106): one end of a connected
stream socket pair the GUI made and the daemon inherited
(`owning-connection`). It carries the daemon's readiness (`shekyld-ready 1`,
written once the owner's leg is bound, served and published) and its life
(the GUI's close, its half-close, or its death stops the daemon cleanly),
and nothing else. The daemon holds its own end until its process exits:
the GUI reads end of stream when the daemon is gone, its rendezvous
removed and its data directory unlocked, and starts the next daemon on
that read (Rick, 2026-11-17). The GUI's calls go over the owner's leg, resolved as "this computer"
through the rendezvous (`shekyl-rpc-transport`'s `local::LocalTarget`, which
keeps this section's two failures apart). The wallet engine's own calls move
onto it with RT-W10 step 5: with no daemon address a wallet's daemon is
"this computer", and the failed peer check is a failure of its own in the
engine's `Rpc`. A wallet beside a service reads the service's record and
reaches the service on the loopback channel the record names, with this
account's key enrolled there (RT-W12 D7); a service with no channel
listener is refused, naming `rpc-listen` as what to set on the node. §7.1 is unchanged: the rendezvous
watch stays, and either one stops the daemon.

*Plaintext loopback TCP stays as an operator option, at view* (RT-O5,
ruled 2026-10-08, kept for UX). **Off by default** (RT-O5′, ruled
2026-10-08): a fresh install has no unauthenticated listener, and the
operator running a status reader beside the node enables it. Today
it is the admin surface, reachable by every local user of the host; under
RT-15 it carries **only the `view` preset** (§6.1) — a fixed row of the same grant
table the channel uses (§6.1), not a revived `restricted` flag. Reason: a
co-located website or monitoring tool reads network status with no
enrollment and no real exposure in a breach. It stays loopback-only (R0
RT-1/RT-2, RT-14) and keeps R0's `browser_boundary` — JSON-only, and a
`Host` restricted to an IP literal or `localhost` — because it is the
listener a page in a local browser can reach. Anything beyond the least
grant goes over the channel.

### RT-16 — Two supported run modes; never SYSTEM, never root

1. **As the logged-in user** — the default. No elevation; stops at logout.
   On Unix this is enforced, not assumed: the daemon stops when its
   session's rendezvous goes (§7.1).
2. **As a service under a dedicated low-privilege account** — opt-in;
   survives logout. On Windows a per-service virtual account; on Unix a
   dedicated unprivileged user, the posture of the Linux packaging.
   **Never SYSTEM, never root**, written as firmly as the wallet's WP-D7.

*Why the daemon may be a service when the wallet may not.* WP-D7
([`WINDOWS_WALLET_SUPPORT.md:417-422`](WINDOWS_WALLET_SUPPORT.md)) forbids
a service for `shekyl-wallet-rpc` because its pipe derives authority from a
per-user identity that a service account does not have. The daemon holds
no wallet secrets, and in service mode it serves no OS-identity leg at all —
its callers are a different user and reach it over the channel (RT-15) — so
the reasoning does not transfer. A daemon that stops at logout stops
serving the operator's other devices and stops relaying — a poor default
for a node that should be one.

*Why never SYSTEM.* The P2P listener parses hostile network input, much of
it still in inherited C++. Under SYSTEM or root, any parser defect is a
whole-machine compromise; under a virtual account it is a compromise of
that account. On Windows the service also takes the restricted service-SID
type and the minimal required-privilege list (RT-P8 confirms both).

*Consequences.*

- **The service-mode unit inherits `Slice=shekyl.slice`** from the shipped
  packaging (ruled 2026-10-12, `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.8):
  the daemon's own top-level slice at `CPUWeight=400`, weighed 4:1
  against `user.slice`, so a per-user wallet serving beside the service
  cannot take the daemon's CPU. The slice is the packaging's; the
  service-mode switch this round adds changes nothing about it. The run
  mode selects the root, and every default path derives from it
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) IG-13, IG-Q36); Linux keeps
  `/etc/shekyl/shekyld-<network>.toml`.
- **The mode is declared, never inferred.** On Unix a unit
  running the daemon under its dedicated user and that same user starting
  it by hand are indistinguishable from inside the process, so the daemon
  cannot work out which leg to serve. Service mode is selected by an
  explicit switch that the installed unit or service registration passes;
  without it the daemon is run-as-me. A daemon never guesses its mode from
  its account, its data directory, or its parent.
- **`shekyld` answers the Windows Service Control Manager itself** (ruled
  2026-10-13), in Rust, entered only through the `service` switch
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) IG-Q36; command line only,
  IG-Q37). No wrapper process (NSSM, WinSW, a Shekyl-built host) and no
  self-registration: install and uninstall are the installer's and
  `shekyl-cli`'s, through one shared Rust library, and restart-on-failure
  is the SCM's failure actions, set at install. On POSIX the service
  manager runs the foreground process, and the switch only marks the
  machine's service instance: it serves no owner's socket and is given no
  socket directory (`INPUT_GRAMMAR.md` IG-Q105, ruled 2026-11-12). *Why it
  recurred:* the April daemonizer deletion assumed every OS service
  manager runs a foreground process; the SCM kills a registered process
  that never connects to its dispatcher (error 1053). Record:
  [`WINDOWS_SERVICE_RULING_2026-10-13.md`](../completed/WINDOWS_SERVICE_RULING_2026-10-13.md).
- **The process entry is Rust's** (`DAEMON_CONFIG_CUTOVER.md` DC-Q19,
  PR #1254, 2026-11-01): `shekyld` is a rustc-linked binary whose `main`
  runs through `std::rt::lang_start`, so the SCM dispatcher RT-W14 needs
  has its process entry.
- **Service mode is new Rust work, not a revival.** The inherited daemonizer
  was deleted in V3.1 and its five flags retired
  (lines 74 to 78 of `src/common/removed_flags.cpp` at `d26148535e`); none of
  it is restored (rule 15).
- **Installation needs elevation once**, so the service is an opt-in step;
  run-as-me keeps working with none.
- **A run-as-me daemon's home is always per-user**: `FOLDERID_LocalAppData`
  on Windows, never Roaming AppData, whatever the token. A machine-wide
  home exists only in service mode and only when the installer created it
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) IG-13).
- **The data directory moves** for the service: a machine-wide home
  (`%ProgramData%\shekyl` on Windows) with an ACL admitting the service
  account and Administrators only, holding chain data, the daemon's channel
  bundle, the console key (§5), and the bundled
  Tor's data and key directories. The service's rendezvous is outside it:
  a registry value on Windows, and a directory of its own on Linux, FreeBSD
  and macOS (§7.1). Tor
  runs as the service's child under the same account, with the
  `TOR_BUNDLE_DISTRIBUTION.md` launch rules unchanged.
- **The Windows installer's order is fixed by measurement** (§9.1, item 6):
  register the service first, because its account name does not resolve
  until it exists; then create the data home **fresh** — never adopt a
  path the installer did not create in this run, since any unelevated user
  can pre-create it and keep the right to rewrite its ACL. **The directory
  is created with its final owner and protected DACL in the
  `SECURITY_ATTRIBUTES` passed to `CreateDirectoryW`**, never created and
  tightened afterwards: a new `%ProgramData%` subdirectory inherits write
  access for every user, so even a moment between creating it and breaking
  inheritance lets an unelevated process place its own entries or a
  reparse point inside. The installer reads the descriptor back and
  compares it before the service is started. This is the directory form of
  §7.1's rule for the rendezvous file — a descriptor applied after creation
  is not the same as one applied at it — and, like that rule, it is
  confirmed by measurement, not assumed (RT-P8 item 6, run 2026-12-13,
  §9.1).
- **Switching modes** moves or re-syncs the chain data; the uniform pruning
  posture keeps a re-sync bounded.
- **One default instance per machine and network: the service takes
  precedence.** Two default daemons would be two nodes with two
  bundles, and a client enrolled with one meets silence from the other,
  which reads as a wrong key (§4.5). A check made only at install or only
  at start cannot prevent that: a service that was stopped can start after
  a run-as-me daemon did, and a service account cannot see into another
  user's session to look for one. So the rule is symmetric in effect
  rather than in mechanism:
  - **A run-as-me default daemon refuses to start** while a service
    default instance for its network is present (§7.1, "Presence"), which
    every user can check.
  - **A run-as-me default daemon watches for the service's presence**
    (§7.1). The watch is armed before the store opens, checks at once, and
    then every 5 s, so a service that appears during a store repair is
    already a stop when the open returns. When a service default instance
    appears, it logs why and shuts down cleanly. The service never has to
    find it.
  - **Clients resolve one way during any overlap:** the service's
    presence first, then its record, then the owner's socket or pipe. A
    record counts only once presence says the service is there, so a
    record a crash left counts for nothing. If both a service and a
    run-as-me default answer, "this computer" is the service. A failed
    presence or peer check on either is still a hard stop (RT-15).

  The service wins because installing and starting it is the machine
  administrator's deliberate act — the daemon knowing its own
  installation, not judging the operator's network. The rule covers the
  **default instance** only; a named instance (§7.1) is a deliberate
  second node and is governed by the rules there.

---

## 4. Mechanism — the handshake (ruled 2026-10-09)

### 4.1 Pattern: `hybridXK` — RULED (RT-O7, 2026-10-09)

The client pins the daemon's static bundle in advance; the daemon learns
the client's identity in the handshake and checks it against its enrolled
set. That is the **XK** shape. Its hybrid form is not ours: the `clatter`
library ships it as a named pattern, `noise_hybrid_xk`
(clatter's `handshakepattern.rs:1238-1254`, version **2.3.0** as published
on crates.io), built by combining
classical XK with PQNoise's pqXK (Angel et al., *Post-Quantum Noise*,
ePrint 2022/539) under PQNoise's ordering rule: *within a message `ekem`
always precedes `skem`, which always precedes all public keys and the
payload.* The channel adopts that token order unchanged.

*The pin is the published 2.3.0, not the unpublished 3.0.0 this section
first cited by commit* (RT-O12, ruled 2026-10-09). The pattern and the
handshake logic are the same in both. 2.3.0 comes from the registry, where
3.0.0 would have been the workspace's first git dependency, and it uses
the versions of `rand_core`, `x25519-dalek` and `chacha20poly1305` the
production graph already carries, where 3.0.0 would have added a second
major version of each to the lock file.

```
<- s                          pre-message: the daemon's static bundle; never sent
...
-> skem, e, es                message 1   payload: empty
<- ekem, e, ee                message 2   payload: empty
-> s, se                      message 3   payload: grant request
<- skem                       message 4   payload: ceiling
```

This is the whole pattern; nothing is elided. The `...` line is Noise's
own notation and is part of how a pattern is written: it divides the
pre-messages above it — keys each side already holds, hashed into the
transcript and never transmitted — from the handshake messages below it.
There is one pre-message, the daemon's `s`, and there are four messages.
Token by token:

| Message | Token | What it does |
|---|---|---|
| 1, client → daemon | `skem` | encapsulates to the daemon's static ML-KEM key; sends the ciphertext |
| | `e` | sends the client's ephemeral X25519 key, then its ephemeral ML-KEM key |
| | `es` | DH of the client's ephemeral with the daemon's static X25519 key |
| 2, daemon → client | `ekem` | encapsulates to the client's ephemeral ML-KEM key; sends the ciphertext |
| | `e` | sends the daemon's ephemeral X25519 key, then its ephemeral ML-KEM key |
| | `ee` | DH of the two ephemeral X25519 keys |
| 3, client → daemon | `s` | sends the client's static X25519 key, then its static ML-KEM key, each encrypted |
| | `se` | DH of the client's static with the daemon's ephemeral X25519 key |
| 4, daemon → client | `skem` | encapsulates to the client's static ML-KEM key; sends the ciphertext, encrypted |

Every message ends with its payload, encrypted once a key exists — empty
in messages 1 and 2, the grant request in 3, the grant in 4. The handshake
is complete after message 4. The client's first transport message is not
part of the pattern; it is what proves the client decapsulated message 4's
`skem` (below).

**`e` and `s` each carry two keys: the X25519 key, then the ML-KEM-768
key**, hashed and mixed in that order (clatter's README, "Tokens `e` and
`s` handling"). So the pre-message `s` is the whole static bundle, and each
side's `e` is an ephemeral X25519 key and an ephemeral ML-KEM
encapsulation key. One consequence is read from the source, not the
README: the daemon's `e` carries an ephemeral ML-KEM key that nothing in
this pattern encapsulates to (clatter 2.3.0's `handshakestate/hybrid.rs:460-490`
generates and sends both keys for either side). That one key is pure
overhead: 1,184 bytes in message 2 and one ML-KEM key generation on the
daemon that the pattern never uses. Both are already counted in the cost
below — the second of its two ephemeral key generations, and part of
message 2's 2,320 bytes — and are not additional to it. The key is kept,
because dropping it would be a different pattern from the one
cross-checked below.

**Protocol name:** `Noise_hybridXK_25519+MLKEM768_ChaChaPoly_BLAKE2s`,
following clatter's naming scheme. (Its README example writes `X25519`;
its code emits `25519`, the Noise name — clatter 2.3.0's `crypto_impl/x25519.rs:11-13`
— and the name is hashed into the transcript, so the code is what counts.)
The prologue (§4.4) is unchanged.

- **Daemon authentication** is complete when message 2 decrypts: its key
  depends on the message-1 `skem` (post-quantum) and `es` (classical).
- **Client authentication** is classical at message 3 (`se`) and hybrid
  when the client's first transport message opens. The daemon acts on
  nothing before then — that message *is* the first request (§6.2).
  **This boundary is enforced by type, not by convention (RT-W9, ruled
  2026-10-12).** Someone who breaks X25519 can produce a message 3 that
  claims any enrolled client; they cannot read message 4 or produce a
  first transport message. Between message 3 and message 4 the daemon
  holds `DaemonReadyForMessage4`, whose `fingerprint` is the enrollment
  lookup and a claim, not an authenticated client. A caller can copy that
  fingerprint; the copy is still only a claim. After message 4 the daemon
  holds `PendingSession`. The session is released only through one check,
  reached by `open_first_message` or by `lend` and then
  `WithheldSession::release`. `open_first_message` lends its receiving
  direction, for that one call, to an opener the caller supplies, and the
  opener runs to completion before the check. The channel's record framer
  (§4.4) is not part of the handshake. A reader that may see a short read
  uses `lend`: the `RecvDirection` moves out, and the sending
  direction, the client and the request stay in a `WithheldSession` that
  exposes none of them. The caller builds a `ClassedOpener` around the
  lent direction. `record_len` and `open` spend nothing on a short read,
  so the withheld session stays held while the rest of the record arrives,
  and `into_direction` gives the direction back to `release`.
  **The opener's result is not what releases the session (ruled
  2026-10-12).** A direction counts the ciphertexts it has opened, a failed
  tag not among them, and the session is released only if the open
  succeeded *and* the receiving direction itself opened at least one. An
  opener that reports success having opened nothing is refused like any
  other failure, and there is a test with exactly that opener. **The
  direction must also be the session's own.** The caller holds the
  direction and could hand back another session's, one that has already
  opened. `into_directions` stamps both directions with the session's
  handshake hash, and the session is released only if the receiving
  direction handed back carries its own (ruled in the #1039 review; landed
  2026-10-18). A test swaps in a second session's direction, and failed
  against the count-only gate. On success that yields
  `AuthenticatedSession`: the transport directions, the authenticated
  client and message 3's payload. On failure the session is gone.
  `PendingSession` exposes none of those, and `WithheldSession` exposes
  none of what it holds; examples that try are checked not to compile
  (`rust/shekyl-rpc-channel/src/handshake.rs`, `PendingSession`,
  `WithheldSession`). Dropping a `WithheldSession` drops the session
  unreleased.
- **Cost:** two round trips before the first request; three
  encapsulate/decapsulate pairs and two ephemeral ML-KEM key generations.
  On the wire: message 1 is 2,336 bytes, the 2,320-byte Noise message
  (1,088 ciphertext, 32 + 1,184 ephemerals, 16 tag) followed by its
  16-byte mac1 (§4.3); message 2 is 2,320 bytes; message 3 is 1,264 bytes plus
  its payload (32 + 16 and 1,184 + 16 for the two statics, each encrypted
  with its own tag, and the payload's 16-byte tag); message 4 is 1,120
  bytes plus its payload — about 7.0 KB in all. These are measured, not
  only computed: the cross-check asserts them on clatter's output
  (`shekyl-rpc-channel-xcheck`), and it corrected message 3, which this
  section first gave as 1,280. Paid once per channel session; §8 keeps
  sessions alive.

**What is and is not established about this pattern.** No published test
vectors exist for any hybrid Noise pattern. clatter is an independent
implementation of this exact pattern; agreement between two
implementations is evidence, not authority, and clatter states that it
"has not received any formal audit" (its README). The components are
analyzed — classical XK in the fACCE model (Dowling–Rösler–Schwenk), pqXK
in PQNoise — and the combiner is the usual one: each secret is mixed into
`ck` through HKDF, so the keys hold if either input holds and impersonation
needs both X25519 and ML-KEM broken.

**Three anchors** carry the claim. Each is a check that must be **observed
failing under a named edit** before its pass is trusted:

1. **The classical half:** `Noise_XK_25519_ChaChaPoly_BLAKE2s` from the
   community vectors (`cacophony.txt`, which clatter's own harness uses and
   which already anchors the P2P handshake's symmetric state).
2. **The hybrid pattern as a whole:** byte-for-byte against clatter's
   `noise_hybrid_xk`, both sides driven from the same seeded randomness.
   **RT-W8 pins and RT-W9 compares** (RT-O11, ruled 2026-10-09): RT-W8 has
   no handshake of ours, so it drives clatter from seeded randomness with
   the real prologue and commits the messages and transport keys as
   vectors; RT-W9 implements against them, red first. **This anchor is
   complete (RT-W9, step 2).** Shekyl's handshake
   (`rust/shekyl-rpc-channel/src/handshake.rs`), drawing both statics and
   every ephemeral from the same seeded streams through the private
   constructors production calls with the operating system's generator,
   reproduces the four pinned messages, the handshake hash, and a plain
   Noise transport message under each direction
   (`rust/shekyl-rpc-channel/src/pinned_handshake.rs`, RT-O18). The
   comparison was written first and seen failing with no handshake behind
   it, and seen failing again under two named edits: the X25519 ephemeral
   drawn before the `skem` encapsulation (message 1's bytes differ), and
   message 1's tokens in the first draft's order on both sides (message 1
   is 2,336 bytes, not 2,320). The pinned transport bytes are
   `SendDirection::seal` under empty `TRANSPORT_AD`, the same associated data
   `PendingSession::open_first_message` uses. They are one Noise ciphertext,
   not a framed record. Read at
   source: clatter's ML-KEM backend (RustCrypto `ml-kem`, which clatter
   2.3.0 asks for as `0.2.1` and the lock file resolves to **0.2.3**; read
   at both) and ours (`fips203` 0.4.3) draw the same randomness in the same
   order — key generation `d` then `z`, 32 bytes each (`ml-kem`
   `kem.rs:128-132`; `fips203` `ml_kem.rs:156-162`), encapsulation one
   32-byte `m` (`kem.rs:194-200`; `ml_kem.rs:226`) — and both X25519 sides
   draw one 32-byte scalar. Both take the same `rand_core` 0.6 traits, so
   one seeded generator serves both libraries with no adapter between
   them. Within a message clatter draws in token order: for message 1, the
   `skem` encapsulation, then the X25519 ephemeral, then the ML-KEM
   ephemeral. If our implementation, drawing in that order, does not
   reproduce the pinned bytes, the difference is reported — a weaker
   comparison is not substituted and called this anchor.
3. **The design:** the ProVerif model (RT-P7), which gates RT-W9. **Run
   2026-10-10, ProVerif 2.05: every verdict as this section predicts** —
   daemon authentication under either break; client authentication broken
   at message 3 by a broken X25519 and intact at the first record; secrecy
   of the first request and reply and of the client's identity under either
   break; and each named edit failing as it must. Authentication is
   proved injectively, and all of it against a second enrolled client
   whose static keys the attacker holds
   (`rust/shekyl-rpc-channel/model/model.py`; the record is in the RT-W8
   pre-flight, §4.2).

**clatter is a test-only cross-check, never a production dependency** —
the P2P round's read-not-depend posture for `snow` (PW-7a). That is encoded
as a check that can fail: a gate asserting clatter is absent from every
non-dev dependency graph in the workspace (RT-W8). It is declared with its
default features off: they include a binding to the PQClean C
implementation of ML-KEM, and the cross-check needs only the Rust one.

### 4.2 Why XK, and not KN, KK, or IK

- **KN** — the responder has no static; the client cannot authenticate the
  daemon, so a wallet's queries and submissions go to any impostor.
- **KK** — the responder must know *which* initiator before message 1.
  With several enrolled devices that is either a cleartext client
  selector (the linkability R0 rejected PSK identities for, RFC 9257 §7)
  or trial decryption across the enrolled set.
- **IK** (WireGuard's) saves half a round trip, but the client's identity
  rides message 1 encrypted only to the daemon's static key — not forward
  secret, so a later compromise of that key de-anonymizes every recorded
  handshake — and message 1 is replayable without an added timestamp.
- **XK** sends the client identity in message 3 under ephemeral keys:
  hidden from the path, and forward-secret against a later daemon-key
  compromise. The daemon authenticates before the client reveals anything.

### 4.3 What a stranger can reach

**The daemon's public bundle is not a secret** — every enrolled client
holds it, and enrollment moves it in the clear (§5). So there are two kinds
of stranger:

- **Without the bundle.** Message 1 carries a mac1 keyed by a hash of
  the bundle (below), and the daemon checks it before anything else. A
  sender who lacks the bundle cannot write one, and its message 1 is
  dropped having cost the daemon one keyed hash: no long-term key is used.
  The daemon sends no byte before message 1 authenticates, and any failure
  closes the connection without reply, with one exception: a message 1
  that passed mac1, was new to the replay window, and found the handshake
  budget empty is answered "busy" (below), and only a holder of the bundle
  can write such a message. A scanner sees a port that accepts TCP and says
  nothing.
- **With the bundle, not enrolled.** Message 1 authenticates, so the daemon
  answers with message 2 — confirming that this daemon, with this key, is
  at this address. The connection closes after message 3 when the
  fingerprint is not enrolled. **The bundle is therefore a probing
  capability**: whoever holds it can test addresses for the daemon. §5
  treats it accordingly.

**The pre-authentication surface.** Before anything authenticates, any
sender — bundle or not — makes the daemon do two operations with its
**long-term** keys on attacker-chosen input:

1. X25519 with the static key against an attacker-chosen `e` (the `es`
   token)
   (`x25519-dalek`, constant-time by construction). A low-order `e` gives
   an all-zero result; it is refused and never mixed, as the P2P handshake
   already does (`noise.rs:407`, `low_order_x25519_does_not_mix`). The same
   refusal applies to `se` in message 3, where the key is also long-term.
2. **ML-KEM-768 decapsulation with the static decapsulation key against an
   attacker-chosen ciphertext** — the first thing message 1 asks for, since
   `skem` leads it. A timing difference here is a remote
   oracle on the long-term key (KyberSlash was exactly this class, in
   implementations). Requirements: decapsulation is constant-time in the
   pinned crate, **demonstrated** by RT-P4, not assumed (**met 2026-10-11**
   on the floor device's Cortex-A72 and on a Tiger Lake x86 core: no
   dependence on the ciphertext of 0.5 % of a decapsulation or more, with
   both builds' code read for branches and divisions; no efficiency-core
   design measured; `docs/benchmarks/rt_p4_mlkem_decaps_timing_20261011.md`);
   ML-KEM's implicit rejection returns a pseudorandom key for an invalid
   ciphertext, and that
   must remain the only behaviour — the failure surfaces solely as message
   1's tag mismatch, with no branch, error variant, or log line that
   distinguishes rejection from a bad tag. Timing is bounded below.

**Decapsulation timing: the bounds (ruled 2026-10-25).** On the laptop,
the shipped build (`+crt-static`) decapsulates an invalid ciphertext about
16 ns slower than a valid one, about 0.03 % of a decapsulation, with the
decapsulation code identical by disassembly to the build that passed
([`rt_p4_mlkem_decaps_timing_20261023.md`](../benchmarks/rt_p4_mlkem_decaps_timing_20261023.md)).
It is recorded as an observed platform property and accepted, because
of four bounds on who could use it:

- **The same-user path decapsulates nothing.** A client on the daemon's
  own host reaches it over the owner-only socket or pipe (§7.1), not the
  channel.
- **Only a bundle holder reaches decapsulation.** mac1 is checked first,
  so a stranger is refused before the static key is used, and the bundle
  goes only to clients that are enrolled (§5).
- **The budget caps the rate** at about 103 handshakes a second.
- **The key is hybrid.** Recovering the ML-KEM-768 key alone breaks the
  post-quantum half only. Reading a session or impersonating the daemon
  also takes the X25519 key, which only a quantum computer gives.

A valid/invalid split matters only for ciphertexts crafted near a valid
one, whose validity depends on the key (the published attack on the
re-encryption check needed about 2^30 decapsulations against a far larger
signal). So the attacker the bounds leave is an enrolled client, turned,
with a lab-grade timing channel through the network's noise and a quantum
computer. That does not justify more measurement or a key-rotation design.
RT-P4 stays met (§9).

A bundle holder additionally reaches message-2 encapsulation against a
client-supplied ephemeral encapsulation key (input-checked per FIPS 203
before use, as `noise.rs` already does) and message-3 decryption.

**RT-P6 measured that work** on the floor device
([`rt_p6_handshake_cost_20261018.md`](../benchmarks/rt_p6_handshake_cost_20261018.md)):
one message-1 attempt costs the daemon 641 µs of CPU at the median and
818.5 µs at the 99th percentile, and a whole handshake 2,136.1 µs at the
99th. Two mechanisms bound it (ruled 2026-10-20). Re-measured with them
in place ([`rt_p6_mac1_stranger_20261020.md`](../benchmarks/rt_p6_mac1_stranger_20261020.md)):
a message 1 without the bundle costs the daemon 34.1 µs at the 99th
percentile, refused at mac1, and a whole handshake, mac1 included,
2,163.8 µs. Read again at the pinned compiler on a second floor device
([`rt_p10_tunnel_pool_load_20261211.md`](../benchmarks/rt_p10_tunnel_pool_load_20261211.md),
2026-12-24), the whole handshake is 2,418.3 µs at the 99th percentile,
and that is the figure the budget charges.

**mac1.** Message 1 travels as the Noise message followed by a 16-byte
mac1. The mac1 is BLAKE2s, keyed, with a 16-byte output, over the Noise
message. Its key is BLAKE2s-256 of the registered label
`shekyl/rpc-mac1-v1` (domain registry, mechanism 7) followed by the
daemon's public bundle: its X25519 key, then its ML-KEM-768 encapsulation
key, the order §5 fixes for the fingerprint.
- **Outside the Noise message:** the mac1 is not hashed into the
  transcript, so the Noise bytes, and RT-W8's pinned vectors, are
  unchanged.
- **Checked first:** after the length and before anything else, including
  FIPS 203's check on the sender's encapsulation key. A failure is
  `HandshakeError::Message1` like every other, and the connection is
  dropped silently.
- **Public material only:** the key is derived from the bundle, so holding
  it is holding the bundle, which this section already treats as a probing
  capability.
- **Why BLAKE2s, not the house cSHAKE256:** BLAKE2s is the hash the suite
  name already commits the channel to, so mac1 adds no primitive, and the
  construction is WireGuard's mac1 with the bundle in place of the static
  key. That is why its label sits in registry mechanism 7, not
  mechanism 1. The two are equivalent against a quantum adversary here:
  the key is derived from public material, so what mac1 protects is "only
  a bundle holder can write this", and forging a 16-byte tag stays a
  guess per attempt.
- **Tested:** a stranger's message 1 (random bytes, a genuine message 1
  made for another daemon, a genuine one with its mac1 changed) is refused
  before any long-term key is used and without spending from the budget.
  The test failed with the check removed.

**The handshake budget.** Every first presentation of a message 1 that
passed mac1 and FIPS 203's encapsulation-key check is paid for from one
token bucket per daemon (`HandshakeBudget`), before either long-term key.
The order is the length, the mac1, the key check, the replay window, then
the charge. A message 1 that finds the bucket empty is answered with the
busy reply below. A bad mac1, a malformed key, and a mac1 already in the
replay window stay silent.
- **The charge bound.** The bucket bounds charges, not measured CPU.
  While it starts full,

  `charges ≤ share × elapsed + capacity`,

  where the share is `HANDSHAKE_CPU_SHARE_PERMILLE` = 250 thousandths of
  one core (confirmed 2026-10-20) and `capacity` is one second of that
  share (`HANDSHAKE_BUDGET_BURST`). A window of one second can therefore
  be charged the burst already saved plus what that second earns. On the
  floor device the share is a sixteenth of the machine, as a consequence
  of the rate. Nothing here reserves a core.
- **The derivation:**
  - Each admission is charged the 99th percentile of the daemon's whole
    handshake with mac1, 2,418.3 µs (`HANDSHAKE_DAEMON_CPU_NANOS`, rowed
    in the measurement ledger), because an admitted
    message 1 may go on to a full handshake. A message 1 that fails at its
    tag costs 825.3 µs at that percentile, below the charge, so a mix of
    admitted attempts is priced at or above its measured p99. The
    percentile is not a maximum: a slower handshake, the mac1 and key
    check that run before any charge, and work an admission does in a
    later window sit outside the bound.
  - A quarter of a second of CPU per second, divided by 2,418.3 µs, is
    **103 handshakes a second**.
  - The burst holds one second of that, 103 at once, so the clients
    reconnecting after a restart are served together.
- **One presentation.** The same lock holds a window of
  `HANDSHAKE_REPLAY_SLOTS` mac1s, one ruled burst (103). A mac1 is
  inserted when it passes mac1 and the key check, whether the bucket then
  pays or answers busy. A second presentation is
  `HandshakeError::Message1`: nothing is sent, nothing is charged, and no
  long-term key is used. The window drops the oldest once a newer mac1
  arrives past that count. A quiet daemon never evicts, so a captured
  message stays dead.
- **Tested:** a flood of message 1s with valid mac1s and broken tags,
  spread over two simulated seconds, uses the long-term keys only as often
  as the budget pays for. The charges those admissions stand for stay
  within the share of the window plus the burst, and a session established
  before the flood still carries records both ways. Every message the
  budget refused for emptiness was answered busy. A replay of an admitted
  message is silent and leaves the next admission for a different mac1.
  A malformed encapsulation key is refused before the window and before
  the charge. The test failed with the budget removed.

**The busy reply (ruled 2026-10-20).** A budget drop is not silent to a
sender that passed mac1, since that sender holds the bundle.
- **The reply:** 16 bytes, keyed BLAKE2s-128 under the mac1 key over the
  registered label `shekyl/rpc-busy-v1` (domain registry, mechanism 7)
  followed by the mac1 of the message 1 it answers
  (`Message1Admission::Busy` carries it). The daemon writes it in place of
  message 2 and closes.
- **Bound to one attempt:** every message 1 carries a fresh ephemeral and
  so a fresh mac1. The reply to an earlier attempt is not the reply to
  this one.
- **The client** keeps the reply it expects when it sends message 1 and
  compares what came back without an early exit
  (`ClientAwaitingMessage2::is_busy`). A match means busy: it backs off
  and retries, and reports "node busy" only when its handshake deadline
  expires. Anything else, a forged "busy" included, is a connection closed
  without an answer.
- **Who gets it:** only a message 1 that passed mac1 and FIPS 203's key
  check and was not already in the replay window. A mac1 failure stays
  silent, budget or no budget. So does a second presentation.
- **Tested:** an empty budget answers busy before any long-term key is
  used, and the sender recognises the reply. A stranger's message on the
  same empty budget is still refused silently. Random bytes, a reply
  under another bundle, the reply to an earlier attempt, one bit changed,
  and a short or long reply are each not busy. Each test failed with its
  check removed: the drop made silent again, the reply unbound from the
  message 1, the length unchecked, and a mac1 failure answered. A known
  answer for the reply, computed with Python's `hashlib`, pins the bytes.

**The deadlines (RT-P9, ruled 2026-10-20 to come from a measurement).**
Both run on the daemon's clock from `accept`, and both come from round
trips on an onion leg to the floor device, since one deadline must serve
an onion client:
- **message 1 received within 4 s** (`MESSAGE1_DEADLINE`);
- **the client's first record opened within 11 s** (`HANDSHAKE_DEADLINE`),
  which ends the handshake.

Each is twice the onion leg's 99th percentile, rounded up to a whole
second (the rule confirmed 2026-10-20): 1,803.4 ms and 5,231.9 ms over 300
connections, each on its own circuit. The LAN figures beside them are 0.7 ms and 8.6 ms. One onion
connection in 300 took longer than the message-1 deadline. Both constants
are rowed in the measurement ledger (`BA-T37`), and RT-W10's listener
enforces them
([`rt_p9_handshake_round_trips_20261020.md`](../benchmarks/rt_p9_handshake_round_trips_20261020.md)).

**When a handshake does not finish (ruled 2026-10-20), the client**
(`HandshakeRetry`, in `shekyl_rpc_channel::retry`; RT-W10's dialer
drives it):
- **after a timeout, retries once,** without telling the user, from a new
  `Client::start`, so with a fresh ephemeral. The retry has a whole
  deadline of its own. A second timeout is reported: "The node did not
  complete the handshake in time."
- **after a busy reply, backs off and starts again.** The back-off `b` is
  250 ms, doubling to 2 s (`BUSY_BACKOFF_INITIAL`, `BUSY_BACKOFF_MAX`,
  confirmed 2026-10-22), and each wait is drawn uniformly from `[b/2, b]`
  from the OS random source (D2), so clients answered busy together do
  not retry together. The policy takes its random source as a parameter.
  With every wait at its top and a reply that comes at once, seven retries
  fit in one deadline. "Node busy" is reported only when the next start
  would fall at or after the current attempt's deadline. After a timeout
  the back-off starts again from 250 ms.
- **Why these waits.** The budget earns a handshake every 9.7 ms at 103 a
  second, so a short first wait usually finds room. A quarter second
  spreads out clients a restart sends back together.
- **Tested:** each rule fails its test when removed (a second retry after
  a timeout, none at all, the retry keeping the old deadline, busy
  reported at once, no backoff growth). Both ends of the draw are tested:
  every wait at the top of its range gives 250, 500, 1,000, 2,000 ms, and
  at the bottom, half that. A start exactly at the deadline is reported
  and one a nanosecond sooner is retried. End to end on the real
  handshake: an empty budget answers busy, the policy says start again,
  and the new attempt, with a different message 1, completes once the
  budget has earned a handshake.

**What remains, and why.**
- **The budget is shared by every sender.** XK hides the client's
  identity until message 3, so before then nothing says whose attempt a
  message 1 is, and there is no per-client fairness. A bundle holder can
  spend the budget and delay other clients' handshakes, within the charge
  bound. The bundle goes only to clients that will be enrolled (§5), and
  that is what limits who can write a mac1.
- **On a leg that can read the handshake, captured message 1s can empty the budget.**
  The replay window is one burst: after `HANDSHAKE_REPLAY_SLOTS` newer
  presentations, the oldest mac1 can be presented once more. A path
  observer who can read message 1s, which needs no bundle, can replay
  them in rotation, each new again when it comes round, and keep the
  handshake budget empty. That is a denial of service: it reveals nothing
  and forges nothing. The residual is absent in the postures §1 names.
  On any other leg it is the operator's to fix, and the project does not
  design against it (ruled 2026-10-25, §12).
- **A path observer sees "busy".** The reply is 16 bytes where message 2
  is 2,320, so whoever watches the connection learns the node refused a
  handshake for load. It learns nothing about the client.
- **mac2 is not built.** WireGuard's second mac carries a cookie bound to
  the sender's source address. Over Tor a source address is the exit or
  the rendezvous and identifies no one, so that cookie would bind nothing.

### 4.4 Binding and record layer

- **Prologue:** a registered customization (`shekyl/rpc-channel-v2`,
  registered in `CRYPTO_DOMAIN_REGISTRY.tsv`; the label is the channel's
  version, `RT-O38`) followed by the network id
  (`shekyl/p2p-network-id-v1`, already derived from genesis). The bytes
  (RT-O14, ruled 2026-10-09): the customization string, then the 16-byte
  network id, with no separator and no length prefix — the first part is a
  constant and the second has a fixed length. A testnet
  client cannot complete a handshake with a mainnet daemon. Nettype selects
  data only (rule 171).
- **Record layer — RE-RULED 2026-10-12 (PR #1034). Step 1 landed in
  PR #1038.** The shared crate is `shekyl-noise`. It holds the AEAD
  primitives (`hash`, `hkdf`, `seal`, `open`), crate-private; the handshake
  symmetric state (`SymmetricState`, the protocol name a parameter); and
  two transport directions, each one nonce stream whose caller never
  supplies the nonce.
  Rekey is `REKEY_NONCES` = 1,000 uses of that nonce (`channel.rs:18` at
  the RT-W9 pre-flight pin; the constant now lives in
  `shekyl-noise`'s `direction` module). A handshake ends in
  `SymmetricState::into_directions`: the symmetric state is consumed into
  a `SendDirection` and a `RecvDirection`, and no raw key crosses the
  public API.
  - **Two types, one per direction** (close-out F3, 2026-10-22): a
    `SendDirection` only seals and a `RecvDirection` only opens and
    counts what it opened, so a session's halves cannot be passed in each
    other's place. `compile_fail` doctests pin a swapped pair (E0308) and
    the wrong operation on either half (E0599).
  - **A failing direction is dead** (close-out F5): a failed tag, a nonce
    or epoch that cannot advance after the AEAD step, and a framer's
    refusal of what it opened all poison the direction itself, so it
    refuses every later operation, even taken out of the framer and
    wrapped again. The re-ruling named `TransportKeys::into_directions`. The landed
  split consumes `SymmetricState`, so no key-bundle type exists.
  `SendDirection::seal` and `RecvDirection::open` return the bytes and the
  key epoch of the key that produced them. The epoch advances only when
  rekey runs. The header-protection key is not a field of either
  direction.
  `ck_and_k` and `force_nonce` stay `#[cfg(test)]` inside the crate.
  **SUPERSEDED 2026-10-12:** extracting `channel.rs` into that crate. The
  interim framer stays in `shekyl-p2p-transport`. It is today's `SendHalf`
  / `RecvHalf`: an encrypted 2-byte length and an encrypted body, two
  nonces per record, bodies at most `MAX_RECORD_PLAINTEXT` = 65,535
  (`u16::MAX`). The clearnet seam and the fuzz targets call it, so it is
  live code, not a leftover. This slice does not move it, copy it, or
  rewrite it. P2P's wire bytes do not change here. *Reopen* when
  `FixedWindow` has replaced it and those callers are gone; the
  re-evaluation deletes the interim framer in the P2P round, rather than
  moving it first.
  `kat_m1.hex` and `kat_m2.hex` stayed byte-identical and keep passing in
  `pinned_messages_mix_steps_and_rekey` (`noise.rs`). The key-schedule
  assertions moved with the directions and stay `#[cfg(test)]` inside
  `shekyl-noise`. There is no feature that exports a traffic key. The C5
  bench times one rekey through `rekey-timing`, which only
  `shekyl-p2p-transport`'s `c5-bench` feature enables, and that function
  does not return the derived keys.
- **HTTP over records.** hyper and axum expect a byte stream; the channel
  delivers records of at most `MAX_RECORD_PLAINTEXT` bytes. The stream
  adapter is the crate `shekyl-rpc-stream`: `AsyncRead` / `AsyncWrite`
  over a `ClassedSealer` and a `ClassedOpener`, with backpressure, record splitting for large
  bodies (block batches), and orderly half-close. It is written once,
  against that framer, after the class table exists. It is not written
  against the interim framer. RT-P5 proves it. **Built in RT-W9 step 5b
  (2026-10-20):**
  - **Writes are combined until a flush.** A record is cut at the flush,
    or when a full record's payload is waiting and another byte arrives.
    A full record is the largest class, and the tail is the smallest class
    that holds it. A submission is the exception below: its bytes stay
    buffered until the flush, so the padding can be sealed first.
  - **A flush ends its message** (close-out F1, 2026-10-22). The first
    flush call closes the message to further bytes, before anything is
    sealed or drained. A write that arrives while that flush is still
    pending finishes sealing the old message's records first, then starts
    a new message. It never joins the old one, so an armed submission
    cannot leave inside an ordinary request.
  - **Backpressure.** An ordinary message holds at most one record's
    payload and one sealed record, so a slow reader holds the writer.
    A submission holds its payload until the flush, at most
    `SUBMISSION_CAP` (`SUBMISSION_RECORDS` times the largest payload), and
    then one sealed record at a time.
  - **Reads.** A record delivers its payload. An empty record is accepted
    only in the two shapes a sender makes (close-out F6):
    - **padding:** at most `SUBMISSION_RECORDS - 1` largest-class records,
      followed by exactly the rest of their submission's
      `SUBMISSION_RECORDS` records, all largest-class and carrying payload;
    - **the close record** below, outside any submission.

    Anything else (an empty record in the middle class, a fifth padding
    record, padding after a frame's payload began, a smaller record where
    a frame owes payload, a byte after the close record) is refused. A run
    of empty records yields after `EMPTY_RECORDS_PER_POLL` = 2 instead of
    holding the task.
  - **An authenticated end** (close-out F7). Shutdown flushes, then seals
    the close record: occupancy 0 in the smallest class, which nothing
    else sends. The reader ends the stream at that record. A transport
    that ends without it is a truncation, at a record boundary or inside
    one. Once the peer's close has been read, a transport that refuses our
    own close because the peer has gone completes the shutdown. A write
    after that shutdown returns `BrokenPipe` and does not poison the read
    side, so the response can still be read.
  - **One refusal is final** (close-out F5). A refused record, a
    transport error and a refused submission poison the stream: every
    later read, write, flush and shutdown returns `StreamPoisoned`.
  - **One table in both directions** (RT-O29), pinned by a test at 512,
    16,384 and 65,535.
  - **A submission** (RT-O28): the client arms the stream's
    `SubmissionMark` before the message is classified. Classification is
    when the kind first changes what is sealed: a further byte arrives
    while one full record is buffered, or a flush finds bytes waiting.
    The mark is taken once, at that moment. An arm after it covers the
    next message, and finishing the flush does not clear a mark set for
    that next message. A flush that seals nothing leaves the mark armed.
    The message goes out as exactly `SUBMISSION_RECORDS` = 4 records of
    the largest class. The padding records, occupancy 0, are sealed
    first and the HTTP bytes are a suffix, so the body is not complete,
    and a response cannot start, until the last record.
    - **Why four** (Rick, 2026-11-12, at 4.0's base64): the largest body is
      `TX_WEIGHT_LIMIT` base64-encoded plus `tx_submit`'s JSON-RPC envelope;
      it fits `SUBMISSION_CAP` with at least 16 KiB left for the head, and
      not one record fewer. A test computes both bounds from `shekyl-wire`'s
      `TX_WEIGHT_LIMIT`, so the count follows the constant.
    - **Past the cap:** a submission that would pass `SUBMISSION_CAP` is
      discarded without a record sealed, and the stream is poisoned.
      Nothing of a submission is on the wire before its flush.
  - **The daemon checks the shape it read** (close-out F2). The reader
    decides as it admits each record, and `InboundShape::ends_in_submission`
    is that verdict. It is true in two cases. A padded frame is one, at the
    record that finishes it. Exactly `SUBMISSION_RECORDS` largest-class
    payload records in a row is the other, counted from a message boundary:
    the start of the stream, a smaller class, a padded frame that just
    finished, or a record the daemon sent. A client sends its next request
    only after the response, and a path observer sees the response between
    them, so two full-size submissions on one connection are each counted
    from a boundary. The next largest-class record clears the verdict, so a
    longer ordinary message is never a submission. A full-size submission
    sent straight after a message that ended on a largest-class record,
    with no response between them, has no boundary in front of it, and the
    daemon refuses it. Only a pipelining client sends that way. An empty
    padding record opens a frame. It does not end the message before it, so
    a later ordinary record cannot borrow that padding and look like a
    shorter frame. The channel reads one HTTP message at a time and the
    verdict `tx_submit` reads is that message's bytes: they are a
    submission only when they are exactly the frame's payload. A second
    request in the same frame is not one, and the claim is spent by the
    first note. RT-W10's `tx_submit` method refuses any body for which
    that verdict is false when the body has been read.
  - **Tested through hyper:** every `tx_submit` upload, for a
    transaction of 0, 1, 26,599 (RT-P5's smallest), `MAX_PAYLOAD` and `TX_WEIGHT_LIMIT` bytes, is
    exactly `SUBMISSION_RECORDS` records, and the handler has them all open
    before it has the body. hyper flushes once per message in both
    directions, which is RT-P5's registered flush policy, observed. Both
    ends exchange the close record at shutdown.
  - **Each check seen failing with it removed:**
    - the splitting (the pre-flight's named edit, which fails the
      block-batch test), the padding, and an end inside a record;
    - from the close-out (2026-10-22), each with its own named edit:
      - a write joining the ending message;
      - no stream-level poison;
      - a clean end without the close record;
      - each of the three read-side padding rules;
      - no yield on a run of empty records;
      - a padded frame's end not counted as a boundary;
      - the daemon's response not counted as a boundary;
      - unbounded ordinary buffering;
      - a moved middle class.
- **Length concealment — RULED (RT-O6, 2026-10-09); RE-RULED 2026-10-18
  on RT-P5's evidence.** *Harm:* a remote wallet's `submit_transaction` is
  one upload whose size marks it and identifies the transaction's shape.
  A path observer learns when the wallet sent and can correlate that with
  the transaction's appearance on the network. *Evidence:* RT-P5's
  registered trace ([`rt_p5_rpc_message_sizes_20261017.md`](../benchmarks/rt_p5_rpc_message_sizes_20261017.md)):
  submissions are 26,599 to 153,688 bytes and every other request is 431
  bytes or smaller. So in the request direction, which a path observer
  separates, size classes cannot hide a submission among other requests.
  The block-fetch responses that share its classes travel the other way.
  The ruling has three parts:
  1. **Response records are padded to classes, `K` = 3,** each boundary
     derived from RT-P5 rounded up to the next power of two:
     **512, 16,384 (16 KiB) and 65,535.** The largest is the maximum
     record, `MAX_RECORD_PLAINTEXT` (`u16::MAX`): 64 KiB would be one byte
     more than a record can carry. The rounding is the margin RT-P5 showed
     a table needs: optimal boundaries sit at the top of the clusters they
     cover, and a second run's responses a few bytes larger stepped over
     them. These classes stand until the mainnet re-derivation (the
     rule-21 reopen below). *Not covered by this ruling:* requests other
     than a submission. Every one in RT-P5's trace is 431 bytes or smaller,
     and 197 or smaller on the 4.x wire.
     **The middle class stays 16,384 on the 4.x wire (Rick, 2026-11-16).**
     The 4.x re-measurement's rule rounds to 4,096
     ([`rt_p5_rpc_message_sizes_20261115.md`](../benchmarks/rt_p5_rpc_message_sizes_20261115.md),
     F1), but its block reads come from a 117-block chain of near-empty
     blocks and do not represent mainnet's block sizes; moving to 4,096
     would push every larger mainnet block read into the 65,535 class. The
     registered mainnet reopen settles it.
  2. **A submission is padded to one fixed size: the largest possible
     transaction,** so its size identifies no transaction.
     - The fixed size is derived from the consensus bounds when the framer
       is built (RT-W9 step 5) and pinned by a test. The bounds are
       `MAX_TX_EXTRA` (24,576 bytes of `tx_extra`), `TX_WEIGHT_LIMIT` and
       `MAX_TX_SIZE` (1,000,000), all in `shekyl-wire`.
     - CEN-H3 refuses a transaction whose weight is above `TX_WEIGHT_LIMIT`
       (`shekyl-chain-rules` `rules/tx.rs`), whatever `tx_extra` it
       carries. A transaction's weight is its serialized length plus the
       Bp+ clawback, which is never negative, so weight ≥ serialized
       length, and no valid transaction's serialized length exceeds
       `TX_WEIGHT_LIMIT`. The input cap (`MAX_FCMP_INPUTS`) is derived from
       the same limit, so the largest shape the wallet builds sits under
       it.
     - The submission's body is the transaction base64-encoded in the
       JSON-RPC envelope, `66 + 4 × ⌈n / 3⌉` bytes for a transaction of
       `n` (the `bytes` kind's one encoding, IG-6; measured on the 4.x wire,
       [`rt_p5_rpc_message_sizes_20261115.md`](../benchmarks/rt_p5_rpc_message_sizes_20261115.md),
       F2). The padded submission's size, `SUBMISSION_CAP`, already counts
       base64 and is unchanged (Rick, 2026-11-16).
  3. **The time of a submission stays visible to a path observer.**
     Padding hides what was sent, not that or when.
     - *Mitigations:* a wallet on the same host as its daemon (no path to
       observe), or a daemon reached at an onion endpoint.
     - *Rule-21 reopen:* a measured timing correlation on a real wallet
       leg, or network volume sufficient to make one practical.
     - *The designed answer for that reopen:* **submission slots.**
       Fixed-size uploads at a fixed interval, each a real submission or
       padding, answered identically.
  - **Two framers over the same direction types. RE-RULED 2026-10-12
    (PR #1034).**
    **SUPERSEDED:** one implementation parameterised by a class table, and
    a single-class table omits the header byte. A table's length is not a
    wire fork. `ClassedSealer` sends the header byte for every table,
    including a table of one class. `FixedWindow` is the P2P end state
    (`P2P_TRANSPORT_LAYER.md`, D14 item 4): no header byte, one known
    length, the plaintext starting with an authenticated 2-byte occupancy.
    RT-W9 does not build `FixedWindow`. The interim framer is neither
    type. The classed framer stores its header-protection key against
    the key epoch of the direction's next nonce, and derives that key again
    only when the epoch changes. The header key is not a field of either
    direction. It is the first output of `HKDF(record key, label)`: the
    record key is the HMAC key and the label is the input. Rekey is
    `HKDF(chaining key, record key)`, so the record key is the input there.
  - **Where the class sizes come from.** They are derived from the HTTP
    message sizes measured in RT-P5 (§9), on generated traffic, by the
    registered rule, then rounded as part 1 above says.
    *Rule-21 reopen (RT-O21):* the classes ship from that registered
    trace. They are derived again when a mainnet RPC trace is registered
    in the measurement ledger, the same shape as RT-P4's registration.
    The re-evaluation is a design-round entry that names which classes
    moved. Rick decides.
  - **How a receiver learns a record's class — RE-RULED (RT-O20,
    2026-10-12, PR #1034).** `ClassedRecord` puts one byte in front of the
    ciphertext. The byte is a `ClassId`, a `u8` index into `ClassTable`,
    not a length. Indices run from 0 through 255, so a table holds at most
    `CLASS_TABLE_MAX` = 256 rows, and it holds at least one. Each row's
    plaintext length is at least
    `OCCUPANCY_LEN` = 2 and at most `MAX_RECORD_PLAINTEXT`.
    - **Header key.** When a direction installs its record key, the
      classed framer stores the first output of the crate's Noise HKDF
      (`aead::hkdf`) over that key and the label
      `shekyl/noise-record-header-v1`. The same derivation runs when rekey
      replaces the record key, and not on any other record. The label is
      read in one function. It is registered with the constant: mechanism
      7, widened in that same change from "prologue label" to "a label
      whose bytes are an input of this crate's Noise HKDF or of the
      handshake hash". It is not mechanism 2, which is `Hkdf::new`. The
      prologue row is unchanged. The mechanism-7 count pin moves by one.
    - **Mask.** The class byte is XORed with the first keystream byte of
      ChaCha20 under the header-protection key and this record's nonce.
      The nonce is the one the record AEAD already uses (`aead.rs:74-77`
      at the pre-flight pin): 12 bytes, four zeros, then the direction
      counter little-endian. It is not on the wire. The header key and the
      record key differ, so the shared nonce is not reuse. ChaCha20 is the
      cipher already inside the AEAD, not a new primitive.
    - **Body.** One AEAD operation. Associated data is the one unmasked
      `ClassId` byte. The plaintext is the 2-byte occupancy, then the
      payload, then pad out to the class's plaintext length. Occupancy 0
      is a valid record. Wire length is `HEADER_LEN` (1) + plaintext
      length + `TAG_LEN` (16).
    - **Read.** A short read is truncation: the nonce is not spent, and
      the half stays usable. A `ClassId` outside the table and a failed
      tag are one error to the caller, and either poisons the half.
    - **What the text above left open, as built in RT-W9 step 5a and
      confirmed 2026-10-20:**
      - **HKDF order:** the record key is in the chaining-key position and
        the label is the input, `HKDF(record key, label)`. This is
        Noise's own order for rekey, `HKDF(ck, k)`.
      - **Keystream:** ChaCha20 block counter 0, byte 0.
      - **Occupancy:** little-endian, like the nonce counter.
      - **Pad:** zeros. A receiver refuses a record whose occupancy
        overruns its class or whose pad is not zero, so a payload has one
        encoding. The refusal is the same error as a failed tag, and it
        poisons the half.
      - **The table:** strictly increasing, so each length has one
        `ClassId`.
      - **The pins:** a known answer for the header key and three masks,
        computed independently in Python (`hmac` over `hashlib.blake2s`,
        and a ChaCha20 block function checked against RFC 8439
        §2.3.2), is in `shekyl-noise`'s tests.
      - **Mechanism 7 is widened** to "a label hashed by the BLAKE2s of a
        Noise handshake or record layer": the prologue, the mac1 and busy
        labels (2026-10-20), and this label.
      - **The handshake's first record:** `PendingSession::lend` moves the
        receiving direction out and holds the rest in `WithheldSession`.
        The caller reads with `ClassedRecord::record_len` and `open`. A
        short read is `Truncated` and the lend stays held. `into_direction`
        then `WithheldSession::release` is the one success exit: the open
        must be `Ok`, the direction must carry this session's handshake
        hash, and it must have opened at least one ciphertext. A refused
        open, including one whose tag already succeeded, is
        `FirstMessageRefused`. `open_first_message` is that same check
        around one callback, for a message that is already whole.
    - **What the mask removes:** a cleartext class byte a middlebox could
      match, and a delimiter written in the clear.
    - **What it does not remove:** burst sizes, and any segmentation the
      public class lengths themselves determine. A length set a parser can
      cut without keys is still cuttable; the mask is not class secrecy.
      Nor does it hide the handshake: its four messages have fixed sizes
      and are recognisable as this handshake.
  - **Timing stays visible** — when a connection opens and how long a burst
    lasts. Cover traffic is out of scope. *Rule-21 reopen:* a measured
    timing correlation on a real wallet leg.
  - **The channel is not a connector** (Rick, 2026-12-21, with `RT-O38`).
    It joins an operator to their own node. It is not one of the
    connectors `WIRE_SIZE_SYSTEM.md` `WSZ-0` puts one link layer under, so
    that link layer and shaped cover do not apply to it, and cover traffic
    stays out of scope here. The channel keeps its own record layer, and
    the progress record (`RT-O38`, §10) is one of its records.

### 4.5 Failure modes (rule 82)

Silence protects the daemon from strangers and leaves the legitimate
operator with a closed connection. **The diagnosis lives in the daemon's
log**; the client's message names the possible causes it cannot tell
apart and points there. End-user wording follows rule 81 (no protocol
internals); the log may be specific.

A sender can fail a handshake as often as it likes, so five of the lines
below are limited: a message 1 not accepted, a busy answer, a deadline
passed, a request past the ceiling, and an authenticated request the
server does not read. The first from an address (for the last two, from a
client) is written at once. Later ones within a minute are
counted, and the next line after that says how many. The node remembers 64
such places. When all are taken, one older than a minute is given up, its
count with it; with none that old, the rest share one line a minute for each kind
(`rust/shekyl-rpc-channel-server/src/repeats.rs`). Over Tor every address is
the local proxy's.

| Failure | Client can distinguish? | Client says | Daemon log says |
|---|---|---|---|
| Client holds a stale or wrong daemon bundle; client is on another network; version mismatch | No — all close after message 1, no reply | "The node closed before sending its proof. Check daemon-bundle-file, the network and the channel version against your node." and the address | "unauthenticated channel handshake from IP: the sender does not hold this node's current key, is on another network, speaks another channel version, or sent a message this node has seen before" (a replay, which only a captured message can be). One line for every cause: §4.3 lets the log say no more |
| Client fingerprint not enrolled | Yes — daemon answered, then closed after message 3 | "The node answered but has not enrolled this client. Enroll it on the node with: `shekyl-cli [--network NETWORK] rpc client add FINGERPRINT wallet` (`--network` left out on mainnet)." | "refused unenrolled client FINGERPRINT from IP" — the fingerprint is printed so the operator can enroll it |
| Client fails the post-quantum confirmation (first record does not decrypt) | Yes — closed after message 4 | "The node rejected this client's identity. Its key files may be damaged; regenerate and re-enroll." | **Warning:** "client FINGERPRINT from IP passed classical authentication and failed post-quantum confirmation" — security-significant |
| Message 2 does not decrypt at the client | Yes | "Something answered at ADDRESS that is not the node in daemon-bundle-file. Do not connect; check the address and obtain the bundle from your node." No retry | Nothing — a daemon with a different key never sends message 2 |
| Requested grant exceeds the ceiling | Yes — message 4 carries the ceiling, and the client clamps its request to it | "Connected with GRANT; this client is enrolled for at most CEILING." | "client FINGERPRINT from IP requested REQUEST, granted GRANT" |
| Authenticated request is not a grant this server reads | Yes — message 4 was sent, then the connection closes with nothing further | The connection ends on the next read | "client FINGERPRINT from IP authenticated, and its request is not a grant this node reads". A second server's line names that server where this one says "this node" |
| A call for host-only data or an armed test lever from an enrolled key, whatever its ceiling | Yes | "METHOD is served only on the node's own computer, to its administrator." | — |
| A request over a resource bound (§6.3) | Yes | "This request asks for N; the node serves at most LIMIT per request." Never truncated | — |
| A session past its key's cap, `SESSIONS_PER_CLIENT` (§6.3, RT-O37) | Yes — the session's first request is answered `bound.sessions`, then the connection closes | "This client already holds N connections to the node, the most one client may hold." | "refused client FINGERPRINT from IP: it already holds N sessions" |
| A call outside the connection's grant | Yes | "This connection is not granted METHOD (granted: GRANT)." — never "method not found" | — |
| Handshake deadline expired | Yes, after one retry with a fresh ephemeral that also ran out (§4.3) | "The node did not complete the handshake in time." | "channel handshake from IP not finished in time: this node was waiting for" its first message, its proof (message 3), or its first request |
| The node's handshake budget is spent (§4.3) | Yes — a busy reply, verified, in place of message 2. The client backs off and retries, and says so only when its handshake deadline expires | "The node is busy and did not accept the connection in time. Try again shortly." | "answered a channel handshake from IP busy: this node's budget of B handshakes a second is spent" |
| Both a service and a run-as-me default daemon answer for one network (the overlap before the run-as-me daemon stands down) | Yes — the service is present and both rendezvous answer | Nothing: "this computer" resolves to the service (RT-16). A client enrolled only with the run-as-me node is told "The node answered but has not enrolled this client", as that row | Run-as-me daemon: "a service node for NETWORK is now running on this computer; shutting down" then a clean shutdown |
| Starting a run-as-me default daemon while a service default instance is present for its network | Yes — presence | (Daemon, at start, `config.service.present`) "a Shekyl node is already running on this computer as a service for NETWORK (STATE); this computer's node is the service, so a node run as this user starts beside it only as a named `--instance` with its own `--data-dir`". Refuses to start, exit 2 | Same line |
| The service says it serves no client now (starting, stopping, or on Windows another state but stopped and running) | Yes — presence | "The Shekyl node on this computer for NETWORK runs as a service and is starting. Try again shortly." (or stopping, or not serving clients). The client tries nothing else | — |
| The service is present and cannot be confirmed now (its presence socket's queue is full, it said no state in time, any other error the check cannot name) | Yes — presence | "The Shekyl node on this computer for NETWORK runs as a service, and whether it is serving cannot be told now: WHY. Try again shortly." The client tries nothing else. A run-as-me daemon at start refuses, each with its own code (`config.service.presence.queue-full`, `.no-state`, `.error`) | A run-as-me daemon already running logs "CODE: a service node for NETWORK is on this computer and cannot be confirmed now: WHY; this node keeps running" once per change, and "no service node for NETWORK is on this computer now; this node keeps running" once when the service has gone. It never stops for it. The warning is a standing one on the node's one type ([`STANDING_WARNINGS.md`](STANDING_WARNINGS.md)) |
| The service runs with no record | Yes — presence | "The Shekyl node on this computer for NETWORK runs as a service with its channel off: no wallet can reach it." `shekyl-cli` still reaches its console leg | — |
| The computer is shutting down (Windows) | Yes — presence | A run-as-me daemon at start refuses (`config.service.presence.shutting-down`) | A run-as-me daemon already running takes the normal stop, clean: "presence.shutting-down: this computer is shutting down; shutting down" |
| The check finds something wrong at the service's place (a denied check, another account at its place, a state this build does not know) | Yes — presence | Client, each with what was found: "This computer's Shekyl service node could not be checked: access was denied. Not connecting.", "Something other than this computer's Shekyl service node is at its place. Not connecting.", or "This computer's Shekyl service node says a state this build does not know. Not connecting." A run-as-me daemon at start refuses (`config.service.presence.denied`, `.owner`, `.state`) | A run-as-me daemon already running stops, and its exit fails: "CODE: WHAT: FOUND; the daemon stops" |
| Session closed by revocation (§5) | Yes | "The node revoked this client's enrollment. Enroll it again on the node with: `shekyl-cli [--network NETWORK] rpc client add FINGERPRINT wallet` (`--network` left out on mainnet)." | "revoked FINGERPRINT; closed N open sessions" |

`shekyl-rpc-tunnel` is enrolled for the grants its programs need, never as
a wallet, so its two enrollment lines (not enrolled, revoked) name the
grants its sessions ask for: `rpc client add FINGERPRINT --ceiling GRANT`,
one `--ceiling` each.

**The local leg and target resolution (RT-15).**

| Failure | Client says | Daemon log says |
|---|---|---|
| Target "this computer", no rendezvous for this user or the machine on this network | "No Shekyl node is running on this computer for NETWORK." If a rendezvous exists for another network: "A node is running for OTHER_NETWORK." | — |
| Rendezvous present, nothing listening (the daemon stopped without cleaning up) | "The Shekyl node on this computer is not running (it stopped unexpectedly). Start it again." The stale rendezvous is reported, not treated as a fault | The next start replaces it |
| A daemon was just started and has not published its rendezvous yet | Nothing — the client waits for the publication (an event, not a poll that fails), bounded by the daemon's startup; on expiry: "The node did not finish starting. Its log records why." | Startup progress |
| Unix: no per-user session directory (started under `sudo -u`, cron, or a container; on FreeBSD, always) | (Daemon, at start) "This node has no place for its local socket: there is no login session." Then the ways forward this platform has. On Linux: install it as a service, name a socket directory, or, if the host runs systemd-logind, keep your session alive after logout (`loginctl enable-linger`). On macOS and FreeBSD: install it as a service, or name a socket directory. Refuses to start | Same line |
| An explicit socket directory is not owned by this user, is not private to it, or cannot hold a socket | (Daemon, at start) "The socket directory PATH cannot be used: REASON." Refuses to start; never adopts or repairs it | Same line |
| An instance name that breaks the naming rule (§7.1) | (Daemon, at start) "An instance name is 1 to 16 lower-case letters, digits or hyphens, starting with a letter or digit." For `default`: "'default' names the default instance and cannot be an instance name." Refuses to start | Same line |
| Unix: the daemon's socket or its directory disappears while it runs (the session ended, or something removed it) | Clients: "No Shekyl node is running on this computer for NETWORK." — accurate, because the daemon has stopped | "local socket PATH is gone (REASON); shutting down" then a clean shutdown |
| Starting a daemon while one is already running for this user and network | (Daemon, at start) "A Shekyl node is already running for you on NETWORK. To run a second one beside it, give it a name." Refuses to start | Same line, with the existing node's start time |
| Service mode: the console key file is missing, unreadable by this user, or damaged | "This command needs the node's console key, which is missing or cannot be read. Run it as an administrator; if the key is lost, stop the node's service, then, as the account shekyl (on Windows, as an administrator), run: shekyld --service --network NETWORK --rpc-console-key-reset." (`--network` left out on mainnet; §5.) Never falls back to another leg | — (the daemon is not contacted) |
| A listener answers at the rendezvous and **fails the peer check** (wrong owner, wrong integrity level) | "Something other than your Shekyl node is answering at its local address. Not connecting." Hard stop; no retry, no other leg | — (the daemon is not the party answering) |
| Windows: the daemon runs for this user in **another logon session** (the pipe admits its own session only) | "Your Shekyl node is running in another sign-in session and can only be reached from there." Known from the rendezvous before dialling | — |
| Target "this computer" is a service, and this client is not enrolled | As the channel's not-enrolled row: "The node answered but has not enrolled this client. Enroll it on the node with: `shekyl-cli [--network NETWORK] rpc client add FINGERPRINT wallet` (`--network` left out on mainnet)." | "refused unenrolled client FINGERPRINT from IP" |

---

## 5. Keys and enrollment (ruled 2026-10-09)

R0 RT-7 stands: generated material only, never typed from memory.

- **Each endpoint generates its own static bundle** (X25519 + ML-KEM-768)
  locally. Private halves never leave the host; storage follows rules 35/36.
- **Daemon → client: the full public bundle**, not a fingerprint — XK
  requires the client to *know* the daemon's static keys (≈1.2 KB; one
  file, or one QR code). **No private material moves, but the bundle is not
  harmless:** it is a probing capability (§4.3). Give it only to devices
  that will be enrolled; do not publish it.
- **Client → daemon: a fingerprint** — cSHAKE256 under a registered
  customization (`shekyl/rpc-static-fingerprint-v1`, registered by RT-W8) over the
  client's bundle — plus a **ceiling**. The bytes (RT-O14, ruled
  2026-10-09): the input is the X25519 public key (32 bytes) then the
  ML-KEM-768 encapsulation key (1,184 bytes), the order the handshake's
  `s` sends them; the output is **32 bytes**. How a fingerprint is shown
  to an operator is presentation, not part of the wire. The daemon needs only the
  fingerprint, because the client's statics arrive in message 3.
- **Enrollment and revocation are operator actions over the channel**:
  the methods `rpc_client_add`, `rpc_client_set`, `rpc_client_remove` and `rpc_client_list`, with `shekyl-cli`'s words `rpc client add <fingerprint> --ceiling <grants>` and the rest (`INPUT_GRAMMAR.md` IG-Q87; a ceiling is stored as its expanded grants, never as a preset's name).
  `rpc_bundle_show` gives the daemon's public bundle. No CA, no issuance key (R0 RT-4's
  argument carries over). The plaintext view listener does not serve these
  methods. A run-as-me daemon's owner enrolls on the owner's socket;
  a service's administrator enrolls with the console key, over the channel
  on the service's console leg (§7, RT-O37).
- **Who may enroll, and how far (RULED, RT-O9.1).** Enrollment is the `enroll`
  grant, carried by the `admin` preset only. **An enrolled ceiling can
  never exceed the enroller's own effective grant** — otherwise every
  boundary in §6.1 is one enroll call from `admin`. The same bound applies
  to raising an existing ceiling.
- **Who may revoke.** A key may revoke only enrollments whose
  ceiling lies within its own effective grant. Otherwise a narrow `enroll`
  holder could revoke the operator's admin keys — a denial of service
  through the boundary RT-O9.1 just drew.
- **Who needs a key.** Same-user callers need none (RT-15). Keys exist for
  callers of a service-mode daemon, other users, other machines, and the
  tunnel.
- **Bootstrap — the console key** (service mode). Enrollment runs
  over the channel, so for a service-mode daemon something must be enrolled
  before anything can enroll. On first start the service generates its own
  bundle and a **console key**, records it as the **host administrator's
  credential** — not an enrollment with a ceiling: it carries every grant
  and the two host-only classes of §6.1, which no enrolled key can — and
  writes the console key's private half to a file readable only
  by the service account and administrators. `shekyld <command>` run by an
  administrator uses it. Placing that file uses an OS ACL once, at creation;
  it is not a per-call authentication path. A run-as-me daemon needs no
  console key: its owner reaches it over the socket or pipe.
- **Enroll at install.** The step that installs the service
  enrolls the installing user's client identity, so the person who opted into
  service mode is not left with a GUI that cannot reach the node it just
  installed. Further users and devices are enrolled with `rpc client add`.
- **Revocation takes effect immediately on live sessions.** The daemon
  indexes open channel sessions by client fingerprint; `rpc client remove` removes
  the enrollment and closes every session that fingerprint holds, and so
  does lowering a ceiling (re-connect to receive the new grant; no
  mid-session downgrade). The enrolled set is daemon state changed only
  through these commands — there is no file to edit behind the daemon's
  back and no reload signal to forget.
- **Recovering a lost console key** (service mode). Enrollment
  runs only over the channel, so an operator who loses the console key and
  holds no other admin-ceiling key has no way back in through it. The way
  back is offline and local: with the service stopped, its account runs
  `shekyld --service --network <network> --rpc-console-key-reset`, with
  `--network` left out on mainnet (a command-line-only switch that does this
  and exits, `INPUT_GRAMMAR.md` IG-Q88). On Linux, FreeBSD and macOS that
  is the account `shekyl`, the network data directory's owner; on Windows,
  an elevated administrator. Any other account, root included, is refused
  (`config.console-key-reset.account`). On Windows the service's files are
  its own virtual account's, which an administrator cannot open, so the
  service manager runs the reset in the network's service (Rick,
  2026-12-15). The run at the console takes `--service`, `--network` and the
  switch and nothing else (`config.value.conflict`), is refused unelevated,
  and starts `shekyld-<network>` with `--rpc-console-key-reset` as its one
  start argument; a running or starting service refuses that start
  (`service.not-stopped`). Start arguments have their own grammar: none is
  the node, exactly the reset switch is the reset, and anything else is
  refused (`config.service.start-argument`); the network, data folder and
  log file come only from the service's registered command line. The
  service runs the reset as its own account, refused for any other
  (`config.console-key-reset.account`), and reports a clean stop whatever
  the reset's end, so its failure actions never start the node. It writes
  the reset's exit status and lines to a result record,
  `console-key-reset.result` in the network's folder, a console file the
  service's account owns and Administrators may read. The run at the
  console waits as the installer waits, for as long as checkpoints arrive,
  then reads the record, checks that its owner is the network's service
  account, prints the reset's own code and words, removes the record and
  exits with the reset's status. Two console runs for one network never
  overlap: each holds `console-key-reset.lock` in the network's folder from
  removing an earlier record to removing its own, and a second is refused.
  A start that fails, a stop with no record, a record that is refused, or
  a reset already running at another console is
  `config.console-key-reset.service`. Only
  Administrators and SYSTEM may start the service: the installer reads its
  access list back and refuses another starter. The reset
  generates a new console key, replaces the old console enrollment with it,
  and writes the new private half under the same ACL. **It takes the data
  home's exclusive lock — the same lock the daemon takes at start and
  holds for its life (§7) — and holds it through the whole replacement.**
  So it cannot run beside a daemon, and a service that starts while it is
  running waits or fails on the lock rather than reading a half-replaced
  enrollment. Checking that the service is stopped and then writing would
  leave exactly that gap. The replacement is one change: the new private
  half is written to the key file's journal, the console fingerprint and
  the reset note are committed in one store transaction, and the journal
  is then renamed over the key file. The key file's staged file is a
  *journal* (`StagedWrite<Journal>`): a failure never discards it. A later
  start renames a journal whose fingerprint is already the record, sets
  aside a journal that was never committed when the live file already
  matches, and refuses a key file that matches neither. It does not adopt a file the record does not name.
  It touches no other enrollment and is logged at the next start. This is a command that changes daemon
  state, not a file edited by hand, so the rule above stands. Who may run
  it is who may write the service's data home — an OS permission the
  operator already manages.
- **Daemon key rotation** re-enrolls every client, by construction.

---

## 6. Authorization (ruled 2026-10-09)

### 6.1 Grants

**Direction (decision authority, 2026-10-08): named grants, with node
status split out of every view.** Four rulings of the same date shape the
table and are marked **RULED** where they apply. They are numbered as
parts of the open item they answer, `RT-O9.1`…`RT-O9.4`, because a bare
`R1` already means "round 1" in this document: enrollment is its own grant
(RT-O9.1), test levers belong to no grant (RT-O9.2), anonymity data is host-only and
not a grant (RT-O9.3), and cost is a resource policy separate from grants (RT-O9.4,
§6.3). Granular grants are the rule: presets bundle grants to make
administration easy, but permissions coupled in one grant are hard to
separate later. The whole assignment was ratified 2026-10-09 (RT-O9).

A grant is a **set of facts or actions**, not a list of methods. Most
methods fall whole into one grant. `daemon_status` does not: it mixes facts
about the network with facts about this node, so it is served to any
connection holding `health` and each field is present only when the
connection holds that field's grant. **A field outside the grant is
absent, never zero.** Today's restricted reply writes `0` for a hidden peer
count (`core_rpc_server.cpp:212-231`), which a reader cannot tell from a
node with no peers. Absence means exactly one thing here — *not disclosed
to this caller*. A fact the node has no answer for is `null`, and `0` is a
value: the three wire states of RK-D23, ruled in the RK-5c round
([`DAEMON_RPC_KV_GET_INFO.md`](DAEMON_RPC_KV_GET_INFO.md), ratified
2026-10-09). **When** the withheld fields stop being written as zeros is
ruled there too (RK-Q8, 2026-10-09):
in RK-5c itself, after `has_peers` lands — so the wire change is that
slice's, and RT-W10 inherits absence rather than introducing it. A target
height the node does not have is `null` on `daemon_status`, `version` and
`sync_status` alike (RK-Q7, same date), so an absent field in a `health`
reply is never "no target".

One question draws the line between `health` and `status`: *does a client
need this fact to decide whether it can use this node right now, and is it
transient — saying nothing lasting about this node?* Sync state passes: it
differs between nodes, but it describes a moment, not a host. Everything
`version` returns passes for a stronger reason, being the same on every
node of the build ([`wire/chain.rs`](../../rust/shekyl-rpc-types/src/wire/chain.rs):
RPC contract version, release flag, heights, fork schedule,
consensus-constants digest, network, genesis) — it identifies a build and a
network, never a node.

| Grant | Carries |
|---|---|
| `chain` | Chain reads: `chain_height`, `block_header_show` and `block_header_list` (including their `pow` switch, RT-O9.4), `block_show`, `block_list`, `tx_show`, `tx_list`, `chain_spent`, `fee`, `chain_coinbase_sum` (a public chain fact; moved from the admin set, RT-O9.4), `curve_show`, `archival_claim_show`, `shard_coverage`, `shard_fetch` (public, closed history; moved from `node`, `INPUT_GRAMMAR.md` IG-Q91, and bounded by §6.3's shard-fetch permit), `shard_show` (a closed shard's whole frame, `MARKET_STAKE_ENTRY.md` SL-D18; the same history, under the same permit); and `daemon_status`'s chain fields (`difficulty`, `difficulty_cumulative`, `block_weight_max` and `block_weight_median`, `tx_count`, the difficulty target in seconds (`block_spacing`), `time_adjusted`, emission and economics fields) |
| `pool` | The **relayed** pool: `txpool_list`, `txpool_stats`; `daemon_status`'s `txpool_count`, counting relayed entries. Entries not yet relayed are in no grant (host-only, RT-O9.3) |
| `health` | Whether this node is usable now (`version` is under no grant: every authenticated caller may call it, [`RPC_WIRE.md`](RPC_WIRE.md) RW-Q6): from `daemon_status`, the chain tip (`height`, `hash`), `target_height`, `synchronized`, `syncing`, `offline`, `degraded`, **`peered`** (a boolean, RK-D14 — never a count), `writer` (IG-Q92), `hiding` (an address-hiding session exists now, with no pin state; `INPUT_GRAMMAR.md` IG-Q67), the protocol contract version (the network comes from `version`); `option_show`, whose rows are each present only when the connection holds the grant the row names (§6.4, RT-O24) |
| `status` | **A level of `health`, not a separate entity: holding `status` holds `health`** (ruled 2026-10-24; Health and Status are levels of detail of one node state, and Status includes everything Health carries). Facts about **this node**, each a fingerprint: the Tor posture, `origination`, the sync connectors and the managed Tor object (`INPUT_GRAMMAR.md` Part E); build revision (`revision`); start time (`started`); free space and database size; the hasher's RandomX cache places (`randomx_cache_places`, a count: an upper bound on the RandomX cache memory at 256 MiB a place, never a reading of it, [`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md) §5.6); aggregate inbound and outbound peer counts; RPC connection count; alt-blocks count (`alt_count`), `chain_alt`; `p2p_stats`; `option_show`'s `status` rows, this node's rate limits and log settings (§6.4) |
| `peers` | The graph: `peer_connections`, `sync_status`, `peer_list`; `daemon_status`'s `connector` map of socket counts and peerlist sizes (IG-Q82); `option_show`'s `peers` rows: the peer, closed-peer and ban rows (§6.4) |
| `submit` | `tx_submit` |
| `mining-work` | An external miner's loop: `block_template`, `block_submit`, `pow` (a computation service; moved from the admin set, RT-O9.4) |
| `mining-control` | This node's own miner: `mine_start`, `mine_stop`, `mine_status` |
| `bans` | `ban_add`, `ban_remove`, `ban_list`, `ban_show` |
| `node` | Control of the node, and nothing else: `daemon_stop`, `txpool_flush`, `tx_relay`; **`option_set`, which is setting every row the option table marks runtime**, so marking a row runtime widens this grant (§6.4, RT-O24) |
| `config` | The node's configuration: `option_show`'s default rows, every row that names no other grant, including everything that describes the host or links the operator (the onion, SOCKS endpoints, paths, notify commands, `mine-address`). A secret's value is in no grant (§6.4, RT-O24). Carried by the `admin` preset only |
| `enroll` | `rpc_client_add`, `rpc_client_set`, `rpc_client_remove`, `rpc_client_list`, `rpc_bundle_show` (RT-O9.1; `INPUT_GRAMMAR.md` IG-Q87). Carried by the `admin` preset only |

*Two notes on `health`, both owned by the RK-5c round.*
`has_peers` is true when the node holds at least one **handshaken** session
on any connector (RK-Q4, ruled there 2026-10-09). It exists because a
caller without `status` no longer sees the peer counts, and without it
could not tell a peerless daemon from a following one. `nettype` and the
three network booleans are **retired from `daemon_status`** (RK-Q6, ruled there
the same day): the identity source is `version` alone, which every
authenticated caller may read (RW-Q6), so no grant changes and only the
method that answers moves.

**Two classes that are not grants.** Every route and method is in exactly
one grant above or in exactly one of these; no ceiling, `admin` included,
can contain either.

- **Host-only data (RULED, RT-O9.3).** `relay_stats` — per-successor relay
  outcome counts, whose consumer is a human tuning `n_min`, `cut` and
  `cooldown` (`shekyl-node/src/p2p_facts.rs`) — and **unrelayed pool
  entries**: stem-phase and not-yet-broadcast transactions, including ones
  this node originated. The pool's sensitivity flag is what reaches them
  today: the pool listing and its statistics
  (`pool_methods.rs`), `tx_show` and `tx_list` by id
  (`reads.rs`), and `daemon_status`'s `txpool_private_count`, which counts
  them. These are served **only to the host's administrator**: the owner
  leg (the same-user socket or pipe, RT-15) and the console key (service
  mode, §5). **Never to an enrolled key, whatever its ceiling** — `admin`
  over the channel does not include them. The daemon decides this from
  which of its own credentials is asking, not from the network a request
  arrived on. Reason: no remote job needs this data, and it is exactly what
  Dandelion++ exists to hide. The rule covers data about other people's
  transactions (stem tallies, unrelayed pool entries); `origination`
  describes the node's own sends, names no transaction, and sits in
  `status` (ruled 2026-10-24, `INPUT_GRAMMAR.md` Part E).
  **Narrow reopening, built by #1944 (Rick, 2026-12-20 and 2026-12-21).**
  A submission the pool cannot judge at once answers `queued`, and the
  same bytes offered again answer `queued` until the pool's verdict
  (`DAEMON_SUBMIT_VERDICT.md` §4.2). So a caller that holds a
  transaction's whole bytes learns that this node holds its offer,
  unjudged, whatever key it asks with. That is the reopening's whole
  extent. An entry the pool has admitted and not yet made public is still
  concealed from every caller but the host's administrator
  (`DAEMON_SUBMIT_VERDICT.md` §3.1, F41).
- **Armed test levers (RT-O9.2; the arming ruled 2026-10-09).**
  `dev_block_generate` and `dev_chain_pop`
  (ruled 2026-10-14, §6.4) are not production capabilities. The regtest
  harnesses depend on `dev_block_generate`
  (`engine/gf7_sealing_run.rs:94`, `engine/daemon_observability.rs`), so
  RT-W10 carries an **armed-and-pinned override** (rule 171): an explicit
  start switch, `dev-rpc`, logged at every start; when armed, the levers
  are served to the host's administrator only. The switch is the only thing
  that enables them; the network type never does. The switch is refused on
  mainnet with its own error (`INPUT_GRAMMAR.md` IG-Q49): the network type
  can only restrict the switch, never select the behaviour, so rule 171 and
  IG-Q49 both stand as written (RT-O36, ruled 2026-10-25). `dev_chain_pop`
  has three users, all served there: the regtest roll-back helper, the
  Python framework and the CT-2 fixture generator (§6.4).
  The method table pins two armed levers (`DRS_X_STORE_FLIP.md` DX-Q3),
  and the daemon answers any other name as a method it does not know,
  armed or not.
  `dev_block_generate`'s first block is mined on a job built after every
  admission made before the call (Rick, 2026-12-29). Before it starts the
  miner, it asks the follower for a pass and waits until a pass begun
  after the ask has posted its job. The post carries that ask
  (`JobPost`, `JobAsks`, `MiningFacts::fresh_job`).
  The pass reaches the pool through the pool's owner after every message
  sent to it before the call, so a spend the pool showed is selectable on
  that job. The wait ends on a withdrawal and on a stop, as the wait for
  the tip does, and uses no timer. A miner already running is left on its
  job. `mine_start` and `block_template` are unchanged
  (`a_generated_block_lists_a_spend_shown_before_the_call`).
  The switch is regtest's alone (`NETWORK_IDENTITY.md` NI-R8): a
  testnet or stagenet daemon given `dev-rpc` is refused at load
  (`dev_rpc_is_refused_on_every_network_but_regtest`), and on regtest
  `dev_block_generate` and `dev_chain_pop` are served, which the e2e test
  `the_armed_switch_serves_two_levers_and_knows_no_third` holds. Under
  RT-O36 the network narrows what the switch enables and never enables
  anything.

*Why each `status` field is out of view.*

| Field | What it gives away |
|---|---|
| Build version string | The patch level, which tells an attacker which defects apply. The RPC contract version stays in `health` |
| Start time | Uptime and restart times correlate this node's onion address with its clearnet address |
| Free space, database size | A host fingerprint. Today's restricted reply rounds the size up to 5 GiB (`core_rpc_server.cpp:247-249`); under the split the field is absent |
| Aggregate peer counts, RPC connection count | Connectivity posture over time. The counts are sums over **every** connector (RK-Q3, ruled in the RK-5c round 2026-10-09), where today they count clearnet sessions only, so `status` discloses the node's whole session count |
| Alt-blocks count and hashes | Which forks this node saw |

**Presets** (what an operator names at enrollment; a ceiling is a preset or
an explicit list of grants):

| Preset | Grants |
|---|---|
| `view` | `chain` + `pool` + `health` |
| `wallet` | `view` + `submit` + `status` |
| `miner` | `view` + `mining-work` |
| `admin` | every grant, `enroll` included — and **neither** non-grant class |

**`peers` and `config` are in no preset but `admin`; `status` is in `wallet` and
`admin`** (ruled 2026-10-24, amending RT-O9). A wallet needs Status for full
function: its send flow reads `origination` before broadcasting, and the
enrolled key is the operator's own device. `peers` and `config` are granted
only when the operator names them, so publishing a node's peers or its
configuration is a deliberate act, not something a consumer inherits from
the preset it landed in. **Local wallets are never outsiders.** A same-user
wallet (the GUI, `shekyl-cli`, any wallet that conducts transactions) holds
every grant through the owner leg (RT-15; the GUI through its owning
connection), and a wallet reaching a service-mode daemon over the channel
holds `status` through the `wallet` preset. Health is the level for outside
readers only. The plaintext loopback listener is fixed at `view`
(RT-15); the default request on the channel is `view` (§6.2).

*Changes from today's two-level gate* (ruled 2026-10-09, RT-O9):

- **`/get_alt_blocks_hashes` moves out of the unrestricted-to-everyone
  set** into `status`. It is served on both listeners today
  (`server.rs` route table), and it is the per-hash form of the
  alt-blocks count this split hides. No in-tree client calls it.
- **`/get_limit` and `/get_net_stats`** are placed in `status`: this
  node's rate limits and traffic totals. `/get_limit` is on both
  listeners today.
- **`/get_stem_tallies` and unrelayed pool entries leave the grant model**
  for the host-only class (RT-O9.3). Today any caller of the unrestricted
  listener receives them.
- **`get_coinbase_tx_sum` and `calc_pow` stop being admin-only** (RT-O9.4): they
  were restricted for their cost, which §6.3 now bounds directly.
- **The test levers are in no grant** (RT-O9.2); `generateblocks` is admin-only
  today and `inject_archival_serve_credit` is served on both listeners.
- **`get_info.restricted` is retired.** The connection's grant is returned
  in the handshake (§6.2); a boolean cannot describe it.

**Prerequisite: `get_info` moves to Rust first (RK-5c).** `get_info` is
still a C++ handler, and it is the one reply that must be filled field by
grant. Carrying a grant into C++ would widen the one boolean that crosses
the FFI today into a structure the cutover then deletes. So the daemon's
KV cutover slice that moves `get_info`
([`DAEMON_RPC_KV_CUTOVER.md`](../completed/DAEMON_RPC_KV_CUTOVER.md), RK-5c; its
pre-flight, [`DAEMON_RPC_KV_GET_INFO.md`](DAEMON_RPC_KV_GET_INFO.md), was
ratified 2026-10-09 and records this ordering as RK-D17) lands **before**
RT-W10, and this
round asks three things of it and nothing more:

- each `get_info` field is filled in Rust and is attributable to exactly
  one grant in the table above;
- a field the caller may not see is **absent** from the reply, not zeroed,
  and the reply type says so (RK-Q8 there rules that RK-5c makes the wire
  change);
- the caller's authority reaches the handler as a value that can become a
  grant, not as a `restricted` boolean, so RT-W10 supplies a richer value
  without rewriting the handler.

Until the channel exists, RK-5c serves today's two listeners; how it maps
them onto these fields is that slice's decision. No grant is threaded
through C++ for `get_info` in any slice of this round.

*Prerequisite met, 2026-10-13: RK-5c landed in full (`CORE_RPC_VERSION`
3.54; #1017, #1035, #1057). The handler takes a `Disclosure` value with
status, peers and host axes; a withheld part is absent from the reply
(RK-Q8, 3.48); `restricted` is still written, as the transitional flag
this round retires (RK-Q5 there).*

*What the incident's consumer gets.* The web host at `view` reads height,
difficulty and hash rate from `chain`, sync state from `health`, and pool
size from `pool`. Two things it does today need more. Its **seed-node
count** and its **peer-reported network height** both come from
`get_connections`, which is `peers` — peer addresses — and would be an
explicit enrollment; sync state from `health` replaces the second. The
**build version** and **database size** it displays are `status`. Uptime is
`status` too and should stay off a public page for the correlation reason
above.

### 6.2 Per-connection request and visible grant

The client's message-3 payload names the grant it requests; the effective
grant is the request clamped to the ceiling, fixed for the connection's
life. **The daemon returns the client's ceiling in the message-4 payload**
(RT-O30, ruled 2026-10-25), and both sides compute the effective grant, the
request clamped to the ceiling, once the first record opens. A clamped
client knows at connect time, not when a call fails, since it knows what it
asked for, and nothing computed from the still-unauthenticated request
leaves the daemon. A call
outside the grant is refused with its own error, the grant class of the
wire's code registry ([`RPC_WIRE.md`](RPC_WIRE.md) RW-Q3), never "method not
found". That is a call of a method the table lists. A path or a name that
is not a method is not found (REST 404, JSON-RPC method-not-found) and is
not a grant refusal. The clamp is the grants both sides hold, and a grant
is stored only when one side names it: `status` holds `health`, so a
`health` request under a `status` ceiling stays `health`, and clamping
`status` to itself stays `status` (`GrantSet::intersection`). The default
request is the `view` preset (§6.1). Nothing is served until the client's first
transport record decrypts (§4.1).

**Both payloads are fixed-length (ruled 2026-10-12).** The handshake
carries the message-3 and message-4 payloads as opaque bytes; their
encoding is RT-W10's. Whatever it is, each payload has one length for
every grant, so that neither message's size on the wire tells an observer
what was requested or what was granted. Message 3 is then always the same
size, and so is message 4.

**The payload encoding (RT-O31, ruled 2026-10-25).** Both payloads are
16 bytes: a version byte (1), a little-endian bit set over the twelve
grants in bytes 1–2, and zero in bytes 3–15. Message 3 carries the request;
message 4 carries the ceiling. Which bit is which grant is a code
constant pinned by a known answer (rule 30), with this section's table as
its source. An unknown version, a bit outside the known grants or a
nonzero reserved byte is refused like any malformed message, never
ignored, and the ceiling the daemon writes never carries an unknown bit.
The handshake takes the exact lengths as constants. A sender who has
broken X25519 learns nothing from message 4: it is sealed to the client's
ML-KEM key.

A connection's authority — its grant set, whether it is the host's
administrator, and the armed switch — is stamped on every request and read
by every gate (`shekyl-daemon-rpc` `authority.rs`, RT-W10 step 1). The method
table's policy column says which grant, or which non-grant class, each row
needs (`shekyl-rpc-types` `wire/mod.rs`, `wire::TABLE`).

### 6.3 Resource policy (RULED, RT-O9.4 — independent of §6.1)

What a caller **may** ask for is its grant. How **much** work one request
may cost is this policy. They are separate: today's restriction encodes
both as authority, which is why an expensive public fact
(`chain_coinbase_sum`) and a computation service (`pow`) sat behind
full-access authority.

- **What is bounded:** the four batch caps
  ([`methods.rs:249-255`](../../rust/shekyl-daemon-rpc/src/methods.rs):
  `RESTRICTED_BLOCK_COUNT`, `RESTRICTED_BLOCK_HEADER_RANGE`,
  `RESTRICTED_TRANSACTIONS_COUNT`, `RESTRICTED_SPENT_KEY_IMAGES_COUNT`) and
  the expensive computation `pow`, a bounded `chain_coinbase_sum`, the
  headers' `pow` switch, which is a header read of the hash recorded at
  validation, and a shard fetch that opens a flight.
- **Who is bounded:** every connection except the host's administrator
  (the owner leg and the console key), **whatever its grant**. An
  `admin`-ceiling key over the channel is bounded like any other.
- **The four batch caps stay inherited** from the Monero lineage (rule
  16: an inherited constant is not a derived one). The three computations
  are set from the floor-device run of 2026-11-03
  ([`rt_w10_request_cost_20261102.md`](../benchmarks/rt_w10_request_cost_20261102.md)),
  not from that run's frozen formula. A header hash is one RandomX
  execution: the 33,000,128-byte series cost 1.089 times the 136-byte
  series at the thread-CPU 99th percentile, so one hashing blob costs one
  hash whatever its length inside the format.
  - `pow` accepts hashing bytes no longer than `MAX_POW_BLOB_SIZE`, the
    longest hashing blob `PowBlob::read` accepts (the header, the
    transaction-tree hash and the count varint; not `MAX_BLOCK_BLOB_SIZE`,
    which is the body; `bound.pow-size`). One such blob is one hash.
  - Bounded callers share one hash budget, the handshake budget's shape
    (`charges ≤ share × elapsed + capacity`). The share is a quarter of
    one core. One charge is `HASH_CPU_NANOS`, the header series' thread-CPU
    99th percentile, 1,334,831,554 ns (re-measured 2026-12-05 on the
    floor of record at rustc 1.97.1, compiled on the device,
    [`rt_w10_hash_series_20261205.md`](../benchmarks/rt_w10_hash_series_20261205.md)). A one-second burst of the share
    cannot pay that charge, so the bucket holds one hash. A `pow`
    spends that hash after the seed's cache is held and before RandomX.
    A `pow` while the bucket is empty is `OverResourceBound`,
    `bound.hash`, and spends nothing. A request that will not hash — a bad blob, a bad
    seed, a seed this node does not hold, or a seed above the tip —
    spends nothing. The host's administrator does not pay.
    The headers' `pow` switch does not pay: it is the hash recorded at validation,
    and a bounded caller is held to the header cap.
  - A bounded `chain_coinbase_sum` takes the one coinbase-read permit
    and then runs on the blocking pool. The permit is one because a cold
    read waits on disk. It does not pay the hash budget. The host's
    administrator does not take the permit.
- **Header-read, one request per plaintext connection, and a stalled
  response write.** The header-read bound is the message-1 deadline, 4
  seconds, on every listener. A plaintext connection (the daemon's
  plaintext listeners, the tunnel's local listener) speaks HTTP/1 only and
  carries one request: its answer says `Connection: close`, and the
  connection closes. None is kept idle, so no client's pool, whatever it
  keeps, sends on one as the listener closes it and loses the request
  unanswered, which makes a submit ambiguous. A channel connection does not set that timer: idle is the record
  stream's, one hour, and a record already started still fails after 4
  seconds without progress. A client waiting for an answer waits under the
  same idle, so a call's own bound has to be shorter: the longest, a
  `shard_show`, is 58 minutes (`SHARD_SHOW_WAIT`), and a test holds it
  below `RECORD_IDLE`. The idle counts from the last record this end
  received, not from the question. The wallet asks for a `shard_show` right
  after the node's answer that the shard is archived, and its pool lends
  the session used last, so the wait usually starts with the idle.
  **A handoff on a session that was already quiet can be cut off before
  `SHARD_SHOW_WAIT`** (ruled 2026-12-20: documented, and the timer is not
  changed for it). It needs another of the wallet's calls to take the
  session used last, so that the handoff goes out on the pool's kept
  session, the only one that can have been quiet for long: an extra closes
  after 30 seconds. The client's end then closes once that session's quiet
  before the question and the node's fetch together reach the hour. The
  answer's own records start the idle again, and the fetch takes 48 minutes
  at most, so a session quiet for under 12 minutes is never cut. The node
  hears the close and drops the fetch. The wallet reads it as a node it
  could not reach: a plan waits and asks again at its next pass, on another
  session, and a `stake` asked directly fails with that answer. The
  same-machine leg has no record stream and no such idle.
  *Tried and withdrawn: no idle while an answer is owed* (`ffacc9c28`,
  withdrawn 2026-12-20). The client's end ran no idle from its question to
  the first record of the answer, so that a `shard_show` could outlast the
  hour. With the exemption, every call has to end itself or its session
  hangs for good: the pool's own first request did not, and held the
  tunnel's start and the pool's upkeep until it was given a bound
  (`b4cd1f044`). That bound stays.
  A path that has died ends the wait sooner. On a
  direct connection that is `DEAD_PATH`. Through Tor the local proxy
  answers the keepalive, so `DEAD_PATH` covers only the proxy, and past it
  the wait ends when Tor closes the stream. The kept session's first
  request has no call behind it, and the pool bounds it by
  `HANDSHAKE_DEADLINE`. The node takes no next request while it
  answers, and its idle does not run then: it watches the stream only for the
  caller's end (*A caller that hangs up*, below). A response write that makes no progress for
  4 seconds closes the connection, on every listener.
- **A caller that hangs up** (ruled 2026-12-19). The node watches each
  connection for its caller's end while a call runs, on every listener. The
  end is the close record or the transport's end on a channel, and the
  transport's end on a plaintext connection. On a channel, that watch opens
  at most one record and does not admit it. A data record stops the watch:
  the record, and an end behind it, belong to the next read. The wallet
  sends nothing while it waits for an answer, so its hang-up arrives with
  nothing ahead of it. What it does to the call is the
  method's own mark in the method table (`OnHangUp`,
  `rust/shekyl-rpc-types/src/method.rs`), which every row states:
  - **`Ends`**: the node drops the call, and what the call held is free.
    `shard_show`, `shard_fetch` and `chain_coinbase_sum` are marked so. A
    `shard_fetch` gives up only its own wait: the fetch, its permit and its
    slot end when the last caller waiting for that shard has left.
  - **`Finishes`**: the call runs to its end, whoever is left to hear it,
    once it has started. Every submission and every method that changes state
    is marked so. So is every other read: those run on the blocking pool,
    where a dropped call goes on working, so ending one would free its
    caller's connection while its work still ran, and a client could stack
    reads past its cap. A hang-up that arrives with the request, before the
    call has started, means no call is made.

  A connection, its session and its place under the caps are counted until
  its call is done, hung up on or not. A caller that ends only its sending
  side is a caller that hung up: a plaintext client that half-closes, or a
  channel client that sends its close record and then waits, is answered by
  a method that finishes and not by one that ends. A revoked session's
  running call is dropped at once, whatever its mark (§5). A node that
  stops waits for the calls still running, and a wait that could outlast the
  stop ends with it: `dev_block_generate` answers `mine.stopping`.
- **Sessions per client key** (RT-O37, ruled 2026-11-15). One key holds at
  most `SESSIONS_PER_CLIENT` (4, `shekyl-rpc-channel`) live channel
  sessions; the console key too. The count is read where a session joins
  the index, under the index's lock. The next session's first request is
  answered `OverResourceBound`, `bound.sessions`, and the connection
  closes. A client's pool opens no more than the cap. The cap is an
  Assumption. RT-P10 found four enough for one key on the floor device
  (2026-12-24, §13); the rates are under the connection cap below. The
  console's four are its own. Without a cap, one
  compromised enrolled key on the operator's network, the internet-facing
  tunnel the likeliest, could hold every connection and lock the
  administrator out of revoking it.
- **Reserved slots (RT-O37, ruled 2026-11-15).** The owner's leg and a
  service's console leg (§7) each hold `SESSIONS_PER_CLIENT` connections
  beyond `rpc-connections-max`, drawn only by their own listener once the
  shared pool is full, so the process's total is the operator's number
  plus eight. The daemon's descriptor reservation counts that total
  (`connections_held_max`, `shekyl-daemon-rpc`), so the peer network's
  inbound bound leaves room for a full pool with both reserves drawn. The reason: under the ruled posture the RPC port is reachable
  only from the operator's controlled network, and the case this defends
  is a compromised enrolled host on that network, the internet-facing
  website tunnel the likeliest, filling the connection limit with silent
  connections to lock the administrator out of revoking it. The owner's
  reserve also holds against local accounts filling the shared pool through
  the plaintext view listener. A channel connection is identified only at message 3, so
  the console's reserve is reached through a leg only an administrator can
  open, not through a peer address: an onion service or a tunnel ending on
  the daemon's host delivers a remote client from loopback too.
- **The connection cap, `rpc-connections-max`, defaults to `default_connection_cap`**
  (derived 2026-12-24; `INPUT_GRAMMAR.md` IG-Q12; `shekyl-daemon-rpc`).
  It counts every connection the daemon's RPC listeners hold except the
  reserves above. The option table holds the decimal spelling;
  `the_table_spells_the_default_cap` fails when the two disagree.
  - **What a connection costs.** RT-P10's stranger step on the floor
    device
    ([`rt_p10_tunnel_pool_load_20261211.md`](../benchmarks/rt_p10_tunnel_pool_load_20261211.md),
    Results): one descriptor, and 18 to 32 kB of the daemon's memory. The
    policy counts it at 32 kB.
  - **What the cap serves.** `DEFAULT_CAP_CLIENTS` enrolled clients, each
    holding `SESSIONS_PER_CLIENT` sessions, plus `DEFAULT_CAP_SPARE`, for
    the one-request connections of the plaintext view listeners
    (`rpc-view-listen`), which draw on the same count, and for handshakes
    still in progress. **`DEFAULT_CAP_CLIENTS` and `DEFAULT_CAP_SPARE`
    are an Assumption** (Rick, 2026-11-15, RT-O37), not a measurement.
    A client is counted at `SESSIONS_PER_CLIENT` because one tunnel held
    four sessions from 500 small requests a second up, and those four
    served every rate the one-key arm offered, through 1,000 a second.
    A second key was run at 200 and 500 a second and added no throughput:
    both served the rate offered. At 250 a second, the rate the wait line
    reads when the series has no knee, the wait's 99th percentile was
    under one session open (2.225 ms in the small arm, against one open
    of 3.491 ms).
  - **What the default costs.** 25 connections at 32 kB is 800 kB, 0.3 %
    of the daemon's resident size of about 280 MB, and 25 descriptors.
    The daemon takes `connections_held_max` of the cap out of the peer
    network's inbound bound before a listener binds (`reserved_descriptors`,
    [`network.rs`](../../rust/shekyl-daemon/src/network.rs)). At the
    default cap that share is 33, and the default node's whole
    reservation (managed Tor, clearnet on, not mining) is 100. Both
    figures are pinned by `the_default_reservation_matches_the_quoted_total`.
  - **Neither cost binds on the floor device, so the number is what the
    cap serves.** The run held up to 200 strangers, connections that
    never complete a handshake: 200 times the 32 kB the policy counts,
    and 200 descriptors, and an enrolled client answered in every second,
    its slowest answer 48 ms. That is what a raised cap was measured to
    cost when strangers fill it. It is not a measurement of 200 working
    sessions. What the run held is under **What the cap serves**.
    Each connection the cap adds is one descriptor `connections_held_max`
    takes from the inbound ceiling, which matters under a low descriptor
    limit: a cap of 200 on the default node reserves 208 for the RPC and
    leaves 67 for everything else the default reservation holds, 275 in
    all, so a soft limit of 256 leaves that ceiling at zero.
  - **The cap is not the defense against strangers.** A silent connection
    holds its place for `MESSAGE1_DEADLINE` and is dialed again, so a
    host that reaches the port can fill any cap. RT-1's posture keeps
    strangers from the port, and the reserves keep the administrator's
    way in.
  - **Revisited if** a node's ordinary set of enrolled clients passes
    five, or `SESSIONS_PER_CLIENT` moves.
- **A shard fetch** (`INPUT_GRAMMAR.md` IG-Q90). Bounded callers share one shard-fetch permit, taken at the view desk's cache miss (`rust/shekyl-archival-fetch-sched/src/view.rs`). A cached view takes none, and neither does a call that joins a flight already in the air. A flight belongs to the callers waiting for it, and the last to leave ends it and frees its permit. `shard_show` (SL-D18) caches nothing and shares no flight, so a bounded `shard_show` takes the permit every time, in the views' lane. One of the lane's two slots is reserved for it, whoever asks, and no view takes it: its caller's wait is the fetch's budget (`SHARD_SHOW_WAIT`), so it does not wait for a slot, and with another `shard_show` running it is refused under the same code. Views, the host's and the bounded caller's alike, run one at a time on the other slot and wait for it. A bounded call that would open a flight while the permit is out is `OverResourceBound`, `bound.shard`, and the flight is not queued. The host takes no permit. The bundle producer's challenge reads come first by reservation, not priority: the node's one fetch client has exactly the slots its lanes use, `READS_AT_ONCE` for the producer when the node mines and `VIEW_SLOTS` (two: the `shard_show`'s and the views') for every view flight, the host's included (`rust/shekyl-node/src/producer.rs`). Views never hold more than their lane, so a started producer read never waits for a slot and its read ceiling holds; a missed read is a missed witness duty. Every node with a Tor builds the scheduler and serves the view; a node with Tor off has no client to read through and refuses with `RefusedByMethod`, `shard.tor-off`.
- **A request over a bound is refused with the bound named**, never silently truncated. Each bound has its own dotted code (`INPUT_GRAMMAR.md` IG-Q79).

### 6.4 Runtime options: `option_set` and `option_show` (RT-O23…RT-O27)

**Status: RULED 2026-10-14 (Rick), as written below.** His direction of
the same day, synthesized with the tree at `1b7803f69a` (`dev`), with his
two changes on PR #1073: a secret row carries no `value` member
(RT-O25), and `/pop_blocks` moves to the armed test levers. Points that
came from the tree rather than from the direction say so.

**Origin.** DC-Q16 (Rick, 2026-10-14; the daemon-configuration cutover,
PR #1066, `DAEMON_CONFIG_CUTOVER.md` §2.7) replaces the per-setting runtime
endpoints with one generic set request and one generic show request. Each
carries an option's name and its value as text in the input grammar's
syntax, built by the option table's own constructor, the one the startup
parse uses, and routed to the row's Rust owner. The grammar side is
`INPUT_GRAMMAR.md` IG-12 and IG-Q38. RPC method names and wire shapes are
outside the grammar (`INPUT_GRAMMAR.md` §1), so they are this round's,
as `RT-O23…RT-O27`. The implementing PR is the daemon-config cutover's; it
cites this section.

**RT-O23 — names.** `option_set` and `option_show`: the grammar's
own words (`option set`, `option show`, IG-3), so what an operator types
and what a script calls are the same terms. One spelling each, no alias,
as every method in the table
([`wire/mod.rs`](../../rust/shekyl-rpc-types/src/wire/mod.rs)).
**JSON-RPC methods only, with no REST path:** one way to call each, not
two. Every route they replace is a REST path today.

**RT-O24 — grants.**

- **`option_set` is in `node`.** Every endpoint it replaces is in `node`
  today. Because the method is generic, marking a row runtime later
  widens what every `node` holder can do, with no new endpoint to review.
  So **`node` includes setting every runtime row**, and §6.1's `node` row
  says so. The grammar table's Runtime column is therefore a grant
  decision and is reviewed as one.
- **`option_show` discloses each row under the grant the row names.** In
  place of IG-9's yes/no `view` field, each row names one of four grants:
  - `health` — what `view: yes` meant. A row may name `health` only if it
    passes §6.1's line for that grant: a client needs it to decide whether
    it can use the node now, and it says nothing lasting about the node.
    No row does today.
  - `status` — this node's rate limits and log settings
    (`p2p-upload-max`, `p2p-download-max`, `log-level`, `log-category`). `/get_limit` sits in `status` today, so its readers
    keep the rate limits at the same grant.
  - `peers` — the peer, closed-peer and ban rows.
  - **`config`, the default** — every other row, including everything
    that describes the host or links the operator: the onion, SOCKS
    endpoints, paths, notify commands, `mine-address`. `config` is a new
    grant, carried by the `admin` preset only, like `peers` (`status` is
    also in `wallet`, ruled 2026-10-24).

  A grant is a set of facts (§6.1), and this keeps it one. A dashboard
  that wants the rate limits holds `status` and is never shown the onion,
  the paths or the peers. Today every row is `view: no`
  (`INPUT_GRAMMAR.md` §5), so every row starts as `config`, and no
  decision anyone has made about a specific row changes. Changing the
  field's shape now costs nothing; changing it later would be a
  migration. **The grammar side lands in PR #1074**, ruled by Rick the
  same day: IG-9's `view` field becomes the row's disclosing grant, with a
  Grant column in `INPUT_GRAMMAR.md` §5 carrying the `status` assignments
  listed above, and IG-12 and IG-Q38 move `option set` from the admin
  grant to `node`. *From the tree:* `log-category` is placed beside
  `log-level` here, since today one filter holds both
  ([`filter.rs:107-131`](../../rust/shekyl-logging/src/filter.rs)).
- **Who may call `option_show`:** like `daemon_status`, any connection holding
  `health`; each row is present only when the connection holds the row's
  grant. A row the caller may not see is **absent** from the reply, never
  zeroed or emptied (§6.1, rule 43). A secret's value is never shown, at
  any grant. No row is host-only (RT-O9.3).
- ***From the tree:* the interim mapping, before RT-W10.** The methods
  land on today's two listeners, before the channel exists. `option_set`'s
  row in the method table holds `node`
  ([`wire/mod.rs`](../../rust/shekyl-rpc-types/src/wire/mod.rs)), which
  the view listener does not hold
  (`the_view_listener_serves_exactly_its_specified_set`, `authority.rs`),
  so the view listener refuses it. `option_show` is served on both
  listeners, and its rows are chosen through `Disclosure`
  ([`info.rs:70`](../../rust/shekyl-daemon-rpc/src/info.rs)), which already
  carries `status` and `peers` axes; it gains a `config` axis, set by
  `Disclosure::FULL` and clear in `Disclosure::VIEW`. That is RK-5c's shape,
  a value that can become a grant, so RT-W10 maps a connection's grants
  onto it without rewriting the handler.

**RT-O25 — wire shape.**

- **`option_set`** takes `{"options": [{"name": …, "value": …}, …]}`; each
  value is text in the grammar's syntax (`"512KiB/s"`, `"unlimited"`,
  `"warn"`), the same text the command line and the file accept. It
  applies **all or nothing**: every pair is built and checked first, and
  none applies if any is refused. A refused request reports every refusal in
  it, not the first; the startup file is likewise validated whole. A name
  given twice, an unknown name and an empty list are each refused. The
  reply lists each row it set, in the shape `option_show` uses, with
  source `runtime`.
- **Build, then apply, under RT-O27's one lock.** *Ruled by Rick on PR
  #1066, 2026-10-14, with the inbound-cap ruling (`INPUT_GRAMMAR.md`
  IG-Q40); `DAEMON_CONFIG_CUTOVER.md` §2.7 there.* The rows go to two
  owners: the link limiter and `shekyl-logging`. No runtime row's validity
  depends on its owner's live state, so every refusal is the
  constructor's, and a set runs two steps:
  1. **build**: every value through its constructor;
  2. **apply**: each owner takes the built value and **cannot fail**.

  Every refusal is reported before anything is applied, so the set is all
  or nothing. **What all or
  nothing promises:** every row of a request is applied or none is, and no
  reply and no `option_show` ever sees part of a request, since both run
  under the lock. Each owner applies all of its own rows from one request
  in one step: the link limiter takes both rates at once. Across owners
  the apply is a sequence, not one instant, so a transfer may meet a new
  rate a moment before the log level changes. That is safe because no
  invariant spans two owners. A runtime row whose validity depends on
  another owner's row is refused when the table is reviewed, which RT-O24
  already makes a grant decision, or it moves to the other row's owner.
  One configuration snapshot read by every owner was weighed and is not
  used: it would make the live value the snapshot's rather than the
  owner's (DC-Q16), and couple every subsystem to one shared object.
  The startup parse runs the same constructors: one rule on both
  surfaces (IG-12). *From the tree:* the logging owner meets step 2.
  `init` registers the filter's reload handle once, for the life of the
  process ([`lib.rs:245`](../../rust/shekyl-logging/src/lib.rs)), and the
  apply, `subsystem::apply_directive`, returns nothing
  ([`subsystem.rs:281-290`](../../rust/shekyl-logging/src/subsystem.rs)).
  The swap's two `Err`s are a process with no subscriber and a reload layer
  that is gone
  ([`reload.rs:41-51`](../../rust/shekyl-logging/src/reload.rs)), and a
  daemon reaches neither after start; the apply reports either one on
  standard error and leaves the filter as it was.
- **What a change does to traffic already running** (same ruling). A
  rate limit takes effect on the next transfer and never aborts one in
  flight.
- **`option_show`** takes an optional `{"names": [...]}`. With no names, it
  returns every row the caller may see, in table order. Each row carries
  `name`, `source` (`default`, `file`, `cli` or `runtime`), `runtime`
  (whether `option_set` accepts it), and then one of two forms:
  - **a value row** carries `value`: the value as text in the grammar's
    syntax, or `null` when the row has no value (unset). A runtime row is
    never `null`, because its default is a value (below);
  - **a secret row** carries no `value` member. It carries `secret: true`
    and `set: true` or `false`. A secret's text is never sent.

  `value` is text or `null` and nothing else: no string marker stands for
  a secret (rule 43). Readers decode a row into a two-variant type and
  refuse a row with both forms or neither. A name the caller asked for
  but may not see is absent from the reply; an unknown name is refused.
- **At the rename** (`RPC_WIRE.md` RW-Q8, `CORE_RPC_VERSION` 4.0),
  `INPUT_GRAMMAR.md` IG-Q42 (ruled 2026-10-19) renames this wire:
  `option_set` takes `{"value": {<name>: <value>, …}}`, a map, so a name
  cannot be given twice; both replies are the list of rows itself, with no
  `options` key; `option_show`'s `names` is `name`; and a secret row's
  `set` is `assigned`. Every other rule above stands.
- **What `option_show` prints, `option_set` accepts.** The text shown for
  a value is valid input to `option_set` and builds the same value. A
  property test over every runtime row holds this. **Every runtime row's
  default is a value**, written as text like any other: `unlimited` for a
  rate, and `none` for `log-category` (no per-category overrides). So `option_show` never
  prints `null` for a runtime row, and the property needs no special
  case. `null` appears only on a row that is not runtime and has no
  value, and `option_set` refuses such rows anyway. *Found against the
  grammar:* `log-category` defaulted to unset with no way to write it
  (`INPUT_GRAMMAR.md` §5), so an operator who set it could not return it
  to its default without a restart. The spelling `none` is the
  grammar's, ruled the same day as IG-Q39 in PR #1074. For `log-category`,
  the inherited runtime path reads an empty category list as "logging off"
  ([`filter.rs:155-162`](../../rust/shekyl-logging/src/filter.rs)), an
  in-band meaning (rule 43) that the generic set does not inherit.
- **Errors.** A configuration refusal carries the IG-11 diagnostic: its
  stable code (`config.value.range`, the startup-only refusal, …), the
  option, the source (`runtime`) and the named parameters. Its human
  text comes from the one IG-11 renderer, so a client sees what the
  startup parse would print. Today's error object has only `code` and
  `message` ([`types.rs:53-56`](../../rust/shekyl-daemon-rpc/src/types.rs)).
  The implementing PR therefore adds JSON-RPC 2.0's optional `data` member,
  carrying the list of diagnostics, and one new numeric code for a
  configuration refusal, the next free after `-25`
  (`archival.rs:84` at `cb4d950141`). It
  bumps `CORE_RPC_VERSION` for both. A call outside the caller's grant is
  refused as §6.2 says; that code is RT-W10's, not minted here.

**RT-O26 — where the handlers live.** Both handlers are native in
`shekyl-daemon-rpc` and never cross into C++. They take an options handle
supplied by the composition root, which is `shekyl-daemon` (N1,
`DRS_X_STORE_FLIP.md` DX-Q3's amendments): it builds `shekyl-node`'s `Node` and passes the
node's handles the same way. The image crate's shard view stays a trait
object (`AppState::shard_view`,
[`server.rs:61`](../../rust/shekyl-daemon-rpc/src/server.rs)); it is not
the server's source until the flip, because the Rust store is not yet the
chain the RPC describes. The RPC
crate depends on the options interface, not on the subsystems; the
composition root wires each runtime row to its owner. No new FFI.

**RT-O27 — what a change leaves behind.**

- **One lock for the whole set operation**, not one per row. Per-row
  locking breaks all-or-nothing: two multi-row sets, one ordered
  upload-then-download and the other download-then-upload, can interleave
  and leave a mix of both. `option_show` reads under the same lock, so a
  reply never pairs one set's upload rate with another's download rate.
- **Every applied set is logged once**: the caller (the enrolled key's
  fingerprint, or the owner leg; until RT-W10, the listener), each row,
  its old value and its new one. Nothing is persisted, and the daemon
  never writes its config file.
- **No row is both runtime and secret**, asserted by a gate on the table,
  so the audit line's values can never carry a secret.
- **Raising the log level at runtime never makes the log record the
  host-only class** (stem data and unrelayed pool entries, RT-O9.3). An
  enrolled key cannot read the log, but the data would sit on disk. No
  event at any level names a stem's transactions or its successor, nor an
  evicted pool entry's hash (RT-W10 step 5, 2026-11-17). The check is
  `shekyl-relay/tests/stem_logs.rs`: every event at TRACE, captured while
  stems go to a successor, fail, are discarded by the carrier and are
  re-stemmed by an embargo, names neither. A measurement build names the
  ids by design, and no release build can turn that feature on
  (`scripts/ci/check_measurement_spans.py`).

**What replaces what.** The implementing PR deletes each route below with
its handler, and fixes its callers in the same PR.

| Today | Grant today (§6.1) | After |
|---|---|---|
| `/set_limit` | `node` | `option_set` on `p2p-upload-max`, `p2p-download-max` |
| `/in_peers` | `node` | deleted with its option (`INPUT_GRAMMAR.md` IG-Q40); the descriptor safety bound is the only inbound bound |
| `/out_peers` | `node` | deleted with its option; the outbound degree is a protocol constant |
| `/set_log_level`, `/set_log_categories` | `node` | `option_set` on `log-level`, `log-category` |
| `/get_limit` | `status` | `option_show`; the rate-limit rows are `status` (RT-O24) |

Census at `1b7803f69a`: the routes
([`server.rs:267-354`](../../rust/shekyl-daemon-rpc/src/server.rs)), the
router (`:413-432`) and the path list (`:664-688`); the forwarding handlers
(`json.rs:293`,
`:389-394`, through the dispatch at `:75-91`). Callers: the Rust console's
`print_net_stats`, which reads `/get_limit` (`console/mod.rs:1126-1169` at
that census) with its tests (`console/tests.rs:1130-1170`); the Python
framework
([`daemon.py:360-455`](../../utils/python-rpc/framework/daemon.py)); the
C++ client test (`daemon_rpc_client.cpp:107-155` at that census); the
regtest check of `print_net_stats`
([`regtest_e2e.rs:5817-5876`](../../rust/shekyl-engine-core/src/engine/regtest_e2e.rs));
and the C++ console (`rpc_command_executor.cpp` at that census). R8
(`INPUT_GRAMMAR.md` IG-Q25; `7938c51f16`, #1259) deleted the C++ console,
the client test and the daemon's in-process Rust console; `print_net_stats`
lives in `shekyl-cli` (`rust/shekyl-cli/src/console/mod.rs`) and no longer
reads `/get_limit`. **`/get_limit` is replaced,
not ported:** it leaves RK-8 (`DAEMON_RPC_KV_CUTOVER.md` §2), and the
comments at `regtest_e2e.rs:5866` and `console/mod.rs:1128` that say RK-8
migrates it are corrected by the implementing PR.

**`/pop_blocks` is an armed test lever (ruled 2026-10-14).**
`DAEMON_CONFIG_CUTOVER.md` §4 (PR #1066) left to this lane whether the
route goes with the console word, which IG-Q25 gives no successor. It
moves to the armed test levers (RT-O9.2, §6.1): in no grant, served to the
host's administrator only, and only when the logged start switch is
armed. Its three users take it there: the regtest roll-back helper
([`regtest_e2e.rs:777-785`](../../rust/shekyl-engine-core/src/engine/regtest_e2e.rs)),
the Python framework (`daemon.py:217-221`) and the CT-2 fixture generator
([`gen_ct2_fixture.py:159`](../../rust/shekyl-curve-tree/tests/fixtures/gen_ct2_fixture.py)).
*Reason:* rewinding a node's chain is no capability for an enrolled remote
key; paired with an eclipse, it lets someone rewind a node and then feed
it a chain. RT-W10 step 1 built it: the row's policy is `Armed`, and
`admit_armed` lives beside that policy (`shekyl-rpc-types` `methods.rs`).
The HTTP request's authority admits it there, on the owner's leg with
the start switch set
([`authority.rs`](../../rust/shekyl-daemon-rpc/src/authority.rs)); the
router test `pop_blocks_needs_the_armed_switch` holds that gate. The
in-process `pop_blocks` console command admitted through the same function
before the C++ handler ran (`console/pop_blocks.rs`, deleted with the
daemon's console in R8 at `7938c51f16`); the remote arm, a posted
`/pop_blocks` the daemon's stamp admits, is the one that remains. The
daemon-configuration cutover recorded the gap as DC-F14 (PR #1066). **Reopen (rule 21):**
a demonstrated operator recovery need returns it as a ruled capability.

---

## 7. Listeners and ownership (ruled 2026-10-09)

- **The channel listener** binds any address, wildcard included (RT-14).
  `refuse_non_loopback` is replaced at the seam for this listener;
  `BoundListener` stays the only thing served.
- **The local leg** is the owner-only socket or pipe for same-user callers
  and the channel for everyone else (RT-15). The plaintext loopback TCP
  listener is an operator option fixed at `view`, loopback-only, with
  `browser_boundary`, off by default (RT-15).
- **The onion** (R0 RT-8) is unchanged in spirit: reachability, not a
  security model; the channel runs inside it.
- **One daemon per data home, by lock.** A daemon takes an
  exclusive lock on its data home before it reads any state and holds it
  until it exits. Every offline tool that changes daemon state — the
  console-key reset (§5) is the first — takes the same lock. The lock is
  the single answer to three questions: two daemons on one data home, a
  named instance pointed at the default's state (§7.1), and an offline
  command racing a start.
- **The channel's files (RT-O34; RT-W10 step 4).** The key
  (`rpc-channel.key`, versioned and pinned by a known answer), the public
  bundle (`rpc-channel.bundle`), a service's console key
  (`rpc-console.key`) and the enrolled set (`rpc-enrollments.redb`, a redb
  store of the channel's own) live in the network's data directory, the
  one the exclusive lock covers. The key is made on the first start. Each
  file is created readable by the daemon's account alone, in the creating
  call (`0600` with `O_EXCL`; on Windows an owner-only descriptor with the
  no-read-up label at `CreateFileW`), the mode set exactly so no umask
  narrows or widens it, and the file and its directory entry synced before
  the start goes on. A key file or an enrolled set anyone else can read
  refuses the start; it is never repaired. The rule is
  `shekyl-os-account`'s `private_file`, which the tunnel's and a remote
  CLI's keys follow too. The daemon's key and the enrolled set are *created,
  never replaced* (Rick, 2026-12-19): each is put in place whole by
  `StagedWrite<Create>`, whose last step the system refuses when anything
  is at the destination; the enrolled set's first bytes are a complete
  empty store, built in memory by `shekyl-store-image`. That step is
  `renameat2(RENAME_NOREPLACE)` on Linux, `renamex_np(RENAME_EXCL)` on
  macOS, the creating handle's rename without replace-if-exists on
  Windows, and a link followed by an unlink on FreeBSD and on a file system
  that does not take those flags. The staged name of that create is the
  destination's file name plus `.creating`. It is not the console key's
  journal, whose staged name is `.new`. A crash between the link and the
  unlink leaves both names on one complete file; the next start that finds
  the file (`created_file`) removes the `.creating` name and leaves a
  `.new` beside that path untouched. A first start killed at any point leaves
  no file or a complete one. A file at the store's path that is not a store, an empty
  one included, refuses the start and is left as it is. The refusal says to
  delete it, and a service's console key with it, whose record it held: a
  console key with no record refuses the next start. The daemon then makes
  both anew, and each client is enrolled again.
- **A service's console leg (RT-O37, ruled 2026-11-15).** A service
  listens on the channel at a leg only its account and an administrator
  can open, as the owner reaches a run-as-me daemon on one only it can
  open: on Unix the socket `rpc-console.sock` in the network's data
  directory, which must be the service account's alone (the socket `0600`
  from before it listens, through the listeners' shared bind; the daemon
  makes the data directory `0700` and refuses an existing one others can
  enter, `config.data-dir.exposed`, since it also holds the console's key;
  Rick, 2026-11-22), replaced at
  start under the exclusive lock and removed at a clean stop; on Windows a
  pipe under a fresh random name with the data home's ACL (the service
  account and Administrators), named in `rpc-console.pipe` beside the
  key, because a fixed pipe name could be taken by another account first.
  The handshake runs over it unchanged; a connection there that claims any
  key but the console's is closed at message 3. It draws on the console's
  reserved slots, beyond `rpc-connections-max`, as the owner's leg draws on
  the owner's (§6.3), so a compromised enrolled host that fills the shared
  pool cannot lock the administrator out of revoking it. The CLI finds the
  leg at its fixed name in the data directory. The service record's TCP
  address is not the console's way in; it serves every other local client.
- **A service's data home (Rick, 2026-11-14, amending IG-Q36 and §7.1).**
  A fixed root per platform: `/var/lib/shekyl` on Linux (the package's
  `tmpfiles.d` entry, the account's at mode 0700; the unit passes no
  `data-dir`, and its `StateDirectory=shekyl/%i` is the network's data
  directory inside the home), `/var/db/shekyl` on FreeBSD (the rc.d script's prestart
  makes it at mode 0700; the script passes no `data-dir`) and on macOS
  (the installer's), `%ProgramData%\shekyl` on Windows (the service
  account and Administrators only). The launch-recipe
  gate reads the daemon's constants and holds the unit and the script to
  them. The daemon
  checks it and never creates it: it exists, is not a link, is owned by
  the daemon's account, has mode 0700 (on Windows that ACL), and the
  daemon is not root; otherwise `config.service.root` names the
  condition. A service takes no `data-dir` (Rick, 2026-12-11): its data
  directory is always `<network>` in this home, so its clients find its
  console where the daemon's own paths put it.
- **The channel listener's default follows how the node runs (Rick,
  2026-11-14; RT-W12 D7).** A node run as its owner has none: its
  `rpc-listen` is `none` unless the operator gives it, and its owner uses
  the socket. A service listens on loopback at its network's channel
  port. A service always publishes its machine-wide rendezvous (§7.1;
  Rick, 2026-11-17, amending 2026-11-14's "only when it listens on the
  channel"): when it listens on the channel the record names the address
  loopback reaches (a wildcard by its family's loopback address) and its
  public bundle, and when its view listener is on it names that listener.
  A start replaces a record a previous run left at its path, so a crash's
  leftover never names the previous endpoint, and announces what the
  record names.
  A same-user tool reaches a run-as-me daemon on the owner's socket. A
  service's shell words use its console leg. A service listens on a
  loopback channel at its network's channel port by default, and its
  record names it; a wallet on the machine reaches the service there with
  this account's enrolled key (RT-W12 D7). No plaintext listener serves a
  wallet: the full-access one is deleted, and the view listener holds the
  `view` preset alone (RT-O33).
- **Every new surface is Rust-owned** (`RULE_20_RUST_VS_CPP`). The channel listener's
  flags, the key paths, the enrolled set, and `rpc client add` / `rpc client remove`
  are parsed, stored and served in `shekyl-daemon-rpc`. Nothing is added
  to C++ `rpc_args` or `core_rpc_server`; the C++ RPC bind and restricted
  flags are deleted, not extended.

### 7.1 Rendezvous (ruled 2026-10-09)

A rendezvous is how a client finds "this computer"'s daemon without
guessing. It is published **after** the listener is bound, **atomically**
(write and rename), removed on clean exit, and replaced on the next start.
Every rendezvous file, the service's console leg name and the bundle are
written through `shekyl-os-account`'s `StagedWrite`, the one place a file
is replaced (Rick, 2026-11-18). Each is a *replace*: its staged `.new` is
named by nothing, so the next start's write removes one a crash left and a
failed commit removes its own. On Windows the staged file is created
write-through, with its descriptor, and the one handle that created it
writes it, renames it (`FileRenameInfoEx`, replace-if-exists, POSIX
semantics; on FAT32 and exFAT the classic `FileRenameInfo`), flushes it
and closes it (Rick, 2026-11-18), so a reader of the old record that
shares delete keeps reading it. A program that opens the staged file
without delete sharing (an antivirus scanner, a search indexer) fails its
own open while that handle is held, so the staged file is never waited
for; a program that holds the record without delete sharing is, for at most
`REPLACE_WAIT`, 2 s (an Assumption, basis at the constant). The wait covers
only waiting for another holder (Rick, 2026-12-19): it starts at the commit,
and the last attempt begins once it has run out, so neither the staged
file's own write nor a slow rename spends it. A leftover staged file being
removed is waited for as long, before the write. Past the wait the start
refuses with
`config.replace.held-open`, naming the file held and the directory to
exclude from scanning. A record whose read-only attribute is set refuses
the rename at once, `config.replace.read-only`, which no wait changes
(Rick, 2026-11-19). The rename is durable on a local NTFS volume, where
the write-through handle's rename is flushed with it (`CreateFileW`'s
"Caching Behavior"); on a network drive, whatever file system it reports,
and on any other file system a publish lands, unconfirmed, and the start
goes on, logging a warning that names the file, why its save is not
confirmed, and the supported storage (Rick, 2026-11-19). The daemon's supported storage is a local
NTFS volume on Windows and a local disk on Unix; network shares are not a
supported configuration (Rick, 2026-11-19; `INSTALLATION_GUIDE.md`,
"Supported storage"). A stale record, which a crashed daemon
left, is replaced by the publish the same way, never removed beside it.
Every rendezvous path is keyed by the genesis-derived network id, not a
nettype name (rule 171), so daemons of different networks coexist and a
client never reaches the wrong network's node.

- **Unix, run-as-me:** the socket itself, one file per daemon, directly
  inside the per-user session directory and named by a hash of the network
  id and the instance (RT-O10, below). That directory is the containment
  (R0 §1.1 item 1): it is owned by the user and closed to everyone else,
  the daemon asserts that before binding, and nobody else can place an
  object there — so the name needs no secret component. **RULED (2026-10-09): the directory lives under
  the per-user session directory, and the daemon's life is its
  rendezvous's.**
  - **Where.** Linux: `/run/user/<uid>`, read from the platform and never
    from `XDG_RUNTIME_DIR` (IG-Q14). macOS:
    `confstr(_CS_DARWIN_USER_TEMP_DIR)`. FreeBSD has none. Each is local
    to the machine, private to the user, and cleared with the session or
    at reboot — run-as-me's own lifetime (RT-16).
  - **Neither exists** — under `sudo -u`, cron, most containers, and
    always on FreeBSD. The daemon refuses to start and names the ways
    forward this platform has (IG-Q104): service mode, for a daemon meant
    to run unattended, or an explicit socket directory, everywhere; and on
    Linux, if the host runs systemd-logind, `loginctl enable-linger`, for
    an operator deliberately keeping a run-as-me daemon past logout.
  - **An explicit, operator-named socket directory — RULED (decision
    authority, 2026-10-09).** CI runners and other session-less test hosts
    have no runtime directory, and the regtest harnesses start `shekyld`
    there. The daemon asserts the directory rather than adopting it: owned
    by the daemon's user, mode `0700`, on a local filesystem that accepts
    sockets — or it refuses to start and says which condition failed. A
    client reaches such a daemon only when told the same directory; it is
    never what "this computer" resolves to.
  - **The daemon watches its own rendezvous.** If the socket or its
    directory disappears — the session ended under a daemon left in a
    terminal multiplexer, or something removed it — the daemon logs why and
    **shuts down cleanly**. So RT-16's sentence is exactly true: a
    run-as-me daemon stops when its session ends. And "no node is running"
    (§4.5) is then always accurate: there is no state in which a daemon
    runs with its local leg gone.

  **The rendezvous name — RULED (RT-O10, decision authority, 2026-10-09):
  a hash of network and instance, on every platform.** `<name>` is derived
  from the network id and the instance name (`default`, or the operator's
  name). The Unix socket is `<base>/shekyl-<name>.sock`; the Windows
  rendezvous file is `%LOCALAPPDATA%\Shekyl\rendezvous\shekyl-<name>` (below).
  **One naming function and one known-answer test serve both platforms**,
  under the registered customization `shekyl/rpc-rendezvous-name-v1`
  (`CRYPTO_DOMAIN_REGISTRY.tsv`). They live in `shekyl-rpc-rendezvous`
  (`rendezvous_name`, `Instance`, `InstanceName`, the rendezvous file and
  the Windows record), whose one dependency is `shekyl-crypto-hash`: the
  daemon, its configuration and every client read the names there, and a
  client that only finds a daemon carries none of the channel's handshake
  (Rick, 2026-11-14). **An instance name therefore reaches no
  path anywhere.** `<name>` is the first 12 bytes of
  cSHAKE256 under that customization over the 16-byte network id followed
  by the instance name's ASCII bytes (RT-O14, ruled 2026-10-09: the
  fixed-length part first, so no length prefix is needed), written as 24
  lower-case hex characters. A daemon and a client compute the
  same name from the same two inputs; nothing is looked up.

  *The arithmetic.* A Unix socket path is limited to 108 bytes on Linux
  and 104 on macOS, terminator included. After `<base>` the name costs
  1 + 7 + 24 + 5 = 37 bytes, whatever the instance is called.
  - *Linux.* `<base>` is `/run/user/<uid>`, at most 20 bytes for a 32-bit
    uid: 20 + 37 + 1 = **58 of 108**.
  - *macOS.* `<base>` is typically 48 bytes (`/var/folders/xx/` + a
    30-character name + `/T`; from the platform's documented layout, **not
    measured** — the estate has no macOS host): 48 + 37 + 1 = **86 of
    104**, 18 bytes of margin against a base longer than expected.
  - *An operator-named directory* has whatever length the operator chose.
    A path over the limit is refused at start with the path and the limit
    named, never truncated.

  *What the hash costs, and its answer.* Nobody can read the path and tell
  which network or instance it belongs to. So the daemon logs one line at
  every start — network, instance, rendezvous path — and **`shekyld status`
  prints the same line**, so an operator can always ask a running node
  where it is. A client that finds nothing says which network and instance
  it looked for, never the hash (§4.5). The readable layout this replaces —
  `<base>/shekyl/<network>/<instance>/rpc.sock` — was 87 bytes on Linux
  and 115 on macOS at a 16-character name, and 106 on macOS for the
  default instance alone.

  The character set and the 16-character limit on instance names (below)
  stand as ruled, for one reason: a name is something an operator types.
  Path safety is no longer a reason, on any platform.
- **Windows, run-as-me:** a named pipe whose name the daemon **draws at
  random on each start** and records — with the logon-session id — in a
  rendezvous file, `%LOCALAPPDATA%\Shekyl\rendezvous\shekyl-<name>`, that only the
  user can read. The record is three lines: `shekyl-rendezvous 1`,
  `pipe \\.\pipe\shekyl-owner-<32 hex>` and `session <logon SID>`. It is
  published after the pipe exists, by writing a fresh labelled file
  beside it and renaming it over the path, so a reader sees the old record
  or the new one. On a test host, `rpc-socket-dir` names the rendezvous
  directory in place of `%LOCALAPPDATA%\Shekyl\rendezvous`, under the
  same rule: created with its owner, protections and label, or checked
  (`INPUT_GRAMMAR.md` IG-Q104). `<name>` is the same derivation as the Unix socket's
  (RT-O10, above): one function, one known-answer test, and no
  per-network or per-instance directory. A pipe has no containing
  directory, so containment is rebuilt here: with no predictable name there
  is nothing for another user to squat, and the name does not exist until
  the daemon creates it with `first_pipe_instance`. The client's
  owner-SID and integrity-level check (`shekyl-win-sec`,
  [`pipe.rs:12-23`](../../rust/shekyl-win-sec/src/pipe.rs)) runs before
  the client holds a handle, as it does for the wallet. The recorded session
  id lets the client report the other-session case without dialling (§4.5).
  The wallet server on this account's pipe (`shekyl-wallet-rpc --rpc-pipe`,
  `STAKING_WALLET_RESTART.md` §2.3) publishes a record of its own the same
  way, through the same code (`shekyl_rpc_transport::pipe_rendezvous`): the
  file `shekyl-wallet-<name>` for the network's default-instance name, the
  format line `shekyl-wallet-rendezvous 1` and pipes under
  `\\.\pipe\shekyl-wallet-server-`, so neither program reads the other's
  record as its own.
  Three refinements from the Windows lane's measurements (RT-P8):
  - **The rendezvous file carries a no-read-up mandatory label, set at
    creation.** Windows' default integrity policy forbids writing up, not
    reading up, so without it a same-user low-integrity process can read
    the current name and, after the daemon exits, claim it. The client's
    integrity floor still refuses that squatter (measured), but the label
    removes the path rather than relying on the refusal. **The label must be
    in the `SECURITY_ATTRIBUTES` passed to `CreateFileW`** —
    `S:(ML;;NR;;;ME)`; `NR` alone suffices (measured: a low-integrity read is
    refused). The two obvious alternatives **silently fail**: a file that
    inherits from a directory labelled `(OI)(CI)` Medium `NR` carries only
    `(I)(NW)`, and `icacls /setintegritylevel Medium:NR` exits 0 while
    applying only `NW` — in both cases a low-integrity read succeeds while
    the file visibly carries a Medium label (measured). So the check that
    guards this reads back the label's **policy bits** and asserts `NR`;
    "a mandatory label is present" passes on the broken file and cannot
    fail. The home is `shekyl-win-sec`'s `create_owner_only_file`
    ([`file.rs:86`](../../rust/shekyl-win-sec/src/file.rs)), which WP-D8
    left unlabelled because the read-up question for files was not that
    slice's (`file.rs:20-21`); it is answered now.
  - **The rendezvous directory `%LOCALAPPDATA%\Shekyl\rendezvous` carries
    its own no-read-up label** as well: a low-integrity process cannot open
    it, so it cannot enumerate the rendezvous (measured on the directory
    form, RT-P8; re-run on this subdirectory under RT-P8's Windows check).
    The directory's label is not relied on to protect the file. **That
    directory holds rendezvous files and nothing else**: the label denies a
    low-integrity reader everything inside, so a file with a different
    audience must not be put there by accident. The daemon creates it with
    its owner, its protections and its label in the creating call, and
    where it already exists checks all three (the owner, the protected
    DACL, and the label's policy bits) rather than adopting it (Rick,
    2026-11-12).
  - **The daemon's data home `%LOCALAPPDATA%\Shekyl`**, the run-as-user
    root (`INPUT_GRAMMAR.md` IG-13), is the rendezvous directory's parent.
    When the daemon creates it, it carries owner-only access and an
    inheritable no-read-up label, set in the creating call (Rick,
    2026-11-12).
  - **Clean exit deletes the rendezvous before closing the pipe**, so the
    name is never free while a rendezvous still points at it.
  - **Start-up dials an existing rendezvous through the peer check** before
    publishing its own: it answers → another daemon of this user and network
    is running, refuse to start and say so; nothing listening → stale,
    replace it; it fails the check → report the impostor. A bind failure
    alone cannot tell "already running" from "squatted" — both are "Access
    is denied" (measured) — and this dial can.

  Authorization rides the pipe's DACL at open: Windows refuses a
  low-integrity caller before the server sees it (measured), and the DACL
  admits only the owner's logon session. The server can read its caller's
  user, integrity level and logon session, but **only after consuming the
  first byte** (measured), so no part of the design may depend on knowing
  the caller before a read. *Implementer's trap:* `whoami /groups` and .NET
  both hide the logon-session SID the DACL relies on; only a raw token read
  (`GetTokenInformation`, `TokenGroups`, `SE_GROUP_LOGON_ID`) shows it. A
  check written against either tool will report the design unworkable.
- **Service mode, every platform:** a machine-wide rendezvous file,
  `<the service's rendezvous directory>/shekyl-<name>`, readable by users,
  always published (Rick, 2026-11-17). It names the loopback channel
  address and the daemon's public bundle only when the channel is on, and
  the view listener's endpoint only when that listener is on
  (`shekyl-rpc-rendezvous`'s `ServiceRecord`, format 2). A wallet on the
  machine dials the loopback channel it names, pinning the bundle, and is
  refused when the record names no channel (RT-W12 D7).
  `<name>` is the RT-O10 derivation — the same function and the same
  known-answer test as the Unix socket and the Windows rendezvous file.
  **The service's rendezvous directory is fixed per platform and separate
  from `data-dir`** (Rick, 2026-11-12): `/run/shekyl` on Linux, which the
  unit's `RuntimeDirectory=shekyl` with `RuntimeDirectoryMode=0755`
  creates; `/var/run/shekyl` on FreeBSD (Rick, 2026-11-14), which the
  rc.d script's `start_precmd` creates before every start with
  `install -d -o shekyl -g shekyl -m 0755`
  (`contrib/packaging/freebsd/shekyld`), checked exactly as on Linux;
  `/Library/Application Support/Shekyl` on macOS, which the
  installer creates. On Windows the record is not a file (below).
  **That directory is its containment**: only the service's account can
  place a file there. On Linux, FreeBSD and macOS a service daemon checks
  it rather than adopting it: it exists, it is not a link, it is owned by
  the daemon's account, it is not writable by its group or by others, and
  the daemon is not root. On any failure the start refuses, naming the
  condition (`config.service.rendezvous`), so a non-service account that
  gives `service` is refused. **On Windows the record is a registry
  value** (amended 2026-11-18, withdrawing the 2026-11-14
  `%ProgramData%\shekyl\rendezvous` directory). On Windows the service's rendezvous record is a registry value under `HKLM\SOFTWARE\Shekyl\Rendezvous`, always in the 64-bit view, named for the network and instance as the file is elsewhere (Rick, 2026-11-18). **The threat that decided it:** a local account can hold a world-readable file open without delete sharing, and then nothing can replace or remove it, so any local account could block the service's publish; a registry value is written whole and removed whatever readers hold the key. The value is written at each publish and removed at a clean stop only while it still holds this daemon's record. The Windows installer creates the key, once, together with the service account (RT-W14), with its final DACL: owner Administrators or SYSTEM, every account may read, only the service account, Administrators and SYSTEM may write; no installer amends an existing key's DACL. The daemon checks the key before it publishes and never creates it: a missing key, or one whose owner, readers or writers differ, refuses the start (`config.service.rendezvous-key`), naming the key and what its DACL must be, as `config.service.root` names the data home. `shekyl-rpc-rendezvous` keeps one reader API over the value and the file. RT-W14 step 2 built the Windows service that publishes it, and RT-P8 item 8 measured
  it (§9.1). **A client that cannot open a service's record for lack of access
  reports an access failure, never "not running"**: a denied read is not
  an absent node. A same-user socket or pipe is never served by a
  service.
- **Presence, every platform** (RT-W14 D5,
  [`RPC_CHANNEL_RT_W14_PREFLIGHT.md`](RPC_CHANNEL_RT_W14_PREFLIGHT.md)
  §3.1). A record says where the service listens, not that it runs: a
  crash leaves one behind. So a client reads it only after a presence
  check says the service is there, and the check reads something only the
  service could produce. On Linux, FreeBSD and macOS it is a Unix socket
  beside the record, `shekyl-<name>.presence`, bound before the store
  opens and the record is published, and released last, after the record
  is removed and the store has closed (Rick, 2026-12-14). At each
  connection it sends one byte, the service's own state (starting,
  running once the record is published, stopping from the start of a
  stop), and closes; it answers from a thread of its own. The client
  connects without waiting, takes the peer's uid from the connection
  (`SO_PEERCRED`, `getpeereid`), requires it to be the directory's owner,
  the service's account, and only then reads the byte, waiting at most one
  second and at most the call's remaining time when the caller has a
  shorter bound. On Windows it is
  the service manager's state of `shekyld-<network>`, which only an
  administrator can register and which D1 reports `RUNNING` only once the
  record is published. Absent is exactly "stopped" or "not found" (a
  refused connection or no file; `SERVICE_STOPPED` or no such service).
  Every other state is present, and "starting" is only ever the service's
  own word, never inferred from a missing record. A full queue (`EAGAIN`),
  no state in time, or any other error is present and unconfirmed: never
  a fault, never absence, and it never stops a node. Only a denied
  access, another account at the place, or an unknown state byte is a
  fault and a hard stop; on Windows only `ERROR_ACCESS_DENIED` is a
  fault, and `ERROR_SHUTDOWN_IN_PROGRESS` takes the normal stop
  (`shekyl-rpc-rendezvous`'s `PresenceAt`, `Presence`).
- **Named instances.** The rendezvous above is the **default
  instance**: one per user and network, or one per machine and network for
  a service, and the only thing "this computer" resolves to. A daemon
  started with an explicit instance name publishes its rendezvous under
  that name instead and is reached only by a client told the same name. It
  never answers for "this computer" and is never chosen by a client that
  did not ask for it, so RT-15's single target holds. A service takes no
  name: it is its machine's one node of the network, at its fixed data
  directory (Rick, 2026-12-11).

  **A name is a label for a second node, not the second node.**
  A named instance needs everything a node owns, and none of it is
  derived from the name: its own **data home** — chain store, channel
  bundle, console key, enrolled set and Tor state all live there — and its
  own **P2P and channel listener addresses**. A named instance must be
  started with an explicit data home; started without one it refuses,
  rather than defaulting to the default instance's. Sharing is caught, not
  assumed away: every daemon takes its data home's exclusive lock before
  reading any state and holds it for its life (§7), so a second daemon on
  the same data home fails at start and says who holds it; a listener
  address already in use fails its bind and says so. Nothing is namespaced
  automatically, because a second node's resources are the operator's
  decision and a derived default would hide where a node's state lives.

  Reason for the form: test and
  measurement runs start a second daemon of the same network beside an
  installed one, as one user, and without a named form the start-up
  refusal (§4.5) would stop them. The name is the operator's label, not a
  nettype; the network id still keys the rendezvous, through the hash
  (rule 171). **RULED (2026-10-09):** the name is 1 to 16 characters from
  `[a-z0-9-]`, and its first character is a letter or a digit. The reason
  is typeability: an operator types this name on a command line and reads
  it in a log. It is **not** a path-safety rule — since RT-O10 a name
  reaches no path on any platform. `default` is **reserved and refused by
  name**, because it would be confused with the default instance; nothing
  else is reserved. Anything refused is refused at start with the rule
  stated, never sanitised or truncated.

  **Invariant (decision authority, 2026-10-09): an instance name never
  becomes a filesystem path component or an IPC object name.** A socket, a
  rendezvous file, a pipe, a lock, shared memory, a log file — each uses
  the RT-O10 derivation, never the name itself. This is what makes the
  name rule a typeability rule and nothing more: no character an operator
  could type can reach the filesystem or an IPC namespace, so there is no
  list of dangerous names to keep. The earlier reservation of the Windows
  device names (`con`, `prn`, `aux`, `nul`, `com0` to `com9`, `lpt0` to
  `lpt9`) is **struck**: it guarded a directory named after the instance,
  and no such directory exists.

  **Operator-facing registration names may carry the instance name
  directly** — a Windows service name, a systemd unit name. The instance
  character set is already valid in both, and the operator must be able to
  read them: a service list that showed a hash would not say which node it
  is.
- **Start-up dial on Unix.** The Windows start-up rule above applies here
  unchanged: before publishing, dial an existing socket — it answers, so
  another daemon is running, refuse and say so; nothing listens, so it is
  stale, replace it; it fails the owner check, report it. A bare
  "address in use" cannot tell a live daemon from a leftover file.

---

## 8. `shekyl-rpc-tunnel` (ruled 2026-10-09)

A small Shekyl binary on the consumer's host:

- generates and holds that host's static bundle; prints its fingerprint
  for enrollment;
- is configured with the daemon's address and public bundle, and the
  grants its sessions ask for (`rpc-grant`, `INPUT_GRAMMAR.md` IG-Q108);
  reports the grant it received (§6.2);
- listens on the host's **loopback only** — it is plaintext on that side,
  so RT-14 applies: specific address, never a wildcard — through the same
  listen classifier
  ([`listen/mod.rs`](../../rust/shekyl-rpc-transport/src/listen/mod.rs));
- **pools channel sessions.** A consumer that does not keep HTTP
  connections alive would otherwise pay §4.1's two round trips and three
  KEM pairs per request. The tunnel keeps a bounded pool of live sessions
  to the daemon (one grant per pool) and carries local connections over
  them, replacing a session only when it closes. RT-P6's input to it
  (ruled 2026-10-20, the figure the pool was sized from): a session costs
  the tunnel about 2.16 ms of CPU on the floor device to open, and the
  daemon the same. **The pool (ruled 2026-11-15, RT-O37):** at most
  `SESSIONS_PER_CLIENT` (4) sessions, the daemon's per-key cap; opened on
  demand, one kept open and opened again when the daemon closes it; a
  request beyond the cap waits for a session, bounded by the handshake
  deadline; extra sessions close after `EXTRA_SESSION_IDLE` (30 s).
  Reopening one costs the daemon one handshake,
  `HANDSHAKE_DAEMON_CPU_NANOS` (2,418.3 µs since the RT-P10 cell): 2.42 ms
  per 30 s is 0.0081 % of a core per extra. RT-P10's churn series
  (2026-12-24, §13) passed on that idle: the dearest counted cycle was
  0.0097 % of a core, against a line of 1 %. What four sessions served is
  §6.3. The pool grows on demand, so a request that finds no parked
  session waits while one is opened. **A local
  connection beyond the cap waits; it is never closed** (Rick,
  2026-12-11). The tunnel serves one local connection per session, and it
  takes a session's place before it accepts the next connection, so a
  fifth waits in the kernel's accept queue and the tunnel holds nothing for
  it; the consumer's own timeout bounds that wait, which runs from its
  connect. Every local listener keeps this order: a Windows pipe's next
  instance is created only once a place is free.

Any local user on the consumer's host can use its loopback port. Where the
consumer can speak to a socket, the tunnel offers one (R0 §1.1's
construction) instead of loopback TCP. The loopback port keeps the browser
boundary (`RPC_TRANSPORT_POSTURE.md` RT-2; Rick, 2026-12-06), judged before
a request's body is read, so a web page can neither post to the node
through it nor, by rebinding a name, read its answers; the socket, which
no browser reaches, keeps none.

**Built in RT-W11** (`shekyl-rpc-tunnel`; its names are `INPUT_GRAMMAR.md`
Part K). The pool and the channel's client are `shekyl-rpc-transport`'s
(`channel`): `ChannelTarget`, `Session`, `Pool`, and `ChannelDaemon` for a
synchronous caller, which `shekyl-cli`'s enrollment words use. The tunnel
reads a consumer's request whole, at most a submission's cap, and sends a
`tx_submit` padded on a session that carries nothing else until the
response. A revocation stops the pool, which does not dial again; the
tunnel answers the request that met it, drains the requests in flight
within the handshake deadline, and exits naming the revocation. A socket
another tunnel answers on is not taken over.

**Packaged (Rick, 2026-11-16).** The binary ships in every release
archive, beside `shekyl-cli` (`rust/xtask/matrix.toml`; Windows included).
Linux gets a systemd unit and FreeBSD an rc.d script
(`contrib/packaging/linux/shekyl-rpc-tunnel.service`,
`contrib/packaging/freebsd/shekyl-rpc-tunnel`): the tunnel runs as its own
account `shekyl-tunnel`, never `shekyl` and never root, with its key in its
own 0700 state directory, its configuration in a named file, and its
listener on loopback only. The `.deb` and `.rpm` install the unit without
enabling it: a tunnel needs a configuration and a key before its first
start. They declare the account (`shekyl.sysusers`: no home, no login,
never in the daemon's group) and make its configuration directory,
`/etc/shekyl-tunnel` root:shekyl-tunnel 0750 (`shekyl.tmpfiles`); the
configuration and the node's bundle live there as root:shekyl-tunnel 0640,
which the tunnel reads and cannot write. The daemon's `/etc/shekyl` is its
group's alone. On FreeBSD the directory is `/usr/local/etc/shekyl`, made
root:shekyl-tunnel 0750 by the rc.d script before every start (the FreeBSD
daemon's configuration is in `/etc/shekyl`). The tunnel reads its account's
home only for a default path, so the packaged account, which has none,
runs on the paths its launcher gives (Rick, 2026-11-21). A stop (SIGTERM) is a clean exit. The unit carries a hardening set
(Rick, 2026-11-16): no capabilities, IP and local sockets only, W^X kept
(`MemoryDenyWriteExecute`; the tunnel runs no JIT), the `@system-service`
system calls, native architecture only, and `UMask=0077`, besides the
kernel, clock, hostname, namespace, real-time and SUID protections.
shekyld's unit does not carry it: RandomX's JIT needs W^X off. The
launch-recipe gate holds both launchers to the tunnel's table, and the unit
to the hardening set at each directive's value (check 6), and the
package's account and directory declarations (check 8).

**On Windows and macOS (RT-W14 D7).** On Windows `shekyl-cli service tunnel
install` registers it as `shekyl-rpc-tunnel`, under that service's virtual
account, with its key, settings, bundle and log in
`%ProgramData%\shekyl-tunnel`, which only that account, Administrators and
SYSTEM may enter. Its consumers open `\\.\pipe\shekyl-rpc-tunnel-<network>`,
whose access list names only the accounts its settings list, and which
refuses another computer. The loopback port stays available, with the
browser guard. On macOS `shekyl-rpc-tunnel-install` runs it as the
LaunchDaemon `org.shekyl.rpc-tunnel` under the hidden account
`_shekyl-tunnel`, never in the daemon's group, with its settings
root:_shekyl-tunnel 0640 and its key's directory 0700. There is one tunnel
service on a computer. Each install has the service's own account make the
key, since only the account that owns a key reads it, and runs nothing until
the settings are written. The launch-recipe gate holds the macOS files
(check 11).

---

## 9. Probes (pre-registered)

| # | Question | How | Revisits on failure |
|---|---|---|---|
| RT-P4 | Is ML-KEM-768 decapsulation in the pinned crate constant-time with respect to the ciphertext, including the implicit-rejection path? | Statistical timing test (dudect-style) over valid, invalid, and adversarially structured ciphertexts on the floor device and on x86, plus a source read of the decapsulation path for secret-dependent branches and divisions. **Met 2026-10-11** under a re-registered method, on the floor device and on a Tiger Lake laptop core; the first registration's floor-device run failed and was traced to its harness (`docs/benchmarks/rt_p4_mlkem_decaps_timing_20261010.md`, `docs/benchmarks/rt_p4_mlkem_decaps_timing_20261011.md`). **Standing check, gated from RT-W9 step 6** (`scripts/ci/check_rt_p4_standing.py`, in the bundled grep gates): it reads the toolchain, the lock-file closure of `fips203` (the crates in the decapsulation image), the recognised keys of `[profile.release]`, `rust/xtask/matrix.toml`, the gitian descriptors and `rust/.cargo/config.toml`. Anything it does not recognise fails on its own and is not also a re-run. It compares each attested run (`docs/benchmarks/rt_p4_attestation.toml`) with the recognised snapshot for its target, and every target that carries rustflags is either one of those runs or an explicit unmeasured row. The laptop's run predates `+crt-static` on the MSVC targets (2026-10-19). The re-run with the shipped flags failed its lines on 2026-10-25 ([`rt_p4_mlkem_decaps_timing_20261023.md`](../benchmarks/rt_p4_mlkem_decaps_timing_20261023.md): `valid-vs-invalid` `|t|` 25.43, `fixed-vs-invalid` 21.72, about 16 to 18 ns at the fastest decapsulations), with the decapsulation code identical by disassembly to the passing build's. **Ruled 2026-10-25:** the difference is an observed platform property, accepted under §4.3's bounds, and **RT-P4 stays met** on the identical code and the floor device's run. The standing check accepts a build whose decapsulation code is disassembly-identical to an attested run, with the comparison committed; a change to that code needs a timing run. At its next required run, the pass line is invalid-vs-invalid differing only in the decrypted message, with valid-vs-invalid reported as information | §4.3; the crate choice for the channel's static key |
| RT-P5 | Does hyper/axum run over the record channel at full RPC load? | Two registered parts (RT-O21, sequencing re-ruled 2026-10-12). The size distribution is HTTP message sizes per method on the generated traffic, and the classes are derived from it. The adapter is `shekyl-rpc-stream` over `ClassedRecord`, not the interim framer: a block-batch response larger than one record, backpressure under a slow reader, half-close, a request split across records, observed failing with splitting removed. The flush policy is named in the registration; the record boundaries it produces are observed with the adapter. **Sizes part measured 2026-10-17** ([`rt_p5_rpc_message_sizes_20261017.md`](../benchmarks/rt_p5_rpc_message_sizes_20261017.md)): candidate tables for K = 1 to 8, with K = 3 ruled 2026-10-18 (RT-O6); the record also finds that, in the request direction, every K ≥ 2 puts at least one record of every submission in a class no other request uses (at K = 2 the class-union with every other request is one tail in the smaller class), and for K ≥ 3 a submission's classes are shared with at most two other requests and with none for K ≥ 6, against RT-O6's stated mechanism. **Record-boundaries part observed 2026-10-20 in RT-W9 step 5b** with `shekyl-rpc-stream` through hyper (§4.4): hyper flushes once per message in both directions, the registered flush policy (`hyper_flushes_once_per_message`), and the named edit, splitting removed, fails the block-batch test. The 3.x runs are closed, unedited (Rick, 2026-11-12). **The sizes part is measured again on the 4.x wire** ([`rt_p5_rpc_message_sizes_20261115.md`](../benchmarks/rt_p5_rpc_message_sizes_20261115.md), registered 2026-11-15, run 2026-11-16): both registered runs passed and the determinism check passes. Every request other than a submission is at most 197 bytes. Its two findings are ruled (Rick, 2026-11-16): the `K` = 3 rule rounds to 512, 4,096 and 65,535, and the middle class stays 16,384 until the mainnet reopen, because the trace's block reads come from near-empty testnet blocks (F1, RT-O6 part 1); a submission's body is base64, which RT-O6 part 2 now says, and the padded size is unchanged (F2). This measurement is the one RT-W12's gate names | RT-W9's adapter design |
| RT-P6 | What does a handshake cost on the floor device (Pi 4), each side? | Time each message and the whole handshake, daemon and client, on the floor device; CPU per unauthenticated message 1; the cost of sealing and opening one record at each response class RT-O6 ruled on 2026-10-18: 512, 16,384 and 65,535 bytes. A submission padded to its fixed size is whole 65,535-byte records and a tail, so its cost follows from the largest class's. **Measured 2026-10-19 on the floor device** ([`rt_p6_handshake_cost_20261018.md`](../benchmarks/rt_p6_handshake_cost_20261018.md)): both sides about 2.16 ms of CPU per handshake, 4.3 ms together at the 99th percentile; a stranger's message 1 costs the daemon 818.5 µs at the 99th percentile; the handshake deadlines come from measured onion and clearnet round trips (RT-P9), not from this run (ruled 2026-10-20); the amplification is answered by mac1 and a handshake budget sized from it (§4.3); the client's 2.16 ms is an input to RT-W11's pool. **The stranger re-measured with mac1 on 2026-10-20** ([`rt_p6_mac1_stranger_20261020.md`](../benchmarks/rt_p6_mac1_stranger_20261020.md)): a message 1 without the bundle costs the daemon 34.1 µs at the 99th percentile, refused at mac1; the daemon's whole handshake with mac1 is 2,163.8 µs, the cost the budget now charges | §4.3's amplification bound and the handshake budget's charge; the tunnel pool size (RT-W11). The handshake deadlines come from RT-P9, not from this probe |
| RT-P7 | Does `hybridXK`'s canonical token order (§4.1) reach the property each stage claims? | ProVerif model: daemon authentication at message 2, client authentication classical at message 3 and hybrid at the first record, secrecy of the transport keys, client-identity hiding — each query observed **failing** under a named edit (e.g. remove `skem` from message 1; move it after `e`; remove `se` from message 3) before its success is trusted | §4.1; **gates RT-W9** |
| RT-P8 | Windows: does RT-15's same-user pipe and RT-16's service shape hold on a real box? | Windows lane, on the built daemon: (1) the GUI dials its `shekyld` child through the rendezvous file and the peer check passes; (2) another user's pipe pre-created under a guessed daemon-style name has no effect on startup or dial; (3) a same-user client in a second logon session is refused by the pipe and the client reports it from the rendezvous without dialling; (4) every Windows-side caller of the daemon RPC (GUI backend including its mining control, `shekyld <command>`, the wallet stack) is named with its leg; (5) per-service virtual account: network access, restricted service-SID type, minimal required-privilege list, the bundled Tor as its child; (6) the `%ProgramData%` data home is created with its owner and protected DACL in one `CreateDirectoryW` call, reads back as admitting the service account and Administrators only, and an unelevated process racing the creation cannot place an entry inside; (7) the side-by-side refusal between the two modes; (8) the service's rendezvous record, a value under `HKLM\SOFTWARE\Shekyl\Rendezvous` (Rick, 2026-11-18, replacing the 2026-11-14 directory): the installer creates the key once, with the service account, owned by Administrators or SYSTEM, readable by every account, writable by the service account, Administrators and SYSTEM only; the daemon refuses a missing or exposed key; an unelevated user reads the record and cannot write it; a reader holding the key does not stop a publish or a removal; a client denied the record reports an access failure, not "not running" | RT-15, RT-16; RT-W10; RT-W14 |
| RT-P9 | How long does the handshake take on a real network leg to the floor device, over Tor and over a LAN? | The real handshake, mac1 and the budget in place, one TCP connection per sample from the development workstation to a daemon role on the floor device: through Tor to a temporary onion service, each connection on its own circuit, and directly over the LAN, 300 each. Each side stamps each message; the daemon's clock starts at `accept`. **Registered and run 2026-10-20** ([`rt_p9_handshake_round_trips_20261020.md`](../benchmarks/rt_p9_handshake_round_trips_20261020.md)), with the derivation fixed before the run: each deadline is twice the onion leg's 99th percentile from `accept`, rounded up to a whole second, the LAN figure beside it. **Attempt 2 met its gates:** message 1 within 4 s (onion p99 1,803.4 ms; LAN 0.7 ms), the whole handshake within 11 s (onion p99 5,231.9 ms; LAN 8.6 ms). Attempt 1 was void: the client looped without pause on the LAN and the handshake budget dropped part of it, as designed | The message-1 deadline and the whole-handshake deadline (derived from this, not chosen) |
| RT-P10 | Is the tunnel's pool, `SESSIONS_PER_CLIENT` sessions with extras closing after `EXTRA_SESSION_IDLE`, the right size under load? | Tunnels on a build VM against a regtest daemon on the floor device, through a loopback consumer that does not keep HTTP connections alive, at stepped request rates: requests per second served, each consumer's wait from its connect, the sessions the tunnel opens (counted by a forwarder before the daemon), and the daemon's CPU; a two-key arm, a churn series, bursts that must show no reset, and held strangers whose memory and descriptors are the input to `rpc-connections-max`'s share. **Registered 2026-12-11** ([`rt_p10_tunnel_pool_load_20261211.md`](../benchmarks/rt_p10_tunnel_pool_load_20261211.md), BA-T51; pass lines ruled 2026-12-10 and 2026-12-11), with the handshake's daemon cost re-measured at rustc 1.97.1 on the same claim. **Run 2026-12-24** on the v2 channel: the handshake cell read 2,418.3 µs, and `HANDSHAKE_DAEMON_CPU_NANOS` moved to it. The load series, run again after a fault in the load driver set its first two attempts aside, reached no knee to 1,000 requests a second; lines 1, 2, 4 and 5 and the churn series passed, and line 3's first part failed in arm S, where the pool opened four sessions on demand in the steady steps' read windows. The record says how a later run reads line 3. The stranger step read 18 to 32 kB of the daemon's memory and one descriptor for each stranger held, and `rpc-connections-max` keeps 25, now derived from those figures (§6.3) | `SESSIONS_PER_CLIENT`, `EXTRA_SESSION_IDLE` |
| RT-P11 | How long can a healthy onion leg deliver nothing? (`RT-O38`, §10) | On an onion leg to the floor device, a record sent every `PROGRESS_INTERVAL` for several hours, from several client hosts: the gaps between arrivals, and the node's CPU for sending them; and the whole first silence (the request's last record sent to the first progress record's arrival) for a submission and for the largest ordinary request a client sends. **Run 2026-12-23: void by its own gate, two of the gaps arm's sixteen samples having lost their Tor circuits; the maintainer accepted the run and kept `PROGRESS_MISSED` at 90 s with no third attempt (Rick, 2026-12-23). The answered samples' longest silence was 47.7 s, a first silence; the rule would have given 78 s**. Named 2026-12-20 with `RT-O38` (ruled 2026-12-21), and its run registered 2026-12-21 ([`rt_p11_progress_gaps_20261221.md`](../benchmarks/rt_p11_progress_gaps_20261221.md), BA-T53), with the rule fixed in §10 before the run: the longest first silence or later gap, plus one `PROGRESS_INTERVAL` | `PROGRESS_INTERVAL`, `PROGRESS_MISSED` |

---

### 9.1 RT-P8 results (Windows lane, 2026-10-08; reported, not reproduced)

- **Caller identity over the pipe:** with the same user on both ends, the
  server read the caller's user, integrity level and logon session,
  matching the client's own report; with a low-integrity client
  deliberately admitted, the server read "Low" while itself at Medium — it
  reads the caller, not itself. Identity is available only after the first
  byte is consumed.
- **Low-integrity callers:** refused by Windows at open under the default
  pipe settings; the server never observes them.
- **Squatting a predictable name:** a low-integrity process can hold one;
  the daemon's bind then fails with "Access is denied", identical to
  "already running". Dialling the name through the peer check passed
  against our listener and refused the squatter as `IntegrityTooLow(Low)`;
  an owner check alone would have been fooled (same user). The name is
  released when the squatting process exits. §7.1's random name,
  no-read-up label and start-up dial follow from these.
- **Loopback TCP:** no caller identity in-band; a port-to-process lookup
  exists but is racy and needs privilege across users.
- **Not run, by environment:** (a) a different-user caller — needs an
  elevated shell or a second account. Not required: RT-15 serves no
  cross-user pipe; the arm matters only if a service-run pipe is ever
  reconsidered (rejected, §12). (b) Separation between two interactive
  sessions of one user — needs a Server edition; the §4.5 other-session
  row rests on it. *Reopen:* the first Server-edition deployment, or any
  report of a same-user second session reaching the pipe. (c) **Item 2 as
  written** — another *user's* pipe under a guessed name — for the same
  reason as (a). What was measured is the nearer case, a same-user
  low-integrity squatter, reported above; the different-user squatter is
  unrun, and §7.1's random name is what the design relies on against it.
- **Rendezvous label (§7.1):** a label set at `CreateFileW` refuses a
  low-integrity read; an inherited label and an `icacls`-applied label both
  carry `NW` only and admit it, while appearing as a Medium label.
- **Item 4 — Windows callers today:** the Windows build produces
  `shekyld.exe`, `shekyl-cli.exe` and `shekyl-wallet-rpc.exe`; the wallet
  stack is also linked into
  the GUI (`src-tauri` path-depends on `shekyl-engine-core`,
  `shekyl-rpc-client`, `shekyl-scanner`; its embedded engine builds its
  daemon client from the same address). Three consumers, one leg: the GUI's
  own daemon RPC (including mining control), the GUI's embedded engine, and
  `shekyld <command>` — all same-user, all on the owner-only pipe. Nothing
  on Windows uses the channel in run-as-me mode. `shekyl-cli` and
  `shekyl-wallet-rpc`, which ship on Windows since WP-W5, are same-user
  callers too; the design does not
  change.
- **Not runnable yet:** item 1 is blocked on RT-W10 — no rendezvous exists
  in the tree, and the lane declined to substitute a model and report it as
  item 1. Items 5 to 8 are below.

**Items 5, 6 and 8 (2026-12-13, at `ed9f44604d`, RT-W14 step 2).** Run
elevated on a Windows host of the estate, on the service
`shekyld-regtest` that `shekyl-cli service daemon install` made from the
release-profile build of that head. The probes' unprivileged caller is a
`runas /trustlevel:0x20000` (basic-trust) token of the host's own account:
its Administrators group is deny-only, at High integrity. It is not a
second standard account.

- **Item 5 — the service account.** The service runs as
  `NT SERVICE\shekyld-regtest`, start `AUTO_START (DELAYED)`, service-SID
  type `RESTRICTED`, required privileges `SeChangeNotifyPrivilege` alone;
  failure actions restart after 10 s and then 60 s, reset after a day, and
  apply to a non-crash failure too. The bundled `tor.exe`, from the
  install's own `tor` directory, is the daemon's child. Both processes'
  tokens: user the service account, four restricted SIDs (the service
  SID, Everyone, the logon session, `WRITE RESTRICTED`),
  `SeChangeNotifyPrivilege` only, High integrity. The node reached "holding
  its own transactions" with Tor managed, at an uptime of 13 s. A
  managed Tor ends when the daemon's process is ended from outside, 0.3 s
  after it. (The Windows lane's survey of 2026-10-08 found the restricted
  type on 9 of 334 services on its box, all LocalService;
  `NetTcpPortSharing`, listening, restricted, one privilege, is the
  nearest.)
- **Item 6 — the data home.** The fresh `%ProgramData%\shekyl` reads back
  owner Administrators and the protected DACL
  `P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;S-1-5-80-0)` (SYSTEM and
  Administrators full, `NT SERVICE\ALL SERVICES` read and traverse on the
  root alone); the network directory `regtest` grants SYSTEM,
  Administrators and the service SID full control, protected. The
  unprivileged caller can neither list nor create a file in either. A
  fresh `%ProgramData%` subdirectory inherits `BUILTIN\Users` write, and
  `NT SERVICE\shekyld-<network>` resolves only once the service exists,
  so the installer registers the service first and creates the directory
  with its descriptor in the one call. Any unelevated account can
  pre-create the path and, as its owner, rewrite its DACL, so the installer
  never adopts a path it did not create in this run.
  - **A squat:** the unprivileged caller made `%ProgramData%\shekyl` (its
    owner, with a planted file in `regtest`); the install moved it aside to
    `shekyl.untrusted-<n>`, said so, and made a fresh one. The planted file
    is in the aside.
  - **A racer:** the unprivileged caller looping the creation of the root,
    the network directory and a file in each, around an install, three
    rounds of 3,566, 9,821 and 3,936 attempts. Round 2: the install moved the
    racer's root aside and finished; the root and network directory read
    back the installer's descriptors and hold the node's files alone.
    Round 1: the root reappeared while the install ran; the install moved
    it aside, refused ("it appeared while the install ran; install again")
    and undid itself. Round 3: the move aside was denied while the racer
    held handles inside, and the install refused. No round left a service
    on a root the installer did not make.
- **Item 8 — the rendezvous record.** The key
  `HKLM\SOFTWARE\Shekyl\Rendezvous` reads owner Administrators and
  `P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)`; its network subkey adds
  the service SID with write (`CCDCSWRPRC`), and nothing else may write.
  - The unprivileged caller reads the record and `shekyl-cli daemon status`
    answers; opening the record for write, creating a subkey under the
    network key and creating a network key beside it are each refused.
  - A reader holding the network key open across a stop (6.5 s) and a start
    (1.2 s) blocks neither: the record goes at the stop and comes back,
    under the same name, at the start.
  - With `Users` read removed from the network key, the unprivileged
    caller's read is refused, and `shekyl-cli` reports that it could not
    open the channel, naming the record and "Access is denied", not that
    the node is not running.
  - With `Users` given full control, and with the network key deleted, the
    start is refused: the service stops with
    `ERROR_SERVICE_SPECIFIC_ERROR` and code 2, and the node log names the
    key and what is wrong with it ("`S-1-5-32-545` may write it"; "it does
    not exist") and what its DACL must be.
- **Stopping a service that is still starting** (RT-W14 D1). With the
  store marked unclosed and its open repairing a 15 GB file (start
  pending, checkpoint 5), `sc stop` returns at once and the service reads
  `STOPPED` with exit 0, the process gone, the service manager's log
  showing the stop and no failure; `shekyl-cli service daemon remove` in
  the same state succeeds in 0.1 s. The same removal on a daemon that
  takes no stop while starting (that head's cli on the previous head's
  daemon, run at `7c45ae1092`) ends its process, says so, and the service,
  marked for deletion first, does not restart.

**Item 7 (2026-12-14, at `d06ac99c0e`, RT-W14 step 3).** The side-by-side
refusal, the watch and the clients' precedence, on a Windows host of the
estate and on a Linux build host, each on a real regtest service made from
the release-profile build of that head. On Windows the service is the one
`shekyl-cli service daemon install` makes; on Linux it is a transient
systemd unit running as a system account `shekyl`, with `/var/lib/shekyl`
and `/run/shekyl`. Each run-as-me node is the host's login, offline on
Linux, with Tor managed on Windows. Every refusal below ends its line with
its code; on Linux each exits 2 (the Windows script did not keep the exit
codes).

- **Windows, the watch.** A run-as-me node was serving when the install
  began. It stood down 8.8 s later, saying "a service node for regtest is
  now starting on this computer; shutting down": the watch read
  `START_PENDING`. The install finished and the service reached
  `RUNNING`.
- **Windows, the refusal and the clients.** `sc sdshow` reads
  `(A;;LC;;;AU)`: every signed-in account may query the service's state.
  A run-as-me start beside the running service is refused with
  `config.service.present` ("running"). The same holds for three other
  tokens:
  - a basic-trust token of the login, with Administrators deny-only, at
    High integrity;
  - a temporary standard account through a batch logon, at Medium;
  - that account through an interactive logon (type 2, `INTERACTIVE` in
    its token, not an administrator).

  For the first two, `sc query` reads `RUNNING`, `sc sdshow` is denied,
  and their own node is refused as above. Their `shekyl-cli daemon status`
  reached the service's channel: it answered for the login, and for the
  standard account it stopped at "no key", that account not being
  enrolled. The interactive token queried the state alone, and read
  `RUNNING`.
- **Windows, stop, start and removal.** The service stopped in 1.6 s, and
  `daemon status` then said "No Shekyl node is running". A run-as-me node
  started; ended by force, its owner record stayed, and `daemon status`
  read it as "not running (it stopped unexpectedly)". Right after
  `sc start` (`START_PENDING`), `daemon status` said "runs as a service
  and is starting. Try again shortly", not the stale owner record. Once
  `RUNNING` (1.6 s), it reached the service. `shekyl-cli service daemon
  remove --data` removed the service, its registry key and its data
  directory, and a run-as-me node started again.
- **Windows, a record from another sign-in session.** At the run's start,
  with nothing running, `daemon status` said "Your Shekyl node is running
  in another sign-in session". A node the previous run ended by force had
  left an owner record naming that run's session, and the client decides
  this from the record before any dial (§4.5). A run-as-me node then
  started and replaced the record.
- **Linux, the watch, the refusal and the clients.** The presence socket
  `/run/shekyl/shekyl-<hash>.presence` is `srw-rw-rw-`, owned by
  `shekyl`. A run-as-me node stood down 4 s after the service started,
  saying "a service node for regtest is now running on this computer;
  shutting down". A run-as-me start beside the service was refused with
  `config.service.present` ("running"). So was another user's start; the
  script cut that line before its code. `daemon status`, for the login and
  for the other user, reached the service's channel and stopped at "no
  key".
- **Linux, stop and start.** At the stop, `/run/shekyl` went. The client
  sampled through the stop read the service's channel and then "connection
  refused". The regtest stop was faster than the samples, so "stopping" was
  not seen; the tests pin it. With a stale owner socket, `daemon status`
  run the moment `systemctl start` returned read the owner leg ("stopped
  unexpectedly"). The service had not yet bound its presence socket, and
  before that bind it is absent. A moment later the record and the socket
  were there.
- **Linux, a service ended from outside.** With systemd's
  `RuntimeDirectoryPreserve=no`, a killed service leaves nothing in
  `/run/shekyl`. With the directory kept, it leaves its record and its
  presence socket. A run-as-me node started over them: a refused connect
  is absent.
- **Linux, each outcome the ruling names (2026-12-14, §7.1).** A stand-in
  at the presence place, running as the service's account:
  - with its queue full, a start is refused with
    `config.service.presence.queue-full`, and `daemon status` says
    "whether it is serving cannot be told now: … has a full queue of
    connections waiting";
  - silent, `config.service.presence.no-state` ("said no state within
    1 s");
  - answering byte 9, `config.service.presence.state` ("says state 9,
    which this build does not know");
  - with `/run/shekyl` at `0700`, `config.service.presence.denied`
    ("Permission denied (os error 13)"), and `daemon status` says
    "could not be checked: access was denied";
  - a root-owned socket at the place: `config.service.presence.owner`
    ("belongs to uid 0, not the service's account").

  A run-as-me node already serving beside a full queue kept serving for
  20 s, four watch periods, and logged `presence.queue-full` once: "…
  cannot be confirmed now: …; this node keeps running".
- **The tests on the host.** On Linux, `shekyl-daemon`'s `side_by_side`
  integration tests passed 6 of 6 as the login, and
  `a_service_binds_its_presence_and_removes_it_after_its_record` passed as
  root. On Windows, the rendezvous, options, RPC transport, daemon,
  daemon-rpc and cli tests passed, and so did the service-install tests
  except one, which failed once. That test checked at once that
  an undone install's service was gone, and the service manager's
  deletion lags. The test now asks again until the service is gone.
- **Again at `05de252b56`** (with #1830 and the review commit), on the
  Windows host: the same results. The run-as-me node stood down 13.2 s
  after the install began; the refusal, the four tokens, the stop, the
  "is starting" status and the removal read as above. With no leftover
  record, status with nothing running said "No Shekyl node is running".
  The touched crates' tests passed, and the service-install tests passed
  three times.
- **After.** Both hosts were left with no service, no data and the
  Windows testnet node untouched. The temporary Windows account is
  deleted; its profile's registry hive was still held by the system at
  the end, so its profile directory goes at the host's next restart.

**The label re-run on the rendezvous subdirectory (2026-11-12, at
`acd3114d4`; Rick's ruling of that day).** Run by the Windows agent on the
maintainer's Windows 11 laptop (23H2, 22631), not an estate host, through
`shekyl-win-sec`'s probe `rendezvous_probe_leaves_its_objects`:

- The data home `Shekyl`, its `rendezvous` subdirectory and a rendezvous
  file each read back label policy 3 (no-write-up and no-read-up). `icacls`
  shows the owner's full-control ACE alone on each, none inherited, and the
  labels `(OI)(CI)(NW,NR)` on the data home and `(NW,NR)` on the
  subdirectory and the file.
- From a Medium prompt, listing both directories, reading the file,
  appending to it and creating a file in the subdirectory all succeed.
- From a Low prompt (`whoami` showing Low Mandatory Level), reading,
  appending and creating are each refused with "Access is denied". Listing
  either directory is refused too: cmd prints "File Not Found", and a Low
  PowerShell's `Directory.GetFileSystemEntries` on each gets
  `UnauthorizedAccessException` (0x80070005). A Low process can still
  `cd` into the data home (the label does not stop traversal), and cannot
  `cd` into the subdirectory. Nothing written at Low reached the
  subdirectory.
- The check refuses a directory made with the default descriptor, and
  stops refusing it when the check is removed (the red edit, run).

### 9.2 The timing constants

Each bound on a session, a connection or a call has one owner, and every
other crate takes it from there. A constant the floor device's work time
sets is measured there ([`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc));
each other row says why the device does not enter it.

| Constant | Value | Owner | What settles it |
|---|---|---|---|
| `MESSAGE1_DEADLINE` | 4 s | `shekyl-rpc-channel` (`deadline`) | Measured: RT-P9, twice the onion leg's 99th percentile to message 1 (1,803.4 ms), rounded up. It is also the plaintext listeners' header read, the tunnel's request-body read, and the stall of a record already started on a channel session: the record stream does not depend on the handshake (RT-O19), so each caller hands it this bound |
| `HANDSHAKE_DEADLINE` | 11 s | `shekyl-rpc-channel` (`deadline`) | Measured: RT-P9, twice the onion leg's 99th percentile to the first record (5,231.9 ms), rounded up |
| `WRITE_STALL` | 4 s | `shekyl-rpc-stream` | No device measurement: it runs only while the transport takes no bytes, and a byte taken starts it again, so it times the peer and the path, never the node's work |
| `RECORD_IDLE` | 1 h | `shekyl-rpc-stream` | No device measurement: an idle session does no work. It also bounds a client's wait for an answer, counted from the last record received, so the longest call's own bound, `SHARD_SHOW_WAIT`, stays below it; a call sent on a session already quiet has less (§6.3). What an idle session holds is a place, which `SESSIONS_PER_CLIENT` and `rpc-connections-max` bound |
| `EXTRA_SESSION_IDLE` | 30 s | `shekyl-rpc-transport` (`channel`) | An Assumption; RT-P10's churn series passed on it on 2026-12-24 (§8, §13) |
| `KEEPALIVE_IDLE`, `KEEPALIVE_INTERVAL`, `KEEPALIVE_PROBES`, and `DEAD_PATH` from them | 60 s, 10 s, 3; 90 s | `shekyl-rpc-transport` (`channel`) | No device measurement: the kernel answers a probe whatever the node is doing, and a peer that answers keeps its session however long its own answer takes. The lengths decide only how soon a dead path's place is given back. The plaintext HTTP client takes `KEEPALIVE_IDLE` as its keepalive idle |
| `POOLED_CONNECTION_IDLE` | 60 s | `shekyl-rpc-transport` (HTTP client) | No device measurement: an idle pooled connection does no work, and a node's plaintext listeners close each connection once they have answered, so against a node the pool holds none |
| `CALL_WITHIN` | 30 s | `shekyl-rpc-transport` (`local`) | Bounded calls are settled: their longest work on the floor device is one hash, 1.46 s wall at the 99th percentile (RT-W10, [`rt_w10_request_cost_20261102.md`](../benchmarks/rt_w10_request_cost_20261102.md)), and their handshake ends inside `HANDSHAKE_DEADLINE`. The owner's and the console's calls are not bounded, and none is timed on the floor device: a floor run of the slowest of them settles this row |
| `DEAD_CONNECTION_BOUND` | 60 s | a test (`shekyl-rpc-transport`, `channel::session`) | No measurement: the test asserts that a request ends with its connection, and this ceiling only decides how long a failing run waits |

## 10. Open items

Every item is ruled; RT-O38 is the last in this section. What message 4 carries is RT-O30 (§6.2),
ruled 2026-10-25 with the rest of the RT-W10 pre-flight's questions.

- **RT-O30…RT-O36 — the RT-W10 pre-flight's questions. RULED 2026-10-25**
  ([`RPC_CHANNEL_RT_W10_PREFLIGHT.md`](RPC_CHANNEL_RT_W10_PREFLIGHT.md) §4).
  Message 4 carries the ceiling; the payloads are 16 fixed bytes; a
  connection's grant is stamped on each request, from one route-to-grant
  table checked exactly once by a test; plaintext loopback keeps its
  method set until RT-W12, the console moving to the socket in RT-W10; the
  key and the enrollments live in the data home; the service-mode pieces go
  with RT-W14; the armed switch is network-restricted, not
  network-selected (§6.1).

`RT-O23…RT-O27` were ruled 2026-10-14 and are recorded in §6.4.

- **A finding against WP-D8, owned where WP-D8 lives.** The same
  `create_owner_only_file` writes the **exported seed file** with no
  mandatory label, and the measurement behind §7.1's label rule says a
  same-user low-integrity process can read a file with that descriptor.
  The wallet pipe already refuses such a caller, so it is inside that
  round's threat model. This round does not rule on it. It is recorded in
  the owning text — [`WINDOWS_WALLET_SUPPORT.md`](WINDOWS_WALLET_SUPPORT.md)
  WP-D8, reopened 2026-10-09 with the measurement and the proposed fix —
  and carried in `FOLLOWUPS.md` under that document.
- **RT-O6 — length concealment. RE-RULED 2026-10-18 on RT-P5's evidence
  (§4.4):** response records in three classes, 512, 16,384 and 65,535
  (RT-P5's `K` = 3 boundaries rounded up to powers of two, capped at the
  maximum record); a submission padded to the largest possible transaction;
  a submission's timing stays visible, mitigated by a same-host wallet or
  an onion endpoint, with submission slots the designed answer for its
  rule-21 reopen. **RULED 2026-10-09:** in scope, as bucketed
  padding in the record layer. **RE-RULED 2026-10-12 (PR #1034):** the
  shared piece is `Direction`, not one framer with a mode. `ClassedRecord`
  is the channel's framer; `FixedWindow` is the P2P end state and is not
  built in RT-W9. Class sizes from RT-P5; timing stays visible,
  cover traffic out of scope with a rule-21 reopen. Recorded in §4.4.
- **RT-O7 — the pattern and its vectors. RULED 2026-10-09:** the pattern
  is clatter's `hybridXK` in its canonical token order, and the claim rests
  on three anchors — the community XK vectors, byte equality with clatter
  under shared seeded randomness, and the ProVerif model. The test-only
  second implementation proposed earlier is withdrawn; clatter replaces it,
  test-only, with a gate asserting it is in no production dependency graph.
  Recorded in §4.1. Implementation hazards already known and unchanged: the
  `fips203` `DummyRng` issue pinned around in
  `shekyl-crypto-pq/Cargo.toml:55-58`; RT-P4.
- **RT-O8 — the `https://` arm of the daemon client. RULED 2026-10-09:
  deleted, in RT-W12.** No supported posture uses TLS to a daemon; its only
  use was R0's reverse-proxy remote story, which the channel replaces.
  Deleting it before the channel client exists would strand that path, so
  the deletion lands with RT-W12 and not before. It removes `hyper-rustls`
  and native-roots loading from the wallet's dependency graph
  ([`http_client.rs:240-266`](../../rust/shekyl-rpc-transport/src/http_client.rs)).
- **RT-O10 — the rendezvous name. RULED 2026-10-09: a hash of network and
  instance, on every platform.** It began as the Unix socket path: the
  readable layout fit Linux and exceeded the macOS limit even for the
  default instance. The ruling is wider than the problem that raised it.
  The Unix socket and the Windows rendezvous file are both named
  `shekyl-<name>`, with `<name>` from one function under
  `shekyl/rpc-rendezvous-name-v1` and one known-answer test, and so is the
  service-mode rendezvous in the service's data home. An instance name
  reaches no path anywhere (58 of 108 bytes on Linux, 86 of 104 on macOS);
  §7.1 states that as an invariant, and the Windows device-name
  reservation it made unnecessary is struck. The daemon's start-up log and `shekyld status` print the same
  network, instance and path line. The hash is 12 bytes, 24 hex characters. The
  macOS base length is still unmeasured; the margin is 18 bytes. Recorded
  in §7.1.

- **RT-O9 — the grant table. RULED** in four parts on 2026-10-08
  (`RT-O9.1`…`RT-O9.4`: `enroll` its own grant; test levers in no grant;
  anonymity data host-only; cost a separate resource policy) and whole on
  2026-10-09: the assignment of §6.1, its presets, the changes from today's
  gate, the revocation bound (§5) and the arming switch for the test
  levers. Recorded in §5, §6.1 and §6.3. Two things it leaves are work,
  not questions, and each has an owner:
  - **RT-W12** shows that the wallet engine pages its requests within
    §6.3's batch caps. Today those caps bind only the restricted listener,
    so the engine has not met them on its usual connection; a remote wallet
    on the channel will.
  - **The incident's consumer** is enrolled for `peers` to keep its
    seed-node count, or drops the count. That is its operator's choice at
    enrollment, which is what the grant model is for.

- **RT-O11…RT-O15 — the RT-W8 pre-flight's questions. RULED 2026-10-09**
  ([`RPC_CHANNEL_RT_W8_PREFLIGHT.md`](RPC_CHANNEL_RT_W8_PREFLIGHT.md) §4).
  **RT-O11:** RT-W8 pins vectors from clatter and RT-W9 compares our
  handshake against them (§4.1). **RT-O12:** clatter 2.3.0 from crates.io,
  test-only, in one `publish = false` cross-check crate behind a
  production-graph gate (§4.1). **RT-O13:** the channel crate,
  `shekyl-rpc-channel`, is created in RT-W8 holding the three constants and
  the two naming functions; RT-W9 adds the handshake. **RT-O14:** the byte
  encodings of the prologue, the rendezvous name and the static fingerprint
  (§4.4, §5, §7.1). **RT-O15:** the ProVerif model lives in the channel
  crate with a runner and a CI job that fails if a property fails or a
  deliberately broken variant passes.
- **RT-O16…RT-O22 — the RT-W9 pre-flight's questions. RULED 2026-10-11;
  RT-O16, RT-O18, RT-O20 and the sequencing of RT-O21 RE-RULED 2026-10-12
  (PR #1034).**
  ([`RPC_CHANNEL_RT_W9_PREFLIGHT.md`](../completed/RPC_CHANNEL_RT_W9_PREFLIGHT.md) §4).
  The re-rulings are what is built. **RT-O16 — SUPERSEDED, the
  test-support feature:** the pinned vector assertions stay in
  `pinned_messages_mix_steps_and_rekey` (`noise.rs`); the key-schedule
  assertions moved with `Direction` and stay `#[cfg(test)]` inside
  `shekyl-noise`. No feature exports a traffic key. **RT-O17:**
  `SymmetricState` is in `shekyl-noise` and takes the protocol name as a
  parameter. The crate also holds `Direction`. A handshake ends in
  `SymmetricState::into_directions`. It does not hold the interim framer. **RT-O18 — SUPERSEDED, the test-support entry:** the
  comparison is an in-crate test with a private constructor; one generator
  source is compiled into that test and into the cross-check crate;
  production construction takes no generator; clatter stays in the
  cross-check crate alone. **RT-O19:** the handshake lives in
  `shekyl-rpc-channel`; the stream adapter is `shekyl-rpc-stream`.
  **RT-O20 — RE-RULED:** `ClassedRecord` carries one masked `ClassId` byte
  on every table, specified in §4.4; `FixedWindow` is a separate type and
  is not built here; rekey stays at `REKEY_NONCES` until the P2P round
  decides for both. **RT-O21:** HTTP message sizes per method are measured
  before the adapter exists; record boundaries are observed from
  `ClassedRecord` under the registered flush policy; a generated wallet
  syncs a generated regtest chain of full-size transactions. The classes
  ship from that trace and are derived again when a mainnet RPC trace is
  registered in the measurement ledger. **RT-O22:** the RT-P4 standing
  check also attests the release build's codegen settings. Two registry
  rows, one reason, for the two protocol-name literals.
- **RT-O28 and RT-O29 — RT-W9 step 5's questions. RULED 2026-10-20**
  ([`RPC_CHANNEL_RT_W9_PREFLIGHT.md`](../completed/RPC_CHANNEL_RT_W9_PREFLIGHT.md)
  §4a). **RT-O28:** a submission is padded by the adapter, at the client's
  request, to a fixed count of largest-class records, padding sealed
  before the payload. **RT-O29:** one class table in both directions.
  Recorded in §4.4.
- **RT-W9's close-out — RULED 2026-10-22.** The busy back-off waits are
  confirmed, each drawn uniformly from `[b/2, b]` from the OS random
  source (§4.3). The registry gate gains a call-site pin for mechanism 7,
  so an unregistered label fails it. RT-O22's codegen standing check
  reads every flag source (`rust/rust-toolchain.toml`, the lock-file
  closure of the ML-KEM crate, `[profile.release]`, `rust/xtask/matrix.toml`,
  the gitian descriptors and `rust/.cargo/config.toml`) and fails on any
  key or flag it does not recognise; an unrecognised key is not also a
  re-run. Its attestation file is seeded with the flags exactly as
  attested, a rustflags target with no run is named there, and RT-P4 is
  re-run on the Windows laptop with the shipped flags. **Ruled
  2026-10-25:** the time-bound message 1 is not built; it is out of scope
  (§12).

### RT-O38 — RULED 2026-12-21: the node's progress record

**The question.** How does a caller waiting for an answer know that its
node is still there?

**What happens today.** It does not know. The node sends nothing between a
request and its answer, so a node that is working and a node that has died
look the same until a timer ends the wait. On a direct connection the
keepalive finds a dead path in 90 seconds (`DEAD_PATH`). Through Tor the
keepalive reaches only the local proxy. What is left is the record idle,
one hour, which therefore does two jobs: it gives back the place of a
session nobody uses, and it ends a wait for an answer that never comes
(§6.3). The longest call, `shard_show`, is sized to fit under it.

**The constraints** (Rick, 2026-12-20). They are fixed. The design below
was proposed inside them and is ruled as proposed (Rick, 2026-12-21).

1. The record is part of the channel. The node's call dispatcher sends it
   during any call still running. No method sends one or knows of it.
2. Every call keeps its own time limit. A progress record proves that the
   node is alive. It does not prove that the call is getting anywhere.
3. It is end to end, so a dead node is noticed over Tor too.
4. Records are a fixed size.
5. Hanging up still cancels the call, and the node keeps nothing.

Once records exist, the idle's only job is to give back a session nobody
uses.

**Scope** (Rick, 2026-12-21). The RPC channel joins the operator to their
own node and is not a connector under `WIRE_SIZE_SYSTEM.md` `WSZ-0`.
Shaped cover and the link layer do not apply to it, and §4.4's cover out
of scope stands.

**The design.**

1. **Who sends, and when.** The node's side of a channel session sends a
   progress record every `PROGRESS_INTERVAL` from the request's last
   record until it seals the first record of the answer. It sends none
   inside an answer and none on a session with no call running. The
   sender is the layer that already watches the connection while a call
   runs (the channel's one-message wrapper,
   `rust/shekyl-rpc-channel-http/src/message.rs`), below HTTP, so every
   method is covered and none can forget.
   Sealing a record tells the stream's inbound cursor that the caller's
   message has ended (`Frame::sent`), which is already so while a call
   runs.
2. **What the client does with one.** The record stream consumes it below
   HTTP: it yields no bytes and starts the limit on silence again (item
   3). It does not begin the answer: the stream knows that an answer is
   owed from its question's last record until the answer's first, and only
   the answer's first record ends that. Otherwise the limit on silence
   would stop after the first progress record. A progress record at any
   other place (inside an answer, or with no question asked) is refused
   like any record out of place, and the session ends.
3. **How a dead node is noticed.** A client that has asked, on a session
   whose node sends progress records, ends the session when no record of
   any kind has arrived for `PROGRESS_MISSED`. This is a limit on silence
   while an answer is owed. It is not the exemption withdrawn on
   2026-12-20: that took the limit away, and this one is shorter than the
   idle it replaces for a wait. The limit starts when the client hands the
   question's last record to its transport, and the node's first interval
   starts only when the whole question has arrived, so the upload comes
   out of the first `PROGRESS_MISSED`. So the first silence is the
   longest: what is left of the upload, then one `PROGRESS_INTERVAL`, then
   the first progress record's own trip. A submission is four
   largest-class records, about 262 KB. An ordinary request has no cap of
   the channel's own: the channel's router takes a body up to
   `DEFAULT_BODY_LIMIT`, 10 MiB. The inventory of item 4 also names the
   largest request each client sends.
4. **Every call's own limit** (constraint 2). With records arriving, the
   idle no longer ends a wait, so a call with no limit of its own would
   wait for as long as its node lives. The build therefore starts with an
   inventory: every way a client sends a request on a channel names a
   limit, and a test fails when one does not. Read at `dev` `721140bf1d`
   with #1935's change, which puts the idle back on a wait:
   - `Pool::post` takes the caller's limit (`within`) and holds to it;
   - the kept session's first request is bounded by `HANDSHAKE_DEADLINE`;
   - `Pool::send`, which the tunnel forwards a consumer's request with,
     takes no limit. Its wait ends when the consumer hangs up, when the
     transport ends, or at the idle. For a consumer that stays, the idle
     is the only one of the three. It needs a limit of its own.
5. **Hanging up** (constraint 5) is unchanged. The client still sends
   nothing while it waits, so the node's watch for the caller's end (§6.3)
   reads what it reads today. A progress record carries no state and the
   node keeps none for it.
6. **A stalled write.** A progress record is written under `WRITE_STALL`
   like any record, so a path that takes no bytes for 4 seconds fails the
   write. What follows is the call's mark in the method table (§6.3):
   - a call that **ends** with its caller is dropped, and its session
     closes. Today such a call learns of the dead path only when it
     answers;
   - a call that **finishes** is not dropped (ruled 2026-12-19). The
     sender keeps the failed write from HTTP until the call is done, and
     the connection, its session and its place stay counted until then.
     The wrapper does not read the stream during such a call, so the
     sender has a timer of its own there.

   The build names a test for the second case: a call marked `Finishes`
   whose progress write stalls still completes, and its session is counted
   until it has.

**The interval** (ruled). `PROGRESS_INTERVAL` is 30 seconds and
`PROGRESS_MISSED` 90 seconds, both Assumptions. RT-P11 ran on 2026-12-23,
before the slice landed, and missed its registered gate: two of the
sixteen samples of its gaps arm lost their Tor circuits, so by its own
lines nothing is derived from it. The maintainer accepted the run and kept
`PROGRESS_MISSED` at 90 seconds without a third attempt (Rick,
2026-12-23). On the answered samples the longest silence was 47.7
seconds, the first silence of a submission; the longest later gap was 33.0
seconds. The rule at the end of this item would have given 78 seconds, so
90 seconds is the ruling and not the rule's output. A later probe takes
enough samples in each arm that a few lost circuits cannot void it (Rick,
2026-12-23).

- 30 seconds is the limit a call has when its caller names none
  (`CALL_WITHIN`). A call that ends inside it never sends a record, so
  only the long calls do.
- 90 seconds is three intervals, and the same length as `DEAD_PATH`. A
  dead node is then noticed through Tor as soon as a dead path is noticed
  without it.
- The cost is one 529-byte record each 30 seconds for each running call: a
  `shard_show` that runs its whole 58 minutes sends 116 of them, about 61
  KB, beside an answer of about 4 MB.
- What is not known: how long a live onion leg can deliver nothing. RT-P9
  timed a handshake's round trips, not a quiet stream's gaps. If gaps over
  90 seconds occur on a healthy leg, `PROGRESS_MISSED` cuts live calls.
  **RT-P11** (registered here, run 2026-12-23): on an onion leg to the floor
  device, the gaps between records sent every `PROGRESS_INTERVAL` for
  several hours, from several client hosts, and the node's CPU for
  sending them; and the whole first silence, from the request's last
  record handed to the transport to the first progress record's arrival,
  for a submission and for the largest ordinary request a client sends.
  `PROGRESS_MISSED` is the longer of the longest first silence and the
  longest later gap, plus one `PROGRESS_INTERVAL` as margin. The margin is
  fixed here, before the run.

**The version** (ruled): a clean break to `shekyl/rpc-channel-v2`, with no
mixed-version operation. An old client refuses a record it does not know,
and that ends its session. An old node sends none, and a client that
expected them would end every long call. So each side has to say what it
does, before the first request.

- *Ruled:* the prologue becomes `shekyl/rpc-channel-v2`, and every
  session of that version reads and sends progress records. A peer of the
  other version then fails at message 1, which §4.5 already has a row
  for: the client is told to check its bundle, the network and the
  channel version, the three causes it cannot tell apart. A node and the
  wallets that reach it update together.
  The cost is a new registered string and the handshake's known answers
  made again.
- *Not taken: a new version of the 16-byte payload alone* (messages 3
  and 4, RT-O30, RT-O31). A node refuses a payload version it does not
  read by closing after message 3, and a client reads that close as "the
  node has not enrolled this client" (§4.5). The person would be sent to
  enroll a key that is enrolled.
- *Refused: the two versions working together.* The payload's version 2
  would carry one byte that says "progress records", with both payload
  versions read, and records flowing only when both sides said so. That
  keeps two behaviours alive in every client and node until version 1 is
  dropped.
- *How the record is told from the others* is part of this question,
  because the three classes leave no free small record: occupancy 0 in the
  smallest class is the close record, occupancy 0 in the largest is a
  submission's padding, and occupancy 0 in the middle class is refused
  (§4.4; the stream's `frame.rs`). The candidates:

  | Encoding | Size on the wire | Cost |
  |---|---:|---|
  | A reserved occupancy value in the smallest class. The occupancy field is 16 bits and no class holds more than 65,533 bytes, so two values are unused | 529 bytes, the close record's size | A third outcome of opening a record in `shekyl-noise`, beside data and refusal, and new known answers |
  | Occupancy 0 in the middle class | 16,401 bytes | No change to `shekyl-noise`; 31 times the bytes, 1.9 MB for a whole `shard_show` |
  | A fourth class | Its own | Every class index a peer holds moves, or the table stops being ordered by size (RT-O20) |

  Ruled: the first. The record is the reserved occupancy value in the
  smallest class, 529 bytes. The value is 65,535 (`u16::MAX`), the one
  the slice takes of the two the ruling leaves; the bytes after the
  occupancy are zero, checked as any record's pad is. 65,534 stays
  refused in every class, and so does 65,535 in the two larger classes.
  Three build conditions come with it:
  - new known answers in `shekyl-noise`;
  - a test that the P2P framer, which shares its direction types, refuses
    the value;
  - a test that a progress record out of place ends the session.

**The attempt number** (ruled): none. A record carries nothing.

- A number that a method supplies breaks constraint 1, and a caller would
  read it as progress, which constraint 2 says a record is not.
- What a person wants to see, such as "second holder, first try", is the
  method's to say. It belongs in the method's own reply or in a read made
  beside the call, as `shard_fetch`'s failure already lists its attempts.
- If a count is wanted on the record itself, the form that keeps
  constraint 1 is a number the dispatcher owns: how many records this call
  has sent. It tells the caller how long the node has been working and
  nothing more.

**What it costs beyond bytes.**

- *A path observer* sees a 529-byte record each 30 seconds for as long as
  a call runs. It already sees the session's silence and then the answer's
  size and time, so it learns that a long call is running sooner, and
  nothing about which. Cover traffic stays out of scope (§4.4).
- *The floor device* seals one record each interval for each running
  call. RT-P11 reads the node's CPU for it.

**Considered.**

- *Start the idle again when a question is sent.* Refused (Rick,
  2026-12-20): it moves a timer so that the longest call fits, and the
  wait stays silent.
- *Two calls, start and collect.* No call would be long. The node would
  hold the shard between them, against constraint 5, and the hang-up that
  ends a fetch today would have no connection to arrive on. Not proposed.
- *A keepalive both ways.* A client's record while it waits is what the
  node's hang-up watch reads as the next request (§6.3). Not proposed: the
  node already learns of a dead client from the path's end.

**The slice** (Rick, 2026-12-21) is `RT-W16` (§13). Its order is part of
the ruling: it starts with the inventory of item 4 and that inventory's
failing test, and gives `Pool::send` a limit of its own, before any
progress record is sent.

**Built** (`RT-W16`). The record is `shekyl-noise`'s
(`ClassedSealer::seal_progress`, `rust/shekyl-noise/src/classed.rs`). The
node's sender is the one-message wrapper
(`rust/shekyl-rpc-channel-http/src/message.rs`), which reads the running
call's limit from the call watch. The client's reading, its limit on
silence and both constants are the record stream's
(`RecordStream::expect_progress`, `rust/shekyl-rpc-stream/src/lib.rs`),
and every session is told to expect records where the handshake ends
(`rust/shekyl-rpc-transport/src/channel/handshake.rs`).

Two things the build settled inside the ruling:

- *What the caller is told.* A session that its own client ended at
  `PROGRESS_MISSED` is not "the node closed the connection". It is a
  fault of its own, `ChannelFault::Silent`: "The node sent nothing while
  the call waited for its answer, and the wallet ended the connection. The
  node may have stopped, or the connection to it may have failed. Check
  its status before repeating a submission." The wallet's code is
  `-29230 CHANNEL_SILENT`, and the tunnel answers 504 as it does for a
  call's own limit. The pool does not dial to look for a revocation after
  it, since the node closed nothing.
- *hyper's flush.* hyper flushes its connection on every turn of its
  loop. While a call runs the wrapper answers that flush itself, so a
  progress record whose write has failed is not reported to hyper there:
  it would drop a call that finishes (item 6).

---

## 11. What this round supersedes

Two kinds of thing, removed at two different times. A design that has been
re-ruled is deleted from the design corpus with the ruling. A description
of code stays true until the code changes, so it leaves with the slice that
changes the code.

### 11.1 Swept from the design corpus with the ratification (2026-10-09)

Deleted, not annotated: the history is in git, and §12 carries the
one-line reason for each rejection.

- `RPC_TRANSPORT_POSTURE.md`: RT-4's mechanism and its PSK / pinned-cert
  table; the TLS-specific wording of RT-5 and RT-6, whose requirements — no
  early data, no downgrade — carry to the channel; RT-1's scope, narrowed to
  plaintext listeners (RT-14); RT-9's restricted-listener half; §1.1's
  third transport; and the RT-W4 and RT-W6 slice rows, now marked
  superseded so that nobody reads them as open work. R0's premise, threat
  model and landed slices are untouched.
- `IMPLEMENTATION_INDEX.md`: the `RT-` row says ruled.

*Removed since, by its slice:* `shekyl-rt-p2-spike`, the pinned-mutual-TLS
probe crate R0 marked disposable — deleted in RT-W8.
`shekyl-engine-core/src/engine/stake_engine/serving/daemon_tip.rs` no longer
reads `get_info.restricted`; the peer check reads `has_peers`
(`shekyl-engine-core/src/engine/stake_engine/serving/daemon_tip.rs:280`,
RK-5c commit 7, 2026-10-10). No code reads `restricted` (RT-W13).

### 11.2 Still true today; removed by the slice that changes the code

Nothing is listed. RT-W14 removed the last row, the Windows guidance that
pointed operators at Task Scheduler.

RT-W13, after RT-W12 (2026-12-11): no reader of a flag or field RT-W12 or
the one-latch pair deleted remains. After RT-W14 (2026-12-18): none of
what RT-W14's merges deleted either, in core or the GUI wallet; the run
and its command are in the
[RT-W14 pre-flight](RPC_CHANNEL_RT_W14_PREFLIGHT.md#51-the-record-2026-12-18).

---

## 12. Rejected alternatives

- **Pinned mutual TLS (R0 RT-4).** Cannot carry a hybrid identity without
  composite-certificate plumbing (RT-10, RT-11). Its interop advantage is
  delivered by RT-12 instead.
- **Probing the network, or an operator-declared "trusted link".** The
  daemon is not the operator's network manager; the moment it certifies a
  configuration it owns every configuration (decision authority,
  2026-10-08).
- **KN, KK, IK.** §4.2.
- **Our own token order for the hybrid pattern** (`-> e, e1, es, skem`, in
  this round's first draft). It put `skem` after the public keys, against
  PQNoise's ordering rule, and it was a composition nobody else
  implements. The canonical `hybridXK` order is adopted (§4.1, RT-O7).
- **A test-only second implementation as the differential.** Two
  implementations by one team share one team's reading of the pattern;
  clatter is independent (§4.1).
- **clatter, or any Noise library, as a production dependency.** Read, not
  depended on (PW-7a's posture for `snow`); test-only, with a gate.
- **Leaving record sizes visible**, and **cover traffic** to hide timing.
  The first leaks when a wallet sends; the second is out of scope with a
  named reopen (§4.4, RT-O6).
- **A time-bound message 1 — REJECTED 2026-10-25.** A coarse epoch under
  mac1, a store of every mac1 in the accepted span that never evicts and
  answers busy when full, and a mac1-keyed clock reply. It defends only
  against a path observer replaying captured message 1s to deny service
  on a leg §1 does not recommend (§4.3). The project ships a channel whose
  residual is absent in the postures §1 names, and does not design against
  an operator's choice to run outside them: building for every such choice
  adds complexity that weakens the design for everyone. Out of scope, not
  deferred. **Reopen (rule 21):** a posture §1 recommends no longer
  conceals the handshake bytes from a path observer. The decision authority
  re-rules in this section; no symbol is minted until then.
- **Classical static authentication with hybrid forward secrecy only.**
  RT-11.
- **Refusing wildcard binds on the channel listener.** A judgment of the
  operator's diligence, with real deployment costs (RT-14).
- **Plaintext loopback TCP as the local admin surface.** Admin for every
  local user (RT-15).
- **The channel for every local caller, same user included.** Gives the
  default GUI-bundled install a key to provision and a key file to steal,
  for no gain over OS identity (RT-15).
- **A fallback ladder** — try the local socket or pipe, then the channel,
  then anything else. Silent switches between nodes, and a fallback after a
  failed peer check is a downgrade oracle (RT-15).
- **The Unix socket under the user's persistent state home** (proposed in
  this round's first review pass, withdrawn). It answered the missing and
  removed runtime directory, but every such case is an unattended daemon,
  which RT-16 assigns to service mode. Its costs were real: socket files
  are unreliable on network-mounted home directories and refused outright
  on some, long home paths spend the socket-path budget, and a crashed
  daemon's socket would survive a reboot. The runtime directory stays,
  with a refusal where it is absent (§7.1).
- **Isolating a test run by pointing daemon and client at a temporary
  state home**, instead of a named instance. Windows' folder lookup ignores
  environment variables, so it would need its own override flag anyway — a
  hidden surface where the instance name is a visible one.
- **A readable socket path** — `<base>/shekyl/<network>/<instance>/rpc.sock`.
  It exceeds the macOS path limit even for the default instance (RT-O10).
- **A shortened network component on macOS only.** It fits with five bytes
  to spare against an unmeasured base length, and gives the two Unix
  platforms different layouts for one mechanism.
- **A list of reserved instance names for path safety** (the Windows
  device names). A list guards one known hazard and misses the next; the
  invariant that a name never becomes a filesystem path component or an
  IPC object name removes the hazard class (§7.1). `default` stays reserved for a
  different reason: confusion with the default instance.
- **A predictable per-user pipe name.** Another user can squat it before the
  daemon starts; the random name in a user-only rendezvous removes the name
  to squat (§7.1).
- **A service-run pipe admitting a configured list of users.** A third,
  per-mode mechanism beside the socket/pipe and the channel; service-mode
  callers use the channel (RT-15).
- **Never running the daemon as a service** (the Windows lane's
  recommendation, declined). A daemon that stops at logout stops serving
  the operator's other devices and stops relaying; the service adds a
  deployment step, not a second authentication surface (RT-16).
- **A scheduled task running the daemon as the user after logout** — the
  apparent no-elevation route to surviving logout. Scheduled tasks are
  unreliable on Windows (they fail for opaque reasons and break on
  updates), and the route fails on its own terms: the task runs in a
  different logon session, so it would not recover a logon-session-locked
  pipe either (WP-D6).
- **Running the daemon as SYSTEM or root.** Any parser defect becomes a
  whole-machine compromise (RT-16).
- **Modify, not full control, for a service on its network's folder, and
  a configuration the service cannot write — REJECTED 2026-12-15 (Rick).**
  The Modify ruling was never applied. Both defend against a compromised
  daemon. Code running as the service's account already holds the chain
  store, the node's keys and the enrollment store, all worth more than its
  configuration file, so neither adds a defense worth what it costs the
  design. The threat the folders answer is other accounts: other users,
  and other networks' services. A network's folder answers it, because it
  admits only its own service, Administrators and SYSTEM. So
  `network_dir_sddl` keeps full control for the service, and a Windows
  service's configuration file sits in its network's folder and takes that
  folder's access list (`INPUT_GRAMMAR.md`, the `config-file` row).
  **Reopen (rule 21):** something the service's account must not change is
  to be kept in its network's folder, or the node's keys or stores leave
  the service's account. The decision authority re-rules in this section;
  no symbol is minted until then.
- **An `anonymity` grant** holding the stem tallies and unrelayed pool
  entries, for measurement tooling. A grant can be put in a ceiling and
  used from another machine; no remote job needs this data, and it is what
  Dandelion++ hides. It is host-only, not a grant (RT-O9.3, §6.1).
- **Enrollment inside `node`.** A `node` holder could enroll itself an
  `admin` key and step around every other boundary (RT-O9.1).
- **Encoding cost as authority** — keeping `get_coinbase_tx_sum` and
  `calc_pow` admin-only because they are expensive (RT-O9.4, §6.3).
- **A reload signal or editable file for the enrolled set.** A revocation
  that waits for a reload is a revocation that can be forgotten (§5).
- **The node writing its own Event Log entries — REJECTED 2026-12-15
  (Rick).** A Windows service that stops names its reason in its log
  file. Event Viewer has only the service manager's 7024, which carries
  the node's code with bit 29 set, so Windows shows the number
  (`%%536870914` for a refusal) instead of a system message that happens
  to share it. The number maps back to the node's exit status. Writing
  the refusal into the Event Log would need a registered event source and
  a message resource in the binary. **Reopen (rule 21):** operators report
  that the log file isn't enough.
- **`shekyl-wallet-rpc` served over the channel — REJECTED 2026-12-24
  (Rick).** Its listeners are local: loopback, a socket in a directory
  of the account's alone, and on Windows the account's pipe (RT-W12 D13).
  Serving it to another machine over the channel needs a responder key
  for the wallet server, an enrollment store and a grant vocabulary of
  its own, and no operator has asked for it. An operator who wants it
  remote forwards the local listener over their own encrypted transport.
  The staking service is another server, with its own channel listener
  and grants (`STAKING_SERVICE.md` STS-Q6), and is not this.
  **Reopen (rule 21):** operators ask for a remote wallet RPC. The
  decision authority re-rules in this section; no symbol is minted until
  then.
- **One account for each network on Linux, FreeBSD and macOS — REJECTED
  2026-12-24 (Rick).** One `shekyl` account runs every network's node
  there, so a compromised testnet daemon can write mainnet's rendezvous
  record and data (RT-W14 D3). Windows has one service, account, folder
  and registry subkey for each network (ruled 2026-12-10). Splitting the
  Unix account means an account, a data home and a unit, `rc.d` script or
  launch daemon for each network in every package, and no packager or
  operator has asked for it. **Reopen (rule 21):** a packager or an
  operator needs the accounts split. The decision authority re-rules in
  this section; no symbol is minted until then.

---

## 13. Slices (ruled; authorized one at a time)

The slices are part of the ruled design. Ruling them does not start them:
each is authorized on its own, by the decision authority, and has its own
rule-126 pre-flight before its first production commit.

**Order (ruled 2026-10-25).** The RT-W9 close-out; RT-W10's pre-flight and
its authorization; RT-W10; RT-W11; then RT-W12, RT-W13 and RT-W14. The
Foundation daemon reaching the website, the problem that started this
round, needs only RT-W10 and RT-W11, so the wallet and engine clients
(RT-W12) come after them, and **RT-W12 follows RT-W11 directly** (RT-O33,
ruled 2026-10-25): until RT-W12 moved the clients to the same-user socket,
the plaintext admin listener on loopback was reachable by any local user,
not only the daemon's owner. RT-W12 deleted that listener.

| Slice | Contents | Depends on | Authorization |
|---|---|---|---|
| RT-W8 | RT-P7 model on the canonical order; the three anchors of §4.1 — community XK vectors, vectors pinned from clatter 2.3.0 under seeded randomness, which RT-W9 compares our handshake against (RT-O11), each observed changing under a named edit; the gate asserting clatter is in no non-dev dependency graph; registry rows, including `shekyl/rpc-rendezvous-name-v1` with its known-answer vector pinned before the naming function is written (rule 30); RT-P4; creates `shekyl-rpc-channel` with the constants and naming functions (RT-O13); deletes `shekyl-rt-p2-spike` (§11.2) | ratification (given 2026-10-09) | **LANDED 2026-10-11** (PR #1020; authorized 2026-10-09). Pre-flight: [`RPC_CHANNEL_RT_W8_PREFLIGHT.md`](RPC_CHANNEL_RT_W8_PREFLIGHT.md) |
| RT-W9 | `shekyl-noise` holds `SymmetricState` and the typed `SendDirection` and `RecvDirection` (pinned handshake vectors untouched; the interim framer stays in `shekyl-p2p-transport`); the `hybridXK` handshake; `ClassedSealer` and `ClassedOpener` and the stream adapter `shekyl-rpc-stream` (RT-P5); padded records in size classes derived from RT-P5 (RT-O6). `FixedWindow` is the P2P end state and is not built here. Two exclusion rows in the domain registry, one shared reason, for the two Noise protocol-name literals — the RPC channel's and the P2P handshake's — which are mixed into a handshake hash and are standard pattern names, not Shekyl domain strings; the header-protection label `shekyl/noise-record-header-v1` is a separate mechanism-7 row, landed with the constant; the handshake's deadlines from RT-P9 (4 s for message 1, 11 s for the whole handshake, `shekyl_rpc_channel::deadline`). From RT-P6's follow-through (§4.3, ruled 2026-10-20): mac1 on message 1 (`shekyl/rpc-mac1-v1`), the handshake budget (a quarter of one core, 103 handshakes a second), the busy reply (`shekyl/rpc-busy-v1`) and the replay window. The client's retry policy (`shekyl_rpc_channel::retry`): one silent retry after a timeout, and a jittered back-off after busy (§4.3). The replay residual on a leg that can read the handshake is the operator's (§4.3, §12). **Standing check, from RT-W9 on (ruled 2026-10-11):** the RT-P4 harness is re-run under the same registered lines whenever the decapsulation closure of the ML-KEM crate or the Rust toolchain changes, and a gate attests the release build's codegen settings from every flag source (RT-O22; §10, 2026-10-22) | RT-W8 | **authorized 2026-10-11, decision-anchored to PR #1034**; pre-flight [`RPC_CHANNEL_RT_W9_PREFLIGHT.md`](../completed/RPC_CHANNEL_RT_W9_PREFLIGHT.md); `RT-O16`…`RT-O22` ruled 2026-10-11, and `RT-O16`, `RT-O18`, `RT-O20` and the sequencing of `RT-O21` re-ruled 2026-10-12; step 1 is built (`SymmetricState`, `Direction`, `into_directions`); step 2 is built in PR #1039: the `hybridXK` handshake in `shekyl-rpc-channel`, ending in `into_directions`, compared with the pinned vectors from `rust/shekyl-rpc-channel/src/pinned_handshake.rs` (RT-O18); step 5a builds `ClassedRecord` in `shekyl-noise` (2026-10-20); step 5b builds `shekyl-rpc-stream` (2026-10-20), to RT-O28 and RT-O29 as ruled in the pre-flight's §4a; mac1, the budget and busy are built in PR #1137 and the deadlines and retry policy in PR #1139 (2026-10-20); the close-out of 2026-10-22 is built in PRs #1156 (the stream), #1159 (the noise crate and handshake), #1163 (these docs) and #1173 (step 6: the two exclusion rows, the mechanism-7 call-site pin and the standing-check gate, which passes with the laptop's shipped build attested by its committed disassembly comparison, RT-P4 staying met, §4.3, §9 RT-P4); the time-bound message 1 is out of scope (ruled 2026-10-25, §12). **LANDED 2026-10-25** |
| RT-W10 | Daemon: same-user socket/pipe and rendezvous, the daemon watching its own rendezvous and shutting down when it goes, the operator-named socket directory, the instance-name rule (§7.1), channel listener, enrollment and revocation, per-connection grants, the host-only class and the armed test-lever switch (§6.1), the resource policy and its floor-device measurement (§6.3); the `restricted` flag deleted from the Rust handlers and the FFI (the restricted listener's C++ flags went on 2026-10-15, in the daemon-configuration cutover); plaintext loopback keeps its method set (RT-O33, ruled 2026-10-25), the console alone moving to the same-user socket: its re-scope to `view` is RT-W12's, with the clients that use it. **The listener logs a connection, counts it against a client and records a last-seen time only from the authenticated client `AuthenticatedSession` yields, never from the fingerprint `DaemonReadyForMessage4` exposes for the enrollment lookup (§4.1, ruled 2026-10-12).** A copied fingerprint is still only a claim. Its pre-flight settles what message 4 carries (§6.2). **The `submit_transaction` route fails closed on the record shape (close-out F2, 2026-10-22):** it refuses any body for which the connection's `InboundShape::ends_in_submission` is false when the body has been read, so a client that did not pad, or armed another connection, is refused rather than answered. **For its pre-flight (close-out, 2026-10-22):** message 3 has no upper length bound (`handshake.rs:716` checks only the minimum); §6.2 rules the message-3 and message-4 payloads fixed-length, so once the grant encoding is fixed the handshake takes the exact lengths as constants, refuses any other length, and the listener knows how many bytes to read; the listener's read bounds; the 4 s and 11 s deadlines in the accept loop; mac1, the budget and busy, wired through | RT-W9, **RT-O9**, RT-P8, **RK-5c** (`get_info` native, §6.1; met 2026-10-13) | **LANDED 2026-11-18** (authorized 2026-10-25); pre-flight [`RPC_CHANNEL_RT_W10_PREFLIGHT.md`](RPC_CHANNEL_RT_W10_PREFLIGHT.md), RT-O30…RT-O36 ruled 2026-10-25; five steps, one pull request each; step 1 (grants as types, the armed switch) built in PR #1197 (2026-10-27); step 2 (the resource policy, `CORE_RPC_VERSION` 3.67) built from the floor run of 2026-11-03, in PR #1258; step 3 (the owner's socket, its start-up dial and watch, `instance` and `rpc-socket-dir`, and `service` accepted outside Windows; `INPUT_GRAMMAR.md` IG-Q103…IG-Q105) in PR #1358, beside the wire's 4.1; step 4 (the key, the channel listener, admission by fingerprint and enrollment) in PR #1377 (2026-11-15); **step 5** (Rick, 2026-11-13; amended 2026-11-17; built in PR #1426): the wallet engine's `Rpc` over "this computer" (`shekyl-rpc-transport`'s `local::LocalTarget`, built in GS-C3), with `shekyl-cli` and `shekyl-daemon-ctl` moving onto it; it adds the failed peer check to `RpcError`, `DaemonFault` and the wallet-wire codes, with the wire's version bump. Not in GS-C3: it changes the wallet contract the wallet lane is changing. RT-W12 cannot land before it; the rendezvous names live in `shekyl-rpc-rendezvous`, not `shekyl-rpc-channel` (Rick, 2026-11-14), so the client and the daemon's configuration read them without the handshake |
| RT-W11 | `shekyl-rpc-tunnel`, with session pooling; the pool sized with RT-P6's cost of a session as an input, about 2.16 ms of CPU each side on the floor device (§8, ruled 2026-10-20). **Client contracts for a submission (close-out F2, 2026-10-22):** the tunnel holds its own connections (hyper's `client::conn::http1`, not the pooled `Client`) and arms `SubmissionMark` on the connection it sends the submission on, and that connection carries nothing else until the response; the submission body is one complete, buffered body (`Full`), never a streaming one. **Authorized 2026-11-15** (Rick), one pull request carrying the channel initiator in `shekyl-rpc-transport`, `shekyl-cli`'s enrollment words (IG-Q87) and the tunnel; the daemon gains `SESSIONS_PER_CLIENT`, a per-client cap, and reserved slots for the owner's leg and the console (RT-O37). Pre-flight [`RPC_CHANNEL_RT_W11_PREFLIGHT.md`](RPC_CHANNEL_RT_W11_PREFLIGHT.md). **Built in PR #1403:** the per-key cap and `bound.sessions` (`CORE_RPC_VERSION` 4.7); the reserves and a service's console leg; the initiator, its pool and the synchronous target; the CLI's enrollment words and `rpc key` words; the tunnel; end to end against a real daemon: enroll, dial, call, revoke, and a refused call after the revocation | RT-W9 | **LANDED 2026-11-17** (PR #1403; authorized 2026-11-15) |
| RT-W12 | Clients on the channel: the engine's daemon client and `shekyl-wallet-rpc` (L1); `shekyl-cli`, which serves the console on `SyncDaemon` (RT-W15, landed 2026-11-03); `shekyl-gui-wallet`, which dials `HttpRpc::new` directly (open since R0's RT-W7 landing review, `RPC_TRANSPORT_POSTURE.md` §7 RT-O4); mobile is outside this slice (Rick, 2026-11-25); **deletes the daemon client's `https://` arm**, `hyper-rustls` and native-roots loading with it (RT-O8); shows the engine pages its requests within §6.3's batch caps (RT-O9). **Before the plaintext admin listener goes, a service listens on the channel by default:** this slice rules a channel port and gives a service a loopback channel listener without `rpc-listen` (Rick, 2026-11-14; until then `rpc-listen` is `none` by default, §7). **Once these clients have moved, plaintext loopback is re-scoped to `view` and the plaintext admin listener (`rpc-admin-listen`) is retired (RT-O33, ruled 2026-10-25):** until then the admin listener is reachable by any local user, not only the daemon's owner, which is why this slice follows RT-W11 directly. **Client contracts for a submission (close-out F2, 2026-10-22):** each client holds its own connections (hyper's `client::conn::http1`, not the pooled `Client`) and arms `SubmissionMark` on the connection it sends the submission on, and that connection carries nothing else until the response; the submission body is one complete, buffered body (`Full`), never a streaming one. **Gated on RT-P5's 4.x re-measurement** (Rick, 2026-11-12), which is made ([`rt_p5_rpc_message_sizes_20261115.md`](../benchmarks/rt_p5_rpc_message_sizes_20261115.md)); its findings F1 and F2 are ruled (Rick, 2026-11-16). **Cannot land before RT-W10 step 5** (Rick, 2026-11-13): this slice takes `submit` from the view listener, and until step 5 a GUI's engine sends over that listener, because the owner's leg has no engine `Rpc` yet; landing first breaks the GUI's sending | RT-W9, RT-W10 step 5 | **LANDED 2026-12-12** (authorized 2026-11-21; [client pre-flight and 2026-11-25 rulings](RPC_CHANNEL_RT_W12_PREFLIGHT.md)): step 1 in PR #1555 (2026-11-27), step 2 in `shekyl-gui-wallet` PR #110 (2026-12-06), step 3 in PR #1624 (2026-12-05); the route's deletion in PR #1788 and the one latch in PR #1789 with `shekyl-gui-wallet` PR #118 (2026-12-11); the acceptance record in PR #1801 (2026-12-12). The acceptance items' evidence is in the pre-flight |
| RT-W13 | The check that §11.2 is empty: every row gone, no reader of a deleted flag or field left | lands with RT-W10; re-run after RT-W12 and RT-W14 | **LANDED 2026-12-18** (authorized 2026-12-06, Rick): run after RT-W12 in PR #1801 (2026-12-12) and after RT-W14 in PR #1900 (2026-12-18). After RT-W12: §11.2 holds RT-W14's row alone, and no name RT-W12's pull requests or the one-latch pair deleted is read anywhere in core or the GUI wallet (the sweep and its command are in the [RT-W12 pre-flight](RPC_CHANNEL_RT_W12_PREFLIGHT.md#acceptance-and-the-rt-w13-sweep-2026-12-11)). After RT-W14 (2026-12-18): §11.2 is empty, and no name RT-W14's merges deleted is read in core or the GUI wallet ([RT-W14 pre-flight](RPC_CHANNEL_RT_W14_PREFLIGHT.md#51-the-record-2026-12-18)) |
| RT-W14 | Service mode (RT-16): the declared-mode switch; console key and its offline reset; enroll at install; machine-wide rendezvous (on Windows a value under `HKLM\SOFTWARE\Shekyl\Rendezvous`: the installer creates the key once, together with the service account, with its final DACL, owner Administrators or SYSTEM, every account may read, only the service account, Administrators and SYSTEM may write, and no installer amends an existing key's DACL; the daemon checks it and never creates it; §7.1, Rick 2026-11-18); Windows service under a virtual account and its installer step (service first, fresh data home never adopted, inheritance broken); Linux unit under a dedicated user; machine-wide data home and ACL; Tor as the service's child; side-by-side refusal | RT-W10, RT-P8, the Rust process entry (the daemon-configuration cutover, PR #1066) | **LANDED 2026-12-18** (authorized 2026-12-10, Rick; closed by him 2026-12-18): step 1, the install library and `shekyl-cli service`, in PR #1809; step 2, the daemon's dispatcher, in PR #1823, and its installer section in PR #1869; step 3, side by side, in PR #1835; step 4, the tunnel on Windows and macOS, in PR #1888; step 5, RT-W13 again and the acceptance record, in PR #1900. Beside the steps: the data home in PR #1806, the service's settings file in PR #1867, the stop code in PR #1868, the console key's reset in PR #1863, the rendezvous key's comparison in PR #1902, and a check that meets the service's stop in PR #1897 (2026-12-19). Design, steps and the record are in [`RPC_CHANNEL_RT_W14_PREFLIGHT.md`](RPC_CHANNEL_RT_W14_PREFLIGHT.md), with one subkey per network under `Rendezvous` on Windows (ruled 2026-12-10); RT-P8 items 5–8 held the label on its Windows steps, and the record names each |
| RT-W15 | R8: `shekyl-cli` serves the daemon console (`INPUT_GRAMMAR.md` §13), on `shekyl-rpc-client` and `shekyl-rpc-types` (RK-D1, `RPC_WIRE.md`); the Rust console's renderers move into it with their tests; its private HTTP client, its reply types and its free-text status matching go; the C++ console, `shekyld <command>`'s client mode and `rpc_client.h` are deleted | — | **LANDED 2026-11-03** (PR #1259). A refusal is the error class and the diagnostic code. The daemon client now posts on the owner's leg or an enrolled channel, and the wallet session's agent is the transport's `wallet_http` (RT-W12). |
| RT-W16 | The node's progress record (`RT-O38`, §10). In this order: the inventory that every way a client sends a request on a channel names a time limit, with the test that fails when one does not; a limit of its own for `Pool::send`; then the record (the reserved occupancy value in the smallest class, 529 bytes), sent by the node's side of a session every `PROGRESS_INTERVAL` while a call runs, and the client's `PROGRESS_MISSED` limit on silence; the prologue `shekyl/rpc-channel-v2`, with no mixed-version operation. Build conditions: new known answers in `shekyl-noise`; a test that the P2P framer refuses the value; a test that a progress record out of place ends the session; a test that a call marked `Finishes` whose progress write stalls still completes. RT-P11 is run before it lands and sets `PROGRESS_MISSED` | RT-W12 (the clients on the channel) | **LANDED 2026-12-23** (authorized 2026-12-21, Rick, with the ruling of `RT-O38`, recorded in PR #1964): step 1 in PR #1965, step 2 in PR #1969, step 3 in PR #1970, and step 4 in PR #1973, which ran step 5's `RT-P11` on its branch (`RPC_CHANNEL_RT_W16_PREFLIGHT.md` §5) |
