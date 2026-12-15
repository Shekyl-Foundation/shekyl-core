# 2d-2 SP-T0 — bundled-Tor lifecycle + control-port measurement (Round 0)

**Status:** ROUND 0 — scoping pre-flight (2026-06-28). Deepens the `ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md`
§12/§15 SP-T0 sketch into a buildable plan. No code yet.
**Scope:** the wallet-owned Tor instance the per-`P` SOCKS clients (SP-T1) dial through, **and** the
control-port channel the keystone's measured circuit-ID test (SP-T1's measured half) rides. SP-T0 is
the dependency both halves of SP-T1 sit on.
**Parent designs:** `ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md` (§3 DQ2, §12 SP-T0, §14, §15, §16),
`shekyl-p-transport` (SP-T1 type half, PR #204).
**Process rule:** `126-sub-pr-design-discipline`; `17-dependency-discipline` (the control-port client +
the bundled binary); `21-reversion-clause-discipline`; `82-failure-mode-ux` (the bootstrap state).

---

## 0. What SP-T0 is — one process, two local channels

SP-T0 owns the wallet's Tor instance and exposes **two loopback-only channels**:

- The **SOCKS port** — SP-T1's `PTorClient`s dial through it; each per-`P` username keys a distinct
  `IsolateSOCKSAuth` circuit. The type side landed in PR #204; SP-T0 makes the port real.
- The **control port** (cookie-authed) — **two consumers**: (a) bootstrap progress for the
  "Connecting…" UX gate, and (b) the keystone's **measured circuit-ID disjointness test** (SP-T1's
  measured half — §15/§16: control-port circuit IDs, *not* exit-IP).

Both are **loopback, local-only**: neither crosses the network. The control port carries no privacy
payload outward — it observes circuit metadata for the wallet's *own* clients. It is a C6/forensic
surface (like the SOCKS username): its data (circuit IDs, our own targets) **must not be logged**.

---

## 1. The substrate (grounded)

- `cli/daemon.rs::DaemonClient` already does `ureq` + SOCKS (`config_builder().proxy(…)`) — the model
  SP-T1's `PTorClient` follows — but it does **not** manage a Tor process and does **not** touch the
  control port. SP-T0 is greenfield on both.
- `ureq` is HTTP-over-SOCKS only. The control port is a **separate protocol** (Tor control: line-based
  text over a TCP socket). `ureq` cannot speak it → SP-T0 needs a control-port client (DQ-T0.2).
- The engine is async (`tokio`/`kameo`): a child process + a control socket ⇒ `tokio::process` +
  `tokio` TCP, owned by an actor with a clear lifecycle.

---

## 2. Decision questions

### DQ-T0.1 — process ownership + lifecycle

The Tor process is a wallet-session resource with a real lifecycle (start → bootstrap → ready →
shutdown) and is the natural failure boundary. **Lean: a dedicated `WalletTorControl` actor** (kameo) owns
the child + the control connection; `PTorClient` construction and the measurement are its consumers.
Launch via `tokio::process::Command` with a wallet-private `SocksPort` + `ControlPort` and
cookie/SAFECOOKIE auth (the `DataDirectory` / guard-persistence choice is **DQ-T0.7**, not an
incidental flag). Shut down on wallet close (SIGTERM + wait) — **and issue `TAKEOWNERSHIP` post-auth
(or launch with `__OwningControllerProcess`)** so the child Tor exits when the controlling connection
drops. That covers the **crash-orphan** case SIGTERM+wait does not: a panic / SIGKILL / power loss
sends no SIGTERM, leaving an orphaned Tor with a live SOCKS port **and the powerful control port that
DQ-T0.2's security pin exists to contain**. The parent plan already chose `__OwningControllerProcess`
(§3, "the daemon dies with the wallet"); this reconciles the lifecycle to it. No `PTorClient` is handed
out until bootstrap completes (DQ-T0.3).

### DQ-T0.2 — the control-port client (the keystone dependency call, `17`)

**Scope the decision over the *whole* control-port consumer set, not just the measurement** — or it is
re-decided at SP-T3. The full command surface across 2d-2:

| Consumer | Commands |
| --- | --- |
| Auth (all) | cookie / **SAFECOOKIE** handshake |
| SP-T0 bootstrap gate (DQ-T0.3) | `GETINFO status/bootstrap-phase` (or `SETEVENTS STATUS_CLIENT`) |
| SP-T1 measured test (DQ-T0.4) | `SETEVENTS STREAM` + the stream→circuit attach |
| **SP-T3 onion serving (GF-9)** | **`ADD_ONION` / `DEL_ONION`** — publish `P`'s `p_slot`-bound v3 HS, rotate it with the persona |
| Lifecycle (DQ-T0.1, as `TOR_SUPERVISOR.md` `TSR-Q7` amends it) | The managed Tor's control connection is inherited at launch (`__OwningControllerFD`) and is its owning controller from the start, so the child dies with the connection (the crash-orphan cover) with no `TAKEOWNERSHIP` sent |

Each command is line-based and individually simple, so a **roll-our-own minimal client is defensible**
(the own-the-thin-glue / minimize-deps posture) — *if* the surface stays this small. What a maintained
crate (`torut`, arti control surfaces — **verify at source, `17`; do not take maintenance/security on
faith**) amortizes is the protocol's *edge cases* — and they are **not co-equal**:

- **The structural hazard (one): async events interleaved with command replies.** The control protocol
  multiplexes async event lines (`6xx`) with synchronous command replies on a single socket; a reader
  that mis-frames one event **poisons every subsequent read**. If the roll-our-own lean holds, **the
  event/reply demuxer is where the reference-grade design and the bulk of the KATs go** — the risk is
  concentrated there, not spread across the commands.
- **Bounded parsing nuisances (two): multi-line / quoted `GETINFO` replies, and the auth handshake.**
  Real, but local and individually testable.

**Coupling — the security pin and the dependency call are not independent.** The pin (below) chose
**SAFECOOKIE**, the most complex auth path (the `AUTHCHALLENGE` HMAC handshake) and the single largest
contributor to the "handshake" nuisance — so a roll-our-own owes a **SAFECOOKIE-handshake KAT against a
real Tor specifically**, on top of the generic per-command KATs.

**Resolution (grounded — rule-17 source-check, 2026-06).** Verified the candidates at source, not by
reputation:

| Candidate | Maintained? | Legacy deps | Fit |
| --- | --- | --- | --- |
| `torut` | **No** — 0.2.1, Oct 2021; self-described "does not implement all methods" | sha2/sha3/ed25519-dalek/hmac/serde | unmaintained → out |
| `tor_control` | **No** — last release 2017 | — | out |
| arti | yes, but it **is** Tor, not a C-Tor *controller* (its RPC controls arti) | heavy | the §10 "be-Tor" anchor, not a control client |
| **`tor-interface`** (Gosling) | **Yes** — 0.6.7, Apr 2026; security-project pedigree | **hmac/sha2/zeroize** (minimal) | launches/bootstraps Tor + v3 onion — but a high-level `TorProvider` (connect/onion → `OnionStream`); **confirmed in 0.6.7 source** — no raw SOCKS port (`Socks5ProxyConfig` user/pass is *upstream*-proxy creds, the **opposite direction** from `IsolateSOCKSAuth`); no raw `STREAM`/CircID (`AsyncEvent` is `pub(crate)`, controller/control-stream are private `mod`, only `TorEvent` public) |
| roll-our-own | us | none new | exactly our surface, **raw** |

**Verdict: roll-our-own minimal — grounded in the *mismatch*, not in "nothing is maintained."** The
maintained option (`tor-interface`) abstracts away exactly the two raw capabilities our design rests
on: the **raw SOCKS port** (SP-T1's per-`P` `IsolateSOCKSAuth` `ureq` clients dial it directly) and
**raw `STREAM`/CircID events** (the DQ-T0.4 measurement). A `TorProvider` that owns the connection
(`OnionStream`) and hides the control port cannot drive per-`P` SOCKS isolation or measure circuit
disjointness; adopting it means a thin process-launch slice while still rolling our own for the
load-bearing raw layer — the worst of both. Both disqualifiers are now confirmed in the 0.6.7
*source* (the table row), and they are **independent** — either alone is sufficient.

**De-risk with the reference, not the dependency.** `tor-interface`/Gosling is MIT-licensed and
maintained, so **read it as the reference implementation** without taking the dependency — the modules
are `legacy_tor_controller.rs` / `legacy_tor_control_stream.rs`, control-spec-section-annotated:

- **SAFECOOKIE** — `AuthenticateMethod::SafeCookie`, the `AUTHCHALLENGE SERVERHASH/SERVERNONCE` parse,
  `authenticate_cmd` (control-spec §3.5) — the reference for the dedicated SAFECOOKIE KAT.
- **`ADD_ONION`/`DEL_ONION`** — `add_onion_cmd`/`del_onion_cmd`
  (key/flags/max_streams/virt_port/client_auth, §3.27/§3.38) — exactly the SP-T3 surface. These
  control commands *create* an onion service whose **inbound** serving is a different actor shape
  from this control client (untrusted peers, high-latency circuits) — its serving-side threat
  model (decoupled accept loop, per-connection timeouts, `max_request_size`) is pinned in
  [`ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md`](ARCHIVAL_BOND_2D2_TRANSPORT_PLAN.md) §6a for SP-T3.
- **The demux — adopt its *poll/phase* model, not a concurrent reader.** Gosling's demux is **not** a
  fully-async reader: `read_reply()` returns `Option<Reply>` tagged with a `StatusCode`, and
  `wait_async_events()` drains the `650`s at controlled points (the public `update()` is the same
  poll-to-drain). It *sidesteps* the hardest interleaving — a `650` arriving mid command-reply — by
  **phasing** command-issue and event-drain rather than reading concurrently. **SP-T0a should adopt the
  same discipline**, which the kameo `WalletTorControl` actor (DQ-T0.1) affords for free: drain events
  between command handlers in its message loop. The reference does **not** validate a fully-async reader
  handling events on a separate task while a command is in flight — that harder demux is SP-T0a's to own
  if it ever reaches for it, so don't. (For DQ-T0.4 the hazard is milder anyway: the measurement request
  goes out the **SOCKS** connection while events are read on the **control** connection — different
  sockets, naturally decoupled.)

Raw access *and* a battle-tested reference for the hard parts. Scope to exactly the §DQ-T0.2 table;
SAFECOOKIE-handshake + per-command + demux KATs against a real Tor.

**Reopen (`21`) — conjunctive, both axes; `CircuitToken` is a false door.** `tor-interface` *does*
offer circuit isolation, but via an **opaque `CircuitToken`** (`generate_token`/`release_token`) — which
is **not** a reopen, for two independent reasons. (1) **Isolation-contract ownership (CX-1):** a token
moves token→circuit injectivity into *tor-interface*'s internal contract, whereas Shekyl's CX-1 closure
requires the isolation key be Shekyl's *own* persona-derived `derive_socks_user`, unrepresentable-to-
share **in Shekyl's types**. (2) **Measurement (DQ-T0.4):** raw CircID is still hidden, so even granted
isolation, it can't be *verified*. So reopen **only if a future `tor-interface` exposes BOTH** the raw
isolation key (so Shekyl owns `derive_socks_user`, not an opaque token) **and** raw `STREAM`/CircID (so
DQ-T0.4 is performable). A version that merely surfaced `CircuitToken`'s underlying username still fails
axis 2 — the criterion must not trip on it.

**Security-surface pin (load-bearing).** The control port is *powerful* — `GETINFO` can deanonymize,
`SETCONF` can reconfigure, `ADD_ONION` manages services. Keep it **wallet-private + loopback-only +
cookie/SAFECOOKIE-authed**, and the client must expose **only the minimal command set above** — **no
general `SETCONF` passthrough**, no arbitrary-command API. The new protocol must not become a broad
attack surface inside the wallet.

### DQ-T0.3 — bootstrap health-gate ("Connecting…")

Before any `PTorClient` is handed out, gate on Tor bootstrap = 100% (poll the bootstrap phase /
subscribe to client-status events). Surface the phase to the UX (`82`: "Connecting to the network…",
not a frozen wallet). Timeout → the §3c backoff/posture path, not a hang.

### DQ-T0.4 — the measured circuit-ID disjointness test (SP-T1's measured half)

The keystone's proof, owed since §16. The §15 sketch ("distinct targets, read the `NEW` event's
CircID") is the **false-positive-prone** version; the corrected measurement:

- **M1 — same target, not distinct, with a negative control.** Issue `P`'s and the principal's requests
  to the **same** target. Distinct targets can land on different circuits for routing reasons *other*
  than the username isolation — a false "isolation works." Same target makes the **username the only
  variable**, so a circuit-id difference is *caused by* the isolation. Pair it with a **negative
  control** — two streams over the *same* username → expect the **same** circuit — so the test can fail
  in both directions.
- **M2 — the invariant-(c) leg.** Test **`P_A` vs `P_B`** (two distinct personas), not only `P` vs
  principal — that is the per-persona-distinct property the firewall actually rests on.
- **M3 — read CircID at *stream attach*, not on `NEW`.** A `STREAM … NEW` event has **CircID = 0** (not
  yet attached); the circuit id is populated at `SENTCONNECT`/`SUCCEEDED`. Read it there.
- **M4 — bounded attach timeout.** Wait for attach with a bounded timeout (Tor up but a circuit stalls
  → the test *fails*, never hangs); harness-gated.

**Co-validation — build M1's pair *with* the SP-T0a control client, not after it.** This measurement is
the first end-to-end exercise of SP-T0a's `STREAM`-event/CircID-read path, so M1's two legs are *also*
the control client's **event-parsing acceptance test**, not only the isolation proof. The failure they
jointly catch: a mis-framed demux, or reading CircID at `NEW` (=0) instead of attach (M3), makes *every*
stream read `0` — the **same-username** leg then passes trivially (`0==0`, a false green) while the
**different-username** (isolation) leg *fails* (`0` vs `0` reads as "same circuit"). So the **pair**
surfaces a broken reader that either leg alone would miss, and a green measured test is simultaneously
asserting *the reader is correct* **and** *the circuits are disjoint* — do not read it as purely the
latter. Co-develop the DQ-T0.4 pair with SP-T0a against the system-Tor harness; the keystone measurement
hands you the read-path acceptance test for free.

It measures circuit-disjointness *directly* — exit-IP is unsound here (§16). A control-port
**integration** test (real Tor): runs in an integration job / `#[ignore]` in unit runs, not the unit
gate. Closes the keystone the SP-T1 crate doc points forward to.

### DQ-T0.5 — packaging (reuse-not-own, §15)

> **Amended 2026-10-06 (ruled by Rick; implemented for Linux and Windows,
> [`TOR_BUNDLE_DISTRIBUTION.md`](TOR_BUNDLE_DISTRIBUTION.md) §5):** `TB-4` and
> `TB-6`…`TB-13` rule that the bundle ships in every artifact, that the pin
> covers every file in tor's directory and the directory holds nothing else,
> that the launcher clears its environment, and the re-pin `TB-10` names.

Do **not** own a Tor build. Inherit reproducible packaging where it exists (Guix `tor`); **hash-pin**
the Tor Project's official released binary — the **Tor Expert Bundle**
(<https://www.torproject.org/download/tor/>), the standalone `tor` artifact for embedders — on targets
you cannot build reproducibly (Windows the trusted-blob exception). *Interim posture:* until Guix
packaging is actually built, the GPG-verified Expert Bundle blob is the pin for **all** targets —
including Linux, the most Guix-buildable one — because a verified official blob today beats an unbuilt
reproducible pipeline; inheriting Guix `tor` where it exists remains the destination, and landing it
re-verifies rather than replaces the pin. The recurring obligation is a **release-checklist line** —
watch the Expert Bundle page for releases/advisories → bump the
pinned version/hash → re-verify — not a maintained build. **This line was an explicit SP-T0c
deliverable, now landed:** `docs/RELEASE_CHECKLIST.md` "Bundled Tor pin current" carries the
watch/GPG-verify/hash-record/re-verify procedure (a duty that lives only in a design doc
evaporates), so SP-T0c's definition of done — "the bundle **and** the checklist line" — is met.
(Per-target Guix coverage for macOS/Windows is a packaging detail to work; reuse-don't-own
bounds the cost regardless.)

**Current pin (recorded 2026-12-14, `TOR_BUNDLE_DISTRIBUTION.md` TB-10; Rick: re-pin to the current
Tor before the alpha.13 cut):** verified `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` (Tor `0.4.9.18`) — tarball SHA256
`a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7`, GPG-signed by the **Tor Browser
Developers** key `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` (signing subkey
`022DA248432D2A0E0F54E65E316C1FACD62D07D9`). The durable pin is *that signing key*, not just this one
hash — a version bump re-verifies the new bundle's signature against the same fingerprint, then records
the new digests. **The pin of record is `config/tor_pins.json`**, which `build.rs` compiles into the
binary and the packaging tool reads; this paragraph is a pointer to it. Since TB-7 the runtime gate is
no longer one digest: it is the SHA256 of **each of the four files** tor's directory holds (`tor`
`b552fc01a8d81f131b5f73cf3bbc88531fccc0af733ff5f18f309db7f688b742`, and `libevent-2.1.so.7`,
`libssl.so.3`, `libcrypto.so.3` as the file records them), together with the rule that the directory
holds nothing else. The same bundle version is the `windows-x86_64` pin (TB-11), over `tor.exe`
alone, with the DLLs it may import (tarball SHA256
`a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9`, `tor.exe`
`67a4e82af0ff88e04d0cda06d185ce9f140001f182d485295f6e0442925abf43`; its imports, re-derived from this
`tor.exe`, are the 15.0.25 set unchanged, and it has no delay-load import). This pin carries Tor
`0.4.9.17` (2026-11-13: directory authority bastet's keys removed over a potential compromise,
maatuska's address changed, the client fix TROVE-2026-075) and `0.4.9.18` (2026-12-02: sekhmet added
in bastet's place, v3 onion addresses must say version 3, key material wiped from the stack).
(Superseded pins, kept so the earlier verification claims stay
independently checkable: **16.0.1** recorded 2026-11-21 / Tor `0.4.9.16`, tarball SHA256
`7039cb16060ab22e669852e55774d894b55f25ea8bd0ab7194d3478429a58725`, `tor` SHA256
`0769509fb10e5b916d91f824fdb7575ae142f5afe134b16e9ea174074a327ccf`, `libevent-2.1.so.7`
`d252ad9c63de5ac276bdcf73f466ecf6ce0b390f33c3d241b6a32ea4e2f59ef6` (unchanged in 16.0.4), `libssl.so.3`
`cb31eaf171a10f660137b6c3d1ff552c2e89fdedd20e8523a7bf30cc06727457`, `libcrypto.so.3`
`e2c0901c520c07cdaab4af3507bf20f6c80273571764b4dc9b3b0b4a75621052`; its `windows-x86_64` tarball
`9eed3c3ff1fe43df034ce360196c9ec95472560d77ff55614d0cd5120edea27b`, `tor.exe`
`da22856f95ee24f8ace4ad1ab04acbd818fd6c3042bc3cf8f1d7cc3fa3edcb2b`; **15.0.25** recorded 2026-10-17 / Tor `0.4.9.14`, tarball SHA256
`19cf18726eecb362e0f21d27afa9ea9efe5da928bfdfbb1ceb5fe54519e87f4a`, `tor` SHA256
`39c9db0654d2ec218892bd00f75eccb5b641a7222754436c2e4a8d2f764a57d3`, `libevent-2.1.so.7`
`b51ca562ec232785856c454ce4f3621d957f39d0db87919e237590b0331544ff`, `libssl.so.3`
`9c2438d086d6c299db04b0bc337bbc8c0acd26c19c71eada2173a5b2ef7cecac`, `libcrypto.so.3`
`418208c5c738864cb5653f3eeab650debcc71afbe50d08b0bd5a04b20f1d3c05`; its `windows-x86_64` tarball
`c1988c701de2f24f7d098d1d6d7f507b58f27740d097f29c246e0524d639b252`, `tor.exe`
`8c38513b3c4584154158e7c584f4144849dc679a64cd679553d72dad28230c54`; **15.0.24** recorded 2026-10-07 / Tor `0.4.9.13`, tarball SHA256
`8e012ec6815d7899cb64011582e2dade88e74119c6661068a2a3252de0ccd7f2`, `tor` SHA256
`74f5a47bfe0fc7f7c3ec2fe6c772ec6e52d4a9e9e9c95c7f274f5330e02a8813`, `libssl.so.3`
`e95f55c73b63a4e25db7b9c74abdd35c42829ca1dc68f2fb17ae71c4d841381c`, `libcrypto.so.3`
`6ed9fc77689324da28567478e0ed226f4f450f71b47852088e9b0b9220eb0404`, `libevent-2.1.so.7` unchanged in
15.0.25; and, each a pin over the `tor` file alone, **15.0.19** recorded 2026-08-06 / Tor `0.4.9.11`,
tarball SHA256 `5a8f19f5f119b5fa2a8fd799a3a532e3236ad36164241800d6302e32f0e1c2a9`, signing subkey
`CAAE408AEBE2288E96FC5D5E157432CF78A65729`, extracted-binary SHA256
`660a8c54d0c9341f85f0a7f827b6bde640e7db14dfde44d3856979d4ee6d16fb`; **15.0.17** recorded 2026-07-01,
tarball SHA256 `4621e1573dbd6d5d6f4bb4121b37652a8b7204ae5abea600fb6b9e05e5695696`, the same
extracted-binary digest as 15.0.19 — two bundle releases that moved the label and not the gate;
**15.0.16** recorded 2026-06-29 / Tor `0.4.9.9`, tarball SHA256
`71c838387ec0019a7c7f9f60a5538f7fcae0521a29924c992b84189c9ec4d7f1`.)

**`linux-aarch64` pin (RULED 2026-09-29; re-pinned 2026-12-14): Expert Bundle 16.0.4, tor
`0.4.9.18`, stable.** 16.0.1 was the first stable bundle that ships `linux-aarch64`, which was the
ruling's condition for leaving the alpha line. Verified
`tor-expert-bundle-linux-aarch64-16.0.4.tar.gz` — tarball SHA256
`e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98`, `VALIDSIG` under
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`; the runtime gate is the four per-file digests in the
`linux`/`aarch64` row of `config/tor_pins.json` (`tor`
`1b7adac3be2d6427afe1b7fdbb52601495ebf6e13383c73921ed9d878c94c139`; `libevent-2.1.so.7` is
byte-identical to 16.0.1's, and `libssl.so.3` and `libcrypto.so.3` moved to OpenSSL 3.5.10). (Superseded: **16.0.1** recorded
2026-11-21 / tor `0.4.9.16`, tarball SHA256 `67040520d44c87ccaaf5aa7df0dc1ff122eb938dbb600ae7722e8b6b75282a4b`, `tor` SHA256
`689da686cdc64d2238430a5100460dd45fc045dabed88989dfcf553e06b48609`, `libssl.so.3`
`080e70629ffe87e3c5bbbb59bc231da4c5d68100dd6b43b522bcaf8447d85eaf`, `libcrypto.so.3`
`f50977cdfd82a28ab7ac327daa11841486193888365a149f1409ce5a3b1e61b3`, its libraries byte-identical to 16.0a14's; **16.0a14** recorded
2026-10-17 / tor `0.4.9.14`, an alpha, tarball SHA256 `6c2da4c58b50fb9554f1b1f4f5b23fbdeaf36207baddcd9f90785a854cc04bd2`, `tor` SHA256
`0acff9cc36f225adf6f068187ec620712ca838ad12c19d69259623effc0ea17b`; **16.0a13** recorded
2026-10-07 / tor `0.4.9.13`, tarball SHA256 `e1685ff7a531e7b50b77ce231e8be397c835dd2dcb96b2fd8feb02c638acc517`, `tor` SHA256
`5ad180229237d10e670ae0475b21d788272da0c13bb89c2617223afcfe3ff477`; **16.0a12** recorded
2026-09-29 / tor `0.4.9.12`, tarball SHA256
`e84426c96aca0934d2c8d92980f850e508e367aea431a1f9367312cbb2655a26`, extracted-binary SHA256
`e703a978324938d62ed0b39bae299a6aa285dde4f08d5b3ebbd127311ac54a56`.) Through 15.0.25 the stable line
published no `linux-aarch64` Expert Bundle: at 15.0.17, 15.0.19, 15.0.24 and 15.0.25 the Linux targets
are `linux-i686` and `linux-x86_64` only, and the aarch64 builds `android-aarch64` (Bionic) and
`macos-aarch64` (Mach-O). `linux-aarch64` was in the alpha line from 16.0a1 (2025-12-15), and is on the
stable line from 16.0.1.

*Records-was, superseded by the ruling above:* this paragraph previously ruled that the alpha **must
not** be promoted into `CURRENT_PIN` — an aarch64 host could be given it through
`SHEKYL_TEST_PINNED_TOR_BINARY` for measurement only, and the floor device would wait for 16.0 stable.
The ground that reopened it is the transport cutover: `P2P_TRANSPORT_LAYER.md` D9 takes the Tor
deadline distribution on the floor device under the shipping posture, a managed ephemeral Tor with
onion-service proof-of-work on, and `discover_and_verify` refuses a managed launch without a pin. An
attached distro Tor measures a different posture, and an x86_64 measurement is not the floor (rule 176).
So the alpha is pinned, on the same gate and the same signing key as the stable pin. What it costs,
stated: aarch64 builds ship an alpha Tor until stable publishes the target. **Reopen:** the first stable
bundle with `linux-aarch64` replaces this pin; alpha-line security advisories are on the checklist's
watch until then. [`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc)
names the Pi 4 as the minimum supported device, and that device now obtains a `VerifiedTorBinary`.

### Tor binaries used for the transit measurement (not shipped)

The Tor-transit arm of `DAEMON_RELAY_PRIVACY.md`'s `hop` work compares an x86_64 host against the rule-176
floor device. **Both arms run the same Tor build**, because a cross-arm comparison must hold everything
but the manipulated variable — the `peers`-pin discipline (`DAEMON_RELAY_PRIVACY.md` §69.2) applied to
the transport instead of the model.

| arm | bundle | tor | extracted-binary SHA256 |
| --- | --- | --- | --- |
| x86_64 | `tor-expert-bundle-linux-x86_64-16.0a1.tar.gz` | `0.4.9.3-alpha` (`git-1ee22f8f9a98719d`) | `fa6351c81220648e5fc4c02b8e7bddd1b4f545c7077c5fe3448d87da16e660d9` |
| aarch64 (Pi 4) | `tor-expert-bundle-linux-aarch64-16.0a1.tar.gz` | `0.4.9.3-alpha` (`git-1ee22f8f9a98719d`) | `1a84311bc52504489d63620581905ea8d924737096d1772bcea97fc82f421aa1` |

Both GPG-verified **Good** against `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` before extraction; the
aarch64 binary's digest was re-checked **on the Pi** after transfer, so the thing measured is the thing
verified.

> **The alpha line has moved on, and this table has not — deliberately.** As of
> **2026-08-10** the alpha is **16.0a9**, and it ships tor **0.4.9.11**, not the
> `0.4.9.3-alpha` recorded above. The rows are a *dated provenance record of what
> was measured*, so they are correct and must not be advanced to match whatever is
> current; re-running the comparison against 16.0a9 would be a new measurement with
> new digests, not an edit to this one.
>
> Two consequences worth stating, because the table alone implies neither. The
> **confound this pairing was built to remove has since dissolved on its own** —
> 16.0a9 and the shipped stable 15.0.19 now carry the *same* tor 0.4.9.11, so a
> future aarch64-vs-x86_64 run no longer has to choose between matching the Tor
> version and using stable. And the **stable line still publishes no
> `linux-aarch64`**, which is the fact §2d-2 actually turns on; that has not
> changed, and it is what resolves when 16.0 goes stable.

**Why the alpha, and why on both arms.** `linux-aarch64` exists only in the 16.0a1 line, so the floor
device has no stable build to run. Using the alpha there and stable on x86 would have measured
**hardware plus Tor version** — and the confound is not academic: **16.0a1 ships tor `0.4.9.3-alpha`,
which is OLDER than the stable line's `0.4.9.11`**, so the mismatch runs backwards from what "alpha"
suggests. Matching both arms to 16.0a1 removes it.

**What this costs, stated so the result is not over-read:** the measurement is taken on a Tor version
Shekyl does **not** ship. It is therefore valid for the question it was built to answer — *does
`transit_tor` contain a hardware-dependent term?*, which is a comparison **between the arms** — and not
as an absolute transit figure for the shipped configuration. Production was pinned to the stable
`15.0.19` binary on x86_64 when this was measured; nothing here changed the pin. Dev/CI integration KATs are `#[ignore]`-gated off the unit lane
and **hard-fail** (never silently skip) when run without their binary: the lifecycle tests take **any**
tor via `SHEKYL_TEST_TOR_BINARY`; the pin-match KAT takes **the pinned** tor via the deliberately
distinct `SHEKYL_TEST_PINNED_TOR_BINARY`, so the two contracts cannot collide. The unit gate and
CI-without-Tor stay green because the tests are ignored there, not because they skip.

**Runtime discovery + verify (SP-T0c, built in `shekyl-tor-control-client::binary`).** The chosen posture is
*discover-and-verify-at-launch*: `discover_and_verify()` selects exactly **one** `tor` candidate — a
non-empty `SHEKYL_TOR_BINARY` override, else `tor/tor` beside the running executable (the layout of
an unpacked release archive), else `/opt/shekyl/<bundle_version>-<bundle_target>/tor` (where a system
package installs it) — canonicalizes it, and gates it on the pin. *(Amended by
`TOR_BUNDLE_DISTRIBUTION.md`: the `PATH` tier this paragraph once listed is deleted (TB-8), the
beside-the-executable tier moved into a `tor/` directory of its own, and the gate is the whole
directory — exactly the pinned files, each with its digest (TB-7) — where it was `SHA256 ==
CURRENT_PIN` over the one file.)* On success it mints **`VerifiedTorBinary`, a witness type whose only
production constructors are the gate itself** (`discover_and_verify` / the settings-file seam
`discover_and_verify_at`), and `ManagedTor::tor_binary` accepts nothing else — so verification cannot
be skipped on a future spawn path *by construction* (the SP-T0a `ServerVerified` pattern; the one test
bypass is the greppable `unchecked_for_test`). There is **no fall-through on a verification failure**:
the selected candidate's mismatch is terminal, so a present-but-tampered bundled binary can never
silently defer to a different `tor`. (Fall-through on *absence* is how the tiers advance — with no
bundle beside the executable, discovery moves to the system directory, where the candidate is gated the
same way, and with none there either the answer is `NotFound`; the relocation itself is silent, which
is acceptable only because the gate travels with it.) A target whose row in `config/tor_pins.json` is
`unavailable` compiles `CURRENT_DISPOSITION` as `Unavailable` and hard-refuses a managed launch
(`Attached` still works), and a target with no row does not compile; a new target is enabled by
*pinning* it (checklist + its row in the pin file), never by relaxing the gate.

**Scope boundary (named, not implied):** the pin defends *at-rest* integrity — a bad download, a
supply-chain swap, a binary replaced before launch. Verification hashes the file; the launcher later
`exec`s the canonical path, which re-opens it — so an attacker with write access to the binary's
directory *inside the check-to-exec window* can still swap it (TOCTOU). Such an attacker can generally
tamper the wallet binary itself, so the residual is narrow, and it is bounded by the load-bearing
layout requirement that the production binary live in a wallet-controlled, non-world-writable
directory. Rule-21 reopening criterion: if the threat model ever includes a local attacker with
in-window write access to the tor directory, close the window with fd-based exec (verify the fd,
`fexecve` the same fd) rather than more path-based checking.

The Arti reopen-anchor
(§10) stays on its real trigger — SOCKS-isolation proving unenforceable — which **DQ-T0.4 is what
would detect**.

### DQ-T0.6 — failure handling

Tor crash / control-socket drop / bootstrap timeout → the **§3c supervisor/posture path**
(backoff + posture, retry-forever with a loud `Degraded`), **never a panic**. The
`WalletTorControl` supervisor is the failure boundary; `PTorClient` construction **fails closed**
— no silent fallback to a non-isolated connection. The full pinned contract — posture
states, restart classification, per-spawn re-verification, `SocksPort auto` — is §3c; its
economic driver is the transport plan's §5 slash model (sustained-failure-gated: the risk
is the *silent* unrecovered crash, not the crash).

### DQ-T0.7 — `DataDirectory` / cross-session guard posture (don't decide this by accident)

The `DataDirectory` choice silently sets the **entry-guard rotation policy** — a privacy-relevant
property — so it gets a named decision, not one word in a launch sentence.

- **Within-session** — the §7 residual (`P` and the principal share one guard) — is **unaffected**
  either way: same process, same guards.
- **Cross-session** is the real fork. **Ephemeral** `DataDirectory` → a *fresh entry guard every
  wallet session*; **persistent** → a stable guard set across sessions.

The tradeoff cuts both ways:

- **Persistent (Tor's own design):** guards exist precisely to *minimise lifetime exposure* — a stable,
  probably-honest guard is safer than repeatedly drawing fresh ones, each a new chance to draw a
  malicious one; frequent rotation is what the guard spec **discourages**. And **§3's own "deviation
  from Tor defaults = a signature"** principle points the same way: persistent *is* the default.
- **Ephemeral (wallet-forensic):** no on-disk Tor identity / guard history — a C6/local-forensic win.

**DECIDED (2026-07-02): persistent.** Both privacy arguments point the same way — the guard spec
exists precisely to minimise lifetime exposure (every fresh draw is a new chance at a malicious
guard), and rotating per-session is a deviation-from-defaults signature. The earlier lean's
mitigation clause is **corrected on grounding**: "encrypted-at-rest `DataDirectory`" is *not
implementable in-process* — tor is an external process that reads/writes its `DataDirectory` as
plaintext (the `state` file carries the guard identity), and the wallet's own encryption is a file
envelope (Argon2id + AEAD over `.wallet`/`.wallet.keys`) an external process cannot consume. What
*is* delivered, honestly stated:

- **Placement contract** (the wallet-integration seam owns it): the `DataDirectory` is
  **wallet-adjacent** — derived from the wallet's own path, lifetime = the wallet's, in a
  **wallet-controlled, non-world-writable** directory (also the SP-T0c TOCTOU layout
  requirement); tor itself tightens it to `0700`. The §3c supervisor reuses one dir across
  restarts, so supervision cannot rotate guards by accident.
- **At-rest posture is inherited, and disclosed as such**: tor's guard state is protected exactly
  as well as the storage the operator keeps the wallet on (FDE/encrypted home covers both; a bare
  disk covers neither). The residual forensic delta vs ephemeral is tor's plaintext `state` file —
  a disclosed cost, not a silent one.

**Reopening criteria (`21`):** (a) reopen to **ephemeral** if a C6/target-specific forensic review
judges the on-disk guard identity to outweigh the malicious-guard-draw cost for a supported
platform; (b) reopen the **at-rest** half if the stack gains a wallet-controlled encrypted mount
facility — ~~or if the §10 **arti** anchor ever fires, since an in-process tor's guard state could
then live inside the wallet's own encrypted store (a second, independent benefit of that anchor)~~
**(the arti half of this criterion is RETIRED, 2026-08-03 maintainer ruling: Arti is not the path —
the Tor Expert Bundle is consumed as an external hash-pinned process — so that trigger cannot
fire. The encrypted-mount half of (b) stands.)**
(Cross-ref §7 in the transport plan.)

---

## 3. SP decomposition (sub-PRs)

| SP | Deliverable | Notes |
| --- | --- | --- |
| **SP-T0a** | **Control-port client** (DQ-T0.2) — the minimal client + KATs against a real Tor (auth, bootstrap, `STREAM`). **`ADD_ONION`/`DEL_ONION` were *scoped* here but not built here** — see the correction note below. | The keystone; buildable against a *system* Tor before bundling. The rule-17 call (scoped over the whole consumer set) lives here. |
| **SP-T0b** | **Lifecycle** (DQ-T0.1/.3/.6) — managed child, bootstrap gate, shutdown, failure→backoff; exposes the SOCKS endpoint to SP-T1/SP-T2. *As built, split into `TorControlClient` (per-incarnation actor, DQ-T0.1/.3) + the `WalletTorControl` supervisor (DQ-T0.6/§3c).* | Develops against a system Tor. |
| **SP-T0c** | **Packaging** (DQ-T0.5) — Guix + hash-pin the **Tor Expert Bundle**; bundled-binary discovery/launch; **add the watch/bump/re-verify line to `docs/RELEASE_CHECKLIST.md`** (DoD, not just the bundle). | The ship step. |
| **SP-T1-measured** | **Circuit-ID disjointness test** (DQ-T0.4) — over SP-T0a+b; closes the SP-T1 keystone. | Integration job. **Gated on SP-T0 alone — not #205** (§5). |

> **Correction (2026-08-03, SP-T3 spike).** The SP-T0a row previously read
> *"…auth, bootstrap, `STREAM`, **and `ADD_ONION`/`DEL_ONION` for SP-T3**"*,
> which described the onion surface as delivered. **It was not.** At
> `dev@146c7a9`, `control::actor::Command` had exactly two variants — `GetInfo`
> and `SetEvents` — and the enum's own doc said so explicitly: *"`ADD_ONION`/
> `DEL_ONION` (the SP-T3 onion surface) are intentionally not here yet."* No
> `ADD_ONION` KAT against a real Tor existed either. The row is corrected above
> to say *scoped*, which is what actually happened.
>
> What SP-T0a **did** deliver on this axis is the property that made the later
> build cheap: the enum extends without reshaping the actor. The onion surface
> landed in `control::onion` on the `spike/sp-t3-serving-skeleton` branch as two
> further `Command` variants, exactly as that doc predicted.
>
> The §"Revision history" entry dated 2026-06-28 is **not** affected: it says the
> rule-17 *dependency call* was "scoped over the whole consumer set including
> SP-T3's `ADD_ONION`", which is a statement about the decision's scope, not
> about delivered code, and it is accurate as written.

### 3a. SP-T0a actor boundary — type obligations for the integration half

A hindsight review of the **pure core** (PR #208 — `shekyl-tor-control-client::control::framing` +
`safecookie`) confirmed the primitives are correct and shaped for the poll/phase
actor (SAFECOOKIE key strings + HMAC message order, constant-time `verify_slice`,
the data-block / dot-unstuff / status-mismatch corners, redaction on `Display`
*and* `Debug`). The framer and crypto correctly stay **sans-IO / pure**, so the
next bugs live at the **seams the actor consumes** — recorded here so PR-2 designs
them in rather than discovers them:

- **Verify→authenticate as a typestate (single highest-value evolution).**
  SAFECOOKIE's property is that the controller verifies `SERVERHASH` *before*
  sending `AUTHENTICATE`. Today `verify_server_hash(…) -> bool` (`#[must_use]`) and
  `client_hash(…) -> [u8; 32]` are independent calls — nothing makes *skipping* the
  verify a type error. When the handshake actor lands, evolve the return to
  `verify_server_hash(…) -> Option<ServerVerified<'a>>`, the **sole** path to the
  client hash (`verified.client_hash()`). Two properties make it *actually*
  unforgeable, not merely intended to be — pin both, or it is theatre:
  - **Non-forgeable by construction.** `ServerVerified` has a **private field, no
    `Default`, no public constructor** — mintable *only* by `verify_server_hash`
    returning `Some`. This is the same sole-constructor discipline
    `PTorClient::for_persona` already enforces in `shekyl-p-transport`; it's the
    established pattern, not a fresh call. A stray `pub fn new` or a derived
    `Default` quietly undoes the whole typestate.
  - **Borrow, don't own.** `ServerVerified<'a>` holds `&'a ControlCookie` + the two
    `[u8; 32]` nonces; `client_hash(&self)`. The borrow is *forced* by the cookie
    being `!Clone` + `ZeroizeOnDrop` (can't copy it, won't move it out of the actor)
    and it **scopes the token to the handshake window** — a stale verification can't
    be stashed and reused, and the cookie zeroizes the moment `AUTHENTICATE` lands.
    The lifetime *is* the security property.

  Then "send `AUTHENTICATE` without a successful verify" is unrepresentable. The
  current `bool`/standalone-`client_hash` pair is the seam this attaches to.
- **The demux as a typed fork at ingress.** `ControlReply::is_async_event()` is the
  right primitive and the framer stays dumb, but a `bool` on a shared `ControlReply`
  lets the command-correlation path receive an event by mistake. At the one point
  the actor drains the framer, fork into
  `enum Framed { CommandReply(ControlReply), AsyncEvent(ControlReply) }` so the
  awaiting-command path and the `SETEVENTS` drain each handle only their own
  variant. The framer produces `ControlReply`; the actor classifies **once**, at
  the boundary — the poll/phase pathway made unmisusable.
- **Deferred actor obligations (pin with the same rigor the two files model):**
  - **CSPRNG client nonce, fresh per handshake.** The `&[u8; 32]` nonce is the seam;
    the actor must source it from a vetted CSPRNG — never a counter, never reused —
    or the challenge-response is gutted (rule 30/35).
  - **`AUTHCHALLENGE` reply parsing** is the deferred security-critical step:
    decoding `SERVERHASH=`/`SERVERNONCE=` hex and length-checking the nonce is where
    parsing bugs hide. The type discipline already sets the bar — the nonce is
    `[u8; 32]` (the parser must validate exactly 32 bytes at decode), while
    `verify_server_hash`'s `received: &[u8]` is variable and `verify_slice` tolerates
    any length. Carry the independent-KAT discipline into that parser.
  - **Cookie-file length.** `ControlCookie::new([u8; 32])` forces reading exactly 32
    bytes and rejecting a truncated/oversized `control_auth_cookie` at the boundary —
    keep it; do **not** add a `from_slice` escape hatch that bypasses it.
  - **`Err` → teardown → §3c.** Every `FramingError` is a desync with no safe resync
    (the type says so); wire each to **DQ-T0.6**'s failure path so a desync
    deterministically becomes the §3c backoff/posture, never a silent reconnect that
    retries into the same corruption.

### 3b. SP-T0b bootstrap readiness — the pinned contract (decided: internal GETINFO poll)

A hindsight review of the **landed** actor (PR #212) surfaced one seam: `TorControlClient`
reserves a `bootstrap: BootstrapState` field (the actor is meant to hold readiness
*internally*), but nothing yet drives it. **Decided: the actor owns a self-contained
`GETINFO status/bootstrap-phase` poll task** that drives `BootstrapState` and publishes
it as a `watch` — pinned here for SP-T0b the way §3a was pinned for PR-2.

> **Retraction (recorded, not erased — [`21`]).** An earlier draft pinned an *internal
> tap*: the actor would `SETEVENTS STATUS_CLIENT` and drive `BootstrapState` from the
> async `BOOTSTRAP PROGRESS` events. **Withdrawn.** The tap makes bootstrap detection
> ride `SETEVENTS`, which is a **shared, replace-not-add** resource the consumer also
> uses (the measurement's `SETEVENTS STREAM`) — so the actor would have had to own the
> *union* (`STREAM STATUS_CLIENT`), track the active set, and never let a consumer's
> `SetEvents` silently clobber `STATUS_CLIENT`. A `GETINFO` poll is a **command**
> (request/reply), not a subscription: it never touches `SETEVENTS`, so that entire
> coupling — the "`SETEVENTS`-union invariant" **and** the tap-vs-route routing change —
> **does not exist**. Two things the earlier draft asked for are therefore
> **deliberately absent, and their absence is the retraction holding: no `STATUS_CLIENT`
> subscription, no union invariant, no routing change.** Stated flatly because it is easy
> to re-derive by accident: the measurement's bare `SETEVENTS STREAM` is correct
> **permanently**, not "until SP-T0b" — there is no shared subscription for it to clobber.

**Why (the principle survives the mechanism change).** A consumer should depend on what
it *needs* — a one-bit "is the transport usable yet?" fact — not on *how the actor learned
it*. Making every consumer reimplement bootstrap-detection against Tor's wire format (and
re-break the day Tor changes it, or we swap to **Arti**, which reports readiness
completely differently) is a **leak of the abstraction the `WalletTorControl` exists to
provide**: the actor *is* the boundary between "the Tor control protocol" and "the rest of
the wallet." The poll confines the protocol knowledge (`GETINFO` keys, `PROGRESS=`
parsing) to the one component that already speaks it and hands everyone else the bit —
exactly what the tap would have, without entangling `SETEVENTS`. The cost is a poll
instead of a push, but bootstrap is a **one-time** startup event over tens of seconds: a
~1s poll adds negligible latency, and the decoupling is worth far more.

**The pinned contract (for SP-T0b):**

1. **Readiness is a fact, not an event:** expose `tokio::sync::watch<BootstrapState>`;
   the consumer holds the receiver (mirroring how `EventSink` hands out the `STREAM`
   channel). `watch` over `broadcast` because a **late** subscriber sees the *current*
   state immediately — a `ShardService` that starts *after* bootstrap completed must not
   wait forever for an event that already fired.
2. **An actor-owned poll task, spawned in `on_start`,** drives the watch through the
   **public `ask`** path — `GETINFO status/bootstrap-phase`, poll-to-100-then-stop. It
   subscribes nothing (`SETEVENTS` untouched), reshapes no routing, and stops once it
   observes `PROGRESS=100`/`TAG=done` (the watch then holds `Ready`). This is the same
   `ask` surface the DQ-T0.4 harness already exercises as its own gate.
3. **Detection (actor) vs policy (SP-T0b) — the same coupling discipline one level up.**
   *Detection:* the poll task parses `bootstrap-phase`, drives `BootstrapState`, publishes
   the watch — it knows Tor is at 100%, nothing more. *Policy:* SP-T0b's lifecycle owns
   the deadline, the backoff, and timeout → `Failed` → §3c; it `await`s the readiness bit
   and acts on it, parsing nothing. The protocol knowledge lives in exactly one place, and
   both consumers *and* SP-T0b's own lifecycle depend only on the bit.
4. **Managed-vs-attached child** on the `child` seam field: SP-T0b decides whether the
   actor spawned `tor` (managed → it owns shutdown) or attached to a running one (attached
   → it must not kill it). Shutdown rides the **`TAKEOWNERSHIP`** already landed in PR-2 —
   the control connection dropping exits a managed `tor` even on a crash — so "kill the
   child" is a backstop, not the primary path.

**One open sub-decision (settle at build, not here): the poll task's own error contract.**
If `ask` returns `SendError` mid-poll — the actor stopped because the control connection
dropped *during* bootstrap — the poll task should publish `BootstrapState::Failed` and
exit, so a consumer awaiting readiness gets `Failed` promptly rather than hanging until the
lifecycle timeout fires. That keeps **both** failure paths terminating the watch promptly —
*Tor never reaches 100%* (lifecycle deadline) and *the connection died mid-bootstrap*
(poll-task error) — differing only in which one the lifecycle policy attributes.
Recommended resolution above; pin it deliberately when SP-T0b builds. It does not change
the shape.

> **Note for the DQ-T0.4 measurement (built before SP-T0b):** it gates its first dial on
> bootstrap=100% via its own `GETINFO status/bootstrap-phase` poll (a test apparatus, not a
> production consumer), so it does not block on this contract. When SP-T0b lands the
> `watch`, the measurement's *gate* can migrate to awaiting the bit — but its `SETEVENTS
> STREAM` **never changes**, because under the poll design there is no `STATUS_CLIENT`
> subscription and hence no union invariant. That bare subscription is correct for good.

### 3c. DQ-T0.6 supervisor + posture — the pinned contract (decided 2026-07-02: retry-forever, auto-SOCKS)

**The economic frame (why this exists, and what it must optimize).** The slash is
**sliding-window `m`-of-`n`, sustained-failure-gated** (transport plan §5,
`failure_confirmation.rs::run_sliding`): a single missed challenge window is absorbed;
challenge cadence is epoch-scale while a tor restart is seconds — ~4 orders of magnitude of
margin. So the slashing risk DQ-T0.6 defends against is **not the crash; it is the silent,
unrecovered crash** (tor dies unattended, nothing retries, nobody is told, `m`-of-`n` trips
days later). The design center, in order: **never-silent** (posture always reflects reality,
degradation is loud), **never-unverified** (no respawn skips the SP-T0c gate),
**always-retrying** (an unattended node that stopped trying is a guaranteed slash; one that
keeps trying may self-heal). Backoff exists to avoid thrash, not to protect the network.

**Shape: a `WalletTorControl` supervisor task in `shekyl-tor-control-wallet`, over per-incarnation `TorControlClient`
actors.** The supervisor is a plain owned task (spawn incarnation → await its death or a
shutdown signal → classify → publish posture → back off → respawn), *not* kameo's
`SupervisedActorBuilder`: kameo 0.20's supervision has restart policies and a
`restart_limit(n, within)` but **no backoff delay**, and its restart-by-arg-reuse cannot
model our per-incarnation side effects (fresh readiness channel, re-run of the binary gate).
The owned-task idiom is also the crate's existing style (the bootstrap poll task). Liveness
policy lives in `shekyl-tor-control-wallet` because it is transport policy; the wallet layer consumes
posture and owns only the UX mapping (`82`).

**The posture contract (the SP-T1-facing API).** One **long-lived**
`tokio::sync::watch<TorPosture>` owned by the supervisor and outliving every incarnation
(the §3b per-incarnation `BootstrapState` watch becomes supervisor-internal):

- `Starting` — an incarnation is being launched (gate + spawn in progress).
- `Connecting { progress }` — bootstrapping (§3b telemetry passed through).
- `Ready { socks_addr, recovering }` — usable; **the SOCKS endpoint is data on the posture
  channel**. Read it at use-time (or via the `WalletTorControl::current_socks` accessor, which
  returns it only while the live posture is `Ready`), never cache it — a cached endpoint dies
  with its incarnation. `Ready` is published *unconditionally* the moment the transport is
  usable, even mid-episode: hiding a working transport from SP-T1 would turn a partial outage
  into a total one (missed challenge windows). `recovering` carries the episode continuity
  (see `Degraded`): a brief recovery during a degraded episode is `Ready { recovering: true }`.
- `Restarting { attempt, retry_in }` — died, will retry; normal-operations transient.
- `Degraded { last }` — the restart limit tripped inside its window **but retries
  continue** at the backoff cap. This is the operator-alarm hook (`82`), not a terminal
  state: there is **no give-up state at all**. Rationale above; a bounded-then-stop
  supervisor converts every unattended sustained transient into a certain slash. The alarm is
  an **episode**, not a single edge: an operator layer renders
  `Degraded ∪ Ready { recovering: true }` as one continuous incident (no flapping). It clears
  only when an incarnation holds `Ready` for `stable_reset` — the `Ready { recovering: false }`
  edge — which forgives prior instability *in place*; a genuine flapper never reaches a
  sustained `Ready` and keeps alarming.

**SOCKS endpoint: `SocksPort auto`, discovered per incarnation.** A fixed port re-bind can
race the dying incarnation's socket; `auto` (+ `GETINFO net/listeners/socks` after Ready —
the same discovery dance the control port already does via `ControlPortWriteToFile`)
eliminates the bind-conflict class and forces consumers onto the posture channel. The
`ManagedTor` knob stays typed (`Auto` for production, `Fixed(u16)` for harnesses).

**Restart classification (what retries, at what cadence):**

- **Transient** — child crash / control-socket drop / desync teardown (§3a) / bootstrap
  timeout / a missing SOCKS listener (`NoSocksListener`) / a wedged discovery reply
  (`socks_discovery_deadline`) / a supervisor-internal gate-task fault (`Internal`, a
  `spawn_blocking` `JoinError`, not a tor exit) → capped exponential backoff (~1s doubling to
  a ~60s cap), the attempt counter resetting after a sustained `Ready` period. This is the
  path a staker's liveness rides.
- **Trust failure** — the SP-T0c gate refuses (**any** `Binary(TorBinaryError)`:
  the directory is not the pinned bundle (`UnexpectedEntry`, `MissingFile`,
  `HashMismatch`), the candidate cannot be launched (`NotFound`, `NotAFile`,
  `NotExecutable`, `NotTheExecutable`, `UnsafeLoaderPath`, `Io`), or this
  platform has no managed tor (`Unavailable`)) → **no fast retry into an
  untrusted binary**: immediate `Degraded` + a slow re-discovery cadence (minutes), which
  is safe to retry forever because discovery never launches what it cannot verify — an
  operator who reinstalls the pinned bundle gets auto-recovery without a restart.
- **Clean stop** — caller-initiated shutdown → never restarted; the supervisor exits.

**Every spawn re-runs the SP-T0c gate.** `VerifiedTorBinary` is a point-in-time witness; a
respawn hours later (after, say, a package update replaced `tor`) through a retained witness
is exactly the TOCTOU-respawn gap the SP-T0c review named. The supervisor holds discovery
*inputs*, not a cached witness, and re-verifies (~3.6 MB hash) per incarnation. The rule-21
`fexecve` reopen anchor (DQ-T0.5) is unchanged.

**`DataDirectory` persists across restarts** — every incarnation reuses the same dir, so the
guard set survives supervision (consistent with DQ-T0.7's lean; a fresh dir per restart
would set guard-rotation policy *by accident*, the exact failure DQ-T0.7 exists to prevent).

**Detection vs policy, one level up (the §3b discipline).** The incarnation actor *detects*
and fails fast (it already stops on desync/EOF/spawn failure — never reconnects into a
desync); the supervisor owns *policy* (classification, backoff, posture). Nothing inside
the actor grows retry logic.

**Out of scope here:** the UX rendering of `Degraded` (wallet layer, `82`), and
serving-layer miss accounting (transport plan §5/§6) — both consume the posture watch.

---

## 4. Threat-model cross-check (origin-only — §7)

- **Control port is loopback, local-only** — it never crosses the network and observes circuit metadata
  for the wallet's *own* clients (no third-party exposure). C6/forensic surface: its data must not be
  logged (same discipline as the SOCKS username).
- **SOCKS port** is the per-`P` isolation lever (SP-T1); SP-T0 only makes it real — the isolation
  property is unchanged.
- **One process ⇒ shared guard set** = the deliberate §7 residual (do not split instances to "fix" it).
- **No new origin surface:** SP-T0 is the substrate the §0–§7 boundary already assumed; it adds a local
  control channel, not a network one.

---

## 5. Dependency posture + build order

- **Keystone: SP-T0a (control-port client)** — the measured property rides on it, and it is the rule-17
  dependency call (scoped over the **whole** consumer set, DQ-T0.2). **Buildable now** against a
  *system* Tor (no bundling needed to develop/test the protocol).
- **The gate lattice (distinct gates — don't over-bundle):**
  - **SP-T1 measured test → SP-T0 *only*.** It exercises `P`-vs-principal / `P_A`-vs-`P_B` circuit
    isolation — pure transport, no scan loop, no `PCanonicalId`. It lands against PR-204's *current*
    types the moment SP-T0's harness exists, **before #205** — so the keystone's measured property is
    demonstrable without waiting on PR-B. (At the alignment the type swap is a one-line
    `PCircuitTag::from_canonical_id` → `PCanonicalId::from_bytes` change *in the test*, not a rewrite.)
  - **`PCanonicalId` alignment → #205** (the type must exist; FOLLOWUPS — and it *deletes* `PCircuitTag`).
  - **SP-T2 (`PBlockSource`) → SP-T0 + #205** (needs SP-T0b's SOCKS endpoint, PR-B's generic `task.rs`
    plus the `BlockSource` `pub(crate)` → `pub` bump, and `PCanonicalId`).
- **Build order:** SP-T0a is **two PRs of one actor** — PR-1 (landed pure core) → **PR-2** (the `tokio`
  actor + the *authed* control connection) — then **SP-T0b layers onto the same actor**, it is **not** a
  parallel crate. §0/§3 put *one* `WalletTorControl` actor over both the child and the control connection, and
  SP-T0b's load-bearing pieces both ride PR-2's authed connection: the bootstrap gate polls progress over
  the control port (`GETINFO status/bootstrap-phase`, §3b), and `TAKEOWNERSHIP` (the T1 orphan-prevention)
  is a post-auth control command. So **serialize**: PR-2 freezes the actor's shape (struct fields, message
  enum, poll/phase loop) first; SP-T0b builds child-management + bootstrap-gate + `TAKEOWNERSHIP` on top.
  The *only* genuinely PR-2-independent slice is the bare child-spawn + SIGTERM-on-clean-close — pre-stage
  that for concurrency **only once PR-2 has frozen the actor shape**, else two agents collide on the one
  shared object and you reconcile a merge instead of a design. Then → **SP-T1-measured** (gated on SP-T0
  alone) → SP-T0c (packaging). SP-T3 shares SP-T0a's client (the `ADD_ONION` surface — DQ-T0.2). SP-T2
  lands when SP-T0 + #205 are both in.
- **Independent of PR-B (#205):** SP-T0 doesn't touch the scan loop, so it can start now.

---

## 6. Reopen anchors (`21`)

- **control-port client = roll-our-own** — reopen **only if** a maintained crate exposes **both** the
  raw isolation key (so Shekyl owns `derive_socks_user`) **and** raw `STREAM`/CircID (so DQ-T0.4 is
  performable); `tor-interface`'s opaque `CircuitToken` is a *false door* that satisfies neither (see
  DQ-T0.2's reopen). Verify in source, not docs.
- ~~**embedded Arti** (the §10 anchor) — unchanged, on its real trigger (SOCKS-isolation
  unenforceable); DQ-T0.4 is the detector for that trigger.~~ **RETIRED as a *remedy*, 2026-08-03
  (maintainer ruling): Arti is not the path — the Tor Expert Bundle is consumed as an external
  hash-pinned process. Note the asymmetry deliberately: the *trigger* remains real (if SOCKS
  isolation ever became unenforceable, that would still matter, and DQ-T0.4 remains its detector),
  but the *named remedy* is gone and no replacement is specified here. Should the trigger fire,
  the remedy is an open question for that round — it is not "embed Arti".**
- **packaging targets** — the per-target Guix / hash-pin split is a detail to work at SP-T0c.

## Revision history

- **2026-06-28:** Created. Round-0 scoping for SP-T0: the two loopback channels (SOCKS + control), the
  control-port-client dependency call (lean roll-our-own minimal, rule-17 gate) **scoped over the whole
  consumer set including SP-T3's `ADD_ONION`** + the security-surface pin (minimal commands, no
  `SETCONF` passthrough), the `WalletTorControl` lifecycle + bootstrap health-gate, the corrected measured
  test (**M1 same-target + negative control, M2 `P_A`-vs-`P_B`, M3 CircID at attach not `NEW`, M4
  bounded timeout**), reuse-not-own packaging, the origin-only cross-check, and the **gate lattice**
  (measured test → SP-T0 alone; `PCanonicalId` alignment/`PCircuitTag` deletion → #205; SP-T2 → both).
- **2026-06-28 (round-0 review):** T1 — crash-orphan cover via `TAKEOWNERSHIP`/`__OwningControllerProcess`
  (reconciles DQ-T0.1 to parent §3), added to the DQ-T0.2 command surface. T2 — promoted the
  `DataDirectory` choice to **DQ-T0.7** (cross-session guard posture; lean persistent + encrypted
  wallet-private dir, per Tor's guard design and §3 deviation-is-signature). T3 — DQ-T0.2 names the
  **async event/reply demux as the one structural hazard** (vs. bounded nuisances) and the SAFECOOKIE
  coupling (a dedicated handshake KAT). Minor — DQ-T0.5/SP-T0c pin the **Tor Expert Bundle**
  (torproject.org/download/tor) as the hash-pin source and make the `RELEASE_CHECKLIST.md` line an
  explicit SP-T0c deliverable.
- **2026-06-28 (DQ-T0.2 resolved — rule-17 source-check):** verified the control-client candidates at
  source. `torut` (Oct 2021) and `tor_control` (2017) are unmaintained; arti is *be-Tor*, not a
  controller. The one maintained, minimal-dep option — **`tor-interface`/Gosling (Apr 2026,
  hmac/sha2/zeroize)** — is a high-level `TorProvider` that **abstracts away the raw SOCKS port and raw
  `STREAM`/CircID events** our per-`P` isolation + measurement need. **Verdict: roll-our-own minimal**,
  grounded in that mismatch (not "nothing maintained"), **with Gosling read as the reference impl** for
  the demux / SAFECOOKIE / `ADD_ONION` edge cases. Reopen if a crate cleanly exposes raw SOCKS + raw
  events (confirm in source).
- **2026-06-29 (DQ-T0.2 — confirmed at source):** read `tor-interface-0.6.7` directly (closing the
  65%-doc-coverage caveat). Both disqualifiers verified and **independent**: no raw SOCKS port
  (`Socks5ProxyConfig` is *upstream*-proxy creds, the opposite direction from `IsolateSOCKSAuth`); no raw
  `STREAM`/CircID (`AsyncEvent` `pub(crate)`, controller/control-stream private `mod`, only `TorEvent`
  public). Tightened the reopen to a **conjunctive** criterion — the opaque `CircuitToken` is a *false
  door* (fails CX-1 ownership **and** DQ-T0.4 measurement); reopen needs **both** the raw isolation key
  **and** raw CircID. Pinned the reference (`legacy_tor_controller.rs`): SAFECOOKIE §3.5 +
  `ADD_ONION`/`DEL_ONION` §3.27/§3.38, and its **poll/phase demux** (not a concurrent reader) as the
  model SP-T0a's `WalletTorControl` actor adopts for free.
- **2026-06-29 (DQ-T0.4 co-validation note):** the M1 same/different-username pair (with M3's
  attach-time read) is *also* SP-T0a's event-parsing acceptance test — a zeroed-CircID reader (bad demux
  / `NEW` read) makes the same-username leg falsely green while the different-username leg fails, so the
  pair catches a broken reader; co-develop them. A green measured test asserts *reader-correctness*, not
  just isolation.
- **2026-06-29 (PCanonicalId alignment landed — PR #209):** §5's `PCircuitTag` → `PCanonicalId`
  dependency (gated on #205) is **done** — `shekyl-p-transport` now takes `&PCanonicalId` and
  `PCircuitTag` is deleted (byte-preserving). §5's `PCircuitTag::from_canonical_id` →
  `PCanonicalId::from_bytes` note is now historical; SP-T0a's measured test consumes the clean type.
- **2026-06-29 (SP-T0a pure-core review → §3a):** A hindsight pass over PR #208 (framer + SAFECOOKIE)
  found no correctness bugs and surfaced the actor-boundary type work for PR-2 — added §3a: the
  verify→authenticate typestate (`-> Option<ServerVerified>`), the `Framed` event/command fork at
  ingress, and the four deferred actor obligations (CSPRNG nonce, `AUTHCHALLENGE` parsing, cookie-file
  length, `Err` → DQ-T0.6 teardown). The pure modules correctly defer these; PR-2 designs them in.
- **2026-06-30 (§3b pinned — SP-T0b bootstrap readiness, poll not tap):** pinned the SP-T0b contract:
  `watch<BootstrapState>` (consumer holds the receiver, like `EventSink`), driven by an **actor-owned
  `GETINFO status/bootstrap-phase` poll task** in `on_start` over the public `ask` (poll-to-100-then-stop);
  detection (actor drives the watch) vs policy (SP-T0b lifecycle owns deadline → `Failed` → §5); managed-
  vs-attached child on the `child` seam, shutdown riding `TAKEOWNERSHIP`. **Retraction (`21`):** an earlier
  draft pinned an *internal tap* (`SETEVENTS STATUS_CLIENT`, drive from async `BOOTSTRAP PROGRESS`, with a
  `SETEVENTS`-union invariant + a tap-vs-route change). Withdrawn — a `GETINFO` poll is a command, not a
  subscription, so it never touches `SETEVENTS`; the union invariant and routing change **cannot exist**,
  and the DQ-T0.4 harness's bare `SETEVENTS STREAM` is correct **permanently** (nothing to clobber). One
  open sub-decision left for the build: the poll task's own error contract (recommended — publish
  `BootstrapState::Failed` and exit on a mid-poll `SendError`, so readiness never hangs). Corrected the
  §5 build-order line and the PR-217 harness comment to match; the fossil is caught before SP-T0b builds.
- **2026-07-02 (§3c pinned — DQ-T0.6 supervisor + posture, retry-forever / auto-SOCKS):** the "§5
  liveness path" pointer was dangling — this doc's §5 is build-order and the transport plan's §5 is the
  slash model; the backoff/posture contract itself was never written. Pinned as §3c: a `WalletTorControl`
  supervisor **task** in `shekyl-tor-control-wallet` (not kameo supervision — no backoff delay, arg-reuse restarts
  can't model per-incarnation side effects) over per-incarnation `TorControlClient` actors; one long-lived
  `watch<TorPosture>` (`Starting`/`Connecting`/`Ready{socks_addr}`/`Restarting`/`Degraded{last}`) with
  the SOCKS endpoint as *data on the channel* (`SocksPort auto` + `GETINFO net/listeners/socks`;
  consumers never cache); restart classification (transient → 1s→60s capped backoff; trust failure →
  no fast retry into an untrusted binary, slow re-discovery; clean stop → no restart); **no give-up
  state** — after the restart limit, `Degraded` alarms but retries continue (an unattended stopped
  node is a guaranteed `m`-of-`n` slash; a retrying one may self-heal); **every spawn re-runs the
  SP-T0c gate** (the witness is point-in-time — closes the TOCTOU-respawn note); `DataDirectory`
  persists across restarts (else DQ-T0.7 is decided by accident). Repointed the four dangling §5 refs
  (DQ-T0.3, DQ-T0.6, §3a teardown, §3b policy) to §3c.
- **2026-07-02 (DQ-T0.7 DECIDED — persistent `DataDirectory`, at-rest honesty):** ratified the lean:
  **persistent** (guard-spec: rotation multiplies malicious-guard draws; per-session rotation is a
  deviation-from-defaults signature). **Grounding correction (`21`-style honesty):** the lean's
  "encrypted-at-rest DataDirectory" mitigation is unimplementable in-process — tor is an external
  process reading plaintext, and the wallet's encryption is a file envelope (Argon2id+AEAD) it cannot
  consume. Replaced with what is real: a wallet-adjacent, wallet-controlled, non-world-writable
  placement contract (also the SP-T0c TOCTOU layout requirement; the §3c supervisor already reuses one
  dir so restarts cannot rotate guards), and an *inherited, disclosed* at-rest posture (tor's guard
  state is as protected as the storage the wallet lives on — the plaintext `state` file is the
  disclosed forensic delta vs ephemeral). Reopens: ephemeral on an adverse C6/target review; the
  at-rest half on a wallet-controlled encrypted mount **or the §10 arti anchor** (in-process guard
  state could live inside the wallet's encrypted store — a second benefit of that anchor). With
  DQ-T0.6 (§3c) built, this closes the last open DQ in the SP-T0 series.
- **2026-08-14 (§3c's operator-alarm hook is wired — OA-1; and the `EventSink` premise is corrected):**
  §3c has said since it was pinned that `Degraded` is "the operator-alarm hook (`82`)" and that an
  operator layer must render `Degraded ∪ Ready { recovering: true }` as **one continuous incident**.
  Nothing consumed it: the supervisor has been publishing alarm-shaped edges into no alarm layer.
  The new `shekyl-operator-alarm` crate is now that layer (OA-1), and it lives wallet-side exactly as
  §3c assigns — "the wallet layer consumes posture and owns only the UX mapping (`82`)". Three
  consequences worth recording here, because they are constraints this doc's contract imposed:
  (1) the channel is a **snapshot** (`watch<AlarmBoard>`), not an event stream, because the `warning`
  field exists on `Ready` and on no other variant — so off `Ready` the wallet does not *know* whether
  the guard topology is intact, and "not checking" has to be a value rather than an absence;
  (2) `Degraded`'s episode rule is enforced by a stable `IncidentId` rather than by raise/clear edges,
  since a `watch` coalesces and a subscriber otherwise cannot tell a continuing incident from a
  re-raise; (3) the translator takes the posture **receiver**, not a `WalletTorControl`, so the mapping is
  testable without a verified tor binary on the test machine.
  **Correction (`21`-style honesty, and it retires a planned slice):** the plan of record had a
  wallet-side translator consuming the control `EventSink`. It cannot do anything, and the reason is
  in this doc: async `650` events arrive only after a `SETEVENTS`, **no production call site issues
  one** (the DQ-T0.4 `STREAM` subscription is a harness), and the §3b retraction above settled that
  bootstrap readiness is a `GETINFO` poll — "a command, not a subscription, so it never touches
  `SETEVENTS`". So in production the sink receives nothing at all, and `ControlReply` is in any case a
  deliberately forensic surface ("parse it, never log it"), not an alarm vocabulary. The wallet's
  correct production value is the new `EventSink::unsubscribed()`, which states that at the
  construction site rather than leaving an anonymous dropped receiver that reads like an accident;
  whoever adds the first production `SETEVENTS` has to replace a call by that name. **Reopen:** if a
  production subscription ever lands (a `STATUS_CLIENT` consumer, a `STREAM`-based measurement outside
  the harness), the sink acquires a real consumer and its stalled-consumer residual — documented on
  `EventSink` — becomes live for the first time.
