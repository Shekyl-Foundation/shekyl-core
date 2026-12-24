# RT-W14 — service mode: design and rule-126 pre-flight

**Status: CLOSED 2026-12-18 (Rick).** RT-W14 (RT-16's service mode) is
built and its acceptance recorded. Authorized 2026-12-10; the design's six
questions ruled 2026-12-10, the pre-flight's four on 2026-12-11, and
presence's outcomes on 2026-12-14 (Rick; §8). Step 1, the install library
and `shekyl-cli service`, landed in #1809; step 2, the daemon's dispatcher,
in #1823, with its NSIS section after WP-W5; step 3, side by side, in
#1835; step 4, the tunnel on Windows and macOS, in #1888; step 5, RT-W13
again and the stop under load, in #1900, which records the slice's
acceptance in §5.1 (item 1's GUI half from the GUI lane's run). The
rendezvous key's comparison (D3) landed in #1902, and a check queued at a
stop reading the stop (§3.1) in #1897. §5.1's "not run" notes stand as
written. The steps are in §6; each was its own pull request, merged in
order. The node's default data directory (§2.5), which step 1 relies on,
landed in #1806. See the [channel design](RPC_CHANNEL.md), RT-16 and
§11.2.

This is the design document rule 126 asks of the new crate, the install
library (§2, D2).

## 1. What service mode builds on

**Built:**
- The `service` switch is accepted on every platform (IG-Q105). On Linux,
  FreeBSD and macOS service mode works:
  - the data home is checked and never created
    (`shekyl-daemon-config/src/paths.rs`);
  - the service's rendezvous directory (`/run/shekyl`, `/var/run/shekyl`,
    `/Library/Application Support/Shekyl`) is checked (`owner_socket.rs`);
  - the console key, its journalled install and `rpc-console-key-reset`
    (`shekyl-daemon-rpc/src/channel/console.rs`);
  - the console leg: a `0600` socket in the `0700` data directory on Unix,
    and on Windows a pipe whose DACL admits the service SID and
    Administrators (`channel/console_leg.rs`, `CONSOLE_PIPE_PREFIX`);
  - a service's default loopback channel listener and its format-2 record
    (RT-W12).
- **A node's default data directory** is `<root>/<network>` for every
  network, in both run modes, with its default log file inside it. A
  service refuses `data-dir` and `instance` (#1806).
- **The Windows rendezvous record, on the daemon's side.**
  `shekyl-win-sec/src/registry.rs` checks a key (owner Administrators or
  SYSTEM, every account may read, nobody else may write) and writes, reads
  and removes its values. `shekyl-daemon-rpc/src/channel/rendezvous.rs`
  publishes through it.
- **The stop path.** `shekyl-process/src/stop.rs` takes the Windows
  console's close, logoff and shutdown events (#1490).
- **Packaging:** the Linux `shekyld@.service` (`--service`, the account
  `shekyl`, `shekyl.slice`, no `--data-dir`); the macOS LaunchDaemon
  installed by `shekyld-install`, which refuses an install path a non-root
  account could rename; the FreeBSD rc.d scripts.
- **The GUI** latches on a service (`Standing::Latched`, from
  `LocalFault::Service` or `LocalFault::PeerCheck`) and shows the
  enrollment command.
- **The install library** (`shekyl-service-install`, over
  `shekyl-win-sec`'s `service` and `install` modules) and
  `shekyl-cli service daemon install|remove` (IG-Q123), step 1. An install
  runs D2's steps and ends with the service running or undone.
- **The Windows dispatcher** (D1, step 2): `shekyl-win-sec`'s `dispatcher`
  and `shekyl-daemon`'s `service`. The record lives under one subkey per
  network, composed by `shekyl-rpc-rendezvous`'s `network_key`.
- **Enroll at install** (D4): the Windows word and macOS `shekyld-install`
  take `--rpc-client-fingerprint`; the Linux packages print the command.
- **Presence and the side-by-side rule** (D5, §3.1, step 3).
  `shekyl-rpc-rendezvous/src/presence.rs` is the one check (`PresenceAt`,
  `Presence`); `shekyl-daemon-rpc/src/channel/rendezvous.rs` binds the
  service's presence socket; `shekyl-daemon/src/side_by_side.rs` is the
  run-as-me refusal and the watch. Both clients resolve through
  `LocalTarget::resolve`, and a `Present` reads only the record
  `PresenceAt::open` named.
- **The NSIS section** (D2, D4, §3.5), in `contrib/packaging/windows/shekyl.nsi`.
  The optional "Run the node as a service" component runs `service daemon
  install` for the network picked on its page, with the fingerprint given
  there, filled in from `rpc key show` only when the installer's account is
  the session's logged-in person. While a node service is installed the
  directory page is not offered. An upgrade stops each installed node
  service through the service manager's own calls before it replaces a
  file, refusing to replace anything when one does not stop within
  `STOP_WITHIN`, and starts again each one that was running. The uninstall
  runs `service daemon remove` for each installed network first, stopping
  at one that is not removed, then deletes only `InstallDir`, then
  `Rendezvous` and `Software\Shekyl` when empty. A test in
  `shekyl-service-install` holds the script's service names, keys and
  bound to the crate's.
- **The tunnel's service on Windows** (D7, step 4): `service tunnel
  install|remove` over the install library (`shekyl-service-install`'s
  `tunnel`), the dispatcher in `shekyl-rpc-tunnel/src/start.rs`, and the
  pipe for listed accounts, `shekyl-win-sec`'s `ListedPipeListener`. The
  install starts the service once to make its key, as the account that
  reads it, and leaves it stopped until its settings are written. The NSIS
  script upgrades and removes it with the node's services.
- **The tunnel's service on macOS** (D7, step 4):
  `contrib/packaging/macos/shekyl-rpc-tunnel-install`, which shares its
  account checks, rollback and lock with `shekyld-install` through
  `service-common`, and installs no service until the settings are there.
- **RT-P8 items 5, 6 and 8** ran on a Windows host in step 2, and item 7
  in step 3 on a Windows host and a Linux host (`RPC_CHANNEL.md` §9.1).

**Not built (RT-W14's job):**
- **The GUI's side of step 3** (§3.4), a paired GUI pull request.

## 2. The design

### D1. The Windows dispatcher

- `service` on Windows enters `StartServiceCtrlDispatcherW` at process
  entry. Started outside the service manager, the connect fails, and the
  start is refused with its own code and a rule-82 message: this switch is
  for the service manager; to run in a window, leave it out.
- **Readiness:** `SERVICE_START_PENDING`, with checkpoints and wait hints,
  while the configuration, the checks and the store open;
  `SERVICE_RUNNING` only once the rendezvous record is published, so
  "running" means a client can find the node. The first report is made as
  soon as the handler is registered. Each step reports a checkpoint, and so
  does the store's open as it reads and writes its file, at most once a
  second: the open of a store the last stop did not close is a repair that
  reads the whole file three times, as long as the file and the disk make
  it, so the 60 s hint bounds the silence between two reports, never the
  open. A start report once the state has moved on is not made.
- **Stopping.** `SERVICE_CONTROL_STOP` and `SERVICE_CONTROL_PRESHUTDOWN`
  feed `shekyl-process`'s one stop path, reported as `SERVICE_STOP_PENDING`
  with checkpoints. Both are accepted while the start is pending too: the
  service manager refuses a stop to a service that accepts none
  (`ERROR_INVALID_SERVICE_CONTROL`, measured on a Windows host), and a
  start lasts as long as a store's repair. The node arms its stops once
  its store is open. A stop before that is taken by nothing, and ends the
  process at once, as a Unix stop before the handlers are installed does:
  the handler reports the service stopped, cleanly, so no failure action
  starts it again, and answers the control; the dispatcher, returning once
  the service is stopped, ends the process. A process ended inside the
  handler breaks the control's pipe, and `sc stop` and the removal read
  the stop as failed (`ERROR_BROKEN_PIPE`, measured on a Windows host).
  The next start repairs the store again, from the file's last commit. A
  stop after the arm, before `SERVICE_RUNNING`, is the node's clean stop,
  and the running report is not made.
- **A refused start** stops with `ERROR_SERVICE_SPECIFIC_ERROR`, the
  daemon's typed code as the service-specific exit code, and its words in
  the log file.
- **The tunnel uses the same dispatcher.** It lives in `shekyl-win-sec`, on
  `windows-sys`, beside the pipe, DACL and registry code (ruled
  2026-12-10). Rule 145's list of operating-system calls names the service
  manager's APIs.

### D2. One install library, with `shekyl-cli`'s words over it

The library is a new crate. `shekyl-cli service daemon install` and
`service daemon remove` are its words (§2.2). The NSIS installer calls them
from an optional "Run the node as a service" section; it already runs
elevated.

On Windows, `install` does the following, in this order, refusing (never
repairing) at each step but the second:

1. **Refuses unless elevated.**
2. **Names an install directory a non-administrator can write, and goes
   on** (§8, 2026-12-16). `shekyld.exe`, `tor\tor.exe` and every
   directory above them are read for writers besides Administrators,
   SYSTEM and TrustedInstaller. Anyone who can replace the binary, or plant
   a DLL beside it, runs code as the service account, console key
   included. Each such path is named, with its writers, before the
   install's other words; a link among them is refused. The NSIS installer
   warns of a folder outside Program Files before it extracts anything.
3. **Registers the service** (D3 names it):
   - its `ImagePath` **quoted**, with `--service --network <n>` and nothing
     else: a service takes the default data directory and log file;
   - the virtual account `NT SERVICE\<name>`, with no password;
   - `SERVICE_SID_TYPE_RESTRICTED`;
   - required privileges `SeChangeNotifyPrivilege` alone, unless RT-P8
     item 5 shows another is needed;
   - failure actions: a restart after 10 s, another after 60 s, then no
     action, with a day's reset period: a service that fails a third time
     within a day ends stopped, and the daemon's exit code and log name the
     cause (Rick, 2026-12-11: the service manager owns the retries and the
     giving up);
   - start type automatic, delayed (ruled 2026-12-10);
   - its security descriptor read back, with Authenticated Users'
     `SERVICE_QUERY_STATUS` added when it is missing (§2.1);
   - a pre-shutdown timeout of 90 s (`PRESHUTDOWN_TIMEOUT`), set in step 2
     from the clean stop it measured (D9).
4. **Creates the data home** with its final descriptor at creation, and
   reads it back (D3).
5. **Creates the network's registry subkey** with its final DACL (D3).
6. **Starts the service** and waits for `SERVICE_RUNNING`, for as long as
   the start makes progress, as the service manager's own clients wait:
   each new checkpoint starts the wait again, and a checkpoint not followed
   within the hint the service gave with it is a stall
   (`service.start`). The service manager's report before the process
   connected (checkpoint 0) is the manager's to end. A start that
   does not reach running undoes the install, as any failure after the
   registration does: a service left registered would restart on failure
   and again at every boot. The undo takes the service down as `remove`
   does. A directory the node wrote its log into stays,
   with exactly the installer's descriptor, so the log says why.
7. **Enrolls the installing person** (D4) as the administrator, over the
   console pipe, with the `wallet` preset. A fingerprint the node already
   holds, as a reinstall over a kept data directory finds it, is enrolled:
   the install says so and leaves its ceiling as it was. A failed
   enrollment leaves the service running, exits with its own install code
   (never plain success), and prints the enrollment command.

`remove` takes the service down and deletes its network's registry
subkey. It marks the service for deletion first, so neither a failure
action nor a boot starts it again, then stops it and waits up to 120 s. A
node that takes no stop in that time (a hung one, or one that accepts no
stop) has its process ended, as systemd ends a unit whose stop runs past
its bound, and the removal says so. It says nothing of the store: a stop
during the store's open, or a kill before the removal, leaves it unclosed
too, and the release cannot tell; the next node to open it reports the
repair as it starts. It keeps the data home and its keys unless `--data` is given
(ruled 2026-12-10): chain data and keys are never deleted as a side
effect.

On an upgrade NSIS stops each installed Shekyl service before replacing a
binary, and starts it again afterwards. An existing `%ProgramData%\shekyl`
is kept only if it is owned by Administrators, carries exactly the
installer's protected descriptor with nothing inherited, and is not a
reparse point; anything else is moved aside and reported (ruled
2026-12-10).

### D3. One service, account, directory and registry subkey per network

With one registry key for every network, every network's service account
could write every network's record: a compromised testnet daemon could
delete mainnet's record, or point mainnet's `view` line at its own
plaintext listener. Virtual accounts are per service anyway, so on Windows
each network gets its own (ruled 2026-12-10):
- services `shekyld-<network>`, running as `NT SERVICE\shekyld-<network>`;
- **the root** `%ProgramData%\shekyl`: owned by Administrators;
  Administrators and SYSTEM full control; each Shekyl service SID traverse
  and read only;
- **each network's directory** `%ProgramData%\shekyl\<network>`, mainnet
  included: protected, admitting only its own service SID, Administrators
  and SYSTEM. Its log file is inside it;
- **the registry:** `HKLM\SOFTWARE\Shekyl\Rendezvous\<network>`, one
  subkey per network, created by the installer with its final DACL and
  writable only by its own network's account, Administrators and SYSTEM.
  The daemon checks its own subkey; `RendezvousKey::check`'s rule is
  unchanged, applied per subkey. No installer amends an existing key's
  DACL. An install keeps an existing `Rendezvous` key whose owner,
  protection and entries are the installer's, whatever its auto-inherit
  flag and the order of its allow entries, and refuses any other, naming
  the subkeys that deleting it would take: each of those networks' services
  is then removed and installed again, since the daemon never creates its
  subkey (Rick, 2026-12-18).

On Linux and macOS one `shekyl` account runs every network, so the same
cross-network reach exists there. Splitting the Unix accounts is not in
this slice. It was rejected on 2026-12-24 (Rick), with its reopening
criterion in [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §12.

### D4. Enroll at install: whose key

On Windows the installer runs elevated, and under UAC the elevated account
can be a different administrator from the person installing. Reading a key
from its own profile would enroll the administrator, not the person. So
the install step takes a fingerprint, never a key:
`shekyl-cli service daemon install --rpc-client-fingerprint <hash>`. NSIS
shows a page for it, prefilled only when the elevated process's account is
the logged-in person's own (it then derives the fingerprint from that
account's existing client key); otherwise empty, saying where the GUI shows
the fingerprint. It never creates a key, and never reads another account's.

Linux and FreeBSD packages enroll no one: a package script has no
installing user except through the environment, which IG-13 forbids
reading. Their post-install message prints the one command an
administrator runs with the console key. macOS `shekyld-install` takes the
same optional `--rpc-client-fingerprint`.

An install leaves nothing in the elevated account's home (Rick,
2026-12-12). The enrollment words (`rpc client add`, `set`, `remove`,
`list`, `rpc bundle show`) run before any wallet session, as the service
words do, so they start no wallet server and make no per-account root. No
status check makes a client key: with none, it says the node was not
reached and why (IG-Q109). A key is made when a wallet opens its channel,
or by `rpc key create`.

### D5. Side by side, on every platform

- A run-as-me default daemon refuses to start while a service default
  instance for its network is present, and watches for one, stopping
  cleanly, saying why, when one appears.
- Clients resolve the service first when both answer, and a failed peer
  check on either is a hard stop.
- **Presence** (§2.1) is read from a trust root only the service account
  could produce, so a record left by a crash doesn't count, and it needs
  no enrollment. It is the same check whether or not the service's channel
  is on.

### D6. Tor under the service's account

`tor.exe` stays beside `shekyld.exe` (covered by D2's directory check). Its
data and keys go under the network's directory, and the service SID is
granted write there. RT-P8 item 5 confirms Tor starts, bootstraps and
publishes under the restricted token.

### D7. The tunnel

- **Windows:** its own service through the same library
  (`shekyl-cli service tunnel install`), as `NT SERVICE\shekyl-rpc-tunnel`,
  its key and configuration in `%ProgramData%\shekyl-tunnel` (protected,
  admitting only that account, Administrators and SYSTEM). Consumers reach
  it on a named pipe whose DACL names only the accounts the configuration
  lists (`listen-pipe`, `listen-pipe-account`), refusing remote clients.
  Loopback TCP stays opt-in, with the browser guard. A new pipe instance is
  created only once a place is free (§2.3).
- **macOS:** a LaunchDaemon `org.shekyl.rpc-tunnel` running as
  `_shekyl-tunnel`, a hidden account the installer creates; configuration
  `root:_shekyl-tunnel` 0640, the key directory 0700.
- When these land, the user guide's interim warnings go.

### D8. Docs and stale text

`INSTALLATION_GUIDE.md`'s Task Scheduler paragraph is replaced with the two
run modes (§11.2's last row); the text that described a Windows service
rendezvous directory, which the registry replaced, is fixed;
IG-F13's Windows half closes; `INPUT_GRAMMAR.md` gains Part N's rows.

### D9. Probes

RT-P8 items 5–8 run on a real Windows host, elevated, and gate the label on
the Windows steps:
- **item 5:** network access, the restricted SID type, the privilege list,
  and Tor as the child;
- **item 6:** the data home created with its descriptor in one
  `CreateDirectoryW` call, read back, and an unelevated process racing the
  creation unable to place anything inside;
- **item 7:** the side-by-side refusal, the watch and client precedence,
  on Linux too; `sc sdshow` read, and the service queried as a standard,
  an interactive and a batch user;
- **item 8:** the registry rule, per subkey.

The daemon's clean stop time is measured on the Windows host; it sets the
pre-shutdown timeout, and on the floor device the Linux unit's
`TimeoutStopSec` if that is shorter. Measured in step 2:
- **Windows** (a Windows host, 8 cores, regtest, idle, the service's
  stop): 2.5 to 8.2 s over five stops. Windows' default pre-shutdown
  timeout is 10 s, less than the teardown's own bounds before the store
  closes (5 s each for the sync owner, the node's runtime and Tor's
  control), so the install sets 90 s: the stop the Linux unit (systemd's
  default `TimeoutStopSec`) and the macOS plist (`ExitTimeOut`) give.
- **The floor device** (`Raspberry Pi 4 Model B, 4 GB`, the testnet
  service on the release before step 2, read from the unit's journal; its
  sync state at each stop was not read): 0.1 to 5.4 s over five stops,
  inside the unit's 90 s, which it keeps.

Measured in step 5, under load (2026-12-18):
- **Windows** (a Windows host, 8 cores, a release build of `dev`
  `bcad90afc4`, regtest, the service's stop): 3.6, 4.7, 5.2, 4.7 and
  5.5 s over five stops, each ending `STOPPED` with exit 0. At each stop
  the node had served 60 s of load: its miner on 2 threads at
  `dev-difficulty = 1`, about one block every 4 s; four clients calling
  `daemon status` back to back over the channel, 1,860 to 2,740 calls a
  minute between them with none refused; Tor bootstrapped; and the
  host's own testnet node mining beside it, the processor at 100 %. The
  slowest stop is 6 % of the 90 s pre-shutdown timeout, which stands.
- **Windows' shutdown** (the same host and build, the same load, the
  host restarted with the service running): the service stopped 18.2 s
  after the restart began, with no event that it overran its
  pre-shutdown (§5.1, item 4).

## 3. Presence, the names, and the rest of the pre-flight

### 3.1 Presence (D5)

- **Linux, FreeBSD and macOS: a presence socket.** The service binds a
  Unix socket in its rendezvous directory, beside the record, named for
  the network and instance (`shekyl-<name>.presence`). Only the service
  account can write that directory (IG-Q105's checks). Its mode is set to
  `0666` before it takes its name (bind to a temporary name, set the mode,
  rename into place). At each connection it sends one byte, the service's
  own state, and closes: starting (bound, the record not yet published),
  running (the record published), stopping (from the start of a stop). It
  answers from a runtime of its own, one thread, so it outlives the RPC's
  runtime and drains its queue while the node is busy. A client connects
  without waiting, reads the peer's credentials (`SO_PEERCRED`,
  `getpeereid`), and only when the peer is the owner of the rendezvous
  directory reads the byte, within `PRESENCE_ANSWER_WITHIN` (1 s). The
  timeout is set before the connect: macOS refuses a socket option on a
  socket whose peer has closed. A file at the place that is not a socket
  is read by its type, since Linux refuses that connect and macOS answers
  `ENOTSOCK`.
- **The live socket beside it.** On FreeBSD and macOS a full queue
  refuses a connection, as a socket a crash left does. So the service
  also binds a datagram socket, `shekyl-<name>.live`, the same
  way (`0666`, renamed into place), before the presence socket, and
  releases it after. It is never read and has no queue: a connect to it
  succeeds while the service holds it, however full its buffer, and is
  refused once the service is gone. A check reads it only when the
  presence socket refuses a connection: held by the directory's owner
  means a full queue; refused or no file means absent. Measured on Linux
  and on a macOS host (2026-12-14). Linux reads a full queue as `EAGAIN`
  before it gets there; the code is the same on every Unix.
- **Windows: the service manager's state.** A client opens
  `shekyld-<network>` with `SERVICE_QUERY_STATUS` and reads
  `QueryServiceStatusEx`. Only an administrator can register a service, and
  D1 reports `SERVICE_RUNNING` only once the record is published, so
  `RUNNING` is the attestation and no name is added that anyone could
  squat. The installer grants Authenticated Users `SERVICE_QUERY_STATUS`
  when the service's descriptor lacks it. `START_PENDING` is starting and
  `STOP_PENDING` stopping; any other state but stopped and running is
  present and not serving, with no code of its own (the service accepts
  only stop and pre-shutdown, so it never pauses).
- **What a check finds** (Rick, 2026-12-14):
  - **Absent** is exactly "stopped" or "not found": on Unix no file, a
    file that is not a socket, or a refused connection with the live
    socket not held; `ERROR_SERVICE_DOES_NOT_EXIST` or `SERVICE_STOPPED`
    on Windows.
  - **Every other state is present.** "Starting" is read from the
    service's own state (`START_PENDING`, or the byte), never inferred
    from a missing record. Running with no record has its own words: the
    service runs with its channel off.
  - **Present and unconfirmed:** a full queue (`EAGAIN` on Linux; on
    FreeBSD and macOS a refusal with the live socket held), no state in
    time, or any other error the check cannot name.
    Never a fault, never absence, and it never stops a node.
  - **A connection that ends with nothing said is looked at once more**
    (Rick, 2026-12-18), and the second answer stands. A socket that closes
    with a check still queued ends it so, a killed service's included. The
    system may word that ending as an end with nothing read, a reset or a
    broken pipe; all are the one ending, `presence.no-state` when the
    second look meets it too. The second look finds the socket left with
    nothing listening, which is absent.
  - **A fault** only for a denied access (on Windows only
    `ERROR_ACCESS_DENIED`), an account other than the service's at its
    place, or a state byte this build does not know.
  - On Windows `ERROR_SHUTDOWN_IN_PROGRESS` takes the normal stop path.
  - Every outcome has its own code and words: `presence.queue-full`,
    `presence.no-state`, `presence.shutting-down`, `presence.error`,
    `presence.denied`, `presence.owner`, `presence.state`; a refused start
    prefixes them with `config.service.`.
- **Order:** the presence socket is bound before the store opens and the
  record is published. A stop says "stopping" first, then removes the
  record, closes the store, releases the data directory's lock, and
  releases the presence last (`HeldToTheEnd::release`): the presence
  socket's name, then a "stopping" to each check still queued on it, then
  the socket, then the live socket. A check queued at the stop reads the
  stop, never a closed connection.
- **The start** of a run-as-me node refuses beside any present service:
  `config.service.present` with the state it said, or the unconfirmed
  outcome's or the fault's own code.
- **The watch** polls the same check every 5 s (`PRESENCE_WATCH_EVERY`), on
  every platform. A service seen with its state known stops the node
  cleanly, with that state in its words. The computer shutting down is
  the normal stop, clean. An unconfirmed presence is logged once per
  change, with its code, and the node keeps running. A fault stops it as
  a failure, with the fault's code and words. All apply only to a
  run-as-me node's default instance: a named instance has its own data
  directory and rendezvous names, and runs beside a service by design.
- A client reads the record only after the check says "running", and
  tries no other node while a service is present in any state.

### 3.2 The names (Part N of `INPUT_GRAMMAR.md`, IG-Q123 onward)

| Word | Glossary change |
|---|---|
| `shekyl-cli service daemon install`, `service daemon remove` | `daemon` gains parent `service`; new `install` (*verb*, parents `daemon`, `tunnel`); `remove` gains `daemon`, `tunnel` |
| `shekyl-cli service tunnel install`, `service tunnel remove` | new `tunnel` (parent `service`) |
| `--rpc-client-fingerprint <hash>` (install, and macOS `shekyld-install`) | none |
| `--data`, a switch under `remove`: the data home goes too | `data` gains parent `remove` |
| the tunnel's `listen-pipe` (a switch: serve consumers on `\\.\pipe\shekyl-rpc-tunnel-<network>`) | new `pipe` (parent `listen`) |
| the tunnel's `listen-pipe-account` (repeated) | new `account` (parent `pipe`); a new value kind `account`: a qualified Windows account name (`MACHINE\user`, `DOMAIN\user`, `NT SERVICE\name`), resolved to a SID once at load. An unqualified or unresolvable name is refused, each with its own code; each resolved SID is logged at start |
| the tunnel's `service` switch | none; a row in the tunnel's table |

The install step enrolls the fingerprint with the `wallet` preset, the
ceiling `shekyl_rpc_types::operator::Command::ClientAdd` prints.

### 3.3 The tunnel's pipe follows the wait rule

As for the TCP listener (#1800), a new pipe instance is created only once
a place is free. A consumer beyond the cap gets `ERROR_PIPE_BUSY` and
waits in `WaitNamedPipe`; nothing is accepted and then closed.

### 3.4 Clients and the GUI (step 3)

- One resolution order for both clients: the presence check, then the
  service's record, then the owner's socket or pipe. A `Stale` owner leg no
  longer masks a present service.
- The GUI's tests: with the GUI's own run-as-me node running, a service
  starts; the node exits on its watch with its reason logged; the keeper
  shows the node's stop words, and re-checks only when a person presses
  Start (ruled 2026-12-10); the wallet's next connection resolves "this
  computer" again and finds the service. A stale record with nothing
  answering latches nothing.

### 3.5 The registry at uninstall

`service daemon remove` deletes its network's subkey. NSIS's uninstall runs
it for each installed network, then deletes only its own `InstallDir`
value, then `Rendezvous` and `Software\Shekyl` with `/ifempty`. A blanket
`DeleteRegKey` would wipe another network's record while that network's
service still runs.

## 4. Threats this design answers

- **A writable install directory, or DLL planting:** warned of, not
  refused (§8, 2026-12-16): D2 step 2, and the installer's warning for a
  folder outside Program Files.
- **An unquoted service path:** D2 step 3.
- **A pre-created or pre-ACL'd data home:** creation with the descriptor,
  never adopting a path.
- **A pre-created registry key:** standard users cannot create keys under
  `HKLM\SOFTWARE`; the daemon's check still refuses one that is exposed.
- **One network's daemon reaching another's record or data:** D3 on
  Windows; open on Unix.
- **Enrolling the wrong identity at install:** D4.
- **The console key leaking:** readable by the service account and
  Administrators only, recovered offline, and never in the installer.
- **Two default nodes on one machine:** D5.
- **A stale record read as a live service:** §3.1; the record is read only
  after the presence check.
- **An access failure read as "no service":** §3.1; only stopped or not
  found is absence.
- **A flood of connections to the presence socket:** §3.1; a full queue is
  present and unconfirmed, so it neither lets a second default node start
  nor stops one that runs.
- **A squatted name:** on Windows D5 adds no name; on Unix the presence
  socket lives where only the service account can write.
- **One network's uninstall wiping another's record:** §3.5.
- **A tunnel sharing the node's account:** D7.

## 5. Acceptance (the whole slice)

1. **Install:** on a clean Windows host,
   `shekyl-cli service daemon install --network testnet --rpc-client-fingerprint <fp>`
   gives a running service under `NT SERVICE\shekyld-testnet`, its data
   home and subkey with exactly the ruled descriptors (read back), and the
   installing person's GUI reaching it over the channel with no further
   step.
2. **Hostile paths refused:** an install directory a standard user can
   write; a pre-existing `%ProgramData%\shekyl` a standard user created
   (moved aside and reported, never adopted). An `ImagePath` containing
   spaces is registered quoted.
3. **Never SYSTEM:** the service's process token, and Tor's, is the virtual
   account's, restricted, holding only the listed privileges.
4. **Stop:** stopping the service, and shutting Windows down, both run the
   clean stop inside the pre-shutdown timeout. A crash is restarted twice;
   a third failure within a day leaves the service stopped.
5. **Cross-network:** the testnet service's account cannot write mainnet's
   subkey or directory.
6. **Side by side:** a run-as-me default daemon refuses to start beside a
   running service; one already running stops when the service starts; a
   client picks the service; a stale record from a killed service blocks
   nothing; a permission-denied check refuses rather than starts.
7. **Console:** an administrator's `shekyld <command>` works with the
   console key, a standard user's fails with its own refusal, and
   `rpc-console-key-reset` recovers a lost key on Windows.
8. **Tunnel:** on Windows a listed account's consumer reaches the tunnel
   over its pipe and an unlisted one is refused at open; on macOS the
   tunnel runs as `_shekyl-tunnel` and cannot read the node's data home.
9. **Uninstall:** removes the service and its subkey and keeps the data
   home unless `--data` is given.
10. **RT-W13:** §11.2 is empty.

### 5.1 The record, 2026-12-18

What holds each item at `dev` `bcad90afc4`, step 5's runs, and what no run
has shown. Every Windows run named here was elevated on a Windows host;
step 5's ran on a release build of that commit, on regtest, with the
pinned Tor beside the daemon.

1. **Install: met.** #1869's installer
   runs `service daemon install --network testnet` and was run on two
   Windows hosts: the service ran as `NT SERVICE\shekyld-testnet`,
   delayed automatic, its command line quoted, and `rpc client list`
   showed the installing person's key. The descriptors were read back
   from outside on regtest (#1823, RT-P8 items 6 and 8); on testnet the
   install's own read-back holds them
   (`an_install_makes_what_it_says_and_a_removal_takes_it_away`).
   - **The installing person's GUI** (the GUI lane, Rick 2026-12-18):
     on a Windows host, release builds of core `dev` `957bf4f6a5` and
     GUI `dev` `321aa30`, stagenet. A temporary local administrator, in
     their own Remote Desktop session, made their key at medium
     integrity, ran `service daemon install --network stagenet` elevated
     with its fingerprint, and opened the GUI wallet unelevated. On
     stagenet it showed the service's status. Its two connections went
     to the channel's port, held by `shekyld` running as
     `NT SERVICE\shekyld-stagenet`; it ran no stagenet node of its own,
     and no remote node was set. `rpc client list` showed the person's
     key with the wallet preset.
   - Beyond opening the GUI, the person made their key, gave its
     fingerprint to the install, and chose stagenet, since the GUI opens
     on mainnet. Not run: the NSIS install into `Program Files` with the
     GUI, a person not enrolled, and a service synced with peers.
2. **Hostile paths: met, as amended.** The 2026-12-16 ruling (§8) makes a
   folder others can write a warning, not a refusal; #1869's runs and
   `an_executable_others_can_write_is_named_and_the_install_goes_on`
   show the warning and the install going on. A squatted
   `%ProgramData%\shekyl` was moved aside and reported, never adopted
   (#1823; `a_kept_home_is_kept_and_a_foreign_one_moves_aside`); the
   squatter was the host account's token at basic trust, not a second
   standard account. A path with spaces is registered quoted
   (`a_network_names_its_service_and_its_quoted_command_line`; read back
   live from `Program Files` in #1869).
3. **Never SYSTEM: met.** The node's token and Tor's are the virtual
   account's, restricted, with `SeChangeNotifyPrivilege` alone (#1823,
   RT-P8 item 5, regtest). The account and its restriction come from the
   service's registration, which is the same for every network.
4. **Stop: met.** The stop under load is D9's (step 5: 3.6 to 5.5 s against the
   90 s pre-shutdown timeout). A crash, step 5: the node ended by force
   three times. The service manager logged 7031 "1 time(s) … Restart the
   service" in 10 s, and the node ran again 16 s after the kill; 7031
   "2 time(s)" in 60 s, and it ran again 61.1 s after the kill; then 7034
   "3 time(s)" with no action, and two minutes later it was still
   `STOPPED`, exit 1067. `a_refused_start_is_restarted_by_the_schedule_then_ends_stopped_with_its_code`
   holds the schedule on every CI run. Windows' shutdown, step 5: the
   host restarted with the service running under the same load, an hour
   and a half and 1,408 blocks into its run. The node logged "stop
   requested by the system's shutdown"; the service manager logged it
   stopped 18.2 s after the restart began (event 1074 to 7036), inside
   the 90 s pre-shutdown timeout, with no 7043; after the boot the
   delayed automatic start ran it again, and its store opened with no
   repair.
5. **Cross-network: met.** Step 5 adds
   `shekyl-service-install/tests/networks_apart.rs`: a network's folder
   and its rendezvous subkey are made with the installer's descriptors
   for mainnet's service SID, then written as mainnet's service and as
   testnet's, through the system's own access check, with the
   restricting SIDs a restricted service's token holds (the service SID,
   Everyone and `WRITE RESTRICTED`; `as_restricted_service`). Mainnet's
   service writes both; testnet's is refused both, and nothing is left.
   On a Windows host, elevated: both pass; with Everyone given full
   control in the folder's descriptor the folder's test fails, and in
   the subkey's the subkey's test fails. CI's Windows job runs them,
   with a floor of 2.
6. **Side by side: met.** RT-P8 item 7 (#1835): the refusal, the
   stand-down and the client's choice on Windows and Linux. A killed
   service's leftovers and a denied check, on Linux (`side_by_side.rs`).
   On Windows, step 5: after the third crash left the service stopped
   with its record still in its subkey, a run-as-me node started beside
   it and `daemon status` reached that node.
7. **Console: met.** An administrator's `rpc client list` is served over
   the service's console key (#1823; #1869 on testnet). Step 5: a
   temporary standard account's `rpc client list`, run as that account,
   ended with exit 1 and "This command needs the node's console key,
   which is missing or cannot be read. Run it as an administrator; …".
   `rpc-console-key-reset` replaced the key on Windows, and the next
   start served the console with the new one (#1863, stagenet).
8. **Tunnel: met.** On Windows a listed account was answered over the
   pipe and an unlisted account, an administrator among them, refused at
   open (#1888; `a_listed_account_opens_the_pipe_and_no_other_does`). On
   macOS the tunnel runs as `_shekyl-tunnel` (#1888), and after a reboot
   the node, the tunnel and the testnet node came back on their own and
   a call through the tunnel answered (2026-12-18).
9. **Uninstall: met.** `service daemon remove` with and without `--data`
   (#1823, #1835, #1888's tunnel; #1869's uninstaller on testnet),
   pinned by `an_install_makes_what_it_says_and_a_removal_takes_it_away`.
10. **RT-W13: met.** §11.2 lists nothing. The deleted-name sweep
    (`RPC_CHANNEL_RT_W12_PREFLIGHT.md`, "The sweep") ran over RT-W14's
    merges with RT-W12's:

    ```bash
    python3 -I scripts/deleted_name_sweep.py . HEAD scripts/deleted_name_sweep_judged.tsv core 3c8560a4ca ddda89621e c75146bedc b7abccc7fe 36ca02473f 258c82d3c2 efb3080bb2 03ff164e4e 0af124077a ffa440c404
    python3 -I scripts/deleted_name_sweep.py ../shekyl-gui-wallet HEAD scripts/deleted_name_sweep_judged.tsv gui d655090d5b 25c8d8164f ee39a91 f4692d4 4637c9d
    ```

    The new merges are every one of RT-W14's: core #1806, #1823, #1835,
    #1837, #1863, #1869 and #1888, and the GUI's #122, #126 and #128;
    core #1809, #1867 and #1868 and GUI #119 deleted no name. They yield,
    in order, 3, 9, 9, 2, 2, 9 and 7 gone names in core, and 71, 1 and 4
    in the GUI. Each reader path at core `dev` `957bf4f6a5` and GUI `dev`
    `321aa30` is the same word, judged in the judgment file: 6 in core
    and 30 in the GUI. One name came back by name:
    `ServicePlatform` (`config.service.platform`), which #1823 deleted as
    the daemon's "not on Windows yet" and #1888 brought back for the
    tunnel's `service` switch off Windows. GUI #122 carried #124 with it,
    whose removed locals (`failure`, `pending`, `released`, `review`,
    `verdict`) are common words in the GUI's tree. Both runs exit 0.

## 6. Steps (one pull request each, merged in order)

1. **The install library and `shekyl-cli service daemon`** (D2, D3, D4):
   the Windows behaviour behind the library's API, with elevated tests on
   CI's Windows runner, under test-only names it creates and removes. Part
   N's rows and glossary edits. Rule 145's list gains the service manager.
   The start, the wait for `RUNNING` and the enrollment are carried with
   their unit tests; they first run in step 2, which builds the dispatcher.
   No daemon behaviour changes.
2. **The daemon's dispatcher** (D1, D6), the per-subkey check, and
   `windows_service_not_yet` deleted. RT-P8 items 5, 6 and 8, with the
   clean stop measured and the pre-shutdown timeout set from it; a refused
   start ends stopped with its exit code, pinned by a test.
   - **The NSIS section**, its uninstall order (§3.5) and the upgrade
     stop-and-start land after WP-W5 (`WINDOWS_WALLET_SUPPORT.md` §8),
     which ships `shekyl-cli` and `shekyl-wallet-rpc` on Windows as its own
     pull request (Rick, 2026-12-12; §8).
3. **Side by side** on every platform (D5, §3.1, §3.4), with the GUI's
   tests as a paired GUI pull request. RT-P8 item 7.
4. **The tunnel** on Windows and macOS (D7), the wait rule on the pipe, and
   the docs (D8).
5. **RT-W13** runs again: §11.2 is empty. The clean stop is measured
   under load on the build that ships step 2 (D9).

## 7. Not changed by RT-W14

RT-16's rulings stand: two run modes, never SYSTEM, never root; the mode is
declared, never inferred; restart on failure is the service manager's;
install and uninstall belong to the installer and `shekyl-cli` through one
library; Tor runs as the service's child; the run-as-me home is per-user
(`FOLDERID_LocalAppData`).

## 8. Rulings

**The design (Rick, 2026-12-10), all six as recommended:**
1. The dispatcher is our own, on `windows-sys` in `shekyl-win-sec`.
2. Windows gets one service, account, directory and registry subkey per
   network (D3). The Unix half is an open row.
3. The start type is automatic, delayed.
4. Enroll at install takes a fingerprint, prefilled only when the elevated
   account is the person's own; it never creates or reads another account's
   key; Linux and FreeBSD packages print the command; macOS
   `shekyld-install` takes an optional fingerprint.
5. Uninstall keeps the data home and keys unless asked to remove them.
6. An upgrade keeps an existing data home only if it is
   Administrators-owned, carries exactly the installer's descriptor and is
   not a reparse point.

**The pre-flight (Rick, 2026-12-11), verbatim:**

> Q1: a node's default data directory is <root>/<network> for every network, mainnet included, in both run modes, and its default log file sits inside that directory. No unit, script or Windows registration passes --data-dir. Reconcile IG-13, IG-F16 and IG-Q105 to this one rule, and drop --data-dir from shekyld@.service.
>
> Q2: the names as proposed, with remove. listen-pipe-account takes qualified names only (MACHINE\user, DOMAIN\user, NT SERVICE\name). An unqualified or unresolvable name is refused with its own code. Each resolved SID is logged at start. Install enrolls with the wallet preset.
>
> Q3 and Q3b: presence as proposed, on Unix and Windows, used whether or not the channel is on. Absent means only "refused" or "not found". Item 7 reads sc sdshow; if Authenticated Users lack SERVICE_QUERY_STATUS, the installer grants it.
>
> Q4: the 12-10 ruling holds, as proposed.

**Step 1 (Rick, 2026-12-11), verbatim:**

> Install starts the service, waits for RUNNING, then enrolls as the administrator over the console pipe with the wallet preset. A failed enrollment leaves the service running, exits with its own install code (never plain success), and prints the enrollment command.
> No pre-shutdown timeout until step 2 measures it.
> Land the Q1 default (data_dir_default and log_file_default, the Linux unit's --data-dir dropped, and the IG-13, IG-F16 and IG-Q105 wording) as its own PR before step 1.

**Step 2 (Rick, 2026-12-12), verbatim:**

> yes, Windows ships shekyl-cli.exe and shekyl-wallet-rpc.exe, through WP-W5 rather than a ship-list edit. Open WP-W5 as its own PR, per WINDOWS_WALLET_SUPPORT.md §8: the gate removed; both binaries in the Windows archive; the scouting job's continue-on-error flipped off, so the build and the pipe end-to-end tests gate; the doc's CMake text updated. Step 2's daemon half goes on. The NSIS service section lands after WP-W5. On failure actions: the schedule ends in "no action" after its last restart inside the reset period, so a refused start stops in the failed state with its exit code and doesn't loop. Pin that with a test; the service-specific exit code must be readable afterwards.

**Step 3 (Rick, 2026-12-14), verbatim:**

> (a) Absent is exactly STOPPED or not found. Every other state is present. Add no code for the pause states. On Unix, the presence socket is the last thing released, after the store closes and the record is removed.
> (b) "Starting" is read from the service's own state, never inferred from a missing record. On Windows that's START_PENDING. On Unix, the presence socket sends one state byte (starting, running, stopping), read only after the uid check. An unknown byte is its own fault. Running with no record gets its own words: the service runs with its channel off.
> (c) On Unix, EAGAIN on the presence connect counts as present. It is never a fault, never absent, and never stops the node. Connection refused or no file is absent. Only access denied and the wrong uid are faults. On Windows, only ERROR_ACCESS_DENIED is a fault. "Shutdown in progress" takes the normal stop path. Every error the watch can see gets its own code and words.
> Each of these gets a test, including a test that fills the presence socket's queue.

**A writable install folder (Rick, 2026-12-16), verbatim; one decision
for the installer and `service daemon install`:**

> no Program Files restriction, and no new CLI command. The default install folder stays under Program Files.
>
> If the operator picks a folder outside Program Files, the installer warns once before extracting: other accounts on this computer may be able to replace Shekyl's programs there, including ones the installer and uninstaller run as administrator. The operator can continue. A silent install continues and writes the warning to its log.
>
> This also covers the existing refusal of a writable install folder in shekyl-cli service daemon install (#1809). Under this rule it becomes the same warning.

**A service refuses `data-dir` and `instance`** (Rick, 2026-12-11, in
#1806).
