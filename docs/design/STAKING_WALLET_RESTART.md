# Staking wallet restart: nothing reopens a staking wallet

**Status:** OPEN, Round 0 (posed 2026-12-10; SWR-Q3 and SWR-Q4 ruled
2026-12-11 and confirmed 2026-12-12; SWR-Q1 and SWR-Q2 ruled 2026-12-13;
SWR-Q5 open). The maintainer gave this question its own design round
(2026-12-10) when the single stake entry moved the Foundation posture off
a startup option ([`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md)
SV-Q1). Built on Linux: `shekyl-wallet-rpc`'s `wallet-file` and
`wallet-password-file` open one wallet at start, and the per-user unit
`contrib/packaging/linux/shekyl-wallet-rpc@.service` runs it (§2.1). The
macOS launchd agent and the Windows per-user task are not built and are
due at the alpha.14 cut (ruled 2026-12-16, SWR-Q1); the one FOLLOWUPS
row names what is left.

**Ground:** `shekyl-core` `feat/single-stake-entry` at `3c4cdfc28b`.
Every `file:line` below was read at that commit.

**Identifier families:** `SWR-F1…SWR-Fn` (findings) and `SWR-Q1…SWR-Qn`
(questions), registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md)
§2 at birth. The two prefixes were checked distinct from each other and
from every registered family (`check_index_prefix_uniqueness.py`).

## 1. The gap

A stake runs for many epochs. The wallet that holds it runs only while a
front end keeps it open. After a reboot, a logout, or a crash of
`shekyl-wallet-rpc`, nothing opens it again, so nothing of the stake's
lifecycle runs until a person does.

- **SWR-F1 — only a client's `open_wallet` starts a stake engine.**
  `shekyl-wallet-rpc` opens a wallet only on the `open_wallet` method,
  with its password (`rust/shekyl-wallet-rpc/src/lifecycle.rs:310`; the
  Argon2 `Engine::open_full` at `:364`). Its option table has no row that
  opens a wallet at start (`rust/shekyl-wallet-rpc/src/table.rs:67`).
  `wrap_and_start_tasks` (`lifecycle.rs:631`) is the only production call
  of `StakeFacade::start_pscan_if_staker` and the open-time call of
  `start_serving_if_staker`, and only an open reaches it.
- **SWR-F2 — no shipped front end outlives its own process.** `shekyl-cli`
  runs the wallet server inside itself (`spawn_in_process`,
  `rust/shekyl-cli/src/rpc_client.rs:301`), so the wallet closes when the
  CLI exits. The GUI embeds the engine in its own process.
- **SWR-F3 — no unit supervises a wallet, by ruling.** The packaging ships
  `shekyld@.service` and `shekyl-rpc-tunnel.service`
  (`contrib/packaging/linux/`) and no wallet unit. The decision log
  (2026-10-12, item 1) rejects the wallet as a system service: it breaks
  per-user custody, and the wallet stays a per-user process.
- **SWR-F4 — what stops while the wallet is closed.** The persona scan;
  serving (the onion host); the bond post at its due; the epoch emission
  claims, which expire below the claim-window floor
  (`WindowExpired`, `engine/emission_claim.rs:353`; paths under `engine/`
  are in `rust/shekyl-engine-core/src/engine/`); the resubmission of a saved funding
  at open (`SINGLE_STAKE_ENTRY.md` SV-Q2, W2); and the automatic Release
  and drain after an unstake (SV-Q5). Missed serving counts toward a
  slash, `m` misses of the last `n` observed epochs
  ([`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md) §1).

The Foundation's startup option hid this: it staked again at every
launch, so a launch looked like the thing that kept a stake alive. It
never was. A launch staked; it did not reopen the stake it had made.

## 2. Questions — SWR-Q1 to SWR-Q4 ruled, SWR-Q5 open

- **SWR-Q1 — what starts a staking wallet without a person.** A per-user
  service (a systemd user unit with lingering, a launchd agent, a
  per-user scheduled task on Windows) that runs `shekyl-wallet-rpc` and
  opens one named wallet at start. That needs a new option row
  ([`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) Part B, brought for ruling),
  and it must fit SWR-F3's per-user ruling.

  **RULED (Rick, 2026-12-13).** A per-user service runs
  `shekyl-wallet-rpc`, and a new `wallet-file` option opens one named
  wallet at start. On Linux that is a systemd user unit, kept running
  while nobody is logged in by the account's lingering. The wallet is
  never a system service: SWR-F3 stands. Only the Linux unit ships for
  alpha.13, because the Foundation's seeds run Linux; the launchd agent
  and the Windows per-user task follow.

  **RULED (Rick, 2026-12-16).** Both are a goal of the alpha.14 cut:
  staking ships on every platform the wallet does.
- **SWR-Q2 — where an unattended open gets its password.** The candidates
  are a mode-checked `wallet-password-file` (the IG-Q24 shape the CLI
  already has), the operating system's per-user key store, or an open
  that needs no password because it holds no spend key (SWR-Q3). Each
  puts a secret, or the means to reach one, where no person is watching
  (`00-mission` priority 1).

  **RULED (Rick, 2026-12-13).** `wallet-password-file`, the same row and
  the same owner-only checks as the CLI's (`INPUT_GRAMMAR.md` IG-Q24).
  The operating system's key store is rejected for now. On a headless
  host it either needs a login to unlock, which defeats the unattended
  open, or unlocks with a key kept on the same host, which is the file's
  exposure with more code. It reopens with SWR-Q3's downgrade. On such a
  host the password file is in effect the key, so three things bound it:
  - The password file belongs to the wallet's account, never to the
    daemon's `shekyl` account, so a compromised daemon cannot read it.
  - What it guards is testnet coins, which have no value: SWR-Q3's
    downgrade is due before mainnet genesis.
  - A file that is missing, readable by another account or wrong, or a
    wallet that cannot be opened, refuses the start with its own exit
    status, so SWR-Q4's start limit makes it a visible failure.
- **SWR-Q3 — whether the unattended open is the full wallet.** A staking
  wallet left running holds the principal's spend key in memory. A
  reduced open could serve, claim, post and drain, and refuse to send
  principal funds. Whether that split exists in the key layout, or would
  need one, is the first thing this round reads.

  **RULED (Rick, 2026-12-11; confirmed 2026-12-12).** The Foundation's
  seeds open the full wallet for alpha.13. After alpha.13 this round
  designs a downgrade, so a staking wallet that stays open can drop its
  spend key from memory. The downgrade is due before mainnet genesis,
  and testnet releases are exempt whatever their wallets hold (Rick,
  2026-12-17). The question that shapes the design is the
  minimum the downgraded wallet still needs to sign. It has to keep
  serving, claiming, posting the bond its `stake` planned, and draining.
  If any of those needs the Principal's spend authority, there are two
  paths: hold a narrower key that authorizes only those transactions, or
  bring the full key back briefly when a signature is due, from somewhere
  the host cannot read on its own. Both start with the key layout check
  this question already owes.

  The staking service round, opened 2026-12-23, may replace this
  downgrade ([`STAKING_SERVICE.md`](STAKING_SERVICE.md), STS-Q1).
- **SWR-Q4 — what a crash loop does.** The restart policy, and how a
  wallet that fails to open on every restart (a bad password file, a
  locked file, a refused network) is made visible rather than retried
  silently.

  **RULED (Rick, 2026-12-11; confirmed 2026-12-12).** The service
  manager owns the restart policy, as Tor owns Tor. The binary refuses
  to start with a distinct exit code and names the cause; retrying and
  stopping are the platform's job. On Linux, `StartLimitBurst` with
  `StartLimitIntervalSec` ends in a visible failed state. On Windows, the
  service control manager's failure actions are set to take no action
  after the third failure. On macOS, launchd has no "give up after N"
  (`KeepAlive` restarts forever, throttled), so the signal there is the
  exit code and its log line.
- **SWR-Q5 — what the user is told.** A staking wallet that is closed
  says nothing, because nothing of it runs. How the user learns that
  their stake is not being served (rule 82): at the next open, from the
  daemon, or from the supervisor.

  The staking service round, opened 2026-12-23, may replace this
  question ([`STAKING_SERVICE.md`](STAKING_SERVICE.md), STS-Q8).

## 2.1 As built (Linux)

- **The options.** `wallet-file` and `wallet-password-file` are rows of
  `shekyl-wallet-rpc`'s table (`INPUT_GRAMMAR.md` §12.4) with the CLI's
  names, kinds and checks. A start that names a wallet opens it through
  the body the `open_wallet` method runs, so the stake engine's tasks
  start as they do on a client's open, before the server takes a request.
  The open dials nothing, so it succeeds while the node is down. A wallet
  or password file that is refused ends the server with status 4
  (`EXIT_WALLET_REFUSED`, `shekyl_daemon_config::exit`): the password
  file missing or readable by another account, the wallet's files
  missing, damaged or of another network, a wrong password, or a lock
  another process holds. `--config-verify` exits 4 for the faults it can
  see without decrypting: the password file, and the wallet's files. A
  fault in the options' shape (one set without the other, a `wallet-dir`
  that disagrees with `wallet-file`'s folder) is a configuration
  refusal, status 2.
- **The unit.** `shekyl-wallet-rpc@<network>`, a systemd user template
  installed in `/usr/lib/systemd/user` and enabled by the wallet's own
  account (`systemctl --user enable --now shekyl-wallet-rpc@testnet`),
  with lingering turned on once by an administrator
  (`loginctl enable-linger <account>`). It names no wallet; the account's
  `~/.shekyl/shekyl-wallet-rpc-<network>.toml` does, and the unit names
  that file with `--config-file`, so a missing file is refused (status 2)
  rather than read as the defaults, which would serve with no wallet
  open. It listens only on `--rpc-socket-file
  %t/shekyl-wallet-rpc-%i/rpc.sock`, in its `RuntimeDirectory` with mode
  0700, never on a TCP port: a loopback port is open to every account on
  the host, and the wallet behind it is open, so the socket is what keeps
  other accounts from spending without the password. It also gives each
  network's instance its own listener. An `rpc-listen` in the file beside
  it is refused. Before each start it runs the same command line with
  `--config-verify`. It restarts a failed
  exit 30 seconds later, at most three times in ten minutes
  (`StartLimitBurst=3`, `StartLimitIntervalSec=600`), and then shows as
  failed (SWR-Q4). The launch-recipe gate holds it (check 10).

## 3. Out of scope

The stake verb itself and its crash windows are `SINGLE_STAKE_ENTRY.md`'s.
This round changes only what opens a wallet that already stakes.
