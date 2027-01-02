# V3 Wallet Decision Log

**Append-only.** Every binding architectural decision for the Shekyl V3
wallet stack — `shekyl-engine-core`, `shekyl-engine-file`,
`shekyl-engine-state`, `shekyl-scanner`, `shekyl-tx-builder`,
`shekyl-proofs`, `shekyl-cli`, `shekyl-engine-rpc`, and the GUI/mobile
wallets that consume them — gets one entry here, dated, with a rationale
that survives the chat log it was decided in. (Pre-rename crate names
in earlier dated entries are preserved per the append-only discipline;
see the 2026-04-27 "`Wallet<S>` renamed to `Engine<S>`: privacy-correct
framing for the local artifact" entry for the canonical rename mapping
that retired `shekyl-wallet-*` in favor of `shekyl-engine-*`.)

The point is anti-rewrite-the-history defense. Twelve months from now,
when someone (you, a successor maintainer, a code reviewer) asks "why
doesn't Shekyl support payment IDs?" or "why does the RPC use a flat
subaddress index instead of `{account, index}`?", the answer must live
here in one searchable place. Without that, the rationale lives in
scattered plan documents and chat transcripts, and someone three years
from now will reverse one of these decisions because they cannot find
the original reasoning and assume it was arbitrary.

## Discipline

- **Append-only.** Existing entries are not edited or removed. If a
  decision is later overturned, append a new entry with the same topic,
  date the reversal, and link both directions.
- **Date every entry.** ISO-8601 (`YYYY-MM-DD`) on the heading line.
- **Rationale, not just decision.** Every entry answers "what" and
  "why." If the "why" is "alternative X was rejected because Y," name
  X and Y.
- **Cite the plan.** When a decision originates in a `.cursor/plans/`
  document, link it. When it originates in a chat, paraphrase the
  argument; do not link transient sources.
- **Authority.** Decisions in this log are binding for new code. A PR
  that contradicts a decision here either (a) cites a follow-up entry
  that supersedes it, or (b) is rejected pending a new decision-log
  entry that overturns the old one.

---

## 2026-12-25 — The key owner runs on a runtime of its own; supersedes 2026-05-31's require-ambient

**Decision.** `KeyActor` runs on a one-worker runtime of its own
(`OwnerHome`, `shekyl-engine-core/src/engine/owner_home.rs`), as the ledger
owner does, and its spawn needs no runtime of the caller's. This supersedes
[2026-05-31 — KeyActor runtime hosting: require-ambient, not
engine-owned](#2026-05-31--keyactor-runtime-hosting-require-ambient-not-engine-owned)
for the key owner. The curve-tree actor and the stake engine keep the
require-ambient spawn until their own packages move them.

**Rationale.** Rick's `OW-R3` (2026-12-12, `OWNERSHIP_ROUND.md`) rules that
an owner doing CPU-bound or blocking work runs on a thread of its own, and
`OW-R5` package 3 moves the key owner first: it signs, and the scanner's
secret steps move into it. The 2026-05-31 entry rejected an owned runtime
for two reasons, and each is now met:

- *Dropping a runtime inside async code panics.* The home stops with
  `Pool::shutdown_background`, which waits for nothing and is safe there;
  the ledger owner has run on such a home since `OW-R5` package 1.
- *An abandoned task skips the stop step's wipe.* The wallet's close stops
  the key owner and waits for its stop step (`KeyEngineHandle::shutdown`,
  last in `Engine::release`), so on that path the wipe runs before the
  engine drops. A handle dropped without a close stops the home; the
  owner's task is dropped with it, and its key material wipes on drop.

**Alternatives rejected.** Keeping the key owner on the caller's runtime:
it would scan and prove on a worker every other wallet task shares, which
`OW-R3` rules out.


## 2026-12-23 — A wallet's files are its account's alone at every open; a loose one is tightened

**Decision.** Rick ruled on 2026-12-23 that mode `0600` is an invariant
every open of a wallet enforces: a file looser for any reason (an old
build, a copy, the umask) is tightened, the check covers every file in the
wallet's folder, and no message carries a path. What follows is that ruling
as built; which names count as the wallet's, what refuses, and the two
exceptions are the build's.

At an open, under the keys-file lock and before anything past the keys
file is read, and at a create, before anything is written, the wallet
lists its folder and makes each file that carries its name its account's alone
(`shekyl_engine_file::family`): the wallet file, `.keys`, `.curvetree`,
`.pstore`, `.pscan`, `.pending`, `.outcomes`, `.multisig`, their staged
siblings, and any other file a person left under the wallet's name, a copy
of the keys file included. The two stores apply the same rule at their own
open (`shekyl_os_account::private_file::keep_private`), so a store opened
by any path is covered. A file that was tightened is logged by its kind and
old mode. One of the wallet's own files that cannot be made private, a link
or a file another account owns, refuses the open with `-29023
WALLET_FILE_UNUSABLE` and `data.file`. No message and no log line carries a
path.

**Rationale.** New files have been `0600` from their first byte since the
stores were made whole (2026-12-23), but a file keeps the mode it arrived
with: an earlier build let the umask choose for `.curvetree` and `.pstore`
(`0664` on a typical desktop), and a copy or a restore from a backup takes
whatever its tool gives. The curve-tree store names which outputs on the
chain are the wallet's, in the clear. A rule about how a file was made
leaves every file made another way outside it; a rule every open enforces
does not depend on the file's history. This is not a migration and nothing
detects an old build.

The wallet's files are tightened where the estate's key files are refused
(`shekyl_os_account::key_file`, the daemon's data directory, 2026-11-23). A
key another account could read is replaced, and refusing it costs a new
key. A wallet has no replacement, its sealed files open only with the
password, and refusing it over a mode would keep a person from their money
to protect bytes that are already as exposed as they will be. Tightening
does not undo an earlier read, which is why each one is logged.

Two things keep their own rules. The wallet's Tor directory (`.tor`) is
refused, never tightened, when another account can write it
(`stake_engine::serving::tor_config`): what it holds may be that account's,
and the sweep skips directories so it cannot hide that. On Windows nothing
is changed: a wallet file's protection is its folder's inherited access
list (Rick, 2026-11-18).

A volume that keeps no modes (a FAT or exFAT drive, some network mounts)
gives every file the mode and the owner its mount chose, and accepts a
change of mode without making it, or refuses it. The mode is read back
after the change. Where it did not take and the file is the wallet's
account's, which is how a desktop mounts a drive its user plugs in, the
wallet opens and logs once that its files can be read as the volume is
mounted: no change to the file can fix that, and refusing would lock a
wallet on a memory stick. Where the volume is mounted as another
account's, each file is reported as that account's and the open refuses
with `-29023`, as for another account's file on any volume: the wallet
cannot tell the two apart, and the remedy is to mount the volume as the
wallet's account. Whose file it is decides, not whether the mount
answered the change with an error (FAT's `quiet` option is the only
difference).

A link at one of the wallet's file names is refused, not followed. A
wallet whose `.curvetree` or `.pstore` was moved elsewhere and linked back
no longer opens until the file is put in the wallet's folder.

The keys file is first. An open makes it private, and refuses a link at
its name, before the keys-file lock opens it, and the lock's own open
refuses a link put there since. So a keys file its owner cannot write and
others can read (mode `0444`, as a copy from read-only media arrives) is
tightened and opens, and a link at the keys file's name is never
followed, locked or read. The other files are tightened under that lock.

---

## 2026-12-09 — Staking is one verb; `stake_in` is REJECTED

**Decision.** `stake {amount, posture, acknowledge_non_earning_unbounded,
password}` is the only way to stake. It gates the amount, the posture, an
owed drain, a stake in flight and the fill, funds the cursor persona with
one structured output (the amount plus the system-drawn cover), persists
the persona and its plan, saves the funding bytes, then submits. Each call
stakes a new persona. `stake_in` is deleted from the wallet RPC, the CLI
and the engine; its name stays in the method registry as REJECTED, and a
call is refused with its reason (`-32601`). The CLI's `stake add <amount>`
calls `stake`, and the Foundation posture is that verb's
`--archival-complete-tree` flag, not a startup option. Ruled by Rick
(`SINGLE_STAKE_ENTRY.md` SV-Q1).

**Rationale.** Two steps, a funding and then a stake, let a wallet fund a
persona that no bond plan owned. Stressnet finding a12-18 found that no
production path made a persona active at all. The separate funding could
also arrive as several outputs, and the bond post that spends them all
shows their count on chain (GF4b-2). One verb that funds and plans in one
act closes both: no persona is funded without a plan, and its funding is
one output by construction. The startup option staked again at every
launch, while a stake is one act.

**Reopening.** Never. A second funding entry would bring back the
unowned persona this ruling removes.

## 2026-11-23 — The account-alone fact is one judgment, and one open is one resolution

**Decision.** A directory no other account can enter is
`shekyl_os_account::directory::account_alone`. The data-directory lock, a
socket listener's directory and a service's network directory in the
default layout all call it. A set-id bit or the sticky bit is not entry, so
a service configuration check no longer refuses a network directory the
console's bind would accept. The service home and the owner's socket
directory stay exact mode `0700`, which was already their rule. The
directories above a data directory or a configuration file are the
directories one open of that path searches
(`directories_entered`): each component is read without following, a link
continues at its target, and the hop bound is that one resolution's. The
socket bind holds the directory and creates, removes and narrows the socket
through that descriptor.

**Rationale.** The network-directory check had been written with the service
home's exact `0700`, while the console and the lock refuse only when
another account can enter. The ancestor walk was a second resolver, with
one hop budget for every leg and a later `metadata` that followed what the
walk had stopped following. The socket's mode was set on a path. One
judgment and one resolution are what the next caller cannot miss. The
socket's directory entry is what a connect checks; narrowing that name
through the held directory does not follow a link planted in place of the
directory.

## 2026-11-23 — The daemon never changes a mode, and nothing above its data directory can be swapped

**Decision (Rick, 2026-11-23).** The daemon creates each new directory with
mode `0700` and never changes a mode, new or existing, by path or by handle.
After creating one it checks the result with a no-follow `lstat`. A umask that
stripped the owner's own bits refuses the start, naming the umask's owner
digit, such as `02xx` (`config.data-dir.umask`). That digit is read from the
new directory's mode: reading the whole umask would mean writing the
process-wide mask, or making a probe other accounts could enter. Before it creates or uses the data directory, the
daemon runs the configuration loader's ancestor check on every directory above
it, on the same function with the same wording: any owner but root or the
daemon's account, or any group or other write bit, refuses
(`config.data-dir.ancestor-writable`). A sticky world-writable directory is
refused too, so a data directory under `/tmp` is refused. A symbolic link is
judged on both legs: the directory holding the link, where another account
could replace it, and every directory above where it resolves. **The
configuration file loader is stricter by the same rule**, since it reads the
same walk. This narrows the 2026-11-22 entry below: a umask that strips the
owner's bits is now refused rather than repaired.

**Rationale.** Three findings in a row landed on the one mode change after
`mkdir`: the new name swapped for a link, the same swap spelled with a trailing
`/`, and an ancestor swapped for a link, which redirected the change to a
same-named directory of the daemon's elsewhere (reproduced, `0750` to `0700`).
Each fix guarded the last component while the path was resolved again. Removing
the mode change closes that class, and refusing a writable ancestor closes the
race at its cause: nothing above the data directory can be swapped by another
account.

**Fixtures.** The real check runs on every test fixture, with no exception. A
fixture lives in `~/.shekyl-test/<pid>-<name>` (`shekyl_os_account::test_fixture`)
and is removed when its test ends; a run removes what dead processes left.
The build's target directory is not used: a checkout under umask `002`, or a CI
workspace another account owns, would not pass the check.

**Windows.** Not checked here, as in the 2026-11-22 entry: the keys and the
console's pipe carry owner-only descriptors of their own.

## 2026-11-22 — The data directory's account check is the shared directory walk

**Decision.** `Lock::owner_only` reads
`shekyl_os_account::directory::DirectoryFacts`, the same walk the service
home and the socket listeners read. A missing directory still passes: the
start creates it owner-only. An existing directory the group or others can
enter is still `config.data-dir.exposed`. A symbolic link, a non-directory,
an unreadable path, or another account's directory is
`config.data-dir.unusable`, in the walk's own clause. The daemon still does
not change a mode it did not create. A socket listener's directory refusal
is that same clause; each listener adds only its own frame.

**Rationale.** The mode had been re-read with `metadata`, which follows a
symbolic link and does not ask who owns the directory. The service check
and the console leg already refused a link and another account's directory,
so a user-mode configuration check could accept a path the start's socket
bind refused. The three mode policies stay with their callers: a service
home and the owner's socket directory are mode `0700` exactly, a data
directory and a socket directory are refused when another account can enter,
and a service rendezvous is refused when the group or others can write. The
fact of the directory is spoken once. This does not change the `0700`
creation or the exposed refusal in the entry below.

## 2026-11-22 — The daemon's data directory is its account's alone; the daemon makes it 0700 and refuses a wider one

**Decision (Rick, 2026-11-22).** Every directory the daemon creates on its
data directory's path, the data home and the network directory included, is
`0700` on Unix whatever the umask
(`shekyl_os_account::create_account_dir_all`, which `Lock::take` and the log
location use, and the wallet binaries' `ensure_per_account_root` too). An
existing data directory other accounts can enter refuses the start with
`config.data-dir.exposed`, naming the directory and `chmod 700 <dir>`; the
configuration check refuses it the same way. The daemon never changes a mode
it did not create. The FreeBSD rc script already makes the service's data home
`0700`; the network directory inside it is the daemon's, now `0700`. The
release notes name the one-time `chmod 700` for an existing node.

**Rationale.** The data directory holds an administrator's secret. A service's
console key, `rpc-console.key`, is the host's administrator
(`shekyl-daemon-rpc/src/authority.rs`), and it lives in the network's data
directory beside the console's socket. A `0755` data directory lets every
account on the host list and walk the directory where they sit. So the data
directory is owner-only on its own account, not only through a directory
above it, and the console socket's directory check (the entry below) enforces
it. The check found the gap: the daemon made the network directory with the
umask's mode (`create_dir_all`), so a FreeBSD service's `/var/db/shekyl/<network>`
and any daemon started without `--data-dir` had a `0755` data directory, which
the console leg's mandatory check refuses. Making it `0700` at creation fixes
a new node; refusing an existing wider one, rather than narrowing it, leaves an
operator's mode the operator's.

**Windows.** Not checked here. The console key and the console leg's record
are created with owner-only descriptors in their creating calls and refused
on read when anyone else can read them, and the console's pipe is owner-only;
Windows enforces each object's descriptor on every open, so the directory is
not their containment the way it is for a socket on a BSD-derived system.

## 2026-11-22 — Every socket listener is 0600 before it listens; its directory stays the containment

**Decision.** Every Unix socket listener — the wallet RPC server, the
daemon's owner socket, the daemon's console leg and the RPC tunnel — binds
through one function, `shekyl_owner_socket::bind_owner_only_socket`.
In order: the socket's directory must be this account's alone; what is at the
path must be nothing, or a socket this account owns whose server is gone
(the listeners' shared replace decision); then the socket is created and
close-on-exec before its bind (atomically on Linux and FreeBSD; just after
creation on macOS, where every production spawn's `shekyl_spawn::inherit`
closes it in the child), bound, narrowed to `0600`, and only then listens. Each
listener keeps only its own wording of a refusal, and the post-bind chmod
steps are deleted. This supersedes the 2026-11-21 ruling's acceptance
(#1490) that a socket's own `0600` comes after its bind and its directory
alone covers startup.

**Rationale.** tokio's and std's Unix binds listen in the same call, so a
chmod after them leaves a window in which a connect is accepted at the
umask's mode. A FreeBSD CI run on 2026-11-22 (umask 002) connected inside
that window and found the wallet RPC's socket `0775`. The `0700` directory
held, so no other account could reach it, but the claim that the socket is
the owner's whenever it can be reached was false, and an operator who puts a
listener's socket in a directory of their own (`--rpc-unix`, the tunnel's
socket) had only that directory between the socket and every other account.
The rejected alternative was to make the test wait for the mode: that keeps
the window and teaches the test to agree with it. With bind, narrow, listen,
a connect before the narrowing is refused, so the mode holds from the first
moment anything can connect. The directory check stays mandatory in all four
listeners: it is the containment, because BSD-derived systems may not
enforce a socket's mode on connect. The tunnel's socket becoming `0600` (it
had the umask's mode) is not a compatibility change: its owner-only
directory already kept every other account out.

The shared replace decision also refuses a socket another account owns (the
daemon's owner socket refused one by uid before the decision was shared),
and it is synchronous, so the daemon's owner socket, bound before its
runtime serves it, takes the same steps as the listeners that bind inside
one.

---

## 2026-11-22 — A send past the input cap is refused with the cap named; consolidation is its own round

**Decision (Rick, 2026-11-22).** A send the balance covers, but only across
more inputs than one transaction spends (`shekyl_tx_builder::MAX_INPUTS`), is
refused when its inputs are selected, as the signer's
`SignFault::TooManyInputs`: `-29123 TOO_MANY_INPUTS` on the wire, with the
count the send needs and the cap. The refusal reads the constant, so it
follows the cap wherever the cap's derivation lands. Automatic consolidation
is a design round of its own, with its privacy priced.

**Rationale.** The selection had no bound. Largest-first kept adding outputs
until the amount was covered, and the batch reached the curve-tree actor,
whose own bound refused it as `CurveTreeUnavailable`: an outage, answered by a
rescan that cannot help. A wallet of many like-sized outputs hits this as soon
as it sends more than its largest inputs can cover in one transaction, and every solo miner and staker
holds such a wallet. It was found when the harness wallet on a forged chain
asked to send a quarter of about 950 coinbases and selected 240 of them. The
signer's refusal already named this failure and its remedy; the build reaches
it before anything is reserved. Because largest-first takes the fewest inputs
that cover an amount, a selection past the cap means no selection fits.

**Not decided here.** The cap's value: 8 is inherited, without a derivation,
and a separate lane derives it (`docs/FOLLOWUPS.md`, CEN-I4's entry).
Consolidation is its own round: how the wallet merges outputs for the user,
how many transactions the cap forces, when they are sent, and what a burst
of them in one window discloses.

## 2026-09-20 — A persona's bond is immutable for its life

**Decision.** A persona's bond is **immutable for its life**. The holdings set
is fixed at the bond post and never mutates. The only holdings-change
mechanism is **persona rotation** under the two-active overlap: the new
persona bonds the new set, the old releases and drains — two events of two
pseudonyms, decorrelated, with the overlap covering serving continuity and the
release cooldown. `Reinstate` (né `Rebond`) survives as the sole in-place
record operation: zero-money, post-slash, and not a change of holdings.

**Rationale.** Clustering requires **same-class repetition**; a single event
cannot be clustered. The design caps `P`-authored same-class events at **one
per class per persona lifetime** (fund, bond, release, drain), bond amounts
are **quantized** at `|S| · FLOOR` so the amount dimension carries no operator
signal, and serving is **miner-authored** (the credit wire rides coinbases) —
so a persona's authored chain footprint is ~four transactions of four distinct
classes. **An incremental-update stream is the clusterable object, and this
ruling makes it unconstructible.** That paragraph is the protection: without
it, incremental holdings updates return as an obvious efficiency PR and
silently destroy the property.

**History.** Proposed early and **tabled** while shard selection was still
open, because system-assigned shards forced involuntary incremental mutation —
the objection was real and, on the design as it then stood, fatal. Shard
**self-selection** (market picker with the Foundation complete-tree floor)
removed the objection's premise; it did not weaken, its subject ceased to
exist. Reopened and ratified 2026-09-20.

**On the shape of that resolution, recorded because the pattern is reusable.**
The idea was right, the objection was real, and the objection belonged
*entirely* to a design that has since been ruled away. That is the tabling
discipline working exactly as intended: **the fence was not indecision, it was
a dependency.** A ruling deferred against a named open question can be taken
cleanly the moment that question closes; a ruling argued to a verdict against
a premise that is itself in flight cannot be.

**Where it is recorded.** The principle and its protection paragraph in
[`V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md) §"A bond is immutable for its
life" (doctrine class); the lifecycle mechanics, the rule-15 deletion set and
the residuals in
[`design/PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md)
§5.3.

**Scope.** This entry records the ruling. **No code moves with it** — the
deletion set is enumerated in PSL §5.3.2 and each deletion is separately
authorized.
## 2026-09-20 — `Rebond` is renamed `Reinstate`; `HoldingsUpdate` is REJECTED

**Decision.** The archival bond-post kind `Rebond` becomes `Reinstate`
everywhere in code and in living documents. The wire discriminant stays `1`
and every FFI error-code number is unchanged. Post-holdings must **equal**
the record's current holdings; both terms are 0. Discriminant `3`
(`HoldingsUpdate`) is REJECTED: in-place holdings mutation is a clusterable
same-class stream, so a persona's bond is fixed at join. Holdings change is
persona rotation. The name stays in the discriminant table as unassigned so
it cannot be silently re-minted (rule 23).

**Rationale.** The name mis-described its own mechanism, and the misreading was
universal rather than occasional — readers took `Rebond` for *"post a bond
again"* or *"re-enter after an exit"*. It is neither. The kind acts on a record
that is still **Bonded** and has been **slashed**: it closes the open bad
interval in place and re-arms slashability, without changing holdings or
moving collateral. Re-entry after an exit or a terminal slash is `JoinMarket`;
`Release` + rejoin *"annihilates exactly what `Reinstate` preserves — identity,
tenure"* (`PHASE_2B_FSM_RETOOL.md`). The same-day immutable-bond ruling
(entry above) makes the old superset pin equal, and deletes the only kind that
could have changed holdings in place. The tree had already written the
correction into its own prose without the name following it.

**Scope note.** Entries in this log dated before today, `docs/completed/`, and
the changelog's back-entries use the old word and are **not** rewritten: they
record what was. `docs/LMDB_WRITE_ATOMICITY_AUDIT.md` is the one record-class
exception — its §10/§12 matrices are a live inventory checked against
`SHEKYL_LMDB_TABLES`, so its table names track the rename and it carries a note
saying which of its contents moved and which did not.

## 2026-04-25 — Wallet stack greenfield Rust rewrite (supersedes incremental rewire)

**Decision.** The Monero-inherited `wallet2.cpp` C++ wallet is replaced
by a greenfield Rust wallet stack. Incremental in-place rewiring of
`wallet2.cpp` (the `wallet-state-promotion` plan, sub-commits 2l/2m/2n)
is halted. The replacement plan is
[shekyl-v3-wallet-rust-rewrite](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md).

**Rationale.** Two converging signals:

- Each `wallet2.cpp` rewire commit was finding a latent
  Monero-inherited bug at finer granularity (most recently the
  `tx_pool.cpp::get_relayable_transactions` Dandelion++ relay
  timestamp silent-rollback finding). Discovery rate of bugs in
  legacy code rises with audit depth, which is good for finding
  bugs and bad for shipping a freeze. The "complete the rewire,
  then audit" plan was producing audit work disguised as rewire
  work.
- Every fix landed in `wallet2.cpp` is a transcription hazard for
  the rewrite that will eventually delete it: a Rust port that reads
  the patched C++ as the spec preserves the symptom-fix but loses
  the structural lesson (e.g., "`LockedTXN` should be a typed
  consume-on-commit value, not a runtime discipline"). The cheapest
  audit is the rewrite itself, designed correctly from the start.

**Rejected alternatives.**

- "Finish the wallet-state-promotion plan first, then rewrite from a
  cleaner `wallet2.cpp`." The cleaner `wallet2.cpp` does not exist;
  every commit aimed at cleaning it surfaces more rot. The only
  clean state is "deleted."
- "Maintain `wallet2.cpp` indefinitely as a reference, port piecewise."
  Piecewise port produces partially-rewired hybrids that are worse
  than either endpoint.

**Consequence.** `wallet2.cpp` carries dead legacy code (boost cache
ser/des, JSON keys ser/des, `account_base::load_from_shkw1`, etc.) for
the remainder of its life. Phase 5 of the rewrite deletes all of it
in a single commit alongside the C++ wallet itself.

---

## 2026-04-25 — Wallet stack: cross-cutting locks (Phase 0 review-gate decisions)

The following are binding for the rewrite. Each is a single sentence
of "what" plus a paragraph of "why." Subsequent entries refine
specifics.

### Async runtime: tokio multi-threaded, caller-provided

Wallet I/O methods (refresh, send/submit, address-book RPC ops) are
`async`. Pure compute (balance from in-memory ledger, address
formatting, key-image precomputation against held secrets) stays
synchronous. The `tokio` runtime is not constructed by `Wallet`; the
caller (`shekyl-cli`'s `#[tokio::main]`, `shekyl-wallet-rpc`'s
multi-threaded `Runtime`) provides it. Multi-threaded is required by
`axum` for the RPC server and is inherited by the CLI under Shape B
(see "Agent mode: Shape B" below).

**Why caller-provided?** Tests can run `Wallet` without a runtime,
binaries control runtime configuration (worker thread count, blocking
pool size) without `Wallet` having an opinion, and "the wallet owns
the runtime" is a footgun for hosts that already have one.

### Error types: per-domain in `shekyl-wallet-core`, single `WalletRpcError` at the RPC boundary

The domain layer (`shekyl-wallet-core`) ships per-operation error
enums (`SendError`, `RefreshError`, `OpenError`, etc.) implementing
`std::error::Error`. The RPC layer wraps these in a single
`WalletRpcError` enum that maps onto JSON-RPC error codes; the code
allocation table lives in `docs/api/wallet_rpc.yaml` (the OpenAPI
spec) alongside method definitions.

**Why per-domain?** A single mega-enum is easy to match exhaustively
but couples every operation to every other operation's error
vocabulary. Per-domain enums keep `Wallet::send` callers from having
to consider `Wallet::refresh` failure modes.

**Why single boundary error?** JSON-RPC error code allocation is a
contract; the OpenAPI spec captures the contract once, the
`From<DomainError> for WalletRpcError` impls translate without each
RPC handler inventing its own mapping. Without this, the code
allocation drifts per-method.

### Locking discipline: `RwLock<Wallet>`, writer-preferred, `&mut self` for mutators

Mutating methods on `Wallet` take `&mut self`. Query methods take
`&self`. The RPC server holds `Arc<RwLock<Wallet>>` with a
writer-preferred policy (`tokio::sync::RwLock` or `parking_lot` with
the `arc_lock` feature). Refresh acquires the write lock only briefly
to merge a `ScanResult` (see "ScanResult type" below) — the long
network/scan work happens against a read snapshot or against
out-of-band state owned by the scanner task.

**Why writer-preferred?** Without writer preference, a steady stream
of read RPCs (e.g., balance polling from a UI) starves out the
refresh task indefinitely. Writer preference ensures refresh
progresses even under contention.

**Why brief writer lock for refresh?** A long-held write lock during
network sync makes every read RPC stall for the duration of a block
fetch. Splitting refresh into "scan against a read snapshot, produce a
`ScanResult`, take the write lock to apply the result, drop" bounds
write-lock duration to milliseconds even on long syncs.

**Update (2026-04-27):** Partially superseded by *2026-04-27 — Engine
architecture: actor model with staged migration from composition*.
The lock-discipline reasoning still applies during Phase 2b
composition (the orchestrator remains a composed type until Stage 2
lands). Actor migration replaces this discipline from Stage 2 onward
— `KeyEngine` becomes a `kameo` actor with message-passing
isolation, and the `RwLock<Engine>` model retires for that
subsystem at that point.

**Update (2026-04-27, chain pointer):** Further superseded by
*2026-04-27 — Engine binary boundary: pure message-passing over
shared handle*. Post-Stage-4, the `Arc<RwLock<Engine>>` wrapper at
the binary boundary is removed entirely (not just for the
already-migrated subsystem): the RPC server's registry shape is
`HashMap<EngineId, ActorRef<EngineActor>>`, and per-engine
concurrency control is the kameo mailbox rather than a shared
reader-writer lock. The composition-era reasoning above remains
accurate as a historical record; the writer-preferred-`RwLock`
boundary model does not appear post-Stage-4.

### `PendingTx` lifecycle: chain-state-tagged, reservation-bearing, three-method API

`Wallet` exposes three methods for transaction sending:

```rust
fn build_pending_tx(&mut self, request: TxRequest) -> Result<PendingTx, BuildError>;
fn submit_pending_tx(&mut self, pending: PendingTx) -> Result<TxHash, SubmitError>;
fn discard_pending_tx(&mut self, pending: PendingTx) -> Result<(), DiscardError>;
```

`PendingTx` is process-local (not persisted to the wallet file) and
carries chain-state tags (`built_at_height`, `built_at_tip_hash`,
`fee_atomic_units`) so submit can refuse on reorg-after-build. Build
reserves the inputs it selected — concurrent `build_pending_tx` calls
will not double-spend the same outputs against in-flight pending txs.
`discard_pending_tx` releases the reservation. `Wallet::close` errors
if outstanding `PendingTx` reservations exist; the caller must commit
or discard each one.

**Why chain-state tags instead of TTL?** TTL is arbitrary ("5 minutes
because that felt right") and breaks on slow network or fast block
time. Chain state is the actual safety property: if the tip changed
between build and submit such that the inputs may have been spent or
the fee market may have moved, refuse. The user re-builds against
fresh state.

**Why explicit `discard_pending_tx`?** Without it, the caller's two
options are "submit" (commit the reservation by spending) or "leak"
(let the reservation linger until `Wallet::close`, blocking re-spend
of the inputs). Discard is the third state — "user cancelled the
transfer, return the inputs to the spendable pool now."

**Why error on close with outstanding pending?** Silent abandon on
close means the user can build a transfer, navigate away, and lose
the spend reservation in a way that's invisible. Explicit error makes
the leak visible at API time.

### Network type: closed enum, wallet-authoritative, daemon-verified at open

`Network` is a closed enum (`Mainnet | Testnet | Stagenet | Fakechain`),
no feature-flag exclusion. The wallet file's region 1 capability bits
declare the network the wallet was created for. `Wallet::open` requires
a `DaemonRpcClient` whose declared network matches the wallet's; the
match is verified by a `get_info` RPC call before any wallet operation
runs. Mismatch is a typed `OpenError::NetworkMismatch { wallet,
daemon }`, not a warning.

**Why closed enum, no feature flag?** Feature-flag networks ("compile a
mainnet-only build that physically cannot connect to testnet") sound
defensive but produce a build matrix where one binary type silently
misbehaves on testnet RPCs. One enum, one binary, runtime check.

**Why daemon-side verification, not just URL parsing?** A DNS hijack
pointing a "mainnet" wallet at a testnet daemon must fail before the
wallet trusts the daemon's tip. `get_info` fails fast.

### Fee priority: simplified taxonomy, daemon-supplied named estimates

`TxRequest::priority` is one of `Economy | Standard | Priority |
Custom { fee_atomic_units }`. Each named priority maps to a
**daemon-supplied named estimate** from a `shekyld get_fee_estimates`
RPC (Phase 0 prerequisite — see
[`docs/SHEKYLD_PREREQUISITES.md`](./SHEKYLD_PREREQUISITES.md)). The
wallet does not multiply a base fee by hardcoded priority factors. A
wallet-side sanity ceiling caps any estimate at 10× the previous block's
median fee per byte to defend against a daemon returning absurd numbers.

**Why simpler taxonomy than wallet2's `Default | Unimportant | Normal |
Elevated | Priority`?** Five levels produces support questions ("what's
the difference between Elevated and Priority?") that the underlying
mempool dynamics do not justify. Three named levels plus a custom
escape hatch is the shape every wallet UX converges on.

**Why daemon-supplied estimates instead of multipliers?** Hardcoded
multipliers go stale every time the fee-market dynamics change. The
daemon already observes the mempool and can compute realistic per-bucket
estimates; the wallet should consume them, not invent them.

### Subaddress hierarchy: flat, no account level

**Superseded 2026-06-07 (FA-7).** End-state 5 in
[`docs/design/SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md) §5.7
(closed R2-F2, 2026-05-31) replaces this decision. V3.0 ships **one primary
address per account**; no `SubaddressIndex` user-facing surface; no
`create_subaddress`. Invoice attribution uses **payment requests** +
mandatory wire `enc_label` (5-T substrate). Optional seed-derived
multi-account (T2) is P3, not V3.0. See the 2026-06-07 entry below and
[`docs/design/WALLET_REWRITE_PLAN.md`](design/WALLET_REWRITE_PLAN.md)
(cross-cutting decisions, Phase 1–2c).

---

### Receive addressing: End-state 5 — one primary, payment requests (2026-06-07)

**Decision.** One reusable primary address per account at V3.0. No
subaddresses. Merchants create **payment requests** (`PaymentRequest` in
`BookkeepingBlock`) and share `shekyl:<primary>?amount=&label=&expiry=`
URIs. Inbound transfers gain `ReceiveAttribution` (Tier 1–4 per
`R2_F2_WALKTHROUGH.md`). Wire `enc_label` is always present (FA-11);
sentinel-only wallets default to Tier-4 unattributed on the label axis
until the product flag enables meaningful REQUEST tags.

**Supersedes.** "Subaddress hierarchy: flat, no account level" (above) and
the Phase 1–2 `create_subaddress` / flat-`SubaddressIndex` plan in
`WALLET_REWRITE_PLAN.md`.

**Alternatives considered.** Flat subaddress namespace (prior plan);
per-subaddress KEM (Option B in `SUBADDRESS_UNDER_PQC.md` §4); Monero-style
subaddress registry + `derive_subaddress` (End-state 1 — rejected).

**Rationale.** ML-KEM has no ECDH-style homomorphism; per-subaddress KEM
implies O(N) scan. Account-level KEM + classical subaddress diversity
shares one `ml_kem_ek` across indices (address-byte linkability). End-state
5 deletes subaddress machinery entirely; on-chain privacy stays at the
output layer; J2/J3 moves off-chain to payment requests. Pit-of-success UX:
"reuse is private — paste anywhere" (§5.7.8).

**Links.** `SUBADDRESS_UNDER_PQC.md` §5.7.7, §5.7.9; FA-2 (delete impl),
FA-8 (payment-request persistence + reconcile).

### `RefreshHandle`: cancel-on-drop RAII, one-at-a-time, scanner checkpoints between blocks

`Wallet::refresh()` returns a `RefreshHandle` that cancels the refresh
on drop (RAII, no explicit cancel call required). At most one refresh
runs at a time per wallet — enforced by `&mut self` on `refresh`. The
scanner saves checkpoint state between blocks, so a cancelled refresh
resumes from the last fully-scanned block on next call rather than
restarting from `restore_from_height`.

**Why cancel-on-drop?** Forgotten refreshes are a class of resource
leak; RAII makes the lifetime visible at the type system.

**Why one-at-a-time?** Concurrent refreshes against the same wallet
race on `apply_scan_result` and produce torn ledger state. The
constraint is enforced for free by `&mut self`.

### Wallet send confirmation: three-method, confirmation in client

The CLI and GUI confirmation prompt uses the same three-method API:
display the `PendingTx` (recipient, amount, fee, expected confirms),
ask the user, then call `submit_pending_tx` or `discard_pending_tx`.
The RPC has no confirmation concept — it never blocks waiting for
user input. Confirmation is purely a client-side concern.

**Why?** A blocking confirmation in the RPC layer is incompatible
with both UI patterns: CLI wants synchronous prompt, GUI wants modal
dialog with cancel button. Pushing confirmation out keeps the RPC
surface uniform.

### Logging: `tracing`, structured JSON, two-layer secret redaction

The `tracing` crate is the logging substrate. Production output is
structured JSON; development output is the default
`tracing-subscriber` formatter. Log level is controlled by `RUST_LOG`,
no in-wallet config knob. Secret redaction is two-layer:

1. **Type-level.** Secret-bearing types (`SecretSpendKey`,
   `SecretViewKey`, `Mnemonic`, etc.) implement `Debug` and `Display`
   to emit a redacted placeholder (`"<SecretSpendKey redacted>"`),
   do not derive `Serialize`/`Deserialize`, and expose the bytes only
   via an explicit `expose() -> &SecretStr` method that callers must
   reach for deliberately.
2. **Subscriber-level.** A `tracing-subscriber` field formatter layer
   matches a small allowlist of field names (`secret`, `private_key`,
   `seed`, `password`) and redacts the value regardless of the type
   it came in as. Defense-in-depth against a future `Debug` derive
   on a struct that holds a secret-by-value.

**Why two layers?** One is too few. Type-level is the primary
defense, but a `Debug` derive added later (or a `format!("{:?}",
struct)` that pulled in a non-redacted field) bypasses it. The
subscriber layer is a backstop. Tests assert that both layers fire.

### Config file handling: TOML, layered precedence, XDG paths — SUPERSEDED 2026-10-13 (input grammar IG-13, R7)

**Superseded 2026-10-13.** The environment layer (item 2) and the XDG paths are replaced by the input grammar's IG-13 and the config ruling R7, and `--config` becomes `--config-file`; see *2026-10-13 — Input grammar Part A ruled* below. TOML and the CLI-over-file precedence stand.

`shekyl-wallet-rpc` and `shekyl-cli` read configuration from (in
descending precedence):

1. CLI flags (`--bind-address`, `--daemon-url`, etc.).
2. Environment variables (`SHEKYL_WALLET_RPC_BIND_ADDRESS`,
   `SHEKYL_DAEMON_URL`, etc.). One env var per flag, prefixed.
3. TOML config file at `~/.config/shekyl/wallet-rpc.toml` (or
   `--config <path>` to override).
4. Built-in defaults.

Paths are resolved via the [`directories`](https://crates.io/crates/directories)
crate (XDG-compliant on Linux/BSD, platform-native elsewhere): wallets
in `~/.local/share/shekyl/`, config in `~/.config/shekyl/`, UDS socket
in `$XDG_RUNTIME_DIR/shekyl.sock`. All defaults overridable via the
precedence chain above.

**Why this precedence order?** It matches every modern CLI/daemon
convention (kubectl, cargo, systemd). Reverse-precedence ("config
file overrides CLI flag") is universally surprising; do not invent
a Shekyl-specific order.

### KAT regression CI: plain tests, dedicated files, `CODEOWNERS` + branch protection

Test vectors (the Tier-1/2/3/4 KAT corpus from the freeze plan) are
exercised by **plain `cargo test` runs**, not behind a
`--features kat-regression` flag. The tests live in dedicated files
(`tests/kat_*.rs`) so reviewers can identify changes by path. Slow
KATs are gated by `#[ignore]` and run via `cargo test --
--include-ignored` in CI. The corpus files (`docs/test_vectors/**`)
and the test files (`tests/kat_*.rs`) are protected by `CODEOWNERS`,
and `dev` has branch protection requiring PR review.

**Why plain tests, not feature-flagged?** Feature flags create the
"forgot to enable the flag" failure mode where a contributor runs
`cargo test`, sees green, and ships a KAT regression. Plain tests
fire on every test run.

**Why `#[ignore]` for slow ones?** Some KATs (e.g., FCMP++ proof
verification across the full Tier-3 corpus) are long. Gating them
behind `#[ignore]` keeps interactive `cargo test` fast; CI runs with
`--include-ignored` so they fire on every PR regardless.

**Why `CODEOWNERS` + branch protection?** A KAT update that the
maintainer didn't review is a corpus poisoning vector. The test
infrastructure (dedicated paths, mandatory review) makes that vector
visible and procedurally blocked.

---

## 2026-04-25 — Payment IDs and integrated addresses: dropped entirely

**Decision.** The V3 wallet does not support integrated addresses or
payment IDs. `TxRequest` does not carry a `payment_id` field. The
`PaymentId` type does not exist in `shekyl-wallet-state`.

**Rationale.** Payment IDs were a Monero compatibility wart: they
existed because Monero originally had no subaddresses and needed a
way to attach a per-recipient marker to "send to this address."
Subaddresses solved that problem without payment IDs. Modern Monero
only carries payment IDs for backwards compatibility with old
exchange integrations that haven't migrated. Shekyl V3 is pre-launch:
there are no users who depend on payment IDs, by definition. The
right time to drop the wart is before the first user adopts it.

**Rejected alternatives.**

- "Keep payment IDs in case some future exchange wants them." This
  is preservation theater. The correct answer to a future exchange
  asking for payment IDs is "subaddresses give you per-recipient
  tracking with stronger privacy properties; here's the integration
  guide." That answer is much harder to give if Shekyl shipped
  payment IDs and now has to deprecate them.

**Consequence.** Subaddress-per-recipient is the only mechanism for
exchange-style "tag this incoming payment with a customer identifier."
Documentation in `docs/USER_GUIDE.md` and `docs/WALLET_RPC_README.md`
explains the pattern.

---

## 2026-04-25 — Cold-wallet flow: kept, reshaped via typed bundles

> **OVERTURNED 2026-09-07** — cold signing is NEVER; see the
> 2026-09-07 entry "Cold signing is not a feature." This entry is
> retained as history only.

**Decision.** Air-gapped (offline-signing) wallets are a supported
flow in the V3 wallet stack, distinct from hardware-offload mode.
The export/import dance uses two typed file artifacts:

- `UnsignedTxBundle`: produced by the watch-only wallet on the
  network-connected machine; contains the unsigned transaction,
  selected inputs, and the metadata needed for offline signing.
- `SignedTxBundle`: produced by the offline signing wallet; contains
  the signed transaction ready for relay.

The flow is a two-step CLI/RPC pattern: `wallet build_unsigned --out
unsigned.bundle` on the network side; offline machine signs with
`wallet sign-bundle unsigned.bundle --out signed.bundle`; relay with
`wallet submit-signed signed.bundle`.

**Rationale.** "Air-gapped" and "hardware-offload" are two distinct
threat models:

- **Hardware-offload** trusts a Ledger/Trezor to sign in real-time
  over USB. Bytes never leave the host except as a finalized signed
  transaction.
- **Air-gapped** does not trust the network-connected machine with
  spend keys at all. Signing happens on a separate machine that has
  never touched the network. File-based handoff is the connecting
  mechanism.

Hardware-offload does not subsume air-gapped. The two flows are kept
separate; the air-gapped flow is reshaped from wallet2's
`export_outputs` / `import_outputs` / `export_key_images` /
`import_key_images` (four endpoints, two file formats) to a single
typed `UnsignedTxBundle` / `SignedTxBundle` pair (two endpoints, two
typed files).

**Rejected alternatives.**

- "Drop air-gapped flow; tell users to use a hardware wallet." Cuts
  off a legitimate threat model (don't trust hardware vendors) and
  is a privacy-product regression for the most security-conscious
  users.
- "Keep wallet2's four-endpoint shape for compatibility." There are
  no V3 users with stored unsigned/signed bundles in wallet2 format;
  shipping the cleaner two-bundle shape is free.

---

## 2026-04-25 — Agent mode: Shape B (CLI is always a thin client to wallet-rpc)

**Decision.** `shekyl-cli` is structurally a thin client to
`shekyl-wallet-rpc`. There is one wallet-bearing process type in the
system. The CLI's two modes are:

- **One-shot mode.** `shekyl-cli balance` (no agent running) spawns
  an in-process `shekyl-wallet-rpc` instance, runs the command
  against it, shuts it down, and exits.
- **Agent mode.** `shekyl-wallet-rpc --rpc-bind uds:///path/sock`
  starts a long-running RPC daemon. `shekyl-cli --rpc-url uds:///path/sock
  balance` is a remote client to it.

The CLI does not directly own a `Wallet` instance; every command goes
through the same RPC handler that the GUI/mobile clients use.

**Rationale.** Shape A (CLI owns its own `Wallet`, agent mode is a
flag on `shekyl-cli`) produces two genuinely different code paths
that need parallel testing. Shape B unifies them: the same RPC
handlers serve CLI, GUI, mobile, and external integrations. The CLI's
one-shot mode is a 30-line `Runtime::new() ; spawn rpc ; call ; drop`
shim; agent mode is the same shim against an existing daemon. Same
business logic on both paths.

**Rejected alternatives.**

- Shape A: "CLI owns its own Wallet, agent mode is a flag on
  `shekyl-cli`." The unification is fake — CLI and RPC share types
  but not call paths, so a bug fix to one might miss the other. Shape
  B makes the unification real.

**Consequence.** `shekyl-cli` cannot do anything `shekyl-wallet-rpc`
does not expose. The OpenAPI spec is the contract for both. CLI
features that have no RPC equivalent (e.g., interactive REPL state)
live entirely in the CLI's client-side concerns; they don't reach
into wallet logic.

---

## 2026-04-25 — RPC JSON shape: Shekyl-native, OpenAPI-first

**Decision.** The `shekyl-wallet-rpc` JSON-RPC API uses
**Shekyl-native** data shapes designed for the V3 feature set, not
shapes designed for compatibility with Monero's `wallet_rpc_server`.
The OpenAPI spec at `docs/api/wallet_rpc.yaml` lands **before or
alongside** the first method implementation in Phase 4b of the
rewrite plan; the implementation conforms to the spec, not the
reverse.

Shekyl-native examples:

- **Subaddress index.** `{"index": u32, "label": Option<String>}`
  (flat). Not `{"account": u32, "index": u32}`.
- **Balance.** `{"liquid": u64, "staked": u64, "unlocked": u64,
  "claimable_rewards": u64}` — atomic units, no float, staking
  explicit.
- **Capability mode.** First-class field on `wallet info` responses
  (`"mode": "spend" | "watch_only" | "spend_via_hardware"`),
  not inferred from the absence of a spend key.
- **PQC auth state.** First-class fields where relevant, not
  shoehorned into wallet2's auth-token model.

**Rationale.** The RPC contract is the GUI/mobile integration
surface for the next decade. Designing it to be partially-compatible
with Monero's `wallet_rpc_server` produces a worst-of-both-worlds
API: not compatible enough to be a drop-in replacement (the
underlying data model is too different), not native enough to express
V3-specific concepts cleanly (staking, capability modes, PQC auth
have no clean place in the legacy shape). Pick one. Shekyl-native is
the only one that survives the V4 lattice-only transition without a
second redesign.

**Rejected alternatives.**

- "Match wallet_rpc_server's shapes for tooling compatibility." The
  tooling that consumes wallet_rpc_server already knows how to
  rewrite shapes for new endpoints (Trezor Suite, etc.). The cost
  of one-time integration effort is much lower than the cost of a
  permanent contract that doesn't fit Shekyl's data model.

**Consequence.** Existing Monero ecosystem tooling does not work
against `shekyl-wallet-rpc` out of the box. A separate plan can
ship a compatibility shim if a specific integration partner needs
one; the default contract is Shekyl-native.

---

## 2026-04-25 — Subaddress JSON shapes: two schemas, no label join in transfer records

**Decision.** The `shekyl-wallet-rpc` JSON contract carries
subaddress indices in **two distinct shapes** depending on whether
the response is chain-state or display-state:

- **Bare form.** `{"index": u32}`. Used by every response that is a
  projection of chain-state — transfer records, pending-tx
  descriptors, scanner outputs. Labels are wallet-state, not
  chain-state, and joining them into chain-state shapes conflates
  layers that need to stay separate (a label rename is not a
  ledger event).
- **Joined form.** `{"index": u32, "label": Option<String>}`. Used
  by the address-list / "list addresses" endpoints and similar
  display-oriented surfaces that exist to render addresses for the
  user. The label is joined from
  `BookkeepingBlock::subaddress_labels.per_index` at handler time;
  if no label is set, `null` is returned.

The Phase 4b OpenAPI spec lands these as two named schemas
(`SubaddressIndexRef` for the bare form, `SubaddressLabeled` or
similar for the joined form) so reviewers and integrators can see
the distinction at the schema level.

**Rationale.** Without the factoring, every JSON shape that
mentions a subaddress index drifts toward also carrying the label
"because the GUI wants it." That couples chain-state shapes to
wallet-state, makes transfer records bigger than they need to be,
and forces the daemon-RPC-only consumer (block explorers, indexer
services) to receive labels they have no business seeing. Forcing
the label join to happen only at handler boundaries — and only for
endpoints whose explicit purpose is rendering — keeps internal
shapes clean and the join site auditable.

The flat-namespace decision (above) already locked `index` as the
single field name; this entry locks where labels do and do not
travel with it.

**Rejected alternatives.**

- Always include the label. Couples chain-state to wallet-state and
  forces the join into every handler.
- Always exclude the label, render it client-side. Pushes wallet
  state through every consumer that wants to display addresses;
  defeats the point of the RPC.

**Consequence.** Phase 4b ships `SubaddressIndexRef` and a
labeled-variant schema; transfer-record responses use the bare
form, address-list responses use the joined form. Future endpoints
choose one factoring and document why.

---

## 2026-04-25 — Phase 5 deletion scope: includes Rust FFI surfaces consumed only by C++

**Decision.** The single-commit Phase 5 deletion of `wallet2.cpp` and
related C++ files **also** deletes the Rust-side FFI surfaces whose
only consumer was C++ `wallet2.cpp`. Specifically:

- `rust/shekyl-ffi/src/wallet_ledger_ffi.rs` (the typed cache-handle
  FFI from sub-commit 2l.a). Its only consumer was the never-written
  `wallet2_handle_views.h/.cpp`. **Pre-empted on 2026-04-25** during
  the Phase 1 `primitives` task once the `SubaddressIndex` flatten
  work confirmed zero `.cpp` callers; see the *"Phase 5 pre-emption
  rule + first application"* entry below. The Phase 5 commit's
  deletion list excludes this file.
- `rust/shekyl-ffi`'s `shekyl_wallet_*` C-ABI symbols (the open / save
  / save-as / rotate-password / change-password handle surface from
  sub-commits 2j and 2k). With C++ wallet2 deleted, these symbols
  have no callers.
- `src/shekyl/shekyl_ffi.h` declarations for the wallet operations
  above. (The header itself stays; daemon FFI continues to use it.)
- C++ tests that exercised the FFI shape (`tests/unit_tests/shekyl_ffi_*.cpp`
  if any).
- `account_base::load_from_shkw1` and `forget_master_seed` (the
  transitional C++ helpers added in sub-commit 2k.a Phase 2).

**Rationale.** The general rule: if a Rust symbol exists only because
C++ called it, and C++ is deleted, the Rust symbol is deleted in the
same commit. The FFI surface is part of the C++ surface as far as
deletion is concerned. Leaving dead `extern "C"` exports in
`shekyl-ffi` because "we might need them later" violates the same
rule that motivates Phase 5 in the first place — "later" is vague,
the FFI surface is permanent overhead.

**Consequence.** Phase 5 is mechanically a larger commit than just
"delete the C++ files." The PR description must enumerate the Rust
FFI symbols deleted alongside, and reviewers must confirm none of
them have non-C++ callers. The
[shekyl-v3-wallet-rust-rewrite plan](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md)
Phase 5 task list captures the full enumeration.

---

## 2026-04-25 — Stake lifecycle: substantive state machine, persisted in `WalletLedger`

**Decision.** Stake instances are a first-class persisted type in
`WalletLedger`, not a thin wrapper. The structure is approximately:

```rust
pub struct StakeInstance {
    id: StakeId,
    amount_atomic: u64,
    state: StakeState,
    // ... cryptographic material, lock heights, etc.
}

pub enum StakeState {
    PendingBroadcast { built_at_height: u64 },
    Unconfirmed { broadcast_at_height: u64, broadcast_tx: TxHash },
    Locked { locked_until_height: u64 },
    Accruing { last_reward_height: u64, accrued_atomic: u64 },
    Claimable { available_at_height: u64 },
    Unstaking { unstake_initiated_at_height: u64 },
    FullyUnstaked { unstaked_at_height: u64 },
}
```

The state machine is reconciled on `apply_scan_result`: each scan
result carries observed events (broadcasts seen, locks expired,
rewards accrued, unstake transactions confirmed) and the merge logic
advances `StakeState` accordingly.

**Rationale.** The original plan sketch treated stakes as "thin
wrappers around a transaction hash," which is what wallet2 would
have done. Wargaming the lifecycle revealed that stakes are
fundamentally different from regular transactions:

- They have **asynchronous accrual** — rewards land on the wallet
  over many blocks without any wallet-initiated action.
- They have **multi-stage timing** — `Locked` → `Accruing` →
  `Claimable` is gated on chain heights and reward conditions,
  not on the user's confirm-to-submit flow.
- They have **partial recoverability** — `Unstaking` may take many
  blocks to drain; the wallet must distinguish "unstake initiated"
  from "unstake completed."

A thin wrapper produces ad-hoc state inference at every read site
("is this stake claimable? compute from scratch by walking the
chain"). The state-machine shape produces consistent observable
state ("`StakeState::Claimable` means claimable, period") and
moves the inference into the merge logic where it belongs.

**Consequence.** `WalletLedger` schema versioning must include
`StakeInstance` from the start; later additions to `StakeState`
require schema migrations. The migration discipline is captured in
the freeze plan; this entry is its consumer.

---

## 2026-04-25 — `ScanResult` type: typed scanner output, additive merge into `WalletLedger`

**Decision.** `shekyl_wallet_core::scan::ScanResult` is the typed
value that `Wallet::apply_scan_result` consumes during refresh. It
is an **additive-only** structure: every variant represents an
event the ledger learned about (new transfer detected, key image
observed, stake reward accrued, reorg-rewind needed up to height
H). `apply_scan_result` merges these into `WalletLedger` under the
write lock; merge logic is the single place where ledger state
changes during refresh.

```rust
pub struct ScanResult {
    pub processed_height_range: Range<u64>,
    pub parent_hash: Option<[u8; 32]>,
    pub block_hashes: Vec<(u64, [u8; 32])>,
    pub new_transfers: Vec<DetectedTransfer>,
    pub spent_key_images: Vec<KeyImageObserved>,
    pub stake_events: Vec<StakeEvent>,
    pub reorg_rewind: Option<ReorgRewind>,
}
```

`block_hashes` carries one entry per height in
`processed_height_range`, not just one per block that produced
events: the persisted ledger advances `synced_height` exactly once
per scanned block and the merge needs the block hash for every
height to drive `LedgerIndexes::ingest_block`. This is the smallest
shape that supports an "every block in range is fully ingested"
contract; a per-event-only sketch was rejected because it loses
the per-height advance for empty blocks.

**Crate location.** The type lives in `shekyl-wallet-core::scan`,
not in `shekyl-scanner`. `ScanResult` is a *wallet-domain event
vocabulary* (the merge contract `apply_scan_result` consumes); the
scanner produces it but does not own its semantics, exactly as
`RefreshError` lives in `shekyl-wallet-core` even though the
scanner can drive a refresh. Pinning the home in the consumer
crate keeps `shekyl-scanner` import-free of wallet-orchestrator
concerns and lets the producer surface evolve in Phase 2a without
touching the consumer contract. (An earlier draft of this entry
named `shekyl-scanner::ScanResult`; corrected here per the
"consumer contract pinned, producer side left to evolve" rule.)

**Rationale.** Wallet2 mutates `WalletLedger` (well, its C++
equivalents) directly during scan, with locking discipline scattered
across the scan loop. The `ScanResult` shape concentrates the mutation
into one method (`apply_scan_result`), which has three benefits:

- **Bounded write-lock duration.** The scanner runs against a read
  snapshot of the ledger and produces a `ScanResult` without holding
  the write lock. The merge takes the write lock only to apply the
  result. Read RPCs do not stall during long syncs (see "Locking
  discipline" above).
- **Typed event vocabulary.** Adding a new ledger event (e.g., a
  new staking-related observation) is a `ScanResult` enum extension
  + an `apply_scan_result` match arm + a scanner emission site, all
  type-checked. Compare to wallet2's "scattered side effects" model
  where adding an event means hunting for every code path that
  scans.
- **Cancellable scans.** A `RefreshHandle` drop cancels the scanner
  before any partial `ScanResult` is applied. Either the full result
  applies or nothing applies. No torn state.

**Rejected alternatives.**

- "Direct mutation of `WalletLedger` from the scanner." The
  bounded-write-lock and torn-state arguments above. Unsalvageable
  for the writer-preferred RwLock model.
- "`ScanResult` is just a typedef for `WalletLedger`." Loses the
  additive-only constraint and the typed event vocabulary; the
  merge becomes "overwrite," which is wrong on reorg.

---

## 2026-04-26 — `Wallet::apply_scan_result` invariants and Wallet-side `LedgerIndexes`

**Decision.** `Wallet::apply_scan_result(&mut self, result: ScanResult)
-> Result<(), RefreshError>` enforces two invariants before applying
any event from the result. Both failures map to
`RefreshError::ConcurrentMutation`, which is the typed retry signal
to a polling caller.

1. **Start-height equality.** When `result.reorg_rewind` is `None`,
   `result.processed_height_range.start == self.synced_height() + 1`.
   When `result.reorg_rewind` is `Some(rewind)`, the scanner replays
   from the fork point, so the expected start is `rewind.fork_height`
   instead (the rewind step sets `synced_height` to `fork_height - 1`
   before any per-height events apply). Catches the case where a
   second refresh raced ahead between the snapshot the scanner saw
   and the write-lock window the merge takes.

2. **Parent-hash chain.** When `start > 1`, `result.parent_hash` is
   `Some(h)` where `h == self.ledger.ledger.block_hash_at(start - 1)`.
   When `start == 1` (genesis), `result.parent_hash` must be `None`.
   Heights below `fork_height` survive a reorg rewind unchanged, so
   this check applies in both the rewind-present and rewind-absent
   branches without needing a special case. Catches the case where
   the wallet's recorded chain at the start point shifted under the
   scanner — e.g., an unrelated reorg-rewind landed between snapshot
   and merge — without surfacing as a height mismatch.

3. **Per-height block-hash record.** `result.block_hashes` carries
   one entry per height in `processed_height_range` (ascending,
   exactly once). The merge requires every height's hash because
   `LedgerIndexes::ingest_block` advances `synced_height` and
   appends to `reorg_blocks` exactly once per scanned block — even
   when the block had zero events for this wallet. A missing entry
   for a height inside `processed_height_range` is itself a
   snapshot-disagreement signal and rejects with
   `ConcurrentMutation`.

A "full-range hash chain check" alternative (every block hash in
`processed_height_range` re-verified against a per-height list
carried by the result) was considered and rejected: it doubles the
in-memory size of `ScanResult` for an attack the parent-hash + the
write-lock-during-merge already preclude. The parent of `start`
plus the lock window is sufficient because: the scanner produced
its result against a `synced_height` snapshot, the merge sees the
same wallet under a write lock, and the wallet's own
`block_hash_at(synced_height)` did not move out from under it
during the lock window.

**`Wallet<S>` carries `LedgerIndexes` directly.** Per the
`RuntimeWalletState audit` entry above, the runtime indexes
(`key_images`, `pub_keys`, `staker_pool`) are reconstructible from
`LedgerBlock` + scanner replay and are never persisted. Holding
them on `Wallet<S>` (rather than passing them through every
`apply_scan_result` call site or guarding them behind a separate
`Mutex`) matches the `&self` queries / `&mut self` mutations
discipline already established for `WalletLedger`: a single `&mut
self` borrow on `apply_scan_result` mutates both the persisted and
the runtime sides atomically. The bg-sync loop's
`Arc<Mutex<LiveLedger>>` shape is a separate concern — it serves
the standalone `shekyl-scanner::sync` module that does not see a
`Wallet<S>`. `Wallet`-driven refresh (Phase 2a) goes through
`apply_scan_result` and inherits the `&mut self` guarantee.

**Rejected alternatives.**

- "Pass `&mut LedgerIndexes` through every `apply_scan_result`
  call site." Reasonable for Phase 1 testing, but every Phase 2
  caller would have to thread the parameter, and the natural
  reading of "additive merge into `WalletLedger`" gets diluted.
- "Wrap `LedgerIndexes` in `tokio::sync::Mutex`." Adds an async
  lock for state already serialized by `&mut self`. The bg-sync
  loop holds `Arc<Mutex<LiveLedger>>` because that loop does not
  see a `Wallet<S>`; once `Wallet::refresh()` lands in Phase 2a,
  the `Wallet<S>`-mediated path runs under writer-preferred
  `RwLock<Wallet<S>>` and pays no extra lock per-event.

---

## 2026-04-25 — `WalletFileHandle` renamed to `WalletFile`

**Decision.** The `shekyl-wallet-file` crate's primary type
`WalletFileHandle` is renamed to `WalletFile` in
[PR 0.2 of the rewrite plan](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md).
Mechanical rename across all call sites (`shekyl-wallet-file`,
`shekyl-wallet-prefs`, `shekyl-ffi`, `src/shekyl/shekyl_ffi.h`
doc-comment); no ABI change (the C-ABI symbols use the
`shekyl_wallet_*` prefix, not the Rust type name).

**Rationale.** Two reasons:

- The Phase 1 orchestrator type in `shekyl-wallet-core` is `Wallet`.
  The plan's "Wallet → WalletFile" phrasing was loose plan-text — the
  intent was to free `Wallet` for the orchestrator and rename whatever
  the file-orchestrator type was actually called to `WalletFile`. The
  realization (`WalletFileHandle` → `WalletFile`) matches the intent.
- The `Handle` suffix was inherited cruft suggesting "this is a handle
  to something" without specifying what. `WalletFile` describes the
  actual abstraction (a wallet file, with envelope, atomic IO,
  advisory locking, payload framing). The shorter name also reads
  better as a field type in the Phase 1 composition pattern
  (`pub struct Wallet { file: WalletFile, .. }` vs
  `file: WalletFileHandle`).

**Scope.** Type rename only. The C-ABI symbols and the on-disk
envelope format are untouched.

---

## 2026-04-25 — Fee priority positional mapping (implementation realization of Decision 6)

**Decision.** The Shekyl V3 wallet's three-level priority taxonomy
(`Economy | Standard | Priority`, plus `Custom(u64)`) maps to the
`shekyld` `get_fee_estimate` response's positional `fees[]` vector
as follows:

- `Economy` → `fees[0]` (= the 2021-scaling `Fl` floor tier).
- `Standard` → `fees[1]` (= `Fn`, normal-load tier).
- `Priority` → `fees[3]` (= `Fh`, high-load tier).
- `Custom(u64)` → caller-supplied per-byte atomic-units value, bypassing
  the daemon estimate but still subject to the wallet-side sanity
  ceiling (`TxError::DaemonFeeUnreasonable`-equivalent).

**Index `fees[2]` (= `Fm`, medium-load tier) is intentionally
unmapped** in the V3.0 wallet UX. See "Why skip `fees[2]`" below.

**Rationale.** This is an implementation realization of
[Decision 6 — Fee priority: simplified taxonomy, daemon-supplied named estimates](#fee-priority-simplified-taxonomy-daemon-supplied-named-estimates),
not a new policy. The PR 0.3 audit
([`docs/SHEKYLD_PREREQUISITES.md`](SHEKYLD_PREREQUISITES.md) §2)
established that `shekyld`'s `get_fee_estimate` response carries a
4-element positional `fees[]` vector, not a name-keyed map. The plan-
text language "daemon-supplied named per-bucket estimates" was loose;
on the wire the daemon supplies numbers, the wallet supplies names.
This entry pins which positional indices carry which wallet-facing
names so the binding is explicit and reviewable rather than buried in
implementation code.

**Why this mapping, in three timeframes.**

- **Now (V3.0).** Without post-launch fee-market data, the
  conservative reading of the four 2021-scaling tiers is:
  `Fl`/`fees[0]` is the floor — txs always confirm eventually but with
  no urgency guarantee; `Fn`/`fees[1]` is the typical-conditions fee
  that should confirm within a normal window; `Fh`/`fees[3]` is the
  guaranteed-confirm-under-congestion fee. Mapping `Standard` to
  `fees[1]` (rather than `fees[2]`) optimizes for the typical case at
  the cost of occasional under-payment during congestion. The
  occasional under-payment is recoverable (the user can rebuild the
  same `TxRequest` with `Priority` or `Custom`); systematic
  over-payment is not.
- **Mining era end (~30 years).** The four 2021-scaling tiers are
  consensus-shaped (block weight scaling, dynamic base fee derivation
  from Fl–Fh). The mapping is wallet-side policy and can be retuned
  per release without touching the daemon or the wire format. Mining-
  era fee dynamics — where transaction fees become the primary block
  reward — may shift the typical-vs-congested boundary, in which case
  retuning to `Standard → fees[2]` is a wallet-config change with no
  consensus impact.
- **Post-quantum era (V4).** Lattice signatures change tx size
  significantly; the four-tier daemon vector continues to express
  per-byte fees regardless of signature scheme. The mapping is
  invariant to V4.

**Why skip `fees[2]`.** The four-tier daemon vector exposes the
2021-scaling document's full graduation (Fl, Fn, Fm, Fh). A
three-tier wallet UI compresses this. The compression options are:

- `Economy=fees[0], Standard=fees[1], Priority=fees[3]` (chosen).
  Skips `fees[2]` (Fm). Standard is conservative for typical
  conditions; Priority overpays under typical conditions but
  guarantees confirm under congestion.
- `Economy=fees[0], Standard=fees[2], Priority=fees[3]`. Skips
  `fees[1]` (Fn). Standard is more aggressive — overpays under
  typical conditions but reduces stuck-tx incidence under moderate
  congestion. More expensive in the typical case.
- `Economy=fees[1], Standard=fees[2], Priority=fees[3]`. Skips
  `fees[0]`. The "I don't care when this confirms" floor is unavailable;
  every transfer pays at least `Fn`. Removes a legitimate use case
  (e.g., automated batched payouts where confirmation latency is
  not a concern).

The chosen mapping (`fees[0], fees[1], fees[3]`) preserves both ends
of the range (lowest cost, highest guarantee) and uses `fees[1]` for
the typical case. The "Standard might fall short under congestion"
risk is mitigated by typed retry: `TxError::TxStuckRebuild` (or
equivalent) prompts a wallet-side rebuild at higher priority. The
alternative "Standard always overpays for safety" failure mode has no
in-band recovery — the user has no signal that they overpaid.

**Revisit conditions.** This mapping is wallet-side policy, deliberately
captured here so future revision is informed rather than ad-hoc. Revisit
when **any** of the following hold:

- Post-launch fee data shows >10% of `Standard`-priority txs reach the
  mempool eviction window without confirming. Indicates `Standard →
  fees[1]` is too low for typical conditions; consider `Standard →
  fees[2]`.
- Post-launch fee data shows `Standard` and `Priority` confirm in
  indistinguishable median windows. Indicates `Priority → fees[3]`
  overpays without delivering perceptible benefit; consider
  `Priority → fees[2]` (with `Custom` still available for guaranteed-
  confirm cases).
- The 2021-scaling document is amended or superseded such that
  `fees[1]` and `fees[2]` no longer correspond to "normal-load" and
  "medium-load" tiers as currently defined. Indicates the daemon-side
  semantics have shifted; wallet mapping must be re-derived from the
  new document.

**Wallet-side sanity ceiling unchanged.** Per Decision 6, any `fees[i]`
that exceeds a wallet-configured per-byte maximum (default: 5x the
historical median of `fees[3]` over the last 1000 blocks observed by
the wallet, with a hard cap at 100,000 atomic units / byte to defend
against a compromised daemon returning absurd values) causes the
wallet to refuse the build with a typed error. The ceiling is
wallet-config, not daemon-config, and applies regardless of which
positional index the user-selected priority maps to.

**Rejected alternatives.** Already covered by Decision 6's rejected
alternatives (hardcoded multipliers, per-network static fees,
no-priority-at-all). The implementation-level rejection of
"parse name-keyed buckets from the daemon response" is now moot —
the daemon does not supply names; this entry establishes that the
wallet supplies them.

---

## 2026-04-25 — `shekyld` fee policy version is absent; wallet uses `Option<u32>` for forward compat

**Decision.** The Shekyl V3 wallet's representation of "what fee
policy version does the daemon claim to be running" is
`Option<u32>`. As of the PR 0.3 audit (2026-04-25), `shekyld` exposes
no fee policy version field anywhere — not on `get_fee_estimate`'s
response, not on `get_info`'s response, not as a separate RPC. The
wallet treats absence as `None` and accepts whatever fee numbers the
daemon supplies, subject to the sanity ceiling. If `shekyld` later
adds a `fee_policy_version` field (recommended target: V3.1 daemon-side
follow-up; see [`docs/SHEKYLD_PREREQUISITES.md`](SHEKYLD_PREREQUISITES.md) §3),
the wallet starts honoring it without a wire-format break: the value
is decoded into the `Option`, and the wallet refuses transaction
construction if the value strictly exceeds the wallet's
`known_max_fee_policy_version` constant (compile-time configured per
wallet release).

**Rationale.** The fee policy is what the wallet uses to convert a
priority-and-tx-shape into a per-byte fee. If the daemon's fee math
changes (different base-fee formula, different per-bucket scaling
rules, different priority-to-bucket mapping at a hard fork), the
wallet needs an in-band signal that its assumptions are stale.
Without that signal, the wallet either silently builds against
out-of-date assumptions (potentially over- or under-paying) or has to
hand-crank a binary-version-equality check between wallet and daemon
(a deployment constraint that is fine for the CLI but awkward for
GUI/mobile wallets that ship on slower update cycles).

For V3.0 launch, the absence is **not blocking**. V3.0 launches with
whatever fee policy `shekyld` has at that moment, and any subsequent
fee-policy change happens via hard fork; the wallet binary is rebuilt
and redeployed against the new `shekyld` at fork time. The wallet
binary version is implicitly the fee policy version for that launch
cycle.

After V3.0, when fee policy is potentially upgraded mid-version-cycle
(e.g., a fee-market parameter retuning at a future hard fork), the
absence of an explicit `fee_policy_version` becomes load-bearing.
The V3.1 daemon-side follow-up addresses this by adding a typed
version field. The wallet's forward-compatible shape (`Option<u32>`)
ensures the wire format stays backward-compatible whether or not the
daemon ever ships the field.

**Why `Option<u32>` rather than `u32` with a sentinel.** Sentinels
(e.g., `u32::MAX = "unknown"`) conflate "no version concept exists"
with "version concept exists but is unrecognized." `Option` is the
right Rust idiom: `None` is the unambiguous "field absent on the
wire," and the wallet's matching is exhaustive at compile time. A
sentinel-based encoding would produce silent fallthrough when the
sentinel value collides with a future legitimate version (e.g., if
the field is later introduced and reaches `u32::MAX`).

**Rejected alternatives.**

- "Hardcode wallet binary version equality with daemon binary
  version, refuse to operate against any other daemon." Too coarse:
  patch releases that touch logging or RPC unrelated to fee policy
  would unnecessarily refuse to operate. The fee policy version is a
  separate concept from the daemon binary version and deserves its
  own field.
- "Infer fee policy version from `hard_fork_info` (the consensus
  hard-fork version)." Conflates two semantic axes: a hard fork can
  change consensus rules without changing fee math, and fee math can
  be tuned without a hard fork (e.g., adjusting `FEE_ESTIMATE_GRACE_BLOCKS`
  default). The two concepts must be independently versionable.
- "Refuse to build any transaction until the daemon supplies a fee
  policy version." Breaks against current `shekyld` and any future
  daemon that hasn't shipped the V3.1 follow-up. The wallet must work
  against today's `shekyld`; the strict mode is wrong for V3.0.

**Lifecycle.** This decision is V3.0-pinned and expected to evolve.
When the V3.1 daemon-side follow-up lands, this entry gets a
companion entry (not an edit) noting that `shekyld` now supplies the
field, the wallet's `known_max_fee_policy_version` is set to the
launch value, and the wallet now refuses transactions against newer
daemon policies until the wallet binary catches up. The
`Option<u32>` shape persists indefinitely as the forward-compat
buffer for any future field-removal scenario.

**Cross-link.** Daemon-side V3.1 follow-up filed in
[`docs/FOLLOWUPS.md`](FOLLOWUPS.md) §"V3.1+ — Legacy C++ → Rust
rewrite scope" → `shekyld fee_policy_version daemon-side exposure`
(2026-04-25, post-Phase-0 land).

---

## 2026-04-25 — `monero-oxide` re-pin: split into Operation A (Phase 0) and Operation B (un-pin V3.1.x plan)

**Decision.** The vendor work on `monero-oxide` splits into two distinct
operations with different risk/value profiles, each scoped to a different
plan/phase:

- **Operation A — vendor-bump to fork tip.** Sync vendored
  `rust/shekyl-oxide/` from the current snapshot at `87acb57` to
  `Shekyl-Foundation/monero-oxide` `fcmp++` HEAD `3933664`. Five commits,
  none crypto-substantive except `182b648`'s base58 decoder hardening.
  Mechanical, cheap, unblocked. **Scoped into Phase 0 of the wallet
  rewrite plan as PR 0.6.**
- **Operation B — un-pin / fork-rebase against upstream.** Pick up the 40
  upstream commits since the 2025-11-22 merge base (cypherstack
  `cba7117`, Veridise `HelioseleneField::invert` cluster
  `00bafcf`/`af44fb4`/`f58f2a9`/`e5d533c`, missing
  `ConditionallySelectable` bound `0d6f5e8`, WCG library invariant fix
  `1ac294e`, plus the upstream restructure that split `rpc` into
  `interface`+`/daemon` and moved `fcmp++` into `ringct/`); decide which
  crates the Shekyl fork attributes, which return to upstream, which are
  dropped. **Scoped to a separate V3.1.x un-pin plan, NOT Phase 0 of the
  wallet rewrite.**

**Rationale.** The audit report
([`docs/completed/MONERO_OXIDE_VENDOR_STATUS.md`](completed/MONERO_OXIDE_VENDOR_STATUS.md))
identifies these as different operations and explicitly recommends
treating them differently. Conflating them is the trap.

The vendor-bump (Operation A) is mechanical, the audit calls it out as
"available and cheap," and doing the audit but not landing the available
bump leaves the vendored tree in a known-stale state for the duration of
Phase 1+ — exactly what Phase 0 exists to prevent. The only content
review needed is `182b648`'s base58 decoder change, which gets verified
against `shekyl-address`'s round-trip semantics. Half-day PR, single
commit, hard cost ceiling: if verification goes red, bail out and let
Phase 1 begin against the existing vendored tree.

The un-pin (Operation B) is genuinely a separate plan. The 40-commit
delta includes a path restructure that forces architectural decisions
about whether the Shekyl fork tracks upstream's layout going forward —
exactly the decision the un-pin plan exists to make. Picking up
substantive commits without picking up the restructure means
cherry-picking, conflict resolution, and per-commit review burden;
folding it into Phase 0 of the wallet rewrite breaks the "single
coherent thing per phase" principle and adds a separate failure mode the
rewrite doesn't need.

**The active correctness bug `00bafcf` (`HelioseleneField::invert`
Veridise edge case) does not change this assessment.** The bug exists
today on `dev`; Operation A doesn't fix it (only Operation B does); and
the wallet rewrite's Phase 1 API shape doesn't depend on which version
of `HelioseleneField::invert` is correct (the bug is below the wallet
stack's API surface). Phase 0 closing without picking up Operation B
leaves the world exactly as it currently is on this dimension. The fix
needs to land, but it needs to land in the un-pin plan, not in Phase 0
of the rewrite.

**Alternatives considered.**

- *Fold both operations into Phase 0.* Rejected: 40-commit upstream
  merge with substantive crypto changes adds review burden and
  failure-mode surface that the rewrite doesn't need; if the upstream
  merge goes wrong, Phase 1 is blocked on resolving that, not on Phase
  0's actual goals.
- *Defer both operations to V3.1.x.* Rejected: the vendor-bump is
  mechanical and cheap; deferring it leaves the vendored tree
  known-stale for the entire duration of Phase 1+. The point of doing
  the audit is to act on it where action is cheap.
- *Fold Operation A into PR 0.4 (the audit PR).* Rejected for review
  hygiene: the audit produces the recommendation; the bump executes it.
  Mixing recommendation and execution makes review harder and creates
  the wrong precedent for future audit-and-act cycles.

**Lifecycle.** Operation A's PR (0.6) lands as part of Phase 0. Once it
lands, this entry stands as the rationale for why a 40-commit upstream
delta did not also land. Operation B's un-pin plan, when it kicks off,
references this entry and the audit report as its input queue. The
half-day review gate's item 5 — "confirm whether un-merged-upstream
commits affect Phase 1 Wallet API shape" — is the explicit checkpoint
that determines whether Operation B can run in parallel with rewrite
Phases 1–3 (expected) or must precede Phase 1 (only if a public type
signature changes in a way the wallet would compose against).

**Cross-link.** PR 0.4 audit
[`docs/completed/MONERO_OXIDE_VENDOR_STATUS.md`](completed/MONERO_OXIDE_VENDOR_STATUS.md);
PR 0.6 vendor-bump in the rewrite plan
[`.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md`](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md);
un-pin follow-up
[`docs/FOLLOWUPS.md`](FOLLOWUPS.md) §"V3.1+ — Legacy C++ → Rust rewrite
scope" → `monero-oxide un-pin / fork-and-attribute / drop-unused-crates
(Operation B)`.

---

## 2026-04-25 — Phase 0 review-gate findings + PR 0.6 vendor-bump execution

**Decision.** Phase 0 of the V3 wallet rewrite is complete after PR 0.6.
The half-day review gate cleared all five items cleanly, no cross-cutting
locks were superseded, no un-merged upstream commit was found to affect
Phase 1's Wallet API shape, and the `87acb57` → `3933664` vendor-bump
turned out to be strictly metadata-only at the shekyl-core level. Phase 1
(Wallet API + cross-cutting locks codification) is unblocked.

**Review-gate findings (per the five-item checklist in the rewrite plan).**

1. **PR 0.4 vendor-status (`docs/completed/MONERO_OXIDE_VENDOR_STATUS.md`).**
   Confirmed the Operation A / Operation B split is the correct
   decomposition. Operation A (5 commits, only `182b648` carries content
   delta) is cheap; Operation B (40 commits including the cypherstack
   audit response and the Veridise `HelioseleneField::invert` cluster) is
   genuinely a separate plan because of the upstream restructure
   decision it forces.

2. **PR 0.3 / 0.5 daemon-side findings
   (`docs/SHEKYLD_PREREQUISITES.md`).** Confirmed (a) regtest
   `--regtest --offline --fixed-difficulty 1 + generateblocks` is usable
   for Phase 6; (b) `get_fee_estimate` returns a positional 4-slot
   `fees` vector (no name-keyed buckets on the wire — wallet maps names
   to positions, see the "Fee priority on the daemon RPC" entry above);
   (c) `fee_policy_version` is absent on the daemon today and that's a
   V3.1 daemon follow-up, not a Phase 0 blocker — Phase 2a's wallet
   client treats the field as an `Option<u32>` so it absorbs the field
   gracefully when the daemon eventually carries it.

3. **`docs/FOLLOWUPS.md` V3.1+ rewrite interactions.** Confirmed the
   rewrite-interaction index table at the head of the section and the
   per-entry annotations. `wallet2.cpp` absorption, the `WalletPrefs`
   round-trip property test, and PQC Multisig V3.1 hardware-wallet
   integration are absorbed by the rewrite phases. `shekyl-cli`
   key-image binary export and `wallet_tools.cpp` mixin/decoy
   infrastructure close at Phase 5 (deletion). The
   `shekyl-daemon-rpc` staticlib `tracing::*` drop closes via Phase 1's
   logging deliverable picking up daemon-side `tracing-subscriber`
   initialization. Operation A closes here (PR 0.6); Operation B stays
   open as a V3.1.x peer plan.

4. **Cross-cutting locks confirmation.** All eleven locks (Tokio runtime,
   `thiserror` + typed enums, `tokio::sync::RwLock` discipline,
   `PendingTx` lifetime, network enum + safety constants, `{account,
   address}` subaddress hierarchy, refresh handle semantics, fee
   priority, structured `tracing::*` logging, KAT testing budget, and
   the decision-log itself) stand. The PR 0.3/0.5 audit findings refine
   the fee-priority lock — wallet-side mapping of name → position — but
   do not supersede it.

5. **Un-merged upstream commits and Phase 1 Wallet API shape.**
   Substantive upstream commits the fork is missing
   (`cba7117` cypherstack response, `00bafcf` HelioseleneField::invert,
   `0d6f5e8` ConditionallySelectable bound, `1ac294e` WCG invariant fix,
   `a5cc436` WCG sparse-BTreeMap representation, `7568518` lazy
   deserialization in SA+L proof, `8ff1f90` GBP optimization) all
   modify internal cryptographic primitives in `shekyl-oxide`'s
   `crypto/*` and `shekyl-oxide/fcmp/*` subtrees. None changes a public
   type signature in a way the wallet would compose against — `PendingTx`
   is a process-local opaque value, the SA+L proof bytes are an
   already-constructed wire payload, and FCMP++ membership-proof
   construction lives behind `shekyl-tx-builder`/`shekyl-proofs` not
   directly on the wallet API. Operation B can therefore proceed in
   parallel with rewrite Phases 1–3 rather than blocking them.

**PR 0.6 vendor-bump execution (Operation A).** The audit predicted the
bump would be "trivial" with one base58-content review. Execution made it
even simpler:

- The only files that changed in vendored path globs (`crypto/**` and
  `shekyl-oxide/**`) between `87acb57` and `3933664` are
  `shekyl-oxide/wallet/base58/src/{lib,tests}.rs`. The fork's
  `shekyl-oxide/wallet/` subtree is **not** vendored in
  `rust/shekyl-oxide/` of shekyl-core (per `60-no-monero-legacy.mdc`,
  Shekyl uses native Bech32m via `shekyl-address`, not the Monero-shaped
  `wallet/{address, base58}`).
- The umbrella `shekyl-oxide/Cargo.toml` is byte-identical between
  vendored and fork tip; `182b648`'s Cargo profile changes live in the
  fork's workspace-root `Cargo.toml`, which is also not vendored.
- Workspace grep for fork-base58 references
  (`monero_base58 | shekyl-oxide.*base58 | ::base58::`) finds zero
  matches across `rust/`. The base58 hardening is strictly more
  restrictive (`checked_add` + non-canonical encoding rejection) and
  would only ever return additional `None` values to a downstream
  consumer, never different `Some(_)` payloads.

**Net result.** PR 0.6 is metadata-only — it updates
`rust/shekyl-oxide/UPSTREAM_MONERO_OXIDE_COMMIT` from
`87acb57e0c3935c8834c8a270bd3bdcbbe36bcde` to
`3933664d0851871c976f07298b862373d1c6fec0` and updates documentation. No
vendored source files change. Workspace verification per
`docs/SHEKYL_OXIDE_VENDORING.md`: `cargo build --locked -p shekyl-fcmp`
clean; `cargo test --locked --workspace` 900 passed, 0 failed, 6 ignored.

**Implication for future bumps.** The fork's `shekyl-oxide/wallet/`
subtree being non-vendored means a future bump that contains *only*
wallet-subtree changes is also metadata-only at the shekyl-core level
and can be turned around in minutes once the audit confirms which paths
actually changed.

**Cross-link.**
[`docs/completed/MONERO_OXIDE_VENDOR_STATUS.md`](completed/MONERO_OXIDE_VENDOR_STATUS.md)
§"PR 0.6 vendor-bump execution (2026-04-25)";
[`docs/CHANGELOG.md`](CHANGELOG.md) `[Unreleased]`/Changed entry for
PR 0.6;
[`.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md`](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md)
Phase 0 PR 0.6 deliverable.

---

## 2026-04-25 — `LocalLabel` / `SecretStr` typing for locally-sensitive UTF-8

**Decision.** Phase 1 (`shekyl-wallet-core` rewrite) introduces two
types in `shekyl-wallet-state` for every user-supplied UTF-8 string the
wallet *persists but never transmits* — address-book descriptions,
subaddress labels, transaction notes:

- **`LocalLabel(Zeroizing<String>)`** — owned wrapper. `Clone` and
  `Default` (the containing bookkeeping / tx-metadata blocks derive
  `Default`). **Not** `Copy`, **not** `Serialize`, **not**
  `Deserialize`. `Debug` and `Display` redact to
  `"<redacted N bytes>"` — length is leaked deliberately (it is
  always observable from the on-disk envelope's framing), bytes are
  not.
- **`SecretStr<'a>(&'a str)`** — borrowed, lifetime-tagged view
  returned by `LocalLabel::expose()`. Same redacting `Debug` /
  `Display`. Callers that genuinely need the underlying `&str` (e.g.
  to render in a TUI) call `SecretStr::as_str()` explicitly; the call
  site is the audit point.

Persistence goes through the explicit `serde_helpers::local_label`
adapter (`#[serde(with = "local_label")]`), which routes through
`LocalLabel::expose_for_disk()` — the only named, named accessor that
hands raw bytes to a serializer. Wire format is byte-identical to a
plain `String` (test
`serde_helpers::tests::local_label_postcard_wire_matches_plain_string`
pins this), so retyping a `String` field to `LocalLabel` does **not**
bump any block version.

**Rationale.** This is the type-layer realization of cross-cutting
lock 9 (logging — `tracing` with two-layer secret redaction). Locality
of UI metadata is a property the type system can enforce at compile
time rather than rely on developer discipline at every log statement.
The wallet2 lineage treated tx_notes / address-book descriptions /
subaddress labels as ordinary `String`, which meant any future
`info!(?wallet)` would leak them; the V3 wallet treats them as opaque
locally-zeroizing wrappers, and the only opt-out is a named accessor
the auditor can grep.

**Why value-typed `SecretStr<'a>` rather than the literal `&SecretStr`
shorthand the lock uses.** A DST newtype around `str` (the only way
to make `&SecretStr` work) requires a `unsafe { &*(s as *const str as
*const SecretStr) }` cast. The workspace forbids `unsafe_code` per
`#![deny(unsafe_code)]` on every crate and per the workspace's
top-level Rust policy. Both shapes deliver the same property
(callers cannot `format!("{secret}")` without redaction; callers
must explicitly call `as_str()` to inspect bytes); the value-typed
form is the safe-Rust-compatible realization.

**Why `Default` despite the construction-grep argument.** The
containing bookkeeping / tx-metadata blocks derive `Default` so the
orchestrator can build empty instances at create time without naming
every field; if `LocalLabel: !Default`, those derives break and every
field needs an explicit initializer. The doc-comment grep for "where
does an empty label appear?" routes through `LocalLabel::empty()` (an
explicit named constructor); `LocalLabel::default()` is a transparent
synonym.

**What this does NOT cover.** The retype of bookkeeping_block fields
(`SubaddressLabels::primary`, `SubaddressLabels::per_index`,
`AddressBookEntry::description`) and tx_meta_block fields
(`TxMetaBlock::tx_notes`) lands in subsequent commits. This entry pins
the type's shape so those retypes are mechanical. `TxMetaBlock::attributes`
(JSON-shaped UI prefs, e.g. `"display.theme" = "dark"`) is **not**
locally sensitive and stays `String` keyed → `String` valued.

**Cross-references.** Cross-cutting lock 9 (this file, "Wallet stack:
cross-cutting locks (Phase 0 review-gate decisions)" §9);
[plan §"Phase 1 deliverables"](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md);
new module `rust/shekyl-wallet-state/src/local_label.rs`; new adapter
`rust/shekyl-wallet-state/src/serde_helpers.rs::local_label`.

---

## 2026-04-25 — Per-domain `Wallet` error enums + sealed `WalletSignerKind`

**Decision.** Phase 1 lands the type-layer foundations of the
`shekyl-wallet-core::wallet` orchestrator without yet introducing the
`Wallet` struct. Three pieces ship in this commit:

1. **Per-domain error enums** in
   `rust/shekyl-wallet-core/src/wallet/error.rs`: `OpenError`,
   `RefreshError`, `SendError`, `PendingTxError`, `KeyError`,
   `IoError`, `TxError`. Each is closed (no `Other(String)` catch-all).
   The plan-locked variants are pinned by name:
   `OpenError::NetworkMismatch`,
   `OpenError::CapabilityMismatch`,
   `OpenError::OutstandingPendingTx`,
   `RefreshError::ConcurrentMutation`,
   `RefreshError::AlreadyRunning`,
   `RefreshError::Cancelled`,
   `PendingTxError::TooOld`,
   `PendingTxError::ChainStateChanged`,
   `PendingTxError::UnknownHandle`,
   `TxError::DaemonFeeUnreasonable`.
   `IoError` is intentionally distinct from `std::io::Error` because the
   wallet's IO surface includes daemon RPC, scanner, and ledger
   serialization — not just filesystem syscalls.
2. **`Network` re-export** from `shekyl_address::Network`. The plan's
   fourth variant (`Fakechain`) is **not** added in this commit; it
   requires a workspace-wide change (HRP tables, `NetworkSafetyConstants`,
   `DerivationNetwork`, wallet-file region-1 byte parse) that lands in a
   separate scoped commit on the same Phase 1 branch.
3. **`Capability` re-export** from `shekyl_wallet_file::Capability`.
   The plan refers to this concept as "`CapabilityMode`"; the canonical
   spelling already established in the wallet-file crate is the shorter
   `Capability`. One canonical name across the workspace, not an alias.
4. **Sealed `WalletSignerKind` trait** with `SoloSigner` ZST as the
   only implementer. V3.1 multisig will add `MultisigSigner<N, K>`
   behind the existing `multisig` Cargo feature.

**Rationale.** Cross-cutting lock 2 binds the per-domain error shape;
this commit is the type-system realization. Defining the variants now,
without method bodies, lets reviewers see the failure surface a
`Wallet` consumer will face before the lifecycle methods land. Closed
enums (no `Other(String)`) make the JSON-RPC error-code allocation in
`shekyl-wallet-rpc` a finite mapping rather than an open-ended one.

**`#[from]` deferred per-call-site.** This commit does not wire
`#[from]` impls for `shekyl_wallet_file::WalletFileError`,
`shekyl_crypto_pq::CryptoError`,
`shekyl_wallet_state::WalletLedgerError`, or
`shekyl_wallet_prefs::PrefsError`. Each `#[from]` lands alongside the
lifecycle / refresh / send commit whose `?` operator needs the
conversion, so an `#[from]` impl never exists without a caller. The
wallet-core crate's transitive dependency on
`shekyl-wallet-state` / `-prefs` / `-crypto-pq` is added when that
commit lands (this commit only adds `shekyl-address` and
`shekyl-wallet-file` for the re-exports above).

**Why a sealed trait, not an enum, for the signer dispatch.** An enum
forces every method that depends on signer kind to `match` at runtime,
producing unreachable arms in V3.0 (where only `SoloSigner` exists)
and reintroducing the runtime-mode-flag pattern the rewrite explicitly
rejects. A trait with associated items lets each kind name its own
associated types (e.g., the eventual `SignaturePayload`,
`SigningCeremony`) and lets the type system statically prove that solo
and multisig code paths never share a runtime branch. Sealing the
trait preserves the audit guarantee that no third signer kind appears
without a Decision Log entry.

**Cross-references.** Cross-cutting locks 2, 4, 5, 6, 7, 8 (this file,
"Wallet stack: cross-cutting locks (Phase 0 review-gate decisions)");
[plan §"Phase 1 deliverables"](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md);
new module `rust/shekyl-wallet-core/src/wallet/`.

---

## 2026-04-25 — `Wallet<S>` struct shape and accessor surface

**Decision.** The Phase 1 follow-up commit lands the `Wallet<S:
WalletSignerKind>` struct itself with its full dependency graph,
read-only accessor surface, and a thin `DaemonClient` wrapper around
`shekyl_simple_request_rpc::SimpleRequestRpc`. Six concrete sub-decisions
ship together, each binding for downstream code:

1. **Field set fixed at eight members.** `file: WalletFile`, `keys:
   AllKeysBlob`, `ledger: WalletLedger`, `prefs: WalletPrefs`, `daemon:
   DaemonClient`, `network: Network`, `capability: Capability`, plus
   `_signer: PhantomData<S>` for compile-time signer dispatch. No
   "miscellaneous state" bag, no `runtime_state: RuntimeWalletState`
   (the `RuntimeWalletState` audit decision lands in its own commit and
   currently leans toward folding into `WalletLedger`).
2. **`network` and `capability` are cached on the struct, not delegated
   to `WalletFile`.** The plan explicitly lists both as fields. The
   correctness argument is that `WalletFile`'s region 1 is write-once
   after `create` (only `change_password` rewraps the file_kek without
   touching the AAD bytes), so the cache cannot drift. The
   accessor-speed argument is that a `Wallet::network()` call on an
   `Arc<RwLock<Wallet>>` should not have to traverse the file handle's
   accessor chain.
3. **`Wallet<S>` does not implement `Drop`.** The two secret-bearing
   composed types — `AllKeysBlob` and `WalletFile` — each ship their
   own `Drop` that wipes the relevant material (Ed25519 / view scalars,
   ML-KEM-DK, `file_kek`, advisory lock release). A wrapper `Drop` here
   would risk shadowing the inner ones at compile time without changing
   behavior at run time, and adds an audit point with no security
   value. Composing types that already wipe correctly is sound; this
   commit relies on that contract being upheld by the inner types
   (which it is, per their own audit-log entries).
4. **`Wallet::keys()` is `pub(crate)`, not `pub`.** Phase 2 sign /
   proof code paths inside `shekyl-wallet-core` go through this
   accessor; the returned `&AllKeysBlob` reference must not escape the
   crate. Phase 2 will add dedicated method-level surfaces
   (`sign_transfer`, `tx_proof`, `reserve_proof`) that take borrowed
   inputs and return finished artifacts, so external call sites
   (`shekyl-cli`, `shekyl-wallet-rpc`) never need to borrow the keys
   directly. Allowing `pub` access would re-introduce the
   wallet2-shaped pattern of "give me the keys and I'll do the math
   myself" that the rewrite explicitly rejects.
5. **`DaemonClient` is a thin `pub struct` wrapper, not a `pub use`
   re-export.** Three independently sufficient reasons:
   (a) insulates `Wallet`'s public API from the transport choice — the
   `Wallet::daemon()` accessor returns a stable type, so a future
   transport swap (UDS, gRPC, in-process test fake) does not change
   the wallet-level signature; (b) gives Phase 2a a single audited
   site for the `get_info` network-mismatch check, the
   `get_fee_estimates` fee-priority resolution, and the daemon-bound
   tracing spans — adding these to a `pub use` re-export is impossible;
   (c) keeps the cross-cutting lock 1 contract (caller-provided
   multi-threaded `tokio` runtime) localized to one wrapper rather
   than radiating through the wallet API.
6. **`shekyl-crypto-pq` becomes a non-optional dependency of
   `shekyl-wallet-core`.** Previously the dep was gated behind the
   `multisig` feature flag (which still exists for the FROST scaffold);
   with `keys: AllKeysBlob` now on the struct, the dep is required
   regardless of feature. The `multisig` feature retains its remaining
   gates (`shekyl-fcmp/multisig`, `modular-frost`, `chacha20poly1305`,
   `hkdf`, `sha2`, `serde`, `serde_json`, `zeroize`, `hex`).

**Rationale.** This commit operationalizes the cross-cutting locks
that bind on the *type shape* of the orchestrator (lock 1 caller-async,
lock 3 `&self` / `&mut self` discipline, lock 4 `PendingTx` lifetime
through ledger-resident reservations) without yet committing to the
behavioral shape of the lifecycle methods (`create`, `open_full`,
`open_view_only`, `open_hardware_offload`, `change_password`, `close`).
Reviewers see the failure-surface (per-domain error enums, previous
commit) and the success-shape (this commit, struct fields and
accessors) before the methods land that connect the two.

**Reservation tracker: runtime-only on `Wallet`, never persisted.**
The `pending_tx` follow-up commit (2026-04-26) refines cross-cutting
lock 4 from "ledger-resident reservations" to "`Wallet`-resident
runtime-only reservations." The reasoning: `PendingTx` is already
process-local (this entry's section "PendingTx lifecycle" above), and
`Wallet::close` errors with [`OpenError::OutstandingPendingTx`] when
any reservation is in flight. The only path that would persist a
reservation across a wallet-close boundary is a process crash between
`build_pending_tx` and `submit_pending_tx`/`discard_pending_tx` — and
the correct behavior on that path is "the reservation is gone, the
outputs are spendable again, the user re-runs build" because the tx
never broadcast. Persisting reservations would force a reconciliation
path on next open with no in-memory `PendingTx` handle to surface them
through, leaking handles whose state machine has no caller.

The reservation tracker therefore lives on `Wallet<S>` as a runtime-
only `BTreeMap<ReservationId, Reservation>` field alongside
`indexes: LedgerIndexes` (which is also runtime-only and rebuilt at
open). `BOOKKEEPING_BLOCK_VERSION` does **not** bump for this commit;
the bookkeeping block stays scoped to subaddress registry, labels,
and address book.

**What this entry's earlier paragraph said and why it's wrong.** The
original wording was "the in-flight transaction reservation ledger
lives in `WalletLedger`'s bookkeeping block, not on `Wallet`." That
was inherited from cross-cutting lock 4's draft phrasing, which
predated the decision to make `Wallet::close` error on outstanding
pending. Once close errors, the persistence rationale evaporates; the
present paragraph supersedes it.

**What is still locked.** Cross-cutting lock 4's behavioral shape is
unchanged: build reserves, discard releases, submit consumes, close
errors with outstanding. Only the storage location moved from
"persisted bookkeeping block" to "runtime field on `Wallet`." Cross-
cutting lock 7 (cancel-on-drop refresh handle returned by `refresh`,
not stored on `Wallet`) is unaffected.

**Why `PhantomData<S>` and not a trait-object signer.** The compile-
time dispatch promised by `Wallet<S: WalletSignerKind>` requires that
`S` appear in the type and method signatures, but the actual signer
*state* (for `SoloSigner`, the spend secret) is already on `keys:
AllKeysBlob`. A `PhantomData<S>` field carries the type parameter
without storing duplicate signer-kind state. V3.1's `MultisigSigner<N,
K>` will add a sibling field (`multisig_state: MultisigContext<N, K>`)
gated on the `multisig` Cargo feature; existing `SoloSigner` call sites
will not need source changes.

**Cross-references.** Cross-cutting locks 1, 3, 4 (this file, "Wallet
stack: cross-cutting locks");
[plan §"Phase 1 — Wallet domain model" → "What's a `Wallet`?"](../.cursor/plans/shekyl_v3_wallet_rust_rewrite_3ecef1fb.plan.md);
prior entry "Per-domain `Wallet` error enums + sealed
`WalletSignerKind`" (immediately above) for the type-layer foundations
this builds on.

---

## 2026-04-25 — `RuntimeWalletState` audit: full fold, derived indexes rebuilt at open

**Decision.** `RuntimeWalletState` (`rust/shekyl-wallet-state/src/runtime_state.rs`)
ceases to exist as a named type. The fields it carries beyond the
persisted `WalletLedger` split into two groups:

*Already covered by the on-disk bundle* (no change needed; just stop
duplicating them):
- `transfers: Vec<TransferDetails>` → `WalletLedger.ledger.transfers`
- `synced_height: u64` → `WalletLedger.ledger.tip.synced_height`
- `blockchain: Vec<(u64, [u8; 32])>` → `WalletLedger.ledger.reorg_blocks.blocks`

*Runtime-only state derived from chain replay* (the new
`LedgerIndexes` home):
- `key_images: HashMap<[u8; 32], usize>` — lookup index from
  key-image bytes to `LedgerBlock.transfers` index.
- `pub_keys: HashMap<[u8; 32], usize>` — lookup index from output
  public-key bytes to `LedgerBlock.transfers` index.
- `staker_pool: StakerPoolState` — aggregated stake-tier accrual
  state. `LEDGER_BLOCK_VERSION = 1` deliberately omits its
  persistence per the staking design notes; it is rebuilt by
  scanner replay just like the lookup indexes.

The two-group split matters because the unifying principle for
`LedgerIndexes` is **"computed at scan time, not persisted, rebuilt
on every open"** — the lookup indexes happen to be hash maps and
`staker_pool` happens to be aggregated state, but both are
reconstructible from `LedgerBlock` plus daemon block replay. A
field that needs persistence is a `LedgerBlock` change (and bumps
`LEDGER_BLOCK_VERSION`), not a `LedgerIndexes` change.

The fold:

1. Promote the runtime-only group into a new `pub struct LedgerIndexes`
   that **lives on `Wallet`**, not on `WalletLedger`. The struct is
   not `Serialize` / `Deserialize`. It is rebuilt from
   `WalletLedger.ledger.transfers` (plus daemon replay for
   `staker_pool` accruals) at `Wallet::open*` time, and maintained
   in lock-step with mutations through a single mutation-helper
   surface that wraps every ledger write.
2. The block-processing methods (`ingest_block`, `mark_spent`,
   `unmark_spent`, `detect_spends`, `set_key_image`, `handle_reorg`,
   `insert_accrual`, `freeze_by_key_image`, `thaw_by_key_image`)
   move from `RuntimeWalletState` to `LedgerIndexes`, taking
   `&mut self, ledger: &mut LedgerBlock, …` so a single call updates
   both ledger state and indexes atomically. Methods that don't
   touch indexes (`freeze`, `thaw`, `set_staking_info`,
   `update_claim_watermark`) move to inherent methods on
   `LedgerBlock` and don't borrow `LedgerIndexes` at all.
3. Read-only query methods (`unspent_transfers`, `staked_outputs`,
   `matured_staked_outputs`, `locked_staked_outputs`,
   `claimable_outputs`, `unstakeable_outputs`, `spendable_outputs`,
   `block_hash_at`, `height`, `transfer_count`) move to inherent
   methods on `LedgerBlock`. The single read-only query that needs
   indexes (`staker_pool`) is an accessor on `LedgerIndexes`.
4. The `pub use crate::runtime_state::RuntimeWalletState as WalletState`
   transitional alias and the `wallet_state` re-export shim in
   `shekyl-scanner` are deleted; nothing outside the workspace
   depends on the old name.
5. `runtime_state.rs` is deleted as a module; its inherent-test
   coverage is absorbed into `ledger_indexes::tests`.

**Rationale.** Two principles converge on this shape:

- **Indexes are derivable from authoritative state, so derived state
  shouldn't be persisted.** Putting `key_images` / `pub_keys` into
  `LedgerBlock` would require a schema bump every time the index
  type changed (e.g., switching `HashMap` to `IntMap`, adding a
  secondary index from `block_height` to `transfer_idx`). Rebuilding
  at open keeps the indexes a private implementation detail of
  `Wallet` rather than part of the on-disk contract that
  `BOOKKEEPING_BLOCK_VERSION` has to defend.
- **`Wallet`'s `&self` / `&mut self` discipline (cross-cutting lock
  3) is harder to honor when the ledger and its indexes are
  separable.** With a `RuntimeWalletState` value that wraps both,
  callers have to choose whether `process_block` takes
  `&mut RuntimeWalletState` or two `&mut` parameters; the former
  hides the fact that the ledger is mutating, and the latter
  splatters the borrow across signatures. Folding both into a single
  `Wallet`-owned representation pushes the locking decision to one
  site — `Wallet`'s outer `&mut self` — and the mutation helpers
  become free of locking concerns.

**Rejected alternatives.**

- "Promote the indexes into `LedgerBlock` so they round-trip through
  serialization." Makes deserialization quadratic in the number of
  enotes (every load reads the ledger then reads the indexes built
  from it, forcing the deserializer to either re-derive and verify
  the persisted indexes match — quadratic — or trust the on-disk
  bytes blindly — corruption surface). Open-time rebuild is linear,
  cache-friendly, and verifies the ledger is internally consistent
  as a side effect.
- "Keep `RuntimeWalletState` as a separate value owned by `Wallet`,
  passed `&mut` into block-processing methods." Leaks the
  index-rebuilding contract into `Wallet`'s public surface (callers
  would see the type in error messages, in `Debug`-printed
  `Wallet` output, in stack traces). A `pub(crate)` struct that
  never escapes the crate is the right scope.
- "Put both `WalletLedger` and the runtime indexes inside a single
  `pub struct WalletState` that `Wallet` owns." Re-introduces the
  exact shape we're folding away, just renamed. The fold's value is
  in the elimination of the wrapper, not in its renaming.

**Consequence.**

- `shekyl-wallet-state` no longer exposes a "current state of the
  wallet" type — it exposes the on-disk `WalletLedger` plus its
  block / sub-block types. `Wallet` (in `shekyl-wallet-core`) is the
  only owner of the runtime indexes that wrap the ledger.
- `runtime_state::tests::*` and any external doctests that named
  `RuntimeWalletState` are migrated to `wallet/` and renamed before
  this entry's commit lands; the rename is a hard break, not a
  deprecation, because there are no users.
- The `WalletLedger`'s schema is unchanged by this fold —
  `BOOKKEEPING_BLOCK_VERSION` does not bump. Schema fixtures stay
  byte-identical.
- The `network` field on `RuntimeWalletState` (currently used by
  `runtime_state::filter`) moves to `Wallet`'s already-cached
  `network: Network` accessor (Decision Log entry "Wallet<S> struct
  shape and accessor surface" sub-decision 2). Filter helpers that
  needed `network` re-fetch it from `&Wallet` instead of from a
  ledger-attached field.

**Reference.** Cross-cutting locks 3 (writer-preferred `&mut self`
mutation discipline) and 4 (`Wallet`-resident runtime-only
reservations; see the "Reservation tracker" sub-section of the
"Wallet<S> struct shape and accessor surface" entry above for the
2026-04-26 narrowing of lock 4 from "ledger-resident" to
"runtime-only");`Wallet<S>` struct entry sub-decision 1 (no
`runtime_state` field on `Wallet`); todo `runtime_state_audit` in the
Phase 1 task list.

---

## 2026-04-25 — `tx_keys` storage: persist in `TxMetaBlock`, never re-derived

**Decision.** Per-transaction secret keys (the spend-randomness
scalar `r` and any per-output additional keys) are persisted by the
wallet, keyed by transaction hash, in
`TxMetaBlock::tx_keys: BTreeMap<[u8; 32], TxSecretKeys>` where
`TxSecretKeys { primary: TxSecretKey, additional: Vec<TxSecretKey> }`.
The schema is already shipped (`tx_meta_block.rs::TxMetaBlock` line
174 at the time of this entry); this Decision Log entry locks the
shape and the rule that no `Wallet` operation re-derives `tx_keys`
from any other state.

**Rationale.** Three independent properties argue for persistence:

1. **`tx_proof` and `reserve_proof` regeneration require the
   per-tx randomness.** A user proving "I sent this transaction" or
   "I control these enotes" against a recipient or auditor weeks
   later must reconstruct the same Schnorr-style proof the original
   transaction emitted. The proof binds to the per-tx secret, which
   was generated at build time and committed into the transaction
   bytes only as a public commitment. Without the secret, the proof
   cannot be re-emitted; without re-emitting, the user cannot prove
   anything about the transaction post-hoc.
2. **The secret cannot be re-derived from ledger state.** Unlike
   `key_images` or output `pub_keys`, the per-tx randomness is
   sampled at build time from the OS RNG; there is no
   wallet-key-plus-tx-input relation that recovers it. Persistence
   is the only mechanism.
3. **The size cost is negligible.** Each `TxSecretKey` is 32 bytes;
   `TxSecretKeys` adds a `Vec` length plus per-output entries (one
   per non-change output, capped by transaction-size limits at a
   few hundred outputs in pathological cases). Even a heavy power
   user with thousands of sent transactions accrues a few megabytes
   of `tx_keys` storage over a wallet's lifetime — orders of
   magnitude less than the `transfers` table itself.

**Rejected alternatives.**

- "Don't persist; require the user to re-key the transaction from
  recipient-supplied data when they need a proof." Recipient
  cooperation is exactly what `tx_proof` exists to remove — the
  proof is the wallet's unilateral attestation. Re-keying defeats
  the feature.
- "Persist only the primary key, derive `additional` from the
  recipient address list." `additional` keys are emitted on a
  per-output basis with values that depend on per-output randomness;
  there is no closed-form derivation from the recipient list alone.
  The `additional: Vec<TxSecretKey>` shape is load-bearing.
- "Encrypt the `tx_keys` map with a key separate from the file_kek
  so a memory dump of the open wallet doesn't expose them." The
  whole `WalletLedger` is encrypted at rest under the file_kek
  already; in-memory exposure of `tx_keys` while the wallet is open
  is the same threat surface as in-memory exposure of every other
  ledger field. A second layer adds complexity without changing the
  threat model.

**Consequence.**

- `Wallet::tx_proof(txid, ...)` and `Wallet::reserve_proof(...)`
  (Phase 2 deliverables) read `tx_keys` from the in-memory ledger
  by `txid` lookup; missing-entry is a typed
  `ProofError::TxKeyNotPersisted { txid }` rather than a re-derive
  attempt.
- The `Wallet::send` / `submit_pending_tx` path writes `tx_keys`
  into `TxMetaBlock` at submit time, before returning the
  `TxHash` to the caller. A submit that fails before write is a
  visible failure (the tx is not in the wallet's record), not a
  silent loss.
- The `BookkeepingBlock` / `TxMetaBlock` separation already in
  schema means `tx_keys` does not bloat the hot bookkeeping read
  path — only operations that explicitly touch tx-meta state
  (proof emission, note display) deserialize this block.
- `tx_keys` are `LocalLabel`-class secret-bearing values for
  `Debug` purposes (32-byte scalar bytes, not free-form UTF-8) but
  use the existing `TxSecretKey` type's redacting `Debug` impl
  (already in place at the time of this entry). This entry does
  not mandate further redaction work.

**Reference.** `rust/shekyl-wallet-state/src/tx_meta_block.rs`
(`TxMetaBlock::tx_keys` field, `TxSecretKeys` definition);
`rust/shekyl-wallet-state/src/invariants.rs` (`tx_keys` invariants);
Phase 2 deliverables for `tx_proof` / `reserve_proof` will close
this entry by realization.

---

## 2026-04-25 — Daemon-side `tracing` install: `shekyl_log_install_tracing_forwarder` under `shekyl-logging::ffi`

**Decision.** The Phase 1 logging deliverable closes the V3.2
follow-up *"`shekyl-daemon-rpc` staticlib: `tracing::*` calls
silently dropped"* (`docs/FOLLOWUPS.md`) by absorption, with the
following concrete shape:

- A new C-ABI export ships under `shekyl-logging::ffi`, **not**
  under `shekyl-daemon-rpc::ffi` and **not** as a fresh
  `shekyl_daemon_rpc_*` symbol. Name and signature:

  ```rust
  /// Install a `tracing::Subscriber` that forwards every event
  /// emitted from Rust staticlibs (currently `shekyl-daemon-rpc`,
  /// future Rust crates linked into C/C++ binaries) into the
  /// `shekyl-logging` subscriber configured by the most recent
  /// `shekyl_log_init_*` call. Idempotent: a second call after a
  /// successful first returns `SHEKYL_LOG_ERR_ALREADY_INSTALLED`.
  ///
  /// # Returns
  /// - `0` on first successful install.
  /// - non-zero `shekyl-logging` error code otherwise (see
  ///   `shekyl_log.h` for the table).
  ///
  /// # Safety
  /// Must be called after `shekyl_log_init_stderr` /
  /// `shekyl_log_init_file` has succeeded; calling before yields
  /// `SHEKYL_LOG_ERR_NOT_INITIALIZED`.
  #[no_mangle]
  pub unsafe extern "C" fn shekyl_log_install_tracing_forwarder() -> i32;
  ```

- The C++ daemon entry point (`src/daemon/main.cpp` /
  `src/shekyld_main.cpp` — exact site is implementation, not
  decision) calls this after `mlog_configure` and after
  `shekyl_log_init_*` has run. The C++ binary owns the call
  ordering; the Rust side is purely the forwarder install.
- `shekyl-daemon-rpc` keeps its existing `tracing::debug!` /
  `tracing::error!` / `tracing::span!` call sites — no
  rewrite to `shekyl_log_emit`. The forwarder makes them route
  through `shekyl-logging` automatically.

**Rationale.** Five constraints land this shape:

1. **The export lives in `shekyl-logging` because the
   subscriber it installs forwards into `shekyl-logging`.** The
   logging bridge is the right home for the symbol that bridges.
   A `shekyl_daemon_rpc_*` name in the same C namespace as
   `shekyl_log_*` is a smell — both prefixes claim to own
   logging, when only one does.
2. **The `shekyl_log_*` prefix matches the existing init pattern.**
   `shekyl_log_init_stderr` / `shekyl_log_init_file` /
   `shekyl_log_shutdown` / `shekyl_log_set_level` /
   `shekyl_log_emit` already form the surface; this is one more
   verb in the same family.
3. **The daemon-rpc crate is not the only consumer.** Future
   Rust crates linked as C-callable staticlibs into C/C++ binaries
   (e.g., a Rust scanner staticlib for the C++ wallet1 archive
   tooling that is being deleted in Phase 5 and may be re-introduced
   in C++-on-the-cli mode for V3.2) will need the same
   forwarder. A daemon-rpc-named symbol fits one consumer; a
   logging-named symbol fits all of them.
4. **Tracing-call rewrite is more invasive than subscriber
   install.** Rewriting `tracing::debug!(?response, "rpc");` into
   `shekyl_log_emit(level, target, format!(...).as_ptr(), ...)`
   is per-call-site work, loses structured-field metadata, and
   violates the cross-cutting lock that names `tracing` (not
   `shekyl_log_emit`) as the substrate inside Rust crates. The
   forwarder install is one C-callable function and zero call-site
   changes.
5. **Idempotence is required for daemon hot-reload.** `shekyld`
   may re-run `mlog_configure` on `SIGHUP`-style signal handling;
   the forwarder must not double-install (which would either panic
   on the global subscriber slot or silently leave the previous
   forwarder in place). A typed `ALREADY_INSTALLED` return lets
   the C++ side decide whether to treat that as success or as a
   reconfigure error.

**Rejected alternatives.**

- **Drop `shekyl-daemon-rpc`'s `tracing::*` calls entirely.**
  FOLLOWUPS Option 2 from the original V3.2 entry. Rejected per
  rationale #4 above: per-call-site rewrite, loss of structured
  fields, violation of the cross-cutting `tracing`-substrate lock.
- **Ship the export as `shekyl_daemon_rpc_init_logging` under
  `shekyl-daemon-rpc::ffi`.** FOLLOWUPS Option 1 (literal). Naming
  ties the symbol to one consumer; locality (the install lives
  next to the daemon-rpc crate) is offset by the symbol-namespace
  clash with `shekyl_log_*`.
- **Wire `tracing-subscriber::set_global_default` from inside
  the daemon-rpc staticlib's `lib.rs` constructor.** Constructors
  in static-lib Rust code don't reliably run before the C++
  binary's `main`; some platforms order them, some don't. Explicit
  C-callable install eliminates the ordering question.

**Consequence.**

- The FOLLOWUPS V3.2 entry *"`shekyl-daemon-rpc` staticlib:
  `tracing::*` calls silently dropped"* closes by absorption
  when this commit lands, the same way that earlier entries
  closed by absorption into Phase 1 (line 391 of
  `docs/FOLLOWUPS.md`'s status table marks it absorbed already;
  the substantive close is in this Decision Log entry).
- The `shekyl-logging` crate gains a new error code
  `SHEKYL_LOG_ERR_ALREADY_INSTALLED` (or analogous; final naming
  is implementation-trivial) and a new error code
  `SHEKYL_LOG_ERR_NOT_INITIALIZED`. Both land in
  `rust/shekyl-logging/src/ffi.rs`'s error-code table alongside
  the existing entries.
- The `shekyld` C++ build gains one new call site post-
  `mlog_configure`. No other C++ change is required.
- Rust binaries (`shekyl-cli`, `shekyl-wallet-rpc`, `shekyld-rust`
  if it ever exists) **do not** call this export — they call
  `shekyl-logging`'s native Rust subscriber-install API, which
  already configures the `tracing` global default. The export is
  exclusively for C/C++ binaries linking Rust staticlibs.

**Reference.** `docs/FOLLOWUPS.md` *"`shekyl-daemon-rpc` staticlib"*
entry (V3.2 → Phase 1 absorbed); `rust/shekyl-logging/src/ffi.rs`
(home for the new export); `rust/shekyl-daemon-rpc/src/`'s existing
`tracing::*` call sites (zero changes required); cross-cutting
lock 9 (logging substrate is `tracing`).

---

## 2026-04-25 — Phase 5 pre-emption rule + first application (`wallet_ledger_ffi.rs`)

**Decision.** Individual items from the Phase 5 deletion inventory may
be deleted before Phase 5 lands when their callers are conclusively
gone. The first application: `rust/shekyl-ffi/src/wallet_ledger_ffi.rs`
and the corresponding `shekyl_ffi.h` typed-per-block ledger section
were deleted on 2026-04-25 during the Phase 1 `primitives` task,
immediately after the `SubaddressIndex` flatten commit confirmed zero
`.cpp` / `.cc` / `.hpp` callers of any export from that file. The
deletion commit's message body carries the grep evidence; the Phase 5
commit's deletion inventory drops the now-deleted file from its
enumeration (`docs/FOLLOWUPS.md` — *wallet2.cpp absorption* entry,
sub-bullet *"Phase 5 inventory pre-emptions"*).

**The rule.** Pre-empting an individual Phase 5 deletion item is
acceptable when *all three* hold:

1. **Zero current callers.** `git grep` against `*.cpp`, `*.cc`,
   `*.h`, `*.hpp` returns no consumers outside the file itself
   (the Rust file's own definitions and its `shekyl_ffi.h` mirror
   prototypes do not count as callers).
2. **Evidence in the commit message body.** The exact grep commands
   and their (empty or self-only) output appear in the commit message
   body of the pre-empting commit. "I checked, it's empty" is not
   enough — reviewers must be able to reproduce the check from the
   durable git record, not from a PR description that disappears
   once the PR is merged.
3. **Atomic FOLLOWUPS / Phase-5-inventory update in the same
   commit.** The Phase 5 deletion list in `docs/FOLLOWUPS.md` (and
   any other inventory document) drops the pre-empted item, with a
   pointer back to the pre-empting commit. Without this step, Phase
   5 lands and someone tries to delete a file that no longer exists,
   then has to reconstruct what happened from git archaeology.

**Pre-empting items with surviving callers is not acceptable**, even
when the deletion looks easy. The Phase 5 mass-deletion exists
precisely so the audit surface for individual surfaces stays
predictable; an early deletion that orphans a caller dilutes the
audit by spreading the failure mode across multiple commits.

**Rationale.** Two pressures argue for pre-emption when the grep is
conclusive:

- The deleted surface is part of the `shekyl_wallet_*` C-ABI
  inventory the prior decision-log entry
  ("Phase 5 deletion scope: includes Rust FFI surfaces consumed
  only by C++") already binds for deletion. Preserving it for an
  unbounded period purely for inventory-symmetry trades real
  maintenance overhead (lint debt, dependency churn, doc references
  to deleted concepts) for a procedural neatness that does not
  affect correctness.
- The "while we're here is the enemy" rule (`15-deletion-and-debt.mdc`)
  is honored by *splitting* the pre-emption into its own commit, not
  by deferring the deletion. The first commit ships the in-scope
  feature work (rename / migration / type change) without the
  deletion; the immediate follow-up commit ships the deletion alone,
  one concern per commit, each bisectable.

**Rejected alternatives.**

- "Always wait for Phase 5." Carries dead surface forward for the
  entire rewrite window; produces a Phase 5 commit whose deletion
  inventory padding makes review slower, not faster.
- "Delete the dead surface in the same commit as the in-scope feature
  change." Conflates concerns; reviewer cannot bisect a regression
  in one half without unwinding the other. The two-commit shape
  preserves bisectability without preserving dead code.

**Consequence.** The Phase 5 commit's PR description names the
pre-empted items explicitly so the cumulative deletion ledger across
the rewrite is reconstructable from `git log` alone. A reviewer six
months from now should be able to type
`git log --grep="Phase 5 pre-emption"` and recover the full set of
deletions that landed early.

**Reference.** Commit message body of the deletion commit
immediately following the `SubaddressIndex` flatten commit
(2026-04-25) for the grep evidence; `docs/CHANGELOG.md`
`[Unreleased]` *Removed* entry for the human-readable summary.

---

## 2026-04-26 — `Wallet<S>` lifecycle: capability scoping for V3.0

**Decision.** The `shekyl-wallet-core` `Wallet<S>` lifecycle entry
points (`Wallet::create`, `Wallet::open_full`, `Wallet::open_view_only`,
`Wallet::open_hardware_offload`, `Wallet::change_password`,
`Wallet::close`) ship in V3.0 with full bodies for the FULL capability
path (`create` / `open_full` / `change_password` / `close`) and as
**signature-only stubs** for the ViewOnly and HardwareOffload paths
(`open_view_only` / `open_hardware_offload`). The stubs return a
single dedicated error variant
`OpenError::CapabilityNotYetImplemented { capability }`.

**Rationale.** The lifecycle commit's external dependencies are
asymmetric:

- `Wallet::open_full` composes `WalletFile::open`,
  `WalletFile::extract_rederivation_inputs`, the existing
  `shekyl-crypto-pq::account::rederive_account` (which produces a
  full `AllKeysBlob` with `spend_sk`, `view_sk`, `ml_kem_dk`, and
  every public-key field), `WalletFile::load_prefs`, and
  `LedgerIndexes::rebuild_from_ledger`. Every dependency is locked
  and on-disk-tested.
- `Wallet::open_view_only` and `Wallet::open_hardware_offload`
  additionally require `shekyl-crypto-pq` `AllKeysBlob` constructors
  that omit `spend_sk` / `ml_kem_dk` (view-only) or retain a device
  descriptor (hardware-offload). Those constructors are not yet
  written. Implementing them inside the lifecycle commit would fold
  three crates' worth of new API surface into a single PR.

The signature-only-stub shape keeps the lifecycle commit reviewable
in one bisectable diff while locking the public API for view-only
and hardware-offload paths. Call-site code (CLI, RPC, GUI) compiles
against the V3.0 surface and gets real bodies in a V3.0 follow-up
commit without any signature change.

**Stub error variant.** `OpenError::CapabilityNotYetImplemented` is
explicitly transient. It carries a deletion-target prose comment in
`rust/shekyl-wallet-core/src/wallet/error.rs`
naming `docs/FOLLOWUPS.md` *V3.0 → "View/HW lifecycle bodies in
`shekyl-wallet-core`"* as the deletion gate. When the constructors
land and the stub bodies are filled in, the variant is removed in
the same commit. Per `15-deletion-and-debt.mdc` ("Default: delete"),
the variant has no permanent home.

**Rejected alternatives.**

- *Defer all view-only and hardware-offload signatures to a later
  commit.* Forces every lifecycle caller (CLI / RPC / GUI / docs) to
  re-route once the signatures land. The cost of locking three
  signatures now is nil; the cost of re-routing every caller later
  is real.
- *Inline the missing `AllKeysBlob` constructors into the lifecycle
  commit.* Triples the diff size, mixes
  `shekyl-crypto-pq` and `shekyl-wallet-core` review concerns, and
  is the kind of commit that gets reviewed by nobody once it crosses
  ~800 lines.
- *Return `unimplemented!()` from the stubs.* Crashes the process
  rather than returning a typed error; downstream code cannot match
  on it. The variant is small, typed, and has an explicit deletion
  gate; an `unimplemented!()` panic is a regression in error
  posture.

**Reference.** Lifecycle commit (this commit) and the corresponding
plan `.cursor/plans/scope_211d438b.plan.md`.

---

## 2026-04-26 — `Wallet::open_full`: lost-state surfacing via typed `OpenedWallet` sum

**Decision.** `Wallet::open_full` returns `OpenedWallet<SoloSigner>`
rather than `Wallet<SoloSigner>`. The enum has two variants:

```rust
pub enum OpenedWallet<S: WalletSignerKind> {
    Loaded(Wallet<S>),
    Restored { wallet: Wallet<S>, from_height: u64 },
}
```

`Loaded` indicates the persisted ledger file was present and decoded
cleanly. `Restored { wallet, from_height }` indicates the keys file
was intact but the ledger file was missing or unreadable; the wallet
was reconstructed against an empty ledger anchored at
`from_height = restore_height_hint` (widened to `u64`), and the
caller must drive a refresh to restore state and `save_state` the
rebuilt ledger.

**Rationale.** The "lost-state" path is a real failure mode that
needs to be surfaced explicitly to the UI: a user whose
`<base>.wallet` file has been corrupted, deleted, or is on a
filesystem that lost the file across a crash needs to see "your
wallet state was rebuilt; resync from height N" rather than silently
opening a wallet whose balance reads zero. A flat
`Result<Wallet<S>, OpenError>` cannot carry the recovery signal:
either every successful return looks identical (silent rebuild,
worst case) or the recovery hint becomes a side channel (logged-only
warning, fragile).

A typed sum forces the caller to handle the recovery case at the
type level. The variant names carry meaning at the call site that
`(wallet, Option<u64>)` does not: "loaded" and "restored" are the
two product states, and the call site code reads as the operator
documentation.

**Rejected alternatives.**

- *`Result<(Wallet<S>, Option<RecoveryNotice>), OpenError>` tuple.*
  Admits `(wallet, None)` as the success-path representation when
  the success path is "loaded" specifically. The variant
  representation is structurally stronger than the tuple-with-Option
  alternative.
- *Logged-only signal, flat `Wallet<S>` return.* Loses the signal in
  any UI flow that doesn't surface log lines. The recovery
  notification belongs in the type, not in the trace stream.
- *Unconditional `Restored` variant with `from_height = 0` for the
  loaded case.* Conflates two distinct states; introduces an
  invariant ("`from_height = 0` means loaded, otherwise restored")
  that the type system cannot enforce.

**Reference.** Lifecycle commit (this commit). The pattern is reused
when `Wallet::refresh()` and `Wallet::apply_scan_result` land — a
refresh that runs against a `Restored { from_height }` wallet drives
the resync from `from_height` rather than from `synced_height`,
which would otherwise be 0.

---

## 2026-04-26 — Wallet authentication: V3.0 password-only; MFA is V3.1 via format-version bump

**Decision.** V3.0 ships the wallet file envelope with **password-only**
authentication: the file KEK is derived from `Argon2id(password,
wrap_salt)` and nothing else. MFA / hardware-token integration is
**V3.1** scope, gated on a wallet file format-version bump. V3.0
does not reserve fields for MFA. The lifecycle entry points take a
forward-compatible `Credentials<'_>` parameter so the V3.1 addition
is non-breaking at the API layer.

**Rationale.** Two pressures argued against folding MFA into V3.0:

- The threat model for hardware-token integration deserves an
  independent design cycle. Getting recovery right (token loss
  scenarios, BIP-39 seed-phrase fallback, optional multi-token
  enrollment) matters more than getting MFA shipped fast. A wallet
  that requires a hardware token but loses funds when the token is
  lost is worse than a wallet with no hardware token.
- The wallet file format already supports forward evolution via the
  `wrap_count` reserved byte and the
  `CAPABILITY_RESERVED_MULTISIG = 0x04` placeholder documented in
  [`docs/WALLET_FILE_FORMAT_V1.md`](WALLET_FILE_FORMAT_V1.md) §1
  and §3. Multisig is the precedent: V3.0 emits
  `EnvelopeError::RequiresMultisigSupport` ("this wallet file
  requires Shekyl V3.1 or later") for capability mode `0x04`. The
  same forward-compat pattern (V3.1 either reuses the
  `wrap_count != 1` slot to discriminate hardware-token requirement,
  or introduces a new capability mode under a format-version bump)
  applies to MFA without any V3.0 spec change.

The forward-compatible `Credentials<'_>` parameter shape is the
load-bearing API decision: V3.0 callers construct `Credentials` via
`Credentials::password_only(&[u8])` and read the password back
through `Credentials::password()`. V3.1 adds an
`authenticator: Option<AuthenticatorRequest<'_>>` field and a
sibling `Credentials::password_with_authenticator(pwd, auth)`
constructor; existing `password_only` call sites compile unchanged
across the V3.0 → V3.1 boundary.

**Rejected alternatives.**

- *Reserve MFA fields in the V3.0 wallet file format.* Speculation
  about a feature whose design isn't locked. Per
  `15-deletion-and-debt.mdc` ("FOLLOWUPS.md is not a graveyard"),
  reserving format space for unfrozen designs invites design drift
  in the reserved space.
- *Ship MFA in V3.0.* Triples the V3.0 review surface, blocks the
  V3.0 release on FIDO2 design closure, and does so for a feature
  whose threat-model improvement is real but additive.
- *Take `password: &[u8]` directly and break callers at V3.1.*
  Free V3.0 ergonomics, paid for at V3.1 by every call site. The
  forward-compat struct shape is cheap insurance that mirrors the
  same discipline already used elsewhere in the wallet stack
  (`Option<u32> fee_policy_version`, layered config with future
  fields, this Decision Log itself).

**Reference.** Lifecycle commit (this commit);
[`docs/WALLET_FILE_FORMAT_V1.md`](WALLET_FILE_FORMAT_V1.md) §1
(`wrap_count = 0x01` reserved byte) and §3
(`CAPABILITY_RESERVED_MULTISIG = 0x04` precedent);
`docs/FOLLOWUPS.md` *V3.1 → "MFA / hardware-token integration for
wallet file decryption"* for the recovery-model and design-question
detail.

---

## 2026-04-26 — `MalformedScanResult`: producer-bug signal vs. `ConcurrentMutation`

**Decision.** `RefreshError` gains a new variant
`MalformedScanResult { reason: &'static str }`, distinct from
`ConcurrentMutation`. `Wallet::apply_scan_result` returns the new
variant when the result's **internal shape** disagrees with itself,
and reserves `ConcurrentMutation` for **snapshot-disagreement**
between the result and the current `Wallet<S>` state.

The `Wallet::refresh` retry loop (Phase 2a, commit 4) reads the
distinction:

- `ConcurrentMutation` — race between snapshot and merge. **Retry**
  by pulling a fresh snapshot.
- `MalformedScanResult` — the producer emitted a `ScanResult` whose
  internal shape is invalid (out-of-range height, duplicate
  block-hash entry, residual per-height entry left after the apply
  loop). **Do not retry**: re-running the same producer against the
  same daemon will produce the same contract violation. Surface to
  the caller immediately so the bug is visible rather than masked
  by retry-and-eventual-error.

**Concrete contract violations enforced by the merge.**

1. **`block_hashes` length matches the range length.** Length
   mismatch means the producer skipped a height or double-counted
   one.
2. **Every entry lies inside `processed_height_range`.** Out-of-range
   heights would otherwise be silently dropped by the per-height
   apply loop.
3. **No duplicate heights.** `BTreeMap::insert` would silently
   overwrite a duplicate; explicit duplicate-detection turns the
   silent overwrite into an audit-visible error.
4. **`new_transfers` and `spent_key_images` heights are in range.**
   Same drop-on-mismatch silent failure as above, on the additive
   event vectors instead of the per-height index.
5. **Empty range → empty event vectors.** A non-empty event vector
   against an empty range is a producer-side double-counting signal,
   not a no-op.
6. **No residual per-height entries after the apply loop.** The
   per-height map is drained as the loop walks
   `processed_height_range`; a non-empty residue is the in-loop
   audit witness for "every entry consumed exactly once."

**Rationale.** The Copilot review of PR #16 surfaced four defensive
coding gaps in the original `apply_scan_result_to_state`: silent
drop on out-of-range entries, silent overwrite on duplicate
heights, dropped block-hash records before the per-height apply,
and dropped key-image records below the persistence boundary. The
fix that maps every gap to `ConcurrentMutation` would conflate two
different signals: "the wallet moved under us, retry" and "the
scanner emitted nonsense, escalate." The retry loop's bounded
budget (`opts.max_retries`, default 8) would consume eight retries
on a deterministic scanner bug before surfacing it, and a future
"refresh until success" wrapper would loop forever. Splitting the
variant restores the failure-class signal the retry loop needs.

**Rejected alternatives.**

- *Treat all merge-time failures as one `RefreshError::Internal`.*
  Loses the retry-on-race property, which is load-bearing for the
  snapshot-merge pattern.
- *Treat all merge-time failures as `ConcurrentMutation`.* Conflates
  scanner bugs with races; the retry budget burns on bugs that
  cannot be retried out of.
- *Panic on internal-shape failures.* Producer-side defects should
  surface as typed errors at the boundary so the JSON-RPC server
  can serialize them, the CLI can render them, and the GUI can
  decide whether to surface the underlying scanner-bug message or
  a generic "internal scanner error" to the user. A panic would
  kill the wallet process and force the user back through open.
- *Use `&'static str` reason vs. structured enum.* Each contract
  failure is named at its call site rather than enumerated; this
  trades the pattern-match-on-reason ergonomics for the smaller
  cross-crate API surface (the variant ships as a single tuple
  shape with no version-bump risk for a finer-grained reason
  enum).

**Reference.** Phase 2a refresh-driver branch
([`docs/FOLLOWUPS.md`](FOLLOWUPS.md) "strict-contract enforcement
for `apply_scan_result`"); merge module documentation under
`rust/shekyl-wallet-core/src/wallet/merge.rs` (the "Three-stage
merge" docstring); PR #16 Copilot review thread.

---

## 2026-04-26 — Snapshot-merge-with-retry semantics for `Wallet::refresh`

**Decision.** `Wallet::refresh` (lands in Phase 2a, commit 4) drives
sync via the **snapshot-merge-with-retry** pattern instead of
holding a single long-lived lock across the daemon-poll-and-apply
cycle. The sequence per refresh attempt:

1. **Snapshot.** Take a brief read borrow on `Wallet<S>`, build a
   `LedgerSnapshot` (held in `wallet/refresh.rs`) carrying only
   `synced_height` and `reorg_blocks`. Drop the borrow.
2. **Produce.** Call `produce_scan_result(rpc, scanner, &snapshot,
   range, cancel)`. This is the long-running async section; no
   wallet borrow is held while it runs.
3. **Merge.** Take a `&mut self` borrow, call
   `apply_scan_result(result)`. The merge's invariant gate
   (`Wallet::apply_scan_result invariants`, 2026-04-26) verifies
   that the wallet did not move between snapshot and merge.
4. **Retry-on-race.** If the merge returns `ConcurrentMutation`,
   the wallet moved under the snapshot. Pull a fresh snapshot and
   loop. Bounded by `RefreshOptions::max_retries` (default 8). If
   the merge returns `MalformedScanResult`, surface it
   immediately — see the companion entry above.

The producer is `pub(crate)` and lives in `wallet/refresh.rs`. It
owns the daemon-fetch + scanner-call loop, the inter-block
cancellation polling, the per-block retry-with-exponential-backoff
on transient `RpcError`s (capped at `MAX_BLOCK_FETCH_RETRIES = 5`),
and the **single** reorg-rewind detection pass per call.
A second reorg landing during the same producer call is caught by
the merge's `ConcurrentMutation` gate on the next iteration; the
producer never re-detects within the same call.

**LedgerSnapshot is minimal by design.** Two fields suffice
(`synced_height`, `reorg_blocks`) because the merge — not the
producer — performs authoritative spend detection by feeding the
result's full `spent_key_images` vector through
`LedgerIndexes::detect_spends` against the live wallet's owned-output
set. The producer collects every input's key image unfiltered; the
filter happens at merge time. This collapses snapshot size to a
few KB regardless of wallet size and makes the `clone()` cost
bounded.

**Snapshot strategy: clone, not Arc-wrap.** The two fields fit a
single small `Vec<(u64, [u8; 32])>` (capped at the persistence
layer's `DEFAULT_REORG_BLOCKS_CAPACITY`) plus a `u64`. Cloning is
strictly simpler than wrapping in `Arc<…>` and pays a known small
cost up front. If commit-5 benchmarks show `LedgerSnapshot::clone()`
on a hot path under realistic ledger sizes (>1 ms median at 10 k+
transfers), the strategy may shift to `Arc<…>`-behind-the-fields
in a follow-up plan; the producer-facing surface
(`&LedgerSnapshot`) is stable across that change so the migration
does not touch the producer.

**Rationale.** Two converging properties drive the pattern:

- **`&mut self` cannot be held across `.await`.** The legacy
  `shekyl-scanner::sync::run_sync_loop` holds an
  `Arc<Mutex<LiveLedger>>` continuously across daemon polls, which
  is a separate state space from `Wallet<S>` and contradicts the
  `&self`-queries / `&mut self`-mutations discipline. The
  snapshot-merge pattern keeps the wallet-state mutation surface
  to a single brief `&mut self` window per scanned batch.
- **Daemon poll latency dominates refresh wall-clock.** A wallet
  that locks itself for the full RTT*N of a 1000-block scan is
  unusable from a binary that wants concurrent reads (balance
  query, transfer history) — which is exactly the JSON-RPC server's
  load. Snapshot-merge moves the long latency outside the lock.

**Rejected alternatives.**

- *Single long-lived `&mut self` borrow across daemon polls.* The
  `&mut self` shape is incompatible with `.await` across the borrow,
  and even if rewritten with explicit `RwLock` semantics it locks
  out concurrent readers for the entire scan.
- *No retry on `ConcurrentMutation`.* A retry budget is required
  because a sibling call (a parallel start of a second refresh, a
  send that mutates `synced_height` indirectly) is a normal
  operational state, not an error.
- *Unbounded retry on `ConcurrentMutation`.* An adversary that can
  drive sibling-mutation faster than the producer can complete a
  scan would lock refresh in a livelock. The `max_retries` ceiling
  surfaces the livelock as a typed error within bounded wall-clock.
- *Producer holds the writer-preferred `RwLock<Wallet<S>>`'s read
  guard across `.await`.* A read guard held across `.await` blocks
  any concurrent writer for the duration of the scan, which is
  exactly what snapshot-merge avoids.

**Reference.** Phase 2a refresh-driver branch (commits 2–7);
`rust/shekyl-wallet-core/src/wallet/refresh.rs` module docstring;
the `ScanResult` typed-merge-surface entry (2026-04-25) above; the
`apply_scan_result` invariants entry (2026-04-26) above.

---

## 2026-04-27 — Retire `shekyl-scanner::sync::run_sync_loop` (Phase 2a/4b boundary)

**Decision.** The standalone `shekyl-scanner::sync` module —
`run_sync_loop`, `LiveLedger`, `SyncProgress`, `SyncError` — and the
crate-level `rust-scanner` feature flag (with its `tokio` /
`tokio-util` optional deps) are deleted in Phase 2a, commit 6. The
`shekyl-scanner` crate becomes a pure scanning library: `Scanner`,
extra-field parsing, KEM rederivation, `LedgerBlock` /
`LedgerIndexes` extension traits, balance, coin selection. Block
fetching, daemon polling, reorg detection, retry-with-backoff, and
wallet-state mutation are owned exclusively by
`shekyl-wallet-core::Wallet::refresh` via the snapshot-merge-with-retry
pattern (entries 2026-04-26).

The `shekyl-wallet-rpc::rust-scanner` Cargo feature is **not** affected
by this commit. It enables the Phase 4b `(LedgerBlock, LedgerIndexes)`
state space the JSON-RPC server reads from while the underlying
`shekyl-wallet-rpc` crate is migrated off `wallet2.cpp` FFI. That
state space is a JSON-RPC-side cache, not a parallel sync driver:
`shekyl-wallet-rpc::scanner_state::LiveLedger` is a local type
(unrelated to the deleted `shekyl-scanner::sync::LiveLedger` despite
the shared name). Phase 4b deletes that surface as part of
`shekyl-wallet-rpc`'s Rust-native cutover; until then it stays as the
JSON-RPC server's read-side scaffolding.

**Rationale.** The two sync drivers pre-Phase-2a were a structural
contradiction:

- `shekyl-scanner::sync::run_sync_loop` held an
  `Arc<Mutex<LiveLedger>>` continuously across daemon polls and
  mutated `(LedgerBlock, LedgerIndexes)` in place. This is the
  separate-state-space pattern that the `RuntimeWalletState` audit
  (2026-04-25) committed to eliminating: "one state, owned by
  `Wallet`, no separate scanner-owned state space."
- `Wallet::refresh` (Phase 2a) is the canonical driver. It uses the
  snapshot-merge pattern, holds `&mut self` only briefly per merge,
  validates `apply_scan_result` invariants on every batch, and
  composes with the `&self`-queries / `&mut self`-mutations
  cross-cutting locks decision (2026-04-25).

Keeping both alive would have meant two writers for the same logical
state, with the question "are they consistent?" reopening every time
an integrator picks one over the other. One reader (the JSON-RPC
cache surface, retired in Phase 4b) plus one writer (`Wallet::refresh`,
the production driver) is coherent; two writers is the
`wallet2.cpp` anti-pattern in miniature.

**Rejected alternatives.**

- *Keep `run_sync_loop` as a "bg-sync for mobile/desktop background
  indexing" path alongside `Wallet::refresh`.* The use case is
  already covered by α: a binary that wants continuous sync loops
  `Wallet::refresh()` on a timer. The structured-concurrency
  decision (2026-04-25, "tokio::spawn against `Wallet`, not against
  a separate state space") already pinned that. If a future use
  case genuinely needs a separate state space, it can be built then
  against a current `Wallet`-aware contract; the pre-2a prototype
  shouldn't survive on speculation.
- *Delete `shekyl-wallet-rpc::rust-scanner` in the same commit.*
  The JSON-RPC server's `(LedgerBlock, LedgerIndexes)` cache
  serves a real consumer (the JSON-RPC handler set) until Phase 4b
  rewires it through `Wallet`. Deleting it now means either taking
  the RPC server offline or shipping a half-rewired hybrid; both
  violate `15-deletion-and-debt.mdc`'s "every PR has a stated
  scope." The retirement is filed in `docs/FOLLOWUPS.md` against
  Phase 4b.
- *Keep the `rust-scanner` feature on `shekyl-scanner` as a no-op
  for one release cycle to soften the deletion.* No external
  consumer exists — `shekyl-wallet-rpc::rust-scanner` activates the
  optional `shekyl-scanner` dep but never the scanner crate's own
  `rust-scanner` feature. A no-op feature is dead surface that
  eventually grows zombie code, per `15-deletion-and-debt.mdc`.

**Consequence.**

- `shekyl-scanner` no longer depends on `tokio` or `tokio-util`. The
  crate is `no_std`-compatible (subject to its existing `std`
  feature) for the scanning core. `tokio` lives only in
  `shekyl-wallet-core` (for `Wallet::refresh`'s producer) and the
  binaries that consume it.
- The Phase 1 `sync_bookkeeping` test module in
  `shekyl-scanner/src/tests.rs` keeps its name but loses its
  framing as a sync-loop test. It now exercises the
  `LedgerBlock` / `LedgerIndexes` mutation primitives that the
  producer side of `Wallet::refresh` drives, so the coverage
  remains load-bearing regardless of who owns the outer loop.
- Documentation cross-references to `shekyl-scanner::sync` remain
  in earlier entries of this log (e.g., the cross-cutting-locks
  entry's "the bg-sync loop holds `Arc<Mutex<LiveLedger>>`
  because that loop does not see a `Wallet<S>`"). Per the
  append-only discipline they are not edited; this entry is the
  forward-pointer.

**Reference.** Phase 2a refresh-driver branch, commit 6
(`scanner: retire run_sync_loop and shekyl-scanner::rust-scanner
feature`); the snapshot-merge-with-retry entry (2026-04-26) above;
the `RuntimeWalletState` audit entry (2026-04-25) earlier in this
log; `docs/FOLLOWUPS.md` ("`shekyl-wallet-rpc::rust-scanner`
retirement", filed against Phase 4b in commit 7).
## 2026-04-27 — `Wallet<S>` renamed to `Engine<S>`: privacy-correct framing for the local artifact

**Decision.** The orchestrator type currently named `Wallet<S:
WalletSignerKind>` is renamed to `Engine<S: EngineSignerKind>`. All
related types follow: `WalletFile` → `EngineFile`, `WalletLedger` →
`EngineLedger`, `WalletPrefs` → `EnginePrefs`, `WalletSignerKind` →
`EngineSignerKind`, `OpenedWallet` → `OpenedEngine`,
`WalletCreateParams` → `EngineCreateParams`, `WalletFileError` →
`EngineFileError`, etc. Module paths follow: `shekyl-wallet-core` →
`shekyl-engine-core`, `shekyl-wallet-file` → `shekyl-engine-file`,
`shekyl-wallet-state` → `shekyl-engine-state`, `shekyl-wallet-rpc` →
`shekyl-engine-rpc`, `shekyl-wallet-prefs` → `shekyl-engine-prefs`.

The rename lands as a single mechanical commit following the
discipline established by the
[`WalletFileHandle` → `WalletFile` rename](#2026-04-25--walletfilehandle-renamed-to-walletfile),
scoped to crate-internal renames plus their external consumers
(`shekyl-cli` for help text, subcommand names, on-disk paths;
`shekyl-ffi` for `Wallet*` re-exports renamed to `Engine*`).

**Crate rename scope.** Every wallet-prefixed crate that exists as
part of the wallet stack renames to `shekyl-engine-*`:

- `shekyl-wallet-core` → `shekyl-engine-core`
- `shekyl-wallet-file` → `shekyl-engine-file`
- `shekyl-wallet-state` → `shekyl-engine-state`
- `shekyl-wallet-rpc` → `shekyl-engine-rpc`
- `shekyl-wallet-prefs` → `shekyl-engine-prefs` (purely wallet-side
  preferences; no non-wallet consumers exist that would justify a
  generic `shekyl-prefs` name)

**Crates that explicitly stay as-is** (not renamed; their names
reflect domain primitives or product surfaces, not wallet-stack
composition):

- Binaries with user-facing surfaces: `shekyl-cli`,
  `shekyl-gui-wallet`, `shekyl-mobile-wallet` (binary names;
  user-facing language handled per the next paragraphs).
- Domain-primitive libraries: `shekyl-staking`, `shekyl-tx-builder`,
  `shekyl-scanner`, `shekyl-proofs`, `shekyl-fcmp`, `shekyl-crypto-pq`,
  `shekyl-crypto-hash`, `shekyl-encoding`, `shekyl-address`,
  `shekyl-chacha`, `shekyl-consensus`, `shekyl-economics`,
  `shekyl-economics-sim`, `shekyl-daemon-rpc`, `shekyl-logging`,
  `shekyl-oxide`. These do not reference "wallet" in their crate
  names; their internal types and modules adopt `Engine` terminology
  only where they touched the renamed types.
- `shekyl-ffi`: crate name retained (it is the FFI surface, not the
  wallet); the `Wallet*` re-exports rename to `Engine*` to match the
  underlying types.
- `shekyl-shard-visual`: planned domain-primitive library crate
  (deterministic shard rendering; see `docs/V3_SHARD_VISUALIZATION.md`).
  Does not yet exist; pre-committed here to the stays-as-is list
  because shard visualization is a chain-derived primitive consumed by
  wallet, block explorer, and future tooling — it is not a wallet-stack
  composition member and will not adopt the engine prefix when it is
  created.

**CLI user-facing language: locked to "engine" throughout.** From the
rename PR forward, `shekyl-cli` adopts "engine" in help text, error
messages, log targets, on-disk path conventions
(`~/.shekyl/engines/`), subcommand names, and configuration keys.
Examples: `shekyl-cli engine create`, `shekyl-cli engine refresh`,
"Manage your Shekyl engine", engine file at
`~/.shekyl/engines/<name>.engine`. Rationale: internal consistency
reduces archaeology cost ("why are both terms live?"), matches the
JSON-RPC method-name convention (`engine_get_balance` and similar)
locked in this same rename, and is honest about what the tool
manages (an engine that interprets the chain through your keys, not
a container that holds your money). Users do not read CLI help
frequently enough for early lock-in to be a usability cost; revision
later (if user-interaction testing post-V3 ship surfaces friction)
is bounded — one CHANGELOG entry plus a tracked CLI-flag deprecation.

Two alternatives were considered and rejected:

- *Split vocabularies — "wallet" user-facing, "engine" internal.*
  Rejected on the same archaeology-cost grounds as the rejected
  `wallet_*` JSON-RPC aliases below. Two vocabularies in the project
  create permanent "I wonder why both terms exist" cost for every
  future reader, in exchange for a familiarity benefit that is small
  for CLI-only users and zero for everyone reading the code.
- *Avoid both — "Manage your Shekyl account", "Manage your Shekyl
  identity".* Replaces one ambiguity (wallet-vs-engine) with a
  different one (what does "account" or "identity" mean?). "Account"
  carries banking-system framing the rename specifically rejects;
  "identity" carries KYC and AI-systems framing equally
  inappropriate.

**GUI / mobile user-facing language: deferred** to a separate
marketing decision, resolved by user-interaction testing post-V3
ship. GUI and mobile apps have a more user-visible surface (app
store listings, splash screens, onboarding flows, in-app vocabulary
the user sees daily) where the cost of early lock-in is larger than
the CLI's. Locked to "wallet" in `shekyl-gui-wallet` and
`shekyl-mobile-wallet` user-facing strings until that decision
converges; the binary names (`shekyl-gui-wallet`,
`shekyl-mobile-wallet`) stay as-is regardless because they are the
product names, not wallet-stack composition members.

**Downstream impact.** The rename's effect on the three downstream
repos that consume `shekyl-engine-core` (the post-rename name):

- `shekyl-gui-wallet`: internal types, module paths, and import
  statements adopt the renames in a coordinated PR on the GUI repo's
  `dev` branch. User-facing GUI strings stay "wallet" pending the
  marketing decision. Binary name `shekyl-gui-wallet` stays as-is.
- `shekyl-mobile-wallet`: same shape. Internal types/modules rename;
  user-facing strings stay "wallet"; binary name stays as-is.
- `monero-oxide`: vendors `shekyl-engine-core` (post-rename) per the
  shekyl-first rule. Internal type/module references adopt the
  renames in a coordinated PR on the fork's `dev` branch. The fork's
  `monero-oxide` name stays — it is an upstream-tracking convenience,
  not a wallet-stack member.

The downstream PRs are not part of this commit; each downstream repo
lands its rename in its own PR after the `shekyl-core` rename is in.

**Rationale.** "Wallet" is a metaphor inherited from Bitcoin's
branding where it was already structurally inaccurate — Bitcoin
wallets do not hold coins; the chain holds the UTXO set, the wallet
holds keys and local interpretation. For Shekyl the inaccuracy is
*worse* because FCMP++ + per-output PQC keys make it a design
property that no party (including the wallet's owner) has
authoritative knowledge of "what they own" outside of the chain
state plus key material. The local artifact does not store balances;
it derives them. It does not hold transactions; it interprets them.
It does not own outputs; it recognizes which outputs on the chain
are spendable by its keys.

The operative metaphor is **engine**: an active component that
processes inputs (chain state, keys, user intent) into outputs
(balances, transfers, signed transactions, archival service from
V3.x onward). This framing is honest about what the code does and
how the code relates to the chain.

Three additional reasons make this rename worth doing now rather
than later:

- **The longer "Wallet" persists, the more it calcifies.** Each
  subsequent commit's grep surface, doc cross-reference, and
  reviewer mental model carries the framing forward. Phase 2a part 1
  (refresh driver) just merged; Phase 2b has not yet started. This
  is the cheapest moment to rename the orchestrator until the next
  architectural inflection (which would itself be more expensive).
- **The actor-architecture decision in the next entry interacts
  with naming.** `Wallet` as a coordinator over actors is
  grammatically awkward; `Engine` as a coordinator over actors is
  grammatically natural. The rename is also a load-bearing
  precondition for the actor-migration work to read cleanly.
- **The CLI user-facing identity** ("manage your Shekyl engine") is
  structurally more honest than ("manage your Shekyl wallet") — the
  user does not have a wallet in any meaningful sense; they have a
  tool that interprets a chain through their keys. Locking it now in
  the CLI means the CLI-facing language is correct from the first
  release; GUI/mobile follow when their marketing decision
  converges.

**Rejected alternatives.**

- *Keep `Wallet`.* Carries Bitcoin's structural inaccuracy. The
  "users expect the word wallet" argument is real for GUI/mobile and
  is handled by the deferred-marketing-decision carve-out above; for
  CLI, internal types, JSON-RPC, file paths, and code, the
  design-integrity argument wins.
- *Rename in V4.* Defers a known correctness issue into a future
  release where it would be both more expensive (more code touching
  it) and harder to justify (existing users would experience the
  rename as churn). The cost-of-change curve is monotonically
  rising; do it now.
- *`Account`.* Banking-system framing. Implies balances are facts,
  account holders exist as identities, etc. Fights the FCMP++
  privacy story.
- *`Identity`.* Loaded with both KYC connotations (identity
  verification in financial services) and AI-systems connotations.
  Wrong frame for a privacy currency.
- *`Hub`.* Mechanical/networking-flavored ("USB hub"). Accurate in
  the actor-coordinator sense but feels less personal than `Engine`
  for a tool the user identifies with.
- *`Lens`.* Captures the "perspective on chain state" framing
  accurately but undersells the active processing the type performs
  (signing, building, scanning, coordinating). The type is not just
  a viewport.
- *`Vault`.* Implies storage. The local artifact is not primarily a
  storage container; it is an active processor.
- *`Node`.* Already overloaded in blockchain contexts (a "node"
  runs consensus). Naming collision rejected.
- *Ship `wallet_*` aliases alongside `engine_*` for a deprecation
  cycle.* Standard library-evolution practice for stable releases
  with external consumers. Inapplicable here: chain block 0, no
  testnet, no released binaries, no external integrators. Aliases
  would create permanent "why are both names live?" archaeology
  cost for every future reader, in exchange for a compatibility
  window that benefits no actual user. The window for clean breaks
  is now; deprecation cycles cost forever.

**Scope: complete rename, no aliases, no compatibility shims.** The
rename covers every `wallet`-named surface in the project except the
explicit carve-outs (binary names, deferred-marketing GUI/mobile
user-facing strings, domain-primitive crate names listed above):

- All renamed crate names per the list above
- All type names (`Wallet<S>`, `WalletFile`, `WalletLedger`,
  `WalletPrefs`, `WalletSignerKind`, `OpenedWallet`,
  `WalletCreateParams`, all `Wallet*Error` variants, etc.)
- All module paths and import paths within the renamed crates and
  their consumers
- All JSON-RPC method names (`wallet_get_balance` →
  `engine_get_balance`, etc.), parameter names, response field
  names
- All daemon-side identifiers in `shekyl-daemon-rpc` that reference
  wallet-shaped concepts
- All FFI identifiers exposed to C++ consumers through `cbindgen`
  (re-exports in `shekyl-ffi` rename even though the crate itself
  does not)
- All CLI subcommand names, flag names, and user-facing strings in
  `shekyl-cli` (per the locked CLI language above)
- All log target names, tracing span names, metric names
- All file-system path conventions (`~/.shekyl/wallets/` →
  `~/.shekyl/engines/`)
- All documentation, including the decision log itself going forward
  (existing decision log entries are historical artifacts and stay
  as written; new entries use `Engine` terminology)
- GUI/mobile internal types and modules (in their own coordinated
  PRs); GUI/mobile user-facing strings stay "wallet" pending the
  marketing decision

Any developer running pre-release dev builds with an existing
`~/.shekyl/wallets/` directory moves it manually. Migration tooling
for this case is unwarranted given the pre-release status.

**Reference.** Rename commit (next commit on `dev`, single
mechanical commit following the discipline of the
[`WalletFileHandle` → `WalletFile` rename](#2026-04-25--walletfilehandle-renamed-to-walletfile));
[`docs/CHANGELOG.md`](CHANGELOG.md) under
`[Unreleased] / Documentation` documents this decision and the
planned rename PR.

---

## 2026-04-27 — Engine architecture: actor model with staged migration from composition

**Decision.** The `Engine<S>` orchestrator migrates from a
composition shape (one struct, fixed field set, `&mut self`
discipline serializing all mutations) to an **actor model**
(independent subsystems with private state, communicating via typed
message channels). The migration is **staged**, not single-cutover.

**Locked stage sequence (end-to-end, this resolves "what comes
when"):**

1. **This docs commit** lands on `shekyl-core` `dev` (the entry you
   are reading and its companions).
2. **Mechanical rename commit** lands on `shekyl-core` `dev` (per
   the preceding entry).
3. **Branch 2 — `feat/phase1-refresh-handle`** lands on `dev`.
   `RefreshHandle` / cancel-on-drop / progress channel against
   renamed code. This closes Phase 2a.
4. **Stage 1 — framework-agnostic trait abstractions.** `KeyEngine`,
   `LedgerEngine`, `RefreshEngine`, `PendingTxEngine`,
   `DaemonEngine`, `PersistenceEngine` defined as trait boundaries
   with owned-or-borrowed inputs and owned returns; cross-subsystem
   state access routes through trait calls rather than direct field
   access. The composition shape persists; the trait abstractions
   make Stage 2+ migrations mechanical. **No actor framework
   dependency yet.** Lands as one or more commits on `dev` between
   Branch 2 closing and Phase 2b cutting.
5. **Stage 2 — `KeyEngine` migration.** Introduces the `kameo`
   actor framework dependency (this is the first commit that adds
   `kameo`). `KeyEngine` becomes a true actor with its own task and
   message protocol; remaining subsystems continue as composition.
   **Stage 2 must complete before Phase 2b cuts** because Phase
   2b's StakeEngine work (Stage 3) depends on the actor framework
   being present. *(Implementation status, 2026-05-31: landed on
   `torvaldsl/stage-2-key-engine-actor` — `KeyActor` owns the blob,
   `Engine` holds `KeyEngineHandle`, `kameo` is now a live
   `shekyl-engine-core` consumer; design and remaining DoD residue
   (the §5.3 B9 dispatch-overhead benchmark) tracked in
   `docs/completed/STAGE_2_KEY_ENGINE_ACTOR.md` and `docs/FOLLOWUPS.md`.)*
6. **Phase 2b begins.**
7. **Stage 3 — `StakeEngine` native-as-actor**, lands within Phase
   2b. Built actor-shaped from inception (not
   composition-then-migrate). Consensus-bond responsibilities only.
8. **Phase 2b ships.**
9. **Stage 4 — remaining subsystem migrations** (`LedgerEngine`,
   `RefreshEngine`, `PendingTxEngine`, `DaemonEngine`,
   `PersistenceEngine`), one at a time, each in a focused commit.
   The `Engine<S>` type becomes a thin coordinator over actors.
   **Per the Path B decision** (*2026-04-27 — Engine binary
   boundary: pure message-passing over shared handle*, below in
   this log), Stage 4 also removes the outer `Arc<RwLock<Engine>>`
   wrapper at the `shekyl-engine-rpc` binary boundary: the
   server's registry shape becomes
   `HashMap<EngineId, ActorRef<EngineActor>>`, per-engine
   concurrency control is the mailbox, and there is no shared
   lock around the engine. Stage 4 implementation requirements
   tied to this scope expansion: enforce the no-cycle DAG
   topology (`RpcActor → EngineActor → leaf actors`; lower-tier
   actors never `ask` upward); avoid multi-hop
   `ctx.forward(A → B → C)` chains (kameo issue #306); use bounded
   mailboxes with backpressure, sized per-actor and documented in
   each actor's module-level rustdoc; verify Shekyl workspace MSRV
   alignment with kameo (`>= 1.88`) before pinning the dependency
   in Stage 2. The cross-leaf immutable-data pattern (view keys,
   spend public keys, network parameters, capability mode, signer
   kind, engine ID, file-format version metadata passed to leaf
   actors at spawn-time, not via `ask`) is mandatory for any leaf
   that needs cross-actor immutable state.
10. **V3.x window opens.**
11. **Stage 5 — `ArchivalEngine` native build, sibling to
    `StakeEngine`.** Activation gated on simulation closure of open
    design questions per `docs/V3_STAKER_ARCHIVAL.md`.

The end-state architecture (Stage 4 complete, Stage 5 active) has
the following actors:

- **`KeyEngine`** — owns key material; exposes
  `sign(payload) -> Signature`,
  `derive_subaddress(idx) -> Subaddress`, scan-time view-key
  operations. Never reveals raw keys outside its own task.
- **`LedgerEngine`** — owns the canonical chain interpretation
  (`LedgerBlock`, `LedgerIndexes`); exposes
  `apply_scan_result(result)`, `query_balance() -> Balance`,
  `query_transfers(filter) -> Vec<Transfer>`, snapshot read for scan
  production.
- **`RefreshEngine`** — drives the scan loop; receives
  `start_refresh(opts)`, internally orchestrates `KeyEngine`
  (key-image generation, view-key scan) and `LedgerEngine`
  (snapshot read, merge).
- **`PendingTxEngine`** — owns pending-transaction state per the
  two-phase protocol pinned in the *Pending-tx protocol* entry
  below.
- **`StakeEngine`** (Phase 2b) — owns the **consensus-bond
  responsibilities only**: principal lock, lock-tier yield, unstake
  schedule, principal-yield disbursement. Receives stake
  registration / claim / unstake messages; produces `StakeEvent`
  values consumed by `LedgerEngine` via the merge protocol.
  **Archival service responsibilities are deliberately out of scope
  for `StakeEngine`**; they live in the sibling `ArchivalEngine`
  per below.
- **`ArchivalEngine`** (V3.x, Stage 5) — owns the staker archival
  mechanism per `docs/V3_STAKER_ARCHIVAL.md`: shard registration,
  query routing, challenge response, archival-yield disbursement,
  mandatory Tor/I2P routing for archival queries. **Sibling to
  `StakeEngine`, not parent or child**, on three grounds:

  - **Slashing-boundary integrity.** Archival failures slash the
    archival reward stream only; principal stake's consensus-bond
    yield is unaffected. Sibling actors with separate slashing
    domains cannot cross-contaminate by construction; a
    parent/child relationship would force them to share state and
    create a structural risk that an archival-logic bug misroutes
    a slash to principal.
  - **Failure isolation.** `ArchivalEngine` has more failure modes
    than `StakeEngine` (network partitions on archival queries,
    shard storage corruption, challenge-response timeouts). A
    failing `ArchivalEngine` must not bring down stake state.
    Independent supervision lets each fail in isolation.
  - **Hayekian shard market separation.** The shard market (priced
    by scarcity per `docs/V3_STAKER_ARCHIVAL.md`) is conceptually
    distinct from stake lifecycle. Modeling them as one actor
    forces them to share an internal clock and message ordering
    when they do not need to and should not.

  Eligibility is gated by a clean cross-actor query:
  `ArchivalEngine` asks
  `StakeEngine::is_active_staker(entity_id) -> bool` before
  accepting archival-shard claims. The gate is the message; the
  response is authoritative; no shared state.

- **`DaemonEngine`** — owns the RPC client; exposes
  `get_height() -> u64`, `get_block(h) -> ScannableBlock`, etc.
  Wraps connection state and retry policy.
- **`PersistenceEngine`** — owns the engine file handle; exposes
  `load_state() -> EngineLedger`, `save_state(ledger)`,
  `rotate_password(old, new)`. Consolidates the `EngineFile` ↔ disk
  boundary.

`Engine<S>` becomes a thin coordinator type holding handles to the
above actors plus runtime configuration (network, capability,
signer phantom). External requests (CLI commands, JSON-RPC method
calls) route through the coordinator to one or more actors and
compose responses.

A useful classification of the topology, relevant to the
horizontal-scaling rationale below: actors that own canonical state
(`KeyEngine`, `LedgerEngine`, `PendingTxEngine`, `StakeEngine`,
`ArchivalEngine`, `PersistenceEngine`) run as single instances by
design — multiple copies would either race on writes or duplicate
secrets. Actors that transform inputs to outputs without owning
persistent state (`RpcActor` and future stateless workers like
`BlockScannerActor`, `ProofConstructorActor`, `ArchivalServerActor`)
are horizontally scalable: a worker pool can serve concurrent
requests in parallel against the single-instance stateful actors.
V3 ships single-instance actors throughout; pool implementations
are V4+ and gated on observed need.

**Stage 2 first-actor choice — `KeyEngine`.** Among the stateful
actors, `KeyEngine` is the right Stage-2 first migration on three
grounds:

- **Smallest internal state surface.** `KeyEngine` owns
  `AllKeysBlob` and a small set of derivation cursors. Scope is
  bounded; the migration footprint is small enough that the diff is
  reviewable end-to-end.
- **Cleanest privacy boundary.** The actor-architecture rationale
  (below) lists privacy as the first-class motivation for the
  migration. `KeyEngine` is where the privacy boundary is most
  load-bearing — making `LedgerEngine` *unable* to read keys (only
  request signatures) is the architecture's signature property.
  Validating the pattern on the actor where it matters most is the
  right ordering.
- **Framework-friction surfaces against tests, with bounded blast
  radius.** If `kameo` (or whatever framework Stage 2 adopts) has
  unexpected friction (lifetime, `Send`/`Sync`, panic semantics,
  supervision shape), it surfaces against `KeyEngine` first where
  the cost of switching frameworks (or building in-house) is
  bounded — only one actor exists, the rest of the codebase is
  still composition.

**Rationale.** The composition shape was chosen earlier in the
rewrite on the implicit framing that "we should ship V3 quickly
under external pressure." That framing is incorrect: this is a
single-developer project with no released version, no community
deadline, no users waiting on a specific shipping window.
Architectural quality has time to develop. The decision to revisit
composition is a direct consequence of acknowledging this.

The actor model is structurally better-fit for what the engine does
than composition, on six dimensions:

- **Privacy architecture.** Composition has the `KeyEngine` and
  `LedgerEngine` in the same struct, sharing an address space and
  enforced separation only by code-review convention. Actor model
  enforces the boundary at the protocol layer: the `LedgerEngine`
  *cannot* read keys; it can only request signatures. View-key vs
  spend-key separation across actors gives partial-compromise
  isolation that composition cannot. A bug in chain interpretation
  cannot leak spend authority. This is the right architecture for a
  privacy currency.
- **Process-isolation path.** The actor pattern is the prerequisite
  for moving the `KeyEngine` to a separate process or device
  eventually. Hardware-offload signing today is a special case
  bolted onto composition; with actors it becomes "the
  `KeyEngine`'s message channel happens to cross a process
  boundary," which is mechanically the same code path as in-process
  signing. The same pattern generalizes to multisig coordination
  ("the `KeyEngine` talks to remote `KeyEngine`s over the network")
  and future hardware-only variants.
- **Long-tier staker upgradability.** Stakers locked into tier-3
  (150,000 blocks ≈ 8-12 months) are not actively maintaining their
  wallet binary. The set-and-forget design target requires that the
  network can ship security patches and protocol updates that
  long-tier stakers absorb without active intervention. **The actor
  architecture *enables* the long-term path to per-actor upgrades,
  hot replacement of individual subsystems, and (V5+) signed-actor-
  patch distribution over the staker P2P network. V3 and V4 ship
  restart-based upgrades**; the actor pattern does not deliver
  hot-replacement automatically (Rust lacks Erlang-style hot
  loading; see Rust-specific considerations below). What it
  delivers is the architectural prerequisite — once V5+
  infrastructure (foundation signing keys, supply-chain
  verification, rollback semantics) exists, the actor topology is
  ready to consume signed patches without rearchitecture.
- **V3.x archival composability.** The staker archival mechanism
  (per [`docs/V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md))
  introduces new subsystems (archival serving, shard selection,
  query routing) that ship as the `ArchivalEngine` actor in
  Stage 5. Composition would force these into the existing struct
  shape; actor model adds them as a new sibling actor with its own
  protocols. The architecture grows naturally rather than requiring
  the orchestrator to absorb them.
- **Concurrency on read paths.** Composition's `&mut self`
  discipline serializes all mutations, including blocking
  concurrent reads during writes. Actor model lets reads run
  concurrently with batched writes (snapshot-read pattern with
  concurrent processing). This matters more for V3.x and beyond
  (multiple concurrent JSON-RPC clients, archival queries from the
  staker network) than for V3.0, but the architecture should
  support those use cases without rework.
- **Horizontal scaling within a process.** The actor pattern
  naturally separates stateful from stateless components (per the
  topology classification above): single-instance actors own
  canonical state; worker-pool actors transform inputs to outputs
  without owning state. This is the in-process equivalent of
  Kubernetes-style horizontal scaling for stateless services —
  bounded by configuration, with adaptive sizing based on observed
  load. The first scale-out candidate is `RpcActor` (handling many
  concurrent JSON-RPC clients); future candidates include
  `BlockScannerActor` (parallel block scanning during initial
  sync), `ProofConstructorActor` (high-volume signing), and
  `ArchivalServerActor` (concurrent archival queries from many
  wallets, ships with `ArchivalEngine` in V3.x). Composition cannot
  express this cleanly because RPC handler logic and engine state
  are entangled in the same struct; actors decouple them naturally.
  V3 ships with single-instance actors throughout (no scale-out
  implementation); the architecture enables pool support in V4+
  when load patterns justify it.

**RPC boundary model under actor architecture.** A prior decision
pinned `Arc<RwLock<Wallet>>` at the binary boundary as the model for
the `shekyl-engine-rpc` server (post-rename name) holding an engine
handle, with reader-writer semantics serializing mutations. Under
composition that framing was load-bearing: the `RwLock` was the
mechanism that allowed many concurrent readers while serializing
writes, since `&mut self` on the orchestrator otherwise blocked
everything. Under actor architecture the framing partially
supersedes itself: the `RwLock` becomes vestigial because actors
handle their own concurrency internally (each actor processes its
own message queue; readers and writers route through actor
protocols, not through a shared `&mut self`). The shared-handle
model itself is preserved — the server holds a registry of `Engine`
instances, each instance is an actor topology, and RPC requests
dispatch to the appropriate registry entry. Refinements that the
actor architecture enables (each scheduled as a FOLLOWUPS item):

- **Idle eviction.** An `Engine` that has not received requests in
  some configured-at-implementation interval is torn down, zeroing
  secrets, with subsequent requests re-opening from the file. The
  interval default is intentionally not pinned here; it is chosen
  at implementation time with documented rationale rather than
  fixed by speculation.
- **Explicit `engine_lock` operation.** Immediate teardown for
  security-sensitive contexts.
- **Multi-engine registry from day one.** The server holds a
  `HashMap<EngineId, EngineHandle>` rather than a single shared
  handle.
- **Snapshot reads bypassing the actor message queue where safe.**
  Read-only operations from `LedgerEngine` (balance and transfer
  queries) serve concurrent requests without queue contention.
- **Multi-peer routing for archival queries** (Stage 5). The
  wallet's daemon-selection logic supports multi-peer archival
  routing alongside single-daemon for non-archival use. Foundation
  `--no-prune` archival nodes are the floor; staker peers
  (`ArchivalEngine` instances) are the primary path. The
  `assemble_tree_path_for_output` RPC path is designed against this
  multi-source model from the start.

The alternative considered was per-request engine open: each RPC
request opens the engine file, performs its operation, closes the
file, with an in-process cache to amortize KDF cost. Rejected
because under actor architecture the cost of spawning the entire
actor topology per request is substantial (file open, KDF, key
derivation, ledger reconstruction, indexes rebuild, prefs decryption
plus actor topology spin-up), the cache-key-includes-password
attack surface is real, and stateful operations like pending-tx
build-then-submit fight the per-request model. The shared-handle
model with the refinements above captures most security benefits of
per-request (bounded secret residency via idle eviction; zero
residency via explicit lock) while preserving performance.

**Update (2026-04-27):** Superseded by *2026-04-27 — Engine binary
boundary: pure message-passing over shared handle* (above in this
log). The "shared-handle model is preserved" framing in the
preceding two paragraphs was based on an `Arc<RwLock<Engine>>`
wrapper that the Shape B decision (*2026-04-25 — `shekyl-cli` as
thin client to `shekyl-engine-rpc`, not embedded engine*) retired
the load-bearing constituency for. Post-Path-B, the engine's
binary-boundary shape is `HashMap<EngineId, ActorRef<EngineActor>>`
— a kameo-native registry of actor handles, not a registry of
`Arc<RwLock<Engine>>` wrappers. Per-engine concurrency control is
the mailbox; the `RwLock` does not appear at the boundary at all.
The substantive refinements in the bullet list above (idle eviction,
explicit `engine_lock`, multi-engine registry, snapshot reads,
multi-peer routing) carry forward unchanged: each is now a property
of the registry or of the engine actor's API, not of an outer
wrapper. The "snapshot reads bypassing the actor message queue"
refinement specifically lands as accessor methods on the engine
actor (returning cloned immutable state), not as a side-channel
through a shared lock.

The staged-migration approach is chosen over single-cutover because:

- The Phase 2a refresh-driver work just merged. Tearing down the
  composition to rebuild as actors immediately would discard recent
  work whose correctness has been validated. Staged migration keeps
  the validated work and adds actor structure incrementally.
- Each stage produces a working `Engine`. The mid-state (some
  actors, some composition) is awkward but bounded; each migration
  is a focused, reviewable commit.
- Stage 2 (`KeyEngine` migration) tests the actor pattern on the
  smallest, cleanest subsystem (per the three-grounds defense
  above) before committing to migrate the more complex ones. If
  the migration reveals that Rust's actor ergonomics have
  unexpected friction (covered below), we learn that for low cost
  rather than after rebuilding everything.
- Stage 3 (Phase 2b building `StakeEngine` natively) is the
  cheapest way to validate "actor-from-inception" against
  "composition-then-migrate." If actor-from-inception is harder
  than expected, we have data to inform Stage 4 sequencing.

**Rust-specific considerations.** Erlang/Elixir provide actor
primitives at the language and runtime level (lightweight processes,
preemptive scheduling, supervision trees, message passing as syntax,
hot code loading). Rust does not. Specifically:

- **No language-level supervision.** Supervision trees must be
  built via crates (`actix`, `kameo`, `ractor`) or in-house.
  Stage 1 is **framework-agnostic**: trait abstractions land with
  no actor-framework dependency. Stage 2 picks `kameo` as the
  working framework and is the validation point. The framework
  choice is itself revisable; if Stage 2 surfaces dealbreaker
  friction, the cost of switching frameworks is bounded because
  only one actor exists.
- **No hot code loading.** Erlang can replace a module's code while
  processes run; Rust cannot. **Upgrade-via-restart is the V3/V4
  model.** WASM-based actor implementation is a candidate post-V4
  path for Erlang-style hot loading, considered architecturally
  but not committed to.
- **Cooperative scheduling.** tokio tasks yield at `await` points;
  a CPU-bound loop without explicit `yield_now()` blocks the
  executor. Discipline: long-running CPU work (FCMP++ proof
  construction, scanning) yields explicitly. This is also a
  discipline composition would benefit from but does not enforce.
- **Static message types.** Each actor's message enum is statically
  typed. This is more verbose than Erlang's dynamic dispatch but a
  net positive for a privacy currency where protocol bugs are
  catastrophic. Compile-time protocol checking is worth the
  ergonomic cost.

None of these are dealbreakers for our use case. The tradeoff is
acknowledged: the actor pattern in Rust gives most of the benefits
with rougher ergonomics than in Erlang, and the upgrade-mechanism
ceiling is restart-based (V3-V4) or WASM-based (V5+) rather than
true hot-loading.

The explicit non-decisions (deferred):

- **Actor framework lock-in.** Stage 1 lands framework-agnostic.
  Stage 2 picks `kameo` as the working framework and validates. If
  validation fails, switch frameworks (or build in-house) at low
  cost since only one actor exists. Framework choice is locked at
  Stage 2 conclusion.
- **Supervision strategy.** Restart-on-panic,
  restart-with-state-recovery, fail-the-engine — these are
  per-actor decisions made during each actor's migration, not a
  single up-front choice.
- **Patch distribution mechanism.** The signed-actor-patch-over-P2P
  vision is V5+ and depends on infrastructure (foundation signing
  key policy, supply-chain verification, rollback semantics) that
  does not exist. V3-V4 ships restart-based upgrades; the
  architecture permits the eventual evolution.
- **WASM-based actors.** Considered as the long-term path to hot
  loading; not committed to. Stages 1-5 ship native Rust actors.
  Any WASM transition is post-Phase-2b and gated on actual
  upgrade-friction evidence rather than speculation.
- **Scale-out implementation for stateless actors.**
  Architecturally enabled by the actor migration; deferred as
  concrete implementation. V3 ships single-instance actors
  throughout. Triggering implementations is gated on observed need
  (load patterns, sync time complaints) rather than speculative
  optimization. Pool configuration parameters (max workers, idle
  timeout, backpressure policy) are designed when the first pool
  is implemented, not now.

**Rejected alternatives.**

- *Stay composition, never migrate.* Forecloses the privacy
  architecture improvements, the process-isolation path, the
  long-tier staker upgrade story, the V3.x archival composability,
  and the horizontal-scaling path for stateless workers. Each is
  independently load-bearing for the project's design goals. The
  composition convenience does not outweigh five structural costs.
- *Single-cutover migration (rebuild now, all-at-once, before any
  further work).* Discards validated Phase 2a work. Concentrates
  risk into one large, hard-to-review change. Removes the option to
  learn from incremental migration and adjust. The staged approach
  is strictly superior absent ship-pressure (which we do not have).
- *Migrate to Erlang/Elixir.* Crypto ecosystem maturity gap, FCMP++
  performance unsupportable in BEAM, two-language project (Rust
  NIFs for crypto + Elixir for orchestration) doubles the
  maintenance surface. Considered and rejected; Rust + actor
  discipline is the right tradeoff.
- *Use a different Rust paradigm (e.g., async streams,
  channel-based pipelines without actor framework).* Reinvents
  actor primitives ad-hoc. The actor frameworks exist; using one
  is cheaper than rolling our own. Stage 2 evaluates whether
  `kameo` (or alternative) fits; the framework decision is bounded.
- *Rename to `Engine` but keep composition.* The rename and the
  architecture decision are independent in principle. In practice
  they are co-decided because the rename's "Engine as active
  processor" framing is grammatically aligned with
  actor-as-coordinator; keeping composition under the new name
  would carry a small framing inconsistency. Doing both together
  is cleaner than doing one without the other.
- *Per-request RPC engine open (each JSON-RPC request opens the
  engine file, performs the operation, closes; with in-process
  cache).* Considered for security properties (bounded secret
  residency, crash isolation per request, no in-memory state
  drift). Rejected under actor architecture because spawning the
  full actor topology per request is expensive, the
  cache-key-includes-password attack surface is real, and stateful
  operations (pending-tx build-then-submit, refresh state across
  calls, multi-actor coordination) fight the per-request model.
  The shared-handle model with idle eviction and explicit lock
  captures the security benefits at lower cost. Detailed in the
  "RPC boundary model under actor architecture" paragraph above.
- *Make `ArchivalEngine` a sub-actor of `StakeEngine` (parent/child)
  rather than a sibling.* Rejected on the three structural grounds
  enumerated above: slashing-boundary integrity requires
  independent slashing domains; failure isolation requires
  independent supervision; the Hayekian shard market is
  conceptually distinct from stake lifecycle. The cross-actor
  `is_active_staker(entity_id)` query gives sibling actors the
  eligibility gate they need without coupling state.

**Reference.** Stage 1 commits (post-Branch-2, pre-Phase-2b on
`dev`); preceding entry *2026-04-27 — `Wallet<S>` renamed to
`Engine<S>`*; following entry *2026-04-27 — Pending-tx protocol:
two-phase build/submit/discard*; `docs/FOLLOWUPS.md` Stage 2 /
Stage 3 / Stage 4 / Stage 5 items, RPC boundary refinements item,
no-tradeability invariant item, V4+ horizontal scaling, V5+ signed-
patch distribution; `docs/V3_STAKER_ARCHIVAL.md` (the post-rename
canonical home for archival mechanism design);
`docs/V3_SHARD_VISUALIZATION.md` (companion visualization design).

---

## 2026-04-27 — Pending-tx protocol: two-phase build/submit/discard over single-phase callback

**Decision.** The `PendingTxEngine` actor exposes the **two-phase
pending-transaction protocol** as the canonical API for transaction
sending: `build(request) -> PendingTx`,
`submit(id) -> TxHash`, `discard(id) -> ()`, with `inspect(id)`,
`adjust_fee(id, params)`, `sign_partial(id, share)`,
`aggregate_signatures(id, shares)`, and `export(id)` as additional
pending-tx operations. The single-phase
`send(request, confirm_fn) -> Result<TxHash>` callback model is
rejected.

**Rationale.** The callback model collapses for use cases beyond
simple interactive transfer:

- **Air-gapped signing requires the pending tx to be a transferable
  object that crosses process and machine boundaries.** The
  callback model assumes the same process holds the request,
  presents the confirmation, and submits or discards. Air-gapped
  flow needs the pending tx to be exported to a watch-only machine,
  signed offline, then re-imported for submission. The callback is
  not portable.
- **Multisig coordination requires the pending tx to be
  inspectable, partially-signable, and aggregable across N
  participants.** The "yes or no" callback cannot express "I am one
  of N parties; here is my partial signature." The pending tx is a
  distributed object whose state evolves through partial signatures
  from multiple wallets; that is a multi-message protocol, not a
  single callback.
- **GUI fee adjustment requires the pending tx to be re-buildable
  with different fee parameters.** A user reviewing the proposed
  transaction may want to adjust the fee or re-balance the inputs.
  The callback would need a richer protocol that ends up being the
  two-phase model with extra wrapping.

The two-phase model handles the simple case slightly more verbosely
(three calls instead of one) but handles the complex cases
naturally. The complex cases are explicit project goals (Phase 2c
multisig, Phase 2d air-gapped). Optimizing for the simple case at
the cost of the complex ones is the wrong tradeoff.

Under the actor architecture (preceding entry), the two-phase model
expresses cleanly as `PendingTxEngine` messages. The actor owns
pending-tx state and can support partial signatures, fee
adjustment, and export as additional messages without breaking the
core build/submit/discard contract.

**Rejected alternatives.**

- *Single-phase send with confirmation callback
  (`send(request, confirm_fn) -> Result<TxHash>`).* Rejected on the
  three grounds above. The callback assumes one process, one
  signer, one fee decision; multisig and air-gapped break all
  three.
- *Hybrid (single-phase by default, two-phase only when the caller
  asks).* Doubles the API surface. Either the simple case uses the
  two-phase API verbosely (three calls), which is fine, or the
  simple case is so common it justifies a separate API, which it
  is not. Pick one model and stay with it.

**Reference.** The earlier *2026-04-25 — `PendingTx` lifecycle:
chain-state-tagged, reservation-bearing, three-method API* entry
(above in this log) pinned the build/submit/discard methods on
`Wallet<S>`. This entry pins the same protocol as the canonical
`PendingTxEngine` actor message protocol post-Stage-4 and confirms
the rejection of the alternative single-phase callback model
surfaced during the actor architecture decision. Preceding entry
*2026-04-27 — Engine architecture: actor model with staged
migration from composition*.

---

## 2026-04-27 — Engine binary boundary: pure message-passing over shared handle

**Decision.** The engine is accessed only via its actor mailbox.
`Arc<RwLock<Engine>>` does not appear at the binary boundary post-Stage-4.
The `shekyl-engine-rpc` server holds a multi-engine registry whose canonical
shape is `HashMap<EngineId, ActorRef<EngineActor>>` (kameo-native), or an
equivalent `Sender<EngineMessage>` for non-kameo callers. Per-engine
concurrency control is the mailbox; cross-engine isolation is the registry.
There is no shared-state wrapper around the engine.

**Why now.** Branch 2 (`feat/phase1-refresh-handle`) is the next code
work and commits a `RefreshHandle` Stage-4-invariance docstring. Pinning
Path B before Branch 2 cuts means that docstring is concrete (not
hedged): the post-Stage-4 plumbing is `ActorRef<RefreshActor>` /
mailbox-cancel-message / actor-published `watch::Receiver`, not "either
this or some shared-handle variant TBD." Settling later relocates the
ambiguity rather than reducing it.

**Rationale.** The prior `Arc<RwLock<Engine>>` pin (recorded above in
this log under *2026-04-25 — Locking discipline: `RwLock<Wallet>`,
writer-preferred, `&mut self` for mutators*, with a partial supersession
note added 2026-04-27) was load-bearing under composition: the lock was
the mechanism that allowed many concurrent readers while serializing
writes, since `&mut self` on the orchestrator otherwise blocked
everything. Three things changed since:

- **Shape B retired the synchronous-CLI use case.** The 2026-04-25 entry
  *"`shekyl-cli` as thin client to `shekyl-engine-rpc`, not embedded
  engine"* establishes that all user-facing surfaces are RPC-mediated
  and async-by-construction. The synchronous-blocking caller that
  benefited from the `RwLock`'s reader-writer semantics no longer
  exists in the V3 design. The remaining non-RPC Rust callers (tests,
  benches, fuzz) are non-blocking under `block_on` / `tokio::test`.
- **The actor architecture moved per-actor concurrency inside the
  actor.** Each actor processes its own message queue sequentially; a
  reader and a writer routing through the same actor are already
  serialized by the mailbox without any external lock. Wrapping the
  actor in an `RwLock` adds a second serialization layer that
  duplicates work the framework already does.
- **kameo's API explicitly targets the wrapper-free model.** `ask` /
  `tell` against `ActorRef<T>` is the documented entry point;
  per-actor sequential message processing is the documented
  guarantee; bounded mailboxes provide backpressure. Wrapping
  `ActorRef<T>` in `Arc<RwLock<…>>` fights the framework rather than
  using it.

What pure message-passing buys, beyond the audit-surface shrink: zero
lock contention by construction; the mailbox is the only serialization
point per engine; no `Arc<RwLock<…>>` boilerplate at every call site;
multi-engine support is many actors with many mailboxes (the registry
`HashMap` already supports this without a lock-per-engine); future
distribution across processes or machines is mechanical (the message
protocol is the wire protocol).

**Trade-offs (honest cost ledger).** Three real costs, none a structural
blocker:

1. **Test ergonomics.** Branch 1's integration tests in
   [`rust/shekyl-engine-core/src/engine/refresh.rs`](../rust/shekyl-engine-core/src/engine/refresh.rs)
   (around line 1587+) hold the engine directly and call `refresh`
   synchronously. Stage 4 rewrites these to spawn the actor topology,
   send messages, and `await` results — roughly 2× boilerplate per test.
   The cost is real but bounded; tests written against the actor model
   from the start (Stages 2, 3, 5) avoid it entirely.
2. **Re-entrancy discipline burden.** Cross-leaf data flow that needs
   information from a sibling actor (the canonical case: `LedgerEngine`
   needing view-key access from `KeyEngine` to recognize incoming
   outputs during `apply_scan_result`) cannot use `ask` upward without
   risking deadlock if the caller already holds an `ask` waiting on the
   target. Resolution: the cross-leaf immutable-data pattern below.
3. **Pure-CPU operations paying actor-dispatch latency for nothing.**
   Operations like `validate_address`, `derive_subaddress`,
   `encode_address` are pure functions of their arguments and do not
   benefit from actor encapsulation. Resolution: the free-function vs
   message boundary below; these stay free functions, not actor
   messages.

**Free-function vs message boundary.** Without an explicit criterion,
every future operation prompts the question "is this an actor message or
a free function?" and the answer drifts. The criterion is mechanical and
observable from the code surface:

> A function is a free function if and only if it neither reads nor
> mutates engine state. Otherwise it is an actor message.

Free functions live at module level in `shekyl-engine-core` (or the
appropriate domain crate — `shekyl-crypto-pq`, `shekyl-address`,
`shekyl-tx-builder`, etc.) and are callable without spawning or
addressing the actor. Actor messages are dispatched via `ask` / `tell`
against `ActorRef<EngineActor>` (or the relevant sub-actor) and run
inside that actor's `Message::handle` method.

Examples on each side of the line:

- **Free functions** (no engine state required):
  - `validate_address(addr: &str) -> Result<…>`
  - `derive_subaddress_pubkey(view_pub, spend_pub, idx) -> SubaddressPub`
  - `encode_address_bytes(parts) -> Vec<u8>` / `decode_address(s) -> Address`
  - `parse_payment_id(s) -> Result<PaymentId, _>`
  - Pure crypto-PQ helpers (key-blob construction, AEAD wrap/unwrap of
    caller-provided keys, signature verification of caller-provided
    payloads)
- **Actor messages** (engine state required):
  - `get_balance(...)`, `list_transfers(filter)`, `refresh_status()`
    — read-side, query the actor's owned state
  - `build_pending_tx(...)`, `submit_pending_tx(id)`,
    `discard_pending_tx(id)` — write-side, mutate pending-tx pool
  - `start_refresh(opts)` — write-side, claims the refresh slot and
    spawns the producer
  - `engine_lock()` — write-side, transitions capability and zeroes
    secrets
  - Anything that returns the engine's height, block hash, transfer
    history, or pending state

The line is enforced by the type system. A free function takes its
inputs as parameters and returns outputs; it has no reference to engine
state and cannot accidentally read it. An actor handler runs only inside
`Message::handle` on the actor type and cannot accidentally bypass the
mailbox. A future architect adding an operation answers one question:
*does this operation need engine state?* If no, free function. If yes,
message.

**Re-entrancy discipline.** The actor topology is a directed acyclic
graph rooted at the RPC entry point:

```
RpcActor → EngineActor → { KeyEngine, LedgerEngine, RefreshEngine,
                           PendingTxEngine, DaemonEngine,
                           PersistenceEngine, StakeEngine,
                           ArchivalEngine (Stage 5) }
```

Rules:

- **`ask` is restricted to DAG-downward calls.** A higher-tier actor
  may `ask` a lower-tier actor; the reverse is forbidden. Lower-tier
  actors never block waiting for higher-tier actors to respond.
- **`tell` is safe in any direction**, including notifications from
  leaves back to the engine actor (e.g., scanner-progress publishes,
  daemon-disconnect notifications). `tell` does not block the sender
  on the receiver's processing.
- **Forward chains (`ctx.forward(A → B → C)`) are forbidden.** Per
  kameo issue #306, nested `ForwardedReply` panics on error
  propagation. Cross-actor delegation uses direct `ask`, never
  multi-hop forward.
- **Test fixtures install a tracing-based watchdog** that fires when an
  `ask` call exceeds a configured timeout, surfacing potential
  deadlocks in CI rather than at runtime.
- **Code review enforces the no-cycle invariant.** A new `ask` call
  whose target is upstream of the caller in the DAG is rejected.

**Cross-leaf immutable-data pattern.** The DAG topology works only
because cross-leaf dependencies on **immutable** engine state are
resolved at construction-time, not at message-send-time. The discipline:

> Immutable engine state is passed to leaf actors at spawn-time as
> constructor parameters. There is no `ask` path to fetch it. Mutable
> engine state is queried via per-operation messages on the actor that
> owns it.

This is compiler-enforced: a leaf actor's `new(...)` signature pins
which immutable fields it requires; the mailbox protocol contains no
message variant for "fetch view key from `KeyEngine`" because every
`LedgerEngine` instance was constructed with the view key it needs.
There is no `ask` path to add later, because no message exists.

**Construction-time-passed (immutable for the engine's lifetime epoch):**

- View keys (private and public)
- Spend public keys
- Network parameters (mainnet / testnet / stagenet, hard-fork floor)
- Capability mode (`Full`, `ViewOnly`, `HardwareOffload`)
- Signer kind (`EngineSignerKind`: software / hardware / multisig)
- Engine ID (stable across the engine's lifetime)
- File-format version metadata

**Per-operation message (mutable, may change across calls):**

- Synced height, last-block hash
- Balance (per subaddress, per asset)
- Transfer history
- Pending-tx pool state
- Refresh status / progress
- Mempool view (when relevant)
- Multisig negotiation state

A capability-mode *change* (e.g., `engine_lock` transitioning the engine
from `Full` to a zeroed-secrets state) is itself a message, but the
*resulting* capability is then immutable for the new lifetime epoch
which begins when the engine is next opened. Re-spawn at that boundary;
the new leaves get the new immutable state at construction.

The dividing line is "set once at spawn, never changes within this
lifetime epoch" vs "set or mutated by message handlers." A future field
addition asks the same mechanical question: *is this set once and
immutable?* Constructor parameter. Otherwise: actor field, accessed via
message handler.

**kameo-specific constraints.**

- **Pin `kameo >= 0.20.0`** in `Cargo.toml`. Supervision support shipped
  2026-04-07; recent deadlock fixes landed in v0.19.x and v0.20.0. The
  exact version pin and any necessary patch-level cap land with Stage 2
  (the first commit that adds `kameo` as a dependency) per the
  FOLLOWUPS entry below.
- **Avoid multi-hop `ctx.forward(A → B → C)` chains.** kameo issue #306
  is an acknowledged unresolved limitation: nested `ForwardedReply`
  panics on error propagation. Use direct `ask` between actors,
  never forward chains. This aligns naturally with the no-cycle DAG.
- **Use bounded mailboxes with backpressure**, not unbounded. Memory
  pressure under producer storms otherwise. Default sizing is chosen
  per-actor at implementation time and documented in the actor's
  module-level rustdoc.
- **MSRV verification.** kameo requires Rust ≥ 1.88. Verify the Shekyl
  workspace MSRV alignment before pinning kameo (FOLLOWUPS entry below
  tracks this gate).

**Rejected alternatives.**

- **Path A — preserve the shared-handle wrapper alongside the actor.**
  Rejected: forecloses the cleanliness benefit; requires
  `Arc<RwLock<Engine>>` boilerplate that the actor framework explicitly
  makes unnecessary; duplicates per-actor serialization that the
  mailbox already provides; was the original framing in the
  *Engine architecture: actor model with staged migration from
  composition* entry above, superseded by this entry under Shape B
  reasoning.
- **Hybrid — snapshot reads bypass the mailbox via a shared-handle
  side-channel.** Pragmatic compromise that keeps a shared handle for
  read-side concurrency. Rejected for V3: at our scale the
  read-concurrency benefit is invisible against a sequential-mailbox
  baseline; if profiling later reveals contention, snapshot reads can
  be added as accessor methods on the engine actor without a wrapper
  (`fn snapshot(&self) -> EngineSnapshot { … }` returning a clone of
  the immutable bits the read needs). Adding it under message-passing
  later is mechanical; removing the wrapper after callers depend on it
  is not.
- **Per-request engine open.** Already rejected in the actor-architecture
  entry above on different grounds (KDF cost, ledger reconstruction
  cost, cache-key-includes-password attack surface, stateful pending-tx
  fights per-request model). Reaffirmed here: per-request open does not
  solve the wrapper question; it deletes the engine entirely between
  requests, which has separate problems.

**Verification.** kameo v0.20.0 is documented to support per-actor
sequential message processing via `ask` / `tell` against `ActorRef<T>`,
with bounded mailboxes and tower-style middleware. Framework
documentation: <https://docs.rs/kameo/latest/kameo/>. Source repository:
<https://github.com/tqwewe/kameo>. Issue #306 (multi-hop forward
limitation) is the known constraint that shapes the no-forward-chain
discipline above.

**Cross-references.**

- *2026-04-25 — `shekyl-cli` as thin client to `shekyl-engine-rpc`,
  not embedded engine* (Shape B): the load-bearing premise that
  retired the synchronous-blocking caller.
- *2026-04-27 — Engine architecture: actor model with staged
  migration from composition* (above): amended in this same commit
  to reflect Path B's narrowing of Stage 4 scope and removal of the
  outer shared-handle wrapper.
- *2026-04-25 — Locking discipline: `RwLock<Wallet>`,
  writer-preferred, `&mut self` for mutators*: forward-pointer chain
  through the 2026-04-27 actor-architecture supersession, now also
  superseded by this entry for the post-Stage-4 boundary specifically.
- `docs/FOLLOWUPS.md` — kameo version pin / MSRV alignment / bounded
  mailbox sizing entry under V3.0 (added in this same commit).
- `docs/FOLLOWUPS.md` — engine-actor snapshot-read accessor entry
  (deferred; lands when profiling justifies it).

---

## 2026-04-27 — `RefreshHandle` (Phase 2a Branch 2) ships transitional `Arc<RwLock<Engine>>` under Path B

**Status.** Decided 2026-04-27 (scope-closing entry for Phase 2a
Branch 2). Implements the cancel-on-drop / one-at-a-time / progress-
channel / push-completion handle decided in *2026-04-25 —
`RefreshHandle`: cancel-on-drop RAII, one-at-a-time, scanner
checkpoints between blocks*. Lands under the message-passing
boundary decided in *2026-04-27 — Engine binary boundary: pure
message-passing over shared handle*; this entry pins the
transitional shape.

**Decision.** Branch 2's `Engine::start_refresh` ships against
`Arc<tokio::sync::RwLock<Engine<S>>>` rather than against a kameo
`ActorRef<Engine<S>>`. The handle's external surface
(`progress`, `cancel`, `is_running`, `async fn join`) is locked in
its Stage-4 form — it is not changing across the actor migration.
The internal seam is the only thing migrating.

**Concretely.**

- The producer task spawned by `start_refresh` takes
  `Arc<RwLock<Engine<S>>>`. It acquires the read lock briefly
  (clone the daemon, take a `LedgerSnapshot`), drops the lock,
  runs `produce_scan_result` without holding any borrow, then
  acquires the write lock to call `apply_scan_result`. The lock is
  never held across an `await` of the long-running scan. This is
  the snapshot-merge contract from *2026-04-26 — Snapshot-merge-
  with-retry semantics for `Wallet::refresh`* expressed under the
  shared-handle.
- The handle's four channel ends (completion `oneshot`, progress
  `watch`, `CancellationToken`, producer `JoinHandle`) and its
  `RefreshOptions` carry no reference to the engine — they are the
  primitives that the future actor migration will plumb through
  kameo's `ask` and effect channels. Nothing on the
  `RefreshHandle` API changes when the seam moves.
- `RefreshSlot` (newtype around `Arc<AtomicBool>`) is owned by the
  engine and cloned into the producer task as `_slot_guard`. The
  guard releases the slot on task exit (success / error /
  cancellation), so the slot is self-healing across all task-exit
  paths. Concurrent `start_refresh` returns
  `RefreshError::AlreadyRunning` deterministically.
- `Drop for RefreshHandle` is cancel-only: it fires the shared
  `CancellationToken` and lets fields drop in declaration order.
  Slot release lives on task exit, not on handle drop, so a forced
  `mem::forget` leaks the slot guard but the cancel contract
  remains `Drop`-scoped (corner-case test coverage in
  `mod refresh_handle_tests`).

**Why ship transitional rather than wait for the actor.** The
actor-architecture entry calls for staged migration; the binary-
boundary entry retires the wrapper at the binary surface only.
Stage-1/Stage-2 internal call sites (which is everything in V3.0)
remain inside the engine library, where a shared handle is the
natural compositional shape. Forcing a kameo `ActorRef` for in-
process callers before the binary surface is even built would
both invert the migration order and pin handle semantics against
a runtime contract that hasn't been chosen yet. The transitional
shape lets Branch 2 close on the handle surface, which is what
downstream code (the cli, the rpc, the gui) needs to compile
against; the actor migration replaces the `Arc<RwLock<Engine>>`
parameter without touching any of that downstream code.

**What is not decided here.** The kameo cutover timing, the
mailbox sizing, the per-message error envelope shape, and the
`EngineSnapshot` accessor for read-only observers — all of those
are tracked in `docs/FOLLOWUPS.md` against the actor-migration
work. This entry only pins what Branch 2 ships now.

**Cross-references.**

- *2026-04-25 — `RefreshHandle`: cancel-on-drop RAII, one-at-a-
  time, scanner checkpoints between blocks*: the handle-shape
  decision Branch 2 implements.
- *2026-04-26 — Snapshot-merge-with-retry semantics for
  `Wallet::refresh`*: the producer/merge contract the handle
  wraps; Branch 1 shipped the synchronous entry point, Branch 2
  ships the async handle around the same contract.
- *2026-04-27 — Engine binary boundary: pure message-passing over
  shared handle*: the boundary this transitional shape lives
  under.
- *2026-04-27 — Engine architecture: actor model with staged
  migration from composition*: the future seam this transitional
  shape closes the gap toward.

---

## 2026-05-26 — Stage 1 PR 5 `PendingTxEngine`: Round 2 / Round 3 binding-form pins (R-residuals + segment-2h state shape + segment-2i ecosystem audit)

**Decision.** The `PendingTxEngine` Stage 1 surface is pinned at
the Round-3-closed shape per
[`docs/design/STAGE_1_PR_5_PENDING_TX_ENGINE.md`](completed/STAGE_1_PR_5_PENDING_TX_ENGINE.md).
The corresponding amendment to
[`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`](V3_ENGINE_TRAIT_BOUNDARIES.md)
§2.4 lands in PR 5 commit C0 (doc-only). Phase 1 implementation
proceeds on the short-lived branch
`feat/stage-1-pr5-pending-tx-engine` against this surface as the
eight-commit C0–C8 decomposition.

This entry consolidates the binding-form pins from Round 2's
segments 2b–2g (R-residual closures) and the post-Round-3-readiness
substrate refinements of segments 2h (actor-state-shape) and 2i
(wider-ecosystem-lessons audit). The design doc holds the
substrate; this entry captures the load-bearing decisions and
the cross-reference back to the design's section anchors so they
survive the chat-log they were decided in.

### R-residual binding-form pins (segments 2b–2g)

- **R11 (b) — signing-actor split.** `LocalSigner` (Stage 1) /
  `SigningActor` (Stage 4) is the sole holder of spend material;
  `LocalPendingTx` / `PendingTxActor` delegates via a narrow
  `Signer` trait (Stage 1) / mailbox surface (Stage 4). The
  Round 1 working disposition leaning (a) — `PendingTxActor` holds
  spend material itself, "matches PR 4 R4's instance-scoped
  pattern" — was identified in segment 2b as the
  cost-benefit-defer-to-later anti-pattern recurring in a
  residual (per
  [`16-architectural-inheritance.mdc`](../.cursor/rules/16-architectural-inheritance.mdc)):
  the cost-asymmetry argument that justified PR 4 R4's tactical
  (a) does not apply to PR 5 R11 because `LocalPendingTx` does
  not yet exist (the choice is the same cost either way; we are
  designing one or the other from scratch, not moving from one
  to the other). HW-wallet integration in V3.x plugs into the
  existing architecture as an alternative `Signer` impl
  (`HardwareSigner`) — substitution, not refactor. The
  segment-2b §5.4 R11 closure records the full rationale.

- **R12 (a) — content-derived `SnapshotId`.** Stage 1's
  `LocalPendingTx` derives `SnapshotId` from
  `LedgerEngine::snapshot()` (the pre-existing trait method)
  rather than via a cross-trait synchronous-query amendment to
  `LedgerEngine` (the seed-projected Phase 0c
  `current_snapshot_id() -> SnapshotId` method). Closes the
  cross-trait coupling residue identified in Round 1 by
  resolving snapshot-identity *flow* into the actor-mesh
  diagnostic-stream surface (Phase 0g
  `LedgerDiagnostic::SnapshotMerged` for actor consumers) rather
  than a new synchronous trait method. **Phase 0c is removed
  from the Phase 0 enumeration**; no Phase 1 commit decomposition
  entry. Segment-2d §5.4 R12 (a) closure records the
  trait-surface load-bearing coupling does not exist at V3.0 or
  in any V3.x trajectory currently named.

- **R2 — `SnapshotId` 16-byte content-addressed digest.** The
  opaque token is `[u8; 16]` derived from `LedgerSnapshot`'s
  deterministic fields via `shekyl-crypto-hash::cn_fast_hash`
  (Keccak-256 with original padding) truncated to the first 128
  bits, domain-separated by the prefix `b"shekyl-snapshot-id-v1"`.
  *(Superseded by the 2026-08-11 SA-3c entry later in this log:
  the digest is now cSHAKE256 with `b"shekyl/snapshot-id-v1"` as
  the customization.)*
  The hash-primitive choice is `cn_fast_hash` (revised from a
  prior `sha2`-based binding) per the
  [`17-dependency-discipline.mdc`](../.cursor/rules/17-dependency-discipline.mdc)
  workspace-state reuse rule against the actual production-dep
  graph: `sha2` in `shekyl-engine-core` is `optional = true` in
  `[dependencies]` and bare in `[dev-dependencies]`;
  `shekyl-crypto-hash` is unconditional in `[dependencies]`.
  Security rationale is bounded-population second-preimage
  resistance, not generic collision resistance — the wallet
  observes ≪ 2⁴⁰ snapshots over its operational lifetime
  (≤ ~10⁷ over 100 years), and the impact bound under
  successful attack is at-most "wallet's submit-staleness check
  passes incorrectly against a daemon-injected snapshot
  replacement; the wallet submits a tx valid against the prior
  snapshot; the daemon could have rejected the tx anyway via
  `DoubleSpend` if the prior snapshot's outputs are now spent
  on-chain. No consensus violation; no wallet-state corruption
  that refresh cannot reconcile." Segment-2d §5.4 R2 closure
  records the full security framing; the design doc's §4 Phase
  0b carries the Copilot-fix follow-up revision.

- **R8 — `DiscardReason::TTLAutoDiscard` variant + V3.x
  `ReservationTTLActor` composition closure.** The TTL-aging
  enforcement lives in a V3.x `ReservationTTLActor` topology
  slot consuming `Tick` messages and re-emitting `Discard`
  messages to `PendingTxActor`. The discard reason taxonomy
  pins a `TTLAutoDiscard` variant for the auto-discard emission
  path; no V3.0 in-process emitter (the V3.0 `LocalPendingTx`
  does not run the TTL background scan). Pre-V3.x test
  fixtures hand-roll the call to exercise the variant.
  Segment-2e §5.4 R8 closure records the composition rationale.

- **R9 — Two-stage submit flow with daemon-side authority for
  Finding-2 ambiguous outcomes.** The `submit` handler decomposes
  into (a) pre-daemon staleness check + collection move
  (`consumer_held → in_flight`); (b) daemon round-trip; (c)
  post-daemon collection-moves table per `TerminalErrorKind` /
  `AmbiguousErrorKind`. For `AmbiguousErrorKind` outcomes
  (DaemonTimeout / DaemonUnavailable), the rid stays in
  `in_flight` and the engine emits
  `SubmitPendingResolution { rid, tx_hash, kind }` (Finding 2:
  the daemon owns the resolution authority; the wallet must
  not unilaterally release outputs while the daemon may still
  resolve the tx). Segment-2f §5.4 R9 closure records the
  staleness-then-daemon flow; segment-2h §5.6.4 P4
  collection-moves table refines the post-daemon shape under
  the (γ) lean state.

- **R13 (b) — `OutputSelector` trait seam.** Output selection
  is a trait surface (`Phase 0i`) rather than a free function:
  `Wallet2GreedySelector` is the V3.0 default; V3.x alternatives
  (`RandomizedSelector`, `EntropyMaximizingSelector`) land per
  the FOLLOWUPS R13 entry without changes to `LocalPendingTx`.
  Segment-2c §5.4 R13 closure records the trait-narrow shape;
  selection-algorithm details are the impl's responsibility,
  not the trait surface's.

- **R15 (b) — `SubmissionStrategyActor` topology slot.** Stage 4
  reserves an actor-topology slot between `PendingTxActor` and
  `DaemonEngine` for submission strategies (`DirectStrategy`,
  `JitteredSubmissionStrategy`, `CircuitRotationStrategy`,
  `BroadcastStrategy`, `BatchedStrategy`). V3.0's
  `LocalPendingTx` calls `DaemonEngine::submit_tx()` directly
  with no intermediate actor (the `DirectStrategy` is implicit
  in the direct call); the trait surface does not grow at
  V3.0. V3.x consumer-actor PRs land the
  `SubmissionStrategyActor` itself; **no Phase 1 commit
  decomposition entry** for the slot at V3.0 (forward-looking
  documentation pin). Segment-2c §5.4 R15 closure records the
  forward-template.

- **R16 (b) — `FeeEstimator` trait seam.** Fee estimation is a
  trait surface (`Phase 0j`) rather than a hardcoded call:
  `DaemonRecommendationEstimator` (asks the daemon via
  `DaemonEngine::get_fee_estimates`) is the V3.0 default;
  `ExplicitFeeEstimator` is a V3.0 alternative for
  wallet-UI / API explicit-fee workflows; `WalletSideEstimator`
  is the V3.x privacy-enhancing implementation analyzing
  `LedgerEngine` historical block-fee distribution. R16 (c)
  (the privacy-driven V3.0-lift evaluation) **does not lift to
  V3.0**; lands as a coordinated `LedgerEngine` +
  `FeeEstimator` PR in V3.x per segment-2d §5.4 R16.

- **R17 (a) — Drop-on-close for in-flight reservations.** When
  the wallet closes with `in_flight` reservations outstanding,
  the engine drops the reservation set; consumer learns at
  `outstanding()` poll time that the set is empty. The
  alternative (R17 (b) encrypted-persistence-on-close + drop-on-
  open) is rejected at V3.0 per `21-reversion-clause-discipline.mdc`'s
  rejection-with-reopening shape: the V3.0 disposition is "no
  in-flight persistence"; the V3.x FOLLOWUPS entry tracking
  encrypted-persistence opt-in carries the reopening criteria
  (demonstrated need + threat-model review +
  `AUDIT_SCOPE.md` amendment). Segment-2c §5.4 R17 closure
  records the rejection rationale.

### Segment-2h state-shape refinement (2026-05-26)

- **(γ) lean three-collection state shape.** The
  `PendingTxState` aggregate holds `output_locks: HashMap<OutputId,
  ReservationId>`, `consumer_held: HashMap<ReservationId,
  Instant>`, `in_flight: HashMap<ReservationId, InFlightSubmit>`,
  and `current_snapshot: SnapshotId`. The segment-2g working
  `ReservationState { Active | SubmitPendingDaemonAck | Resolved }`
  enum + `Reservation::state: ReservationState` field are
  **dissolved into collection membership** (per the
  refusal-forever-vs-reject-with-reopening framing in
  [`21-reversion-clause-discipline.mdc`](../.cursor/rules/21-reversion-clause-discipline.mdc));
  the rid's lifecycle is encoded by which collection it is in
  (or none/gone). Reopening criterion: a load-bearing consumer
  emerges that requires explicit state-projection beyond
  collection-membership inspection — none identified at V3.0;
  none anticipated in V3.x. Design doc §5.6.2 / §5.6.3 holds the
  substrate.

- **`SubmitErrorKind` split into `TerminalErrorKind` +
  `AmbiguousErrorKind`.** Type-correctness motivation: the
  unified enum conflated the lifecycle distinction (reservation
  gone vs. reservation still in `in_flight` per the P4
  collection-moves table); consumer code matching the unified
  enum needed wildcard arms to handle lifecycle distinctions
  that the type system already knows about. The split exposes
  the distinction; consumers match on
  `SubmitError::DaemonRejectedTerminal` vs.
  `SubmitError::DaemonAmbiguous` and the type system enforces
  correct handling of each. Design doc §5.6.4 P4 holds the
  collection-moves table; §4 Phase 0a holds the enum block.

- **`PendingTxDiagnostic::SubmitFailed` removal +
  `SubmitPendingResolution` addition.** Under the P4
  collection-moves table, no surviving emission site for the
  unified `SubmitFailed` variant exists: terminal errors emit
  via `Discarded { rid, DaemonRejectedTerminal { kind } }` on
  the discard-side; ambiguous errors emit via the new
  `SubmitPendingResolution { rid, kind }` on the submit-side.
  The lifecycle-class distinction is load-bearing on the
  emission side too, parallel to the type-correctness motivation
  for the error-return-side split.

- **Lazy R5 preservation with `DiscardReason::SnapshotRotationAutoDiscard`
  removed at V3.0.** Snapshot rotation drives no automatic
  collection moves at V3.0; consumer learns at submit-time via
  `SubmitError::SnapshotInvalidated`. The eager-discard
  alternative (rotate-time auto-release of stale `consumer_held`
  reservations) is rejected at V3.0 per the
  `21-reversion-clause-discipline.mdc` shape; V3.x FOLLOWUPS
  reopening trigger reintroduces the variant alongside
  selective-discard substrate. Design doc §5.6.5 F5+F6 / §5.6.6
  P9 record the substrate.

- **F1–F8 + P1–P9 dispositions.** The full adversarial-pass
  finding set (F1 staleness-detection asymmetry; F2
  ownership-boundary discipline; F3 sensitive-material discipline
  in `Signer::Error` / `FeeEstimatorError` / `OutputSelectorError`;
  F4 caller-side subset re-verification; F5+F6 temporal- and
  distributional-projection discipline; F7 per-collection TTL
  config; F8 R10 dissolution by composition) and the
  internal-state probe set (P1–P9 covering collection-moves,
  handler-atomicity, staleness-detection symmetry under Stage 4
  mailbox-FIFO, etc.) are recorded per §5.6.5 / §5.6.6 / §5.6.7
  of the design doc.

- **Phase 0l — `ReservationTTLConfig { consumer_held, in_flight }`.**
  Per-collection TTL configuration with `Default` impl yielding
  uniform `DEFAULT_RESERVATION_TTL`. The per-collection shape
  admits V3.x `ReservationTTLActor` per-collection aging
  policy (age-from-creation vs. age-from-submission) without
  locking V3.x into uniform-TTL. F7 disposition.

### Segment-2i wider-ecosystem-lessons audit (2026-05-27)

The segment-2i audit ran the post-segment-2h surface against
seven what-the-wallet-ecosystem-has-taught items (G1–G8). The
five V3.0 substrate dispositions land at PR 5; three V3.x
FOLLOWUPS dispositions defer to subsequent PRs. Discipline-
citation matrix per design doc §5.6.9; G1–G5 V3.0 dispositions
per §5.6.10; G6–G8 V3.x FOLLOWUPS per §5.6.11.

- **G1 — Mempool eviction.** (REJECTED 2026-12-07: the variant, the
  method and the actor are deleted; "Mempool eviction ends no send"
  below. The `tx_hash` projection stays.) Diagnostic-stream variant
  (`DiscardReason::MempoolEvicted`) + projection field
  (`tx_hash: TxHash` on `PendingTxDiagnostic::SubmitSucceeded`
  and `SubmitPendingResolution`) + new narrow
  `PendingTxEngine::signal_mempool_evicted(rid)` trait method
  (Phase 0m) with F2 ownership-boundary adjudication doc-
  comment. The narrow-vs-wide method-shape question is
  adjudicated per-method: each new "consumer signals terminal"
  candidate gets its own narrow method and its own F2
  adjudication entry (a wider `signal_external_terminal(rid,
  reason)` shape would silently admit decision-class signals;
  the narrow shape preserves the per-method F2 adjudication
  grep-ability that the wider shape forecloses). The V3.x
  `MempoolMonitorActor` (FOLLOWUPS entry) is the natural
  producer; pre-V3.x test fixtures hand-roll the call.

- **G2 — Long-range reorg of confirmed txs.** Disposed as
  `LedgerDiagnostic`-domain out-of-`PendingTxEngine`-scope. The
  V3.0-accepted UX surface is parallel to F8 (the wallet's
  next refresh reconciles the local ledger; the user sees the
  confirmed tx state revert via the refresh-side
  `RefreshSummary`). The R5 scope-extension to "long-range
  reorg of confirmed txs" is **named and rejected** per
  `21-reversion-clause-discipline.mdc`'s shape; reopening
  criterion: a load-bearing consumer emerges that needs
  in-`PendingTxEngine`-state visibility into reorgs of
  confirmed txs — none identified. Design doc §5.4 R5 +
  §5.6.10 G2 records the disposition.

- **G3 — Transaction replacement / fee-bump.** Structurally
  rejected per `00-mission.mdc` priority-ordering-not-magnitude
  framing: transaction replacement contradicts the
  privacy-priority commitment (fee-bump replacement is a
  fingerprintable transaction lifecycle pattern that fails
  FCMP++ membership-proof unobservability; the
  fingerprint-vs-stuck-tx-recovery trade is the classic
  priority-1-vs-priority-3 conflict the hierarchy
  arbitrates). The disposition's reopening criteria are
  sharpened to **two named criteria** per
  `21-reversion-clause-discipline.mdc`: (a) FCMP++ fingerprint-
  unobservability cryptographic analysis demonstrates
  replacement is non-fingerprintable under the threat model,
  OR (b) R16's V3.x `WalletSideEstimator` telemetry
  demonstrates fee-estimation insufficiency at a
  user-impact-significant rate that re-classifies stuck-tx-
  recovery from priority-3 UX to priority-1
  security/integrity. The disposition lands as new §5.4 R18
  closure in the design doc.

- **G4 — HW-wallet signing latency under Stage 4.** Stage 4
  multi-step submit pattern: `submit_start` → `submit_signed`
  → `submit_completed` self-continuation with deferred-reply
  semantics to absorb the HW-wallet signing-latency window
  (5–30s for user confirmation) and the daemon-round-trip
  window without blocking the actor's main mailbox. The
  Stage 4 actor-migration PR's framework-selection pre-flight
  MUST confirm deferred-reply substrate support; if no
  candidate framework supports it, G4's disposition reopens at
  the framework-selection altitude (NOT retroactively against
  PR 5). PR 5's V3.0 trait surface stays synchronous
  (`fn submit(&self, ...) -> Result<TxHash, SubmitError>`)
  regardless. Design doc §5.0.1 holds the multi-step substrate.

- **G5 — Output maturity filtering.** Disposed as `LedgerEngine`
  trait-contract domain forward-template per design doc §5.6.10
  G5. The `OutputSelector` receives only mature outputs by
  construction (the `LedgerEngine`-side `mature_outputs()` is
  the canonical mature-output enumeration); `PendingTxEngine`
  has no maturity-filtering responsibility. FOLLOWUPS amendment
  on the `LedgerEngine` area carries the V3.x maturity-filter
  forward-template.

- **G6 / G7 / G8 — V3.x FOLLOWUPS.** Tx-confirmation tracker
  actor (G6), cancel-build refinement (G7), wallet-locked-during-
  `in_flight` (G8) land as `docs/FOLLOWUPS.md` entries with
  named target versions and substrate-anchored reopening
  criteria. Design doc §5.6.11 records the V3.x dispositions;
  the FOLLOWUPS entries themselves carry the per-item
  triggers.

### Phase 0 enumeration (Round 3 close)

Phase 0a (`SubmitError` + split-kind enums + `PendingTxError`),
Phase 0b (`SnapshotId` + `cn_fast_hash` derivation), Phase 0d
(`Reservation` shape with `extensions: Vec<ReservationExtension>`
extensibility seam per R14), Phase 0e (lifecycle prose under
(γ) lean shape), Phase 0f (`PendingTxDiagnostic` + sink-bound
constructor parameter), Phase 0g (`LedgerDiagnostic::SnapshotMerged`
variant stub — deferred to V3.x consumer-actor PR), Phase 0h
(`Signer` trait), Phase 0i (`OutputSelector` trait), Phase 0j
(`FeeEstimator` trait), Phase 0k (`SubmissionStrategyActor`
topology slot — V3.0-reserved), Phase 0l (`ReservationTTLConfig`
per-collection TTL), Phase 0m (`signal_mempool_evicted` trait
method; REJECTED 2026-12-07, "Mempool eviction ends no send"). Phase 0c is **removed** (R12 (a) closure).

**Cross-references.**

- *2026-04-27 — Engine architecture: actor model with staged
  migration from composition*: the actor-mesh framing that
  Round 1 (§5.0) closed PR 5's load-bearing question against.
- *2026-04-27 — Pending-tx protocol: two-phase
  build/submit/discard over single-phase callback*: the
  protocol pin that PR 5's `PendingTxEngine` trait surface
  is the Stage-1-and-Stage-4 invariant of.
- *2026-04-27 — Engine binary boundary: pure message-passing
  over shared handle*: the binary boundary that
  `LocalPendingTx`'s Stage 4 cutover (`PendingTxActor` actor
  body) preserves.
- *2026-04-25 — `PendingTx` lifecycle: chain-state-tagged,
  reservation-bearing, three-method API*: the original PR 5
  R-set seed; closed across Round 2 / Round 3 segments at this
  entry.
- [`docs/V3_ENGINE_TRAIT_BOUNDARIES.md`](V3_ENGINE_TRAIT_BOUNDARIES.md)
  §2.4 — the PendingTxEngine trait-surface spec; PR 5 commit
  C0 lands the §2.4 amendment.
- [`docs/design/STAGE_1_PR_5_PENDING_TX_ENGINE.md`](completed/STAGE_1_PR_5_PENDING_TX_ENGINE.md)
  — the full PR 5 design doc, including §4 (Phase 0a–0m
  binding-form enumeration), §5.0.1 (state-shape and Stage 4
  substrate), §5.0.2 (diagnostic stream + enum block),
  §5.0.3 (DiagnosticSink contracts), §5.4 (R-residual
  closures including R18 G3 closure), §5.6.* (segment-2h /
  segment-2i substrate), §7.X (the eight-commit C0–C8 Phase 1
  decomposition).
- `docs/FOLLOWUPS.md` — the V3.x entries that the
  reversion-clause dispositions in this PR queue against
  (G1 `MempoolMonitorActor`; G3 transaction-replacement
  rejection; G6 `TxConfirmationTrackerActor`; G7 cancel-build;
  G8 wallet-locked-during-`in_flight`; G5 `LedgerEngine`
  maturity-filter forward-template; G2 `LedgerDiagnostic::TxReorgedOut`
  amendment).

---

## 2026-05-31 — KeyActor runtime hosting: require-ambient, not engine-owned

**Decision.** `KeyEngineHandle::spawn` (the Stage-2 `KeyActor` spawn point in
`assemble`) **requires an ambient Tokio runtime and asserts it** — present →
`tokio::spawn` the actor onto it; absent → `panic!` with a contract message.
The engine owns no runtime. This reverses the same-day Round-7 "ambient-or-owned"
disposition, which built and stored a single-worker multi-thread runtime in a
`KeyActorRuntimeHost` when no ambient runtime existed.

**Rationale.** The owned-runtime path mirrored `drive_persistence`'s
flavor-branch, but that resemblance is a false friend: `drive_persistence` is
**one-shot** (run a future to completion on a worker thread, drop the runtime,
return), so its owned runtime lives and dies inside one synchronous call. The
`KeyActor` is **long-lived** — it never completes, so its runtime must be stored
and dropped when the handle drops. A Tokio runtime **cannot be dropped from
within an async context** ("Cannot drop a runtime in a context where blocking is
not allowed"), and in production the `Engine` is created and dropped *inside* the
ambient runtime (async RPC server / CLI), so an `Engine` owning a nested runtime
would panic on drop in exactly the production scenario the owned path was meant
to serve. The flavor-branch also mis-handled current-thread ambients (every
`#[tokio::test]`): they fell into the owned branch and built a runtime while
already inside an async context — a nested-runtime panic. An actor is an async
task by definition; introducing it makes the open path's runtime-agnosticism
impossible rather than breaking a preservable property, so asserting the
requirement is the honest shape. It preserves the by-construction
no-`&AllKeysBlob`-escapes property and carries no drop-panic landmine.

**Alternatives rejected.** (a) *Owned runtime* — the drop-panic above. (b)
*Force the sync `create`/`open_full` API async* — a frozen-surface change with
FFI + all-caller ripple, contradicting the deliberately-sync lifecycle. (c)
*Lazy-spawn at first async use* — retained only as the **reversion clause**: it
reopens if a production caller must construct the `Engine` from a context where
no runtime exists and cannot be made to exist, and is recorded explicitly as a
by-construction → by-timing weakening of the §binding-constraint, not adopted
silently.

**Cargo consequence (decoupled).** Under require-ambient the spawn needs only
`rt` (`kameo`'s spawn is `tokio::spawn`, hosted by any flavor). `rt-multi-thread`
is promoted to production `[dependencies]` as an **independent** fix for the
pre-existing `drive_persistence::block_in_place` feature-unification bug, not as
a spawn entailment.

**Caller/test migration.** Tests reaching `spawn` use `#[tokio::test]`; sync
tests that drive a post-create method forbidding an ambient runtime (e.g.
`refresh(&opts, handle)` → `Handle::block_on`) stay plain `#[test]` and enter a
leaked runtime only around `create` (`refresh.rs::make_wallet`, the bench
`build_engine_fixture`). No production caller of the orchestrator `Engine` exists
yet; the assertion is the contract future CLI/RPC wiring must satisfy.

**Reference.** `docs/completed/STAGE_2_KEY_ENGINE_ACTOR.md` §4.2 (Round-8
disposition); supersedes the §4.2 Round-7 ambient-or-owned text.

---

## 2026-06-10 — Tracing forwarder mechanism: single-Rust-image link contract (amends 2026-04-25)

**Decision.** The `shekyl_log_install_tracing_forwarder` export keeps
the 2026-04-25 name, signature, location (`shekyl-logging::ffi`), and
error-code semantics (`SHEKYL_LOG_OK` / `SHEKYL_LOG_ERR_ALREADY_INSTALLED = -12`
/ `SHEKYL_LOG_ERR_NOT_INITIALIZED`), but the *mechanism* is superseded:
there is no cross-image forwarding subscriber. Instead:

- `shekyl-daemon-rpc` gains `shekyl-logging` as a crate dependency, so
  `libshekyl_daemon_rpc.a` is a single Rust image carrying the
  `shekyl_log_*` C exports and exactly one `tracing-core`
  `GLOBAL_DISPATCH` shared with the crate's own `tracing::*` macros.
- The daemon force-loads that archive ahead of the standalone
  `libshekyl_logging.a` that `SHEKYL_FFI_LINK_LIBS` drags in
  transitively (`SHEKYL_DAEMON_RPC_WHOLE_ARCHIVE` in
  `cmake/BuildRust.cmake`), so every `shekyl_log_*` reference in the
  binary resolves into the merged image.
- A post-link `nm` gate on the `daemon` target asserts exactly one
  `GLOBAL_DISPATCH` definition in `shekyld`; the split-image regression
  fails the build.
- The export itself becomes the runtime half of the contract: it pins
  call ordering (`shekyl_log_init_*` first) and install idempotency.
  A failed pre-init call does not consume the one-shot pin.

**Why the amendment.** Implementation surfaced that the 2026-04-25
"forwarder install" framing presupposed one Rust image. Empirically
(`nm` on the pre-change `shekyld`) the daemon linked *two* staticlib
images — `libshekyl_logging.a` and `libshekyl_daemon_rpc.a` — each
with its own `tracing-core` dispatcher copy at a distinct address. No
in-process subscriber install can bridge two dispatcher statics: the
forwarder would have installed into whichever image's objects the
linker happened to pull, leaving the other dark. A cross-image
event-forwarding bridge (C-ABI re-entry through `shekyl_log_emit`)
was considered and rejected: it flattens structured fields to strings,
double-formats, and builds permanent plumbing for a link topology the
Rust-daemon migration is actively eliminating. Merging the images
moves the FFI seam in the direction the daemon rewrite is already
heading — one Rust image per binary, with C++ calling into it — and
makes the dispatcher question disappear rather than get bridged.

**Consequences.**

- The FOLLOWUPS.md V3.2 item *"`shekyl-daemon-rpc` staticlib:
  `tracing::*` calls silently dropped"* (absorbed into Phase 1) is
  closed by this shape.
- Future Rust staticlib crates linked into C/C++ binaries follow the
  same pattern: depend on `shekyl-logging` (one image), force-load,
  nm-gate. The forwarder export is already shared infrastructure; no
  per-crate symbol is added.
- Reversion clause: if a future binary genuinely must link two Rust
  images (e.g., a third-party Rust archive that cannot grow a
  `shekyl-logging` dependency), the cross-image bridge question
  reopens via a fresh decision-log entry with that binary's link map
  as the substrate; the in-place mechanism is not silently extended.

**Reference.** `rust/shekyl-logging/src/ffi.rs`
(`shekyl_log_install_tracing_forwarder` doc comment),
`cmake/BuildRust.cmake` (`SHEKYL_DAEMON_RPC_WHOLE_ARCHIVE`),
`src/daemon/CMakeLists.txt` (nm gate), `src/daemon/main.cpp`
(call site after `mlog_configure`).

---

## 2026-06-10 — Key & signature stabilization: the frozen v1 seed→address pipeline (retroactive anchor)

**Decision.** The full seed → address derivation pipeline is frozen as
**v1** and is a pure function of `(seed input, network, seed format)`.
Landed 2026-04-22 (`f46ddaf56`, "land v1 account-derivation Rust
foundation + FFI surface") from the `stabilize_key_signature_15d8e48a`
plan; this entry is the retroactive decision-log anchor so the binding
surface survives the plan document. The frozen surface:

- **Per-network seed policy.** Mainnet/stagenet: BIP-39 24-word English
  mnemonic (NFKD-normalized PBKDF2-HMAC-SHA512 @ 2048 iterations →
  64 bytes), passphrase **opt-in only** (defaults to empty, never
  stored). Testnet/fakechain: raw 32-byte seed, no mnemonic printed.
  Network-inappropriate seed flags are rejected at argument parse.
- **Normalization.** `master_seed_64 = HKDF-SHA-512(salt =
  "shekyl-seed-normalize-v1", ikm = seed-input output, L = 64)`.
  `master_seed_64` is format-independent on disk and is the **only**
  secret the wallet file persists (`docs/WALLET_FILE_FORMAT_V1.md`).
- **Sub-derivations.** HKDF-SHA-512 with salt
  `"shekyl-master-derive-v1-<network>-<format>"` and info strings
  `shekyl-ed25519-spend` / `shekyl-ed25519-view` / `shekyl-ml-kem-768`,
  each expanded to **64 bytes**.
- **Scalar construction.** Ed25519 secrets via
  `Scalar::from_bytes_mod_order_wide` (wide reduce, uniform
  distribution), **unclamped**. RFC 7748 clamping is banned repo-wide
  (`36-secret-locality.mdc`; `scripts/lint_cpp_clamp_ban.sh`); the view
  scalar is reused as the Montgomery scalar at ECDH sites
  (`docs/POST_QUANTUM_CRYPTOGRAPHY.md` "DH Semantics").
- **Deterministic ML-KEM-768 keygen.** `chacha_seed =
  SHA3-256("shekyl-mlkem-chacha-seed" || d_z)` →
  `ChaCha20Rng::from_seed` → `ml_kem_768::KG::try_keygen_with_rng`. The
  SHA3→ChaCha intermediary commits all 64 bytes of `d_z` and exists only
  because `fips203 = "=0.4.3"` does not expose FIPS 203 §7.1
  `KeyGen_internal(d, z)`; when upstream lands it, the swap shifts no
  consumer-visible bytes (tracked in `docs/FOLLOWUPS.md`).
- **Single source of truth.** `rust/shekyl-crypto-pq/src/account.rs`.
  C++ receives derived material exclusively over FFI
  (`shekyl_account_rederive`, `shekyl_kem_keypair_from_master_seed`,
  the BIP-39 surface); no C++ site hashes, reduces, slices, or
  transforms secret bytes ("Rust owns secrets",
  `36-secret-locality.mdc`).
- **Wallet-open contract.** Every open rederives the keypair set from
  `master_seed_64` and verifies the recomputed classical address against
  the AAD-bound expected-address bytes; the six wallet-open failure
  modes are distinct typed errors (`docs/WALLET_FILE_FORMAT_V1.md`).

**Rationale.** Pre-freeze, address generation was
non-deterministic across restores (ML-KEM keypairs were generated with
ambient randomness and persisted, so seed-only restore could not
reproduce the address), derivation logic was split across C++ and Rust,
and 32-byte `from_bytes_mod_order` carried a (negligible but
audit-visible) distribution bias. Genesis address regeneration was
blocked on exactly this freeze. Determinism + single-source-of-truth +
network/format domain separation close all three, and the KAT tiers pin
the bytes (Tier-1/2 derivation vectors inline in `account.rs`, Tier-3
BIP-39 official vectors in `bip39.rs`, Tier-4
`docs/test_vectors/KEM_DERIVE_V1_KAT.json` + `WALLET_FILE_FORMAT_V1/`).

**Alternatives rejected.** (a) *Electrum 25-word seeds* — removed
wholesale (`docs/completed/ELECTRUM_WORDS_REMOVAL.md`); BIP-39 is the
only mnemonic format. (b) *32-byte HKDF expansions with
`from_bytes_mod_order`* — rejected for the distribution-bias caveat; 64
bytes + wide reduce is frozen. (c) *RFC 7748 clamping* — rejected;
already-reduced Ed25519 scalars would be mutated by clamping, and the
small-subgroup concern clamping addresses is handled structurally
(`POST_QUANTUM_CRYPTOGRAPHY.md` "DH Semantics"). (d) *Persisting derived
per-output or account PQC secrets* — rejected per
`16-architectural-inheritance.mdc`; everything rederives from
`master_seed_64`.

**Residues (tracked, not blocking the freeze).** Three hardening
accessories from the plan's acceptance criteria **landed 2026-06-11**
(`chore/address-derivation-v1-freeze`): the CODEOWNERS-protected
`docs/test_vectors/ADDRESS_DERIVATION_V1/` corpus +
`kat_address_derivation_v1.rs` (the consumer also verifies the
manifest's self-describing fields and Tier-2 account distinctness),
CI wiring for `scripts/lint_cpp_clamp_ban.sh`, and the
`ADDRESS_DERIVATION_MANIFEST_HASH` tripwire
(`address_derivation_freeze.rs`, `shekyl-cli
derivation-freeze-self-check`). No C FFI export ships: no C++ consumer
exists, so the export was deleted per `15-deletion-and-debt.mdc`;
re-add when a named C++ caller (genesis ceremony tooling or a wallet2
startup check) lands. Still deferred, tracked in `docs/FOLLOWUPS.md`
§"Genesis ceremony tooling" (target V3.0): full
`generate-genesis-address` CLI, and `MID_REWIRE_HARDENING.md` §6.4
tuple extension hashing `(format_version, block_versions,
payload_version)`. The pipeline bytes themselves remain frozen as of
the 2026-06-10 entry; the landed items harden enforcement, not
definition.

**The operator surface moved (Rick, 2026-11-23).** `shekyl-cli
derivation-freeze-self-check` is deleted. `wallet create`, `wallet restore`
and every wallet open now call `address_derivation_manifest_self_check()`
before any derivation and refuse on failure, naming the binary's platform
(`-29018 DERIVATION_SELF_CHECK_FAILED`). The ruling set one condition on the
open path, a cost under about 50 ms on the floor device. Measured on a
4 GB Raspberry Pi 4 (Cortex-A72, no SHA-2 instructions; a 77,007-byte
corpus; release build, rustc 1.94.0): 0.619 ms median over repeated calls
(p99 at most 0.706 ms, maximum 0.883 ms), 0.774 ms median for the first call
in a fresh process (maximum 0.966 ms), and 1.390 ms median with the page
cache dropped (maximum 1.538 ms).

**Reference.** `rust/shekyl-crypto-pq/src/account.rs` module docstring
(authoritative diagram); `docs/WALLET_FILE_FORMAT_V1.md`;
`docs/design/WALLET_REWRITE_PLAN.md` §"Key signature";
`.cursor/rules/36-secret-locality.mdc`; plan of record
`stabilize_key_signature_15d8e48a` (Cursor plan, decisions merged here).

---

## 2026-06-11 — Single-Rust-image contract: per-binary image selection (amends 2026-06-10)

**Decision.** The single-Rust-image contract from the 2026-06-10
amendment stands, but its *mechanism* and *scope* are superseded:

- **Scope extends to every binary, not just the daemon.** `nm` against
  the pre-change archives showed wallet-side binaries had the same
  split-image defect the daemon did: `SHEKYL_FFI_LINK_LIBS` linked both
  `libshekyl_ffi.a` (engine/fcmp `tracing::*` call sites, one
  dispatcher) and the standalone `libshekyl_logging.a` (subscriber +
  forwarder, a second dispatcher). A forwarder installed through the
  logging image could never see engine events. `shekyl-ffi` now folds
  in `shekyl-logging` as a crate dependency, so `libshekyl_ffi.a` is
  the complete wallet-side image (146 `shekyl_*` exports incl. the 11
  `shekyl_log_*`, exactly one `GLOBAL_DISPATCH`). The standalone
  `libshekyl_logging.a` CMake build is deleted.
- **The daemon's image is a dedicated link-image crate.**
  `rust/shekyl-daemon-image` (staticlib only, no logic) depends on
  `shekyl-ffi` + `shekyl-daemon-rpc`; Cargo unifies the graph into one
  image with one dispatcher. It replaces the daemon-rpc staticlib +
  force-load arrangement.
- **Force-load (`WHOLEARCHIVE`/`-force_load`/`--whole-archive`) is
  deleted.** It existed to win a symbol-resolution race between two
  archives that both defined `shekyl_log_*`; with one archive per
  binary there is no race. (It was also the MSVC CI failure:
  `/WHOLEARCHIVE:` passed through `target_link_libraries` is
  misparsed as a library path → `LNK1104`.)
- **Per-binary image selection is a link-time generator expression.**
  `SHEKYL_FFI_LINK_LIBS` propagates transitively through static C++
  libraries, so the daemon would inherit `shekyl_ffi` regardless of its
  own link line. The Rust-archive entry in that list is now
  `$<IF:$<BOOL:$<TARGET_PROPERTY:SHEKYL_RUST_IMAGE_DAEMON>>,shekyl_daemon_image,shekyl_ffi>`,
  evaluated against the head target of each link line: the daemon (the
  only target setting that property) resolves every occurrence to
  `shekyl_daemon_image`; everything else resolves to `shekyl_ffi`.
  Verified by inspection of the generated link lines (`shekyld` links
  exactly one Rust archive; wallet binaries link only
  `libshekyl_ffi.a`) and by the unchanged post-link `nm` gate.

**Why the amendment.** The 2026-06-10 mechanism (force-load the
daemon-rpc archive ahead of the standalone logging archive) treated the
symptom — which archive wins resolution — rather than the cause: two
images in one binary. It failed on MSVC at the linker-flag level, and
it left the wallet-side split-image defect in place. Deleting the
second image per binary removes the failure class instead of arbitrating
it; this is the architectural-integrity-now disposition
(`16-architectural-inheritance.mdc`) applied to link topology. It also
moves in the direction the Rust-daemon migration is heading: the
per-binary Rust image grows; the C++ side shrinks.

**Consequences.**

- Functionality gain, not just a CI fix: engine/fcmp `tracing::*`
  events inside wallet binaries and the daemon now reach the
  C++-installed subscriber; previously they dispatched into a
  subscriber-less dispatcher and were dropped.
- Future Rust crates that need linking into a binary join that
  binary's image crate (wallet side: a `shekyl-ffi` dependency; daemon:
  `shekyl-daemon-image`); they do not get their own staticlib link
  entry. The 2026-06-10 "depend on shekyl-logging, force-load, nm-gate"
  pattern guidance is superseded by "join the image".
- The nm gate currently covers `shekyld` only. Extending it to
  wallet-side binaries is filed in `docs/FOLLOWUPS.md` (V3.0 queue).
- Reversion clause unchanged from 2026-06-10: a binary that genuinely
  cannot share an image reopens the cross-image question via a fresh
  decision-log entry with that binary's link map as substrate.

**Reference.** `rust/shekyl-daemon-image/src/lib.rs` (crate docs),
`rust/shekyl-ffi/src/lib.rs` (`pub use shekyl_logging` comment),
`cmake/BuildRust.cmake` (per-binary image selection),
`src/daemon/CMakeLists.txt` (`SHEKYL_RUST_IMAGE_DAEMON` property + nm
gate).

---

## 2026-06-14 — Time fields: block-height vs wall-clock dichotomy + the `BlockHeight`/`Timestamp`/`BlockCount` type trio

**Decision.** Every time-shaped field in the wallet stack is classified onto
exactly one of two clocks, carried by a distinct newtype so the clock is
visible in the field's signature and cross-clock arithmetic does not compile:

- **`BlockHeight`** (absolute chain instant) for any deadline that is
  evaluated by consensus or compared against on-chain events — output
  maturity/spendability, stake-claim windows (`from_height`/`to_height`,
  `stake_lock_until`), `eligible_height`, `spent_height`, reorg `fork_height`,
  `built_at_height`.
- **`Timestamp`** (wall-clock Unix seconds, UTC) for off-chain, human-facing,
  cross-party, or wallet-local-audit deadlines — `PaymentRequest.created_at` /
  `expiry`, `SpendIntent.created_at` / `expires_at`,
  `AddressProvenance.first_imported_at` / `last_used_at`.
- **`BlockCount`** (relative block duration, à la `Duration` vs `Instant`),
  distinct from `BlockHeight`, for spans such as `StakeTier.lock_blocks`.
  Permitted arithmetic: `BlockHeight + BlockCount = BlockHeight`,
  `BlockHeight − BlockHeight = BlockCount`; `BlockHeight + BlockHeight` and
  `BlockHeight − Timestamp` do not compile.

Two consequential deletions follow from the classification:

- **`oxide::Timelock::Time(u64)` is removed.** Consensus output locks are
  block-height only (`Timelock::None | Block(BlockHeight)`).
- **The RPC `TransferParams.unlock_time: u64` field is dropped**, not
  newtyped. The V3 `TxRequest` is `{dest, amount, priority}` with no unlock
  field; the legacy CryptoNote dual-mode `unlock_time` contradicts that
  design. If a send-time lock is ever wanted it returns as
  `unlock_height: BlockHeight`.

**Rationale.** CryptoNote represented two fundamentally different kinds of
deadline with one `uint64`, and even let a single field be *either* clock
(`Timelock::Block | Time`, the `unlock_time` overload) — a value whose clock
you cannot tell from its type. The classification test is: (1) who evaluates
the deadline — consensus → height, a local wallet or a cross-party message →
wall-clock candidate; (2) what it is compared against — on-chain events →
height, human intent → wall-clock; (3) what breaks if the clock is wrong — a
fork or a *manipulable* lock → height (block timestamps are miner-influenced
within the median-time-past window, so a time-based consensus lock is fuzzy
and attackable — the rejected Monero `Timelock::Time` precedent), versus a
cosmetic "invoice expired 4 minutes early" → wall-clock, whose blast radius is
contained to non-consensus UX. Wall-clock wins for invoice/intent/provenance
fields specifically because they must be evaluable by an *unsynced* or
*third-party* wallet (a payer reading a `shekyl:…?expiry=` URI) and chain
binding for the one case that needs it (multisig `SpendIntent`) is already
carried separately by `reference_block_height` + `reference_block_hash` +
`chain_state_fingerprint` + `tx_counter`. This extends the established
`PendingTx` decision ("**No clock-based TTL** — the real expiration condition
is chain state") by naming the *other* class explicitly rather than treating
every deadline as chain state.

**Reference.**
[`docs/design/RAW_TYPE_NEWTYPE_MIGRATION.md`](design/RAW_TYPE_NEWTYPE_MIGRATION.md)
§7 (PR D — the work plan this decision governs);
[`docs/design/WALLET_REWRITE_PLAN.md`](design/WALLET_REWRITE_PLAN.md)
(`PendingTx` no-clock-TTL precedent; V3 `TxRequest` shape). Implementation
sites: `rust/shekyl-oxide/shekyl-oxide/src/transaction.rs` (`Timelock`,
`StakeClaim`), `rust/shekyl-engine-state/src/payment_request.rs`,
`rust/shekyl-engine-core/src/multisig/v31/intent.rs`,
`rust/shekyl-address/src/multisig_address.rs`,
`rust/shekyl-engine-rpc/src/types.rs` (`unlock_time` removal).

---

## 2026-06-25 — shekyl-oxide un-vendor slice 2: the upstream-relationship test

**Decision.** Scope vendoring by a single question, applied per crate — *"Do we
realistically expect to ever re-vendor an upstream change into this?"* — not by a
"primitives vs application" heuristic. **Yes → keep vendored** (diffable against the
fork, divergence CI, EC-review-scoped). **No → it's ours**: move it into a normal
`shekyl-*` crate, drop the tracking machinery, stamp the monero-oxide provenance,
stop pretending. The end state is unambiguous: *vendored* = "pristine, tracked,
external-review-scoped"; *`shekyl-*` crate* = "ours, no upstream."

**The split this produced.**

- **KEEP-VENDORED** — the FCMP++ research crypto only:
  `crypto/{helioselene, divisors, generalized-bulletproofs, fcmps, fcmps/ec-gadgets,
  fcmps/circuit-abstraction}`. Security-critical, headed for the divisor EC-membership
  external review (a genesis gate), and carrying genesis-frozen format by reference
  (Q6). Re-pinned to the upstream tip `2753111c50` with the Shekyl delta reapplied
  (Track A, PR #181); an A1 content gate verifies the local subtree byte-for-byte.
- **MOVED-OUT → first-party** (relocate, PR #188 / dissolve, PR #189), renamed to
  role-honest names: `io → shekyl-curve-io`, `generators → shekyl-curve-generators`,
  `primitives → shekyl-curve-primitives` (kept distinct from `shekyl-types` — these
  are transform-shaped, rule 118), `fcmp/bulletproofs → shekyl-bulletproofs` (name
  kept; Q6 path label updated), `fcmp/fcmp++ → shekyl-fcmp-proofs`, `rpc →
  shekyl-rpc-client`, `rpc/simple-request → shekyl-rpc-transport`. The main crate
  **dissolved**: `Timelock → shekyl-types` (block-height-only — the CryptoNote `Time`
  variant dropped, now unrepresentable), `StakingMeta → shekyl-staking`, the live
  lock-window consts → `shekyl-consensus`, dead consts dropped.
- **`divisors` drift goes upstream into the fork**, not patch-overlaid in place: the
  two genuine logic changes were re-based onto the upstream tip so the local copy is a
  pristine mirror again, restoring diffability for the EC-membership review (which is
  itself the review target).

**Binding facts.** RPC crates are *moved, not deleted* — B0 refuted the §7 hypothesis;
the `Rpc` trait is still the live wallet→daemon surface (delete tracked for the Axum
cutover). The `b"Monero …"` generator domain separators are consensus-frozen and are
**not** rule-93 targets (a backstopping release KAT + `docs/FROZEN_DOMAIN_SEPARATORS.md`
make this explicit). The reorg is reversible (rule 21); only the genesis-format-adjacent
`Timelock`/freeze-label touches carry consensus weight.

**Reference.**
[`docs/completed/SHEKYL_OXIDE_UNVENDOR.md`](completed/SHEKYL_OXIDE_UNVENDOR.md) (the binding
plan; §0 posture, §6 Tracks A/B, §8 the two-PR split);
[`docs/FROZEN_DOMAIN_SEPARATORS.md`](FROZEN_DOMAIN_SEPARATORS.md);
[`docs/SHEKYL_OXIDE_VENDORING.md`](SHEKYL_OXIDE_VENDORING.md) (crypto-only workflow).
PRs #181 (Track A re-pin), #188 (relocations), #189 (dissolve).

---

## 2026-06-27 — Depth-3+ curve-tree root: narrow recompose (`== build_layers`), producer-side

**Decision.** The curve-tree header root for depth-3+ trees is computed by
recomposing every upper layer **narrow** — `hash_grow(init, 0, ZERO, [all converted
children])`, i.e. exactly `shekyl-fcmp`'s `build_layers` — via the Rust
`shekyl_curve_tree_grow_upper_layers` FFI, for **both** `grow_curve_tree` and
`trim_curve_tree`. The daemon's prior in-place incremental upper-layer propagation
(editing each parent by its changed child's `old→new` difference) dropped the
pre-existing sibling when it created a new parent at a layer boundary (a *deepen*),
so its header root diverged from the wallet's `build_layers` at depth-3+ — the #162
reopening trigger. Per rule 16 / the #162-retraction discipline, we fixed the
**producer** (the daemon), not the reference: conforming `build_layers` to the
daemon would freeze a consensus defect at genesis.

**Scope.** Changes depth-3+ header roots only. Depth-0/1/2 are unaffected (the daemon
was already correct there — the Tier-A/B fixtures and `recon_kat`/`recon_tier_b`
reconstruct unchanged against the fixed code). **No persisted-wire-format change**
(the block/header serialization is byte-identical; only the depth-3+ root *value*
differs, derived from blocks by the fixed code), so **no schema-version bump and no
migration** — pre-genesis, no live chain past depth-2 exists; only ephemeral regtest
DBs, which are wiped, not upgraded.

**Validation.** `e2e_fcmp_spend_over_depth3_tree` (a wallet refreshes + the daemon
accepts a spend over a real depth-3 tree), `e2e_trim_curve_tree_restores_grow_root`
(`trim == grow⁻¹`), and the `curve_tree_freeze` daemon-replica tests — all against a
locally-built daemon. The dead in-place propagation + the now-unused
`ct_layer_is_selene` helper were removed.

**Reference.** PR #197;
[`docs/completed/DEPTH3_CURVE_TREE_CUTOVER.md`](completed/DEPTH3_CURVE_TREE_CUTOVER.md).

---

## 2026-07-10 — `ShardSource::aggregate_for`: `shard_hash` is authoritative, not advisory

**Decision.** The `ShardSource` trait contract requires `aggregate_for` to
treat `handle.shard_hash` as an identity assertion, not just wire payload: it
resolves the aggregate by `shard_id`, then **must** return an error when the
resolved aggregate's `shard_hash` does not equal `handle.shard_hash`. A new
`ShardSourceError::StaleHandle { shard_id, expected, found }` variant carries
the mismatch. `FixtureShardSource` enforces this today (the fixtures are
static, so the check always passes); the Stage 5 `ArchivalShardSource` inherits
the contract in writing rather than rediscovering the trap. `hash_override` is
unaffected — it remains a *separate*, explicit compositor-seed for the GUI's
variant-explore path and is never an identity key.

**Rationale.** The candidate.v1 visual *is* an identity signal: a shard's
content hash deterministically produces its look, and that binding is the
feature. Resolving purely by `shard_id` (the originally shipped behavior in
PR #289) means a stale handle — a GUI holding a handle built from a previous
shard list after the source's shard set changed — silently renders a different
shard's aggregate under the hash the user expected, presenting one shard's
identity under another's. Per rule 82 (failure modes are first-class), a stale
handle is a genuine failure mode and must surface as an error, not a wrong
render. The guard costs nothing on the fixtures path and is not speculative
scaffolding (rule 21): it is a *contract*, written before the mutable source
that makes the mismatch reachable exists, so the Stage 5 implementer conforms
to it instead of reintroducing the silent-wrong-render path. Two independent
reviewers (the high-effort review and GitHub Copilot) landed on this same
concern.

**Alternative rejected.** "Resolve-by-id is the contract; document `shard_hash`
as renderer/wire-only." Rejected because it leaves the wrong-render failure
mode latent through the entire fixtures era and defers the guard to a Stage 5
author who has no written contract pointing at it — exactly the "silent trap
rediscovered later" that a decision log exists to prevent. The mission
hierarchy does not force this (it is UX-correctness, not a PQC/privacy
tradeoff), but fail-closed is the cheaper and more honest default here.

**Reference.** PR #289; high-effort review + Copilot review, 2026-07-10.

---

## 2026-07-17 — Solo address `ek_bind_tag`: bind the PQC segments to the classical segment

**Decision.** The full solo address's classical segment carries a 16-byte
`ek_bind_tag = cSHAKE256("shekyl/ek-bind-v1", ml_kem_ek)[..16]`. Decode
reconstructs `ml_kem_ek` from the two PQC segments and rejects
(`AddressError::EkBindMismatch`) when the recomputed tag does not match. This is
a pre-genesis amendment to the solo address format: the classical payload grows
`1 + 64 → 1 + 64 + 16 = 81` bytes (`CLASSICAL_PAYLOAD_LEN` unchanged; new
`EK_BIND_TAG_LEN`), and the address grows ~2,030 → ~2,055 chars. The short
display/view-only form (65 B, no tag) is unchanged — it is a non-payable label
with no PQC segments to bind. A pinned KAT (`ek_bind_tag_kat`) freezes the
preimage; `const _` asserts pin every segment under Bech32m's 1023-char bound at
compile time.

**Rationale.** Each of the three Bech32m segments carries an independent
checksum that detects corruption *within* a segment but binds nothing *across*
them. A spliced address — classical from one party, PQC segments from another —
decoded clean, and a payer built an output encapsulating to a mismatched
`ml_kem_ek`: the recipient cannot recover the KEM shared secret, so the output
is unrecognizable and effectively burned, with no diagnostic. That is a live
funds-loss path on any copy-paste/transcription splice (rule 82: failure modes
are first-class). One hash over `ml_kem_ek`, committed in each legitimate
classical segment, makes the mismatch a decode error in either splice direction.
A hash — not a signature — because the binding is a PQ-critical integrity gate
and a hash is the only compact PQ-secure primitive: any signature would drag a
>1 KB PQ verification key into the address (the same wall). The tag is spec'd as
a splice/transcription detector, **not** a cryptographic binding against a
preimage adversary (16 bytes: 2^128 classical, 2^64 Grover), because an
adversary who can rewrite half the pasted string can substitute the whole
address for free — the compromised-origin limit no tag closes.

**Alternative rejected.** (1) *Unify solo onto the multisig file+fingerprint
model* (name = hash, payload filed). Rejected for V3.0: it makes solo
unpasteable and reintroduces a payment-time metadata channel via any external
registry fetch; solo is under the Bech32m wall and stays a full pasteable
string. The multisig side (over the wall) correctly went file+fingerprint in PR
#323 — two models, both correct, by validation surface, not symmetry. (2)
*Widen the tag to `cSHAKE256(spend ‖ view ‖ ek)`* to also catch a deliberate
classical-substitution-with-kept-ek. Rejected: spend/view corruption is already
caught by the classical segment's own Bech32m checksum, and the deliberate
splice is a burn (not theft) dominated by "hand over your own valid address,"
so the extra preimage buys nothing over the accident-detection the tag is for.

**Reference.** Solo `ek_bind` PR; `rust/shekyl-address/src/address.rs`;
POST_QUANTUM_CRYPTOGRAPHY.md §Address Format; follows the multisig cSHAKE
fingerprint precedent (PR #323).

---

## 2026-07-19 — `P`-lane fees: one uniform rule — canonical fee, paid from persona working capital (cover + earnings)

**Decision.** Every `P`-attributed transaction — all five bond-post kinds
(`JoinMarket`, `Rebond`, `Unbond`, both `HoldingsUpdate` directions) and the
emission claim — carries the **standard weight-priced floor fee**. No fee-less
transaction class exists on the `P` lane. The fee is funded from the
**persona's own working capital**: the JoinMarket cover outputs first, claim
(earnings) outputs as they carry — "cover + earnings, as required"
(maintainer ruling, 2026-07-19). Four load-bearing consequences:

1. **Typed `P`-space coin pool.** `P`-lane fee/funding-input selection draws
   from a typed source set (cover outputs + claim outputs). Reaching a
   principal output is made *unrepresentable* in the selector's type — an
   enforced invariant, not selection-policy discipline. (On-chain either way
   is membership-hidden under FCMP++; the type is origin-edge hygiene at the
   wallet layer, same posture as `P`'s dedicated Arti client.)
2. **Exit-fee reserve invariant (wallet-side, spend-time).** The wallet never
   spends the `P`-space pool below a reserved exit allowance
   (`EXIT_FEE_RESERVE_ATOMIC`, a pessimistically-margined weight-priced
   `Unbond` fee). Every mid-life constructor treats the reserve as a spend
   floor. The reserve is enforced at **spend** time only — it is *not* a
   draw-time input, preserving the ratified DQ4 stance that the cover is an
   entropy draw, privacy-primary, with working-capital use strictly
   downstream (`ARCHIVAL_COVER_DRAW.md` §1.9/§2.2). The constant lands with a
   pinned dominance assert against `COVER_RUNWAY_FLOOR_ATOMIC` (1 rung =
   750,000,000 atomic dominates any realistic fee by orders of magnitude, so
   `C_min` needs no re-derivation — the assert makes that arithmetic loud
   instead of assumed).

   **Update (2026-07-21) — the dominance premise is voided.** The cover draw
   no longer has a guaranteed runway floor: `COVER_RUNWAY_FLOOR_ATOMIC` (and
   the whole `span(C)` curve) is retired, and the production draw is
   `cover ~ U(0, bond_floor)` (`ARCHIVAL_COVER_DRAW.md`), whose minimum is 1
   atomic. Working capital is **supplied by the user on top** of the drawn
   cover, not guaranteed by it. So there is no cover-side reserve to dominate a
   fee with; the exit-fee guarantee must be re-derived against user-supplied
   working capital (a wallet-enforced spend-time floor), and must **not** be
   re-pinned against the cover draw's upper bound `COVER_RUNG_ATOMIC` — that is
   a ceiling, not a floor. The original decision text above is preserved per
   the append-only discipline; this note supersedes its `C_min`/dominance
   arithmetic.
3. **Destitute escape hatch = the already-admitted Q11 form.** Consensus
   already admits the zero-fee-input emission claim (fee paid out of the
   mint; the balance closes through the debit slot —
   `DAEMON_SUBMIT_VERDICT.md` E11/Q11). The wallet's structural refusal
   (`ClaimFeeInputsRequired`, `backing_set.rs`) becomes **conditional**:
   allowed exactly when the `P`-space pool sits below the exit reserve. A
   persona in the bad corner bootstraps in two steps — mint-funded claim,
   then `Unbond` from the claimed output — so the exit chain is constructible
   from zero pool balance whenever any earnings are claimable. The one
   residual (drained pool *and* nothing claimable) is reachable only by
   external violation of the reserve invariant (stale-state restore, reorg
   eating the last claim) and is named here rather than assumed away.
4. **No fee knob on the `P` lane.** The fee is the canonical per-block floor
   at construction time, deterministic given (weight, floor params). A
   wallet-side estimator multiplier or user-visible fee control would be a
   wallet-fingerprint channel in a cleartext field on `P`-attributed
   transactions — the one edge the firewall defends. Uniform fee = zero
   fingerprint bits.

The wire needs nothing: the balance equation carries `fee` for every
`post_kind` (`Σ pseudoOuts + bond_debit = Σ out_masks + fee + bond_credit`,
`bond_ct_balance.rs`), and the §3.3 envelope already admits `txin_to_key`
inputs on every bond post. This is a construction-policy + admission-policy
decision, implemented with the `Unbond` wallet constructor (the SP-R0 arm-#2
production-discharge family).

**Rationale.** The trigger question was whether the fee-less `Unbond` (the
only fee-less class) is a privacy leak. Direct answer: **not incrementally**
— the vin already names `p_canonical_id` and `post_kind` in cleartext, so
fee-less-ness adds zero partition bits on top of the type's own disclosure
(typed-island rule). The real defects were adjacent: (a) **admission** — the
daemon-submit taxonomy classifies zero-fee as `Malformed`, deterministically
permanent, so the fee-less exit was unrelayable as designed; (b) **exit
liveness** — a relay/miner carve-out for one tx class is sustained-compliance
infrastructure with zero inclusion incentive under fee pressure, i.e. a
hostage failure mode on the one transaction a staker must always be able to
make (rule 82); (c) **fee-fingerprint** — cleartext fee values chosen by
tunable estimators leak wallet identity across the origin edge (hence
consequence 4). One uniform rule dissolves the uniqueness question, closes
the admission gap with machinery that already exists (E11's shared K12
funding-subset leg), and realizes `C_min`'s stated purpose — the
working-capital runway "until earnings carry" — as the fee source.

**Alternatives rejected.** (1) *Keep `Unbond` fee-less + relay carve-out.*
Differential relay treatment for one class, forever, at every node — the
silent-compliance shape, plus starvation under fee pressure. (2) *Debit-funded
exit fee* (`outputs = FLOOR − fee`, the Q11 mirror on the bond debit; no fee
inputs). Unconditionally live and input-less, but it splits the `P` lane into
two fee regimes and *routes around* the exhausted-runway edge case instead of
addressing it — the reserve invariant + destitute hatch address it once, for
every post kind, under one rule. Rejected by maintainer for exactly that
edge-case-hygiene reason; retained on record as the shape the Q11 emission
form already embodies (mint-funded), which is what makes the escape hatch in
consequence 3 free.

**Reference.** Maintainer ruling 2026-07-19 (this entry);
`ARCHIVAL_BOND_GATE4.md` §3.2 fee note; `ARCHIVAL_BOND_CONSTRUCTION.md` §7.3;
`ARCHIVAL_COVER_DRAW.md` §2.2 addendum; `DAEMON_SUBMIT_VERDICT.md` E11 + §8.7.2
fee-floor note; `rust/shekyl-archival-retention/src/bond_ct_balance.rs`;
`rust/shekyl-engine-core/src/engine/backing_set.rs`
(`ClaimFeeInputsRequired`); FOLLOWUPS "V3.x — staker archival" (implementation
rider).

---

## 2026-08-11 — SA-3c supersedes the snapshot-id hash-primitive selection

**Supersedes** the segment-2g snapshot-id decision recorded earlier in this log
(the `derive_snapshot_id` "domain-separated by the prefix `b"shekyl-snapshot-id-v1"`"
selection). The snapshot-id digest is retargeted from `cn_fast_hash` (Keccak-256
with a manually pre-pended domain *prefix*) to **cSHAKE256 with the domain as the
customization** (`b"shekyl/snapshot-id-v1"`) — structural domain separation
(SP 800-185), the house default for a new internal digest, and bucket-3 of the
`cn_fast_hash` triage (internal digests → domained cSHAKE; consensus / content
identity stays Keccak).

**Why the byte change is permissible** (the SA through-line rule forbids
*re-spelling* a live persisted domain). `SnapshotId` is a purely in-memory
reservation-staleness token: it derives no `Serialize`/`Deserialize`, is absent
from `shekyl-engine-file` (the persistence crate), has no manual byte
serialization, and is never placed on the wire or shared cross-node — verified at
the call graph before minting. Its only consumers compare two ids derived by the
**same** code version within one wallet process. Nothing persisted or transmitted
ever compares a pre- to a post-change id, so this is a **fresh mint, not a
re-spelling**. No persisted-state change ⇒ no rule-142 (serialization-schema) bump.

**Reference.** SA-3c (PR in flight, `feat/sa3c-snapshot-id-cshake`);
`SIGNATURE_ALIGNMENT.md` §5 (the through-line rule) and §3 table;
`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv` (mechanism 1);
`rust/shekyl-engine-core/src/engine/refresh.rs` (`derive_snapshot_id`);
`STAGE_1_PR_5_PENDING_TX_ENGINE.md` §segment-2g (marked superseded there too).

---

## 2026-08-16 — Fee sanity ceiling: three unreconciled specifications collapse to one interim ruling

**Context.** The A3 audit found the named-tier fee sanity ceiling
specified three times with three different shapes, and the code
implementing none of them (`Custom`-only 100×-economy was the whole
shipped check; `TxError::DaemonFeeUnreasonable` had zero construction
sites):

1. `WALLET_REWRITE_PLAN.md` "Fee priority" cross-cutting lock (the
   oldest): refuse when the daemon's `priority` exceeds **10× the same
   snapshot's `economy`** — intra-snapshot, no history needed.
2. Decision 6 above (2026-04-25 vintage prose): cap any estimate at
   **10× the previous block's median fee per byte** — needs last-block
   fee data the wallet does not hold.
3. The 2026-04-25 positional-mapping entry: **5× the 1000-block
   historical median of `fees[3]`, hard cap 100,000 atomic units /
   byte** — needs a wallet-side historical fee series that is precisely
   the named substrate of the deferred V3.x `WalletSideEstimator`
   (R16(c) declined its V3.0 lift).

**Ruling (interim, superseded-by-design).** Implement now, from the one
atomic snapshot the wallet already holds:

- **tier-band monotonicity** (`economy ≤ standard ≤ priority`) — an
  inverted band is a defect or a lie, not a market condition;
- **priority ≤ 10× economy** — position 1, the original lock, verbatim;
- **absolute cap on the effective weight-1 charge, provisioned at the
  era maximum** — `round_money_up(Fh, 2)` at genesis conditions
  (maximal reward `base_block_reward(0)`, both medians floored at the
  penalty-free zone) = **14,000,000 atomic units per weight unit**, on
  every tier including `Custom`. Derived from the economics crate and
  the ported 2021-scaling folded formula, KAT-pinned — not a literal.
  (Position 3's `100,000` was mid-regime provisioning: young-chain
  `economy` alone is ~68,266 and `standard` is 4× that, so that number
  would have refused every honest snapshot from block 1 — caught in
  the 2026-08-17 review round. The `BLOCK_REWARD_OVERESTIMATE`
  error-path placeholder is deliberately NOT covered: a daemon whose
  own reward computation just failed is refused.)

All three checks fire as `FeeEstimatorError::DaemonFeeUnreasonable`
(new; the dead `TxError` twin is deleted), surfacing as JSON-RPC
**`-29109 DAEMON_FEE_UNREASONABLE`** on both the build and
`get_default_fee_priority` quote paths — distinct from `-29102` ("the
query failed") because the remedies differ. `Custom`-rate band
violations are re-classed as the caller's error
(`CustomFeeOutOfRange` → `-32602`), not the daemon's.

**What the interim form deliberately does not catch:** common-mode
inflation of all tiers together below the absolute cap. That is the
anomaly-vs-history job of positions 2/3, which are **not rejected but
deferred as one item**: the median-multiple ceiling lands with the
V3.x `WalletSideEstimator`, whose historical-fee accessor is its named
substrate — building that accessor inside a finishing pass would have
pulled a ruled-deferred item forward without the fingerprint-analysis
and UX validation its own lift triggers require. **The interim ceiling
names its successor**: when the `WalletSideEstimator` lands, the
median-multiple check replaces (not joins) the 10×-economy check;
the monotonicity and absolute-cap checks remain.

**Also closed in the same pass** (Phase-2a §10 residuals): the
"named buckets unchecked" FOLLOWUPS row; the
`MARGINAL_INPUT_WEIGHT` proofless stub retired in favor of the landed
`shekyl_tx_weight::marginal_input_weight_at_d_ref` (dust marginal
weight 3457 → 9136 — the stub had understated the dust bar by the
whole per-input FCMP proof increment); `STUB_FEE_ATOMIC_UNITS`
`#[cfg(test)]`-gated with the `*_in_state` reference bodies it feeds.

---

## 2026-08-16 — Intra-snapshot 10×-economy lock withdrawn; well-formedness is a snapshot type

**Context.** The same-day entry above implemented the original
`WALLET_REWRITE_PLAN` 10×-economy lock *verbatim* as a snapshot
refusal. That lock is incompatible with the daemon this wallet talks
to. `shekyld` is 2021-scaling from genesis (`HF_VERSION_2021_SCALING
= 1`); `tests/unit_tests/scaling_2021.cpp` pins `Fh / Fl` at 65×,
197×, and 1077×. A 10× intra-snapshot check does not catch a lying
daemon — it refuses an honest Priority tier, and because validation
sat inside rate selection it also locked Custom and was skipped by
the quote path.

**Ruling.** The 10× intra-snapshot refusal is **withdrawn**. Snapshot
well-formedness is monotonicity plus the absolute cap on the effective
weight-1 charge (the derived era-maximum, `absolute_fee_rate_cap()` =
14,000,000 atomic-units/weight — see the same-day re-provisioning
amendment below), constructed once as `ValidatedFeeEstimates`
at fetch (build *and* quote). Custom band-checks run against that
type and are not gated on the Priority tier's ratio. The historical
median-multiple ceiling remains the V3.x `WalletSideEstimator`'s
named successor; it no longer "replaces" a live 10× check, because
that check is gone.

**Reference.** `rust/shekyl-engine-core/src/engine/fee_policy.rs`;
PR #490 review.

---

## 2026-08-17 — The `Custom` relative ceiling falls to the same argument; the legacy scalar-fee ladder is deleted

**Context.** The two entries above withdrew an *economy-anchored*
relative lock from the named tiers, on the ground that economy is the
market floor and honest 2021-scaling `Fh / Fl` reaches 1077×. The
identical construction survived one surface: `Custom`'s "100× economy"
ceiling. Its cost was concrete and one-sided against the user — on the
pinned KAT row `(340, 1400, 67_000)` the ceiling is `34_000`, so
`FeePriority::Custom(67_000)` was refused as **the caller's** error
(`-32602`) while `FeePriority::Priority` returned that same `67_000`
rate successfully. "Priority, plus a little" was inexpressible, and the
wallet blamed the user's parameter for asking to pay what the daemon
was quoting.

**Ruling.** The `Custom` relative ceiling is **withdrawn**. `Custom`'s
band is exactly the policy every named tier obeys and nothing more:
at or above the snapshot's economy floor (below it the transaction
does not clear — not paternalism), at or below the same derived
era-maximum absolute cap (`absolute_fee_rate_cap()` = 14,000,000
atomic-units/weight) on the same effective weight-1 basis. *[Value as
ruled 2026-08-17. Superseded twice since, basis unchanged: re-derived as a
structural bound (220,000,000) at #640, then unrounded to 218,453,333 when
FL-R21 took `round_money_up_2` off the served path (PR B, 2026-09-11).]*
This
brings the code to what the 2026-08-16 ruling already named as
`Custom`'s bound; no third, `Custom`-only ceiling was ever ratified,
and none is introduced. A ceiling anchored on `priority` was
considered and **rejected**: the daemon's ladder spacing describes the
tiers' relationship to each other, not how much headroom a user should
have above the top tier, so any multiple would be a free parameter
wearing a derivation's clothes (`21-reversion-clause-discipline`).

**Reopening criterion.** If wallet telemetry or support traffic shows
users overpaying by large multiples of `priority` through `custom`,
the answer is a **confirmation prompt at the UX layer** (rule 82),
where the user can see the SKL amount and say yes — not a refusal in
the engine, which cannot distinguish a typo from intent.

**Also deleted: the legacy scalar-`fee` multiplier ladder.**
`fee_estimates_from_value` treated an absent `fees` array as a
pre-2021-scaling daemon and synthesized tiers as `(fee×1, fee×5,
fee×1000)`. That daemon cannot exist on this chain:
`HF_VERSION_2021_SCALING` is `1` (`src/cryptonote_config.h`), so
`core_rpc_server::on_get_base_fee_estimate` always takes the scaling
branch and always answers with a four-element `fees` array — including
a reply forwarded from a bootstrap daemon, which is itself a Shekyl
daemon. The ladder was inherited Monero-lineage shape with no daemon
behind it, and it was actively harmful: `×1000` put priority three
orders of magnitude above economy, so any base fee over 100 exceeded
the absolute cap and got the **whole snapshot** refused — Economy
included — for a daemon charging nothing unusual, with the verdict
depending on which response shape arrived rather than on what was
charged. A missing `fees` array is now a malformed reply like any
other missing field (rules 60 / 15 / 16).

**Also closed: the P-lane bond fee was outside the ceiling.**
`ValidatedFeeEstimates` was introduced as "the single constructor —
quote and build both go through it." That was true of the two paths it
named and false of a third: `bond_orchestrator::first_stake` (reachable
through the `stake` RPC) read `estimates.economy` straight off the raw
snapshot. The bypass matters more on this lane than on the send lane,
not less — the bond fee is charged to persona working capital and
carries **no user-facing fee control by design**, so an inflated rate is
paid with nobody positioned to see it. The pinned vector charges
6,553,600,000 atomic units. Routed through the same constructor, with
the refusal given its own arm (`FirstStakeError::FeeUnreasonable` →
`-29109`) rather than folded into the query-failed arm, because "check
the connection and retry" is the wrong remedy when the query succeeded
(rule 82). The whole snapshot is validated even though only `economy` is
read: a bond path more permissive than the send path would be the
incoherence, and a test asserts the two gates accept exactly the same
snapshots. The fee derivation moved out of the 500-line `first_stake`
body into `bond_fee_from_estimates` so the gate is visible and testable.

**Standing rule this makes explicit.** A type introduced as "the single
constructor" is a claim about *every* consumer, not about the consumers
the introducing PR happened to touch. Enumerate them — the check is one
grep for the underlying fetch — before writing the claim down.

**Reference.** `rust/shekyl-engine-core/src/engine/{fee_policy,
tx_fee_model,daemon,bond_orchestrator}.rs`;
`rust/shekyl-wallet-rpc/src/lifecycle.rs`; PR #490 review round 2.

---

## 2026-08-19 — Phase 5 does not wait on staking: the C++ wallet never had it

**Decision.** `unstake` and `claim` are **out of the Phase-4 completion
gate**, and the Phase-5 deletion of the C++ wallet stack lands without
them. Staking exit is built once, in Rust, after the deletion — not
before it and not on both sides of the FFI.

**Why.** `WALLET_REWRITE_PLAN.md` gates Phase 5 on "after Phase 4 lands,"
and Phase 4's specified method list names `unstake` and `claim`, neither
of which is routed in `shekyl-wallet-rpc`. Read literally, that made the
deletion wait on a staking surface.

It inverts on one fact, verified at source: **`wallet2` has never had a
staking surface at all.** `grep -ci` for stake or bond over
`src/wallet/wallet2.cpp`, `wallet2.h`, and
`wallet_rpc_server_commands_defs.h` returns 0, 0, 0. So holding the
deletion would have kept 13,360 lines of C++ compiling in order to serve
a capability they never carried — and, while they compiled, invited more
work to be built against them. That is the same dynamic that forced the
C1/C2 install cutover to land inside its own PR rather than after it.

The wallet-side unbond assembler is *already* Rust
(`shekyl-engine-core/src/engine/bond_assembly.rs`), so cutting first
strands nothing. It removes the C++ surface that Rust-only staking work
would otherwise have had to stay compatible with.

**What this does NOT decide.** The staking-exit gap itself is real and
keeps its own deadline: no code in the tree produces an `Unbond` post,
while `stake_engine/retire.rs` consumes one, and
`bond_assembly.rs::wire_bond_post_input` refuses every non-JoinMarket
post kind as "invalid at genesis" — which contradicts
`ARCHIVAL_BOND_GATE4.md`, where `Unbond` has implemented consensus verify
and both `HoldingsUpdate` arms are marked V3.0. That contradiction is
**drift**, not a posture: it accumulated across concurrent plan rounds
and was never ruled. It is filed as its own lane with a genesis deadline;
this entry only removes it from Phase 5's critical path.

**Reference.** `WALLET_REWRITE_PLAN.md` §Phase 5 (principle 3, single
commit); the Phase-5 deletion commit message (dispositions D1/D2);
`ARCHIVAL_BOND_GATE4.md` §3.4 allowed-terms table;
`docs/CLI_PARITY_MATRIX.md` row 9.

---

## 2026-09-07 — Cold signing is not a feature: NEVER (overturns 2026-04-25 "Cold-wallet flow: kept" and A4's reopen clause)

**Decision.** There is no cold signing. Not at genesis, not
post-genesis, not as a kept capability. Air-gapped export/sign/import —
`UnsignedTxBundle` / `SignedTxBundle`, `export_unsigned` /
`sign_unsigned` / `submit_signed`, the simplewallet-era `sign_transfer`
/ `submit_transfer` verbs — will **never** be implemented. All code
symbols are deleted; the RPC names stay in
`docs/api/wallet_rpc.yaml`'s `x-shekyl-method-registry` as
`status: REJECTED`, and the `-29700..-29799` error range stays RESERVED
unused, both as pure namespace protection (rule 23: a gone name is
easier to re-mint than a recorded refusal).

**Why.** An unsigned spend leaving a networked wallet, and a signed
spend returning to it, is the opposite of Shekyl's secret-locality
(rule 36) and verified-display requirements. The flow's security value
rests entirely on product work (verified display on the offline device,
an envelope-sealed bundle format) that A4 correctly called unstarted —
but A4's framing treated a refused design as delayed product work. A
half-form is not worse than none; the *whole form* is the hazard: the
bundle handoff is a social-engineering and file-tamper surface aimed at
exactly the users who believe they have opted into more security.
Priority-1 (security) binds per `00-mission.mdc`.

**What this overturns.** The 2026-04-25 entry "Cold-wallet flow: kept,
reshaped via typed bundles" is overturned in full, including its
rejected-alternatives reasoning ("drop air-gapped flow" was rejected
then; it is the ruling now). A4 (2026-08-06)'s post-genesis deferral
with reopen clause is closed **won't-fix**; its FOLLOWUPS row is
removed. `IMPLEMENTATION_INDEX.md` Phase 2d stays DESCOPED.

**What still exists and is legitimate: cold storage.** Generate, write
the seed phrase down, receive, hold. Spending requires the seed on a
machine that can talk to the network. That posture is deliberate and
user-facing docs describe it without a "forthcoming" pointer at the
refused flow.

**No reopening clause.** This is a security rejection under the
priority hierarchy, not a deferral. A future product round that wants
offline signing starts from a fresh threat-model review, not from this
entry.

**Disambiguation (2026-09-12).** "Cold authority" in the archival bond
family (`requires_cold_authority`, `cold_authority_pin`,
`shekyl_archival_cold_authority_pin`) is a **custody tier** — the
principal-tier `bond_spend_pk` committed in the bond record, which the
serving host does not hold — and is unrelated to the workflow rejected
here. A cold-authority spend is an ordinary networked spend made with a key
kept off the serving box. The function is not renamed: it is accurate in
standard custody vocabulary, single-sourced, FFI-exported, and gate-asserted
by name. See `docs/design/ARCHIVAL_ENDPOINT_UPDATE.md` §5 (`EU-D2`'s custody
vocabulary stands; its "widen the selector" clause was rejected 2026-09-13).

**Reference.** `docs/api/wallet_rpc.yaml` `x-shekyl-method-registry`;
`.cursor/rules/23-disposition-visibility.mdc`; wallet-rewrite audit
plan (2026-09-07).

---

## 2026-09-07 — ViewOnly capability: REJECTED (zero code, zero FOLLOWUPS)

**Decision.** The ViewOnly wallet capability is rejected. All code
symbols are deleted: `CapabilityContent::ViewOnly`,
`Capability::ViewOnly`, `CAPABILITY_VIEW_ONLY`, constructors, named
errors (`SignMessageError::ViewOnly`, extract-refusal arms), corpus and
bench fixtures, and the `"VIEW_ONLY"` RPC wire label. The unused v1
capability bytes are RESERVED in `WALLET_FILE_FORMAT_V1.md`'s
discriminant table and are deliberately **not** labeled ViewOnly there.

**Why.**

1. **FCMP++ is not a chain window.** A view key that scans the chain
   for incoming outputs is a CryptoNote-era concept; under FCMP++ the
   membership proof hides exactly the linkage a view-only auditor
   wallet would need to be useful as a third-party attestation.
2. **Watching your own incoming is not a product.** The one thing a
   ViewOnly wallet could do — show the owner their own incoming
   transfers without spend authority — serves no user the Full wallet
   does not serve better, and no third party at all (see 1).
3. **View material cannot reconstruct the address.** `msg_sign_pk` is
   seed-derived, so a view-material-only wallet cannot even re-derive
   its own primary address; the capability was structurally partial
   from the start.

**Grep surface after this entry (rule 23).** Zero code symbols, zero
FOLLOWUPS rows. The envelope open path refuses any capability byte
other than `0x01` with a generic unsupported-capability error that
names no future arm, and hand-crafted `0x02`/`0x03`/`0x04` files are
fail-closed tests. Reserve-proof INBOUND (the "auditor wallet" use
case formerly cited for ViewOnly) is served by the Full wallet's
wallet-less `check_reserve_proof`.

**Reference.** `docs/api/wallet_rpc.yaml` (CapabilityMode narrowed to
FULL); `docs/WALLET_FILE_FORMAT_V1.md` discriminant table;
`.cursor/rules/23-disposition-visibility.mdc`; wallet-rewrite audit
plan (2026-09-07).

## 2026-09-07 — Pinned wallet-envelope vectors regenerated: composition rebuild on a real derived address

**Decision.** The `WALLET_FILE_FORMAT_V1` pinned vectors (`full.hex`,
`state_for_full.hex`) are regenerated. This entry is the authorization
the armed regenerator (`pinned_fixtures_regenerate`, gated on
`SHEKYL_PINNED_REGEN_DECISION`) requires, and the **template** for every
future regeneration: what moved, why, and what vouches for the new
bytes.

**What moved.**

1. `expected_classical_address` was a counting pattern
   (`0x01 ‖ 0xAA×32 ‖ 0xBB×32`) with no relation to the sealed seed. It
   is now **derived**: the 65-byte `version ‖ spend_pk ‖ view_pk` prefix
   of `rederive_account(master_seed, Mainnet, Bip39)` — the production
   derivation the engine open path runs.
2. `seed_format` was `0`, a wire byte `SeedFormat::from_u8` rejects — a
   wallet that could not exist. It is now `0x01` (Bip39), valid with
   `network = 0` (mainnet).

**Why.** A format vector whose fields cannot co-exist in a real wallet
exercises the sealing code but not the format's composition. The rebuilt
fixture is internally consistent, so
`pinned_fixture_address_derives_from_fixture_seed` (oracle: independent,
tier 2 — the production account derivation) can check the composition
property against the frozen bytes.

**Containment note.** The doc-SSOT slice (same date) deliberately did
*not* move these vectors — an unchanged `full.hex` was its proof that
deleting the non-Full capability arms had no blast radius. This
regeneration is a separate, documented format-vector rebuild, not a
violation of that containment.

**Oracle statement (rule per `50-testing.mdc`).** The vectors remain
**self-pinned (tier 3)** drift tripwires — the sealing module vouches
for the bytes. The composition property and the §2.6 wrap-key derivation
carry independent (tier-2) checks alongside.

**Regeneration citation used.**
`SHEKYL_PINNED_REGEN_DECISION="2026-09-07 composition-vector rebuild on
real derived address (KAT taxonomy PR)"`.

**Reference.** `docs/test_vectors/WALLET_FILE_FORMAT_V1/manifest.json`;
`rust/shekyl-crypto-pq/src/wallet_envelope.rs` tests module;
`.cursor/rules/50-testing.mdc` §"Every vector declares its oracle".

---

## 2026-09-10 — Single-Rust-image contract: shared internal libraries are refused (amends 2026-06-11)

**Decision.** `BUILD_SHARED_LIBS=ON` is refused at configure time
(`CMakeLists.txt`, `FATAL_ERROR`); internal C++ libraries are static in
every build type. The Debug-defaults-to-shared behaviour inherited from
the Monero build is deleted, not gated.

**Why.** The 2026-06-11 mechanism selects one Rust archive per *link
head* and verifies the result with a post-link `nm` gate on `shekyld`.
Both assume the C++ libraries between the Rust archive and the binary
are static, so that the binary is the only link head. Under
`BUILD_SHARED_LIBS=ON` every internal library that lists
`SHEKYL_FFI_LINK_LIBS` is its own link head, resolves the generator
expression to `shekyl_ffi`, and embeds a full copy of `libshekyl_ffi.a`.
`nm --defined-only` on a Debug tree found four such `.so`s —
`libcryptonote_core`, `libcryptonote_basic`,
`libcryptonote_format_utils_basic`, `libepee` — each carrying its own
`tracing-core` `GLOBAL_DISPATCH` and its own
`shekyl_archival_retention::constants::EFFECTIVE`, next to the
executable's `libshekyl_daemon_image.a`: five Rust images in one
process. The gate passed: it inspects the binary, and the binary holds
exactly one copy.

The failure this produced was silent and looked like a wallet defect.
The regtest emission-claim e2e (`e2e_emission_claim_accepted_and_applied`)
passed against a Release daemon and failed against a Debug daemon with a
bare `Malformed` from `/submit_transaction`. Phase C now returns a
`VerifyReject` whose reason the submit engine logs at `info`; that
line named the cause: `epoch 1 not finalized at height 1025`. `Blockchain::init` in `libcryptonote_core.so` had armed the
512-block regtest schedule in *its* copy of the latch and logged the
override as active; the RPC submit verifier in the executable read its
own copy, still on the genesis 10 000-block schedule, and computed
`h_close(1) = 20 000`. Every Rust `static` is duplicated the same way;
the epoch latch is only the one that had a visible consequence.

**Why refuse rather than fix shared linking.** Resolving Rust symbols
from the executable into the `.so`s (undefined-in-shlib + exported from
the binary) is platform-divergent (ELF vs Mach-O vs PE) and would exist
only to preserve a Debug-build convenience that has no user — the
production and CI configurations are already static. Per
`16-architectural-inheritance.mdc` (user-protection defaults in
user-absent contexts) the inherited default inverts to a loud refusal.
Deleting the configuration removes the failure class; a gate that
walked every `.so` would only arbitrate it.

**Consequences.**

- Debug builds link statically (longer links; `docs/COMPILING_DEBUGGING_TESTING.md`
  rewrites its shared-library section accordingly).
- `utils/health/clang-*.sh` and `Makefile` `debug-all` drop their
  `BUILD_SHARED_LIBS` flags; the CI artifact-layout comments that
  attributed static internals to "Release defaults OFF" now cite the
  refusal.
- The `nm` gate's coverage claim is exact again: with one link head per
  binary, "one `GLOBAL_DISPATCH` in `shekyld`" is "one Rust image in the
  `shekyld` process".
- Reversion clause: reopen only if a shipped binary must load Rust code
  from a shared object (a plugin surface, a language binding). The
  substrate is that binary's link map; the re-evaluation is a fresh
  decision-log entry that also specifies how the `nm` gate walks its
  shared objects.

**Reference.** `CMakeLists.txt` (`BUILD_SHARED_LIBS` refusal),
`cmake/BuildRust.cmake` (per-binary image selection),
`src/daemon/CMakeLists.txt` (nm gate),
`rust/shekyl-archival-retention/src/constants.rs` (`EFFECTIVE` latch).

<!-- Append new entries above this line. Date format YYYY-MM-DD. -->

## 2026-09-12 — `ARCHIVAL_P_DERIVE_V1` retirement AUTHORIZED: `hs_id` derivation to take a rotation index; vector to be re-anchored as V2 (`EU-D8`)

**Decision.** Written **before** D, as its authorization: at this writing V1 is
in the tree and the derivation is unchanged. The persona serving-identity
derivation `derive_p_hs_id_seed(master_seed, net, fmt, p_slot)` is **to be
replaced**, not extended: a new label (`shekyl-archival-p-hs-id-ed25519-v2`, hyphen-normalized
per the existing convention) with a rotation index **always present** in the
preimage. `docs/test_vectors/ARCHIVAL_P_DERIVE_V1` is **to be deleted** and a V2
vector directory minted with a fresh manifest. This entry is the authorization
the regeneration requires under `50-testing.mdc` §"Regenerating a self-pinned
vector is a decision, not a command," and the citation D's regenerator
invocation must carry.

**Ruled by Rick, 2026-09-11**, in the `EndpointUpdate` sequence
(`docs/design/ARCHIVAL_ENDPOINT_UPDATE.md` `EU-D8`): *"there is no chain and no
user wallet, so replace the derivation outright and re-anchor the vector. Mint
the new label, rotation always present, delete V1. Free today, a migration after
genesis — the same argument that decided the envelope arms."*

**What moves.**

1. The `hs_id` label: `…-v1` → `…-v2`. One label never names two functions
   (`30-cryptography.mdc`); adding a preimage term under the old label was
   never available.
2. The preimage gains a rotation index, unconditionally. The rejected
   alternative — "rotation = 0 reproduces today's bytes" — encodes
   absent-iff-zero into a preimage, the representational trick that produces
   the next three-year-old comment.
3. The V1 vector directory (`manifest.json`, `vectors.json`, tier-1 HKDF
   intermediates + tier-2 end-to-end material) is deleted by D. V2 is minted
   fresh, not derived from V1's bytes.
4. The `shekyl-archival-p-hs-id-ed25519-v1` row of
   `docs/design/CRYPTO_DOMAIN_REGISTRY.tsv` (mechanism 2, const
   `ARCHIVAL_P_HS_ID_INFO`) moves to v2 in the same commit:
   `scripts/ci/domain_registry_gate.sh` asserts the registered literal at its
   defining file, so the old row fails the moment the label changes.

**Why replacement is free today.** No block has been mined on any network and
no user wallet exists; every persona is regenerated deterministically from
its seed. After genesis the same change is a migration.

**What does not move.** The identity and debit-authority tiers of
`ARCHIVAL_P_DERIVE` (GF-1/GF-9 labels) are untouched; only the `hs_id` tier
changes. `p_canonical_id` is unaffected.

**Oracle statement (rule per `50-testing.mdc`).** The V2 vectors are
**self-pinned (tier 3)** drift tripwires, as V1's were. The V1 manifest's
`regeneration_command` (`kat_regenerate_archival_p_derive_v1 -- --ignored`)
predates the citation gate and is not gated; D replaces the regenerator along
with the vector rather than inheriting an ungated one, and the V2 regenerator
refuses to run without citing this entry.

**Regeneration citation to use.**
`SHEKYL_PINNED_REGEN_DECISION="2026-09-12 ARCHIVAL_P_DERIVE_V1 retirement
authorized; hs_id rotation index; V2 re-anchor (EU-D8)"`.

**Sequencing.** D is the last step of C0 → A → B+C1 → D. Until it lands, B+C1's
wire has no second address to rotate to (a STAGED callee-without-caller,
recorded at `EU-D10`).

**Reference.** `rust/shekyl-crypto-pq/src/archival_p.rs`
(`ARCHIVAL_P_HS_ID_INFO`, `derive_p_hs_id_seed`);
`docs/test_vectors/ARCHIVAL_P_DERIVE_V1/manifest.json` (to be deleted by D);
`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv` (the v1 row, to move with D);
`docs/design/ARCHIVAL_ENDPOINT_UPDATE.md` §9;
`.cursor/rules/50-testing.mdc` §"Regenerating a self-pinned vector".

---

## 2026-09-12 — JoinMarket vin gains a mandatory serving endpoint (`EU-D3`); the gate-4 lifecycle tripwire is re-pinned

**Decision.** The archival bond-post vin carries the persona's serving
endpoint — the raw 32-byte Ed25519 public key of its v3 onion service —
present iff `post_kind == JoinMarket` and **mandatory** there (a bond
without an endpoint was the discovery gap), immutable for the record's life.
Ruled by Rick (`docs/design/ARCHIVAL_ENDPOINT_UPDATE.md` `EU-D3`,
2026-09-11; narrowed to JoinMarket-only by the 2026-09-13 entry below);
landed under `107-consensus-atomic-cutovers.mdc` as PR #724 (`f103acd38`,
2026-09-13).

**What moves.** Every serialized JoinMarket vin gains 32 bytes after
`bond_spend_pk`. The self-pinned gate-4 lifecycle fixture
(`rust/shekyl-archival-retention/tests/fixtures/gate4_lifecycle_kat_v1.json`,
`join.wire_hex`) pins that wire, and the C++ integration test
(`tests/unit_tests/archival_bond_post_integration.cpp`) parses the same hex
with the C++ decoder — so the re-pin is the cross-language check that both
serializers moved together. The fixture's endpoint is a deterministic pattern
(`0x0E × 32`), as `bond_spend_pk`'s is: the tripwire pins wire shape and
record commit, not the onion derivation.

**Why free.** No chain has been mined on any network and no user wallet
exists; there is no legacy JoinMarket vin to accommodate.

**Regeneration citation to use.**
`SHEKYL_PINNED_REGEN_DECISION="2026-09-12 JoinMarket endpoint mandatory
(EU-D3); gate-4 lifecycle re-pin"`. The gate-4 regenerator is armed with the
citation check by the same PR (it was an unarmed rewrite-on-request before,
the shape `50-testing.mdc` calls a one-command silencer).

**Reference.** `rust/shekyl-archival-retention/src/bond_wire.rs`
(`ArchivalBondPostVin::endpoint`, `check_couplings`);
`docs/design/ARCHIVAL_ENDPOINT_UPDATE.md` §3.

---

## 2026-09-13 — `EndpointUpdate` (bond-post kind 4) REJECTED: a bonded persona's endpoint never changes; the `ARCHIVAL_P_DERIVE_V1` retirement authorized 2026-09-12 is WITHDRAWN

**Ruled by Rick, 2026-09-13, verbatim:** *"IT has always been - who said it
could rotate? That is a HARD NO. Rotating an existing bond is a dead giveaway
for someone to link it. IT has been the rule for a long time. THe roation
COULD be about a daemon, but how the fuck would you lose the key if it's
derived from the seed?"*

**Decision.** A bonded persona's serving endpoint is committed at
`JoinMarket` and never changes. A new onion address is a new persona: Release
under the cold `bond_spend_pk`, then a fresh `JoinMarket`. There is no
`EndpointUpdate` post kind; byte 4 of the bond-post kind is unassigned.

**What this withdraws.** The entry above this one's predecessor,
"`ARCHIVAL_P_DERIVE_V1` retirement AUTHORIZED" (2026-09-12): no rotation
index enters the `hs_id` preimage, the v1 label and vector stay, and the
regeneration citation it minted must not be used. The 2026-08-10
"rotation-in-place" and kind-4 carrier paragraphs of
`ARCHIVAL_CHALLENGE_MECHANISM.md` §7 item 2, recorded as rulings, were not
Rick's and are replaced in place. The `EndpointUpdate` round record
(`docs/design/ARCHIVAL_ENDPOINT_UPDATE.md`) now carries the rejection and
keeps `EU-D1`, `EU-D3`, `EU-D4` as the JoinMarket-endpoint design.

**What was built and excised.** PR #717 carried the JoinMarket endpoint
(vin field, record column, LMDB v13) interleaved with the kind-4 arm; the
kind-4 half was excised before merge and the JoinMarket half re-cut as its
own PR, #724, merged 2026-09-13 (`f103acd38`). Archive tags: `archive/feat/eu-b-c1-endpoint-update-wire-2026-09-13`
(the #717 branch), `archive/feat/eu-d-hs-id-rotation-2026-09-13` (D's
design pass, never built).

**Why the rejected reasoning failed.** The onion key is an HKDF child of the
seed (cannot be lost); the address is published in the `JoinMarket` post
(public is its normal state); a compromised host holds the serving seed and
identity key, which no endpoint change takes back — only Release does, and
Release is authorized by the one key never on the host.

---

## 2026-09-13 — Attestation pass countersignature moves to v2 (`SF-D8`, anchor-bound): pinned attestation vectors regenerated

**Decision.** The consensus helper `verify_pass_countersignature`
(`rust/shekyl-archival-retention/src/attestation_wire.rs`) is re-anchored
to the `SF-D8` transcript as finally ruled — a requester-supplied
**chain anchor** buried at the segment-freeze depth, gated by `P` and
looked up on the connecting chain at admission — and the pinned vectors
that froze the v1 shape are regenerated. This entry is the authorization
the armed regenerators require under `50-testing.mdc` §"Regenerating a
self-pinned vector is a decision, not a command," and the citation their
invocations carry.

**Ruled by Rick, 2026-09-13**, in the shard-fetch round
(`docs/design/ARCHIVAL_SHARD_FETCH.md` `SF-D5` / `SF-D8`, second
amendment; landed as that round's §9.1 step (a0), "the v2
pass-countersignature verifier, first and alone"). The same day's
**first** amendment — requester-random `nonce[32] ‖ height_le[8]` with
signed height required to equal the predecessor height — was drafted,
adversarially reviewed, and SUPERSEDED before landing: a requester-chosen
integer carries no existence property (`P` signs blind, so a lone witness
could pre-fetch a signature for any future height), and exact equality
misses every honest fetch that spans a block boundary. It is recorded
here so it is not re-derived.

**What moves.**

1. **The request header and the signed message.** v1 signed the 32-byte
   block-bound nonce `H(block_hash(h−1) ‖ cb_out_key ‖ P ‖ s ‖ E)` alone.
   v2's request carries one header decoding to 72 bytes,
   `nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32]`: fresh random,
   then the requester's own chain at `tip − archival_reorg_depth_blocks`
   (720) — height and hash. `P` signs the **decoded** 72 bytes in
   canonical binary followed by `shard_id_le[8]`, the `u64` it parsed from
   `/shard/{id}` (80 bytes; never the header's textual form, so Rust and
   C++ cannot disagree on a wire variant). A signature that does not
   cover the parsed route id is a confused deputy. `cb_out_key` and the
   challenge tuple leave the message: the fetch proves `P` served, not
   which miner asked.
2. **Why an anchor, and why 720 deep.** The anchor restores the existence
   property `RF-D3`/`RF-D5` gave the v1 nonce — the block had to exist to
   be hashed — while keeping the nonce requester-random so `P` cannot
   recognise a witness. Anchoring at the **tip** hash would make the
   signature fork-sensitive: a `P` that saw the losing side of a
   same-height race first signs a hash that never becomes canonical and
   eats an unpriced miss. At 720 the hash is the segment-freeze depth
   (`SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`, const-asserted equal in the
   retention KAT), identical on every honest node's chain — no new "this
   depth is safe" assumption. **Priced residual:** burial depth is lead
   time. A `P` that skips its own gate can sign a pass anchored `hash(T)`
   at tip *T* that is admissible at *h* ∈ [*T* + 720, *T* + 720 + *L*],
   a day out, and pre-sign the coming day for a colluding requester.
   Fork immunity and short lead are one knob; fork misses land on honest
   operators unpriced, collusion lead is already priced by the 2-of-3
   quadratic. Accepted.
3. **`P`-side gate (lands with (a), `RF-R1`).** Before signing, `P`
   requires `anchor_height ∈ [p − 720 − L, p − 720 + L]`, `p` its own
   height, else the identical 404. The upper bound is what makes
   freshness against a non-colluding witness **structural** rather than
   economic: without it a lone witness at height *T* sends `hash(T)` and
   holds a signature usable at *T* + 720. The lower bound is hygiene. The
   gate is two-sided with the same `L` so a `P` one block behind does not
   refuse the network and no `P` gates distinctively. `P` needs a
   **height**, not a chain — one `u64` from the host over the loopback the
   claim leg already requires; `shekyl-p-serve` stays chain-blind.
   **Residual, recorded:** the gate leaks whether `P` is synced (a
   requester can binary-search `P`'s height through 404s). A synced `P`
   answers like every other synced `P`; an unsynced one is already
   failing challenges. The leak is "synced or not", not identity.
4. **Admission.** `PassRecord` carries `nonce: [u8; 32]` and
   `anchor_height: u64` (neither derivable); the **hash is not carried**
   — admission reads it from the connecting chain, which is what makes a
   fabricated hash fail. With `h` the block's **validated** predecessor
   height: `anchor_height ∈ [h − 720 − L, h − 720]` else
   `AnchorOutOfWindow`; transcript rebuilt with the connecting chain's
   hash at `anchor_height` (alt chain above the fork point when
   validating on an alt chain — nothing caps reorg depth, so main-chain
   lookup alone would be a consensus split) and verified under `P`'s
   bond hybrid key, else `BadCountersignature`; every pass record refused
   while `h < 720 + L` (724) — no anchor exists; first settlement is at
   10 000, nothing lost. The `attestation_root` record layout becomes
   `header ‖ nonce ‖ anchor_height ‖ signature`; the prunable witness
   entry becomes `nonce ‖ anchor_height ‖ signature`
   (`ATTESTATION_WITNESS_MAX_BYTES` 866 568 → 876 808, +40/entry versus
   v1, Rust-authoritative, C++ asserted equal). The root's customization
   string does **not** rotate: no chain carried the old layout, and the
   genesis-frozen empty root (`count = 0`) is byte-identical — pinned
   unchanged.
5. **Constants, single-sourced.** `archival_reorg_depth_blocks` (720,
   existing) gains its third consumer as the anchor depth; its JSON
   comment now names both danger directions (lower → reorg-sensitive
   anchor and honest fork misses; higher → longer collusive lead) and the
   `PDM-Q11` `D_max` gate as a consumer. New
   `archival_attestation_anchor_lag_blocks = 4`, **PROVISIONAL**,
   `build.rs`-enforced `≥ 2`; Rust reads it, C++ sizes the window through
   `shekyl_archival_pass_anchor_window` and holds no copy.
   *Sizing:* too small produces honest witness misses (unpriced); too
   large costs one block of pre-fetch lead per unit against a 720-block
   floor and one block of epoch slack per unit against 10 000 — so err
   large. Two blocks of fetch-plus-`SF-D6`-retry span (the only fetch
   figure is a ~180 KB/s burst floor from a null result, and bounded
   retries stretch one attempt to minutes), one of `P`/requester skew,
   one of margin: four. *Falsifier:* the W₂ / PD-F-2 dispersion
   measurement, either direction — p99 under two minutes → 3; over six
   → the answer is **not** to raise `L` but that `SF-D6`'s retry budget is
   too generous, because `L` would be absorbing what the budget should
   bound. *Recorded residual:* `L` / 10 000 of slack at the epoch
   boundary; not fixed.
6. **The scheme domain.** `SCHEME_DOMAIN_ATTESTATION` rotates
   `shekyl/archival-attestation-scheme-v1` → `…-v2`. One label never names
   two functions (`30-cryptography.mdc`); a v1 signature can never verify
   as v2 independent of the message layout. No retired-label const is
   kept; `v1_domain_signature_does_not_verify_under_v2` is the negative
   control.
7. **Deleted.** `attestation_nonce()`, its cSHAKE customization
   `shekyl/archival-attestation-nonce-v1`, and the `prev_block_hash` /
   `cb_out_key` / `cb_out_key_readable` verifier inputs (FFI verdicts 8
   and 12 RETIRED; 13 `MALFORMED_ANCHOR_TABLE`, 14 `ANCHOR_OUT_OF_WINDOW`,
   15 `BELOW_ANCHOR_THRESHOLD` minted). `MECH1_EXPECTED` 50 → 49.

**Vectors regenerated under this entry.**

- `rust/shekyl-archival-retention/tests/attestation_wire_kat.rs`:
  `ROOT_TWO_EXPECT_HEX` (record layout gained nonce and anchor height);
  `NONCE_EXPECT_HEX` deleted with its function and replaced by the
  hand-computed `REQUEST_HEADER_EXPECT_HEX` and `MSG_EXPECT_HEX`
  concatenation pins.
- `rust/shekyl-archival-retention/tests/fixtures/attestation_pass_countersignature_v2_pinned.json`
  — **new.** A fully deterministic positive vector: `P`'s identity keypair
  from `derive_archival_p_keys([0x5A; 64], Mainnet, Bip39, slot 0)`, the
  ML-DSA leg hedged with a fixed seed, over a fixed
  `(nonce, anchor_height, anchor_hash, shard_id)` with a deterministic
  `kat_chain_hash` window at `predecessor_height = 4242`. Rebuilding from
  the operands must reproduce every pinned byte; the pinned signature
  must verify inside the window against the pinned chain and fail under
  any single-term change, a forked anchor hash, or a shifted window.
  Threshold pinned at 723 (refuse) / 724 (accept) in Rust, FFI, and C++.
- `docs/test_vectors/PQC_HYBRID_V2_KAT.json`: the `attestation` surface
  vector re-signs under the `-v2` domain (the other five surfaces are
  reused byte-identically by the idempotent writer).
- `rust/shekyl-rpc-types/build.rs` `PINNED_DIGEST` re-pinned for the
  added `archival_attestation_anchor_lag_blocks` key (a different `L` is
  a different chain).
- Cross-language: the FFI attestation-verify tests and the C++
  `archival_attestation_verify` pinned-vector test consume the same fixture,
  under this same citation. (Renamed `_kat.json` → `_pinned.json` in review,
  2026-09-14: the signature bytes are tier 3, and rule 50 reserves the KAT
  name for tiers 1–2 — the oracle statement below is unchanged.)

**Oracle statement (`50-testing.mdc`).** The root and witness pins remain
**self-pinned (tier 3)** drift tripwires. The header and message pins are
**hand-computed (tier 1)** — the concatenations are checkable by eye. The
signature fixture is **self-pinned (tier 3)** for the bytes, with an
independent (tier 2) check alongside: the verifier accepts it and rejects
every single-term mutation, so sign/verify co-drift cannot pass.

**Regeneration citation used.**
`SHEKYL_PINNED_REGEN_DECISION="2026-09-13 SF-D8 v2 pass countersignature: nonce ‖ anchor_height ‖ anchor_hash ‖ shard_id under -v2 domain, anchor window [h−720−L, h−720] (ARCHIVAL_SHARD_FETCH.md §9.1 step a0)"`.

**Reference.** `docs/design/ARCHIVAL_SHARD_FETCH.md` `SF-D5`, `SF-D8`,
`SF-D13`, §9.1 (a0); `docs/design/ARCHIVAL_CREDIT_WIRE.md` §3;
`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv` (scheme row rotated, nonce row
deleted); `config/consensus_constants.json`; `.cursor/rules/50-testing.mdc`.

---

## 2026-09-14 — `PL-D3` ratified: the leaf's 4th scalar becomes a Pedersen commitment to the PQC key; the leaf-hash vectors are re-pinned

**Decision.** Every FCMP++ spend identified the output it spent through the public
4th leaf scalar (`PL-D1`, [`docs/design/FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md)).
Ratified fix `PL-D3` (Rick, 2026-09-14, in-channel; the written form in §6.2 of
that document): the published per-output value is `CM ‖ record`, 64 bytes, where
`CM = k·G_k + r·J` is a Pedersen commitment to the key scalar
`k = H_ℓ(hybrid_pk)` (cSHAKE256 under `shekyl/pqc-leaf-key-v1`, reduced into the
Ed25519 scalar field), `r` is an HKDF-derived blind under a guard counter, and the
record is `cSHAKE256("shekyl/pqc-leaf-record-v1", pk ‖ r_h)` (`PL-D3a`, kept for
the whole v3 era). The leaf's 4th scalar is `CM.x`; the circuit proves
`K + r·J = CM` for the verifier-computed `K = k·G_k` instead of an equality with
a public hash. Point validity is an admission rule; the wallet verifies both
halves at scan. The prefixed-Blake2b leaf hash `shekyl-pqc-leaf` is retired.

**What moves.** Every pinned vector that captured the old leaf value or a root
over it (census companion §9 S1, class a/b):
`docs/test_vectors/PQC_LEAF_HASH_KAT.json` and `PQC_LEAF_HASH_RAW_PK_KAT.json`
(retired — they pin the retired function; replaced by
`PQC_KEY_SCALAR_KAT.json` for `k`/`K` over the same raw-key inputs and
`PQC_LEAF_COMMITMENT_KAT.json` for `(combined_ss, idx) → CM ‖ record ‖ r ‖ r_h ‖ ctr`),
`docs/test_vectors/PQC_SCAN_OUTPUT_KAT.json` (the `h_pqc` field becomes the
64-byte `pqc_leaf` entry), the `ct2_tier_{a,b}.json` trees and their roots, the
genesis `golden_kat.rs` constants (the genesis transaction publishes the new
`0x07`), the archival `*_kat_v1.json` fixtures that embed leaf bytes, and the
`0x07` shape rule's width (`64·n`). The new NUMS generators
`PQC_LEAF_COMMITMENT_G_K` / `_J` are pinned in the frozen-points KAT.

**Also moved by the implementation (2026-09-14, same citation):** the three
`GENESIS_TX` pins in `src/cryptonote_config.h` (the genesis coinbase publishes
five 64-byte entries; `+160` bytes) and with them the frozen block-0 ids —
`docs/GENESIS_ALLOCATIONS.md`, `shekyl-rpc-types::identity`,
`tests/unit_tests/mining_parity.cpp`, `regtest_coinbase_hashes.json` — the
captured regtest coinbase block vectors `regtest_coinbase_h{0,1,2}.block` and
the `shekyl-rpc-types` miner-tx vectors extracted from them;
`docs/test_vectors/WITNESS_HEADER.json` (the multisig witness header grows to
288 bytes / 9 fields: `[O][I][C][CM][r][x][y][z][a]`);
`docs/test_vectors/TX_EXTRA_PQC_ROUND_TRIP.json` (constants only); the
`shekyl-tx-weight` `FCMP_PROOF_SIZE_KAT` table (the opening leg changes every
cell); the emission vin fixtures (`emission_connect_kat_v1.json` — the vin no
longer carries `pqc_pk_hash`, ruling 9), the serve-credit fixtures that embed
leaf bytes (`gate2_serve_credit_kat_v1.json`,
`serve_credit_equivalence_kat_v1.json`, `serve_credit_tx_parity_v1.json`,
`pruned_tx_hash_parity_v1.json`); and two store version pins that make a stale
tree loud — LMDB `VERSION 13 → 14` and the wallet curve-tree store
`SCHEMA_VERSION 4 → 5` (same byte layouts; every leaf, layer hash and root in
an older store came from a derivation no current node reproduces; pre-genesis:
delete and resync).

**Oracle statement (`50-testing.mdc`).** `PQC_KEY_SCALAR_KAT.json` is
**self-pinned (tier 3)** drift tripwire over the same degenerate lengths the
retired raw-pk pins covered, with the tier-2 check beside it that
`shekyl_fcmp::PqcKeyScalar` forwards to the owner. `PQC_LEAF_COMMITMENT_KAT.json`
is **self-pinned (tier 3)** with the tier-2 check that `CM` opens to
`K(pk) + r·J` and that the recipient's scan re-derives the identical entry.
The fix-falsifier (`rust/shekyl-wire/tests/pl_d1_fix_falsifier.rs`, red on the
old tree) and the binding-falsifier (`test_wrong_opening_fails` in the vendored
circuit crate) are the tier-2 checks on the mechanism itself.

**Regeneration citation used.**
`SHEKYL_PINNED_REGEN_DECISION="2026-09-14 PL-D3 leaf commitment: 0x07 = CM ‖ record, CM = k·G_k + r·J opened in-circuit; leaf-hash vectors retired and re-pinned"`

**Reference.** `docs/design/FCMP_SPEND_LINKABILITY.md` §6.2, §10, §12;
`docs/audit_trail/FCMP_SPEND_LINKABILITY_CENSUS.md` (was `docs/design/`; moved 2026-09-23) §8 (pre-flight measurements);
`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv` (mechanism-4 `shekyl-pqc-leaf` retired;
two mechanism-1 customizations and two mechanism-2 labels added);
`.cursor/rules/50-testing.mdc`.

---
## 2026-09-17 — Two stores by obligation, not by posture: the wallet holds serving state, the daemon holds only archival consensus state; daemon uniformity forecloses any archival serving path in the daemon

**Context.** The wallet-side shard store (`shekyl-curve-tree`'s redb
`LeafStore`, `rust/shekyl-curve-tree/src/store/redb_backend.rs`, 128-byte
leaves at `SCHEMA_VERSION = 5`, served by `shekyl-p-serve`) and the daemon's
consensus store (`shekyl-chain-store`, DRS) are two databases. The question
was whether that split is a transitional duplication to be collapsed, and what
justifies it if not. Ruled by Rick 2026-09-17, in-channel; verified at the
cited sources.

**Amended 2026-09-18 (`PDM-Q-F33`; PR #775 landed `e685ef1cd`, #774 landed
`eee838d4d` fifteen minutes later, so the re-key fell to PDM).** The
*architecture* below — two stores by obligation, no archival serving state
in the daemon, all daemons prune uniformly — stands and is what `PDM-Q9`
ruled on. Its *unit-bearing consequences* are written against the leaf
partition and re-key under `PDM-Q6` item 4 / F32 / Q12
([`ARCHIVAL_PRUNED_DAEMON_MODE.md`](design/ARCHIVAL_PRUNED_DAEMON_MODE.md)):
(2) the segment partition → the shard partition `b_*` over retained per-tx
length rows closing at `SHARD_BYTES`, consensus by the same admission
argument, with the one-home / const-assert / no-provisional-marker hazard
transferred to `SHARD_BYTES`; the leaf partition (`SEGMENT_LEAF_COUNT`,
`frozen_segment_count`, `SEGMENT_LAYER_J`) is a deletion surface at
E4 / S-ARCH and its interim tie stays owed until then; (3) the daemon's
`R_k` skeleton → the two hash rows `txs_prunable_hash` / `txs_pqc_auth_hash`;
the E3 sentence ("import `SEGMENT_LEAF_COUNT` / `SegmentId` and define
PDM's discard unit in them") is **refuted** by Q12 — S-PRUNE derives `b_*`
from the A4 rows and E3 consumes it. The text below is retained as ruled,
with its era; read it with this paragraph.

**Decision — RULED.** The split stands, on a justification that does not
depend on deployment posture or on who owns the box:

1. **The wallet-side store is the thing the bond obligates, not a duplicate.**
   `shekyl-curve-tree` carries two purposes: membership-path assembly, and
   `serving_route` (`rust/shekyl-curve-tree/src/lib.rs`; consumed by
   `shekyl-p-serve` and `shekyl-p-fetch`). The first is the privacy argument
   that is latent under a co-resident daemon. The second is unconditional — an
   archiver must hold its shards to serve them; that is what it is bonded to
   do, and no posture makes it optional. The wallet-side store stands on the
   serving purpose whatever becomes of the path-assembly one.
2. **Under PDM the two stores stop overlapping.** A full daemon co-resident
   with an archiver duplicates bytes; the pruned-daemon round
   (`ARCHIVAL_PRUNED_DAEMON_MODE.md`) exists so the daemon discards what the
   archival market holds. The daemon keeps consensus state and skeleton; the
   archiver keeps the segments. The duplication is a property of the
   transitional deployment, not of the design.
3. **Daemon uniformity — the argument that survives everything else.**
   "`P` is serving these shards" rides the bond-post wire in cleartext
   (`Holdings::ShardSetCompact(shard_ids)`,
   `rust/shekyl-wire/src/transaction.rs:502`). What must never leak is
   **`P` → Principal**. The daemon is the one process with a publicly
   identified network address — it peers. If a daemon backing an archiver
   behaved differently from a plain one — extra tables, extra RPC surface, a
   different disk footprint, different latency under load — probing daemons
   would reveal that *this address has an archiver behind it*. That does not
   name `P`, but it puts the Principal's public identity and archival
   participation in one bucket, reachable by anyone who can connect to peers.
   Uniform daemons remove that probe channel rather than mitigating it.
   **Precision from review (2026-09-18):** the premise "the daemon's IP is
   known" holds on the clearnet posture, which the relay round already
   classes as confidentiality-and-integrity-not-anonymity (PW-3a); on the
   ruled Tor default a daemon's peers see an onion. Uniformity is therefore
   defence in depth that matters most for the operators who have no other
   anonymity, and any clearnet RPC surface an operator exposes — and it is
   the correct default because posture is the operator's choice, not the
   protocol's. *SUPERSEDED: "removes the channel entirely"; "holds whatever
   any operator's posture is."* Two textbook channels were raised against
   the design in review and **withdrawn** on the record: transaction-origin
   analysis of `P`'s bond-lifecycle submissions (the standard Dandelion++
   residual, clearnet-only, π₀ = 0 measured on Tor — `DAEMON_RELAY_PRIVACY.md`
   §6; not a channel the split creates) and co-located hidden-service load
   correlation (needs a clearnet candidate set, a measurable effect from one
   capped 3.33 MB stream, and Pi-class hardware nobody archives on; not a
   channel the split creates either). **Noise NN over clearnet (planned;
   paused for the DRS storage migration) does not move this:** it hides the
   *traffic*, not the fact that a given IP is a Shekyl node — an active
   prober still completes the handshake with a known address, and NN carries
   no authentication to refuse it with (PW-19a). NN mitigates
   confidentiality, not identity; the uniformity argument stands unchanged
   under it.

**The line, stated so it is not redrawn.** The daemon holds **archival
consensus state** — bonds, serve credits, settlement, slash — because every
daemon validates those and they are uniform by definition. The daemon holds
**no archival serving state, ever**. Consensus is universal; serving is
elective, and elective behaviour in a publicly addressed process is a
fingerprint.

**The criterion under the line (review, 2026-09-18).** The fingerprint is
**persistent, posture-correlated** state or behaviour: a bond is a months-long
commitment and serving state is durable, so a daemon carrying either differs
from its neighbours for as long as the bond lives. **Episodic** actions any
daemon takes for its own reasons — fetching a shard to inspect the
visualisation, to confirm a transaction, or as the **witness** verifying a
challenge it drew (Q8; the memory-only seed ring of Q10 retains nothing past
inclusion) — carry no posture signal, because every daemon does them sometimes
and none retains anything afterwards. So: *the daemon may do anything episodic
and universally available; it may hold nothing durable that correlates with
archival participation.* That admits the witness fetch and forecloses the
fast path without a per-case list. Mining is elective and long-term, but it
is not archival posture and is public through its own door.

**Corollary — pruning posture is part of uniformity (RULED with this
entry).** Full and pruned daemons differ observably. If archiver operators
tended to run full daemons, "runs a full node" would become the fingerprint
with no archival code involved. **All daemons prune uniformly**, and the
archiver-backed daemon sits at the network's default posture — which is part
of the reason for the two-store split: the segments live in the wallet-side
store so the daemon beside it can prune like every other. PDM owns the
default; this is the constraint it carries.

**REJECTED, recorded so it is not rediscovered: an archival fast path in the
daemon.** Once wallet and daemon are co-resident, letting the daemon serve
segments directly (it already has the blocks; skip the IPC hop) is the obvious
optimisation. Every form of it makes an archiver-backed daemon observably
different from a plain one and reopens exactly the channel the split closes.
**No archival serving path in the daemon, at any performance argument.**
Reopening criterion (rule 21): only a change that makes archival serving
universal — every daemon serves, none is elective — would dissolve the
fingerprint; short of that, the rejection is not revisited on latency grounds.

**Consequences recorded with the ruling.**

- **What crosses the boundary is the segment partition, not the leaf
  codec (sharpened in review, 2026-09-18).** A challenge is verified by the
  witness comparing bytes fetched from the **archiver's** store against an
  `R_k` it holds **locally** (`served_frame.rs:9–12`) — and under PDM that
  local `R_k` is the skeleton the **daemon's** store keeps after discarding
  leaves. Four objects must agree across that boundary, and they are not one
  kind of thing. (1) **Leaf bytes** (128 B = 4 Selene scalars): already
  consensus — the hash preimage, PL-D3 frozen, rule-142 pinned, `LEAF_BYTES`
  derived from `SCALARS_PER_LEAF` with a const-assert (`segment.rs:36`);
  nothing to share. (2) **The segment partition** — `SEGMENT_LAYER_J = 2`,
  `outputs_per_node(j)`, `SegmentId` numbering (`segment.rs:18,:42,:48`) —
  **and it is consensus, which inverts the first reading (design review,
  2026-09-18).** `frozen_segment_count(leaf_count) = ⌊leaf_count /
  SEGMENT_LEAF_COUNT⌋` (`shekyl-archival-retention/src/segment_freeze.rs:12–13`)
  is *"deterministic in its one consensus input (O-1)"*; ~~bond admission
  reads it to decide which `shard_id`s are admissible~~ — **corrected
  2026-09-19: it does not.** `frozen_segment_count`'s three consumers are the
  D2 escalation operand (`blockchain.cpp:1502`), the coverage RPC
  (`archival_shard_coverage.cpp:34`) and the freeze / pop-revert path
  (`db_lmdb.cpp:7997`); none is bond admission, and `ShardSet::new`
  (`bond_wire.rs:210-227`) bounds a `shard_id` against no chain state at all.
  Bond admission's shard predicate was RULED 2026-09-19 and is being **built,
  not ported** —
  [`ARCHIVAL_BOND_ADD_ADMISSION.md`](design/ARCHIVAL_BOND_ADD_ADMISSION.md)
  §3. And pop revert
  deletes exactly the rows with `shard_id ≥ frozen_segment_count(post_trim)`
  (O-3); both daemon hooks consume it via
  `shekyl_archival_frozen_segment_count`. A divergent partition therefore
  does not fail challenges silently — it **forks**, at admission and at
  revert. Better news for safety, and it relocates the argument: the
  partition needs no shared home as a courtesy; it is a consensus surface
  and is treated as one. **Where the tie is thin today:** `SEGMENT_LEAF_COUNT`
  is *generated* in archival-retention (`build.rs:249`, from the economics
  config) and const-asserted against the `shekyl-fcmp` width product
  `38·18·38 = 25 992` (`segment_freeze.rs:44–46`); the wallet-side store
  computes `outputs_per_node(SEGMENT_LAYER_J)` from the same widths
  independently (`segment.rs:112`). The two agree *through the widths*, not
  through each other — change `SEGMENT_LAYER_J` and nothing asserts the
  store's segment is still the consensus segment. Three refinements
  (2026-09-18), the first leading: **(i) `SEGMENT_LAYER_J` is marked
  "provisional" (`segment.rs:17`) and is de facto consensus-frozen — the
  marker invites the fork.** A reader takes it at face value, moves `j` to
  3, and the wallet store partitions at 987 696 leaves while
  `frozen_segment_count` keeps admitting `shard_id`s against 25 992; no
  gate, and a comment that said it was safe. Either the marker goes or the
  tie lands, and the marker going is not the cheaper fix. **(ii) The config
  file is the more dangerous door:** `consensus_constants.json` is editable
  without touching Rust, curve-tree would never notice, and the edit reads
  as a parameter tune when it is a partition change. **(iii) The config
  value reaches challenge leaf selection too**, not only admission and
  revert: the production geometry for `challenge_leaf_index` is the
  per-segment leaf count recorded in the segment registry at freeze
  (`blockchain.cpp:5050–5073` → FFI), and that row is written from
  `SEGMENT_LEAF_COUNT`. (`challenge.rs:273` passes the constant directly,
  but that is a test.) So a config move partitions admission, revert and
  challenge selection together and leaves the store behind. **The
  dependency already runs archival-retention → curve-tree**
  (`Cargo.toml:46`), so
  archival-retention is the crate that sees both and is where the equality
  assertion belongs; E3/S-CURVE is the unbuilt side that must consume
  `frozen_segment_count` / `SEGMENT_LEAF_COUNT` rather than mint a
  partition. **The hazard has a recorded instance at this exact boundary:**
  `challenged_leaf_offset_in_chunk` carries the RF-D8 note
  (`segment_freeze.rs:89–92`) — a first FFI draft subtracted a
  segment-relative index from a global tree position, *"selected leaf 0 of
  every chunk for every shard past the first, so every signature verified
  against the wrong leaf and the C++ end-to-end path rejected what the Rust
  KATs (which had the arithmetic right, locally) accepted."* "One home for
  this arithmetic (RF-D8)" is already the established remedy; cite it
  rather than argue from first principles. (3) **`R_k`** — `try_extract_r_k` over `shekyl_fcmp::tree` layer
  math (`ops.rs:9,:65`): consensus by construction through `shekyl-fcmp`;
  what E3 owes is the CT-0 freeze KAT
  (`shekyl-fcmp/tests/curve_tree_freeze.rs`) run against its own skeleton.
  (4) **The served frame** (`served_frame.rs:17–24`, `shekyl_curve_io`
  canonical varint): already single-sourced, reasoning written at `:34–40`.
  Ordering for the shared-code work therefore reads **partition first** —
  exposed as a *consensus* surface, which makes it more urgent, not less —
  then schema gates and the shared key macro. *SUPERSEDED: "the leaf
  encoding becomes a wire format"; "codec first"; "the partition is not
  consensus" (the first reading of this review).* FOLLOWUPS row.
- **Two hazards the sharpening surfaced.** (a) **A second pin of 720:**
  `segment.rs:20–22` hardcodes `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS = 720`
  beside a comment "same numeric value as `ARCHIVAL_REORG_DEPTH_BLOCKS`",
  which is generated from the economics config (`build.rs:210`) — two
  constants, one meaning, no assertion joining them; if the config moves,
  segments keep freezing at 720 while the fork analysis (`SO-D8e`), the bond
  assembly window and the pass anchor move. FOLLOWUPS row (the existing
  CT-1 dedup row, amended). **Site constraint:** the assert cannot live in
  `shekyl-curve-tree` — `ARCHIVAL_REORG_DEPTH_BLOCKS` is generated in
  archival-retention's `build.rs` and the dependency runs
  archival-retention → curve-tree, so the assert belongs in
  archival-retention (which sees both), or curve-tree's copy moves there and
  is imported back. A PR that starts in `segment.rs` discovers this the
  wrong way round. Same site, same PR, as the
  `SEGMENT_LEAF_COUNT == leaves_per_segment()` tie above. **Implementation
  wrinkle on that tie** *(SUPERSEDED 2026-09-18 — landed as described in the
  LANDED note below; `const fn` since the partition PR)*: `leaves_per_segment` and `outputs_per_node` are
  `pub fn`, not `const fn`, so the equality cannot be a compile-time assert
  as written; and `outputs_per_node`'s loop uses
  `u8::try_from(layer).expect(..)`, which is not const (`Result::expect`
  needs `E: Debug`), so the loop is rewritten over a `u8` counter
  (`layer_is_selene` is already `is_multiple_of`, const-stable). For a
  consensus-equality invariant the compile-time form is strictly better
  than a test; a PR that tries the assert first will hit this and may
  settle for a test. The partition PR is therefore three small pieces —
  `const fn` in curve-tree, the equality assert and the 720 assert in
  archival-retention — all in the crate the dependency direction forces,
  all before E3 has anything to import. E3's own two obligations (import
  the partition and define PDM's discard unit in `SegmentId`; run the CT-0
  freeze KAT against its skeleton) are E3's, not this PR's; the FOLLOWUPS
  row separates the two. **LANDED 2026-09-18 (partition PR), with one
  correction to the sketch above:** `shekyl-curve-tree` is only a
  *dev*-dependency of archival-retention — the manifest entry
  `shekyl-archival-retention/Cargo.toml:46` sits under the
  `[dev-dependencies]` header at `:39`, and `path.rs:53–56` records the
  refusal of the production edge as policy (the consensus crate does not
  import the wallet-side store crate) — so the assert could not name
  `shekyl_curve_tree` in the lib. (The sketch quoted `:46` without its
  section header.) The derivation moved instead to the crate both already depend on and
  that owns the geometry: `shekyl_fcmp::tree` now holds `SEGMENT_LAYER_J`,
  `outputs_per_node`, `leaves_per_segment` as `const fn`; curve-tree
  re-exports them; archival-retention asserts `SEGMENT_LEAF_COUNT ==
  leaves_per_segment()` compile-time in the production graph, replacing its
  hand-written width product. The 720 tie landed as the dedup itself, not an
  assert: `shekyl-curve-tree`'s `build.rs` already read
  `consensus_constants.json`, so `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS` is now
  generated from `archival_reorg_depth_blocks` — the same key as
  `ARCHIVAL_REORG_DEPTH_BLOCKS` — and the literal, the interim assert and the
  CT-1 FOLLOWUPS row are gone (a `cfg(test)` assert was tried first and
  refused in review: integration-test targets build the lib without
  `cfg(test)`, so it was skippable). Both doors red-checked. *SUPERSEDED: "the
  dependency already runs archival-retention → curve-tree" as a production
  fact; "the assert belongs in archival-retention" for the partition tie —
  it does, but via `shekyl-fcmp`, not via curve-tree.* (b) **`recon`'s
  oracle is a fact about timing:** `recon.rs:6–13` replicates the daemon's
  C++ leaf-stream derivation bit-exactly, and that duplication is an oracle
  *because* the two implementations are independent. After E3 the daemon's
  derivation is Rust in the same workspace and independence is nominal; the
  argument for two copies lapses and the standard drift argument against
  them returns, with the pinned CT-2 vectors (`CT2_DRAIN_ORDER.md`) and
  header-root equality taking over the oracle role. **The bar that raises
  (design review):** RF-D8 is a case where the cross-language check
  *worked* — C++ rejected what local Rust KATs accepted — so unifying after
  E3 retires a mechanism with a demonstrated catch, not only a redundancy.
  Not grounds to keep two implementations; grounds for a precondition:
  **the CT-2 pins must cover specifically what the cross-language check
  caught — global-versus-segment-relative index confusion — before
  unification**, or the unification loses coverage it cannot see it is
  losing. Unification of `recon` with the shared derivation is therefore
  the expected disposition **after E3, with that vector pinned first** —
  a separate decision, as first recorded.
- **Retention has two owners now.** The daemon's journal horizon pinned in the
  `SO-D8` round (four bond journals back to `h_open(E)` at `h_slash`) is the
  daemon's. The archiver's store has its own — how long a shard is held after
  a release, and whether anything enforces it — and with two databases nobody
  owns that question by default. FOLLOWUPS row; owner named there.
- **The remote-daemon reserves acquire a constituency.** Local `P` store plus
  remote daemon is the non-default posture WI-3 R2-1 and the `2d-2` family
  hold mitigations in reserve for — the
  `min(claimed_tip, verified_frontier + reorg_depth)` clamp among them
  (`ARCHIVAL_BOND_SP_R0_PLAN.md:140,:193`), fully specified and deliberately
  unbuilt because building it now would be remote-daemon defence in the local
  default. If exchanges and heavy stakers are the expected shape of that
  deployment, the reopen criterion for that family is a **deployment
  milestone**, not an unforeseeable event. Not an objection to the reserve;
  a restatement of when it fires.

**What this does not decide.** Which of the wallet's two curve-tree purposes
(path assembly) remains load-bearing under a co-resident daemon — that
ranking is a separate question and the split does not depend on its answer.

**Review record (2026-09-18).** Adversarial review raised seven findings;
two were withdrawn at source (origin analysis; load correlation — see the
uniformity paragraph), one was withdrawn on the Foundation-seed
`CompleteTree` floor (archiver-store durability is an operator's trade, not
the network's availability floor — `FOUNDATION_ARCHIVAL_DISCLOSURE.md:196`,
`V3_STAKER_ARCHIVAL.md:120`), and the rest are folded in above.

**Reference.** `docs/design/ARCHIVAL_SERVING_ROUTE.md` (request contract;
cross-reference added), `docs/design/ARCHIVAL_PRUNED_DAEMON_MODE.md` (the
discard that makes the stores complementary), `docs/design/DAEMON_REDB_STORE.md`
S-ARCH / DRS-E4 (where "no serving state in the daemon" is enforced when the
archival surface is ported — FOLLOWUPS row), `docs/design/ARCHIVAL_BOND_SP_R0_PLAN.md`
(the R2-1 reserve).

---

## 2026-10-04 — Attestation pass countersignature moves to v3: `P` signs a nonce-salted digest of the response it delivered; pinned attestation vectors regenerated

**Ruled by the maintainer, 2026-10-04.** `P`'s countersignature has two
jobs: it shows the read reached `P`'s key, and it seals what `P` delivered.
The v2 transcript (`SF-D8`, 2026-09-13) did the first and not the second: it
named the request and the shard id, and nothing in it described the bytes.
`P` could stream anything and append a valid signature. The serving code
also sent the signature ahead of the body, so a requester held it before a
shard byte arrived.

**What moves.**

1. **The delivery digest.** `D = cSHAKE256("shekyl/archival-pass-delivery-digest-v1",
   nonce ‖ framed)[..32]`, where `framed` is the response body `P` sends
   ahead of its signature (the `RF-D4` frame header, the payload and any
   padding, byte for byte) and `nonce` is the request's 32 requester-random
   bytes. **The nonce is the salt:** `P` cannot compute `D` before the
   request arrives, and a digest made for one request answers no other. It
   leads the preimage at a fixed width, so no length field is needed.
2. **The signed message** gains `D` as its last term:
   `nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32] ‖ shard_id_le[8] ‖
   D[32]`, 112 bytes (was 80).
3. **The pass record and the witness entry carry `D`.** Admission cannot
   recompute it, because the body is not on chain. It verifies that `P`
   signed the carried digest; the requester, who holds the body, is the
   party that checked the digest against the bytes before filing. The
   witness entry is `nonce ‖ anchor_height ‖ D ‖ signature` (3,457 B, was
   3,425) and the witness maximum is 885,000 B (was 876,808). `D` joins
   each record's contribution to `attestation_root`. **The empty root is
   unchanged**, so the genesis header value does not move.
4. **The signature is the response's last bytes.** `P` reads the store
   once: it hashes each chunk as it sends it, then finishes `D`, signs,
   and appends the signature. No more than one chunk is resident, so the
   serving ceiling's memory bound is unchanged. Signing comes after the
   body, so a signer fault there is a refusal trailer in the signature's
   place, not a 404. A transfer that fails mid-body yields no signature
   either.
   *(Rewritten by the entry of 2026-10-06; as first landed, `P` read the
   shard twice and signed between the reads.)*
5. **The scheme domain** rotates `shekyl/archival-attestation-scheme-v2` →
   `…-v3`. One label never names two messages (`30-cryptography.mdc`); a v2
   signature can never verify as v3. No retired-label constant is kept;
   `a_retired_domain_signature_does_not_verify_under_v3` is the negative
   control for both retired labels.

**What the digest does and does not establish.** The signature now commits
to the bytes delivered under this request's nonce: garbage with a valid
signature appended no longer verifies at the requester. It does **not** show
that `P` stores the bytes. A `P` that fetches them from a co-holder on demand
produces the same digest (`ARCHIVAL_TEST_EQUALS_JOB_SEQUENCING.md` §9.4 (ii));
the route's topology prices that. Every read is hashed and signed the same
way, so a challenge read stays indistinguishable from an ordinary one.

**Superseded by this entry.** `ARCHIVAL_CREDIT_WIRE.md` §3's *"there is no
`transfer_digest` … admission could never reconstruct the signed message"*:
admission does not reconstruct the digest, it carries it. And
`ARCHIVAL_PRUNED_DAEMON_MODE.md` `PDM-Q6` item 3's *"no signed content
artifact is added to the wire"*. That item's own argument stands as far as
it goes: an *unsalted* digest that admission could rebuild from the hash
rows would prove nothing, which is why this one is salted by the request and
carried, not rebuilt.

**Not decided here.** The admission windows under `SO-D8` shape R-B (a read
window against an inclusion window) and whether admission carries `P`'s
signature at all are Slice C's Round 0
(`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md` §8.0).

**Vectors regenerated under this entry.**

- `rust/shekyl-archival-retention/tests/attestation_wire_kat.rs`:
  `MSG_EXPECT_HEX` (the digest closes the transcript), `ROOT_TWO_EXPECT_HEX`
  (each record gained the digest), the size pins (112; 885,000), and two
  delivery-digest vectors taken from an independent cSHAKE256 implementation
  checked against NIST's SP 800-185 samples.
- `rust/shekyl-archival-retention/tests/fixtures/attestation_pass_countersignature_v3_pinned.json`
  replaces the `_v2_` fixture. It carries the framed body as an input, so
  its digest can be re-derived.
- `docs/test_vectors/PQC_HYBRID_V2_KAT.json`: the attestation vector's
  domain.

---

## 2026-10-06 — Archival serving: one store read, and five answers that each mean one thing

**Decision.** Changes to the serving route (`RF-R1`), ruled 2026-10-05 and
2026-10-06 and landed together because they touch one serve path and one
client outcome table. The signed message, the scheme domain and the pass
record are unchanged.

The rule the answers follow: **a failure shows as a failure.** A held
shard never answers 404, and `P` failing is never inferred from a response
that stopped.

| Response | Meaning |
| --- | --- |
| 400, empty | The request is invalid. Decided from the head and `P`'s own height, with no store lookup and no branch on holdings. |
| 404, empty | Not held. Only a valid request reaches this, and nothing else does. |
| 503, empty | `P` cannot serve right now and the fault is its own: an unreadable tip, a store failure, or no resident key. |
| 200, body, signature | A good read. |
| 200, body, refusal trailer | `P`'s signer failed after the body went out. |

1. **One read.** `P` reads the store once, hashes each chunk as it sends
   it, then finishes `D`, signs, and appends the signature. The second
   read, the comparison between two digests and the "body changed between
   reads" path are deleted. On the floor device the two-read path took
   102.7 ms per served shard and this one takes 67.2 ms, against 24.6 ms
   before the digest
   (`docs/benchmarks/sfd8_serve_cost_floor_device_20261005.md`, run 3).
2. **An invalid request is a 400, decided before the lookup.** `P`
   validates the request before it looks up the shard, so every malformed
   or out-of-gate request gets the same bare 400 whether or not `P` holds
   that shard. Holdings are public, so nothing is hidden by keeping them
   one code; the store is simply not consulted for a request that is going
   to be refused. As built, "invalid" is everything decidable without the
   shard store: a wrong method or route, a malformed shard id, a request
   header that is missing, duplicated or does not decode, and an anchor
   outside the gate.
3. **A fault of `P`'s own is a 503.** A store that fails to open the
   shard, a tip `P` cannot read, and a persona with no resident key all
   answer one bare 503. The earlier text answered the first two with the
   404 on the ground that a distinct status "would be a live health
   oracle". That ground fails: holdings are chain-public, so a 404 for a
   bonded shard already tells anyone watching that `P` is failing, and
   tells it as "not held". The 503 does not say which fault; the counters
   do, to the operator.
4. **A persona with no key says so before the body.** `P` knows it has no
   resident key before the first byte (`PassKey::ready`), so it
   answers the 503 and does not send a shard it cannot countersign.
5. **A signer that fails after the body writes a refusal trailer.** The
   body is out and the status cannot change. `P` closes the response with
   a fixed trailer where the signature goes, so the response is its full
   declared length and says, in bytes `P` wrote, that `P` served and did
   not sign.

**Why a trailer and not an inference from a short body.** Signing after
sending first landed as "the response ends at the frame, with no
signature", and the client read a body cut cleanly at that offset as `P`
declining to sign. A relay on the circuit can count bytes, and the frame
length is public, so it can cut a good response exactly there. Allowing a
retry does not help: Tor pins guards, so the witness's entry guard is on
every circuit it builds and the service's guards are on every circuit it
builds, and a relay in guard position on either side sees every retry.
Such a relay could make an honest `P` fail every challenge.

What a relay cannot do is write. Relay cells on an onion-service circuit
are end-to-end encrypted and integrity-checked between the client and the
service, so a relay can drop cells or destroy the circuit and cannot
inject bytes. That leaves three cases, and the cut is never the first:

| Client sees | Meaning | Next move |
| --- | --- | --- |
| Body, then the refusal trailer | `P` failed. Authored by `P`. | Failed read, no retry |
| Body, then nothing | Transport cut, at whatever offset | Stall, retried as before |
| Body, then a valid signature | A good read | Pass |

What remains is the general residual: a network adversary can deny any
read at any point. That is not specific to the frame boundary, and
nothing at this layer fixes it.

**The trailer's encoding.** The envelope's own width (3,385 bytes) of
`0xFF`, in place of the signature
(`serving_route::REFUSAL_TRAILER_BYTE`, `is_refusal_trailer`). Chosen over
a status byte ahead of the envelope for three reasons. A good read's
bytes and every `content-length` stay exactly what they were, so nothing
pinned on the good path moves. Every 200 is then its full declared
length, which is what lets "short" mean "transport" with no exception.
And it cannot be read as a signature: a canonical `HybridSignature`
opens with a four-byte header and a little-endian length, and
`0xFFFF_FFFF` is not a length an envelope can hold
(`a_signer_that_fails_after_the_body_closes_it_with_the_refusal_trailer`
asserts the parse fails; `a_real_signature_is_never_the_refusal_trailer`
asserts the other direction). The cost is 3,385 bytes on a response that
has already failed.

**The client's rows.** A 400 is neither a miss nor `P`'s failure on first
sight, because the anchor gate can trip on clock or chain skew on either
side. The witness retries once with a freshly derived anchor. A second
400 is a failed read: `P`'s gate sits within ±`L` of `P`'s own height, so
a `P` that is persistently out of step is `P`'s problem. A 503 is a
failed read with no retry of that `P`. A refusal trailer is a failed read
with no retry. A body that stops short, anywhere, is a stall. The fetch
client does not retry — the anchor is the caller's, from chain state — so
the counting is the scheduler's and `FetchError::next_move` is the rule
it reads.

**Reverses.** Item 4 of the 2026-10-04 entry (two reads; rewritten in
place). `RF-R1`'s "one identical 404 for every non-servable outcome": the
404 now means "not held" and nothing else.

**Where.** `rust/shekyl-p-serve/src/serve.rs`, `delivery.rs`,
`countersign.rs` (`PassKey::ready`);
`rust/shekyl-curve-tree/src/serving_route.rs` (the trailer);
`rust/shekyl-p-fetch/src/error.rs`, `client.rs`;
`rust/shekyl-p-host/src/signer.rs`; `ARCHIVAL_SERVING_ROUTE.md`;
`ARCHIVAL_SHARD_FETCH.md` `SF-D6` (the outcome table's rows) and `SF-D8`
(the carrier).

---

## 2026-10-07 — Serve credit: a secret per-block draw replaces the public urn; FN-DSA-1024 receipts under a separate receipt key

**Decision (maintainer, in review; stated as the Slice C Round 0 brief of
this date).** The serve-credit mechanism is re-based on a draw only the
block's producer knows. The specification is
[`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md);
this entry records what was decided and what it replaces. Nothing is built.

1. **The draw is secret and per block.** The producer of `h` commits to a
   seed in its coinbase, draws pairs with replacement from the epoch's
   drawable set using the seed and `block_hash(h)`, reads them, and
   reveals the whole seed with that block's pass records within `W₂`.
   *Replaces* the public urn derived from `block_hash(h − 1)` (challenge
   mechanism §2, `SO-D8e`), which was never wired.
2. **Issued means revealed.** A draw is issued only when its seed is
   revealed. An unrevealed block issues nothing: no passes and no misses.
   A miss is an issued draw with no pass by `h + W₂`, derived as before.
3. **Settlement selects the three counted draws at close.** A beacon at
   `h_close(E) + W₂` picks 3 of each pair's issued draws; 2 or 3 passes
   among them is Served, fewer is Missed, fewer than 3 issued is
   NonObservation. *Replaces* two earlier forms: the landed
   `settle_epoch`, which settles on every issued draw with a floor of 2,
   and a "first three" selection ruled earlier the same day and not
   otherwise recorded. The reason for selecting at close is that `P` must
   not be able to learn mid-epoch that its outcome is settled.
4. **FN-DSA-1024 (level V)** for the receipt and for the witness's carrier
   signature, inside the hybrid structure with Ed25519, under a new value
   of the existing scheme byte. Against ML-DSA-65: a 1,280-byte signature
   against 3,309, faster, more margin. The implementation is the `fn-dsa`
   crate, which is pre-standard; its keys and signatures will change when
   FIPS 206 is final. That risk is not privacy-exposing and is accepted
   pre-genesis, with an exact version pin, a FOLLOWUPS row and a genesis
   gate (no genesis on a pre-1.0 `fn-dsa`) landing with the integration.
5. **A separate receipt key.** The bond record keeps its identity key
   (Ed25519 + ML-DSA-65), which defines `p_canonical_id` and authorizes
   JoinMarket and Reinstate, and gains a receipt key (Ed25519 +
   FN-DSA-1024) bound by the identity key's signature on the JoinMarket
   post. The reason is algorithm isolation: persona identity stays on a
   finalized standard, and the pre-standard scheme touches only signatures
   whose value expires within an epoch. **This is a rule-21 reopening of
   `SF-D13`**, which ruled the countersigning key to be the identity key
   and said it "does not invent a second key field".
6. **`W₂` is the only window.** A carrier for `h` is admitted in
   `(h, h + W₂]`. There is no separate read window, and admission checks
   no bound on the receipt's anchor (ruling 7 below). *Replaces* the
   landed window `[h − 720 − L, h − 720]` keyed on the including block's
   predecessor, which belonged to a design where the read and the
   inclusion were one event.
7. **Provisional (rule 21).** The draw weighting (1 for a pair visibly
   short of 3 issued, 1/16 otherwise), the count per block (a base of one
   draw per pair per epoch plus a top-up, capped at 3 × nominal), and the
   bar they are held to (at most 3 % of pairs short of 3 at 10 % producer
   dropout). The sim reads 1.18 % at that bar (`ESR-11`).

**Rulings on the twelve questions the specification posed (maintainer,
same date, on review of #992 and #993).** `SCS-P1`–`P12`, specification
§13.3.

1. **`0x0C` is 32 bytes** (`SCS-P1`): one commitment over
   `witness_pk ‖ seed` under its own registered domain. Q13's length
   stands. *Replaces* Q12's bare hash of the witness key alone
   (2026-09-16), which is not built.
2. **Each carrier carries the whole seed** (`SCS-P2`).
3. **Q10 stands; re-derivability is dropped** (`SCS-P3`). The seed and the
   witness key are fresh randomness per block, independent of each other,
   held in memory only. *Rejected:* deriving either from the coinbase
   output's shared secret, because the coinbase recipient would learn the
   seed (this also retires Q8's derivation of 2026-09-16); a persistent
   producer secret; and re-derivability, which Q10 had held as a named
   fallback. Losing the ring is harmless: the block's draws are not
   revealed and issue nothing.
4. **Selection is rejection sampling with a deterministic cap**
   (`SCS-P4`): after 256 attempts the current candidate is accepted. A
   vector pins the cap.
5. **A record keeps its input tag and `j`** (`SCS-P5`). The pair is
   derived from `(seed, h, j)`; `h` rides the carrier beside the seed;
   the witness key and signature are the carrier's prunable part. One
   rule-142 bump covers record and carrier.
6. **The set commitment covers the seed and `h`** (`SCS-P6`), with a
   fifth vector.
7. **No bound on `anchor_height` at admission** (`SCS-P7`). A lower bound
   keyed on `h` is implied by the nonce, which contains `block_hash(h)`.
   The anchor stays on the wire for `P`'s own gate and for organic reads.
8. **`issued` saturates at 255** (`SCS-P8`).
9. **"In flight" counts unrevealed draws only** (`SCS-P9`).
10. **The producer's read load is measured, not gated** (`SCS-P10`), on a
    mining-class machine (`BA-T30`).
11. **The pass is carried by the serve-credit input** (`SCS-P11`). The
    attestation path's pass records and CEN-B4's operand are deleted with
    the implementation, with the reason recorded (rule 15), not left
    inert.
12. **The drop filter reads per draw, at `h`** (`SCS-P12`): the state
    after `h` connects, strictly above a same-block slash.

**A refusal this decision reverses.** `SO-D8e` (2026-09-16) foreclosed
stateless per-block draws with replacement on three grounds: about 20 % of
pairs unobservable per epoch at three draws per pair, a longer time to
slash, and that an absolute threshold of two passes is a different test
over two draws than over six. The draw is now with replacement. What
answers each ground is in the specification: the top-up and the 16:1
weighting hold the share of pairs short of three issued draws to 1.10 % at
10 % producer dropout, 1.18 % at most over eight seeds (`ESR-11`, §12); and settlement counts exactly three
selected draws for every pair that has them, so the threshold is one test.
The urn's own recorded weakness, that a pair late in a wave could
anticipate its draw, has no counterpart: nothing about a block's draws is
public before the reveal.

**Also recorded.** The receipt key is derived from the wallet master seed
when the engine is assembled, as the identity key is; the brief's "per-persona
seed in the stake-engine actor" does not exist (`SCS-F5`). Registry rows
for the new labels land with their constants (`SCS-F4`). At the `fn-dsa`
integration, key-generation and verification vectors are pinned on both
x86_64 and aarch64; signing uses hardware floating point. Sequencing: the
specification first, the settlement writer wired before the secret draw
goes live, then the FN-DSA integration.

**Where.** `docs/design/ARCHIVAL_SERVE_CREDIT_SPEC.md`. The superseded
mechanism text is deleted from the five documents that stated it before
and replaced by pointers; what each still owns is the specification's
§15. Index rows for the document and for `SCS-P` / `SCS-F`.


**Further rulings, same date, on review of the merged specification.**

1. **`(m, n)` is not re-pinned on the one-attempt figure.** At the
   feasibility module's calibration the window exceeds the per-archiver
   false-slash budget (0.689 against `10⁻³` at 4,096 shards). That
   calibration credits one attempt per read, because failures inside one
   window cluster. Under the secret draw the witness reads a draw again
   hours later, and with three reads the window clears the budget when a
   draw goes unread after all three with probability at most 0.2076
   (`ESR-11`).
   Loosening the window on the one-attempt figure would weaken detection
   of pairs that do not serve. Two pieces of work instead: the witness's
   re-read policy is specified as its own policy above `SF-D6`
   (specification §5: a stall-class read is read again, a completed
   exchange is final, and circuit assignment stays Tor's under `SF-D3`),
   and the unread share at hour-scale spacing is measured (`BA-T31`)
   and fed to the feasibility module. `(m, n)` stays open until then.
2. **`SO-D8d`'s integrity layers, in their form under the stored index**
   (closes `SCS-F11`; specification §9.5). The first layer is a digest:
   at admission each issued `(pair, h, j)` is folded into a per-epoch
   running digest kept as revertible consensus state, and at settlement
   the stored index is hashed during the walk that selects the counted
   draws and compared. Full re-derivation from the kept seeds at
   settlement, the form first ruled the same day, is **rejected**: it
   repeated in one block the hashing admission spread over an epoch. A
   pair mismatch cannot occur, because the pair is derived from `j`. The second, the persisted digest of `D`
   against a re-walk, and the third, `passes ≤ issued` as a typed halt,
   carry over.

   **Review, same date.** The sentence above records the hash as taken
   during the walk that selects the counted draws. The living
   specification (§9.5) and the proposal (§6.2) were corrected the same
   day: settlement hashes every issued draw the stored index holds,
   including a draw the selection then drops because the pair no longer
   held the shard. Hashing only the counted draws would disagree with
   the admission digest on an honest node after a mid-epoch slash or
   release. `BA-T32` already says hash each issued draw, then select.
3. **Ratified:** the in-flight count stops at `h_open(E)`; the settlement
   selection's bytes, rejection zone, swap and vectors.
4. **Accepted:** documents keep describing the attestation path and the
   `SF-D13` window while that code runs, with the pointer to the
   specification's §11.1.

5. **One request machinery for every shard fetch.** Challenge and
   organic reads go through one client code path: one entry point that
   takes a caller-built header and returns one outcome type, with no
   challenge-only path in the request layer. Only the nonce's source and
   the challenger's bookkeeping sit outside it (specification §5.1).
6. **`SCS-P13`: a fresh nonce for every read, for every caller.** A
   challenge's nonce takes the read's `attempt`. The record carries
   `attempt` as one prunable byte; admission recomputes the nonce with
   one hash and refuses `attempt ≥ K`. `K = 3` is a consensus constant.
   *Replaces* a nonce bound to `(h, j)` alone, which would have returned
   to `P` on a re-read.
7. **`SF-D3` reopened (rule 21) and ruled: fresh SOCKS credentials per
   read.** The 2026-09-12 ruling was unauthenticated SOCKS with no
   isolation flags, on the premise that fetches would blend with overlay
   P2P on shared circuits. For an onion destination the premise is
   false: a connection to an onion uses a rendezvous circuit to that
   onion only, and overlay P2P never dials a persona's serving onion.
   The actual effect was that every read one daemon sent to one persona
   rode one rendezvous circuit, kept alive from its last use, so `P`
   could link a producer's reads, a re-read to its failed read, and
   reads across blocks. Now every read, for every caller, presents fresh
   SOCKS credentials, and Tor's default `IsolateSOCKSAuth` gives it a
   circuit of its own. Stall retries inside a read keep the credentials.
   No isolation flags; no Tor configuration change; works on any stock
   Tor, and an operator-run `SocksPort` must not disable
   `IsolateSOCKSAuth`. *Supersedes*, within the same day, "fresh circuit
   by spacing with `SF-D3` not reopened": the spacing is scheduling only,
   and the managed Tor's `MaxCircuitDirtiness` test stays as defence in
   depth.

   **Costs accepted, none measured (`BA-T31`):** about 1 to 5 seconds of
   circuit setup per read; a higher first-try failure rate, offset by
   the reads of a draw becoming independent; proof of work paid per read
   against a flooded onion; slower organic bulk reads. `SF-D7`'s
   in-flight cap loses its premise that no fetch builds a circuit.

   **As built:** the credentials are a function of the read's nonce, the
   nonce in hex as the username with a fixed password, taken from the
   header inside the request layer. The ruling said fresh random
   credentials. A nonce is fresh for every read and is random for an
   organic read and pseudo-random for a challenge, and deriving from it
   means a caller cannot give two reads one circuit or one read two.

   **Checked against a real Tor, 2026-10-07** (0.4.9.11, the pinned
   bundle): a stall retry inside one read stayed on its circuit, a
   second read of the same shard rode a different one, both rendezvous
   circuits, and Tor fetched no descriptor for the new credentials
   (`docs/benchmarks/sfd3_read_isolation_20261007.md`).

   **Review, same date.** The `MaxCircuitDirtiness` test named above was
   removed. It restated the spacing theory this ruling superseded: it
   rejected the option at every value, and two reads with different
   credentials do not share a circuit at any reuse length. The managed
   launch stays a closed list of typed options
   (`the_managed_launch_surface_is_the_typed_options`). That list is the
   spawn surface, not a second isolation mechanism. The dial uses
   `Isolation::Persona`; the per-read property is the header's
   credentials, not a second SOCKS variant.
8. **Operator visibility of serving attacks is owed.** The design's
   answer to a sustained flood against a persona's onion is that the
   operator sees it and has months to respond. That holds only if the
   data and a warning exist; neither does. FOLLOWUPS carries the row,
   owned by the RPC lane (data) and the GUI lane (presentation).

---

## 2026-10-08 — The settlement writer is wired ahead of the secret draw, on an empty issued-draw index (`SO-D10`)

**Decision (maintainer, on the pre-flight in
[`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md)
§14).** The serve-credit specification puts the settlement writer before
the draw; the writer document's §5.1 said the writer could not be live
before the cutover. Grounded at `dev@98fbd20acb`, the writer's two inputs
did not exist in the Rust path: nothing issued a draw, and a pass row named
no draw. Seven sub-items were posed and all are ruled as recommended, with
conditions.

1. **`SO-D10a`: the writer reads the issued-draw index, which is empty
   until the draw lands.** No beacon-era stand-in. From the change that
   switches the readers until the draw lands, the Rust validator slashes
   nothing. The C++ daemon stays consensus, on the beacon, until `DEL-008`.
   *Supersedes* §5.1's "cannot be live before the cutover": its three
   reasons were about a beacon-era wiring, and none arises when the input
   is the index from the first commit.
2. **`SO-D10b`: the failure window's walk-back skips an unobserved epoch
   inside a standing run**, and stops only where the record says the run
   began. *Replaces* stopping at the first epoch that is not an
   observation. Stopping is exploitable: a colluding producer can withhold
   one reveal, push a non-server's pair below three issued draws, and
   clear its window. Skipping is the genesis-frozen rule as written: `m`
   misses within the last `n` observations.
3. **`SO-D10c`: the draw's index entry carries the pass fact, and the
   pass fact has exactly one home.** When admission lands, the
   `(P, s, E, h)` serve-credit table is re-keyed or deleted, never kept
   beside the index's pass bit. The issued-index digest covers issuance
   only; a pass is set later, inside `W₂`.
4. **`SO-D10d`: accrual reads the row in its own change**, after the slash
   fold does and before the draw. **The draw cannot go live until it has
   landed**: no Rust consensus pays on any pass while it slashes on rows.
   Slash timing stays as designed, the pass for `E` at `(E+2)·SEB − 1`.
5. **`SO-D10e`: the count fold, its FFI, the C++ writer and their tests
   are deleted with the list fold** (rule 15). The LMDB table's handle,
   revert and prune stay for `DEL-008`. The row's NonObservation floor
   becomes 3.
6. **`SO-D10f`: a Fakechain-only hook issues draws and marks passes**, and
   the two Rust slash tests are re-driven through it. **The comparison
   against the LMDB beacon-era slash fixture is retired.** The C++ is not
   canonical, and keeping the any-pass fold alive to feed the comparison
   is the wrong trade.
7. **`SO-D10g`: the drawable-set check lands with admission.** Named
   blocker: no drawable set exists for the writer to re-walk.

**Build order.** Tables and the view read; the list fold with the
`SO-D10e` deletions; the slash fold reads the row; `SO-D10d`; admission
and the draw.

**Posed to the economics sim, not a blocker (`ESR-12`).** Whether settling
`E` at `h_close(E) + W₂ + 1` is better than the inherited
`(E+2)·SEB − 1`. A material gain comes back as a re-pin of slash timing
and the grace coupling, not as a move.

**Where.** `docs/design/ARCHIVAL_SETTLEMENT_WRITER.md` §14; the draw's gate
on `DEL-008` and in the SO-D8 proposal's §8.0; `ESR-12` in
`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.16.

---

## 2026-10-09 — The failure window's walk stops at the retention horizon (`SO-D10b`, amended)

**Decision (maintainer, relayed 2026-10-09, on the choice
[`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md)
§14.4 step 3 posed).** `SO-D10b` ruled that the walk passes over an
unobserved epoch and stops only where the record says the run began. That
removed the walk's old bound of `n − 1` epochs, so it could read below the
horizon a prune of settlement rows would use. The walk now also stops at
that horizon.

- **One constant.** The walk's bound and the settlement rows' prune
  horizon are the same constant, `SETTLEMENT_RETENTION_EPOCHS`, and it is
  const-asserted against `n` and a stated minimum observation rate, so the
  reasoning is in code and not in prose.
- **Why it is acceptable.** The window needs 13 observations and the
  horizon leaves 26 epochs to find them in. The bound shortens a walk only
  when fewer than half a pair's epochs are observed. At the simulated
  observation rate, 0.96 or better, 13 observations span about 14 epochs.
  A slash missed below one half observed is accepted: the network has
  larger problems than one free rider at that point.
- **Why now.** Adding the bound when pruning lands would be a consensus
  change at that point (rule 107). In the rule from the first commit, the
  prune is not one.

**Cost recorded.** A pair with ten misses, more than a retention window of
unobserved epochs, and one more miss has eleven recorded misses and is not
slashed.

---

## 2026-10-09 — The serving host runs below the daemon's CPU priority, on by default, with no setting

**Decision (maintainer, 2026-10-09; brief relayed to the serving lane).**
The persona serving host runs its threads below the daemon's CPU
priority by default, and there is no operator setting for it. Recorded
in [`ARCHIVAL_CHALLENGE_MECHANISM.md`](design/ARCHIVAL_CHALLENGE_MECHANISM.md)
§9.8 as `SH-3`.

1. **The evidence.** `BA-T5` session 2 on the floor device
   ([`ba_t5_serve_floor_device_20261009.md`](benchmarks/ba_t5_serve_floor_device_20261009.md)):
   with the serving process at `nice 19` beside a daemon syncing the
   chain, the daemon kept 90 to 97 % of its no-serve sync rate and
   serving still delivered 5 to 8 responses per second, about a hundred
   times honest demand; at normal priority the daemon kept 31 to 37 %.
2. **The unit is the serving threads, not the process.** Serving runs
   inside the wallet process on the engine's runtime, so a service-unit
   `Nice=` would also slow the GUI and the user's own spend proving.
   Serving gets a dedicated runtime and blocking pool through the single
   constructor (D5), with its own thread-ledger row, and every thread of
   it lowers its own priority as it starts. That needs no privilege on
   any platform.
3. **`nice 19`, not `SCHED_IDLE`.** An idle-class thread can be starved
   completely under a syncing daemon; a persona whose serving threads
   never run fails challenge reads it should pass. Normal scheduling at
   the lowest nice keeps serving alive, as the run shows. macOS maps to
   the Utility QoS class and Windows to the lowest thread priority;
   neither platform's "background" mode is used, because both also
   throttle I/O.
4. **Uniform, with no knob.** Priority shows only under contention, and
   timing already reveals load; if every `P` runs the same default the
   setting tells an observer nothing, and an opt-out would create a
   population that behaves differently. Unconditional, under rule 175.
5. **Failure is a warning and a counter, never a refusal to serve.** A
   thread whose priority could not be lowered serves at normal priority.
   The host counts the threads still in that state — a thread that has
   exited leaves the count — and the operator sees one warning.
6. **Out of scope.** The daemon, the wallet's other work and the wallet's
   tor process stay at normal priority. The `SF-D13` countersignature is
   made inside the stake actor at engine priority: the serving runtime
   carries the round trip, not the key.
7. **Confirming run.** After the mechanism merges, a short `BA-T5` floor
   block with the syncing daemon at N = 8 and N = 64 records whether the
   thread-level mechanism reproduces the external-nice figure. Discovery,
   not a gate, by the 2026-10-08 ruling. The ledger row for the nice
   value is estimated until that run promotes it.

---

## 2026-10-09 — Accrual reads the settlement row; the emission gather moves to the slash pass (`SO-D11`)

**Decision (maintainer, relayed 2026-10-09, on the pre-flight in
[`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md)
§15).** `SO-D8c` (2026-09-16) moved the emission gather to the slash pass
and said the consumers tolerate the move. Grounded, three did not as
written: CEN-J15's price row would exist for one parent height per epoch,
a claim would be refused for an epoch longer than today, and `SI-21`
excludes a budget written an epoch before its work total. The claim
verify also re-gathers on any pass, so it moves with the gather.

1. **A pair is credited for an epoch iff its settlement row is Served.**
   Paying on the test used for slashing closes the mismatch `PC-D6`
   noted and left unopened.
2. **No Rust consensus before the draw is live.** With an empty index the
   Rust validator slashes nothing and pays nothing. One gate with
   `SO-D10d`'s, on the `DEL-008` row.
3. **"Settled" is the slash watermark.** CEN-J15 reads `r_market` there.
4. **An epoch is claimable once its `Σwork` row exists**, one epoch later
   than before. `MAX_CLAIM_AGE_W_EPOCHS` stays 26, so the claimable span
   is 25 epochs. Moving the retention horizon to keep 26 was refused.
5. **`SI-21` is two write sets in one row**: the close freezes the
   budget; the slash pass settles whole.
6. **The gather reads the state as of the slash pass, over shards that
   are closed and final.** The epoch close used plain "closed" while bond
   admission and the drawable set use closed-and-final; a shard closed
   inside the reorg cap would have priced joins as maximally scarce
   before it was bondable. One predicate.
7. **The wallet and the claim-source RPC do not change in this step.**
   The RPC lane's cutover item is on the `DEL-008` row.
8. **The design text that pins materialisation at the close is re-pinned
   in the implementing change.**

---

## 2026-10-10 — Admission and the draw: the cut, the stable drawable set, and a required `0x0C` (`SO-D12`)

**Decision (maintainer, relayed 2026-10-10, on the pre-flight in
[`ARCHIVAL_SETTLEMENT_WRITER.md`](design/ARCHIVAL_SETTLEMENT_WRITER.md)
§16).** Step 5 of the settlement writer's build order. The mechanism was
ruled in the serve-credit specification; this rules how it is built.

1. **Four increments, each its own change:** state and wire types; the
   drawable set as of the epoch's open with its digest; issuance,
   staged; the receipt and the switch. The producer side is a separate
   lane.
2. **The drawable set is made stable by journaling a Release's holdings
   pre-image.** This completes Q3 (2026-09-16), which defines the set
   over the bond journals; the Rust store lacked the unbond journal. The
   set is built once per epoch into an in-memory cache, never persisted
   as consensus state, rebuilt from tip and journals, and guarded by the
   digest. A Reinstate was checked and does not change holdings.
3. **Increment 3 is staged**, with no network-type branch: no tree
   admits a carrier without checking its receipts.
4. **The FN-DSA lane closed at increment 2; increments 3 and 4 and the
   receipt check belong to the Slice C round** (changed 2026-10-11; ruled
   on 2026-10-10 as the settlement lane's). The settlement lane builds
   none of the three and does not own the receipt check.
5. **Rust deletions land in the increment that replaces each piece; C++
   deletions at `DEL-008`.**
6. **The visible shortfall is stored, with undo.**
7. **The census rows are minted with increment 1's design text; the
   retired-by-ruling status lands with the first successor row.**
8. **The same journal fixes the complete-tree flag read by market
   membership.**
9. **`0x0C` is required in every coinbase from increment 1, with no
   height gate.** The coinbase extra is written and judged by one Rust
   implementation that both validators call, so the change moves both.
   It refuses existing blocks and each network's genesis coinbase. That
   is accepted: the testnet runs tagged releases and the next tag is a
   regenesis. The C++ daemon must accept the tag in increment 1 itself.
10. **What the two reads on the serve-credit table become is deferred
    to increment 4's design text.**

**Reason.** The enumerator that landed reads bond records at tip, so a
Release or a slash inside an epoch would shift the index admission
derives a record's pair from; and the receipt check has no key until the
FN-DSA increments land. Both are closed by ordering the build, not by
changing the mechanism.

---

## 2026-10-11 — Serve credit: one bundle per block replaces the carrier transaction (`SCS-P14`–`P31`)

**Decision (maintainer, 2026-10-11; the Slice C Round 0 reopen).** The
specification is
[`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md)
§7, §9 and §13.5. This entry records what was decided and what it
replaces. Nothing of it is built.

**Why it was reopened.** The reopen asked whether a carrier survives a
reorg. Grounding found that a carrier could not travel at all: a zero-fee
transaction is never relayed and cannot be admitted from a peer
(`SCS-F12`). Under that sat one defect. A block could need two carriers,
and the first one admitted issued every draw of the block, so the miner of
a late block could include one and leave out the other. The pairs whose
records were in the second took misses, at no cost to the miner, and the
pairs could be chosen in advance (`SCS-F13`).

1. **One bundle per block `h`**: the reveal and every pass record,
   admitted whole or not at all. A bundle with no passes is valid and
   required. *Replaces* the `serve_credit_only` carrier transaction; it
   reverses `SCS-P11` (the serve-credit input carries the pass) and drops
   `n ≥ 1`.
2. **No node can refuse a valid bundle, and no rule acts on its absence.**
   Non-inclusion through all of `W₂` is NonObservation, never misses.
3. **The bundle sits beside the block**; the header root covers each
   bundle's kept bytes and a hash of its prunable bytes. Kept: seed, `h`,
   and a pass bitmap of `count(h)` bits, in place of the list of `j`.
4. **`W₂` stays the only consensus window.** `W₂ + D_max` is rejected. The
   challenger files by `h + W₂ − M`, `M = 30` blocks, provisional and not
   consensus. A deliberate `M`-block reorg gets no wargame row:
   it is majority hashrate, which the containment layer handles.
5. **The receipt key is read from the `h_open(E)` bond snapshot**, the one
   the drawable set is drawn from: one type, two methods.
6. **The section has a budget counted in draws**, `c · 9·D / SEB` with
   `c = 2` provisional, and is outside the fee median and the penalty
   curve. This dissolves the unpaid-inclusion and cap-raise items of the
   fee-and-weight row in FOLLOWUPS.
7. **The prunable part is archival content in the shard domain**, kept
   past `D_max`, then discarded and backfilled. "Never after the prune" is
   withdrawn. `SHT-Q1`'s wording is amended to admit bundles.
8. **Alternative chains:** stateless checks on arrival, everything else at
   the switch.
9. **No C++.** Bundles exist only in Rust; the C++ sidecar path goes at
   `DEL-008`.
10. **Dandelion++ for bundles is withdrawn**; reopen when
    block-origination privacy is designed.
11. **FN-DSA increments 3 and 4 are Slice C's.** *Supersedes* `SO-D12d`'s
    "the FN-DSA lane builds increments 2 to 4" for those two.
12. **Transport is by reference**: blocks carry references, bodies live in
    one store keyed by hash, and the pool gains a separate bundle queue.
    DRS-E5 builds both; Slice C supplies the rule.
13. **No fee-floor bypass by how a transaction arrived** (`E5-Q1`, partly
    reopened): the ruling of 2026-10-02 applied to DRS-E5.
14. **Housekeeping:** `SCV-Q5`'s gate accepts `ByConstruction`; the
    specification's §2 is re-pinned; the proposal's §2.2 is restated as
    referential integrity; the sim is to call the production draw
    functions.

15. **Three lanes, split by what needs checking**: Slice C builds
    validity (the specification, the verifier's view trait, the pure
    verifier, FN-DSA increments 3 and 4), `SO-D12` builds state, DRS-E5
    builds transport. The contracts between them are the view trait and
    the kept projection type.

**Re-ruled 2026-10-12: superseded is not deleted.** Item 1's reversal of
`SCS-P11` stands, but nothing landed in Rust is deleted to make room for
the bundle, and C++ goes only when it is unreachable or fully replaced.
Slice C's changes are additive (the receipt key as a second JoinMarket
form, the verifier staged beside the live path); the serve-credit input's
fate is decided at the cutover. The PR that had begun deleting it was
closed unmerged.

**Ruled 2026-10-12, the six questions found while writing the bundle in**
(specification §13.6, `SCS-P32`–`P37`):

- admission checks `anchor_height < h`, and every rule set asserts
  `W₂ + L ≤` anchor depth; an amendment to `SCS-P7`;
- the budget is `c · (⌊9·D / SEB⌋ + 1)`, with `D` the largest among the
  epochs of the bundles in the section; a zero-draw bundle is admissible;
- the header's `attestation_root` field is reused and renamed
  `bundle_root`; CEN-B4 is retired by ruling for a new row;
- the bundle commitment under a new label, fixed-width records with no
  frame, and the dependency on FN-DSA-1024's padded signature written
  down;
- a backfilled bundle is accepted on hash equality; re-verifying receipts
  is optional. *Corrects* item 7's "can be re-verified";
- the verifier returns the derived draws with the kept projection.

---

## 2026-10-12 — Serving co-residence: the daemon's slice, no adaptive back-off, and the T2 measurement redefined

**Decision (maintainer, 2026-10-12; brief relayed to the serving lane).**
On the `BA-T5` session 3 finding that the per-thread nice (`SH-3`) gives a
daemon in a different cpu cgroup only part of its CPU back
([`ba_t5_serve_floor_device_20261012.md`](benchmarks/ba_t5_serve_floor_device_20261012.md);
[`ARCHIVAL_CHALLENGE_MECHANISM.md`](design/ARCHIVAL_CHALLENGE_MECHANISM.md)
§9.8):

1. **A headless staker's daemon runs in its own top-level `shekyl.slice`
   with a CPU weight above `user.slice`'s** (`CPUWeight=400`, reasoned,
   not measured: 4:1 against `user.slice` under contention, about 80 %
   of the CPU to the daemon while the per-user wallet serves). The slice
   ships with the `.deb`, and `shekyld.service` joins it. The wallet
   stays a per-user process. **A wallet as a system service is
   rejected**: it breaks per-user custody, the same ruling `WP-D7` makes
   on Windows.
2. **Beyond that, the in-process nice-19 mechanism plus the serving gate
   are the defence. No adaptive back-off.**
3. **The T2 measurement is redefined**: the time to verify a block while
   the daemon is synced and following the tip, idle against serving at
   N = 64, with and without the slice weight — not the sync rate. The
   syncing arms of sessions 2 and 3 are a stress case production
   prevents: a daemon that is not following the tip serves nothing
   (`DaemonTipCache::stamp_not_following`, the gate's `own_height`
   refusal); the probe served through a sync only because its test
   signer carries a fixed height. Their figures stand as the cost of
   contention, cited as such.
4. **The write-stall timer measures the peer.** `WRITE_STALL_TIMEOUT`
   wrapped the whole write and so counted a starved serving task's own
   lateness as a stall (two cut responses in 1,536 at N = 64 in session
   3, every one with a client that was reading). It is restructured to
   wrap only the wait for the socket to become writable; a socket the
   peer is draining never starts the clock. `WRITE_TIMEOUT` is
   unchanged. Its own PR, with a probe smoke run in CI so the floor probe
   cannot break silently again.

---

## 2026-10-13 — Input grammar Part A ruled: one grammar for every binary; no environment layer; `--config-file`

**Decision (maintainer, 2026-10-13; recorded on PR #1067).** The rules
IG-1…IG-15 of [`INPUT_GRAMMAR.md`](design/INPUT_GRAMMAR.md) are ruled
and become the cursor rule
[`83-input-grammar`](../.cursor/rules/83-input-grammar.mdc); the daemon's
glossary subtree and name table are ruled with them, and the questions
IG-Q1…IG-Q20 are ruled as recorded in that document's §8 (IG-Q20, ruled
the same day, names PR-3's `--small-network` as the public row
`p2p-disclose-early`).

This entry **supersedes** *Config file handling: TOML, layered
precedence, XDG paths* above, for `shekyl-wallet-rpc` and `shekyl-cli`:

1. **No environment layer in any binary** (IG-13). No option value
   comes from the environment; default paths come from the operating
   system's account and known-folder interfaces, never from `HOME`,
   `XDG_*` or `%APPDATA%`; the only environment reads are
   presentation-only.
2. **`--config` becomes `--config-file`** (R7): the network picks the
   default file, `--config-file` replaces that path whole, the file is
   validated whole before anything applies, ownership and permissions
   are checked, and one startup line shows every effective value and
   its source, a secret shown as set and never its value (IG-6).
3. **TOML and the precedence CLI over file over defaults stand**; the
   file's keys are the option names exactly, and a command-line list or
   map replaces the file's whole.

The wallet binaries' own name tables are Part B of the same round and
are brought to the maintainer for ruling before anything lands.

---


## 2026-10-14 — Bundle verifier review: the section's window, an unanswered draw count; decode-once deferred

**Decision (maintainer, 2026-10-14; recorded on PR #1076).** Three
questions from the post-merge review of the bundle verifier, recorded in
[`ARCHIVAL_SERVE_CREDIT_SPEC.md`](design/ARCHIVAL_SERVE_CREDIT_SPEC.md)
§13.9:

1. **`SCS-P41`, ruled as built.** The window `h < h_incl ≤ h + W₂` is
   part of a section's form: `check_section` and
   `check_section_until_switch` refuse an out-of-window reference before
   the budget (CEN-J31), so one such reference cannot switch the budget
   off. A section holds at most `W₂` references.
2. **`SCS-P42`, ruled as built.** No draw count for a block below the
   including one is the view's failure (`BundleUnanswered::DrawCount`),
   not a verdict. §9.6's sentence that refused the bundle is reversed.
3. **`SCS-P43`, deferred (rule 21).** Decoding each receipt key once
   reopens when `BA-T33`'s floor run shows receipt verification is a
   material share of block connect time; the decoded key's size per
   persona is measured against the resident cost on the floor device
   first. If built, the decoded form lives inside
   `FnDsaHybridPublicKey`, so `DrawableEpoch::receipt_key` and `SO-D12`'s
   increment 2 are unaffected.

The SH-2 pre-flight audit is archived to `docs/completed/` in the same
PR (rule 95). On PR #1075, the same day: BP6 (the pool checks a
JoinMarket's receipt key) and `RejectCause::JoinMarketUnsupported` are
accepted.

---

## 2026-10-18 — A persona has no address: `stake_in` pays its keys, and the bundle derives no SLH-DSA key

**Decision (maintainer, 2026-10-18; built on PR #1122).** A persona's payment
destination is its spend, view and ML-KEM-768 encapsulation keys, handed by
the stake engine to the transfer path as a wallet-internal destination
(`TxDestination::OwnPersona`). Nothing encodes a persona address and nothing
parses one. `ArchivalPKeys` no longer derives the SLH-DSA-192s message-signing
key, whose only reader was that address, and its label
`shekyl-archival-p-msg-sign-slh-dsa-192s-v1` is gone with it.

**Why.** No persona address leaves the wallet: `stake_in` encoded the address
only for the sign pass to parse it again, and a persona has no signing surface
for the key. The key was most of a staker's wallet-open derivation cost
(`FN_DSA_HYBRID.md` `FND-25`). The send journal and the reservation summary
record a persona funding as `OwnPersonaFunding`, never as a fabricated address
or a zero-filled key.

**Rejected alternatives.**

- Persona addresses carrying an SLH-DSA key for uniformity were rejected on
  2026-10-18 because no persona address leaves the wallet.

**Out of scope.** The principal's SLH-DSA key at wallet open, and deriving
persona slots in parallel.

---

## 2026-10-22 — A pass transcript names its draw stream

**Decision (Rick, 2026-10-22, `ARCHIVAL_SUPPORT_DRAW.md`).** The request
header and the transcript `P` signs open with one stream byte: `0` for an
economy draw, `1` for a complete-tree support draw. The header is 73 bytes
and the transcript is 113. The pinned attestation vectors move with that
byte.

**Why.** A support draw and an economy draw sign the same fields. The byte
is what the request carries, so a receipt from one stream is not a receipt
for the other.

---

## 2026-10-25 — At the filing deadline a read in flight is waited for, bounded by one read (`SCS-P18`)

**Decision (Rick, 2026-10-25; built in `SO-D12` increment 4c,
`ARCHIVAL_SETTLEMENT_WRITER.md` §16.11).** The specification planned
reads in `(h, h + W₂ − M]` and filed the bundle by `h + W₂ − M`, which a
read started at `h + W₂ − M` cannot both meet. At `h + W₂ − M` every read
not yet started is abandoned and a read in flight is waited for. The wait
is a bounded rule: one read's worst case, its fetches' timeouts and stall
retries in blocks at the target interval, is a derived constant
(`READ_CEILING_BLOCKS`, 19 at the production bounds, with the read's
random start delay below one block interval) held below `M − 1` at
build time, so a timeout change cannot quietly eat the margin.
`h + W₂ − 1` stays as the backstop.

**Why.** A read in flight ends by its own timeouts, not by the window, so
the margin it spends is one read's, not whatever is left. A persona that
stalls on purpose delays the bundle by at most that one read and takes a
miss, since a stall-class last attempt abandons its draw.

**Built with it.** The bound needs a started read never to queue for a
client slot, so the producer starts no more reads than its client has
slots; a read that finds none has not started, and is abandoned at the
deadline like any other.

**Rejected alternative.** Abandoning the read in flight at the deadline:
it loses a pass the margin can afford.

---

## 2026-10-25 — The bundle queue and the body store land with the producer, in the chain store (`SO-D12p`)

**Decision (Rick, 2026-10-25; built as `SO-D12` increment 4c,
`ARCHIVAL_SETTLEMENT_WRITER.md` §16.11).** The bundle queue and the body
store are built with the producer, in the chain store, and the producer
files to the real queue. Admission to the queue is the bundle rule run
against the tip through the store's single writer.

**Why.** Built the way it is used after the cutover: the producer's only
consumer is the queue, and a bundle the queue admits is the gate 4b waits
on. The queue and the bodies are in the chain store because every body
must have a holder, and the holders the specification names are this
file's; a discarded pool file would orphan the bodies it held.

**Rejected alternatives.**

- A `BundleSink` trait with a test sink and a memory outbox, the queue
  deferred to 4b, was rejected: the outbox was a stand-in nothing could
  consume before 4b, deleted in 4b (the `regtest_issue_draws` pattern),
  and the test sink proved a path the product does not have.

**Withdrawn.** The reservation that the queue becomes the admission
rule's first live caller before the flip: the queue is pool-like state fed
only by this daemon's own bundles until 4b, and rule 23's falsifier guards
the connect path, which the queue is not.

---

## 2026-11-03 — One secret, one derivation: a wallet is 32 bytes on every network, salted by the network's name

**Decision** (Rick, `NETWORK_IDENTITY.md` NI-R7 and NI-R10). A wallet's
secret is 32 bytes on every network, written as BIP-39's 24 words. The
words decode to the 32 bytes and nothing else: no 12-word option, not
even on import, and no passphrase, so no PBKDF2 step. Key derivation runs
`normalize_seed(seed)` and then HKDF under the salt
`shekyl-master-derive-v2-` ‖ the network's tag (`shekyl/<network>`). The
seed format leaves the derivation salt and the wallet file; the keys file
stores the 32-byte seed (format `0x02`), so a wallet can always show its
words and an import round-trips. A `0x01` file is refused with its
reason, never reinterpreted.

**Why.**
- *One pathway for every network* (NI-R4). Mainnet and stagenet derived
  from BIP-39's PBKDF2 output, testnet and regtest from raw bytes, through
  separate code: the test networks exercised a wallet path mainnet does
  not run.
- *24 words only.* 12 words is 128 bits, 64 bits of security under
  Grover, below the post-quantum floor.
- *No passphrase.* Its PBKDF2 stretch is weak, and the wallet file has
  its own encryption.
- *The network's name, not its id* (NI-R10). The genesis pays addresses
  this derivation produces, and the network id is a hash of the genesis,
  so the id cannot salt the keys the genesis pays. The name exists before
  genesis, and genesis commits to it in its coinbase. The same 32 bytes
  on two networks still give unrelated keys.

**Consequences.** Every key-derivation vector is re-recorded:
`ADDRESS_DERIVATION_V2` becomes `ADDRESS_DERIVATION_V3` and
`ARCHIVAL_P_DERIVE_V1` becomes `ARCHIVAL_P_DERIVE_V2`; the keys-file
vectors move to `WALLET_FILE_FORMAT_V2`, with the `V1` file kept as the
refused input. Format `0x02` also mints the region wrap-key labels
`shekyl-region1-aead-v2` and `shekyl-region2-aead-v2`, as
`WALLET_FILE_FORMAT_V1.md` §2.6 requires of a format bump; the prefs HMAC
label stays `-v1`, because the prefs format did not change. Addresses
derived from an existing seed move, mainnet's
genesis recipients included; their custodians re-derive at the genesis
ceremony (NI-R11). The wallet RPC returns the 24 words on every network
and no longer a raw seed. Raw 32-byte seeds remain only as harness input.

---

---

## 2026-11-04 — The derivation salt is the name's 16-byte binding, then the purpose

**Decision** (Rick, ruling 2 on the signing envelope, `NETWORK_IDENTITY.md`;
`claude/NI_SIGNING_ENVELOPE.md` §2.6 in the planning repository). Key
derivation's HKDF salt is the network's `name_id`, then the purpose label,
unframed: `salt = name_id ‖ "shekyl-master-derive-v3"`, where
`name_id = cSHAKE256(S = "shekyl/network-name-v1", X = "shekyl/<network>")[..16]`.
It replaces `shekyl-master-derive-v2-` ‖ the tag. HKDF stays the key
primitive; only the salt's shape changes. The same seed derives different
keys and addresses from this entry on.

**Why.** One binding rule for everything Shekyl hashes, signs or derives:
16 bytes at position 0, the genesis-derived id for what is signed or proved
against the chain, the name's `name_id` for what is derived from keys or
addresses (NI-R10, NI-R15). The salt was the one network binding of its own
shape (a variable-length tag after a label).

**Where it lands.** In network identity PR 1 (#1264), so testnet, stagenet
and regtest are regenerated once: their genesis recipients, genesis blocks,
network ids, the recorded ids, the captured chains and the vector suites
(`ADDRESS_DERIVATION_V3`, `ARCHIVAL_P_DERIVE_V2`, `WALLET_FILE_FORMAT_V2`)
move in that one PR. The rest of the envelope lands in PR 2 (#1266).
Testnet's and stagenet's genesis wallets are generated fresh, not
re-derived from the 2026-11-03 custody seeds: one of those seeds was
printed into a working session transcript while this change was prepared,
so that set is retired.

## 2026-11-10 — The switch deletes the serve-credit input and what only it needed

**Decision** (Rick, the C7 rulings on PR #1327, `SO-D12` 4b). After the
switch a pass is credited only from an admitted bundle, so the carrier and
the machinery that served it are deleted, not retired in code:

- **The serve-credit input** (`Input::ServeCredit`) with its whole surface:
  the pruned pass records, the blob checks and their caps, retention's wire
  record, the empty-`pqc_auths` form, the KAT fixtures that carried one, the
  transaction class and the submit engine's kind, the `archival_serve_credit`
  table with its reads A3–A5, SI-15, and the challenge helpers. Input tag
  `0x02` is unassigned and refused as any unknown input tag (CEN-G2), with
  no constant and no typed error: before genesis there is no history to
  protect. `0x03` and `0x04` keep their values.
- **The census rows.** J1–J3 and J7–J10 are retired by ruling (`SO-D12g`),
  each naming the bundle rows that carry its subject (J29–J37). J4–J6, G7
  and H20, which judged only the deleted class, leave the registry.
- **The pass-anchor window** and its floor and length constants. The lag
  stays as `ARCHIVAL_PASS_ANCHOR_LAG_BLOCKS`.
- **The coinbase `0x0B` attestation tag**, with no retired note.
- **The frozen complete-tree set** (`SO-D12h`), the A22 table, SI-31 and the
  gather's complete-tree flag: a complete tree lists no shard (CEN-J14), so
  no gather credits one and the set was always empty.

**Why.** Rule 15: removing the last reader means deleting the thing. A
retired list protects data mainnet has already parsed, and there is none.

**Fixtures.** The gate-2 serve-credit KAT goes whole. The gate-4 lifecycle
fixture took its persona from gate-2's, so it is regenerated under this
entry with its own persona, and its pinned join becomes the keyed
JoinMarket. The PQC signing-preimage KAT drops its serve-credit subject.

## 2026-11-11 — The shard fill is a captured chain of real spends

**Decision** (Rick, the shard-fill rulings on PR #1327). The store's prune
and slash-scan tests built their shards from padded serve credits, whose
input the previous entry deletes. They now load a chain of real spends,
built once and checked in at `rust/shekyl-harness-spender/vectors/shard-fill.bin`:

- **Option A, the fan-out.** Each spend takes one output and pays the miner
  two, which the chain spends once they drain into the tree, so a block
  fills to 280 000 weight and a shard closes in about fourteen blocks. It
  is built with the harness spender's watched-output path
  (`Spender::own`, `owned_input`, `spend_owned`), not a second fixture.
- **One chain, every consumer.** Each test connects the prefix it needs.
  The two long ingest scenarios connect the prefix that closes shard 0.
  Coinbases 0–9 are left unspent for the ingest's bond posts.
- **Lengths, not bytes, are the recapture check.** Proving draws fresh
  randomness, so a rebuild's bytes differ and its archival lengths do not.
  The store's `#[ignore]`d real-spends test rebuilds the chain nightly and
  fails if a block's lengths differ from the vector's. The vector moves
  only under a decision cited to `capture_the_shard_fill_chain`.
- **The exact-length properties** (a transaction starting at `k·W`, a
  straddle) are tests of `shard_of` with any lengths. The store asserts
  the straddle from measured lengths.

**Why.** Rule 50: a test's bytes are ones every landed rule verifies.
Proving them in every run costs minutes; verifying the captured chain
costs seconds.

---

## 2026-11-12 — Canonical test chains: as many as testing needs, forged byte for byte, regtest only

**Decision** (Rick, the chain forge lane brief; `CHAIN_FORGE.md` §1,
`CF-R1`…`CF-R5`). Every lane tests against real chains that one tool
forges, instead of each test building its own history or replaying a chain
captured from a live daemon.

- **As many chains as the testing needs require, no fewer** (`CF-R1`).
  Needs that do not fit one chain are not forced into it. The starting
  set is Chain L (the lifecycle, on a levered schedule), Chain P (the
  production schedule under load) and a short LWMA chain; the event
  catalogue decides whether more are needed.
- **Byte-for-byte deterministic regeneration** (`CF-R2`). A chain is a
  KAT: at the same commit it regenerates exactly, and at a new commit the
  first block that differs names the consensus change.
- **Commit the chains if possible** (`CF-R3`); a release asset pinned by
  SHA-256 when a chain is too large. Chain P is.
- **Order** (`CF-R4`): the forge and Chain L first; Chain P second, with
  the daemon budget lane.
- **One lane** owns the forge and the chains (`CF-R5`); each consuming
  lane migrates its own tests.

The brief also sets three security constraints. Deterministic randomness
exists only behind test-only features the test-only feature gate polices,
and the production prover and signers keep OS randomness with no injectable
RNG in their public API. Every forged chain carries regtest's network
identity and cannot validate under testnet or mainnet rules, and a test
asserts it. A store snapshot is built only by a fully verifying replay of
the committed corpus.

**Why.**
- *Every test rebuilt its own history.* No committed chain crossed a
  settlement epoch, so 13 nightly tests and 2 nightly-slow daemon walks
  each filled a shard with real proofs, and whole families (serve credits,
  settlement, slashes, reorgs) had no realistic witness at all.
- *Capturing from a live daemon does not keep up.* The five committed
  chains were re-captured three times in three days (2026-11-03…05), each
  time with a daemon built at the head. A forged chain regenerates from
  the commit alone.

**Not part of the ruling.** The lane's Round 0 (`CHAIN_FORGE.md`) proposes
the chain set from its catalogue (L, a bundle-producer chain B, P and an
LWMA chain W, with L's own split undecided) and puts four questions to
Rick (§13, `CF-Q1`…`CF-Q4`): whether Chain L's bytes are committed or
pinned as an asset, given that chain bytes do not compress or delta;
reading two corpus layouts during migration; the forge's runnable as an
example target rather than a binary; and where the no-injectable-RNG line
is held. Rick ruled all four the same day (the next entry).

---

## 2026-11-12 — Chain forge Round 0 rulings: storage and hosting, layouts, the RNG line, the split of CF-1

**Decision** (Rick, on `CF-0`; `CHAIN_FORGE.md` §1, `CF-R6`…`CF-R11`).

- **Storage** (`CF-R6`). Chain bytes up to 5 MB are committed. Above that,
  the manifest, the block-hash list and the trace are committed, and the
  bytes are a release asset pinned by SHA-256. The asset is a cache:
  deterministic regeneration at the pinned commit is the source of truth.
  The five old corpora move to this scheme when they are next regenerated.
- **Hosting** (`CF-R11`). Chains above 5 MB are OCI artifacts on GHCR
  (`ghcr.io/shekyl-foundation/test-chains/<chain>`, one per chain
  version, public), pushed and pulled with `oras`, in a package linked to
  a new repository, `shekyl-test-chains`, that holds the forge plans,
  manifests, hash lists and release notes. Layers carry their own media
  types under the artifact type `application/vnd.shekyl.test-chain`.
  shekyl-core pins each chain by digest, never by tag, in a committed pin
  file with every layer's SHA-256 and size; the fetch script pulls by
  digest and refuses any layer that disagrees; `oras` is installed from a
  pinned, checksum-verified release. Only a protected workflow in
  `shekyl-test-chains`, approved by Rick, publishes, so a pin change is
  always a reviewed core PR. The artifacts are a cache: a deleted package
  is rebuilt from the pinned commit, never lost, and a nightly pull of
  every pinned digest reports a missing one through `dev-red`.
- **Corpus layouts** (`CF-R7`). The reader takes both the old and the new
  layout until the last old corpus is gone, then the old reader is
  deleted. No live-daemon re-capture.
- **The forge's runnable** (`CF-R8`) is a cargo example, and CI builds the
  examples.
- **The RNG line** (`CF-R9`) sits at Shekyl's signing and proving entry
  points. `prove_with_rng` becomes crate-private behind a test-only
  `seeded-rng` feature that `shekyl-verify-cost` enables, and a gate
  refuses seedable-RNG construction (`from_seed`, `seed_from_u64` and the
  like) in production code outside test-only features.
- **CF-1 splits in three** (`CF-R10`): `CF-1a` chain identity (regtest's
  genesis, network id and name), `CF-1b` the RNG line (with the
  forwarded-feature gate fix and `shekyl-crypto-pq` under the gate through
  F-7), `CF-1c` the forge skeleton and the determinism check in CI.
  Chain B is accepted, conditional on `CF-1c`: anything the bundle
  producer depends on besides chain state is either by design, and B's
  regeneration check then compares state digests, or a defect filed with
  SO-D12.

**Why.** The chains do not compress and git cannot delta one regeneration
against the last, so committing a 20 MB chain costs its full size in
history at every regeneration, and the five small corpora had already
left 96 MB that way. Determinism makes the bytes reproducible from the
commit, so a pinned asset loses nothing the tree needs. A cargo example
keeps every edge into the test-only driver and seeds a dev edge, which
the test-only feature gate already enforces. Splitting CF-1 keeps each
change reviewable on one validation surface.

## 2026-11-12 — Chain forge Round 0: the seedable-RNG gate's site list, the home of each chain file, the hosting repository

**Decision** (Rick, on `CF-0`; `CHAIN_FORGE.md` §1, `CF-R12`…`CF-R14`).

- **The seedable-RNG gate lists sites, not groups** (`CF-R12`). Each
  allowed site is listed by path and function, with its group and one
  line on where its seed comes from; naming a group allows nothing on its
  own. The allowed seed sources, and only these: G0, a seed drawn from
  `OsRng` on the spot (listed anyway, so the gate never has to guess);
  G1, the output of a key-derivation function over a secret key or seed;
  G2, verifier batch weights from a domain-separated transcript, weights
  only, never a value that is published or signed; G3, multisig values
  every participant must derive identically, from a transcript that
  already binds every participant's commitments. Always refused: a
  constant seed, a seed the caller chooses, or a seed built from public
  data alone, at any signing or proving nonce; a fixed seed is available
  only through the test-only `seeded-rng` feature. No grandfathering: at
  `CF-1b` every current hit is listed with its justification or changed,
  a later site needs a reviewed change to the list, and a file move drops
  a listing on purpose.
- **The SAL multisig is allowed under G3.** α, β, δ, μ, r_z, r_p and
  r_r_p cover parameters that are not secret within the signing group,
  the upstream FCMP++ SAL design; only `y` is the threshold secret, and
  its nonce comes from FROST's hedged preprocess step. Two conditions, in
  `CF-1b`: a test that fails if the `y` nonce ever comes from the
  `deterministic_nonces` stream, and a confirmation in code, with its line
  recorded, that the transcript binds every preprocess commitment before
  `rng_seed` is called.
- **Which repository holds what** (`CF-R13`, rules `CF-Q5`). shekyl-core
  keeps each chain's plan and `blocks.txt`. `shekyl-test-chains` keeps
  the published manifests and release notes. The chain, its trace and its
  manifest go to GHCR as layers pinned by digest; the digest in
  shekyl-core is the source of truth, and a mismatch fails.
- **The `shekyl-test-chains` setup is accepted** (`CF-R14`). Making the
  package public cannot be undone, so it waits until `CF-4`, after the
  first artifact has been reviewed, and only on Rick's explicit approval.
  Rick checks the organization's public-package setting by hand before
  `CF-4`.

**Why.** A group named in the gate would allow every future site that
claims it; a site list makes each one a reviewed decision with its seed
source written beside it. Keeping the plan and `blocks.txt` in shekyl-core
keeps regeneration at one commit and puts the first differing block in a
consensus PR's own diff.

## 2026-11-13 — Chain forge: CF-7 before CF-6; PB-D1 names both limits

**Decision** (Rick; `CHAIN_FORGE.md` §1, `CF-R25`).

- After `CF-4b`, `CF-7` (the max-bundle chain) runs in parallel with the
  rest of `CF-5`, then `CF-6`. `CF-7`'s surge-ceiling timing is an input
  to the block-size decision; `CF-6` (Chain P) depends on that decision
  and is redone after it.
- `DAEMON_REDB_STORE.md`'s `PB-D1` row names both limits (`CF-R24`): the
  design-load limit, gated and derived when the plan is built; the surge
  ceiling, required and reported, a miss over 10 s a finding for the
  simulation and not a change to the budget. #1370 carries the edit; the
  `PB-` rows stay the DRS line's. #1373 edits row 8 of the same file, and
  whichever of the two merges second rebases.

## 2026-11-13 — Chain forge: the shard-fill replacement moves ahead of Chain L; the max-bundle block at two limits

**Decision** (Rick; `CHAIN_FORGE.md` §1, `CF-R23`, `CF-R24`).

- The order is `CF-1b`, `CF-1c`, `CF-4a`, `CF-3`, `CF-4b`, then the rest
  of `CF-5`. `CF-4` splits: `CF-4a` is the hosting with the forge-built
  replacement for `shard-fill.bin` as its first artifact, covering every
  listed reader function by function before the file and its gate are
  deleted; `CF-4b` is Chain L v1 and its pilot consumers. The freeze
  blocks every consensus change until the replacement exists, and a
  consensus change before Chain L is likely (the block-size change after
  alpha.12 is certain), while `CF-3` and Chain L block no one by waiting.
  It cannot precede `CF-1b` and `CF-1c`: without the RNG gate and the
  determinism check it would be a second non-reproducible file. Its
  re-forge when `CF-3` changes the corpus layout is expected and cheap.
- The max-bundle block is measured at two limits, and `PB-D1` is read
  the same way. Gated: the design-load limit, derived from the
  validator's median functions when the plan is built. Required, not
  gated: the surge ceiling `2 × S × LTEM`, with its floor-device
  verification time reported; over the 10 s floor budget it is a finding
  for the economics simulation's zone and `S` derivation, and the budget
  is not changed to make it pass.

## 2026-11-13 — Chain forge: the max-bundle block (PB-D1 shape 8) is the forge's to build

**Decision** (Rick; `CHAIN_FORGE.md` §1, `CF-R22`; `DAEMON_REDB_STORE.md`
§1.3a.7 row 8 on #1373).

- `CF-E35` max-bundle is built by the chain forge, no longer waiting on
  SO-D12. SO-D12 owns the definition and checks the forge's chain
  against it; it does not build chains of its own.
- The definition: the worst of shapes 1–7 filled to the weight limit,
  plus a bundle section at its full budget, `c · (⌊9·D/SEB⌋ + 1)` draws;
  the budget counts draws, not weight, so the two add. Pass/fail at the
  `D` = 324,000 equivalent (292 records a bundle, 584 a section), mined
  under the real validator on a short regtest epoch with the same record
  count (`SEB` 100, about 3,240 drawable pairs), every block admitted,
  with real receipt-key signatures.
- The report: cost per record and per bundle, and the largest `D` at
  which `PB-D1` holds on the floor device.

## 2026-11-13 — Chain forge: the design load stays 30 spends for now; the shard-fill freeze against consensus changes

**Decision** (Rick, on `69e366391`; `CHAIN_FORGE.md` §1, `CF-R20`, `CF-R21`).

- The design load is 30 two-in/two-out spends a block for now, because
  the `PB-` budgets are stated against it. The block size is re-derived
  through the economics simulation later (likely about 90 spends, not
  before alpha.12); Chain P, the `PB-` rows and the fixtures are then
  redone, an accepted cost.
- Chain P's weight ramp is derived when its plan is built, from the
  validator's own `medians_over` and `long_term_weight`, with every block
  asserted under the limit in force at its height; a vanished margin
  makes the derivation insert the extra 51-block step itself. Changing
  the target re-plans the chain.
- The shard-fill chain's replacement for its twelve consumers lands
  before any consensus change that would invalidate it, the block-size
  re-derivation included, brought forward if needed. If such a change
  must land first, Rick approves one re-capture explicitly, the reason
  cited in the freeze gate's pin update, into the hosted store if live
  or into git once. The tests are never turned off: the gate blocking
  the consensus PR is how the case is decided.

## 2026-11-13 — Chain forge after the 4b switch: CF-2 retired, the shard-fill chain frozen, Chain B's criteria, Chain P's ramp

**Decision** (Rick, on #1370 after #1327 merged; `CHAIN_FORGE.md` §1,
`CF-R16`…`CF-R19`).

- `CF-2` is retired as an increment, its number not reused: #1327
  deleted the serve-credit input it was to sign. The driver's receipt
  stand-in (`signed_record`) stays, gated test-only and listed on
  `CF-1b`'s seedable-RNG gate; where it is defined, a comment says no
  rule checks a delivery digest, so the production signer would change
  no verdict. `CF-1c` adds the connect-path tamper test: each signed
  field in turn, refused at CEN-J34 or J37 by name, beside an untampered
  positive control. `CF-E34` is marked RETIRED with its reason, never
  deleted: catalogue IDs are not reused.
- The shard-fill chain (`shard-fill.bin`, 11.5 MB) is frozen until
  `CF-5`: never regenerated or re-committed, because its bytes do not
  reproduce and each regeneration would add its size to history for
  good. It takes no new consumers (a gate holds both). `CF-5`'s forged
  replacement covers every current consumer's test before the file is
  deleted, and `CF-5`'s plan lists them.
- Chain B's state comparison is accepted, with four criteria for `CF-1c`:
  recorded inputs replay through the producer's production seams behind
  the test-only flag, with no separate replay path; the projection is
  defined by exclusion, each excluded field with its reason and each row
  category with a negative control; `CF-1c` shows the settlement outcome
  is timing-independent under the cross-check's conditions, and if not,
  the answer is tighter conditions or another check, never wider
  tolerances; an input that cannot be recorded makes B's artifact the
  only copy, an immutable digest-pinned release held in more than one
  place.
- Chain P's design-load segment cannot start at genesis (limit 600,000
  against about 635,520 for 30 spends, from the CI lane's #1365). P
  grows the medians under the real rule, its miners taking the penalty,
  before the segment, and again before the 4x segment; the plan says
  whether that fits P's length (it does: two 51-block ramps). Pending
  the design-load ruling.

## 2026-11-13 — Chain forge: the harness identity ends in CF-5, and the harness seed is public and regtest-only

**Decision** (Rick, on `CF-1a`; `CHAIN_FORGE.md` §1, `CF-R15`).

- `CF-1a` adds a regtest mode alongside the existing harness id; the
  design's regtest-identity section governs. Two identities side by side
  are fine for now.
- The old harness id is marked test-only and due for deletion in `CF-5`,
  and listed as a follow-up, so a later revival fails review instead of
  passing quietly. Where the test-only feature gate can check it, it does.
- Lock 4 (the wire) may be cited rather than tested only if the citation
  names, by path and function, an existing test of the network's
  transport prefix; with none, `CF-1a` writes one with the positive-control
  pattern of locks 1–3.
- The harness seed is public and regtest-only: the regtest miner's
  coinbases can be spent by anyone who restores it, which is intended.
  Its addresses are refused on mainnet and testnet because their prefixes
  do not match, and a test holds that refusal.
- The emission claim takes the chain's network id and the proof
  reference as two arguments (revised in review before #1370 merged).
  Pairing them in one struct held no invariant the parameters do not
  name. The two public wrappers carry the same scoped
  `too_many_arguments` allow the private assembler already has.

**Why.** An identity kept for convenience is the one that quietly comes
back; a dated deletion with a gate behind it does not. A public seed is
safe only while what it can spend is worthless, which regtest's prefixes
make true and a test keeps true.


## 2026-11-15 — The balance is spendable plus held (held SUPERSEDED the same day); spendable has one definition

**Decision** (Rick, the wallet lane's PR 2 brief; A17 of the alpha.11 bug
hunt).

- **balance = spendable + held**, and **held = incoming + parked**.
  SUPERSEDED the same day (the user freeze is deleted, below): balance =
  spendable + incoming, and `held` names nothing in the balance.
- **Spendable** is what a send could use at the wallet's synced tip: not
  spent, not parked by the user, not unspendable, not under an in-flight
  send's lock, and in the tree of the reference block the wallet anchors to
  (`in_tree_at_reference` on `select_reference_height(synced)`). One
  classifier decides it, and the balance, the spendable views and the send
  path all call it.
- **Incoming** is the wallet's received outputs not yet spendable by that
  rule, plus each in-flight send's change from dispatch until the change
  output is scanned. It carries the wait, in blocks, until the soonest
  on-chain incoming output is spendable; the wait is absent, not 0, when
  no incoming output is on chain.
- **Parked** is the outputs the user took out of coin selection; the word
  is its own because the glossary's `frozen` means frozen shards.
  SUPERSEDED the same day: there is no parked leg (below).
- Beside the balance, never in it: **outgoing** (recipients plus fee of
  the in-flight sends), **unspendable**, and the staking legs.
- The tree rebuild is the wallet's state, not the money's: an output
  spendable by the rule stays spendable while the wallet's tree catches
  up, and a send in that window keeps its own refusal.
- The contract carries the balance and each leg once; no field but
  `balance` holds a sum. `liquid`, `unlocked` and `pending` are deleted.
- A send the parked money alone would cover is refused with its own
  error, naming the parked amount and the remedy. SUPERSEDED the same
  day: `-29127` is retired (below).

**Why.** The balance said "unlocked" seven blocks before a build could
spend the money, and two fields held the same number. A wallet that says
spendable must mean what a send can use; one predicate at one tip makes
the balance and the build agree by construction.

## 2026-11-15 — The fee tier is economy, standard or high; there is no custom rate

**Decision** (Rick, the wallet lane's PR 2 brief; A18; IG-Q52 for the
names).

- One fee tier set, `economy`, `standard`, `high`, lowercase on every
  surface; one type (`shekyl_economics::FeePriority`) beside the ladder
  whose rungs it names. The ladder's top rung is `high`.
- **The custom rate is deleted.** The fee is in cleartext on chain.
  Conforming wallets pay one of three values derived from chain state, so
  a tier hides in its cohort, and a custom rate marks its wallet
  (`FEE_LADDER_DERIVATION.md` W3, which had left it "out of scope").
- **Reopens only** on a measured case where `high` misses its confirmation
  target under congestion. The fix then goes in the derivation of the
  ladder's top rung, so every wallet still pays the same top rate. It never
  comes back as a per-wallet rate.

**Why.** A per-wallet rate is a fingerprint the wallet pays for.

## 2026-11-15 — #1393's review: a change of at least one unit, reserve proofs show money held, the names

**Decision** (Rick, the review of #1393 at `24f6cf5c4`).

- **The fee is always a ladder value; the change is at least one unit.**
  A leftover above the with-change fee becomes a change output however
  small, never a fee of its own. A leftover exactly equal to the
  with-change fee would leave a change of zero: the output would not be
  built while the fee stayed sized for it, off the ladder for the
  transaction's real shape. It is refused, and selection covers the
  payments, the with-change fee and one unit.
- **No sentinel fee.** The signer's with-change fee is absent, not
  `u64::MAX`, when the payments fill the output limit (second pass, at
  `3ad490c8b`). The send path never builds that case: a request with more
  payments than leave room for a change output is refused before
  selection.
- **A reserve proof shows money held, not money spendable at the
  reference.** Its candidates are every on-chain output in the balance:
  spendable, parked and incoming (parked SUPERSEDED below: spendable and
  incoming). In-flight inputs and unspendable outputs are out.
- **`-29127 OUTPUTS_PARKED` carries no amount**: the parked amount's one
  source is `get_balance.parked`, and error data is logged like the
  message. SUPERSEDED: `-29127` is retired (below).
- **The fee tier is not a preference.** The prefs file's
  `default_priority` and the fee reply's `default_priority`, which nothing
  read, are deleted.
- **Names ratified**: `parked` (the user-freeze leg; `frozen` means frozen
  shards), `held` as the definition's name with no field,
  `incoming_wait`, the codes `-29123`…`-29127`, and the `-29119` fault
  keywords. The sim names the top tier `high` too. `parked`, `held` and
  `-29127` SUPERSEDED below; `incoming_wait`, `-29123`…`-29126` and the
  fault keywords stand.

**Why.** A fee sized for an output the transaction does not carry marks
the wallet as surely as a fee of its own. A reserve proof answers "how much
does this wallet hold", which incoming money is part of.

## 2026-11-15 — The user freeze is deleted

**Decision** (Rick, on #1393: option (b)).

- **A user-set hold on outputs is removed.** The ledger's `frozen` flag,
  the engine's freeze and thaw, the classifier's parked state, the
  balance's parked leg and `-29127 OUTPUTS_PARKED` are deleted; `-29127`
  is retired and never reused. Ledger block version 15 and wallet ledger
  format 26: a file an earlier build wrote is refused for its version,
  and the refusal names the remedy, restoring the wallet from its seed,
  and what that restore does not bring back: the scan re-derives the
  received outputs and the balance, not the send history, the proofs for
  earlier sends (their transaction secrets are random), the notes or the
  payment requests.
- **balance = spendable + incoming.** `held` names nothing in the
  balance: it would be incoming under a second name, and the grammar's
  `held` already means the shards a wallet holds.
- **`freeze`, `thaw` and `frozen` are REJECTED**, the names a Monero user
  would try, in the CLI's table and the contract's method registry. Each
  refusal states the reason and points to this entry. A REJECTED registry
  row carries the reason the server states (`reason`), held equal to the
  server's table by a test.
- This supersedes, in the entries above: held = incoming + parked, the
  parked leg, the parked refusal, parked outputs among a reserve proof's
  candidates, and the ratified names `parked`, `held` and `-29127`.

**Why.** FCMP++ already hides which outputs a spend uses, so a hold has no
privacy job left. Any human choice on a visible parameter (input count,
consolidation timing) becomes a pattern, while deterministic selection
gives every wallet the same shapes. The wallet's own reservations already
keep built and staking-held outputs out of selection.

**Reopens** only on a named user job those reservations do not cover.

## 2026-11-21 — The wallet prefs file is deleted

**Decision** (Rick: option (b), deleting the file rather than fixing its
torn write).

- **A wallet keeps no preferences file.** `<base>.prefs.toml`, its
  `.prefs.toml.hmac` companion and the `shekyl-engine-prefs` crate are
  deleted, with the prefs HMAC key, its derivation (the label
  `shekyl-prefs-hmac-v1` leaves the domain registry with its code), the load at open, the
  saves at create, close, shutdown and password change, and the
  quarantine. A password change is the rotation alone.
- **The one live field becomes an option of the process.** Which Tor
  binary a serving wallet runs is the machine's, not the wallet's: it is
  `tor-file` on `shekyl-wallet-rpc`, and on `shekyl-cli` for its
  in-process server (`INPUT_GRAMMAR.md` §12.1, §12.4), with the daemon's
  behaviour (IG-Q41): unset is discovery; a path naming no file on this
  machine refuses the start with its remedy, never replaced by discovery;
  a path naming a file must pass the pin. The deleted override fell back to
  discovery only because a path stored beside the wallet travelled with
  it; an option of the machine has no such residue.
- **The coin-selection knobs are REJECTED:** `min_output_count`,
  `min_output_value`, `ignore_outputs_above`, `ignore_outputs_below` and
  `merge_destinations`, refused by name in the CLI's table with the reason
  below. That table is the only record: the wallet contract never exposed
  these names.
- **Every other field is deleted** with a one-line reason each
  (`WALLET_SETTINGS.md` §6.2): Monero's settings carried over with no
  reader. Auto-lock (`inactivity_lock_timeout`) is required by no live
  design; if the GUI builds it, it is a GUI setting.
- **No migration and no compatibility code.** A pair an earlier build left
  beside a wallet is not read, moved or deleted.
- `WALLET_PREFS.md` is retired to `docs/completed/`; what still holds is
  restated in `WALLET_SETTINGS.md`, and rule 142's placement order loses the
  advisory tier.

**Why.** Fixing the torn write (the body and its HMAC were two replaces,
and a kill between them quarantined good settings as tampered) would have
treated a symptom. One field had a production reader, and it was
machine-scoped; the rest had none. The file promised hand editing while
its HMAC made every hand edit a tamper event that reset all settings. For
the coin-selection knobs, the reason given for the user freeze
(2026-11-15): a human choice on a visible transaction parameter becomes a
pattern, while deterministic selection gives every wallet the same shapes.

**Reopens.** The coin-selection knobs, only on a named user job the
wallet's own selection does not cover. A per-wallet setting, only as
sealed state (rule 142), never as an advisory file.

## 2026-11-26 — A stake is signed at its due block; how a plan ends

**Decision** (Rick, 2026-10-16 for BD-Q1–Q3 and BD-Q5; 2026-11-26 for how a
plan ends; `ARCHIVAL_BOND_POST_DELAY.md` §3, §3.6).

- **The request plans; the due block signs.** The stake request reserves the
  persona's funding, draws the delay once and seals a plan with no bytes.
  The delay is measured from the first block the funding can be bonded
  (BD-Q2). At the due block the dispatch driver has the engine fill,
  quote, sign at the canonical reference and seal, and sends in the same
  tick, so the first send carries reference age 6.
- **A persona sees one funding and one drain.** A plan that ends without a
  bond ends its persona: its funding is drained to the principal, its slot is
  retired and never reused, and staking again is a new persona with a new
  funding and a new draw.
- **Endings:** signed and sent (the end date ends it); spent elsewhere; withdrawn
  by the owner before it is signed; shards that can no longer be bonded; the
  maximum wait from the due block. Each has its own outcome.
- **The maximum** is measured from the due block: one draw window (ruled
  2026-11-27; the floor's median window, 100 000 blocks or about 139 days,
  is no use as a limit on reserved funds). It moves with the window. 94 is
  not used.
- **The drain owed is one persisted state**, written in the same save that
  ends the plan, and retried without a maximum.
- **The slice's own choices, ruled 2026-11-27 as built**
  (`ARCHIVAL_BOND_POST_DELAY.md` §3.6 lists them): draining a
  spent-elsewhere remainder; the fill-failure classes, with an unnamed
  assembly failure limited and each named cause keeping its own outcome;
  `unstake` as the withdrawal verb; `start_pscan` taking the wallet's node; a
  never-sent post ending at the maximum; an owed drain blocking a new stake,
  refused with its own reason (`STAKE_FUNDS_RETURNING`, -29545); the market
  posture plannable; absence counted only once scanned; an ending
  deactivating its persona and retiring its slot in the same session; the
  wait reason on the row that waits.

**Why.** Signing at the request leaked the request time through the
reference age and sent most posts after they could land. A persona that
re-staked from an old funding would be a second link to the principal.

**Recorded dependency.** The automatic drain's timing is safe only once a
drain looks like an ordinary transfer; PR A (the fee on each transaction's
own weight) removes the P-lane ceiling fee that marks it today.


## 2026-11-28 — Every P-lane spend pays the floor rate on its own weight; the stake_in gate; the claim pays its own fee

**Decision** (Rick: the fee on each transaction's own weight, 2026-11-23;
the `stake_in` gate, 2026-11-27 and 2026-11-28; the claim hold deleted,
2026-11-28; `ARCHIVAL_BOND_POST_DELAY.md` §3.7, `ENGINE_CADENCE_DRIVER.md`
§4).

- **The fee is the floor rate on the transaction's own weight,** for every
  `P`-lane spend: the drain, the bond post, the exit, unstake's passes and the
  emission claim. Until now the drain, the bond post, the exit and unstake's
  passes each paid the economy rate on the weight limit, several times an
  ordinary transfer's fee for the same shape, and the claim paid it on a
  fixed allowance of 51 200 weight bytes. A drain now pays exactly what an
  ordinary transfer of its shape, depth and rate pays; a claim heavier than
  the allowance pays more than it did.
  Every fee is priced before the build. A leg whose input count is the
  eligible set (a bond post, a claim, an exit, a terminal drain sweep)
  prices that count once. A built weight that is not the prediction is
  refused by name; the transaction is not rebuilt. The claim, whose
  epochs determine its emission input, is sized before any membership
  path is assembled, proved once, and checked the same way (Rick,
  2026-11-28).
- **The exit reserve** is computed from the heaviest legal `Release`, 148 388
  weight at 600 atomic per unit (89 033 000 atomic, `ICD-R10`).
- **`stake_in` refuses an amount that cannot bond**, local and before
  anything is built, with its own code (`-29546`, wallet RPC 0.30.0) naming
  the shortfall. It tests the caller's amount alone, never the amount plus
  the cover draw, against the cheapest bond, its post's fee and the exit's
  fee at today's rate. No shard request is added; when shard assignment
  exists the gate is sized for the whole assigned set, since a persona is
  funded once.
- **A claim is made when its reward covers its own fee.** The fixed
  1.398 SKL hold is deleted, reversing the "floored by the hold" half of
  ruling 9 (2026-10-24). The gate judges the epochs the size bound keeps.

**Why.** A fee on the weight limit marked every `P`-lane spend: the drain, the
one the persona design needs to look like an ordinary transfer, paid about
six times one. A persona funded below what can bond paid for a funding and
then for its drain and got nothing. The hold, fixed in SKL at the genesis
rate while the reward shrinks, never bound early and would force late
forfeits while the real fee was a small fraction of it.

**Recorded dependency.** The claim's fee stays a small share of its reward
only while the fee floor follows the block reward; when the floor is
decoupled (EUP-5 G, FL-R13's round), the claim rule is re-checked
(`FOLLOWUPS.md`).


## 2026-12-07 — A dispatched send ends at its end date

**Decision** (Rick, 2026-12-07, on #1721). A dispatched send ends when its
WR-Q3 end date, `end_date(reference_height, FCMP_REFERENCE_BLOCK_MAX_AGE)`,
is final on the wallet's own chain: synced at or past the end date plus
`max_reorg_depth`, the session's depth, including a session override that
raises it. The rule is keyed on the reference height of the bytes that
left, which the send's journal row now carries (`SendRecord::reference_height`;
`SEND_JOURNAL_BLOCK_VERSION` 8, `WALLET_LEDGER_FORMAT_VERSION` 28). The
merge applies it after the scan's confirm edge, so a send whose key image
landed is spent, not ended, and the wallet applies it again when it opens.
A daemon's stale verdict only stops the watchdog's resubmits and raises the
alarm; it is neither a precondition for ending nor evidence for it. Stale
is a `StaleRoot` refusal. A reference too recent or unknown to the daemon
is a daemon behind the bytes: it raises no alarm, and the watchdog keeps
re-offering the same bytes (`RetryableRejectCause`'s dispositions). A send
no daemon ever answered ends at the same height. `tx_resend`'s `ended` is
true only when the refusal itself released the inputs, which a retryable
refusal never does. A resend of an id the end step has already released is
not held. The message says the funds are free when those outputs are
still unspent, and that they are not available when the ledger shows
them spent or gone.

**Why.** The first fix for stressnet issue 3a released a send on a stale
refusal once the wallet had synced past the dispatch height plus the proof's
age limit and the reorg margin. That made a daemon's word the trigger and
keyed the date on the wrong height. It also needed a guard that refused a
dispatch whose reference was above its recorded height; that guard is
deleted with it, since nothing else relied on the bound. The end date is the
one height past which no block on any chain the wallet tolerates can
include the transaction, and the wallet can read it from its own records.

**Not changed here.** A terminal refusal of re-offered bytes still releases
the send (§2.6 release path 2).

## 2026-12-07 — Mempool eviction ends no send

**Decision** (Rick, 2026-12-07, on #1721). REJECTED: a signal that a
submitted transaction was evicted from a pool, and the reservation release
it drove. `PendingTxEngine::signal_mempool_evicted`,
`DiscardReason::MempoolEvicted` and the Stage-4 `MempoolMonitorActor` that
was to call them are deleted. They had no production caller. The
`MempoolMonitorActor` FOLLOWUPS row that the method's STAGED comment cited
did not exist.

**Why.** Evicting a send gave its inputs back, which is a second way for a
send to end. One pool evicting a transaction says nothing about other pools
or a miner holding the same bytes. Freeing the inputs would let the user pay
again while the first payment can still land, so the recipient is paid
twice. A dispatched send ends only when its end date is final on the
wallet's own chain (the same #1721).

**Reopen** only if a pool observation can prove that a transaction will
never be mined.

`scanned_pool_txs` (`TxMetaBlock`) was provisioned for the same actor. It
stays, because the tx-key retention check and invariant I-2 read it, but
nothing writes it.

## 2026-12-09 — Genesis funds the Foundation seed nodes' archival bonds — amount SUPERSEDED 2026-12-30

**Decision** (Rick, 2026-12-09). Genesis on mainnet, stagenet and testnet
pays each of the Foundation's six seed nodes 60 SHEKYL (amount SUPERSEDED
2026-12-30: 120 SKL, the entry of that date), beside the five
20,000 SHEKYL founder allocations: 100,360 SHEKYL in all at this date. Each seed node
posts a CompleteTree archival bond from its first blocks. The genesis tool
takes the allocation from its recipients file and fixes no count or amount
of its own; the transaction's 16-output ceiling is the only limit it adds.
Testnet and stagenet regenesis (NI-R5 amended, `NETWORK_IDENTITY.md`), and
mainnet's provisional pin moves with them.

**Why.** Every daemon discards a shard's transaction bodies two epochs after
the shard closes (10,000-block epochs, so from block 20,000). After that only
an archival server holds them, and a CompleteTree server that bonds after the
first discard cannot serve what it never held. A bond needs funds, and a seed
node cannot mine enough in time, so genesis pays them. A CompleteTree bond
lists no shards, so it is valid before the first shard exists.

**Reopen** only if shard bodies stop being discarded, or if something other
than a funded bond can hold the earliest shards.

## 2026-12-09 — Rate-triggered cleanup and the economic filter are REJECTED

**Decision** (Rick, 2026-12-09, on #1785). REJECTED: adding inputs because
the fee rate is low. The rejected shape is the research's cleanup arm: a
gate, a public fee reference the gate compares the served rate with, up to
two of the smallest economic outputs, and a trigger of more than 24
economic outputs. No code symbol and no FOLLOWUPS row. The quirk in which
those extra inputs did not count toward the cover goes with the arm.

REJECTED, same day: an economic filter that withholds an output worth no
more than one input's marginal fee when the other outputs can cover. Under
largest-first the filter is inert. The replay's filter arm equalled
largest-first in every cell, and the live gate stayed green with the
filtered pass skipped. No code symbol and no FOLLOWUPS row.

**Reopen** the filter only if the cover stops being largest-first.
**Reopen** the cleanup only if stressnet shows uneconomic outputs per wallet
still growing across an alpha with the change floor in place.

A send does one other thing, and it does not consult whether the rate is
low. A change worth less than one input's marginal fee, at the rung the
send pays, takes one more input, the largest remaining, when that output
lifts the change to the floor. A remainder that leaves the change short of
the floor is not taken, and no smaller remainder is tried. The marginal fee
is the difference of two `converge_fee` quotes for the same outputs. The
floor sits above `OutputSelector`, whose surface stays as ruled. An output
below the floor is still spendable, and the balance is unchanged.

The floor's first threshold was the high rung. At the neutral state the
ladder's high is 66_666 and its standard is 1_332 (`ladder.rs`), about
50×, which put the floor near 34 SKL. The floor is the rung the send pays.
## 2026-12-09 — The genesis foundation identity set is rejected

**Decision** (Rick, 2026-12-09). REJECTED: the genesis foundation identity set
(`completed/FOUNDATION_GENESIS_IDENTITY_SET.md`). This was a genesis list of
Foundation persona keys, three active and nine reserve, and only a listed
`CompleteTree` holder counted toward `durability_count`. Genesis enumerates no
archiver identity. Any bonded, good-standing `CompleteTree` record covers every
shard. The Foundation's seed nodes post ordinary `CompleteTree` bonds, and a
seed node rotates its persona the way any archiver does. Genesis funds those
bonds (the entry above); the amount and the addresses live only in
`GENESIS_ALLOCATIONS.md` and are not restated here. The CompleteTree posture
warning loses its fifth item ("durability credit is genesis-gated"), which described
this gate to users, and its reinstatement sentence says a fresh `CompleteTree`
bond under a new persona.

**Why.** "I hate carveouts." The set was designed before `CompleteTree` was
built, as an exception for named identities. The `CompleteTree` bond on chain
now names the persona and its holdings, and that is all anyone needs. No code
ever implemented the set, so the warning told users about a rule the chain does
not have. Counting any `CompleteTree` bond buys an attacker no reward: the bond
earns nothing, costs one floor bond plus the whole archive's storage, and is
challenged over the entire frozen corpus.

**Reopen** only if `durability_count` comes to drive something an attacker
could profit from, such as a reward or a pruning decision. A bonded
`CompleteTree` record would then need a cost that scales with that profit.

## 2026-12-23 — A transaction draws a seed; `r` and the KEM root are its separate outputs

**Decision** (Rick, 2026-12-23; `OKC-Q2`, `design/PQ_OUTPUT_KEY_CUSTODY.md`).
A transaction draws a 32-byte seed. One HKDF-SHA-512 over the seed gives the
transaction scalar `r` (`shekyl/tx-seed-key-v1`, 64 bytes reduced), the KEM
root every output's KEM seed is derived from (`shekyl/tx-seed-kem-root-v1`),
and the output order's stream (`shekyl/tx-output-order-v2`). Nothing derives
from `r`. The genesis transaction (`shekyl/genesis-tx-seed-v1`) and a multisig
spend (`shekyl/multisig-intent-tx-seed-v1`) go through the same split. The
wallet stores the seed where it stored `r`. An outbound proof discloses the
seed; the verifier derives `r`, refuses the proof unless `r·G` is the
transaction's `R`, and re-derives as before. Both outbound proof domain
strings are `-v2`.

**Why.** Each output's KEM seed took `r` as its input, and `R = r·G` is on
the chain. Whoever takes a discrete logarithm reads `r`, and with a
recipient's address rebuilds that output's shared secret and its
post-quantum key (`OKC-F5`). The seed is on no chain, and one labelled
output of it tells nothing about another.

**What moved.** Every network's genesis, network id and wire prefix
(`design/NETWORK_IDENTITY.md` NI-R5). `TX_SEED_V1.json` is new.
`TX_OUTPUT_ORDER_V1.json` is `TX_OUTPUT_ORDER_V2.json`.
`MULTISIG_INTENT_DERIVE_V1.json`, `KEM_DERIVE_V1_KAT.json` and
`PQC_SCAN_OUTPUT_KAT.json` are regenerated: the last keeps its frozen
inputs, whose `tx_key` bytes are now the transaction's seed. The vectors
framed under a network id are re-recorded on the new ids. Every chain
captured or forged on the previous regtest genesis is captured or forged
again.

**Reopen** only on a break of HKDF-SHA-512 as a pseudorandom function.

## 2026-12-24 — A persona id joins once; rejoin and record deletion are REJECTED

**Decision** (Rick, 2026-12-24, on #2033). A persona id joins once, for the
life of the chain. It is a consensus rule: CEN-J14 refuses a JoinMarket for an
id that has a record, with SI-19's insert-once beneath it in the store.
REJECTED: a second join for a persona id. REJECTED: any deletion of a bond
record that would let its id join again. A released record stays, with a zero
total. Re-entry after a release or a terminal slash is a JoinMarket by a new
persona at the next slot.

This amends the reasoning of SA-R-6 (`design/SIGNATURE_ALIGNMENT.md` §2) and
keeps its wallet half. SA-R-6 said consensus should not refuse slot reuse,
because that would cost every verifier permanent state. The code already
refuses it and already keeps that state: no post deletes a record. The wallet's
slot mark stays for its own reason. A reused slot links the operator's
personas, and an honest wallet should never reach the refusal.

**Why.** The registered exit outputs rest on it
(`design/REGISTERED_EXIT_OUTPUTS.md`, REO-D6). The exit keys and the release's
transaction key are per slot. A second join by a released persona would
register the same two outputs, and its release would pay the same one-time
keys as the first. Those share a key image, so one of the two returned bonds
could never be spent. The adversary is a faulty or taken-over staking service,
or an agent that "finishes" a deletion step that comments and design text once
described and consensus never had. The loss is one bond.

**The cost.** One permanent record for each persona that ever joined. A later
trim of a released record may drop everything but the id, since the id is what
the refusal reads. That trim is not designed or built.

**Reopen** only for a design that does both of these: it puts something per
bond into the exit derivations and the registered hash, so two bonds under one
slot pay different outputs; and it answers gate 6's finding that a new
pseudonym on the same holdings re-links (T-A1,
`design/ARCHIVAL_FIREWALL_GATE6.md`).

## 2026-12-26 — A JoinMarket registers its release's outputs, and the release pays them

**Decision** (Rick, 2026-12-26). Build the registered exit outputs as ruled in
`design/REGISTERED_EXIT_OUTPUTS.md` (REO-D1 to REO-D7, REO-Q1 to REO-Q3), as one
change. A JoinMarket carries a 32-byte hash of the two outputs its persona's
release will pay, after the endpoint. The bond record keeps it, at store schema
38. CEN-J38 refuses a Release whose outputs do not hash to it. The wallet's half
has one owner per item, written into REO-D4: the KeyActor derives the exit keys,
the release's transaction seed and the hash, and the StakeEngine owns their
public halves with the persona.

**What moves.** Every pinned JoinMarket grows by 32 bytes, and every pinned
value that holds one moves with it: the gate-4 lifecycle fixture's join, the
store digests over bond records, the fee quotes of a market post, the in-tree
chains and corpora, and Chain L and Chain M, forged again once from the change.

**Why.** A staking service holds a persona's keys, `bond_spend_sk` included, so
it can sign the release. Without the registered hash the release may pay any
two outputs, and whoever holds the service's keys can take the bond. With it,
the release pays the wallet's exit keys and no one else.

**Reopen** only if the hash cannot be built ahead: a release whose outputs
depend on something the wallet does not know at the join.

## 2026-12-27 — The record binds the recipient's claim anchor and the amount (`-v2`); its binding is `input:ClaimAnchor`

**Decision** (Rick, 2026-12-27; `OKC-Q1` slice 2, `design/PQ_OUTPUT_KEY_CUSTODY.md`
§5.1, §12.2). The record beside `CM` in `tx_extra` `0x07` is
`cSHAKE256("shekyl/pqc-leaf-record-v2", pk ‖ a ‖ amount_le_u64 ‖ r_h)`, with `a`
the recipient's claim anchor. A leaf is built in two steps. The opening, `CM`,
`r`, `r_h` and the guard counter, comes from the shared secret, the index and
the key. The record comes from the opening, the anchor and the amount. A spend
and the registered exit outputs read only the opening, so the anchor and the
amount reach nothing they read. The registry binds the row `input:ClaimAnchor`,
`ClaimAnchor` joins the closed input list (`design/NETWORK_IDENTITY.md`
§2.4.1), and the record's row leaves the binding ratchet's pending section
(pin 5 → 4).

**Why the `derived:` ruling no longer applies.** The `-v1` record was ruled
`derived:`, a value a claim's verifier recomputes from its own chain, and stayed
pending because no census rule recomputes it. That was the only binding open to
it: the `-v1` record had no network-bound input, since `pk` and `r_h` are
per-output values that name no network. The `-v2` record's input includes the
anchor, the frame of the recipient's two claim keys under the network's
`name_id`, so its binding is in its input as any other `input:` row's is. An
anchor that is not the name frame of its two keys can be written into a record
but can never be claimed, since a claim's verifier recomputes the frame with the
network's name_id.

**What moved.** `PQC_LEAF_COMMITMENT_KAT.json` and `PQC_SCAN_OUTPUT_KAT.json`
are regenerated. Each now holds the anchor and the amount as inputs; in each,
only the record moves, and the point, the blinds and the counter are
byte-identical. The registered exit outputs' hash covers the point alone and
does not move. Every chain captured or forged moves, with the recipients files'
anchors.

**Reopen** only with V4's claim design, if what a claim opens is not
`(pk, a, amount, r_h)`.

## 2026-12-27 — A persona's id is framed under the network's name (`archival-p-id-v2`); one value carries the network's name and id

**Decision** (Rick, 2026-12-27; `OKC-Q1` slice 2). A persona's public id is
`P_canonical_id = frame("shekyl/archival-p-id-v2", name_id, [hybrid_sign_pk])`
read to 32 bytes: the signing envelope's frame over the persona's identity key,
bound by the network's `name_id`. Every caller passes the network's name; there
is no default. The registry binds the row `name` at width 32, and the `-v1` row
leaves the binding ratchet's input-raw section (pin 4 → 3).

The validator takes one value, `ChainNetwork`, holding the network's name and
its id; the trust pins both, and `validate` and the alt-chain judge compare
the whole value. `CEN-J11` (a bond post's id is its key's) and `CEN-J20` (the
emission slot's key derives the vin's id) recompute an id, so both move from
`tx_form`, which stays bytes-only and takes no name, to the network-bound
stage, `judge_slot_stateless`, right after the transaction is bound to its
network and before its signatures. The check still runs before anything is
stored or counted under the id, and before pool admission or relay, and its
verdict is unchanged. A transaction wrong in `J11` or `J20` and in a `tx_form`
row is now named by the `tx_form` row. A lone transaction's pass is kept
under the whole value: a pass kept under one name is refused under another.

**Why.** The `-v1` id hashed the key alone, so it named no network, and sat in
the ratchet's input-raw section because the `input:SaltForKey` binding it was
registered under never held: the key is read off the vin, not derived under
`salt_for`. Under `-v2` the binding is in the input, as for `ek-bind-v2`.

**What moved.** Every persona id, so every bond record key and every pinned
value that holds one: `ARCHIVAL_P_DERIVE_V2`'s Tier-2 `p_canonical_id_hex`
(now recomputed by the Python oracle from the pinned identity key),
`EMISSION_AUTH_MSG_V1` (field 1 is the persona's id, so the framed inventory is
pinned per network and every digest moves; the wire does not),
the emission connect and Gate-4 lifecycle KATs, and the persisted blocks that
store an id (`STAKING_BLOCK_VERSION` 5 → 6, `PSCAN_STATE_VERSION` 14 → 15,
`PENDING_POST_VERSION` 25 → 26, `STAKING_OUTCOMES_VERSION` 1 → 2; no
migration). Every chain captured or forged moves. The harness personas derive
under mainnet's name.

**Reopen** only with V4's identity design, if a persona's id is no longer a
hash of its identity key.

## 2026-12-29 — A key derived under `salt_for` is a type (`SaltForKey`); the fixture miner ends

**Decision** (Rick, 2026-12-29, an authorized exception to the merge
freeze). `account::SaltForKey<N>` is a key derived under `salt_for`: `N`
bytes of HKDF-SHA-512 under the network's name salt, held on the heap and
wiped there. Only the `salt_for` derivations make one: a wallet's, a
persona's and a slot's exit ML-KEM `d_z`, and the multisig group transport
secret. ML-KEM keygen (`ml_kem_chacha_seed_from_d_z`,
`ml_kem_keypair_from_d_z`) and the ceremony blobs (`seal_blob`,
`open_blob`, `blob_key`) take only the type, so the registry rows
`shekyl-mlkem-chacha-seed` and `shekyl/multisig-blob-key-v1`, bound
`input:SaltForKey`, are held by the binding gate at their sites, and the
ratchet's input-raw section is empty. A stored key is read back through
one public constructor, `SaltForKey::from_stored`, for the member file's
32-byte transport secret alone; the persona custody block's 64-byte `d_z`
is loaded by a constructor private to `shekyl-crypto-pq`, which only the
block reader calls (Rick, 2026-12-29: the block is the key holder's only
copy, and the keys built from it are checked against its public half).
No test constructs one from bytes: a test derives its key.

The harness miner (`MinerWallet::harness`) is the regtest account
`from_account` derives from the public harness seed, the wallet the forge
already paid; the fixture derivation (`from_seed`, `fixture_expand`, the
`shekyl-master-derive-v1` salt) is deleted, ahead of `CF-5`
(`CHAIN_FORGE.md` `CF-R15`). `HARNESS_NETWORK_ID` and `Trust::UNPINNED`
stay `CF-5`'s. `shekyl-subaddr-v1` and the output spend offset are deleted
with their code.

**Why.** The two rows' inputs were keys derived under `salt_for` only by
convention: a function taking 64 raw bytes accepted any 64 bytes, and the
harness miner fed ML-KEM keygen a `d_z` from its own fixed salt. With the
type, a `d_z` or transport secret bound to no network cannot reach the
domain, and the gate proves it rather than a ratchet row recording that it
cannot. The spend offset had no production caller, and before genesis a
label with no caller goes with its code.

**What moved.** The `ADDRESS_DERIVATION_V3` row for the ChaCha seed now
derives its `d_z` from the vector master seed on mainnet and checks it,
so its `d_z`, its seed and the manifest hash moved (regenerated under
`SHEKYL_PINNED_REGEN_DECISION`; the Python oracle agrees). The multisig
blob-key unit vector moved: its transport secret is derived now. The nine
block-path fixtures were mined again; on CI's capture their bench rows
read within 0.5 % of the baseline (the header run over a fixture's
history 351,389 against 350,805), so none is declared. The registry's pins
moved (mechanism 5 live 6 to 5, test-only 15 to 11) and the ratchet went
from 9 rows to 6. Nothing else moved: the forged chains (the small chain
forged again byte for byte), the member file's bytes, the persona and
exit-key vectors, and the stressnet and economics pins.

**Reopen** if a production path must make ML-KEM keys from a `d_z` it did
not derive and did not store itself.

## 2026-12-29 — A sent transaction's key is in the key actor's own file; the ledger holds none

**Decision** (Rick, 2026-12-29). The keys of the transactions a wallet
sends leave the ledger (`TxMetaBlock.tx_keys`, deleted at
`TX_META_BLOCK_VERSION` 4) for a file of their own beside the wallet,
`<name>.wallet.txkeys`, written only by the key actor. Each send appends
one sealed record and syncs once; the record is durable before the send's
journal row, and the row before the bytes leave, so a key that cannot be
written ends the send with nothing sent. The file never drops a record:
the ledger's retention reconciler, its re-pending on a reorg or a rescan,
the `tx-keys-no-orphans` invariant (I-2) and the compaction are deleted,
and `pending_tx_hashes` keeps only its own bookkeeping. The seal key,
derived from the seed and the network, is the file's only binding: a
wallet restored from its seed reads its old file and proves its old sends
with no journal row. A leftover file at create is kept if its header
verifies under the new wallet's seal key and refuses the create otherwise
(`-29002`, `data.file` `tx-keys`); it is never deleted or renamed. A file
that is not there while the ledger holds sends, or that does not open,
leaves the wallet open: its status says so (`get_wallet_info`'s
`tx_keys`), and a proof answers `-29307 PROOF_TX_KEYS_UNAVAILABLE`. A
proof scans the file for its record's keyed tag, opens the key, checks it
makes the transaction's public key, and drops it; there is no resident
index. The format is `WALLET_FILE_FORMAT_V1.md` §3.1, its names
`INPUT_GRAMMAR.md` IG-Q141 to IG-Q144. A send whose key is not stored
answers `-29143 TX_KEY_UNSTORED`, and the cause names the repair; a disk
error at that write stays a save code.

**Why.** `shekyl-wallet-rpc` is a service and refuses to run without its
locked memory (`SECRET_STORAGE.md` `LS-Q3`); a key per send held resident
would pass a default 8 MiB lock at about 261,000 sends. Off the ledger,
the key actor owns the keys it signs with (rule 30), and the key owner no
longer waits on the ledger owner to read one: the wallet's one handler
wait edge (`OWNERSHIP_ROUND.md` `OW-R4`) is gone. The crypto round that
would have derived each key from the seed and the journal row is
withdrawn: a restored wallet has no journal row.

**What moved.** `TX_META_BLOCK_VERSION` 3 to 4,
`WALLET_LEDGER_FORMAT_VERSION` 39 to 40 and
`GROUP_WALLET_LEDGER_FORMAT_VERSION` 3 to 4, with their schema snapshots;
no migration code. Rule 148 gains `file/wallet/txkeys`, owned by the key
actor. New vectors `TX_KEY_STORE_V1.json` and three domains.

**Reopen** if a measured proof scan on the floor device is too slow for
its caller, with a resident index proposed against that measurement.

## 2026-12-30 — Fund a seed’s complete-tree bond at genesis (NI-R5)

Rick ruled 120 SKL for each of the six Foundation seeds on testnet,
stagenet and provisional mainnet. This amends the 60 SHEKYL amount in
the 2026-12-09 entry above. The wallet quote, including the send,
post, release, collect and cover, is recorded in [Genesis allocations](GENESIS_ALLOCATIONS.md#1-summary).
The three new genesis hashes change the network IDs that bind the
wallet’s signing and archival exit vectors and the spend intents in
`docs/test_vectors/TX_SEED_HEDGE_V1.json`. Regenerate those vectors
under this decision. Regtest’s recipients and network ID carry over.

## 2026-12-31 — `save_as` is deleted; one list names every file of a wallet

**Decision** (Rick, 2026-12-31). `WalletFile::save_as`, with its test and
its errors `SaveAsTargetExists` and `SaveAsCrossFilesystem`, is deleted.
`paths::COMPANIONS` is the one list of every name that shares a wallet's
base: keys, wallet, txkeys, pscan, pending, outcomes, multisig, pstore,
curvetree and the Tor folder. Each entry says whether it is a file or the
folder and what a create does with one left behind: refuse, remove, or
leave. The create matches each of those, and the sweep that makes a
wallet's files private classifies a name from the same list. A new file
kind does not compile until the list has its row, and the user guide's
move table is checked against the list. A create over the name of a
deleted wallet removes that wallet's Tor folder and its staker's body
store as it removes its sealed staking files: a new wallet inheriting the
Tor folder would inherit the old wallet's entry guards, which links the
two. The curve-tree store stays. The user guide says how to move a wallet:
close it, check that none of the new names is already there, rename every
name in the list, never copy.

**Why.** Nothing outside its tests called `save_as`, and it moved the keys
and wallet files while leaving `.wallet.txkeys` at the old name: a wallet
moved with it would open with its store missing and prove none of its
earlier sends. Moving three or more files instead of two adds a way for a
move to stop halfway, for a method with no caller (rule 15).

**What moved.** `-29002 WALLET_FILE_EXISTS`'s `data.file` is `keys` or
`tx-keys`; `wallet` was `save_as`'s (`wallet_rpc.yaml` 0.69.0).

**Reopen** if a wallet program offers moving a wallet: the move then takes
every name in `COMPANIONS`, as its own design.

## 2026-12-31 — A staking record's end date is judged by one judge against the staking scan; `confirming`

Rick ruled that a stake, claim, drain or exit whose end date the wallet
ledger has passed, and the staking scan has not, reads `confirming`, and
that one judge decides every record's end date from the scan's evidence,
never the ledger's clock. This replaces the 2026-12-30 amendment's
sentence keeping claims, drains and exits on `expired` from the ledger
clock (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q1, §7.4).

**Why.** alpha.13 showed a drain mined at 10,927 with its end date at
11,011 reading `expired` while the staking scan was about 720 blocks
behind: the ledger's clock said the end date had passed, and nothing
yet said whether the drain had landed. The dispatch, the read and the
held alarm each judged the end date with their own clock and evidence,
so they could disagree.

**What moved.** One evidence type, `pscan::end_date::StakeScan`, built
only from the saved scan: the frontier (the last block it verified),
the live coins with slot and amount, and the confirmed stakes. One
judge, `impl Judge for StakeScan`, answers `Open`, `Landed`, `Held` or
`Ended(outcome)`; the precedence table is private to it. engine-state
keeps the verdict types and applies them (`release_ended` takes the
judge; no function takes a separate clock); the judge lives in
engine-core because recognising a JoinMarket stake needs the wire crate.
The dispatch retires and releases through `pscan::dispatch::settle`, the
owner's `C1` to `C3` and the held alarm use the judge, and the owner's
end-date events carry the outcome. `FundingScan`, `ScanEvidence`,
`end_date_disposition` as public and `confirmed_join_market_personas`
are gone. Wallet RPC 0.71.0 adds the state `confirming`.

**Reopen** if a record's end date must be decided before the staking
scan reaches it, with the evidence that decides it named.

## 2027-01-01 — The staking tick carries observations; the lifecycle's owner makes every judgment

Rick ruled that the persona scan's tick carries observations, not
conclusions. The tick carries the daemon tip, the scan's evidence, the
ledger's verified height and reorg window, the onions up and the
dispersal draw. The owner of the stake lifecycle judges a plan's time, a
final zero and a release's readiness from these and from the records its
rounds read (`STAKE_LIFECYCLE.md` §6.0).

**Why.** The tick had carried the sweep's conclusions (`plan_times`,
`funding_found`, `final_zero`, `release_ready`). A conclusion drawn
outside the owner, against state the owner was changing, could disagree
with the owner's own state, and a table test of the owner could not show
the judgment.

**What moved.**
- A plan's due, gap, wait and age are judged in `step` from the live plan
  and the tip. Funding is matched to its plan from the scan's coins.
- The claim and release rounds hand the owner the bond record they read,
  with the block it rests on (`emission_source::BondReading`).
- A zero reading is kept from its earliest block and is final at the
  session's reorg depth. A reorg that replaced its block drops it. The
  judgment moved from the stopped release leg into the owner
  (`stake_lifecycle::zero`).
- A release's not-ready answer names its wait (`ReleaseWait`). No round
  starts before that wait lifts: the cooldown's epoch, or the block by
  which the last passes are recorded.
- The readings live in memory only. After a load, the first round reads
  the record again.
- A test refuses a lifecycle judgment computed elsewhere in the crate.
  Its allowlist empties of legacy callers when the deletions land.

**Reopen** if a lifecycle judgment must be made where the owner's state
cannot be read, with the fact that forces it named.

## 2027-01-01 — Locked secret storage is mandatory: reserved at admission, one handle, an owned stack for work on secrets

**Decision** (Rick, 2027-01-01; `SECRET_STORAGE.md` §16, `LS-Q10` to
`LS-Q15`). Every process has its arena. `shekyl_process::start(PROGRAM,
plan step)` hardens the process, runs a plan step that reads only
counts, starts the arena, and returns a token; no secret can be made
without it. Tests call the same start, with one shared plan built from
the units' needs at a generous count and started `RunUnlocked`; a test
process is not dumpable, and a debugger launches a test rather than
attaching to one. A secret's slots are reserved when its unit is
admitted, so a service has no path to ordinary memory; a desk wallet
reaches it only through the `Unprotected` capability, which exists only
in a process started `RunUnlocked`. A unit that never completes gives
its reservation back. Each crate declares its unit's `Need`, a test per
unit draws exactly that need, and the inventory gate carries the
declarations. `HeapSecret<N>` is the arena's handle; `shekyl-heap-secret`
is deleted and the name is exported from `shekyl-locked-pages`. Work on
secrets runs on a stack the crate maps, locks, excludes from dumps and
guards, one standing thread per owner, wiped whole below the thread's
resting frame after each job. The build order is `LS-Q15`'s, with the
crate in two steps (2a reservations, 2b the owned stack), and Crypto
Audit builds it from step 2a.

**Why.** Rick's direction was to build the arena as a first-class part
rather than keep the old shape to spare callers (`SECRET_STORAGE.md`
§16.1). The old shape let a process run without an arena, let a service
fall back to ordinary memory with only an alarm afterwards, and let a
library decode leave a whole FN-DSA key on a dead stack frame, which
§16.3 measured on all five platforms. A thread per job adds 1.11 to
1.36 ms to a receipt sign at the Pi 4 floor, and a fixed-size scrub
depends on a depth that a dependency upgrade can move; the standing
thread with a whole-stack wipe measured +0.184 ms.

**Conditions.** The whole-stack wipe is read back clean on Linux,
FreeBSD, macOS and Windows before the PR that adds it merges; timing is
not proof. Wallet scan throughput is measured at the Pi 4 under this
design, and that PR states whether one stack is enough. A secret leaves
a job only through an arena slot. The jobs not yet probed (transaction
signing and proving, SLH-DSA key generation, FROST signing, the full
handshakes) are measured, and page counts are minimums until then. The
design states what it does not cover: CPU registers, memory a library
allocates for itself, hibernation images and VM snapshots. No step lets
a binary's status claim more than that step moved, and release notes
for a cut made mid-sequence name the binaries that have moved.

**What moved.** `LS-Q1`'s unchanged `HeapSecret` contract, `LS-Q6`'s
one-computation secrets on ordinary stacks, and §15's next step are
replaced; `LS-Q3`'s outcome stands and is reached through the
reservation and the `Unprotected` capability (`SECRET_STORAGE.md` §3,
§5, §9, §15). Alternatives rejected: a separate arena start held in
place by a gate, and a lazily started test arena (a path production
never takes); a fixed-size scrub after each job, and a thread per job.

## 2027-01-02 — Retirement waits for finality; a late refusal keeps its cause; an output reserved twice does not load

Rick ruled three things of the stake lifecycle's owner before #2135
merges.

1. **Retirement waits for finality, for every kind.** The scan's evidence
   carries its last verified block as a height and a hash. The owner
   retires a drained persona, and finishes a retirement a crash
   interrupted, only when that block reads final against the wallet's own
   chain at the session's reorg depth, by the function that judges a zero
   reading (`stake_lifecycle::zero::slash_depth`). Not reached or not
   buried is a wait. Another block at that height retires nothing and
   raises the beyond-finality alarm.
2. **A refusal that arrives after the node admitted a record keeps its
   cause.** The admission stands and the record is not offered again; the
   cause is saved once and is the ending's should the record not land.
3. **A pending file in which two reservations hold one output does not
   load** (`LoadError::ReservedTwice`), the fourth load refusal.

The other differences from the deleted writers stand: a claim over coins
another record holds reserves only the free coins; claims come first; one
stake is in flight per wallet.

**Why.** Retirement wipes keys. A retirement judged on a block a reorg
could replace could leave a coin at keys the wallet no longer holds, and
the owner judged a slash at the reorg depth already; the ended plan and
the released persona were judged at the scan's frontier alone. The
deleted writers kept a late refusal's cause and refused an overlapping
reservation at the seal, and the owner had dropped both.

**What moved.** `pscan::end_date::StakeScan` carries the frontier as a
`ChainAnchor`. `admit::retirable` reads it through `zero::slash_depth`
for `C6` and `C7`. `Effect::BeyondFinality` and `BeyondFinalityCleared`
are the alarm's two changes. The scan trails the tip by the archival
reorg depth, so the wait ends with the ledger's catch-up wherever that
depth is at least the session's; a session whose reorg depth is raised
above it retires no persona (`STAKE_LIFECYCLE.md` §6.0, "Retirement").

## 2027-01-02 — The pending file is decoded once, in the open; records that did not load refuse with their own cause

**Decision** (Rick, 2027-01-02; `STAKE_LIFECYCLE.md` `SLO-3`, §6.0
"Spawn"). No reader of `.wallet.pending` is exempt from the owner: the
file is decoded once, by the owner's module, in the wallet's open. If the
open's order allowed it the owner would be hosted there and the other
readers would ask it; otherwise the owner's module reads and validates in
the open and returns a value that answers the open's questions and moves
into the hosting, with no second read. A load that fails refuses staking
asks with its own cause, never as a wallet that is not synced. The gate
pins one decode site and lists no exempt reader.

**Which shape the open's order forces.** The second. The file decides
whether the wallet has a stake engine at all (a stake saved and not
funded opens one) and which slots the open derives keys for, and the
owner's world holds the engine, which the open has not built when it
needs those answers. `stake_lifecycle::opened::PendingAtOpen::read` is
the one decode. Its value refuses another version's stakes, gives the
phantom reconcile its slots, the open its unfunded stake's slot and the
curve tree's load its records, and seeds what the stake engine publishes,
which the owner's load reads.

**The refusal.** `STAKE_RECORDS_UNUSABLE` (`-29559`; the name is Rick's,
2027-01-02: it joins the wallet's refusals about its files,
`WALLET_FILE_UNUSABLE`, `CURVE_TREE_STORE_UNUSABLE` and
`SERVING_TOR_UNUSABLE`, and stays apart from `-29530`
`STAKE_STATE_UNREADABLE`, which refuses the open), with `data.cause`
`unreadable` (a saved file could not be read) or `conflicting` (the file
is not one the owner wrote, or it names what the ledger and the wallet's
keys do not hold). The wallet opens either way: reaching its funds does
not wait on its staking records. `collect_unstaked` reads no record and
is not refused, and `get_balance` answers with its staking fields
absent.
A `conflicting` file may be one copied in from a backup or from another
wallet, so its sentence names that as the likely cause and asks for a
report otherwise (Rick, 2027-01-02). Core writes both sentences; a client
prints them as they are.

**Why.** Six readers decoded the file before the owner was hosted, each
with its own reading of a file the owner would refuse, and a failed load
read as "not synced", which sent the user to wait for a sync that could
not help.

**What moved.** `PendingSealStore::load`, the persona scan's publish at
its start and the open's own three reads are deleted. The stake engine
publishes the records or their fault (`owner_host::Written`), and holds
why no owner is loaded (`owner_host::Unloaded`), cleared only by a load
that holds. A pending file that reads and fails the file-alone checks
(two stakes for a slot, two records of a kind for a persona, an output
reserved twice) is now unread for the open's other three questions too.

**Reopen** if a persona must be retired on evidence the wallet's own
chain does not yet hold final, with the case named.
