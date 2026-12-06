# shekyl-tor-supervisor

The driver of one managed Tor instance, shared as code by every host that
runs one (`TSR-W2`). The daemon's managed Tor is its first host; a staking
persona's Tor is the next (`TSR-W3`). Each instance has its own Tor process,
root, onion, inbox and draws, and nothing in this crate is shared between
instances.

The design is [`TOR_SUPERVISOR.md`](../../docs/design/TOR_SUPERVISOR.md)
and the lift's round,
[`TOR_SUPERVISOR_LIFT_ROUND.md`](../../docs/design/TOR_SUPERVISOR_LIFT_ROUND.md).

## What a host gives an instance

`Start` holds what an instance starts with:

- its host (`InstanceHost`) and whoever keeps facts beside it (`Beside`);
- its root (`InstanceRoot`), which the instance claims, and locks, before
  its first launch;
- its data directories (`DataDirs`): one per boot, or one durable directory;
- its onion, its binary's pin, its ports, its SOCKS timeout;
- the host's timing engine, its own draw source and its free-space probe;
- the supervisor's policy.

`Instance::run` runs it until the host stops it through its inbox
(`instance_inbox`), or until it ends (`InstanceEnd`).

## The isolation gate

Production runs one instance per process. Isolation is tested the same
way: `isolation_live_tests::two_instances_in_two_processes_share_nothing`
starts two processes on one machine, each with its own real Tor and its own
root. The test fails unless both Tors bootstrap and both onions are
published. It then checks three things:

- a nonce one instance minted is refused by the other;
- one instance's crash, restart and sweep leave the other's files and Tor
  alone;
- a second claim on one root is refused by the lock.

It is an ignored live test, listed in the `tor-pin-verify` live job. Its
full statement is the round's §5.1.

The test runs outside CI wherever CI cannot carry it: on the build VMs
(Linux and Windows) and on the Windows host. Each host is claimed in
shekyl-dev's usage ledger first. Each run is recorded in shekyl-dev with
the commit SHA and the logs, and the PR body links the record (no host
names in shekyl-core).

- **Merge gate.** A PR that touches this crate's root (`root.rs`), its
  sweep (`data_dir.rs`), its probe recognition or `DataDirs` merges only
  with a recorded run at its head.
- **Release gate.** Every alpha cut has a recorded run. From `TSR-W3` on,
  the run is with the daemon and a persona.

Run it with a Tor binary named, from `rust/`:

```bash
SHEKYL_TEST_TOR_BINARY=/path/to/tor \
  cargo test --locked -p shekyl-tor-supervisor --lib -- --ignored --exact \
  --test-threads=1 isolation_live_tests::two_instances_in_two_processes_share_nothing
```

The crate's other live tests run the same way. They include the durable
directory's: `durable_live_tests::a_durable_directory_is_reused_and_never_swept`.
