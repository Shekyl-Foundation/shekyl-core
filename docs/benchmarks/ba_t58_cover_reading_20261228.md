# `BA-T58` cover reading: what a watcher of a default node's line learns, with today's pace and with none. Registration, 2026-12-28

**State of this record: REGISTERED 2026-12-28; RUN 2026-12-30 to
2027-01-01; RESULTS 2027-01-01; RULED 2027-01-01: the send pace is
removed on every connector. RULED 2027-01-02: the stem carrier, off in
both builds and so not judged here, is not deleted; `LINK_FLOOR_RATE`
is confirmed at 8 KiB/s; this record is ACCEPTED; its raw data is
deleted on the measuring hosts once this record has merged (the rulings
are at the end).**
Everything under "Registered before the run" is fixed from the moment this
record is pushed. A change after that is a dated amendment that says what
had been read by then. Results are added below, in this record.

The brief this serves is Rick's cover-lane brief of 2026-12-27, Part 3: cover
is near the point of diminishing returns, so one small reading is taken,
acted on, and the work stops with its limits stated. The reading has no pass
or fail. It answers two questions: is the pace worth what it costs, and can
it be done better. It is `BA-T58`
([`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md)), narrowed by
that brief to two builds, and it serves `CBS-E5`
([`COVER_BY_SHAPE.md`](../design/COVER_BY_SHAPE.md)). The record before it
is [`cbs_e1_link_texture_20261120.md`](cbs_e1_link_texture_20261120.md),
whose instrument, rules and layout this one follows where it can.

## The question

A watcher sees every outside connection of one node: an ISP, a hotel's
network, local wifi. It can see that there are encrypted connections, and
perhaps a port that says Shekyl. What a node can hide is what it sends, and
perhaps a little of when.

With Tor on, the default, this node's own transaction goes to a Tor peer
first (`plan_relay`), or is held. So the watcher's scores are taken on
**Tor's connections as they leave the machine**, to its guards, and the
clearnet connections beside them are read for their texture. The loopback link between the daemon and
its own Tor is not something a watcher sees, and it is used only for labels.

1. **Is it worth the effort?** For each build and load step: how many of
   this node's own sends a watcher catches at a set rate of false alarms;
   how often it tells a transaction from a block or sync; whether size,
   spacing or order gives a send away; and what the pace costs a block
   announcement.
2. **Can it be done better?** If the reading shows a cheap, clear gain, what
   it is, what it would cost, and how much of the leak it would close. If it
   shows none, one line says so.

The same network carries another stressnet round on `dev`'s code, with its
own report.

## What had been read before this registration

- All of `CBS-E1`'s record, on the earlier wire, before the send scheduler.
- `CBS-E5`'s rulings of 2026-12-24, and the per-hop times of a block
  announcement read on the session harness, which are in that section.
- The flooding check of 2026-12-27
  ([`DAEMON_RELAY_PRIVACY.md`](../design/DAEMON_RELAY_PRIVACY.md) §12.12,
  #2127): on the relay rig with no attacker, a stem's both places were
  often out at the Tor floor under the stressnet mix, and with the queue
  every own stem left as a stem. Those are rig figures, not a node's line.
- No capture of a Tor process's own connections has been taken on any
  node. The reducer's watcher, below, has run only on its own fixtures.

## Registered before the run

**The network.** Stagenet. `dev` cannot talk to `v3.1.0-alpha.13` nodes,
and stagenet has its own genesis and ports and no seeds, so the nodes find
each other through `p2p-peer`.

**Set up 2026-12-28, before the run.** Each node runs the run's binaries
from the run's own directory, as a service unit of its own beside the
host's. The nodes name each other's clearnet addresses in `p2p-peer`. A
clearnet session does not pass on onion addresses, so the Tor side needs
seeds of its own: each load host's node keeps one onion for the run
(`tor-onion-key-file`), and every node names the load hosts' onions in
`p2p-peer`. The measuring nodes keep the default, an onion new at every
start. The load hosts mine, with two threads each. Stagenet's genesis is
`8867ba9e194c155ad0fe1f7bfdf1c613fea362c088aabab4c2766faf81ea8df2`.

**Subject.** Four measuring nodes of the test fleet, each in the default
setup: managed Tor and clearnet both on.

- One is reachable from outside. Three are behind a router, and one of
  those is a floor device (a Raspberry Pi 4). **The floor device is
  reported on its own line and is not pooled with the others.** Every host
  has its own line in every table.
- No measuring host mines, runs a Tor relay, or runs any other Tor or P2P
  program. A testnet daemon on a measuring host is stopped for the run and
  put back after.
- The hosts' identities stay in `shekyl-dev`.

**The load hosts.** Four more fleet hosts in the default setup. They mine
and run the stressnet harness, and are not captured. Their testnet daemons
keep running; stagenet runs beside them in its own data directory.

**The two builds.** Both from one commit of `dev`: the first `dev` commit
that contains #2127's merge, named by a dated line added here before the
run starts. **Named 2026-12-28:** `dev` `000647c81e`, #2127's merge. Built
at toolchain 1.97.1 with `cargo xtask build`, `--measurement-spans` for the
measuring builds; the floor device built its own. The `unpaced` source
differs from `dev` by the patch beside this record and nothing else, and
the two builds' wallet servers are the same bytes.
**Re-named 2026-12-29, before the run:** `dev` `0a6d688641`, #2140's
merge, which also holds #2118. At `000647c81e` a node fetched each block's
transactions twice, once by asking the announcer for them and once with
the block's body, about 2.0 times their size on every measuring host,
which slowed blocks and added traffic to the links this run reads (Rick,
2026-12-28). #2140 fills an announced block from the node's pool and asks
only for what the pool lacks. Both builds are made again from this commit,
built and patched as above, on the same hosts. What had been read at
`000647c81e`: the warm-up's structure only, per block (seconds behind,
bytes received against the block's transactions) and the rehearsal's send
groups; no texture or catch figure.
**Started again 2026-12-29, before the run, on a new stagenet.**
`0a6d688641` holds #2118, which changes the address format and the leaf
record, and with them stagenet's genesis, now
`ad6d828326050df0ba9d4140840359aa6001cf36a345147459d63a5edbf8db83`. Its
nodes cannot talk to `000647c81e`'s, and its wallet server refuses the
warm-up's wallet files. Stagenet was started again from its genesis at
2026-12-29 13:12Z on the same eight hosts, with the same peers and
onions: new node data, new funder and sender wallets, the load hosts
mining from the first block, and a fresh harness run with new seeds and
keys and the registered start funding, then its ladder round and the
load's one fill (below). The warm-up's chain, wallets and captures are
kept aside on their hosts and removed after the run. What had been read
on the old chain is what is named above and the rehearsed high step
(below); nothing else carries over. The 48 hours start at 2026-12-30
00:00Z, a cycle's first step, if a short check in the cycle from
2026-12-29 16:00Z passes (Rick, 2026-12-29): bytes received per block
against the block's transactions, seconds behind per block, the asks for
missing transactions per block, and the wallet's refusals while its node
is behind.
**The start's conditions, Rick 2026-12-29, read at 23:30Z over the
`high` step from 22:00Z; the 48 hours start at 00:00Z only if all seven
hold:** (1) bytes received per block under 1.0 of the block's
transactions on every measuring host, over all the step's blocks, and
given per block-size group too; (2) mean seconds behind no worse than the
warm-up's table on `000647c81e` in any block-size group on any host,
judged on the blocks seen behind only, as that table was, with the means
over all blocks beside it; (3) the wallet's refusals while its node is
behind at most 5.5 % of the rehearsal's sends over the whole check, from
18:00Z; (4) no node flagged as stuck since 16:00Z; (5) every measuring
node holds Tor sessions in and out and passes stems along; (6) every
sender wallet holds at least 1,905 SKL, mature, in outputs of about
20 SKL; (7) the capture has dropped no packet and each measuring host has
disk for 48 hours. If one fails, the run does not start and 2026-12-30
16:00Z is proposed, with no second fill. **Corrected 2026-12-29, before
any figure of the `high` step was read (Rick):** condition 1 was first
0.5, which had no measured basis; it is there to catch the double
download, which read 2.0, and the ratio rises with block size (0.47 in
one host's 10+ group in the `typical` step). Condition 2 was first not
tied to the table's basis. The `low` and `typical` steps' figures were
read before this correction and accepted.
**Added 2026-12-29, before the run (Rick):** a sync fix for a peer that
goes silent comes in a later PR, and the run does not wait for it. A node
in the run that stays on one block for minutes while others move on is
recorded, with the time and the block, and reported: a watcher reads every
node's block count each 30 s and flags a node left on one block for 3
minutes while another has moved past it (`stuck.sh` beside `go.sh`).
**Changed 2026-12-29, before the run:** the watcher at `shekyl-dev`
`111b34ef` timed how long a node's own count had not changed, and flagged
a node at 16:21Z that was one reading behind the first node to connect a
block after a gap of more than 3 minutes; all eight nodes agreed seconds
later. At `b3a66f17` it times how long a node has been below the highest
count; its test covers both cases and its red edit, the old rule, was run
red. It runs again after each report, every report kept, for the whole 48
hours (Rick, 2026-12-29).

- **`paced`:** `dev` as it is.
- **`unpaced`:** `dev` with one line changed, kept beside this record as
  `ba_t58_cover_reading_20261228_unpaced.patch`. In
  `rust/shekyl-link/src/pace.rs`, `START_RATE` is set to
  `FASTER_THAN_ANY_LINK` (10 Gbit/s). The pace then never binds:
  same-size cells and turns stay, and a cell leaves as soon as the socket
  takes it. Nothing reads `START_RATE` to size a deadline a peer holds this
  node to. No production setting is added.
- Both are the measurement build (`cargo xtask build --measurement-spans`)
  on the measuring hosts, for the labels below. The load hosts run
  `paced` as a normal build throughout. Every host runs the run's
  binaries from the run's own directory; the installed node and wallet,
  which another lane's traffic uses, are not replaced. **A measurement build lifts
  Tor's silence limit to 120 s**; a shipped node's is shorter. The stem
  carrier is off in both, as on every normal node.
- **The swap.** Two measuring hosts start on each build, and all four swap
  at 24 hours: the host reachable from outside and the floor device start
  on `paced`, the other two on `unpaced`. Each build has every load step on
  every host, and about 1,900 own sends.
  **Amended 2026-12-29, before the run; nothing had been read at a
  swap:** at the swap each host's send loop stops at least 2 minutes
  before its node stops, and starts again once the new node reports
  itself synced, so no send loses its stem line when the daemon stops.
  `prepare.py` leaves out the sends due in the last 60 s of each build's
  span, as at the run's end, and counts them (reducer re-named at
  `shekyl-dev` `b48f211a`).
  **Named 2026-12-29, before the run:** the go and the swap are
  `shekyl-dev` `111b34ef`, `infrastructure/texture/ba_t58/go.sh`. A node
  not synced 10 minutes after its start does not end that host's sends
  (Rick, 2026-12-29): the script raises an alert, keeps checking, and
  starts the send loop once the node is synced, and the late start is
  recorded beside the build's start and reported with the results. Its
  test, `test_go.sh` beside it, covers a node synced at once and one still
  behind past the alert; its red edit, the old give-up, was run red. The
  swap was rehearsed once, on one measuring host at 2026-12-29 15:36Z, on
  the rehearsal's own send loop: the loop stopped, the node started on the
  other build 127 s later and reported itself synced 13 s after that, and
  the loop started again 140 s after it had stopped; the capture ran on.
  The swap back gave 121 s and 13 s.

**Warm-up.** Before the 48 hours, the network is mined until every
measuring host's wallet holds the outputs below, mature, and until every
measuring host holds at least two outbound Tor sessions and has passed
along other nodes' stems (its relay's "a stem was sent" line for a
transaction it did not originate). During warm-up the stressnet harness
runs its high-input ladder, 1 to 22 inputs, on all four load hosts. **The
48 hours start on Rick's go after warm-up**, and count from the first
daemon start on the run's builds. The warm-up runs the same builds; at
the go every measuring node is started again, and the 48 hours count from
that start.
**Started 2026-12-30 00:00Z (Rick's go):** all seven conditions held at
2026-12-29 23:30Z, over the `high` step's first 42 blocks: (1) received
per block 0.14 to 0.18 of the block's transactions on each host, 0.09 to
0.12 in the 4-9 group and 0.16 to 0.19 in the 10+ group, no block in the
others; (2) seconds behind on blocks seen behind 1.8 to 3.8 in the 4-9
group against 5.2 to 6.6, and 2.2 to 3.8 in the 10+ group against 5.4 to
6.9, the all-blocks means the same; (3) 6 refusals in 435 sends, 1.4 %;
(4) no node flagged; (5) 7 Tor sessions in and 7 out on each node, and
128 to 167 stems passed along on each since 22:00Z; (6) 2,227 to 2,257
SKL spendable on each sender, 125 to 127 outputs between 15 and 20 SKL;
(7) no packet dropped, 21 to 164 GB free. Every node was started again at
00:00:06Z and its send loop began 8 to 9 s later; no start was late.

**Read 2026-12-30, after the start (Rick): the capture is whole.** On
every measuring host `tcpdump` captures about 75 % of what its filter
receives. On `-i any` the kernel hands libpcap both copies of a loopback
packet; libpcap keeps one and "received by filter" counts both. (a) In
the four hosts' finished warm-up captures, on the old chain and on this
one, "received by filter" less "captured" against the captured loopback
lines is 0 to 37 apart in 0.9 to 2.8 million (0 on three of the old
chain's). (b) On the live run, both guard connections of each node's Tor
over 12.2 minutes from 01:03:41Z: the TCP payload sent in the capture
equals the change in the socket's `bytes_sent` to the byte on all eight,
retransmissions included; received matches `bytes_received` exactly on
four, is 116 and 3,288 bytes over on two, which is what the peer sent
twice, and 2,896 bytes under on the two of one host, two segments that
arrived between the window's end and the counters' read, inside the
capture 0.5 s later. Nothing the link carried is missing. From
`shekyl-dev` `5fd79b88` the capture's hourly note gives the loopback lines
beside `tcpdump`'s counts; this run's capture started before that and the
reducer gives the count from the raw lines. The same commit closes the
last file on the stop: the warm-ups, ended by `tmux kill-session`, lost
18 to 196 lines of their last hour. This run's capture is ended by
stopping `tcpdump` first, so its writer closes the file.

**Found 2026-12-30, after the start: the guard connections' kind.** At the
go each node's Tor was started again with it. Its two guard connections
opened at 00:00:10Z, and its guards were read at 00:01:07Z, so on all
four hosts the socket log records them as `tor_other`; read again at
01:02Z, the same two sockets are `tor_guard`. The swap starts Tor again
and will do the same. No figure of the run's texture has been read. How
the reduction counts them is put to Rick.
**Ruled 2026-12-30, before any figure of the run's texture was read
(Rick):** in the reduction, an outside socket of the node's Tor is
`tor_guard` when its peer is in the guard set read on that host during
the run: the union of reads taken after the start (2026-12-30 02:42Z), at
each cycle's end, just before the swap, a few minutes after it, and at
the run's end, so that a guard that leaves the consensus before the
reduction keeps its address. Every other socket is as logged. The reads
hold addresses and stay on the host with the raw capture. The rule and
its reads are `shekyl-dev` `6e4685e8` (`watcher.py`,
`ba_t58/guard_read.py`); its test judges a guard socket logged before its
guards were read as `tor_guard`, and its red edit, the rule dropped, was
run red. The `tor_other` share of each host's bytes is reported after the
rule, with what those sockets are where it is above 1 %.

**Added 2026-12-30, before any figure of the run's texture was read
(Rick): the watcher's result without the refills.** A 2018 after most
blocks is a large received burst and can lower `order_any` for a send
that follows it; the fix for the one-block "behind" will remove most of
them. The size tap tells a 2018 apart: it is the only reply of class
`tx_relay`, logged when it is received. A received burst of 13,198 bytes
or more is a refill's when a received 2018 overlaps its span, widened by
1 s each side, on the same connector; a burst that also holds another
message counts as the refill's. The results give how many received
bursts were refills, and the watcher's result again with them left out of
`order_any`'s arrivals (`watcher.py --without-refills`), as a second
reading beside the registered one. Its test turns
`test_order_across_links`' arrivals into refills: they are counted, and
left out, `order_any` tells nothing; its red edit, a 2018 matched on the
other connector, was run red.

**Corrected 2026-12-30, after the start (Rick): where the transactions no
log shows came from.** A 2008 carries no transactions on this build. No
block in the `high` step came whole by a 2013. Each block a node catches
up on starts a pool refill when the node turns synchronised: 1.11 to 1.21
refills per block in the `high` step, 25 an hour, a 2010 of about 3.2 KB
and a 2018 of 34 to 70 KB at the median and up to 1.0 MB, 169 to 189 KB a
block, about 0.6 of the blocks' own transaction bytes. A refill's
transactions are not logged as received. So the 2009 figures' "never
seen" holds what came by refill as well as what the 2009 asked for, and
the logs cannot tell them apart. Passed to the lane that owns the relay;
the build is unchanged.

**Swapped 2026-12-31 (Rick, by hand, `go.sh swap` on each measuring
host):** the send loops stopped at 00:01:55Z to 00:01:57Z, the nodes were
started on the other build at 00:03:55Z to 00:03:58Z, and every node
reported itself synced within 13 s; the send loops began again at
00:04:03Z to 00:04:11Z. No alert, no late start. The host reachable from
outside and the floor device now run `unpaced`, the other two `paced`.
The guard sets were read just before (23:58Z) and after (00:05Z).

**Read 2026-12-31, during the run, before any figure of its texture:**

- Since the swap every measuring node holds 4 Tor sessions out and 4 in,
  and 15 peers in all; through the first 24 hours it held 7, 7 and 21.
  Its outbound Tor sessions are the four load hosts', the onion addresses
  it is started with; before the swap it also reached the other three
  measuring nodes over Tor, and since the swap it has not. Why is not yet
  known. Each build has two hosts in each half, so neither build has the
  fewer sessions alone, but the halves differ.
- From 08:33Z to 08:38Z on 2026-12-31 the measuring nodes lost Tor: the
  host reachable from outside logged no outbound session hiding its
  address and held its own send until Tor carried its traffic again, and
  the same host was out of reach of the operator's watchers for about two
  minutes. Its capture ran on. Its sync logged "stalled" eight times
  from 08:47Z to 11:17Z; the stuck-node watcher, reading every node each
  30 s, flagged none.
- No packet was dropped, no capture ended or left a hole, every guard set
  read was taken, and every send loop ran without a break longer than its
  own spacing (247 s at most).
- The liveness watcher stopped at its first fault, 08:35Z, and was not
  started again until 18:07Z; the stuck-node watcher ran throughout. The
  cycle reports due at 2026-12-30 08:00Z, 16:00Z and 2026-12-31 00:00Z,
  08:00Z and 16:00Z were sent late, at about 2026-12-31 19:12Z.

**Set 2026-12-31 18:13Z, ahead of the end (Rick):** at 2027-01-01
00:00:00Z each measuring host stops its send loop, then the capture's
`tcpdump`, then `capture.py`, so the last capture file closes whole
(`shekyl-dev` `30b5fca5`, `ba_t58/end.sh`). The node, its wallet and Tor
run on until the undo.

**Corrected 2026-12-31, during the run:** the "stalled" lines after the
Tor loss are eight, not seven as first written, and the late cycle
reports went at about 19:12Z, not 18:15Z.

**Read 2026-12-31, during the run, before any figure of its texture
(Rick): why the measuring nodes reach no other measuring node over Tor
since the swap.** The likely cause Rick named holds in the logs; nothing
was changed. Each node has a new onion address at every start. Below 48
white addresses a node discloses none unless `--p2p-disclose-early` runs,
and that ends 24 hours after the node starts.

- The four load nodes run with `p2p-disclose-early=true` (their
  effective-configuration line). Each started once, at 2026-12-29
  13:15:50Z to 13:15:57Z, and none was started again, so their span ran
  out at 2026-12-30 13:15:50Z to 13:15:57Z, before the swap. They log at
  `warn`, with only `daemon` at `info`, so the line that marks the end is
  not in their logs; the time is the start plus the span
  (`P2P_DISCLOSE_EARLY_SPAN_NANOS`).
- The measuring nodes logged the flag on at each start, and the end of
  the span from their 2026-12-30 00:00Z start at 2026-12-31 00:00:06Z to
  00:00:24Z, for Tor and for clearnet. The swap started them again at
  00:03:55Z to 00:03:58Z with the flag on, and each published its new
  onion address at 00:04:02Z to 00:04:06Z.
- Since the swap, each measuring node's log and data directory hold its
  own new onion address and none of the other three. Each load node's
  data directory holds all four; with its span over, it discloses an
  address only once it holds 48 white ones, and none reached a measuring
  node. A measuring node is started
  with the four load nodes' onion addresses only, so after the swap it
  has no way to learn another measuring node's.

**Ruled 2026-12-31, before any figure of the run's texture was read
(Rick): how the halves are compared.** The two halves differ in more
than the build: through the first 24 hours each measuring node held 7
Tor sessions out, 7 in and 21 peers in all; since the swap, 4, 4 and 15.
So paced is compared with unpaced inside each half, where both builds
have the same peer counts, and the two differences are averaged. Both
halves are reported beside the average, each with its Tor sessions and
peers. One half is never compared with the other as if only the build had
changed.

**Ruled 2026-12-31, before any figure of the run's texture was read
(Rick): the Tor loss from 08:33Z.** The results are given twice: with
every send, and without the sends due from 2026-12-31 08:33:00Z until that
host's Tor carried its traffic again. Each host's end is its first "Tor is
carrying this node's traffic" line after the loss: the host reachable
from outside 08:38:24Z, the floor device 08:37:27Z, and the other two
08:37:29Z and 08:37:26Z. All of it lies in the second half's 08:00Z
`idle` step. One of those two, after Tor was back, held its own send again
from 08:41:47Z to 08:46:40Z because its origin's pin was spent until the
epoch ended, and logged "Tor is carrying" a second time at 08:46:40Z;
whether that hold is in the window is asked of Rick.

**Ruled 2026-12-31, before any figure of the run's texture was read
(Rick): the second hold is part of the outage.** For the host that held
its send again (Tor back first at 08:37:29Z), the left-out window runs
from 2026-12-31 08:33:00Z to 08:46:40Z, its last "Tor is carrying this
node's traffic" line after the loss. The other three hosts' windows stand
as written above. The results are still given both ways.

**Corrected 2026-12-31, before any figure of the run's texture was read:
what exhausted that host's pin.** "Spent", above, was wrong: no quota
was used up. At `0a6d688641` (`StemMap::route_local_origin`) the local
origin's pin is a frozen list of address-hiding sessions, drawn at its
first route of the epoch: a first session and, as alternates, the other
such sessions live then, one fewer than the stem slots. The list never
grows. The pin is exhausted when none of its sessions is still up, and
stays so until the epoch's re-draw. This host's send due at 08:35:46Z,
held while no session hid its address, left at 08:37:29Z, as the first
such session came back ("one outbound connection hides this node's
address", 08:37:29Z), and before the second (08:37:34Z). So its pin held
one session, and no session that came up later could join it. Its send
due at 08:38:56Z left at 08:38:59Z on the same session. That session's
last line is at 08:41:13Z, a request with no reply, and at 08:41:47Z the
node logged that it holds its own transactions. The sends due at
08:41:46Z and 08:45:41Z were held as exhausted while two or more
sessions hid its address (no change of that count is logged between
08:37:34Z and the hold's end), and both left at 08:46:52Z. So the pin's
one session dropped. The node logs a session's close at no level it
runs, so the drop's own time is not read.

**Set 2026-12-31, before any figure of the run's texture was read: how
the two rulings are computed** (`shekyl-dev` `da460663`). A send is due
at its `t_due` in the send loop's log. `watcher.py --leave-out-due FROM
TO` counts the sends due in that window as `left out` in
`send_groups.tsv` and judges them by no score; their messages stay
`own`, so their bursts are never a false alarm. It is run once more for
each host, with that host's window, to its own output. `halves.py` reads
the hosts' reduced tables (`whose.tsv`, `what.tsv`, `block_cost.tsv`): a
host's rows of the build it ran first are the first half's, the other
build's the second half's. In a half, a build's figure is the mean of
its hosts' figures, the difference is paced less unpaced, and the
average is the mean of the two halves' differences. The floor device's
tables are not given to it (ruled below). Every host's own figures are
reported as well.

**Ruled 2026-12-31, before any figure of the run's texture was read
(Rick): the floor device is not pooled.** The registration puts the
floor device on its own line, and `halves.py` would have averaged it with
the host reachable from outside. The main figures are `halves.py` on the
other three hosts. So each half compares one host with two: in the first
half the host reachable from outside is `paced` alone, in the second
`unpaced` alone. Its own difference from the other two enters each
half's difference with opposite signs, and cancels only in the average.
The floor device's `paced` and `unpaced` figures are given on a line of
their own, from its own tables, with paced less unpaced. It ran one build
in each half, `paced` with 7 Tor sessions out, 7 in and 21 peers, then
`unpaced` with 4, 4 and 15, so its difference carries the change in peers
as well as the build. What had been read by then: no texture or catch
figure. From the size tap, one host's sessions around the Tor loss
(above) and one host's count of messages of more than one cell sent over
Tor in the first half, by size.

**Read 2026-12-31, during the run (Rick): the eight "stalled" lines
against the blocks.** All eight are on the host reachable from outside,
for heights 1374, 1375, 1410, 1414, 1417, 1432, 1437 and 1445. Each line
came 10 to 66 s after its block's timestamp. On the tap, each block's
announcement reached the node from two or three peers about 1 s before
the line; the node sent one one-cell `block_relay` request and was
receiving its reply, 16 to 73 KB (by its size most likely the block's
missing transactions), when the line was written; and 1.3 to 2.2 s after
the line it announced the block to its own peers, so it had connected
it. Each stall lasted about 2 s and ended without any action. They match
neither fix the build lacks:

- not #2145, whose stall is permanent and whose dropped request logs "a
  body request was planned with no place: not sent": no measuring node
  logged that line in the run, and each of these ended in seconds;
- not #2158, whose block waits about 1,024 s on one silent announcer:
  here two or three peers announced each block and it came within about
  2 s.

The build counts the node as stalled when it is behind and has nothing in
flight that it tracks; the fetch of a block's missing transactions seems
not to be among those, so the line marks that fetch. This is read from
the timing, not from the code path. The sync logs its stalls' ends at
`info`, below these nodes' level, so the end of each is read from the
tap. The other measuring nodes logged no "stalled" line after the loss;
two logged some in the 41 minutes after the swap (00:04Z to 00:44Z),
which were not read against the tap.

**The rehearsal, added 2026-12-28 in the warm-up, before any figure was
read.** Each measuring host runs the capture and the send loop as at the
go, into files of their own that are not the run's, and the reducers run
on them for their structure only: links found, bursts, sends joined to
tap messages, received bursts per link. No catch share or false alarm is
read from the rehearsal. It found the two reducer faults named under the
instrument below.

**The load.** The stressnet harness on each load host with its
second-iteration settings (`shekyl-dev`
`stressnet/config/alpha13_fleet_iter2.yaml`) carried into a stagenet
configuration of its own (`stressnet/config/ba_t58_stagenet.yaml`, at
`shekyl-dev` `794ff712`, **named 2026-12-28**):

- pointed at stagenet and at `dev`'s current RPC names, as a fresh run,
  not a resumed one;
- the second iteration's mix and inputs: payment 0.65, several outputs
  0.15, consolidation 0.15; each further input drawn with chance 0.85, up
  to 22; wallets topped up from the host's funder;
- **stakes off:** the stake share is taken out of the mix and the staking
  lifecycle is off, because the harness still calls the removed `stake_in`
  (`shekyl-dev` issue 48);
- the cycle: `idle`, `low`, `typical` and `high`, 120 minutes each, three
  cycles a day, from a shared epoch, at the iteration's rates (none, 6 and
  30 an hour per load host, and 716 an hour across the four).

**Re-named 2026-12-28, in the warm-up, before any figure was read:** the
harness at `shekyl-dev` `b5819a7e`, then `bf220aac`. `dev`'s wallet RPC
spells every keyword in lower case (contract 0.61.0), and the harness
still asked for transfers by `INCOMING`, which `dev` refuses, and compared
states to upper-case words, which never match. `bf220aac` also has the
ladder refresh its new wallet before reading it, which `dev` refuses
while the wallet is behind, and `8027ed5a` and `00036e92` have it wait out
the few seconds `dev`'s node is behind at each block, which `dev`'s wallet
RPC also refuses; those two change the ladder alone, and the runs were not
restarted for them. The four runs were stopped in the idle step
before the first load step, and resumed from their checkpoints with their
seeds; the start funding was not repeated. The ladder runs on a channel
key of its own on each load host, beside the run's six.

**The rate the harness reaches is reported**, from its own record of
attempts. The run is not held back to reach 716 an hour.

**Changed 2026-12-29, the load's funding, once** (`shekyl-dev` issue 47 is
the same fault). In the warm-up's high step the harness reached 54 to 65
an hour per load host against 179, and skipped 90 to 121 draws per host
as `immature`: each wallet's value sat in change that had not matured.
Two changes, no others:

- the output band's top goes from 40 to 80 (`shekyl-dev` `af055794`; the
  four runs resumed from their checkpoints in the idle step from
  2026-12-29 00:00Z). With the top at 40, a filled wallet passes it at
  its first incoming payment, and `plan()` turns its next sends into
  consolidations of up to 22 inputs that sweep up the new outputs;
- each of the six wallets on a load host is filled once, at 2026-12-29
  04:30Z in a `typical` step, to 40 outputs that can each fund a send,
  with new outputs of 20 SKL from the host's funder. No wallet or wallet
  server is added. The fill is mined and mature before the run and falls
  in no idle step.

What to expect: about 90 an hour per load host in the rehearsed high step
that follows the fill, which is measured and stated here when read; and
about 80 an hour in the run, which is a simulation's expectation, not a
measurement (it drives `plan()` over four hosts of six wallets, a 16-block
lock and 112 s blocks, and gave 61 to 71 an hour for the warm-up's high
step). The run's rate is reported per cycle, not as one mean, with the
plans made above the band in each step (`plan_reason` in the harness's
record). The rate is not tuned further.
**Lowered 2026-12-29, before the run (Rick):** the run's expected
high-step rate is about 60 an hour per load host, not 80. The simulation
gave 93 for the rehearsed step, where 67 to 72 was measured (below). It
stays an expectation; the load is not tuned.
**Read 2026-12-29, the rehearsed high step** (06:00 to 08:00Z, after the
fill, on the warm-up's chain at `000647c81e`): 67, 68, 68 and 72 an hour
on the four load hosts, against about 90 expected; no plan above the
band; 196 to 230 draws per host skipped as `immature`. One load host was
building the run's binaries in the step's first 26 minutes. The rate is
not tuned. **On the new stagenet** (above) the fill is made once more,
since the first was on the abandoned chain: the same fill, in the `low`
or `typical` step of the cycle from 2026-12-29 16:00Z, mined and mature
before the run; its time is added here when it is done.
**Ruled 2026-12-29:** that one fill is enough for a start at 2026-12-30
00:00Z. If the start slips by more than a day, the six wallets on each
load host are filled again before it, with outputs of 60 SKL.
**Done 2026-12-29:** the fill went out in the `low` step from 18:03Z to
19:08Z, 24 transactions, all accepted: 43, 38, 100 and 90 new outputs on
the four load hosts, mature before the run.

**Read 2026-12-29, before the run, at Rick's ask: why some wallets on two
load hosts hold more than 80 outputs** that can each fund a send. Not
top-ups (none was made) and not the fill (it gave those wallets nothing,
as they held more than 40). The harness's own splits: on those two hosts
the start funding was paid inside the `high` step from 14:00Z, and the
load began at once. `plan()` counts a wallet's mature outputs against the
band, so a wallet whose start outputs had not matured read 1 to 7, below
the band's floor of 8, and split itself into 15 outputs; those were
immature too, and the next plan split again. Each wallet made 1 to 13
splits, from 15:30Z to 15:58Z, and two wallets one more each in the
`low` step. The wallets' outputs over 1.3 SKL, confirmed and mature, at
19:15Z: 73, 109, 24, 42, 3 and 71 on one host, 51, 31, 104, 108, 17 and
114 on the other; up to 112 in a wallet came from its own splits, and
none in the one wallet there that the fill reached. The other
two load hosts were funded after that step and hold 2 to 54. The harness
counts only unspent outputs; spent ones are not in its count. The load is
not changed: those wallets plan consolidations (`above band`) until they
are back inside the band, and the run reports them per step.

**The own sends.** Each measuring host runs TRC-1's wallet send loop
(`infrastructure/trc1/send_loop.py`, `--min-wait 120 --max-wait 240`): one
send every uniform 120 to 240 seconds, through every segment. Each wallet is funded with at least 40
outputs: an output spent at one send's gap comes back as change that is
spendable 16 blocks later (10 to mature and 6 for the reference anchor),
about 32 minutes at the 120 s block time, in which at most 16 sends start.
No send waits on the lock. Each wallet holds 45 outputs of 20 SKL, from
three fan-outs of 15 paid by a load host's funder.
**Changed 2026-12-28, before the run (Rick):** each wallet holds at least
1,905 SKL, 1.5 times the 48 hours' fees at the rehearsal's rate, still in
outputs of 20 SKL. On the new stagenet each sender wallet gets seven
fan-outs of 15, 105 outputs and 2,100 SKL, mature before the run.
**Topped up 2026-12-29 19:29Z, before the run:** read at 19:28Z, each
sender wallet held 1,765 to 1,832 SKL spendable, the rehearsal's fees and
its unmatured change taken out; each got two more fan-outs of 15 x 20 SKL,
all accepted.

**Instrument.** `shekyl-dev` `infrastructure/texture/capture.py` with the
changes this run needs, at a `shekyl-dev` commit named by a dated line
here before the run. **Named 2026-12-28:** `shekyl-dev` `3aa47886`, which
holds `capture.py`, the reducer and its fixtures. **Re-named 2026-12-28,
before any figure was read:** `shekyl-dev` `794ff712`, which holds the
watcher as amended below, its fixtures, and the load's configuration.
**Re-named 2026-12-28, in the warm-up, before any figure was read:**
`shekyl-dev` `e32e3d02`. Two faults the rehearsal found:

- the reducers counted a send as accepted only when the send loop logged
  `ACCEPTED`, and `dev` logs `accepted`, so the watcher would have found
  no own send. Both spellings now count, so earlier captures reduce as
  they did;
- nothing wrote the watcher's labels, sizes and steps. `prepare.py` does,
  on the host: the node's log lines of the three kinds the watcher reads,
  from the first start to the end; each accepted send's size, as the
  length of the body the node returns for it; and the registered cycle
  over each build's span, cycles numbered from 1 within the build, with a
  `start` row for the 30 minutes after each daemon start. A send whose
  size the node cannot give is reported.

The reducers run on the hosts under `numpy` 2.3.5.

- **What it captures** is unchanged from `CBS-E1`: `tcpdump`'s one-line
  summaries of every TCP packet on the host except remote administration,
  the packet's time, its two endpoints and its TCP payload length. No
  packet content is read or stored.
- **Which connections are whose.** Once a second it lists the host's
  established TCP sockets and classifies them:
  - `clearnet`: not loopback, with the daemon's P2P port at either end;
  - `tor_guard`: **new.** A socket of the daemon's managed Tor process (the
    process named `tor` whose parent is the daemon) to one of its guards.
    The process and its guards are found by
    `infrastructure/trc1/guard_sample.py`'s own code, `--tor-process
    managed`: the primary-guard candidates and every other listed sampled
    guard of Tor's `state` file, at their addresses in its consensus. It is
    found again whenever the daemon restarts, so the swap does not lose it;
  - `tor_other`: **new.** Any other socket of that process that is not
    loopback: directory fetches, and a guard the state file does not yet
    list;
  - `tor_out` and `tor_in`: loopback, as in `CBS-E1`. They are kept for the
    labels and for coverage, and **are never in a watcher's series**.
- **Hourly notes** as in `CBS-E1`, with the count of `tor_guard` and
  `tor_other` sockets.
- **Preflight** as in `CBS-E1`, and a check that the managed Tor and at
  least one guard socket are found.
- **No contact with the daemon** beyond the hourly status read.

**Labels.** From the measurement build's own lines on the measuring hosts,
joined to the send loop's log. None of them is visible to a watcher and
none is used in a watcher's score.

- **The size tap** (`rust/shekyl-capped-stream/src/sizes.rs`): one line per
  cell a session sends or receives, with its connector, session number,
  length, kind and message id, and on a message's opening cell its
  declared length and command class, printed `control`, `tx_relay`,
  `block_relay`, `bundle_relay`, `sync` or `unknown`.
- **The relay's lines with transaction ids:** "a stem was sent" and
  "transactions queued for fluff".
- **The join of an own send.** From the send loop's log: the transaction's
  id, its submit time and its serialized size. Then the first relay line
  that names that id after the submit. Then, on the size tap, the sent
  `tx_relay` message whose declared length is the encoded length of that
  notice for that size, and whose last cell is the nearest before the relay
  line, or after it by at most 10 ms, and no more than 2 s before it. Its
  first and last sent cells are the send's **span**, and its connector is
  the send's connector.
- **Amended 2026-12-28, in the warm-up, before any figure was read: the
  10 ms after the line.** The relay logs "a stem was sent" when the write
  ends, and the tap logs the write's last cell from another task, so the
  two stamps of one write fall in either order. What had been read: the
  rehearsal's send groups on each host, structure only. 26 of 70 accepted
  sends had not joined (10 of 17 and 9 of 15 on the two hosts on `paced`,
  1 of 18 and 1 of 16 on the two on `unpaced`), and each had its own
  message, of the notice's length, ending 1 to 100 µs after the line. With
  the 10 ms, every accepted send joined but one still waiting for its relay
  line when the files were read. The reducer is re-named at `shekyl-dev`
  `bc515d51`.
- **The join's share is stated.** If fewer than 99 % of accepted sends
  join, the rest are explained before anything further is read.
- **The send groups:** `stemmed` (joined to a stem line); `broadcast
  without a stem` (its first relay line is a fluff line); `held` (accepted,
  and no relay line by the end of the run); `rejected` by the daemon;
  `failed before submit`; `not joined` (a relay line, but no tap message
  that meets the rule).
  A send is judged only when it was due more than 60 s before the end;
  `prepare.py` leaves the rest out and says how many. Each group is
  counted on its own: `held` is never counted as joined.
- **Amended 2026-12-28, the run's last minute:** the labels stop at the
  end and the send loop's log was copied whole, so a send in the last
  seconds had its stem line after the labels and was called `held`. What
  had been read: the rehearsal's send groups, structure only, at about
  22:55Z. Three hosts each had one `held` send; each was the last one
  before the snapshot, and the node had stemmed it 0.6 to 0.7 s after its
  submit, after the window. No other send was held. The reducer is
  re-named at `shekyl-dev` `c08ae3ed`.
- **Other traffic's labels.** Every sent message on the tap is labelled by
  its class, and a `tx_relay` message by whether its ids are an own send's.
  A message of no own send is `relayed`.

**The reduction.** `shekyl-dev` `scripts/texture/watcher.py`, beside
`CBS-E1`'s `reduce.py`, run on each measuring host at the commit named
above. It reads the capture and socket log, the measurement build's lines
filtered to the size tap and the two relay lines (`labels.log`), the send
loop's log, and the segments of this host's run (`steps.tsv`). `reduce.py`
gives each link's texture on the same capture, from the same segments
(`segments.tsv`): `clearnet`, and Tor's outside links as `tor_outside`;
its `tor` is the loopback, for coverage only. The definitions of
`CBS-E1` stand for bytes, sent, slot, window, attribution and coverage.
What follows is added or changed.

- **The watcher's series.** Per connector, the bytes sent and the bytes
  received on the outside connections: `clearnet` is the clearnet links;
  `tor` is the `tor_guard` and `tor_other` links. Each is read per link
  and summed per connector. The loopback kinds are not in either.
- **Judged on Tor; read on every link.** The bursts the watcher judges
  are those sent on Tor's outside links. The size tap logs no address, so
  a tap message cannot be put on one clearnet link of many; and an own
  send reaches clearnet only when it is broadcast. Clearnet is reported
  for its texture, and the own sends that reached it are the send groups'
  `broadcast without a stem`. But the watcher sees every outside link,
  and its `order_any` score below reads what arrives on all of them,
  clearnet included.
- **Coverage.** As in `CBS-E1`, and on Tor: the bytes the Tor process
  carried on loopback against the bytes on its outside links, an hour at a
  time, and the `tor_other` share. **Validity line:** a host whose
  unattributed share on the daemon's or Tor's sockets is above 1 % is
  reported as such and not pooled.
- **Burst.** As in `CBS-E1`, on each outside link's sent series, at a gap
  threshold of 0.1 s and of 1 s. A burst is reported at both; the
  watcher's tables below use 1 s.
- **What a burst holds.** On a `tor_guard` link, the tap's sent Tor
  messages whose span overlaps the burst's span widened by 1 s each side.
  A `tor_other` burst is `unlabelled`: it is Tor's own traffic, or a guard
  the state file does not yet list, and an own send carried there is
  counted below as in no burst. A burst is
  `own` when it holds an own send and nothing else, `relayed`, `block`,
  `sync`, `control` or `bundle` when it holds messages of that one label
  only, `mixed` when it holds more than one label, and `unlabelled` when it
  holds none (Tor's own traffic: padding, directory fetches, circuit
  building). **Mixed bursts are their own group** and are not counted as
  own sends in any table.
- **Segments.** As in `CBS-E1`, computed from the harness's config and
  shared epoch, per build. Added:
  - `start`: **the first 30 minutes after each daemon start**, at hour 0
    and at the swap. It is reported on its own and left out of the load
    steps, their hours included: someone opening a laptop at a hotel.
  - A load step's windows count for the build the host was running.
- **The cycle.** A cycle is one turn of the four load steps. A build has
  three cycles a host. Every uncertainty below is taken over whole cycles.

**The watcher's scores.** A watcher sees only the outside series. It scores
each burst five ways. A **received burst** is a burst, at the 1 s gap, of
a link's received series; it **can hold a transaction** when it is at
least 13,198 bytes, `shekyl-wire`'s `MIN_TX_WEIGHT`: the lightest spend,
with two outputs, which has no Bp+ clawback, so its weight is its bytes.

- **size:** how typical the burst's bytes are of an own send: the share,
  in log, of the training cycles' own bursts that fall in the burst's
  size bin. Ordinary payments are among the smallest transactions, so a
  larger burst is not, of itself, more suspect.
- **spacing:** the time since the previous burst on that link ended;
- **order:** the time since the last received byte on that link before the
  burst's first packet, capped at 30 s. It is kept beside the next.
- **order_any:** the time since the last received burst that can hold a
  transaction, on **any** outside link, clearnet included, ended before
  the burst's first packet, capped at 30 s. A relayed transaction arrives
  before it leaves; an own send follows no arrival.
- **combined:** size, spacing and order_any together: the log likelihood
  ratio, own bursts against non-own ones, of the burst's size bin, spacing
  bin and order_any bin, taken as independent, learned on the training
  cycles.

The bins: size in steps of a quarter of a doubling of bytes; spacing with
edges at 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 60, 120 and 300 s; order_any
with edges at 0.1, 0.25, 0.5, 1, 2, 5, 10, 20 and 30 s, so that the cap is
a bin of its own. Half a burst is added to every bin's count.

A higher score is more suspect on each. The threshold for a false-alarm
rate **F** (one an hour, and one a day) is set on the other cycles of the
same host, build and load step: the score that the non-own bursts of those
cycles pass at F an hour, read from their pooled scores. It is applied to
the cycle held out. So no threshold is fitted on the bursts it judges.
size and combined are learned on the same other cycles and scored, on
them and on the cycle held out, by the same fit; combined scores each of
those non-own bursts with the counts less itself, so none is scored with a
count it is in. **Ties.** A binned score puts many bursts on one value. A
burst on the threshold passes the share that a watcher picking at random
among the tied would pass, so that the non-own bursts that pass are
exactly the number F allows; catches and false alarms count it so.
Passing none of a tie would read the leak smaller than it is. The
non-own bursts are every burst that is not `own` and not `mixed`, and that
does not start within 30 s after an own send's first "transactions queued
for fluff" line: from then the node offers that send to every peer as a
relayed transaction, and the tap does not tell it from another's.
(Read 2027-01-02: no own send of this run has such a line, so this rule
left nothing out; the node never broadcast its own sends, "Own sends
that came back by broadcast" below.)
`start` is one span a build on a host, with no other cycle to fit on: its
threshold is set on the same build's load steps, every cycle, and its
figures have no cycle range. A load step logged in fewer than two cycles
on a host gives no figure.

**What is reported.** For each host, build and load step, and for
`start`:

1. **Whose.** At one false alarm an hour, and at one a day: of 100 own
   sends, how many the watcher catches, per score, and the best of the
   five named (the score that catches most), with the false alarms the
   held cycles saw an hour beside it. The sends are every
   `stemmed` send whose message's first cell is in that segment. A send is
   caught when a burst it is `own` in passes the threshold. Sends whose
   only bursts are `mixed`, and sends in no burst, are counted as not
   caught, and each share is stated beside. Beside it too: the catch when
   any burst holding a send, `mixed` included, passes, since a watcher
   that flags a mixed burst has caught the send in it.
2. **What.** How often the watcher tells a transaction from a block, and
   from sync: the Mann-Whitney AUC, with ties counted half, of `relayed`
   and `own` bursts against `block` bursts and against `sync` bursts, by
   size and by spacing.
3. **What gives it away.** The five scores' catch figures side by side,
   and the share of own bursts against non-own ones in the 1, 5 and 30 s
   before with no received byte on that link, and with no received burst
   that can hold a transaction on any outside link.
4. **What the pace costs.** How long a block announcement takes to leave a
   node, first cell to last: on the tap, each sent `block_relay` message
   that is not a reply, its first sent cell to its last, per session. The
   tap names a message's class and not its command, so a request for a
   block's missing transactions, and the block's answer to one, are among
   these messages too. A request is a block hash and a few indices, one
   cell. So the figures are given for one-cell messages and for longer
   ones apart: the median, 90th percentile and maximum, in `idle` and in
   `high`, by build.
5. **Coverage, the send groups and the join's share.**
6. **The load:** per segment, the harness's planned and achieved rates, and
   the own sends accepted an hour.

**Uncertainty.** Each figure is given with the lowest and highest single
cycle's value beside the value over pooled cycles. With three cycles a
host and build, **one false alarm a day is barely resolved**: a cycle's
non-own bursts in one load step span 2 hours, so a rate of one a day is
read from the tail of three steps' pooled scores. The record says so beside
every one-a-day figure.

**The reducer's fixtures.** `scripts/texture/test_watcher.py` builds
captures with their sockets, tap lines, relay lines and send logs, and the
reducer must tell them apart. Where a fixture names the scores that catch
nearly all, every other score catches about what the false-alarm rate
allows.

- **size:** own sends' bursts are larger than every other burst; their
  spacing and order are drawn as the others' are. size and combined catch
  nearly all.
- **size, smaller:** own sends' bursts are smaller than every other
  burst. size and combined catch nearly all.
- **size, tied:** own sends' bursts are all one size, and about four other
  bursts a cycle are that size too, more than F allows. size catches about
  half at one an hour, with about one false alarm an hour, and none at one
  a day.
- **order:** own bursts are the size of the others and spaced as they are,
  and never follow a received burst by less than 30 s, while every other
  burst follows one within 1 s on the same link. order, order_any and
  combined catch nearly all.
- **order, across links:** every other burst leaves on Tor within 1 s of
  a burst that can hold a transaction arriving on clearnet; own sends
  follow no arrival on any link within 30 s, and the Tor link receives
  nothing. order_any and combined catch nearly all, and order, on the same
  link, does not.
- **nothing:** own bursts are drawn from the same sizes, spacing and order
  as the others. No score catches more than about what the false-alarm
  rate allows. The same draw is run again with a `start` span, which must
  be judged on the load steps' threshold and catch no more, and with one
  cycle logged, which must give no figure.

Beside the fixtures, the parser reads lines in the daemon's own log
format, and `reduce.py` runs on a fixture's capture.

"Nearly all" is at least 95 in 100. "About what the false-alarm rate
allows" is at most three times the share of a fixture's non-own bursts an
hour that one false alarm an hour is, and no lower than 5 in 100. Each
fixture's test names the edit that turns it red and was run red.

**What this cannot say.**

- A test network is thinner than a live one, and its sends are the
  harness's mix. A link here is quieter than one on a live network.
- The capture stamps a packet when the host's stack handles it, not when it
  leaves the host, and sees frames before the card splits them.
- Tor's guard connection carries every circuit of this node's Tor, the
  daemon's and Tor's own; the watcher here sees them together, as a real
  one would.
- Labels come from a measurement build, whose Tor silence limit is not a
  shipped node's.
- The watcher's scores are five simple ones, two of them learned from two
  cycles. A watcher with a better model, or more to learn from, could do
  better than this reading says; one with less of the link could do
  worse.
- **Added 2027-01-01, at Rick's answers of 2027-01-01 on the clearnet
  reading:** only the load hosts ran the default, paced build for the
  whole run. The measuring nodes were peers of one another too, and two
  of them were unpaced in each half. So "unpaced" here is one unpaced
  node among mostly paced peers,
  and what it receives was mostly shaped by its peers' pace. Removing the
  pace on every node could expose more than this reading shows, on Tor
  and on clearnet.

**Data.** The raw captures, socket logs, tap lines, relay lines and send
logs hold addresses or identify transactions. They stay on the host that
wrote them, are never copied off and never committed, and are deleted
once Rick accepts this record. The reducer runs on the host. Only reduced
tables leave, naming a connection by a local index, and they are added
beside this record. **Noted 2027-01-01, at Rick's second ruling of
2026-12-31:** one exception was made, for the `LINK_FLOOR_RATE` reading
(Results, item 4 of the first ruling): per-session tables of Tor cells,
with no address, went directly between the two inside hosts and nowhere
else, and were deleted on both after the reading. That reading stands.
Nothing more is copied.

## Results

**Run 2026-12-30T00:00Z to 2027-01-01T00:00Z; reduced 2027-01-01
(`shekyl-dev` `da460663`: `watcher.py`, with `reduce.py`, `prepare.py`
and `halves.py` of that commit).** Each measuring host ran `prepare.py`
at 00:03Z to 00:08Z with its node still up, then `reduce.py` and the
three readings of `watcher.py` (registered, `--without-refills`,
`--leave-out-due` with its own window) at 00:10Z to 00:44Z, on the host.
The reduced tables are beside this record in
[`ba_t58_cover_reading_20261228_tables/`](ba_t58_cover_reading_20261228_tables/),
one directory for each host by its role: `outside` (the host reachable
from outside), `floor` (the floor device), `inside-1` and `inside-2` (the
other two; `inside-1` is the one whose window runs to 08:46:40Z).
`without_refills/` and `leave_out/` hold only the tables that differ from
the registered reading. `halves/` holds `halves.py` on the three hosts and
on the floor device alone, for each reading (run again 2027-01-01 at
`shekyl-dev` `17f6634b`, which adds rows and changes none). Added
2027-01-01: each host's `recount/` holds the recount of passing `mixed`
bursts, and `link_floor_rate.tsv` the `LINK_FLOOR_RATE` reading (both
below). The raw captures, node logs, send logs, guard reads and redaction
keys stay on the hosts until Rick accepts this record.

- **The end.** Each host stopped its send loop, then `tcpdump`, then
  `capture.py`, at 00:00:00Z to 00:00:02Z. Each last capture file is
  whole, and each host's 23:59Z guard read was taken. `prepare.py` showed
  every accepted send's size (883, 936, 900 and 906). On `inside-2` one
  send, whose stem left at 23:57:47Z, was not shown on the first pass, and
  was a few minutes later.
- **Send groups.** Every accepted send stemmed; none was held at the end,
  none was broadcast without a stem, none was rejected. 20 to 47 a host
  failed before submit (the wallet), and are not judged.
- **Cycles.** Three cycles of each step for each build and host. The
  first build has a fourth `idle` cycle of under four minutes, at
  2026-12-31T00:00Z before the swap, which holds the send loop's stop; it
  is in the `idle` rows' pooled figures and cycle range.
- **The load.** The harness's attempts over the four load hosts, from its
  ledgers, counted on each load host (`load_attempts.tsv`). Each step is 6
  hours a half. `low`: 145 and 117 submitted in the two halves, about 24
  and 20 an hour against 24 planned. `typical`: 571 and 509, about 95 and
  85 an hour against 120. `high`: 1,376 and 1,418, about 229 and 236 an
  hour against 716, the rest skipped as unshapeable (2,933 and 2,819), as
  expected before the run (about 60 an hour a load host). The measuring
  hosts' own sends: about 19 an hour each, every step.

**Whose (1).** At one false alarm an hour, per host, build and step: the
best of the five scores, its catch of 100 own sends with the lowest and
highest single cycle, the false alarms the held cycles saw an hour, and
beside it the catch when any burst holding a send passes, for `combined`.
A send whose only bursts are `mixed` is counted as not caught; their
number is given. No send was in no burst. The "any burst" catches are
**upper limits**: the false alarms beside them leave out the passing
`mixed` bursts that hold no own send (recount below).

| host | half | build | step | own sends | mixed only | in no burst | best score | caught | cycle low–high | false alarms seen an hour | caught, any burst (combined) |
|---|---|---|---|---:|---:|---:|---|---:|---|---:|---:|
| outside | 1 | paced | start | 9 | 8 | 0 | size | 0.8 | 0.8–0.8 | 1.05 | 0.0 |
| outside | 1 | paced | idle | 110 | 83 | 0 | size | 1.2 | 0.9–1.5 | 0.96 | 0.9 |
| outside | 1 | paced | low | 114 | 83 | 0 | size | 1.7 | 1.0–2.5 | 1.01 | 0.9 |
| outside | 1 | paced | typical | 114 | 90 | 0 | size | 1.2 | 0.3–1.8 | 1.04 | 7.0 |
| outside | 1 | paced | high | 116 | 103 | 0 | order_any | 0.0 | 0.0–0.1 | 1.17 | 30.2 |
| outside | 2 | unpaced | start | 9 | 5 | 0 | order_any | 0.0 | 0.0–0.0 | 0.99 | 0.0 |
| outside | 2 | unpaced | idle | 107 | 61 | 0 | size | 1.4 | 1.1–1.6 | 0.91 | 1.9 |
| outside | 2 | unpaced | low | 121 | 67 | 0 | size | 1.5 | 1.2–1.9 | 1.01 | 1.7 |
| outside | 2 | unpaced | typical | 119 | 59 | 0 | combined | 3.4 | 2.5–4.9 | 1.67 | 6.7 |
| outside | 2 | unpaced | high | 117 | 70 | 0 | combined | 1.7 | 0.0–2.6 | 0.67 | 3.4 |
| floor | 1 | paced | start | 9 | 7 | 0 | size | 1.1 | 1.1–1.1 | 2.03 | 0.0 |
| floor | 1 | paced | idle | 103 | 67 | 0 | order | 1.9 | 0.0–5.3 | 8.81 | 1.0 |
| floor | 1 | paced | low | 116 | 85 | 0 | size | 1.2 | 0.7–1.8 | 1.01 | 6.0 |
| floor | 1 | paced | typical | 110 | 75 | 0 | size | 2.1 | 1.6–2.4 | 1.03 | 4.5 |
| floor | 1 | paced | high | 113 | 103 | 0 | size | 0.7 | 0.4–0.9 | 0.62 | 17.7 |
| floor | 2 | unpaced | start | 6 | 2 | 0 | size | 0.5 | 0.5–0.5 | 0.68 | 0.0 |
| floor | 2 | unpaced | idle | 103 | 47 | 0 | size | 1.2 | 0.9–1.5 | 0.91 | 1.0 |
| floor | 2 | unpaced | low | 107 | 50 | 0 | combined | 1.9 | 0.0–5.7 | 1.17 | 1.9 |
| floor | 2 | unpaced | typical | 110 | 60 | 0 | size | 0.8 | 0.7–0.8 | 1.02 | 0.0 |
| floor | 2 | unpaced | high | 106 | 62 | 0 | spacing | 0.9 | 0.0–2.9 | 1.50 | 1.9 |
| inside-1 | 1 | unpaced | start | 10 | 6 | 0 | size | 1.3 | 1.3–1.3 | 1.44 | 0.0 |
| inside-1 | 1 | unpaced | idle | 107 | 70 | 0 | size | 0.9 | 0.0–1.1 | 0.89 | 0.0 |
| inside-1 | 1 | unpaced | low | 111 | 80 | 0 | size | 1.0 | 0.6–1.2 | 1.00 | 4.5 |
| inside-1 | 1 | unpaced | typical | 112 | 81 | 0 | size | 0.8 | 0.5–1.0 | 1.00 | 6.2 |
| inside-1 | 1 | unpaced | high | 110 | 84 | 0 | size | 1.0 | 0.1–1.4 | 1.10 | 3.6 |
| inside-1 | 2 | paced | start | 6 | 4 | 0 | size | 1.3 | 1.3–1.3 | 1.46 | 0.0 |
| inside-1 | 2 | paced | idle | 101 | 63 | 0 | size | 1.0 | 0.8–1.6 | 0.91 | 2.0 |
| inside-1 | 2 | paced | low | 117 | 66 | 0 | size | 1.5 | 1.4–1.5 | 1.03 | 0.9 |
| inside-1 | 2 | paced | typical | 111 | 72 | 0 | size | 1.3 | 1.0–1.8 | 1.01 | 8.1 |
| inside-1 | 2 | paced | high | 115 | 76 | 0 | size | 1.3 | 1.3–1.4 | 1.01 | 3.5 |
| inside-2 | 1 | unpaced | start | 10 | 6 | 0 | combined | 10.0 | 10.0–10.0 | 4.00 | 20.0 |
| inside-2 | 1 | unpaced | idle | 104 | 60 | 0 | size | 1.1 | 0.7–1.5 | 0.89 | 0.0 |
| inside-2 | 1 | unpaced | low | 113 | 78 | 0 | size | 1.1 | 0.6–1.9 | 1.01 | 3.5 |
| inside-2 | 1 | unpaced | typical | 119 | 78 | 0 | size | 1.1 | 0.9–1.3 | 1.01 | 1.7 |
| inside-2 | 1 | unpaced | high | 111 | 84 | 0 | combined | 2.7 | 0.0–5.3 | 1.00 | 13.5 |
| inside-2 | 2 | paced | start | 9 | 3 | 0 | combined | 22.2 | 22.2–22.2 | 4.00 | 33.3 |
| inside-2 | 2 | paced | idle | 107 | 51 | 0 | combined | 1.9 | 0.0–5.0 | 6.81 | 5.6 |
| inside-2 | 2 | paced | low | 111 | 66 | 0 | combined | 2.7 | 0.0–5.7 | 7.50 | 4.5 |
| inside-2 | 2 | paced | typical | 110 | 69 | 0 | order | 0.9 | 0.0–2.8 | 1.50 | 2.7 |
| inside-2 | 2 | paced | high | 112 | 82 | 0 | combined | 1.8 | 0.0–5.3 | 1.83 | 4.5 |

Read across the table:

- On bursts that hold an own send alone, no score catches more than about
  3 in 100 with either build, in any load step. The exception is `start`,
  one short span a build with no cycle to hold out: `inside-2` catches 1
  of 10 unpaced and 2 of 9 paced there, at 4 false alarms an hour.
- The threshold does not hold every cycle at one false alarm an hour. On
  `floor` (paced, `idle`) and `inside-2` (paced, `idle` and `low`), the
  held cycles saw 6.8 to 8.8 an hour.
- Most own sends are only in `mixed` bursts: 46 % to 91 % of a step's
  sends, more in the first half (7 Tor sessions out, 7 in, 21 peers) than
  in the second (4, 4 and 15). **Added 2027-01-01 (Rick's second
  ruling):** so the own-alone figure does not speak for them; it reads
  only the 9 % to 54 % of sends that have a burst of their own.
- Counting a flagged `mixed` burst as a catch, `combined` catches 8.1 in
  100 or fewer in every row but three, all in `high`: `outside` paced
  30.2, `floor` paced 17.7 (both in the first half) and `inside-2`
  unpaced 13.5 (also the first half). In the second half's `high` the two
  paced hosts catch 3.5 and 4.5. These are upper limits, reached at far
  more than one false alarm an hour (below).

**Recounted 2027-01-01, at Rick's ruling of 2026-12-31 (item 1): the
passing `mixed` bursts that hold no own send.** `watcher.py` counts a
false alarm only on a burst that is neither `own` nor `mixed`. A `mixed`
burst that holds no own send and passes the threshold was counted
nowhere, so the "any burst" catches above are not at one false alarm an
hour. `watcher.py` at `shekyl-dev` `17f6634b` counts them, with the same
thresholds, into `mixed_passing.tsv` (each host's `recount/`, every
build, step, score and rate); its other tables from the recount are the
registered reading's, byte for byte, on all four hosts. Per hour, held
cycles, at one false alarm an hour, for `size` and `combined`:

| host | half | build | step | size: caught, any burst | false alarms an hour | passing mixed an hour | combined: caught, any burst | false alarms an hour | passing mixed an hour |
|---|---|---|---|---:|---:|---:|---:|---:|---:|
| outside | 1 | paced | start | 4.2 | 1.05 | 1.50 | 0.0 | 8.00 | 0.00 |
| outside | 1 | paced | idle | 2.2 | 0.96 | 1.01 | 0.9 | 1.44 | 8.09 |
| outside | 1 | paced | low | 3.0 | 1.01 | 1.45 | 0.9 | 0.67 | 9.00 |
| outside | 1 | paced | typical | 2.7 | 1.04 | 0.97 | 7.0 | 0.67 | 28.50 |
| outside | 1 | paced | high | 2.4 | 0.18 | 2.71 | 30.2 | 1.00 | 63.83 |
| outside | 2 | unpaced | start | 1.3 | 2.54 | 0.85 | 0.0 | 4.00 | 4.00 |
| outside | 2 | unpaced | idle | 2.1 | 0.91 | 0.49 | 1.9 | 1.29 | 1.29 |
| outside | 2 | unpaced | low | 2.0 | 1.01 | 0.72 | 1.7 | 2.00 | 2.17 |
| outside | 2 | unpaced | typical | 1.1 | 0.98 | 0.63 | 6.7 | 1.67 | 2.17 |
| outside | 2 | unpaced | high | 2.0 | 1.01 | 0.40 | 3.4 | 0.67 | 1.17 |
| floor | 1 | paced | start | 1.1 | 2.03 | 1.82 | 0.0 | 4.00 | 2.00 |
| floor | 1 | paced | idle | 1.1 | 0.90 | 0.82 | 1.0 | 4.49 | 5.93 |
| floor | 1 | paced | low | 2.8 | 1.01 | 1.50 | 6.0 | 1.50 | 12.50 |
| floor | 1 | paced | typical | 3.7 | 1.03 | 2.07 | 4.5 | 0.83 | 16.83 |
| floor | 1 | paced | high | 4.1 | 0.62 | 3.23 | 17.7 | 3.00 | 33.33 |
| floor | 2 | unpaced | start | 0.5 | 0.68 | 0.25 | 0.0 | 2.00 | 0.00 |
| floor | 2 | unpaced | idle | 1.4 | 0.91 | 0.46 | 1.0 | 1.84 | 0.55 |
| floor | 2 | unpaced | low | 1.2 | 1.06 | 0.77 | 1.9 | 1.17 | 1.50 |
| floor | 2 | unpaced | typical | 1.2 | 1.02 | 0.61 | 0.0 | 1.17 | 5.00 |
| floor | 2 | unpaced | high | 1.2 | 1.02 | 0.50 | 1.9 | 1.50 | 4.17 |
| inside-1 | 1 | unpaced | start | 1.8 | 1.44 | 1.17 | 0.0 | 8.00 | 2.00 |
| inside-1 | 1 | unpaced | idle | 1.1 | 0.89 | 0.64 | 0.0 | 1.26 | 7.73 |
| inside-1 | 1 | unpaced | low | 1.7 | 1.00 | 0.92 | 4.5 | 0.83 | 8.50 |
| inside-1 | 1 | unpaced | typical | 1.3 | 1.00 | 0.69 | 6.2 | 1.67 | 34.50 |
| inside-1 | 1 | unpaced | high | 1.5 | 1.10 | 0.51 | 3.6 | 0.33 | 5.17 |
| inside-1 | 2 | paced | start | 3.8 | 1.46 | 1.30 | 0.0 | 6.00 | 0.00 |
| inside-1 | 2 | paced | idle | 2.9 | 0.91 | 1.18 | 2.0 | 2.02 | 1.10 |
| inside-1 | 2 | paced | low | 3.0 | 1.03 | 1.44 | 0.9 | 1.33 | 3.83 |
| inside-1 | 2 | paced | typical | 2.7 | 1.01 | 1.28 | 8.1 | 0.50 | 15.83 |
| inside-1 | 2 | paced | high | 2.8 | 1.01 | 1.13 | 3.5 | 0.67 | 4.33 |
| inside-2 | 1 | unpaced | start | 3.2 | 0.73 | 0.73 | 20.0 | 4.00 | 0.00 |
| inside-2 | 1 | unpaced | idle | 1.7 | 0.89 | 0.58 | 0.0 | 0.72 | 1.98 |
| inside-2 | 1 | unpaced | low | 1.8 | 1.01 | 0.73 | 3.5 | 0.67 | 5.33 |
| inside-2 | 1 | unpaced | typical | 1.3 | 1.01 | 0.51 | 1.7 | 0.33 | 1.00 |
| inside-2 | 1 | unpaced | high | 1.4 | 1.01 | 0.59 | 13.5 | 1.00 | 30.83 |
| inside-2 | 2 | paced | start | 3.0 | 0.48 | 0.66 | 33.3 | 4.00 | 0.00 |
| inside-2 | 2 | paced | idle | 2.9 | 0.92 | 1.09 | 5.6 | 6.81 | 3.13 |
| inside-2 | 2 | paced | low | 2.3 | 1.01 | 1.25 | 4.5 | 7.50 | 7.17 |
| inside-2 | 2 | paced | typical | 2.3 | 1.03 | 1.18 | 2.7 | 3.17 | 6.67 |
| inside-2 | 2 | paced | high | 2.2 | 1.08 | 1.28 | 4.5 | 1.83 | 9.50 |

- For `size`, the passing `mixed` bursts add 0.25 to 3.2 an hour, so its
  "any burst" catch, 0.5 to 4.2 in 100, is at about 0.9 to 3.9 false
  alarms an hour in all.
- For `combined` they add up to 64 an hour. Every `combined` catch above
  8.1 in 100 outside `start` carries 31 to 64 of them: `outside` paced
  `high` 30.2 at 63.8 an hour, `floor` paced `high` 17.7 at 33.3,
  `inside-2` unpaced `high` 13.5 at 30.8. Smaller catches carry many as
  well: `inside-1` unpaced `typical` 6.2 at 34.5, `outside` paced
  `typical` 7.0 at 28.5. The `start` catches (20.0 and 33.3) rest on 10
  and 9 sends at 4 false alarms an hour.
- The recount's fixture test is `test_watcher.py`
  `test_a_passing_mixed_burst_without_an_own_send_is_counted`; its red
  edit, never marking a burst `mixed_no_own`, fails it (0 against 58).
  The distance's is `test_halves.py`
  `test_an_auc_above_and_one_below_do_not_cancel`; its red edit, the
  distance without `abs`, fails it (0.125 against 0.165).
- At one false alarm a day, the passing `mixed` bursts reach up to 11.3
  an hour (`combined`), so those catches are upper limits too.
- The paced-against-unpaced tables below compare these upper limits;
  `outside`'s first-half `high` `combined` figure, which makes most of
  the first half's difference, is the one with the most passing `mixed`
  bursts. (Its reading as mostly one host's is withdrawn below.)

**Paced against unpaced, inside each half (as ruled).** Three hosts
(`floor` apart): in the first half `outside` is `paced` alone against the
other two, in the second `unpaced` alone. The catch when any burst holding
a send passes (an upper limit, above), at one false alarm an hour, for
`size` (the score that catches most on own-alone bursts) and `combined`:

| step | score | first half: paced | unpaced | paced less unpaced | second half: paced | unpaced | paced less unpaced | average |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| start | size | 4.2 | 2.5 | 1.7 | 3.4 | 1.3 | 2.1 | 1.9 |
| start | combined | 0.0 | 10.0 | -10.0 | 16.7 | 0.0 | 16.7 | 3.3 |
| idle | size | 2.2 | 1.4 | 0.8 | 2.9 | 2.1 | 0.8 | 0.8 |
| idle | combined | 0.9 | 0.0 | 0.9 | 3.8 | 1.9 | 1.9 | 1.4 |
| low | size | 3.0 | 1.7 | 1.3 | 2.6 | 2.0 | 0.6 | 0.9 |
| low | combined | 0.9 | 4.0 | -3.1 | 2.7 | 1.7 | 1.0 | -1.1 |
| typical | size | 2.7 | 1.3 | 1.4 | 2.5 | 1.1 | 1.4 | 1.4 |
| typical | combined | 7.0 | 4.0 | 3.1 | 5.4 | 6.7 | -1.3 | 0.9 |
| high | size | 2.4 | 1.5 | 1.0 | 2.5 | 2.0 | 0.5 | 0.7 |
| high | combined | 30.2 | 8.6 | 21.6 | 4.0 | 3.4 | 0.6 | 11.1 |

The only difference of more than 5 in 100 is `high`, `combined`, in the
first half (21.6). In the second half the same difference is 0.6. So the
average (11.1) is the first half's, and the first half's is mostly one
host, `outside`, whose own difference from the other two enters each half
with opposite signs. The record does not read it as the pace's effect: the
two halves disagree, and `combined` moves by up to 5 in 100 between the
two refill readings (below). **Withdrawn 2027-01-01, at Rick's second
ruling of 2026-12-31:** the explanation that the 21.6 is mostly the
`outside` host. A fixed host effect would show about as large, with the
other sign, in the second half, which reads 0.6; and the floor device,
also paced in the first half, read 17.7. What the bursts under that
catch are is read below ("The high step, first half").

**The floor device, on its own line.** `paced` in the first half, with 7
Tor sessions out, 7 in and 21 peers; `unpaced` in the second, with 4, 4
and 15. Its difference carries the change in peers as well as the build.

| step | score | paced (first half) | unpaced (second half) | paced less unpaced |
|---|---|---:|---:|---:|
| start | size | 1.1 | 0.5 | 0.6 |
| start | combined | 0.0 | 0.0 | 0.0 |
| idle | size | 1.1 | 1.4 | -0.3 |
| idle | combined | 1.0 | 1.0 | 0.0 |
| low | size | 2.8 | 1.2 | 1.6 |
| low | combined | 6.0 | 1.9 | 4.2 |
| typical | size | 3.7 | 1.2 | 2.5 |
| typical | combined | 4.5 | 0.0 | 4.5 |
| high | size | 4.1 | 1.2 | 2.9 |
| high | combined | 17.7 | 1.9 | 15.8 |

**At one false alarm a day** (barely resolved: three cycles of 2 hours a
step give a rate of one a day from the tail of their pooled scores, so
each figure here rests on one or two bursts). The catch when any burst
holding a send passes, an upper limit:

| step | score | first half: paced | unpaced | paced less unpaced | second half: paced | unpaced | paced less unpaced | average |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| start | size | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| start | combined | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| idle | size | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| idle | combined | 0.0 | 0.0 | 0.0 | 1.9 | 1.9 | 0.0 | 0.0 |
| low | size | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| low | combined | 0.0 | 0.9 | -0.9 | 0.9 | 0.0 | 0.9 | -0.0 |
| typical | size | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| typical | combined | 0.9 | 1.3 | -0.5 | 0.9 | 0.8 | 0.1 | -0.2 |
| high | size | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| high | combined | 0.9 | 0.5 | 0.4 | 0.4 | 0.0 | 0.4 | 0.4 |

**What (2).** The Mann-Whitney AUC of own and relayed bursts against
`block` bursts and against `sync` bursts, by size and by spacing; 0.5 is
no separation, and a value below 0.5 separates as well as its distance
from 0.5 says. A dash is a cell with too few bursts.

| step | against | score | first half: paced | unpaced | second half: paced | unpaced | floor: paced | floor: unpaced |
|---|---|---|---:|---:|---:|---:|---:|---:|
| start | block | size | 0.64 | – | – | 0.79 | 0.12 | – |
| start | block | spacing | 0.43 | – | – | 0.36 | 0.92 | – |
| start | sync | size | – | – | 0.78 | 0.84 | – | 0.90 |
| start | sync | spacing | – | – | 0.43 | 0.51 | – | 0.38 |
| idle | block | size | 0.42 | 0.31 | 0.67 | 0.74 | 0.44 | 0.73 |
| idle | block | spacing | 0.42 | 0.31 | 0.50 | 0.29 | 0.42 | 0.43 |
| idle | sync | size | 0.70 | 0.81 | 0.74 | 0.81 | 0.66 | 0.80 |
| idle | sync | spacing | 0.61 | 0.60 | 0.70 | 0.71 | 0.76 | 0.68 |
| low | block | size | 0.45 | 0.62 | 0.67 | 0.79 | 0.60 | 0.69 |
| low | block | spacing | 0.14 | 0.46 | 0.51 | 0.39 | 0.54 | 0.41 |
| low | sync | size | 0.70 | 0.79 | 0.71 | 0.86 | 0.75 | 0.78 |
| low | sync | spacing | 0.66 | 0.78 | 0.75 | 0.69 | 0.71 | 0.67 |
| typical | block | size | 0.40 | 0.62 | 0.66 | 0.81 | 0.46 | 0.76 |
| typical | block | spacing | 0.44 | 0.54 | 0.43 | 0.39 | 0.35 | 0.51 |
| typical | sync | size | 0.63 | 0.83 | 0.72 | 0.85 | 0.63 | 0.83 |
| typical | sync | spacing | 0.69 | 0.71 | 0.64 | 0.77 | 0.66 | 0.66 |
| high | block | size | 0.42 | 0.81 | 0.65 | 0.80 | 0.43 | 0.78 |
| high | block | spacing | 0.33 | 0.26 | 0.46 | 0.35 | 0.62 | 0.33 |
| high | sync | size | 0.63 | 0.82 | 0.73 | 0.87 | 0.65 | 0.81 |
| high | sync | spacing | 0.54 | 0.67 | 0.62 | 0.68 | 0.65 | 0.73 |

By size, in every load step and in both halves, `paced` is closer to 0.5
than `unpaced`: against `block` 0.05 to 0.17 from it paced, 0.12 to 0.31
unpaced; against `sync` 0.13 to 0.24 paced, 0.29 to 0.37 unpaced. The
floor device reads the same way. So with the pace a transaction's burst
is harder to tell from a block's or sync's by its size. By spacing the
builds do not differ the same way in both halves.

**Added 2027-01-01, at Rick's ruling of 2026-12-31 (item 2): the bursts
under each figure, and each host's distance from 0.5.** `halves.py` at
`shekyl-dev` `17f6634b` adds `auc_distance`: the mean over a build's
hosts of each host's distance from 0.5, so that an AUC above 0.5 and one
below do not cancel in the mean (the `halves/` tables are replaced by
that run; every earlier row is unchanged). By size, per host: own and
relayed bursts / `block` or `sync` bursts, and the AUC; then each build's
mean AUC and mean distance from 0.5.

| half | step | against | outside: bursts, AUC | inside-1: bursts, AUC | inside-2: bursts, AUC | paced: mean AUC, distance | unpaced: mean AUC, distance |
|---|---|---|---|---|---|---|---|
| 1 | idle | block | 227 / 4, 0.42 | 297 / 4, 0.35 | 315 / 7, 0.27 | 0.42, 0.08 | 0.31, 0.19 |
| 1 | idle | sync | 227 / 17, 0.70 | 297 / 14, 0.81 | 315 / 13, 0.81 | 0.70, 0.20 | 0.81, 0.31 |
| 1 | low | block | 304 / 5, 0.45 | 390 / 2, 0.79 | 426 / 3, 0.46 | 0.45, 0.05 | 0.62, 0.17 |
| 1 | low | sync | 304 / 18, 0.70 | 390 / 15, 0.80 | 426 / 11, 0.78 | 0.70, 0.20 | 0.79, 0.29 |
| 1 | typical | block | 315 / 8, 0.40 | 496 / 4, 0.62 | 510 / 5, 0.61 | 0.40, 0.10 | 0.62, 0.12 |
| 1 | typical | sync | 315 / 23, 0.63 | 496 / 19, 0.82 | 510 / 14, 0.85 | 0.63, 0.13 | 0.83, 0.33 |
| 1 | high | block | 433 / 9, 0.42 | 620 / 1, 0.82 | 704 / 2, 0.81 | 0.42, 0.08 | 0.81, 0.31 |
| 1 | high | sync | 433 / 20, 0.63 | 620 / 13, 0.83 | 704 / 8, 0.82 | 0.63, 0.13 | 0.82, 0.32 |
| 2 | idle | block | 439 / 27, 0.74 | 374 / 25, 0.70 | 407 / 12, 0.63 | 0.67, 0.17 | 0.74, 0.24 |
| 2 | idle | sync | 439 / 68, 0.81 | 374 / 29, 0.76 | 407 / 19, 0.71 | 0.74, 0.24 | 0.81, 0.31 |
| 2 | low | block | 685 / 12, 0.79 | 483 / 17, 0.69 | 625 / 24, 0.64 | 0.67, 0.17 | 0.79, 0.29 |
| 2 | low | sync | 685 / 41, 0.86 | 483 / 26, 0.73 | 625 / 30, 0.70 | 0.71, 0.21 | 0.86, 0.36 |
| 2 | typical | block | 1011 / 26, 0.81 | 648 / 19, 0.67 | 858 / 29, 0.64 | 0.66, 0.16 | 0.81, 0.31 |
| 2 | typical | sync | 1011 / 59, 0.85 | 648 / 20, 0.73 | 858 / 25, 0.72 | 0.72, 0.22 | 0.85, 0.35 |
| 2 | high | block | 1329 / 30, 0.80 | 864 / 20, 0.67 | 1143 / 22, 0.62 | 0.65, 0.15 | 0.80, 0.30 |
| 2 | high | sync | 1329 / 42, 0.87 | 864 / 17, 0.75 | 1143 / 28, 0.70 | 0.73, 0.23 | 0.87, 0.37 |

The floor device, by size:

| step | against | paced (first half): bursts, AUC | unpaced (second half): bursts, AUC |
|---|---|---|---|
| idle | block | 230 / 18, 0.44 | 513 / 40, 0.73 |
| idle | sync | 230 / 12, 0.66 | 513 / 25, 0.80 |
| low | block | 258 / 3, 0.60 | 850 / 19, 0.69 |
| low | sync | 258 / 7, 0.75 | 850 / 24, 0.78 |
| typical | block | 284 / 10, 0.46 | 1172 / 25, 0.76 |
| typical | sync | 284 / 15, 0.63 | 1172 / 31, 0.83 |
| high | block | 362 / 4, 0.43 | 1748 / 36, 0.78 |
| high | sync | 362 / 8, 0.65 | 1748 / 16, 0.81 |

- **The sync comparison is the firm one; the block comparison is
  thin.** On the three hosts, against `sync` every cell rests on 8 to 68
  bursts. Against `block`, the first half rests on 1 to 9 a host
  (`inside-1` unpaced `high` on 1, `inside-2` unpaced `high` on 2,
  `inside-1` unpaced `low` on 2), the second half on 12 to 30. On the
  floor device, against `sync` 7 to 31; against `block` 3 to 18 paced,
  19 to 40 unpaced.
- **The mean of hosts can cancel.** First half, `low`, `block`, unpaced:
  0.79 and 0.46 give a mean of 0.62, but a mean distance of 0.17.
- **Corrected 2027-01-01:** the ranges in the paragraph above were read
  from the means of hosts' AUCs. Read as the mean of each host's
  distance, they are the same to two places (against `block` 0.05 to
  0.17 paced, 0.12 to 0.31 unpaced; against `sync` 0.13 to 0.24 paced,
  0.29 to 0.37 unpaced), and `paced` is still the closer to 0.5 in every
  step and both halves. The `block` half of that reading rests on the
  thin counts above.

**What gives it away (3).** The five scores side by side are in each
host's `whose.tsv`; the table above gives the best. Before a burst, the
share with no received byte on its own link in the 1, 5 and 30 s before,
and with no received burst that can hold a transaction on any outside
link, is in each host's `quiet.tsv`. Own bursts are few in it (most own
sends are in `mixed` bursts only), and in the mean over hosts and load
steps own and other bursts differ little: on the same link, 1 s quiet
0.81 of own bursts against 0.55 of other bursts paced, 0.83 against 0.53
unpaced; 5 s quiet 0.26 against 0.20 and 0.25 against 0.19; 30 s almost none
for either. `order` and `order_any`, which read these, catch at most 1.9
in 100.

**What the pace costs (4).** A sent `block_relay` message that is not a
reply, first cell to last, per host: messages of more than one cell (a
one-cell message takes no time on this measure).

| host | build | step | messages | median ms | 90th ms | max ms |
|---|---|---|---:|---:|---:|---:|
| outside | paced | high | 3210 | 62.9 | 63.9 | 201.3 |
| outside | paced | idle | 3759 | 63.0 | 63.8 | 180.1 |
| outside | unpaced | high | 2569 | 0.1 | 0.1 | 3.1 |
| outside | unpaced | idle | 2223 | 0.0 | 0.1 | 5.4 |
| floor | paced | high | 3217 | 63.6 | 68.8 | 201.4 |
| floor | paced | idle | 3838 | 63.9 | 67.9 | 181.8 |
| floor | unpaced | high | 2575 | 0.2 | 0.5 | 11.2 |
| floor | unpaced | idle | 2227 | 0.2 | 0.3 | 15.3 |
| inside-1 | paced | high | 2573 | 62.8 | 63.5 | 180.0 |
| inside-1 | paced | idle | 2235 | 62.8 | 63.2 | 165.7 |
| inside-1 | unpaced | high | 3217 | 0.1 | 0.2 | 4.1 |
| inside-1 | unpaced | idle | 3832 | 0.1 | 0.2 | 7.7 |
| inside-2 | paced | high | 2575 | 62.8 | 63.5 | 201.5 |
| inside-2 | paced | idle | 2231 | 62.8 | 63.2 | 117.3 |
| inside-2 | unpaced | high | 3219 | 0.1 | 0.2 | 4.0 |
| inside-2 | unpaced | idle | 3833 | 0.1 | 0.2 | 11.9 |

The paced median, 62.8 to 63.9 ms, is one cell's turn at 16 KiB/s: the
announcement is two cells. The longest is about 200 ms. `low` and
`typical` read the same (`block_cost.tsv`). With blocks about 1.7 minutes
apart in this run, that is well under the 2 % goal for the announcement
at each hop. **Corrected 2027-01-01, at Rick's second ruling of
2026-12-31:** the goal is about 2 % of the 120 s block time across the
network for a full block's announcement (`COVER_BY_SHAPE.md`, "Block
propagation time, and what the pace is for"), 2.4 s in all and not a
figure for each hop. The messages read here were two cells, not a full
block's announcement. `COVER_BY_SHAPE.md` gives 485 ms a hop for a full
one (9,834 B) on an idle link, from the session harness, so five hops use
the whole 2.4 s. The replies, read from the capture, are below ("The
pace's time on the replies"). **A
limit:** the figure leaves out replies, and the reply to a request for a
block's missing transactions, 16 to 73 KB on these hosts, is a
`block_relay` reply. The pace's time on those is not in this figure, and
it is what a peer that lacks the transactions waits for.

**Coverage, the guard rule and the refills (5).**

| host | attributed share | tor_other share of Tor's outside bytes | highest hour | refills in received bursts ≥ 13,198 B (Tor / clearnet) | stemmed | failed before submit | left out (Tor loss) |
|---|---:|---:|---|---|---:|---:|---:|
| outside | 99.994 % | 0.048 % | hour 24: 2.9 % | 1410 of 15645 / 598 of 19581 | 936 | 20 | 2 |
| floor | 99.996 % | 0.048 % | hour 24: 2.9 % | 1321 of 17011 / 503 of 18947 | 883 | 47 | 1 |
| inside-1 | 99.995 % | 0.051 % | hour 24: 3.1 % | 1357 of 16115 / 466 of 19096 | 900 | 38 | 4 |
| inside-2 | 99.996 % | 0.025 % | hour 24: 3.2 % | 1469 of 16857 / 464 of 18653 | 906 | 39 | 1 |

- **Coverage.** Over 99.99 % of the daemon's packet bytes are attributed
  to a logged connection on every host.
- **`tor_other`** (ruled 2026-12-30). Its share of Tor's outside bytes is
  0.025 % to 0.051 % a host, under 1 %. By the hour it is above 1 % only
  in the hours of Tor's starts, 2.4 % to 3.2 % (the go and the swap;
  `inside-2` only the swap): about 1 MB each time, against about 2 MB in
  all on three hosts and 1 MB on `inside-2`. Read 2026-12-30 for the
  go: the socket Tor opens at its start to a relay outside the guard
  sets, before the first guard read.
- **Refills** (ruled 2026-12-30). Of the received bursts that can hold a
  transaction, 1,321 to 1,469 a host on Tor (8 % to 9 %) and 464 to 598
  on clearnet (2 % to 3 %) are pool refills.

**The two further readings.**

- **Without refills** (`watcher.py --without-refills`). In the three-host
  figures at one false alarm an hour, only `combined` moves by half a
  send in 100 or more, in both directions and by up to about 5.5 in 100. The largest changes in the three-host averages: `start` 3.3
  to 8.6, `typical` 0.9 to -2.8, `idle` 1.4 to 2.3, `low` -1.1 to 0.2;
  `high` 11.1 to 10.2. `size`, `spacing`, `order` and `order_any` do not
  move by half a send in 100.
- **Without the Tor loss's sends** (`--leave-out-due`, each host's
  window as ruled). 2, 1, 4 and 1 sends are left out. One figure moves
  by half a send in 100 or more: the second half's paced `idle`
  `combined` catch, 3.8 to 2.9 in 100.

**Added 2027-01-01, at Rick's ruling of 2026-12-31 (item 4):
`LINK_FLOOR_RATE`'s reading.** Taken after the results above were read,
from the first half on `inside-1` and `inside-2`: both ran `unpaced`, and
each held Tor sessions to the other. Each host wrote a table of its Tor
cells in that half from its own tap and socket lines (time, direction, a
local session index, bytes, and for an opening its id, declared length
and class; no address). `inside-2`'s table went directly to `inside-1`
and nowhere else; the reading ran there, and both tables were deleted on
both hosts after it (01:47Z). They were written once more to count the
socket reads below, with the same rates, and deleted again at 02:04Z.
Only the rates below are committed (`link_floor_rate.tsv`).

- **Sessions.** A session is matched across the two hosts by its sent
  openings against the other end's received openings (same id, declared
  length and class, received within 60 s), with at least 50 matched and
  80 % of the sender's openings. Six sessions matched each way; on every
  one, 90 % to 100 % of the sender's openings were received on the same
  session.
- **Backlog.** On the receiver's clock, the bytes in flight before each
  received cell are the sender's bytes written by (t − d) less the
  receiver's bytes read before t, with d the least delay of the
  session's matched openings. A backlog run is consecutive received cells
  with at least 4,096 bytes in flight before each; a run of 32 cells or
  more gives one rate, its bytes after the first cell over its span.
- **Socket reads.** Cells of one socket read carry nearly the same time,
  so a run's reads are counted as its received cells more than 0.2 ms
  after the one before. A run spans 13 to 18 reads at a session's median
  (10 on the one-run session), at least 3; 62 of 894 runs one way and 53
  of 885 the other span fewer than 8. No run of any size is below
  8 KiB/s, so the short ones do not carry the finding.

| direction | sessions | backlog runs | cells in runs | seconds in runs | lowest run | lowest session's 1st percentile | sessions' medians | runs below 8 KiB/s | runs under 8 reads |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `inside-1` to `inside-2` | 6 (5 with runs) | 894 | 73,660 | 296.0 | 36,526 B/s | 84,047 B/s | 98,249 to 281,267 B/s | 0 | 62 |
| `inside-2` to `inside-1` | 6 (4 with runs) | 885 | 71,862 | 421.0 | 14,191 B/s | 28,080 B/s | 171,503 to 228,677 B/s | 0 | 53 |

No backlog run in either direction fell below 8 KiB/s (8,192 B/s); the
lowest was 14,191 B/s, on the session that carried the most. The
sessions without a run are the short ones of the first 1.6 hours: the
one of the first half-hour each way, and one of 0.5 to 1.6 hours from
`inside-2`.
On two sessions each way the least delay (2 to 7 ms) is well under the
next-least (86 to 166 ms at the 1st percentile); taken at the 1st
percentile instead, no lowest rate changes and no run falls below
8 KiB/s. So the reading **confirms 8 KiB/s as a safe floor** for these
links. It does not show the slowest honest link: these were two healthy
hosts' sessions over the managed Tor, for one day, and the backlog runs
are short, about 82 cells and 0.33 s each one way and 0.48 s the other,
about 5 and 7 minutes in all. The slowest honest
link stays with `BA-T52`, which measures an honest Tor peer with N
messages open on the floor device.

**Computed 2027-01-01, not measured, at Rick's ruling of 2026-12-31
(item 3): the pace's cost on a reply.** From `pace.rs` at the run's
commit, a message alone on an idle link: the rate starts at 16 KiB/s and
doubles each second the backlog lasts, so B bytes take about
log2(1 + B × ln 2 ÷ 16,384) seconds; in 1,024-byte cells, a 16 KB reply
about 0.7 s, 34 KB 1.3 s, 73 KB 2.0 s and 189 KB 3.2 s. The replies to a
request for a block's missing transactions on these hosts were 16 to
73 KB, so the pace added about 0.7 to 2.0 s to what a peer that lacked
the transactions waited, on an idle link. No new reading was taken for
this.

**Added 2027-01-01, at Rick's second ruling of 2026-12-31: Part 1.**
Rick has not accepted this record. The
raw captures, node logs, send logs, guard reads and redaction keys stay
on every host, the floor device included. The pace and the stem carrier
are open again until clearnet is read (Part 2, registered below): the
ruling to remove them rested on Tor alone, while `CBS-R3` makes the
mechanism universal and `CBS-E5` asks for the test per connector. Each
reading below is **not registered**: it was asked for after the results
were read. `watcher.py` at `shekyl-dev` `a0dacfae` ran the registered
reading again on each host, 2027-01-01, 05:29Z to 05:39Z (the floor
device checked idle and unclaimed first); every table it wrote before is
byte for byte the same, and it adds three, in each host's `ruling2/`:
`cycles.tsv` (each held cycle's sends, catches and, per group of burst,
how many pass), `combined_terms.tsv` (which term of `combined` carries
the bursts that pass) and `reply_cost.tsv` (the replies' time, item 4).
`halves.py --cycles` at `shekyl-dev` `ef2a4c12` gives the three-host
figures with their cycle ranges (`halves/halves_cycles.tsv`). The
fixture tests and their red edits, each run red:
`test_each_held_cycle_counts_its_catch_and_its_groups` (red edit: a
`mixed` burst with an own send counted in no group),
`test_combined_is_split_into_the_term_that_carries_it` (the terms
returned reversed), `test_the_terms_sum_to_combined` (the negatives'
share dropped from a term), `test_replies_of_block_relay_are_timed_by_size`
(the non-replies picked) and `test_a_cycle_range_is_of_the_mean_of_hosts`
(the range over every host's cycles).

**Item 1: the cycle ranges of the catch on any burst.** Every
`caught_any_burst_per_100` with its lowest and highest held cycle, at
one false alarm an hour, for `size` and `combined` (the other scores
and the one-a-day rate are in `cycles.tsv`). `start` is one span and
has no range. 46 % to 91 % of own sends are only in `mixed` bursts, so
the own-alone figure in the first table does not speak for them; these
are upper limits (the recount above).

| host | half | build | step | own sends | size: caught, any burst (cycles) | combined: caught, any burst (cycles) |
|---|---|---|---|---:|---:|---:|
| outside | 1 | paced | start | 9 | 4.2 | 0.0 |
| outside | 1 | paced | idle | 110 | 2.2 (1.9–2.5) | 0.9 (0.0–2.5) |
| outside | 1 | paced | low | 114 | 3.0 (2.9–3.2) | 0.9 (0.0–2.6) |
| outside | 1 | paced | typical | 114 | 2.7 (1.5–3.7) | 7.0 (2.6–10.8) |
| outside | 1 | paced | high | 116 | 2.4 (0.0–4.0) | 30.2 (17.5–40.5) |
| outside | 2 | unpaced | start | 9 | 1.3 | 0.0 |
| outside | 2 | unpaced | idle | 107 | 2.1 (1.3–3.0) | 1.9 (0.0–5.0) |
| outside | 2 | unpaced | low | 121 | 2.0 (1.6–2.5) | 1.7 (0.0–2.6) |
| outside | 2 | unpaced | typical | 119 | 1.1 (0.8–1.3) | 6.7 (5.3–7.5) |
| outside | 2 | unpaced | high | 117 | 2.0 (1.9–2.3) | 3.4 (0.0–7.9) |
| floor | 1 | paced | start | 9 | 1.1 | 0.0 |
| floor | 1 | paced | idle | 103 | 1.1 (0.0–2.3) | 1.0 (0.0–2.6) |
| floor | 1 | paced | low | 116 | 2.8 (2.5–3.1) | 6.0 (0.0–15.4) |
| floor | 1 | paced | typical | 110 | 3.7 (3.2–4.8) | 4.5 (2.9–5.6) |
| floor | 1 | paced | high | 113 | 4.1 (2.1–5.3) | 17.7 (8.1–29.7) |
| floor | 2 | unpaced | start | 6 | 0.5 | 0.0 |
| floor | 2 | unpaced | idle | 103 | 1.4 (1.0–2.0) | 1.0 (0.0–2.5) |
| floor | 2 | unpaced | low | 107 | 1.2 (0.9–1.3) | 1.9 (0.0–5.7) |
| floor | 2 | unpaced | typical | 110 | 1.2 (1.0–1.5) | 0.0 (0.0–0.0) |
| floor | 2 | unpaced | high | 106 | 1.2 (0.9–1.6) | 1.9 (0.0–5.1) |
| inside-1 | 1 | unpaced | start | 10 | 1.8 | 0.0 |
| inside-1 | 1 | unpaced | idle | 107 | 1.1 (0.0–1.4) | 0.0 (0.0–0.0) |
| inside-1 | 1 | unpaced | low | 111 | 1.7 (1.2–2.0) | 4.5 (0.0–7.9) |
| inside-1 | 1 | unpaced | typical | 112 | 1.3 (0.9–1.5) | 6.2 (2.5–13.5) |
| inside-1 | 1 | unpaced | high | 110 | 1.5 (0.5–2.2) | 3.6 (0.0–7.9) |
| inside-1 | 2 | paced | start | 6 | 3.8 | 0.0 |
| inside-1 | 2 | paced | idle | 101 | 2.9 (2.7–3.3) | 2.0 (0.0–4.0) |
| inside-1 | 2 | paced | low | 117 | 3.0 (2.8–3.1) | 0.9 (0.0–2.5) |
| inside-1 | 2 | paced | typical | 111 | 2.7 (2.5–2.8) | 8.1 (2.6–12.8) |
| inside-1 | 2 | paced | high | 115 | 2.8 (2.7–3.0) | 3.5 (2.6–5.3) |
| inside-2 | 1 | unpaced | start | 10 | 3.2 | 20.0 |
| inside-2 | 1 | unpaced | idle | 104 | 1.7 (1.5–1.9) | 0.0 (0.0–0.0) |
| inside-2 | 1 | unpaced | low | 113 | 1.8 (1.2–2.4) | 3.5 (0.0–5.4) |
| inside-2 | 1 | unpaced | typical | 119 | 1.3 (1.1–1.4) | 1.7 (0.0–4.8) |
| inside-2 | 1 | unpaced | high | 111 | 1.4 (0.3–1.9) | 13.5 (10.5–18.9) |
| inside-2 | 2 | paced | start | 9 | 3.0 | 33.3 |
| inside-2 | 2 | paced | idle | 107 | 2.9 (2.7–3.1) | 5.6 (0.0–12.5) |
| inside-2 | 2 | paced | low | 111 | 2.3 (2.1–2.4) | 4.5 (0.0–11.4) |
| inside-2 | 2 | paced | typical | 110 | 2.3 (2.1–2.4) | 2.7 (0.0–5.3) |
| inside-2 | 2 | paced | high | 112 | 2.2 (2.1–2.5) | 4.5 (0.0–10.5) |

The three hosts, paced against unpaced inside each half, with each
figure's cycle range (for each cycle, the mean of the hosts' catch in
that cycle) and the share of `mixed` bursts with no own send that pass
the same threshold (each host's pooled share, then the mean of hosts):

| step | score | half | paced: caught, any burst (cycles) | innocent mixed passing | unpaced: caught, any burst (cycles) | innocent mixed passing |
|---|---|---|---:|---:|---:|---:|
| start | size | 1 | 4.2 | 0.47 % | 2.5 | 0.37 % |
| start | size | 2 | 3.4 | 0.81 % | 1.3 | 0.56 % |
| start | combined | 1 | 0.0 | 0.00 % | 10.0 | 0.40 % |
| start | combined | 2 | 16.7 | 0.00 % | 0.0 | 2.63 % |
| idle | size | 1 | 2.2 (1.9–2.5) | 0.44 % | 1.4 (0.0–1.6) | 0.28 % |
| idle | size | 2 | 2.9 (2.7–3.1) | 0.66 % | 2.1 (1.3–3.0) | 0.31 % |
| idle | combined | 1 | 0.9 (0.0–2.5) | 3.55 % | 0.0 (0.0–0.0) | 2.21 % |
| idle | combined | 2 | 3.8 (1.2–7.6) | 1.20 % | 1.9 (0.0–5.0) | 0.81 % |
| low | size | 1 | 3.0 (2.9–3.2) | 0.53 % | 1.7 (1.5–2.1) | 0.30 % |
| low | size | 2 | 2.6 (2.6–2.7) | 0.62 % | 2.0 (1.6–2.5) | 0.35 % |
| low | combined | 1 | 0.9 (0.0–2.6) | 3.29 % | 4.0 (0.0–6.5) | 2.57 % |
| low | combined | 2 | 2.7 (1.2–5.7) | 2.47 % | 1.7 (0.0–2.6) | 1.06 % |
| typical | size | 1 | 2.7 (1.5–3.7) | 0.28 % | 1.3 (1.1–1.4) | 0.17 % |
| typical | size | 2 | 2.5 (2.4–2.6) | 0.42 % | 1.1 (0.8–1.3) | 0.24 % |
| typical | combined | 1 | 7.0 (2.6–10.8) | 8.40 % | 4.0 (1.2–6.8) | 5.16 % |
| typical | combined | 2 | 5.4 (2.7–9.0) | 3.93 % | 6.7 (5.3–7.5) | 0.83 % |
| high | size | 1 | 2.4 (0.0–4.0) | 0.58 % | 1.5 (0.4–2.1) | 0.11 % |
| high | size | 2 | 2.5 (2.4–2.7) | 0.29 % | 2.0 (1.9–2.3) | 0.10 % |
| high | combined | 1 | 30.2 (17.5–40.5) | 13.74 % | 8.6 (5.6–10.8) | 3.60 % |
| high | combined | 2 | 4.0 (2.6–6.5) | 1.60 % | 3.4 (0.0–7.9) | 0.30 % |

**Item 2: the high step, first half.** The explanation that the +21.6 is
mostly the `outside` host is withdrawn (above). Each cycle's catch on
any burst for `combined`, beside the share of `mixed` bursts with no
own send that pass, and of those with one:

| host | build | cycle | own sends | caught, any burst | in 100 | mixed with no own send: passing / bursts | share | mixed with an own send: passing / bursts | share |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| outside | paced | 1 | 40 | 7.0 | 17.5 | 67.0 / 855 | 7.8 % | 9.0 / 68 | 13.2 % |
| outside | paced | 2 | 39 | 13.0 | 33.3 | 168.0 / 1005 | 16.7 % | 16.0 / 72 | 22.2 % |
| outside | paced | 3 | 37 | 15.0 | 40.5 | 148.0 / 928 | 15.9 % | 18.0 / 58 | 31.0 % |
| outside | paced | all | 116 | | **30.2** | 383.0 / 2788 | **13.7 %** | 43.0 / 198 | **21.7 %** |
| floor | paced | 1 | 37 | 3.0 | 8.1 | 34.0 / 785 | 4.3 % | 3.0 / 64 | 4.7 % |
| floor | paced | 2 | 39 | 6.0 | 15.4 | 44.0 / 851 | 5.2 % | 7.0 / 71 | 9.9 % |
| floor | paced | 3 | 37 | 11.0 | 29.7 | 122.0 / 909 | 13.4 % | 14.0 / 62 | 22.6 % |
| floor | paced | all | 113 | | **17.7** | 200.0 / 2545 | **7.9 %** | 24.0 / 197 | **12.2 %** |
| inside-1 | unpaced | 1 | 38 | 3.0 | 7.9 | 8.0 / 754 | 1.1 % | 3.0 / 50 | 6.0 % |
| inside-1 | unpaced | 2 | 36 | 0.0 | 0.0 | 10.0 / 1035 | 1.0 % | 0.0 / 46 | 0.0 % |
| inside-1 | unpaced | 3 | 36 | 1.0 | 2.8 | 13.0 / 1091 | 1.2 % | 1.0 / 60 | 1.7 % |
| inside-1 | unpaced | all | 110 | | **3.6** | 31.0 / 2880 | **1.1 %** | 4.0 / 156 | **2.6 %** |
| inside-2 | unpaced | 1 | 38 | 4.0 | 10.5 | 11.0 / 834 | 1.3 % | 2.0 / 55 | 3.6 % |
| inside-2 | unpaced | 2 | 36 | 4.0 | 11.1 | 117.0 / 1046 | 11.2 % | 5.0 / 46 | 10.9 % |
| inside-2 | unpaced | 3 | 37 | 7.0 | 18.9 | 57.0 / 1140 | 5.0 % | 7.0 / 60 | 11.7 % |
| inside-2 | unpaced | all | 111 | | **13.5** | 185.0 / 3020 | **6.1 %** | 14.0 / 161 | **8.7 %** |

For the `mixed` bursts that pass `combined` in that step, which term
puts them over: the share of the passing that would not pass with that
one term made a typical innocent burst's (its median over the training
negatives), and the share whose size bin held no training burst, own or
negative:

| host | build | group | passing | size term, mean | lost without size | lost without spacing | lost without order_any | size bin no training burst held |
|---|---|---|---:|---:|---:|---:|---:|---:|
| outside | paced | mixed no own | 383 | 4.03 | 100 % | 1 % | 13 % | 93 % |
| outside | paced | mixed own | 43 | 4.10 | 100 % | 2 % | 5 % | 95 % |
| floor | paced | mixed no own | 200 | 3.93 | 100 % | 12 % | 22 % | 82 % |
| floor | paced | mixed own | 24 | 3.97 | 100 % | 25 % | 21 % | 83 % |
| inside-1 | unpaced | mixed no own | 31 | 3.15 | 100 % | 10 % | 65 % | 39 % |
| inside-1 | unpaced | mixed own | 4 | 3.79 | 100 % | 50 % | 25 % | 75 % |
| inside-2 | unpaced | mixed no own | 185 | 4.02 | 100 % | 3 % | 8 % | 94 % |
| inside-2 | unpaced | mixed own | 14 | 3.33 | 100 % | 21 % | 43 % | 57 % |

- **What puts these bursts over the threshold is their size, and most
  of them have a size the watcher never saw.** Every passing `mixed`
  burst on all four hosts would not pass with a typical size term; fewer
  depend on spacing or order_any as well (1 % to 25 % on the two paced
  hosts, up to 65 % on `inside-1`, whose passing `mixed` bursts are
  few). On `outside`, the floor device and `inside-2`, 82 % to 94 % of
  those with no own send, and 57 % to 95 % of those with one, lie in a
  size bin that held no training burst. There the size term is
  `combined`'s smoothing alone:
  an empty bin scores the log of the negatives' count against the own
  bursts' (about +4 here), because own-alone bursts are few. So a large
  `mixed` burst of a size not seen in training passes whether or not
  it holds an own send.
- **The catch moves with the innocent share, cycle by cycle.** On
  `outside` 17.5, 33.3 and 40.5 in 100 as 7.8 %, 16.7 % and 15.9 % of
  innocent `mixed` bursts pass; on `inside-2` 11.1 in its second cycle
  at 11.2 %. Over the step, about 2.2 times the innocent share on the
  three hosts Rick named (30.2 against 13.7 %, 17.7 against 7.9 %, 13.5
  against 6.1 %), and 3.3 times on `inside-1` (3.6 against 1.1 %). A
  send is in more than one `mixed` burst and is caught if any passes;
  and a `mixed` burst holding an own send passes somewhat more often
  than one holding none (21.7 % against 13.7 % on `outside`), being a
  transaction larger.
- **Unresolved: why the paced hosts had more such bursts in the first
  half.** 13.7 % and 7.9 % of innocent `mixed` bursts pass on the two
  paced hosts, 6.1 % and 1.1 % on the unpaced; in the second half, 1.2 %
  to 2.0 % paced and 0.3 % unpaced. The reading does not show whether the
  pace made more large bursts of unseen size, or the hosts' load and
  peers did. The first half had the fuller set of peers (7 Tor sessions
  out, 7 in, 21 peers, against 4, 4 and 15).

**Item 3: `size`, any burst, the three hosts.** Paced catches more than
unpaced in all four load steps and both halves, by 0.5 to 1.4 in 100. The
innocent `mixed` bursts that pass `size`'s threshold are more with the
pace too, in every step and half (1.6 to 5.3 times), so the gain comes with
as many more innocent `mixed` bursts flagged.

| step | half | paced: caught, any burst (cycles) | innocent mixed passing | unpaced: caught, any burst (cycles) | innocent mixed passing | paced less unpaced |
|---|---|---:|---:|---:|---:|---:|
| idle | 1 | 2.2 (1.9–2.5) | 0.44 % | 1.4 (0.0–1.6) | 0.28 % | 0.8 |
| idle | 2 | 2.9 (2.7–3.1) | 0.66 % | 2.1 (1.3–3.0) | 0.31 % | 0.8 |
| low | 1 | 3.0 (2.9–3.2) | 0.53 % | 1.7 (1.5–2.1) | 0.30 % | 1.3 |
| low | 2 | 2.6 (2.6–2.7) | 0.62 % | 2.0 (1.6–2.5) | 0.35 % | 0.6 |
| typical | 1 | 2.7 (1.5–3.7) | 0.28 % | 1.3 (1.1–1.4) | 0.17 % | 1.4 |
| typical | 2 | 2.5 (2.4–2.6) | 0.42 % | 1.1 (0.8–1.3) | 0.24 % | 1.4 |
| high | 1 | 2.4 (0.0–4.0) | 0.58 % | 1.5 (0.4–2.1) | 0.11 % | 1.0 |
| high | 2 | 2.5 (2.4–2.7) | 0.29 % | 2.0 (1.9–2.3) | 0.10 % | 0.5 |

**Item 4: the pace's time on the replies, read from the capture.** Every
`block_relay` reply the four measuring nodes sent, first cell to last
(`reply_cost.tsv`): the answers to a request for a block's missing
transactions. They are rare here: 8 in 48 hours on the four nodes, about
one a host a day; the peers held nearly every block's transactions.

| host | build | step | connector | declared | cells | first cell to last |
|---|---|---|---|---|---:|---:|
| outside | paced | idle | clearnet | under 16 KiB | 15 | 693 ms |
| inside-1 | paced | high | clearnet | 128 KiB or more | 136 | 2,885 ms |
| inside-2 | paced | start | clearnet | 128 KiB or more (two) | 328 | 3,933 and 3,937 ms |
| outside | unpaced | idle | tor | under 16 KiB | 16 | 0.4 ms |
| outside | unpaced | typical | clearnet | under 16 KiB | 16 | 0.6 ms |
| outside | unpaced | typical | clearnet | 32 to 64 KiB | 45 | 1.5 ms |
| floor | unpaced | high | clearnet | 128 KiB or more | 242 | 26.6 ms |

- Paced, a reply took 0.7 s at 15 cells, 2.9 s at 136 and 3.9 s at 328;
  each is within 0.1 s of the computed figure above (log2(1 + B × ln 2 ÷
  16,384) s: 0.7, 2.8 and 3.9 s). Unpaced, 0.4 to 27 ms.
- Too few to give a distribution: four paced and four unpaced replies
  (one unpaced on Tor). What a peer lacking a block's transactions waits
  for, paced, is the computed figure, and these replies confirm it.
- **Corrected 2027-01-01:** the replies are larger than this record said
  before. The cost paragraph above and the computed reading gave "16 to
  73 KB on these hosts" and so 0.7 to 2.0 s; that range was the replies
  the `outside` host received around its eight "stalled" lines (read
  2026-12-31, above), not all the replies sent. The measuring nodes' own
  replies were 15 to 328 cells, and paced they took 0.7 to 3.9 s.

**Not read by this run.** Two builds, not five: the run reads the pace
at 16 KiB/s and none; 32, 64 and 256 KiB/s, and any other `DOUBLING` or
`SEND_CELL_LEN`, were not run.

## The clearnet reading. Registered 2027-01-01, at Rick's second ruling of 2026-12-31, before any figure of it was read

**The question.** What does the pace hide on clearnet, across the board?
The ruling to remove the pace and the stem carrier rested on Tor alone;
`CBS-R3` makes the mechanism universal, `CBS-E5` asks for the test per
connector, and the release checklist says an encrypted clearnet reading
decides the carrier. This reading answers it from the captures already
held: **no new run**. Then the registration's two questions are answered
per connector (below). Keeping or removing the pace and the carrier is
Rick's ruling.

**What had been seen before this registration.**

- `reduce.py`'s clearnet tables, committed with the results on
  2027-01-01 (each host's `reduce/windows.tsv` and `reduce/test.tsv`).
  `windows.tsv` gives the bytes sent per window on the clearnet links.
  `test.tsv` applies TRC-1's rule on clearnet: the first run of sent bytes
  after each own submit that reaches the transaction's size is a "send
  window", and its share above the other windows' 99th percentile is
  given. Own sends left on Tor here, so on clearnet that run is another
  transaction's. While this registration was prepared, the first 30
  lines of `outside`'s `windows.tsv` and `test.tsv` were read: in
  `test.tsv` at 0.1 s, per link, the share was 0.03 to 0.53 in the paced
  steps and 1 in every unpaced step; over the sum of links, 0 to 0.12
  paced and 0.38 to 1 unpaced. Nothing else in those tables was read for
  this reading. The first 30 lines of `windows.tsv` give the node's
  clearnet sum per build and step at 0.1 s (its percentiles and largest
  window).
- Part 1's figures (above), Tor's, and among them `reply_cost.tsv`: 7 of
  the 8 replies the measuring nodes sent were on clearnet, paced and
  unpaced.
- Structure, read for this registration, with no figure of the pace in
  it: on `inside-1` over the 48 hours, the stem lines by the connector
  their message left on (every own stem on Tor, 964; relayed stems 1,828
  on Tor and 580 on clearnet), the node log's kinds of line (below), the
  tap's session number (one counter a node across connectors, never
  reused within a daemon run) and the clearnet record's length (a cell
  of B bytes is one Noise record of B + 34).

**First: clearnet messages on their links.** The tap names a session
by the daemon's number and logs no address; the capture names a link by
its endpoints. `shekyl-dev` `scripts/texture/clearnet_links.py` (at
`8b2db2e7`) matches the two on each host, and only its counts leave:

- a **tap session** is every clearnet tap line of one daemon run with one
  session number; a run ends at the node log's line "the daemon exits"
  (the old daemon's tap lines run up to it, past the whole second the
  `start` row gives: on `inside-1` to 00:00:06.27Z at the go);
- a **captured link** is a `clearnet` socket of the socket log, with the
  TCP payload of its packets each way;
- **one record a cell:** a cell of B bytes is B + 34 bytes on the wire
  (the encrypted length, 2 bytes and a 16-byte tag, and the body's tag);
- a link is a **candidate** when its logged life covers the session's
  first and last line within 2 s each side;
- a candidate **fits** when, each way that carried cells, its payload in
  the session's window is at least 98 % of the cells' wire bytes less one
  record and at most 110 % of them plus 8,192 bytes (the handshake,
  retransmits), and at least 95 % of the cells have a packet of the link
  near them (a sent cell one from 5 ms before to 200 ms after, a received
  cell one from 200 ms before to 5 ms after); a way that carried no cell
  fits when the link carried under one record that way;
- the session is **matched** when exactly one candidate fits,
  `ambiguous` when more than one does, and `unmatched` when none does.

The share matched is reported per host and daemon run: sessions, and
cells in matched sessions. **A host whose matched cells are under 95 %
of its clearnet cells is not read further**, and what the rest are is
reported. If no host reaches it, the reading stops there. The matcher's
test, `test_clearnet_links.py`
`test_each_session_is_put_on_its_link`, has three red edits, each run
red: the link read the other way, the daemon restart not read, and the
runs split on the `start` rows.

**Matched 2027-01-01, 06:20Z to 06:26Z, after this registration was
pushed (`1fcc552af0`), the matcher at `8b2db2e7` on each host.** Each
host's counts are in its `ruling2/clearnet_match.tsv`, by daemon run (a
run is numbered by the daemon exits before it in the node log, so the
numbers differ between hosts; the last two are the paced and unpaced
halves).

| host | sessions | matched | ambiguous | unmatched | clearnet cells | in matched sessions |
|---|---:|---:|---:|---:|---:|---:|
| `outside` | 11,654 | 11,621 | 1 | 32 | 1,591,427 | 99.96 % |
| `inside-1` | 2,944 | 2,842 | 5 | 97 | 1,616,709 | 99.99 % |
| `inside-2` | 2,954 | 2,847 | 2 | 105 | 1,626,915 | 99.98 % |
| floor | 2,960 | 2,861 | 3 | 96 | 1,636,727 | 99.99 % |

Every host is above the 95 % bar, in each half: the unmatched and
ambiguous sessions are small ones (455 cells at most on a host, and the
ambiguous hold 136 at most). So clearnet messages can be put on their
links, and the reading goes on only when Rick has seen these
definitions.

**What a watcher sees, and the labels it does not.** On a matched
clearnet link the watcher sees each packet's time, direction and payload
bytes. It does not see the tap or the node's log; those give the labels.

- **Burst:** on one link and one direction, a run of payload packets
  each less than the gap after the one before, at gaps of 0.1, 0.3, 1, 3
  and 10 s. Its **size** is its bytes, its **duration** its first packet
  to its last, its **peak rate** the most bytes in any 0.1 s inside it,
  in bytes a second.
- **Label:** the tap messages of the matched session whose cells in that
  direction overlap the burst's span widened by 0.1 s each side. The tap
  names a class and not a command, so the types are:
  - **transaction:** `tx_relay`, not a reply, declaring at least 13,198
    bytes, the lightest transaction (a notice holding one declares more).
    A `tx_relay` non-reply under that is a pool-complement request, and
    is `other`;
  - **block announcement:** `block_relay`, not a reply. A request for a
    block's missing transactions is one too, and cannot be told apart by
    the tap; those of one cell are reported apart;
  - **block data reply:** `block_relay`, a reply;
  - **sync:** `sync`, either way;
  - **pool refill:** `tx_relay`, a reply (a 2018);
  - `control` and anything else: `other`.

  A burst holding one type is that type's; more than one, `mixed`. The
  share of `mixed` bursts at each gap is given beside every figure.
- **Builds and halves** as in the Tor reading: compared inside each half,
  the three hosts' figure the mean of hosts (each host's distance from
  0.5 where an AUC is meant), the floor device on its own line; load
  steps and `start` apart; every figure with its lowest and highest
  cycle and its counts.
- **The watcher adapts.** Each test below is read at every gap (and, for
  (b) and (d), every window) named, and the watcher's best is reported
  beside the rest, per build, so the pace gets no credit for beating a
  watcher who looks at one timescale. The best is chosen on the other
  cycles of the same host, build and step and applied to the held one;
  the best read on the held cycles themselves is given beside it as an
  upper limit. **Corrected 2027-01-02 (Rick's review):** as first run,
  each `upper` row took the one setting best over all cycles pooled. That
  is a fixed-setting comparison, not an upper limit, and in (a) it fell
  below `best` in 1 to 14 of the 80 `type_catch` rows a host and 3 to 13
  `type_auc` rows (`outside`, `high`, sent, `combined`: 42.3 against
  61.7). Each `upper` is now chosen on `best`'s
  own held cycles: one setting a cycle, read on that cycle, taken for the
  highest pooled figure any such choice gives (the pooled ratio, by
  Dinkelbach's method; in (a)'s `type_auc`, each cycle's highest
  distance, averaged). It is at least `best` in every row of every host.
  It bounds the pooled figure, not each cycle's: its cycle range can
  reach lower than `best`'s. No other figure moved.
- **Thin cells.** A figure resting on fewer than 20 bursts, arrivals or
  ten-minute spans on either side is not given; the count is. Known
  before any figure: the measuring nodes sent 8 block data replies in 48
  hours (Part 1), so that type is read received-side only; and about 580
  relayed stems left on clearnet over 48 hours on `inside-1`, about two a
  ten-minute span, so (c)'s stem-link test may not reach 20 spans a step.
- **False alarms** are given beside every catch: at one an hour, set on
  the other cycles of the same host, build and step and applied to the
  held one, as in the Tor reading; passing `mixed` bursts that hold none
  of what is caught are counted beside the false alarms.

**(a) Type.** On one link, how well a watcher tells a transaction, a
block announcement, a block data reply, sync and a pool refill apart,
sent and received apart:

- for each pair of the five types, the AUC by size, by duration and by
  peak rate, as its distance from 0.5, and the best of the three;
- the catch of a transaction: of 100 transaction bursts, how many a
  learned size score (as `size` in the Tor reading, learned on the other
  cycles' transaction bursts) catches at one false alarm an hour on the
  other one-type bursts; the same with duration and peak rate binned and
  taken with size as a likelihood ratio (as `combined`).

**(b) Relay.** When a transaction arrives on one link, how often a
watcher of all the node's links picks out the same one leaving on
another:

- **the truth:** the node's line "transactions received" names the
  transaction, the session it came on and how (stem or fluff). It leaves
  as a **stem** when a "a stem was sent" line names it; that line is
  joined to its tap message (the own-send join's rule) for its session.
  It leaves as a **broadcast** in each session's first fluff batch after
  its "transactions queued for fluff" line. "a fluff batch was written"
  names the relay's own id for the peer, the batch's count and its
  transactions' bytes, and is logged when the batch is handed over: the
  tap's opening cell of a sent `tx_relay` message declaring those bytes
  plus its notice's envelope (22 to 36 bytes on `inside-1`) follows
  within 10 ms. Each peer id is put on the session whose openings it
  meets most often in its daemon run; a peer id met by its session in
  under 90 % of its batches, or with under 3 batches, and a session two
  peer ids claim, are left out and counted. Read on `inside-1` for this
  registration, structure only: 177 of 63,592 batches met no opening;
  the median and 10th-percentile peer id met its session in every batch;
  332 sessions were claimed by two peer ids (those with few batches). A
  batch is taken to hold the transactions queued since that peer's
  previous batch: on `inside-1` its count equals their number in 92.3 %
  of batches (4.8 % fewer, 3.0 % more). Broadcast figures are given over
  every arrival and again without arrivals whose batch disagrees;
- **the watcher:** sees every outside link: each clearnet link and each
  Tor guard link. For each received burst holding an arrival that left
  on another link, it picks one sent burst on another link starting
  within W of the arrival burst's end (W = 0.1, 1, 3, 10 and 30 s): the one
  whose size is nearest the arrival's, the earlier on a tie. A pick
  holding the same transaction is a **hit**. **Chance** is the share of
  that arrival's candidate bursts that hold it, averaged over arrivals.
  Given for stems and for broadcasts apart (a stem leaves at once, a
  broadcast after a random wait), and by the connector the transaction
  leaves on;
- **false alarms:** the same pick made for arrivals that did not leave
  on another link (known already, or not admitted) is a false pick,
  given an hour.

**(c) Stem links.** Whether a watcher tells a relayed stem from a
broadcast on a clearnet link, and so which link is the node's stem:

- on each clearnet link, sent bursts holding a relayed stem against those
  holding a broadcast: the AUC by size, duration, peak rate and the time
  since the nearest earlier arrival burst of a transaction's size on any
  other link; and the catch of stem bursts at one false alarm an hour on
  broadcast bursts, with each;
- **the stem link:** in each ten minutes, the watcher ranks the node's
  clearnet links by their bursts' mean score on the best of those; the
  session that carried most relayed stems in those ten minutes is the
  stem link. A hit is the top-ranked link being it; **chance** is one
  over the clearnet links open. Ten-minute spans with no relayed stem on
  clearnet are not judged.

Own stems do not leave on clearnet here (every node had Tor on), so (c)
reads relayed stems only.

**(d) Busyness.** How close a watcher's estimate of the transactions the
node relayed in ten minutes comes: the truth is the number of distinct
transactions that left the node (stem or broadcast) in the window; the
estimate is a line fitted on the other cycles from the window's sent bytes
on all outside links (and, as a second estimate, from its count of bursts
at least a transaction's size). Given: the median absolute error as a
share of the truth, and the correlation; beside it, the short peaks: the
same at one minute, and for the busiest minute of each cycle. The pace
sends the same bytes, so little difference is expected here; the record
says so if that is what it shows.

**What this cannot read.** A node with Tor off, whose own stems leave on
clearnet: every node here had Tor on, so clearnet carries only relayed
stems and broadcasts. No run is planned for it until Rick has seen this
reading. The rest of "What this cannot say" (above) holds here too; and a
clearnet link here carries one peer's view, while a watcher on a real
node's line may see several of its clearnet links at once, as (b) and (d)
assume.

**Then, per connector:** is the pace worth what it costs, and can it be
done better? If there is no cheap, clear gain, that is said in one line.

**Data.** As above: the matcher and every reducer run on the host; only
counts and reduced tables naming a link by a local index leave it.

**Amended 2027-01-01, at Rick's answers of 2027-01-01, before any figure
of (a) to (d) was read.** By then: before the registration, what it
lists under "What had been seen"; after it, only the matcher's tables
(the sessions matched, ambiguous and unmatched per host and run, and the
cells in each), pushed at `d2f4b877e6`. Nothing of (a) to (d) had been
computed. Rick's answers also accepted the broadcast
ground truth both ways (over every arrival, and again without the
arrivals whose batch count disagrees) and the thin spots as stated
(block data replies received-side only; own stems on clearnet, a node
with Tor off, not covered, and no run planned for it until Rick has seen
this reading). Five amendments:

1. **(b) Relay, the watcher's pick.** The pace changes timing and not
   bytes, so the nearest-size pick above is one of three pickers, each
   reported:
   - **size:** as registered, the sent burst whose size is nearest the
     arrival burst's, the earlier on a tie;
   - **time:** the first sent burst on another link starting within W of
     the arrival burst's end with at least a transaction's size (13,198
     bytes); on a tie of start, the one nearest in size;
   - **time and size:** a likelihood ratio of two terms, learned on the
     other cycles of the same host, build, step, gap and W from every
     candidate of every arrival there, those holding the arrival's
     transaction against those not holding it: the **delay** (the
     candidate's start less the arrival burst's end), in bins with edges
     at 0.01, 0.03, 0.1, 0.3, 1, 3 and 10 s; and the **size
     difference**, log2 of the candidate's size over the arrival's, in
     half-unit bins from −4 to +4, clipped at each end. Each term is the
     log of the bin's share among the holding candidates over its share
     among the rest, with 0.5 added to every bin's count, as the Tor
     reading's `combined`. The pick is the candidate of the highest
     score, the earlier on a tie.

   The watcher's best is taken over the three pickers as well as the
   gaps and W. For every picker: an arrival with no candidate it could
   pick within W counts as a **miss** (the hit rate is over every
   arrival) and adds 0 to chance, and the number of such arrivals is
   given; **chance** is the share of holding bursts among the candidates
   that picker chooses from (for **time**, the sent bursts within W of
   at least 13,198 bytes), averaged over every arrival; false picks are
   given per picker. A **time and size** pick that rests on a bin where
   training saw no holding candidate (in either term) is counted, and
   that picker's figure is given with and without those arrivals.
2. **(b) What "best" means.** The best gap, W and picker are chosen by
   **hits above chance** (hit rate less chance), not by hit rate: at
   long gaps bursts merge and nearly any pick holds the transaction.
   Every row gives the hit rate, chance and their difference. The choice
   is made on the other cycles and applied to the held one, as
   registered; the held cycle's own best is the upper limit beside it.
   In (c) the best score for the stem-link ranking is chosen the same
   way, by hits less chance (one over the clearnet links open).
3. **The peers' build.** The load hosts ran the default, paced build
   throughout (added to "What this cannot say" above). Where a measuring
   node received on a link from another measuring node that was unpaced
   at the time (in the first half `inside-1` and `inside-2`, in the
   second `outside` and the floor device), (b) is given for those
   arrivals apart, if there are at least 20, with the count either way.
   Such links are found on the host: a clearnet link whose peer address
   is one of the other measuring hosts', taken from the Foundation's
   host inventory (never from a capture) into a file written on the host
   and never copied off. An address a measuring host shares with any
   other host of the run (a shared NAT address, say) is left out, and
   its arrivals are counted. Only counts leave the host.
4. **(a) Type, the learned size score.** Each held burst carries
   `size_bin_unseen` as in the Tor reading: its size bin held no burst
   of either class in training. The transaction catch and the false
   alarms are given with and without the held bursts whose size bin was
   never seen, with the count left out.
5. **(c) Stem links, pooling.** Where a load step has fewer than 20
   ten-minute spans (the stem link) or 20 bursts of either side (stem
   against broadcast), the steps of the same half and the same host are
   pooled and the row is marked **pooled**. The held-out unit stays the
   cycle: the false-alarm threshold and the best setting are set on the
   pooled steps of the other cycles. Nothing is pooled across halves or
   builds. If the pooled row is still under 20, its count is
   given and no figure.

**When the reading is done,** the results under (a) to (d) are given,
then the registration's two questions are answered for Tor and for
clearnet apart (is the pace worth what it costs; can it be done better),
with what the clearnet reading says about the stem carrier. Keeping or
removing the pace and the carrier is Rick's ruling: the record
recommends, and no code changes.

**Read 2027-01-01: the results of (a) to (d).** The reading as registered
and amended above. What was added after any figure of it was read is
marked **not registered**.

**The runs.** `clearnet_read.py` ran on each measuring host, nice 10,
reading only that host's kept data. It wrote reduced tables naming a link
by a local index, and those tables are all that left the host. Each
host's tables are in `<role>/clearnet/`. The halves are in
`halves/three_hosts_clearnet.tsv` and `halves/floor_alone_clearnet.tsv`,
written by `shekyl-dev` `scripts/texture/clearnet_halves.py`.

- **15:42Z** (`shekyl-dev` `7fe2a168`) and **15:57Z**
  (`6817cf11`): stopped after the joins were read, before any figure of
  (a) to (d). Two definitions were fixed in the reducer then:
  - The first run took nearly every broadcast as disagreeing. It had
    checked the sender's own batch, which does not carry what the sender
    sent, and it had checked a peer id's first batch in its run, which
    has no earlier batch to count from. The sender's batch is now neither
    a leaving nor checked, and a first batch is unknown, not disagreeing
    (`6817cf11`).
  - The second run left long sessions unmatched (0.3 to 0.7 million cells
    a host), and 30 % of arrivals had no burst. The node log runs past
    the capture, so the tap is now read only between the capture's first
    and last packet (`d915f190`).
- **16:07Z** (`d915f190`): the figures below. The sessions in the steps
  are the matcher's own: `outside` 11,654, `inside-1` 2,944, `inside-2`
  2,954, the floor device 2,959.
  - `inside-1`'s count includes its run 0, whose 3 sessions run into the
    steps.
  - The floor device's run 0, one session of 3 cells before the
    capture, is outside them.
  - Matched cells agree with the matcher's to within 3 a host (the
    clip).
- **16:28Z** (`5901ddad`) and **16:36Z** (`bc3610e3`), on the three
  x86 hosts. Every figure of the 16:07Z run was written again byte for
  byte, with two additions:
  - each picker's own best (amendment 1 asks for all three pickers; the
    16:07Z run gave only the best over the three);
  - counts of how much of each broadcast the truth covers (**not
    registered**).

  On the floor device the 16:28Z run was stopped at 16:34Z: another
  lane had claimed the device quiet in the same minute.
- **20:08Z** (`0dc5d583`, the 16:36Z script), on the floor device once
  it was free. Every figure of its 16:07Z run was written again byte for
  byte, with the same two additions.
- **2027-01-02, 16:43Z** (`shekyl-dev` `2bfa0406`, `clearnet_read.py`
  `f368ddc7`), on all four hosts: the `upper` rows recomputed as
  corrected above; every other row of every table was written again byte
  for byte. The halves were written again from them.

The reducer's tests and their red edits, each run red, are listed in
`test_clearnet_read.py` and `test_clearnet_halves.py`.

**Joins, per host** (load steps only; the `start` rows hold no arrival).

| | `outside` | `inside-1` | `inside-2` | floor |
|---|---:|---:|---:|---:|
| sessions matched / ambiguous / unmatched | 11,621 / 1 / 32 | 2,842 / 5 / 97 | 2,847 / 2 / 105 | 2,861 / 3 / 95 |
| arrivals that left as a stem / a broadcast | 1,715 / 3,261 | 1,909 / 3,100 | 1,862 / 3,146 | 1,871 / 3,153 |
| admitted arrivals not joined to a received message | 1,350 | 1,346 | 1,372 | 1,412 |
| stems not joined to a sent message | 14 | 37 | 22 | 41 |
| arrivals on Tor / on a clearnet link / on no link | 2,915 / 2,057 / 4 | 3,294 / 1,715 / 0 | 3,355 / 1,653 / 0 | 3,377 / 1,647 / 0 |
| arrivals with no burst (gap 0.1 s) | 11 | 11 | 13 | 22 |
| batches agreeing with the queue | 94.2 % | 92.2 % | 93.2 % | 92.6 % |
| broadcasts with a disagreeing batch | 1,955 | 2,307 | 2,334 | 2,370 |
| the same, batches within 30 s of the queue only | 1,948 | 2,299 | 2,327 | 2,364 |
| first batches within 30 s of the queue on a mapped peer id | 85.2 % of 56,167 | 96.4 % of 52,980 | 96.4 % of 54,358 | 96.4 % of 54,240 |
| arrivals from an unpaced measuring node / on a shared address | 0 / 2,057 | 636 / 0 | 352 / 0 | 458 / 0 |

- **Not joined.** About a fifth of the admitted arrivals on every host
  (1,346 to 1,412) found no received `tx_relay` message within 2 s
  before to 10 ms after the line. About a quarter of the arrivals of
  known transactions found none either (14,187 to 14,776). Why has not
  been read. Both are out of (b).
- **Broadcast truth.** Per batch, 92 to 94 % agree. A broadcast has
  about 17 first batches within 30 s, so 60 to 75 % of broadcasts have at
  least one that disagrees. Bounding the check to 30 s changes that by
  under ten a host. The `_agreeing` rows therefore hold a quarter (the
  inside hosts and the floor device) to two fifths (`outside`) of the
  broadcasts.
  - The registered truth takes every peer id's first batch after the
    queue line, however late. That is why every broadcast has a left-out
    peer (**not registered**, counts only). Within 30 s, where a
    candidate can be read, 96 % of first batches on the inside hosts are
    on mapped peer ids, and 85 % on `outside`, whose peers churn most
    (11,621 sessions).
  - A sent burst on a left-out peer's link that carries the transaction
    counts as not holding it. So the broadcast rows' hits and chance are
    lower limits, and most so on `outside`.
- **`outside`'s clearnet arrivals** are all from the shared address,
  which the inside hosts and the load hosts share. So they are not split
  by the sender's build.

**(a) Type.** On a clearnet link, a transaction with a burst to itself
is told from every other type by its size in both builds. The pace hides
some of the transactions that share a burst with other traffic.

- **AUC.** In every host, build and load step, a transaction is told
  from a block announcement, a one-cell block message and sync at an AUC
  distance of 0.497 to 0.5, sent and received, at the watcher's best gap.
  That is complete separation: the sizes do not overlap, and the pace does
  not change a size. Received block data replies are 0.24 to 0.41 from
  transactions. Pool refills are thin (1 to 3 rows).
- **The other pairs**, at the best gap, over hosts, builds and steps:
  - sent: a block announcement against a one-cell block message and
    against sync, 0.49 to 0.5;
  - received: an announcement against a block data reply and against
    sync, and a data reply against sync, 0.49 to 0.5;
  - sent: a one-cell block message against sync, 0 to 0.008. Those are
    the same one cell.
  - Pool refills against any type are 0 to 0.50 in 1 to 5 rows, too thin
    to read.
- **Catch, a transaction alone in its burst.** At about one false alarm
  an hour, the learned size score catches 98 to 100 in 100 on the inside
  hosts, in both builds and halves. It drops on the two hosts paced in
  the first half, and on `outside` also unpaced:
  - `outside` caught 47 to 96 sent and 65 to 99 received by step, paced.
    Unpaced it caught 99.5 to 99.9 sent, but in `high` only 84
    received (77 by `combined`).
  - The floor device caught 90 in `high`, sent and received, and 99 to
    100 elsewhere.

  The inside hosts, paced in the second half, show no drop. So the
  first-half drop is the pace, or the first half, or the `outside` host
  (which reads low in both its halves). Both hosts held more in the
  first half: `outside` had 7,380 clearnet sessions against 4,274, and
  the floor device 21 peers against 15. This reading cannot tell which.
  Part 1's "The high step, first half" read the same half on Tor, and
  Rick withdrew the host explanation there.
- **Catch, a transaction sharing a burst (`mixed`)** (registered beside
  every catch). On the sent side, in the three-host means, a transaction
  in a `mixed` burst is caught less with the pace in every step and both
  halves: at `high`, 24.9 against 98.7 in 100 in the first half and 86.4
  against 97.8 in the second; in the other steps by 0.1 to 56.
  **Corrected 2027-01-01, at Rick's ruling of that day:** that holds for
  the three-host means only. Each host against itself:
  - at `high` the pace lowers the catch on all four hosts: `outside`
    24.9 against 97.8, `inside-1` 90.5 against 100.0, `inside-2` 82.3
    against 97.4, the floor device 72.3 against 92.4;
  - at `typical` the gain is mainly on `outside` (44.4 against 100.0);
    on the others it is 0.2 to 2.3;
  - at `low`, `inside-1`, `inside-2` and the floor device are caught
    *more* when paced (91.1 against 80.6, 91.7 against 89.5, 95.4
    against 62.9); only `outside` is caught less (85.0 against 100.0).

  On a host these bursts are 2 to 64 % of its sent transaction bursts
  a row. On the
  received side, which carries the peers' build (the load hosts paced
  throughout, two of the measuring nodes unpaced in each half), the
  sign follows the half: paced lower in the first half, higher in the
  second.
- **Unseen size bins.** Leaving out the held bursts whose size bin
  training never saw moves a catch by at most 2 in 100; those bursts
  are at most 42 a row. The false alarms move too, by up to 1.8 an hour
  in one `combined` cell (2.83 to 1.00). Both are in the tables.

The transaction catch in 100, size score, at the best gap. Cycles are
the lowest and highest host held cycle; n is the transaction bursts. The
false alarms an hour are those the held cycles gave:

Sent:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 95.8 (89.8 to 100.0) | 1,166 | 98.5 (96.2 to 100.0) | 2,842 | -2.7 | paced: 98.8 (1,557) | 1.33 | 1.68 | 1.08 |
| low | 2 | 99.8 (99.4 to 100.0) | 3,106 | 99.5 (98.4 to 100.0) | 1,489 | 0.3; mean of halves -1.2 | unpaced: 99.9 (1,412) | 1.38 | 1.25 | 1.84 |
| typical | 1 | 76.2 (56.9 to 98.6) | 862 | 100.0 (100.0 to 100.0) | 4,016 | -23.8 | paced: 99.9 (2,066) | 2.33 | 1.29 | 1.00 |
| typical | 2 | 99.8 (99.6 to 100.0) | 3,994 | 99.8 (99.5 to 100.0) | 2,120 | 0.0; mean of halves -11.9 | unpaced: 99.8 (2,034) | 1.29 | 1.24 | 1.00 |
| high | 1 | 47.4 (40.1 to 61.6) | 2,461 | 99.9 (99.8 to 100.0) | 8,858 | -52.5 | paced: 90.3 (2,885) | 0.67 | 0.96 | 1.67 |
| high | 2 | 99.2 (97.1 to 100.0) | 4,298 | 99.9 (99.7 to 100.0) | 2,829 | -0.7; mean of halves -26.6 | unpaced: 99.5 (3,051) | 1.21 | 1.01 | 1.01 |

Received:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 98.7 (97.2 to 100.0) | 1,210 | 99.0 (97.1 to 100.0) | 2,569 | -0.4 | paced: 98.8 (1,323) | 0.75 | 1.00 | 1.00 |
| low | 2 | 99.7 (98.8 to 100.0) | 2,482 | 99.3 (98.5 to 100.0) | 1,380 | 0.4; mean of halves 0.0 | unpaced: 99.4 (1,262) | 1.00 | 1.76 | 1.00 |
| typical | 1 | 76.5 (69.7 to 99.7) | 1,390 | 99.9 (99.8 to 100.0) | 3,291 | -23.5 | paced: 100.0 (1,386) | 2.09 | 1.00 | 1.26 |
| typical | 2 | 99.6 (98.8 to 100.0) | 3,646 | 99.8 (99.6 to 100.0) | 1,129 | -0.2; mean of halves -11.8 | unpaced: 99.8 (1,836) | 1.04 | 1.33 | 1.00 |
| high | 1 | 64.9 (61.4 to 72.9) | 2,038 | 98.5 (82.5 to 100.0) | 3,489 | -33.6 | paced: 90.6 (1,024) | 1.33 | 1.47 | 1.33 |
| high | 2 | 99.8 (99.4 to 100.0) | 5,125 | 83.8 (67.8 to 98.9) | 973 | 16.0; mean of halves -8.8 | unpaced: 99.9 (2,500) | 1.00 | 1.21 | 1.01 |

`combined` (size with duration and peak rate), sent, then received:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 89.9 (76.7 to 100.0) | 1,265 | 99.9 (99.6 to 100.0) | 2,842 | -10.0 | paced: 100.0 (1,557) | 1.83 | 1.92 | 1.00 |
| low | 2 | 100.0 (100.0 to 100.0) | 3,072 | 100.0 (100.0 to 100.0) | 1,489 | 0.0; mean of halves -5.0 | unpaced: 100.0 (1,412) | 1.08 | 2.83 | 2.00 |
| typical | 1 | 79.5 (67.4 to 89.6) | 1,130 | 100.0 (100.0 to 100.0) | 4,016 | -20.5 | paced: 99.9 (2,029) | 2.50 | 1.17 | 1.00 |
| typical | 2 | 99.5 (94.3 to 100.0) | 3,822 | 100.0 (100.0 to 100.0) | 2,120 | -0.5; mean of halves -10.5 | unpaced: 100.0 (2,034) | 1.42 | 2.33 | 2.00 |
| high | 1 | 61.7 (53.1 to 63.6) | 2,528 | 100.0 (99.9 to 100.0) | 8,858 | -38.3 | paced: 98.3 (2,005) | 2.83 | 1.42 | 1.33 |
| high | 2 | 99.5 (97.9 to 100.0) | 3,757 | 100.0 (100.0 to 100.0) | 2,829 | -0.5; mean of halves -19.4 | unpaced: 100.0 (3,051) | 1.17 | 2.17 | 0.50 |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 96.8 (94.0 to 100.0) | 954 | 100.0 (100.0 to 100.0) | 2,569 | -3.2 | paced: 100.0 (1,323) | 1.17 | 0.92 | 1.00 |
| low | 2 | 100.0 (100.0 to 100.0) | 2,482 | 100.0 (100.0 to 100.0) | 1,270 | 0.0; mean of halves -1.6 | unpaced: 100.0 (1,262) | 0.83 | 1.33 | 0.83 |
| typical | 1 | 69.1 (50.7 to 100.0) | 871 | 100.0 (100.0 to 100.0) | 3,291 | -30.9 | paced: 100.0 (1,003) | 1.67 | 1.08 | 1.17 |
| typical | 2 | 100.0 (100.0 to 100.0) | 3,646 | 99.6 (99.2 to 100.0) | 1,129 | 0.4; mean of halves -15.2 | unpaced: 100.0 (1,836) | 1.17 | 1.33 | 0.83 |
| high | 1 | 63.6 (51.8 to 82.8) | 2,937 | 94.0 (75.2 to 100.0) | 3,238 | -30.4 | paced: 87.0 (2,284) | 1.67 | 1.50 | 1.83 |
| high | 2 | 100.0 (100.0 to 100.0) | 3,421 | 76.7 (52.2 to 98.6) | 973 | 23.3; mean of halves -3.5 | unpaced: 100.0 (1,355) | 1.83 | 1.33 | 0.83 |

Without the held bursts whose size bin training never saw, with the false
alarms those held cycles gave: sent by size, sent by `combined`, received
by size, received by `combined`:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 97.5 (92.4 to 100.0) | 1,146 | 100.0 (100.0 to 100.0) | 2,800 | -2.5 | paced: 99.3 (1,549) | 1.33 | 1.68 | 1.08 |
| low | 2 | 100.0 (100.0 to 100.0) | 3,100 | 100.0 (100.0 to 100.0) | 1,481 | 0.0; mean of halves -1.3 | unpaced: 100.0 (1,410) | 1.37 | 1.25 | 1.84 |
| typical | 1 | 76.2 (56.9 to 98.6) | 862 | 100.0 (100.0 to 100.0) | 4,016 | -23.8 | paced: 100.0 (2,064) | 2.33 | 1.29 | 1.00 |
| typical | 2 | 100.0 (99.9 to 100.0) | 3,987 | 100.0 (100.0 to 100.0) | 2,115 | -0.0; mean of halves -11.9 | unpaced: 100.0 (2,029) | 1.29 | 1.24 | 1.00 |
| high | 1 | 47.4 (40.1 to 61.6) | 2,460 | 100.0 (99.9 to 100.0) | 8,851 | -52.6 | paced: 90.4 (2,882) | 0.67 | 0.96 | 1.67 |
| high | 2 | 99.3 (97.4 to 100.0) | 4,292 | 100.0 (100.0 to 100.0) | 2,826 | -0.7; mean of halves -26.6 | unpaced: 100.0 (3,036) | 1.21 | 1.01 | 1.01 |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 91.1 (79.6 to 100.0) | 1,239 | 100.0 (100.0 to 100.0) | 2,800 | -8.9 | paced: 100.0 (1,549) | 1.67 | 1.58 | 0.67 |
| low | 2 | 100.0 (100.0 to 100.0) | 3,066 | 100.0 (100.0 to 100.0) | 1,481 | 0.0; mean of halves -4.4 | unpaced: 100.0 (1,410) | 0.42 | 1.00 | 1.83 |
| typical | 1 | 79.5 (67.4 to 89.6) | 1,130 | 100.0 (100.0 to 100.0) | 4,016 | -20.5 | paced: 100.0 (2,027) | 2.50 | 1.08 | 0.67 |
| typical | 2 | 99.6 (94.3 to 100.0) | 3,815 | 100.0 (100.0 to 100.0) | 2,115 | -0.4; mean of halves -10.5 | unpaced: 100.0 (2,029) | 0.92 | 2.33 | 1.33 |
| high | 1 | 62.0 (53.3 to 64.0) | 2,518 | 100.0 (100.0 to 100.0) | 8,851 | -38.0 | paced: 98.4 (2,003) | 2.83 | 1.00 | 1.33 |
| high | 2 | 99.5 (98.2 to 100.0) | 3,752 | 100.0 (100.0 to 100.0) | 2,826 | -0.5; mean of halves -19.3 | unpaced: 100.0 (3,036) | 0.92 | 0.33 | 0.50 |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 98.8 (97.2 to 100.0) | 1,208 | 100.0 (100.0 to 100.0) | 2,544 | -1.2 | paced: 100.0 (1,307) | 0.75 | 1.00 | 1.00 |
| low | 2 | 100.0 (100.0 to 100.0) | 2,475 | 99.3 (98.5 to 100.0) | 1,379 | 0.7; mean of halves -0.3 | unpaced: 100.0 (1,254) | 1.00 | 1.75 | 1.00 |
| typical | 1 | 76.5 (69.7 to 100.0) | 1,389 | 100.0 (100.0 to 100.0) | 3,289 | -23.5 | paced: 100.0 (1,386) | 2.09 | 1.00 | 1.26 |
| typical | 2 | 99.9 (99.7 to 100.0) | 3,634 | 100.0 (100.0 to 100.0) | 1,127 | -0.1; mean of halves -11.8 | unpaced: 100.0 (1,832) | 1.04 | 1.33 | 1.00 |
| high | 1 | 64.9 (61.4 to 72.9) | 2,038 | 98.6 (82.8 to 100.0) | 3,485 | -33.7 | paced: 91.3 (1,016) | 1.33 | 1.47 | 1.33 |
| high | 2 | 100.0 (100.0 to 100.0) | 5,114 | 83.8 (67.8 to 98.9) | 973 | 16.2; mean of halves -8.8 | unpaced: 100.0 (2,497) | 1.00 | 1.21 | 1.01 |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | false alarms an hour, paced | false alarms an hour, unpaced | false alarms an hour, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 97.0 (94.1 to 100.0) | 948 | 100.0 (100.0 to 100.0) | 2,544 | -3.0 | paced: 100.0 (1,307) | 1.00 | 0.58 | 1.00 |
| low | 2 | 100.0 (100.0 to 100.0) | 2,475 | 100.0 (100.0 to 100.0) | 1,269 | 0.0; mean of halves -1.5 | unpaced: 100.0 (1,254) | 0.58 | 0.17 | 0.67 |
| typical | 1 | 69.1 (50.7 to 100.0) | 870 | 100.0 (100.0 to 100.0) | 3,289 | -30.9 | paced: 100.0 (1,002) | 1.67 | 0.67 | 0.67 |
| typical | 2 | 100.0 (100.0 to 100.0) | 3,634 | 99.6 (99.2 to 100.0) | 1,127 | 0.4; mean of halves -15.2 | unpaced: 100.0 (1,832) | 0.92 | 1.00 | 0.67 |
| high | 1 | 63.7 (51.8 to 82.8) | 2,935 | 94.1 (75.2 to 100.0) | 3,235 | -30.4 | paced: 87.0 (2,277) | 1.67 | 1.17 | 1.50 |
| high | 2 | 100.0 (100.0 to 100.0) | 3,412 | 76.7 (52.2 to 98.6) | 973 | 23.3; mean of halves -3.5 | unpaced: 100.0 (1,350) | 1.75 | 1.17 | 0.33 |

A transaction in a `mixed` burst, the share of such bursts caught in 100
by size at the best gap, sent then received. "n" is the transaction
bursts with a burst to themselves (every host's); the last three columns
are the `mixed` bursts holding a transaction, the mean of hosts:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | mixed bursts holding a transaction, paced | mixed bursts holding a transaction, unpaced | mixed bursts holding a transaction, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 85.0 | 1,166 | 85.1 | 2,842 | -0.1 | paced: 95.4 (1,557) | 220.00 | 188.50 | 173.00 |
| low | 2 | 91.4 | 3,106 | 100.0 | 1,489 | -8.6; mean of halves -4.3 | unpaced: 62.9 (1,412) | 97.50 | 33.00 | 253.00 |
| typical | 1 | 44.4 | 862 | 100.0 | 4,016 | -55.6 | paced: 99.3 (2,066) | 987.00 | 267.50 | 136.00 |
| typical | 2 | 98.7 | 3,994 | 100.0 | 2,120 | -1.3; mean of halves -28.5 | unpaced: 99.4 (2,034) | 493.00 | 360.00 | 532.00 |
| high | 1 | 24.9 | 2,461 | 98.7 | 8,858 | -73.8 | paced: 72.3 (2,885) | 837.00 | 323.50 | 1186.00 |
| high | 2 | 86.4 | 4,298 | 97.8 | 2,829 | -11.4; mean of halves -42.6 | unpaced: 92.4 (3,051) | 1059.00 | 691.00 | 780.00 |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) | mixed bursts holding a transaction, paced | mixed bursts holding a transaction, unpaced | mixed bursts holding a transaction, floor |
|---|---|---|---:|---|---:|---:|---|---:|---:|---:|
| low | 1 | 71.7 | 1,210 | 95.7 | 2,569 | -24.0 | paced: 94.5 (1,323) | 520.00 | 430.50 | 433.00 |
| low | 2 | 98.9 | 2,482 | 65.7 | 1,380 | 33.2; mean of halves 4.6 | unpaced: 96.7 (1,262) | 407.00 | 268.00 | 337.00 |
| typical | 1 | 65.1 | 1,390 | 99.9 | 3,291 | -34.8 | paced: 99.7 (1,386) | 690.00 | 518.00 | 711.00 |
| typical | 2 | 99.0 | 3,646 | 96.5 | 1,129 | 2.4; mean of halves -16.2 | unpaced: 100.0 (1,836) | 599.50 | 1011.00 | 583.00 |
| high | 1 | 45.5 | 2,038 | 90.2 | 3,489 | -44.7 | paced: 74.8 (1,024) | 1418.00 | 1467.50 | 1801.00 |
| high | 2 | 99.3 | 5,125 | 61.7 | 973 | 37.6; mean of halves -3.5 | unpaced: 99.5 (2,500) | 833.50 | 1465.00 | 803.00 |

**Added 2027-01-01, at Rick's ruling of that day; not registered.** Each
host against itself over every sent transaction burst, alone or `mixed`:
(alone caught + `mixed` caught) / (alone + `mixed`), in 100, from each
host's `type_catch.tsv`, size score, at the best gap. n is the bursts.
The held-cycle ranges belong to the alone catch and are not given here.
The paced and unpaced figures of a host come from different halves:

| host | step | paced (half) | n | unpaced (half) | n | paced less unpaced |
|---|---|---|---:|---|---:|---:|
| `outside` | low | 94.1 (1) | 1,386 | 99.5 (2) | 1,522 | -5.4 |
| `outside` | typical | 59.2 (1) | 1,849 | 99.8 (2) | 2,480 | -40.6 |
| `outside` | high | 41.7 (1) | 3,298 | 99.5 (2) | 3,520 | -57.8 |
| `inside-1` | low | 99.2 (2) | 1,659 | 96.5 (1) | 1,462 | 2.6 |
| `inside-1` | typical | 99.8 (2) | 2,569 | 100.0 (1) | 2,271 | -0.2 |
| `inside-1` | high | 93.5 (2) | 2,681 | 99.9 (1) | 4,583 | -6.4 |
| `inside-2` | low | 99.5 (2) | 1,642 | 97.6 (1) | 1,757 | 1.9 |
| `inside-2` | typical | 99.2 (2) | 2,411 | 100.0 (1) | 2,280 | -0.8 |
| `inside-2` | high | 97.8 (2) | 3,735 | 99.7 (1) | 4,922 | -2.0 |
| floor device | low | 98.4 (1) | 1,730 | 94.2 (2) | 1,665 | 4.2 |
| floor device | typical | 99.9 (1) | 2,202 | 99.7 (2) | 2,566 | 0.2 |
| floor device | high | 85.0 (1) | 4,071 | 98.1 (2) | 3,831 | -13.0 |

On this count the pace lowers the catch at `high` on every host (by 2.0
to 57.8), at `typical` by more than 1 only on `outside`, and at `low`
only on `outside`; the other three hosts are caught a little more paced
at `low`.

**(b) Relay.** The best over gap, W and the three pickers, chosen on the
other cycles by hits above chance, with each row's hit rate and chance.
The three-host mean is given per build in each half; the floor device is
given alone. How to read the tables:

- "Cycles" is the lowest and highest held-cycle figure of the hosts in
  the mean. A mean can fall outside it when a host's cycles were each
  under 20 arrivals.
- "n" is the arrivals, every host's, thin or not.
- "[1 of 2 hosts]" marks a mean that rests on one host.
- `leave any`: a candidate on any link.

In nearly every row the watcher's best was `time_and_size` at W = 30 s
and a gap of 0.1 to 1 s (the `chosen` column of `relay_best.tsv`).

Stems that arrived on clearnet (they leave mostly on Tor):

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | thin | 0 | thin | 0 | – | paced: thin (0) |
| low | 2 | thin | 0 | thin | 2 | – | unpaced: thin (0) |
| typical | 1 | thin | 0 | thin | 9 | – | paced: thin (0) |
| typical | 2 | thin | 19 | thin | 7 | – | unpaced: thin (15) |
| high | 1 | 0.860, 0.056, 0.805 (0.798 to 0.817) | 86 | 0.911, 0.048, 0.864 (0.861 to 0.861) [1 of 2 hosts] | 80 | -0.059 | paced: 0.938, 0.062, 0.875 (48) |
| high | 2 | 0.828, 0.048, 0.781 (0.658 to 0.884) | 230 | 0.938, 0.058, 0.880 (0.812 to 0.932) | 97 | -0.100; mean of halves -0.080 | unpaced: 0.906, 0.046, 0.860 (96) |

Stems that arrived on Tor:

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.290, 0.032, 0.258 (0.221 to 0.322) | 138 | 0.141, 0.009, 0.132 (0.021 to 0.252) | 257 | 0.126 | paced: 0.512, 0.032, 0.480 (84) |
| low | 2 | 0.338, 0.028, 0.310 (0.229 to 0.408) | 163 | 0.113, 0.008, 0.105 (0.086 to 0.106) | 62 | 0.205; mean of halves 0.166 | unpaced: 0.308, 0.024, 0.284 (78) |
| typical | 1 | 0.332, 0.026, 0.306 (0.262 to 0.360) | 211 | 0.189, 0.015, 0.173 (0.120 to 0.247) | 572 | 0.132 | paced: 0.458, 0.031, 0.427 (347) |
| typical | 2 | 0.448, 0.036, 0.412 (0.291 to 0.482) | 304 | 0.033, 0.005, 0.028 (-0.014 to 0.088) | 92 | 0.384; mean of halves 0.258 | unpaced: 0.221, 0.017, 0.204 (122) |
| high | 1 | 0.362, 0.026, 0.337 (0.279 to 0.416) | 428 | 0.209, 0.011, 0.198 (0.133 to 0.236) | 859 | 0.139 | paced: 0.417, 0.028, 0.389 (427) |
| high | 2 | 0.404, 0.033, 0.371 (0.271 to 0.448) | 816 | 0.086, 0.008, 0.079 (0.042 to 0.112) | 359 | 0.292; mean of halves 0.216 | unpaced: 0.297, 0.023, 0.274 (387) |

Broadcasts that arrived on clearnet, over every arrival, then without
the arrivals whose batch disagrees:

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.867, 0.206, 0.661 (0.638 to 0.719) | 113 | 0.873, 0.377, 0.496 (0.434 to 0.608) | 207 | 0.165 | paced: 0.924, 0.373, 0.551 (79) |
| low | 2 | 0.843, 0.355, 0.488 (0.375 to 0.556) | 265 | 0.942, 0.447, 0.494 (0.441 to 0.530) | 154 | -0.007; mean of halves 0.079 | unpaced: 0.870, 0.364, 0.505 (138) |
| typical | 1 | 0.784, 0.332, 0.452 (0.378 to 0.539) | 194 | 0.914, 0.343, 0.571 (0.502 to 0.612) | 332 | -0.119 | paced: 0.906, 0.385, 0.521 (96) |
| typical | 2 | 0.853, 0.367, 0.486 (0.429 to 0.561) | 456 | 0.866, 0.381, 0.485 (0.425 to 0.517) | 292 | 0.001; mean of halves -0.059 | unpaced: 0.929, 0.364, 0.564 (239) |
| high | 1 | 0.835, 0.325, 0.510 (0.313 to 0.568) | 400 | 0.943, 0.328, 0.615 (0.537 to 0.654) | 601 | -0.105 | paced: 0.881, 0.315, 0.566 (303) |
| high | 2 | 0.904, 0.346, 0.557 (0.527 to 0.593) | 674 | 0.870, 0.299, 0.572 (0.550 to 0.587) | 409 | -0.015; mean of halves -0.060 | unpaced: 0.921, 0.333, 0.588 (380) |

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.940, 0.219, 0.721 (0.706 to 0.706) | 50 | thin | 15 | – | paced: thin (0) |
| low | 2 | 0.909, 0.370, 0.539 [1 of 2 hosts] | 52 | 0.780, 0.401, 0.379 | 41 | 0.159 | unpaced: 0.944, 0.398, 0.546 (36) |
| typical | 1 | 0.857, 0.381, 0.476 (0.447 to 0.528) | 77 | 0.895, 0.364, 0.531 [1 of 2 hosts] | 54 | -0.055 | paced: thin (0) |
| typical | 2 | 0.889, 0.371, 0.519 (0.429 to 0.584) | 126 | 0.737, 0.312, 0.425 (0.336 to 0.512) | 118 | 0.094; mean of halves 0.019 | unpaced: 0.909, 0.369, 0.540 (55) |
| high | 1 | 0.912, 0.348, 0.564 (0.545 to 0.583) | 136 | 0.932, 0.324, 0.607 (0.605 to 0.658) | 161 | -0.043 | paced: 0.877, 0.343, 0.533 (73) |
| high | 2 | 0.869, 0.356, 0.512 (0.434 to 0.572) | 198 | 0.943, 0.379, 0.563 (0.539 to 0.605) | 174 | -0.051; mean of halves -0.047 | unpaced: 0.915, 0.347, 0.567 (117) |

Broadcasts that arrived on Tor, the same two ways:

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.496, 0.210, 0.286 (0.102 to 0.382) | 131 | 0.776, 0.236, 0.540 (0.451 to 0.628) | 290 | -0.254 | paced: 0.811, 0.281, 0.529 (190) |
| low | 2 | 0.814, 0.314, 0.500 (0.364 to 0.575) | 248 | 0.647, 0.223, 0.424 (0.342 to 0.525) | 102 | 0.076; mean of halves -0.089 | unpaced: 0.771, 0.271, 0.500 (118) |
| typical | 1 | 0.545, 0.188, 0.358 (0.297 to 0.478) | 220 | 0.794, 0.249, 0.545 (0.505 to 0.641) | 406 | -0.187 | paced: 0.849, 0.284, 0.565 (252) |
| typical | 2 | 0.864, 0.308, 0.556 (0.497 to 0.599) | 386 | 0.715, 0.276, 0.439 (0.391 to 0.466) | 165 | 0.117; mean of halves -0.035 | unpaced: 0.846, 0.291, 0.555 (188) |
| high | 1 | 0.667, 0.212, 0.455 (0.332 to 0.496) | 430 | 0.867, 0.303, 0.564 (0.514 to 0.583) | 1,067 | -0.109 | paced: 0.831, 0.242, 0.589 (563) |
| high | 2 | 0.832, 0.290, 0.542 (0.490 to 0.662) | 625 | 0.731, 0.267, 0.464 (0.419 to 0.498) | 305 | 0.078; mean of halves -0.015 | unpaced: 0.854, 0.244, 0.609 (287) |

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.500, 0.207, 0.293 (0.281 to 0.340) | 60 | 0.842, 0.212, 0.630 [1 of 2 hosts] | 54 | -0.337 | paced: 0.829, 0.271, 0.559 (41) |
| low | 2 | thin | 31 | 0.650, 0.278, 0.372 | 40 | – | unpaced: 0.722, 0.288, 0.434 (36) |
| typical | 1 | 0.472, 0.149, 0.324 (0.272 to 0.347) | 108 | 0.796, 0.293, 0.503 (0.520 to 0.520) | 88 | -0.180 | paced: 0.891, 0.299, 0.592 (64) |
| typical | 2 | 0.745, 0.287, 0.459 (0.458 to 0.458) | 98 | 0.620, 0.233, 0.387 (0.410 to 0.410) | 50 | 0.071; mean of halves -0.054 | unpaced: 0.820, 0.319, 0.501 (50) |
| high | 1 | 0.641, 0.259, 0.382 (0.278 to 0.446) | 184 | 0.793, 0.273, 0.519 (0.403 to 0.611) | 258 | -0.137 | paced: 0.921, 0.261, 0.661 (127) |
| high | 2 | 0.878, 0.292, 0.586 (0.550 to 0.671) | 191 | 0.673, 0.248, 0.424 (0.373 to 0.483) | 110 | 0.161; mean of halves 0.012 | unpaced: 0.841, 0.273, 0.568 (82) |

Broadcasts that arrived on clearnet from a measuring node unpaced at the
time (amendment 3). The stems from one are under 20 in every cell but
one: `inside-1`, first half, `high`, 45 arrivals, 0.835 above chance
against that host's 0.864 over every arrival. "Paced" and "unpaced"
here are the receiving node's build:

| step | half | paced: hit, chance, above (cycles) | n | unpaced: hit, chance, above (cycles) | n | paced less unpaced | floor: hit, chance, above (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | thin | 0 | thin | 5 | – | paced: thin (0) |
| low | 2 | 0.933, 0.369, 0.563 | 91 | thin | 0 | – | unpaced: thin (0) |
| typical | 1 | thin | 0 | 0.865, 0.353, 0.512 [1 of 2 hosts] | 55 | – | paced: 0.947, 0.400, 0.548 (38) |
| typical | 2 | 0.906, 0.387, 0.519 (0.488 to 0.597) | 150 | thin | 0 | – | unpaced: 1.000, 0.370, 0.630 (51) |
| high | 1 | thin | 0 | 0.953, 0.331, 0.622 (0.597 to 0.650) | 155 | – | paced: 0.832, 0.306, 0.526 (184) |
| high | 2 | 0.928, 0.368, 0.559 (0.432 to 0.619) | 284 | thin | 0 | – | unpaced: 0.985, 0.373, 0.612 (67) |

**Each picker, step `high`**, each at its own best chosen on the other
cycles. `time_and_size` with and without the arrivals
whose pick rests on an unseen bin reads the same: at the settings chosen,
no pick rested on one.

| group | picker | half 1 paced | half 1 unpaced | half 2 paced | half 2 unpaced | paced less unpaced, mean of halves | floor, half 1 paced | floor, half 2 unpaced |
|---|---|---|---|---|---|---:|---|---|
| `stem_from_clearnet` | size | 0.289 (0.477, 0.188) | 0.557 (0.633, 0.076) | 0.552 (0.648, 0.097) | 0.633 (0.753, 0.119) | -0.175 | 0.405 (0.604, 0.199) | 0.702 (0.760, 0.058) |
| `stem_from_clearnet` | time | 0.610 (0.826, 0.215) | 0.726 (0.962, 0.236) | 0.595 (0.842, 0.247) | 0.523 (0.897, 0.373) | -0.022 | 0.633 (0.875, 0.242) | 0.636 (0.958, 0.323) |
| `stem_from_clearnet` | time_and_size | 0.805 (0.860, 0.056) | 0.864 (0.911, 0.048) | 0.781 (0.828, 0.048) | 0.880 (0.938, 0.058) | -0.080 | 0.875 (0.938, 0.062) | 0.860 (0.906, 0.046) |
| `stem_from_clearnet` | time_and_size_without_unseen | 0.805 (0.860, 0.056) | 0.864 (0.911, 0.048) | 0.781 (0.828, 0.048) | 0.880 (0.938, 0.058) | -0.080 | 0.875 (0.938, 0.062) | 0.860 (0.906, 0.046) |
| `stem_from_tor` | size | 0.112 (0.138, 0.026) | 0.065 (0.075, 0.010) | 0.159 (0.190, 0.031) | 0.057 (0.067, 0.010) | 0.075 | 0.159 (0.187, 0.028) | 0.111 (0.134, 0.023) |
| `stem_from_tor` | time | 0.105 (0.150, 0.045) | 0.093 (0.135, 0.042) | 0.170 (0.283, 0.113) | 0.056 (0.078, 0.022) | 0.063 | 0.180 (0.248, 0.068) | 0.205 (0.323, 0.118) |
| `stem_from_tor` | time_and_size | 0.337 (0.362, 0.026) | 0.198 (0.209, 0.011) | 0.371 (0.404, 0.033) | 0.079 (0.086, 0.008) | 0.216 | 0.389 (0.417, 0.028) | 0.274 (0.297, 0.023) |
| `stem_from_tor` | time_and_size_without_unseen | 0.337 (0.362, 0.026) | 0.198 (0.209, 0.011) | 0.371 (0.404, 0.033) | 0.079 (0.086, 0.008) | 0.216 | 0.389 (0.417, 0.028) | 0.274 (0.297, 0.023) |
| `broadcast_from_clearnet` | size | 0.439 (0.723, 0.283) | 0.573 (0.902, 0.329) | 0.512 (0.869, 0.357) | 0.516 (0.814, 0.299) | -0.069 | 0.559 (0.875, 0.316) | 0.501 (0.850, 0.349) |
| `broadcast_from_clearnet` | time | 0.299 (0.795, 0.496) | 0.405 (0.923, 0.518) | 0.315 (0.884, 0.569) | 0.336 (0.863, 0.527) | -0.064 | 0.404 (0.891, 0.487) | 0.365 (0.897, 0.532) |
| `broadcast_from_clearnet` | time_and_size | 0.510 (0.835, 0.325) | 0.615 (0.943, 0.328) | 0.557 (0.904, 0.346) | 0.572 (0.870, 0.299) | -0.060 | 0.566 (0.881, 0.315) | 0.588 (0.921, 0.333) |
| `broadcast_from_clearnet` | time_and_size_without_unseen | 0.510 (0.835, 0.325) | 0.615 (0.943, 0.328) | 0.557 (0.904, 0.346) | 0.572 (0.870, 0.299) | -0.060 | 0.566 (0.881, 0.315) | 0.588 (0.921, 0.333) |
| `broadcast_from_tor` | size | 0.266 (0.557, 0.290) | 0.320 (0.669, 0.348) | 0.357 (0.676, 0.318) | 0.225 (0.461, 0.235) | 0.039 | 0.252 (0.552, 0.301) | 0.293 (0.618, 0.325) |
| `broadcast_from_tor` | time | 0.305 (0.724, 0.419) | 0.423 (0.906, 0.483) | 0.351 (0.834, 0.482) | 0.315 (0.834, 0.519) | -0.040 | 0.421 (0.913, 0.492) | 0.447 (0.944, 0.497) |
| `broadcast_from_tor` | time_and_size | 0.455 (0.667, 0.212) | 0.564 (0.867, 0.303) | 0.542 (0.832, 0.290) | 0.464 (0.731, 0.267) | -0.015 | 0.589 (0.831, 0.242) | 0.609 (0.854, 0.244) |
| `broadcast_from_tor` | time_and_size_without_unseen | 0.455 (0.667, 0.212) | 0.564 (0.867, 0.303) | 0.542 (0.832, 0.290) | 0.464 (0.731, 0.267) | -0.015 | 0.589 (0.831, 0.242) | 0.609 (0.854, 0.244) |

On the floor device, on stems from clearnet `size` is lower paced (0.405 against 0.702) and `time_and_size`
is about level (0.875 against 0.860, the floor reading the other way to
the hosts' mean, as in the best over the three pickers); on stems from
Tor `size` and `time_and_size` are higher paced (0.159 against 0.111,
0.389 against 0.274) and `time` a little lower (0.180 against 0.205).

Each picker at one fixed setting, gap 0.1 s and W = 30 s (the setting
most held cycles chose), from `relay.tsv`, written while the floor
device's own picker rows were owed and kept as a comparison at one
setting; this is not the held-out best.

| group | picker | half 1 paced | half 1 unpaced | half 2 paced | half 2 unpaced | paced less unpaced, mean of halves | floor, half 1 paced | floor, half 2 unpaced |
|---|---|---|---|---|---|---:|---|---|
| `stem_from_clearnet` | size | 0.177 (0.233, 0.056) | 0.534 (0.571, 0.037) | 0.554 (0.601, 0.047) | 0.664 (0.722, 0.058) | -0.233 | 0.221 (0.292, 0.070) | 0.555 (0.615, 0.059) |
| `stem_from_clearnet` | time | 0.610 (0.826, 0.215) | 0.675 (0.886, 0.211) | 0.600 (0.850, 0.250) | 0.523 (0.897, 0.373) | 0.006 | 0.648 (0.896, 0.248) | 0.636 (0.958, 0.323) |
| `stem_from_clearnet` | time_and_size | 0.805 (0.860, 0.056) | 0.776 (0.813, 0.037) | 0.761 (0.807, 0.047) | 0.880 (0.938, 0.058) | -0.046 | 0.742 (0.812, 0.070) | 0.816 (0.875, 0.059) |
| `stem_from_tor` | size | 0.112 (0.138, 0.026) | 0.072 (0.083, 0.011) | 0.170 (0.203, 0.033) | 0.057 (0.067, 0.010) | 0.077 | 0.159 (0.187, 0.028) | 0.111 (0.134, 0.023) |
| `stem_from_tor` | time | 0.105 (0.150, 0.045) | 0.103 (0.150, 0.048) | 0.176 (0.293, 0.117) | 0.056 (0.078, 0.022) | 0.061 | 0.180 (0.248, 0.068) | 0.193 (0.313, 0.119) |
| `stem_from_tor` | time_and_size | 0.337 (0.362, 0.026) | 0.198 (0.209, 0.011) | 0.371 (0.404, 0.033) | 0.101 (0.111, 0.010) | 0.204 | 0.389 (0.417, 0.028) | 0.274 (0.297, 0.023) |
| `broadcast_from_clearnet` | size | 0.291 (0.690, 0.399) | 0.452 (0.917, 0.465) | 0.467 (0.872, 0.405) | 0.440 (0.819, 0.379) | -0.067 | 0.480 (0.881, 0.402) | 0.493 (0.899, 0.406) |
| `broadcast_from_clearnet` | time | 0.300 (0.845, 0.545) | 0.286 (0.912, 0.626) | 0.281 (0.902, 0.621) | 0.340 (0.919, 0.579) | -0.023 | 0.275 (0.851, 0.576) | 0.267 (0.883, 0.616) |
| `broadcast_from_clearnet` | time_and_size | 0.479 (0.877, 0.399) | 0.502 (0.967, 0.465) | 0.487 (0.891, 0.405) | 0.562 (0.941, 0.379) | -0.049 | 0.503 (0.904, 0.402) | 0.555 (0.960, 0.406) |
| `broadcast_from_tor` | size | 0.266 (0.557, 0.290) | 0.320 (0.669, 0.348) | 0.357 (0.676, 0.318) | 0.240 (0.521, 0.281) | 0.032 | 0.252 (0.552, 0.301) | 0.293 (0.618, 0.325) |
| `broadcast_from_tor` | time | 0.331 (0.759, 0.428) | 0.424 (0.924, 0.500) | 0.376 (0.899, 0.523) | 0.315 (0.834, 0.519) | -0.016 | 0.421 (0.913, 0.492) | 0.434 (0.962, 0.528) |
| `broadcast_from_tor` | time_and_size | 0.417 (0.708, 0.290) | 0.579 (0.927, 0.348) | 0.543 (0.862, 0.318) | 0.497 (0.779, 0.281) | -0.058 | 0.532 (0.833, 0.301) | 0.574 (0.899, 0.325) |

By the connector the transaction leaves on (the best over the three
pickers, step `high`):

| group | picker | half 1 paced | half 1 unpaced | half 2 paced | half 2 unpaced | paced less unpaced, mean of halves | floor, half 1 paced | floor, half 2 unpaced |
|---|---|---|---|---|---|---:|---|---|
| `stem_from_clearnet`, leave clearnet | best | thin (0) | thin (0) | 0.777 (0.877, 0.099) | thin (0) | – | – | 0.846 (0.950, 0.104) |
| `stem_from_clearnet`, leave tor | best | 0.815 (0.884, 0.069) | 0.917 (0.983, 0.066) | 0.830 (0.923, 0.093) | 0.890 (0.969, 0.079) | -0.081 | 0.873 (0.976, 0.103) | 0.863 (0.946, 0.083) |
| `stem_from_tor`, leave clearnet | best | thin (0) | 0.308 (0.336, 0.028) | 0.429 (0.482, 0.053) | thin (0) | – | 0.427 (0.467, 0.040) | 0.462 (0.518, 0.056) |
| `stem_from_tor`, leave tor | best | 0.372 (0.414, 0.041) | 0.217 (0.233, 0.016) | 0.437 (0.500, 0.063) | 0.126 (0.142, 0.016) | 0.233 | 0.401 (0.457, 0.055) | 0.260 (0.292, 0.031) |
| `broadcast_from_clearnet`, leave clearnet | best | 0.505 (0.743, 0.237) | 0.616 (0.934, 0.318) | 0.564 (0.906, 0.343) | 0.540 (0.817, 0.276) | -0.044 | 0.599 (0.904, 0.306) | 0.594 (0.920, 0.326) |
| `broadcast_from_clearnet`, leave tor | best | 0.557 (0.988, 0.431) | 0.588 (0.981, 0.394) | 0.605 (0.979, 0.374) | 0.658 (0.980, 0.322) | -0.042 | 0.521 (0.924, 0.403) | 0.640 (0.995, 0.355) |
| `broadcast_from_tor`, leave clearnet | best | 0.466 (0.671, 0.204) | 0.634 (0.862, 0.229) | 0.533 (0.803, 0.270) | 0.440 (0.636, 0.195) | -0.037 | 0.606 (0.858, 0.252) | 0.643 (0.920, 0.277) |
| `broadcast_from_tor`, leave tor | best | 0.545 (0.923, 0.378) | 0.555 (0.922, 0.367) | 0.565 (0.928, 0.363) | 0.548 (0.845, 0.297) | 0.003 | 0.524 (0.888, 0.365) | 0.567 (0.882, 0.315) |

**False picks.** For arrivals whose transactions were all known, a pick
is nearly always made: at W = 30 s some sent burst always starts. So a
watcher that picks for every arrival also names a relay for every known
arrival. The rate is about the arrivals of known transactions in an hour,
the same for both builds:

At W = 30 s, gap 0.1 s, step `high`:

| arrived on | picker | half 1 paced | half 1 unpaced | half 2 paced | half 2 unpaced | floor, half 1 | floor, half 2 |
|---|---|---:|---:|---:|---:|---:|---:|
| clearnet | size | 696 | 633 | 529 | 526 | 630 | 511 |
| clearnet | time | 685 | 616 | 511 | 519 | 621 | 497 |
| clearnet | time_and_size | 696 | 633 | 529 | 526 | 630 | 511 |
| tor | size | 1477 | 1421 | 604 | 606 | 1419 | 620 |
| tor | time | 1405 | 1344 | 569 | 573 | 1368 | 592 |
| tor | time_and_size | 1477 | 1421 | 604 | 606 | 1419 | 620 |

At W = 1 s:

| arrived on | picker | half 1 paced | half 1 unpaced | half 2 paced | half 2 unpaced | floor, half 1 | floor, half 2 |
|---|---|---:|---:|---:|---:|---:|---:|
| clearnet | size | 602 | 606 | 440 | 480 | 520 | 456 |
| clearnet | time | 353 | 391 | 249 | 304 | 319 | 286 |
| clearnet | time_and_size | 602 | 606 | 440 | 480 | 520 | 456 |
| tor | size | 1051 | 1182 | 421 | 432 | 980 | 484 |
| tor | time | 599 | 681 | 238 | 264 | 585 | 294 |
| tor | time_and_size | 1051 | 1182 | 421 | 432 | 980 | 484 |

What (b) shows:

- **Stems from clearnet** (only `high` has them) are linked to where
  they leave, nearly all on Tor, at 0.78 to 0.88 above chance, against a
  chance of about 0.05, in both builds. That is four in five.
  - The three-host mean is lower paced, by 0.06 in the first half and
    0.10 in the second.
  - The first half's unpaced figure rests on one host.
  - The cycle ranges overlap (paced 0.66 to 0.88, unpaced 0.81 to 0.93).
  - The floor device reads the other way, 0.875 paced against 0.860
    unpaced.

  The pace's effect here is small, and not shown.
- **Stems from Tor** read higher paced above chance, in every step and
  both halves: by 0.13 to 0.14 in the first half and 0.21 to 0.38 in the
  second. The floor device reads 0.39 to 0.48 paced and 0.20 to 0.28
  unpaced. **That difference is not read as the pace making the stem
  easier to link** (**not registered**, read after the figures):
  - Chance moves with it: 0.026 to 0.036 paced against 0.005 to 0.015
    unpaced, with the hit rate at 0.29 to 0.45 against 0.03 to 0.21.
  - The hit rate over chance is about 9 to 14 times paced and 6 to 19
    times unpaced, and is higher unpaced in three of the six rows.
  - On Tor the truth is a guard-link burst overlapping the leaving
    message's cells widened by 1 s. A paced message of the lightest
    transaction's size takes about 0.6 s to leave, against
    milliseconds unpaced, so more guard bursts count as holding it.
  - Where the same stems leave on clearnet, whose label is the cell on
    its own link, the floor device reads 0.427 paced against 0.462
    unpaced. The three hosts give no within-half pair there.

  So the gap follows the label's width, and this reading gives no
  evidence either way on whether the pace makes a Tor stem easier to
  link.
- **Broadcasts** from clearnet or Tor show no difference of one sign:
  the mean of the halves is −0.09 to +0.08 by step. From Tor, `outside`
  reads lowest in both builds, so the sign follows that host's half.

**(c) Stem links.** Only the inside hosts and the floor device relayed
stems on clearnet. `outside` sent none there, so no half has a
within-half comparison of builds, and the rows are given per build.

- **The stem link.** Every load step is under 20 ten-minute spans, so
  each host's steps are pooled by build (amendment 5):

  | half, build | hosts | spans | hit rate | chance | above chance |
  |---|---|---:|---:|---:|---:|
  | 1, unpaced | `inside-1`, `inside-2` | 88 | 0.031 | 0.060 | −0.029 |
  | 2, paced | `inside-1`, `inside-2` | 123 | 0.126 | 0.059 | 0.067 (−0.059 to 0.141) |
  | 1, paced | floor | 57 | 0.000 | 0.059 | −0.059 |
  | 2, unpaced | floor | 67 | 0.164 | 0.059 | 0.105 |

  The top-ranked clearnet link is the stem link at about chance in each
  build.
- **Stem against broadcast bursts**, at every gap, host, build and step
  that reached 20 stem bursts (90 rows a feature):
  - AUC distance: size 0 to 0.15, duration 0 to 0.20, peak rate 0 to
    0.16, and time since the nearest earlier arrival 0 to 0.33;
  - stem bursts caught at about one false alarm an hour: 0 to 5 in 100
    (0.2 to 4.7 false alarms an hour realised).

  A watcher of clearnet does not tell a relayed stem's burst from a
  broadcast's, with the carrier off in both builds.

**(d) Busyness.** The best estimate (chosen on the other cycles) of
the transactions the node relayed, as the median error as a share of
the truth:

- over ten minutes, 0.11 to 0.26 in both builds; paced is lower in five
  of six rows, by 0.02 to 0.05;
- over one minute, 0.24 to 0.35;
- in the busiest minute of each cycle, 0.28 to 0.54, and paced is lower
  in all six rows.

The correlation of estimate and truth:

- over ten minutes, 0.35 to 0.72. At `high` it is lower paced by 0.22 in
  both halves, while the floor device reads the other way (0.77 paced,
  0.49 unpaced). Elsewhere it is mixed.
- over one minute, 0.47 to 0.73, with no sign.

So the errors say the pace does not hide how busy the node is; the
`high` correlation alone points the other way, and the floor device
contradicts it. As registered, the pace sends the same bytes, and no
difference was expected here.

Ten minutes, median error as a share of the truth:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.128 (0.121 to 0.169) | 36 | 0.166 (0.122 to 0.203) | 72 | -0.038 | paced: 0.139 (36) |
| low | 2 | 0.150 (0.081 to 0.198) | 72 | 0.172 (0.081 to 0.211) | 36 | -0.022; mean of halves -0.030 | unpaced: 0.151 (36) |
| typical | 1 | 0.217 (0.174 to 0.281) | 36 | 0.152 (0.113 to 0.276) | 72 | 0.065 | paced: 0.176 (36) |
| typical | 2 | 0.112 (0.052 to 0.241) | 72 | 0.130 (0.129 to 0.140) | 36 | -0.018; mean of halves 0.023 | unpaced: 0.184 (36) |
| high | 1 | 0.213 (0.182 to 0.360) | 36 | 0.257 (0.173 to 0.647) | 72 | -0.045 | paced: 0.143 (36) |
| high | 2 | 0.157 (0.112 to 0.313) | 72 | 0.204 (0.164 to 0.236) | 36 | -0.047; mean of halves -0.046 | unpaced: 0.141 (36) |

Ten minutes, the correlation, then one minute:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.591 | 36 | 0.525 | 72 | 0.065 | paced: 0.635 (36) |
| low | 2 | 0.457 | 72 | 0.628 | 36 | -0.171; mean of halves -0.053 | unpaced: 0.631 (36) |
| typical | 1 | 0.717 | 36 | 0.566 | 72 | 0.151 | paced: 0.366 (36) |
| typical | 2 | 0.659 | 72 | 0.656 | 36 | 0.003; mean of halves 0.077 | unpaced: 0.556 (36) |
| high | 1 | 0.354 | 36 | 0.575 | 72 | -0.221 | paced: 0.769 (36) |
| high | 2 | 0.479 | 72 | 0.701 | 36 | -0.222; mean of halves -0.222 | unpaced: 0.493 (36) |

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.608 | 360 | 0.591 | 720 | 0.018 | paced: 0.555 (360) |
| low | 2 | 0.542 | 720 | 0.473 | 360 | 0.069; mean of halves 0.043 | unpaced: 0.504 (360) |
| typical | 1 | 0.670 | 360 | 0.581 | 720 | 0.089 | paced: 0.478 (360) |
| typical | 2 | 0.697 | 720 | 0.734 | 360 | -0.037; mean of halves 0.026 | unpaced: 0.695 (360) |
| high | 1 | 0.607 | 360 | 0.638 | 720 | -0.031 | paced: 0.631 (360) |
| high | 2 | 0.530 | 720 | 0.603 | 360 | -0.073; mean of halves -0.052 | unpaced: 0.582 (360) |

The busiest minute of each cycle, error as a share of the truth:

| step | half | paced (cycles) | n | unpaced (cycles) | n | paced less unpaced | floor (n) |
|---|---|---|---:|---|---:|---:|---|
| low | 1 | 0.388 | 360 | 0.438 | 720 | -0.050 | paced: 0.445 (360) |
| low | 2 | 0.473 | 720 | 0.476 | 360 | -0.003; mean of halves -0.026 | unpaced: 0.673 (360) |
| typical | 1 | 0.479 | 360 | 0.544 | 720 | -0.064 | paced: 0.598 (360) |
| typical | 2 | 0.284 | 720 | 0.355 | 360 | -0.071; mean of halves -0.068 | unpaced: 0.244 (360) |
| high | 1 | 0.341 | 360 | 0.459 | 720 | -0.118 | paced: 0.404 (360) |
| high | 2 | 0.468 | 720 | 0.470 | 360 | -0.002; mean of halves -0.060 | unpaced: 0.514 (360) |

**The two questions, per connector** (the record recommends; keeping or
removing the pace and the carrier is Rick's ruling, and no code changes
here).

*Tor.*

1. **Is the pace worth what it costs?**
   - **No.** On Tor it hides no own send: Part 1 reads the paced build
     catching the same or more, 0.5 to 1.4 in 100 more on `size` in
     every step and half, with more innocent bursts flagged too.
   - The clearnet reading adds nothing on Tor either way. The Tor-stem
     figure follows the width of the Tor label, not the pace (above).
   - The cost: 63 ms at each hop for a two-cell announcement, about
     485 ms for a full one (`COVER_BY_SHAPE.md`), and 0.7 to 3.9 s for
     the replies the measuring nodes sent.
   - The record recommends removing the pace on Tor.
2. **Can it be done better?** No cheap, clear gain shows.

*Clearnet.*

1. **Is the pace worth what it costs?**
   - **Not at 16 KiB/s.** The one gain the reading shows is on the sent
     side: a transaction that shares a burst with other traffic is
     caught less with the pace in the three-host means (at `high`, 24.9
     against 98.7 and 86.4 against 97.8 in 100). Host by host the gain
     is at `high` on all four, at `typical` mainly on `outside`, and at
     `low` three hosts are caught more paced (corrected 2027-01-01,
     above).
   - But a transaction with a burst to itself is caught at 98 to 100 in
     100 on the inside hosts in both builds. So the watcher still learns
     when the node sends one. The first-half drops (47 in 100 at worst)
     are on two hosts, in one half, and not separated from the half or
     the host.
   - Stems from clearnet are linked at about four in five in both
     builds, and busyness reads the same.
   - The cost is the same as on Tor.
   - The record recommends removing the pace on clearnet unless Rick
     weighs the `mixed` gain above its cost.
2. **Can it be done better?** This reading shows no cheap, clear gain.
   The gain it does show comes from mixing a transaction into other
   traffic. Whether a faster pace (32, 64 or 256 KiB/s, not run) keeps
   it at less cost is the open question. The registration's five-build
   run is what would answer it.

**The stem carrier.** What the carrier is judged by:

- `COVER_BY_SHAPE.md` `CBS-E5`: "The 'after' run includes a reading on
  encrypted clearnet with the carrier off. If shaped traffic passes this
  test without it, the carrier and its lane code are removed whole."
- "This test" is `CBS-E5`'s pass mark: "TRC-1's own-against-other test,
  per connector, at 0.1 s, 1 s and 10 s, on a node with no Tor relay."
- The carrier's job (`DAEMON_RELAY_PRIVACY.md` §42.4) is to deny the
  count of a node's originations, its own stems.

What this reading says about it:

- **The pass mark was not read.** Every measuring node had Tor on, so
  its own sends left on Tor and none on clearnet. Part 1's clearnet
  `test.tsv` applies TRC-1's rule, but the run it finds there is another
  transaction's (above, "What had been seen").
- **What was read, with the carrier off in both builds, is relayed
  stems.**
  - (c): the watcher does not find the clearnet stem link. The ranking
    is at chance, and a relayed stem's burst is not told from a
    broadcast's.
  - (b): a stem arriving on clearnet is linked to where it leaves at
    about four in five. It leaves on Tor, where the carrier does not run,
    so the carrier would not change that.
- **The record does not recommend removing the carrier on this
  reading.** The carrier's job and its pass mark are about own stems on
  clearnet, and those were not read. Relayed stems give the carrier
  nothing to hide on clearnet here.
- **It recommends the reading the pass mark names:** a node with Tor off,
  its own sends on clearnet, carrier off. Rick said no such run is
  planned until he has seen this reading, so whether to run it is his.
- **Limits** on what was read:
  - (c) is pooled and rests on 57 to 123 spans a row, with no
    within-half comparison;
  - only the load hosts ran the paced build throughout; the measuring
    nodes were peers of one another too, two of them unpaced in each
    half. A network where no node paces was not read, so removing the
    pace on every node could expose more than this reading shows.

**Tests.** `shekyl-dev` `scripts/texture/test_clearnet_read.py`. Each
test names its red edits in its docstring, and each was run red:

- `test_a_stem_is_found_by_size_and_missed_by_time`: the size pick by
  `argmax`; the time-and-size pick by `argmin`; the leaving held on the
  arrival's link; the tap read past the capture; every picker's best
  taken over all three.
- `test_a_broadcast_is_read_over_every_arrival_and_the_agreeing`: every
  batch agreeing; the purity test inverted; the sender's batch checked;
  the mapped count above the sender's skip; every batch taken as within
  30 s.
- `test_arrivals_from_an_unpaced_measuring_node_are_read_apart`: the
  unpaced half flipped.
- `test_types_are_told_apart_by_size`: the size score learned from the
  negatives; a block typed `other`.
- `test_the_stem_link_is_ranked_first_by_duration`: the score's sign
  always +1.
- `test_busyness_follows_the_large_bursts`: the truth from stems only.
- `test_a_thin_step_is_pooled_and_gives_no_figure`: the pooled mark
  dropped; the thin rule `n >= 0`.
- `test_the_upper_is_the_highest_pooled_ratio` (2027-01-02): the upper
  taken as each cycle's highest ratio. Two cycles whose highest ratios
  pool below another choice.
- `test_every_upper_row_is_at_least_its_best` (2027-01-02): the upper
  taken as each cycle's lowest ratio. The fixture's cycles are alike, so
  the single setting best over all cycles (the first run's `upper`) stays
  at least `best` on it and does not turn this test red; the field tables
  showed that defect, and the first test holds the choice that fixes it.

`test_clearnet_halves.py`:

- `test_the_builds_are_compared_inside_each_half`: the halves read the
  wrong way; a thin host's count left out.
- `test_an_upper_row_keeps_its_key_but_not_its_setting`: the key left at
  the gap.
- `test_a_key_met_twice_is_an_error`: the duplicate check removed.

**What was not measured** (stated 2027-01-01, at Rick's ruling of that
day):

- own sends on clearnet with Tor off: every measuring node had Tor on,
  so its own sends left on Tor; this is the reading the carrier's pass
  mark names;
- a network where no node paces: only the load hosts ran the paced
  build throughout. The measuring nodes were peers of one another too,
  and two of them were unpaced in each half, so the unpaced build was
  read among mostly paced peers.

**Read 2027-01-02 from the node logs, not registered (Rick's questions of
that day).** Read on each host from its kept node log and send rows
(`shekyl-dev` `scripts/texture/broadcast_back.py` `f605215d` and
`stem_fires.py` `45735ad2`); each host's counts are in
`<role>/clearnet/broadcast_back.tsv` and `stem_fires.tsv`.

*Own sends that came back by broadcast.* Of each node's own sends that
came back to it by broadcast (an `arrival=Fluff` line listing it after the
submit), how many it then broadcast (a "transactions queued for fluff"
line listing it after that return):

| Host | Half's build | Own sends | Back by broadcast | Broadcast by the node after | Back as a stem |
|---|---|---:|---:|---:|---:|
| `outside` | paced | 463 | 306 | 0 | 133 |
| `outside` | unpaced | 473 | 289 | 0 | 145 |
| `inside-1` | unpaced | 449 | 295 | 0 | 140 |
| `inside-1` | paced | 451 | 290 | 0 | 102 |
| `inside-2` | unpaced | 457 | 280 | 0 | 135 |
| `inside-2` | paced | 449 | 279 | 0 | 117 |
| floor | paced | 451 | 267 | 0 | 147 |
| floor | unpaced | 432 | 263 | 0 | 109 |
| all | | 3,625 | 2,269 | 0 | 1,028 |

- None, as Rick expected. A return by broadcast ends the node's hold, so
  no embargo could publish the send afterwards, and that line is the
  relay's one way to broadcast an arrival. The parser reads the line: it
  read 1,458 to 2,583 of them a host and half, for relayed transactions.
- No own send has that line at any time. An embargo's own publish (its
  second fire) writes no such line, so whether a node's second fire ever
  published its own send is not read here.
- This is the relay defect Rick ruled on 2027-01-02: a node never
  broadcasts a transaction it stemmed, its own included, so the peers
  that see it not relayed learn the node held it. Its fix is its own
  change.
- 1,028 own sends also came back as a stem (`arrival=Stem`): a stem that
  looped back to its sender.

*Stems dropped in silence.* Embargo fires per stem sent, by the
connector the first stem left on. A first fire re-stems the transaction
to the alternate, which writes a second "a stem was sent" line for it; a
fire is left out when a broadcast of the transaction had arrived before
the re-stem. First fires, of stems sent:

| Host | Half's build | Own, Tor | Relayed, Tor | Relayed, clearnet | Relayed, not joined |
|---|---|---:|---:|---:|---:|
| `outside` | paced | 31 of 463 (6.7 %) | 207 of 1,398 (14.8 %) | none | 7 of 22 (31.8 %) |
| `outside` | unpaced | 28 of 473 (5.9 %) | 160 of 743 (21.5 %) | none | 1 of 9 (11.1 %) |
| `inside-1` | unpaced | 32 of 449 (7.1 %) | 178 of 1,153 (15.4 %) | 121 of 351 (34.5 %) | 8 of 36 (22.2 %) |
| `inside-1` | paced | 32 of 451 (7.1 %) | 92 of 531 (17.3 %) | 109 of 274 (39.8 %) | 7 of 27 (25.9 %) |
| `inside-2` | unpaced | 32 of 457 (7.0 %) | 149 of 1,030 (14.5 %) | 104 of 307 (33.9 %) | 7 of 21 (33.3 %) |
| `inside-2` | paced | 26 of 449 (5.8 %) | 111 of 585 (19.0 %) | 115 of 317 (36.3 %) | 11 of 25 (44.0 %) |
| floor | paced | 29 of 451 (6.4 %) | 175 of 1,134 (15.4 %) | 90 of 359 (25.1 %) | 6 of 38 (15.8 %) |
| floor | unpaced | 29 of 432 (6.7 %) | 92 of 500 (18.4 %) | 112 of 334 (33.5 %) | 13 of 39 (33.3 %) |
| all | | 239 of 3,625 (6.6 %) | 1,164 of 7,074 (16.5 %) | 651 of 1,942 (33.5 %) | 60 of 217 (27.6 %) |

- One fire was left out for an earlier broadcast (`inside-2`, paced,
  relayed on Tor); every other fire came with no broadcast before it.
- Own stems all left on Tor: no host sent an own stem on clearnet.
- A relayed stem is placed on its connector by the clearnet reading's
  join (the sent message nearest its line, of the length it arrived
  with); "not joined" is a stem no such message was found for.
  `outside` sent no relayed stem on clearnet.
- These are lower bounds on first fires: a first fire with no alternate
  publishes at once and writes no line naming the transaction.
- **Second fires are not read.** A second fire publishes through the
  zone's own fluff queue, which writes no line naming the transaction.
  Their denominator, the re-stems sent, is the first fires above and the
  one left out.
- Why a fire came is not read here: a silent successor, a return slower
  than the drawn deadline, or the relay defect above, under which the
  nodes on a stem's path never broadcast it.

**Ruled 2027-01-01 (Rick), on this reading:** the send pace is removed
on every connector. Same-size cells and turns stay. No faster pace is
run, so the open question under the clearnet answer (2) is closed
without a run.

**Ruled 2027-01-02 (Rick), on this reading:**

- **The stem carrier is not deleted.** It was off in both builds, so
  this run did not judge it. When Tor is unavailable for any reason
  (off, blocked, or the network down), clearnet is the fallback, and it
  must have real protection. This replaces `CBS-E5`'s "if it passes
  without the carrier, the carrier goes". The carrier's test is a run on
  nodes with Tor off, registered on its own; if the carrier fails it, a
  replacement is owed before mainnet. It gates mainnet, not alpha.14.
- **Every node runs the carrier**, not only nodes with Tor off: if only
  those nodes ran it, their stem peers could tell, and would know that a
  stem from such an address may be its own. Once it passes its test, it
  is on by default on every node with clearnet connections, mainnet
  included, with no switch to turn it off; it is best effort under the
  operator's upload limit (`CBS-R6`). It stays off in alpha.14.
- **`LINK_FLOOR_RATE` is confirmed at 8 KiB/s** on this run's reading:
  the lowest run read 14,191 B/s, on healthy links between two hosts
  (above). `BA-T52` still tests slow links.
- **`SEND_CELL_LEN`** is left to `BA-T59`.
- **This record is accepted** with these edits. Its raw captures, logs,
  redaction keys and peers files are deleted on the four measuring hosts
  once this record has merged, and not before.
