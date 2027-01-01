# `BA-T58` cover reading: what a watcher of a default node's line learns, with today's pace and with none. Registration, 2026-12-28

**State of this record: REGISTERED 2026-12-28; RUN 2026-12-30 to
2027-01-01; RESULTS 2027-01-01, not yet accepted by Rick.**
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

**Data.** The raw captures, socket logs, tap lines, relay lines and send
logs hold addresses or identify transactions. They stay on the host that
wrote them, are never copied off and never committed, and are deleted
once Rick accepts this record. The reducer runs on the host. Only reduced
tables leave, naming a connection by a local index, and they are added
beside this record.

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
  in the second (4, 4 and 15).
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
  bursts.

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
two refill readings (below).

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
at each hop. **A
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

**Not read by this run.** Two builds, not five: the run reads the pace
at 16 KiB/s and none; 32, 64 and 256 KiB/s, and any other `DOUBLING` or
`SEND_CELL_LEN`, were not run.
