# Standing warnings (`shekyl-warning`)

**Status: OPEN** — design and build, one PR (`feat/standing-warning-crate`).
Rick's rulings of 2026-12-21 (the chain-sync owner's warnings are one type)
and 2026-12-23 (the node's other warnings move onto it).

## 1. What it is for

A standing warning tells the operator that something is wrong *now*: this
computer's clock appears to be behind, sync is stalled, Tor cannot reach
known peers, a service node beside this one cannot be confirmed. Such a
claim needs a way to stop being made. Before this crate each owner kept a
hand-rolled `Option` and a "said" flag. Two faults followed from that.
The chain-sync clock warning was weighed only when the owner handled
something, so on a quiet node it stood for good (#1961's review). The
side-by-side check never said that its warning had ended.

The fix is in the type, not in each instance (Rick, 2026-12-21: "that code
should go into the Warning Type, not just the clock"). The next warning
added cannot have either fault.

## 2. The type

How a warning ends is the type parameter, not a value an owner can set
and then ignore.

- **`Warning<T, WithAnEvent>`.** It stops being true only when its owner
  weighs it after something the owner handles. `weigh` returns
  `Option<Edge>`. `again()` is always `None`: nothing about it asks for
  a wake. A loop that weighs on every pass is this ending. The pass is
  the event.
- **`Warning<T, WithTime>`.** It can also stop because time passed, or
  the wall clock was set, while the owner handled nothing. `every` is a
  non-zero interval. `weigh` returns a `Weighing`: the `Edge`, and
  `again`, how soon it must be weighed though nothing happens. `again()`
  answers the same interval while it stands, which is
  what a wake reads when this pass did not weigh. *Records-was:* `Ends`
  was a tag on one `Warning<T>`, and `WithTime` stored an interval a
  caller could fail to read. The side-by-side watch was tagged that way.
- **`Edge`.** `Begins`, `Changed` (it still stands and says something
  else), or `Over`. The owner gives `None` when nothing is wrong (rule
  43). Each result is `must_use`. An owner that says nothing at an edge
  says so in the match.
- **`standing()`** is what the warning says while it stands, for a status
  part or another line that names it.
- **No clock, no I/O, no dependencies.** Each owner weighs on its own
  clock: the chain-sync owner on `Instant`, the daemon's Tor node layer on
  its process clock in nanoseconds, the side-by-side watch in its polling
  loop. A shared wake would tie three clocks together for nothing.

An owner with several warnings keeps them in one struct whose wake names
every field (`shekyl-chain-sync-runtime`'s `Warnings`). A warning left
out does not compile. The interval a weighing just returned is what the
wake arms; a warning this pass did not weigh contributes `again()`. One
moved onto `WithTime` joins the wake by that read.

## 3. Who uses it

| Owner | Warning | Ending | Edges said |
|---|---|---|---|
| chain sync | the clock appears to be behind (`Warning<Duration, WithTime>`) | with time, weighed every 60 s | begins at `warn`, over at `info`. The figure moves at every weighing, so a change is not a line; Status carries it |
| chain sync | sync is stalled (`Warning<(), WithAnEvent>`) | with an event | begins at `warn`, over at `info` |
| the daemon's Tor node layer | the quiet line (`Warning<TorQuiet, WithAnEvent>`) | with an event: a reading, a census, a restart | begins and over as the progress line, while no cause is named. A restart ends it with the start's or the wake's own line |
| the side-by-side watch | a service beside this node cannot be confirmed (`Warning<&'static str, WithAnEvent>`, its code) | with an event: the watch's own check | begins and a changed code at `warn`. "Gone" at `info` only when the check finds no service. A known state, a shutdown, or a fault stops the watch and does not say the service has gone |

The managed Tor's clock warning does not use this type (Rick,
2026-12-24). It is one cause in the supervisor's single cause slot, and
the consensus check's clock is the inbound facet's cause beside it. Both
are part of the posture the Tor driver announces, which is said again
when it changes (`TSR-F11`). The slot carries its own precedence, and a
standing clock is said once (Rick, 2026-11-10). A `Warning<Cause>` around
it would give Tor's status a second voice. What moved the other warnings
was that they never said when they ended. The clock's end is pinned by
`the_clock_line_is_said_when_it_clears` (the consensus check's clock,
cleared by a sample inside the tolerance) and
`the_certificates_clock_is_said_when_tor_runs` (the certificates' clock,
cleared when Tor reaches Running and said at the route install that
follows).

## 4. What it is not

It is not the wallet's `shekyl-operator-alarm`. That crate is the
wallet's snapshot of lost guarantees, named by engine conditions, for an
embedder to render. This one holds no condition of its own; it is the
begin-and-end discipline for a node-side log line or status part.
Rate-limited event lines (Tor's SOCKS proxy unavailable, once a minute)
and one-shot event lines are not standing warnings and do not use it.

## 5. Tests

`shekyl-warning`'s own tests pin the edges, `again()` on a weighing, and
the refusal of a zero interval. The owners' tests pin each warning's
ending: `warning_tests` (the wake), `the_line_is_said_once_when_it_ends`
(the quiet line), and
`the_unconfirmed_warning_is_said_when_it_begins_changes_and_ends` together
with `a_stop_does_not_say_the_service_is_gone` (side-by-side). The loopback
test
`peers_a_day_ahead_name_the_clock_and_are_closed_as_before` pins the clock
warning ending on a node no peer talks to. The managed Tor's clock, which does not
use the type, has its end pinned by the two supervisor tests §3 names.
