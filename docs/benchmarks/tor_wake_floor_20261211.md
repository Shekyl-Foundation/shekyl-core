# The managed Tor's wake floor, 2026-12-11

**Status: DERIVED (Rick, 2026-12-11).** One long freeze on the floor
device sets `WAKE_FLOOR` at 152 s: twice the 75.646 s from the wake to the
first upload of a round Tor began by itself, to the second above. It is
`BA-T50` (`TSR-M17`, `TOR_SUPERVISOR.md` §10; `FLOOR_RUN_SHEET.md` §15) and
the ledger's `tor_wake_floor_ns`. Ruled by Rick, 2026-12-10: measured as a
freeze, and recorded as one. Ruled 2026-12-11: the measurement build holds
`Policy::wake_floor` at 30 minutes, the running short leg is finished, and
one long freeze sets the floor at twice its worst reading; a floor that is
too short only costs a duplicate round.

## What the floor is for

After a wake, the supervisor's check of the descriptor's lifetime can be
overdue at once. Tor's own upload schedule is on the wall clock, so Tor
usually begins a round by itself soon after the wake. The check waits
`Policy::wake_floor` from the wake before it publishes again, so that it
does not open a second round beside Tor's.

## Method

The floor device (a Raspberry Pi 4), one testnet `shekyld` of the run's
own in a network namespace, Tor managed, clearnet off, the pinned Tor
0.4.9.16, `tor=debug` logging. Code: #1791 at
`294b47c8abdb34e8c90c50c6651a9a1da9871ca2`, a release build.

Once the log says the node's onion is reachable, the daemon and its Tor
are stopped in one signal (SIGSTOP) and the host end of the namespace's
link is set down. After the sleep the link is set up and both are
continued in one signal: that instant is the wake.

**A freeze is not a suspend.** The kernel's clocks run through it, so the
supervisor's sleep total does not move and it sees the wake as a timer
that came due late. Tor sees its wall clock jump, as after a suspend. The
reading is Tor's, so the freeze measures what `BA-T50` asks. The
supervisor's counting of a real sleep is shown by the suspends #1791
records, not by this run.

**The reading:** seconds from the wake to the first descriptor upload in
the daemon's log, when the supervisor has not published again before it.
A wake in which the supervisor publishes first is censored. A wake with no
upload in the time watched is recorded as that.

## The long leg: the reading

Built with `Policy::wake_floor` at 30 minutes, above the time watched, so
that a slow round is read and not cut off.

| Wake | Frozen | Woke (UTC) | Watched | Tor's first upload | Supervisor published first | Onion stated |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 11,400.2 s | 2026-12-11 09:04:44 | 1,741 s | +75.646 s | no | reachable at +178 s and +991 s |

No log line was written while frozen. The supervisor's late-timer line
came 0.002 s after the wake, late by 11,377.950 s.

**One wake, one reading: 75.646 s. Twice it is 151.292 s; `WAKE_FLOOR` is
152 s.**

## The short leg: no reading

Five freezes of 300 s, on the build as it stood, where the floor was 180 s.

| Wake | Tor's first upload | Supervisor published first | Outcome |
| --- | --- | --- | --- |
| 1 | none in 900 s | no | no upload; reachable at +214 s |
| 2 | none in 2,711 s | at +237.728 s | censored at 237.728 s |
| 3 | +1,095.528 s | at +792.484 s | censored at 792.484 s |
| 4 | none in 900 s | no | no upload; reachable at +120 s |
| 5 | none in 901 s | no | no upload; reachable at +135 s and +660 s |

After a sleep shorter than the descriptor's lifetime Tor has no reason to
upload, and in three wakes of five it did not. In the other two the
supervisor published again at times well past the floor, so the floor did
not decide them. The short leg bounds nothing about the floor and sets
nothing.

## What this does not show

- **One reading.** The ruling takes one long freeze. The worst of one is
  not a tail.
- **A first long attempt was stopped** after 26 minutes, before its
  freeze ended: it ran the build with the 180 s floor, where any reading
  above 180 s would have been censored. It gave no wake.
- **Not a suspend**, as above.

## Reopen

On a second long-sleep reading above 76 s, or a reading from a real
suspend on a machine of the floor device's class.
