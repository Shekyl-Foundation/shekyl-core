# The serve target on Windows: who owns the other end of a loopback connection. Run of 2026-12-24

**State of this record: run 2026-12-24 on one Windows 11 machine, under a
user account, and 2026-12-25 on an estate Windows host under the built-in
service account `LocalService`, not elevated (below). The lookup holds
under both, and the second run closes `SH-14` (Rick, 2026-12-25).** It is
the verification [`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md)
§4.2 owes before `SH-14` is relied on (Rick, 2026-12-24: "Verify that on
Windows before relying on it"). It was not registered before the run: it
is a design probe with no gate of its own, and no constant is derived
from it.

## What was asked

`SH-14`: on Windows the serving host accepts a connection only when its
other end belongs to the Tor the host launched, and closes any other
before reading. The serve target there is a TCP port on loopback, so the
question is whether a listener can learn, at accept and before it reads,
which process owns the other end of the connection.

## Method

`tcp_owner.py`, Python 3.15.0, standard library only, started by
`run_owner.ps1`. A listener on `127.0.0.1` accepts a connection and calls
`GetExtendedTcpTable` (`iphlpapi.dll`, through `ctypes`, address family
`AF_INET`). It looks for the row whose local address and port are the
accepted socket's remote address and port and whose remote address and
port are the listener's, and reads that row's owning process ID. Both
table classes are read every time: connections alone
(`TCP_TABLE_OWNER_PID_CONNECTIONS`) and all
(`TCP_TABLE_OWNER_PID_ALL`). The process was not elevated and ran at
medium integrity.

The copies here carry the Foundation's header, which the files that ran
did not, and are otherwise the files that ran (SHA-256 `3b34c03a…25bb7e`
and `6b315bef…888a04b`). The outputs are as the probe wrote them: it
prints no account name and no directory.

## Results

`tcp-owner.out.txt`, 15:56:50Z to 15:57:19Z.

| Case | What the table said |
| --- | --- |
| A child the listener launched, one held connection | the child's process ID, in both classes |
| The same, 200 short connections for each class, looked up at accept | exactly one row 200 times, the child's process ID 200 times |
| A process the listener did not launch (its own parent) | that process's ID, which is not the child's |
| The client closed its socket after the accept, its process still running | the row stays, in state `FIN_WAIT2`, with the client's process ID, at once and 2 s later |
| The client closed before the accept, its process still running | the row is there at accept with the client's process ID, and the bytes it sent can still be read |
| The client's process exited before the accept | the accept succeeds and there is no row; the read fails with a reset |
| The client's process was killed after the accept | no row, at once and 2 s later; the read fails with a reset |
| Both ends closed | a row in `TIME_WAIT` with owning process ID 0 |

**Through the pinned Tor.** The listener launched the pinned `tor.exe`,
0.4.9.18, published an onion with the listener as its TCP target, and
fetched through it three times. Each connection arrived from `127.0.0.1`
owned by the process ID of the `tor.exe` the listener launched, in both
classes, and each fetch returned the 1,080 bytes the target sent. So on
this build the connection to the target comes from the Tor process
itself.

**Without elevation.** The table is not filtered by account: it showed
this token 1,025 rows and 44 owning processes in the all class, 22 of
them processes the token cannot open.

**One lookup's time.** Connections class: median 0.958 ms, 95th
percentile 1.167 ms, longest 1.792 ms, with 570 to 772 rows in the
table. All class: median 1.314 ms, 95th percentile 1.548 ms, longest
1.924 ms, with 818 to 1,025 rows. `tcp-owner-loopback-only.out.txt` is
the run before it, without Tor and with fewer rows (137 to 609): medians
0.436 ms and 0.793 ms.

## The service account's run, 2026-12-25

Rick, 2026-12-25: "SH-14: run the lookup under the service account,
elevated, on an estate Windows host, and record it."

**Method.** `tcp_owner.py` as this record's captures hold it (SHA-256
`aafc3a7e…66ce4792`, the file above with the Foundation's header), Python 3.14.10,
on one of the estate's Windows hosts (Windows Server 2025, build 26100),
where a node runs; the node, its task and its Tor were not touched. An
elevated session registered a one-shot scheduled task that ran the probe
as `NT AUTHORITY\LOCAL SERVICE` (S-1-5-19): the probe's token was not
elevated and ran at system integrity. Part 2's process the listener did
not launch was a PowerShell process under the elevated session's own
account, another account than the probe's, which connected and sent its
process ID. Part 5 used the host's installed `tor.exe`, whose SHA-256 is
the `windows-x86_64` pin's (`67a4e82a…925abf43`), as its own instance
with its own data directory. The node's own account could not be used:
the scheduler refused to register a task for it without its password,
and its password was not at hand.

`tcp-owner-localservice.out.txt`, 04:33:32Z to 04:34:03Z.

| Case | Under `LocalService` |
| --- | --- |
| A child the listener launched, 200 short connections for each class, looked up at accept | exactly one row 200 times, the child's process ID 200 times, in both classes |
| A process of another account | its own process ID, which it also sent, in both classes; not the listener's child |
| The client closed after the accept, or before it, its process running | the row is there in `FIN_WAIT2` with the client's process ID |
| The client's process exited before the accept, or was killed after it | no row; the read fails with a reset |
| The pinned Tor's connection to a TCP onion target, three fetches | owned by the `tor.exe` the listener launched, three times in three; each fetch returned the 1,080 bytes sent |
| What the table shows this token | 520 rows and 17 owning processes in the all class, 16 of them processes the token cannot open |

One lookup: connections class median 1.403 ms, longest 3.489 ms, with 32
to 242 rows; all class median 2.072 ms, longest 10.741 ms, with 263 to
518 rows.

So the table is not filtered by account for a service account's token
either, and the lookup tells the Tor the listener launched from a
process of another account.

## What the record does not show

- **The node's own account.** The run was `LocalService`'s, the most
  restricted of Windows' built-in service accounts. The account the
  staking service will run as on Windows is not named yet
  (`STAKING_SERVICE.md` §3), and the node's account was not used (above).
  The staking service's Windows install test repeats the check under its
  own account once it is named (Rick, 2026-12-25).
- **Process ID reuse.** The probe holds a handle to every child it
  launched, which is what keeps Windows from giving the ID to another
  process while it is compared. Nothing here measures a comparison
  against an ID whose process has been reaped.
- **IPv6 loopback.** Only `127.0.0.1` was measured. A listener on `::1`
  reads a different table and row type.
- **The shipped code.** This is Python calling the system's function,
  not the Rust the host will carry.
- **The lookup's cost under load.** Its time grows with the table. The
  largest table here held 1,025 rows.
