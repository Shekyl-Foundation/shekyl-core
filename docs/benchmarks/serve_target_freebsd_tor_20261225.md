# The serve target on FreeBSD: a fetch through the packaged Tor to a Unix socket. Run of 2026-12-25

**State of this record: run 2026-12-25 on the estate's FreeBSD host,
both parts, with the tor of FreeBSD's packages. That tor connects to a
Unix-socket target and carries the fetch; no request that sent nothing
after its request lost a byte.** It is the FreeBSD Tor item of the
serve target build's pre-flight
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10). It
was not registered before the run: it is a design probe with no gate of
its own, and no constant is derived from it.

## What was asked

On Linux, macOS and FreeBSD the serve target is a Unix stream socket,
and the onion's port line names it (`SH-4`). FreeBSD's Tor is not a
pinned bundle: it is the one the operator installs from FreeBSD's
packages, run as a managed Tor (`TOR_BUNDLE_DISTRIBUTION.md` `TB-14`;
no source build, Rick, 2026-12-25). The earlier record
([`serve_target_close_20261224.md`](serve_target_close_20261224.md))
ran FreeBSD with the two ends alone, because no Tor was installed. Two
questions were left:

1. Does the packaged tor take a Unix socket as an `ADD_ONION` target and
   carry a fetch to it? The pinned Windows Tor answers `250` to such a
   port line and does not connect (`SERVE_TARGET_SOCKET.md` §2), so a
   `250` alone is not the answer.
2. Through that tor, what does a requester get when the server closes
   with bytes it has not read, or bytes arrive after its close
   (`SERVE_TARGET_SOCKET.md` §5.3, `REQUESTER_PROGRESS.md` `RQP-10`)?

## Method

`unix_close.py`, the file the earlier record ran, byte for byte
(SHA-256 `dc9ed92f…ef6523`, in
[`serve_target_close_20261224_captures/`](serve_target_close_20261224_captures/)).
Its arms are described there: a 1,120-byte or 1 MiB body; no unread
bytes, 4,096 sent with the request (`before`), or 4,096 sent late after
reading up to a tail of 4,096 or 262,144 bytes (`after`); and a `plain`,
`shut` or `drain` close. Part 1 is the two ends alone, 20 requests an
arm. Part 2 starts the tor named on its command line with a fresh data
directory, publishes one onion over a TCP loopback target and one over a
Unix-socket target (mode 0600 in a 0700 directory), and makes 10
requests an arm through that tor's SOCKS port.

The tor is `/usr/local/bin/tor` from FreeBSD's quarterly package
repository, installed for the Tor lane's `TB-14` work and shared for
this run. The probe started it as its own process. The managed Tor's
supervisor did not launch it here: that launch is `TB-14`'s own test.

## Environment

| | FreeBSD |
| --- | --- |
| Machine | the estate's FreeBSD host, amd64 |
| Kernel | FreeBSD 15.1-RELEASE-p6 |
| Python | 3.12.15 |
| Tor | 0.4.9.13, FreeBSD's quarterly package |
| `unix_close.py` | 07:57:53Z to 08:28:41Z, both parts; part 2 from 08:04:08Z |

The probe ran at `nice 10`. The host's resident testnet node ran
beside it, untouched.

## Results

Whole bodies out of requests made. "Least" is the shortest body any
request of the row got.

### The packaged tor and a Unix-socket target

- `ADD_ONION` answered `250 OK` for both targets, and the tor logged the
  upload of both descriptors.
- Every request through the Unix target reached the server and got a
  body: 251,727,014 body bytes crossed the tor over the run.
- Every arm with no unread bytes was whole: 10 of 10, both sizes, both
  targets, every close.
- The tor logged one warning, that its control port had no
  authentication. That is the probe's configuration, a fresh data
  directory with no cookie, and not the package's.

### Through the packaged tor (part 2)

| Unread bytes | Close | TCP target, 1,120 | TCP target, 1 MiB | Unix target, 1,120 | Unix target, 1 MiB |
| --- | --- | --- | --- | --- | --- |
| none | any | 10/10 | 10/10 | 10/10 | 10/10 |
| before | any | 10/10 | 10/10 | 10/10 | 10/10 |
| after, 4,096 unread, tail 4,096 | any | — | 10/10, reset after the body | — | 10/10, reset after the body |
| after, 4,096 unread, tail 262,144 | plain | — | 10/10 | — | 9/10, least 982,950 |
| after, 4,096 unread, tail 262,144 | shut | — | 10/10 | — | 10/10 |
| after, 4,096 unread, tail 262,144 | drain | — | 10/10 | — | 10/10 |

The late-byte arms use the 1 MiB body only. In every late-byte request
the server had closed before the late bytes were sent.

### The two ends alone (part 1)

Every arm was whole, 20 of 20, over both transports: the same as the
earlier record's FreeBSD run. The late write over the Unix socket fails
(`EPIPE`) after a whole body, and over TCP the read ends in a reset
after a whole body.

## What it says

1. **FreeBSD's packaged tor serves a Unix-socket target.** It connects
   to the socket and carries the fetch, where the pinned Windows Tor
   does not. The FreeBSD Tor item of the pre-flight holds, and `SH-4`'s
   Unix target stands on FreeBSD as on Linux and macOS.
2. **A close with unread bytes costs nothing through this tor.** The
   `before` rows are whole on both targets, as macOS's were through its
   pinned Tor; on Linux the same rows lost the end of the body. The
   loss is Linux's, and the drain stays on every Unix path because one
   endpoint serves all three (`SERVE_TARGET_SOCKET.md` §5.3).
3. **A byte sent after the stream has ended can still cost its sender
   the end of the body.** One request in 10 did, with a plain close and
   262,144 bytes still to read. That is the case `RQP-10` rules out: the
   holder reads every acknowledgement it is owed before it ends the
   stream.

## What this run does not cover

- **The control.** `unix_close.py`'s control that the probe can see a
  loss, TCP closed plainly with unread bytes, shows none on FreeBSD, in
  either part. That is FreeBSD's close, as the earlier record found with
  the two ends alone: the same file shows the loss on Linux, and this
  run's one late-byte loss shows the probe reporting it here.
- **The supervisor's launch.** The managed Tor's supervisor launching
  the packaged tor is `TB-14`'s test, not this one.
- **The Rust endpoint.** The probe's server is Python. The build's own
  test of the close is owed with the cutover.
- **A slow peer.** Every request read at the speed of the circuit.

## Captures

[`serve_target_freebsd_tor_20261225_captures/`](serve_target_freebsd_tor_20261225_captures/):
`unix-close-freebsd-tor.txt`, the probe's output as written on the host
and copied off; and `SHA256SUMS`. The probe is in
[`serve_target_close_20261224_captures/`](serve_target_close_20261224_captures/).
