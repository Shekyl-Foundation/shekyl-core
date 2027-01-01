// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's send buffer (`SERVE_TARGET_SOCKET.md` §5.2, `SH-Q4`).
//!
//! [`SEND_BUFFER_BYTES`] is the size each accepted socket reports. The
//! endpoint installs it on every accepted connection, over the Unix socket
//! and over TCP alike, through [`EffectiveSendBuffer::apply`]: the one
//! `SO_SNDBUF` call, which divides by [`SEND_BUFFER_KERNEL_SCALE`] and reads
//! the size back. A socket that reports another size is not served.

use std::io;

use shekyl_types::SHARD_LENGTH;

/// The send buffer each accepted connection reports: 16,384 bytes (Rick,
/// 2026-12-27, `SH-Q4` amended).
///
/// A full socket is reported writable again only once enough of its buffer
/// has drained, and the pause limit and the pace line read what it then
/// accepts. So the buffer has to drain inside [`super::PAUSE_LIMIT`] at the
/// slowest pace this buffer is sized for: a whole shard in
/// [`super::WRITE_TIMEOUT`], 5,000 bytes a second, which drains 600,000
/// bytes in the pause limit.
///
/// Left alone, Linux grows a TCP buffer to 4 MiB, more than a whole shard:
/// the persona then has most of the body accepted at once and hears nothing
/// for minutes while a slow circuit drains it. A small buffer also keeps the
/// persona from reading, hashing and signing a shard for a requester that
/// has gone: this end's kernel holds no more than this ahead of the peer.
///
/// Through Tor the peer is the host's own Tor, not the requester. This size
/// was selected over the Unix socket (`BA-T64`, 2026-12-27): every fetch at
/// 5,000 bytes a second of link held its slot to the whole-response bound
/// with no stall cut, and at 7,000 one fetch of twelve was a stall cut, on a
/// circuit that paused. The cutover's acceptance run at this size (`BA-T67`,
/// 2026-12-28) met the 7,000 line on both of its holders: no stall cut came
/// below `SH-15`'s pace line. At 5,000 each holder made one stall cut in 15.
/// The cutover was accepted on that result (Rick, 2026-12-28), because no
/// fetch at 5,000 finishes inside the whole-response bound at any size, and
/// `SH-15`'s pause limit and pace line replaced the 30 s stall rule before
/// alpha.14. The working floor through Tor over TCP loopback was
/// measured between 7,000 and 10,000 bytes a second of link (`BA-T62`).
pub(crate) const SEND_BUFFER_BYTES: u32 = 16 * 1024;

/// How many times the kernel multiplies the size passed to `SO_SNDBUF`.
/// Linux doubles it (`socket(7)`). Every other system we ship keeps the
/// size asked.
pub(crate) const SEND_BUFFER_KERNEL_SCALE: u32 = if cfg!(target_os = "linux") { 2 } else { 1 };

const _: () = {
    let pace = SHARD_LENGTH.to_raw() / super::WRITE_TIMEOUT.as_secs();
    // `as`: a `u32` widened, in a const.
    assert!(
        SEND_BUFFER_BYTES as u64 <= pace * super::PAUSE_LIMIT.as_secs(),
        "the send buffer drains inside the pause limit at the slowest pace this buffer is sized for"
    );
    assert!(
        SEND_BUFFER_BYTES.is_multiple_of(SEND_BUFFER_KERNEL_SCALE),
        "the kernel scale divides the send buffer"
    );
};

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveSendBuffer(usize);

/// The size [`EffectiveSendBuffer::apply`] passes to `SO_SNDBUF`.
///
/// Linux doubles it; every other system we ship keeps it. No constructor
/// is public: the only `setsockopt` is [`EffectiveSendBuffer::apply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AskedSendBuffer(usize);

/// Why a byte count is not an [`EffectiveSendBuffer`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveSendBufferError {
    /// Zero is not a buffer.
    Zero,
    /// `bytes` is not a multiple of [`SEND_BUFFER_KERNEL_SCALE`].
    NotMultiple {
        /// The count that was refused.
        bytes: usize,
        /// [`SEND_BUFFER_KERNEL_SCALE`] on this target.
        scale: usize,
    },
}

impl std::fmt::Display for EffectiveSendBufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zero => f.write_str("an effective send buffer is not zero"),
            Self::NotMultiple { bytes, scale } => write!(
                f,
                "an effective send buffer is a multiple of the kernel scale {scale}, not {bytes}"
            ),
        }
    }
}

impl std::error::Error for EffectiveSendBufferError {}

/// What [`EffectiveSendBuffer::apply`] passed, and what the socket then reported.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledSendBuffer {
    asked: AskedSendBuffer,
    reported: usize,
}

/// Why [`EffectiveSendBuffer::apply`] did not install the effective size.
#[doc(hidden)]
#[derive(Debug)]
pub enum InstalledSendBufferError {
    /// The peer had closed the connection, and the socket refused the
    /// install: macOS refuses `SO_SNDBUF` with `EINVAL` on a Unix socket
    /// whose peer has closed (xnu's `sosetoptlock`). A requester that opens
    /// a connection and drops it before the accept does this; the listener
    /// is not failing.
    PeerGone,
    /// `setsockopt` or the read-back failed, and the peer has not gone.
    Io(io::Error),
    /// The socket reported a size other than the effective one.
    Reported {
        /// The size [`EffectiveSendBuffer::apply`] was asked to install.
        effective: usize,
        /// The size passed to `SO_SNDBUF`.
        asked: usize,
        /// The size the socket reported.
        reported: usize,
    },
}

impl std::fmt::Display for InstalledSendBufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerGone => f.write_str(
                "SO_SNDBUF: the peer closed the connection before the send buffer was set",
            ),
            Self::Io(err) => write!(f, "SO_SNDBUF: {err}"),
            Self::Reported {
                effective,
                asked,
                reported,
            } => write!(
                f,
                "the socket reports {reported} bytes of send buffer, not the effective size {effective} (asked {asked})"
            ),
        }
    }
}

impl std::error::Error for InstalledSendBufferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::PeerGone | Self::Reported { .. } => None,
        }
    }
}

/// [`SEND_BUFFER_KERNEL_SCALE`] as a `usize`. It is 1 or 2.
const fn kernel_scale() -> usize {
    // `as`: a `u32` of 1 or 2, widened.
    SEND_BUFFER_KERNEL_SCALE as usize
}

impl EffectiveSendBuffer {
    /// [`SEND_BUFFER_BYTES`]: the size every accepted connection reports.
    #[must_use]
    pub fn ruled() -> Self {
        Self::try_from(usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits usize"))
            .expect("SEND_BUFFER_BYTES is a positive multiple of the kernel scale")
    }

    /// The size the socket reports.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }

    /// The size to pass to `SO_SNDBUF` so the socket reports `self`.
    ///
    /// The effective size divided by [`SEND_BUFFER_KERNEL_SCALE`]. Every
    /// constructor refuses a size the scale does not divide, so this
    /// division is exact.
    #[must_use]
    const fn ask(self) -> AskedSendBuffer {
        AskedSendBuffer(self.0 / kernel_scale())
    }

    /// Set `SO_SNDBUF` so `socket` reports `self`, and read that size back.
    ///
    /// This is the only `setsockopt` for an effective buffer. The ask is
    /// [`Self::ask`] and does not leave this function as a value the caller
    /// can pass. A socket that reports a different size is
    /// [`InstalledSendBufferError::Reported`]. A call that fails on a socket
    /// whose peer has closed is [`InstalledSendBufferError::PeerGone`].
    pub fn apply(
        self,
        socket: &socket2::SockRef<'_>,
    ) -> Result<InstalledSendBuffer, InstalledSendBufferError> {
        let asked = self.ask();
        socket
            .set_send_buffer_size(asked.bytes())
            .map_err(|err| failed(socket, err))?;
        let reported = socket
            .send_buffer_size()
            .map_err(|err| failed(socket, err))?;
        if reported != self.bytes() {
            return Err(InstalledSendBufferError::Reported {
                effective: self.bytes(),
                asked: asked.bytes(),
                reported,
            });
        }
        Ok(InstalledSendBuffer { asked, reported })
    }
}

/// A failed `SO_SNDBUF` call on `socket`: [`InstalledSendBufferError::PeerGone`]
/// if its peer has closed, else the error.
fn failed(socket: &socket2::Socket, err: io::Error) -> InstalledSendBufferError {
    if peer_has_gone(socket) {
        InstalledSendBufferError::PeerGone
    } else {
        InstalledSendBufferError::Io(err)
    }
}

/// Whether `socket`'s peer has closed: a `poll` that does not wait reports
/// `POLLHUP`.
///
/// Read only once a call has failed. On Linux and FreeBSD `POLLHUP` is set
/// when the peer has closed both ways. macOS sets it also for a peer that has only
/// stopped sending, but such a peer's `SO_SNDBUF` succeeds there, so it
/// does not reach this. A `poll` that itself fails is not read as a peer
/// that has gone: the call's error stands.
fn peer_has_gone(socket: &socket2::Socket) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut fds = [PollFd::new(socket, PollFlags::IN | PollFlags::OUT)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).is_ok() && fds[0].revents().contains(PollFlags::HUP)
}

impl AskedSendBuffer {
    const fn bytes(self) -> usize {
        self.0
    }
}

impl InstalledSendBuffer {
    /// The size passed to `SO_SNDBUF`.
    ///
    /// The measurement record writes this. It is not an argument to pass
    /// again: [`EffectiveSendBuffer::apply`] is the install.
    #[must_use]
    pub const fn asked_bytes(self) -> usize {
        self.asked.bytes()
    }

    /// The size the socket reported after [`EffectiveSendBuffer::apply`].
    #[must_use]
    pub const fn reported_bytes(self) -> usize {
        self.reported
    }
}

impl TryFrom<usize> for EffectiveSendBuffer {
    type Error = EffectiveSendBufferError;

    fn try_from(bytes: usize) -> Result<Self, Self::Error> {
        let scale = kernel_scale();
        if bytes == 0 {
            return Err(EffectiveSendBufferError::Zero);
        }
        if !bytes.is_multiple_of(scale) {
            return Err(EffectiveSendBufferError::NotMultiple { bytes, scale });
        }
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        kernel_scale, EffectiveSendBuffer, EffectiveSendBufferError, SEND_BUFFER_BYTES,
        SEND_BUFFER_KERNEL_SCALE,
    };

    #[test]
    fn the_ruled_ask_is_the_effective_size_divided_by_the_kernel_scale() {
        let effective = EffectiveSendBuffer::ruled();
        let scale = kernel_scale();
        assert_eq!(
            effective.bytes(),
            usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits")
        );
        assert_eq!(effective.ask().bytes() * scale, effective.bytes());
        assert_eq!(
            usize::try_from(SEND_BUFFER_KERNEL_SCALE).expect("the scale fits"),
            scale
        );
    }

    /// A socket whose peer has closed reads as gone, and a live one does
    /// not. Red edit: `peer_has_gone` returns `false`; the closed arm fails.
    #[cfg(unix)]
    #[test]
    fn a_closed_peer_reads_as_gone_and_a_live_one_does_not() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        let ours = socket2::SockRef::from(&ours);
        assert!(!super::peer_has_gone(&ours), "the peer is still open");
        drop(theirs);
        assert!(super::peer_has_gone(&ours), "the peer has closed");
    }

    #[test]
    fn zero_is_not_an_effective_send_buffer() {
        assert_eq!(
            EffectiveSendBuffer::try_from(0),
            Err(EffectiveSendBufferError::Zero)
        );
    }

    #[test]
    fn the_kernel_scale_asks_for_one_byte() {
        let scale = kernel_scale();
        let one_unit = EffectiveSendBuffer::try_from(scale).expect("the scale itself divides");
        assert_eq!(one_unit.ask().bytes(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_size_the_kernel_scale_does_not_divide_is_refused() {
        let scale = kernel_scale();
        assert_eq!(scale, 2, "Linux doubles SO_SNDBUF");
        assert_eq!(
            EffectiveSendBuffer::try_from(scale + 1),
            Err(EffectiveSendBufferError::NotMultiple {
                bytes: scale + 1,
                scale,
            })
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn every_positive_count_is_an_effective_send_buffer_where_the_kernel_keeps_the_ask() {
        let scale = kernel_scale();
        assert_eq!(scale, 1, "this target keeps the size asked");
        let off_scale =
            EffectiveSendBuffer::try_from(scale + 1).expect("scale 1 divides every count");
        assert_eq!(off_scale.bytes(), scale + 1);
        assert_eq!(off_scale.ask().bytes(), scale + 1);
    }

    #[test]
    fn apply_makes_the_socket_report_the_effective_size() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("bind a probe socket");
        let effective = EffectiveSendBuffer::ruled();
        let installed = effective
            .apply(&socket2::SockRef::from(&listener))
            .expect("the kernel reports the effective size");
        assert_eq!(installed.reported_bytes(), effective.bytes());
        assert_eq!(installed.asked_bytes() * kernel_scale(), effective.bytes());
    }
}
