// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's send buffer, and the two ways it is installed.
//!
//! [`SEND_BUFFER_BYTES`] is the size the TCP listener passes to `SO_SNDBUF`
//! ([`install_listener_send_buffer`]). The kernel multiplies that ask by
//! [`SEND_BUFFER_KERNEL_SCALE`], so on Linux the socket reports twice the
//! constant. The stall assertion uses that product, because that is the
//! buffer the listener installs today.
//!
//! The serve-pace probe, and the Unix-socket cutover when it lands, name
//! the size the socket should report. `EffectiveSendBuffer::apply` divides
//! by the kernel scale and is the only `SO_SNDBUF` for that size. It is
//! compiled for tests and `bench-internals`. What comes back is the size
//! that was passed and the size the socket reported. The listener does not
//! call `apply` yet: doing so would halve the Linux buffer.

use std::io;

use tokio::net::TcpListener;

use shekyl_types::SHARD_LENGTH;

/// The send buffer asked for on every accepted TCP connection.
///
/// A full socket is reported writable again only once enough of its buffer
/// has drained: on Linux a third, and nothing here relies on less than all
/// of it. So a buffer has to drain inside [`super::WRITE_STALL_TIMEOUT`] at the
/// slowest pace this endpoint serves, or that clock runs out on a peer that
/// never stopped reading. That pace is a whole shard in [`super::WRITE_TIMEOUT`],
/// 5,000 bytes a second, which drains 150,000 bytes in the stall bound.
/// Linux doubles the size asked for (`socket(7)`, `SO_SNDBUF`;
/// [`SEND_BUFFER_KERNEL_SCALE`]), so on Linux the buffer is 131,072 bytes.
///
/// Left alone, Linux grows the buffer to 4 MiB, more than a whole shard.
/// The persona then has most of the body accepted at once and hears nothing
/// for minutes while a slow circuit drains it.
///
/// It is also what keeps the persona from reading, hashing and signing a
/// shard for a requester that has gone: this end's kernel holds no more than
/// this ahead of the peer's.
///
/// **What it does not bound.** The peer's receive buffer is the peer's. One
/// that takes a great deal at once makes its kernel grow that buffer, which
/// then opens its window only after about 260 KB has been read. Such a peer
/// is still cut if it then reads slower than about 9 KB/s. A Tor held to
/// 10 KB/s kept the buffer it started with (measured 2026-12-20, #1928).
///
/// The TCP listener passes this value through unchanged
/// ([`install_listener_send_buffer`]). The serve-pace probe treats the same
/// number as the size the socket should report (`EffectiveSendBuffer::ruled`,
/// tests and `bench-internals`), and the Unix-socket cutover will install
/// that way. Until the cutover, those are different buffers on Linux: the
/// listener's socket reports twice this constant.
pub(crate) const SEND_BUFFER_BYTES: u32 = 64 * 1024;

/// How many times the kernel multiplies the size passed to `SO_SNDBUF`.
/// Linux doubles it (`socket(7)`). Every other system we ship keeps the
/// size asked.
pub(crate) const SEND_BUFFER_KERNEL_SCALE: u32 = if cfg!(target_os = "linux") { 2 } else { 1 };

const _: () = {
    let pace = SHARD_LENGTH.to_raw() / super::WRITE_TIMEOUT.as_secs();
    // The TCP listener asks for `SEND_BUFFER_BYTES` itself. This target's
    // kernel multiplies that ask by `SEND_BUFFER_KERNEL_SCALE`.
    // `as`: each `u32` widened, in a const.
    assert!(
        SEND_BUFFER_KERNEL_SCALE as u64 * SEND_BUFFER_BYTES as u64
            <= pace * super::WRITE_STALL_TIMEOUT.as_secs(),
        "the send buffer drains inside the stall bound at the slowest pace served"
    );
    assert!(
        SEND_BUFFER_BYTES.is_multiple_of(SEND_BUFFER_KERNEL_SCALE),
        "the kernel scale divides the send buffer"
    );
};

/// Pass [`SEND_BUFFER_BYTES`] to `SO_SNDBUF` on the TCP listener.
///
/// The kernel then multiplies that ask by [`SEND_BUFFER_KERNEL_SCALE`].
/// This is not `EffectiveSendBuffer::apply`: that call divides first, and
/// using it here would shrink the Linux buffer. The Unix-socket cutover is
/// what switches the listener.
pub(crate) fn install_listener_send_buffer(listener: &TcpListener) -> io::Result<()> {
    let asked = usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits usize");
    socket2::SockRef::from(listener).set_send_buffer_size(asked)
}

/// The size a socket reports for `SO_SNDBUF` once [`Self::apply`] has set it.
///
/// This is the buffer the stall rule measures. The size passed to
/// `setsockopt` is this divided by [`SEND_BUFFER_KERNEL_SCALE`], and that
/// division stays inside [`Self::apply`]. The serve-pace probe is the caller
/// until the Unix-socket cutover, which calls the same `apply`.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveSendBuffer(usize);

/// The size [`EffectiveSendBuffer::apply`] passes to `SO_SNDBUF`.
///
/// Linux doubles it; every other system we ship keeps it. No constructor
/// is public: the only `setsockopt` is [`EffectiveSendBuffer::apply`].
#[cfg(any(test, feature = "bench-internals"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AskedSendBuffer(usize);

/// Why a byte count is not an [`EffectiveSendBuffer`].
#[cfg(any(test, feature = "bench-internals"))]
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

#[cfg(any(test, feature = "bench-internals"))]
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

#[cfg(any(test, feature = "bench-internals"))]
impl std::error::Error for EffectiveSendBufferError {}

/// What [`EffectiveSendBuffer::apply`] passed, and what the socket then reported.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledSendBuffer {
    asked: AskedSendBuffer,
    reported: usize,
}

/// Why [`EffectiveSendBuffer::apply`] did not install the effective size.
#[cfg(any(test, feature = "bench-internals"))]
#[doc(hidden)]
#[derive(Debug)]
pub enum InstalledSendBufferError {
    /// `setsockopt` or the read-back failed.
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

#[cfg(any(test, feature = "bench-internals"))]
impl std::fmt::Display for InstalledSendBufferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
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

#[cfg(any(test, feature = "bench-internals"))]
impl std::error::Error for InstalledSendBufferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Reported { .. } => None,
        }
    }
}

/// [`SEND_BUFFER_KERNEL_SCALE`] as a `usize`. It is 1 or 2.
#[cfg(any(test, feature = "bench-internals"))]
const fn kernel_scale() -> usize {
    // `as`: a `u32` of 1 or 2, widened.
    SEND_BUFFER_KERNEL_SCALE as usize
}

#[cfg(any(test, feature = "bench-internals"))]
impl EffectiveSendBuffer {
    /// [`SEND_BUFFER_BYTES`], read as the size the socket should report.
    ///
    /// The TCP listener does not use this. It still passes
    /// [`SEND_BUFFER_BYTES`] to `SO_SNDBUF` itself
    /// ([`install_listener_send_buffer`]), and on Linux the socket reports
    /// twice that. The serve-pace probe and the Unix-socket cutover are the
    /// callers that treat the constant as an effective size.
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
    /// [`InstalledSendBufferError::Reported`].
    pub fn apply(
        self,
        socket: &socket2::SockRef<'_>,
    ) -> Result<InstalledSendBuffer, InstalledSendBufferError> {
        let asked = self.ask();
        socket
            .set_send_buffer_size(asked.bytes())
            .map_err(InstalledSendBufferError::Io)?;
        let reported = socket
            .send_buffer_size()
            .map_err(InstalledSendBufferError::Io)?;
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

#[cfg(any(test, feature = "bench-internals"))]
impl AskedSendBuffer {
    const fn bytes(self) -> usize {
        self.0
    }
}

#[cfg(any(test, feature = "bench-internals"))]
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

#[cfg(any(test, feature = "bench-internals"))]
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
        install_listener_send_buffer, kernel_scale, EffectiveSendBuffer, EffectiveSendBufferError,
        SEND_BUFFER_BYTES, SEND_BUFFER_KERNEL_SCALE,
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

    #[tokio::test]
    async fn the_tcp_listener_asks_for_the_constant_and_the_kernel_scales_it() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the listener");
        install_listener_send_buffer(&listener).expect("set SO_SNDBUF");
        let reported = socket2::SockRef::from(&listener)
            .send_buffer_size()
            .expect("read SO_SNDBUF");
        let scale = kernel_scale();
        let constant = usize::try_from(SEND_BUFFER_BYTES).expect("the send buffer fits");
        assert_eq!(reported, scale * constant);
    }
}
