// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Unix socket path a Tor `Port=` line can carry.
//!
//! The renderer writes the path unquoted, and `Port=` splits the virtual
//! port from its target at a comma, so [`PortLinePath::new`] is the one
//! check. It does not say that a socket is there or whose it is.

use std::path::Path;

/// The bytes a [`PortLinePath`] may hold beyond its terminator: the
/// capacity of `sockaddr_un.sun_path` on this target, less the
/// terminating NUL (`SERVE_TARGET_SOCKET.md` §4.1).
pub const PORT_LINE_PATH_MAX_BYTES: usize = if cfg!(target_os = "linux") {
    108 - 1
} else {
    104 - 1
};

/// A Unix socket path that a `Port=` line can carry: the serving host's
/// target on Linux, macOS and FreeBSD (`SERVE_TARGET_SOCKET.md` `SH-4`).
///
/// An absolute path whose every byte is one of `A-Z a-z 0-9 / . _ -`, no
/// longer than [`PORT_LINE_PATH_MAX_BYTES`].
///
/// It is not an [`super::onion::OnionPort`]. A public `OnionPort` is always
/// a loopback TCP target, so no command built from `OnionPort::loopback`
/// can name this socket; only [`super::onion::UnixAddOnion`] renders one.
#[derive(Clone, PartialEq, Eq)]
pub struct PortLinePath(String);

/// Why a path cannot be a [`PortLinePath`]. Length and character are the
/// same decision: the start fails on either before anything is bound.
///
/// Neither arm carries the path's length or the byte that failed, or where
/// it stands: those are facts about the path, which is derived from the
/// onion, and the refusal reaches the operator's logs (hard invariant 5;
/// Rick, 2026-12-28). The words state the rule the path broke.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortLinePathError {
    /// The path does not start at the root. Tor resolves a relative target
    /// against its own working directory, not the host's.
    NotAbsolute,
    /// The path is longer than the socket address holds on this system.
    TooLong {
        /// [`PORT_LINE_PATH_MAX_BYTES`].
        limit: usize,
    },
    /// A byte outside `A-Z a-z 0-9 / . _ -`.
    Byte,
}

impl std::fmt::Display for PortLinePathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAbsolute => {
                f.write_str("the serving socket's path does not start at the root")
            }
            Self::TooLong { limit } => write!(
                f,
                "the serving socket's path is longer than the {limit} bytes this system's socket address holds"
            ),
            Self::Byte => f.write_str(
                "the serving socket's path has a byte a Tor port line cannot carry; only A-Z, a-z, 0-9, '/', '.', '_' and '-' can go in one",
            ),
        }
    }
}

impl std::error::Error for PortLinePathError {}

impl PortLinePath {
    /// The path, if a `Port=` line can carry it.
    ///
    /// # Errors
    /// [`PortLinePathError`]: which condition the path fails.
    pub fn new(path: &Path) -> Result<Self, PortLinePathError> {
        use std::os::unix::ffi::OsStrExt;

        let bytes = path.as_os_str().as_bytes();
        if bytes.first() != Some(&b'/') {
            return Err(PortLinePathError::NotAbsolute);
        }
        if bytes.len() > PORT_LINE_PATH_MAX_BYTES {
            return Err(PortLinePathError::TooLong {
                limit: PORT_LINE_PATH_MAX_BYTES,
            });
        }
        if !bytes.iter().all(|byte| Self::carries(*byte)) {
            return Err(PortLinePathError::Byte);
        }
        // Every byte is ASCII, so the bytes are a `str`.
        let text = std::str::from_utf8(bytes).expect("every byte is ASCII");
        Ok(Self(text.to_owned()))
    }

    /// Whether a port line can carry `byte` unquoted.
    const fn carries(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// The path as the `Port=` line writes it. Every byte is ASCII.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PortLinePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The socket's name is derived from the persona's onion address
        // (`SH-7`); it is printed only as a path the account already owns.
        f.debug_tuple("PortLinePath").field(&self.0).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{PortLinePath, PortLinePathError, PORT_LINE_PATH_MAX_BYTES};

    /// Each condition of the one check, and the boundary of the length.
    /// Red edit: let `carries` take a comma, and the comma case passes.
    #[test]
    fn a_port_line_path_refuses_what_the_line_cannot_carry() {
        use std::path::Path;

        assert_eq!(
            PortLinePath::new(Path::new("run/user/1/s.sock")),
            Err(PortLinePathError::NotAbsolute)
        );
        for path in ["/run/user/1/a,b.sock", "/run/user/1/a b.sock", "/tmp/a:b"] {
            assert_eq!(
                PortLinePath::new(Path::new(path)),
                Err(PortLinePathError::Byte),
                "{path}"
            );
        }
        let fits = format!("/{}", "a".repeat(PORT_LINE_PATH_MAX_BYTES - 1));
        assert!(PortLinePath::new(Path::new(&fits)).is_ok());
        let over = format!("/{}", "a".repeat(PORT_LINE_PATH_MAX_BYTES));
        assert_eq!(
            PortLinePath::new(Path::new(&over)),
            Err(PortLinePathError::TooLong {
                limit: PORT_LINE_PATH_MAX_BYTES,
            })
        );
    }

    /// The refusal's words state the rule and carry nothing of the path:
    /// not its length, not the byte that failed, not where it stood (hard
    /// invariant 5). Red edit: say a length past the limit in the length words.
    #[test]
    fn a_port_line_refusal_says_the_rule_not_the_path() {
        use std::path::Path;

        let over = format!("/{}", "a".repeat(PORT_LINE_PATH_MAX_BYTES));
        let long = PortLinePath::new(Path::new(&over))
            .expect_err("over the limit")
            .to_string();
        assert!(
            long.contains(&PORT_LINE_PATH_MAX_BYTES.to_string()),
            "{long}"
        );
        assert!(
            !long.contains(&(PORT_LINE_PATH_MAX_BYTES + 1).to_string()),
            "{long}"
        );
        let byte = PortLinePath::new(Path::new("/run/user/1/a,b.sock"))
            .expect_err("a comma")
            .to_string();
        assert!(!byte.contains("0x2c") && !byte.contains("13"), "{byte}");
        assert!(byte.contains("A-Z, a-z, 0-9"), "{byte}");
    }
}
