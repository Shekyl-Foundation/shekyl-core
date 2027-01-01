// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where the serving endpoint listens (`SERVE_TARGET_SOCKET.md` `SH-4` to
//! `SH-8`).
//!
//! On Linux, macOS and FreeBSD the endpoint listens on a Unix stream socket
//! and on nothing else: a [`ServeSocketName`] derived from the persona,
//! inside a [`ServeSocketDir`] that is this account's alone. On Windows it
//! listens on a loopback TCP port, because the pinned Windows Tor does not
//! connect to a Unix socket (`SH-5`). Either way the bind is the only
//! constructor of the [`ServeTarget`] it returns, so a Unix build holds no
//! TCP target it could fall back to (`SH-9`).
//!
//! On Windows the loopback port is reachable by every local process, so a
//! connection is served only when its other end belongs to the Tor the
//! host launched (`SH-14`, `shekyl_win_sec::ServedTor`). The accept loop
//! admits each connection before it takes a served slot. One that fails
//! the check is closed before anything is read or written.
//!
//! Every accepted connection gets the effective send buffer of
//! [`crate::serve::EffectiveSendBuffer::ruled`] before its first write
//! (§5.2): the size is set on each socket and does not rest on whether a
//! listener's size is inherited.

use std::io;
#[cfg(windows)]
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};

use shekyl_network::envelope::NameDomain;
use shekyl_network::NameId;
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(unix)]
use shekyl_os_account::directory::{account_alone, AccountAloneFault};
#[cfg(unix)]
use shekyl_owner_socket::{bind_owner_only_socket, BoundSocket, OwnerSocketRefusal};

use crate::serve::{EffectiveSendBuffer, InstalledSendBufferError};

/// The domain of [`ServeSocketName::derive`] (`SERVE_TARGET_SOCKET.md`
/// `SH-7`): the onion key framed under the network's name (`NI-R15`,
/// `NI-R17`). The name, not the genesis-derived id: the key is derived
/// before any genesis, and a persona's onion outlives a change of genesis,
/// so two hosts for one persona on two chains of one network meet at one
/// path and the second is refused. Its own row in
/// `CRYPTO_DOMAIN_REGISTRY.tsv`: the rendezvous name answers "where does a
/// client find this daemon", and this name answers nothing for a client.
pub const SERVE_SOCKET_NAME: NameDomain<1> = NameDomain::new(b"shekyl/serve-socket-name-v1");

/// Length of the onion address's public key the name is derived from: the
/// 32-byte v3 key.
pub const SERVE_SOCKET_ONION_KEY_LEN: usize = 32;

/// Bytes of the digest a [`ServeSocketName`] keeps; written as twice as many
/// hexadecimal digits.
pub const SERVE_SOCKET_NAME_DIGEST_LEN: usize = 12;

const NAME_PREFIX: &str = "shekyl-serve-";
const NAME_SUFFIX: &str = ".sock";

/// Length of a [`ServeSocketName`]'s file name in bytes. Fixed, which is
/// what lets a directory's bound be a constant (§4.3).
pub const SERVE_SOCKET_FILE_NAME_LEN: usize =
    NAME_PREFIX.len() + 2 * SERVE_SOCKET_NAME_DIGEST_LEN + NAME_SUFFIX.len();

const _: () = assert!(
    SERVE_SOCKET_FILE_NAME_LEN == 42,
    "§4.3's bound counts 42 bytes"
);

/// The serving socket's file name: `shekyl-serve-<24 hexadecimal
/// digits>.sock` (`SH-7`).
///
/// Derived, not readable: nothing a person typed becomes a path component,
/// and the length is fixed. The same persona under the same network name has
/// the same name at every start, and on every chain of that name, so a
/// start recognises its own stale socket and a second host for one persona
/// under one account meets the first at one path and is refused (`SH-8`). The name exists only inside a directory
/// the host has verified is this account's alone ([`ServeSocketDir`],
/// `SH-Q3`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServeSocketName([u8; SERVE_SOCKET_NAME_DIGEST_LEN]);

impl ServeSocketName {
    /// The name of the persona whose onion key is `onion_public_key`, on the
    /// network whose name is `network_name`.
    ///
    /// [`SERVE_SOCKET_NAME`]'s 32-byte frame of the key under the name; the
    /// first [`SERVE_SOCKET_NAME_DIGEST_LEN`] bytes.
    #[must_use]
    pub fn derive(
        network_name: &NameId,
        onion_public_key: &[u8; SERVE_SOCKET_ONION_KEY_LEN],
    ) -> Self {
        let digest = SERVE_SOCKET_NAME.frame(network_name, [onion_public_key.as_slice()]);
        let mut name = [0u8; SERVE_SOCKET_NAME_DIGEST_LEN];
        name.copy_from_slice(&digest.as_bytes()[..SERVE_SOCKET_NAME_DIGEST_LEN]);
        Self(name)
    }

    /// The file name: `shekyl-serve-<hex>.sock`, lowercase hexadecimal.
    #[must_use]
    pub fn file_name(&self) -> String {
        let mut text = String::with_capacity(SERVE_SOCKET_FILE_NAME_LEN);
        text.push_str(NAME_PREFIX);
        for byte in self.0 {
            text.push(hex_digit(byte >> 4));
            text.push(hex_digit(byte & 0x0f));
        }
        text.push_str(NAME_SUFFIX);
        text
    }
}

impl std::fmt::Debug for ServeSocketName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Derived from a public onion address, and visible only inside a
        // directory this account alone can read; printed as the file name.
        f.debug_tuple("ServeSocketName")
            .field(&self.file_name())
            .finish()
    }
}

/// The lowercase hexadecimal digit for `nibble` (below 16).
fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0x0f)])
}

/// A directory this account alone can enter, where the serving socket may
/// be bound (`SH-6`, `SH-Q3`).
///
/// The only constructor is [`Self::assert`], and the bind takes this value,
/// not a path: there is no form of the bind that takes a bare path. The
/// bind checks the directory again, through the descriptor it holds from
/// the decision through the listen.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeSocketDir(PathBuf);

#[cfg(unix)]
impl ServeSocketDir {
    /// `dir`, once it is this account's alone: not a link, owned by this
    /// account, and not enterable by its group or by others.
    ///
    /// # Errors
    /// [`AccountAloneFault`]: which condition the directory fails. The host
    /// does not adopt a directory that fails: it is a start failure (§4.6).
    pub fn assert(dir: &Path) -> Result<Self, AccountAloneFault> {
        account_alone(dir, shekyl_os_account::effective_uid())?;
        Ok(Self(dir.to_owned()))
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The path the socket called `name` has in this directory.
    #[must_use]
    pub fn socket_path(&self, name: &ServeSocketName) -> PathBuf {
        self.0.join(name.file_name())
    }
}

/// Where a bound endpoint listens: the onion's port target.
///
/// The bind is its only constructor. On a Unix system its only form is the
/// socket path the bind returned; on Windows, the loopback address and the
/// record of the one Tor the endpoint serves there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeTarget(Target);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    #[cfg(unix)]
    Socket(PathBuf),
    #[cfg(windows)]
    Loopback {
        addr: SocketAddr,
        tor: shekyl_win_sec::ServedTor,
    },
}

impl ServeTarget {
    /// The socket's path.
    #[cfg(unix)]
    #[must_use]
    pub fn path(&self) -> &Path {
        match &self.0 {
            Target::Socket(path) => path,
        }
    }

    /// The loopback address.
    #[cfg(windows)]
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        match &self.0 {
            Target::Loopback { addr, .. } => *addr,
        }
    }

    /// The Tor the endpoint serves (`SH-14`). It holds none until the
    /// spawn of the Tor this target is forwarded to holds that Tor in it,
    /// and until then every connection is closed unread.
    #[cfg(windows)]
    #[must_use]
    pub fn served_tor(&self) -> &shekyl_win_sec::ServedTor {
        match &self.0 {
            Target::Loopback { tor, .. } => tor,
        }
    }
}

/// What one bind made: where its endpoint listens, and on a Unix system
/// the socket file itself, which only that endpoint's stop removes
/// ([`remove_socket`]). On Windows the loopback port closes with its
/// listener, so there is nothing more.
#[derive(Debug)]
pub(crate) struct Bound {
    target: ServeTarget,
    #[cfg(unix)]
    socket: BoundSocket,
}

impl Bound {
    /// Where the endpoint listens.
    pub(crate) fn target(&self) -> &ServeTarget {
        &self.target
    }
}

/// Why the endpoint bound nothing.
#[derive(Debug)]
pub enum BindRefused {
    /// The owner-only socket could not be bound: its directory, what was at
    /// its path, or the socket itself (`SH-8`, §4.6).
    #[cfg(unix)]
    Socket(OwnerSocketRefusal),
    /// The listener could not be created or handed to the runtime.
    Io(io::Error),
}

impl std::fmt::Display for BindRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(unix)]
            Self::Socket(refusal) => {
                write!(
                    f,
                    "the serving socket was not bound: {}",
                    SocketRefusalWords(refusal)
                )
            }
            Self::Io(error) => write!(f, "the serving listener was not created: {error}"),
        }
    }
}

impl std::error::Error for BindRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(unix)]
            Self::Socket(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

/// What a refused serving socket is, in words that name no path.
///
/// The socket's name is derived from the onion, and its directory is the
/// account's, so neither is said in a log line or an alarm (`SH-4`, hard
/// invariant 5). The refusal's own free text is never passed on: an
/// operating-system error is said by its kind, whose words are fixed, and
/// a probe's or a removal's reason is left out, because the layer below
/// is free to put a path in either. A refusal that gains an arm is a
/// compile error here, not a path in a log.
#[cfg(unix)]
pub struct SocketRefusalWords<'a>(pub &'a OwnerSocketRefusal);

#[cfg(unix)]
impl std::fmt::Display for SocketRefusalWords<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use shekyl_os_account::directory::DirectoryFault;
        use shekyl_owner_socket::SocketRefusal;
        match self.0 {
            OwnerSocketRefusal::NoDirectory => f.write_str("its path has no directory"),
            OwnerSocketRefusal::Directory(AccountAloneFault::OthersCanEnter { mode }) => write!(
                f,
                "its directory has mode {mode:04o}, so other accounts can enter it"
            ),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(fault)) => match fault {
                DirectoryFault::Missing => f.write_str("its directory does not exist"),
                DirectoryFault::Unreadable(error) => {
                    write!(f, "its directory cannot be read ({})", error.kind())
                }
                DirectoryFault::SymbolicLink => f.write_str("its directory is a symbolic link"),
                DirectoryFault::NotADirectory => {
                    f.write_str("its directory's path is not a directory")
                }
                DirectoryFault::OwnedBy { uid, account } => write!(
                    f,
                    "its directory is owned by uid {uid}, not by this account (uid {account})"
                ),
            },
            OwnerSocketRefusal::Path(SocketRefusal::Answers) => {
                f.write_str("a live server answers at its path")
            }
            OwnerSocketRefusal::Path(SocketRefusal::NotASocket) => {
                f.write_str("something other than a socket is at its path, and it is kept")
            }
            OwnerSocketRefusal::Path(SocketRefusal::NotThisAccounts(uid)) => write!(
                f,
                "a socket another account owns (uid {uid}) is at its path, and it is kept"
            ),
            OwnerSocketRefusal::Path(SocketRefusal::Unknown(_)) => f.write_str(
                "whether a server still holds the socket at its path is not known, and it is kept",
            ),
            OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(_)) => {
                f.write_str("a stale socket at its path could not be removed")
            }
            OwnerSocketRefusal::Socket(error) => write!(
                f,
                "making, binding or listening on it failed ({})",
                error.kind()
            ),
        }
    }
}

/// A listener the accept loop takes connections from.
pub(crate) trait Accepting: Send + Sync + 'static {
    /// One accepted connection, not yet admitted. Nothing reads or writes
    /// it: only [`Self::admit`] turns it into a [`Self::Stream`].
    type Accepted: Send + 'static;

    /// One admitted connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The next connection.
    fn accept(&self) -> impl std::future::Future<Output = io::Result<Self::Accepted>> + Send;

    /// Admit `accepted` before it is served: the stream to serve, or
    /// `None` for one this listener does not serve. The caller drops that
    /// one, closed with nothing read and nothing written, and does not
    /// give it a served slot.
    ///
    /// # Errors
    ///
    /// The check itself failed; the connection is not served.
    fn admit(
        accepted: Self::Accepted,
    ) -> impl std::future::Future<Output = io::Result<Option<Self::Stream>>> + Send;

    /// Set the effective send buffer on `stream` before its first write.
    ///
    /// [`InstalledSendBufferError::PeerGone`] is a connection whose peer
    /// closed before the install; the accept loop does not count it.
    fn install_send_buffer(stream: &Self::Stream) -> Result<(), InstalledSendBufferError>;
}

#[cfg(unix)]
impl Accepting for tokio::net::UnixListener {
    type Accepted = tokio::net::UnixStream;
    type Stream = tokio::net::UnixStream;

    async fn accept(&self) -> io::Result<Self::Accepted> {
        tokio::net::UnixListener::accept(self)
            .await
            .map(|(stream, _peer)| stream)
    }

    /// Every connection: only this account's processes can reach the
    /// socket (`SH-4`).
    async fn admit(accepted: Self::Accepted) -> io::Result<Option<Self::Stream>> {
        Ok(Some(accepted))
    }

    fn install_send_buffer(stream: &Self::Stream) -> Result<(), InstalledSendBufferError> {
        EffectiveSendBuffer::ruled()
            .apply(&socket2::SockRef::from(stream))
            .map(|_installed| ())
    }
}

/// The Windows listener: a loopback port, and the Tor it serves (`SH-14`).
#[cfg(windows)]
pub(crate) struct TorOnlyListener {
    listener: tokio::net::TcpListener,
    tor: shekyl_win_sec::ServedTor,
}

/// A connection the Windows listener accepted and has not admitted. It is
/// not a stream: nothing can read or write it before [`Accepting::admit`].
#[cfg(windows)]
pub(crate) struct Unadmitted {
    stream: tokio::net::TcpStream,
    tor: shekyl_win_sec::ServedTor,
}

#[cfg(windows)]
impl Accepting for TorOnlyListener {
    type Accepted = Unadmitted;
    type Stream = tokio::net::TcpStream;

    async fn accept(&self) -> io::Result<Self::Accepted> {
        // The peer address is dropped here: it is a forensic surface and
        // nothing in the endpoint may record it. The admission reads it
        // from the socket again, and drops it.
        self.listener
            .accept()
            .await
            .map(|(stream, _peer)| Unadmitted {
                stream,
                tor: self.tor.clone(),
            })
    }

    /// Served only when the other end is the held Tor (`SH-14`): exactly
    /// one row in the system's connection table, owned by that Tor, alive.
    /// The lookup blocks for a millisecond or two, so it runs on the
    /// blocking pool.
    async fn admit(accepted: Self::Accepted) -> io::Result<Option<Self::Stream>> {
        let Unadmitted { stream, tor } = accepted;
        // A connection whose ends cannot be read is one whose peer has
        // gone: not served, and not the listener failing.
        let (Ok(peer), Ok(listener)) = (stream.peer_addr(), stream.local_addr()) else {
            return Ok(None);
        };
        let admission = tokio::task::spawn_blocking(move || tor.admits(peer, listener))
            .await
            .map_err(io::Error::other)??;
        Ok((admission == shekyl_win_sec::Admission::Tor).then_some(stream))
    }

    fn install_send_buffer(stream: &Self::Stream) -> Result<(), InstalledSendBufferError> {
        EffectiveSendBuffer::ruled()
            .apply(&socket2::SockRef::from(stream))
            .map(|_installed| ())
    }
}

/// Bind the serving socket `name` in `dir` (`SH-4`, `SH-8`).
///
/// Through `shekyl-owner-socket`'s one bind: the directory is checked again
/// through a held descriptor, a stale socket of this account is removed,
/// a live one or anything else at the path refuses the start, and the
/// socket is narrowed to the owner before it listens.
#[cfg(unix)]
pub(crate) fn bind_socket(
    dir: &ServeSocketDir,
    name: &ServeSocketName,
) -> Result<(tokio::net::UnixListener, Bound), BindRefused> {
    let path = dir.socket_path(name);
    let listener = bind_owner_only_socket(&path).map_err(BindRefused::Socket)?;
    let (listener, socket) = listener.into_tokio_bound().map_err(BindRefused::Io)?;
    Ok((
        listener,
        Bound {
            target: ServeTarget(Target::Socket(path)),
            socket,
        },
    ))
}

/// Bind an ephemeral loopback port (`SH-5`): `127.0.0.1:0`, never a
/// routable interface and never a wildcard. The listener serves only the
/// Tor its target's record holds, and the record holds none yet (`SH-14`).
#[cfg(windows)]
pub(crate) async fn bind_loopback() -> Result<(TorOnlyListener, Bound), BindRefused> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(BindRefused::Io)?;
    let addr = listener.local_addr().map_err(BindRefused::Io)?;
    let tor = shekyl_win_sec::ServedTor::empty();
    Ok((
        TorOnlyListener {
            listener,
            tor: tor.clone(),
        },
        Bound {
            target: ServeTarget(Target::Loopback { addr, tor }),
        },
    ))
}

/// Remove the socket `bound`'s bind made when its endpoint stops (`SH-8`),
/// and nothing else: the name this endpoint derived, while it is still the
/// file the bind made (the same device and inode), through the directory
/// held since the bind and under its lock (`BoundSocket::remove`). Another
/// endpoint that bound the name after this one's socket was removed keeps
/// its socket. The directory is shared with the account's other sockets,
/// and it is never listed.
#[cfg(unix)]
pub(crate) fn remove_socket(bound: &Bound) {
    // Every outcome stands. A socket left that is this bind's is a stopped
    // server's, which the next start removes; one that is not this bind's
    // is not this endpoint's to remove.
    drop(bound.socket.remove());
}

#[cfg(test)]
mod tests {
    use super::{ServeSocketName, SERVE_SOCKET_FILE_NAME_LEN};

    /// No refusal's words carry a path, whatever the layer below put in its
    /// free text: every arm whose refusal holds text or an error is built
    /// here with a path in it, and none of the words says it (hard
    /// invariant 5). Red edit: say `Socket`'s error by `{error}` in place of
    /// its kind.
    #[cfg(unix)]
    #[test]
    fn no_refusal_names_a_path() {
        use std::io::{Error, ErrorKind};

        use shekyl_os_account::directory::{AccountAloneFault, DirectoryFault};
        use shekyl_owner_socket::{OwnerSocketRefusal, SocketRefusal};

        use super::{BindRefused, SocketRefusalWords};

        const PATH: &str = "/run/user/1000/shekyl-serve-0123456789abcdef01234567.sock";
        let held = || Error::new(ErrorKind::WouldBlock, format!("another start held {PATH}"));
        let refusals = [
            OwnerSocketRefusal::NoDirectory,
            OwnerSocketRefusal::Directory(AccountAloneFault::OthersCanEnter { mode: 0o755 }),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(DirectoryFault::Missing)),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(DirectoryFault::Unreadable(
                held(),
            ))),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(DirectoryFault::SymbolicLink)),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(DirectoryFault::NotADirectory)),
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(DirectoryFault::OwnedBy {
                uid: 0,
                account: 1000,
            })),
            OwnerSocketRefusal::Path(SocketRefusal::Answers),
            OwnerSocketRefusal::Path(SocketRefusal::NotASocket),
            OwnerSocketRefusal::Path(SocketRefusal::NotThisAccounts(0)),
            OwnerSocketRefusal::Path(SocketRefusal::Unknown(PATH.to_owned())),
            OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(PATH.to_owned())),
            OwnerSocketRefusal::Socket(held()),
        ];
        for refusal in refusals {
            let words = SocketRefusalWords(&refusal).to_string();
            assert!(!words.contains("/run"), "{words}");
            let refused = BindRefused::Socket(refusal).to_string();
            assert!(!refused.contains("/run"), "{refused}");
            assert!(!refused.contains("shekyl-serve-"), "{refused}");
        }
    }

    /// A connection the Unix listener accepted reports the ruled send
    /// buffer once the accept loop's install has run, before anything is
    /// written (`SERVE_TARGET_SOCKET.md` §5.2, `SH-Q4`): the size read back
    /// from the kernel, not the size asked. Red edit: make the Unix
    /// listener's `install_send_buffer` return `Ok(())` without applying;
    /// the socket then reports the kernel's own default.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_accepted_unix_connection_reports_the_ruled_send_buffer() {
        let dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
        let path = dir.path().join("sndbuf.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let (client, accepted) = tokio::join!(
            tokio::net::UnixStream::connect(&path),
            super::Accepting::accept(&listener)
        );
        let _client = client.expect("connect");
        let accepted = accepted.expect("accept");
        <tokio::net::UnixListener as super::Accepting>::install_send_buffer(&accepted)
            .expect("the ruled send buffer installs");
        let reported = socket2::SockRef::from(&accepted)
            .send_buffer_size()
            .expect("read the send buffer back");
        assert_eq!(
            reported,
            crate::serve::EffectiveSendBuffer::ruled().bytes(),
            "the accepted connection's send buffer"
        );
    }

    /// The name's shape: the prefix, 24 lowercase hexadecimal digits, the
    /// suffix, 42 bytes. Red edit: keep 16 bytes of the digest, and the
    /// length fails.
    #[test]
    fn a_serve_socket_name_is_42_bytes_of_carried_characters() {
        let name = ServeSocketName::derive(&shekyl_network::Network::Regtest.name_id(), &[9; 32])
            .file_name();
        assert_eq!(name.len(), SERVE_SOCKET_FILE_NAME_LEN);
        let digits = name
            .strip_prefix("shekyl-serve-")
            .and_then(|rest| rest.strip_suffix(".sock"))
            .expect("prefix and suffix");
        assert_eq!(digits.len(), 24);
        assert!(digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    }

    /// Each input moves the name: a persona on two networks, and two
    /// personas on one, never meet at one path.
    #[test]
    fn the_network_name_and_the_onion_key_each_move_the_name() {
        use shekyl_network::Network;
        let base = ServeSocketName::derive(&Network::Mainnet.name_id(), &[2; 32]);
        assert_ne!(
            base,
            ServeSocketName::derive(&Network::Stagenet.name_id(), &[2; 32])
        );
        assert_ne!(
            base,
            ServeSocketName::derive(&Network::Mainnet.name_id(), &[4; 32])
        );
        assert_eq!(
            base,
            ServeSocketName::derive(&Network::Mainnet.name_id(), &[2; 32])
        );
    }
}
