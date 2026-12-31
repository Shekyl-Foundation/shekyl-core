// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where the serving socket is bound, and the forward the onion publishes
//! (`SERVE_TARGET_SOCKET.md` `SH-6`, `SH-7`, §4.6).
//!
//! The plan is decided before anything is pinned or bound. On a Unix system
//! the port line is measured then, and the bind listens at that path. On
//! Windows the forward is the loopback address the bind assigns.

use std::path::PathBuf;

#[cfg(unix)]
use shekyl_owner_socket::OwnerSocketRefusal;
use shekyl_p_serve::ServePlace;
use shekyl_p_serve::ServeTarget;
#[cfg(unix)]
use shekyl_p_serve::{ServeSocketDir, ServeSocketName};
#[cfg(unix)]
use shekyl_tor_control_client::control::{PortLinePath, PortLinePathError};
use shekyl_tor_supervisor::Forward;

use super::host::{HostError, PersonaServing};

/// Which directory the serving socket is bound in
/// (`SERVE_TARGET_SOCKET.md` `SH-6`, §4.3).
///
/// Either names a candidate only: the host asserts the directory is this
/// account's alone before it binds, and a directory that fails is a start
/// failure. On Windows the endpoint listens on a loopback port (`SH-5`) and
/// this is not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeSocketPlace {
    /// The account's session directory, as the platform gives it
    /// (`shekyl_os_account::session_dir`): the directory the owner's RPC
    /// socket uses when the host names none.
    Session,
    /// The directory the hosting process was given for the owner's socket
    /// (the wallet RPC's `rpc-socket-file`): the way forward for a host
    /// with no session.
    Named(PathBuf),
}

/// Why the serving socket was not made (`SERVE_TARGET_SOCKET.md` §4.6), in
/// the operator's terms: one keyword each, and no path, socket name or
/// directory in any of them (hard invariant 5; Rick, 2026-12-28).
///
/// Four are the keywords the persona's Tor already uses for the same fault
/// ([`crate::InstanceFault`]), each with its one meaning: [`Self::Exposed`]
/// a directory the wallet uses is open to other accounts,
/// [`Self::HeldElsewhere`] another program holds what this wallet would
/// serve from, [`Self::Unusable`] a directory the wallet needs cannot be
/// used, and [`Self::Internal`] a fault in the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeSocketFault {
    /// The account has no session directory, and no directory for the
    /// socket was named.
    SessionMissing,
    /// The socket's path is longer than this system's socket address holds.
    PathLong,
    /// The socket's directory has a byte the onion's port line cannot carry.
    PathByte,
    /// Other accounts can enter the socket's directory.
    Exposed,
    /// A live server answers at the socket's path. The name is derived
    /// from the onion, so it is this persona served by another program on
    /// this computer.
    HeldElsewhere,
    /// Something at the socket's path is kept: not a socket, another
    /// account's socket, or a socket whose server did not say whether it
    /// is gone.
    PathTaken,
    /// The socket's directory cannot be used: it is missing, unreadable, a
    /// link, not a directory or another account's; or making, binding or
    /// listening on the socket failed, or a stale socket there could not be
    /// removed.
    Unusable,
    /// A path that is not absolute, or one with no directory. The wallet
    /// makes both places absolute itself, so this is a fault in the wallet.
    Internal,
}

#[cfg(unix)]
impl ServeSocketFault {
    pub(crate) fn of_port_line(error: &PortLinePathError) -> Self {
        match error {
            PortLinePathError::TooLong { .. } => Self::PathLong,
            PortLinePathError::Byte => Self::PathByte,
            PortLinePathError::NotAbsolute => Self::Internal,
        }
    }

    pub(crate) fn of_refusal(refusal: &OwnerSocketRefusal) -> Self {
        use shekyl_os_account::directory::AccountAloneFault;
        use shekyl_owner_socket::SocketRefusal;
        match refusal {
            OwnerSocketRefusal::NoDirectory => Self::Internal,
            OwnerSocketRefusal::Directory(AccountAloneFault::OthersCanEnter { .. }) => {
                Self::Exposed
            }
            // Another server bound the path between the decision and this
            // bind: the same fact as one that answered the probe.
            OwnerSocketRefusal::Socket(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                Self::HeldElsewhere
            }
            OwnerSocketRefusal::Directory(AccountAloneFault::Walk(_))
            | OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(_))
            | OwnerSocketRefusal::Socket(_) => Self::Unusable,
            OwnerSocketRefusal::Path(SocketRefusal::Answers) => Self::HeldElsewhere,
            OwnerSocketRefusal::Path(
                SocketRefusal::NotASocket
                | SocketRefusal::NotThisAccounts(_)
                | SocketRefusal::Unknown(_),
            ) => Self::PathTaken,
        }
    }
}

/// Where the endpoint will bind, and what its onion will forward to once
/// the bind has returned.
pub(crate) struct ServePlan {
    place: ServePlace,
    #[cfg(unix)]
    line: PortLinePath,
}

impl ServePlan {
    /// Where the endpoint binds.
    pub(crate) fn place(&self) -> &ServePlace {
        &self.place
    }

    /// The onion's forward, once `target` is what the bind returned.
    ///
    /// On a Unix system the path was measured before the bind, and the
    /// bind listens at that path. A target that is not that path is a bind
    /// that did not keep its place.
    pub(crate) fn forward(&self, target: &ServeTarget) -> Forward {
        #[cfg(unix)]
        {
            assert_eq!(
                target.path(),
                self.line.as_path(),
                "the endpoint bound a path other than the one measured for its onion"
            );
            Forward::Unix(self.line.clone())
        }
        // On Windows the loopback port serves only the Tor its target
        // holds, and each launch holds the Tor it spawns there (`SH-14`).
        #[cfg(windows)]
        {
            let _measured = self;
            Forward::TorOnly {
                at: target.addr(),
                listener: shekyl_tor_control_client::control::ServingListener::serving(
                    target.served_tor().clone(),
                ),
            }
        }
    }
}

/// The socket the persona's endpoint binds, and on a Unix system the port
/// line its onion publishes it with.
///
/// The path is measured against the port line before the directory is
/// asserted and before anything is bound, so a path the line cannot carry
/// is its own refusal, never a truncated bind.
#[cfg(unix)]
pub(crate) fn plan(serving: &PersonaServing) -> Result<ServePlan, HostError> {
    let dir = socket_directory(&serving.socket_place, shekyl_os_account::session_dir)?;
    let name = ServeSocketName::derive(&serving.network_name, &serving.identity.public_key());
    let line = PortLinePath::new(&dir.join(name.file_name())).map_err(HostError::PortLine)?;
    let dir = ServeSocketDir::assert(&dir)
        .map_err(|fault| HostError::Socket(OwnerSocketRefusal::Directory(fault)))?;
    Ok(ServePlan {
        place: ServePlace::socket(dir, name),
        line,
    })
}

/// A loopback port (`SH-5`): nothing to measure and nothing to assert.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // the Unix plan refuses; one call site
pub(crate) fn plan(_serving: &PersonaServing) -> Result<ServePlan, HostError> {
    Ok(ServePlan {
        place: ServePlace::loopback(),
    })
}

/// The directory the socket goes in: the one the operator named, or the
/// account's session directory, which `session` finds and is asked for only
/// when the place is the session's. No session directory is its own refusal
/// (§4.6), never a second directory tried (`SH-9`).
#[cfg(unix)]
fn socket_directory(
    place: &ServeSocketPlace,
    session: impl FnOnce() -> Option<PathBuf>,
) -> Result<PathBuf, HostError> {
    match place {
        ServeSocketPlace::Session => session().ok_or(HostError::NoSessionDirectory),
        ServeSocketPlace::Named(dir) => Ok(dir.clone()),
    }
}

#[cfg(all(test, unix))]
mod socket_directory_tests {
    use super::{socket_directory, ServeSocketPlace};
    use crate::host::HostError;

    /// §4.6's first row: an account with no session directory refuses the
    /// start with its own variant, and no other directory is tried. A
    /// directory the operator named is taken as it is, and the session's is
    /// not looked for. Red edit: fall back to the system's temporary
    /// directory when there is no session directory.
    #[test]
    fn no_session_directory_refuses_and_a_named_one_is_not_looked_past() {
        assert!(matches!(
            socket_directory(&ServeSocketPlace::Session, || None),
            Err(HostError::NoSessionDirectory)
        ));
        let named = std::path::PathBuf::from("/named/by/the/operator");
        let found = socket_directory(&ServeSocketPlace::Named(named.clone()), || {
            panic!("the session directory is not asked for")
        })
        .expect("a named directory");
        assert_eq!(found, named);
    }
}

#[cfg(all(test, unix))]
mod refusal_words_tests {
    use std::io::{Error, ErrorKind};

    use shekyl_owner_socket::{OwnerSocketRefusal, SocketRefusal};

    use super::ServeSocketFault as F;
    use crate::host::HostError;

    /// The line the serving task logs for a refused socket is this error's
    /// `Display`, and it names no path, whatever the refusal's own text
    /// holds (hard invariant 5). Red edit: say `Socket`'s refusal by
    /// `{refusal:?}` again.
    #[test]
    fn a_refused_socket_start_names_no_path() {
        const PATH: &str = "/run/user/1000/shekyl-serve-0123456789abcdef01234567.sock";
        for refusal in [
            OwnerSocketRefusal::Socket(Error::new(
                ErrorKind::WouldBlock,
                format!("another start held {PATH}"),
            )),
            OwnerSocketRefusal::Path(SocketRefusal::Unknown(PATH.to_owned())),
            OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(PATH.to_owned())),
        ] {
            let line = HostError::Socket(refusal).to_string();
            assert!(!line.contains("/run"), "{line}");
            assert!(!line.contains("shekyl-serve-"), "{line}");
        }
    }

    /// Every way the socket is refused says its one cause keyword. The
    /// cases are every arm of the refusal, so a new arm without a place
    /// here is a new arm whose keyword nobody chose. Red edit: map
    /// `OthersCanEnter` to `Unusable`, or the late bind's `AddrInUse` to
    /// `Unusable`.
    #[test]
    fn each_refusal_says_its_one_cause() {
        use shekyl_os_account::directory::{AccountAloneFault, DirectoryFault};
        use shekyl_tor_control_client::control::PortLinePathError;

        let walk = |fault| {
            HostError::Socket(OwnerSocketRefusal::Directory(AccountAloneFault::Walk(
                fault,
            )))
        };
        let cases = [
            (HostError::NoSessionDirectory, F::SessionMissing),
            (
                HostError::PortLine(PortLinePathError::TooLong { limit: 107 }),
                F::PathLong,
            ),
            (HostError::PortLine(PortLinePathError::Byte), F::PathByte),
            (
                HostError::PortLine(PortLinePathError::NotAbsolute),
                F::Internal,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::NoDirectory),
                F::Internal,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Directory(
                    AccountAloneFault::OthersCanEnter { mode: 0o755 },
                )),
                F::Exposed,
            ),
            (walk(DirectoryFault::Missing), F::Unusable),
            (
                walk(DirectoryFault::Unreadable(Error::from(
                    ErrorKind::PermissionDenied,
                ))),
                F::Unusable,
            ),
            (walk(DirectoryFault::SymbolicLink), F::Unusable),
            (walk(DirectoryFault::NotADirectory), F::Unusable),
            (
                walk(DirectoryFault::OwnedBy {
                    uid: 0,
                    account: 1000,
                }),
                F::Unusable,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::Answers)),
                F::HeldElsewhere,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Socket(Error::from(
                    ErrorKind::AddrInUse,
                ))),
                F::HeldElsewhere,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::NotASocket)),
                F::PathTaken,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::NotThisAccounts(0))),
                F::PathTaken,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::Unknown(
                    String::new(),
                ))),
                F::PathTaken,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(
                    String::new(),
                ))),
                F::Unusable,
            ),
            (
                HostError::Socket(OwnerSocketRefusal::Socket(Error::from(
                    ErrorKind::PermissionDenied,
                ))),
                F::Unusable,
            ),
        ];
        for (error, cause) in cases {
            assert_eq!(error.socket_fault(), Some(cause), "{error:?}");
            assert_eq!(error.tor_fault(), None, "{error:?}");
        }
    }
}
