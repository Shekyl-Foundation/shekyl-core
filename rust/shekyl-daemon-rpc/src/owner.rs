// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's leg: dialled before it is published, bound, watched, and
//! removed on a clean exit (`docs/design/RPC_CHANNEL.md` RT-15, RT-16,
//! §7.1).
//!
//! A run-as-me daemon serves its own account on a Unix socket in a
//! directory only that account can reach, or on Windows on a pipe whose
//! random name is recorded in a rendezvous file only that account can read.
//! Every connection on it is the host's administrator
//! ([`crate::authority::Authority::owner`]): the directory's containment,
//! or the pipe's owner-only, session-scoped descriptor, is the
//! authentication, so there is no key on this leg.
//!
//! - **Start-up dial.** Before publishing, an existing socket at the path is
//!   dialled: it answers, so another daemon of this account, network and
//!   instance is running, and this one refuses to start and says so;
//!   nothing listens, so it is stale and replaced; it is not this account's
//!   socket, so it is reported and left alone. A bare "address in use"
//!   cannot tell a live daemon from a leftover file.
//! - **The watch.** The daemon's life is its rendezvous's. If the socket or
//!   its directory goes (the session ended under a daemon left in a
//!   terminal multiplexer, or something removed it), the daemon logs why
//!   and stops cleanly, so a run-as-me daemon stops when its session ends.
//! - **Clean exit** removes the socket before the listener drains, and only
//!   the socket this daemon bound: a path someone has since replaced is not
//!   removed.
//!
//! What the path is, and the checks on its directory, are the walk's
//! ([`shekyl_daemon_config::owner_socket`]); this module only does what the
//! walk checked.

#[cfg(unix)]
pub use unix::{serve_ready, OwnerListener, OwnerSocket, Place, Rendezvous, ServedListener};

#[cfg(not(unix))]
pub use windows::{serve_ready, OwnerListener, OwnerSocket, Place, Rendezvous, ServedListener};

/// How often the watch looks at the rendezvous. A socket removed under a
/// running daemon is noticed within this long.
pub const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Watch the rendezvous every [`WATCH_EVERY`] until `stop`. When it goes,
/// say why and call `gone`, which stops the daemon (`RPC_CHANNEL.md` §7.1:
/// a run-as-me daemon's life is its rendezvous's).
pub async fn watch(
    place: Place,
    gone: std::sync::Arc<dyn Fn() + Send + Sync>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _signal = stop.wait_for(|&stop| stop) => return,
            _tick = every.tick() => {}
        }
        if let Err(why) = place.check() {
            tracing::error!(
                target: "global",
                "the owner's rendezvous {} {why}; the daemon stops, as a daemon run as \
                 its user does when that user's session ends",
                place.path().display()
            );
            gone();
            return;
        }
    }
}

/// The owner's leg on Windows: a pipe with a fresh random name on every
/// start, recorded with the logon session in a rendezvous file in the
/// rendezvous directory (`RPC_CHANNEL.md` §7.1, Rick, 2026-11-12). The
/// start-up dial, the pipe, the atomic record and its removal on a clean
/// exit are the ones every Windows server's pipe has
/// ([`shekyl_rpc_transport::pipe_rendezvous`]); this module names the
/// owner's record and says the refusals in the daemon's diagnostics.
///
/// A scanner that opens the staged record without delete sharing fails its
/// own open while the creating handle holds it; one that holds the old
/// record, or a leftover staged one, is waited for, and one that outstays
/// the wait is `config.replace.held-open`.
#[cfg(not(unix))]
mod windows {
    use std::io;
    use std::path::Path;

    use shekyl_daemon_config::OwnerSocketPlan;
    use shekyl_options::{Code, Diagnostic, Source};
    use shekyl_os_account::private_file::CommitError;
    use shekyl_rpc_rendezvous::RecordKind;
    use shekyl_rpc_transport::pipe_rendezvous::{
        publish, PipePlace, PipePlan, PipeRendezvous, PublishRefusal,
    };
    use shekyl_win_sec::OwnerOnlyPipeListener;

    /// The bound owner's pipe and its published record, not yet served. The
    /// record is declared first, so dropping both removes it before the
    /// pipe closes.
    pub struct OwnerSocket {
        rendezvous: Rendezvous,
        listener: OwnerOnlyPipeListener,
    }

    /// The published record. Dropping it removes the record if it is still
    /// the one this daemon wrote.
    pub type Rendezvous = PipeRendezvous;

    /// Where the record is and what it says: what the watch compares.
    pub type Place = PipePlace;

    /// The owner's pipe as the server accepts on it; a service's console
    /// pipe is accepted the same way ([`crate::channel::console_leg`]).
    pub struct OwnerListener(OwnerOnlyPipeListener);

    impl From<OwnerOnlyPipeListener> for OwnerListener {
        fn from(listener: OwnerOnlyPipeListener) -> Self {
            Self(listener)
        }
    }

    impl OwnerSocket {
        /// Prepare the directories, dial any existing rendezvous, create the
        /// pipe and publish its record
        /// ([`shekyl_rpc_transport::pipe_rendezvous::publish`]). Called
        /// inside the server's runtime: the pipe registers with it.
        ///
        /// # Errors
        ///
        /// - `config.socket.running`: another daemon of this account answers
        ///   at the recorded pipe, or holds it from another logon session;
        /// - `config.socket.impostor`: the record or its pipe is not this
        ///   account's;
        /// - `config.socket-dir.unusable`: a directory fails its check or a
        ///   create failed;
        /// - `config.replace.held-open`: another program held the record, or
        ///   a leftover staged one, open past the wait;
        /// - `config.replace.read-only`: the record's read-only attribute
        ///   refused the replace.
        pub fn bind(plan: &OwnerSocketPlan, network: &str) -> Result<Self, Diagnostic> {
            let published = publish(&PipePlan {
                kind: RecordKind::Owner,
                path: &plan.path,
                dir: &plan.dir,
                data_home: plan.data_home.as_deref(),
            })
            .map_err(|refusal| match refusal {
                PublishRefusal::Running => Diagnostic::new(Code::SocketRunning, Source::Machine)
                    .param("network", network)
                    .param("instance", plan.instance_label())
                    .param("path", plan.path.display().to_string()),
                PublishRefusal::Impostor(found) => {
                    Diagnostic::new(Code::SocketImpostor, Source::Machine)
                        .param("path", plan.path.display().to_string())
                        .param("found", found)
                }
                PublishRefusal::Unusable(found) => {
                    Diagnostic::new(Code::SocketDirUnusable, Source::Machine)
                        .param("path", plan.dir.display().to_string())
                        .param("found", found)
                }
                PublishRefusal::Commit(CommitError::HeldOpen(held)) => {
                    shekyl_daemon_config::replace::held_open_refusal(&held, &plan.dir)
                }
                PublishRefusal::Commit(CommitError::ReadOnly(path)) => {
                    shekyl_daemon_config::replace::read_only_refusal(&path)
                }
                PublishRefusal::Commit(
                    CommitError::Io { error: e, .. } | CommitError::Unsynced(_, e),
                ) => Diagnostic::new(Code::SocketDirUnusable, Source::Machine)
                    .param("path", plan.dir.display().to_string())
                    .param("found", format!("the rendezvous cannot be published: {e}")),
            })?;
            shekyl_rpc_channel_server::files::note_durability(
                &plan.path,
                &published.durability,
                shekyl_rpc_channel_server::Program::DAEMON,
            );
            Ok(Self {
                rendezvous: published.rendezvous,
                listener: published.listener,
            })
        }

        /// The listener to serve, and the rendezvous to watch and remove.
        #[must_use]
        pub fn into_parts(self) -> (OwnerListener, Rendezvous) {
            (OwnerListener(self.listener), self.rendezvous)
        }

        /// The listener in the server's runtime, announced, and the
        /// rendezvous to watch and remove. Called inside that runtime.
        ///
        /// # Errors
        ///
        /// None: the pipe already belongs to this runtime
        /// ([`serve_ready`]).
        pub fn serve(self) -> io::Result<(ServedListener, Rendezvous)> {
            let (listener, rendezvous) = self.into_parts();
            Ok((serve_ready(listener)?, rendezvous))
        }

        /// Where the rendezvous record is.
        #[must_use]
        pub fn path(&self) -> &Path {
            self.rendezvous.path()
        }
    }

    /// The listener as the server accepts on it: the pipe listener itself.
    pub type ServedListener = OwnerListener;

    /// The listener in the server's runtime, announced.
    ///
    /// # Errors
    ///
    /// None: the pipe already belongs to this runtime.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "one signature with Unix, whose socket the runtime can refuse"
    )]
    pub fn serve_ready(listener: OwnerListener) -> io::Result<ServedListener> {
        tracing::info!(
            target: "global",
            "shekyl-daemon-rpc listening on the owner's pipe (its name is in the rendezvous)"
        );
        Ok(listener)
    }

    /// A named pipe has no accept queue; each connection consumes an
    /// instance and `shekyl-win-sec` creates the next. An accept error is
    /// logged and retried after a second, as axum does for its own
    /// listeners, never ending the server.
    impl axum::serve::Listener for OwnerListener {
        type Io = shekyl_win_sec::ConnectedPipe;
        type Addr = ();

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                match self.0.accept().await {
                    Ok(io) => return (io, ()),
                    Err(e) => {
                        tracing::error!(error = %e, "owner's pipe accept error; retrying in 1s");
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }

        fn local_addr(&self) -> io::Result<Self::Addr> {
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::Write;

        use super::*;
        use shekyl_rpc_rendezvous::Instance;
        use shekyl_win_sec::rendezvous::{create_rendezvous_file, ensure_rendezvous_dir};

        /// A plan in a fresh directory the bind creates, labelled.
        fn plan(base: &Path) -> OwnerSocketPlan {
            let dir = base.join("rendezvous");
            OwnerSocketPlan {
                path: dir.join("shekyl-0123456789abcdef01234567"),
                dir,
                data_home: None,
                instance: Instance::Default,
            }
        }

        /// A second daemon of the same account, network and instance is
        /// refused while the first's pipe answers. Red edit: treat an answer
        /// as stale and the second publishes over the first.
        #[tokio::test]
        async fn a_second_daemon_is_refused_while_the_first_answers() {
            let base = tempfile::tempdir().unwrap();
            let plan = plan(base.path());
            let first = OwnerSocket::bind(&plan, "regtest").unwrap();
            let refused = OwnerSocket::bind(&plan, "regtest").err().expect("refused");
            assert_eq!(refused.code, Code::SocketRunning);
            drop(first);
        }

        /// A record whose pipe nobody answers is stale and is replaced, and
        /// a clean exit removes the record this daemon wrote.
        #[tokio::test]
        async fn a_stale_record_is_replaced_and_a_clean_exit_removes_it() {
            let base = tempfile::tempdir().unwrap();
            let plan = plan(base.path());
            let (listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            // The pipe closes and the record stays: a crashed daemon.
            drop(listener);
            std::mem::forget(rendezvous);
            let bound = OwnerSocket::bind(&plan, "regtest").unwrap();
            let (_listener, rendezvous) = bound.into_parts();
            assert_eq!(rendezvous.check(), Ok(()));
            drop(rendezvous);
            assert!(!plan.path.exists());
        }

        /// A stale record a reader holds without delete sharing is replaced
        /// once the reader lets go within the wait, and past the wait the
        /// start refuses with `config.replace.held-open`, never as an
        /// impostor. Red edit: remove the stale record before the publish,
        /// and the held record is `config.socket.impostor` at once.
        #[tokio::test]
        async fn a_held_stale_record_is_waited_for_and_never_an_impostor() {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
            let held = |path: &Path| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(path)
                    .unwrap()
            };
            let wait = shekyl_os_account::private_file::REPLACE_WAIT;
            let base = tempfile::tempdir().unwrap();
            let plan = plan(base.path());
            let crashed = |plan: &OwnerSocketPlan| {
                let (listener, rendezvous) =
                    OwnerSocket::bind(plan, "regtest").unwrap().into_parts();
                drop(listener);
                std::mem::forget(rendezvous);
            };

            crashed(&plan);
            let reader = held(&plan.path);
            let reader = std::thread::spawn(move || {
                std::thread::sleep(wait / 4);
                drop(reader);
            });
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest")
                .expect("the reader let go within the wait")
                .into_parts();
            reader.join().unwrap();
            assert_eq!(rendezvous.check(), Ok(()));
            drop(rendezvous);
            drop(_listener);

            crashed(&plan);
            // Held until the start has given up, however slow the disk is.
            let reader = held(&plan.path);
            let refused = OwnerSocket::bind(&plan, "regtest").err().expect("refused");
            drop(reader);
            assert_eq!(refused.code, Code::ReplaceHeldOpen, "{}", refused.render());
        }

        /// What is not a rendezvous record is reported and left alone.
        #[tokio::test]
        async fn a_file_that_is_not_a_record_is_an_impostor_and_is_kept() {
            let base = tempfile::tempdir().unwrap();
            let plan = plan(base.path());
            ensure_rendezvous_dir(&plan.dir).unwrap();
            let mut f = create_rendezvous_file(&plan.path).unwrap();
            f.write_all(b"not a record").unwrap();
            drop(f);
            let refused = OwnerSocket::bind(&plan, "regtest").err().expect("refused");
            assert_eq!(refused.code, Code::SocketImpostor);
            assert_eq!(std::fs::read(&plan.path).unwrap(), b"not a record");
        }

        /// The watch's check reads a removed and a replaced record.
        #[tokio::test]
        async fn a_removed_or_replaced_record_is_reported_and_not_removed() {
            let base = tempfile::tempdir().unwrap();
            let plan = plan(base.path());
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            std::fs::remove_file(&plan.path).unwrap();
            assert_eq!(rendezvous.check(), Err("was removed".to_owned()));
            let mut f = create_rendezvous_file(&plan.path).unwrap();
            f.write_all(b"someone else's").unwrap();
            drop(f);
            assert_eq!(
                rendezvous.check(),
                Err("was replaced by something else".to_owned())
            );
            drop(rendezvous);
            assert_eq!(std::fs::read(&plan.path).unwrap(), b"someone else's");
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    use shekyl_daemon_config::owner_socket::assert_dir;
    use shekyl_daemon_config::OwnerSocketPlan;
    use shekyl_options::{Code, Diagnostic, Source};
    use shekyl_owner_socket::{
        bind_owner_only_socket, BoundSocket, Cleared, OwnerSocketRefusal, Removal, SocketRefusal,
    };

    /// The bound listener, as [`OwnerSocket::into_parts`] hands it to the
    /// server.
    pub type OwnerListener = UnixListener;

    /// The listener as the server accepts on it: registered with the
    /// server's runtime.
    pub type ServedListener = tokio::net::UnixListener;

    /// The listener in the server's runtime. Called inside that runtime,
    /// before the start returns: a socket the runtime refuses is a refused
    /// start, never a daemon announced as ready with no owner's leg.
    ///
    /// # Errors
    ///
    /// The runtime would not take the socket.
    pub fn serve_ready(listener: OwnerListener) -> io::Result<ServedListener> {
        let listener = tokio::net::UnixListener::from_std(listener)?;
        if let Ok(addr) = listener.local_addr() {
            if let Some(path) = addr.as_pathname() {
                tracing::info!(
                    target: "global",
                    "shekyl-daemon-rpc listening on {} (owner's socket)",
                    path.display()
                );
            }
        }
        Ok(listener)
    }

    /// The bound owner's socket, not yet served. The rendezvous is
    /// declared first, so dropping both removes the socket before the
    /// listener closes ([`BoundSocket::remove`]).
    #[derive(Debug)]
    pub struct OwnerSocket {
        rendezvous: Rendezvous,
        listener: UnixListener,
    }

    /// The published socket's path and identity. Dropping it removes the
    /// socket if it is still the one this daemon bound: through the
    /// directory held since the bind, under that directory's lock, as a
    /// start takes it ([`BoundSocket::remove`]). Drop it before the
    /// listener closes: an open listener keeps the socket's inode, so no
    /// socket bound at the path since can carry the same device and inode.
    #[derive(Debug)]
    pub struct Rendezvous {
        place: Place,
        socket: BoundSocket,
    }

    /// Where the socket is and which file it is: what the watch compares.
    #[derive(Clone, Debug)]
    pub struct Place {
        path: PathBuf,
        dir: PathBuf,
        ident: (u64, u64),
    }

    impl OwnerSocket {
        /// Dial any socket already at the plan's path, then bind and publish
        /// this daemon's. `network` is the network's name, for the refusal.
        ///
        /// # Errors
        ///
        /// - `config.socket.running`: another daemon of this account answers
        ///   there;
        /// - `config.socket.impostor`: the path holds something that is not
        ///   this account's socket;
        /// - `config.socket-dir.unusable`: the directory no longer passes
        ///   the walk's checks, or cannot hold a socket.
        pub fn bind(plan: &OwnerSocketPlan, network: &str) -> Result<Self, Diagnostic> {
            let unusable = |found: String| {
                Diagnostic::new(Code::SocketDirUnusable, Source::Machine)
                    .param("path", plan.dir.display().to_string())
                    .param("found", found)
            };
            assert_dir(&plan.dir).map_err(unusable)?;
            let bound = bind_owner_only_socket(&plan.path)
                .map_err(|refusal| refused(plan, network, refusal, &unusable))?;
            if bound.cleared() == Cleared::ReplacedStale {
                tracing::info!(
                    target: "global",
                    "replaced a stale owner's socket at {} (nothing answered)",
                    plan.path.display()
                );
            }
            let (listener, socket) = bound.into_std_bound();
            // From here a failure must not leave the bound path behind.
            let rendezvous = Rendezvous::of(plan, socket).map_err(unusable)?;
            Ok(Self {
                rendezvous,
                listener,
            })
        }

        /// The listener to serve, and the rendezvous to watch and remove.
        #[must_use]
        pub fn into_parts(self) -> (UnixListener, Rendezvous) {
            (self.listener, self.rendezvous)
        }

        /// The listener in the server's runtime, announced, and the
        /// rendezvous to watch and remove. Called inside that runtime.
        ///
        /// The runtime closes a listener it refuses. A second descriptor on
        /// it keeps the socket's inode until the rendezvous has removed the
        /// socket, so a refusal still removes this daemon's socket and no
        /// other.
        ///
        /// # Errors
        ///
        /// The runtime would not take the socket, or its descriptor could
        /// not be copied; either way the socket is removed.
        pub fn serve(self) -> io::Result<(ServedListener, Rendezvous)> {
            let Self {
                rendezvous,
                listener,
            } = self;
            let held = match listener.try_clone() {
                Ok(held) => held,
                Err(e) => {
                    drop(rendezvous);
                    return Err(e);
                }
            };
            match serve_ready(listener) {
                Ok(served) => Ok((served, rendezvous)),
                Err(e) => {
                    drop(rendezvous);
                    drop(held);
                    Err(e)
                }
            }
        }

        /// Where the socket is.
        #[must_use]
        pub fn path(&self) -> &Path {
            self.rendezvous.path()
        }
    }

    impl Rendezvous {
        /// The socket just bound at the plan's path. If its identity cannot
        /// be read, the socket is removed here, while its listener is still
        /// open.
        fn of(plan: &OwnerSocketPlan, socket: BoundSocket) -> Result<Self, String> {
            let meta = std::fs::symlink_metadata(&plan.path).map_err(|e| {
                removed(&plan.path, socket.remove());
                format!("the bound socket cannot be read back: {e}")
            })?;
            Ok(Self {
                place: Place {
                    path: plan.path.clone(),
                    dir: plan.dir.clone(),
                    ident: (meta.dev(), meta.ino()),
                },
                socket,
            })
        }

        /// Where the socket is.
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.place.path
        }

        /// What the watch compares, without the removal on drop.
        #[must_use]
        pub fn place(&self) -> Place {
            self.place.clone()
        }

        /// See [`Place::check`].
        ///
        /// # Errors
        ///
        /// As [`Place::check`].
        pub fn check(&self) -> Result<(), String> {
            self.place.check()
        }
    }

    impl Place {
        /// Where the socket is.
        #[must_use]
        pub fn path(&self) -> &Path {
            &self.path
        }

        /// `Ok` while the socket this daemon bound is still at its path;
        /// otherwise what happened, in the operator's words.
        ///
        /// # Errors
        ///
        /// The socket or its directory was removed, or the path now holds
        /// something else.
        pub fn check(&self) -> Result<(), String> {
            match std::fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == self.ident => Ok(()),
                Ok(_) => Err("was replaced by something else".to_owned()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if self.dir.is_dir() {
                        Err("was removed".to_owned())
                    } else {
                        Err("was removed with its directory".to_owned())
                    }
                }
                Err(e) => Err(format!("can no longer be read: {e}")),
            }
        }
    }

    impl Drop for Rendezvous {
        /// Remove the socket only if it is still the one this daemon bound.
        fn drop(&mut self) {
            removed(&self.place.path, self.socket.remove());
        }
    }

    /// Say a removal that left this daemon's socket behind. A socket gone,
    /// or replaced by another, is not this daemon's to remove; one left is a
    /// stopped daemon's, which the next start replaces.
    fn removed(path: &Path, removal: Removal) {
        if let Removal::NotRemoved(e) = removal {
            tracing::warn!(
                "the owner's socket {} could not be removed: {e}",
                path.display()
            );
        }
    }

    fn running(plan: &OwnerSocketPlan, network: &str) -> Diagnostic {
        Diagnostic::new(Code::SocketRunning, Source::Machine)
            .param("network", network)
            .param("instance", plan.instance_label())
            .param("path", plan.path.display().to_string())
    }

    /// The shared bind's refusal as the owner's socket words it
    /// (`RPC_CHANNEL.md` §7.1's start-up dial): an answer is a running
    /// daemon, a socket whose server is gone was replaced, and anything that
    /// is not this account's socket is reported and left alone.
    fn refused(
        plan: &OwnerSocketPlan,
        network: &str,
        refusal: OwnerSocketRefusal,
        unusable: &dyn Fn(String) -> Diagnostic,
    ) -> Diagnostic {
        let impostor = |found: String| {
            Diagnostic::new(Code::SocketImpostor, Source::Machine)
                .param("path", plan.path.display().to_string())
                .param("found", found)
        };
        match refusal {
            OwnerSocketRefusal::NoDirectory => unusable("it names no directory".to_owned()),
            OwnerSocketRefusal::Directory(why) => unusable(why.clause(None)),
            OwnerSocketRefusal::Path(SocketRefusal::Answers) => running(plan, network),
            OwnerSocketRefusal::Path(SocketRefusal::NotASocket) => {
                impostor("a file that is not a socket".to_owned())
            }
            OwnerSocketRefusal::Path(SocketRefusal::NotThisAccounts(uid)) => {
                impostor(format!("a socket owned by uid {uid}"))
            }
            OwnerSocketRefusal::Path(SocketRefusal::Unknown(why)) => {
                impostor(format!("a socket that cannot be read or dialled: {why}"))
            }
            OwnerSocketRefusal::Path(SocketRefusal::NotRemoved(why)) => {
                impostor(format!("a stale socket that cannot be removed: {why}"))
            }
            // A daemon that won the race between the decision and the bind.
            OwnerSocketRefusal::Socket(e) if e.kind() == io::ErrorKind::AddrInUse => {
                running(plan, network)
            }
            OwnerSocketRefusal::Socket(e) => unusable(format!("it cannot hold a socket: {e}")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use shekyl_rpc_rendezvous::Instance;
        use std::os::unix::fs::PermissionsExt;

        /// A listener the runtime cannot take is refused by `serve_ready`,
        /// the one fallible step between the bind and the accept loop, which
        /// the start runs before it returns (so the daemon writes no ready
        /// line). On Linux a regular file cannot join the runtime's epoll
        /// set.
        #[cfg(target_os = "linux")]
        #[test]
        fn a_listener_the_runtime_cannot_take_is_refused() {
            let file = tempfile::tempfile().expect("a file");
            let listener = OwnerListener::from(std::os::fd::OwnedFd::from(file));
            // Nonblocking, as the bound socket is.
            listener.set_nonblocking(true).expect("nonblocking");
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            let _runtime = rt.enter();
            assert!(serve_ready(listener).is_err());
        }

        fn plan_in(dir: &Path) -> OwnerSocketPlan {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            OwnerSocketPlan {
                path: dir.join("shekyl-0123456789abcdef01234567.sock"),
                dir: dir.to_path_buf(),
                owner: euid(),
                data_home: None,
                instance: Instance::Default,
            }
        }

        /// This test's account: the owner of a directory it just made.
        fn euid() -> u32 {
            let probe = tempfile::tempdir().unwrap();
            std::fs::metadata(probe.path()).unwrap().uid()
        }

        /// A second daemon of the same account, network and instance is
        /// refused while the first answers. Two arms hold this: the dial's
        /// answer, and the bind's address-in-use for a daemon that bound
        /// between the dial and the bind. Red edit (run): treat an answer as
        /// stale, and the bind's arm alone still refuses as running; map
        /// that arm to unusable as well, and this test fails.
        #[test]
        fn a_second_daemon_is_refused_while_the_first_answers() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let first = OwnerSocket::bind(&plan, "regtest").unwrap();
            let refused = OwnerSocket::bind(&plan, "regtest").unwrap_err();
            assert_eq!(refused.code, Code::SocketRunning);
            assert!(refused.render().contains("regtest"));
            drop(first);
        }

        /// A socket nobody answers on is stale and is replaced.
        #[test]
        fn a_stale_socket_is_replaced() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let stale = UnixListener::bind(&plan.path).unwrap();
            drop(stale);
            assert!(plan.path.exists(), "a dropped listener leaves its path");
            let bound = OwnerSocket::bind(&plan, "regtest").unwrap();
            assert_eq!(bound.path(), plan.path);
        }

        /// What is not a socket is reported and left alone.
        #[test]
        fn a_file_at_the_path_is_an_impostor_and_is_not_removed() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            std::fs::write(&plan.path, b"not a socket").unwrap();
            let refused = OwnerSocket::bind(&plan, "regtest").unwrap_err();
            assert_eq!(refused.code, Code::SocketImpostor);
            assert_eq!(std::fs::read(&plan.path).unwrap(), b"not a socket");
        }

        /// **The owner's socket is never bound in a directory others can
        /// enter** (Rick, 2026-11-22): the start refuses as
        /// `config.socket-dir.unusable` and binds nothing. Red edit: drop
        /// the directory checks before the bind.
        #[test]
        fn a_directory_others_can_enter_is_refused_and_nothing_is_bound() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            for mode in [0o750, 0o755, 0o770] {
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode))
                    .unwrap();
                let refused = OwnerSocket::bind(&plan, "regtest").unwrap_err();
                assert_eq!(refused.code, Code::SocketDirUnusable, "mode {mode:o}");
                assert!(!plan.path.exists(), "nothing was bound under mode {mode:o}");
            }
        }

        /// A clean exit removes the socket this daemon bound, and the socket
        /// is the owner's alone.
        #[test]
        fn a_clean_exit_removes_the_socket_it_bound() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let bound = OwnerSocket::bind(&plan, "regtest").unwrap();
            let mode = std::fs::metadata(&plan.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let (listener, rendezvous) = bound.into_parts();
            drop(rendezvous);
            assert!(!plan.path.exists());
            drop(listener);
        }

        /// A path someone replaced after the bind is not this daemon's to
        /// remove; the watch reports it as replaced.
        #[test]
        fn a_replaced_socket_is_reported_and_not_removed() {
            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            assert_eq!(rendezvous.check(), Ok(()));
            std::fs::remove_file(&plan.path).unwrap();
            assert_eq!(rendezvous.check(), Err("was removed".to_owned()));
            std::fs::write(&plan.path, b"someone else's").unwrap();
            assert_eq!(
                rendezvous.check(),
                Err("was replaced by something else".to_owned())
            );
            drop(rendezvous);
            assert_eq!(std::fs::read(&plan.path).unwrap(), b"someone else's");
        }

        /// The watch stops the daemon when the socket goes, and not before.
        /// Red edit: return from `watch` without checking and `gone` is
        /// never called.
        #[tokio::test]
        async fn the_watch_stops_the_daemon_when_the_socket_goes() {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;

            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            let stopped = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stopped);
            let gone: Arc<dyn Fn() + Send + Sync> =
                Arc::new(move || flag.store(true, Ordering::SeqCst));
            let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let watching = tokio::spawn(crate::owner::watch(rendezvous.place(), gone, stop_rx));
            tokio::time::sleep(crate::owner::WATCH_EVERY * 2).await;
            assert!(!stopped.load(Ordering::SeqCst), "nothing went");
            std::fs::remove_file(&plan.path).unwrap();
            tokio::time::timeout(crate::owner::WATCH_EVERY * 3, watching)
                .await
                .expect("the watch notices within its period")
                .unwrap();
            assert!(stopped.load(Ordering::SeqCst));
        }

        /// A watch told to stop returns without calling `gone`, so the
        /// daemon's own removal at a clean exit is not read as a loss.
        #[tokio::test]
        async fn a_stopped_watch_does_not_report() {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;

            let dir = tempfile::tempdir().unwrap();
            let plan = plan_in(dir.path());
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            let called = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&called);
            let gone: Arc<dyn Fn() + Send + Sync> =
                Arc::new(move || flag.store(true, Ordering::SeqCst));
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let watching = tokio::spawn(crate::owner::watch(rendezvous.place(), gone, stop_rx));
            stop_tx.send_replace(true);
            watching.await.unwrap();
            drop(rendezvous);
            tokio::time::sleep(crate::owner::WATCH_EVERY * 2).await;
            assert!(!called.load(Ordering::SeqCst));
        }

        /// The watch tells a removed directory from a removed socket.
        #[test]
        fn a_removed_directory_is_named() {
            let base = tempfile::tempdir().unwrap();
            // `s`: under macOS's per-user temporary directory a longer name
            // leaves the socket's path over the 104-byte limit.
            let dir = base.path().join("s");
            std::fs::create_dir(&dir).unwrap();
            let plan = plan_in(&dir);
            let (_listener, rendezvous) = OwnerSocket::bind(&plan, "regtest").unwrap().into_parts();
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(
                rendezvous.check(),
                Err("was removed with its directory".to_owned())
            );
        }
    }
}
