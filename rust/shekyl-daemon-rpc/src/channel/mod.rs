// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's side of the RPC channel (`docs/design/RPC_CHANNEL.md` §4,
//! §5, §6.2; RT-W10 step 4).
//!
//! The channel's server is a crate of its own, which any program that
//! serves the channel hosts ([`shekyl_rpc_channel_server`]): the handshake
//! under its deadlines and budget, admission by fingerprint, the enrolled
//! set's store, the session index and the key's files. What is the
//! daemon's is here:
//!
//! - **The key and the enrolled set, opened** ([`Channel::open`]): the
//!   daemon's static identity and its public bundle, in the network's data
//!   directory, generated on the first start and readable by the daemon's
//!   account alone (RT-O34); each client's ceiling as expanded grants,
//!   changed only through the enrollment methods (IG-Q87). A service also
//!   holds a console key, the host administrator's credential, which is
//!   not an enrollment (§5).
//! - **The sessions, served** ([`listener`]): the record stream into the
//!   router, each request stamped with the connection's effective grant
//!   (RT-O32).

mod console;
pub mod console_leg;
pub mod listener;
mod message;
pub mod rendezvous;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use shekyl_rpc_channel::handshake::StaticKeypair;
use shekyl_rpc_channel_server::store::StoreError;
use shekyl_rpc_channel_server::{bundle, files, Keyed, Server};
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_types::errors::{Diagnostic, ErrorClass, RpcError};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::Bytes;
use shekyl_rpc_types::wire::rpc::{self as wire_rpc, CeilingWord};

use crate::authority::Authority;
use crate::run::StartFault;

/// The enrolled set, its ceilings in the daemon's grants.
type Store = shekyl_rpc_channel_server::store::Store<GrantSet>;
/// One enrollment, its ceiling in the daemon's grants.
type Enrollment = shekyl_rpc_channel_server::store::Enrollment<GrantSet>;
/// Who enrolled a client. The daemon has a console key, so the console is
/// one of them.
pub type Enroller = shekyl_rpc_channel_server::store::Enroller<Keyed>;

/// The enrollment methods' diagnostic codes: the wire contract's, so a
/// client branches on the same constants the daemon sends.
pub use shekyl_rpc_types::wire::rpc::codes;

/// What the channel listens with and where its files are.
#[derive(Clone, Debug)]
pub struct ChannelSetup {
    /// The network's data directory, under the daemon's exclusive lock.
    pub data_dir: PathBuf,
    /// The network: its id is what the handshake's prologue binds, and on
    /// Windows its name names the registry subkey a service publishes in
    /// (RT-W14 D3).
    pub network: shekyl_network::Network,
    /// Whether this is the machine's service instance, which has a console
    /// key (§5).
    pub service: bool,
    /// A service's rendezvous directory, checked by the walk; `None` for a
    /// daemon run as its user. A service started with `rpc-listen`
    /// publishes its machine-wide rendezvous record there (§7.1).
    pub service_rendezvous: Option<PathBuf>,
    /// The instance, whose name the record's file name hashes with the
    /// network id (RT-O10).
    pub instance: shekyl_rpc_rendezvous::Instance,
}

/// A channel connection's caller, stamped on each of its requests beside
/// its [`Authority`]: who the authenticated client is, and the shapes of
/// the records the connection read. Absent on the plaintext listeners and
/// the owner's leg, whose caller is the host's administrator.
#[derive(Clone, Debug)]
pub struct ChannelCall {
    /// The authenticated client's fingerprint.
    pub client: [u8; 32],
    /// The client is the console key.
    pub console: bool,
    /// The records this connection read, and whether the HTTP message just
    /// finished is exactly one submission (RT-O28). `tx_submit` reads the
    /// message's claim, not the last record on the connection.
    pub shape: shekyl_rpc_stream::InboundShape,
}

/// Who is enrolling. A channel caller is that caller. The owner's socket
/// is the host. Any other leg is refused whatever its grant, so a listener
/// added later that held `enroll` could not enroll (§5, RT-O33); the view
/// listener, the one plaintext listener, does not hold it.
///
/// # Errors
///
/// [`codes::PLAINTEXT`] when the caller is on neither leg.
pub fn enrollment_caller(call: Option<&ChannelCall>, owner: bool) -> Result<Enroller, RpcError> {
    if let Some(call) = call {
        return Ok(call.enroller());
    }
    if owner {
        return Ok(Enroller::Host);
    }
    Err(RpcError::new(
        ErrorClass::RefusedByMethod,
        Diagnostic::new(
            codes::PLAINTEXT,
            "enrollment is served on the owner's socket and over the channel".to_owned(),
        ),
    ))
}

impl ChannelCall {
    /// Who enrolls, as the enrolled set records it.
    #[must_use]
    pub fn enroller(&self) -> Enroller {
        if self.console {
            Enroller::Console(Keyed)
        } else {
            Enroller::Client(self.client)
        }
    }
}

/// The channel's state, one per daemon.
pub struct Channel {
    /// The channel server's state: the key, the enrolled set, the live
    /// sessions and the handshake budget.
    pub(crate) server: Server<GrantSet>,
    /// The network, which the console key's reset line names.
    pub(crate) network: shekyl_network::Network,
    /// Where a service publishes its rendezvous record, when it listens.
    pub(crate) service_rendezvous: Option<shekyl_rpc_rendezvous::ServiceRecordAt>,
    /// Where a service binds its presence socket (RT-W14 §3.1); `None`
    /// for a daemon run as its user. Not on Windows, whose service manager
    /// is the presence.
    #[cfg(unix)]
    pub(crate) service_presence: Option<PathBuf>,
    /// A service's data directory, where its console leg is bound
    /// ([`console_leg`]); `None` for a daemon run as its user.
    pub(crate) console_dir: Option<PathBuf>,
}

impl Channel {
    /// Open the channel's state: read the key, or generate and write it on
    /// the first start; open the enrolled set; and for a service, make its
    /// console key on the first start. Called under the data directory's
    /// lock.
    ///
    /// # Errors
    ///
    /// [`StartFault::HeldOpen`] when another program held a staged file
    /// open past the wait; otherwise the refusal, in the operator's words.
    pub fn open(setup: &ChannelSetup) -> Result<Arc<Self>, StartFault> {
        let dir = &setup.data_dir;
        let key_path = dir.join(files::KEY_FILE);
        let key = match files::read_created_key(&key_path, files::Program::DAEMON)? {
            Some(key) => key,
            None => {
                let key = StaticKeypair::generate()
                    .map_err(|e| format!("the RPC channel's key could not be made: {e}"))?;
                files::create_private(&key_path, &key.to_key_file(), files::Program::DAEMON)?;
                tracing::info!(
                    target: "global",
                    "the RPC channel's key was made at {}",
                    key_path.display()
                );
                key
            }
        };
        let bundle_path = dir.join(files::BUNDLE_FILE);
        let replaced =
            shekyl_os_account::private_file::replace_console(&bundle_path, &bundle(&key))
                .map_err(|error| files::FileRefused::from_private(error, files::Program::DAEMON))?;
        files::note_replaced(&bundle_path, &replaced, files::Program::DAEMON);
        let store = Store::open(dir, files::Program::DAEMON).map_err(|e| e.to_string())?;
        // The console key's file and its cell are one change. A start
        // finishes a commit the last process did not rename, and only then
        // makes a key when the service has none (§5).
        if setup.service {
            match console::reconcile(dir, &store, setup.network)? {
                console::Reconcile::Consistent => {}
                console::Reconcile::Placed => tracing::info!(
                    target: "global",
                    "the service's console key is at {}",
                    dir.join(files::CONSOLE_KEY_FILE).display()
                ),
                console::Reconcile::Absent => {
                    let path = console::install(dir, &store, None)?;
                    tracing::info!(
                        target: "global",
                        "the service's console key was made at {}",
                        path.display()
                    );
                }
            }
        }
        // The console key's reset is logged at the next start (§5). The
        // note is committed with the fingerprint, so it is read after the
        // file is in place.
        if let Some(at) = store.take_console_reset().map_err(|e| e.to_string())? {
            tracing::warn!(
                target: "global",
                "the service's console key was replaced offline (at {at}, seconds since the \
                 Unix epoch); the previous console key no longer reaches this node"
            );
        }
        Ok(Arc::new(Self {
            server: Server::new(key, setup.network.network_id(), store),
            network: setup.network,
            service_rendezvous: service_record_at(setup),
            #[cfg(unix)]
            service_presence: service_presence_path(setup),
            console_dir: setup.service.then(|| setup.data_dir.clone()),
        }))
    }

    /// `rpc_bundle_show`.
    #[must_use]
    pub fn bundle_show(&self) -> wire_rpc::Bundle {
        wire_rpc::Bundle {
            bundle: Bytes(self.server.bundle()),
        }
    }

    /// `rpc_client_list`: the enrollments whose ceiling lies within the
    /// caller's grant; the others are absent (IG-Q87).
    ///
    /// # Errors
    ///
    /// The store's fault.
    pub fn client_list(&self, caller: Authority) -> Result<Vec<wire_rpc::Client>, RpcError> {
        Ok(self
            .server
            .store
            .list()
            .map_err(store_fault)?
            .into_iter()
            .filter(|(_, enrollment)| enrollment.ceiling.within(caller.grants()))
            .map(|(fingerprint, enrollment)| wire_rpc::Client {
                fingerprint: HashHex::from_bytes(fingerprint),
                ceiling: wire_rpc::grant_names(enrollment.ceiling),
            })
            .collect())
    }

    /// `rpc_client_add`: enroll a fingerprint not enrolled, under a ceiling
    /// within the caller's grant (RT-O9.1).
    ///
    /// # Errors
    ///
    /// Already enrolled, the console key, a ceiling beyond the caller, or
    /// the store's fault.
    pub fn client_add(
        &self,
        caller: Authority,
        by: Enroller,
        fingerprint: [u8; 32],
        ceiling: &[CeilingWord],
    ) -> Result<(), RpcError> {
        let ceiling = within_caller(caller, CeilingWord::expand(ceiling))?;
        self.not_console(&fingerprint)?;
        self.server.sessions.change(|changing| {
            if self
                .server
                .store
                .get(&fingerprint)
                .map_err(store_fault)?
                .is_some()
            {
                return Err(refused(
                    codes::ENROLLED,
                    "this client is already enrolled",
                    &fingerprint,
                ));
            }
            self.server
                .store
                .put(
                    changing,
                    &fingerprint,
                    Enrollment {
                        ceiling,
                        enrolled_at: now(),
                        by,
                    },
                )
                .map_err(store_fault)
        })
    }

    /// `rpc_client_set`: change an enrolled ceiling. Both the new ceiling
    /// and the one it replaces lie within the caller's grant (RT-O9.1). A
    /// ceiling that loses a grant closes the fingerprint's sessions (§5).
    ///
    /// # Errors
    ///
    /// Not enrolled, the console key, a ceiling beyond the caller, or the
    /// store's fault.
    pub fn client_set(
        &self,
        caller: Authority,
        fingerprint: [u8; 32],
        ceiling: &[CeilingWord],
    ) -> Result<(), RpcError> {
        let ceiling = within_caller(caller, CeilingWord::expand(ceiling))?;
        self.not_console(&fingerprint)?;
        self.server.sessions.change(|changing| {
            let Some(held) = self.server.store.get(&fingerprint).map_err(store_fault)? else {
                return Err(not_enrolled(&fingerprint));
            };
            within_caller(caller, held.ceiling)?;
            self.server
                .store
                .put(changing, &fingerprint, Enrollment { ceiling, ..held })
                .map_err(store_fault)?;
            if !held.ceiling.within(ceiling) {
                changing.close(&fingerprint);
            }
            Ok(())
        })
    }

    /// `rpc_client_remove`: revoke an enrollment within the caller's grant,
    /// close every session the fingerprint holds (§5), and give up its
    /// place at the pool with what it has queued there.
    ///
    /// # Errors
    ///
    /// Not enrolled, the console key, a ceiling beyond the caller, or the
    /// store's fault.
    pub fn client_remove(&self, caller: Authority, fingerprint: [u8; 32]) -> Result<(), RpcError> {
        self.not_console(&fingerprint)?;
        self.server.sessions.change(|changing| {
            let Some(held) = self.server.store.get(&fingerprint).map_err(store_fault)? else {
                return Err(not_enrolled(&fingerprint));
            };
            within_caller(caller, held.ceiling)?;
            self.server
                .store
                .remove(changing, &fingerprint)
                .map_err(store_fault)?;
            crate::submit::forget_client(&fingerprint);
            Ok(())
        })
    }

    fn not_console(&self, fingerprint: &[u8; 32]) -> Result<(), RpcError> {
        if self.server.store.console().map_err(store_fault)?.as_ref() == Some(fingerprint) {
            return Err(refused(
                codes::CONSOLE,
                &format!(
                    "this is the console key, which is not an enrollment; to replace it, {}",
                    shekyl_daemon_config::command::console_key_reset(self.network)
                ),
                fingerprint,
            ));
        }
        Ok(())
    }
}

/// `tx_submit` over the channel with a body that did not arrive as a
/// padded submission (RT-O28; pre-flight close-out F2).
#[must_use]
pub fn unpadded_submission() -> RpcError {
    RpcError::new(
        ErrorClass::BadParams,
        Diagnostic::new(
            codes::UNPADDED,
            "over the channel a transaction is sent as a padded submission of fixed size"
                .to_owned(),
        ),
    )
}

/// The read-only check of the channel's enrollment store in `data_dir`
/// ([`Store::check`]): a daemon runs it with its other stores' checks,
/// before it writes anything, so a start one of them refuses leaves the
/// directory as it found it.
///
/// # Errors
///
/// The refusal, in the operator's words ([`StartFault::Refused`]).
pub fn check_store(data_dir: &Path) -> Result<(), StartFault> {
    Store::check(data_dir, files::Program::DAEMON).map_err(|e| StartFault::Refused(e.to_string()))
}

/// Replace a service's console key. The new private half, the fingerprint
/// and the reset note are one change ([`console::install`]): a crash leaves
/// a journal the next start finishes, or the previous key. The caller holds
/// the data directory's lock (IG-Q88, §5); no other enrollment is touched.
/// Returns where the private half was written.
///
/// # Errors
///
/// [`StartFault::HeldOpen`] when another program held the journal open past
/// the wait; otherwise the refusal, in the operator's words.
pub fn reset_console_key(data_dir: &Path) -> Result<PathBuf, StartFault> {
    let store = Store::open(data_dir, files::Program::DAEMON).map_err(|e| e.to_string())?;
    Ok(console::install(data_dir, &store, Some(now()))?)
}

/// Where a service publishes its record: the file in the walk's checked
/// rendezvous directory on Linux, FreeBSD and macOS; on Windows the value
/// under its network's subkey of `HKLM\SOFTWARE\Shekyl\Rendezvous` (Rick,
/// 2026-11-18; RT-W14 D3). `None` for a daemon run as its user.
fn service_record_at(setup: &ChannelSetup) -> Option<shekyl_rpc_rendezvous::ServiceRecordAt> {
    #[cfg(windows)]
    {
        setup.service.then(|| {
            shekyl_rpc_rendezvous::ServiceRecordAt::registry(
                &shekyl_rpc_rendezvous::network_key(
                    shekyl_rpc_rendezvous::RENDEZVOUS_KEY,
                    setup.network,
                ),
                &setup.network.network_id(),
                &setup.instance,
            )
        })
    }
    #[cfg(not(windows))]
    {
        setup.service_rendezvous.as_deref().map(|dir| {
            shekyl_rpc_rendezvous::ServiceRecordAt::file(
                dir,
                &setup.network.network_id(),
                &setup.instance,
            )
        })
    }
}

/// Where a service binds its presence socket: beside its record in the
/// walk's checked rendezvous directory. `None` for a daemon run as its
/// user.
#[cfg(unix)]
fn service_presence_path(setup: &ChannelSetup) -> Option<PathBuf> {
    if !setup.service {
        return None;
    }
    setup.service_rendezvous.as_deref().map(|dir| {
        shekyl_rpc_rendezvous::service_presence_path(
            dir,
            &setup.network.network_id(),
            &setup.instance,
        )
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn within_caller(caller: Authority, ceiling: GrantSet) -> Result<GrantSet, RpcError> {
    if ceiling.within(caller.grants()) {
        Ok(ceiling)
    } else {
        Err(RpcError::new(
            ErrorClass::OutsideTheGrant,
            Diagnostic::new(
                codes::BEYOND_CALLER,
                "a ceiling may not exceed the grant of the key that sets it or removes it"
                    .to_owned(),
            ),
        ))
    }
}

fn refused(code: &'static str, message: &str, fingerprint: &[u8; 32]) -> RpcError {
    RpcError::new(
        ErrorClass::RefusedByMethod,
        Diagnostic::new(code, message.to_owned()).param("fingerprint", hex::encode(fingerprint)),
    )
}

fn not_enrolled(fingerprint: &[u8; 32]) -> RpcError {
    refused(
        codes::NOT_ENROLLED,
        "this client is not enrolled",
        fingerprint,
    )
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the `map_err` argument; the fault is read for its message"
)]
fn store_fault(e: StoreError) -> RpcError {
    RpcError::new(
        ErrorClass::StoreFault,
        Diagnostic::new(codes::STORE, e.to_string()),
    )
}
