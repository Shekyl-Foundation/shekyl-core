// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`PersonaServingHost`]: the serving loop and the onion that publishes it,
//! composed into one object with one lifetime.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use shekyl_owner_socket::OwnerSocketRefusal;
use shekyl_p_serve::{
    BindRefused, HeldShardSource, PServeEndpoint, PassSigner, ServeCounterReader, ServePlace,
    ServeTarget, StoreShardProvider, SERVE_SOCKET_NETWORK_ID_LEN,
};
#[cfg(unix)]
use shekyl_p_serve::{ServeSocketDir, ServeSocketName};
use shekyl_tor_control_client::control::ServiceId;
#[cfg(unix)]
use shekyl_tor_control_client::control::{PortLinePath, PortLinePathError};
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_supervisor::{Forward, InstanceEnd, OnionPorts};
use shekyl_types::PSlot;
use tokio::sync::watch;

use crate::daemon_tip::DaemonTipCache;
use crate::runtime::{PriorityFailures, ServingPool};
use crate::serve_set::{PinError, PinnedServeSet, ServeSetPinner, Staleness, StalenessBound};
use crate::signer::HostSigner;
use crate::tor::{
    Confirmations, OnionDropped, OnionReadings, PersonaTor, Predecessor, PreparedTor, RunningTor,
    StillUp, TorPosture,
};
use crate::PassKey;

/// The serving identity and the shape of its published port.
///
/// Takes an [`OnionIdentity`] — the **expanded** credential — never a seed.
/// That is `ARCHIVAL_CHALLENGE_MECHANISM.md` §7.2 check (iii) made
/// structural: the custody boundary is *which secret crosses into the
/// serving side*, and a config that cannot hold a seed cannot hold the
/// master seed one convenient edit away from it. The derivation happens
/// wallet-side, once; what reaches this crate is already expanded.
///
/// The same boundary holds for the attestation key behind `key`: this
/// crate receives an object that can *sign*, never the secret it signs with
/// (see [`PassKey`]).
pub struct PersonaServing {
    /// The slot this persona serves. The host reads nothing from it: it is
    /// what a confirmation of this persona's onion is stamped with
    /// ([`crate::tor::OnionConfirmed::slot`]), so the bond gate cannot
    /// spend one persona's confirmation on another.
    pub slot: PSlot,
    /// The wallet-derived serving identity (expanded key + `.onion`).
    pub identity: OnionIdentity,
    /// Virtual port the onion publishes (the port a witness dials).
    pub virtual_port: u16,
    /// Per-rendezvous-circuit stream cap. **Carried placeholder
    /// (SPIKE-PIN-1), not a derivation** — parameterized so the W₂ rig
    /// chooses it (see [`OnionPorts`]).
    pub max_streams: u16,
    /// The persona's receipt key for the `SF-D8` pass countersignature. In
    /// production this is the engine's resident receipt key: a round-trip
    /// into the stake actor that holds the secret, which never crosses into
    /// this crate (`SF-D13`).
    ///
    /// **This field is where the host's scheme is chosen.** Its width is
    /// the receipt envelope's (hybrid scheme 3, Ed25519 + FN-DSA-1024),
    /// verified under the bond record's `receipt_sign_pk` and the receipt
    /// domain (`FN_DSA_HYBRID.md` §9). The signer the host builds over it
    /// and the endpoint it binds take their width from this type and name
    /// none of their own.
    pub key: Arc<dyn PassKey>,
    /// The `SF-D5` gate's height source: the configured daemon's tip,
    /// stamped by a producer the caller owns (see [`crate::signer`] for why
    /// the daemon and not the served store — `WSS-24`).
    ///
    /// Shared, not owned: the host reads it, and whoever built it keeps
    /// stamping. A cache nobody stamps refuses every anchor, which is the
    /// correct direction for a persona that cannot see the chain — but it
    /// is a wiring bug, not a posture.
    pub tip: Arc<DaemonTipCache>,
    /// Where `P`'s held shard bodies are read from, chunk by chunk. The
    /// endpoint streams `shard_frame` bodies from here; pin evidence still
    /// lives on the curve-tree witness the pinner acquires (`WSS-Q1`(a)).
    /// The source hands back plaintext copies, so the host holds no store
    /// key (`WSS-Q13`); in the wallet it is the body-store actor.
    pub bodies: Arc<dyn HeldShardSource>,
    /// The network this persona serves on. With the onion's public key, it
    /// is what the serving socket's name is derived from
    /// (`SERVE_TARGET_SOCKET.md` `SH-7`).
    pub network_id: [u8; SERVE_SOCKET_NETWORK_ID_LEN],
    /// Which directory the serving socket is bound in (`SH-6`).
    pub socket_place: ServeSocketPlace,
}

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

impl fmt::Debug for PersonaServing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The slot is left out: it is the persona's, and this is printed.
        f.debug_struct("PersonaServing")
            .field("identity", &self.identity)
            .field("virtual_port", &self.virtual_port)
            .field("max_streams", &self.max_streams)
            .field("key", &"<dyn PassKey>")
            .field("tip", &self.tip)
            .field("bodies", &"<dyn HeldShardSource>")
            .field("socket_place", &self.socket_place)
            .finish_non_exhaustive()
    }
}

/// The serving endpoint's aggregate counters, read through the host.
///
/// A store fault, an unreadable tip and a missing key render the same 503.
/// The counters split them into two buckets, in aggregate, and no finer:
/// `lookup_failures` is "this persona could not read what it needed" (the
/// store or the tip, pooled), and `sign_failures` is "the shard was held
/// and the key refused its pre-flight" — the actor holding the secret is
/// gone, decided before any shard byte is read. A persona whose key says no
/// to everything accrues only the latter. An ordinary miss — a shard the
/// persona simply does not hold — is the deliberate 404 and moves neither:
/// it moves `not_held`, its own count, which the health probe does not
/// alarm on (`WSS-Q17`).
///
/// `late_sign_failures` is not a 503 at all: the pre-flight said yes, the
/// whole shard went out, and the signer then refused, so the response
/// closed with the refusal trailer. It is kept apart from `sign_failures`
/// because the two differ in what the requester saw and in what the
/// persona spent — one shard open against a whole shard read, hashed and
/// sent for a response nobody can use.
///
/// `lookup_failures` has **two** causes, deliberately pooled because a
/// requester cannot distinguish them either: the serving store could not be
/// read, or there is no usable daemon tip to run the anchor gate against
/// (nothing stamped yet, the daemon has stopped following the chain, or the last
/// stamp aged out — `WSS-24`, see [`crate::signer`]). Both mean the same
/// thing to an operator, which is what the counter is for: this persona has
/// lost sight of something it needs, and passes are being lost to that
/// rather than to a signer that is down.
///
/// **How an operator sees them.** Sampled once per cadence by the
/// production serving task's health probe (`engine-core`'s
/// `serving::health`) through the detached
/// [`PersonaServingHost::counter_reader`] — its own task, so a refresh that
/// is waiting on the store actor cannot delay the reading — windowed with
/// [`Self::since`], and mapped onto the operator alarm board by
/// `shekyl-operator-alarm`'s `serve_health` producer — the `TJ-D` operator
/// surface `ARCHIVAL_SHARD_FETCH.md` `SF-D6` names. The producer ranks four
/// causes, in the order `serve_health` documents: the key refused, lookups
/// failed, the listener failed to accept, and connections turned away at
/// the in-flight cap (`refused`). A quiet tick clears the row. `served` and
/// `not_held` are not causes. Nor are `stall_cuts` and `whole_response_cuts`:
/// they count requesters, and a probe that stops reading moves them as
/// surely as a slow circuit. `serve_health::apply` does not read them, so a
/// tick whose only movement is those two clears. An operator reads them at
/// the detailed level of the staking service's status read, under the
/// status grant (`STAKING_SERVICE.md` STS-Q8; Rick, 2026-12-25), and nowhere
/// else; neither is logged when it moves (invariant 5). Until the service's
/// channel carries that read, it is the wallet RPC's `staking_info`, field
/// `serving_cuts`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServeCounters {
    /// Shards served (200 with a countersigned frame).
    pub served: u64,
    /// Connections refused over the in-flight cap.
    pub refused: u64,
    /// Valid requests for a shard the store does not hold: the 404
    /// (`WSS-Q17`). Noisy by design — a probe moves it as surely as a lost
    /// bonded shard — so it is a backstop, not an alarm; the reconcile is
    /// the alarm.
    pub not_held: u64,
    /// Requests the serving store could not answer: its tip height for the
    /// gate, or the shard's bytes (I/O, pruned). Not misses.
    pub lookup_failures: u64,
    /// Requests whose shard was held and whose key refused its pre-flight:
    /// no key resident (the 503, nothing sent).
    pub sign_failures: u64,
    /// Responses whose body went out and whose signer then refused (the
    /// refusal trailer).
    pub late_sign_failures: u64,
    /// Accept-loop errors.
    pub accept_errors: u64,
    /// Connections the write-stall rule ended: one write found no room
    /// for `WRITE_STALL_TIMEOUT`. Not an alarm cause.
    pub stall_cuts: u64,
    /// Connections the whole-response bound ended: the response write was
    /// still running when `WRITE_TIMEOUT` elapsed. Never also a stall cut.
    /// Not an alarm cause.
    pub whole_response_cuts: u64,
}

impl ServeCounters {
    /// One reading of the nine totals through a detached reader.
    ///
    /// The one place the endpoint's getters are gathered into this struct:
    /// [`PersonaServingHost::counters`] reads through it, and so does a
    /// probe holding only the [`ServeCounterReader`]. The nine loads are
    /// not one atomic snapshot; each total is monotone and the consumer
    /// windows them, so a request landing between two loads moves the
    /// next window rather than this one.
    #[must_use]
    pub fn read(reader: &ServeCounterReader) -> Self {
        Self {
            served: reader.served_count(),
            refused: reader.refused_count(),
            not_held: reader.not_held_count(),
            lookup_failures: reader.lookup_failure_count(),
            sign_failures: reader.sign_failure_count(),
            late_sign_failures: reader.late_sign_failure_count(),
            accept_errors: reader.accept_error_count(),
            stall_cuts: reader.stall_cut_count(),
            whole_response_cuts: reader.whole_response_cut_count(),
        }
    }

    /// The movement between an earlier reading and this one, per counter.
    ///
    /// The counters are session totals, so an operator question — "did the
    /// key refuse anything *this tick*" — is a difference, and this is its
    /// one home (rule 05): the alarm producer and anything else that windows
    /// the counters subtract here rather than each re-deriving the
    /// subtraction. Saturating, because a host restart inside the window
    /// resets the totals and a negative movement is not a reading.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            served: self.served.saturating_sub(earlier.served),
            refused: self.refused.saturating_sub(earlier.refused),
            not_held: self.not_held.saturating_sub(earlier.not_held),
            lookup_failures: self.lookup_failures.saturating_sub(earlier.lookup_failures),
            sign_failures: self.sign_failures.saturating_sub(earlier.sign_failures),
            late_sign_failures: self
                .late_sign_failures
                .saturating_sub(earlier.late_sign_failures),
            accept_errors: self.accept_errors.saturating_sub(earlier.accept_errors),
            stall_cuts: self.stall_cuts.saturating_sub(earlier.stall_cuts),
            whole_response_cuts: self
                .whole_response_cuts
                .saturating_sub(earlier.whole_response_cuts),
        }
    }
}

/// Why a serving host could not start.
///
/// A persona whose socket cannot be made does not start: there is no TCP
/// attempt after a failed socket and no second directory tried
/// (`SERVE_TARGET_SOCKET.md` `SH-9`). Each socket failure keeps the type of
/// the layer that found it (§4.6).
#[derive(Debug)]
pub enum HostError {
    /// The serving runtime could not be built, or the listener not created
    /// or handed to it.
    Bind {
        /// The error, verbatim.
        detail: String,
    },
    /// The account has no session directory and the host was given no
    /// directory for its socket ([`ServeSocketPlace::Session`]).
    #[cfg(unix)]
    NoSessionDirectory,
    /// The socket's path does not fit the onion's port line: too long for
    /// the platform's socket address, or a byte the line cannot carry.
    #[cfg(unix)]
    PortLine(PortLinePathError),
    /// The socket could not be bound: its directory is not this account's
    /// alone, a live socket answers at its path, something else is there,
    /// or the bind itself failed (`SH-8`).
    #[cfg(unix)]
    Socket(OwnerSocketRefusal),
    /// The serve-set could not be pinned, so nothing is served. See
    /// [`PinError`] — the two arms differ in remedy (retry vs rebuild).
    Pin(PinError),
    /// The persona's Tor instance ended at its start, before any Tor was
    /// launched: its directory was not claimed, the timing engine refused
    /// it, or the operating system's random source refused what its probe
    /// dials on. [`Self::tor_fault`] is its kind.
    Tor(InstanceEnd),
}

impl HostError {
    /// The kind of a [`Self::Tor`] end, which is what the operator's board
    /// says of it; `None` for every other error.
    #[must_use]
    pub fn tor_fault(&self) -> Option<crate::InstanceFault> {
        match self {
            Self::Tor(end) => Some(crate::InstanceFault::of(end)),
            Self::Pin(_) | Self::Bind { .. } => None,
            #[cfg(unix)]
            Self::NoSessionDirectory | Self::PortLine(_) | Self::Socket(_) => None,
        }
    }

    /// Why the serving socket was not made, which is what the operator's
    /// board says of a refused start (`serve-socket-refused`); `None` for
    /// every other error, and always on Windows, which serves over TCP
    /// loopback.
    #[must_use]
    pub fn socket_fault(&self) -> Option<ServeSocketFault> {
        match self {
            Self::Pin(_) | Self::Bind { .. } | Self::Tor(_) => None,
            #[cfg(unix)]
            Self::NoSessionDirectory => Some(ServeSocketFault::SessionMissing),
            #[cfg(unix)]
            Self::PortLine(error) => Some(ServeSocketFault::of_port_line(error)),
            #[cfg(unix)]
            Self::Socket(refusal) => Some(ServeSocketFault::of_refusal(refusal)),
        }
    }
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
    fn of_port_line(error: &PortLinePathError) -> Self {
        match error {
            PortLinePathError::TooLong { .. } => Self::PathLong,
            PortLinePathError::Byte => Self::PathByte,
            PortLinePathError::NotAbsolute => Self::Internal,
        }
    }

    fn of_refusal(refusal: &OwnerSocketRefusal) -> Self {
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

/// A start that failed, with what admitted it handed back: no Tor of this
/// start was launched, so the predecessor's standing is unchanged and the
/// caller may start again with it.
#[derive(Debug)]
pub struct StartFailed {
    /// Why the host did not start.
    pub error: HostError,
    /// What the start was admitted by.
    pub predecessor: Predecessor,
}

impl std::fmt::Display for StartFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for StartFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind { detail } => write!(f, "serving endpoint bind failed: {detail}"),
            #[cfg(unix)]
            Self::NoSessionDirectory => f.write_str(
                "this account has no session directory to put the serving socket in: \
                 give the wallet a directory for its socket (rpc-socket-file)",
            ),
            #[cfg(unix)]
            Self::PortLine(e) => write!(f, "the serving socket's path cannot be published: {e}"),
            #[cfg(unix)]
            Self::Socket(refusal) => write!(
                f,
                "the serving socket was not bound: {}",
                shekyl_p_serve::SocketRefusalWords(refusal)
            ),
            Self::Pin(e) => write!(f, "serving host did not start: {e}"),
            Self::Tor(end) => write!(f, "the persona's Tor did not start: {end:?}"),
        }
    }
}

impl std::error::Error for HostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pin(e) => Some(e),
            #[cfg(unix)]
            Self::PortLine(e) => Some(e),
            #[cfg(unix)]
            Self::NoSessionDirectory | Self::Socket(_) => None,
            Self::Bind { .. } | Self::Tor(_) => None,
        }
    }
}

/// The endpoint and the runtime it is bound on.
///
/// The pool is the last field, so Drop closes the endpoint and then
/// [`ServingPool`]'s drop stops the runtime without waiting. That stop
/// is [`shekyl_runtime::Pool::shutdown_background`]: a zero timeout,
/// safe on the engine's runtime, where this host is dropped on every
/// path that is not [`BoundServe::stop`]. Ordered shutdown drops the
/// endpoint and then awaits the runtime, so the listener is closed when
/// shutdown resolves. The host holds this as one field, so the order
/// does not depend on where that field sits among the host's others.
struct BoundServe {
    endpoint: PServeEndpoint,
    pool: ServingPool,
}

impl BoundServe {
    fn target(&self) -> &ServeTarget {
        self.endpoint.target()
    }

    fn counters(&self) -> &ServeCounterReader {
        self.endpoint.counters()
    }

    async fn stop(self) {
        let Self { endpoint, pool } = self;
        drop(endpoint);
        pool.stop().await;
    }
}

/// A bonded persona's serving host: the owner-only shard server, the onion
/// that makes it reachable, and the pins that keep its shards alive.
///
/// # What the composition adds over its two halves
///
/// Neither half is safe alone, and the unsafe combinations are the ones
/// this type removes:
///
/// - **The endpoint is bound exactly once, and the host owns it for its
///   whole life.** The Tor instance publishes the onion at *every* launch
///   of its Tor, to the target it was given once at its start: the same
///   socket every time. A rebind under an unchanged target (on Windows,
///   `:0` picks a fresh ephemeral port) would leave the onion mapped to a
///   dead listener: the persona would look healthy, publish at its
///   advertised address, and answer nothing. There is no rebind method here, and the
///   endpoint outlives every tor incarnation because it is not owned by
///   one. Same failure class as a vanguards rotation on restart — silent,
///   and paid for an epoch later at the slash.
/// - **Serving cannot start before the serve-set is pinned.** [`Self::start`]
///   takes a [`ServeSetPinner`] and acquires the witness itself. The
///   §9.6 item 4 hazard is not a startup step that could be reordered or
///   forgotten; there is no argument through which to hand in an
///   unpinned host.
/// - **The bytes it serves are not the bytes the pins retain.** `start`
///   streams `serving.bodies`, `P`'s body store (`WSS-Q1`(a)). The witness
///   still pins the curve-tree serve set (`CTS-7`: the concept survives,
///   re-keyed to shard `k`). A pin does not keep a `.pstore` row. The
///   body row is erased when the pin-release gate releases that shard
///   (`WSS-Q8`). That erase is a message to the body-store actor, which
///   keeps the key. This host does not hold the store or the key.
/// - **A serving persona always runs full vanguards.** The host starts its
///   instance with a persistent onion, and the shared driver manages the
///   guards of every persistent onion. The host has no value through which
///   to ask for an onion without them.
/// - **The endpoint knows its own persona's probe.** The instance checks
///   that the onion can be reached by dialling it; the endpoint is bound
///   with the table that probe's nonce is held in, and says the arrival to
///   the instance ([`crate::tor`]).
///
/// # Custody (§7.2(iii))
///
/// This host holds: an expanded [`OnionIdentity`], the live witness, and
/// the one [`ServeSetPinner`] taken at start. It holds no seed, no bond
/// spend authority, no body-store writer, and no handle on the curve-tree
/// store. Pinning writes and the witness's reads go through the pinner to
/// the curve-tree actor, the store's one owner. A
/// pin-release erase goes through the pinner to the body-store actor,
/// which keeps the key. The one assumption worth stating rather than leaving implicit:
/// the design frames the custody boundary as *which secret crosses the
/// process boundary*, and this host is in-process with the wallet — so
/// what enforces the boundary here is the type of what it can hold, not
/// an address space. Splitting the serving host into its own process is
/// a stronger form of the same rule and is not foreclosed by anything
/// here.
pub struct PersonaServingHost<P: ServeSetPinner> {
    /// Bound once in [`Self::start`]; never rebound. The endpoint and the
    /// runtime that runs it are one value, so the runtime cannot stop
    /// while the endpoint is still the thing that owns the accept task.
    bound: BoundServe,
    tor: RunningTor,
    service_id: ServiceId,
    /// The one pinner this host will ever use. Held rather than taken per
    /// call so the store the pins land in cannot change between the initial
    /// acquire and any later refresh — see [`Self::refresh`].
    pinner: P,
    /// Held, not just consumed: dropping the witness on the floor would
    /// make the pins look like a startup formality rather than a live
    /// property of this host. Behind a `Mutex` because it is exactly that —
    /// live — and [`Self::refresh`] replaces it as holdings change.
    pinned: Mutex<PinnedServeSet>,
    /// Failed [`Self::refresh`] attempts since the last successful one.
    ///
    /// **Host state on purpose, because every store-derived signal shares a
    /// failure mode with the thing it is watching.** The lag arms of
    /// [`Staleness`] read the curve-tree store; a fail-stopped curve-tree
    /// actor that cannot be resumed stops block ingest *and* fails every
    /// pin, so the stamp and the tip freeze together and the lag stays
    /// constant — an affirmative healthy reading on a wallet that is
    /// comprehensively broken. A count of attempts is the one local fact
    /// that fault cannot suppress, because the attempts keep happening.
    ///
    /// Relaxed ordering throughout: this is a counter read for a human, with
    /// no other state ordered against it.
    refresh_failures: AtomicU32,
    /// Serializes a whole [`Self::refresh`] attempt — read the witness, pin,
    /// install, update the tally — rather than each of its writes.
    ///
    /// The witness `Mutex` makes every individual assignment atomic and does
    /// nothing about the sequence they belong to. Two overlapping refreshes
    /// are a read-modify-write race on serving state: the slower attempt
    /// installs its older witness *after* the faster one has installed a
    /// newer, and a late failure can `fetch_add` a tally that a newer success
    /// has already cleared (or a late success `store(0)` over a newer
    /// failure). The result is a tripwire reporting the wrong thing in both
    /// directions — `RefreshFailing` on a host that is refreshing, and silence
    /// on one that is not, which is the direction that ends in a slash.
    ///
    /// A `tokio::sync::Mutex` rather than the `std` one because it is held
    /// across the pin's actor round trip. That is exactly the shape
    /// [`Self::lock_pinned`]'s lock must never take, and the two are
    /// deliberately different locks for that reason: this one spans the await,
    /// that one spans an assignment.
    ///
    /// Callers wait rather than being turned away, which keeps the contract
    /// worth having: when `refresh` returns `Ok`, the pins are current as of a
    /// moment at or after the call. A "someone else is already refreshing, so
    /// this was a no-op" success would be indistinguishable from a real one at
    /// the call site, and the caller most likely to hit it is the retry after
    /// a failure.
    refresh_gate: tokio::sync::Mutex<()>,
}

impl<P: ServeSetPinner> PersonaServingHost<P> {
    /// Bind the serving endpoint, point an onion at it, and start
    /// the persona's Tor instance.
    ///
    /// **Order matters and is fixed here.** The pins are taken first. The
    /// instance's inbox is opened before the endpoint binds, because the
    /// endpoint is bound with the sink its probe arrivals are said to. The
    /// endpoint binds before the instance starts, because its ephemeral
    /// port is the onion's target and cannot be known before the bind.
    /// Nothing downstream may re-derive the target.
    ///
    /// `predecessor` is what admits the start: the first persona this
    /// process serves, or the witness that the one before it has gone
    /// ([`Predecessor`]). A failed start hands it back.
    ///
    /// Returns as soon as the instance is started: the onion publishes
    /// once Tor is ready, which callers observe through [`Self::posture`]
    /// and [`Self::onion_readings`]. The `.onion` address is available
    /// immediately (it is derived, not assigned).
    ///
    /// # Errors
    ///
    /// [`HostError::Pin`] if the serve-set could not be pinned,
    /// [`HostError::Bind`] if the serving runtime or the listener cannot be
    /// created; on a Unix system `HostError::NoSessionDirectory`,
    /// `HostError::PortLine` and `HostError::Socket` if the socket cannot
    /// be made (`SERVE_TARGET_SOCKET.md` §4.6); and [`HostError::Tor`] if
    /// the instance ended at its start. Each comes with the predecessor.
    ///
    /// # The serving runtime
    ///
    /// The endpoint is bound **on the host's own runtime**
    /// ([`crate::runtime`], `SH-3`), so the accept loop and everything it
    /// spawns run there, at lowered CPU priority, and not on the runtime
    /// this call was made from. `priority_failures` is the caller's counter
    /// for threads the platform refused to lower; it is readable through
    /// the serving status whether or not this call returns a host. The
    /// instance runs on the runtime this call is made from.
    pub async fn start(
        tor: PersonaTor,
        serving: PersonaServing,
        pinner: P,
        priority_failures: &PriorityFailures,
        predecessor: Predecessor,
    ) -> Result<Self, StartFailed> {
        match Self::start_admitted(tor, serving, pinner, priority_failures).await {
            Ok(host) => {
                // Spent: this host's own shutdown mints the next one.
                let _spent: Predecessor = predecessor;
                Ok(host)
            }
            Err(error) => Err(StartFailed { error, predecessor }),
        }
    }

    async fn start_admitted(
        tor: PersonaTor,
        serving: PersonaServing,
        pinner: P,
        priority_failures: &PriorityFailures,
    ) -> Result<Self, HostError> {
        // Where the endpoint binds is decided first: every way the socket's
        // place can fail is a refusal before anything is pinned or bound
        // (`SERVE_TARGET_SOCKET.md` §4.6).
        let (place, line) = serve_place(&serving)?;
        // The pins are taken here, from the pinner this host keeps. Nothing
        // is handed in already-pinned, so there is no way to start a host
        // whose pins came from somewhere its refreshes cannot reach.
        let pinned = PinnedServeSet::acquire(&pinner)
            .await
            .map_err(HostError::Pin)?;
        // Bytes come from `P`'s body store, not from the pin witness.
        // The witness still proves the serve-set was pinned; the frames
        // it names live in `serving.bodies` (`WSS-Q1`(a)). The signer's
        // gate height is the daemon's tip on `serving.tip` (`WSS-24`).
        let provider = StoreShardProvider::new(serving.bodies);
        // The width is `serving.key`'s; the endpoint is bound at it.
        let signer: Arc<dyn PassSigner> = Arc::new(HostSigner::new(serving.tip, serving.key));
        // The instance's inbox, open before the bind: the endpoint is
        // bound with the sink its persona's probe arrivals are said to.
        let prepared = PreparedTor::new();
        let probes = prepared.probes();
        // The serving runtime first, then the bind *on* it: `tokio::spawn`
        // inside `bind` lands the accept loop on the runtime the bind future
        // runs on, and every connection task and blocking hop follows the
        // accept loop. Awaited through the join handle, never `block_on`,
        // because this call is itself inside the engine's runtime.
        let pool = ServingPool::build(priority_failures).map_err(|e| HostError::Bind {
            detail: e.to_string(),
        })?;
        let endpoint = pool
            .handle()
            .spawn(async move {
                PServeEndpoint::bind_with_probes(&place, Arc::new(provider), signer, probes).await
            })
            .await
            .map_err(|join| HostError::Bind {
                detail: join.to_string(),
            })?
            .map_err(HostError::from)?;
        // Hard invariant 4 (`ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6.1): only
        // the owner can reach the serve target. The bind is the target's
        // only constructor: on a Unix system a socket in a directory this
        // account alone can enter, on Windows a loopback port. Nothing here
        // can name another.
        let forward = forward_to(endpoint.target(), line);
        let service_id = serving.identity.service_id().clone();
        let ports = OnionPorts {
            virtual_port: serving.virtual_port,
            max_streams: serving.max_streams,
        };
        let tor = prepared
            .start(tor, serving.identity, serving.slot, ports, forward)
            .map_err(HostError::Tor)?;

        Ok(Self {
            bound: BoundServe { endpoint, pool },
            tor,
            service_id,
            pinner,
            pinned: Mutex::new(pinned),
            refresh_failures: AtomicU32::new(0),
            refresh_gate: tokio::sync::Mutex::new(()),
        })
    }

    /// The `.onion` address this persona serves at — derived, so it is
    /// known before tor is.
    #[must_use]
    pub fn service_id(&self) -> &ServiceId {
        &self.service_id
    }

    /// The transport's posture, as the alarm board's transport rows read
    /// it. It says how Tor stands, and nothing of the onion: whether the
    /// onion can be reached is [`Self::onion_readings`].
    #[must_use]
    pub fn posture(&self) -> watch::Receiver<TorPosture> {
        self.tor.posture()
    }

    /// The bond gate's read of whether this persona's onion is confirmed
    /// reachable now ([`crate::tor::OnionConfirmed`]).
    #[must_use]
    pub fn confirmations(&self) -> Confirmations {
        self.tor.confirmations()
    }

    /// The alarm board's read of the onion's reachability, and the signal
    /// that it moved.
    #[must_use]
    pub fn onion_readings(&self) -> OnionReadings {
        self.tor.readings()
    }

    /// A snapshot of the serve-set these pins cover.
    #[must_use]
    pub fn pinned_serve_set(&self) -> PinnedServeSet {
        self.lock_pinned().clone()
    }

    /// Take the serve-set lock, **tolerating poisoning**.
    ///
    /// A poisoned mutex means some task panicked while holding this lock, and
    /// the standard reflex — propagate — is wrong here for two reasons. The
    /// critical sections are a `clone` and a single assignment, so there is no
    /// torn state a panic could have left behind: the witness inside is either
    /// the old value or the new one, and both are whole. And the cost of
    /// propagating is paid on a serving host, where every subsequent read
    /// becoming a panic converts one unrelated fault into a persona that stops
    /// answering — which is a slash. `expect` here would trade a recoverable
    /// condition for the exact outcome this crate exists to prevent.
    fn lock_pinned(&self) -> std::sync::MutexGuard<'_, PinnedServeSet> {
        self.pinned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Re-derive the pins from a freshly read bond record.
    ///
    /// **Call this unconditionally on every refresh tick — do not gate it on
    /// "did holdings change".** Pinning is idempotent and additive, so
    /// re-pinning an unchanged set costs one bounded write and re-pinning a
    /// grown one closes the slashing direction outright. A conditional
    /// refresh reintroduces the question "did we notice the change", which is
    /// the question §9.6 item 4 exists because nobody can answer reliably.
    ///
    /// **Acquire before release.** The new witness is minted — meaning its
    /// pins are already applied — before the old one is dropped, so there is
    /// no instant in which neither covers the set. The pin call runs outside
    /// the lock (it awaits an actor round trip), and only the swap is
    /// serialized; a failure leaves the previous witness in place, which is
    /// the safe direction: stale pins retain bytes, missing pins lose them.
    ///
    /// **Takes no pinner, and that is what keeps the pins in the store being
    /// served.** `refreshed` keeps *this host's* store, refusing a report
    /// that names another, because the endpoint never rebinds and so the
    /// served store cannot change. If the refresh could be handed a different pinner, its pins
    /// could land in a different store while the witness claimed they were
    /// here — a witness asserting safety for a store nobody is serving, which
    /// is worse than no witness. One host, one pinner, taken at `start`.
    ///
    /// The set is not supplied either: the pinner reports the shards it
    /// derived from the connected record. A serving host does not name its
    /// own obligations on any tick, first or later.
    ///
    /// **Every attempt is counted, and that is what makes the tripwire
    /// whole.** A failure here is recorded on the host, so
    /// [`Self::staleness`] can report it even when the same fault has frozen
    /// the store-derived clocks — see [`Staleness::RefreshFailing`]. The
    /// caller still gets the error; it does not have to keep the tally to
    /// get an honest reading back.
    ///
    /// # Errors
    ///
    /// [`PinError`] as [`PinnedServeSet::refreshed`]; the host keeps serving
    /// on its previous pins either way.
    pub async fn refresh(&self) -> Result<(), PinError> {
        // Clone the current witness rather than holding the lock across the
        // await: the pin is an actor round trip, and holding a lock across it
        // is the shape the curve-tree actor's own lock-ordering rule exists
        // to forbid.
        //
        // Taken before the witness is read, not just around the install: the
        // whole attempt is one read-modify-write on serving state, and gating
        // only the write would still let a slow attempt overwrite a newer
        // witness with one derived from a staler read. See `refresh_gate`.
        let _gate = self.refresh_gate.lock().await;
        let current = self.pinned_serve_set();
        match current.refreshed(&self.pinner).await {
            Ok(next) => {
                *self.lock_pinned() = next;
                self.refresh_failures.store(0, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.refresh_failures.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Whether the serve-set is still tracking the bond record.
    ///
    /// The detector for a refresh that is no longer keeping up, in either of
    /// the two shapes that has. Poll this beside the tor posture.
    ///
    /// - **Stopped.** The P-scan task halts into its own log on a
    ///   chain-exhaustiveness anomaly, is cancelled, panics, or was never
    ///   started. Nothing on the serving side observes that, so the evidence
    ///   is the store's ingest climbing past the tip stamped at the last
    ///   successful refresh.
    /// - **Failing.** Refresh keeps being attempted and keeps returning
    ///   [`PinError`]. This arm is checked **first**, and it is checked
    ///   before any store read, because the fault that produces it may be
    ///   the same fault that has frozen the store's clocks — a curve-tree
    ///   actor that fail-stopped and could not be resumed stops ingest and
    ///   fails every pin at once. Asking the store first would let that case
    ///   answer `Current`.
    ///
    /// A store read failure while refresh is failing therefore does not mask
    /// the reading: there is nothing to read.
    ///
    /// The store is read through this host's pinner, outside the serve-set
    /// lock: the witness is cloned out first, as [`Self::refresh`] does.
    ///
    /// # Errors
    ///
    /// [`PinError`] as [`PinnedServeSet::staleness`].
    pub async fn staleness(&self, bound: StalenessBound) -> Result<Staleness, PinError> {
        let consecutive = self.refresh_failures.load(Ordering::Relaxed);
        if consecutive > 0 {
            return Ok(Staleness::RefreshFailing { consecutive });
        }
        let pinned = self.pinned_serve_set();
        pinned.staleness(&self.pinner, bound).await
    }

    /// Where the endpoint the onion targets listens: the socket's path on a
    /// Unix system, the loopback address on Windows.
    ///
    /// Stable for the host's whole life — that is the invariant, not an
    /// implementation note (see the type doc). Exposed so a test, or the W₂
    /// rig, can reach the serving loop directly without the onion leg.
    #[must_use]
    pub fn serve_target(&self) -> &ServeTarget {
        self.bound.target()
    }

    /// The endpoint's aggregate counters.
    ///
    /// Aggregate and monotone by design: there is no per-request structure
    /// to read here, because there is no per-request record anywhere in the
    /// serving path.
    #[must_use]
    pub fn counters(&self) -> ServeCounters {
        ServeCounters::read(self.bound.counters())
    }

    /// The counters' read side, detached from this host.
    ///
    /// For a watcher on its own task: the host's [`Self::refresh`] awaits
    /// the store actor with no timeout, so a reading taken through `&self`
    /// between refreshes is taken only when a refresh is not in flight. A
    /// clone of this reader samples whenever its own tick fires. It stays
    /// readable after [`Self::shutdown`]; the totals just stop moving.
    #[must_use]
    pub fn counter_reader(&self) -> ServeCounterReader {
        self.bound.counters().clone()
    }

    /// Stop serving: the Tor first, then the listener
    /// (`TOR_PERSONA_HOST_ROUND.md` §8).
    ///
    /// **That order is the point.** The instance is told to stop and its
    /// run is awaited; when the run has returned, the Tor has exited or
    /// been killed, so no circuit can reach the endpoint. Only then
    /// are the endpoint and its runtime stopped. Dropping the listener
    /// first would leave a live onion mapping at a closed port for the
    /// length of the teardown, which is a worse failure than being
    /// offline: a witness reaching it gets a connection refused mid-window
    /// rather than an unreachable service it can retry.
    ///
    /// No `DEL_ONION` is sent: an exited Tor is the stronger fact. The
    /// onion's descriptor stays at the directories until it expires, up to
    /// three hours; a caller in that time gets no introduction. The witness
    /// says the onion answers nobody, not that the directories forgot it.
    ///
    /// # Errors
    ///
    /// [`StillUp`] when the instance's task panicked or was cancelled:
    /// nothing proves the Tor is gone, and no persona can start in this
    /// process again. The endpoint and its runtime are stopped all the
    /// same.
    pub async fn shutdown(self) -> Result<OnionDropped, StillUp> {
        let dropped = self.tor.stop().await;
        // Then the endpoint, then its runtime. The listener is closed —
        // not merely told to close — by the time this returns (`SH-3`).
        self.bound.stop().await;
        dropped
    }
}

impl<P: ServeSetPinner> std::fmt::Debug for PersonaServingHost<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The serving address is the persona's identity on the wire; it is
        // chain-public, but there is nothing here worth printing by default.
        f.debug_struct("PersonaServingHost").finish_non_exhaustive()
    }
}

impl From<BindRefused> for HostError {
    fn from(refused: BindRefused) -> Self {
        match refused {
            #[cfg(unix)]
            BindRefused::Socket(refusal) => Self::Socket(refusal),
            BindRefused::Io(error) => Self::Bind {
                detail: error.to_string(),
            },
        }
    }
}

/// The socket the persona's endpoint binds, and the port line its onion
/// publishes it with (`SERVE_TARGET_SOCKET.md` `SH-6`, `SH-7`, §4.6).
///
/// The path is measured against the port line before the directory is
/// asserted and before anything is bound, so a path the line cannot carry
/// is its own refusal, never a truncated bind.
#[cfg(unix)]
fn serve_place(serving: &PersonaServing) -> Result<(ServePlace, PortLinePath), HostError> {
    let dir = socket_directory(&serving.socket_place, shekyl_os_account::session_dir)?;
    let name = ServeSocketName::derive(&serving.network_id, &serving.identity.public_key());
    let line = PortLinePath::new(&dir.join(name.file_name())).map_err(HostError::PortLine)?;
    let dir = ServeSocketDir::assert(&dir)
        .map_err(|fault| HostError::Socket(OwnerSocketRefusal::Directory(fault)))?;
    Ok((ServePlace::socket(dir, name), line))
}

/// The directory the socket goes in: the one the operator named, or the
/// account's session directory, which `session` finds and is asked for only
/// when the place is the session's. No session directory is its own refusal
/// (§4.6), never a second directory tried (`SH-9`).
#[cfg(unix)]
fn socket_directory(
    place: &ServeSocketPlace,
    session: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, HostError> {
    match place {
        ServeSocketPlace::Session => session().ok_or(HostError::NoSessionDirectory),
        ServeSocketPlace::Named(dir) => Ok(dir.clone()),
    }
}

/// A loopback port (`SH-5`): nothing to measure and nothing to assert.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // the Unix form refuses; one call site
fn serve_place(_serving: &PersonaServing) -> Result<(ServePlace, ()), HostError> {
    Ok((ServePlace::loopback(), ()))
}

/// What the onion forwards to: the socket's port line, measured before the
/// bind.
#[cfg(unix)]
fn forward_to(_target: &ServeTarget, line: PortLinePath) -> Forward {
    Forward::Unix(line)
}

/// What the onion forwards to: the bound loopback address.
#[cfg(windows)]
fn forward_to(target: &ServeTarget, (): ()) -> Forward {
    Forward::Loopback(target.addr())
}

#[cfg(all(test, unix))]
mod socket_directory_tests {
    use super::{socket_directory, HostError, ServeSocketPlace};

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

    use super::HostError;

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

        use super::ServeSocketFault as F;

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

#[cfg(test)]
mod counters_tests {
    use super::ServeCounters;

    /// Every total at its own value, so a field that windows against
    /// another's earlier reading cannot pass.
    fn reading(base: u64) -> ServeCounters {
        ServeCounters {
            served: base + 1,
            refused: base + 2,
            not_held: base + 3,
            lookup_failures: base + 4,
            sign_failures: base + 5,
            late_sign_failures: base + 6,
            accept_errors: base + 7,
            stall_cuts: base + 8,
            whole_response_cuts: base + 9,
        }
    }

    /// The movement is each total less its own earlier reading. Red edit:
    /// window one field against another's, or leave a field at its total.
    #[test]
    fn each_total_windows_against_its_own_earlier_reading() {
        let earlier = reading(0);
        let now = ServeCounters {
            served: 101,
            refused: 202,
            not_held: 303,
            lookup_failures: 404,
            sign_failures: 505,
            late_sign_failures: 606,
            accept_errors: 707,
            stall_cuts: 808,
            whole_response_cuts: 909,
        };
        assert_eq!(
            now.since(&earlier),
            ServeCounters {
                served: 100,
                refused: 200,
                not_held: 300,
                lookup_failures: 400,
                sign_failures: 500,
                late_sign_failures: 600,
                accept_errors: 700,
                stall_cuts: 800,
                whole_response_cuts: 900,
            }
        );
    }

    /// A restart inside the window resets the totals; that reads as no
    /// movement, not as a negative one.
    #[test]
    fn a_reset_inside_the_window_is_no_movement() {
        assert_eq!(reading(0).since(&reading(1_000)), ServeCounters::default());
    }
}
