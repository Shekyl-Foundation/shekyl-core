// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`PersonaServingHost`]: the loopback serving loop and the onion that
//! publishes it, composed into one object with one lifetime.

use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_p_serve::{
    HeldShardSource, PServeEndpoint, PassSigner, ServeCounterReader, StoreShardProvider,
};
use shekyl_tor_control_wallet::service::{
    OnionIdentity, OnionServiceSpec, ServiceId, ServingPosture, TorPosture, WalletTorControl,
    WalletTorControlConfig,
};
use tokio::sync::watch;

use crate::daemon_tip::DaemonTipCache;
use crate::runtime::{PriorityFailures, ServingPool};
use crate::serve_set::{PinError, PinnedServeSet, ServeSetPinner, Staleness, StalenessBound};
use crate::signer::HostSigner;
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
    /// The wallet-derived serving identity (expanded key + `.onion`).
    pub identity: OnionIdentity,
    /// Virtual port the onion publishes (the port a witness dials).
    pub virtual_port: u16,
    /// Per-rendezvous-circuit stream cap. **Carried placeholder
    /// (SPIKE-PIN-1), not a derivation** — parameterized so the W₂ rig
    /// chooses it (see [`OnionServiceSpec`]).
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
}

impl fmt::Debug for PersonaServing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonaServing")
            .field("identity", &self.identity)
            .field("virtual_port", &self.virtual_port)
            .field("max_streams", &self.max_streams)
            .field("key", &"<dyn PassKey>")
            .field("tip", &self.tip)
            .field("bodies", &"<dyn HeldShardSource>")
            .finish()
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
/// surface `ARCHIVAL_SHARD_FETCH.md` `SF-D6` names. A tick in which the key
/// refused is an alarm; a tick in which only lookups failed is a different
/// alarm; a tick in which only the listener failed to accept is a third; a
/// quiet tick clears the row. `refused` is load, not a fault, and is not on
/// the board.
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
}

impl ServeCounters {
    /// One reading of the seven totals through a detached reader.
    ///
    /// The one place the endpoint's getters are gathered into this struct:
    /// [`PersonaServingHost::counters`] reads through it, and so does a
    /// probe holding only the [`ServeCounterReader`]. The seven loads are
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
        }
    }
}

/// Why a serving host could not start.
#[derive(Debug)]
pub enum HostError {
    /// The loopback listener could not be bound.
    Bind {
        /// The bind error, verbatim.
        detail: String,
    },
    /// The serve-set could not be pinned, so nothing is served. See
    /// [`PinError`] — the two arms differ in remedy (retry vs rebuild).
    Pin(PinError),
    /// The bound endpoint's address was refused as an `ADD_ONION` target.
    ///
    /// Unreachable in practice — [`PServeEndpoint::bind`] binds
    /// `127.0.0.1:0` and nothing else — and kept as a typed refusal rather
    /// than an `expect` precisely because it guards a **privacy** invariant
    /// (hard invariant 4: the serve target is loopback). If the two ever
    /// disagree, the persona must fail to start, not start with its shard
    /// server on a routable interface.
    NonLoopbackTarget,
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind { detail } => write!(f, "serving endpoint bind failed: {detail}"),
            Self::Pin(e) => write!(f, "serving host did not start: {e}"),
            Self::NonLoopbackTarget => {
                f.write_str("serving endpoint address was refused as a non-loopback onion target")
            }
        }
    }
}

impl std::error::Error for HostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pin(e) => Some(e),
            Self::Bind { .. } | Self::NonLoopbackTarget => None,
        }
    }
}

/// The loopback endpoint and the runtime it is bound on.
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
    fn addr(&self) -> std::net::SocketAddr {
        self.endpoint.addr()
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

/// A bonded persona's serving host: the loopback shard server, the onion
/// that makes it reachable, and the pins that keep its shards alive.
///
/// # What the composition adds over its two halves
///
/// Neither half is safe alone, and the unsafe combinations are the ones
/// this type removes:
///
/// - **The endpoint is bound exactly once, and the host owns it for its
///   whole life.** `WalletTorControl` republishes the onion on *every*
///   incarnation's `Ready` from the [`OnionServiceSpec`] in its config — the
///   same loopback target every time. A rebind (`:0` picks a fresh ephemeral
///   port) under an unchanged spec would leave the onion mapped to a dead
///   port: the persona would look healthy, publish at its advertised
///   address, and answer nothing. There is no rebind method here, and the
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
/// - **A serving persona always runs full vanguards.** The posture this host
///   writes is [`ServingPosture::Serving`], the one variant that carries both
///   the onion and `VanguardsMode::Managed`. The "onion without vanguards"
///   combination has no representation to reach.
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
    tor: WalletTorControl,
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
    /// Bind the loopback serving endpoint, point an onion at it, and start
    /// the supervisor.
    ///
    /// **Order matters and is fixed here.** The endpoint binds first,
    /// because its ephemeral port is the onion's target and cannot be known
    /// before the bind; the spec is then built against that address and the
    /// supervisor started. Nothing downstream may re-derive the target.
    ///
    /// `tor.posture` is **overwritten** with the serving posture this host
    /// builds. A serving host serves by definition, and the posture is the
    /// one field of the supervisor config it is the sole correct author of;
    /// refusing a mis-set value instead would be a runtime check on a
    /// question the caller was never being asked. Every other field of
    /// `tor` — binary source, data dir, event sink, policy, offline-test
    /// flag — is the caller's.
    ///
    /// Returns as soon as the supervisor is spawned: the onion publishes on
    /// the first incarnation's `Ready`, which callers observe through
    /// [`Self::posture`]. The `.onion` address is available immediately
    /// (it is derived, not assigned), so a persona can be advertised
    /// without waiting for tor.
    ///
    /// # Errors
    ///
    /// [`HostError::Pin`] if the serve-set could not be pinned,
    /// [`HostError::Bind`] if the serving runtime or the loopback listener
    /// cannot be created, and [`HostError::NonLoopbackTarget`] if the bound
    /// address is refused as an onion target.
    ///
    /// # The serving runtime
    ///
    /// The endpoint is bound **on the host's own runtime**
    /// ([`crate::runtime`], `SH-3`), so the accept loop and everything it
    /// spawns run there, at lowered CPU priority, and not on the runtime
    /// this call was made from. `priority_failures` is the caller's counter
    /// for threads the platform refused to lower; it is readable through
    /// the serving status whether or not this call returns a host.
    ///
    /// # The predecessor's token
    ///
    /// `predecessor` is the [`OnionDown`] the wallet's previous host
    /// returned from [`Self::shutdown`], or `None` for the wallet's first
    /// host (`SINGLE_STAKE_ENTRY.md` SV-Q4). It is consumed only when a host
    /// is returned. A failed start published nothing, so the error hands the
    /// token back ([`StartFailed::predecessor`]) for the next attempt.
    pub async fn start(
        tor: WalletTorControlConfig,
        serving: PersonaServing,
        pinner: P,
        priority_failures: &PriorityFailures,
        predecessor: Option<OnionDown>,
    ) -> Result<Self, StartFailed> {
        match Self::start_inner(tor, serving, pinner, priority_failures).await {
            // The started host spends the token.
            Ok(host) => {
                let _spent = predecessor;
                Ok(host)
            }
            Err(error) => Err(StartFailed { error, predecessor }),
        }
    }

    async fn start_inner(
        mut tor: WalletTorControlConfig,
        serving: PersonaServing,
        pinner: P,
        priority_failures: &PriorityFailures,
    ) -> Result<Self, HostError> {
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
            .spawn(PServeEndpoint::bind(Arc::new(provider), signer))
            .await
            .map_err(|join| HostError::Bind {
                detail: join.to_string(),
            })?
            .map_err(|e| HostError::Bind {
                detail: e.to_string(),
            })?;

        let spec = OnionServiceSpec::new(
            serving.identity,
            serving.virtual_port,
            endpoint.addr(),
            serving.max_streams,
        )
        .ok_or(HostError::NonLoopbackTarget)?;
        let service_id = spec.service_id().clone();

        tor.posture = ServingPosture::Serving(spec);
        let tor = WalletTorControl::spawn(tor);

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

    /// The supervisor's posture channel (`Ready` means SOCKS discovered
    /// *and* the onion published).
    #[must_use]
    pub fn posture(&self) -> watch::Receiver<TorPosture> {
        self.tor.posture()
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

    /// The bound loopback address the onion targets.
    ///
    /// Stable for the host's whole life — that is the invariant, not an
    /// implementation note (see the type doc). Exposed so a test, or the W₂
    /// rig, can dial the serving loop directly without the onion leg.
    #[must_use]
    pub fn serve_addr(&self) -> std::net::SocketAddr {
        self.bound.addr()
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

    /// Stop serving: tear the onion down first, then the listener.
    ///
    /// **That order is the point.** `WalletTorControl::shutdown` awaits the
    /// current incarnation's child being reaped, and the actor's `on_stop`
    /// has already `DEL_ONION`'d what it published — so by the time this
    /// returns, no descriptor points at the loopback port. Dropping the
    /// listener first would leave a live onion mapping at a closed port for
    /// the length of the teardown, which is a worse failure than being
    /// offline: a witness reaching it gets a connection refused mid-window
    /// rather than an unreachable service it can retry.
    ///
    /// Returns the [`OnionDown`] the wallet's next host takes: minted here,
    /// after the onion is gone, and nowhere else (SV-Q4).
    pub async fn shutdown(self) -> OnionDown {
        self.tor.shutdown().await;
        // Then the endpoint, then its runtime. The listener is closed —
        // not merely told to close — by the time this returns (`SH-3`).
        self.bound.stop().await;
        OnionDown {
            _minted_by_shutdown: (),
        }
    }
}

/// Proof that a host's onion is no longer published: what
/// [`PersonaServingHost::shutdown`] returns once tor has `DEL_ONION`'d it and
/// been reaped (`SINGLE_STAKE_ENTRY.md` SV-Q4).
///
/// The next host's [`PersonaServingHost::start`] consumes it, so a wallet's
/// second onion cannot start while its first is still up. Only
/// `shutdown` constructs one, and it is neither `Clone` nor `Copy`: one
/// shutdown admits one start.
#[derive(Debug)]
#[must_use = "the next host's start needs the token; dropping it leaves the wallet unable to serve"]
pub struct OnionDown {
    _minted_by_shutdown: (),
}

/// A [`PersonaServingHost::start`] that returned no host. Nothing was
/// published, so the predecessor's token comes back with the reason.
#[derive(Debug)]
pub struct StartFailed {
    /// Why no host started.
    pub error: HostError,
    /// The token that was offered, unspent.
    pub predecessor: Option<OnionDown>,
}

impl<P: ServeSetPinner> std::fmt::Debug for PersonaServingHost<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The serving address is the persona's identity on the wire; it is
        // chain-public, but there is nothing here worth printing by default.
        f.debug_struct("PersonaServingHost").finish_non_exhaustive()
    }
}
