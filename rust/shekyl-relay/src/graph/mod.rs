// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One Dandelion++ relay: every established session, and the steps that
//! schedule them.
//!
//! The network is a property of a session's connector, read at hop 0, at the
//! stem embargo, and at cover. It is not a property of this type. The type
//! owns the state §18.5 assigned to Rust: peer fluff queues, the stem map,
//! the epoch role, and the noise **schedule** (enable bit, cadence,
//! per-channel deadlines). Noise **buffers** live in [`crate::NoiseQueues`]
//! (`COVER_TRAFFIC_RESTORATION.md` §2.9 step 2). C++ is transport. The
//! development opt-in can ask for cover; Rust refuses that ask unless a
//! configured connector is an open link, and it sends cover only to a
//! session on such a connector. Tor is volume cover and takes no envelope.
//! A transaction body is still an opaque blob here. See
//! `DAEMON_RELAY_PRIVACY.md` criterion 4 and `TOR_COVER_POSTURE.md`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use shekyl_draw_rng::RelayRng;
use shekyl_levin::{NewTransactionsSize, CAP_NEW_TRANSACTIONS};
use shekyl_relay_privacy::basis::DerivationMs;
use shekyl_relay_privacy::params::{carrier, inherited, DandelionParams};
use shekyl_relay_privacy::schedule::{
    DelayFamily, EmbargoTimer, EpochScheduler, FluffScheduler, Millis, NoiseCadence, PeerDirection,
};
use shekyl_relay_privacy::stem_map::{ConnectionId, SlotIndex};
use shekyl_transport_layer::{declaration, Assessment, Declaration, NativeEncryption, YesNo};
pub use shekyl_transport_layer::{ConnectorId, CoverClass};
use shekyl_types::relay::RelayMethod;
pub use shekyl_types::{StanceTurn, SyncPosition, SyncStance};

use crate::noise_queue::NOISE_EPOCH_WINDOWS;
use crate::stem_watch::{StemTally, StemTallySnapshot, StemWatch, TxId};

mod cover;
mod embargo;
mod epoch_map;
mod hidden_slot;
mod lane;
mod origin;

pub use embargo::{
    embargo_fire_wait_secs, embargo_quiet_wait_secs, origin_publication_budget_ms, Circulating,
    EmbargoWork, OriginPublication, StemWork, FIRE_WAIT_MISS_ONE_IN, NEVER_SENT_RETRY_MS,
};
pub use origin::OriginVerdict;

use epoch_map::EpochMap;

pub use cover::{any_open_link, cover_class, transit_ms};

/// One opaque transaction blob shared across every peer that accepted a fluff
/// batch.
///
/// Fan-out clones the [`Arc`], not the bytes. The FFI maps each inbound span
/// into one of these once; per-peer queues hold cheap handles. Sorting and
/// de-duplication on flush compare by content (`Arc<[u8]>: Ord`).
pub type TxBlob = Arc<[u8]>;

/// The longest declared connector transit.
///
/// The overdue budget for this node's own transaction, and the wait a test
/// gives an embargo fire, do not know which connector carried the stem —
/// the pool does not store one — so they are read over this transit rather
/// than naming a connector. A connector with no assessed transit is not in the max. A
/// later connector with a longer transit raises the wait without a new call
/// site. *Records-was: `longest_measured_transit`, an `f64`; the values
/// were never measurements (§97).*
#[must_use]
pub fn longest_transit() -> DerivationMs {
    ConnectorId::ALL
        .iter()
        .copied()
        .filter_map(transit_ms)
        .max_by_key(|transit| transit.ms())
        .expect("a connector with an assessed transit")
}

/// One embargo table per assessed transit, for the life of the process.
///
/// The table is a pure function of that cell's milliseconds. Building it
/// walks a geometric mass until the tail cutoff, and the stem path asks
/// the question once per peer per decision. The first ask for a transit
/// builds the table; every later ask clones the [`Arc`].
type EmbargoTables = Mutex<Vec<(u32, Arc<EmbargoTimer>)>>;

fn embargo_tables() -> &'static EmbargoTables {
    static TABLES: OnceLock<EmbargoTables> = OnceLock::new();
    TABLES.get_or_init(|| Mutex::new(Vec::new()))
}

/// The observation window for `declaration`, when its transit cell is assessed.
fn embargo_timer(declaration: &Declaration) -> Option<Arc<EmbargoTimer>> {
    let Assessment::Assessed(transit) = declaration.transit_ms() else {
        return None;
    };
    let tables = embargo_tables();
    let mut guard = tables
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, timer)) = guard.iter().find(|(key, _)| *key == transit.ms()) {
        return Some(Arc::clone(timer));
    }
    let timer = Arc::new(EmbargoTimer::adopted(
        &shekyl_relay_privacy::params::DandelionParams::adopted_for_transit_ms(transit),
    ));
    guard.push((transit.ms(), Arc::clone(&timer)));
    Some(timer)
}

fn hides_address(declaration: &Declaration) -> bool {
    declaration.address_hidden_from_peer() == Assessment::Assessed(YesNo::Yes)
}

/// This connector's declaration says the peer does not learn this node's address.
///
/// The cell is the connector's description. A connector that has not assessed
/// the cell is not eligible.
#[must_use]
pub fn address_hidden_from_peer(connector: ConnectorId) -> bool {
    hides_address(&declaration(connector.column()))
}

/// True when any configured connector declares that the peer does not learn
/// this node's address. Computed once, at construction.
#[must_use]
pub fn any_hides_address_from_peer(configured: &[ConnectorId]) -> bool {
    configured.iter().copied().any(address_hidden_from_peer)
}

/// This connector's native encryption cell says a network observer cannot
/// read the byte stream.
///
/// [`NativeEncryption::Classical`] is encrypted.
/// [`NativeEncryption::NoneNative`] is not: an added layer is a transport
/// plan, not this cell. [`Assessment::NotAssessed`] is not presumed encrypted.
///
/// Anonymity is [`address_hidden_from_peer`]. The two cells agree on the
/// connectors that exist today, and a later connector may set only one.
#[must_use]
pub fn link_encrypted(connector: ConnectorId) -> bool {
    matches!(
        declaration(connector.column()).encryption(),
        Assessment::Assessed(NativeEncryption::Classical)
    )
}

/// True when any configured connector's link is encrypted.
///
/// The encryption cell. Cover eligibility is [`cover_class`], which
/// disagrees with this on Tor: the link is encrypted and still takes no
/// envelope.
#[must_use]
pub fn any_link_encrypted(configured: &[ConnectorId]) -> bool {
    configured.iter().copied().any(link_encrypted)
}

// The seam's byte contract. C++ `static_assert`s the same literals; neither
// compiler sees the other, so both pins are what make a renumbering fail
// on the side that renumbered. `NetZone` pins live with that type.
const _: () = {
    assert!(RelayMethod::None as u8 == 0);
    assert!(RelayMethod::Local as u8 == 1);
    assert!(RelayMethod::Stem as u8 == 2);
    assert!(RelayMethod::Fluff as u8 == 3);
    assert!(RelayMethod::Block as u8 == 4);
};

/// What the zone knows about one connected peer's pending fluff batch.
///
/// The inherited `context_t` carries the same three facts. `queued` holds
/// transaction blobs the zone has accepted but not yet released to transport;
/// they are opaque here by design — this crate schedules, it does not serialize
/// (see the crate docs on why the framing stays C++).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerFluff {
    /// Blobs waiting for this peer's flush deadline.
    ///
    /// Shared handles ([`TxBlob`]) so a fluff to N peers does not make
    /// N full payload copies of every accepted batch. The deadline itself is
    /// **not** here — `FluffScheduler` owns pending deadlines, and a copy in
    /// this struct would be a second owner of the same fact (§18.5).
    pub queued: VecDeque<TxBlob>,
    /// Who dialed whom — the inherited code gives outbound peers half the
    /// inbound fluff delay, and [`shekyl_relay_privacy::schedule::FluffScheduler`]
    /// keeps that asymmetry.
    pub direction: PeerDirection,
    /// The connector that carried this session. A partition key. Behaviour
    /// reads [`Self::declaration`], not this identity.
    pub connector: ConnectorId,
    /// The declaration copied when the session was admitted.
    declaration: Declaration,
}

impl PeerFluff {
    fn new(direction: PeerDirection, connector: ConnectorId) -> Self {
        Self {
            queued: VecDeque::new(),
            direction,
            connector,
            declaration: declaration(connector.column()),
        }
    }
}

/// Take from the front of `queued` the transactions one fluff notice
/// carries, leaving the rest queued in the order they arrived.
///
/// Whole transactions are taken, in arrival order, while the notice they
/// encode to stays within [`CAP_NEW_TRANSACTIONS`]. The size is levin's
/// own count of that notice ([`NewTransactionsSize`]), the count the
/// receiver's cap is derived from, so a notice this fills is one the peer
/// admits.
///
/// **The first transaction is always taken.** The cap is a notice of one
/// largest transaction, so one transaction fits whatever its size, and a
/// queue that is not empty always makes progress: no transaction is split
/// and none waits behind a notice that cannot be built.
///
/// **Arrival order, not sorted order, decides what waits.** Taking the
/// smallest blobs first would let a stream of low-sorting transactions hold
/// a high-sorting one back for ever. The released batch is still sorted
/// before it leaves ([`Relay::flush_fluff`]); what a capped flush shows is
/// only that the transactions of a later notice arrived after those of an
/// earlier one.
///
/// A repeat inside the taken run is counted twice here and removed by the
/// caller, so the notice can be smaller than the count and never larger. A
/// repeat that lies beyond this run goes on a later flush.
fn take_one_notice(queued: &mut VecDeque<TxBlob>) -> Vec<TxBlob> {
    let mut size = NewTransactionsSize::EMPTY;
    let mut taken = 0;
    for blob in queued.iter() {
        let with = size.with(blob.len());
        if taken > 0 && with.encoded_len() > CAP_NEW_TRANSACTIONS {
            break;
        }
        size = with;
        taken += 1;
    }
    // A queue with a front: what is taken leaves without the rest being
    // copied, so draining a backlog costs its length once, not once a flush.
    queued.drain(..taken).collect()
}

/// What the relay path should do with a batch of transactions.
///
/// The zone decides; the caller performs. Framing and the socket stay C++,
/// so this returns a destination rather than sending to one.
///
/// # Why the non-stem outcomes are distinct
///
/// They differ in what the caller must do next, so collapsing them to one
/// "fluff" answer would lose the distinction the relay path is built on:
///
/// - [`RelayPlan::NoRoute`] is *transient*. The zone would stem, but no slot is
///   currently backed by a live peer — the caller may refresh its connection
///   set and re-plan before accepting the fallback.
/// - [`RelayPlan::FluffEpoch`] is *settled for the epoch*. Refreshing changes
///   nothing, so a retry would be wasted work.
/// - [`RelayPlan::AwaitSync`] is a *hold*. The batch is this node's own and
///   the node has not caught up. Nothing is sent and nothing is recorded, so
///   the pool retries after sync. A refresh cannot make it routable, and
///   falling through to fluff would publish it early.
/// - [`RelayPlan::OwnEdge`] is the first hop of a local origin whose address
///   a peer must not learn: the hidden stem slot's peer, or the live
///   alternate of the origin's pin (§95.3, §98). One send to that one
///   peer, with no stem-map refresh and no second plan at the door. A
///   stem that was not sent waits under its embargo as any other does
///   ([`Relay::wait_stem`]). Success records `relay_method::local`.
/// - [`RelayPlan::NoOwnEdge`] is that plan with no address-hiding session
///   slotted, or with the origin's pin exhausted for the epoch. Send nothing
///   and record nothing. Refreshing the stem map cannot manufacture a
///   session that hides this node's address.
///
/// The daemon also reports the routable outcomes differently: the inherited
/// `dandelionpp_notify` emits `relay_method::stem` on *entering* the
/// stem-eligible branch, before any routing is attempted, and
/// `relay_method::fluff` only on falling through. A caller holding one bool
/// cannot reconstruct which event to emit, and would have to re-evaluate
/// `!fluffing || local_origin` itself — a second copy of the RD-4 predicate
/// this type exists to keep single-owned. `AwaitSync` emits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPlan {
    /// Forward to this stem successor.
    Stem(ConnectionId),
    /// Stem-eligible, but no stem slot is routable right now. Refresh the
    /// connection set and re-plan, then fluff if it is still unroutable.
    NoRoute,
    /// This zone is fluffing this epoch and the transaction is not locally
    /// originated. Fluff: batch to every peer but the source.
    FluffEpoch,
    /// Locally originated while this node is unsynchronised. Send nothing
    /// and record nothing.
    ///
    /// The plan is the refusal. [`Relay::carrier_for`] still names an ordinary
    /// carrier so the match stays total, and the caller must not read it:
    /// there is no send.
    AwaitSync,
    /// First hop of a local origin whose address a peer must not learn.
    ///
    /// Not a stem-map slot. The caller sends once, on the ordinary
    /// connection, and records `relay_method::local`. A failed write returns
    /// without a refresh and without a fluff. No cover on Tor by ruling; on
    /// a cover-bearing link the own-edge is [`RelayPlan::Stem`], and that
    /// slot is the channel.
    OwnEdge(ConnectionId),
    /// No address-hiding session is slotted, or the origin's pin is
    /// exhausted for the epoch.
    ///
    /// Send nothing and record nothing. Not a stem-map refresh, and not a
    /// fluff: either would publish the origin on a link whose peer learns
    /// this node's address. [`OriginVerdict::Absent`] is the empty class.
    /// [`OriginVerdict::Connected`] is the exhausted pin. The dispatch
    /// warning names which one it read.
    NoOwnEdge,
}

/// Why [`Relay::new`] refused a configuration.
///
/// Three refusals, three variants — collapsing them to `None` would be the
/// same axis-merge this type exists to prevent. The FFI maps every variant
/// to a null handle; a future in-process caller matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayNewError {
    /// The carrier was requested and no configured connector is an open link.
    ///
    /// Tor is volume cover: an envelope there buys nothing the network does
    /// not already provide, and a Tor-only node has nowhere to put one.
    /// Requesting the carrier is the NNhfs pipe on an open link, not padding
    /// on a volume-cover connector.
    NoiseWithoutOpenLink,
    /// `stems` doubles as the channel count. Noise is
    /// [`inherited::NOISE_CHANNELS`] wide; a mismatch sizes the schedule
    /// against a width the rest of the stack does not share.
    NoiseChannelCount {
        /// The stem/channel count that was requested.
        got: usize,
    },
    /// The epoch cannot carry a full-size message after a rebind. A roll
    /// that moves a channel's slot spends the grace on the peer it was
    /// bound to, and no message starts until it is over, so an epoch
    /// shorter than the grace and one longest run could start none.
    ///
    /// Budget is [`carrier::noise_windows_in_epoch`] against
    /// [`crate::REBIND_GRACE`] plus [`crate::LONGEST_RUN`]. Runtime, not
    /// `const`, because the epoch crosses as `min_epoch_secs`.
    NoiseCannotCrossOneEpoch {
        /// Windows the grace and a full-size message need.
        needs: u32,
        /// Windows the epoch affords.
        affords: u32,
    },
    /// A configured connector hides this node's address and `stems < 2`.
    /// Slot 0 is reserved for the sessions that hide it (§95.3), so the
    /// origin's pin needs one alternate and relayed traffic needs a slot of
    /// its own; a narrower map has neither.
    HiddenSlotWidth {
        /// The stem count that was requested.
        got: usize,
    },
}

impl fmt::Display for RelayNewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoiseWithoutOpenLink => {
                write!(f, "noise carrier requires an open link")
            }
            Self::NoiseChannelCount { got } => write!(
                f,
                "noise channel count must equal inherited::NOISE_CHANNELS (got {got})"
            ),
            Self::NoiseCannotCrossOneEpoch { needs, affords } => write!(
                f,
                "noise epoch carries {affords} windows but a rebind's grace and a \
                 full message need {needs}; no message could start in an epoch \
                 that began with a rebind"
            ),
            Self::HiddenSlotWidth { got } => write!(
                f,
                "a connector that hides this node's address reserves stem slot 0 and \
                 needs a stem width of at least 2 (got {got})"
            ),
        }
    }
}

/// Noise-channel schedule for a zone — or its deliberate absence.
///
/// One type so "enabled" and "has deadlines" cannot disagree: a disabled zone
/// has no schedule; an enabled zone always has one deadline per stem slot.
/// Channel `i` is bound to stem slot `i` (§20.3), so the deadline vector's
/// length is the stem width, which production pins to
/// [`inherited::NOISE_CHANNELS`].
///
/// **CV-3 lives in how deadlines are mutated.** Each entry is drawn once and
/// re-drawn only when *that* channel fires. A wake caused by the fluff
/// scheduler, an epoch rollover, or another channel coming due must leave every
/// other entry untouched. Re-drawing on a foreign wake resamples
/// `min + U(0, jitter)` and keeps the minimum, which biases the effective
/// noise interval **short** — a privacy defect no count assertion and no
/// goodness-of-fit grade can see (§20.2a).
#[derive(Debug)]
enum NoiseSchedule {
    Off,
    On {
        cadence: NoiseCadence,
        /// Next send deadline per channel, indexed by channel.
        deadlines: Vec<Millis>,
    },
}

impl NoiseSchedule {
    fn on<R: RelayRng + ?Sized>(channels: usize, now: Millis, rng: &mut R) -> Self {
        let cadence = NoiseCadence::shipped();
        let deadlines = (0..channels).map(|_| cadence.next_send(now, rng)).collect();
        Self::On { cadence, deadlines }
    }

    fn enabled(&self) -> bool {
        matches!(self, Self::On { .. })
    }

    fn earliest(&self) -> Option<Millis> {
        match self {
            Self::Off => None,
            Self::On { deadlines, .. } => deadlines.iter().copied().min(),
        }
    }

    /// The single earliest channel due at `now`, re-armed from **`now`**.
    ///
    /// At most one channel per call: multi-channel emission in one poll is a
    /// synchronized burst — the soundness defect constant-rate cover exists to
    /// deny. A late poll that finds several deadlines past still surfaces them
    /// one wake at a time (`next_wake` re-arms immediately for the remainder).
    ///
    /// Re-armed from `now`, not the old deadline: arming from a past deadline
    /// catch-up-bursts after a stall; arming from `now` preserves inter-send
    /// spacing under load (phase may lag; rate does not). Only the fired entry
    /// is touched — CV-3.
    fn due_one<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) -> Option<usize> {
        let Self::On { cadence, deadlines } = self else {
            return None;
        };
        let (idx, _) = deadlines
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, d)| d <= now)
            .min_by_key(|&(_, d)| d)?;
        deadlines[idx] = cadence.next_send(now, rng);
        Some(idx)
    }

    #[cfg(test)]
    fn deadline_at(&self, channel: usize) -> Option<Millis> {
        match self {
            Self::Off => None,
            Self::On { deadlines, .. } => deadlines.get(channel).copied(),
        }
    }
}

/// One relay zone's owned state.
///
/// Single-owner by construction: every field is private and reachable only
/// through `&mut self`, which is the whole of §18.5's cost bound on the second
/// reactor. There is no interior mutability and no `Sync` shared state here —
/// the boundary publishes what C++ needs to read rather than sharing it.
#[derive(Debug)]
pub struct Relay {
    /// Per-peer pending fluff batches, keyed by connection.
    contexts: BTreeMap<ConnectionId, PeerFluff>,
    /// Stem routing for this epoch. Already Rust-backed since RP-2a; RP-3a
    /// takes ownership of it rather than reaching it through a C++ wrapper.
    /// The variant is whether slot 0 is reserved.
    map: EpochMap,
    /// Per-peer fluff batching deadlines.
    ///
    /// **The corrected draw (F-4/F-5).** Constructed `memoryless()`, never
    /// `inherited()` — the latter is `DelayFamily::Poisson`, which *is* the F-4
    /// defect, at identical means. The difference is one identifier and no
    /// routing test can see it, so `fluff_draws_are_memoryless_not_the_inherited_poisson`
    /// witnesses it rather than trusting this line (§18.4 item 3).
    fluff: FluffScheduler,
    /// True when this zone spends the epoch fluffing everything it receives.
    fluffing: bool,
    /// When the current epoch ends and roles are re-drawn.
    epoch_ends_at: Millis,
    /// Frozen relay parameters (`q`, epoch length, jitter).
    params: DandelionParams,
    /// Configured stem width — how many slots the map keeps.
    ///
    /// When noise is enabled this is also the noise channel count (channel
    /// `i` ↔ slot `i`). Production pins it to [`inherited::NOISE_CHANNELS`].
    stems: usize,
    /// Noise schedule (enable + cadence + per-channel deadlines), or off.
    ///
    /// **Single owner of the enable fact** (§20.4). Before RP-3b it lived only
    /// in C++, encoded as `!zone::noise.empty()` — the byte payload doing
    /// double duty as its own enable flag. The payload buffers moved to
    /// [`crate::NoiseQueues`] with the executor port, as this module's own
    /// header says; Rust owns the buffers, *whether* and *when*.
    noise: NoiseSchedule,
    /// Per-successor stem outcomes — §12.11's signal, **derived here rather
    /// than imported from `tx_pool`** (§38.1). Records; never judges.
    stem_watch: StemWatch,
    /// The address-hiding class's report (`hidden_slot`). Unarmed until the
    /// first epoch rebuild. Only a reserved map arms one.
    hidden_class_watch: hidden_slot::HiddenClassWatch,
    /// Every stem's embargo state and every held origin (`embargo`).
    embargoes: embargo::Embargoes,
    /// The node's sync state, as last reported. Unsynchronised until the
    /// first report, so an origin held before it waits.
    node_sync: SyncPosition,
}

impl Relay {
    /// Open a relay at `now` with no sessions yet, or [`Err`] when the
    /// requested configuration is one the design forbids.
    ///
    /// The first epoch is drawn immediately, matching the inherited
    /// `start_epoch` running once at construction.
    ///
    /// # Refusals
    ///
    /// **Cover traffic requires a configured connector whose [`CoverClass`]
    /// is [`CoverClass::OpenLink`].** Tor is volume cover: no envelope, and
    /// a Tor-only ask has nowhere to put one. Clearnet with the carrier
    /// requested is the NNhfs pipe, which encrypts the open link and is the
    /// envelope. This is a refusal rather than a silent downgrade: a node
    /// that asked for a protection it is not getting is the failure worth
    /// being loud about.
    ///
    /// The predicate is [`any_open_link`]. It is not [`link_encrypted`] and
    /// it is not hop 0. [`address_hidden_from_peer`] says whether the peer
    /// learns this node's address. [`link_encrypted`] says whether a network
    /// observer can read the byte stream. Cover is the ruling on top of
    /// both, and it disagrees with both on the connectors that exist today.
    ///
    /// **A noise carrier's channel count must equal
    /// [`inherited::NOISE_CHANNELS`].** `stems` is that width. This was a
    /// `debug_assert!`, which compiles out in release.
    ///
    /// **A noise epoch must carry a rebind's grace and a full-size
    /// message.** A roll that moves a slot spends the grace on the peer the
    /// channel was bound to, and no message starts until it is over. The
    /// budget is [`carrier::noise_windows_in_epoch`] against
    /// [`NOISE_EPOCH_WINDOWS`].
    ///
    /// **A hidden connector needs a stem width of at least two.** Slot 0 is
    /// then reserved for the sessions that hide this node's address, and the
    /// origin's pin needs `stems − 1 ≥ 1` alternates; at width one relayed
    /// traffic would have no slot of its own. Production width is
    /// [`inherited::NOISE_CHANNELS`]; width one is reachable only from tests.
    ///
    /// The four refusals are distinct [`RelayNewError`] variants. The FFI
    /// maps every one to null. C++ passes the noise flag only behind the
    /// development opt-in and does not pre-decide which connector can carry
    /// it. The flag defaults off, so a shipped construction does not hit
    /// the noise refusals.
    pub fn new<R: RelayRng + ?Sized>(
        params: DandelionParams,
        stems: usize,
        noise_requested: bool,
        configured: &[ConnectorId],
        now: Millis,
        rng: &mut R,
    ) -> Result<Self, RelayNewError> {
        if noise_requested {
            if !any_open_link(configured) {
                return Err(RelayNewError::NoiseWithoutOpenLink);
            }
            if stems != inherited::NOISE_CHANNELS {
                return Err(RelayNewError::NoiseChannelCount { got: stems });
            }
            let affords = carrier::noise_windows_in_epoch(params.min_epoch_secs);
            if affords < NOISE_EPOCH_WINDOWS {
                return Err(RelayNewError::NoiseCannotCrossOneEpoch {
                    needs: NOISE_EPOCH_WINDOWS,
                    affords,
                });
            }
        }
        let reserves_slot = any_hides_address_from_peer(configured);
        if reserves_slot && stems < 2 {
            return Err(RelayNewError::HiddenSlotWidth { got: stems });
        }
        let epoch = EpochScheduler::new(params).start(now, rng);
        let noise = if noise_requested {
            NoiseSchedule::on(stems, now, rng)
        } else {
            NoiseSchedule::Off
        };
        // Built at full width with no peers rather than an empty map, so
        // `update_stems` can grow into it. An empty map has no slots to
        // fill, which is what forced the first-population special case that
        // then swallowed the epoch rebuild. Under a hidden connector slot 0
        // is reserved from the start; neither constructor draws on no peers.
        let map = if reserves_slot {
            EpochMap::reserved(Vec::new(), Vec::new(), stems, rng)
        } else {
            EpochMap::uniform(Vec::new(), stems, rng)
        };
        Ok(Self {
            stem_watch: StemWatch::default(),
            contexts: BTreeMap::new(),
            map,
            fluff: FluffScheduler::memoryless(),
            fluffing: epoch.fluffing,
            epoch_ends_at: epoch.ends_at,
            params,
            stems,
            noise,
            hidden_class_watch: hidden_slot::HiddenClassWatch::BeforeRebuild,
            embargoes: embargo::Embargoes::default(),
            node_sync: SyncPosition::NoView,
        })
    }

    /// The earliest noise send deadline, or `None` when noise is disabled.
    pub fn noise_deadline(&self) -> Option<Millis> {
        self.noise.earliest()
    }

    /// The single earliest channel due at `now`, re-armed from `now` (CV-3).
    ///
    /// See [`NoiseSchedule::due_one`]: at most one channel per call so a late
    /// poll cannot emit a multi-channel burst.
    pub fn due_noise_channel<R: RelayRng + ?Sized>(
        &mut self,
        now: Millis,
        rng: &mut R,
    ) -> Option<usize> {
        self.noise.due_one(now, rng)
    }

    /// A channel's armed deadline, for CV-3's witness.
    #[cfg(test)]
    pub(crate) fn noise_deadline_at(&self, channel: usize) -> Option<Millis> {
        self.noise.deadline_at(channel)
    }

    /// Whether a substitution envelope may be sent to `peer`.
    ///
    /// The destination's connector must be [`CoverClass::OpenLink`]. Tor is
    /// volume cover: no envelope, including when the peer also occupies a
    /// stem slot. A session that is gone is not a destination.
    pub(crate) fn noise_destination(&self, peer: ConnectionId) -> bool {
        self.contexts.get(&peer).is_some_and(|session| {
            matches!(
                session.declaration.cover_class(),
                Assessment::Assessed(CoverClass::OpenLink)
            )
        })
    }

    /// Whether stems to `peer` go by the carrier: this zone runs noise
    /// channels and `peer` is a destination of theirs.
    #[must_use]
    pub fn covered(&self, peer: ConnectionId) -> bool {
        self.noise.enabled() && self.noise_destination(peer)
    }

    /// Whether this zone runs noise channels.
    ///
    /// The single owner of the fact (§20.4). C++ reads it back through
    /// `shekyl_relay_zone_noise_enabled` rather than re-deriving it from the
    /// payload it happens to hold, so there is exactly one place the answer
    /// comes from.
    #[must_use]
    pub fn noise_enabled(&self) -> bool {
        self.noise.enabled()
    }

    /// Configured stem width (slot count). When noise is on, also the channel
    /// count — channel `i` follows slot `i`.
    #[must_use]
    pub fn stem_width(&self) -> usize {
        self.stems
    }

    /// A peer's Levin handshake finished (session established) and it may
    /// now carry relay traffic.
    ///
    /// Idempotent on the context: [`BTreeMap::entry`] keeps the first
    /// direction and any queued batch. An **outbound** handshake also merges
    /// the stem map, including a repeat: re-offering the survivor after a
    /// close fills a hole, and a map that is already full returns unchanged
    /// and draws nothing. An inbound handshake does not merge. Inbound peers
    /// are not stem candidates, and a repeat of an outbound peer that arrives
    /// as inbound must not consume `rng`.
    ///
    /// A close does not merge. A dead slot stays until the next outbound
    /// handshake or an explicit [`Relay::update_stems`].
    pub fn on_session_established<R: RelayRng + ?Sized>(
        &mut self,
        id: ConnectionId,
        direction: PeerDirection,
        connector: ConnectorId,
        rng: &mut R,
    ) {
        self.contexts
            .entry(id)
            .or_insert_with(|| PeerFluff::new(direction, connector));
        if direction == PeerDirection::Outbound {
            self.update_stems(rng);
            // A new outbound session may be the own edge a held origin waits
            // for (RX-2): plan it on the next poll rather than the grid.
            self.unsent_due_now(0);
        }
        // The class is the registry, not the stem merge. An inbound session
        // is not a stem candidate; noting it changes nothing once the count
        // is taken.
        self.note_hidden_class();
    }

    /// Mean of the embargo drawn for `connector`, when that connector has an
    /// assessed transit.
    #[cfg(test)]
    pub fn embargo_mean_secs(&self, connector: ConnectorId) -> Option<u32> {
        let _ = self;
        embargo_timer(&declaration(connector.column())).map(|timer| timer.mean_secs())
    }

    /// The connector recorded for a still-pending stem.
    #[cfg(test)]
    pub fn stem_connector(&self, tx: TxId) -> Option<ConnectorId> {
        self.stem_watch.pending_connector(tx)
    }

    /// Record stems with an explicit observation deadline.
    ///
    /// **Test / deterministic-drive only.** Production always goes through
    /// [`Relay::record_stem`], which draws from the cached embargo timer. Fixed
    /// deadlines let the poll-clock and next-wake witnesses assert without
    /// sampling the geometric table.
    #[cfg(test)]
    pub fn record_stem_at(
        &mut self,
        txs: &[TxId],
        successor: ConnectionId,
        source: Option<ConnectionId>,
        deadline: Millis,
    ) {
        let Some(connector) = self.contexts.get(&successor).map(|peer| peer.connector) else {
            return;
        };
        for tx in txs {
            self.stem_watch
                .stemmed(*tx, successor, None, source, connector, deadline);
        }
    }

    /// Earliest in-flight stem-observation deadline, if any.
    #[must_use]
    pub fn stem_observation_deadline(&self) -> Option<Millis> {
        self.stem_watch.next_deadline()
    }

    /// A broadcast of `txs` arrived from the peer `from`. The only input the
    /// outcome needs from outside, and it is **data, not a decision**
    /// (§38.1).
    ///
    /// **Showing and broadcasting are one transition** (Rick, 2027-01-02).
    /// Each of `txs` this node holds unshown ends its hold, in whatever state
    /// the hold is, and comes back in [`Circulating`] with the node's own
    /// bytes. The caller broadcasts them as on a first receipt, to every
    /// peer but `from`, on the batch timers, and that step is what shows
    /// them: [`Circulating`] gives its transactions up only to be fluffed,
    /// so nothing marks a transaction shown from a broadcast without
    /// broadcasting it. Whose the transaction is is not read.
    ///
    /// Any zone, any path — but **not** any peer: an arrival from a peer
    /// this node handed the transaction to resolves nothing and releases
    /// nothing (F-10, §49). A stem arrival is not recorded at all: a stem
    /// is not circulation, so a stem that loops back to this node leaves
    /// its hold standing, to end at a broadcast or at its embargo's fire,
    /// and either one broadcasts it once.
    ///
    /// **A decision leaving, not an input crossing.** The caller does not get
    /// the watch, the pending map, or a query surface over them; it gets the
    /// transactions this call released and nothing else. The alternative —
    /// retaining a per-transaction outcome for a consumer to poll — would put
    /// a second copy of a fact the txpool already owns beside the txpool, with
    /// no invalidation tied to the pool entry's own lifetime.
    pub fn record_broadcast(&mut self, txs: &[TxId], from: ConnectionId) -> Circulating {
        Circulating {
            txs: self.release_held(txs, from),
        }
    }

    /// A stem from `from` closed a loop for `txs`, or this node routed a
    /// held one to a broadcast: each hold ends and its bytes come back in
    /// [`Circulating`], to be broadcast on the one path that shows them
    /// (Rick, 2027-01-02, item 2).
    pub fn close_loop(&mut self, txs: &[TxId], from: ConnectionId) -> Circulating {
        Circulating {
            txs: self.end_holds(txs, from),
        }
    }

    /// A refill answer from `from` held `txs`. A refill is never relayed: the
    /// holds it ends are shown and not broadcast, and the returned ids are
    /// the ones to show. An arrival from a peer this node handed the
    /// transaction to ends nothing (F-10).
    #[must_use = "the returned transactions circulate and are to be shown"]
    pub fn record_refill(&mut self, txs: &[TxId], from: ConnectionId) -> Vec<TxId> {
        self.refill_shows(txs, from)
    }

    /// Every successor with resolved observations — the §55 telemetry
    /// readout. See [`StemWatch::snapshot`] for why the counts stay raw.
    #[must_use]
    pub fn stem_snapshot(&self) -> Vec<(ConnectionId, StemTallySnapshot)> {
        self.stem_watch.snapshot()
    }

    /// Per-successor stem outcomes, for a future selection consumer.
    #[must_use]
    pub fn stem_tally(&self, successor: &ConnectionId) -> Option<&StemTally> {
        self.stem_watch.tally(successor)
    }

    /// Observations still in flight — liveness witness for the drive.
    #[must_use]
    pub fn stem_observations_in_flight(&self) -> usize {
        self.stem_watch.in_flight()
    }

    /// A peer disconnected.
    ///
    /// Mirrors `notify::on_connection_close`. Anything still queued for that
    /// peer goes with it — the inherited code drops the context wholesale, and
    /// re-routing a batch to a different peer would be a routing decision this
    /// step is not entitled to make.
    ///
    /// The stems that arrived on it and still wait for a lane move to the
    /// source every closed session shares
    /// ([`Self::sources_stems_depart`]). The returned work is the step
    /// of each one that source had no room for.
    #[must_use = "a stem the shared source has no room for is re-stemmed or published by the returned work"]
    pub fn on_connection_close<R: RelayRng + ?Sized>(
        &mut self,
        id: &ConnectionId,
        now: Millis,
        rng: &mut R,
    ) -> EmbargoWork {
        self.contexts.remove(id);
        self.note_hidden_class();
        // F-8 (§39): dropping the tally is the intentional answer to §33.6's
        // persistence question under a per-connection key — "no". Retention
        // across reconnect needs a durable peer key from p2p, not a quiet
        // keep of connection-scoped state here. In-flight observations
        // charged to this peer are released, untallied (it was not given its
        // deadline): each fires its embargo at its own drawn deadline, so a
        // transaction this peer was the stem successor for is re-stemmed or
        // fluffed, not left held, and the close does not choose the moment.
        self.stem_watch.forget(id);
        // The scheduler holds its own pending-deadline map; leaving the peer
        // there would keep waking the driver for a connection that is gone.
        self.fluff.forget(*id);
        self.sources_stems_depart(*id, now, rng)
    }

    /// Outbound, and the connector has an assessed transit. A connector
    /// without one is not a stem candidate. The cell is the question; the
    /// embargo table is built when a stem is recorded, not while listing.
    fn stem_candidate(peer: &PeerFluff) -> bool {
        peer.direction == PeerDirection::Outbound
            && matches!(peer.declaration.transit_ms(), Assessment::Assessed(_))
    }

    /// Established outbound sessions. Inbound peers are not stem candidates.
    ///
    /// The set is this zone's session registry. A handshake-complete peer
    /// that is still synchronizing is included: recorded height is not a
    /// filter, and neither is `state_normal`. A connector with no assessed
    /// transit is not included.
    fn outbound_ids(&self) -> Vec<ConnectionId> {
        self.contexts
            .iter()
            .filter(|(_, peer)| Self::stem_candidate(peer))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Drop every outbound session. Tests use this where a stem refresh
    /// used to be handed an empty candidate list.
    #[cfg(test)]
    pub fn drop_outbound_for_test(&mut self) {
        let ids = self.outbound_ids();
        for id in ids {
            self.closes(&id);
        }
    }

    /// A session closes that left no stem waiting past the shared
    /// source's bound. A test that stages one calls
    /// [`Self::on_connection_close`] and reads its work.
    #[cfg(test)]
    pub fn closes(&mut self, id: &ConnectionId) {
        let mut rng = shekyl_draw_rng::SplitMix64::new(0);
        let work = self.on_connection_close(id, 0, &mut rng);
        assert!(
            work.stems.is_empty() && work.published.is_empty(),
            "the close had a stem to act on"
        );
    }

    /// Merge the currently live outbound connections into the stem map,
    /// **keeping** slots whose peer is still connected.
    ///
    /// The mid-epoch refresh: the inherited `connection_map::update`. An
    /// outbound handshake calls it. So does a session's close, in the
    /// owner, so no plan names a session that is gone. When every
    /// slot is live and the map is at full width, the merge returns unchanged
    /// and draws nothing: a bound slot is taken out of the candidate pool
    /// rather than re-drawn, so the call cannot re-point an existing stem.
    /// Post-inversion (§20.3) nothing else re-points either: a rebound channel
    /// picks up its new peer at the next send, and a channel the merge leaves
    /// unbound clears at its next due tick — both read from the map itself
    /// via [`Driver::poll`](crate::driver::Driver::poll).
    ///
    /// **Not what an epoch boundary does.** See [`Relay::rebuild_stems`]; the two
    /// are separate methods because collapsing them freezes the stem graph, and
    /// nothing about the merged result looks wrong when it happens.
    /// [`Relay::on_connection_close`] does not call this itself: the owner
    /// calls it after the close.
    pub fn update_stems<R: RelayRng + ?Sized>(&mut self, rng: &mut R) {
        let (class, rest) = self.partitioned_outbound_ids();
        self.map.merge_outbound(class, rest, rng);
        self.drop_queues_nothing_serves();
    }

    /// Draw a wholly new stem set over `outbound` — what an epoch rollover does.
    ///
    /// The inherited `start_epoch` constructed a fresh
    /// `connection_map{connections, count}` and `change_channels` assigned it
    /// over the old one, so **both** the successors and every source's pinning
    /// were re-drawn. That rotation is the reason epochs exist: it is what stops
    /// a long-lived observer from correlating on a stable source -> successor
    /// mapping, and the embargo derivation assumes it happens.
    ///
    /// Post-inversion (§20.3) nothing re-points on this signal — a rebound
    /// channel picks up its new peer at the next send, and a channel the redraw
    /// leaves unbound clears at its next due tick, both read from the map itself.
    pub fn rebuild_stems<R: RelayRng + ?Sized>(&mut self, rng: &mut R) {
        // Every pin goes with the map, the local origin's included: the next
        // origination pins afresh (§98.3). A reserved epoch keeps slot 0 for
        // the address-hiding sessions; a uniform epoch is the paper's draw.
        if self.map.reserves_slot() {
            // Arm from the registry, then draw. The map constructor does not
            // report: a rebuild is the only arm, and the constructor stays
            // a pure function of the census.
            self.arm_hidden_class();
            self.map = self.reserved_stem_map(rng);
        } else {
            let outbound = self.outbound_ids();
            self.map = EpochMap::uniform(outbound, self.stems, rng);
        }
        self.drop_queues_nothing_serves();
    }

    /// Begin a new epoch at `now`: re-draw the fluff/stem role and the end time.
    ///
    /// This is what `notify::run_epoch()` forces in tests and what the driver
    /// calls when [`Relay::epoch_deadline`] elapses. Both paths run the same
    /// code, which is why forcing it in a test is not a special case.
    pub fn start_epoch<R: RelayRng + ?Sized>(&mut self, now: Millis, rng: &mut R) {
        let epoch = EpochScheduler::new(self.params).start(now, rng);
        self.fluffing = epoch.fluffing;
        self.epoch_ends_at = epoch.ends_at;
    }

    /// When the current epoch ends.
    pub fn epoch_deadline(&self) -> Millis {
        self.epoch_ends_at
    }

    /// True when this zone is fluffing rather than stemming this epoch.
    pub fn is_fluffing(&self) -> bool {
        self.fluffing
    }

    /// The raw stem decision for `source`, bypassing the epoch role — a
    /// **test-only** window on the pinning mechanics that [`Relay::plan_relay`]
    /// wraps.
    ///
    /// Production never calls this: it routes through `plan_relay`, which applies
    /// the RD-4 predicate (`!fluffing || local_origin`) before consulting the
    /// map. This forwarder lets the pinning tests drive `stem_map::stem_for`
    /// directly, without a redraw loop to force a stem epoch. It is `#[cfg(test)]`
    /// — compiled out of production — so a maintainer reading the type cannot
    /// mistake it for a second live routing entry point (unlike the deliberately
    /// `pub` observation witnesses such as [`Relay::pinned_sources`], which only
    /// read state and never decide a route).
    #[cfg(test)]
    fn stem_for<R: RelayRng + ?Sized>(
        &mut self,
        source: Option<ConnectionId>,
        rng: &mut R,
    ) -> Option<ConnectionId> {
        self.map.stem_for(source, rng)
    }

    /// Decide whether a batch stems or fluffs, and to whom.
    ///
    /// Ports `dandelionpp_notify`. Two properties the inherited condition
    /// `if (!zone_->fluffing || tx_relay == relay_method::local)` encodes, both
    /// preserved deliberately:
    ///
    /// 1. During a **stem epoch** everything stems (subject to a routable slot).
    /// 2. **The origin always stems** — a locally originated transaction stems
    ///    *even during a fluff epoch*. This is RD-4, and it is the reason the
    ///    adopted embargo is 144 s rather than the 31 s an origin-may-fluff
    ///    model gives (§10.5). Reading `|| local` cold, it looks like a
    ///    redundant clause on a fluff check; deleting it silently reverts a
    ///    correction four rounds old, so
    ///    `a_local_tx_stems_during_a_fluff_epoch_rd4` asserts the stem-vs-fluff
    ///    axis the reversion would show on — not merely that the batch went
    ///    somewhere.
    ///
    /// Reporting [`RelayPlan::NoRoute`] rather than a bare fluff when no slot is
    /// routable is what lets the caller mirror the inherited retry-then-fluff:
    /// re-offer connections, ask again, and only then accept the fallback.
    ///
    /// A [`SyncStance::Unsynchronised`] local origin is checked before the
    /// route. The hold must not draw a stem, pin a source, or consume
    /// `rng`. A fluff epoch does not override it: publishing now is the
    /// outcome the hold exists to prevent. A node with no view, catching
    /// up, or filling backward does not know the chain its own transaction
    /// will be judged on. `Arriving` and `Synced` send at once (Rick
    /// 2026-12-31).
    pub fn plan_relay<R: RelayRng + ?Sized>(
        &mut self,
        source: Option<ConnectionId>,
        local_origin: bool,
        node_sync: SyncPosition,
        rng: &mut R,
    ) -> RelayPlan {
        if local_origin {
            match node_sync.stance() {
                SyncStance::Unsynchronised => return RelayPlan::AwaitSync,
                SyncStance::Synchronised => {}
            }
        }
        if local_origin && self.map.reserves_slot() {
            return self.hidden_slot_plan(rng);
        }
        // No hidden-address connector: the origin's first hop is an
        // ordinary stem slot. On a cover-bearing link that is the channel's
        // cadence. A node with a hidden connector does not take this path.
        // The inherited predicate, transcribed rather than restated:
        // `if (!zone_->fluffing || tx_relay == relay_method::local)`.
        if !self.fluffing || local_origin {
            return match self.map.stem_for(source, rng) {
                Some(destination) => RelayPlan::Stem(destination),
                None => RelayPlan::NoRoute,
            };
        }
        RelayPlan::FluffEpoch
    }

    /// Plan a relay; on a transient [`RelayPlan::NoRoute`], merge this zone's
    /// established outbound sessions into the stem map once and re-plan.
    ///
    /// The candidates are the session registry, not a snapshot the shim
    /// passes in. Keeping the refresh here means the shim performs transport
    /// and does not own "empty map ⇒ refresh", which is zone logic the
    /// gtest oracle cannot see through the FFI (§18.4a).
    ///
    /// A settled [`RelayPlan::FluffEpoch`] does not refresh: retrying cannot
    /// change an epoch decision. [`RelayPlan::AwaitSync`] does not either.
    /// [`RelayPlan::OwnEdge`] does not: the hidden-origin arm has already
    /// merged when its slot was dead. [`RelayPlan::NoOwnEdge`] does not: a
    /// refresh cannot manufacture a session that hides this node's address,
    /// and a second plan would let it fall through to fluff on a clear link.
    pub fn plan_relay_with_refresh<R: RelayRng + ?Sized>(
        &mut self,
        source: Option<ConnectionId>,
        local_origin: bool,
        node_sync: SyncPosition,
        rng: &mut R,
    ) -> RelayPlan {
        match self.plan_relay(source, local_origin, node_sync, rng) {
            RelayPlan::NoRoute => {
                self.update_stems(rng);
                self.plan_relay(source, local_origin, node_sync, rng)
            }
            plan => plan,
        }
    }

    /// Accept transaction blobs for fluffing to every peer except `source`.
    ///
    /// Mirrors `fluff_notify`: each peer that has no batch in flight draws a
    /// fresh flush deadline; peers already batching keep theirs, so a burst
    /// does not repeatedly push a peer's flush into the future.
    ///
    /// Returns **how many peers accepted the batch**, so a caller can report
    /// the inherited "no available connections" warning. Deliberately not the
    /// resulting deadline: the scheduler owns that, and returning it invites a
    /// caller to store what it should be asking [`Relay::fluff_deadline`] for —
    /// the mistake `PeerFluff::flush_at` already made once.
    ///
    /// Each blob is mapped to a shared [`TxBlob`] once; peer queues clone the
    /// handle. Blobs are opaque — this crate schedules, transport frames.
    pub fn queue_fluff<T, R>(
        &mut self,
        txs: &[T],
        source: Option<ConnectionId>,
        now: Millis,
        rng: &mut R,
    ) -> usize
    where
        T: AsRef<[u8]>,
        R: RelayRng + ?Sized,
    {
        // Share each payload once across the fan-out. Cloning `Arc` per peer is
        // O(1); cloning `Vec<u8>` was O(payload × peers).
        let shared: Vec<TxBlob> = txs.iter().map(|t| TxBlob::from(t.as_ref())).collect();
        let mut accepted = 0;
        for (id, peer) in &mut self.contexts {
            if Some(*id) == source {
                continue;
            }
            // `queue` draws only when the peer has no pending deadline, so a
            // burst cannot re-draw and defer an open batch. That idempotence
            // lives in the scheduler; the zone does not second-guess it with a
            // duplicate flag. Note the return is the scheduler's *earliest*
            // deadline, not this peer's — storing it per peer would be wrong.
            let _ = self.fluff.queue(now, *id, peer.direction, rng);
            peer.queued.extend(shared.iter().cloned());
            accepted += 1;
        }
        accepted
    }

    /// Release one notice's worth from every queue whose deadline has passed,
    /// and from every queue at all when `force` is set.
    ///
    /// **A flush releases at most [`CAP_NEW_TRANSACTIONS`] encoded bytes per
    /// peer (PWD-B12).** It takes whole transactions from the front of the
    /// queue, in arrival order, while the notice they make stays within the
    /// cap ([`take_one_notice`]). What does not fit stays queued, and that
    /// peer draws a fresh deadline here, from the same scheduler a first
    /// batch draws from: the remainder goes on a later flush, at a delay of
    /// the same distribution, with no arrival needed to send it.
    ///
    /// `force` is what the daemon's `run_fluff()` test hook drives. It runs the
    /// same release path as the deadline, which is why forcing a flush in a
    /// test is not a special case — the only difference is which batches are
    /// considered due.
    pub fn flush_fluff<R: RelayRng + ?Sized>(
        &mut self,
        now: Millis,
        force: bool,
        rng: &mut R,
    ) -> Vec<(ConnectionId, Vec<TxBlob>)> {
        let due = if force {
            self.fluff.drain()
        } else {
            self.fluff.due(now)
        };
        let mut released = Vec::with_capacity(due.len());
        for id in due {
            if let Some(peer) = self.contexts.get_mut(&id) {
                let mut batch = take_one_notice(&mut peer.queued);
                if !peer.queued.is_empty() {
                    // `due` and `drain` took this peer's deadline, and
                    // `queue` draws only when none is pending: without this
                    // draw the remainder would wait for the next arrival.
                    let _ = self.fluff.queue(now, id, peer.direction, rng);
                }
                if !batch.is_empty() {
                    // Sort and de-duplicate before release. The inherited code
                    // does this at the send site with the comment "don't leak
                    // receive order" — which makes it a privacy property of the
                    // batch, not a transport detail, so it belongs on this side
                    // of the boundary with the rest of the relay's observables.
                    // Byte-lexicographic here and in `std::sort` over
                    // `blobdata`, so the emitted order is unchanged.
                    batch.sort_unstable();
                    batch.dedup();
                    released.push((id, batch));
                }
            }
        }
        released
    }

    /// The earliest pending fluff deadline, if any batch is in flight.
    pub fn fluff_deadline(&self) -> Option<Millis> {
        self.fluff.next_deadline()
    }

    /// The distribution family the fluff delay is drawn from.
    ///
    /// Exposed so the correction can be *witnessed* rather than assumed — see
    /// the acceptance note on [`Relay::fluff`].
    pub fn fluff_family(&self) -> DelayFamily {
        self.fluff.family()
    }

    /// Number of stem slots backed by a live peer.
    ///
    /// This is the value the inherited code cached in `connection_count`, the
    /// one piece of state that straddled the strand boundary (*"only update in
    /// strand, can be read at any time"*). Here it stays **derived** — there is
    /// no second copy to fall out of step. The boundary publishes it as a
    /// single-writer atomic for off-task readers (§18.5, finding 1).
    pub fn live_stems(&self) -> usize {
        self.map.live_stems()
    }

    /// The stem slots in index order, `None` for an emptied slot.
    ///
    /// Owned here; never pushed as an array and never pulled by C++ on its own
    /// schedule. Post-§20.3 the binding travels with each [`crate::Effect::NoiseSend`]
    /// (or [`crate::Effect::NoiseUnbind`] when unbound). A caller-initiated
    /// read would race this zone's mutations — §18.5 finding 3.
    pub fn stem_slots(&self) -> &[Option<ConnectionId>] {
        self.map.slots()
    }

    /// How many sources are currently pinned to a stem slot.
    ///
    /// Derived from the map's per-slot usage counts, so it is a read rather than
    /// a second copy. Exists to witness that an epoch rollover *resets* pinning:
    /// nothing else distinguishes a rebuilt map from a merged one when the peer
    /// set has not changed, and that difference is the whole point of an epoch.
    pub fn pinned_sources(&self) -> usize {
        self.map.usage().iter().sum()
    }

    /// Peers currently known to the zone.
    pub fn peer_count(&self) -> usize {
        self.contexts.len()
    }

    /// A peer's pending batch, if the zone knows the peer.
    pub fn peer(&self, id: &ConnectionId) -> Option<&PeerFluff> {
        self.contexts.get(id)
    }
}

/// Which wire carries a planned batch.
///
/// **§42.3's split, as a type.** Noise channels carry the **stem phase**;
/// fluff takes the zone's ordinary connection. The inherited C++ chose a
/// carrier *instead of* a phase — the covert branch sat above the phase switch
/// and downgraded a stem to `local` (§42.5a) — so carrier and phase were
/// mutually exclusive answers to the same question. Here the carrier is a
/// **function of** the phase, which is what makes the two composable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCarrier {
    /// The zone's ordinary connection.
    Ordinary,
    /// A noise channel, bound to the stem slot the plan chose.
    ///
    /// `channel` **is** the slot index: `NoiseSchedule` binds channel `i` to
    /// stem slot `i` (§20.3). Carried as [`SlotIndex`] so a crate-boundary
    /// caller cannot swap it with a walk cursor — the property the newtype
    /// exists for. The send loop must respect that binding rather than
    /// broadcasting to every channel (§42.5a).
    Noise { channel: SlotIndex },
}

/// A plan together with the wire that carries it — the whole answer in one
/// value.
///
/// Returned as a unit so a caller cannot obtain a phase and then choose a
/// carrier for it independently, which is the shape that let the covert branch
/// substitute one for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayDispatch {
    /// Stem (with destination), no-route, or fluff epoch.
    pub plan: RelayPlan,
    /// The wire.
    pub carrier: RelayCarrier,
}

impl Relay {
    /// Attach a carrier to a plan, per §42.3.
    ///
    /// Noise carries a **stem** and only a stem, and only when noise is
    /// enabled on this zone. A fluff epoch and a no-route both take the
    /// ordinary connection: fluff by §42.3's design, no-route because there is
    /// nothing to carry.
    ///
    /// [`RelayPlan::AwaitSync`] and [`RelayPlan::NoOwnEdge`] name
    /// [`RelayCarrier::Ordinary`] so the match is total. That carrier is
    /// unread: the plan is the refusal, and the caller returns before any
    /// send.
    ///
    /// No cover on Tor by ruling; on cover-bearing links the own-edge is
    /// slot-aligned. [`RelayPlan::OwnEdge`] is the volume path and always
    /// leaves immediately. [`RelayPlan::Stem`] on an open link, while noise
    /// is on, is that slot's channel — including a clearnet local origin,
    /// whose first hop is the slot. A relayed stem with no slot is map
    /// corruption. In release that arm still returns
    /// [`RelayCarrier::Ordinary`]: the stem goes out. That is a cover
    /// degradation, not a routing one.
    fn carrier_for(&self, plan: RelayPlan) -> RelayCarrier {
        match plan {
            RelayPlan::Stem(destination) => {
                debug_assert!(
                    !self.noise.enabled() || self.map.slot_of(destination).is_some(),
                    "planned a relayed stem to a peer with no slot: the destination came \
                     from this map in this call, so this is map corruption, not a posture"
                );
                self.carrier_to(destination)
            }
            // No cover on Tor by ruling. OwnEdge leaves on the ordinary
            // connection. On a cover-bearing link the own-edge is
            // [`RelayPlan::Stem`] and the arm above is its channel. The
            // other plans are a refusal or have nothing to carry.
            RelayPlan::OwnEdge(_)
            | RelayPlan::NoOwnEdge
            | RelayPlan::AwaitSync
            | RelayPlan::NoRoute
            | RelayPlan::FluffEpoch => RelayCarrier::Ordinary,
        }
    }

    /// The wire a stem to `peer` takes, whatever asked for it: a plan, a
    /// reshape to the alternate, a held origin's first send.
    ///
    /// A peer the carrier sends to takes every stem on its slot's channel
    /// and none whole: its session holds one unfinished stem notice, and
    /// the channel is that lane. A covered peer with no slot has no lane
    /// and is sent no stem ([`RelayCarrier::Ordinary`] names no wire for
    /// it: the owner asks [`Self::covered`] first). Any other peer takes
    /// the stem whole on its session.
    #[must_use]
    pub fn carrier_to(&self, peer: ConnectionId) -> RelayCarrier {
        if !self.covered(peer) {
            return RelayCarrier::Ordinary;
        }
        match self.map.slot_of(peer) {
            Some(slot) => RelayCarrier::Noise { channel: slot },
            None => RelayCarrier::Ordinary,
        }
    }

    /// [`Self::plan_relay`] plus the carrier that serves it (§42.3).
    pub fn plan_dispatch<R: RelayRng + ?Sized>(
        &mut self,
        source: Option<ConnectionId>,
        local_origin: bool,
        node_sync: SyncPosition,
        rng: &mut R,
    ) -> RelayDispatch {
        let plan = self.plan_relay(source, local_origin, node_sync, rng);
        RelayDispatch {
            carrier: self.carrier_for(plan),
            plan,
        }
    }

    /// [`Self::plan_relay_with_refresh`] plus the carrier that serves it.
    ///
    /// The production shape: **one** call yielding phase *and* carrier *and*
    /// slot, so no caller assembles the three.
    pub fn plan_dispatch_with_refresh<R: RelayRng + ?Sized>(
        &mut self,
        source: Option<ConnectionId>,
        local_origin: bool,
        node_sync: SyncPosition,
        rng: &mut R,
    ) -> RelayDispatch {
        let plan = self.plan_relay_with_refresh(source, local_origin, node_sync, rng);
        RelayDispatch {
            carrier: self.carrier_for(plan),
            plan,
        }
    }

    /// Admit a session whose declaration is not its connector's column.
    ///
    /// The guard's third column. Production admission copies
    /// [`declaration`]`(connector.column())`.
    #[cfg(test)]
    pub fn admit_synthetic(
        &mut self,
        id: ConnectionId,
        direction: PeerDirection,
        connector: ConnectorId,
        column: Declaration,
    ) {
        self.contexts.insert(
            id,
            PeerFluff {
                queued: VecDeque::new(),
                direction,
                connector,
                declaration: column,
            },
        );
        self.note_hidden_class();
    }
}

#[cfg(test)]
mod edge;
#[cfg(test)]
mod embargo_tests;
#[cfg(test)]
mod hidden_class_tests;
#[cfg(test)]
mod hidden_slot_tests;
#[cfg(test)]
mod lane_tests;
#[cfg(test)]
mod stem_draw;
#[cfg(test)]
mod synthetic;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod embargo_cache {
    use std::sync::Arc;

    use super::{declaration, embargo_timer};
    use shekyl_transport_layer::ConnectorId;

    #[test]
    fn one_table_per_assessed_transit() {
        let clearnet = declaration(ConnectorId::Clearnet.column());
        let first = embargo_timer(&clearnet).expect("clearnet transit is assessed");
        let second = embargo_timer(&clearnet).expect("clearnet transit is assessed");
        assert!(Arc::ptr_eq(&first, &second));
        let hidden = declaration(ConnectorId::Tor.column());
        let tor = embargo_timer(&hidden).expect("tor transit is assessed");
        assert!(!Arc::ptr_eq(&first, &tor));
    }
}
