// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an instance starts with, and why one ends
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.2, §0.3 item 8).
//!
//! Every value the driver reached in its host directly is here or behind
//! [`crate::InstanceHost`]: the host's engine, the instance's own draw
//! source (§5.3), its ports, its root unclaimed, and the host's probe of the
//! root's free space. The words for an end are the host's: [`InstanceEnd`]
//! carries none.

use std::path::{Path, PathBuf};

use shekyl_draw_rng::RelayRng;
use shekyl_timing_engine::{Asleep, EngineError, Handle, MonotonicClock, Tick};
use shekyl_tor_control_client::binary::{
    discover_and_verify, discover_and_verify_at, TorBinary, TorBinaryError,
};
use shekyl_tor_control_client::control::SocksTimeout;
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_control_client::supervisor::{Cause, Input, Policy};

use crate::{DataDirs, InstanceRoot, RootRefused};

/// Where the instance's onion key comes from.
pub enum OnionSource {
    /// A new key at this boot (PWD-E7), held for the boot. Its Tor keeps
    /// its own guards.
    PerBoot,
    /// A key the host holds: the same onion at every start. Its guards are
    /// kept in the root and pinned before each publish (`TSR-W1`).
    Persistent(OnionIdentity),
}

/// Where the binary a launch runs comes from.
///
/// Cloned onto the blocking pool for the pin check: the check reads it and
/// the driver keeps its own (`driver/pin.rs`).
#[derive(Clone)]
pub enum PinSource {
    /// Discovered and checked as the target's disposition says: against
    /// the pin, or a system tor's check (TB-14). At this path, or where the
    /// disposition looks.
    Discover(Option<PathBuf>),
    /// A binary a test names, not checked. The variant exists in every
    /// build (rule 125); only a test can make one ([`UnpinnedBinary`]).
    Unchecked(UnpinnedBinary),
}

/// A binary a test names, launched without the pin's check. Its one
/// constructor is under the crate's test-only feature, which only a
/// dev-dependency edge enables (`scripts/ci/check_test_only_features.py`),
/// so no host can name a binary that skips the check before each spawn
/// (`TSR-F6`).
#[derive(Clone, Debug)]
pub struct UnpinnedBinary(TorBinary);

impl PinSource {
    /// A launch of `binary`, not checked against the pin. For tests only.
    #[cfg(any(test, feature = "unpinned-tor-for-tests"))]
    #[must_use]
    pub fn unchecked(binary: impl Into<TorBinary>) -> Self {
        Self::Unchecked(UnpinnedBinary(binary.into()))
    }

    /// The binary a launch runs: discovered and checked, or the one a test
    /// named.
    ///
    /// # Errors
    ///
    /// The check's refusal: no binary found, none for this platform, or one
    /// that was found and did not pass: not the pinned build, or a system
    /// tor that another account could change, below the floor, or without
    /// its proof-of-work module.
    pub fn verify(&self) -> Result<TorBinary, TorBinaryError> {
        match self {
            Self::Discover(Some(path)) => discover_and_verify_at(path),
            Self::Discover(None) => discover_and_verify(),
            Self::Unchecked(UnpinnedBinary(binary)) => Ok(binary.clone()),
        }
    }
}

/// The onion's ports (`TOR_SUPERVISOR_LIFT_ROUND.md` §6, "Stream cap and
/// PoW").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnionPorts {
    /// The port the onion is reached on, forwarded to the host's listener.
    pub virtual_port: u16,
    /// Tor's cap on the onion's concurrent streams.
    pub max_streams: u16,
}

/// The host's probe of the free space under a path, in bytes: what this
/// process may write. An unreadable figure is an error, never a guess. Each
/// host already owns one (the daemon's is `shekyl_node::free_bytes`), so the
/// instance takes it rather than keeping a copy.
pub type FreeSpace = fn(&Path) -> std::io::Result<u64>;

/// What an instance starts with (§3.2).
pub struct Start<H, B> {
    /// The instance's domain: its route, verdict and words go there, and
    /// its probe's route and bytes come from there.
    pub host: H,
    /// Whoever keeps facts beside the instance. [`crate::Alone`] for none.
    pub beside: B,
    /// The instance's root, unclaimed: the driver claims it before its
    /// first launch (§0.3 item 8).
    pub root: InstanceRoot,
    /// Whether each launch takes a new directory in the root or its one
    /// durable directory (§6).
    pub dirs: DataDirs,
    /// Where the onion's key comes from.
    pub onion: OnionSource,
    /// Where the binary comes from.
    pub pin: PinSource,
    /// The onion's ports.
    pub ports: OnionPorts,
    /// Tor's SOCKS timeout, handed to every launch. A host whose dialer
    /// keeps a deadline passes the window inside it, so it is one figure.
    pub socks_timeout: SocksTimeout,
    /// The host's timing engine: the instance's waits are owned on it.
    pub engine: Handle<MonotonicClock>,
    /// The instance's own draw source for its probe delays (§5.3).
    pub draws: Box<dyn RelayRng + Send>,
    /// The host's free-space probe, for the pre-spawn space check.
    pub free_space: FreeSpace,
    /// The supervisor's waits.
    pub policy: Policy,
}

/// Why an instance ended while its host ran. The host says it, in its own
/// words, and stops on it.
#[derive(Debug, PartialEq, Eq)]
pub enum InstanceEnd {
    /// The host's timing engine refused the instance's registration.
    NoScheduler(EngineError),
    /// The instance's root was not claimed: another process holds it, or
    /// another account can write it.
    TorRoot(RootRefused),
    /// The operating system's random source refused a per-boot onion key.
    /// There is no fallback: a weaker source would mint a guessable key.
    NoOnionKey,
    /// The operating system's random source refused the isolation pair the
    /// probe dials on.
    NoProbeIsolation,
    /// The operating system's random source refused the draw of a
    /// persistent onion's second-layer guards (`TSR-W1`).
    NoGuardDraw,
    /// The core asked for a publish of an onion that keeps its guards, and
    /// this Tor holds no confirmed pin: a broken promise between the core
    /// and the driver (`TSR-W1`). Nothing is published.
    UnpinnedPublish,
    /// The core asked for a publish, and the driver holds no route: a
    /// broken promise between the core and the driver, which asks for the
    /// route before the onion (§0.3 item 9). Nothing is published.
    UnroutedPublish,
    /// The core asked for a guard pin, and the driver holds no guard
    /// manager: a broken promise between the core and the driver. Nothing
    /// is pinned.
    NoGuardManager,
}

/// A probe's nonce came back through the instance's own onion: when it was
/// minted and when it was read, on the host's engine clock (§3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeArrival {
    /// When the probe's nonce was minted.
    pub minted_at: Tick,
    /// When the bytes carrying it were read.
    pub arrived_at: Tick,
    /// The machine's sleep total read with `arrived_at`
    /// ([`shekyl_timing_engine::Clock::asleep`]): the evidence is aged by
    /// every sleep after it, and the instance can take this after one.
    pub asleep: Asleep,
}

/// What a refused pin means. The core takes [`PinClass::input`]; a host's
/// warning names [`PinClass::cause`]. One match produces both, so a warning
/// cannot speak a cause the core does not take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinClass {
    /// What the core folds.
    pub input: Input,
    /// What the posture names.
    pub cause: Cause,
}

/// The pin's classification. A missing discovery and a platform with no
/// managed Tor are their own inputs. Every other failure is a binary that
/// was found and refused. A pinned binary that was refused was not
/// executed; a system tor that was refused for what it said it is had
/// answered `--version` or `--list-modules`, and nothing more.
#[must_use]
pub fn classify_pin(error: &TorBinaryError) -> PinClass {
    match error {
        TorBinaryError::NotFound { .. } | TorBinaryError::SystemNotFound { .. } => PinClass {
            input: Input::BundleMissing,
            cause: Cause::BundleMissing,
        },
        TorBinaryError::Unavailable { .. } => PinClass {
            input: Input::Unavailable,
            cause: Cause::Unavailable,
        },
        TorBinaryError::NotAFile(_)
        | TorBinaryError::NotExecutable(_)
        | TorBinaryError::NotTheExecutable(_)
        | TorBinaryError::Io { .. }
        | TorBinaryError::UnexpectedEntry { .. }
        | TorBinaryError::UnsafeLoaderPath(_)
        | TorBinaryError::MissingFile { .. }
        | TorBinaryError::HashMismatch { .. }
        | TorBinaryError::NotSystemOwned { .. }
        | TorBinaryError::WritableByOthers(_)
        | TorBinaryError::ExtendedAccessList(_)
        | TorBinaryError::VersionUnread { .. }
        | TorBinaryError::BelowFloor { .. }
        | TorBinaryError::NoProofOfWork { .. } => PinClass {
            input: Input::PinRefused,
            cause: Cause::PinRefused,
        },
    }
}
