// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What only a node has (`TOR_SUPERVISOR_LIFT_ROUND.md` §3.3, `TSR-Q12`):
//! its connector settings, the relay's verdict, the sessions it holds, and
//! the quiet line's value. None is a remedy for a Tor; each is status or
//! the Tor connector's input. A persona has none of them, so none lives in
//! the managed Tor's core.

/// The Tor setting the posture is read from. Not a config key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorSetting {
    /// `Tor::Off`.
    Off,
    /// `Tor::Managed`.
    Managed,
    /// `Tor::Operator`.
    Operator,
}

/// What the node was configured to connect with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connectors {
    /// The Tor setting.
    pub tor: TorSetting,
    /// Whether clearnet is on.
    pub clearnet_on: bool,
}

/// The relay's hop-0 verdict for a local origin, folded into the node layer.
///
/// The relay names the same three states; the node layer maps one onto the
/// other, variant for variant, so what it folds carries its own meaning.
///
/// [`Self::Absent`]: no outbound session hides this node's address.
/// [`Self::Connected`]: one does, and a local origin does not leave on it.
/// [`Self::Routable`]: a local origin leaves on one.
///
/// Health is [`Self::hides_address`]. `OwnTx` reads [`Self::origin_leaves`].
/// The pin stays off health (`RPC_CHANNEL.md` §6.1): a peer who held `health`
/// and was this node's own edge could otherwise watch the boolean flip on
/// its own disconnect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OriginVerdict {
    /// No outbound session hides this node's address.
    #[default]
    Absent,
    /// An outbound session hides this node's address, and a local origin
    /// does not leave on it.
    Connected,
    /// A local origin leaves on a session that hides this node's address.
    Routable,
}

impl OriginVerdict {
    /// An outbound session hides this node's address now.
    #[must_use]
    pub const fn hides_address(self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// A local origin leaves on such a session now.
    #[must_use]
    pub const fn origin_leaves(self) -> bool {
        matches!(self, Self::Routable)
    }
}

/// What the node does with its own transactions (`TSR-Q11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnTx {
    /// [`OriginVerdict::Routable`]: a local origin leaves on a session that
    /// hides this node's address.
    AddressHiding,
    /// The verdict does not route, and Tor is managed or an operator's Tor.
    /// Health may still be true ([`OriginVerdict::Connected`]). The
    /// transaction is held on this node, not sent.
    Held,
    /// The operator set Tor off and clearnet on.
    ClearnetOnly,
    /// Tor off and clearnet off.
    Offline,
}

/// Whether the node is syncing, and over what (`TSR-Q12`): each connector
/// that holds a session now. Every session runs the timed sync, so one
/// held is the node in sync with a peer over that connector. Read live
/// from the session layer, never from the configuration: a clearnet that
/// is on and that no peer accepts carries nothing (alpha.11 finding 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Syncing {
    /// A clearnet session is held.
    pub clearnet: bool,
    /// A Tor session is held.
    pub tor: bool,
}

/// The sessions each connector holds, as the session layer reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sessions {
    /// Clearnet sessions whose handshake has finished.
    pub clearnet: u32,
    /// Tor sessions whose handshake has finished.
    pub tor: u32,
}

impl Sessions {
    /// What the node syncs over: each connector that holds one.
    #[must_use]
    pub const fn syncing(self) -> Syncing {
        Syncing {
            clearnet: self.clearnet > 0,
            tor: self.tor > 0,
        }
    }
}

/// What the quiet line says (`TOR_SUPERVISOR.md` §4.2; Rick, 2026-11-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorQuiet {
    /// Peers are known, the manager's onion-path reading has been impaired
    /// since `since`, in nanoseconds on the core's clock, and a Tor dial
    /// launched since failed. A reading, so the span is taken at the ask.
    Unreached {
        /// When the impaired reading was learned.
        since: u64,
    },
}

/// `OwnTx` from the relay's hop-0 verdict and the connector settings.
///
/// [`OriginVerdict::Routable`] is [`OwnTx::AddressHiding`]. Every other
/// state follows the connector pair.
#[must_use]
pub fn own_tx(verdict: OriginVerdict, connectors: Connectors) -> OwnTx {
    if verdict.origin_leaves() {
        return OwnTx::AddressHiding;
    }
    match (connectors.tor, connectors.clearnet_on) {
        (TorSetting::Off, true) => OwnTx::ClearnetOnly,
        (TorSetting::Off, false) => OwnTx::Offline,
        (TorSetting::Managed | TorSetting::Operator, _) => OwnTx::Held,
    }
}
