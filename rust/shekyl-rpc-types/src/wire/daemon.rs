// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's own state (`daemon_status`), and the diagnostic every
//! refusal carries.

use super::chain::Writer;
use crate::hash::HashHex;
use crate::hex128::HexU128;
use crate::kinds::{Count, Duration, Height, Integer, Micro, Size, Time};
use crate::method::Policy;
use crate::nullable::Nullable;
use crate::schema::{Schema, Shape};
use shekyl_rpc_grants::Grant;
use shekyl_units::wire::AtomicUnitsString as Amount;

crate::wire_object! {
    /// One connector's counts (IG-Q82).
    ["connector"]
    pub struct ConnectorCounts {
        pub inbound_count: Count,
        pub outbound_count: Count,
        pub peer_white_count: Count,
        pub peer_gray_count: Count,
    }
}

/// Each connector the node runs, and its counts. A connector it does not
/// run has no key (IG-Q82).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorMap {
    /// The clearnet connector's counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearnet: Option<ConnectorCounts>,
    /// The Tor connector's counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tor: Option<ConnectorCounts>,
}

impl Schema for ConnectorMap {
    fn shape() -> Shape {
        Shape::Map {
            keys: Some(&["clearnet", "tor"]),
            value: Box::new(ConnectorCounts::shape()),
        }
    }
}

crate::wire_keywords! {
    /// A grant a connection may hold (`RPC_CHANNEL.md` §6.1).
    pub enum GrantName {
        Health = "health",
        Status = "status",
        Chain = "chain",
        Pool = "pool",
        Peers = "peers",
        Submit = "submit",
        MiningWork = "mining-work",
        MiningControl = "mining-control",
        Bans = "bans",
        Node = "node",
        Config = "config",
        Enroll = "enroll",
    }
}

impl From<Grant> for GrantName {
    fn from(grant: Grant) -> Self {
        match grant {
            Grant::Health => Self::Health,
            Grant::Status => Self::Status,
            Grant::Chain => Self::Chain,
            Grant::Pool => Self::Pool,
            Grant::Peers => Self::Peers,
            Grant::Submit => Self::Submit,
            Grant::MiningWork => Self::MiningWork,
            Grant::MiningControl => Self::MiningControl,
            Grant::Bans => Self::Bans,
            Grant::Node => Self::Node,
            Grant::Config => Self::Config,
            Grant::Enroll => Self::Enroll,
        }
    }
}

crate::wire_parted! {
    /// The daemon's state (`daemon_status`). The base fields are `health`'s:
    /// whether this node is usable now. Each part is shown whole to a caller
    /// its grant admits, and absent otherwise (RK-D23): the chain's facts to
    /// `chain`, the relayed pool's count to `pool` (`RPC_CHANNEL.md` §6.1).
    /// The Tor status is `INPUT_GRAMMAR.md` §23 as Part G amends it:
    /// `hiding` is `health`'s, and the rest is a part shown to `status`,
    /// in `shekyl-tor-status`'s types (`TOR_STATUS_CRATE.md`).
    ["daemon"]
    pub struct DaemonStatus {
        height: Height,
        hash: HashHex,
        target_height: Nullable<Height>,
        synchronized: bool,
        syncing: bool,
        offline: bool,
        degraded: bool,
        /// `null` while P2P is off.
        peered: Nullable<bool>,
        /// An address-hiding session exists now: the relay's verdict, the
        /// class part, with no pin state (IG-Q67). Clients decide sends from
        /// `origination`, never from this.
        hiding: bool,
        writer: Writer,
        protocol_version: Integer,
        grant: crate::kinds::BoundedList<GrantName, { GrantName::WORDS.len() }>;
        part Policy::Grant(Grant::Chain) => {
            difficulty: HexU128,
            difficulty_cumulative: HexU128,
            block_spacing: Duration,
            tx_count: Count,
            block_weight_max: Size,
            block_weight_median: Size,
            time_adjusted: Time,
            emission: Amount,
            emission_multiplier: Micro,
            burn: Micro,
            burn_total: Amount,
            stake_share: Micro,
        }
        part Policy::Grant(Grant::Pool) => {
            /// The entries this node has made public.
            txpool_count: Count,
        }
        part Policy::Grant(Grant::Status) => {
            started: Time,
            disk_free: Size,
            data_size: Size,
            /// The places the node's hasher has in use for RandomX caches
            /// when the call is made, at most three: the quantity HA-R2
            /// caps, an upper bound on the RandomX cache memory at 256 MiB
            /// a place, never a reading of it
            /// (`RANDOMX_CACHE_ACTOR.md` §5.6). A place reserved for a
            /// build counts, and so does a derive still filling its pages,
            /// and a cache whose 256 MiB is still being returned.
            randomx_cache_places: Count,
            /// About how far behind other nodes' clocks this node's clock
            /// appears to be, `null` when nothing says it is. Set when the
            /// newest blocks of several peers this node dialed are dated
            /// too far past its clock to accept, which stops it following
            /// the chain. For an operator to read, and to correct on the
            /// node's computer: `synchronized` and `syncing` do not follow
            /// it. Read from blocks and not from Tor, whose own reading is
            /// `tor.cause`'s `clock-skew` and `tor.onion.cause`'s
            /// `clock-behind`.
            clock_behind: Nullable<Duration>,
            revision: crate::kinds::BoundedText<REVISION_MAX>,
            /// `null` while P2P is off.
            peer_outbound_count: Nullable<Count>,
            /// `null` while P2P is off.
            peer_inbound_count: Nullable<Count>,
            alt_count: Count,
            rpc_connections: Count,
            /// The `tor` and `clearnet` settings (`TSR-Q12`).
            posture: shekyl_tor_status::Posture,
            /// What happens to this node's own transactions (IG-Q68).
            origination: shekyl_tor_status::Origination,
            /// The connectors the node syncs over now.
            sync_connector: crate::kinds::BoundedList<
                shekyl_tor_status::Connector,
                { shekyl_tor_status::Connector::KEYWORDS.len() },
            >,
            /// The quiet line, under every `tor` setting (IG-Q99).
            tor_quiet: Nullable<shekyl_tor_status::TorQuiet>,
            /// The managed supervisor's projection; `null` unless
            /// `posture.tor` is `managed`.
            tor: Nullable<shekyl_tor_status::ManagedTor>,
        }
        part Policy::Grant(Grant::Peers) => {
            connector: ConnectorMap,
        }
        part Policy::HostOnly => {
            /// The entries this node holds and has not made public.
            txpool_private_count: Count,
        }
    }
}

impl DaemonStatus {
    /// The Tor status the Status part carries, in `shekyl-tor-status`'s
    /// shape, for its one renderer and the send flow's one accessor.
    /// `None` for a caller not shown Status: the part is absent whole, so
    /// no Tor field stands in for it (RK-D23).
    #[must_use]
    pub fn tor_status(&self) -> Option<shekyl_tor_status::TorStatus> {
        Some(shekyl_tor_status::TorStatus {
            posture: self.posture.clone().shown()?,
            origination: self.origination.clone().shown()?,
            sync_connector: self.sync_connector.clone().shown()?.into_vec(),
            tor_quiet: self.tor_quiet.clone().shown()?.0,
            tor: self.tor.clone().shown()?.0,
        })
    }
}

/// A typed refusal (IG-11): a JSON-RPC error's `data` (RW-Q3), and a
/// reply's `cause` where a state is explained. One type: the registry's.
pub use crate::errors::Diagnostic;

/// The widest `daemon_status`'s `revision` is on the wire, in UTF-8 bytes.
/// The revision is the build's version string (`3.1.0-alpha.14-release`);
/// the daemon refuses to build with a longer one, and cuts a longer one
/// it is handed with [`crate::errors::bounded_text`]. As JSON it is at
/// most [`crate::errors::json_text_max`]`(REVISION_MAX)` bytes.
pub const REVISION_MAX: usize = 64;
