// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Derived defaults, written into the resolved map before any section reads.
//!
//! [`resolve`](crate::resolve::resolve) stores a row whose default is a
//! literal. A derived row stays absent until its path or its port can be
//! named. This module names those values, with source `default`, so the
//! announcement and `option show` read the value the process uses. A section
//! then only reads the map.
//!
//! `tor-file` is a search: absence means discovery, and this module does not
//! invent a path. `config-file` is named by the announcement itself.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use shekyl_options::{Diagnostic, Source, Value};

use crate::network::Network;
use crate::paths;
use crate::platform::{Platform, RunMode};
use crate::resolve::Resolved;

/// The default clearnet bind: every IPv4 interface.
const CLEARNET_BIND: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// The default channel bind of a service: this host only.
const SERVICE_CHANNEL_BIND: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// When a listen default is written.
#[derive(Clone, Copy)]
enum When {
    /// Whenever the operator left the row unset and the node runs as a
    /// service. A node run as its owner has the owner's socket instead.
    Service,
    /// Whenever the operator left the row unset and did not turn clearnet off.
    /// A missing or unreadable clearnet word still runs the on path, so the
    /// listen it would use is named here too.
    ClearnetNotOff,
}

/// One derived row and how its default is built.
enum Derived {
    /// A path under the daemon's root. No home is one fault on this row,
    /// and the row stays absent: the reader does not report it again.
    Path {
        name: &'static str,
        at: fn(&Path, Network) -> PathBuf,
    },
    /// One IPv4 listen endpoint.
    Listen {
        name: &'static str,
        addr: Ipv4Addr,
        port: fn(Network) -> u16,
        when: When,
    },
}

/// The derived rows a start fills. `tor-file` is not among them.
const DERIVED: &[Derived] = &[
    Derived::Path {
        name: "data-dir",
        at: paths::data_dir_default,
    },
    Derived::Path {
        name: "log-file",
        at: paths::log_file_default,
    },
    Derived::Listen {
        name: "rpc-listen",
        addr: SERVICE_CHANNEL_BIND,
        port: channel_port,
        when: When::Service,
    },
    Derived::Listen {
        name: "clearnet-listen",
        addr: CLEARNET_BIND,
        port: p2p_port,
        when: When::ClearnetNotOff,
    },
];

/// The endpoint a derived listen row takes on `network` when the operator
/// leaves it unset and the row's default applies. `clearnet-listen` is
/// written only while clearnet is not off; clearnet's own default is on,
/// so the example names the address [`fill`] writes then. `rpc-listen` is
/// written only for a service, the node a settings file configures, so the
/// example names a service's. `None` for any
/// other row. The documentation's example reads this, so the example and
/// the start name the same default.
pub(crate) fn listen_default(name: &str, network: Network) -> Option<SocketAddr> {
    DERIVED.iter().find_map(|row| match *row {
        Derived::Listen {
            name: listen,
            addr,
            port,
            ..
        } if listen == name => Some(SocketAddr::new(IpAddr::V4(addr), port(network))),
        Derived::Listen { .. } | Derived::Path { .. } => None,
    })
}

/// Writes each derived default the operator left unset.
///
/// An explicit value, including an empty list (`none`), is left as the
/// operator gave it. A path whose root cannot be named adds one fault and
/// stays absent.
pub(super) fn fill(
    resolved: &mut Resolved,
    network: Network,
    run_mode: RunMode,
    platform: &Platform,
) -> Vec<Diagnostic> {
    let mut faults = Vec::new();
    for row in DERIVED {
        match *row {
            Derived::Path { name, at } => {
                fill_path(resolved, platform, run_mode, network, name, at, &mut faults);
            }
            Derived::Listen {
                name,
                addr,
                port,
                when,
            } => {
                if applies(resolved, run_mode, when) {
                    fill_listen(resolved, name, addr, port(network));
                }
            }
        }
    }
    // The one listener row whose addresses may come without a port
    // (`Kind::Listen`): the view listener takes the network's view port.
    complete_ports(resolved, "rpc-view-listen", view_port(network));
    faults
}

/// Gives each address the operator wrote without a port the network's
/// `port`, so the row holds endpoints from here on, and `option show` prints
/// the port the listener binds. The value's source is unchanged.
fn complete_ports(resolved: &mut Resolved, name: &'static str, port: u16) {
    if let Some((Value::List(items), _)) = resolved.values.get_mut(name) {
        for item in items.iter_mut() {
            if let Value::Host(ip) = *item {
                *item = Value::Endpoint(SocketAddr::new(ip, port));
            }
        }
    }
}

fn applies(resolved: &Resolved, run_mode: RunMode, when: When) -> bool {
    match when {
        When::Service => run_mode == RunMode::Service,
        When::ClearnetNotOff => !matches!(resolved.get("clearnet"), Some(Value::Word("off"))),
    }
}

fn fill_path(
    resolved: &mut Resolved,
    platform: &Platform,
    run_mode: RunMode,
    network: Network,
    name: &'static str,
    at: fn(&Path, Network) -> PathBuf,
    faults: &mut Vec<Diagnostic>,
) {
    if resolved.values.contains_key(name) {
        return;
    }
    match paths::root(platform, run_mode, name) {
        Ok(root) => {
            resolved
                .values
                .insert(name, (Value::Path(at(&root, network)), Source::Default));
        }
        Err(diagnostic) => faults.push(diagnostic),
    }
}

fn fill_listen(resolved: &mut Resolved, name: &'static str, addr: Ipv4Addr, port: u16) {
    if resolved.values.contains_key(name) {
        return;
    }
    let value = Value::List(vec![Value::Endpoint(SocketAddr::new(
        IpAddr::V4(addr),
        port,
    ))]);
    resolved.values.insert(name, (value, Source::Default));
}

/// The network's channel port: its row's.
const fn channel_port(network: Network) -> u16 {
    network.ports().channel
}

/// The network's view port: its row's, the channel port plus one.
const fn view_port(network: Network) -> u16 {
    network.ports().view
}

/// The network's default P2P port: its row's.
const fn p2p_port(network: Network) -> u16 {
    network.ports().p2p
}
