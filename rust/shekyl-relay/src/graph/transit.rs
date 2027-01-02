// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Transit, read from the connector's declaration.
//!
//! The cell is not chosen by naming a connector. An unassessed transit is
//! a connector this relay does not stem on. An assessed transit carries
//! its basis; today both built columns are assumptions
//! (`DAEMON_RELAY_PRIVACY.md` §97).

use shekyl_relay_privacy::basis::DerivationMs;
use shekyl_transport_layer::{declaration, Assessment, ConnectorId};

/// The declared transit for `connector`, with its basis.
///
/// [`None`] is a connector this relay does not stem on.
/// *Records-was: `measured_transit_ms`, returning a bare `f64`.*
#[must_use]
pub const fn transit_ms(connector: ConnectorId) -> Option<DerivationMs> {
    match declaration(connector.column()).transit_ms() {
        Assessment::Assessed(transit) => Some(transit),
        Assessment::NotAssessed => None,
    }
}
