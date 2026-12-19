// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A connection's authority (`docs/design/RPC_CHANNEL.md` §6.1, §6.2, §6.3;
//! RT-O32).
//!
//! What a connection may ask for is its grant set; whether it is the host's
//! administrator decides host-only data and the armed levers; whether it is
//! bounded is what the handlers' caps read. All three are one value,
//! [`Authority`], stamped on every request as a request extension
//! ([`stamp`]), and every gate reads it:
//!
//! - every method is JSON-RPC on `/json_rpc` (RW-Q1, RW-Q2), and the handler
//!   admits it against its own row ([`Authority::admit`]); a name with no
//!   row is method-not-found; a path that is not `/json_rpc` is the router's
//!   404;
//! - a handler that shapes its reply by grant reads [`Authority::disclosure`].
//!
//! A refusal is the JSON-RPC error object on every surface (`RPC_WIRE.md`
//! RW-Q3): the class is the code, and `data` is the typed diagnostic.
//!
//! The owner's leg stamps [`Authority::owner`], a channel connection its
//! effective grant ([`Authority::channel`]), and the one plaintext
//! listener, the view listener, [`Authority::VIEW_LISTENER`]: the `view`
//! preset alone (RT-O33). The plaintext admin listener is deleted (RT-W12
//! step 3).

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use shekyl_rpc_types::errors::{Diagnostic, ErrorClass, RpcError};
use shekyl_rpc_types::method::{
    admit_armed, caller_bounded, GrantSet, Policy, Preset, Row as Method,
};

use crate::info::Disclosure;
use crate::types::JsonRpcResponse;

/// The diagnostic codes a refusal carries.
pub mod codes {
    /// The method needs a grant the connection does not hold.
    pub const OUTSIDE_THE_GRANT: &str = "grant.outside";
    /// The method is served only to the host's administrator.
    pub const HOST_ONLY: &str = "grant.host-only";
}

/// What one connection may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authority {
    grants: GrantSet,
    host: bool,
    armed: bool,
}

/// The view listener's grants: the `view` preset alone (RT-O33, ruled
/// 2026-10-25). `submit` and `mining-work` left it in RT-W12 step 3, when the
/// clients that used them moved: a wallet and the GUI to the channel or the
/// owner's socket, a miner to the owner's socket. The view listener is for
/// readers that are not wallets.
const VIEW_LISTENER_GRANTS: GrantSet = Preset::View.grants();

impl Authority {
    /// The owner's socket or pipe (`RPC_CHANNEL.md` RT-15, §7.1): the
    /// daemon's own account, reached through a directory or a pipe only it
    /// can open, is the host's administrator and holds every grant. `armed`
    /// is the node's armed-lever switch.
    #[must_use]
    pub const fn owner(armed: bool) -> Self {
        Self {
            grants: GrantSet::ALL,
            host: true,
            armed,
        }
    }

    /// A channel connection (`RPC_CHANNEL.md` §6.2): its effective grant,
    /// the request clamped to the ceiling, fixed for the connection's life.
    /// The console key is the host's administrator (§5); an enrolled key
    /// never is, whatever its ceiling. The armed levers stay with the
    /// owner's leg.
    #[must_use]
    pub const fn channel(effective: GrantSet, console: bool) -> Self {
        Self {
            grants: effective,
            host: console,
            armed: false,
        }
    }

    /// The plaintext view listener (RT-O33).
    pub const VIEW_LISTENER: Self = Self {
        grants: VIEW_LISTENER_GRANTS,
        host: false,
        armed: false,
    };

    /// The grants this connection holds.
    #[must_use]
    pub const fn grants(self) -> GrantSet {
        self.grants
    }

    /// Whether this connection is the host's administrator.
    #[must_use]
    pub const fn host(self) -> bool {
        self.host
    }

    /// The node's armed-lever switch, as stamped on this connection.
    #[must_use]
    pub const fn armed_switch(self) -> bool {
        self.armed
    }

    /// Whether this connection's requests are bounded (§6.3): every
    /// connection except the host's administrator, whatever its grant.
    #[must_use]
    pub const fn bounded(self) -> bool {
        caller_bounded(self.host)
    }

    /// What this connection is shown on a reply filled by grant.
    #[must_use]
    pub const fn disclosure(self) -> Disclosure {
        Disclosure::of(self.grants, self.host)
    }

    /// Admit a call of `row`.
    ///
    /// # Errors
    ///
    /// - [`ErrorClass::OutsideTheGrant`] when the row's grant is not held,
    ///   when host-only data or an armed lever is asked for by anyone but the
    ///   host's administrator, or when an armed lever is asked for with the
    ///   switch off.
    ///
    /// A request over a handler's bound is that handler's refusal. Admit
    /// decides who may call the row.
    pub fn admit(self, row: &Method) -> Result<(), RpcError> {
        let host_only = || {
            RpcError::new(
                ErrorClass::OutsideTheGrant,
                Diagnostic::new(
                    codes::HOST_ONLY,
                    format!(
                        "{} is served only on the node's own computer, to its administrator",
                        row.name
                    ),
                )
                .param("method", row.name),
            )
        };
        match row.policy {
            // A connection that reaches dispatch has authenticated, or came
            // in on a plaintext loopback listener (RT-O33).
            Policy::Endpoint | Policy::Authenticated => {}
            Policy::Grant(grant) => {
                if !self.grants.holds(grant) {
                    return Err(RpcError::new(
                        ErrorClass::OutsideTheGrant,
                        Diagnostic::new(
                            codes::OUTSIDE_THE_GRANT,
                            format!(
                                "{} needs the {} grant, which this connection does not hold",
                                row.name,
                                grant.name()
                            ),
                        )
                        .param("method", row.name)
                        .param("grant", grant.name()),
                    ));
                }
            }
            Policy::HostOnly => {
                if !self.host {
                    return Err(host_only());
                }
            }
            Policy::Armed => {
                if !self.host {
                    return Err(host_only());
                }
                admit_armed(row, self.armed)?;
            }
        }
        Ok(())
    }
}

/// The JSON-RPC error object a refusal is (RW-Q3): the class is the code,
/// and `data` is the typed diagnostic.
#[must_use]
pub fn refusal(id: serde_json::Value, error: &RpcError) -> JsonRpcResponse {
    JsonRpcResponse::error_with_data(
        id,
        error.class.code(),
        error.diagnostic.message.clone(),
        serde_json::to_value(&error.diagnostic).ok(),
    )
}

/// The message of a grant refusal, when `raw` is that envelope.
///
/// The stamp answers a gated path with the JSON-RPC error object on HTTP
/// 200 (RW-Q3). A remote console recognizes that envelope by its class.
/// Any other body, including another error class, is not a grant refusal.
#[must_use]
pub fn grant_refusal_message(raw: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let error = value.get("error")?;
    if error.get("code")?.as_i64()? != ErrorClass::OutsideTheGrant.code() {
        return None;
    }
    error.get("message")?.as_str().map(str::to_owned)
}

/// Record that `row` was admitted, on an armed daemon only.
///
/// The line is the method's name. Params and the body are not recorded.
pub(crate) fn note_admitted(authority: Authority, row: &Method) {
    if !authority.armed_switch() || matches!(row.policy, Policy::Endpoint) {
        return;
    }
    tracing::info!(target: "global", "rpc request: {}", row.name);
}

/// The owner's socket or pipe. Present on that leg's requests and absent
/// on the plaintext listeners, which stamp the same host authority.
#[derive(Clone, Copy, Debug)]
pub struct OwnerLeg;

/// The layer that stamps `authority` on every request. The `/json_rpc`
/// handler admits each call against its method's row; no path is a method
/// of its own (RW-Q1).
pub async fn stamp(authority: Authority, mut request: Request, next: Next) -> Response {
    request.extensions_mut().insert(authority);
    next.run(request).await
}

/// The layer that stamps a channel connection's `authority` and its
/// [`crate::channel::ChannelCall`] on every request.
pub async fn stamp_channel(
    authority: Authority,
    call: crate::channel::ChannelCall,
    mut request: Request,
    next: Next,
) -> Response {
    request.extensions_mut().insert(authority);
    request.extensions_mut().insert(call);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_rpc_types::method::{RpcMethod, UNARMED};
    use shekyl_rpc_types::wire::{self, TABLE};

    fn row<M: RpcMethod>() -> Method {
        Method::of::<M>()
    }

    /// The version read is under no grant (RW-Q6): a key that holds
    /// `submit` alone runs the skew check, and is still refused
    /// `daemon_status`. Red edit: give `version` the `health` grant.
    #[test]
    fn a_submit_only_key_reads_the_version() {
        let submit_only = Authority {
            grants: GrantSet::of(&[shekyl_rpc_types::method::Grant::Submit]),
            host: false,
            armed: false,
        };
        assert!(submit_only.admit(&row::<wire::Version>()).is_ok());
        assert!(submit_only.admit(&row::<wire::TxSubmit>()).is_ok());
        let refused = submit_only
            .admit(&row::<wire::DaemonStatus>())
            .expect_err("health");
        assert_eq!(refused.class, ErrorClass::OutsideTheGrant);
    }

    #[test]
    fn the_view_listener_is_refused_every_grant_it_does_not_hold() {
        let view = Authority::VIEW_LISTENER;
        let refused = view.admit(&row::<wire::DaemonStop>()).expect_err("node");
        assert_eq!(refused.class, ErrorClass::OutsideTheGrant);
        assert_eq!(refused.diagnostic.code, codes::OUTSIDE_THE_GRANT);
        assert_eq!(refused.diagnostic.parameter["grant"], "node");
        assert!(
            view.admit(&row::<wire::PeerConnections>()).is_err(),
            "peers"
        );
        assert!(view.admit(&row::<wire::ChainAlt>()).is_err(), "status");
        assert!(view.admit(&row::<wire::ChainHeight>()).is_ok(), "chain");
        for (refused, grant) in [
            (row::<wire::TxSubmit>(), "submit"),
            (row::<wire::BlockSubmit>(), "mining-work"),
            (row::<wire::BlockTemplate>(), "mining-work"),
        ] {
            let error = view.admit(&refused).expect_err(grant);
            assert_eq!(error.diagnostic.code, codes::OUTSIDE_THE_GRANT, "{grant}");
            assert_eq!(error.diagnostic.parameter["grant"], grant);
        }
    }

    #[test]
    fn host_only_data_and_the_armed_levers_are_the_hosts_alone() {
        let view = Authority::VIEW_LISTENER;
        for row in [
            row::<wire::RelayStats>(),
            row::<wire::DevBlockGenerate>(),
            row::<wire::DevChainPop>(),
        ] {
            let refused = view.admit(&row).expect_err(row.name);
            assert_eq!(refused.diagnostic.code, codes::HOST_ONLY, "{}", row.name);
        }
        assert!(Authority::owner(false)
            .admit(&row::<wire::RelayStats>())
            .is_ok());
    }

    #[test]
    fn an_armed_lever_needs_the_switch_even_for_the_host() {
        let unarmed = Authority::owner(false);
        let armed = Authority::owner(true);
        for row in [row::<wire::DevBlockGenerate>(), row::<wire::DevChainPop>()] {
            let refused = unarmed.admit(&row).expect_err(row.name);
            assert_eq!(refused.class, ErrorClass::OutsideTheGrant, "{}", row.name);
            assert_eq!(refused.diagnostic.code, UNARMED, "{}", row.name);
            assert!(armed.admit(&row).is_ok(), "{}", row.name);
        }
    }

    /// The coinbase sum is a `view` read, paid from the coinbase permit, and
    /// is admitted on the view listener. `pow` is `mining-work`, which left
    /// the view listener in RT-W12 step 3: it is refused there, naming the
    /// grant, and a miner asks the owner's socket.
    #[test]
    fn the_coinbase_sum_is_admitted_on_the_view_listener_and_pow_is_not() {
        let view = Authority::VIEW_LISTENER;
        assert!(view.admit(&row::<wire::ChainCoinbaseSum>()).is_ok());
        let refused = view.admit(&row::<wire::Pow>()).expect_err("mining-work");
        assert_eq!(refused.diagnostic.code, codes::OUTSIDE_THE_GRANT);
    }

    /// The owner's socket is the host's administrator (RT-15): every row,
    /// the host-only class included, is admitted with the switch on, and the
    /// armed levers still need the switch. Red edit: give the owner
    /// `host: false` and the host-only rows are refused.
    #[test]
    fn the_owner_is_the_hosts_administrator_with_every_grant() {
        let armed = Authority::owner(true);
        assert!(armed.host());
        assert!(!armed.bounded());
        for row in TABLE {
            assert!(armed.admit(row).is_ok(), "{}", row.name);
        }
        let unarmed = Authority::owner(false);
        assert!(unarmed.admit(&row::<wire::RelayStats>()).is_ok());
        let refused = unarmed
            .admit(&row::<wire::DevChainPop>())
            .expect_err("an armed lever needs the switch");
        assert_eq!(refused.diagnostic.code, UNARMED);
    }

    /// The view listener's method set, written out from the grant it holds
    /// (`view` alone, RT-O33 and RT-W12 step 3), not from the table: a row
    /// that moves grant moves this list by hand.
    #[test]
    fn the_view_listener_serves_exactly_its_specified_set() {
        let specified = [
            row::<wire::Version>(),
            row::<wire::ChainHeight>(),
            row::<wire::BlockHeaderShow>(),
            row::<wire::BlockHeaderList>(),
            row::<wire::BlockShow>(),
            row::<wire::BlockList>(),
            row::<wire::TxShow>(),
            row::<wire::TxList>(),
            row::<wire::ChainSpent>(),
            row::<wire::Fee>(),
            row::<wire::ChainCoinbaseSum>(),
            row::<wire::CurveShow>(),
            row::<wire::ArchivalClaimShow>(),
            row::<wire::ShardCoverage>(),
            row::<wire::ShardFetch>(),
            row::<wire::ShardShow>(),
            row::<wire::DaemonStatus>(),
            row::<wire::OptionShow>(),
            row::<wire::TxpoolList>(),
            row::<wire::TxpoolStats>(),
        ];
        let mut want: Vec<&str> = specified.iter().map(|row| row.name).collect();
        let mut got: Vec<&str> = TABLE
            .iter()
            .filter(|row| Authority::VIEW_LISTENER.admit(row).is_ok())
            .map(|row| row.name)
            .collect();
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn a_refusal_is_the_json_rpc_error_object_with_its_diagnostic() {
        let error = Authority::VIEW_LISTENER
            .admit(&row::<wire::DaemonStop>())
            .expect_err("node");
        let body = serde_json::to_value(refusal(serde_json::Value::Null, &error)).unwrap();
        assert_eq!(body["error"]["code"], -32_002);
        assert_eq!(body["error"]["data"]["code"], codes::OUTSIDE_THE_GRANT);
        assert_eq!(body["error"]["data"]["parameter"]["grant"], "node");
        assert_eq!(body["error"]["data"]["parameter"]["method"], "daemon_stop");
        assert_eq!(
            grant_refusal_message(&body.to_string()).as_deref(),
            Some(error.diagnostic.message.as_str())
        );
        assert_eq!(grant_refusal_message(r#"{"result":{}}"#), None);
        assert_eq!(
            grant_refusal_message(r#"{"error":{"code":-32603,"message":"boom"}}"#),
            None
        );
    }
}
