// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The handshake's checks and forms (brief §7.4).
//!
//! The same checks run on both directions, in the same order: the payload
//! decodes as `COMMAND_HANDSHAKE`'s; `node_data.network_id` is ours (a
//! mismatch is dropped, never banned); the sync payload is read as a
//! claim and not judged. Every failure is a [`DialEnd`] the row keeps.
//!
//! The handshake carries no address on any connector (ruled 2026-10-09):
//! `basic_node_data` is the network id alone, and this node does not
//! record a claimed endpoint for a peer. What a peer discloses, it
//! discloses in the response's list.

use shekyl_levin::{
    BasicNodeData, CoreSyncData, HandshakeRequest, HandshakeResponse, PeerlistEntry, PortableMap,
    TimedSyncRequest, TimedSyncResponse,
};
use shekyl_transport_layer::{
    CloseCause, CloseKind, ConnectorId, DialEnd, DialFailure, Reached, Retry,
};

use crate::nonce::HandshakeNonce;

/// The peer's handshake named another network. Final for the dialer: the
/// destination is not a Shekyl node of this network. Not evidence of
/// misbehaviour: the peer is dropped, never banned.
pub(crate) const fn network_mismatch(connector: ConnectorId) -> DialEnd {
    DialEnd::new(
        DialFailure::refused_by_peer(connector, Reached::StreamOpened),
        CloseCause::new(CloseKind::NetworkMismatch),
    )
}

/// The peer did not follow the session's form on an established session
/// or an inbound handshake: a cell or a message the link layer refuses
/// (`shekyl_link::Close`), or a payload that did not decode. This node's
/// own close of a stream that opened; no dial is judged by it.
pub(crate) const fn form_failure() -> DialEnd {
    DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::SessionRefused),
    )
}

/// The peer this node dialed did not answer its handshake with a
/// well-formed 1001 reply: a message the link layer refuses, one that is
/// not the reply, or one whose payload did not decode. The Levin layer's refusal
/// (`DIALER_OUTAGE_EVIDENCE.md` §2.2): the far end answered about this
/// destination, final, and proof of misbehaviour where the connector
/// authenticates the destination (the gray lifecycle, test 6c).
///
/// First bytes that are not a cell at all are this refusal too, on a dial:
/// the address is not a node on this wire. `route::refused_end` states
/// that side and the accepted connection's ([`framing_mismatch`]).
pub(crate) const fn handshake_refused(connector: ConnectorId) -> DialEnd {
    DialEnd::new(
        DialFailure::refused_by_peer(connector, Reached::StreamOpened),
        CloseCause::new(CloseKind::LevinHandshakeRejected),
    )
}

/// The first bytes the peer sent are not a cell of this wire, on a
/// connection this node accepted: a node on another framing. This node's
/// own close of a stream that opened. Nobody is judged by it: the peer is not banned and not scored.
///
/// The same bytes in answer to this node's own dial are not this end but
/// [`handshake_refused`]. `route::refused_end` chooses between the two,
/// and its doc states both sides.
pub(crate) const fn framing_mismatch() -> DialEnd {
    DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::FramingMismatch),
    )
}

/// A request this node sent got no reply within the link layer's deadline
/// for it (`shekyl_link::Close::ReplyLate`).
pub(crate) const fn reply_late() -> DialEnd {
    DialEnd::new(
        DialFailure::uncertain(Retry::AgainInsideWindow, Reached::StreamOpened),
        CloseCause::new(CloseKind::InvokeTimeout),
    )
}

/// A message this node was sending had not fully left within the total
/// deadline a receiver would hold it to (`shekyl_link::Late`): the peer
/// takes bytes slower than the slowest honest link. Judged as a reply
/// that came late is: the path or the peer, and this node cannot tell
/// which.
pub(crate) const fn send_stalled() -> DialEnd {
    DialEnd::new(
        DialFailure::uncertain(Retry::AgainInsideWindow, Reached::StreamOpened),
        CloseCause::new(CloseKind::SendStalled),
    )
}

/// The peer made a request past the command table: this node already
/// owed it as many replies of that request's answer as a peer may have
/// waiting (`WSZ-5`; Rick, 2026-12-24). The peer broke the session's
/// form, so it is judged as a form failure is, under its own kind.
pub(crate) const fn request_past_table() -> DialEnd {
    DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::RequestPastTable),
    )
}

/// The peer opened a reply before the last cell of its request was cut:
/// it answered what it cannot have read (Rick, 2026-12-26, `LO-Q1`;
/// `LINK_LAYER_LAYOUT.md` §5, transition 10). The peer broke the session's
/// form, so it is judged as a form failure is, under its own kind.
pub(crate) const fn reply_before_asked() -> DialEnd {
    DialEnd::new(
        DialFailure::local(Retry::Again, Reached::StreamOpened),
        CloseCause::new(CloseKind::ReplyBeforeAsked),
    )
}

/// What a decoded handshake, either direction, hands on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    pub node_data: BasicNodeData,
    pub sync: CoreSyncData,
}

/// Check `node_data` against this node's network.
pub(crate) fn check_network(
    node_data: &BasicNodeData,
    network_id: [u8; 16],
    connector: ConnectorId,
) -> Result<(), DialEnd> {
    if node_data.network_id == network_id {
        Ok(())
    } else {
        Err(network_mismatch(connector))
    }
}

/// Decode and check an inbound 1001 request.
pub(crate) fn check_request(
    payload: &[u8],
    network_id: [u8; 16],
    connector: ConnectorId,
) -> Result<(Checked, HandshakeNonce), DialEnd> {
    let request = HandshakeRequest::load(payload).map_err(|_| form_failure())?;
    check_network(&request.node_data, network_id, connector)?;
    Ok((
        Checked {
            node_data: request.node_data,
            sync: request.payload_data,
        },
        request.nonce,
    ))
}

/// Decode and check a 1001 response to this node's request.
pub(crate) fn check_response(
    payload: &[u8],
    network_id: [u8; 16],
    connector: ConnectorId,
) -> Result<(Checked, Vec<PeerlistEntry>), DialEnd> {
    let response = HandshakeResponse::load(payload).map_err(|_| handshake_refused(connector))?;
    check_network(&response.node_data, network_id, connector)?;
    Ok((
        Checked {
            node_data: response.node_data,
            sync: response.payload_data,
        },
        response.local_peerlist_new,
    ))
}

/// This node's 1001 request: its network, its tip, the minted nonce.
pub(crate) fn request_payload(
    network_id: [u8; 16],
    tip: CoreSyncData,
    nonce: HandshakeNonce,
) -> Option<Vec<u8>> {
    HandshakeRequest {
        node_data: BasicNodeData { network_id },
        payload_data: tip,
        nonce,
    }
    .store()
    .ok()
}

/// This node's 1001 response: its network, its tip, the disclosure.
pub(crate) fn response_payload(
    network_id: [u8; 16],
    tip: CoreSyncData,
    disclosure: Vec<PeerlistEntry>,
) -> Option<Vec<u8>> {
    HandshakeResponse {
        node_data: BasicNodeData { network_id },
        payload_data: tip,
        local_peerlist_new: disclosure,
    }
    .store()
    .ok()
}

/// This node's 1002 request: its tip.
pub(crate) fn timed_sync_request_payload(tip: CoreSyncData) -> Option<Vec<u8>> {
    TimedSyncRequest { payload_data: tip }.store().ok()
}

/// This node's 1002 response: its tip and the disclosure.
pub(crate) fn timed_sync_response_payload(
    tip: CoreSyncData,
    disclosure: Vec<PeerlistEntry>,
) -> Option<Vec<u8>> {
    TimedSyncResponse {
        payload_data: tip,
        local_peerlist_new: disclosure,
    }
    .store()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_transport_layer::Evidence;

    const OURS: [u8; 16] = [7; 16];

    fn tip() -> CoreSyncData {
        CoreSyncData {
            current_height: 3,
            cumulative_difficulty: 30,
            cumulative_difficulty_top64: 0,
            top_id: [3; 32],
        }
    }

    #[test]
    fn a_request_of_another_network_is_dropped_never_banned() {
        let payload = &request_payload([8; 16], tip(), [1; 32]).expect("encodes");
        for connector in [ConnectorId::Clearnet, ConnectorId::Tor] {
            let end = check_request(payload, OURS, connector).expect_err("mismatch");
            assert_eq!(end.cause().kind(), CloseKind::NetworkMismatch);
            assert_eq!(end.failure().retry(), Retry::Final);
            assert!(
                matches!(end.failure().evidence(), Evidence::Destination(_)),
                "the destination answered: it is another network's node"
            );
        }
    }

    #[test]
    fn a_request_of_our_network_hands_on_its_claim_and_nonce() {
        let payload = &request_payload(OURS, tip(), [9; 32]).expect("encodes");
        let (checked, nonce) = check_request(payload, OURS, ConnectorId::Clearnet).expect("ours");
        assert_eq!(checked.sync, tip());
        assert_eq!(checked.node_data.network_id, OURS);
        assert_eq!(nonce, [9; 32]);
    }

    /// An inbound request that does not decode is a form failure, local.
    /// A response that does not decode is the dialed peer's refusal: the
    /// Levin layer's, and proof of misbehaviour only where the connector
    /// authenticates the destination.
    #[test]
    fn bytes_that_do_not_decode_are_a_form_failure_or_the_peers_refusal() {
        let end = check_request(b"not a section", OURS, ConnectorId::Clearnet).expect_err("form");
        assert_eq!(end.cause().kind(), CloseKind::SessionRefused);
        assert_eq!(end.failure().evidence(), Evidence::Local);
        for (connector, proves) in [(ConnectorId::Tor, true), (ConnectorId::Clearnet, false)] {
            let end = check_response(b"not a section", OURS, connector).expect_err("refused");
            assert_eq!(end.cause().kind(), CloseKind::LevinHandshakeRejected);
            assert!(matches!(end.failure().evidence(), Evidence::Destination(_)));
            assert_eq!(end.failure().proves_misbehaviour(), proves, "{connector:?}");
            assert_eq!(end.failure().retry(), Retry::Final);
        }
    }

    /// A framing mismatch judges nobody, and a late reply is uncertain.
    ///
    /// Red edit: build `framing_mismatch` on `refused_by_peer`.
    #[test]
    fn a_framing_mismatch_judges_nobody() {
        let end = framing_mismatch();
        assert_eq!(end.cause().kind(), CloseKind::FramingMismatch);
        assert_eq!(end.failure().evidence(), Evidence::Local);
        assert!(!end.failure().proves_misbehaviour());
        assert!(!end.cause().kind().refuses_session());
        assert_eq!(reply_late().cause().kind(), CloseKind::InvokeTimeout);
    }

    #[test]
    fn a_response_hands_on_its_list() {
        let payload = &response_payload(OURS, tip(), vec![]).expect("encodes");
        let (checked, list) = check_response(payload, OURS, ConnectorId::Tor).expect("ours");
        assert_eq!(checked.sync, tip());
        assert!(list.is_empty());
    }
}
