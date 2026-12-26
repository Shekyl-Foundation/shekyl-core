// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! D12's cause table. One enum.

/// Where a cause may be recorded. `LocalClose` applies in every phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The channel does not exist yet.
    BeforeChannel,
    /// The channel exists and the Levin handshake is not done.
    Gap,
    /// The Levin handshake is done.
    AfterChannel,
}

/// Which row of the D12 table a cause belongs to.
///
/// [`PhaseClass::ChannelExists`] is the third row: any time after the
/// channel exists, which includes [`Phase::Gap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhaseClass {
    BeforeChannel,
    Gap,
    ChannelExists,
    Every,
}

macro_rules! close_kinds {
    ($(($disc:literal, $name:ident, $phase:ident),)*) => {
        /// The D12 discriminant.
        #[repr(u8)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum CloseKind {
            $($name = $disc,)*
        }

        impl CloseKind {
            pub const ALL: &'static [CloseKind] = &[$(Self::$name,)*];

            pub const fn code(self) -> u8 {
                match self {
                    $(Self::$name => $disc,)*
                }
            }

            /// The discriminant, or `None` when `code` is not in the table.
            #[must_use]
            pub const fn from_code(code: u8) -> Option<Self> {
                match code {
                    $($disc => Some(Self::$name),)*
                    _ => None,
                }
            }

            const fn phase_class(self) -> PhaseClass {
                match self {
                    $(Self::$name => PhaseClass::$phase,)*
                }
            }

            /// Whether this cause is in that row of the D12 table.
            #[must_use]
            pub const fn applies_in(self, phase: Phase) -> bool {
                match self.phase_class() {
                    PhaseClass::Every => true,
                    PhaseClass::BeforeChannel => matches!(phase, Phase::BeforeChannel),
                    PhaseClass::Gap => matches!(phase, Phase::Gap),
                    PhaseClass::ChannelExists => {
                        matches!(phase, Phase::Gap | Phase::AfterChannel)
                    }
                }
            }
        }
    };
}

// What each kind is evidence of is not here: the connector that observed
// the close stamps a `DialFailure` beside it (`failure.rs`,
// `DIALER_OUTAGE_EVIDENCE.md` §2.2). This table is what the log names.
close_kinds! {
    (1, PrefixMismatch, BeforeChannel),
    (2, TransportHandshakeFailed, BeforeChannel),
    (3, TransportTimeout, BeforeChannel),
    (4, AdmissionRefused, BeforeChannel),
    (5, DialFailed, BeforeChannel),
    (6, ProxyRefused, BeforeChannel),
    (7, LevinHandshakeTimeout, Gap),
    (8, LevinHandshakeRejected, Gap),
    (9, PeerClosed, ChannelExists),
    (10, RecordRejected, ChannelExists),
    (11, SessionRefused, ChannelExists),
    (12, IoError, ChannelExists),
    // 13 is retired and not reused. It was the close of a session whose
    // send queue passed its byte cap. The send scheduler holds a derived
    // number of messages and refuses one more without closing
    // (`LINK_LAYER_LAYOUT.md`, "The send side"); a peer that does not take
    // what it is sent is closed under 26.
    (14, LocalClose, Every),
    (15, InboundNotAccepted, BeforeChannel),
    (16, ProxyUnavailable, BeforeChannel),
    (17, AcceptRateExceeded, BeforeChannel),
    // The session layer's two (P2P_3_REMNANT_CUTOVER_BRIEF.md §7.4, §7.6):
    // a handshake whose network id is not ours is dropped, never banned;
    // a request whose reply did not arrive within the link layer's
    // deadline for it.
    (18, NetworkMismatch, Gap),
    (19, InvokeTimeout, ChannelExists),
    // 20 to 23 are retired and not reused. They were the Levin reader's
    // fragment-train refusals (PWD-B12): an inner message over its cap, a
    // train that held its whole message and had not ended, an inner
    // message that was not a request or a response, and one that was not
    // the transaction notice. The session reads cells
    // (`LINK_LAYER_LAYOUT.md`), which have no trains, so nothing can
    // close under them.
    // 24 is retired and not reused. It was the pool refill's own close
    // for an answer this node did not ask for. A refill answer is a reply
    // matched to its request by id (`LINK_LAYER_LAYOUT.md`): the link
    // layer refuses one no request asked for as it does any other reply,
    // and the relay closes nobody for an answer.
    // The first bytes a session's peer sent are not a cell of this wire:
    // a node on another framing, as every node before the cell layer is
    // (`LINK_LAYER_LAYOUT.md`). This node's own close, judged against
    // nobody: the peer is not banned and not scored for it.
    (25, FramingMismatch, ChannelExists),
    // A message this node was sending had not fully left within the total
    // deadline a receiver would hold it to (`WSZ-5`; Rick, 2026-12-24):
    // the peer takes bytes slower than the slowest honest link.
    (26, SendStalled, ChannelExists),
    // The peer made a request while this node already owed it as many
    // replies of that request's answer as the command table lets a peer
    // have waiting (`WSZ-5`; Rick, 2026-12-24, "close"). The capacities
    // are the protocol's, the same on every node, and this node frees a
    // reply's place before the peer can hold the reply whole, so a peer
    // that keeps to the table never reaches it. A refusal of the
    // session's form with its own kind ([`CloseKind::refuses_session`]).
    (27, RequestPastTable, ChannelExists),
    // A message to the session's inbox found it full (Rick, 2026-12-26,
    // `LO-3`). Every message an owner sends spends or returns a token the
    // session gave it, and the inbox holds one for each token there is
    // (`SESSION_INBOX`), so this is a fault of this node's own count, and
    // judges the peer for nothing.
    (28, InboxOverrun, ChannelExists),
    // A reply opened before the last cell of its request was cut: the
    // peer answered what it cannot have read (Rick, 2026-12-26, `LO-Q1`;
    // `LINK_LAYER_LAYOUT.md` §5, transition 10). A refusal of the
    // session's form with its own kind ([`CloseKind::refuses_session`]).
    (29, ReplyBeforeAsked, ChannelExists),
}

impl CloseKind {
    /// Whether this node closed the session because the peer broke the
    /// session's form: [`Self::SessionRefused`], and any refusal of that
    /// class that carries a kind of its own, which
    /// [`Self::RequestPastTable`] and [`Self::ReplyBeforeAsked`] do. A
    /// reader that treats
    /// `SessionRefused` as a class (the dialer's lists) asks this, so a
    /// refusal given its own kind stays in the class it came from.
    #[must_use]
    pub const fn refuses_session(self) -> bool {
        matches!(
            self,
            Self::SessionRefused | Self::RequestPastTable | Self::ReplyBeforeAsked
        )
    }
}

/// One close cause. `reply_code` is the overlay reply for
/// [`CloseKind::ProxyRefused`] and zero for every other kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseCause {
    kind: CloseKind,
    reply_code: u16,
}

impl CloseCause {
    /// A cause other than [`CloseKind::ProxyRefused`].
    ///
    /// `ProxyRefused` is [`Self::proxy_refused`]: it carries the overlay
    /// reply code. Passing that kind here is a programming error.
    #[must_use]
    pub const fn new(kind: CloseKind) -> Self {
        assert!(
            !matches!(kind, CloseKind::ProxyRefused),
            "ProxyRefused carries the overlay reply code"
        );
        Self {
            kind,
            reply_code: 0,
        }
    }

    /// `ProxyRefused` with the overlay's reply code. What the reply is
    /// evidence of is the connector's stamping (the Tor connector's
    /// `stamp_reply`); this crate holds no SOCKS knowledge. An unreachable
    /// onion is this cause.
    #[must_use]
    pub const fn proxy_refused(reply_code: u16) -> Self {
        Self {
            kind: CloseKind::ProxyRefused,
            reply_code,
        }
    }

    #[must_use]
    pub const fn kind(self) -> CloseKind {
        self.kind
    }

    #[must_use]
    pub const fn reply_code(self) -> u16 {
        self.reply_code
    }
}

#[cfg(test)]
mod tests {
    use super::{CloseCause, CloseKind, Phase};

    #[test]
    fn each_cause_sits_in_its_d12_row() {
        let before = [
            CloseKind::PrefixMismatch,
            CloseKind::TransportHandshakeFailed,
            CloseKind::TransportTimeout,
            CloseKind::AdmissionRefused,
            CloseKind::DialFailed,
            CloseKind::ProxyRefused,
            CloseKind::LocalClose,
            CloseKind::InboundNotAccepted,
            CloseKind::ProxyUnavailable,
            CloseKind::AcceptRateExceeded,
        ];
        let gap = [
            CloseKind::LevinHandshakeTimeout,
            CloseKind::LevinHandshakeRejected,
            CloseKind::PeerClosed,
            CloseKind::RecordRejected,
            CloseKind::SessionRefused,
            CloseKind::IoError,
            CloseKind::LocalClose,
            CloseKind::NetworkMismatch,
            CloseKind::InvokeTimeout,
            CloseKind::FramingMismatch,
            CloseKind::SendStalled,
            CloseKind::RequestPastTable,
            CloseKind::InboxOverrun,
            CloseKind::ReplyBeforeAsked,
        ];
        let after = [
            CloseKind::PeerClosed,
            CloseKind::RecordRejected,
            CloseKind::SessionRefused,
            CloseKind::IoError,
            CloseKind::LocalClose,
            CloseKind::InvokeTimeout,
            CloseKind::FramingMismatch,
            CloseKind::SendStalled,
            CloseKind::RequestPastTable,
            CloseKind::InboxOverrun,
            CloseKind::ReplyBeforeAsked,
        ];
        assert_eq!(kinds_in(Phase::BeforeChannel), before);
        assert_eq!(kinds_in(Phase::Gap), gap);
        assert_eq!(kinds_in(Phase::AfterChannel), after);
    }

    fn kinds_in(phase: Phase) -> Vec<CloseKind> {
        CloseKind::ALL
            .iter()
            .copied()
            .filter(|kind| kind.applies_in(phase))
            .collect()
    }

    /// The session-refusal class is `SessionRefused` and the two refusals
    /// of that class with a kind of their own, a request past the command
    /// table and a reply before its request was sent: a kind added to the
    /// table is outside the class until someone puts it in. A framing
    /// mismatch is outside it: it is not a delivery an owner declined. Nor
    /// is an inbox overrun, which is this node's own count.
    ///
    /// Red edit: answer `false` for any of the three in
    /// `refuses_session`; the
    /// dialer then reads that close as an ordinary drop.
    #[test]
    fn the_session_refusal_class_is_three_kinds() {
        let class: Vec<CloseKind> = CloseKind::ALL
            .iter()
            .copied()
            .filter(|kind| kind.refuses_session())
            .collect();
        assert_eq!(
            class,
            [
                CloseKind::SessionRefused,
                CloseKind::RequestPastTable,
                CloseKind::ReplyBeforeAsked
            ]
        );
        for kind in class {
            assert!(kind.applies_in(Phase::Gap) && kind.applies_in(Phase::AfterChannel));
            assert!(!kind.applies_in(Phase::BeforeChannel));
        }
    }

    /// The table's discriminants are a record: a kind keeps its number,
    /// and a retired number is not given out again.
    ///
    /// Red edit: renumber a row, or give a new kind 20, 21, 22, 23 or 24.
    #[test]
    fn a_kind_keeps_its_number_and_a_retired_number_stays_retired() {
        let numbers = [
            (1, CloseKind::PrefixMismatch),
            (2, CloseKind::TransportHandshakeFailed),
            (3, CloseKind::TransportTimeout),
            (4, CloseKind::AdmissionRefused),
            (5, CloseKind::DialFailed),
            (6, CloseKind::ProxyRefused),
            (7, CloseKind::LevinHandshakeTimeout),
            (8, CloseKind::LevinHandshakeRejected),
            (9, CloseKind::PeerClosed),
            (10, CloseKind::RecordRejected),
            (11, CloseKind::SessionRefused),
            (12, CloseKind::IoError),
            (14, CloseKind::LocalClose),
            (15, CloseKind::InboundNotAccepted),
            (16, CloseKind::ProxyUnavailable),
            (17, CloseKind::AcceptRateExceeded),
            (18, CloseKind::NetworkMismatch),
            (19, CloseKind::InvokeTimeout),
            (25, CloseKind::FramingMismatch),
            (26, CloseKind::SendStalled),
            (27, CloseKind::RequestPastTable),
            (28, CloseKind::InboxOverrun),
            (29, CloseKind::ReplyBeforeAsked),
        ];
        assert_eq!(CloseKind::ALL.len(), numbers.len());
        for (code, kind) in numbers {
            assert_eq!(kind.code(), code, "{kind:?}");
        }
        for retired in [13, 20, 21, 22, 23, 24] {
            assert_eq!(CloseKind::from_code(retired), None, "{retired}");
        }
        for kind in CloseKind::ALL {
            assert_eq!(CloseKind::from_code(kind.code()), Some(*kind));
        }
    }

    #[test]
    fn proxy_refused_carries_the_reply_code_and_other_causes_do_not() {
        let proxy = CloseCause::proxy_refused(0x501);
        assert_eq!(proxy.kind(), CloseKind::ProxyRefused);
        assert_eq!(proxy.reply_code(), 0x501);
        for kind in CloseKind::ALL {
            if *kind == CloseKind::ProxyRefused {
                continue;
            }
            assert_eq!(CloseCause::new(*kind).reply_code(), 0);
        }
    }

    #[test]
    fn local_close_applies_in_every_phase() {
        assert!(CloseKind::LocalClose.applies_in(Phase::BeforeChannel));
        assert!(CloseKind::LocalClose.applies_in(Phase::Gap));
        assert!(CloseKind::LocalClose.applies_in(Phase::AfterChannel));
        assert!(!CloseKind::DialFailed.applies_in(Phase::AfterChannel));
        assert!(!CloseKind::DialFailed.applies_in(Phase::Gap));
        assert!(!CloseKind::PeerClosed.applies_in(Phase::BeforeChannel));
        assert!(CloseKind::PeerClosed.applies_in(Phase::Gap));
        assert!(CloseKind::PeerClosed.applies_in(Phase::AfterChannel));
        assert!(CloseKind::LevinHandshakeTimeout.applies_in(Phase::Gap));
        assert!(!CloseKind::LevinHandshakeTimeout.applies_in(Phase::AfterChannel));
    }

    #[test]
    #[should_panic(expected = "ProxyRefused carries the overlay reply code")]
    fn a_proxy_refusal_without_a_reply_code_is_not_a_cause() {
        let _cause = CloseCause::new(CloseKind::ProxyRefused);
    }
}
