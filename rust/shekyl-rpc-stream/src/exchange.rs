// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where one side of a record stream stands with the peer.
//!
//! A progress record may be sealed only while the peer has asked and this
//! side has not sealed since (`RPC_CHANNEL.md` `RT-O38`). The limit on
//! silence runs only while an answer is owed: a record of this side's has
//! left, and the peer's reply has not. Those used to be three booleans
//! (`asked`, `owed`, `out_asks`). Two of the combinations cannot happen,
//! and one overlap is the whole rule: the peer's next data can be admitted
//! while a record of ours is still leaving, and a later record of one send
//! keeps the wait running until that record leaves.

/// Where this side stands with the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exchange {
    /// Nothing asked, and no record of ours is unanswered.
    Quiet,
    /// The peer's data has arrived since our last seal.
    ///
    /// `owed` is set when a record of ours had already left. Their data is
    /// then a new question, not the reply that ended the wait: it can be
    /// admitted while our record is still leaving, which ends the wait, and
    /// the record's leaving marks us owed again with their question in hand.
    Asked { owed: bool },
    /// A record of ours is in `out`. When it leaves, an answer is owed.
    ///
    /// `owed` is already set when an earlier record of this send has left,
    /// so the wait keeps running until this record leaves and starts it again.
    Sending { owed: bool },
    /// [`Exchange::Sending`], and the peer's data has been admitted over
    /// that record. The admit ended the wait. The record's leaving marks
    /// us asked and owed together.
    SendingAsked,
    /// Our record has left. Their reply has not.
    Owed,
}

impl Exchange {
    /// An answer is owed: a record of ours has left and their reply has not.
    ///
    /// A record still leaving counts once an earlier record of the same
    /// send has left. The one still in `out` has not, and data admitted
    /// over it has ended the wait until that record leaves.
    pub(crate) fn owes_an_answer(self) -> bool {
        match self {
            Self::Quiet | Self::SendingAsked => false,
            Self::Asked { owed } | Self::Sending { owed } => owed,
            Self::Owed => true,
        }
    }

    /// The peer has sent data since our last seal.
    ///
    /// A progress record may be sealed only here, and only once nothing
    /// of ours is still leaving: [`Exchange::SendingAsked`] has their
    /// question, and it also has our record in `out`.
    pub(crate) fn peer_has_asked(self) -> bool {
        matches!(self, Self::Asked { .. } | Self::SendingAsked)
    }

    /// A record of ours is in `out` and will mark an answer owed when it leaves.
    pub(crate) fn is_sending(self) -> bool {
        matches!(self, Self::Sending { .. } | Self::SendingAsked)
    }

    /// Their data was admitted. A record still leaving stays in flight.
    pub(crate) fn admit(self) -> Self {
        match self {
            Self::Sending { .. } | Self::SendingAsked => Self::SendingAsked,
            Self::Quiet | Self::Asked { .. } | Self::Owed => Self::Asked { owed: false },
        }
    }

    /// We sealed a record. The wait, if one is already running, keeps
    /// running until the record leaves. Their question is no longer the
    /// open one: a progress record after this seal would arrive inside
    /// the answer.
    pub(crate) fn seal(self) -> Self {
        debug_assert!(
            !self.is_sending(),
            "a record is already leaving; the next seal waits for it"
        );
        Self::Sending {
            owed: self.owes_an_answer(),
        }
    }

    /// The sealed record left the stream for the transport.
    pub(crate) fn record_left(self) -> Self {
        match self {
            Self::Sending { .. } => Self::Owed,
            Self::SendingAsked => Self::Asked { owed: true },
            Self::Quiet | Self::Asked { .. } | Self::Owed => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A question is asked until this side seals, and the answer is owed
    /// only once that record has left. Red edit: mark the wait in
    /// [`Exchange::seal`], and a record still leaving is already owed.
    #[test]
    fn a_question_is_asked_until_this_side_seals_and_leaves() {
        let asked = Exchange::Quiet.admit();
        assert!(asked.peer_has_asked());
        assert!(!asked.owes_an_answer());

        let sending = asked.seal();
        assert!(!sending.peer_has_asked());
        assert!(!sending.owes_an_answer());
        assert!(sending.is_sending());

        let owed = sending.record_left();
        assert!(!owed.peer_has_asked());
        assert!(owed.owes_an_answer());
        assert!(!owed.is_sending());
    }

    /// A later record of one send keeps the wait running while it leaves,
    /// and starts it again when it has left.
    #[test]
    fn a_later_record_keeps_the_wait_until_it_leaves() {
        let sending = Exchange::Owed.seal();
        assert!(sending.owes_an_answer());
        assert!(!sending.peer_has_asked());
        let owed = sending.record_left();
        assert!(owed.owes_an_answer());
        assert!(!owed.peer_has_asked());
    }

    /// Their next data can arrive while our record is still leaving. The
    /// wait ends at that data, and the record's leaving marks us asked and
    /// owed together: their question is in hand, and our record has left.
    #[test]
    fn data_admitted_over_a_leaving_record_is_asked_and_owed_once_it_leaves() {
        let sending = Exchange::Quiet.admit().seal();
        let over = sending.admit();
        assert!(over.peer_has_asked());
        assert!(!over.owes_an_answer());
        assert!(over.is_sending());

        let after = over.record_left();
        assert!(after.peer_has_asked());
        assert!(after.owes_an_answer());
        assert!(!after.is_sending());
    }

    /// Their reply ends the wait. What follows is a new question.
    #[test]
    fn their_reply_ends_the_wait() {
        let owed = Exchange::Quiet.admit().seal().record_left();
        assert!(owed.owes_an_answer());
        let asked = owed.admit();
        assert!(asked.peer_has_asked());
        assert!(!asked.owes_an_answer());
    }
}
