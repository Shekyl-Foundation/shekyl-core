// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The two entry types, and the only door between them.
//!
//! `P2P_3_SLICE_1_PEERLIST_BRIEF.md` §2.1: gray holds hypotheses, white holds
//! observations, they are **different types**, and the observed type has no
//! public constructor except from a completed dial result. §5a states the test
//! a dial result has to pass, in two parts, and this module is that test
//! expressed as types rather than as a rule someone has to remember.

use crate::address::PeerAddress;

/// A hypothesis: an address this node has **not** observed.
///
/// Gossiped by a peer, named by an operator, or read back from the store.
/// All three are the same kind of thing — a claim — and the type says so by
/// having only the one shape.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hypothesis {
    addr: PeerAddress,
    /// What the SOURCE claims. Never this node's observation, which is why the
    /// name is not `last_seen`: the C++ field of that name carries both
    /// meanings depending on which pool it sits in, and that conflation is
    /// what the split exists to end.
    claimed_last_seen: i64,
}

impl Hypothesis {
    /// A claim about an address.
    ///
    /// Public and unrestricted **by design**: anyone may claim anything, and
    /// a claim costs nothing to make. That asymmetry against [`Observed`] is
    /// the contract.
    #[must_use]
    pub fn new(addr: PeerAddress, claimed_last_seen: i64) -> Self {
        Self {
            addr,
            claimed_last_seen,
        }
    }

    /// An operator-named candidate.
    ///
    /// `claimed_last_seen` is **zero, not synthetic**. The C++ says why at
    /// `net_peerlist.h` `append_operator_candidate`: *"recording an
    /// observation it never made is the exact category error this change
    /// exists to remove."* An operator naming a peer is a slot policy, not a
    /// trust claim — see [`crate::Peerlist::add_operator_candidate`].
    #[must_use]
    pub fn from_operator(addr: PeerAddress) -> Self {
        Self::new(addr, 0)
    }

    /// The address claimed.
    #[must_use]
    pub fn addr(&self) -> &PeerAddress {
        &self.addr
    }

    /// What the source claims, which this node has not checked.
    #[must_use]
    pub fn claimed_last_seen(&self) -> i64 {
        self.claimed_last_seen
    }
}

/// An observation: an address **this node dialed and reached**.
///
/// There is exactly one way to get one, [`Observed::from_dial`], and its only
/// argument is a [`Reached`] — which this crate alone constructs, and only
/// from a dial that passes both halves of §5a's test.
///
/// Deliberately absent, and each absence is load-bearing:
///
/// - **no `new`**, so a lane cannot assert a fact;
/// - **no deserialization of any kind.** A persisted entry has no dial behind
///   it, so the store round-trips [`Hypothesis`] only and this type needs no
///   escape hatch for the loader. See [`crate::store`];
/// - **no `bool verified` anywhere**, which is the brief's own falsifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Observed {
    addr: PeerAddress,
    /// When THIS node reached it. An observation, not a report.
    observed_at: i64,
}

impl Observed {
    /// The sole constructor.
    ///
    /// Takes the evidence by value: a [`Reached`] is consumed here, so one
    /// completed dial promotes one address once.
    #[must_use]
    pub fn from_dial(reached: Reached) -> Self {
        Self {
            addr: reached.addr,
            observed_at: reached.at,
        }
    }

    /// The address observed.
    #[must_use]
    pub fn addr(&self) -> &PeerAddress {
        &self.addr
    }

    /// When this node reached it.
    #[must_use]
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// Demote to a claim.
    ///
    /// Total and always available, because the unsafe direction is the other
    /// one. This is what a shutdown does: the store cannot carry a trust
    /// assertion, so every fact leaves as the hypothesis it will be on reload.
    #[must_use]
    pub fn demote(self) -> Hypothesis {
        Hypothesis {
            addr: self.addr,
            claimed_last_seen: self.observed_at,
        }
    }
}

/// Why this node opened an outbound connection.
///
/// §5a's part **(b)**, entitlement. Fixed when the dial is *initiated*, not
/// decided afterwards from what came back — the C++ takes `just_take_peerlist`
/// as a parameter for the same reason (`net_node.inl:1521`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialPurpose {
    /// A dial made to peer. Promotes on success.
    Peering,
    /// A dial made only to harvest a peerlist, then close.
    ///
    /// The seed path. It reaches the address and completes a handshake — it
    /// satisfies §5a's **(a)** in full — and it still confers nothing, because
    /// the C++ refuses it at `net_node.inl:1273` and again at `:1588`. This
    /// variant is how the type expresses *"this dial happened and confers
    /// nothing"*; without it a dial-result type grants the seed path rights
    /// the daemon deliberately denies it, while looking principled.
    HarvestPeerlist,
}

/// Evidence that this node reached an address on a dial that entitles it.
///
/// Fields are private and no constructor is public: [`complete_dial`] is the
/// only way one comes into existence. It exists as a distinct type, rather
/// than as arguments to [`Observed::from_dial`], so that "I have proof" is
/// something a caller must *hold* rather than something it can *assert*.
#[derive(Debug)]
pub struct Reached {
    addr: PeerAddress,
    at: i64,
}

impl Reached {
    /// The address this node dialed — not one learned during the exchange.
    #[must_use]
    pub fn addr(&self) -> &PeerAddress {
        &self.addr
    }
}

/// What a completed outbound dial yields.
#[derive(Debug)]
pub enum DialOutcome {
    /// Reached, on a dial that entitles promotion.
    Promotes(Reached),
    /// Reached, on a dial that does not entitle promotion.
    ///
    /// Carries nothing. A caller cannot turn it into a [`Reached`], which is
    /// the whole point: the seed path's success is representable and inert.
    ReachedWithoutEntitlement,
    /// Did not reach.
    Unreachable,
}

/// Record the outcome of an outbound dial. **The crate's only source of
/// promotion evidence.**
///
/// `addr` is the address that was *dialed*. §5a's part **(a)** has two halves
/// and this signature carries both: the function is named for the outbound
/// act, so there is no way to record an inbound connection through it; and it
/// takes the dialed address, so an address learned *during* the exchange
/// cannot be substituted for the one reached. That second half is the
/// difference between gossiping an address and adopting one, and it is the
/// same rule that says a peer's echo of our own endpoint is not evidence.
#[must_use]
pub fn complete_dial(
    addr: PeerAddress,
    purpose: DialPurpose,
    reached_at: i64,
    reached: bool,
) -> DialOutcome {
    if !reached {
        return DialOutcome::Unreachable;
    }
    match purpose {
        DialPurpose::Peering => DialOutcome::Promotes(Reached {
            addr,
            at: reached_at,
        }),
        DialPurpose::HarvestPeerlist => DialOutcome::ReachedWithoutEntitlement,
    }
}
