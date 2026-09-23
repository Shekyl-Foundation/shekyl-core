// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The two pools and the operations over them.
//!
//! Behaviour mirrors `src/p2p/net_peerlist.h` deliberately. The C++ is right
//! about this surface — `P2P_3_SLICE_1_PEERLIST_BRIEF.md` §0 — so a divergence
//! here is a regression until argued otherwise, and the differential harness
//! of increment 2 is what argues it.

use std::collections::BTreeMap;

use crate::address::PeerAddress;
use crate::entry::{Hypothesis, Observed, Reached};

/// Pool ceilings.
///
/// The C++ values are `P2P_LOCAL_WHITE_PEERLIST_LIMIT` 1000 and
/// `P2P_LOCAL_GRAY_PEERLIST_LIMIT` 5000 (`src/cryptonote_config.h`). They are
/// carried as a value rather than a constant so a test can drive a trim
/// without building five thousand entries — a cap whose only test is the
/// default is a cap nobody has watched work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum white entries.
    pub white: usize,
    /// Maximum gray entries.
    pub gray: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            white: 1_000,
            gray: 5_000,
        }
    }
}

/// Gray and white, and the rules between them.
#[derive(Debug, Default)]
pub struct Peerlist {
    gray: BTreeMap<PeerAddress, Hypothesis>,
    white: BTreeMap<PeerAddress, Observed>,
    limits: Limits,
    allow_loopback: bool,
}

impl Peerlist {
    /// An empty peerlist at the shipped ceilings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gray: BTreeMap::new(),
            white: BTreeMap::new(),
            limits: Limits::default(),
            allow_loopback: false,
        }
    }

    /// An empty peerlist at explicit ceilings.
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::new()
        }
    }

    /// Permit loopback addresses, which are refused by default.
    ///
    /// The C++ `is_host_allowed` never allows loopback. Slice 1 carries only
    /// that half; the rest of the admission predicate is slice 2's and is
    /// deliberately not anticipated here.
    #[must_use]
    pub fn allowing_loopback(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    /// How many observations are held.
    #[must_use]
    pub fn white_len(&self) -> usize {
        self.white.len()
    }

    /// How many hypotheses are held.
    #[must_use]
    pub fn gray_len(&self) -> usize {
        self.gray.len()
    }

    /// Whether this node knows no peer at all, in either pool.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.white.is_empty() && self.gray.is_empty()
    }

    /// The observations, in address order.
    pub fn white(&self) -> impl Iterator<Item = &Observed> {
        self.white.values()
    }

    /// The hypotheses, in address order.
    pub fn gray(&self) -> impl Iterator<Item = &Hypothesis> {
        self.gray.values()
    }

    fn allowed(&self, addr: &PeerAddress) -> bool {
        if self.allow_loopback {
            return true;
        }
        match addr {
            PeerAddress::V4 { ip, .. } => !ip.is_loopback(),
            PeerAddress::V6 { ip, .. } => !ip.is_loopback(),
            PeerAddress::Tor { .. } | PeerAddress::I2p { .. } => true,
        }
    }

    /// Record a hypothesis — gossip, or a peerlist a peer handed us.
    ///
    /// Returns whether the pool changed. Mirrors `append_with_peer_gray`:
    /// an address already in white is ignored (a fact outranks a claim about
    /// it), and an address already in gray **keeps its existing
    /// `claimed_last_seen`** rather than taking the incoming one, because an
    /// incoming peerlist is untrusted.
    pub fn observe_claim(&mut self, claim: Hypothesis) -> bool {
        if !self.allowed(claim.addr()) {
            return false;
        }
        if self.white.contains_key(claim.addr()) {
            return false;
        }
        if self.gray.contains_key(claim.addr()) {
            // Present already; the claim adds nothing this node can check.
            return false;
        }
        self.evict_same_host_from_gray(claim.addr());
        self.gray.insert(claim.addr().clone(), claim);
        self.trim_gray();
        true
    }

    /// Record an operator-named candidate.
    ///
    /// A **slot policy, not a trust claim**, and the distinction is the reason
    /// this is not `observe_claim`. The C++ explains it at
    /// `net_peerlist.h` `append_operator_candidate`: an operator-supplied
    /// entry has never been dialed, so its timestamp is 0, so it sorts first
    /// and an ordinary insert would evict it immediately on a full gray list —
    /// which is exactly the well-connected node where `--add-peer` would
    /// silently do nothing. So room is made **first**, and the entry is still
    /// gray, still undialed, and still has to earn white by a dial.
    pub fn add_operator_candidate(&mut self, addr: PeerAddress) -> bool {
        if !self.allowed(&addr) {
            return false;
        }
        if self.white.contains_key(&addr) || self.gray.contains_key(&addr) {
            return true;
        }
        self.evict_same_host_from_gray(&addr);
        // MAKE ROOM FIRST, so the entry being added cannot be the one evicted.
        while self.gray.len() >= self.limits.gray {
            match self.oldest_gray() {
                Some(victim) => {
                    self.gray.remove(&victim);
                }
                None => break,
            }
        }
        self.gray
            .insert(addr.clone(), Hypothesis::from_operator(addr));
        true
    }

    /// Promote on the strength of a completed dial. **The only way into
    /// white.**
    ///
    /// Takes [`Reached`] by value — the evidence is consumed, so one dial
    /// promotes once. Mirrors `append_with_peer_white`: the address leaves
    /// gray, a same-host white entry is displaced, and white is trimmed.
    ///
    /// The C++ carries a `trust_last_seen` parameter here to avoid writing an
    /// untrusted timestamp into white. **This has no counterpart and needs
    /// none:** every write to white originates in a [`Reached`], so every
    /// timestamp in this pool is already this node's own observation. The
    /// parameter existed to guard a conflation the split removes.
    pub fn promote(&mut self, reached: Reached) -> bool {
        if !self.allowed(reached.addr()) {
            return false;
        }
        let observed = Observed::from_dial(reached);
        let addr = observed.addr().clone();
        self.gray.remove(&addr);
        if !self.white.contains_key(&addr) {
            self.evict_same_host_from_white(&addr);
        }
        self.white.insert(addr, observed);
        self.trim_white();
        true
    }

    /// Drop an address from white.
    pub fn forget_observed(&mut self, addr: &PeerAddress) -> bool {
        self.white.remove(addr).is_some()
    }

    /// Drop an address from gray.
    pub fn forget_claim(&mut self, addr: &PeerAddress) -> bool {
        self.gray.remove(addr).is_some()
    }

    fn evict_same_host_from_gray(&mut self, addr: &PeerAddress) {
        let victims: Vec<PeerAddress> = self
            .gray
            .keys()
            .filter(|k| k.is_same_host(addr))
            .cloned()
            .collect();
        for v in victims {
            self.gray.remove(&v);
        }
    }

    fn evict_same_host_from_white(&mut self, addr: &PeerAddress) {
        let victims: Vec<PeerAddress> = self
            .white
            .keys()
            .filter(|k| k.is_same_host(addr))
            .cloned()
            .collect();
        for v in victims {
            self.white.remove(&v);
        }
    }

    /// The least-recently-seen gray address.
    ///
    /// The C++ keeps a second `by_time` index for this; a scan is behaviourally
    /// identical at these ceilings and spares the crate an index whose
    /// invariants would have to be maintained and tested separately. Ties
    /// break on address order so the choice is deterministic — a differential
    /// harness cannot compare a trim that picks arbitrarily among equals.
    fn oldest_gray(&self) -> Option<PeerAddress> {
        self.gray
            .values()
            .min_by(|a, b| {
                a.claimed_last_seen()
                    .cmp(&b.claimed_last_seen())
                    .then_with(|| a.addr().cmp(b.addr()))
            })
            .map(|e| e.addr().clone())
    }

    fn oldest_white(&self) -> Option<PeerAddress> {
        self.white
            .values()
            .min_by(|a, b| {
                a.observed_at()
                    .cmp(&b.observed_at())
                    .then_with(|| a.addr().cmp(b.addr()))
            })
            .map(|e| e.addr().clone())
    }

    fn trim_gray(&mut self) {
        while self.gray.len() > self.limits.gray {
            match self.oldest_gray() {
                Some(v) => {
                    self.gray.remove(&v);
                }
                None => break,
            }
        }
    }

    fn trim_white(&mut self) {
        while self.white.len() > self.limits.white {
            match self.oldest_white() {
                Some(v) => {
                    self.white.remove(&v);
                }
                None => break,
            }
        }
    }

    /// Everything this node holds, as the hypotheses a restart leaves behind.
    ///
    /// **Both pools, demoted.** This is the save path, and it is where the
    /// contract does its quietest work: a file cannot carry a trust assertion,
    /// because the only type this yields is [`Hypothesis`]. The C++ reached the
    /// same place by deleting a struct member after finding that relying on
    /// the caller was *"a convention, not an invariant"*
    /// (`net_peerlist.cpp:306`). Here there is nothing to delete — the fact
    /// type simply has no way out through a file.
    #[must_use]
    pub fn to_persistable(&self) -> Vec<Hypothesis> {
        let mut out: Vec<Hypothesis> = self.gray.values().cloned().collect();
        out.extend(self.white.values().cloned().map(Observed::demote));
        out.sort();
        out
    }

    /// Load hypotheses from a store.
    ///
    /// Everything arrives gray. There is no argument that could make it
    /// arrive white, which is the point.
    pub fn load_claims<I: IntoIterator<Item = Hypothesis>>(&mut self, claims: I) {
        for c in claims {
            self.observe_claim(c);
        }
    }
}
