// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Persona lifecycle messages (mint, begin and end serving, identity).

use kameo::message::{Context, Message};

use shekyl_archival_retention::PassTranscript;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_p_host::OnionIdentity;

#[cfg(test)]
use shekyl_crypto_pq::archival_p::PersonaDestination;
#[cfg(test)]
use shekyl_types::ChainCount;

use super::actor::StakeEngine;
use super::types::*;

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// Subscribe to the serving slot (`SINGLE_STAKE_ENTRY.md` SV-Q4): the
/// receiver sees each change of the slot this wallet serves, so the serving
/// host's owner brings a persona's onion up when it begins serving, at its
/// due. The receiver holds no persona key and does not keep the actor alive;
/// it closes when the actor stops.
pub(crate) struct SubscribeServing;

impl Message<SubscribeServing> for StakeEngine {
    type Reply = Result<tokio::sync::watch::Receiver<Option<PSlot>>, StakeEngineError>;

    async fn handle(
        &mut self,
        _msg: SubscribeServing,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.serving.subscribe())
    }
}

/// Mint the persona's **onion serving credential** — the SH-2b handoff.
///
/// Returns an [`OnionIdentity`], built from the persona's onion keypair, and
/// that is the custody ruling rather than a convenience. §7.2(iii): the
/// wallet's HKDF siblings all descend from `master_seed`, so a serving role
/// holding a seed is one edit away from holding `bond_spend`'s authority. The
/// seed never exists outside `shekyl-crypto-pq`: the actor's [`ArchivalPKeys`](shekyl_crypto_pq::archival_p::ArchivalPKeys)
/// holds the keypair, and what crosses the actor boundary is a value
/// authorizing exactly one thing: publishing this onion.
///
/// The keypair stays in the bundle for the persona's life, on the heap and
/// wiped when the bundle drops, and under the `on_stop` wipe. Each request
/// takes `shekyl_onion_key::OnionKeypair::duplicate`, a second owner of the
/// same key. The bytes Tor receives are a separate copy:
/// `OnionIdentity::mint_onion_key` reads `expanded_secret` into one
/// `ED25519-V3` blob. [`OnionIdentity`] is deliberately not `Clone`: holding
/// the expanded bytes *is* the persona on the network, so every copy is named
/// where it is made.
///
/// A read-only projection like [`ActivePersona`]. An unheld slot is
/// [`StakeEngineError::LookaheadExhausted`], as at every other slot boundary.
pub(crate) struct PersonaOnionIdentityOf {
    pub p_slot: PSlot,
}

impl Message<PersonaOnionIdentityOf> for StakeEngine {
    type Reply = Result<OnionIdentity, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PersonaOnionIdentityOf,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let held = self
            .held
            .get(&msg.p_slot)
            .ok_or(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            })?;
        Ok(OnionIdentity::from_keypair(
            held.keys().onion_keypair().duplicate(),
        ))
    }
}

/// Sign one pass transcript with the held persona's **receipt key** —
/// Ed25519 + FN-DSA-1024, hybrid scheme 3, under `SCHEME_DOMAIN_RECEIPT`
/// (`FN_DSA_HYBRID.md` §6, increment 4).
///
/// Its one production sender is `serving::receipt_key::ResidentReceiptKey`,
/// the serving task's signer, and the shape is the SH-2 resident-key
/// handoff's (`SF-D13`, "injection, not custody";
/// `SH2_RESIDENT_KEY_AUDIT.md` §3 Q1): **the secret does not cross the
/// actor boundary**. The 113-byte transcript goes in, the signature comes
/// out. The domain is fixed by [`shekyl_p_host::sign_receipt_transcript`],
/// which [`HeldPersona::sign_receipt_transcript`] calls, so this handler
/// cannot sign anything else with the key even if asked.
///
/// The first message for a persona decodes its receipt key and every later
/// one signs from the held key ([`HeldReceiptKey`], `FND-4`). The first
/// therefore needs the stack a decode needs, on the actor's task; the
/// figures are on `the_first_receipt_pays_the_decode_and_later_ones_do_not`.
/// A key that does not decode is [`StakeEngineError::ReceiptKeyUndecodable`]
/// at that first message and at each one after it; the later ones are
/// refused from the remembered state and decode nothing. A decoded key whose
/// signature fails is [`StakeEngineError::ReceiptSign`], a different variant
/// (`HeldPersona::sign_receipt_transcript`).
///
/// An unheld slot is [`StakeEngineError::LookaheadExhausted`], as at every
/// other slot boundary. There is no gate on the [`HeldPersona::Bonded`]
/// tag: that tag is a reconcilable persistence hint, not a statement of
/// chain truth, and the host already cannot start without a connected bond
/// record — a second gate on a hint would add false refusals and no
/// security.
pub(crate) struct SignReceiptTranscript {
    pub p_slot: PSlot,
    pub transcript: PassTranscript,
}

impl Message<SignReceiptTranscript> for StakeEngine {
    type Reply = Result<FnDsaHybridSignature, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: SignReceiptTranscript,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let held = self
            .held
            .get_mut(&msg.p_slot)
            .ok_or(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            })?;
        // Undecodable and a failed signature come back as two variants;
        // the capability's pre-flight latches on the first only.
        held.sign_receipt_transcript(&msg.transcript)
    }
}

/// Test-only: whether the persona at `p_slot` holds a decoded receipt key
/// (`None` for an unheld slot). The lazy state is otherwise invisible from
/// outside the actor, by design.
#[cfg(test)]
pub(crate) struct ReceiptKeyIsBuilt {
    pub p_slot: PSlot,
}

#[cfg(test)]
impl Message<ReceiptKeyIsBuilt> for StakeEngine {
    type Reply = Option<bool>;

    async fn handle(
        &mut self,
        msg: ReceiptKeyIsBuilt,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.held
            .get(&msg.p_slot)
            .map(|held| held.receipt_key().built().is_some())
    }
}

/// Which persona this wallet serves (`SINGLE_STAKE_ENTRY.md` SV-Q4). The
/// stake engine keeps no answer of its own: it reads the hosted stake
/// lifecycle's owner in this turn (`STAKE_LIFECYCLE.md` §5.5), the one copy
/// of it (Rick, 2027-01-01). With no owner hosted the answer is
/// [`ServingNow::NotKnown`], never "none". A slot the owner names and this
/// engine does not hold is [`StakeEngineError::LookaheadExhausted`].
/// Inspection only — never the secret bundle.
pub(crate) struct ActivePersona;

impl Message<ActivePersona> for StakeEngine {
    type Reply = Result<ServingNow, StakeEngineError>;

    async fn handle(
        &mut self,
        _msg: ActivePersona,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(owner) = self.owner.as_ref() else {
            return Ok(ServingNow::NotKnown);
        };
        match owner.host.serving() {
            None => Ok(ServingNow::NoPersona),
            Some(slot) if self.held.contains_key(&slot) => {
                Ok(ServingNow::Persona(self.identity_of(slot)))
            }
            Some(slot) => Err(StakeEngineError::LookaheadExhausted { requested: slot }),
        }
    }
}

/// Test-only: the payment destination of the persona at `p_slot`. In
/// production the funding's handler reads it
/// ([`StakeEngine::payment_destination_of`]).
#[cfg(test)]
pub(crate) struct PersonaPaymentDestination {
    pub p_slot: PSlot,
}

#[cfg(test)]
impl Message<PersonaPaymentDestination> for StakeEngine {
    type Reply = Result<PersonaDestination, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PersonaPaymentDestination,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.held_keys(msg.p_slot)?;
        Ok(self.payment_destination_of(msg.p_slot))
    }
}

/// Test-only: tag the persona at `p_slot` bonded, as the funding's handler
/// does on its record's save, for a test that saved the record outside the
/// stake engine.
#[cfg(test)]
pub(crate) struct NoteBondRecorded {
    pub p_slot: PSlot,
}

#[cfg(test)]
impl Message<NoteBondRecorded> for StakeEngine {
    type Reply = Result<(), StakeEngineError>;

    async fn handle(
        &mut self,
        msg: NoteBondRecorded,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.tag_bonded(msg.p_slot)
    }
}

/// Test-only: the plan's draws ([`StakeEngine::draw_plan`]) for the persona
/// at `p_slot`, for a test that reads the draws without an open stake. In
/// production the stake lifecycle's owner takes them when the funding is
/// built ([`super::owner_carry`]).
#[cfg(test)]
pub(crate) struct PlanBondPost {
    pub p_slot: PSlot,
    pub admissible_from: Option<ChainCount>,
}

#[cfg(test)]
impl Message<PlanBondPost> for StakeEngine {
    type Reply = Result<super::actor::PlannedDelay, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PlanBondPost,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.draw_plan(msg.p_slot, msg.admissible_from)
    }
}
