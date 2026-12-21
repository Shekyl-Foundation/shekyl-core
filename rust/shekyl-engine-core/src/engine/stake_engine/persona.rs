// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Persona lifecycle messages (mint, begin and end serving, identity,
//! PlanBondPost).

use kameo::message::{Context, Message};

use shekyl_archival_retention::PassTranscript;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridSignature;
use shekyl_p_host::OnionIdentity;

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::AdmissionWait;
use shekyl_types::ChainCount;

use super::actor::StakeEngine;
use super::types::*;

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// Mint a [`PersonaHandle`] for slot `p_slot` — the single slot→handle boundary
/// (typed contract #2). Succeeds iff the slot is in the held derive-forward set;
/// an unheld slot is [`StakeEngineError::LookaheadExhausted`] (reopen to extend
/// the lookahead). The minted handle carries the current wipe generation, so it
/// is valid only until the next wipe (operation-scoped).
pub(crate) struct MintPersonaHandle {
    pub p_slot: PSlot,
}

impl Message<MintPersonaHandle> for StakeEngine {
    type Reply = Result<PersonaHandle, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: MintPersonaHandle,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.held.contains_key(&msg.p_slot) {
            Ok(PersonaHandle {
                p_slot: msg.p_slot,
                generation: self.generation,
            })
        } else {
            Err(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            })
        }
    }
}

/// The ledger persisted a bond record for `p_slot`. An ephemeral hold becomes
/// bonded so the persona scan finds the funding this session
/// (`SINGLE_STAKE_ENTRY.md` SV-Q6). Idempotent for a slot already bonded.
/// An unheld slot is [`StakeEngineError::LookaheadExhausted`].
pub(crate) struct NotePersistedBond {
    /// The slot whose bond record was just saved.
    pub p_slot: PSlot,
}

impl Message<NotePersistedBond> for StakeEngine {
    type Reply = Result<(), StakeEngineError>;

    async fn handle(
        &mut self,
        msg: NotePersistedBond,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(held) = self.held.remove(&msg.p_slot) else {
            return Err(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            });
        };
        self.held.insert(msg.p_slot, held.note_persisted_bond());
        Ok(())
    }
}

/// Make the persona at `p_slot` the one this wallet serves, returning its
/// public identity (`SINGLE_STAKE_ENTRY.md` SV-Q4). Sent when its stake
/// comes due: a persona's onion comes up at its due, not at its funding.
///
/// At most one persona serves, so this refuses with
/// [`StakeEngineError::AnotherPersonaServing`] while a different slot is
/// serving; that one stops first ([`EndServing`]). A slot this session ended
/// is [`StakeEngineError::PersonaEnded`]: the check and the change are one
/// turn of the actor, so an attempt that read its plan before the ending
/// cannot begin it. Idempotent for the slot already serving. An unheld slot
/// is [`StakeEngineError::LookaheadExhausted`].
///
/// Nothing is wiped and the generation does not advance: changing which
/// persona serves removes no key, so every handle stays valid.
pub(crate) struct BeginServing {
    /// The slot whose stake came due.
    pub p_slot: PSlot,
}

impl Message<BeginServing> for StakeEngine {
    type Reply = Result<PersonaIdentity, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: BeginServing,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !self.held.contains_key(&msg.p_slot) {
            return Err(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            });
        }
        if self.ended.contains(&msg.p_slot) {
            return Err(StakeEngineError::PersonaEnded { p_slot: msg.p_slot });
        }
        match self.active {
            Some(serving) if serving != msg.p_slot => {
                Err(StakeEngineError::AnotherPersonaServing { serving })
            }
            _ => {
                self.set_active(Some(msg.p_slot));
                Ok(self.identity_of(msg.p_slot))
            }
        }
    }
}

/// Draw the gap after another persona's stop for the plan at `p_slot`
/// (`SINGLE_STAKE_ENTRY.md` SV-Q7): the plan came due while that persona
/// served, and the gap `U[0, W]` counts from the first tick that sees it
/// stopped. The check and the draw are one turn of the actor: while another
/// slot still serves this refuses with
/// [`StakeEngineError::AnotherPersonaServing`] and draws nothing. An unheld
/// slot is [`StakeEngineError::LookaheadExhausted`], and a slot this session
/// ended is [`StakeEngineError::PersonaEnded`]. Nothing begins serving:
/// [`BeginServing`] runs at the gap's end.
pub(crate) struct DrawStopGap {
    /// The slot whose plan awaited the stop.
    pub p_slot: PSlot,
}

impl Message<DrawStopGap> for StakeEngine {
    type Reply = Result<BlockCount, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: DrawStopGap,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !self.held.contains_key(&msg.p_slot) {
            return Err(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            });
        }
        if self.ended.contains(&msg.p_slot) {
            return Err(StakeEngineError::PersonaEnded { p_slot: msg.p_slot });
        }
        match self.active {
            Some(serving) if serving != msg.p_slot => {
                Err(StakeEngineError::AnotherPersonaServing { serving })
            }
            _ => super::actor::draw_gap_from_os().map(BlockCount::from_raw),
        }
    }
}

/// End the persona at `p_slot` for good: it stops being the one this wallet
/// serves, if it is, and never begins again this session. Its planned stake
/// ended without a bond (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 as ruled
/// 2026-11-26), was withdrawn, or the persona was stopped (SV-Q5); in each
/// case staking again is a new persona. The persona stays held (its drain
/// and exit are signed with its keys); the serving host for it is shut down
/// by the cadence driver's serving-liveness leg, which sees the serving slot
/// gone. Idempotent.
pub(crate) struct EndServing {
    /// The slot whose plan ended.
    pub p_slot: PSlot,
}

impl Message<EndServing> for StakeEngine {
    type Reply = Result<(), StakeEngineError>;

    async fn handle(
        &mut self,
        msg: EndServing,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.ended.insert(msg.p_slot);
        if self.active == Some(msg.p_slot) {
            self.set_active(None);
        }
        Ok(())
    }
}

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

/// Report the public identity of the **held** persona at `p_slot` — a pure
/// projection, like [`ActivePersona`]: the serving slot is unchanged. The
/// claim request path (CB-3) uses this to derive the claimant's canonical id
/// from actor-held state; a claim is a read-and-sign operation and changes
/// nothing about which persona serves. An unheld slot is
/// [`StakeEngineError::LookaheadExhausted`], exactly as at the mint boundary.
pub(crate) struct PersonaIdentityOf {
    pub p_slot: PSlot,
}

impl Message<PersonaIdentityOf> for StakeEngine {
    type Reply = Result<PersonaIdentity, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PersonaIdentityOf,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if self.held.contains_key(&msg.p_slot) {
            Ok(self.identity_of(msg.p_slot))
        } else {
            Err(StakeEngineError::LookaheadExhausted {
                requested: msg.p_slot,
            })
        }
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
/// A read-only projection like [`PersonaIdentityOf`]. An unheld slot is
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

/// Report the public identity of the persona this wallet serves, or `None`
/// when none serves. Inspection only — never the secret bundle.
pub(crate) struct ActivePersona;

impl Message<ActivePersona> for StakeEngine {
    type Reply = Result<Option<PersonaIdentity>, StakeEngineError>;

    async fn handle(
        &mut self,
        _msg: ActivePersona,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.active.map(|slot| self.identity_of(slot)))
    }
}

/// The payment destination of the persona a handle names: where a stake's
/// funding goes (`SINGLE_STAKE_ENTRY.md` SV-Q1, SV-Q4: the funding is paid
/// to the slot being staked, not to whichever persona serves). The reply
/// holds public keys only (rule 36) and is taken **in-actor** from the live
/// bundle.
pub(crate) struct PersonaPaymentDestination {
    /// Proves the slot is held at the generation the message was minted for.
    pub handle: PersonaHandle,
}

impl Message<PersonaPaymentDestination> for StakeEngine {
    type Reply = Result<PersonaDestination, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PersonaPaymentDestination,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.validate_handle(&msg.handle)?;
        Ok(self.payment_destination_of(msg.handle.p_slot))
    }
}

/// Plan a stake at the request (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q2, BD-Q3):
/// validate the persist-before-use typestate and draw the bond-post delay,
/// once. Nothing is built or signed: the post is assembled at its due block
/// by [`AssembleBond`](super::bond::AssembleBond), which never draws.
///
/// Both `handle` and `ticket` must name the same persona slot: the handle
/// proves the slot is currently held at the generation this message was minted
/// for; the ticket proves its live-bond record was durably committed before
/// the plan. This structural pairing makes "plan before persist" and "plan
/// for an unheld persona" unexpressible (typed contracts #1 and #2).
///
/// The draw runs inside the handler (S4/S5): the OS entropy source is
/// preflighted via `try_fill_bytes` (fail-loud on source failure — no silent
/// fallback to a weaker source), then [`super::helpers::draw_entry_gap_guarded`]
/// draws a run of pairs. An equal pair is drawn again inside the guard. The
/// handler rejects only when the whole run collided, which is a stuck source.
///
/// Does **not** advance the generation — this path wipes no persona.
///
/// # Caller workflow
///
/// ```text
/// engine.persist_bond_record(slot) → ticket (durable; Engine, not actor)
/// stake.mint_handle(slot)          → handle
/// stake.plan_bond_post(handle, ticket, admissible_from) → delays (sealed in the plan)
/// ```
pub(crate) struct PlanBondPost {
    /// Operation-scoped capability proving the slot is currently held (typed
    /// contract #2). Must match `ticket.p_slot()`.
    pub handle: PersonaHandle,
    /// Proof that the live-bond record was durably persisted for this slot
    /// before the plan (typed contract #1). Must match `handle.p_slot()`.
    pub ticket: crate::engine::stake_persist::PersistedBondTicket,
    /// The first count the join is admissible at, when a shard it names is
    /// not priced yet (`MARKET_STAKE_ENTRY.md` SL-D17).
    pub admissible_from: Option<ChainCount>,
}

/// The delays [`PlanBondPost`] drew, both sealed in the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlannedDelay {
    /// The delay from the funding's anchor (BD-Q2).
    pub draw: BlockCount,
    /// The wait for admission and its own fresh draw from the same window,
    /// when the request named an unpriced shard (SL-D17).
    pub admission: Option<AdmissionWait>,
}

impl Message<PlanBondPost> for StakeEngine {
    type Reply = Result<PlannedDelay, StakeEngineError>;

    async fn handle(
        &mut self,
        msg: PlanBondPost,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // GF-7 SCOPE (`ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md` §4): the delay
        // decorrelates the bond post from `P`'s own observable funding event
        // (BD-Q2: measured from the funding's anchor) **only** — NOT from the
        // principal's lifecycle timeline, nor from `P`'s other broadcasts.
        // That correlation (GATE6 §10.12 GF-7) remains a **genesis gate**; the
        // measurement pipeline is the `gf7-hooks` observer seam the draw
        // emits to (`ARCHIVAL_BOND_2C_GF7_HOOKS.md`).
        let handle_slot = self.validate_bond_handle(&msg.handle, msg.ticket.p_slot())?;
        let draw = self.draw_bond_delay(handle_slot)?;
        let admission = msg
            .admissible_from
            .map(|from| {
                super::actor::draw_gap_from_os().map(|spread| AdmissionWait {
                    from,
                    draw: BlockCount::from_raw(spread),
                })
            })
            .transpose()?;
        Ok(PlannedDelay { draw, admission })
    }
}
