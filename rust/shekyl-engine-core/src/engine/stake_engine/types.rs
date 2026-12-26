// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Domain types, errors, and spawn args for the stake actor.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_bond_builder::BondBuildError;
use shekyl_archival_retention::epoch_is_claim_expired;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::fn_dsa_hybrid::{
    FnDsaHybridSecretKey, FnDsaHybridSignature, FnDsaHybridSigner,
};
use shekyl_crypto_pq::signature::HybridPublicKey;
use shekyl_scanner::GuaranteedScanner;
#[cfg(feature = "gf7-hooks")]
use shekyl_standoff::gf7::BroadcastTimelineObserver;
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch};

use crate::engine::bond_assembly::BondAssemblyError;
use crate::engine::drain_assembly::DrainAssemblyError;
use crate::engine::emission_claim::EmissionClaimError;
use crate::engine::emission_source::ServeAnchor;
use crate::engine::pscan::persona_scanner::PersonaScanError;
use crate::engine::pscan::scan_step::DualExtractError;

// ---------------------------------------------------------------------------
// Typed domain values
// ---------------------------------------------------------------------------

/// Archival persona slot index.
///
/// Persona-slot ordinal — re-exported from [`shekyl_types::PSlot`] so the
/// stake-engine surface and the persisted pscan funding records share one
/// domain type (WI-2 domain-newtype carrier).
pub(crate) use shekyl_types::{BlockCount, PSlot};

/// How many slots past the current cursor `assemble()` pre-derives into the
/// held set (`ARCHIVAL_BOND_CONSTRUCTION.md` §10.2, Model D).
///
/// # Rationale and bounds (`175-system-autonomy.mdc`)
///
/// `k` is the one tuning knob of Model D. The derive-forward set at open is
/// `{persisted bonded slots} ∪ {cursor ..= cursor + k}`: the bonded slots are
/// reachable for releasing, and the `k`-slot window covers stakes made
/// *during* the session without re-acquiring the seed. Stakes take slots in
/// order (`i → i+1`), so a window of `k` future slots covers `k` in-session
/// stakes before the lookahead is exhausted and the wallet must be reopened
/// (the root-free recovery path) to derive further.
///
/// - **Lower bound.** `k = 0` degenerates to "reopen to stake" — still
///   correct and root-free, but every stake costs a reopen.
/// - **Upper bound.** Each unit of `k` is one extra PQ keygen at open and one
///   extra resident `ArchivalPKeys` bundle; the cost is linear in `k` and paid
///   only by stakers. Large `k` widens the memory blast radius (held derived
///   personas) without benefit, since most sessions stake at most once.
/// - **Chosen value `2`.** Most sessions use one persona and stake at most
///   once; `k = 2` covers the common case (current + two in-session stakes)
///   with a two-bundle resident cost. Raising it is a one-line change reviewed
///   against this rationale.
pub(crate) const ARCHIVAL_PERSONA_LOOKAHEAD: u32 = 2;

/// The bond watch's **probe window** (SA-R-6 from-seed reconstruction): how
/// many slots past the monotone cursor get a persona canonical id derived
/// into `StakingBlock::persona_id_cache` at open, so the principal
/// refresh/rescan can sight on-chain bond posts for slots the wallet's
/// record has lost.
///
/// Distinct knob from [`ARCHIVAL_PERSONA_LOOKAHEAD`], different cost model:
/// a lookahead slot is a **resident key bundle** (memory + a full keygen per
/// open for stakers); a probe slot is a **32-byte cached public id** derived
/// once per slot for the wallet's life (the cache never invalidates), so the
/// steady-state cost of the window is a map load. The one-time derivation
/// (~W PQ keygens) is paid at wallet create / first open after upgrade — a
/// moment that already runs full PQ account keygen, sized to stay small at
/// the rule-176 device floor.
///
/// - **Width.** A restore-from-seed recovers at most `W` slots of staking
///   history per open+rescan cycle (`ceil(depth / W)` cycles for deeper
///   histories — each cycle's merge raises the cursor, and the next open
///   derives the window above it). Bonds are epoch-scale and sequential, so
///   realistic depths are far below `32`; one cycle is the expected case.
///   The release watch and the exit keys are derived for the same slots
///   (`STAKING_SERVICE.md` `STS-F18`), so they share the limit: a wallet
///   restored from seed that used more slots than one window passes the
///   later slots' releases before it watches them, and an undrained
///   release on such a slot is money it does not see until the rescan of
///   a later cycle.
/// - Must exceed the lookahead: the watch must at minimum cover every slot
///   the wallet could bind in-session (compile-checked below).
pub(crate) const ARCHIVAL_PERSONA_PROBE_WINDOW: u32 = 32;

const _: () = assert!(
    ARCHIVAL_PERSONA_PROBE_WINDOW > ARCHIVAL_PERSONA_LOOKAHEAD,
    "the bond watch must cover at least every slot bindable in-session"
);

/// A held persona bundle tagged by whether it carries a **live bond**.
///
/// This is **typed contract #4** ([`ARCHIVAL_BOND_CONSTRUCTION.md`] §10.2):
/// a persona with a live bond is never wiped mid-session, because its
/// `bond_spend` key is needed to release it later and — under Model D, with
/// the seed gone after `assemble()` — a wiped persona is unreachable for the
/// wallet's life. Nothing wipes a held persona mid-session except
/// [`wipe_bonded`], which takes a [`BondedPersona`] by value and is reached
/// only through the witness-gated retire. Changing which persona serves
/// wipes nothing (`SINGLE_STAKE_ENTRY.md` SV-Q4). A persona whose bond
/// record is persisted during the session is promoted to bonded
/// ([`HeldPersona::note_persisted_bond`]) so the scan finds its funding
/// without a reopen; until that persist it stays ephemeral and keeps its keys.
///
/// The bonded/ephemeral tag starts from the persisted `bonded_slots` hint
/// (see [`StakeEngineArgs::bonded`]) and is promoted when this session
/// persists a bond record for the slot. It is a reconcilable hint, not
/// consensus truth (2d reconciles it against actual bond state).
///
/// [`ARCHIVAL_BOND_CONSTRUCTION.md`]: ../../../../../docs/design/ARCHIVAL_BOND_CONSTRUCTION.md
pub(crate) enum HeldPersona {
    /// Carries at least one live bond (`consumer_held` or posted). Never wiped
    /// while bonded — its `bond_spend` key must stay reachable to release.
    Bonded(BondedPersona),
    /// A pre-derived lookahead persona with no live bond at open. Wiped only
    /// at actor stop.
    Ephemeral(EphemeralPersona),
}

impl HeldPersona {
    /// Take a derived bundle into the held set, tagged `bonded` or ephemeral,
    /// with an empty slot for its decoded receipt key ([`HeldReceiptKey`]).
    /// The one constructor. Nothing is decoded here: the actor's start does
    /// no FN-DSA work.
    pub(crate) fn hold(keys: ArchivalPKeys, bonded: bool) -> Self {
        if bonded {
            HeldPersona::Bonded(BondedPersona(keys, HeldReceiptKey::NotBuilt))
        } else {
            HeldPersona::Ephemeral(EphemeralPersona(keys, HeldReceiptKey::NotBuilt))
        }
    }

    /// Borrow the underlying derived bundle (read-only; the secret never
    /// escapes — callers project the public [`PersonaIdentity`] out of it).
    pub(crate) fn keys(&self) -> &ArchivalPKeys {
        match self {
            HeldPersona::Bonded(b) => &b.0,
            HeldPersona::Ephemeral(e) => &e.0,
        }
    }

    /// The ledger now has a bond record for this slot. An ephemeral hold
    /// becomes bonded so [`StakeEngine::bonded_scan_inputs`](super::actor::StakeEngine::bonded_scan_inputs) scans its
    /// funding; a bonded hold is unchanged.
    pub(crate) fn note_persisted_bond(self) -> Self {
        match self {
            Self::Ephemeral(EphemeralPersona(keys, receipt)) => {
                Self::Bonded(BondedPersona(keys, receipt))
            }
            bonded @ Self::Bonded(_) => bonded,
        }
    }

    /// Sign one 113-byte pass transcript with this persona's receipt key,
    /// decoding it first if this is the first signature asked of the persona
    /// ([`HeldReceiptKey`]).
    ///
    /// Thin over [`shekyl_p_host::sign_receipt_transcript`], which is where
    /// the transcript is paired with the receipt domain. The domain is not a
    /// parameter here either, so no caller can have this key sign anything
    /// else.
    ///
    /// `&mut self`: the first call fills the slot, and every call writes the
    /// decoded key's own working buffers. The actor's message loop is the
    /// one borrower.
    ///
    /// # Errors
    ///
    /// Two, kept apart by where they arise, not by the scheme's error value
    /// (which is `InvalidKeyMaterial` for both):
    ///
    /// - [`StakeEngineError::ReceiptKeyUndecodable`] — the key does not
    ///   decode: from the decode on the first call, from the slot's
    ///   remembered [`HeldReceiptKey::Undecodable`] on every later one.
    ///   Only this means "this persona's receipt key does not decode".
    /// - [`StakeEngineError::ReceiptSign`] — a decoded key's signature
    ///   failed (the scheme's signer gave up). The key stays held, and the
    ///   next request signs from it.
    pub(crate) fn sign_receipt_transcript(
        &mut self,
        transcript: &shekyl_archival_retention::PassTranscript,
    ) -> Result<FnDsaHybridSignature, StakeEngineError> {
        let (keys, receipt) = match self {
            HeldPersona::Bonded(b) => (&b.0, &mut b.1),
            HeldPersona::Ephemeral(e) => (&e.0, &mut e.1),
        };
        let signer = receipt
            .signer_over(&keys.receipt_sign_sk)
            .map_err(|ReceiptKeyUndecodable| StakeEngineError::ReceiptKeyUndecodable)?;
        shekyl_p_host::sign_receipt_transcript(signer, transcript)
            .map_err(StakeEngineError::ReceiptSign)
    }

    /// The persona's receipt-key slot, read-only: its state, never its key.
    /// Tests are the only reader. The sign path borrows the field itself.
    #[cfg(test)]
    pub(crate) fn receipt_key(&self) -> &HeldReceiptKey {
        match self {
            HeldPersona::Bonded(b) => &b.1,
            HeldPersona::Ephemeral(e) => &e.1,
        }
    }
}

/// A held persona that carries a live bond. The wipe path cannot accept this
/// type (typed contract #4), so a bonded persona is never zeroized while a bond
/// depends on its `bond_spend` key.
///
/// The second field is the slot for the persona's decoded receipt key. It
/// is a field of the persona, not a map beside the held set, so that every
/// path that drops the bundle — the retire wipe, `on_stop` — drops and wipes a decoded key with it, with no second removal
/// to forget.
pub(crate) struct BondedPersona(pub(crate) ArchivalPKeys, pub(crate) HeldReceiptKey);

/// A held persona with no live bond at open. Its second field is the receipt-key slot, as on [`BondedPersona`].
pub(crate) struct EphemeralPersona(pub(crate) ArchivalPKeys, pub(crate) HeldReceiptKey);

/// The slot for a persona's **decoded receipt key** — Ed25519 + FN-DSA-1024,
/// hybrid scheme 3 (`FN_DSA_HYBRID.md` §9, `FND-4`). Three states, entered
/// in one direction: not yet built, then, at the first receipt signature
/// asked of the persona, either built or undecodable, for the rest of the
/// persona's life.
///
/// The serving task signs with this key through its receipt capability
/// (`serving::receipt_key`).
///
/// **Why it is lazy.** Decoding is the expensive step — up to 360 KiB of
/// stack in an optimized build and 118,640 bytes of heap for the key — and
/// a persona that does not serve is never asked for a receipt. So the
/// actor's start decodes nothing and the slot of a persona that never signs
/// a receipt stays
/// [`Self::NotBuilt`] for its whole life. The first signature pays the
/// decode; every later one signs from the held key (`FnDsaHybridSigner`).
///
/// **What secret material the slot holds.** While [`Self::NotBuilt`] or
/// [`Self::Undecodable`], none: no key byte, and nothing derived from one.
/// Once [`Self::Built`], it holds the receipt key a second time, in decoded
/// form: the FN-DSA signing key expanded to its 118,640-byte context
/// (x86_64), and the signer's own heap copy of the 32-byte Ed25519 seed.
/// That is in addition to the encoded secret, which stays in
/// `ArchivalPKeys::receipt_sign_sk` in the bundle that is the other field of
/// the same persona and is what the slot decodes from, borrowed at the first
/// signature. Both forms are wiped when the persona drops.
///
/// **A key that does not decode is remembered as such.** The first
/// signature is refused and the slot becomes [`Self::Undecodable`]; every
/// later request is refused at once, without reading the secret or
/// attempting a decode. The refusal is its own error,
/// [`ReceiptKeyUndecodable`], and not the scheme's `InvalidKeyMaterial`,
/// which a decoded key's give-up also returns: a holder that acts on "this
/// key does not decode" must be able to tell it from "this signature
/// failed". The key
/// bytes do not change while the persona is held, so a decode that failed
/// once fails every time, and retrying would spend a decode's stack and
/// time on each request — on a path that a remote reader drives once the
/// capability is live. The state is a unit: it carries no error value and
/// nothing computed from the key. A persona leaves it only by being dropped;
/// reopening the wallet re-derives the bundle.
///
/// Nothing checks the key when the actor starts. The cutover, which makes
/// receipt signing live, is where a start-time check belongs if one is
/// wanted.
pub(crate) enum HeldReceiptKey {
    /// No receipt signature has been asked of this persona. Holds nothing.
    NotBuilt,
    /// The decoded key, built by the first receipt signature and wiped in
    /// place when the persona drops.
    Built(FnDsaHybridSigner),
    /// The first receipt signature found that the key does not decode.
    /// Holds nothing; every request is refused without another attempt.
    Undecodable,
}

impl HeldReceiptKey {
    /// The held signer, decoded from `secret` now if no signature has been
    /// asked for yet. `secret` is always the receipt key of the bundle
    /// beside this slot ([`HeldPersona::sign_receipt_transcript`] is the one
    /// caller), and is read only in the [`Self::NotBuilt`] state.
    ///
    /// # Errors
    ///
    /// [`ReceiptKeyUndecodable`] if the key does not decode: from the decode
    /// on the first call, from the remembered state on every later one.
    /// `FnDsaHybridSigner::new` has one error and it means exactly this, so
    /// the unit state loses nothing by not storing it.
    fn signer_over(
        &mut self,
        secret: &FnDsaHybridSecretKey,
    ) -> Result<&mut FnDsaHybridSigner, ReceiptKeyUndecodable> {
        if matches!(self, Self::NotBuilt) {
            *self = match FnDsaHybridSigner::new(secret) {
                Ok(signer) => Self::Built(signer),
                Err(_) => Self::Undecodable,
            };
        }
        match self {
            Self::Built(signer) => Ok(signer),
            // `NotBuilt` is not reachable here: the branch above left it.
            // It is refused, not trusted, and refused as what it would be.
            Self::Undecodable | Self::NotBuilt => Err(ReceiptKeyUndecodable),
        }
    }

    /// Where the decoded key is, or `None` in the two states that hold
    /// none. Two calls that give the same address saw the same held key.
    #[cfg(test)]
    pub(crate) fn built(&self) -> Option<*const FnDsaHybridSigner> {
        match self {
            Self::Built(signer) => Some(std::ptr::from_ref(signer)),
            Self::NotBuilt | Self::Undecodable => None,
        }
    }
}

/// A persona's receipt key does not decode. The one error
/// [`HeldReceiptKey`] gives, and a type of its own so that it cannot be
/// confused with a decoded key's failed signature, whose scheme error has
/// the same value. Carries nothing: no error from the scheme and nothing
/// computed from the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReceiptKeyUndecodable;

/// Wipe a **retired** (terminal) bonded persona — the DQ8 exception to typed
/// contract #4, and the only mid-session wipe.
///
/// Takes a [`BondedPersona`] by value. It is the *only* path that wipes a bonded
/// persona, and it is reached only through the witness-gated retire handler
/// ([`RetireBondedPersona`](crate::engine::stake_engine::retire::RetireBondedPersona)) — so a bonded persona is wiped **only** on
/// positively-confirmed terminal evidence (`Release` + `W`-lapse + finality-deep),
/// never on absence. The bundle's per-field `ZeroizeOnDrop` runs at the drop.
pub(crate) fn wipe_bonded(persona: BondedPersona) {
    drop(persona);
}

/// Positive-confirmation evidence that a bonded persona is **terminal** and may
/// leave the scan union (2d-1 DQ8).
///
/// Constructible only when the retirement predicate holds, so a witness *existing*
/// is proof the persona is retire-eligible — and since the actor has no chain to
/// re-verify against, the witness **is** the guard. Mirrors the
/// [`PersistedBondTicket`](crate::engine::stake_persist::PersistedBondTicket) /
/// [`PersonaHandle`] evidence-typestate pattern. The discipline is the same
/// positive-confirmation, never-absence rule as SP-6's GC and SP-7's
/// `AbsentVerified`: a *wrong* retire wipes a still-live persona's `bond_spend`
/// key → can't release → **stuck funds**, the exact mirror of a wrongful GC, which
/// the conservative predicate guards against.
pub(crate) struct RetirementWitness {
    /// The cleartext canonical id of the persona to retire (from its confirmed
    /// `Release` bond-post). The actor matches it against the bonded union.
    pub(crate) p_canonical_id: PCanonicalId,
}

impl RetirementWitness {
    /// Build a witness **iff** the persona is retire-eligible: a *confirmed*
    /// `Release` whose **last creditable epoch has fallen out of the consensus
    /// claim window**. Returns `None` otherwise — never retire a persona that can
    /// still claim, which would wipe its `bond_spend` key while live reward
    /// collateral remains (stuck funds).
    ///
    /// The boundary is the consensus claim window itself, not a hand-computed
    /// `current − U ≥ W`: it calls [`epoch_is_claim_expired`], the **same**
    /// predicate the claim check uses — so an off-by-one (which would wipe a
    /// still-claimable persona) is structurally impossible, and the in-progress
    /// epoch can't be used by accident (`settled_epoch` is a *finalized* epoch).
    ///
    /// `e_last` is the persona's last creditable epoch; the scan passes the
    /// **conservative** `e_last = release_epoch` (a late retire only wastes a little
    /// scan work, an early one is stuck funds, so round toward later). **Finality**
    /// is guaranteed upstream — the scan surfaces bond-posts only from behind the
    /// cursor's reorg horizon, so a witnessed `Release` is already finality-deep.
    pub(crate) fn from_confirmed_release(
        p_canonical_id: PCanonicalId,
        e_last: SettlementEpoch,
        settled_epoch: SettlementEpoch,
    ) -> Option<Self> {
        epoch_is_claim_expired(
            e_last.to_raw(),
            settled_epoch.to_raw(),
            shekyl_archival_retention::archival_params(),
        )
        .then_some(Self { p_canonical_id })
    }

    /// Build a witness for a persona whose planned stake ended without a
    /// bond (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 as ruled 2026-11-26).
    /// `drained` is produced only by
    /// [`PendingPostBlock::drained_plans`](shekyl_engine_state::PendingPostBlock::drained_plans),
    /// so the value is the predicate: the scan covers the funding block, the
    /// slot holds no live funding, and no drain is in flight. The persona
    /// never bonded, so it has no claim window and no `Release` to owe. The
    /// actor's funded-gate still refuses a slot that gained funding after
    /// that read.
    pub(crate) fn from_drained(drained: &shekyl_engine_state::DrainedEndedPlan) -> Self {
        Self {
            p_canonical_id: drained.persona(),
        }
    }

    /// Build a witness for a stopped persona whose whole bond was slashed and
    /// whose own coins are drained (`MARKET_STAKE_ENTRY.md` SL-D13, "A fully
    /// slashed persona exits with no release"). `drained` is produced only by
    /// [`PendingPostBlock::drained_slashed_exits`](shekyl_engine_state::PendingPostBlock::drained_slashed_exits),
    /// so the value is the predicate: the scan covers the finding, the slot
    /// holds none of its own coins, and no drain is in flight. No claim can
    /// follow: a claim spends the persona's two coins, and the drain spent
    /// them after every claim owed it (build condition 1). The actor's
    /// funded-gate still refuses a slot that gained a coin of its own after
    /// that read.
    pub(crate) fn from_drained_slashed(drained: &shekyl_engine_state::DrainedSlashedExit) -> Self {
        Self {
            p_canonical_id: drained.persona(),
        }
    }
}

/// What the witness-gated retire ([`RetireBondedPersona`](crate::engine::stake_engine::retire::RetireBondedPersona)) did. All outcomes are
/// valid (no error): the retire is **idempotent** — re-handing the same witness
/// after the persona is gone is a no-op ([`Self::NotHeld`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RetireOutcome {
    /// The bonded persona was found and wiped from the union.
    Retired { slot: PSlot },
    /// No bonded persona matched the witness — already retired this session, or
    /// never held (idempotent no-op).
    NotHeld,
    /// The matching persona is the **serving** slot; left in place. A terminal
    /// persona should not be serving, but if it is we do not wipe it mid-use —
    /// once it stops serving the retire re-fires.
    SkippedActive { slot: PSlot },
    /// The matching persona's slot still holds **unspent funding outputs**; left
    /// in place (the **funded-gate**). Wiping it would strand spendable `P`
    /// funds: the wipe is irreversible and the open path stops deriving a retired
    /// slot, so the funds behind the slot's keys become unrecoverable. The retire
    /// re-fires on a later sweep once the funding is drained (arm #1 prunes the
    /// last funding output on its spend).
    SkippedFunded { slot: PSlot },
}

/// The set of `P` slots that still hold **unspent** funding outputs — the
/// operand of the retire handler's funded-gate.
///
/// A persona whose slot is in this set is **not truly terminal**: spendable
/// value remains behind its keys, so the witness-gated retire must never wipe
/// it (the wipe is irreversible and the open path stops deriving a retired
/// slot). The claim-window witness guards the *reward-collateral* stuck-funds
/// dimension; this set guards the complementary *funding-output* dimension.
///
/// Redacting `Debug` and no `Serialize` (the `funding_outputs` discipline): the
/// membership — which of `P`'s slots hold live value — is persona-correlating
/// funding history and must not reach a clear log or a wire.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct FundedSlots(BTreeSet<PSlot>);

impl FundedSlots {
    /// Build the set from the slots of the accrual's unspent funding outputs.
    pub(crate) fn from_slots(slots: impl IntoIterator<Item = PSlot>) -> Self {
        Self(slots.into_iter().collect())
    }

    /// True if `slot` still holds unspent funding (retire must be deferred).
    pub(crate) fn contains(&self, slot: PSlot) -> bool {
        self.0.contains(&slot)
    }
}

impl std::fmt::Debug for FundedSlots {
    /// Redacted — the funded-slot set is `P` funding history (see the type docs).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FundedSlots(<redacted funding-history>)")
    }
}

/// An operation-scoped capability to use a held persona's keys (typed
/// contract #2).
///
/// Minted only by [`MintPersonaHandle`](crate::engine::stake_engine::persona::MintPersonaHandle) for a slot actually in the held set, so
/// "use an unheld persona" has no expressible form — the membership check
/// lives at the single slot→handle boundary, not at every use site. The handle
/// carries the actor's wipe [`generation`](crate::engine::stake_engine::actor::StakeEngine::generation) at mint
/// time, and the message that uses it consumes it **by value**: a handle
/// authorizes exactly one operation.
///
/// **Operation-scoped.** A wipe that removes a held slot (the retire wipe)
/// advances the generation, so any handle minted before it is stale
/// ([`StakeEngineError::StaleHandle`]). A handle therefore cannot outlive a
/// wipe, which is what makes "sign against wiped memory" unexpressible.
/// Changing which persona serves wipes nothing and leaves every handle valid.
///
/// Deliberately **not** `Clone` — there is no caller that needs to retain or
/// duplicate a handle (mirrors the `AllKeysBlob` Not-Clone discipline,
/// `21-reversion-clause-discipline.mdc`); reopen this if a caller emerges that
/// provably needs to drive two actor operations from one mint, with
/// documented justification.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PersonaHandle {
    pub(crate) p_slot: PSlot,
    pub(crate) generation: u64,
}

impl PersonaHandle {
    /// The slot this handle authorizes.
    #[must_use]
    pub(crate) fn p_slot(&self) -> PSlot {
        self.p_slot
    }
}

/// Always-on compile-time guard: the two operation capability tokens
/// ([`PersonaHandle`], [`PersistedBondTicket`]) must remain **single-use** —
/// neither `Clone` nor `Copy`. Their single-use-ness is what makes "use an
/// unheld persona" (typed contract #2) and "construct before persist" (typed
/// contract #1) unrepresentable: a token is consumed *by value* by
/// `plan_bond_post` and cannot be duplicated to bypass the consumption.
///
/// This replaces the originally-planned `trybuild` compile-fail tests for S7(c)
/// (`ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md` §4 R0-D# finding): `trybuild` compiles
/// each case as an **external** crate, which cannot name these `pub(crate)`
/// firewall types without a re-export that would itself re-expose the internals
/// the firewall exists to encapsulate. The enforcement is the type system —
/// module-private fields + `!Clone` + by-value consumption — which holds for
/// **all** code unconditionally, a stronger guarantee than any external
/// snapshot. This `const _` block is the regression guard that the `!Clone`
/// half of that guarantee is never silently weakened by a careless
/// `#[derive(Clone)]`. It is a zero-cost compile-time check (no runtime, no
/// dependency); it is the inlined equivalent of
/// `static_assertions::assert_not_impl_all!`.
///
/// If either token gains a `Clone`/`Copy` impl, the `AmbiguousIfImpl`
/// resolution below becomes ambiguous and the crate fails to compile.
const _: fn() = || {
    trait AmbiguousIfImpl<A> {
        fn token_must_stay_single_use() {}
    }
    impl<T> AmbiguousIfImpl<()> for T {}
    struct Invalid;
    impl<T: Clone> AmbiguousIfImpl<Invalid> for T {}

    // Resolves uniquely iff the type is NOT `Clone`; ambiguous (compile error)
    // if a `Clone` impl is ever added.
    let _ = <PersonaHandle as AmbiguousIfImpl<_>>::token_must_stay_single_use;
    let _ = <crate::engine::stake_persist::PersistedBondTicket as AmbiguousIfImpl<_>>::token_must_stay_single_use;
};

/// The public identity of a held persona `P`.
///
/// Carries **only public material** — the typed [`HybridPublicKey`] that rides
/// the wire as `P_pubkey`, plus the slot it was derived for. Returning the
/// typed key (rather than raw bytes, and never the secret bundle) makes "no
/// secret crosses the actor boundary" a property the type system checks:
/// `HybridPublicKey` has no secret field. `Clone + Debug` is sound for the same
/// reason.
#[derive(Clone, Debug)]
pub(crate) struct PersonaIdentity {
    /// The slot this persona was derived for.
    pub p_slot: PSlot,
    /// The persona's public bond identity key (= `hybrid_bond_id`, `P_pubkey`).
    pub bond_id: HybridPublicKey,
}

impl PersonaIdentity {
    /// Project the public identity out of a (secret) persona bundle.
    pub(crate) fn from_keys(keys: &ArchivalPKeys) -> Self {
        Self {
            p_slot: PSlot::from_raw(keys.p_slot),
            bond_id: keys.hybrid_bond_id().clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a bonded record cannot exit yet.
///
/// One variant per record-state arm of `verify_release_bond_post`, carrying the
/// operands the condition turned on — so a refusal can tell the user *when* it
/// lifts, not merely that it applies. Every predicate behind these is
/// consensus's own function, called rather than restated.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ReleaseNotReady {
    /// The record has no bonded balance, so there is nothing to exit.
    ///
    /// First, because it is first at the verifier (`verify_release_bond_post`
    /// checks it before the interval log). `build_release_vin` refuses the same
    /// state as its own constructor invariant; this arm exists so the *reason*
    /// a caller is given matches the reason the chain would give, which a
    /// later-firing check would not.
    #[error("the record has no bonded balance; there is nothing to release")]
    NothingToRelease,

    /// The record's interval log is at `MAX_BOND_BAD_INTERVALS`, so the
    /// connect's clean interval-close could not append. Verify rejects this for
    /// the same reason: a tx that verifies but cannot connect is a
    /// deterministic halt, so both sides enforce one bound.
    #[error("interval log is full ({count}/{max}); the clean close cannot append")]
    IntervalLogFull {
        /// The record's current interval-log length.
        count: usize,
        /// The genesis-frozen bound.
        max: usize,
    },

    /// The release cooldown has not elapsed past the record's last served
    /// epoch. The grace window is sized so every epoch up to the anchor has
    /// been folded for slashes before a release can connect (the L16 pin).
    #[error(
        "release cooldown has not elapsed: last served {last_served}, \
         current settlement epoch {current_settlement_epoch}"
    )]
    CooldownNotElapsed {
        /// The whole-record anchor the cooldown runs from, carried in the form
        /// it was read in.
        ///
        /// Typed rather than a `u64` because this arm is only reachable for a
        /// served record — `release_cooldown_elapsed(None, _)` is `true` — and
        /// the obvious way to spend that reasoning is to unwrap the operand
        /// here. That would put `0` in the message for both a record served at
        /// epoch 0 and a record with no anchor at all, which is the exact
        /// collapse [`ServeAnchor`] exists to prevent, one layer further out.
        /// Carrying the anchor costs nothing and reports whatever was actually
        /// read. The refusal quotes [`ServeAnchor`], so the absent arm cannot
        /// render as epoch 0.
        last_served: ServeAnchor,
        /// The daemon's settled epoch at the read view.
        current_settlement_epoch: u64,
    },

    /// The persona's serving has no recorded end: it is not stopped, or its
    /// node's tip has not been read since its host stopped answering. An
    /// exit measures its last wait from that tip, so without it there is
    /// nothing to measure from.
    ///
    /// Not a consensus cause: the chain would admit the exit. It is the
    /// producer's wait (`shekyl_archival_retention::last_passes_recorded`,
    /// ruled 2026-12-23).
    #[error("the persona's serving has no recorded end yet, so its release waits")]
    ServingEndNotRecorded,

    /// A pass the persona signed before it stopped can still be recorded, so
    /// the cooldown anchor read now may not count it. The exit waits until
    /// every such pass is on the chain; consensus would admit it earlier and
    /// the unrecorded pass would then settle nothing.
    ///
    /// The heights are carried for the caller and kept out of the message: a
    /// slot beside the height its serving ended at is persona history, the
    /// same class the staking block keeps out of `Debug`.
    #[error("the persona's last passes can still be recorded, so its release waits for them")]
    LastPassesInFlight {
        /// The tip the persona's serving ended at.
        served_until: BlockHeight,
        /// The block the bond record was read at.
        read_at: BlockHeight,
    },
}

/// Errors surfaced by the StakeEngine handle.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StakeEngineError {
    /// The StakeEngine actor has stopped (fail-stop after a handler panic, or a
    /// clean stop). Terminal and non-retryable — the persona secrets went with
    /// the task. Recovery is a full wallet close + re-open, which re-derives the
    /// derive-forward set. The message is user-facing: it names the recovery
    /// action.
    #[error(
        "stake engine unavailable: the staking actor has stopped; \
         close and reopen the wallet to recover"
    )]
    StakeActorUnavailable,

    /// The wallet's prover has stopped, so the spend was not proved. Like
    /// [`Self::StakeActorUnavailable`], terminal for the session.
    #[error("the wallet's prover has stopped; close and reopen the wallet to recover")]
    ProverStopped,

    /// The requested slot is **not in the held derive-forward set** — the
    /// lookahead budget `{p_slot ..= p_slot+k}` is consumed (moved past the
    /// pre-derived window). A *real* domain state, not a can't-happen: under
    /// Model D the seed is gone after `assemble()`, so reaching a fresh slot
    /// requires re-deriving the union, i.e. **reopen the wallet**. Held distinct
    /// from [`Self::StaleHandle`] precisely because the recovery differs (reopen
    /// vs. re-mint).
    #[error(
        "archival lookahead exhausted: slot {requested:?} is not in the held \
         persona set; close and reopen the wallet to extend the lookahead"
    )]
    LookaheadExhausted { requested: PSlot },

    /// A [`PersonaHandle`] was presented after a wipe advanced the actor's
    /// generation — i.e. it was retained across a wipe (typed contract #2:
    /// handles are operation-scoped). The persona it named may have been
    /// wiped; using it would risk a use-after-wipe, so it is rejected.
    /// Non-terminal: mint a fresh handle and retry.
    #[error("stale persona handle: re-mint a handle (a persona was wiped since it was issued)")]
    StaleHandle,

    /// Another persona is serving, so the one asked to begin serving waits
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4: at most one onion key is live). Not a
    /// fault: the waiting stake begins when the serving one stops.
    #[error(
        "another persona (slot {serving:?}) is serving; only one serves at a \
         time, so this one begins when that one stops"
    )]
    AnotherPersonaServing { serving: PSlot },

    /// The persona at `p_slot` was ended for good this session (stopped,
    /// withdrawn, or its plan ended without a bond), so it does not begin
    /// serving. Not a fault: the attempt that asked read its plan before the
    /// ending, and is dropped.
    #[error("the persona at slot {p_slot:?} has ended and does not serve again")]
    PersonaEnded { p_slot: PSlot },

    /// The OS entropy source failed to supply bytes for the entry-gap timing draw
    /// ([`StakeEngine::plan_bond_post`](super::actor::StakeEngine::plan_bond_post), S5 / Round 3). A bond-timing draw requires a functional CSPRNG;
    /// a source failure is fail-loud and terminal for this request — no silent
    /// fallback to a weaker source. The cause may be **transient** (very early
    /// boot, before the entropy pool is seeded) or **persistent** (a sandbox /
    /// seccomp policy or permission restriction blocking the `getrandom` syscall);
    /// the underlying `rand_core::Error` is retained as the error `source()` so an
    /// operator can tell which — the prior message presumed a transient cause and
    /// wrongly implied a retry would always help.
    #[error(
        "entry-gap draw failed: the OS entropy source is unavailable ({0}); \
         cause may be transient (early boot) or persistent (sandbox/seccomp or \
         permission restriction) — a retry helps only in the transient case"
    )]
    RngSourceFailed(#[source] rand_core::Error),

    /// The entry-gap guard refused the draw (S5).
    ///
    /// [`super::helpers::draw_entry_gap_guarded`] compared a full
    /// [`super::helpers::entry_gap_degeneracy_run`] of pairs and every pair
    /// had equal spreads. A correct source reaches that run at most once per
    /// [`super::helpers::ENTRY_GAP_DEGENERACY_BOUND`] draws. A stuck source
    /// reaches it on every request. Retrying the bond request does not help
    /// while the source keeps producing equal spreads.
    #[error(
        "entry-gap draw degenerate: a run of equal spreads (stuck-RNG guard); \
         the entropy source is not producing distinct draws, and retrying the \
         bond request will not help until it does"
    )]
    RngDegeneracy,

    /// The persona and the [`PersistedBondTicket`](crate::engine::stake_persist::PersistedBondTicket)
    /// a bond was planned or assembled with name different persona slots. A ticket witnesses the durable persist for a
    /// *specific* slot; it cannot authorize a bond operation for any other slot.
    /// Non-terminal: ensure both are obtained for the same `p_slot`.
    #[error(
        "bond-post slot mismatch: handle names slot {handle_slot:?}, \
         ticket names slot {ticket_slot:?}; both must name the same persona slot"
    )]
    SlotMismatch {
        handle_slot: PSlot,
        ticket_slot: PSlot,
    },

    /// The record cannot support a full exit yet — a **producer-side refusal**,
    /// not a construction failure.
    ///
    /// These are the `verify_release_bond_post` arms no vin construction can
    /// satisfy, so the alternative to refusing is assembling a well-formed post
    /// the daemon then rejects. On the exit path that alternative is worse than
    /// it sounds: the confirmation of a `Release` is what fires the irreversible
    /// persona-key wipe, so a wallet that reports success and fails at the chain
    /// has misled the user about an operation they cannot take back. The cause
    /// is named so the wallet can say which condition, and when it lifts.
    #[error("record is not ready to exit: {0}")]
    ReleaseNotReady(#[from] ReleaseNotReady),

    /// The record facts describe a different persona than the handle does.
    ///
    /// A handle proves its slot is held; it says nothing about *whose* record
    /// was read. The two arrive as independent values, so a `Release` that
    /// paired one persona's balance and cooldown anchors with another's keys
    /// would answer readiness from the wrong record and then build a post for
    /// the right one. Not a user-facing condition — it is a caller bug, and the
    /// message says so rather than suggesting a remedy the user does not have.
    #[error(
        "internal error: the bond record and the persona handle name different personas; \
         the exit was not assembled"
    )]
    RecordPersonaMismatch,

    /// Bond construction failed after the actor validated the handle and ticket
    /// (`AssembleBond`, S2). The persona bundle was available but
    /// [`build_join_market_vin`](shekyl_archival_bond_builder::build_join_market_vin) returned an error — see the wrapped
    /// [`BondBuildError`] for the specific cause (`BondFloorZero`,
    /// `IdentityEncode`, or `BondSpendEncode`).
    #[error("bond construction failed: {0}")]
    BondBuild(#[from] BondBuildError),

    /// A WI-2 [`AssembleBond`](crate::engine::stake_engine::bond::AssembleBond) pipeline step failed — funding arithmetic,
    /// spend-bundle derivation, output construction, proving, PQC auth
    /// signing, or wire encoding. The wrapped [`BondAssemblyError`] names the
    /// §3.6 failure mode; in every arm nothing was persisted and no funding
    /// was reserved.
    #[error("bond assembly failed: {0}")]
    Assembly(#[from] BondAssemblyError),

    /// Building the bonded union's transient scanners for a [`ScanStep`] failed —
    /// a resident persona key was malformed (corrupted in-memory state). Fail
    /// closed and loud rather than scan with a silently-weakened key (DQ7). The
    /// concrete cause (scanner build vs canonical-id encode) is preserved in the
    /// wrapped [`ScanSetupError`], including its `source()` chain.
    ///
    /// [`ScanStep`]: crate::engine::pscan::scan_step::ScanStep
    #[error("persona scan setup failed: {0}")]
    ScanSetup(#[from] ScanSetupError),

    /// The offloaded dual extraction itself failed (oversized step, range/block
    /// mismatch, a scan error, or a funding-inflow overflow). The privacy
    /// parameter `C_min` rides on this scan, so a corrupted step fails closed,
    /// never silently.
    #[error("scan-step extraction failed: {0}")]
    ScanStep(#[from] DualExtractError),

    /// The `spawn_blocking` task running the dual extractor failed to join (it
    /// panicked — `spawn_blocking` tasks are not cancellable). The structured
    /// [`JoinError`](tokio::task::JoinError) is kept (panic payload + `source()`),
    /// not stringified, so the failure is fully diagnosable.
    #[error("scan-step task failed to join: {0}")]
    ScanJoin(#[from] tokio::task::JoinError),

    /// An [`AssembleEmissionClaim`](crate::engine::stake_engine::claim::AssembleEmissionClaim) claim-side step refused or failed —
    /// derivation boundaries, size bounding, or the step-7 self-check. The
    /// wrapped [`EmissionClaimError`] keeps the CB-5 taxonomy (including the
    /// cause-blind `SelfCheckFailed` arm). Nothing was persisted and no
    /// funding was reserved.
    #[error("emission claim: {0}")]
    EmissionClaim(#[from] EmissionClaimError),

    /// An [`AssembleDrain`](crate::engine::drain_assembly::AssembleDrain) (F-D2 DS-PR-1) pipeline step refused or failed —
    /// payment-parameter validation, funding arithmetic, output construction,
    /// proving, PQC auth signing, or wire encoding. The wrapped
    /// [`DrainAssemblyError`] names the failure; the drain path owns its own
    /// taxonomy (not the bond's) so a value-out failure never mis-reports as
    /// "bond assembly". Nothing was persisted and no funding was reserved.
    #[error("drain assembly: {0}")]
    DrainAssembly(#[from] DrainAssemblyError),

    /// Signing a pass transcript with the held persona's **receipt key**
    /// (hybrid scheme 3) failed inside the scheme, **with a key that
    /// decoded**: the scheme's signer gave up, or the domain was refused.
    /// **Malformed resident key material** (corrupted in-memory state), the
    /// same class as [`Self::ScanSetup`]: not a refusal the serving host
    /// chose; the host counts it in `late_sign_failures` and the client
    /// sees a refusal trailer. Says nothing about the next signature: the
    /// key stays held. A key that does not decode is
    /// [`Self::ReceiptKeyUndecodable`], never this.
    #[error("receipt signature failed: {0}")]
    ReceiptSign(#[source] shekyl_crypto_pq::CryptoError),

    /// The held persona's **receipt key does not decode** — its own variant,
    /// and the only error that means it. Refused from the decode on the
    /// first receipt and from the slot's remembered state on every later
    /// one (`HeldReceiptKey::Undecodable`); no later request can succeed
    /// while this persona is held. The receipt capability latches its
    /// pre-flight on this variant and on no other.
    #[error(
        "receipt key does not decode: this persona cannot sign receipts; \
         its identity key and its other keys are unaffected"
    )]
    ReceiptKeyUndecodable,
}

impl StakeEngineError {
    /// The signer's own fault, when the signer is what refused an assembly.
    /// Each public staking error carries it unflattened, so the wallet RPC
    /// answers it as it answers a transfer's.
    pub(crate) const fn sign_fault(&self) -> Option<shekyl_tx_builder::SignFault> {
        match self {
            Self::Assembly(BondAssemblyError::Signer(fault))
            | Self::DrainAssembly(DrainAssemblyError::Signer(fault)) => Some(*fault),
            _ => None,
        }
    }
}

/// The bonded union's transient scan inputs (SP-3 dual extractor): one
/// slot-tagged [`GuaranteedScanner`] per bonded persona plus their cleartext
/// `p_canonical_id` → slot map (the id half drives the bond-post match; the
/// slot half attributes a matched `BondPost` to the recovered output's own
/// persona for GF-4b lineage classification,
/// `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.3). Built per [`ScanStep`] and
/// dropped with it (DQ5).
///
/// [`ScanStep`]: crate::engine::pscan::scan_step::ScanStep
pub(crate) type BondedScanInputs = (Vec<(u32, GuaranteedScanner)>, BTreeMap<PCanonicalId, u32>);

/// Why building a [`ScanStep`]'s bonded-union scan inputs failed. Both arms are a
/// **malformed resident persona key** (corrupted in-memory state) — fail closed,
/// concrete cause preserved (vs a stringified loss). Wrapped by
/// [`StakeEngineError::ScanSetup`].
///
/// [`ScanStep`]: crate::engine::pscan::scan_step::ScanStep
#[derive(Debug, thiserror::Error)]
pub(crate) enum ScanSetupError {
    /// Building a persona's guaranteed scanner failed (SP-1 fail-closed rejection
    /// of malformed key material).
    #[error("building a persona's guaranteed scanner failed: {0}")]
    Scanner(#[source] PersonaScanError),
    /// Deriving a persona's canonical id failed — its hybrid public key did not
    /// canonically encode.
    #[error("deriving a persona's canonical id failed: {0}")]
    CanonicalId(#[source] shekyl_crypto_pq::CryptoError),
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/// Construction arguments moved into the actor task at spawn.
///
/// Under Model D the actor receives **pre-derived** bundles (the orchestrator
/// derived them at `assemble()` while the seed was transiently borrowed, then
/// dropped the seed). The actor never sees the seed.
pub(crate) struct StakeEngineArgs {
    /// The derive-forward set — pre-derived `ArchivalPKeys` keyed by slot:
    /// `{personas with live bonds} ∪ {p_slot ..= p_slot+k}`. Each is `!Clone` +
    /// per-field `ZeroizeOnDrop`. Wiped at actor stop.
    pub bundles: BTreeMap<PSlot, ArchivalPKeys>,
    /// Slots that carry a live bond (`consumer_held` or posted), from the
    /// persisted `bonded_slots` hint. Bundles in this set are tagged
    /// [`HeldPersona::Bonded`] (scanned, and retirable on a witness); the
    /// rest are [`HeldPersona::Ephemeral`]. A reconcilable hint, not
    /// consensus truth.
    pub bonded: BTreeSet<PSlot>,
    /// The slot serving at open (`serving_slot_at_open`: the one bonded
    /// persona whose stake the chain shows posted and not released), or `None`
    /// when none serves. Must be present in `bundles` when `Some` (a bonded
    /// slot is always in the derive-forward set).
    pub active: Option<PSlot>,
    /// The id of the network the personas are on; the spends the engine
    /// assembles sign under it (`NETWORK_IDENTITY.md` NI-Q4).
    pub network: shekyl_network::NetworkId,
    /// Where the actor publishes how far an open stake is. The handle holds
    /// the reading end.
    pub progress: tokio::sync::watch::Sender<Option<super::open_stake::StakeProgress>>,
    /// The wallet's prover: the spends the engine assembles are proved on it,
    /// never in a handler (`OWNERSHIP_ROUND.md` `OW-R5`, package 3).
    pub prover: crate::engine::prover_owner::ProverHandle,
    /// GF-7 measurement-hook observer (`ARCHIVAL_BOND_2C_GF7_HOOKS.md` §3) —
    /// **injected**, `ScanSchedule`-discipline: no hardwired sink. Every
    /// production construction path injects [`shekyl_standoff::gf7::NoOpObserver`]; only the sim
    /// (via a direct `StakeEngineArgs`, never a production spawn) constructs
    /// a recording one. Exists only under the non-default `gf7-hooks` feature
    /// (the §4 layer-3 no-emit containment); the default build carries no
    /// field, no calls, no vocabulary.
    #[cfg(feature = "gf7-hooks")]
    pub observer: Box<dyn BroadcastTimelineObserver>,
}

/// The entry-gap guard refused: every pair in the run had equal spreads.
///
/// A named zero-sized type rather than `()` so the failure reads at the
/// signature and the call site maps it explicitly. There is one way this
/// guard fails, so this stays a struct. A second failure mode would be a
/// new type, not a variant added in advance
/// (`21-reversion-clause-discipline.mdc`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DegenerateDraw;

#[cfg(test)]
#[path = "held_receipt_key_tests.rs"]
mod held_receipt_key_tests;
