// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Signer-kind type parameter for the [`Engine`](super::Engine)
//! orchestrator, plus the PR 5 [`Signer`] trait surface used by
//! `LocalPendingTx` (the C5 `PendingTxEngine` impl).
//!
//! The Phase 1 plan locks the wallet's solo / multisig dispatch into the
//! type system: `Engine<S: EngineSignerKind>`, with `S` ranging over
//! [`SoloSigner`] (V3.0 default) and the multisig kind(s) — `MultisigSigner`,
//! one type or a per-version family (V3.1, behind the `multisig` Cargo feature;
//! MS-1 fixes which).
//! Choosing the dispatch axis at compile time means the V3.1 enablement is
//! a feature flip on call sites, not a refactor.
//!
//! **Decided (MS-1): the multisig kind takes no const generics.** The earlier
//! `MultisigSigner<N, K>` notation is retired — it read as K-of-N threshold, but
//! participant count and threshold (`n_total`, `m_required`) are *runtime*
//! values the address payload hands over: you cannot const-generic a value read
//! from the wire, so `N`/`M` are runtime fields, never type parameters. The
//! coexistence axis — the two multisig stacks (E′ now, a lattice-only V4 later)
//! that one `Engine` must hold at once, discriminated by the `spend_auth` /
//! scheme version byte — is not a const generic either: the version is read at
//! runtime, and a version const-generic would multiply `Engine<S>`
//! monomorphization per config for no benefit. Coexistence is a **type /
//! dispatch** matter (per-version `EngineSignerKind` markers, or a runtime
//! version field — MS-1's trait-identity design settles which), never a
//! `<N, K>` parameterization. So the multisig kind takes no type parameters;
//! whether it is one type with a runtime version or a per-version family is
//! MS-1's call.
//!
//! [`EngineSignerKind`] is sealed: only this crate may add variants.
//! Downstream code parameterizes `Engine<S>` with `SoloSigner` (or, in
//! V3.1, the multisig type), but cannot introduce a third kind. Sealing
//! preserves the audit guarantee that every wallet operation knows which
//! of the two well-defined signing paths it is on.
//!
//! # PR 5 [`Signer`] trait (this commit, C4α)
//!
//! Separately from `EngineSignerKind`, PR 5 introduces the
//! [`Signer`] trait that the C5 `LocalPendingTx` impl consumes. The
//! trait isolates spend-key access from the build pipeline so the
//! V3.x HW-wallet / `SigningActor` integration plugs in as an
//! alternative [`Signer`] impl without re-opening the trait
//! surface. The default V3.0 impl is [`LocalSigner`] (synchronous,
//! in-process). Since Stage 2 (`STAGE_2_KEY_ENGINE_ACTOR.md` §6
//! step 4) the spend material lives in the `KeyActor`, not in the
//! signer: [`LocalSigner`] holds a [`KeyEngineHandle`] and routes the
//! future signing path through the actor's `SignTransaction` message,
//! so neither `LocalPendingTx` nor the signer ever touches the
//! `AllKeysBlob` directly.
//!
//! The two surfaces ([`EngineSignerKind`] and [`Signer`]) are
//! orthogonal: `EngineSignerKind` parameterizes the orchestrator
//! over solo-vs-multisig dispatch; [`Signer`] parameterizes the
//! pending-tx engine over the secret-holding signer instance. They
//! share a name family but are layered, not overlapping.

use super::error::{SignerError, SignerFault};
use super::key_actor::KeyEngineHandle;
use super::traits::key::KeyEngine;

mod private {
    pub trait Sealed {}
}

/// Marker trait gating the type parameter on
/// [`Engine`](super::Engine). Sealed: see module docs.
///
/// # Why a sealed trait, not an enum?
///
/// An enum would force every method that depends on signer kind to
/// `match` at runtime, which produces unreachable arms in V3.0 (where
/// only `SoloSigner` exists) and reintroduces the runtime-mode-flag
/// pattern the rewrite plan rejects. A trait with associated items lets
/// each kind name its own associated types and lets the type system
/// statically prove that solo and multisig code paths never share a
/// runtime branch. The first such item is
/// [`SigningCeremony`](EngineSignerKind::SigningCeremony) (below); further
/// per-kind types (e.g. an eventual `SignaturePayload`) land with the code
/// that consumes them, not before.
pub trait EngineSignerKind: private::Sealed + 'static {
    /// The ceremony this signer kind runs to authorize a spend, before any
    /// signature can be produced.
    ///
    /// [`SoloSigner`] sets this to the uninhabited [`core::convert::Infallible`]:
    /// a solo wallet holds the spend secret and signs in-process, running
    /// **no** multisig ceremony. Because the type has no values, every code
    /// path that would consume a `SoloSigner::SigningCeremony` is statically
    /// dead — "a solo wallet ran a multisig ceremony" is unrepresentable, the
    /// same compile-forced guarantee as the `!Clone` archival keys. The multisig
    /// signer kind is a per-version family (MS-1, no const generics):
    /// `MultisigSignerV2` (spend-auth version `0x02`, Option E′) sets this to
    /// `shekyl_multisig::Role`, the role a member plays in an E′ ceremony,
    /// whose steps are `shekyl_multisig::ceremony`'s; a future V4 marker gets
    /// its own type, so "a V4 wallet ran an E′ ceremony" is a compile error.
    type SigningCeremony;
}

/// V3.0 default: this wallet holds the spend secret directly and signs
/// transactions in-process.
///
/// Zero-sized; the actual key material lives in
/// [`shekyl_crypto_pq::account::AllKeysBlob`] on the [`Engine`](super::Engine)
/// itself, not on the signer marker.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoloSigner;

impl private::Sealed for SoloSigner {}
impl EngineSignerKind for SoloSigner {
    /// A solo wallet runs no multisig ceremony; the type is uninhabited.
    type SigningCeremony = core::convert::Infallible;
}

// F-7 (R1-F-7): the first `EngineSignerKind` associated item, landed before
// MS-1 so the compiler doesn't discover a missing item mid-implementation.
// `SoloSigner`'s ceremony type is uninhabited — the guarantee MS-5's ceremony
// dispatch relies on: a `SoloSigner::SigningCeremony` value cannot exist, so
// handling one is the empty match, dead code the compiler erases. This block
// compiles only while that stays true; a non-uninhabited type would make the
// `match ceremony {}` non-exhaustive and fail the build.
const _: () = {
    fn solo_ceremony_is_uninhabited(
        ceremony: <SoloSigner as EngineSignerKind>::SigningCeremony,
    ) -> ! {
        match ceremony {}
    }
    // Referenced (never called — no `Infallible` value can exist) so the
    // definition, and thus the empty-match check, is not elided as unused.
    let _ = solo_ceremony_is_uninhabited;
};

// ----------------------------------------------------------------------------
// MS-5 — the multisig signer kind. MS-1 settled two questions: it takes no const
// generics, and it is a per-version *family* (not one type with a runtime version
// field). See docs/design/V3_1_MULTISIG_RUST_ENGINE.md MS-1.
// ----------------------------------------------------------------------------

/// The V3.1 multisig signer kind for spend-auth version `0x02` (Option E′).
///
/// Per-version family (MS-1): each multisig protocol version is its own marker,
/// so `Engine<MultisigSignerV2>` and a future `Engine<MultisigSignerV4>` cannot
/// be confused — "a V4 wallet ran an E′ ceremony" is a compile error, the same
/// compile-forced guarantee as `SoloSigner`'s uninhabited ceremony. The
/// reconciliation of the monomorphization objection (a per-version marker
/// monomorphizes `Engine<S>` per version, like a version const-generic would):
/// today the cost is zero (`SoloSigner` + `MultisigSignerV2` = two, identical to
/// the one-type world) and V4 is years out, whereas one type would need a
/// one-variant `SigningCeremony` enum *now* — coexistence machinery before
/// coexistence. §15.5 (a group *is* its version; one Engine = one group = one
/// version) makes the family shape what the version discipline already asserts.
///
/// Zero-sized; the group's key material never lives on the marker.
#[cfg(feature = "multisig")]
#[derive(Debug, Clone, Copy, Default)]
pub struct MultisigSignerV2;

#[cfg(feature = "multisig")]
impl private::Sealed for MultisigSignerV2 {}

#[cfg(feature = "multisig")]
impl EngineSignerKind for MultisigSignerV2 {
    /// The E′ ceremony's roles (`shekyl_multisig::ceremony`).
    type SigningCeremony = shekyl_multisig::Role;
}

// ----------------------------------------------------------------------------
// PR 5 — `Signer` trait surface (R11 (b), Phase 0h)
// ----------------------------------------------------------------------------
//
// Phase 0h binding form per `STAGE_1_PR_5_PENDING_TX_ENGINE.md` §4.
// C4α lands the trait + the V3.0 `LocalSigner` impl. The V3.x
// `SigningActor` / HW-wallet impls plug in additively via the
// `#[non_exhaustive]` discipline on `SignerError` (the Phase 0h
// pinned-error surface from C2α).

/// Context passed to [`Signer::sign_transfer`] describing the
/// transfer to be signed.
///
/// **Phase 1 stub.** V3.0 ships a placeholder shell with no
/// public construction or accessor surface; the actual fields
/// (FCMP++ membership-proof witness; hybrid-PQC signing context;
/// the pre-signing transaction skeleton; …) land in Phase 2a
/// when `shekyl-tx-builder` integration replaces the current
/// `build_pending_tx_in_state` stub body. The opaque-newtype
/// shape lets C4α's trait surface land without committing to the
/// final field set before Phase 2a's tx-builder integration
/// settles them.
///
/// The Phase-1-stub posture is what
/// `STAGE_1_PR_5_PENDING_TX_ENGINE.md` §4 Phase 0h's "Phase 1
/// deferral" explicitly authorizes — the trait-existence and the
/// spend-secret-locality contract are the segment-2g pin; the
/// precise method signature is finalized at Phase 1 commit-
/// decomposition (i.e., here / now).
#[derive(Debug)]
pub struct TransferSigningContext {
    /// Populated signing message (§3.4 / §3.9). Phase 2a-3 consumes
    /// this in `LocalSigner::sign_transfer` via `KeyEngine::sign_transaction`.
    pub(crate) tx: super::traits::key::TxToSign,
}

impl TransferSigningContext {
    /// Construct from an assembled [`TxToSign`](crate::engine::traits::key::TxToSign). Crate-internal only.
    pub(crate) fn from_tx(tx: super::traits::key::TxToSign) -> Self {
        Self { tx }
    }
}

/// Result of a successful [`Signer::sign_transfer`] call —
/// the signed transfer body ready for daemon submission.
///
/// **Phase 1 stub.** Like [`TransferSigningContext`], V3.0
/// ships a placeholder shell; Phase 2a replaces the empty
/// body bytes with the actual signed-tx serialization. The
/// opaque-newtype shape lets C5β's `submit` body land without
/// the body-shape needing to be settled before Phase 2a.
#[derive(Debug)]
pub struct SignedTransfer {
    /// Serialized signed-transaction bytes. Phase 1 stub
    /// matches the existing
    /// `build_pending_tx_in_state`
    /// behavior (`tx_bytes: Vec::new()`); Phase 2a's tx-builder
    /// integration replaces this with the actual on-wire body.
    pub(crate) tx_bytes: Vec<u8>,
    /// Per-tx secret scalar carried alongside the signed body so the
    /// submit path can persist it into `TxMetaBlock.tx_keys` at
    /// submit-accepted (WI-RPC-3 retention, `docs/api/wallet_rpc.yaml`
    /// OUTBOUND PREREQUISITE pin 1). Zeroize-on-drop; non-`Clone` —
    /// which also makes `SignedTransfer` itself non-`Clone`, keeping
    /// the secret single-copy through the pipeline. `Debug` is safe:
    /// [`shekyl_crypto_pq::TxKey`]'s impl is redacted.
    pub(crate) tx_key: shekyl_crypto_pq::TxKey,
}

impl SignedTransfer {
    /// Borrow the serialized signed-transaction bytes. Crate-
    /// internal accessor; C5β's `submit` body forwards them to
    /// `DaemonEngine::submit_tx`.
    #[allow(dead_code)]
    pub(crate) fn tx_bytes(&self) -> &[u8] {
        &self.tx_bytes
    }
}

/// Trait isolating spend-key access from the `PendingTxEngine`
/// build / submit pipeline.
///
/// Phase 0h binding form per
/// `STAGE_1_PR_5_PENDING_TX_ENGINE.md` §4 (R11 (b) segment-2b
/// closure). [`LocalSigner`] is the V3.0 default implementor;
/// V3.x adds [`Signer`] impls additively (HW-wallet adapter
/// landing as `HardwareSigner` per the segment-2b FOLLOWUPS
/// entry; the eventual `SigningActor` plugs in behind an
/// `ActorRef`-delegating impl — substitution-not-refactor at
/// the Stage 4 migration).
///
/// # Secret-locality contract (R11 (b) per `36-secret-locality.mdc`)
///
/// The [`Signer`] instance is the **sole holder** of spend
/// material at runtime. `LocalPendingTx` never touches the
/// `AllKeysBlob` directly — the build pipeline calls
/// [`sign_transfer`](Self::sign_transfer) with a context that
/// carries the structural pre-signing inputs (no secrets), and
/// the signer projects the signed output. This isolates spend-
/// key access from the rest of the pipeline so memory-disclosure
/// at any layer above the signer cannot reveal spend material.
///
/// # F3 sensitive-material discipline pin
///
/// Per `STAGE_1_PR_5_PENDING_TX_ENGINE.md` §5.6.5 F3 closure,
/// **[`Signer::Error`] and its `Debug` / `Display` projections
/// MUST NOT carry sensitive material** — spend-secret bytes,
/// intermediate signing scalars, partial-signature material,
/// HW-wallet device-side attestation challenges, or any
/// intermediate state that downstream review would classify as
/// `Zeroize`-required. Implementors structure their error types
/// so `Debug` projects only the discriminant plus non-sensitive
/// context; sensitive material returned by HW devices is wiped
/// from the `Error` structure (via `Zeroizing<…>` wrapping that
/// is consumed during `Error` construction, leaving the
/// outward-facing error free of secret material).
///
/// The trait bounds cannot syntactically enforce this — the
/// discipline is a documentation pin per §3.1 / F3 that
/// downstream `Signer` implementors MUST audit. Standard
/// `tracing` / `log` infrastructure routinely projects `Debug` /
/// `Display` to logs; an implementor whose error structure
/// carries device-side attestation challenges leaks via standard
/// logging.
///
/// # Trait bounds
///
/// - `Send + Sync + 'static`: matches the engine-trait pattern
///   so a `Signer` impl can be held behind `Arc<dyn Signer<Error
///   = E>>` if needed. The lifetime bound is uniform across PR
///   3 / PR 4 / PR 5's trait surfaces.
/// - `type Error: Into<SignerError>`: the implementor's local
///   error converts to the engine-wide [`SignerError`]
///   discriminant set (Phase 0h pinned by C2α). The orchestrator
///   sees `SignerError`; the implementor names its own type and
///   the `.into()` impl projects across the boundary.
pub trait Signer: Send + Sync + 'static {
    /// Implementor-specific error type that converts into the
    /// engine-wide [`SignerError`].
    ///
    /// **F3 sensitive-material discipline applies.** See the
    /// trait-level documentation. Audit each `Signer` impl's
    /// error type's `Debug` / `Display` projections — they MUST
    /// NOT carry spend-secret bytes, intermediate signing
    /// scalars, partial-signature material, or any other
    /// `Zeroize`-required state.
    type Error: Into<SignerError>;

    /// Sign the transfer described by `context`, returning the
    /// signed transfer body.
    ///
    /// **Phase 1 stub.** V3.0's [`LocalSigner`] impl returns
    /// an empty `SignedTransfer` regardless of context — matches
    /// the current `build_pending_tx_in_state` stub (the
    /// crate-internal free function in `engine::pending` that
    /// sets `tx_bytes: Vec::new()`). Phase 2a wires the actual
    /// `shekyl-tx-builder` integration against the implementor's
    /// key material.
    ///
    /// # Errors
    ///
    /// Returns the implementor's local `Error` type. The
    /// orchestrator converts via `.into()` to the engine-wide
    /// [`SignerError`]. Per F3, the projection MUST NOT carry
    /// sensitive material.
    fn sign_transfer(
        &self,
        context: TransferSigningContext,
    ) -> impl std::future::Future<Output = Result<SignedTransfer, Self::Error>> + Send;

    /// Write the key of the signed send `txid` where the signer keeps its
    /// keys, durably, before the send's journal row and its broadcast
    /// (Rick, 2026-12-29: key, then journal row, then broadcast). The
    /// submit calls it once per dispatch; a retried dispatch writes the
    /// same key again.
    ///
    /// # Errors
    ///
    /// [`TxKeyNotStored`](crate::engine::TxKeyNotStored): the key is not
    /// durably stored, and the submit sends nothing.
    fn store_tx_key(
        &self,
        txid: super::pending::TxHash,
        key: shekyl_crypto_pq::tx_key::StoredTxKey,
    ) -> impl std::future::Future<Output = Result<(), crate::engine::TxKeyNotStored>> + Send;
}

/// V3.0 default [`Signer`] implementor: a handle to the wallet's
/// `KeyActor`, which signs on the orchestrator's behalf.
///
/// Phase 0h binding form per `STAGE_1_PR_5_PENDING_TX_ENGINE.md`
/// §4 segment-2g closure, **as amended by Stage 2**
/// (`STAGE_2_KEY_ENGINE_ACTOR.md` §6 step 4). The signer no longer
/// holds `Arc<AllKeysBlob>`: the blob lives inside the
/// [`KeyActor`](super::key_actor::KeyActor), and the signer carries a
/// [`KeyEngineHandle`] clone. When Phase 2a wires real signing, the
/// body routes through the actor's `SignTransaction` message rather
/// than reaching into a local blob — the `SigningActor` substitution
/// the original Stage-1 note anticipated is now structural.
///
/// # Secret-locality
///
/// The `key: KeyEngineHandle` field is `pub(crate)`. The handle
/// reaches secret material only by message-passing to the actor;
/// there is no `&AllKeysBlob` reachable through it. This is a
/// strictly stronger secret-locality posture than the Stage-1
/// `Arc<AllKeysBlob>` field (which exposed the blob to anything
/// holding the signer): the spend secret is confined to the actor
/// task per `36-secret-locality.mdc` and the engine-isolation
/// property of `16-architectural-inheritance.mdc`.
///
/// # Not `Debug`
///
/// [`LocalSigner`] does NOT derive `Debug`. The held
/// [`KeyEngineHandle`] transitively reaches the actor's
/// `AllKeysBlob` and a view-secret projection; neither implements
/// `Debug`, per
/// [`35-secure-memory.mdc`](https://github.com/shekyl/shekyl-core/blob/dev/.cursor/rules/35-secure-memory.mdc).
/// Wrapping orchestrator types (the engine top-level struct;
/// `LocalPendingTx`'s eventual Debug impl) project the signer
/// as a redacted placeholder rather than including its `Debug`
/// transitively.
pub struct LocalSigner {
    /// Handle to the wallet's `KeyActor`. `KeyEngineHandle` is
    /// `Clone` (it wraps an `ActorRef` plus `Arc`'d public/secret
    /// projections), so the engine shares the one actor with the
    /// signer by cloning the handle — no secret bytes are copied and
    /// no `&AllKeysBlob` is exposed.
    pub(crate) key: KeyEngineHandle,
}

impl LocalSigner {
    /// Construct a [`LocalSigner`] from a clone of the engine's
    /// [`KeyEngineHandle`]. Crate-internal: only the engine's open /
    /// construct pipeline calls this; external `Signer` impls are
    /// independent.
    pub(crate) fn new(key: KeyEngineHandle) -> Self {
        Self { key }
    }
}

impl Signer for LocalSigner {
    type Error = SignerError;

    async fn sign_transfer(
        &self,
        context: TransferSigningContext,
    ) -> Result<SignedTransfer, Self::Error> {
        let expected_tree_depth = context.tx.fcmp_plus_plus_context.tree.tree_depth;
        let signatures = self
            .key
            .sign_transaction(context.tx)
            .await
            .map_err(SignerError::from)?;

        debug_assert_eq!(signatures.tree_depth, expected_tree_depth);

        let bulletproof = shekyl_bulletproofs::Bulletproof::read_plus(
            &mut signatures.bulletproof_plus.as_slice(),
        )
        .map_err(|_| SignerError::Internal {
            fault: SignerFault::BulletproofParse,
        })?;

        let wire_input = shekyl_tx_builder::WireEncodeInput {
            extra_inputs: Vec::new(),
            key_images: signatures
                .per_input
                .iter()
                .map(|i| *i.key_image.as_bytes())
                .collect(),
            output_amounts: vec![0; signatures.output_keys.len()],
            output_keys: signatures.output_keys,
            view_tags: signatures.view_tags,
            tx_extra: signatures.tx_extra,
            fee: signatures.fee,
            enc_amounts: signatures.enc_amounts,
            enc_labels: signatures.enc_labels,
            out_commitments: signatures.out_commitments,
            pseudo_outs: signatures.per_input.iter().map(|i| i.pseudo_out).collect(),
            bulletproof,
            reference_block: signatures.reference_block,
            fcmp_proof: signatures.fcmp_proof,
            pqc_auths: signatures
                .per_input
                .iter()
                .map(|i| i.pqc_auth.clone())
                .collect(),
            // `signatures.tree_depth` is the FCMP++ layer count `L`; the encoder
            // serializes the consensus `curve_trees_tree_depth = L - 1`.
            fcmp_layers: signatures.tree_depth,
        };

        Ok(SignedTransfer {
            tx_bytes: encode_signed(&wire_input)?,
            tx_key: signatures.tx_key,
        })
    }

    /// The key owner writes it to its own file
    /// ([`KeyEngineHandle::store_tx_key`]).
    async fn store_tx_key(
        &self,
        txid: super::pending::TxHash,
        key: shekyl_crypto_pq::tx_key::StoredTxKey,
    ) -> Result<(), crate::engine::TxKeyNotStored> {
        self.key.store_tx_key(txid, key).await
    }
}

/// The signed transaction's bytes. A refusal is the builder's own fault, as
/// it is on every other path that encodes a spend.
pub(super) fn encode_signed(
    wire: &shekyl_tx_builder::WireEncodeInput,
) -> Result<Vec<u8>, SignerError> {
    shekyl_tx_builder::encode_final_tx(wire).map_err(|e| {
        tracing::debug!(error = %e, "the transaction builder refused the final encoding");
        SignerError::Sign(e.fault())
    })
}

#[cfg(test)]
mod tests {
    //! `Signer` / `LocalSigner` regression tests, as amended by
    //! Stage 2 (`STAGE_2_KEY_ENGINE_ACTOR.md` §6 step 4).
    //!
    //! Coverage scope:
    //!
    //! - `local_signer_holds_handle_not_blob` — replaces the Stage-1
    //!   `local_signer_holds_keys` `Arc<AllKeysBlob>` refcount test.
    //!   The secret-locality invariant is now structural: the signer
    //!   holds a [`KeyEngineHandle`], and dropping the engine's own
    //!   handle clone does **not** stop the actor while the signer's
    //!   clone is alive. Liveness is asserted via an actor-routed
    //!   `sign_transaction` `ask` (not `account_public_address`, which
    //!   is projection-served and would pass even after actor stop).
    //! - `local_signer_phase1_stub_succeeds` — the Phase 1 stub
    //!   returns `Ok` for any well-formed context.
    //!
    //! Each test spawns a real [`KeyActor`](super::super::key_actor::KeyActor)
    //! over a real [`AllKeysBlob`]. The actor runs on a runtime of its own
    //! (`OWNERSHIP_ROUND.md` `OW-R3`); these are `#[tokio::test]`s because
    //! they await its replies.
    use super::*;
    use crate::engine::error::KeyEngineError;
    use crate::engine::traits::key::{FcmpPlusPlusContext, FeeDirective, KeyEngine, TxToSign};
    use shekyl_crypto_pq::account::{rederive_account, AllKeysBlob, Network, MASTER_SEED_BYTES};
    use shekyl_tx_builder::TreeContext;

    /// Deterministic test seed. Distinct from
    /// `DEFAULT_TEST_SEED` (daemon-side, 32 bytes) and from
    /// `PROPERTY_TEST_MASTER_SEED` (`local_refresh` producer-side)
    /// so signer-side tests do not share derivation state with
    /// other fixtures. `seed[i] = (i * 11) ^ 0x9E` deterministic.
    const SIGNER_TEST_MASTER_SEED: [u8; MASTER_SEED_BYTES] = {
        let mut seed = [0u8; MASTER_SEED_BYTES];
        let mut i: u8 = 0;
        while (i as usize) < MASTER_SEED_BYTES {
            seed[i as usize] = i.wrapping_mul(11) ^ 0x9E;
            i += 1;
        }
        seed
    };

    fn deterministic_keys() -> AllKeysBlob {
        rederive_account(&SIGNER_TEST_MASTER_SEED, Network::Regtest)
            .expect("rederive_account against a regtest master seed")
    }

    fn empty_tx_to_sign() -> TxToSign {
        use shekyl_address::Network;
        TxToSign {
            network: Network::Mainnet,
            inputs: Vec::new(),
            outputs: Vec::new(),
            fcmp_plus_plus_context: FcmpPlusPlusContext {
                tree: TreeContext {
                    reference_block: shekyl_types::BlockHash::NULL,
                    tree_root: shekyl_types::CurveTreeRoot::from_bytes([0; 32]),
                    tree_depth: 1,
                },
            },
            fee: FeeDirective {
                fee_no_change: 0,
                fee_with_change: Some(0),
            },
            signer: crate::engine::key_actor::key_set::KeySet::Principal,
        }
    }

    #[tokio::test]
    async fn local_signer_holds_handle_not_blob() {
        // The engine builds the handle, then hands the signer a clone
        // (mirrors `assemble`: `LocalSigner::new(key.clone())`).
        let engine_handle = KeyEngineHandle::spawn_test_store(
            crate::engine::local_keys::CheckedKeys::check(deterministic_keys())
                .expect("a seed derives a valid spend key"),
            crate::engine::key_actor::key_set::ExitKeySets::none(),
            crate::engine::prover_owner::ProverHandle::spawn(),
        );
        let signer = LocalSigner::new(engine_handle.clone());

        // Dropping the engine's own clone must NOT stop the actor: the
        // signer's clone keeps it alive. Use an actor-routed `ask`
        // (`sign_transaction`), not `account_public_address` (projection-
        // served and would still resolve after actor stop).
        drop(engine_handle);
        let err = signer
            .key
            .sign_transaction(empty_tx_to_sign())
            .await
            .expect_err("empty inputs are rejected by the live actor");
        assert!(
            matches!(err, KeyEngineError::Primitive { .. }),
            "expected primitive rejection from live actor, got {err:?}",
        );
    }

    #[tokio::test]
    async fn local_signer_sign_transfer_rejects_empty_inputs() {
        let signer = LocalSigner::new(KeyEngineHandle::spawn_test_store(
            crate::engine::local_keys::CheckedKeys::check(deterministic_keys())
                .expect("a seed derives a valid spend key"),
            crate::engine::key_actor::key_set::ExitKeySets::none(),
            crate::engine::prover_owner::ProverHandle::spawn(),
        ));
        let context = TransferSigningContext::from_tx(empty_tx_to_sign());
        let err = signer
            .sign_transfer(context)
            .await
            .expect_err("empty TxToSign cannot be signed");
        assert!(matches!(
            err,
            SignerError::Internal {
                fault: SignerFault::Primitive
            }
        ));
    }
}
