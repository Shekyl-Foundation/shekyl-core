// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `LocalKeys`: the M3a in-process implementor of [`KeyEngine`].
//!
//! Per [`docs/design/STAGE_1_PR_3_KEY_ENGINE.md`] §4.1, `LocalKeys` is
//! the Stage 1 production implementor of the [`KeyEngine`] trait surface.
//! It owns the wallet's [`AllKeysBlob`] privately and exposes the
//! workflow-shape operations the orchestrator consumes — without any
//! per-output secret material crossing the trait boundary.
//!
//! # State shape
//!
//! `LocalKeys` holds three fields:
//!
//! - [`LocalKeys::keys`] (`AllKeysBlob`): the wallet's complete key material.
//!   `AllKeysBlob` is `ZeroizeOnDrop`; secrets are wiped when `LocalKeys`
//!   is dropped.
//! - the wallet's [`Scanner`], built once by [`CheckedKeys::check`] from the
//!   checked spend point and the view and spend secrets. The scan of a
//!   block, one transaction a step, runs here
//!   ([`LocalKeys::scan_transaction`]), so no other owner holds a copy of
//!   those secrets (`OWNERSHIP_ROUND.md` `OW-F7`).
//! - the account's public address, cached at construction for the
//!   in-thread `KeyEngine` impl, which tests and benches build.
//!
//! Change is paid the `spend_pk` bytes. The decompressed spend point is
//! taken once, by [`CheckedKeys::check`], which builds the scanner from it.
//! Signing does not decompress it.
//!
//! # Primary-account spend contract (FA-2)
//!
//! The scanner claims an output when the recovered spend key
//! `B' = O - ho*G - y*T` equals the wallet's primary spend public key
//! `D = b*G` (`AllKeysBlob::spend_pk`). Signing uses the matching witness
//! `x = ho + b` — the **base** spend key, **no claim offset** — via
//! [`SignerSecrets::source_secrets_bundle`]. (A witness of
//! `x = ho + b + m₀` has no matching `m₀·G` in the on-chain output key and
//! breaks the SAL open; see `output_claim` module docs. The `m₀`
//! derivation is retained genesis-locked only as the future multi-account
//! substrate, with no V3.0 production caller.)
//!
//! # Output handles
//!
//! [`LocalKeys::output_handles`] derives the handles of one bounded batch
//! of detected outputs ([`OutputPositions`]) from the view secret. It is
//! the body of the key owner's handle step
//! ([`DeriveOutputHandles`](super::key_actor::DeriveOutputHandles)); the
//! merge writes the handles on the outputs' rows and signing names an
//! input by its handle.
//!
//! # Stage-4 swap-in
//!
//! At Stage 4, `LocalKeys` is replaced by `ActorRef<KeyActor>` at
//! `KeyEngine` bound sites. `LocalKeys` itself is deleted; its state
//! aggregate becomes the actor's owned state. Trait method signatures
//! do not change.
//!
//! # Signing
//!
//! A send is signed in three steps: the key owner's half
//! ([`prepare_tx`](super::sign_bridge::prepare_tx)), the prover's proof, and
//! the key owner's authorizations over the assembled wire
//! ([`authorize_tx`](super::sign_bridge::authorize_tx)), driven by the key
//! owner's handle
//! ([`KeyEngine::sign_transaction`](super::traits::key::KeyEngine::sign_transaction)
//! on [`KeyEngineHandle`](super::key_actor::KeyEngineHandle)).
//! The in-thread `KeyEngine` impl, which tests and benches build, composes
//! the same steps on the caller's thread (`sign_bridge::sign_tx`).
//!
//! [`docs/design/STAGE_1_PR_3_KEY_ENGINE.md`]: ../../../../../docs/design/STAGE_1_PR_3_KEY_ENGINE.md
//! [`KeyEngine`]: super::traits::key::KeyEngine

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::Scalar;
use shekyl_crypto_pq::account::AllKeysBlob;
use shekyl_crypto_pq::derivation::derive_output_secrets;
use shekyl_crypto_pq::handle::{derive_output_handle, OutputHandle};
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_crypto_pq::keys::{MlKem768DecapKey, SpendSecret, ViewSecret};
use shekyl_crypto_pq::output::recover_combined_ss;
use shekyl_scanner::{ScanError, ScanOutcome, Scanner, TxToScan, ViewPair};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::error::{KeyEngineError, KeyError};
use super::traits::key::{OutputPosition, OutputPositions, SourceSecretsBundle};

/// The M3a in-process `KeyEngine` implementor.
///
/// See the module-level docstring for the structural rationale.
///
/// **Visibility.** `pub` for the same reason
/// [`super::ledger_owner::LedgerHandle`] is `pub`: the bench surface
/// (gated behind `bench-internals`) names this type as the
/// `KeyEngine` implementor in the
/// `engine_trait_bench_key_account_public_address{,_iai}` pair.
/// Field access remains private; method access on the type is
/// `pub(crate)` for inherent methods and gated by the `pub(crate)
/// trait KeyEngine` for trait methods.
///
/// **Constructor scope.** In production builds (without the
/// `bench-internals` feature enabled), the type has no public
/// constructor — `from_keys_blob` is `pub(crate)` and the
/// test/bench helper `LocalKeys::from_test_seed` is gated by
/// `#[cfg(any(test, feature = "bench-internals"))]`. When the
/// `bench-internals` feature IS enabled (an internal-use-only
/// feature flag, gated for benches), the `from_test_seed`
/// constructor becomes `pub` to let the bench compilation unit
/// build a deterministic fixture. This pattern matches
/// `LedgerHandle::populate_for_bench`
/// exactly: bench-only `pub` widening under a feature flag the
/// public API contract explicitly disclaims.
pub struct LocalKeys {
    /// Wallet key material, checked ([`CheckedKeys`]) and private, so
    /// nothing replaces it with a key that was not. `AllKeysBlob` is
    /// `ZeroizeOnDrop` so this field is wiped on drop.
    keys: AllKeysBlob,

    /// The wallet's scanner, built from `keys` by [`CheckedKeys::check`].
    /// It holds its own copies of the view scalar, the X25519 and ML-KEM
    /// decapsulation keys and the spend secret, all wiped on drop and by
    /// [`Self::wipe`].
    scanner: Scanner,

    /// Cached account-level public address material. Returned by
    /// reference from the in-thread key engine's `account_public_address`,
    /// which only tests and the bench surface build.
    #[cfg(any(test, feature = "bench-internals"))]
    account_public_address: super::traits::key::AccountPublicAddress,
}

/// Key material whose spend public key is a prime-order point: the only
/// key material [`LocalKeys`] and the key actor
/// ([`KeyEngineHandle::spawn`](super::key_actor::KeyEngineHandle::spawn))
/// take.
///
/// Signing pays a send's change to [`AllKeysBlob::payment_recipient`],
/// whose spend point is these bytes as they are. That is sound only for a
/// prime-order point, whose encoding is its own compression. The check is
/// made here, once, by the only constructor, [`Self::check`], so no path
/// into the key engine can skip it. The check also builds the wallet's
/// [`Scanner`] from the point, so the key is not decompressed again. Create
/// and open make the check right after they derive the keys, and refuse
/// with [`KeyError::SpendKeyNotPrimeOrder`] or [`KeyError::Primitive`]. The
/// blob and the scanner wipe on drop, so a refused one is wiped when it
/// drops.
pub(crate) struct CheckedKeys {
    keys: AllKeysBlob,
    scanner: Scanner,
}

impl CheckedKeys {
    /// `keys`, if its spend public key is a prime-order point
    /// (`SpendPublicKey::prime_order_point`), with the wallet's scanner
    /// built from them.
    ///
    /// # Errors
    ///
    /// [`KeyError::SpendKeyNotPrimeOrder`] when the spend key is not a
    /// prime-order point. [`KeyError::Primitive`] when the scanner cannot be
    /// built: the view secret is not a canonical scalar, or the ML-KEM
    /// decapsulation key does not parse. Derivation produces neither, so
    /// either is a bug in the derivation, not a damaged file.
    pub(crate) fn check(keys: AllKeysBlob) -> Result<Self, KeyError> {
        let spend_point = Self::point_of(&keys)?;
        let scanner = Self::scanner_of(&keys, spend_point)?;
        Ok(Self { keys, scanner })
    }

    /// The wallet's scanner: the view pair (spend point, view scalar, X25519
    /// and ML-KEM decapsulation keys) and the spend secret, each a fresh
    /// wiped-on-drop copy.
    ///
    /// The view scalar is decoded with `Scalar::from_canonical_bytes`, which
    /// refuses non-canonical bytes rather than reducing them to another
    /// scalar ([`30-cryptography`](../../../../../.cursor/rules/30-cryptography.mdc)).
    /// The X25519 secret is the view secret's bytes: the wallet's view secret
    /// is its X25519 private scalar.
    fn scanner_of(keys: &AllKeysBlob, spend_point: EdwardsPoint) -> Result<Scanner, KeyError> {
        let view_bytes = keys.view_sk.as_canonical_bytes();
        let view_scalar = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_canonical_bytes(*view_bytes)).ok_or(
                KeyError::Primitive {
                    detail: "the view secret is not a canonical scalar",
                },
            )?,
        );
        let x25519_sk = Zeroizing::new(*view_bytes);
        let ml_kem_dk = Zeroizing::new(keys.ml_kem_dk.as_canonical_bytes().to_vec());
        let pair = ViewPair::new(spend_point, view_scalar, x25519_sk, ml_kem_dk).map_err(|_| {
            KeyError::Primitive {
                detail: "the view pair refused the derived keys",
            }
        })?;
        Ok(Scanner::new(
            pair,
            Zeroizing::new(*keys.spend_sk.as_canonical_bytes()),
            keys.claim_anchor(),
        ))
    }

    /// The spend public key as the prime-order point [`Self::check`] stores.
    ///
    /// # Errors
    ///
    /// [`KeyError::SpendKeyNotPrimeOrder`] when the bytes are not one.
    pub(crate) fn point_of(keys: &AllKeysBlob) -> Result<EdwardsPoint, KeyError> {
        keys.spend_pk
            .prime_order_point()
            .map_err(|_| KeyError::SpendKeyNotPrimeOrder)
    }

    /// The checked key material.
    pub(crate) fn keys(&self) -> &AllKeysBlob {
        &self.keys
    }
}

impl LocalKeys {
    /// The wallet's key material, read only.
    pub(crate) fn keys(&self) -> &AllKeysBlob {
        &self.keys
    }

    /// Wipe the key material and the scanner's copies of it in place (the
    /// key actor's `on_stop`).
    pub(crate) fn wipe(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.keys);
        zeroize::Zeroize::zeroize(&mut self.scanner);
    }

    /// Scan one transaction of a block for the wallet's outputs
    /// ([`Scanner::scan_transaction_with_cancel`]), stopping between two
    /// outputs once `cancel` is cancelled. The body of the key owner's scan
    /// step ([`ScanTransaction`](super::key_actor::ScanTransaction)).
    ///
    /// # Errors
    ///
    /// The scanner's refusal of a malformed transaction.
    pub(crate) fn scan_transaction(
        &self,
        tx: &TxToScan,
        cancel: &CancellationToken,
    ) -> Result<ScanOutcome, ScanError> {
        self.scanner
            .scan_transaction_with_cancel(tx, &mut || cancel.is_cancelled())
    }

    /// The handle of each output in `positions`, in order: one per
    /// position ([`output_handles_under`]).
    pub(crate) fn output_handles(&self, positions: &OutputPositions) -> Vec<OutputHandle> {
        output_handles_under(self.keys.view_sk.as_canonical_bytes(), positions.as_slice())
    }

    /// Construct a [`LocalKeys`] from fully-derived, checked key material
    /// ([`CheckedKeys`]).
    ///
    /// Production constructor — called by
    /// [`KeyActor`](super::key_actor::KeyActor)'s `on_start` with a keys
    /// blob re-derived from the master seed via
    /// [`shekyl_crypto_pq::account::rederive_account`].
    ///
    /// Caches the account-public-address aggregate and returns. The
    /// scanner was built when the blob became [`CheckedKeys`], so
    /// construction does not decompress the spend key again. The signing
    /// path reads the bytes.
    pub(crate) fn from_keys_blob(keys: CheckedKeys) -> Self {
        let CheckedKeys { keys, scanner } = keys;
        Self {
            #[cfg(any(test, feature = "bench-internals"))]
            account_public_address: super::traits::key::AccountPublicAddress {
                pqc_public_key: keys.pqc_public_key.to_vec(),
                classical_address_bytes: keys.classical_address_bytes.to_vec(),
            },
            keys,
            scanner,
        }
    }

    /// Test-only constructor: derive a wallet from a 32-byte seed on
    /// the testnet.
    ///
    /// Drives [`shekyl_crypto_pq::account::account_from_seed`] with
    /// `Network::Testnet` — the derivation every wallet runs. Produces
    /// a deterministic [`LocalKeys`] suitable for unit tests.
    ///
    /// Also available to bench targets via the `bench-internals` feature
    /// (`#[cfg(any(test, feature = "bench-internals"))]`) so the
    /// `engine_trait_bench_key_account_public_address{,_iai}` pair can
    /// construct a `LocalKeys` fixture without widening the production
    /// surface. Same Path-A discipline as
    /// `benches/common/engine_fixture.rs` applies: bench targets reuse
    /// the test constructor through a narrow feature gate, but the
    /// constructor stays `pub(crate)` and the visibility expansion is
    /// confined to the `bench-internals` feature.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn from_test_seed(seed: [u8; 32]) -> Self {
        use shekyl_crypto_pq::account::{account_from_seed, Network};

        let (_master_seed, blob) = account_from_seed(&seed, Network::Testnet)
            .expect("test derivation succeeds for a testnet seed");
        Self::from_keys_blob(CheckedKeys::check(blob).expect("a seed derives a valid spend key"))
    }

    /// The wallet's own keys as a spend's signer ([`SignerSecrets`]).
    pub(crate) fn signer_secrets(&self) -> SignerSecrets<'_> {
        SignerSecrets {
            view_sk: &self.keys.view_sk,
            ml_kem_dk: &self.keys.ml_kem_dk,
            spend_sk: &self.keys.spend_sk,
        }
    }
}

/// The secrets of the key set a spend's inputs are owned under: the
/// wallet's own, or one slot's exit keys
/// ([`KeySet`](super::key_actor::key_set::KeySet)). Borrowed inside the key owner for
/// one signing and never sent.
pub(crate) struct SignerSecrets<'a> {
    pub(crate) view_sk: &'a ViewSecret,
    pub(crate) ml_kem_dk: &'a MlKem768DecapKey,
    pub(crate) spend_sk: &'a SpendSecret,
}

impl SignerSecrets<'_> {
    /// The handle of the output at `(tx_hash, output_index)` under this key
    /// set's view secret.
    pub(crate) fn output_handle(
        &self,
        tx_hash: &shekyl_types::TxHash,
        output_index: u64,
    ) -> shekyl_crypto_pq::handle::OutputHandle {
        derive_output_handle(self.view_sk.as_canonical_bytes(), tx_hash, output_index)
    }

    /// Re-derive the per-input [`SourceSecretsBundle`] from the
    /// on-chain hybrid ciphertext and the engine-owned spend-secret
    /// material — the M3b D1 Layer-2 derivation per
    /// [`STAGE_1_PR_3_MIGRATION_PLAN.md`] §3.2.1.
    ///
    /// Composes the Layer-1 transform-shaped primitive
    /// [`recover_combined_ss`] (which performs hybrid X25519 +
    /// ML-KEM-768 re-decap and HKDF-SHA-512 combination on the
    /// view-side secret material the engine owns) with the
    /// state-shaped derivation chain that produces a
    /// `sign_transaction`-ready bundle:
    ///
    /// 1. **Layer 1 — `combined_ss`** ← `recover_combined_ss(view_x25519_sk,
    ///    ml_kem_dk, ciphertext)`. Pure crypto; no engine state. Errors
    ///    propagate as
    ///    [`KeyEngineError::SourceCiphertextDecapsulationFailed`]
    ///    (low-order point, decap failure, malformed ciphertext bytes
    ///    — every case modelled as corrupted or tampered persisted
    ///    state per that variant's docstring).
    /// 2. **Per-output secrets** ← `derive_output_secrets(combined_ss,
    ///    output_index)`. HKDF-SHA-512 expansion keyed by
    ///    `combined_ss` and bound to the output's position. Returns
    ///    `(ho, y, z, k_amount, ...)`; this method consumes the first
    ///    three (the bundle's secret triple) and discards the rest
    ///    (the discarded fields wipe via `OutputSecrets`'s
    ///    `ZeroizeOnDrop` impl when the local binding is dropped).
    /// 3. **Per-input spend scalar** ← `x = ho + b` where `b` is the
    ///    engine-owned account spend secret. **No claim offset:** outputs are
    ///    paid to the base spend key `D = b·G`, so the SAL opening
    ///    `O = x·G + y·T` and the key image `KI = x·Hp(O)` both bind to `b`
    ///    (an `m₀` term would have no matching `m₀·G` in `O`). Computed with
    ///    `Scalar` arithmetic in canonical encoding; the result's
    ///    little-endian byte form is the bundle's
    ///    [`SourceSecretsBundle::spend_key_x`] field.
    /// 4. **Bundle assembly.** `(spend_key_x, spend_key_y, commitment_mask,
    ///    combined_ss, output_index)` packed into the
    ///    [`SourceSecretsBundle`] return value, with each
    ///    secret-bearing field wrapped in [`Zeroizing`] per
    ///    `35-secure-memory.mdc`.
    ///
    /// # Determinism
    ///
    /// For a fixed engine state (same view secret, ML-KEM dk, spend
    /// secret), the same `(source_ciphertext, output_index)` pair always
    /// produces the same bundle bytes.
    /// This is the byte-identical-derivation property that M3b's
    /// commit-8 property test pins.
    ///
    /// # Memory hygiene
    ///
    /// - All cryptographic intermediates (the recovered combined
    ///   secret, the per-output `OutputSecrets`, the `b`-scalar
    ///   derivation, the `m_i` scalar, the assembled `x`-scalar)
    ///   live in stack frames that wipe on drop via `Zeroize` /
    ///   `ZeroizeOnDrop` discipline. The returned bundle owns
    ///   the externally-visible secret bytes; the implementor's
    ///   stack frame retains nothing.
    /// - The 64-byte combined shared secret is copied into a
    ///   `Zeroizing<Vec<u8>>` for the bundle (`SharedSecret` itself
    ///   wipes when its local binding drops; the bundle's copy wipes
    ///   when the bundle drops).
    ///
    /// # `pub(crate)`
    ///
    /// Method is `pub(crate)` because (a) [`SourceSecretsBundle`] and
    /// [`KeyEngineError`] are themselves `pub(crate)` per the M3a
    /// Round 4a visibility decision, and (b) the only legitimate
    /// consumers are inside `shekyl-engine-core` —
    /// the sign path (M3b commit 7+) and the
    /// byte-identical-derivation property test (M3b commit 8). No
    /// out-of-crate caller has a use case for this primitive.
    ///
    /// [`STAGE_1_PR_3_MIGRATION_PLAN.md`]: ../../../../../docs/design/STAGE_1_PR_3_MIGRATION_PLAN.md
    /// [`recover_combined_ss`]: shekyl_crypto_pq::output::recover_combined_ss
    /// [`SourceSecretsBundle`]: super::traits::key::SourceSecretsBundle
    pub(crate) fn source_secrets_bundle(
        &self,
        source_ciphertext: &HybridCiphertext,
        output_index: u64,
    ) -> Result<SourceSecretsBundle, KeyEngineError> {
        let combined_ss = recover_combined_ss(
            self.view_sk.as_canonical_bytes(),
            self.ml_kem_dk.as_canonical_bytes(),
            &source_ciphertext.x25519,
            &source_ciphertext.ml_kem,
        )?;

        let secrets = derive_output_secrets(&combined_ss.0, output_index);

        // Engine-owned per-input spend scalar `x = ho + b`.
        //
        // This MUST equal the key-image spend scalar — `compute_output_key_image`
        // (shekyl-crypto-pq) computes `KI = (ho + b)·Hp(O)`, no offset — and it
        // MUST satisfy the SAL output-key opening `O = x·G + y·T`. The on-chain
        // output key is `O = ho·G + B + y·T` where `B` is the *base* spend key
        // `b·G`: the primary address publishes the base key (no offset), so
        // senders/miners pay to `b·G` (a miner constructing a coinbase has no
        // way to add a view-secret-derived offset). Hence `x·G = O − y·T = (ho + b)·G`.
        //
        // A pre-existing `+ m₀` term (the residual CryptoNote subaddress offset)
        // overshot every *real*, scanner-derived spend by `m₀·G`, so the SAL
        // `OpenedInputTuple::open` failed (`(x·G + y·T) ≠ O~`). It survived
        // because every prior test fed a synthetic `(x, y)` that satisfied the
        // relation by construction; this is the first scanner-derived spend.
        // Each intermediate `Scalar` is wrapped in `Zeroizing<…>` so the
        // canonical-byte materializations the operation goes through
        // wipe on drop alongside the bundle's external view of `x`.
        let ho_scalar: Zeroizing<Scalar> = Zeroizing::new(
            Option::from(Scalar::from_canonical_bytes(secrets.ho))
                .expect("ho from wide_reduce is always canonical (per derive_output_secrets)"),
        );
        let b_scalar: Zeroizing<Scalar> = Zeroizing::new(Scalar::from_bytes_mod_order(
            *self.spend_sk.as_canonical_bytes(),
        ));
        let x_scalar: Zeroizing<Scalar> = Zeroizing::new(*ho_scalar + *b_scalar);
        let spend_key_x = Zeroizing::new(x_scalar.to_bytes());

        Ok(SourceSecretsBundle {
            spend_key_x,
            spend_key_y: Zeroizing::new(secrets.y),
            commitment_mask: Zeroizing::new(secrets.z),
            combined_ss: Zeroizing::new(combined_ss.0.to_vec()),
            output_index,
        })
    }
}

/// The handle of each position under `view_secret`, in order: one
/// [`derive_output_handle`] per position, and a reply exactly as long as
/// its input.
///
/// A function of its own so the merge-projection bench
/// (`merge_projection_bench`) counts the same loop the key owner runs.
pub(crate) fn output_handles_under(
    view_secret: &[u8; 32],
    positions: &[OutputPosition],
) -> Vec<OutputHandle> {
    positions
        .iter()
        .map(|(tx_hash, index)| derive_output_handle(view_secret, tx_hash, index.to_raw()))
        .collect()
}

/// The in-thread key engine, for tests and the bench surface only: it
/// proves on the caller's thread ([`super::sign_bridge::sign_tx`]). The
/// wallet signs through [`KeyEngineHandle`](super::key_actor::KeyEngineHandle),
/// whose proofs run on the prover (`OWNERSHIP_ROUND.md` package 3).
#[cfg(any(test, feature = "bench-internals"))]
impl super::traits::key::KeyEngine for LocalKeys {
    type Error = KeyEngineError;

    fn account_public_address(&self) -> &super::traits::key::AccountPublicAddress {
        &self.account_public_address
    }

    async fn sign_transaction(
        &self,
        tx: super::traits::key::TxToSign,
    ) -> Result<super::traits::key::TxSignatures, Self::Error> {
        super::sign_bridge::sign_tx(self, &super::key_actor::key_set::ExitKeySets::none(), &tx)
    }
}

#[cfg(test)]
#[path = "local_keys_tests.rs"]
mod tests;
