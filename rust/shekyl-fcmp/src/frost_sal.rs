// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The FROST spend-auth-and-linkability (SAL) leg of an Option E′ multisig
//! spend, as a thin layer over `shekyl_frost`'s own signing machines.
//!
//! A multisig output's key is `O = x·G + y·T` with `x = ho + b`, which every
//! member computes, and `y = y_group + y_kem`. `y_group` is shared M-of-N
//! by Shamir over the Ed25519 scalar field; `y_kem` is the output's public
//! tweak, recovered by every member from the output's group KEM secret.
//! The SAL proves knowledge of `x` and `y` for the rerandomized output
//! `O~ = O + r_o·T`, so the FROST group key the machines sign under is
//! `(y_group + y_kem + r_o)·T`: the member's keys offset by `y_kem − o_blind`.
//!
//! Three things live here:
//!
//! - [`dealer_split`] samples `y_group` and splits it for a new group;
//!   [`threshold_keys`] turns one member's stored share back into
//!   `ThresholdKeys<Ed25519T>`, refusing a share set that does not open the
//!   address's `Y_group`.
//! - [`SalSigningParams`] is what every signer builds for one input from
//!   the intent: the output, its rerandomization (from the input's seed),
//!   the transaction's `tx_signable`, and the member-known scalars `x` and
//!   `y_kem`. The same inputs give the same value, so every signer's
//!   [`SalAlgorithm`] has one transcript.
//! - [`preprocess`], [`hold`], [`HeldSession::resume`], [`sign`] and
//!   [`complete`] drive the machines. [`SalSignMachine`] exists only through
//!   [`preprocess`] or [`HeldSession::resume`], and both offset the keys and
//!   check that they open the rerandomized output, so the `SalAlgorithm`
//!   contract ("the keys are already offset; undefined behavior if not") is
//!   met by construction. The machine is not `shekyl_frost`'s: that type's
//!   `cache` and `from_cache` are not methods of this one.
//! - A round-1 state that has to wait for other members is a
//!   [`HeldSession`]: the cached seed together with the parameters and keys
//!   it was made under. `shekyl_frost`'s `from_cache` ignores the
//!   parameters (its nonces are a hash of the seed and the share), so a seed
//!   resumed under other parameters would sign one nonce twice and reveal
//!   the share. The only resume is [`HeldSession::resume`], which feeds
//!   `from_cache` the parameters and keys the session holds.
//!
//! Nonce custody is the machine's: `shekyl_frost` hedges each nonce with
//! the secret share and binds every signer's nonces to the whole signing
//! set (FROST's binding factor). Nothing here sees a nonce.
//!
//! Signing under a public additive tweak of the group key is standard, but
//! its soundness here is a Phase 6 review question
//! (`docs/design/V3_1_MULTISIG_RUST_ENGINE.md` §0.5), not a settled one.

use std::collections::HashMap;
use std::fmt;

use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, OsRng, RngCore, SeedableRng};
use shekyl_ciphersuite::group::{ff::PrimeField, Group, GroupEncoding};
use shekyl_ciphersuite::Ciphersuite;
use shekyl_ed25519::{EdwardsPoint, Scalar};
use shekyl_frost::dkg::Interpolation;
use shekyl_frost::sign::{
    AlgorithmMachine, AlgorithmSignMachine, AlgorithmSignatureMachine, CachedPreprocess,
    PreprocessMachine, SignMachine, SignatureMachine, Writable,
};
use transcript::{RecommendedTranscript, Transcript};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use shekyl_fcmp_proofs::sal::multisig::{Ed25519T, SalAlgorithm};
use shekyl_fcmp_proofs::sal::{RerandomizedOutput, SpendAuthAndLinkability};
use shekyl_fcmp_proofs::Output;
pub use shekyl_frost::sign::{Preprocess, SignatureShare};
pub use shekyl_frost::{FrostError, Participant, ThresholdKeys, ThresholdParams};
use shekyl_types::TxSignableHash;

use shekyl_crypto_pq::multisig::{MAX_MULTISIG_PARTICIPANTS, MIN_MULTISIG_THRESHOLD};
use shekyl_crypto_pq::multisig_intent::RerandomizationSeed;

/// The SAL algorithm every signer of one input runs.
pub type FrostSal = SalAlgorithm<ChaCha20Rng, RecommendedTranscript>;
/// One signer's round-1 message.
pub type SalPreprocess = Preprocess<Ed25519T, ()>;
/// One signer's round-2 message.
pub type SalShare = SignatureShare<Ed25519T>;

/// A signer after round 1, holding its nonces.
///
/// Built only by [`preprocess`] and [`HeldSession::resume`]. Both offset the
/// keys and check that they open the output. The nonce seed stays inside:
/// `shekyl_frost`'s `cache` and `from_cache` are not methods of this type,
/// so a seed cannot be copied out and resumed under other parameters.
///
/// ```compile_fail,E0599
/// use shekyl_fcmp::frost_sal::SalSignMachine;
/// fn leak(machine: SalSignMachine) {
///     let _ = machine.cache();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use shekyl_fcmp::frost_sal::SalSignMachine;
/// fn rebuild() {
///     let _ = SalSignMachine::from_cache();
/// }
/// ```
pub struct SalSignMachine {
    inner: AlgorithmSignMachine<Ed25519T, FrostSal>,
}

impl SalSignMachine {
    /// The nonce seed, once. Signing twice from one seed reveals the share,
    /// so this consumes the machine and the seed does not leave the module.
    fn into_seed(self) -> CachedPreprocess {
        self.inner.cache()
    }
}

/// A signer after round 2, waiting for the other shares.
///
/// Built only by [`sign`].
pub struct SalSignatureMachine {
    inner: AlgorithmSignatureMachine<Ed25519T, FrostSal>,
}

// ---------------------------------------------------------------------------
// Dealer split and the member-share loader
// ---------------------------------------------------------------------------

/// Why a group's FROST key material cannot be built or loaded. Member
/// indices are 0-based, as the member file and the address number them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrostKeyError {
    /// `n` is above [`MAX_MULTISIG_PARTICIPANTS`], or `m` is below
    /// [`MIN_MULTISIG_THRESHOLD`] (R-11: a 1-of-N group is a shared key) or
    /// above `n`.
    #[error("no {m}-of-{n} multisig group exists")]
    GroupShape {
        /// The member count.
        n: u8,
        /// The threshold.
        m: u8,
    },
    /// The member index is not below `n`.
    #[error("member {index} is not in a group of {n}")]
    MemberIndex {
        /// The index given.
        index: u8,
        /// The member count.
        n: u8,
    },
    /// There is not one verification share per member.
    #[error("expected {expected} verification shares, got {got}")]
    VerificationShareCount {
        /// `n`.
        expected: usize,
        /// The count given.
        got: usize,
    },
    /// The member's share is not the canonical encoding of a scalar.
    #[error("the member's share is not a canonical scalar")]
    NonCanonicalShare,
    /// A verification share is not the canonical encoding of a
    /// prime-order, non-identity point.
    #[error("member {member}'s verification share is not a valid point")]
    VerificationShare {
        /// Whose share it is.
        member: u8,
    },
    /// The member's share times `T` is not the member's own verification
    /// share: the share and the shares list belong to different splits, or
    /// to different members.
    #[error("the member's share does not match its verification share")]
    ShareMismatch,
    /// The first `m` verification shares interpolate to a key other than
    /// the address's `Y_group`.
    #[error("the verification shares do not open the address's group key")]
    GroupKeyMismatch,
    /// This member's verification share is not on the polynomial the
    /// shares before it define, so any signing set that includes it would
    /// fail and blame an honest signer.
    #[error("member {member}'s verification share is not on the group's polynomial")]
    OffPolynomial {
        /// Whose share it is.
        member: u8,
    },
}

/// A new group's `y_group`, split M-of-N. Index `i` of each list is member
/// `i` (0-based); the member's FROST participant is `i + 1`.
///
/// `y_group` itself is gone by the time this exists: only its public key
/// and the shares leave [`dealer_split`].
pub struct DealerSplit {
    /// `Y_group = y_group·T`, compressed: the address's `Y_group`.
    pub y_group: [u8; 32],
    /// Each member's share of `y_group`, canonical scalar bytes.
    pub shares: Vec<Zeroizing<[u8; 32]>>,
    /// `share_i·T` for every member, compressed. Every member file
    /// carries all of them.
    pub verification_shares: Vec<[u8; 32]>,
}

impl fmt::Debug for DealerSplit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DealerSplit")
            .field("y_group", &self.y_group)
            .field("shares", &"[REDACTED]")
            .field("verification_shares", &self.verification_shares)
            .finish()
    }
}

/// Sample `y_group` and split it M-of-N (Shamir over the Ed25519 scalar
/// field at `x = 1..=n`, verification shares under `T`).
///
/// The split is `dkg-dealer`'s `key_gen`, whose coefficients wipe on drop.
///
/// # Errors
///
/// [`FrostKeyError::GroupShape`] for a group no address can carry.
pub fn dealer_split(
    n: u8,
    m: u8,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<DealerSplit, FrostKeyError> {
    check_group_shape(n, m)?;
    // `key_gen` refuses only a shape `check_group_shape` already refused.
    // A refusal here is dkg disagreeing with that check, not a caller's group.
    let keys = shekyl_dkg_dealer::key_gen::<_, Ed25519T>(rng, u16::from(m), u16::from(n))
        .expect("dkg-dealer splits every group check_group_shape accepts");
    let first = &keys[&participant(0)];
    let mut shares = Vec::with_capacity(usize::from(n));
    let mut verification_shares = Vec::with_capacity(usize::from(n));
    for index in 0..n {
        let p = participant(index);
        shares.push(Zeroizing::new(keys[&p].original_secret_share().to_repr()));
        verification_shares.push(first.original_verification_share(p).to_bytes());
    }
    Ok(DealerSplit {
        y_group: first.original_group_key().to_bytes(),
        shares,
        verification_shares,
    })
}

/// One member's `ThresholdKeys<Ed25519T>` from what its member file stores.
///
/// `member_index` is the file's 0-based index; this is the one place it
/// becomes dkg's 1-based [`Participant`]. `y_group` is the address's
/// `Y_group`. Every check runs before the keys exist, so a member file that
/// loads is one whose shares sign:
///
/// - the share is canonical and every verification share is a canonical,
///   prime-order, non-identity point;
/// - the share is the discrete log of the member's own verification share;
/// - the first `m` verification shares interpolate to `Y_group`;
/// - every later share lies on the same polynomial (each window of `m`
///   consecutive shares interpolates to `Y_group`, which pins the share
///   entering the window).
///
/// # Errors
///
/// [`FrostKeyError`], naming the first check that failed.
pub fn threshold_keys(
    n: u8,
    m: u8,
    member_index: u8,
    share: &[u8; 32],
    verification_shares: &[[u8; 32]],
    y_group: &[u8; 32],
) -> Result<ThresholdKeys<Ed25519T>, FrostKeyError> {
    check_group_shape(n, m)?;
    if member_index >= n {
        return Err(FrostKeyError::MemberIndex {
            index: member_index,
            n,
        });
    }
    if verification_shares.len() != usize::from(n) {
        return Err(FrostKeyError::VerificationShareCount {
            expected: usize::from(n),
            got: verification_shares.len(),
        });
    }
    let share = Zeroizing::new(
        Option::<Scalar>::from(Scalar::from_repr(*share))
            .ok_or(FrostKeyError::NonCanonicalShare)?,
    );
    let points = verification_shares
        .iter()
        .zip(0u8..)
        .map(|(bytes, member)| {
            decode_point(bytes).ok_or(FrostKeyError::VerificationShare { member })
        })
        .collect::<Result<Vec<_>, _>>()?;

    if Ed25519T::generator() * *share != points[usize::from(member_index)] {
        return Err(FrostKeyError::ShareMismatch);
    }
    let window = usize::from(m);
    if interpolate_at_zero(&points, 0, window).to_bytes() != *y_group {
        return Err(FrostKeyError::GroupKeyMismatch);
    }
    for start in 1..=points.len() - window {
        if interpolate_at_zero(&points, start, window).to_bytes() != *y_group {
            let entering = u8::try_from(start + window - 1).expect("below n, a u8");
            return Err(FrostKeyError::OffPolynomial { member: entering });
        }
    }

    // Both constructors refuse only what this function already checked: the
    // shape, the participant set, the share against its verification share,
    // and the verification shares on one polynomial. A refusal is dkg
    // disagreeing with those checks.
    let params = ThresholdParams::new(u16::from(m), u16::from(n), participant(member_index))
        .expect("dkg accepts a member of a group check_group_shape accepts");
    let by_participant = points
        .into_iter()
        .zip(0u8..)
        .map(|(point, member)| (participant(member), point))
        .collect::<HashMap<_, _>>();
    Ok(
        ThresholdKeys::new(params, Interpolation::Lagrange, share, by_participant)
            .expect("dkg accepts one Lagrange share per participant of a checked group"),
    )
}

/// dkg's participant for a 0-based member index: the one place the
/// member file's index becomes FROST's 1-based participant.
#[must_use]
pub fn participant(member_index: u8) -> Participant {
    Participant::new(u16::from(member_index) + 1).expect("index + 1 is never zero")
}

fn check_group_shape(n: u8, m: u8) -> Result<(), FrostKeyError> {
    if n > MAX_MULTISIG_PARTICIPANTS || m < MIN_MULTISIG_THRESHOLD || m > n {
        return Err(FrostKeyError::GroupShape { n, m });
    }
    Ok(())
}

/// A canonical, prime-order, non-identity point, or `None`.
fn decode_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let point = Option::<EdwardsPoint>::from(EdwardsPoint::from_bytes(bytes))?;
    let canonical = point.to_bytes() == *bytes;
    (canonical && !bool::from(point.is_identity())).then_some(point)
}

/// `Σ λ_j·V_j` over the members `start..start + len` (0-based), with `λ_j`
/// the Lagrange coefficient at zero for their participants `start + 1 ..`.
fn interpolate_at_zero(points: &[EdwardsPoint], start: usize, len: usize) -> EdwardsPoint {
    let xs: Vec<Scalar> = (start..start + len)
        .map(|i| Scalar::from(u64::try_from(i + 1).expect("a small index")))
        .collect();
    xs.iter()
        .zip(&points[start..start + len])
        .map(|(x_i, point)| {
            let (num, den) = xs
                .iter()
                .filter(|x_j| *x_j != x_i)
                .fold((Scalar::ONE, Scalar::ONE), |(num, den), x_j| {
                    (num * x_j, den * (*x_j - x_i))
                });
            *point * (num * Option::<Scalar>::from(den.invert()).expect("distinct participants"))
        })
        .sum()
}

// ---------------------------------------------------------------------------
// Signing parameters
// ---------------------------------------------------------------------------

/// Why an input's signing parameters cannot be built, or why a member's keys
/// cannot sign for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrostSalError {
    /// The output key is not a canonical, prime-order, non-identity point.
    #[error("the output key is not a valid point")]
    OutputKey,
    /// The commitment is not a canonical, prime-order, non-identity point.
    #[error("the output's commitment is not a valid point")]
    Commitment,
    /// `x = ho + b` is not the canonical encoding of a scalar.
    #[error("the spend scalar x is not a canonical scalar")]
    SpendScalar,
    /// `y_kem` is not the canonical encoding of a scalar.
    #[error("the output tweak y_kem is not a canonical scalar")]
    OutputTweak,
    /// The commitment mask `z` is not the canonical encoding of a scalar.
    #[error("the commitment mask is not a canonical scalar")]
    CommitmentMask,
    /// The pseudo-out blind `a` is not the canonical encoding of a scalar.
    #[error("the pseudo-out blind is not a canonical scalar")]
    PseudoOutBlind,
    /// The keys, offset for this output, are not the `T` part of the
    /// rerandomized output key: `x`, `y_kem` or the keys belong to some
    /// other output or group.
    #[error("these keys do not open this output's rerandomized key")]
    KeysDoNotOpenOutput,
    /// A preprocess is not two canonical, prime-order, non-identity points.
    #[error("the preprocess does not decode")]
    Preprocess,
    /// A share is not a canonical scalar.
    #[error("the signature share does not decode")]
    Share,
}

/// One group output being spent, as every member knows it from its own
/// scan: the output key and commitment (public), and the group-plaintext
/// secrets `x = ho + b` (`shekyl_crypto_pq::output::compute_output_key_image`),
/// `y_kem` (the `y` the output's group secret derives) and the commitment
/// mask `z`.
pub struct SpentOutput<'a> {
    /// `O`, compressed.
    pub output_key: &'a [u8; 32],
    /// `C`, compressed.
    pub commitment: &'a [u8; 32],
    /// `x = ho + b`.
    pub spend_scalar: &'a [u8; 32],
    /// The output's per-output tweak `y_kem`.
    pub y_kem: &'a [u8; 32],
    /// The commitment mask `z` (`C = z·G + amount·H`).
    pub commitment_mask: &'a [u8; 32],
}

/// One input's signing parameters. Every signer builds its own from the
/// same intent (R-7): the same spent output, pseudo-out blind, message and
/// rerandomization seed give the same value, so every signer's
/// [`SalAlgorithm`] has the same transcript without any member sending it.
///
/// `x` and `y_kem` are secret to the group (every member can compute them
/// from the output), and the rerandomization links the input to its output,
/// so the whole value wipes on drop, its `Debug` shows only the output, and
/// it is not `Clone`: signers share it by reference.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SalSigningParams {
    #[zeroize(skip)]
    output: Output,
    rerandomized: RerandomizedOutput,
    #[zeroize(skip)]
    signable: TxSignableHash,
    x: Scalar,
    y_kem: Scalar,
}

impl fmt::Debug for SalSigningParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalSigningParams")
            .field("output", &self.output)
            .finish_non_exhaustive()
    }
}

impl SalSigningParams {
    /// The parameters for spending `spent` as one input of a transaction
    /// whose message is `signable`, with pseudo-out blind `pseudo_out_blind`
    /// (`a`).
    ///
    /// The rerandomization comes from
    /// [`RerandomizedOutput::for_pseudo_out`]: `r_c = a − z`, so the
    /// input's pseudo-out is `C~ = a·G + amount·H`. The other three blinds
    /// (`r_o`, `r_i`, `r_r_i`) are drawn from the ChaCha20 stream over
    /// `rerandomization_seed`
    /// ([`RerandomizationSeed::rng`], which wipes itself). The seed is
    /// derived from the intent per input, so two members build the same
    /// rerandomized input and two inputs never share blinds. The
    /// expansion is pinned by `the_rerandomization_is_pinned`. The
    /// key-image generator is `Hp(O)`.
    ///
    /// # Errors
    ///
    /// [`FrostSalError`] for a point or scalar that does not decode.
    pub fn new(
        rerandomization_seed: &RerandomizationSeed,
        spent: &SpentOutput<'_>,
        pseudo_out_blind: &[u8; 32],
        signable: TxSignableHash,
    ) -> Result<Self, FrostSalError> {
        let rng = &mut rerandomization_seed.rng();
        let o = decode_point(spent.output_key).ok_or(FrostSalError::OutputKey)?;
        let c = decode_point(spent.commitment).ok_or(FrostSalError::Commitment)?;
        // Unchecked: the hash to point clears the cofactor.
        let i = EdwardsPoint::from_dalek_unchecked(shekyl_curve_generators::biased_hash_to_point(
            *spent.output_key,
        ));
        let output = Output::new(o, i, c).map_err(|_| FrostSalError::OutputKey)?;
        let z = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_repr(*spent.commitment_mask))
                .ok_or(FrostSalError::CommitmentMask)?,
        );
        let a = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_repr(*pseudo_out_blind))
                .ok_or(FrostSalError::PseudoOutBlind)?,
        );
        // The wipe-on-drop owner exists before either secret is decoded, and
        // each decodes straight into its field: a refusal of `y_kem` drops
        // the params, which wipes `x`. `a` and `z` drop with this frame,
        // wiped, after `for_pseudo_out` has stored `a − z` in the rerandomization.
        let mut params = Self {
            output,
            rerandomized: RerandomizedOutput::for_pseudo_out(rng, output, *z, *a),
            signable,
            x: Scalar::ZERO,
            y_kem: Scalar::ZERO,
        };
        params.x = Option::<Scalar>::from(Scalar::from_repr(*spent.spend_scalar))
            .ok_or(FrostSalError::SpendScalar)?;
        params.y_kem = Option::<Scalar>::from(Scalar::from_repr(*spent.y_kem))
            .ok_or(FrostSalError::OutputTweak)?;
        Ok(params)
    }

    /// The output being spent, as `SpendWitness::from_sal_pairs` takes it.
    #[must_use]
    pub fn output(&self) -> Output {
        self.output
    }

    /// The input's rerandomization, as `SpendWitness::from_sal_pairs` takes it.
    #[must_use]
    pub fn rerandomized(&self) -> &RerandomizedOutput {
        &self.rerandomized
    }

    /// The algorithm every signer runs for this input.
    fn algorithm(&self) -> FrostSal {
        // The algorithm's RNG only weights `complete`'s batch check of the
        // aggregate signature; it never reaches a nonce.
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        SalAlgorithm::new(
            ChaCha20Rng::from_seed(*seed),
            // LIVE domain (Shekyl-authored, not inherited). Its bytes root
            // every multisig SAL transcript, so changing the spelling
            // re-derives every multisig challenge — a versioned breaking
            // change, not a rename (SIGNATURE_ALIGNMENT.md §5;
            // CRYPTO_DOMAIN_REGISTRY.tsv, mechanism 3).
            RecommendedTranscript::new(b"Shekyl FROST SAL v1"),
            self.signable,
            self.rerandomized.clone(),
            self.x,
        )
    }

    /// `keys` offset by `y_kem − o_blind`, so their group key is the `T`
    /// part of the rerandomized output key `O~ − x·G`.
    fn offset_keys(
        &self,
        keys: ThresholdKeys<Ed25519T>,
    ) -> Result<ThresholdKeys<Ed25519T>, FrostSalError> {
        let keys = keys.offset(self.y_kem - self.rerandomized.o_blind());
        let t_part = self.rerandomized.input().O_tilde() - (EdwardsPoint::generator() * self.x);
        if keys.group_key() != t_part {
            return Err(FrostSalError::KeysDoNotOpenOutput);
        }
        Ok(keys)
    }
}

// ---------------------------------------------------------------------------
// The machines
// ---------------------------------------------------------------------------

/// Round 1 for one input: this member's sign machine and the preprocess it
/// sends to the other signers.
///
/// # Errors
///
/// [`FrostSalError::KeysDoNotOpenOutput`] when `keys` are not this output's
/// group's keys.
pub fn preprocess(
    params: &SalSigningParams,
    keys: ThresholdKeys<Ed25519T>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(SalSignMachine, SalPreprocess), FrostSalError> {
    let keys = params.offset_keys(keys)?;
    let (inner, preprocess) = AlgorithmMachine::new(params.algorithm(), keys).preprocess(rng);
    Ok((SalSignMachine { inner }, preprocess))
}

/// A round-1 state held across a wait for other members: the cached seed,
/// and the parameters and keys it was made under, owned together.
///
/// The seed is as secret as the member's share and is used once: signing
/// twice from one seed reveals the share. `shekyl_frost` does not tie the
/// seed to its parameters (its nonces are a hash of the seed and the
/// share, and every SAL commitment is on `T`), so this type does: the only
/// way to use the seed is [`HeldSession::resume`], with the parameters it
/// holds. It is not `Clone`, and it wipes on drop.
pub struct HeldSession {
    params: SalSigningParams,
    keys: ThresholdKeys<Ed25519T>,
    cached: CachedPreprocess,
}

impl fmt::Debug for HeldSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldSession")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

/// Whether `keys` open `params`' output: the check every machine
/// constructor makes, for a caller that wants to refuse before round 1.
///
/// # Errors
///
/// [`FrostSalError::KeysDoNotOpenOutput`].
pub fn check_keys_open(
    params: &SalSigningParams,
    keys: &ThresholdKeys<Ed25519T>,
) -> Result<(), FrostSalError> {
    params.offset_keys(keys.clone()).map(|_| ())
}

/// Round 1 for one input whose share is released later: this member's
/// preprocess, and the [`HeldSession`] that resumes it.
///
/// # Errors
///
/// [`FrostSalError::KeysDoNotOpenOutput`], as for [`preprocess`].
pub fn hold(
    params: SalSigningParams,
    keys: ThresholdKeys<Ed25519T>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(HeldSession, SalPreprocess), FrostSalError> {
    let (machine, preprocess) = preprocess(&params, keys.clone(), rng)?;
    Ok((
        HeldSession {
            params,
            keys,
            cached: machine.into_seed(),
        },
        preprocess,
    ))
}

impl HeldSession {
    /// The sign machine this session was made as, rebuilt from its seed
    /// under its own parameters and keys, and the preprocess it sent.
    /// Consumes the session: the seed moves into the machine once.
    ///
    /// # Errors
    ///
    /// [`FrostSalError::KeysDoNotOpenOutput`], which [`hold`] already
    /// refused for these parameters and keys.
    pub fn resume(self) -> Result<(SalSignMachine, SalPreprocess), FrostSalError> {
        let HeldSession {
            params,
            keys,
            cached,
        } = self;
        let keys = params.offset_keys(keys)?;
        let (inner, preprocess) =
            AlgorithmSignMachine::from_cache(params.algorithm(), keys, cached);
        Ok((SalSignMachine { inner }, preprocess))
    }

    /// The parameters this session was made under.
    #[must_use]
    pub fn params(&self) -> &SalSigningParams {
        &self.params
    }
}

/// Bytes of a SAL preprocess: one nonce's two commitments on `T`, and an
/// empty addendum.
pub const SAL_PREPROCESS_LEN: usize = 64;

/// Bytes of a SAL signature share: one scalar.
pub const SAL_SHARE_LEN: usize = 32;

/// A preprocess as its signer sends it.
#[must_use]
pub fn preprocess_bytes(preprocess: &SalPreprocess) -> [u8; SAL_PREPROCESS_LEN] {
    let mut out = Vec::with_capacity(SAL_PREPROCESS_LEN);
    preprocess
        .write(&mut out)
        .expect("writing to a Vec is infallible");
    out.try_into()
        .expect("a SAL preprocess is two commitments on T")
}

/// Another signer's preprocess, read by this signer's machine for the same
/// input. `shekyl_frost` reads a preprocess only through a machine, which
/// knows the algorithm's generators.
///
/// # Errors
///
/// [`FrostSalError::Preprocess`] for a point that is not canonical, not
/// prime-order, or the identity.
pub fn read_preprocess(
    machine: &SalSignMachine,
    bytes: &[u8; SAL_PREPROCESS_LEN],
) -> Result<SalPreprocess, FrostSalError> {
    machine
        .inner
        .read_preprocess(&mut bytes.as_slice())
        .map_err(|_| FrostSalError::Preprocess)
}

/// A share as its signer sends it.
#[must_use]
pub fn share_bytes(share: &SalShare) -> [u8; SAL_SHARE_LEN] {
    let mut out = Vec::with_capacity(SAL_SHARE_LEN);
    share
        .write(&mut out)
        .expect("writing to a Vec is infallible");
    out.try_into().expect("a SAL share is one scalar")
}

/// Another signer's share, read by the machine that completes the input.
///
/// # Errors
///
/// [`FrostSalError::Share`] for a scalar that is not canonical.
pub fn read_share(
    machine: &SalSignatureMachine,
    bytes: &[u8; SAL_SHARE_LEN],
) -> Result<SalShare, FrostSalError> {
    machine
        .inner
        .read_share(&mut bytes.as_slice())
        .map_err(|_| FrostSalError::Share)
}

/// Round 2: this member's share, over every other signer's preprocess. The
/// signers who sent one are the signing set. The SAL's message is fixed at
/// [`SalSigningParams`]; the FROST message is empty, as `SalAlgorithm`
/// requires.
///
/// # Errors
///
/// `shekyl_frost`'s refusal of the signing set (too few signers, an
/// unknown or repeated participant, a preprocess count that is not the
/// set's).
pub fn sign(
    machine: SalSignMachine,
    preprocesses: HashMap<Participant, SalPreprocess>,
) -> Result<(SalSignatureMachine, SalShare), FrostError> {
    machine
        .inner
        .sign(preprocesses, &[])
        .map(|(inner, share)| (SalSignatureMachine { inner }, share))
}

/// The aggregate SAL from every other signer's share. `shekyl_frost`
/// checks the aggregate and, when it fails, finds the signer whose share
/// is bad.
///
/// # Errors
///
/// [`FrostError::InvalidShare`] naming a signer whose share does not
/// verify; [`FrostError::InternalError`] when every share verifies but the
/// aggregate does not (the keys were not offset for this output); a
/// share-count refusal.
pub fn complete(
    machine: SalSignatureMachine,
    shares: HashMap<Participant, SalShare>,
) -> Result<SpendAuthAndLinkability, FrostError> {
    machine.inner.complete(shares)
}

#[cfg(test)]
#[path = "frost_sal_tests.rs"]
mod tests;
