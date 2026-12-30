// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The PR-E3 fail-fast emission verify body, once behind a coarse FFI crossing (deleted, `DEL-008`)
//! (`REWARD_EMISSION_VIN_PLAN.md` §7.1 / PR-E3;
//! `REWARD_EMISSION_E3_GATING_ROUND.md` §3 item 3).
//!
//! The §7.1 step map and where each step lives:
//!
//! | §7.1 step | Where |
//! |---|---|
//! | 1. finalization & claim-age bounds (F-E1) | [`emission_vin_verify_claims`] |
//! | 2. bond posture | [`emission_vin_verify_claims`] |
//! | 3. dedup (**read-only** layer, WS-2 §6.2) | [`emission_vin_verify_claims`] |
//! | 4. work recompute (M-2 as-of-E sourcing) | [`emission_vin_verify_claims`] |
//! | 5. economics (three-channel, R1.B) | [`emission_vin_verify_claims`] |
//! | 6. membership-only backing | [`emission_vin_verify_backing`] |
//! | 7. FCMP++ proof over the fee inputs | CEN-J26 in `shekyl-chain-rules`: `I15::verify` over the emission's `ToKey` fee inputs, as CEN-I15 (not this module) |
//! | 8. hybrid auth gate (§2, R1.A) | [`emission_vin_verify_auth`] (landed with C-1 block 3) |
//!
//! ## Fail-closed by type (§3.0 gate-last)
//!
//! The final verdict [`EmissionVerified`] is only constructible through
//! [`emission_vin_verify`], which consumes three **sealed witnesses**:
//! [`ClaimsVerified`] (steps 1–5), [`BackingVerified`] (step 6), and
//! [`AuthVerified`] (step 8) — each mintable only by its verify function in
//! this module. The dispatch cannot skip a step: an acceptance without all
//! three witnesses is unrepresentable, not merely rejected.
//!
//! ## Dedup layering (WS-2 §6.2)
//!
//! Step 3 here is the **read-only** `claimed_epochs_contains` check against
//! the *pre-block* bond record. The write side
//! ([`claimed_epochs_check_and_set`](crate::claimed_epochs_check_and_set))
//! runs at connect only, and the intra-block same-`(P,E)` collision is caught
//! by the block-level uniqueness pass (item 3a) — neither is this module's
//! concern, by design.

use crate::claimed_epochs::{claim_window_floor, claimed_epochs_contains};
use crate::consensus_state::{persona_served_work, PersonaEpochView, SettlementSchedule};
use crate::emission_wire::{ArchivalRewardEmissionVin, EmissionAuthRole, RewardCommit, WireError};
use shekyl_crypto_pq::signature::{
    HybridEd25519MlDsa, HybridPublicKey, HybridSignature, SignatureScheme,
};
use shekyl_fcmp::proof::{verify_membership_only, ShekylFcmpProof};
use shekyl_fcmp::PqcKeyScalar;
use shekyl_network::envelope::Framed64;
use shekyl_network::ChainNetwork;
use shekyl_types::{BlockHeight, CurveTreeRoot, TxSignableHash};
use thiserror::Error;

/// Rejection reasons for the §7.1 verify body. Every variant is a consensus
/// rejection — there is no "warning" tier; the vin is invalid.
#[derive(Debug, Error)]
pub enum EmissionVerifyError {
    /// Structural wire invariant failed ([`ArchivalRewardEmissionVin::validate`]).
    #[error("structural: {0}")]
    Structural(#[from] WireError),

    /// The caller-marshaled epoch sources are not aligned 1:1 with the vin's
    /// claimed `settlement_epochs` (count or epoch value). A marshaling bug,
    /// surfaced loudly rather than mis-verified.
    #[error("epoch sources misaligned with claim: index {index}, claimed {claimed}, marshaled {marshaled}")]
    EpochSourceMisaligned {
        index: usize,
        claimed: u64,
        marshaled: u64,
    },

    /// Step 1 (F-E1): claimed `E` is not finalized —
    /// `current_block_height <= h_close(E) = (E+1)·SETTLEMENT_EPOCH_BLOCKS`
    /// (or `h_close(E)` overflows: an impossible epoch).
    #[error("epoch {epoch} not finalized at height {current_block_height}")]
    EpochNotFinalized {
        epoch: u64,
        current_block_height: u64,
    },

    /// Step 1 (§6.6): claimed `E` has fallen below the claim window
    /// (`E < current_settled_epoch − MAX_CLAIM_AGE_W`).
    #[error("epoch {epoch} below claim window floor {floor}")]
    EpochClaimExpired { epoch: u64, floor: u64 },

    /// Step 2: no bond record exists for `P`.
    #[error("no bond record for claimant")]
    BondMissing,

    /// Step 2: the vin's holdings descriptor does not match the bond record.
    #[error("vin holdings descriptor does not match bond record")]
    HoldingsMismatch,

    /// Step 3 (WS-2 read-only layer): `E` is already in the pre-block
    /// claimed set — a cross-block double-claim.
    #[error("epoch {epoch} already claimed")]
    EpochAlreadyClaimed { epoch: u64 },

    /// The member and the claim name different sets of Served shards.
    #[error("epoch {epoch}: claim entries differ from the member's Served shards")]
    ServedShardsMismatch { epoch: u64 },

    /// Step 4: an entry's `scarcity_micro` differs from the recompute over
    /// the frozen as-of-`E` rows (integer-exact, tolerance zero).
    #[error("epoch {epoch}, shard {shard_id}: scarcity {claimed} != recomputed {recomputed}")]
    ScarcityMismatch {
        epoch: u64,
        shard_id: u64,
        claimed: u64,
        recomputed: u64,
    },

    /// Step 4: the per-shard entries (micro) do not sum to the recomputed
    /// `work_P(E)` micro total — an omitted (or padded) credited shard. Compared
    /// in micro-space, before the single floor to milli.
    #[error("epoch {epoch}: work claim total {claimed} != recomputed {recomputed}")]
    WorkTotalMismatch {
        epoch: u64,
        claimed: u64,
        recomputed: u64,
    },

    /// A member contributes one nonnegative term to the stored denominator.
    #[error("epoch {epoch} member work {work} exceeds stored total {total}")]
    MemberWorkExceedsTotal { epoch: u64, work: u64, total: u64 },

    /// Step 5 (R1.B zero-tolerance): claimed `reward_amount_plain` differs
    /// from the three-channel recompute
    /// `floor(budget·capped_P / Σwork)` over the **persisted** denominator.
    #[error("epoch {epoch}: reward {claimed} != recomputed {recomputed}")]
    RewardMismatch {
        epoch: u64,
        claimed: u64,
        recomputed: u64,
    },

    /// Step 5: Σ per-epoch rewards overflows u64 (unreachable for honest
    /// budgets; untrusted input is rejected, not saturated).
    #[error("reward total overflows u64")]
    RewardTotalOverflow,

    /// Step 5 (loud inflation check): Σ `reward_amount_plain` differs from
    /// what the emission tx mints, its reward vout sum plus its fee
    /// (SL-D13: the claim pays its fee from the mint).
    #[error("reward total {reward_total} != vout sum {vout_sum} + fee {fee}")]
    MintMismatch {
        reward_total: u64,
        vout_sum: u64,
        fee: u64,
    },

    /// Step 5: the reward vout sum plus the fee overflows u64 (untrusted
    /// input is rejected, not saturated).
    #[error("vout sum {vout_sum} + fee {fee} overflows u64")]
    MintOverflow { vout_sum: u64, fee: u64 },

    /// Step 6: membership-only proof rejected.
    #[error("membership-only backing rejected: {0}")]
    BackingRejected(#[from] shekyl_fcmp::proof::VerifyError),

    /// Step 8: a hybrid pubkey or signature field failed canonical
    /// deserialization for the named auth role (wire lengths were canonical —
    /// [`ArchivalRewardEmissionVin::validate`] pinned those — but the bytes
    /// are not a well-formed hybrid encoding).
    #[error("{role:?} auth pubkey/signature failed canonical deserialization")]
    AuthMalformed { role: EmissionAuthRole },

    /// Step 8: the hybrid (Ed25519 **and** ML-DSA-65) signature did not
    /// verify over the role's Q1 domain-separated binding message.
    #[error("{role:?} hybrid auth signature rejected")]
    AuthRejected { role: EmissionAuthRole },
}

/// The claimant's **pre-block** bond record — step 2/3 operands, marshaled
/// by value from the bond record as it stood before this block's
/// transactions (Q7: no callbacks).
#[derive(Debug, Clone)]
pub struct ClaimantBondRecord<'a> {
    /// The record's holdings descriptor; step 2 demands equality with the
    /// vin's (§5.3 / §6.4.1).
    pub holdings: &'a crate::bond_wire::HoldingsDescriptor,
    /// The record's `claimed_settlement_epochs` set (strictly increasing) —
    /// step 3's read-only dedup operand.
    pub claimed_settlement_epochs: &'a [u64],
}

/// Chain-tip context for the verify body.
#[derive(Debug, Clone)]
pub struct EmissionVerifyContext<'a> {
    /// Height of the block carrying the emission tx.
    pub current_block_height: u64,
    /// The claimant's pre-block bond record; `None` = no record (reject).
    pub bond: Option<ClaimantBondRecord<'a>>,
    /// Σ of the emission tx's reward vout `amount_plain`s — with
    /// [`Self::fee`], step 5's loud zero-tolerance compare operand.
    pub vout_reward_sum: u64,
    /// The emission tx's fee, paid from the mint (SL-D13): step 5 requires
    /// the rewards to equal the vout sum plus this.
    pub fee: u64,
}

/// Sealed witness: §7.1 steps 1–5 passed. Minted only by
/// [`emission_vin_verify_claims`].
#[derive(Debug)]
pub struct ClaimsVerified {
    epochs_to_commit: Vec<u64>,
    total_reward: u64,
}

impl ClaimsVerified {
    /// The claimed epochs, in wire order — the connect path's
    /// `claimed_epochs_check_and_set` inputs.
    #[must_use]
    pub fn epochs_to_commit(&self) -> &[u64] {
        &self.epochs_to_commit
    }

    /// Σ per-epoch rewards (== the reward vout sum, verified).
    #[must_use]
    pub fn total_reward(&self) -> u64 {
        self.total_reward
    }
}

/// Sealed witness: §7.1 step 6 passed (leaf-hash equality +
/// membership-only proof). Minted only by [`emission_vin_verify_backing`].
#[derive(Debug)]
pub struct BackingVerified {
    _sealed: (),
}

impl BackingVerified {
    /// KAT-only forge (see [`AuthVerified::kat_forge`]): the assembly KAT
    /// exercises [`emission_vin_verify`] without constructing a real
    /// membership-only proof — the positive proof path is pinned in
    /// `shekyl-fcmp`'s own KATs and the FFI roundtrip, not re-fixtured here.
    #[cfg(feature = "consensus-kat")]
    #[must_use]
    pub const fn kat_forge() -> Self {
        Self { _sealed: () }
    }
}

/// Sealed witness: the §2/R1.A hybrid auth gate passed (§7.1 step 8).
///
/// The only production minter is [`emission_vin_verify_auth`] — both hybrid
/// auths (Auth-B stake-side, Auth-P claim-side) verified over the Q1
/// domain-separated binding messages, with the Auth-B leaf gate checked
/// first. Fail-closed by type (§3.0): dispatch cannot assemble a verdict
/// without this witness, so an unauthenticated acceptance is
/// unrepresentable.
#[derive(Debug)]
pub struct AuthVerified {
    _sealed: (),
}

impl AuthVerified {
    /// KAT-only forge: enabled only through dev-dependencies; never on a
    /// production dependency edge.
    #[cfg(feature = "consensus-kat")]
    #[must_use]
    pub const fn kat_forge() -> Self {
        Self { _sealed: () }
    }
}

/// The final accept verdict — constructible only through
/// [`emission_vin_verify`], i.e. only with all three witnesses in hand.
#[derive(Debug)]
pub struct EmissionVerified {
    /// The claimed epochs the connect path commits via
    /// `claimed_epochs_check_and_set`.
    pub epochs_to_commit: Vec<u64>,
    /// Σ per-epoch rewards (== the reward vout sum, verified).
    pub total_reward: u64,
}

/// Verify wallet-built claims under the effective settlement schedule.
pub fn emission_vin_verify_claims(
    vin: &ArchivalRewardEmissionVin,
    ctx: &EmissionVerifyContext<'_>,
    epoch_sources: &[&PersonaEpochView],
) -> Result<ClaimsVerified, EmissionVerifyError> {
    emission_vin_verify_claims_under(SettlementSchedule::effective(), vin, ctx, epoch_sources)
}

/// §7.1 steps 1–5 over the frozen as-of-`E` sources, under `schedule`.
///
/// The same schedule determines the claim window and every shard's age.
pub fn emission_vin_verify_claims_under(
    schedule: SettlementSchedule,
    vin: &ArchivalRewardEmissionVin,
    ctx: &EmissionVerifyContext<'_>,
    epoch_sources: &[&PersonaEpochView],
) -> Result<ClaimsVerified, EmissionVerifyError> {
    verify_claim_window(
        schedule,
        vin,
        BlockHeight::from_raw(ctx.current_block_height),
    )?
    .verify_record(ctx.bond.as_ref())?
    .verify_amounts(ctx.vout_reward_sum, ctx.fee, epoch_sources.iter().copied())
}

/// A canonical claim within the schedule's finalized, unexpired window.
pub struct ClaimWindow<'vin> {
    vin: &'vin ArchivalRewardEmissionVin,
    schedule: SettlementSchedule,
}

/// The live record agrees with the claim and every cited epoch is unclaimed.
pub struct RecordedClaim<'vin>(ClaimWindow<'vin>);

/// Validate the wire shape and window before any persona or epoch read.
pub fn verify_claim_window(
    schedule: SettlementSchedule,
    vin: &ArchivalRewardEmissionVin,
    height: BlockHeight,
) -> Result<ClaimWindow<'_>, EmissionVerifyError> {
    vin.validate()?;
    let current_settled = schedule.epoch_at_height(height.to_raw());
    let window_floor = claim_window_floor(current_settled, crate::archival_params());
    for &epoch in &vin.settlement_epochs {
        let finalized = schedule
            .close_height(epoch)
            .is_some_and(|h_close| height > BlockHeight::from_raw(h_close));
        if !finalized {
            return Err(EmissionVerifyError::EpochNotFinalized {
                epoch,
                current_block_height: height.to_raw(),
            });
        }
        if epoch < window_floor {
            return Err(EmissionVerifyError::EpochClaimExpired {
                epoch,
                floor: window_floor,
            });
        }
    }

    Ok(ClaimWindow { vin, schedule })
}

impl<'vin> ClaimWindow<'vin> {
    /// Check the live holdings and unclaimed set before reading frozen rows.
    pub fn verify_record(
        self,
        bond: Option<&ClaimantBondRecord<'_>>,
    ) -> Result<RecordedClaim<'vin>, EmissionVerifyError> {
        let vin = self.vin;
        // Step 2 — bond posture.
        let bond = bond.ok_or(EmissionVerifyError::BondMissing)?;
        if vin.holdings != *bond.holdings {
            return Err(EmissionVerifyError::HoldingsMismatch);
        }
        // Step 3 — dedup, read-only layer (WS-2 §6.2): the pre-block set only.
        for &epoch in &vin.settlement_epochs {
            if claimed_epochs_contains(bond.claimed_settlement_epochs, epoch) {
                return Err(EmissionVerifyError::EpochAlreadyClaimed { epoch });
            }
        }

        Ok(RecordedClaim(self))
    }
}

impl RecordedClaim<'_> {
    /// Check the claim's per-entry amounts, rewards and mint against the stored view.
    pub fn verify_amounts<'view>(
        self,
        vout_reward_sum: u64,
        fee: u64,
        epoch_sources: impl ExactSizeIterator<Item = &'view PersonaEpochView>,
    ) -> Result<ClaimsVerified, EmissionVerifyError> {
        let ClaimWindow { vin, schedule } = self.0;
        if epoch_sources.len() != vin.settlement_epochs.len() {
            return Err(EmissionVerifyError::EpochSourceMisaligned {
                index: epoch_sources.len().min(vin.settlement_epochs.len()),
                claimed: vin.settlement_epochs.len() as u64,
                marshaled: epoch_sources.len() as u64,
            });
        }
        let mut total_reward = 0u64;
        for (i, source) in epoch_sources.enumerate() {
            let epoch = vin.settlement_epochs[i];
            if source.epoch.to_raw() != epoch {
                return Err(EmissionVerifyError::EpochSourceMisaligned {
                    index: i,
                    claimed: epoch,
                    marshaled: source.epoch.to_raw(),
                });
            }
            let entries = &vin.work_claim[i].shard_entries;
            if entries.len() != source.shards.len()
                || !entries
                    .iter()
                    .zip(&source.shards)
                    .all(|(entry, served)| entry.shard_id == served.shard.to_raw())
            {
                return Err(EmissionVerifyError::ServedShardsMismatch { epoch });
            }
            let work = persona_served_work(&source.work_inputs(schedule));
            let mut entry_sum = 0u64;
            for (entry, expected) in entries.iter().zip(work.shard_micro) {
                let claimed = u64::from(entry.scarcity_micro);
                if claimed != expected {
                    return Err(EmissionVerifyError::ScarcityMismatch {
                        epoch,
                        shard_id: entry.shard_id,
                        claimed,
                        recomputed: expected,
                    });
                }
                entry_sum += claimed;
            }
            if entry_sum != work.work_micro {
                return Err(EmissionVerifyError::WorkTotalMismatch {
                    epoch,
                    claimed: entry_sum,
                    recomputed: work.work_micro,
                });
            }
            let expected_reward = source
                .reward_for(work.work_milli)
                .map_err(|fault| EmissionVerifyError::MemberWorkExceedsTotal {
                    epoch,
                    work: fault.work,
                    total: fault.total,
                })?
                .to_raw();
            let claimed_reward = vin.reward_amount_plain[i];
            if claimed_reward != expected_reward {
                return Err(EmissionVerifyError::RewardMismatch {
                    epoch,
                    claimed: claimed_reward,
                    recomputed: expected_reward,
                });
            }
            total_reward = total_reward
                .checked_add(claimed_reward)
                .ok_or(EmissionVerifyError::RewardTotalOverflow)?;
        }

        // Step 5 (loud inflation check) — Σ rewards == reward vout sum + fee,
        // zero tolerance: the claim pays its fee from the mint (SL-D13), so
        // the mint is what its public outputs carry plus what it pays the
        // miner. The CT balance cannot bound the fee (it enters both sides of
        // CEN-H22's equation), so this compare is the only bound on it.
        let stated_mint =
            vout_reward_sum
                .checked_add(fee)
                .ok_or(EmissionVerifyError::MintOverflow {
                    vout_sum: vout_reward_sum,
                    fee,
                })?;
        if total_reward != stated_mint {
            return Err(EmissionVerifyError::MintMismatch {
                reward_total: total_reward,
                vout_sum: vout_reward_sum,
                fee,
            });
        }

        Ok(ClaimsVerified {
            epochs_to_commit: vin.settlement_epochs.clone(),
            total_reward,
        })
    }
}

/// §7.1 step 6 — membership-only backing (PR-E1 seam; **not** the spend
/// proof CEN-I15 verifies: no key image — anti-replay is the per-epoch dedup).
///
/// The proof must verify against the reference block's tree root at its
/// depth with the revealed `backing_pubkey`'s key point `K = H_ℓ(pk)·G_k` as
/// the per-input public value: the circuit proves the proven leaf's
/// commitment opens to `K` (`PL-D3`), which is the Auth-B binding — a proof
/// over a leaf whose key is not `backing_pubkey` rejects here. The former
/// hash gate (`hash_pqc_public_key(backing_pubkey) == pqc_pk_hash`) is gone
/// with the field it compared; its job moved into the proof.
pub fn emission_vin_verify_backing(
    vin: &ArchivalRewardEmissionVin,
    tree_root: &CurveTreeRoot,
    tree_depth: u8,
    tx_signable: &TxSignableHash,
) -> Result<BackingVerified, EmissionVerifyError> {
    let backing = &vin.backing;

    let proof = ShekylFcmpProof {
        data: backing.proof.clone(),
        num_inputs: 1, // single-input pin (§8.0.1 auth arity)
        tree_depth: backing.tree_depth,
    };
    let ok = verify_membership_only(
        &proof,
        &[backing.pseudo_out],
        &[PqcKeyScalar::from_pqc_public_key(&backing.backing_pubkey)],
        tree_root,
        tree_depth,
        // The transaction's one network-bound message (the signing envelope
        // §2.2): the backing proof proves over it like every SAL.
        *tx_signable,
    )?;
    if !ok {
        return Err(EmissionVerifyError::BackingRejected(
            shekyl_fcmp::proof::VerifyError::BatchVerificationFailed,
        ));
    }
    Ok(BackingVerified { _sealed: () })
}

/// §7.1 step 8 — the §2/R1.A hybrid auth gate (the C-1 `AuthVerified`
/// production minter).
///
/// Recomputes both Q1 binding messages through the vin's own
/// [`ArchivalRewardEmissionVin::auth_msgs`] (the single builder signer and
/// verifier share, so they cannot drift), then verifies:
///
/// 1. **Auth-B (stake-side)** — the hybrid signature `auth_backing` under
///    `backing_pubkey` over the backing-role message. The binding of that
///    key to the **proven leaf** (not merely *a* leaf, gate-6 §9.6) is the
///    membership-only proof of step 6 (`emission_vin_verify_backing`), which
///    takes the same `backing_pubkey`'s key point as its public input and
///    opens the leaf commitment to it in-circuit (`PL-D3`); a signature over
///    an unrelated-but-valid key cannot pass step 6. The coarse FFI verdict
///    runs step 6 before step 8.
/// 2. **Auth-P (claim-side)** — the hybrid signature `auth_claim` under
///    `p_pubkey` over the claim-role message. No leaf gate: `P`'s binding is
///    `P_canonical_id`, field 1 of the message inventory (§6.1).
///
/// Both signatures are hybrid (Ed25519 **and** ML-DSA-65) per the ratified
/// R1.A posture — Auth-P has no membership-proof classical fallback, so an
/// ML-DSA-only auth would be a single point of cryptographic failure.
///
/// `reward_commits` and `tx_signable` are the same tx-level context the
/// wallet builder signed over; a destination swap or cross-tx replay changes
/// the recomputed message and both signatures reject. `network` is the
/// verifying node's (its trust's, `NETWORK_IDENTITY.md` NI-F11): an emission
/// signed for another network recomputes to another message and is refused
/// here, whatever proofs the transaction carries.
pub fn emission_vin_verify_auth(
    vin: &ArchivalRewardEmissionVin,
    reward_commits: &[RewardCommit],
    tx_signable: &TxSignableHash,
    network: &ChainNetwork,
) -> Result<AuthVerified, EmissionVerifyError> {
    verify_persona_auth(vin, reward_commits, tx_signable, network)?.verify_backing_auth()
}

/// Auth-P passed. The pending backing check borrows the same vin and carries
/// its backing-role message, so neither the key nor the transaction can be
/// substituted between the two stages.
#[derive(Debug)]
pub struct PersonaAuthVerified<'a> {
    vin: &'a ArchivalRewardEmissionVin,
    backing_message: Framed64,
}

impl PersonaAuthVerified<'_> {
    /// Finish the two-signature witness after the backing proof passes.
    pub fn verify_backing_auth(self) -> Result<AuthVerified, EmissionVerifyError> {
        verify_hybrid_auth(
            &self.vin.backing.backing_pubkey,
            &self.backing_message,
            &self.vin.auth_backing,
            EmissionAuthRole::Backing,
        )?;
        Ok(AuthVerified { _sealed: () })
    }
}

/// Authenticate the claimant before any archival state is read (CVP-D5).
pub fn verify_persona_auth<'a>(
    vin: &'a ArchivalRewardEmissionVin,
    reward_commits: &[RewardCommit],
    tx_signable: &TxSignableHash,
    network: &ChainNetwork,
) -> Result<PersonaAuthVerified<'a>, EmissionVerifyError> {
    let msgs = vin.auth_msgs(network, reward_commits, tx_signable)?;
    verify_hybrid_auth(
        &vin.p_pubkey,
        &msgs.claim,
        &vin.auth_claim,
        EmissionAuthRole::Claim,
    )?;
    Ok(PersonaAuthVerified {
        vin,
        backing_message: msgs.backing,
    })
}

/// One hybrid (Ed25519 + ML-DSA-65) auth verification with role-tagged
/// rejections. Lengths are already canonical (`validate` pinned them);
/// deserialization can still fail on malformed component encodings.
fn verify_hybrid_auth(
    pubkey_bytes: &[u8],
    msg: &Framed64,
    sig_bytes: &[u8],
    role: EmissionAuthRole,
) -> Result<(), EmissionVerifyError> {
    let Ok(pubkey) = HybridPublicKey::from_canonical_bytes(pubkey_bytes) else {
        return Err(EmissionVerifyError::AuthMalformed { role });
    };
    let Ok(sig) = HybridSignature::from_canonical_bytes(sig_bytes) else {
        return Err(EmissionVerifyError::AuthMalformed { role });
    };
    // The scheme-level domain is the role's surface (SA-R-2): a claim-role
    // signature is not a valid backing-role signature and vice versa.
    let domain: &[u8] = match role {
        EmissionAuthRole::Claim => shekyl_crypto_pq::signature::SCHEME_DOMAIN_EMISSION_CLAIM,
        EmissionAuthRole::Backing => shekyl_crypto_pq::signature::SCHEME_DOMAIN_EMISSION_BACKING,
    };
    HybridEd25519MlDsa
        .verify(&pubkey, domain, msg.as_bytes(), &sig)
        .map_err(|_| EmissionVerifyError::AuthRejected { role })
}

/// The fail-closed assembly: all three witnesses, or no verdict.
///
/// Infallible by design — every fallible check already ran inside the
/// witness minters, and the types guarantee they did. C-1's dispatch calls
/// the three minters in the §7.1 fail-fast order and assembles here.
#[must_use]
pub fn emission_vin_verify(
    claims: ClaimsVerified,
    _backing: BackingVerified,
    _auth: AuthVerified,
) -> EmissionVerified {
    EmissionVerified {
        epochs_to_commit: claims.epochs_to_commit,
        total_reward: claims.total_reward,
    }
}
