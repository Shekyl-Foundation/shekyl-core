use core::cmp::Ordering;
use std_shims::io::{self, Read, Write};
#[allow(unused_imports)]
use std_shims::prelude::*;

use zeroize::Zeroize;

use shekyl_archival_retention::{
    ArchivalServeCreditResponse, VIN_TYPE_ARCHIVAL_SERVE_CREDIT_RESPONSE,
};

use crate::{
    fcmp::{bulletproofs::Bulletproof, CoinbaseBase, PrunedProofs},
    io::*,
    primitives::keccak256,
};

fn wire_error(err: &shekyl_archival_retention::WireError) -> io::Error {
    io::Error::other(err.to_string())
}

/// The maximum size for a non-miner transaction.
pub const MAX_NON_MINER_TRANSACTION_SIZE: usize = 1_000_000;

const MAX_MINER_TRANSACTION_INPUTS: usize = 1;

const NON_MINER_TRANSACTION_INPUT_SIZE_LOWER_BOUND: usize = 32;
const NON_MINER_TRANSACTION_INPUTS_UPPER_BOUND: usize =
    MAX_NON_MINER_TRANSACTION_SIZE / NON_MINER_TRANSACTION_INPUT_SIZE_LOWER_BOUND;

const fn const_max(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// An upper bound for the amount of inputs within a transaction.
pub const INPUTS_UPPER_BOUND: usize = const_max(
    MAX_MINER_TRANSACTION_INPUTS,
    NON_MINER_TRANSACTION_INPUTS_UPPER_BOUND,
);

const NON_MINER_TRANSACTION_OUTPUT_SIZE_LOWER_BOUND: usize = 32;
const MAX_NON_MINER_TRANSACTION_OUTPUTS: usize =
    MAX_NON_MINER_TRANSACTION_SIZE / NON_MINER_TRANSACTION_OUTPUT_SIZE_LOWER_BOUND;

/// An input in the Shekyl protocol.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Input {
    /// An input for a miner transaction, which is generating new coins.
    Gen(usize),
    /// An input spending an output on-chain.
    ToKey {
        /// The pool this input spends an output of.
        amount: Option<u64>,
        /// Offset list (empty for FCMP++, which proves against the full UTXO set).
        key_offsets: Vec<u64>,
        /// The key image (linking tag, nullifier) for the spent output.
        key_image: CompressedPoint,
    },
    /// A stake reward claim input (tag 0x03 in binary serialization).
    StakeClaim {
        /// Claimed reward amount.
        amount: u64,
        /// Global output index of the staked output being claimed against.
        staked_output_index: u64,
        /// Claim range start (exclusive: last_claimed_height or creation height).
        from_height: u64,
        /// Claim range end (inclusive); capped at min(current_height, lock_until).
        to_height: u64,
        /// Prevents double-claim for this range.
        key_image: CompressedPoint,
    },
    /// Archival serve-credit response (`txin_archival_serve_credit_response`, tag 4).
    ArchivalServeCreditResponse(ArchivalServeCreditResponse),
}

impl Input {
    /// Write the Input.
    pub fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        match self {
            Input::Gen(height) => {
                w.write_all(&[255])?;
                write_varint(height, w)
            }
            Input::ToKey {
                amount,
                key_offsets,
                key_image,
            } => {
                w.write_all(&[2])?;
                write_varint(&amount.unwrap_or(0), w)?;
                write_vec(write_varint, key_offsets, w)?;
                key_image.write(w)
            }
            Input::StakeClaim {
                amount,
                staked_output_index,
                from_height,
                to_height,
                key_image,
            } => {
                w.write_all(&[3])?;
                write_varint(amount, w)?;
                write_varint(staked_output_index, w)?;
                write_varint(from_height, w)?;
                write_varint(to_height, w)?;
                key_image.write(w)
            }
            Input::ArchivalServeCreditResponse(response) => {
                response.write(w).map_err(|e| wire_error(&e))
            }
        }
    }

    /// Serialize the Input to a `Vec<u8>`.
    pub fn serialize(&self) -> Vec<u8> {
        let mut res = vec![];
        self.write(&mut res)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        res
    }

    /// Read an Input.
    pub fn read<R: Read>(r: &mut R) -> io::Result<Input> {
        Ok(match read_byte(r)? {
            255 => Input::Gen(read_varint(r)?),
            2 => {
                let amount = read_varint(r)?;
                let amount = if amount == 0 { None } else { Some(amount) };
                Input::ToKey {
                    amount,
                    key_offsets: read_vec(read_varint, Some(MAX_NON_MINER_TRANSACTION_SIZE), r)?,
                    key_image: CompressedPoint::read(r)?,
                }
            }
            3 => Input::StakeClaim {
                amount: read_varint(r)?,
                staked_output_index: read_varint(r)?,
                from_height: read_varint(r)?,
                to_height: read_varint(r)?,
                key_image: CompressedPoint::read(r)?,
            },
            VIN_TYPE_ARCHIVAL_SERVE_CREDIT_RESPONSE => {
                let response =
                    ArchivalServeCreditResponse::read_payload(r).map_err(|e| wire_error(&e))?;
                Input::ArchivalServeCreditResponse(response)
            }
            _ => Err(io::Error::other(
                "Tried to deserialize unknown/unused input type",
            ))?,
        })
    }
}

/// An output in the Shekyl protocol.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Output {
    /// The pool this output should be sorted into.
    pub amount: Option<u64>,
    /// The key which can spend this output.
    pub key: CompressedPoint,
    /// The view tag for this output, as used to accelerate scanning.
    pub view_tag: Option<u8>,
    /// If this output is a staked output, the staking metadata.
    pub staking: Option<StakingMeta>,
}

/// Metadata attached to a staked output (serialized as tag 0x04).
///
/// `lock_until` is not stored on-chain. The effective lock expiry is computed
/// dynamically as `creation_height + tier_lock_blocks` wherever needed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct StakingMeta {
    /// Tier index: 0=short, 1=medium, 2=long.
    pub lock_tier: u8,
}

impl Output {
    /// Write the Output.
    pub fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        write_varint(&self.amount.unwrap_or(0), w)?;
        if let Some(staking) = &self.staking {
            w.write_all(&[4])?; // txout_to_staked_key tag
            w.write_all(&self.key.to_bytes())?;
            if let Some(view_tag) = self.view_tag {
                w.write_all(&[view_tag])?;
            } else {
                w.write_all(&[0])?;
            }
            w.write_all(&[staking.lock_tier])?;
        } else {
            w.write_all(&[2 + u8::from(self.view_tag.is_some())])?;
            w.write_all(&self.key.to_bytes())?;
            if let Some(view_tag) = self.view_tag {
                w.write_all(&[view_tag])?;
            }
        }
        Ok(())
    }

    /// Write the Output to a `Vec<u8>`.
    pub fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(8 + 1 + 32);
        self.write(&mut res)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        res
    }

    /// Read an Output.
    pub fn read<R: Read>(rct: bool, r: &mut R) -> io::Result<Output> {
        let raw_amount: u64 = read_varint(r)?;

        let tag = read_byte(r)?;
        match tag {
            2 | 3 => {
                let amount = if rct {
                    if raw_amount != 0 {
                        Err(io::Error::other("confidential TX output amount wasn't 0"))?;
                    }
                    None
                } else {
                    Some(raw_amount)
                };
                let key = CompressedPoint::read(r)?;
                let view_tag = if tag == 3 { Some(read_byte(r)?) } else { None };
                Ok(Output {
                    amount,
                    key,
                    view_tag,
                    staking: None,
                })
            }
            4 => {
                // txout_to_staked_key: key(32) view_tag(1) lock_tier(1)
                // Staked outputs have explicit (non-zero) amounts regardless of RCT flag
                let amount = Some(raw_amount);
                let key = CompressedPoint::read(r)?;
                let view_tag = Some(read_byte(r)?);
                let lock_tier = read_byte(r)?;
                Ok(Output {
                    amount,
                    key,
                    view_tag,
                    staking: Some(StakingMeta { lock_tier }),
                })
            }
            _ => Err(io::Error::other(
                "Tried to deserialize unknown/unused output type",
            )),
        }
    }
}

/// An additional timelock for a transaction.
///
/// Outputs are locked by a default timelock. If a timelock is explicitly specified, the
/// longer of the two will be the timelock used.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub enum Timelock {
    /// No additional timelock.
    None,
    /// Additionally locked until this block.
    Block(usize),
    /// Additionally locked until this many seconds since the epoch.
    Time(u64),
}

impl Timelock {
    /// Write the Timelock.
    pub fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        match self {
            Timelock::None => write_varint(&0u8, w),
            Timelock::Block(block) => write_varint(block, w),
            Timelock::Time(time) => write_varint(time, w),
        }
    }

    /// Serialize the Timelock to a `Vec<u8>`.
    pub fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(1);
        self.write(&mut res)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        res
    }

    /// Read a Timelock.
    pub fn read<R: Read>(r: &mut R) -> io::Result<Self> {
        const TIMELOCK_BLOCK_THRESHOLD: usize = 500_000_000;

        let raw = read_varint::<_, u64>(r)?;
        Ok(if raw == 0 {
            Timelock::None
        } else if raw
            < u64::try_from(TIMELOCK_BLOCK_THRESHOLD)
                .expect("TIMELOCK_BLOCK_THRESHOLD didn't fit in a u64")
        {
            Timelock::Block(usize::try_from(raw).expect(
        "timelock overflowed usize despite being less than a const representable with a usize",
      ))
        } else {
            Timelock::Time(raw)
        })
    }
}

impl PartialOrd for Timelock {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Timelock::None, Timelock::None) => Some(Ordering::Equal),
            (Timelock::None, _) => Some(Ordering::Less),
            (_, Timelock::None) => Some(Ordering::Greater),
            (Timelock::Block(a), Timelock::Block(b)) => a.partial_cmp(b),
            (Timelock::Time(a), Timelock::Time(b)) => a.partial_cmp(b),
            _ => None,
        }
    }
}

/// The transaction prefix.
///
/// Contains most parts of the transaction needed to handle it. Excludes proofs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TransactionPrefix {
    /// The timelock this transaction is additionally constrained by.
    pub additional_timelock: Timelock,
    /// The inputs for this transaction.
    pub inputs: Vec<Input>,
    /// The outputs for this transaction.
    pub outputs: Vec<Output>,
    /// The additional data included within the transaction (used by wallets for scanning data).
    pub extra: Vec<u8>,
}

impl TransactionPrefix {
    fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        self.additional_timelock.write(w)?;
        write_vec(Input::write, &self.inputs, w)?;
        write_vec(Output::write, &self.outputs, w)?;
        write_varint(&self.extra.len(), w)?;
        w.write_all(&self.extra)
    }

    /// Read a TransactionPrefix.
    pub fn read<R: Read>(r: &mut R) -> io::Result<TransactionPrefix> {
        let additional_timelock = Timelock::read(r)?;

        let inputs = read_vec(|r| Input::read(r), Some(INPUTS_UPPER_BOUND), r)?;
        if inputs.is_empty() {
            Err(io::Error::other("transaction had no inputs"))?;
        }
        let is_miner_tx = matches!(inputs[0], Input::Gen { .. });

        let max_outputs = if is_miner_tx {
            None
        } else {
            Some(MAX_NON_MINER_TRANSACTION_OUTPUTS)
        };
        let mut prefix = TransactionPrefix {
            additional_timelock,
            inputs,
            outputs: read_vec(|r| Output::read(!is_miner_tx, r), max_outputs, r)?,
            extra: vec![],
        };
        let max_extra = if is_miner_tx {
            None
        } else {
            Some(MAX_NON_MINER_TRANSACTION_SIZE)
        };
        prefix.extra = read_vec(read_byte, max_extra, r)?;
        Ok(prefix)
    }

    fn hash(&self) -> [u8; 32] {
        let mut buf = vec![];
        // The version varint is the first field of the C++ `transaction_prefix`
        // serialization, so it is part of the prefix hash preimage. Shekyl's
        // sole transaction version is 3; emitting 2 here would desync the tx
        // hash from the daemon's `get_transaction_prefix_hash`.
        write_varint(&3u8, &mut buf).expect("write failed but <Vec as io::Write> doesn't fail");
        self.write(&mut buf)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        keccak256(buf)
    }
}

#[allow(private_bounds, private_interfaces)]
mod sealed {
    use super::*;
    use crate::fcmp::*;
    use core::fmt::Debug;

    pub(crate) trait PotentiallyPrunedProofs: Clone + PartialEq + Eq + Debug {
        fn write(&self, w: &mut impl Write) -> io::Result<()>;
        /// Read the spend-proof body. The `RCTTypeFcmpPlusPlusPqc` type byte has
        /// already been consumed and validated by the caller (`TxProofs::read`);
        /// the coinbase (`RCTTypeNull`) base is handled separately.
        fn read_body(inputs: usize, outputs: usize, r: &mut impl Read) -> io::Result<Self>;
    }

    impl PotentiallyPrunedProofs for Proofs {
        fn write(&self, w: &mut impl Write) -> io::Result<()> {
            self.write(w)
        }
        fn read_body(inputs: usize, outputs: usize, r: &mut impl Read) -> io::Result<Self> {
            Proofs::read_body(inputs, outputs, r)
        }
    }

    impl PotentiallyPrunedProofs for PrunedProofs {
        fn write(&self, w: &mut impl Write) -> io::Result<()> {
            self.base.write(w, crate::fcmp::ProofType::FcmpPlusPlusPqc)
        }
        fn read_body(_inputs: usize, outputs: usize, r: &mut impl Read) -> io::Result<Self> {
            Ok(Self {
                base: ProofBase::read_body(outputs, r)?,
            })
        }
    }

    trait Sealed {}

    /// A trait representing either pruned or not pruned proofs.
    pub trait PotentiallyPruned: Sealed {
        /// Potentially-pruned proofs.
        type Proofs: PotentiallyPrunedProofs;
    }
    /// A marker for an object which isn't pruned.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct NotPruned;
    impl Sealed for NotPruned {}
    impl PotentiallyPruned for NotPruned {
        type Proofs = Proofs;
    }
    /// A marker for an object which is pruned.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct Pruned;
    impl Sealed for Pruned {}
    impl PotentiallyPruned for Pruned {
        type Proofs = PrunedProofs;
    }
}
pub use sealed::*;

/// The proof section of a transaction.
///
/// Every Shekyl transaction is wire-version 3, but its proof section takes one
/// of two shapes, distinguished by the leading type byte (the inherited C++
/// `rct` type — Shekyl uses no ring signatures, see `docs/FCMP_PLUS_PLUS.md`
/// §4):
///
/// - [`TxProofs::Coinbase`] — type `0` (C++ `RCTTypeNull`): a per-output base
///   only (commitment + encrypted amount/label), with no prunable proof. Every
///   coinbase output carries a real Pedersen commitment because it is a
///   curve-tree leaf.
/// - [`TxProofs::Spend`] — type `7` (C++ `RCTTypeFcmpPlusPlusPqc`): a base plus
///   a (possibly-pruned) prunable FCMP++ proof.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TxProofs<P: PotentiallyPruned = NotPruned> {
    /// A coinbase's base-only proof data (`RCTTypeNull`).
    Coinbase(CoinbaseBase),
    /// A spend's base + (possibly-pruned) prunable proof (`RCTTypeFcmpPlusPlusPqc`).
    Spend(P::Proofs),
}

#[allow(private_bounds)]
impl<P: PotentiallyPruned> TxProofs<P> {
    /// Whether these proofs belong to a coinbase transaction.
    pub fn is_coinbase(&self) -> bool {
        matches!(self, TxProofs::Coinbase(_))
    }

    /// Write the proof section (leading type byte + body).
    pub fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        match self {
            TxProofs::Coinbase(base) => base.write(w),
            TxProofs::Spend(proofs) => proofs.write(w),
        }
    }

    /// Read the proof section, dispatching on the leading type byte. `outputs`
    /// (from the prefix) drives the non-length-prefixed per-output base vectors.
    pub fn read<R: Read>(inputs: usize, outputs: usize, r: &mut R) -> io::Result<Self> {
        let proof_type = read_byte(r)?;
        match proof_type {
            // RCTTypeNull: coinbase, base-only, no prunable proof.
            0 => Ok(TxProofs::Coinbase(CoinbaseBase::read_body(outputs, r)?)),
            // RCTTypeFcmpPlusPlusPqc: spend, base + prunable proof.
            7 => Ok(TxProofs::Spend(P::Proofs::read_body(inputs, outputs, r)?)),
            _ => Err(io::Error::other(
                "invalid transaction proof type (expected RCTTypeNull=0 or RCTTypeFcmpPlusPlusPqc=7)",
            )),
        }
    }
}

/// A Shekyl transaction (always version 3).
///
/// Shekyl does not support v1 (CryptoNote) or v2 (Monero RingCT) transactions.
/// Every transaction is version 3 from genesis (`CURRENT_TRANSACTION_VERSION` in
/// `src/cryptonote_config.h`; the daemon rejects `tx.version < 3`). The single
/// enum variant reflects that there is exactly one admissible wire version; the
/// coinbase-vs-spend distinction lives in [`TxProofs`], where the wire type byte
/// is.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Transaction<P: PotentiallyPruned = NotPruned> {
    /// The Shekyl transaction (version 3).
    V3 {
        /// The transaction's prefix.
        prefix: TransactionPrefix,
        /// The transaction's proof section (coinbase base, or spend proofs).
        proofs: TxProofs<P>,
    },
}

#[allow(private_bounds)]
impl<P: PotentiallyPruned> Transaction<P> {
    /// Get the version of this transaction (always 3).
    pub fn version(&self) -> u8 {
        3
    }

    /// Get the TransactionPrefix of this transaction.
    pub fn prefix(&self) -> &TransactionPrefix {
        match self {
            Transaction::V3 { prefix, .. } => prefix,
        }
    }

    /// Get a mutable reference to the TransactionPrefix of this transaction.
    pub fn prefix_mut(&mut self) -> &mut TransactionPrefix {
        match self {
            Transaction::V3 { prefix, .. } => prefix,
        }
    }

    /// Write the Transaction.
    pub fn write<W: Write>(&self, w: &mut W) -> io::Result<()> {
        write_varint(&3u8, w)?;
        let Transaction::V3 { prefix, proofs } = self;
        prefix.write(w)?;
        proofs.write(w)
    }

    /// Write the Transaction to a `Vec<u8>`.
    pub fn serialize(&self) -> Vec<u8> {
        let mut res = Vec::with_capacity(2048);
        self.write(&mut res)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        res
    }

    /// Read a Transaction.
    pub fn read<R: Read>(r: &mut R) -> io::Result<Self> {
        let version: u64 = read_varint(r)?;
        if version != 3 {
            Err(io::Error::other(
                "only v3 transactions are supported by Shekyl",
            ))?;
        }
        let prefix = TransactionPrefix::read(r)?;

        let proofs = TxProofs::<P>::read(prefix.inputs.len(), prefix.outputs.len(), r)?;
        Ok(Transaction::V3 { prefix, proofs })
    }
}

impl Transaction<NotPruned> {
    /// The hash of the transaction.
    pub fn hash(&self) -> [u8; 32] {
        let Transaction::V3 { prefix, proofs } = self;
        let mut hashes = Vec::with_capacity(96);

        hashes.extend(prefix.hash());

        match proofs {
            // Coinbase (RCTTypeNull): the base hash covers the full serialized
            // Null base (`serialize_rctsig_base`: type byte 0, then enc_amounts,
            // enc_labels, commitments), and the prunable hash is the null hash
            // (`serialize_rctsig_prunable` is a no-op for RCTTypeNull). This is
            // the 3-component coinbase variant of `get_transaction_hash`.
            TxProofs::Coinbase(base) => {
                hashes.extend(keccak256(base.serialize()));
                hashes.extend([0; 32]);
            }
            TxProofs::Spend(proofs) => {
                let mut buf = Vec::with_capacity(512);
                proofs
                    .base
                    .write(&mut buf, proofs.proof_type())
                    .expect("write failed but <Vec as io::Write> doesn't fail");
                hashes.extend(keccak256(&buf));

                let mut prunable_buf = Vec::with_capacity(1024);
                proofs
                    .prunable
                    .write(&mut prunable_buf)
                    .expect("write failed but <Vec as io::Write> doesn't fail");
                hashes.extend(keccak256(prunable_buf));
            }
        }

        keccak256(hashes)
    }

    /// Calculate the hash of this transaction as needed for signing it.
    ///
    /// Returns None if the transaction is a coinbase (without proofs).
    pub fn signature_hash(&self) -> Option<[u8; 32]> {
        let Transaction::V3 { prefix, proofs } = self;
        let TxProofs::Spend(proofs) = proofs else {
            return None;
        };

        let mut hashes = Vec::with_capacity(96);
        hashes.extend(prefix.hash());

        let mut base_buf = Vec::with_capacity(512);
        proofs
            .base
            .write(&mut base_buf, proofs.proof_type())
            .expect("write failed but <Vec as io::Write> doesn't fail");
        hashes.extend(keccak256(&base_buf));

        let mut sig_buf = Vec::with_capacity(1024);
        proofs
            .prunable
            .signature_write(&mut sig_buf)
            .expect("write failed but <Vec as io::Write> doesn't fail");
        hashes.extend(keccak256(sig_buf));

        Some(keccak256(hashes))
    }

    /// Calculate the transaction's weight.
    pub fn weight(&self) -> usize {
        let blob_size = self.serialize().len();
        let Transaction::V3 { prefix, proofs } = self;
        if proofs.is_coinbase() {
            return blob_size;
        }
        blob_size + Bulletproof::calculate_clawback(true, prefix.outputs.len()).0
    }
}

impl From<Transaction<NotPruned>> for Transaction<Pruned> {
    fn from(tx: Transaction<NotPruned>) -> Transaction<Pruned> {
        let Transaction::V3 { prefix, proofs } = tx;
        let proofs = match proofs {
            TxProofs::Coinbase(base) => TxProofs::Coinbase(base),
            TxProofs::Spend(proofs) => TxProofs::Spend(PrunedProofs { base: proofs.base }),
        };
        Transaction::V3 { prefix, proofs }
    }
}
