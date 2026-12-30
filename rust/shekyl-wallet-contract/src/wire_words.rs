// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet RPC's keywords for words an engine type names
//! (`INPUT_GRAMMAR.md` §16.14).
//!
//! An engine type says what happened; the wire word is the contract's.
//! Each set here is a [`keyword_set!`](crate::keyword_set) with an
//! exhaustive map from the engine's type, so a new engine variant does not
//! compile until it has a word, and the word is spelled once, here, where
//! the walk gate reads it.

use shekyl_engine_core::engine::error::FinalityBreach;
use shekyl_engine_core::engine::proofs::TxProofDirection;
use shekyl_engine_core::{InternalSignFault, ServingPosture, SignerFault};
use shekyl_engine_file::FamilyFile;
use shekyl_engine_state::UnspendableReason;

use crate::names::Names;

crate::keyword_set! {
    /// Why a rollback past finality was refused (`-29211`'s `data.breach`).
    pub enum FinalityBreachWord {
        /// The dropped span was measured past the window.
        Measured = "measured",
        /// The hash record ended before a common ancestor was found.
        RecordEnded = "record-ended",
    }
}

impl From<FinalityBreach> for FinalityBreachWord {
    fn from(breach: FinalityBreach) -> Self {
        match breach {
            FinalityBreach::Measured => Self::Measured,
            FinalityBreach::RecordEnded => Self::RecordEnded,
        }
    }
}

crate::keyword_set! {
    /// The transaction-key store's state (`get_wallet_info`'s
    /// `tx_keys.state`, IG-Q143).
    pub enum TxKeysStateWord {
        /// The file opened when the wallet did, or the wallet has sent
        /// nothing and has no file yet.
        Present = "present",
        /// The wallet has sent and has no file.
        Missing = "missing",
        /// The file is there and does not open.
        Damaged = "damaged",
    }
}

impl From<shekyl_engine_core::engine::TxKeysState> for TxKeysStateWord {
    fn from(state: shekyl_engine_core::engine::TxKeysState) -> Self {
        use shekyl_engine_core::engine::TxKeysState as S;
        match state {
            S::Present => Self::Present,
            S::Missing => Self::Missing,
            S::Damaged => Self::Damaged,
        }
    }
}

crate::keyword_set! {
    /// What the serving host is obligated to serve (`staking_info`'s
    /// `posture`).
    pub enum ServingPostureWord {
        /// The shards the market bond names.
        Market = "market",
        /// The complete tree, without earning.
        SupportCompleteTree = "support-complete-tree",
    }
}

impl From<ServingPosture> for ServingPostureWord {
    fn from(posture: ServingPosture) -> Self {
        match posture {
            ServingPosture::Market => Self::Market,
            ServingPosture::SupportCompleteTree => Self::SupportCompleteTree,
        }
    }
}

crate::keyword_set! {
    /// Which side of a transaction a proof speaks for (`get_tx_proof` and
    /// `check_tx_proof`'s `direction`).
    pub enum ProofDirection {
        /// The sender's proof: it carries the transaction key.
        Outbound = "outbound",
        /// The recipient's proof.
        Inbound = "inbound",
    }
}

impl From<TxProofDirection> for ProofDirection {
    fn from(direction: TxProofDirection) -> Self {
        match direction {
            TxProofDirection::Outbound => Self::Outbound,
            TxProofDirection::Inbound => Self::Inbound,
        }
    }
}

crate::keyword_set! {
    /// Why a received output can never be spent from this wallet
    /// (`get_transfers`' `unspendable_reason`).
    pub enum UnspendableReasonWord {
        /// The published leaf entry is not this wallet's derivation.
        PqcLeafMismatch = "pqc-leaf-mismatch",
        /// The transaction carries no leaf entry for the output.
        PqcLeafEntryAbsent = "pqc-leaf-entry-absent",
        /// A multisig output's entry is absent.
        MultisigEntryAbsent = "multisig-entry-absent",
        /// A multisig output's group size check failed.
        MultisigGroupSize = "multisig-group-size",
        /// A multisig output's member hashes do not decrypt.
        MultisigHashesUndecryptable = "multisig-hashes-undecryptable",
        /// A multisig member's decapsulation failed.
        MultisigMemberDecap = "multisig-member-decap",
        /// A multisig member's key hash check failed.
        MultisigMemberKeyHash = "multisig-member-key-hash",
        /// Two multisig members carry one key hash.
        MultisigDuplicateKeyHash = "multisig-duplicate-key-hash",
        /// A multisig output's leaf does not match.
        MultisigLeafMismatch = "multisig-leaf-mismatch",
    }
}

impl From<UnspendableReason> for UnspendableReasonWord {
    fn from(reason: UnspendableReason) -> Self {
        match reason {
            UnspendableReason::PqcLeafMismatch => Self::PqcLeafMismatch,
            UnspendableReason::PqcLeafEntryAbsent => Self::PqcLeafEntryAbsent,
            UnspendableReason::MultisigEntryAbsent => Self::MultisigEntryAbsent,
            UnspendableReason::MultisigGroupSize => Self::MultisigGroupSize,
            UnspendableReason::MultisigHashesUndecryptable => Self::MultisigHashesUndecryptable,
            UnspendableReason::MultisigMemberDecap => Self::MultisigMemberDecap,
            UnspendableReason::MultisigMemberKeyHash => Self::MultisigMemberKeyHash,
            UnspendableReason::MultisigDuplicateKeyHash => Self::MultisigDuplicateKeyHash,
            UnspendableReason::MultisigLeafMismatch => Self::MultisigLeafMismatch,
        }
    }
}

crate::keyword_set! {
    /// One of the wallet's files (`-29023`'s `data.file`).
    pub enum WalletFileWord {
        /// The wallet file.
        Wallet = "wallet",
        /// The keys file.
        Keys = "keys",
        /// The curve-tree store.
        CurveTree = "curve-tree",
        /// The persona store.
        PStore = "persona-store",
        /// The persona scan.
        PScan = "persona-scan",
        /// The pending staking records.
        Pending = "pending",
        /// The staking outcomes.
        Outcomes = "outcomes",
        /// The multisig state.
        Multisig = "multisig",
        /// The transaction-key store (IG-Q141).
        TxKeys = "tx-keys",
    }
}

impl From<FamilyFile> for WalletFileWord {
    fn from(file: FamilyFile) -> Self {
        match file {
            FamilyFile::Wallet => Self::Wallet,
            FamilyFile::Keys => Self::Keys,
            FamilyFile::CurveTree => Self::CurveTree,
            FamilyFile::PStore => Self::PStore,
            FamilyFile::PScan => Self::PScan,
            FamilyFile::Pending => Self::Pending,
            FamilyFile::Outcomes => Self::Outcomes,
            FamilyFile::Multisig => Self::Multisig,
            FamilyFile::TxKeys => Self::TxKeys,
        }
    }
}

crate::keyword_set! {
    /// A wallet-side signing fault outside the builder (`-29119`'s
    /// `data.fault`).
    pub enum SignerFaultWord {
        /// A structural failure during signing.
        Primitive = "primitive",
        /// An input's handle did not match its derivation.
        HandleMismatch = "handle-mismatch",
        /// A spendable input had no key image.
        MissingKeyImage = "missing-key-image",
        /// An input's source ciphertext did not decapsulate.
        SourceDecapsulation = "source-decapsulation",
        /// A recipient id the label cannot echo reached signing.
        RidNotEncodable = "rid-unencodable",
        /// A proof message reached the signer.
        Proof = "proof",
        /// The signed bulletproof bytes did not parse.
        BulletproofParse = "bulletproof-parse",
        /// The OS random source failed.
        Randomness = "randomness",
        /// The key owner held no exit keys for the slot.
        ExitKeysNotHeld = "exit-keys-unheld",
        /// A key-set operation that does not serve the wallet's keys was asked
        /// for them.
        KeySetNotServed = "key-set-unserved",
    }
}

impl From<SignerFault> for SignerFaultWord {
    fn from(fault: SignerFault) -> Self {
        match fault {
            SignerFault::Primitive => Self::Primitive,
            SignerFault::HandleMismatch => Self::HandleMismatch,
            SignerFault::MissingKeyImage => Self::MissingKeyImage,
            SignerFault::SourceDecapsulation => Self::SourceDecapsulation,
            SignerFault::RidNotEncodable => Self::RidNotEncodable,
            SignerFault::Proof => Self::Proof,
            SignerFault::BulletproofParse => Self::BulletproofParse,
            SignerFault::Randomness => Self::Randomness,
            SignerFault::ExitKeysNotHeld => Self::ExitKeysNotHeld,
            SignerFault::KeySetNotServed => Self::KeySetNotServed,
        }
    }
}

crate::keyword_set! {
    /// A transaction builder invariant that failed (`-29119`'s `data.fault`).
    pub enum InternalSignFaultWord {
        /// The build had no inputs.
        NoInputs = "inputs-empty",
        /// The build had no outputs.
        NoOutputs = "outputs-empty",
        /// The build had fewer outputs than a transaction carries.
        TooFewOutputs = "too-few-outputs",
        /// An input carried zero.
        ZeroInputAmount = "zero-input-amount",
        /// An output carried zero.
        ZeroOutputAmount = "zero-output-amount",
        /// The inputs' sum overflowed.
        InputAmountOverflow = "input-amount-overflow",
        /// The outputs' sum overflowed.
        OutputAmountOverflow = "output-amount-overflow",
        /// The inputs did not cover the outputs and the fee.
        InsufficientFunds = "insufficient-funds",
        /// An input's PQC leaf could not be derived.
        PqcLeafDerivation = "pqc-leaf-derivation",
        /// The tree had no depth.
        ZeroTreeDepth = "zero-tree-depth",
        /// The tree was shallower than a path needs.
        TreeTooShallow = "tree-too-shallow",
        /// The tree was deeper than the builder takes.
        TreeDepthTooLarge = "tree-depth-too-large",
        /// A branch layer did not match the tree.
        BranchLayerMismatch = "branch-layer-mismatch",
        /// A combined shared secret had the wrong length.
        InvalidCombinedSsLength = "invalid-combined-ss-length",
        /// The range proof failed.
        BulletproofError = "bulletproof",
        /// The membership proof failed.
        FcmpProveError = "fcmp-prove",
        /// A PQC signature failed.
        PqcSignError = "pqc-sign",
        /// The transaction did not encode.
        WireError = "wire",
        /// The built transaction did not balance.
        BalanceSelfCheck = "balance-self-check",
        /// The built transaction's membership proof did not verify.
        MembershipSelfCheck = "membership-self-check",
    }
}

impl From<InternalSignFault> for InternalSignFaultWord {
    fn from(fault: InternalSignFault) -> Self {
        use InternalSignFault as F;
        match fault {
            F::NoInputs => Self::NoInputs,
            F::NoOutputs => Self::NoOutputs,
            F::TooFewOutputs => Self::TooFewOutputs,
            F::ZeroInputAmount => Self::ZeroInputAmount,
            F::ZeroOutputAmount => Self::ZeroOutputAmount,
            F::InputAmountOverflow => Self::InputAmountOverflow,
            F::OutputAmountOverflow => Self::OutputAmountOverflow,
            F::InsufficientFunds => Self::InsufficientFunds,
            F::PqcLeafDerivation => Self::PqcLeafDerivation,
            F::ZeroTreeDepth => Self::ZeroTreeDepth,
            F::TreeTooShallow => Self::TreeTooShallow,
            F::TreeDepthTooLarge => Self::TreeDepthTooLarge,
            F::BranchLayerMismatch => Self::BranchLayerMismatch,
            F::InvalidCombinedSsLength => Self::InvalidCombinedSsLength,
            F::BulletproofError => Self::BulletproofError,
            F::FcmpProveError => Self::FcmpProveError,
            F::PqcSignError => Self::PqcSignError,
            F::WireError => Self::WireError,
            F::BalanceSelfCheck => Self::BalanceSelfCheck,
            F::MembershipSelfCheck => Self::MembershipSelfCheck,
        }
    }
}

/// `-29119`'s `data.fault`: a word of the signer's set or of the builder's.
/// The two sets share no word, so a reader needs no tag to tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignFaultWord {
    /// The wallet's own signer.
    Signer(SignerFaultWord),
    /// The transaction builder.
    Builder(InternalSignFaultWord),
}

impl SignFaultWord {
    /// The wire keyword.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signer(word) => word.as_str(),
            Self::Builder(word) => word.as_str(),
        }
    }
}

impl std::fmt::Display for SignFaultWord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for SignFaultWord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl crate::names::WireNames for SignFaultWord {
    fn collect(names: &mut Names) {
        SignerFaultWord::collect(names);
        InternalSignFaultWord::collect(names);
    }
}

impl From<SignerFault> for SignFaultWord {
    fn from(fault: SignerFault) -> Self {
        Self::Signer(fault.into())
    }
}

impl From<InternalSignFault> for SignFaultWord {
    fn from(fault: InternalSignFault) -> Self {
        Self::Builder(fault.into())
    }
}

/// Publish the words of a keyword set this crate does not declare, read
/// from the set's own list and its own spelling: a shard fetch's attempt
/// outcomes, which the daemon's contract lists whole (`ALL`).
pub(crate) fn foreign_words<T: Copy>(names: &mut Names, all: &[T], word: fn(T) -> &'static str) {
    for member in all {
        names.keyword(word(*member));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyword::Keyword;

    /// Each file's word, pinned: the word names the file's role, and is no
    /// longer its suffix, which the message alone names. Red edit: map
    /// `FamilyFile::PStore` to `Pending`, or spell it `pstore`.
    #[test]
    fn each_wallet_file_has_its_word() {
        for (file, word) in [
            (FamilyFile::Wallet, "wallet"),
            (FamilyFile::Keys, "keys"),
            (FamilyFile::CurveTree, "curve-tree"),
            (FamilyFile::PStore, "persona-store"),
            (FamilyFile::PScan, "persona-scan"),
            (FamilyFile::Pending, "pending"),
            (FamilyFile::Outcomes, "outcomes"),
            (FamilyFile::Multisig, "multisig"),
            (FamilyFile::TxKeys, "tx-keys"),
        ] {
            assert_eq!(WalletFileWord::from(file).word(), word, "{file:?}");
        }
        assert_eq!(WalletFileWord::MEMBERS.len(), 9);
    }
}
