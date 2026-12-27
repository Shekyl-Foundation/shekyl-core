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
use shekyl_engine_core::ServingPosture;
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
    /// One of the wallet's files (`-29530`'s and `-29132`'s `data.file`).
    pub enum WalletFileWord {
        /// The wallet file.
        Wallet = "wallet",
        /// The keys file.
        Keys = "keys",
        /// The curve-tree store.
        CurveTree = "curvetree",
        /// The persona store.
        PStore = "pstore",
        /// The persona scan.
        PScan = "pscan",
        /// The pending staking records.
        Pending = "pending",
        /// The staking outcomes.
        Outcomes = "outcomes",
        /// The multisig state.
        Multisig = "multisig",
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
        }
    }
}

/// Publish the words of a keyword set this crate does not declare, read
/// from the set's own list and its own spelling: the signer's faults and a
/// shard fetch's attempt outcomes, which the builder, the engine and the
/// daemon's contract each list whole (`ALL`).
pub(crate) fn foreign_words<T: Copy>(names: &mut Names, all: &[T], word: fn(T) -> &'static str) {
    for member in all {
        names.keyword(word(*member));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyword::Keyword;

    /// The wire words are the engine's own where the engine still spells
    /// one, so a file's stem and its keyword do not part.
    #[test]
    fn a_wallet_files_word_is_its_name() {
        for file in [
            FamilyFile::Wallet,
            FamilyFile::Keys,
            FamilyFile::CurveTree,
            FamilyFile::PStore,
            FamilyFile::PScan,
            FamilyFile::Pending,
            FamilyFile::Outcomes,
            FamilyFile::Multisig,
        ] {
            assert_eq!(WalletFileWord::from(file).word(), file.name());
        }
        assert_eq!(WalletFileWord::MEMBERS.len(), 8);
    }
}
