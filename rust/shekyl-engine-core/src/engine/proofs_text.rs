// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reading a proof string (`engine::proofs`, which re-exports the public
//! items): the two kinds, the one reader every client takes a proof
//! through, and the words for its refusals.

use shekyl_encoding::armor::{Armor, ArmorError, ArmorReader};

use super::proofs::ProofsError;
use super::proofs_caps::{RESERVE_PROOF_ARMOR, TX_PROOF_ARMOR};

/// The two kinds of proof string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    /// A payment proof (`get_tx_proof` / `check_tx_proof`).
    Tx,
    /// A reserve proof (`get_reserve_proof` / `check_reserve_proof`).
    Reserve,
}

impl ProofKind {
    /// The kind's armor.
    #[must_use]
    pub fn armor(self) -> Armor {
        match self {
            Self::Tx => TX_PROOF_ARMOR,
            Self::Reserve => RESERVE_PROOF_ARMOR,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Tx => Self::Reserve,
            Self::Reserve => Self::Tx,
        }
    }

    /// What the kind is called where a user reads it.
    fn noun(self) -> &'static str {
        match self {
            Self::Tx => "payment proof",
            Self::Reserve => "reserve proof",
        }
    }
}

/// A proof string of one kind, read chunk by chunk into its canonical
/// form: the armor's reader ([`ArmorReader`]) with the proof's words.
///
/// The one way a proof string is read, here and by a client: a file is
/// pushed as it streams in, a pasted string in one chunk. Whitespace is
/// the armor's ([`shekyl_encoding::armor::is_armor_whitespace`]), the
/// prefix is refused before the length, and the reader holds no more
/// than the longest proof of the kind. [`Self::finish`] yields the string
/// a client sends.
#[derive(Debug)]
pub struct ProofText {
    kind: ProofKind,
    reader: ArmorReader,
}

impl ProofText {
    /// A reader for a proof of `kind`.
    #[must_use]
    pub fn new(kind: ProofKind) -> Self {
        Self {
            kind,
            reader: kind.armor().reader(),
        }
    }

    /// Take the next chunk of text.
    ///
    /// # Errors
    ///
    /// [`ProofsError::Malformed`]: the text is another kind, or not a
    /// proof, or longer than the largest proof of the kind.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), ProofsError> {
        self.reader.push(chunk).map_err(|e| self.refused(e))
    }

    /// The canonical proof string.
    ///
    /// # Errors
    ///
    /// As [`Self::push`], and [`ProofsError::Malformed`] if the text is
    /// shorter than the prefix or not text.
    pub fn finish(self) -> Result<String, ProofsError> {
        let Self { kind, reader } = self;
        let head = reader.head().to_vec();
        reader.finish().map_err(|e| proof_refusal(kind, e, &head))
    }

    fn refused(&self, e: ArmorError) -> ProofsError {
        proof_refusal(self.kind, e, self.reader.head())
    }
}

/// The words for a refusal of a proof of `kind`. `head` is what the
/// reader kept: on a refused prefix, the start that names the kind it is
/// instead, when it names one.
fn proof_refusal(kind: ProofKind, e: ArmorError, head: &[u8]) -> ProofsError {
    let armor = kind.armor();
    let malformed = |why: String| ProofsError::Malformed(why);
    match e {
        ArmorError::MissingPrefix if names_kind(head, kind, kind.other()) => malformed(format!(
            "this is a {}, not a {}",
            kind.other().noun(),
            kind.noun()
        )),
        ArmorError::MissingPrefix => malformed(format!(
            "not a {}: it does not start with {}",
            kind.noun(),
            armor.prefix()
        )),
        ArmorError::OverCeiling => malformed(format!(
            "longer than the largest {} ({} characters)",
            kind.noun(),
            armor.max_armored_len()
        )),
        ArmorError::Damaged => ProofsError::Damaged,
        other => malformed(format!("not a {}: {other}", kind.noun())),
    }
}

/// Whether `head`, the characters a reader of `asked` kept before it
/// refused the prefix, are the start of a proof of `other`. The reader
/// stops at `asked`'s prefix length, so the two prefixes are compared on
/// the shorter of that and `other`'s; a text shorter than both names
/// neither.
fn names_kind(head: &[u8], asked: ProofKind, other: ProofKind) -> bool {
    let other_prefix = other.armor().prefix().as_bytes();
    let compared = asked.armor().prefix().len().min(other_prefix.len());
    head.len() >= compared && head[..compared] == other_prefix[..compared]
}

/// Read a proof string of `kind`: its canonical form ([`ProofText`]),
/// then its base64url and its checksum.
pub(super) fn decode_proof_payload(proof: &str, kind: ProofKind) -> Result<Vec<u8>, ProofsError> {
    let mut text = ProofText::new(kind);
    text.push(proof.as_bytes())?;
    let canonical = text.finish()?;
    kind.armor()
        .decode(&canonical)
        .and_then(shekyl_encoding::armor::Unarmored::into_payload)
        .map_err(|e| proof_refusal(kind, e, &[]))
}
