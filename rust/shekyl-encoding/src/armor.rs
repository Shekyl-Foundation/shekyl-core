// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The armor: one codec for the long strings a program writes and a
//! person only copies, such as a message signature or a payment or
//! reserve proof.
//!
//! An armored string is `<prefix><base64url(payload ‖ checksum)>`:
//!
//! - The prefix names the kind and ends in its armor version and a dot
//!   (`shekylmsgsig1.`). A string of another kind is refused by its
//!   prefix before anything else is read.
//! - base64url is unpadded and canonical-strict (RFC 4648 §5). The
//!   decoder refuses padding, characters outside the alphabet, and
//!   non-zero trailing bits, so a payload has one string.
//! - The checksum is the first [`CHECKSUM_LEN`] bytes of
//!   `cSHAKE256(domain, payload)`, under a domain each kind registers.
//!   It is not a security check: the signature or proof inside is that.
//!   It lets the reader tell a damaged copy from a string that was never
//!   valid, and say so (rule 82).
//!
//! An [`Armor`] is a kind's prefix, checksum domain and largest payload.
//! Its length ceiling, [`Armor::max_encoded_len`], is derived from the
//! largest payload. [`Armor::decode`] enforces it on the string's
//! characters before it allocates anything, so a long input cannot make
//! the reader build a large buffer. ASCII whitespace anywhere after the
//! prefix is skipped: mail and chat hard-wrap a long line, and the
//! spacing is not part of what the checksum and the proof authenticate.
//! A writer never emits whitespace.
//!
//! Bech32m is the wrong codec for these strings. Its checksum is proven
//! only up to 1023 characters, and [`crate::encode_blob`] refuses to
//! write past that.

use base64::Engine as _;

/// Checksum trailer length, in bytes.
pub const CHECKSUM_LEN: usize = 4;

/// The unpadded base64url length of `bytes` bytes: four characters per
/// three bytes, the last group cut to what it carries.
#[must_use]
pub const fn base64url_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// The largest byte count whose unpadded base64url fits in `chars`
/// characters: [`base64url_len`]'s inverse, rounded down.
#[must_use]
pub const fn base64url_capacity(chars: usize) -> usize {
    chars * 3 / 4
}

/// A refusal from [`Armor::decode`], [`Unarmored::payload`] or
/// [`Armor::encode`]. Each kind maps these to its own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ArmorError {
    /// The string does not start with this kind's prefix.
    #[error("the string does not start with this kind's prefix")]
    MissingPrefix,
    /// More characters after the prefix than the largest payload takes.
    /// Refused before decoding.
    #[error("longer than the largest string of this kind")]
    OverCeiling,
    /// base64url with `=` padding: the armor is unpadded.
    #[error("padded base64url")]
    Padded,
    /// Not canonical unpadded base64url: a character outside the
    /// alphabet, an impossible length, or non-zero trailing bits.
    #[error("non-canonical base64url")]
    NonCanonical,
    /// Fewer decoded bytes than the checksum trailer.
    #[error("shorter than its checksum")]
    ShorterThanChecksum,
    /// The checksum does not match: the copy was damaged.
    #[error("the checksum does not match: the copy is damaged")]
    Damaged,
    /// [`Armor::encode`] was given more than the largest payload.
    #[error("the payload is larger than this kind allows")]
    PayloadTooLarge,
}

/// One kind of armored string: its prefix, its checksum domain and its
/// largest payload.
#[derive(Debug, Clone, Copy)]
pub struct Armor {
    prefix: &'static str,
    checksum_domain: &'static [u8],
    max_payload: usize,
}

impl Armor {
    /// The kind whose strings start with `prefix`, carry a checksum under
    /// `checksum_domain`, and hold at most `max_payload` bytes.
    #[must_use]
    pub const fn new(
        prefix: &'static str,
        checksum_domain: &'static [u8],
        max_payload: usize,
    ) -> Self {
        Self {
            prefix,
            checksum_domain,
            max_payload,
        }
    }

    /// The prefix, armor version and dot included.
    #[must_use]
    pub const fn prefix(&self) -> &'static str {
        self.prefix
    }

    /// The largest payload, in bytes, checksum excluded.
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// The length ceiling after the prefix: the base64url characters of
    /// the largest payload and its checksum.
    #[must_use]
    pub const fn max_encoded_len(&self) -> usize {
        base64url_len(self.max_payload + CHECKSUM_LEN)
    }

    /// The longest string of this kind, prefix included.
    #[must_use]
    pub const fn max_armored_len(&self) -> usize {
        self.prefix.len() + self.max_encoded_len()
    }

    /// The string of `payload`: one line, no whitespace.
    ///
    /// # Errors
    ///
    /// [`ArmorError::PayloadTooLarge`] past [`Self::max_payload`]: a
    /// string the reader would refuse is never written.
    pub fn encode(&self, payload: &[u8]) -> Result<String, ArmorError> {
        if payload.len() > self.max_payload {
            return Err(ArmorError::PayloadTooLarge);
        }
        let mut bytes = Vec::with_capacity(payload.len() + CHECKSUM_LEN);
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(&self.checksum(payload));
        let mut out = String::with_capacity(self.prefix.len() + base64url_len(bytes.len()));
        out.push_str(self.prefix);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode_string(&bytes, &mut out);
        Ok(out)
    }

    /// Read `armored`: its prefix, its length, and its base64url. The
    /// checksum is read by [`Unarmored::payload`], so a kind whose
    /// strings have one fixed length can first ask whether the length
    /// is its own.
    ///
    /// Leading and trailing whitespace is trimmed, and ASCII whitespace
    /// after the prefix is skipped. The ceiling counts the characters
    /// that remain, before anything is allocated.
    ///
    /// # Errors
    ///
    /// [`ArmorError::MissingPrefix`], [`ArmorError::OverCeiling`],
    /// [`ArmorError::Padded`] or [`ArmorError::NonCanonical`], in that
    /// order.
    pub fn decode(&self, armored: &str) -> Result<Unarmored, ArmorError> {
        let raw = armored
            .trim()
            .strip_prefix(self.prefix)
            .ok_or(ArmorError::MissingPrefix)?;
        let chars = raw.bytes().filter(|b| !b.is_ascii_whitespace()).count();
        if chars > self.max_encoded_len() {
            return Err(ArmorError::OverCeiling);
        }
        let encoded: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if encoded.contains('=') {
            // The decoder would refuse `=` as outside the alphabet; this
            // names the rule that was broken.
            return Err(ArmorError::Padded);
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&encoded)
            .map_err(|_| ArmorError::NonCanonical)?;
        Ok(Unarmored {
            bytes,
            armor: *self,
        })
    }

    fn checksum(&self, payload: &[u8]) -> [u8; CHECKSUM_LEN] {
        let hash = shekyl_crypto_hash::cshake256_32(self.checksum_domain, payload);
        let mut out = [0u8; CHECKSUM_LEN];
        out.copy_from_slice(&hash[..CHECKSUM_LEN]);
        out
    }
}

/// A decoded armored string whose checksum is not yet read.
#[derive(Debug)]
pub struct Unarmored {
    bytes: Vec<u8>,
    armor: Armor,
}

impl Unarmored {
    /// Every decoded byte, the checksum trailer included.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The payload, once its checksum matches.
    ///
    /// # Errors
    ///
    /// [`ArmorError::ShorterThanChecksum`] or [`ArmorError::Damaged`].
    pub fn payload(&self) -> Result<&[u8], ArmorError> {
        let body_len = self
            .bytes
            .len()
            .checked_sub(CHECKSUM_LEN)
            .ok_or(ArmorError::ShorterThanChecksum)?;
        let (body, trailer) = self.bytes.split_at(body_len);
        if trailer != self.armor.checksum(body) {
            return Err(ArmorError::Damaged);
        }
        Ok(body)
    }

    /// [`Self::payload`], owned.
    ///
    /// # Errors
    ///
    /// As [`Self::payload`].
    pub fn into_payload(mut self) -> Result<Vec<u8>, ArmorError> {
        let body_len = self.payload()?.len();
        self.bytes.truncate(body_len);
        Ok(self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIND: Armor = Armor::new("shekyltestkind1.", b"shekyl/test-kind-ck-v1", 100);

    #[test]
    fn a_payload_round_trips() {
        for len in [0, 1, 2, 3, 4, 99, 100] {
            let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap()).collect();
            let s = KIND.encode(&payload).unwrap();
            assert!(s.starts_with(KIND.prefix()));
            assert!(!s.contains(char::is_whitespace));
            assert_eq!(KIND.decode(&s).unwrap().into_payload().unwrap(), payload);
        }
    }

    #[test]
    fn the_longest_string_is_the_ceiling() {
        let s = KIND.encode(&[7u8; 100]).unwrap();
        assert_eq!(s.len(), KIND.max_armored_len());
        assert_eq!(KIND.encode(&[7u8; 101]), Err(ArmorError::PayloadTooLarge));
    }

    /// The ceiling is checked before decoding: a valid string one
    /// character over it is refused as over, not as non-canonical.
    #[test]
    fn one_character_over_the_ceiling_is_refused_before_decoding() {
        let wide = Armor::new(KIND.prefix(), b"shekyl/test-kind-ck-v1", 200);
        // 101 bytes + checksum = 105 bytes = 140 characters, a whole
        // number of groups; KIND's ceiling is base64url_len(104) = 139.
        let s = wide.encode(&[7u8; 101]).unwrap();
        assert_eq!(s.len() - KIND.prefix().len(), KIND.max_encoded_len() + 1);
        assert!(wide.decode(&s).unwrap().payload().is_ok());
        assert_eq!(KIND.decode(&s).unwrap_err(), ArmorError::OverCeiling);
    }

    #[test]
    fn whitespace_is_skipped_and_does_not_count() {
        let s = KIND.encode(&[9u8; 100]).unwrap();
        let (prefix, body) = s.split_at(KIND.prefix().len());
        let wrapped: String = body
            .as_bytes()
            .chunks(20)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        let pasted = format!("  {prefix}{wrapped}\n");
        assert_eq!(
            KIND.decode(&pasted).unwrap().into_payload().unwrap(),
            vec![9u8; 100]
        );
    }

    #[test]
    fn each_refusal_is_named() {
        let s = KIND.encode(b"hello").unwrap();
        assert_eq!(KIND.decode(&s[1..]).unwrap_err(), ArmorError::MissingPrefix);
        assert_eq!(
            KIND.decode(&format!("{s}=")).unwrap_err(),
            ArmorError::Padded
        );
        assert_eq!(
            KIND.decode(&format!("{s}!")).unwrap_err(),
            ArmorError::NonCanonical
        );
        let short = format!("{}AAA", KIND.prefix());
        assert_eq!(
            KIND.decode(&short).unwrap().payload().unwrap_err(),
            ArmorError::ShorterThanChecksum
        );
    }

    /// One character in the middle changed to another alphabet
    /// character: the base64url is still canonical, the checksum is not.
    #[test]
    fn one_changed_character_is_damaged() {
        let s = KIND.encode(&[1u8; 60]).unwrap();
        let at = KIND.prefix().len() + 30;
        let mut bytes = s.into_bytes();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        let flipped = String::from_utf8(bytes).unwrap();
        assert_eq!(
            KIND.decode(&flipped).unwrap().payload().unwrap_err(),
            ArmorError::Damaged
        );
    }

    #[test]
    fn another_kind_is_refused_by_its_prefix() {
        let other = Armor::new("shekylotherkind1.", b"shekyl/test-kind-ck-v1", 100);
        let s = other.encode(b"hello").unwrap();
        assert_eq!(KIND.decode(&s).unwrap_err(), ArmorError::MissingPrefix);
    }

    #[test]
    fn the_capacity_inverts_the_length() {
        for chars in 0..64 {
            let cap = base64url_capacity(chars);
            assert!(base64url_len(cap) <= chars);
            assert!(base64url_len(cap + 1) > chars);
        }
    }
}
