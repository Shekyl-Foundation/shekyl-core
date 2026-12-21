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
//! Its length ceiling, [`Armor::max_armored_len`], is derived from the
//! largest payload.
//!
//! One reader takes armored text in: [`ArmorReader`]. It drops
//! whitespace, checks the prefix, and counts the characters it keeps
//! against the ceiling, chunk by chunk, so a file or a socket is read
//! the same way as a pasted string and a long input is refused before
//! the reader holds more than the ceiling. What it yields is the
//! string's canonical form: the prefix and the base64url, no
//! whitespace. Whitespace is [`is_armor_whitespace`], ASCII only: mail
//! and chat hard-wrap a long line, and the spacing is not part of what
//! the checksum and the proof authenticate. Any other character is
//! kept, so a non-ASCII space is refused wherever it stands, as no
//! character of the alphabet. One UTF-8 byte-order mark as the very
//! first bytes is dropped too ([`BYTE_ORDER_MARK`]): an editor that saves
//! a copy can add one, and nobody sees it. Anywhere else it is refused
//! like any other character. A writer emits neither, and a
//! client sends the canonical form: it is what the request budgets
//! count. [`Armor::decode`] reads through the same reader.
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

/// Whether `byte` is whitespace in armored text: an ASCII space, tab,
/// line feed, form feed or carriage return. The one definition every
/// reader of an armored string uses ([`ArmorReader`]).
#[must_use]
pub const fn is_armor_whitespace(byte: u8) -> bool {
    byte.is_ascii_whitespace()
}

/// The UTF-8 byte-order mark. Some editors, on Windows mostly, write it
/// at the start of a text file. [`ArmorReader`] drops one there.
pub const BYTE_ORDER_MARK: &[u8] = "\u{feff}".as_bytes();

/// A refusal from [`ArmorReader`], [`Armor::decode`],
/// [`Unarmored::payload`] or [`Armor::encode`]. Each kind maps these to
/// its own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ArmorError {
    /// The string does not start with this kind's prefix.
    #[error("the string does not start with this kind's prefix")]
    MissingPrefix,
    /// More characters than the longest string of this kind. Refused
    /// before decoding, and before the reader holds more than that.
    #[error("longer than the largest string of this kind")]
    OverCeiling,
    /// base64url with `=` padding: the armor is unpadded.
    #[error("padded base64url")]
    Padded,
    /// Not canonical unpadded base64url: a character outside the
    /// alphabet (a non-ASCII space among them), an impossible length,
    /// or non-zero trailing bits.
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

    /// A reader for text of this kind ([`ArmorReader`]).
    #[must_use]
    pub fn reader(&self) -> ArmorReader {
        ArmorReader {
            armor: *self,
            mark: Some(0),
            kept: Vec::new(),
            refused: None,
        }
    }

    /// `armored` in its canonical form ([`ArmorReader`]), read in one
    /// chunk.
    ///
    /// # Errors
    ///
    /// As [`ArmorReader::push`] and [`ArmorReader::finish`].
    pub fn canonical(&self, armored: &str) -> Result<String, ArmorError> {
        let mut reader = self.reader();
        reader.push(armored.as_bytes())?;
        reader.finish()
    }

    /// Read `armored`: its canonical form ([`Self::canonical`]), then its
    /// base64url. The checksum is read by [`Unarmored::payload`], so a
    /// kind whose strings have one fixed length can first ask whether
    /// the length is its own.
    ///
    /// # Errors
    ///
    /// [`ArmorError::MissingPrefix`], [`ArmorError::OverCeiling`],
    /// [`ArmorError::Padded`] or [`ArmorError::NonCanonical`], in that
    /// order.
    pub fn decode(&self, armored: &str) -> Result<Unarmored, ArmorError> {
        let canonical = self.canonical(armored)?;
        let encoded = &canonical[self.prefix.len()..];
        if encoded.contains('=') {
            // The decoder would refuse `=` as outside the alphabet; this
            // names the rule that was broken.
            return Err(ArmorError::Padded);
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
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

/// Armored text read chunk by chunk into its canonical form.
///
/// Each [`Self::push`] drops whitespace ([`is_armor_whitespace`]), and a
/// [`BYTE_ORDER_MARK`] that opens the text, and keeps every other byte,
/// checking the kind's prefix as soon as that
/// many are kept and refusing the byte past [`Armor::max_armored_len`]
/// before it is held. So the prefix is refused first, the length second,
/// and the reader never holds more than the longest string of the kind,
/// whatever the input's size or spacing. [`Self::finish`] yields the
/// canonical string. A refusal is final: every later call returns it.
#[derive(Debug)]
pub struct ArmorReader {
    armor: Armor,
    /// How many bytes of an opening [`BYTE_ORDER_MARK`] have matched;
    /// `None` once the text is past where one can stand.
    mark: Option<usize>,
    kept: Vec<u8>,
    refused: Option<ArmorError>,
}

impl ArmorReader {
    /// Take the next chunk of text.
    ///
    /// # Errors
    ///
    /// [`ArmorError::MissingPrefix`] once the characters kept cannot
    /// begin with the prefix, then [`ArmorError::OverCeiling`].
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), ArmorError> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        for &byte in chunk {
            if let Some(matched) = self.mark {
                if BYTE_ORDER_MARK.get(matched) == Some(&byte) {
                    self.mark = Some(matched + 1);
                    continue;
                }
                self.mark = None;
                // Part of a mark is not one: those bytes are text.
                if matched < BYTE_ORDER_MARK.len() {
                    for &held in &BYTE_ORDER_MARK[..matched] {
                        self.keep(held)?;
                    }
                }
            }
            if !is_armor_whitespace(byte) {
                self.keep(byte)?;
            }
        }
        Ok(())
    }

    /// Hold one character of the text.
    fn keep(&mut self, byte: u8) -> Result<(), ArmorError> {
        let prefix = self.armor.prefix.as_bytes();
        let ceiling = self.armor.max_armored_len();
        if self.kept.len() >= ceiling {
            return Err(self.refuse(ArmorError::OverCeiling));
        }
        if self.kept.len() == self.kept.capacity() {
            // Grow by doubling, never past the ceiling.
            let room = self.kept.capacity().max(64).min(ceiling - self.kept.len());
            self.kept.reserve_exact(room);
        }
        self.kept.push(byte);
        if self.kept.len() == prefix.len() && self.kept != prefix {
            return Err(self.refuse(ArmorError::MissingPrefix));
        }
        Ok(())
    }

    /// The characters kept so far: whitespace dropped, at most the
    /// ceiling. After a [`ArmorError::MissingPrefix`] from
    /// [`Self::push`], the prefix-length start the kind refused, so a
    /// caller can say which kind it is instead.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.kept
    }

    /// The canonical string: the prefix and the base64url, no
    /// whitespace.
    ///
    /// # Errors
    ///
    /// A refusal [`Self::push`] gave; [`ArmorError::MissingPrefix`] if
    /// fewer characters than the prefix were read; or
    /// [`ArmorError::NonCanonical`] if what was kept is not text.
    pub fn finish(self) -> Result<String, ArmorError> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        if self.kept.len() < self.armor.prefix.len() {
            return Err(ArmorError::MissingPrefix);
        }
        String::from_utf8(self.kept).map_err(|_| ArmorError::NonCanonical)
    }

    fn refuse(&mut self, error: ArmorError) -> ArmorError {
        self.refused = Some(error);
        error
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

    /// One whitespace definition, wherever the text stands: ASCII
    /// whitespace is dropped at either end and inside, a non-ASCII
    /// space is refused at either end and inside. Red edit: trim the
    /// input as `str::trim` does, and the ends read differently from
    /// the inside.
    #[test]
    fn whitespace_is_one_definition_at_the_ends_and_inside() {
        let s = KIND.encode(&[5u8; 40]).unwrap();
        let at = KIND.prefix().len() + 10;
        let (head, tail) = s.split_at(at);
        for space in [" ", "\t", "\n", "\r\n", "\x0c"] {
            for placed in [
                format!("{space}{s}"),
                format!("{s}{space}"),
                format!("{head}{space}{tail}"),
            ] {
                assert_eq!(KIND.canonical(&placed).unwrap(), s, "{placed:?}");
            }
        }
        for space in ["\u{a0}", "\u{2003}", "\u{3000}", "\x0b"] {
            for placed in [
                format!("{space}{s}"),
                format!("{s}{space}"),
                format!("{head}{space}{tail}"),
            ] {
                assert!(KIND.decode(&placed).is_err(), "{placed:?}");
            }
        }
    }

    /// The reader's verdict does not depend on where the chunks break:
    /// one byte at a time reads as one chunk does.
    #[test]
    fn a_chunk_edge_changes_nothing() {
        let s = KIND.encode(&[6u8; 100]).unwrap();
        let wrapped: String = s
            .as_bytes()
            .chunks(7)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        let mut reader = KIND.reader();
        for byte in wrapped.as_bytes() {
            reader.push(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(reader.finish().unwrap(), s);
    }

    /// One byte-order mark opening the text is dropped, wherever the
    /// chunks break. A second one, one after whitespace, one inside or at
    /// the end, and part of one are refused.
    #[test]
    fn a_byte_order_mark_is_dropped_only_where_a_file_starts() {
        let s = KIND.encode(&[4u8; 40]).unwrap();
        let marked = [BYTE_ORDER_MARK, s.as_bytes()].concat();
        for chunk in [1, 2, 3, marked.len()] {
            let mut reader = KIND.reader();
            for part in marked.chunks(chunk) {
                reader.push(part).unwrap();
            }
            assert_eq!(reader.finish().unwrap(), s, "chunks of {chunk}");
        }
        assert_eq!(KIND.canonical(&format!("\u{feff}\r\n{s}")).unwrap(), s);

        let (head, tail) = s.split_at(KIND.prefix().len() + 10);
        for placed in [
            format!("\u{feff}\u{feff}{s}"),
            format!("\n\u{feff}{s}"),
            format!("{head}\u{feff}{tail}"),
            format!("{s}\u{feff}"),
        ] {
            assert!(KIND.decode(&placed).is_err(), "{placed:?}");
        }
        for part in 1..BYTE_ORDER_MARK.len() {
            let mut reader = KIND.reader();
            let text = [&BYTE_ORDER_MARK[..part], s.as_bytes()].concat();
            assert_eq!(reader.push(&text).unwrap_err(), ArmorError::MissingPrefix);
            assert!(reader.head().starts_with(&BYTE_ORDER_MARK[..part]));
        }
        assert_eq!(
            KIND.canonical("\u{feff}").unwrap_err(),
            ArmorError::MissingPrefix
        );
    }

    /// The prefix is refused as soon as the characters kept cannot
    /// begin with it, before the length is counted; a refusal is final.
    #[test]
    fn the_prefix_is_refused_first_and_the_refusal_is_final() {
        let other = Armor::new("shekylotherkind1.", b"shekyl/test-kind-ck-v1", 10_000);
        let long = other.encode(&[1u8; 10_000]).unwrap();
        let mut reader = KIND.reader();
        assert_eq!(
            reader.push(long.as_bytes()).unwrap_err(),
            ArmorError::MissingPrefix
        );
        assert_eq!(reader.head().len(), KIND.prefix().len());
        assert_eq!(reader.push(b"").unwrap_err(), ArmorError::MissingPrefix);
        assert_eq!(reader.finish().unwrap_err(), ArmorError::MissingPrefix);
        assert_eq!(
            KIND.canonical(&KIND.prefix()[..5]).unwrap_err(),
            ArmorError::MissingPrefix
        );
    }

    /// The reader never holds more than the ceiling, however the input
    /// is spaced.
    #[test]
    fn the_reader_holds_no_more_than_the_ceiling() {
        let wide = Armor::new(KIND.prefix(), b"shekyl/test-kind-ck-v1", 10_000);
        let long = wide.encode(&[3u8; 10_000]).unwrap();
        let mut reader = KIND.reader();
        assert_eq!(
            reader.push(long.as_bytes()).unwrap_err(),
            ArmorError::OverCeiling
        );
        assert_eq!(reader.head().len(), KIND.max_armored_len());
        assert!(reader.kept.capacity() <= KIND.max_armored_len());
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
