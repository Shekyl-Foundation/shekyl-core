// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

#![deny(unsafe_code)]

//! Shekyl's two string codecs, neither of which knows addresses,
//! networks or proof types:
//!
//! - Bech32m, for short strings a person may read or type: an address
//!   segment, a fingerprint. [`encode_blob`] and [`decode_blob`].
//! - The [`armor`], for long strings a program writes and a person only
//!   copies: a message signature, a payment or reserve proof.
//!
//! Bech32m's checksum is proven to detect errors only up to
//! [`MAX_BECH32M_LEN`] characters. [`decode_blob`] refuses a longer
//! string by its length, before it reads the checksum, and
//! [`encode_blob`] refuses to write one; both say
//! [`EncodingError::TooLong`]. A longer string is armored.
//!
//! # One string per blob
//!
//! A blob has exactly one Bech32m string: the lowercase one
//! [`encode_blob`] writes. [`decode_blob`] accepts that string and
//! nothing else. It lowercases the input, decodes that spelling as
//! Bech32m, re-encodes the bytes, and compares. The refusal names the
//! step that failed:
//!
//! - [`EncodingError::Malformed`] — not a Bech32m string in any case.
//! - [`EncodingError::Checksum`] — the checksum is not Bech32m's (the
//!   older Bech32 checksum included). This fails before the re-encode.
//! - [`EncodingError::NotCanonical`] — the string decodes, and the
//!   re-encode differs (non-zero padding, or one more zero character
//!   that still fits in the same bytes).
//! - [`EncodingError::NotLowercase`] — the lowercased string is the
//!   canonical one, and the original is not. A string that is not
//!   Bech32m is named for that, not for its capitals.
//!
//! A looser library would give one blob several strings, and a
//! comparison, a hash, or a wallet would then have several things to
//! store.
//!
//! # Examples
//!
//! ```
//! use shekyl_encoding::{encode_blob, decode_blob};
//!
//! let data = b"hello world";
//! let encoded = encode_blob("example", data).unwrap();
//! let (hrp, decoded) = decode_blob(&encoded).unwrap();
//! assert_eq!(hrp, "example");
//! assert_eq!(decoded, data);
//! ```

use bech32::primitives::decode::{CheckedHrpstring, CheckedHrpstringError};
use bech32::primitives::hrp::Error as HrpError;
use bech32::{Bech32m, ByteIterExt, Checksum as _, Fe32IterExt, Hrp};

pub mod armor;

/// The longest Bech32m string, HRP and separator included, whose
/// checksum is proven to detect errors, and the longest the decoder
/// reads.
pub const MAX_BECH32M_LEN: usize = Bech32m::CODE_LENGTH;

/// Errors that can occur during Bech32m encoding or decoding.
#[derive(Debug, thiserror::Error)]
pub enum EncodingError {
    /// `hrp` is not a Bech32 human-readable part. `reason` is this
    /// crate's word for why; the `bech32` error type stays private.
    #[error("invalid HRP '{hrp}': {reason}")]
    InvalidHrp { hrp: String, reason: &'static str },

    /// The string holds an uppercase letter. A Shekyl Bech32m string is
    /// written in lowercase, and that is its only form.
    #[error("not lowercase: a Shekyl bech32m string is written in lowercase only")]
    NotLowercase,

    /// Not a Bech32m string in any case: no separator, a character outside
    /// the Bech32 alphabet, a bad HRP, or too short for a checksum.
    #[error("not a bech32m string: {0}")]
    Malformed(String),

    /// A Bech32 string whose checksum is not Bech32m's (the older Bech32
    /// checksum included).
    #[error("not a bech32m checksum")]
    Checksum,

    /// A valid Bech32m string that is not the one its contents encode to
    /// (non-zero padding bits, for one).
    #[error("not the canonical bech32m encoding of its contents")]
    NotCanonical,

    /// A string longer than [`MAX_BECH32M_LEN`]: [`encode_blob`] was asked
    /// to write one, or [`decode_blob`] was given one. Such data is armored
    /// ([`armor`]), or split into segments the way an address is.
    #[error("a {len}-character bech32m string is longer than the {max} its checksum covers")]
    TooLong { len: usize, max: usize },
}

/// The library's decode refusal as this crate names it. The `bech32`
/// error types stay out of the public API.
fn named(e: CheckedHrpstringError) -> EncodingError {
    match e {
        CheckedHrpstringError::Checksum(_) => EncodingError::Checksum,
        other => EncodingError::Malformed(other.to_string()),
    }
}

/// The library's HRP refusal as this crate names it.
fn hrp_reason(err: &HrpError) -> &'static str {
    match err {
        HrpError::Empty => "an HRP needs at least one character",
        HrpError::TooLong(_) => "an HRP is longer than Bech32 allows",
        HrpError::NonAsciiChar(_) => "an HRP is ASCII",
        HrpError::InvalidAsciiByte(_) => "an HRP byte is outside the Bech32 range",
        HrpError::MixedCase => "an HRP is one case",
        // `HrpError` is non-exhaustive. A variant this crate has not
        // named yet is still a refusal, not a panic.
        _ => "not a Bech32 HRP",
    }
}

/// The one Bech32m writer: lowercase, Bech32m checksum, zero padding.
fn encode(hrp: &Hrp, data: &[u8]) -> String {
    data.iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(hrp)
        .chars()
        .collect()
}

/// Encode arbitrary bytes as a Bech32m string with the given HRP.
///
/// # Errors
///
/// Returns [`EncodingError::InvalidHrp`] if `hrp` is not a valid Bech32m
/// human-readable part, and [`EncodingError::TooLong`] if the string
/// would be longer than [`MAX_BECH32M_LEN`]: a string [`decode_blob`]
/// would refuse is never written.
pub fn encode_blob(hrp: &str, data: &[u8]) -> Result<String, EncodingError> {
    let parsed_hrp = Hrp::parse(hrp).map_err(|e| EncodingError::InvalidHrp {
        hrp: hrp.to_string(),
        reason: hrp_reason(&e),
    })?;
    let encoded = encode(&parsed_hrp, data);
    if encoded.len() > MAX_BECH32M_LEN {
        return Err(EncodingError::TooLong {
            len: encoded.len(),
            max: MAX_BECH32M_LEN,
        });
    }
    Ok(encoded)
}

/// Decode a Bech32m string, returning the HRP and payload bytes.
///
/// Accepts exactly the string [`encode_blob`] writes for the HRP and
/// bytes it carries (see the crate docs).
///
/// # Errors
///
/// [`EncodingError::TooLong`] past [`MAX_BECH32M_LEN`] characters, before
/// anything else is read; [`EncodingError::Malformed`] or
/// [`EncodingError::Checksum`] if the string is not Bech32m in any case,
/// [`EncodingError::NotCanonical`] if it decodes to bytes that encode to
/// a different string, and [`EncodingError::NotLowercase`] if it is the
/// canonical string but for an uppercase letter.
pub fn decode_blob(encoded: &str) -> Result<(String, Vec<u8>), EncodingError> {
    // The library fails a longer string on its checksum, which would call
    // an over-long string damaged; it is named for its length instead.
    if encoded.len() > MAX_BECH32M_LEN {
        return Err(EncodingError::TooLong {
            len: encoded.len(),
            max: MAX_BECH32M_LEN,
        });
    }
    // Read the lowercase spelling first, so a string that is no Bech32m in
    // any case is named for that, and only a valid string written in
    // another case is named for its case.
    let lowercase = encoded.to_ascii_lowercase();
    let decoded = decode_lowercase(&lowercase)?;
    if lowercase != encoded {
        return Err(EncodingError::NotLowercase);
    }
    Ok(decoded)
}

/// [`decode_blob`] on a string with no uppercase letter.
fn decode_lowercase(encoded: &str) -> Result<(String, Vec<u8>), EncodingError> {
    let checked = CheckedHrpstring::new::<Bech32m>(encoded).map_err(named)?;
    let hrp = checked.hrp();
    let data: Vec<u8> = checked.byte_iter().collect();
    if encode(&hrp, &data) != encoded {
        return Err(EncodingError::NotCanonical);
    }
    Ok((hrp.as_str().to_owned(), data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_basic() {
        let data = b"hello world";
        let encoded = encode_blob("test", data).unwrap();
        assert!(encoded.starts_with("test1"));
        let (hrp, decoded) = decode_blob(&encoded).unwrap();
        assert_eq!(hrp, "test");
        assert_eq!(decoded, data);
    }

    #[test]
    fn roundtrip_empty_payload() {
        let encoded = encode_blob("empty", &[]).unwrap();
        let (hrp, decoded) = decode_blob(&encoded).unwrap();
        assert_eq!(hrp, "empty");
        assert!(decoded.is_empty());
    }

    #[test]
    fn roundtrip_medium_payload() {
        let data: Vec<u8> = (0..=255).cycle().take(500).collect();
        let encoded = encode_blob("med", &data).unwrap();
        let (hrp, decoded) = decode_blob(&encoded).unwrap();
        assert_eq!(hrp, "med");
        assert_eq!(decoded, data);
    }

    /// The longest string the writer writes, the reader reads; one more
    /// byte is refused by the writer, not left for the reader to refuse.
    #[test]
    fn the_writer_stops_where_the_reader_stops() {
        let hrp = "shekylblob";
        // Every byte is at least one and a half characters, so a writer
        // that never stops is caught by this bound.
        let mut len = 0;
        while encode_blob(hrp, &vec![0xab; len + 1]).is_ok() {
            len += 1;
            assert!(len <= MAX_BECH32M_LEN, "the writer wrote past the limit");
        }
        let longest = encode_blob(hrp, &vec![0xab; len]).unwrap();
        assert!(longest.len() <= MAX_BECH32M_LEN);
        let (decoded_hrp, decoded) = decode_blob(&longest).unwrap();
        assert_eq!(decoded_hrp, hrp);
        assert_eq!(decoded, vec![0xab; len]);
        let Err(EncodingError::TooLong { len: over, max }) = encode_blob(hrp, &vec![0xab; len + 1])
        else {
            panic!("one more byte must be refused as too long");
        };
        assert!(over > MAX_BECH32M_LEN);
        assert_eq!(max, MAX_BECH32M_LEN);
        // The reader refuses that string too, and by its length: the
        // library alone would fail it on its checksum.
        let unrefused = encode(&Hrp::parse(hrp).unwrap(), &vec![0xab; len + 1]);
        let Err(EncodingError::TooLong { len: read, max }) = decode_blob(&unrefused) else {
            panic!("the reader must refuse a string past the limit by its length");
        };
        assert_eq!(read, unrefused.len());
        assert_eq!(max, MAX_BECH32M_LEN);
    }

    #[test]
    fn invalid_hrp_rejected() {
        assert!(matches!(
            encode_blob("", &[0x01]),
            Err(EncodingError::InvalidHrp {
                reason: "an HRP needs at least one character",
                ..
            })
        ));
        assert!(matches!(
            encode_blob("Ab", &[0x01]),
            Err(EncodingError::InvalidHrp {
                reason: "an HRP is one case",
                ..
            })
        ));
    }

    /// The writer lowercases the HRP, so `encode_blob` then `decode_blob`
    /// round-trips a caller who passed capitals in the HRP argument.
    #[test]
    fn the_writer_lowercases_the_hrp() {
        let encoded = encode_blob("CI", CASE_DATA).unwrap();
        assert!(encoded.starts_with("ci1"), "{encoded}");
        let (hrp, data) = decode_blob(&encoded).unwrap();
        assert_eq!(hrp, "ci");
        assert_eq!(data, CASE_DATA);
    }

    #[test]
    fn corrupt_checksum_rejected() {
        let encoded = encode_blob("test", b"data").unwrap();
        let mut corrupted = encoded.clone();
        // Flip last char to corrupt checksum
        let last = corrupted.pop().unwrap();
        corrupted.push(if last == 'q' { 'p' } else { 'q' });
        assert!(decode_blob(&corrupted).is_err());
        // Original still decodes
        assert!(decode_blob(&encoded).is_ok());
    }

    #[test]
    fn garbage_string_rejected() {
        assert!(decode_blob("not_bech32m_at_all").is_err());
        assert!(decode_blob("").is_err());
    }

    /// A string that is no Bech32m in any case is named for that, not
    /// for its capitals.
    #[test]
    fn garbage_with_capitals_is_not_a_case_refusal() {
        for garbage in [
            "NotAnAddress",
            "Ci1QQQQQ",
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        ] {
            assert!(
                matches!(
                    decode_blob(garbage),
                    Err(EncodingError::Malformed(_) | EncodingError::Checksum)
                ),
                "{garbage}"
            );
        }
    }

    /// The blob the refusal tests below spell non-canonically. Three
    /// bytes are 24 bits in five 5-bit characters, so the last character
    /// carries one padding bit.
    const CASE_HRP: &str = "ci";
    const CASE_DATA: &[u8] = b"\x01\x02\x03";

    #[test]
    fn uppercase_is_refused() {
        let encoded = encode_blob(CASE_HRP, CASE_DATA).unwrap();
        assert!(matches!(
            decode_blob(&encoded.to_uppercase()),
            Err(EncodingError::NotLowercase)
        ));
    }

    #[test]
    fn mixed_case_is_refused() {
        let encoded = encode_blob(CASE_HRP, CASE_DATA).unwrap();
        // A digit has no case: upper-case the last letter.
        let at = encoded
            .rfind(|c: char| c.is_ascii_lowercase())
            .expect("a Bech32m string holds a letter");
        let mut mixed = encoded.clone();
        mixed[at..=at].make_ascii_uppercase();
        assert_ne!(mixed, encoded);
        assert!(matches!(
            decode_blob(&mixed),
            Err(EncodingError::NotLowercase)
        ));
    }

    #[test]
    fn the_bech32_checksum_is_refused() {
        let hrp = Hrp::parse(CASE_HRP).unwrap();
        let as_bech32 = bech32::encode::<bech32::Bech32>(hrp, CASE_DATA).unwrap();
        assert!(matches!(
            decode_blob(&as_bech32),
            Err(EncodingError::Checksum)
        ));
    }

    /// One more zero character after [`CASE_DATA`]'s last makes six
    /// padding bits, still under a byte: the library reads back the same
    /// bytes from a longer string.
    #[test]
    fn an_extra_padding_character_is_refused() {
        let hrp = Hrp::parse(CASE_HRP).unwrap();
        let longer: String = CASE_DATA
            .iter()
            .copied()
            .bytes_to_fes()
            .chain(std::iter::once(bech32::Fe32::Q))
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();
        let checked = CheckedHrpstring::new::<Bech32m>(&longer).unwrap();
        assert_eq!(checked.byte_iter().collect::<Vec<u8>>(), CASE_DATA);
        assert!(matches!(
            decode_blob(&longer),
            Err(EncodingError::NotCanonical)
        ));
    }

    /// Setting [`CASE_DATA`]'s one padding bit changes the string and not
    /// the bytes the library reads back.
    #[test]
    fn non_zero_padding_is_refused() {
        let hrp = Hrp::parse(CASE_HRP).unwrap();
        let mut fes: Vec<bech32::Fe32> = CASE_DATA.iter().copied().bytes_to_fes().collect();
        let last = fes.pop().unwrap();
        fes.push(bech32::Fe32::try_from(last.to_u8() | 1).unwrap());
        let padded: String = fes
            .into_iter()
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();
        let checked = CheckedHrpstring::new::<Bech32m>(&padded).unwrap();
        assert_eq!(
            checked.byte_iter().collect::<Vec<u8>>(),
            CASE_DATA,
            "the library reads the padded string as the same bytes"
        );
        assert!(matches!(
            decode_blob(&padded),
            Err(EncodingError::NotCanonical)
        ));
    }
}
