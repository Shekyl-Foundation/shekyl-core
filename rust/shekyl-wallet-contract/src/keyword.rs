// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A keyword set: the values a reader of the wallet RPC branches on, each
//! spelled once (`INPUT_GRAMMAR.md` §16.14).
//!
//! [`keyword_set!`](crate::keyword_set) declares an enum of unit variants
//! beside the word each one is on the wire. From that one table it makes
//! the enum's `as_str`, its serde form, which writes and reads exactly
//! those words, and its place in the wire's names table, which publishes
//! them as `keyword` rows. The grammar's walk gate holds every such row to
//! lower-case and hyphenated, so a keyword set cannot put another spelling
//! on the wire.
//!
//! A reply field a reader takes as an open string (WR-Q1: a reader renders
//! a word it does not know as it is) holds an [`Open`] set: the writer
//! writes only the set's words, and the reader keeps any other word whole.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{EnumAccess, Error as _, VariantAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::names::{Names, WireNames};

/// A set of keywords: an enum of unit variants, each one word on the wire.
pub trait Keyword: Copy + 'static {
    /// The set's words, in declaration order.
    const WORDS: &'static [&'static str];
    /// Every member, in the order of [`Keyword::WORDS`].
    const MEMBERS: &'static [Self];

    /// The member's word.
    fn word(self) -> &'static str;

    /// The member a word names, if any.
    fn from_word(word: &str) -> Option<Self> {
        Self::MEMBERS
            .iter()
            .copied()
            .find(|member| member.word() == word)
    }
}

/// Reads a keyword set from serde's enum form, which is how a format hands
/// a unit variant over, or from a plain string.
#[doc(hidden)]
pub struct KeywordVisitor<K>(PhantomData<K>);

impl<K> KeywordVisitor<K> {
    #[doc(hidden)]
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<K> Default for KeywordVisitor<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'de, K: Keyword> Visitor<'de> for KeywordVisitor<K> {
    type Value = K;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "one of {:?}", K::WORDS)
    }

    fn visit_str<E: serde::de::Error>(self, word: &str) -> Result<K, E> {
        K::from_word(word).ok_or_else(|| E::unknown_variant(word, K::WORDS))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<K, A::Error> {
        let (word, variant): (String, _) = data.variant()?;
        variant.unit_variant()?;
        K::from_word(&word).ok_or_else(|| A::Error::unknown_variant(&word, K::WORDS))
    }
}

/// Declare a keyword set: an enum of unit variants, each with its word.
///
/// ```ignore
/// keyword_set! {
///     /// Whether an ending returned funds.
///     pub enum StakingOutcomeFunds {
///         /// They came back.
///         Returned = "returned",
///         /// The record held none.
///         NoneHeld = "none-held",
///     }
/// }
/// ```
///
/// The enum derives `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq` and `Hash`;
/// pass no `derive` of those. It gains `as_str`, `WORDS`, `MEMBERS`, the
/// [`Keyword`] trait, a serde form that writes and reads only the words,
/// and a [`WireNames`] impl that publishes them.
#[macro_export]
macro_rules! keyword_set {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $word:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        $vis enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// The set's words, in declaration order.
            pub const WORDS: &'static [&'static str] = &[$($word),+];
            /// Every member, in the order of `WORDS`.
            pub const MEMBERS: &'static [Self] = &[$(Self::$variant),+];

            /// The wire keyword.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)+
                }
            }
        }

        impl $crate::keyword::Keyword for $name {
            const WORDS: &'static [&'static str] = Self::WORDS;
            const MEMBERS: &'static [Self] = Self::MEMBERS;

            fn word(self) -> &'static str {
                self.as_str()
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl $crate::keyword::__serde::Serialize for $name {
            fn serialize<S: $crate::keyword::__serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> $crate::keyword::__serde::Deserialize<'de> for $name {
            fn deserialize<D: $crate::keyword::__serde::Deserializer<'de>>(
                deserializer: D,
            ) -> ::std::result::Result<Self, D::Error> {
                deserializer.deserialize_enum(
                    stringify!($name),
                    Self::WORDS,
                    $crate::keyword::KeywordVisitor::<Self>::new(),
                )
            }
        }

        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                names.keywords_of::<Self>();
            }
        }
    };
}

#[doc(hidden)]
pub use serde as __serde;

/// The longest word of any wallet keyword set (`multisig-hashes-undecryptable`).
/// Derived: `shekyl-wallet-rpc`'s names test holds it equal to the longest
/// `keyword` row the wire's names table publishes, so it moves with the sets.
pub const LONGEST_KEYWORD: usize = 29;

/// The longest word a reader keeps whole in an [`Open`] field: twice
/// [`LONGEST_KEYWORD`]. The factor is chosen: room for a word a later build
/// adds. A longer word is refused as a malformed reply.
pub const KEPT_WORD_MAX: usize = 2 * LONGEST_KEYWORD;

/// A reply field a reader takes as an open string (WR-Q1): the writer
/// writes a word of `K`, and a reader keeps any other word whole, to show
/// it as it is.
///
/// Only a writer's own set reaches the wire: a writer builds an `Open` from
/// a member of `K`, and [`Kept`], the other arm, has no constructor but
/// `Deserialize`. A reader that read a kept word can write it back out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Open<K> {
    /// A word of the set.
    Known(K),
    /// A word this build does not know, as a reader read it.
    Other(Kept),
}

/// A word a reader read and does not know, at most [`KEPT_WORD_MAX`] bytes.
/// Built only by `Deserialize`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kept(String);

impl Kept {
    /// The word as it was read.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<K: Keyword> Open<K> {
    /// The word as it is on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(member) => member.word(),
            Self::Other(word) => word.as_str(),
        }
    }
}

impl<K: Keyword> From<K> for Open<K> {
    fn from(member: K) -> Self {
        Self::Known(member)
    }
}

impl<K: Keyword> Serialize for Open<K> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de, K: Keyword> Deserialize<'de> for Open<K> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(OpenVisitor::<K>(PhantomData))
    }
}

/// Reads an [`Open`] word: a member of the set, or another word kept whole
/// up to [`KEPT_WORD_MAX`] bytes.
struct OpenVisitor<K>(PhantomData<K>);

impl<K: Keyword> Visitor<'_> for OpenVisitor<K> {
    type Value = Open<K>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a word of at most {KEPT_WORD_MAX} bytes")
    }

    fn visit_str<E: serde::de::Error>(self, word: &str) -> Result<Open<K>, E> {
        if let Some(member) = K::from_word(word) {
            return Ok(Open::Known(member));
        }
        if word.len() > KEPT_WORD_MAX {
            return Err(E::invalid_length(word.len(), &self));
        }
        Ok(Open::Other(Kept(word.to_owned())))
    }
}

impl<K: WireNames> WireNames for Open<K> {
    fn collect(names: &mut Names) {
        K::collect(names);
    }
}

#[cfg(test)]
mod tests {
    use super::{Keyword, Open, KEPT_WORD_MAX, LONGEST_KEYWORD};
    use crate::names::Names;

    crate::keyword_set! {
        /// A set for the tests.
        enum Weather {
            /// Sun.
            Clear = "clear",
            /// Rain.
            HeavyRain = "heavy-rain",
        }
    }

    #[test]
    fn a_set_writes_and_reads_only_its_words() {
        assert_eq!(
            serde_json::to_value(Weather::HeavyRain).unwrap(),
            "heavy-rain"
        );
        assert_eq!(
            serde_json::from_value::<Weather>("clear".into()).unwrap(),
            Weather::Clear
        );
        assert!(serde_json::from_value::<Weather>("HeavyRain".into()).is_err());
        assert_eq!(Weather::from_word("heavy-rain"), Some(Weather::HeavyRain));
    }

    #[test]
    fn a_set_publishes_its_words_as_keywords() {
        let names = Names::of::<Weather>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(names.keywords, ["clear", "heavy-rain"]);
        assert_eq!(
            Names::of::<Open<Weather>>().keywords,
            ["clear", "heavy-rain"]
        );
    }

    #[test]
    fn an_open_set_keeps_a_word_it_does_not_know() {
        let read: Open<Weather> = serde_json::from_value("hail".into()).unwrap();
        assert_eq!(read.as_str(), "hail");
        assert!(matches!(&read, Open::Other(kept) if kept.as_str() == "hail"));
        assert_eq!(serde_json::to_value(&read).unwrap(), "hail");
        let known: Open<Weather> = serde_json::from_value("clear".into()).unwrap();
        assert_eq!(known, Open::Known(Weather::Clear));
        assert_eq!(serde_json::to_value(known).unwrap(), "clear");
    }

    /// A kept word is at most `KEPT_WORD_MAX` bytes; a longer one is a
    /// malformed reply. Red edit: drop the length check in `visit_str`.
    #[test]
    fn an_open_set_refuses_a_word_past_its_maximum() {
        let longest = "h".repeat(KEPT_WORD_MAX);
        let read: Open<Weather> = serde_json::from_value(longest.clone().into()).unwrap();
        assert_eq!(read.as_str(), longest);
        let past = "h".repeat(KEPT_WORD_MAX + 1);
        let refused = serde_json::from_value::<Open<Weather>>(past.into()).unwrap_err();
        assert!(refused.to_string().contains("invalid length"), "{refused}");
    }

    /// The maximum is twice the longest word, the factor chosen.
    #[test]
    fn the_kept_maximum_is_twice_the_longest_keyword() {
        assert_eq!(KEPT_WORD_MAX, 2 * LONGEST_KEYWORD);
    }
}
