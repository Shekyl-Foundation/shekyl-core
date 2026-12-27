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

/// A reply field a reader takes as an open string (WR-Q1): the writer
/// writes a word of `K`, and a reader keeps any other word whole, to show
/// it as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Open<K, S = String> {
    /// A word of the set.
    Known(K),
    /// A word this build does not know.
    Other(S),
}

impl<K: Keyword> Open<K> {
    /// The word as it is on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(member) => member.word(),
            Self::Other(word) => word,
        }
    }
}

impl<K: Keyword> From<K> for Open<K> {
    fn from(member: K) -> Self {
        Self::Known(member)
    }
}

impl<K: Keyword> From<&str> for Open<K> {
    /// Read a word as serde does: a word of the set is known, any other is
    /// kept whole.
    fn from(word: &str) -> Self {
        K::from_word(word).map_or_else(|| Self::Other(word.to_owned()), Self::Known)
    }
}

impl<K: WireNames, S> WireNames for Open<K, S> {
    fn collect(names: &mut Names) {
        K::collect(names);
    }
}

#[cfg(test)]
mod tests {
    use super::{Keyword, Open};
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
        assert_eq!(read, Open::Other("hail".to_owned()));
        assert_eq!(read.as_str(), "hail");
        let known: Open<Weather> = serde_json::from_value("clear".into()).unwrap();
        assert_eq!(known, Open::Known(Weather::Clear));
        assert_eq!(serde_json::to_value(known).unwrap(), "clear");
    }
}
