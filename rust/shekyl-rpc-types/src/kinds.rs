// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wire's kinds, as types (`RPC_WIRE.md` RW-Q4; `INPUT_GRAMMAR.md`
//! IG-Q54).
//!
//! Each kind in the registry is one type with one encoding, and its unit
//! lives here, never in a field's name. A field typed `u64` would say
//! only "a number": the schema gate could not tell a height from a count
//! or an endpoint from an address, so a wire object's field is one of
//! these, [`HashHex`](crate::hash::HashHex), [`HexU128`](crate::hex128::HexU128),
//! `AtomicUnitsString`, or another wire object.

use crate::schema::{Schema, Shape};
use serde::{Deserialize, Serialize};

macro_rules! number_kind {
    ($(#[$meta:meta])* $name:ident($inner:ty) = $kind:literal) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub $inner);

        impl Schema for $name {
            fn shape() -> Shape {
                Shape::Scalar($kind)
            }
        }
    };
}

number_kind! {
    /// A block height: an ordinal. Never a count (`HEIGHT_SEMANTICS.md`).
    Height(u64) = "height"
}
number_kind! {
    /// How many: a count. Never a height.
    Count(u64) = "count"
}
number_kind! {
    /// A plain integer that is neither a height nor a count: a nonce, a
    /// version, an index, a shard's id.
    Integer(u64) = "integer"
}
number_kind! {
    /// A signed integer, where the row allows the sign.
    Signed(i64) = "signed"
}
number_kind! {
    /// A point in time: unix seconds.
    Time(u64) = "time"
}
number_kind! {
    /// A duration: whole seconds.
    Duration(u64) = "duration"
}
number_kind! {
    /// A size or a weight: bytes.
    Size(u64) = "size"
}
number_kind! {
    /// A rate: units per second (bytes under download and upload).
    Rate(u64) = "rate"
}
number_kind! {
    /// A ratio in millionths.
    Micro(u64) = "micro"
}
number_kind! {
    /// A ratio in thousandths.
    Milli(u64) = "milli"
}

impl Schema for bool {
    fn shape() -> Shape {
        Shape::Scalar("switch")
    }
}

/// Free text with a stated maximum of `MAX` UTF-8 bytes (`RPC_WIRE.md`
/// RW-Q3; Rick, 2026-12-26). The writer never sends past it: building one
/// cuts a longer text on a character boundary, ending it in `…`
/// ([`bounded_text`](crate::errors::bounded_text)), and serializing cuts
/// again. A reader refuses one past it. Its shape states the maximum.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BoundedText<const MAX: usize>(String);

impl<const MAX: usize> BoundedText<MAX> {
    /// `text`, cut to `MAX` bytes when it is longer.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        match crate::errors::bounded_text(&text, MAX) {
            std::borrow::Cow::Borrowed(_) => Self(text),
            std::borrow::Cow::Owned(cut) => Self(cut),
        }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl<const MAX: usize> std::ops::Deref for BoundedText<MAX> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const MAX: usize> std::fmt::Display for BoundedText<MAX> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const MAX: usize> Serialize for BoundedText<MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&crate::errors::bounded_text(&self.0, MAX))
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for BoundedText<MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Within<const MAX: usize>;
        impl<const MAX: usize> serde::de::Visitor<'_> for Within<MAX> {
            type Value = BoundedText<MAX>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a text of at most {MAX} bytes")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
                if text.len() > MAX {
                    return Err(E::custom(format!(
                        "a text of {} bytes, past its maximum of {MAX}",
                        text.len()
                    )));
                }
                Ok(BoundedText(text.to_owned()))
            }
        }
        deserializer.deserialize_str(Within::<MAX>)
    }
}

impl<const MAX: usize> Schema for BoundedText<MAX> {
    fn shape() -> Shape {
        Shape::bounded(crate::schema::Bound::Bytes(MAX), Shape::Scalar("text"))
    }
}

/// A list with a stated maximum of `MAX` entries (`RPC_WIRE.md` RW-Q3;
/// Rick, 2026-12-26): a list of keywords takes its keyword set's size. The
/// writer never sends past it: building one keeps its first `MAX`
/// entries, and so does serializing. A reader refuses one past it. Its
/// shape states the maximum.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BoundedList<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> BoundedList<T, MAX> {
    /// The entries, owned.
    #[must_use]
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Default for BoundedList<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> From<Vec<T>> for BoundedList<T, MAX> {
    /// `items`, its first `MAX` entries when it has more.
    fn from(mut items: Vec<T>) -> Self {
        items.truncate(MAX);
        Self(items)
    }
}

impl<T, const MAX: usize> FromIterator<T> for BoundedList<T, MAX> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        Self(items.into_iter().take(MAX).collect())
    }
}

impl<T, const MAX: usize> std::ops::Deref for BoundedList<T, MAX> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const MAX: usize> IntoIterator for BoundedList<T, MAX> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T, const MAX: usize> IntoIterator for &'a BoundedList<T, MAX> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Serialize, const MAX: usize> Serialize for BoundedList<T, MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let kept = self.0.iter().take(MAX);
        let mut seq = serializer.serialize_seq(Some(kept.len()))?;
        for item in kept {
            seq.serialize_element(item)?;
        }
        seq.end()
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for BoundedList<T, MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Within<T, const MAX: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> serde::de::Visitor<'de> for Within<T, MAX> {
            type Value = BoundedList<T, MAX>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a list of at most {MAX} entries")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    if items.len() == MAX {
                        return Err(serde::de::Error::custom(format!(
                            "a list past its maximum of {MAX} entries"
                        )));
                    }
                    items.push(item);
                }
                Ok(BoundedList(items))
            }
        }
        deserializer.deserialize_seq(Within::<T, MAX>(std::marker::PhantomData))
    }
}

impl<T: Schema, const MAX: usize> Schema for BoundedList<T, MAX> {
    fn shape() -> Shape {
        Shape::bounded(
            crate::schema::Bound::Entries(MAX),
            Shape::List(Box::new(T::shape())),
        )
    }
}

/// The request parameter an [`Each`] list follows.
pub trait EachOf {
    /// The parameter's name.
    const PARAMETER: &'static str;
}

/// `tx_list`'s ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EachId {}

impl EachOf for EachId {
    const PARAMETER: &'static str = "id";
}

/// `chain_spent`'s key images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EachKeyImage {}

impl EachOf for EachKeyImage {
    const PARAMETER: &'static str = "key_image";
}

/// A reply list with one entry for each item of the request's parameter
/// `P::PARAMETER`, in its order (IG-Q73): its maximum is the request's
/// own count, which its shape states ([`Bound::Each`](crate::schema::Bound::Each)).
/// A list on the wire, and a `Vec` to its reader.
pub struct Each<T, P: EachOf>(pub Vec<T>, std::marker::PhantomData<P>);

impl<T, P: EachOf> Each<T, P> {
    /// The entries.
    #[must_use]
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T: std::fmt::Debug, P: EachOf> std::fmt::Debug for Each<T, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Clone, P: EachOf> Clone for Each<T, P> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), std::marker::PhantomData)
    }
}

impl<T: PartialEq, P: EachOf> PartialEq for Each<T, P> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T: Eq, P: EachOf> Eq for Each<T, P> {}

impl<T, P: EachOf> From<Vec<T>> for Each<T, P> {
    fn from(items: Vec<T>) -> Self {
        Self(items, std::marker::PhantomData)
    }
}

impl<T, P: EachOf> FromIterator<T> for Each<T, P> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        Self(items.into_iter().collect(), std::marker::PhantomData)
    }
}

impl<T, P: EachOf> std::ops::Deref for Each<T, P> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T, P: EachOf> std::ops::DerefMut for Each<T, P> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

impl<T, P: EachOf> IntoIterator for Each<T, P> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T, P: EachOf> IntoIterator for &'a Each<T, P> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Serialize, P: EachOf> Serialize for Each<T, P> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, P: EachOf> Deserialize<'de> for Each<T, P> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<T>::deserialize(deserializer).map(Self::from)
    }
}

impl<T: Schema, P: EachOf> Schema for Each<T, P> {
    fn shape() -> Shape {
        Shape::bounded(
            crate::schema::Bound::Each(P::PARAMETER),
            Shape::List(Box::new(T::shape())),
        )
    }
}

macro_rules! text_kind {
    ($(#[$meta:meta])* $name:ident = $kind:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl Schema for $name {
            fn shape() -> Shape {
                Shape::Scalar($kind)
            }
        }
    };
}

text_kind! {
    /// Free text, verbatim: a diagnostic's message, a build's revision.
    Text = "text"
}
text_kind! {
    /// A Shekyl address. Never a network location.
    Address = "address"
}
text_kind! {
    /// A network location: a literal IP and a port, or an onion and a
    /// port. Never a Shekyl address.
    Endpoint = "endpoint"
}
text_kind! {
    /// An absolute path.
    Path = "path"
}
/// A block's or transaction's serialized bytes. On the wire, base64
/// (RFC 4648 §4, padded): the one encoding of the `bytes` kind (RW-Q4,
/// IG-6). Read at the boundary, so text that is not base64 is refused
/// there, never carried inward.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Bytes(pub Vec<u8>);

impl Bytes {
    /// The bytes, as owned.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use base64::Engine as _;
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use base64::Engine as _;
        let text = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map(Self)
            .map_err(|e| serde::de::Error::custom(format!("not base64 (RFC 4648 §4, padded): {e}")))
    }
}

impl Schema for Bytes {
    fn shape() -> Shape {
        Shape::Scalar("bytes")
    }
}

impl Schema for crate::hash::HashHex {
    fn shape() -> Shape {
        Shape::Scalar("hash")
    }
}

impl Schema for crate::hex128::HexU128 {
    fn shape() -> Shape {
        Shape::Scalar("hex128")
    }
}

impl Schema for shekyl_units::wire::AtomicUnitsString {
    fn shape() -> Shape {
        Shape::Scalar("amount")
    }
}

/// Reads `{}` and nothing else: not `null`, not a list, not an object
/// with a key.
fn empty_object<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    what: &'static str,
) -> Result<(), D::Error> {
    struct Empty(&'static str);
    impl<'de> serde::de::Visitor<'de> for Empty {
        type Value = ();
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "an object with no key ({})", self.0)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            match map.next_key::<String>()? {
                None => Ok(()),
                Some(key) => Err(serde::de::Error::custom(format!(
                    "`{key}` is not a key here: {} is an object with no key",
                    self.0
                ))),
            }
        }
    }
    deserializer.deserialize_map(Empty(what))
}

fn write_empty<S: serde::Serializer>(serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    serializer.serialize_map(Some(0))?.end()
}

/// A method's parameters when it takes none: `{}`.
///
/// `()` is JSON `null` in serde, and `null` is not an object of named
/// parameters (RW-Q2). On the envelope, an omitted `params` is the same
/// request ([`Self::from_params`]); `null`, `[]` and any key are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoParams;

impl NoParams {
    /// The parameters of a call whose envelope carried `params`, or did
    /// not.
    ///
    /// # Errors
    ///
    /// What was wrong with a `params` that is not `{}`.
    pub fn from_params(params: Option<&serde_json::Value>) -> Result<Self, String> {
        match params {
            None => Ok(Self),
            Some(value) => Self::deserialize(value).map_err(|e| e.to_string()),
        }
    }
}

impl Serialize for NoParams {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_empty(serializer)
    }
}

impl<'de> Deserialize<'de> for NoParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        empty_object(deserializer, "no parameters").map(|()| Self)
    }
}

impl Schema for NoParams {
    fn shape() -> Shape {
        Shape::Empty
    }
}

/// A reply that says the call succeeded and nothing more: `{}`.
///
/// Not `null`: `null` means no answer (RK-D23), and this is an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Done;

impl Serialize for Done {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_empty(serializer)
    }
}

impl<'de> Deserialize<'de> for Done {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        empty_object(deserializer, "a bare success").map(|()| Self)
    }
}

impl Schema for Done {
    fn shape() -> Shape {
        Shape::Empty
    }
}

/// A field shown only under a grant (`RPC_CHANNEL.md` §6.1): the value,
/// or withheld. Withheld is absent on the wire, never `null` and never
/// zero (RK-D23).
///
/// The field carries `#[serde(default, skip_serializing_if =
/// "Withheld::is_withheld")]`. Serializing a withheld value is an error,
/// so a field that forgets the attribute fails the first time it is
/// written rather than sending `null`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Withheld<T> {
    /// The caller is shown the value.
    Shown(T),
    /// The caller's grant does not show it.
    #[default]
    Withheld,
}

impl<T> Withheld<T> {
    /// Whether the value is withheld.
    pub const fn is_withheld(&self) -> bool {
        matches!(self, Self::Withheld)
    }

    /// The value, if shown.
    pub fn shown(self) -> Option<T> {
        match self {
            Self::Shown(value) => Some(value),
            Self::Withheld => None,
        }
    }
}

impl<T: Serialize> Serialize for Withheld<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Shown(value) => value.serialize(serializer),
            Self::Withheld => Err(serde::ser::Error::custom(
                "a withheld field is absent, not written: the field lacks \
                 skip_serializing_if = \"Withheld::is_withheld\"",
            )),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Withheld<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::Shown)
    }
}

/// The shape of what a [`Withheld`] field holds when shown. `Withheld`
/// has no [`Schema`] of its own, so it cannot be a field without the
/// `[shown …]` bracket that names who is shown it.
pub trait WithheldShape {
    /// The shown value's shape.
    fn inner_shape() -> Shape;
}

impl<T: Schema> WithheldShape for Withheld<T> {
    fn inner_shape() -> Shape {
        T::shape()
    }
}

/// A reply field the request selects with a switch (`RPC_WIRE.md` RW-Q4,
/// amended 2026-11-12): present exactly when the request turned the
/// switch on, and otherwise absent from the reply's shape, never `null`.
/// Absence by grant is [`Withheld`]; absence because the request did not
/// select the field is this.
///
/// The field carries `#[serde(default, skip_serializing_if =
/// "Asked::is_unasked")]`. Serializing an unasked value is an error, so a
/// field that forgets the attribute fails the first time it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Asked<T> {
    /// The request selected the field.
    Present(T),
    /// The request did not select it.
    #[default]
    Unasked,
}

impl<T> Asked<T> {
    /// Whether the request left the field unselected.
    pub const fn is_unasked(&self) -> bool {
        matches!(self, Self::Unasked)
    }

    /// The value, if selected.
    pub fn present(self) -> Option<T> {
        match self {
            Self::Present(value) => Some(value),
            Self::Unasked => None,
        }
    }

    /// The value when `asked`, otherwise unasked: a handler's one way to
    /// fill a selected field.
    pub fn when(asked: bool, value: impl FnOnce() -> T) -> Self {
        if asked {
            Self::Present(value())
        } else {
            Self::Unasked
        }
    }
}

impl<T: Serialize> Serialize for Asked<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Present(value) => value.serialize(serializer),
            Self::Unasked => Err(serde::ser::Error::custom(
                "an unasked field is absent, not written: the field lacks \
                 skip_serializing_if = \"Asked::is_unasked\"",
            )),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Asked<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::Present)
    }
}

/// The shape of what an [`Asked`] field holds when selected. `Asked` has
/// no [`Schema`] of its own, so it cannot be a field without the
/// `[asked "switch"]` bracket that names the switch selecting it.
pub trait AskedShape {
    /// The selected value's shape.
    fn inner_shape() -> Shape;
}

impl<T: Schema> AskedShape for Asked<T> {
    fn inner_shape() -> Shape {
        T::shape()
    }
}

/// The shape of an optional request parameter when given. A reply field
/// is never optional, so neither `Option<T>` nor a defaulted `bool` has a
/// [`Schema`] of its own: they are fields only with the `[optional]`
/// bracket.
pub trait OptionalShape {
    /// The given value's shape.
    fn inner_shape() -> Shape;
}

impl<T: Schema> OptionalShape for Option<T> {
    fn inner_shape() -> Shape {
        T::shape()
    }
}

impl OptionalShape for bool {
    fn inner_shape() -> Shape {
        Shape::Scalar("switch")
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;
    use crate::schema::conforms;

    /// **A writer cuts a text past its maximum and still sends the reply;
    /// a reader refuses it.** The cut is on a character boundary, ends in
    /// the mark, and reads back; a text at the maximum is sent whole.
    ///
    /// Red edit: make `BoundedText`'s reader accept any length.
    #[test]
    fn a_bounded_text_is_cut_by_its_writer_and_refused_past_its_maximum() {
        let long = "\u{e9}".repeat(40);
        let cut = BoundedText::<8>::new(long.clone());
        assert!(cut.len() <= 8 && cut.ends_with('\u{2026}'), "{cut}");
        let sent = serde_json::to_value(&cut).expect("the reply is sent");
        let read: BoundedText<8> = serde_json::from_value(sent.clone()).expect("reads back");
        assert_eq!(read, cut);
        conforms(&sent, &BoundedText::<8>::shape()).expect("the shape admits the cut");

        assert!(serde_json::from_value::<BoundedText<8>>(serde_json::json!(long)).is_err());
        assert!(conforms(&serde_json::json!(long), &BoundedText::<8>::shape()).is_err());
        let exact = BoundedText::<8>::new("CEN-F14b");
        assert_eq!(exact.as_str(), "CEN-F14b");
    }

    /// **A writer keeps a list's first `MAX` entries; a reader refuses one
    /// past it.**
    ///
    /// Red edit: make `BoundedList`'s reader accept any count.
    #[test]
    fn a_bounded_list_is_cut_by_its_writer_and_refused_past_its_maximum() {
        let list = BoundedList::<u8, 2>::from(vec![1, 2, 3]);
        assert_eq!(&*list, &[1, 2]);
        let sent = serde_json::to_value(&list).expect("the reply is sent");
        assert_eq!(sent, serde_json::json!([1, 2]));
        assert!(
            serde_json::from_value::<BoundedList<u8, 2>>(serde_json::json!([1, 2, 3])).is_err()
        );
        let read: BoundedList<u8, 2> = serde_json::from_value(sent).expect("reads back");
        assert_eq!(read, list);
    }

    /// A list that follows its request states that, and reads as the list.
    #[test]
    fn an_each_list_states_its_parameter() {
        assert_eq!(
            Each::<Count, EachId>::shape(),
            Shape::bounded(
                crate::schema::Bound::Each("id"),
                Shape::List(Box::new(Count::shape()))
            )
        );
        let read: Each<Count, EachKeyImage> =
            serde_json::from_value(serde_json::json!([1, 2])).expect("a list");
        assert_eq!(read.len(), 2);
    }

    /// A `bytes` value's maximum is its decoded length, not its base64's.
    #[test]
    fn a_bytes_maximum_counts_decoded_bytes() {
        let shape = Shape::bounded(crate::schema::Bound::Bytes(3), Bytes::shape());
        let three = serde_json::to_value(Bytes(vec![1, 2, 3])).expect("base64");
        conforms(&three, &shape).expect("three bytes are inside three");
        let four = serde_json::to_value(Bytes(vec![1, 2, 3, 4])).expect("base64");
        assert!(conforms(&four, &shape).is_err());
    }
}
