// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The names the wallet RPC puts on the wire, read from its types
//! (`INPUT_GRAMMAR.md` §16.11).
//!
//! Every parameter and reply type states the object it describes (its
//! *holder*, a glossary path) beside its own definition, through
//! [`wire_names!`](crate::wire_names). The server's method table names each
//! method's two types, so every parameter and reply field is reachable from
//! the table. A keyword and an error's `data` are not. The grammar's walk
//! gate reads the rendering; no table of names is kept by hand.
//!
//! The macro changes nothing a type serializes. It lists a struct's fields
//! by a pattern with no `..`, so a field cannot be added without being
//! listed. A plain struct's list is held equal to the names serde reads
//! ([`Names::object`]), so a `rename` cannot hide a wire name. A struct
//! that only flattens other structs is one serde reads as a map
//! ([`Names::flattened`]); it publishes the names of those structs. An
//! internally tagged enum names one witness value for each variant. The tag
//! is a fault unless every witness encodes it as a string discriminant
//! ([`Names::prove_tag`]). An externally tagged enum's variant fields are
//! held equal to the lists serde reads
//! ([`Names::check_external_variants`]). A field marked `leaf` publishes its
//! own name and is not walked: a keyword this crate does not own. A reply a
//! handler assembles is held to a value that function produced
//! ([`Names::assembled`]).

use serde::de::{value::Error, Deserialize, Deserializer, Visitor};
use serde_json::Value;
use shekyl_rpc_types::nullable::Nullable;
use shekyl_units::wire::AtomicUnitsString;

/// One name on the wire, and the object it is a name of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    /// The glossary path of what the object describes.
    pub holder: &'static str,
    /// The key on the wire.
    pub name: &'static str,
}

/// The names reachable from one type, and what is wrong with the listing.
#[derive(Clone, Debug, Default)]
pub struct Names {
    /// Each name once, in the order it is reached.
    pub rows: Vec<Name>,
    /// Types whose listed names are not the ones serde reads.
    pub faults: Vec<String>,
    /// The keywords reachable from the type, each once, in the order they
    /// are reached: the words of every keyword set a field holds
    /// ([`Names::keywords_of`]) and every internally tagged enum's
    /// discriminants ([`Names::prove_tag`]). `INPUT_GRAMMAR.md` §16.14
    /// holds each to lower-case and hyphenated.
    pub keywords: Vec<String>,
    /// Tags an internally tagged enum publishes, in the order they are reached.
    ///
    /// The probe returns at `deserialize_any`, before serde names the tag.
    /// [`Names::prove_tag`] holds the published key to a witness value of
    /// each variant.
    pub tags: Vec<Name>,
}

impl Names {
    /// The names of everything `T` puts on the wire.
    pub fn of<T: WireNames>() -> Self {
        let mut names = Self::default();
        T::collect(&mut names);
        names
    }

    /// Add one name.
    pub fn name(&mut self, holder: &'static str, name: &'static str) {
        let row = Name { holder, name };
        if !self.rows.contains(&row) {
            self.rows.push(row);
        }
    }

    /// Add one keyword.
    pub fn keyword(&mut self, word: &str) {
        if !self.keywords.iter().any(|known| known == word) {
            self.keywords.push(word.to_owned());
        }
    }

    /// Add the words of the keyword set `T`: the spellings serde reads its
    /// variants by, which are the ones it writes. `T` must be an enum serde
    /// reads by its variant names; anything else is a fault, so a type
    /// declared a keyword set cannot publish nothing.
    pub fn keywords_of<T: for<'de> Deserialize<'de>>(&mut self) {
        match serde_variants::<T>() {
            Some(words) if !words.is_empty() => {
                for word in words {
                    self.keyword(word);
                }
            }
            _ => self.faults.push(format!(
                "{}: declared a keyword set, and serde does not read it as an enum",
                std::any::type_name::<T>()
            )),
        }
    }

    /// Add the struct `T`'s own names, which must be the ones serde reads
    /// it by.
    pub fn object<T: for<'de> Deserialize<'de>>(
        &mut self,
        holder: &'static str,
        listed: &[&'static str],
    ) {
        let read = serde_fields::<T>();
        if read != Some(listed) {
            self.faults.push(format!(
                "{}: lists {listed:?}, and serde reads {read:?}",
                std::any::type_name::<T>()
            ));
        }
        for name in listed {
            self.name(holder, name);
        }
    }

    /// Add the names of the type a field holds. The projection is never
    /// called: it gives the compiler the field's type.
    pub fn follow<S, T: WireNames>(&mut self, _field: fn(&S) -> &T) {
        T::collect(self);
    }

    /// [`follow`](Self::follow) for a field of one variant.
    pub fn follow_variant<S, T: WireNames>(&mut self, _field: fn(&S) -> Option<&T>) {
        T::collect(self);
    }

    /// A struct that only flattens others. Serde reads it as a map, so it
    /// has no names of its own. A struct serde reads by its own names is a
    /// fault: those names would be nested on the wire and absent here.
    pub fn flattened<T: for<'de> Deserialize<'de>>(&mut self) {
        if let Some(read) = serde_fields::<T>() {
            self.faults.push(format!(
                "{}: marked flat, and serde reads it by {read:?}",
                std::any::type_name::<T>()
            ));
        }
    }

    /// Record a tag an internally tagged enum publishes, and publish it
    /// under `holder`.
    pub fn tag(&mut self, holder: &'static str, tag: &'static str) {
        self.name(holder, tag);
        let row = Name { holder, name: tag };
        if !self.tags.contains(&row) {
            self.tags.push(row);
        }
    }

    /// Hold `tag` to the witness values of an internally tagged enum.
    ///
    /// Each witness is one variant, encoded by serde. The tag is a fault
    /// unless every witness carries it as a string discriminant, and two
    /// witnesses of one variant are a fault. The macro requires one witness
    /// per variant, so a new variant cannot publish a tag without one.
    pub fn prove_tag(&mut self, type_name: &str, tag: &'static str, witnesses: &[Value]) {
        if witnesses.is_empty() {
            self.faults
                .push(format!("{type_name}: tag {tag:?} has no witness value"));
            return;
        }
        let mut discriminants: Vec<&str> = Vec::new();
        for (index, value) in witnesses.iter().enumerate() {
            let Some(object) = value.as_object() else {
                self.faults.push(format!(
                    "{type_name}: witness {index} of tag {tag:?} is not an object"
                ));
                continue;
            };
            match object.get(tag) {
                Some(Value::String(discriminant)) => {
                    let discriminant = discriminant.as_str();
                    if discriminants.contains(&discriminant) {
                        self.faults.push(format!(
                            "{type_name}: tag {tag:?} witness {index} repeats {discriminant:?}"
                        ));
                    } else {
                        discriminants.push(discriminant);
                    }
                }
                Some(_) => self.faults.push(format!(
                    "{type_name}: tag {tag:?} on witness {index} is not a discriminant string"
                )),
                None => self.faults.push(format!(
                    "{type_name}: tag {tag:?} is not a key of witness {index}: {value}"
                )),
            }
        }
        // Each discriminant is a keyword: the value a reader branches on.
        for discriminant in discriminants {
            self.keyword(discriminant);
        }
    }

    /// Hold an externally tagged enum's variant field lists equal to the
    /// lists serde reads, in declaration order, and publish those fields
    /// under `holder`.
    ///
    /// An internally tagged enum has no such lists. A variant that still
    /// names fields is a fault: they belong on the plain struct it holds.
    /// A unit or newtype variant names none.
    ///
    /// `listed` is one pair per variant, the Rust name and the field names,
    /// in the enum's declaration order. The match that proves every variant
    /// is listed does not constrain that order; two variants with different
    /// fields that were swapped are a fault here.
    pub fn check_external_variants<T: for<'de> Deserialize<'de>>(
        &mut self,
        holder: &'static str,
        listed: &[(&'static str, &'static [&'static str])],
    ) {
        let type_name = std::any::type_name::<T>();
        match serde_enum_fields::<T>() {
            Some(read) => {
                if read.len() != listed.len() {
                    self.faults.push(format!(
                        "{type_name}: lists {} variants, and serde reads {}",
                        listed.len(),
                        read.len()
                    ));
                }
                for (index, (variant, fields)) in listed.iter().enumerate() {
                    match read.get(index).copied() {
                        Some(got) if got == *fields => {}
                        Some(got) => self.faults.push(format!(
                            "{variant}: lists {fields:?}, and serde reads {got:?}"
                        )),
                        None => self.faults.push(format!(
                            "{variant}: lists {fields:?}, and serde has no variant in that position"
                        )),
                    }
                }
            }
            None => {
                for (variant, fields) in listed {
                    if fields.is_empty() {
                        continue;
                    }
                    self.faults.push(format!(
                        "{variant}: lists {fields:?}, and serde does not read an externally \
                         tagged enum. The fields belong on the plain struct the variant holds"
                    ));
                }
            }
        }
        for (_, fields) in listed {
            for name in *fields {
                self.name(holder, name);
            }
        }
        // An externally tagged enum's variant names are its keywords: a unit
        // variant is written as its name, and any other as the one key a
        // reader branches on.
        if let Some(variants) = serde_variants::<T>() {
            for variant in variants {
                self.keyword(variant);
            }
        }
    }

    /// Hold `value`'s top-level keys equal to the names serde reads `T` by,
    /// plus `keys`, and publish `keys` under `holder`.
    ///
    /// `value` is what the function that builds the reply produced. A key
    /// serde would omit is absent from `value`, so this is for a reply
    /// whose fields are always written.
    pub fn assembled<T: for<'de> Deserialize<'de>>(
        &mut self,
        holder: &'static str,
        keys: &'static [&'static str],
        value: &Value,
    ) {
        let type_name = std::any::type_name::<T>();
        let Some(present) = value.as_object() else {
            self.faults
                .push(format!("{type_name}: the assembled reply is not an object"));
            return;
        };
        let Some(read) = serde_fields::<T>() else {
            self.faults.push(format!(
                "{type_name}: the reply is assembled beside a type serde does not read as a struct"
            ));
            return;
        };
        for key in present.keys() {
            let reads = read.iter().any(|field| *field == key);
            let named = keys.iter().any(|field| *field == key);
            if !reads && !named {
                self.faults.push(format!(
                    "{type_name}: the reply carries {key:?}, and serde reads {read:?} \
                     with the keys {keys:?} beside them"
                ));
            }
        }
        for field in read {
            if !present.contains_key(*field) {
                self.faults.push(format!(
                    "{type_name}: serde reads {field:?}, and the reply does not carry it"
                ));
            }
        }
        for key in keys {
            if !present.contains_key(*key) {
                self.faults.push(format!(
                    "{type_name}: names {key:?} beside its fields, and the reply does not carry it"
                ));
            }
            self.name(holder, key);
        }
    }
}

/// A type whose names on the wire are known.
pub trait WireNames {
    /// Add the names and keywords this type puts on the wire. A scalar has
    /// none.
    fn collect(_names: &mut Names) {}
}

/// The type is a value with no names or keywords of its own: a scalar.
#[macro_export]
macro_rules! wire_values {
    ($($value:ty),* $(,)?) => {
        $(impl $crate::names::WireNames for $value {})*
    };
}

wire_values!((), bool, u32, u64, i64, String, AtomicUnitsString);

/// The type is a keyword set: an enum of unit variants that serde writes as
/// their names. It publishes those names as keywords
/// ([`Names::keywords_of`]), and the walk gate holds each to lower-case and
/// hyphenated (`INPUT_GRAMMAR.md` §16.14).
#[macro_export]
macro_rules! wire_keywords {
    ($($set:ty),* $(,)?) => {
        $(impl $crate::names::WireNames for $set {
            fn collect(names: &mut $crate::names::Names) {
                names.keywords_of::<Self>();
            }
        })*
    };
}

// `FeePriority` (`economy`, `standard`, `high`): the engine already
// re-exports it, so this crate does not depend on `shekyl-economics` for it.
wire_keywords!(
    crate::stake_request::StakePosture,
    crate::transfer_state::TransferState,
    shekyl_engine_core::FeePriority,
    shekyl_rpc_client::Network,
);

impl<T: WireNames> WireNames for Option<T> {
    fn collect(names: &mut Names) {
        T::collect(names);
    }
}

impl<T: WireNames> WireNames for Vec<T> {
    fn collect(names: &mut Names) {
        T::collect(names);
    }
}

impl<T: WireNames> WireNames for Nullable<T> {
    fn collect(names: &mut Names) {
        T::collect(names);
    }
}

/// State a wire type's holder and names, beside its definition.
///
/// A struct lists its fields. One that only flattens other structs says
/// `flat` and publishes nothing of its own; serde must read it as a map.
/// A field this crate does not own, whose value is a keyword, is `leaf`:
/// its name is published and the value is not walked.
///
/// ```ignore
/// wire_names!(["tx"] struct TxAlarmView { id, alarm, sent_height });
/// wire_names!(struct StakeParams flat { choice, call });
/// wire_names!(["operator alarm"] enum AlarmView {
///     OnionUnreachable { cause: leaf, age },
/// });
/// ```
///
/// An enum lists every variant in its own form. One tagged outside has no
/// tag, and its struct variants' fields are held equal to the lists serde
/// reads. One tagged inside the object names its tag, one witness value
/// for each variant, and follows each payload, which is a plain struct
/// when the variant has fields (`INPUT_GRAMMAR.md` §16.11):
///
/// ```ignore
/// wire_names!(["stake"] enum UnstakeResult tag "verdict" {
///     Stopped(stopped), Withdrawn,
/// } witness {
///     Self::Stopped(UnstakeStopped { onion_down: false }),
///     Self::Withdrawn,
/// });
/// ```
#[macro_export]
macro_rules! wire_names {
    (
        [$holder:literal] struct $name:ident {
            $($field:ident $(: $leaf:ident)?),* $(,)?
        }
    ) => {
        const _: fn(&$name) = |v| { let $name { $($field: _,)* } = v; };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                names.object::<Self>($holder, &[$(stringify!($field)),*]);
                $($crate::wire_names!(@follow_struct names $name $field $($leaf)?);)*
            }
        }
    };
    // A struct that flattens others is read as a map, so serde has no field
    // list for it. It publishes nothing of its own: each flattened struct is
    // plain, and that struct's own list is what serde reads. The holder is
    // those structs'.
    (
        struct $name:ident flat { $($flat:ident),* $(,)? }
    ) => {
        const _: fn(&$name) = |v| { let $name { $($flat: _,)* } = v; };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                names.flattened::<Self>();
                $(names.follow(|v: &Self| &v.$flat);)*
            }
        }
    };
    (
        [$holder:literal] enum $name:ident {
            $($variant:ident $(($payload:ident))? $({ $($field:ident $(: $leaf:ident)?),* $(,)? })?),* $(,)?
        }
    ) => {
        const _: fn(&$name) = |v| match v {
            $($name::$variant $(($payload))? $({ $($field: _),* })? => { $(let _ = $payload;)? })*
        };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                names.check_external_variants::<Self>(
                    $holder,
                    &[$((stringify!($variant), &[$($(stringify!($field)),*)?]),)*],
                );
                $crate::wire_names!(@follow_variants names $($variant $(($payload))? $({ $($field $(: $leaf)?),* })? ),*);
            }
        }
    };
    (
        [$holder:literal] enum $name:ident tag $tag:literal {
            $($variant:ident $(($payload:ident))? $({ $($field:ident $(: $leaf:ident)?),* $(,)? })?),* $(,)?
        } witness { $($sample:expr),+ $(,)? }
    ) => {
        const _: fn(&$name) = |v| match v {
            $($name::$variant $(($payload))? $({ $($field: _),* })? => { $(let _ = $payload;)? })*
        };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                const VARIANTS: usize = 0 $(+ { let _: &str = stringify!($variant); 1 })*;
                const WITNESSES: usize = 0 $(+ { let _: &str = stringify!($sample); 1 })*;
                const _: () = assert!(
                    VARIANTS == WITNESSES,
                    "an internally tagged enum has one witness value for each variant"
                );
                names.tag($holder, $tag);
                let mut witnessed = ::std::vec::Vec::new();
                $(
                    match ::serde_json::to_value(&$sample) {
                        Ok(value) => witnessed.push(value),
                        Err(error) => names.faults.push(format!(
                            "{}: witness `{}` did not encode: {error}",
                            ::std::any::type_name::<Self>(),
                            stringify!($sample),
                        )),
                    }
                )*
                names.prove_tag(::std::any::type_name::<Self>(), $tag, &witnessed);
                names.check_external_variants::<Self>(
                    $holder,
                    &[$((stringify!($variant), &[$($(stringify!($field)),*)?]),)*],
                );
                $crate::wire_names!(@follow_variants names $($variant $(($payload))? $({ $($field $(: $leaf)?),* })? ),*);
            }
        }
    };
    (
        [$holder:literal] enum $name:ident tag $tag:literal {
            $($variant:ident $(($payload:ident))? $({ $($field:ident $(: $leaf:ident)?),* $(,)? })?),* $(,)?
        }
    ) => {
        compile_error!(
            "an internally tagged enum lists one witness value per variant: witness { ... }"
        );
    };
    (@follow_struct $names:ident $ty:ident $field:ident leaf) => {};
    (@follow_struct $names:ident $ty:ident $field:ident) => {
        $names.follow(|v: &$ty| &v.$field);
    };
    (@follow_variants $names:ident $($variant:ident $(($payload:ident))? $({ $($field:ident $(: $leaf:ident)?),* $(,)? })? ),*) => {
        $(
            $(
                $names.follow_variant(|v: &Self| {
                    // A one-variant enum makes the fallback unreachable.
                    #[allow(unreachable_patterns)]
                    match v {
                        Self::$variant($payload) => Some($payload),
                        _ => None,
                    }
                });
            )?
            $(
                $($crate::wire_names!(@follow_enum $names $variant $field $($leaf)?);)*
            )?
        )*
    };
    (@follow_enum $names:ident $variant:ident $field:ident leaf) => {};
    (@follow_enum $names:ident $variant:ident $field:ident) => {
        $names.follow_variant(|v: &Self| {
            // A one-variant enum makes the fallback unreachable.
            #[allow(unreachable_patterns)]
            match v {
                Self::$variant { $field, .. } => Some($field),
                _ => None,
            }
        });
    };
}

/// The field names serde reads the struct `T` by, or `None` when it does
/// not read `T` as a struct.
fn serde_fields<T: for<'de> Deserialize<'de>>() -> Option<&'static [&'static str]> {
    let mut fields = None;
    // The read stops at the first call, which is the one that names the
    // fields, so its error says nothing.
    drop(T::deserialize(FieldList(&mut fields)));
    fields
}

/// A deserializer that records the field list it is asked for and stops.
struct FieldList<'a>(&'a mut Option<&'static [&'static str]>);

impl<'de> Deserializer<'de> for FieldList<'_> {
    type Error = Error;

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Error> {
        *self.0 = Some(fields);
        Err(serde::de::Error::custom("only the field list is read"))
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(serde::de::Error::custom("not a struct"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

/// The variant names serde reads the enum `T` by, or `None` when it does
/// not read `T` as an enum. For a unit-variant enum these are its keywords.
fn serde_variants<T: for<'de> Deserialize<'de>>() -> Option<&'static [&'static str]> {
    let mut variants = None;
    // The read stops at the first call, which is the one that names the
    // variants, so its error says nothing.
    drop(T::deserialize(VariantList(&mut variants)));
    variants
}

/// A deserializer that records the variant list it is asked for and stops.
struct VariantList<'a>(&'a mut Option<&'static [&'static str]>);

impl<'de> Deserializer<'de> for VariantList<'_> {
    type Error = Error;

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Error> {
        *self.0 = Some(variants);
        Err(serde::de::Error::custom("only the variant list is read"))
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(serde::de::Error::custom("not an enum"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

/// The field names serde reads for each variant of an externally tagged
/// enum, in declaration order, or `None` when `T` is not one.
///
/// One read per variant. A unit or newtype variant contributes an empty
/// list: its payload's names, if it has any, are that payload's own.
fn serde_enum_fields<T: for<'de> Deserialize<'de>>() -> Option<Vec<&'static [&'static str]>> {
    let mut saw = false;
    let mut len = 0;
    let mut first = None;
    drop(T::deserialize(EnumProbe {
        index: 0,
        saw: &mut saw,
        len: &mut len,
        fields: &mut first,
    }));
    if !saw {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    if len == 0 {
        return Some(out);
    }
    out.push(first.unwrap_or(&[]));
    let count = len;
    for index in 1..count {
        let mut fields = None;
        drop(T::deserialize(EnumProbe {
            index,
            saw: &mut saw,
            len: &mut len,
            fields: &mut fields,
        }));
        out.push(fields.unwrap_or(&[]));
    }
    Some(out)
}

/// A deserializer that asks an externally tagged enum for one variant's
/// field list and stops.
struct EnumProbe<'a> {
    index: usize,
    saw: &'a mut bool,
    len: &'a mut usize,
    fields: &'a mut Option<&'static [&'static str]>,
}

impl<'de> Deserializer<'de> for EnumProbe<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(serde::de::Error::custom("not an externally tagged enum"))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        *self.saw = true;
        *self.len = variants.len();
        if self.index >= variants.len() {
            return Err(serde::de::Error::custom("variant index past the enum"));
        }
        visitor.visit_enum(ProbeAccess {
            name: variants[self.index],
            fields: self.fields,
        })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

struct ProbeAccess<'a> {
    name: &'static str,
    fields: &'a mut Option<&'static [&'static str]>,
}

impl<'a, 'de> serde::de::EnumAccess<'de> for ProbeAccess<'a> {
    type Error = Error;
    type Variant = ProbeVariant<'a>;

    fn variant_seed<V: serde::de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Error> {
        let id = seed.deserialize(serde::de::value::StrDeserializer::new(self.name))?;
        Ok((
            id,
            ProbeVariant {
                fields: self.fields,
            },
        ))
    }
}

struct ProbeVariant<'a> {
    fields: &'a mut Option<&'static [&'static str]>,
}

impl<'de> serde::de::VariantAccess<'de> for ProbeVariant<'_> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        Err(serde::de::Error::custom("only the field list is read"))
    }

    fn newtype_variant_seed<V: serde::de::DeserializeSeed<'de>>(
        self,
        _seed: V,
    ) -> Result<V::Value, Error> {
        Err(serde::de::Error::custom("only the field list is read"))
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, _visitor: V) -> Result<V::Value, Error> {
        Err(serde::de::Error::custom("only the field list is read"))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Error> {
        *self.fields = Some(fields);
        Err(serde::de::Error::custom("only the field list is read"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Name, Names};

    #[derive(serde::Deserialize)]
    struct Inner {
        index: u64,
    }
    wire_names!(["output"] struct Inner { index });

    #[derive(serde::Deserialize)]
    struct Outer {
        count: u64,
        outputs: Option<Vec<Inner>>,
    }
    wire_names!(["tx"] struct Outer { count, outputs });

    #[derive(serde::Deserialize)]
    struct Renamed {
        #[serde(rename = "storage_bytes")]
        count: u64,
    }
    wire_names!(["tx"] struct Renamed { count });

    #[derive(serde::Deserialize)]
    struct FlatOwn {
        count: u64,
    }
    wire_names!(["tx"] struct FlatOwn { count });

    #[derive(serde::Deserialize)]
    struct Flattened {
        #[serde(flatten)]
        inner: Inner,
        #[serde(flatten)]
        own: FlatOwn,
    }
    wire_names!(struct Flattened flat { inner, own });

    #[derive(serde::Deserialize)]
    struct RenamedCall {
        #[serde(rename = "storage_bytes")]
        password: String,
    }
    wire_names!(["stake"] struct RenamedCall { password });

    #[derive(serde::Deserialize)]
    struct RenamedParams {
        #[serde(flatten)]
        call: RenamedCall,
    }
    wire_names!(struct RenamedParams flat { call });

    #[derive(serde::Deserialize)]
    enum Tagged {
        Ready { found: Inner },
        Held(Inner),
        Nothing,
    }
    wire_names!(["stake"] enum Tagged { Ready { found }, Held(inner), Nothing });

    #[derive(serde::Deserialize)]
    enum RenamedVariant {
        Ready {
            #[serde(rename = "storage_bytes")]
            found: u64,
        },
    }
    wire_names!(["stake"] enum RenamedVariant { Ready { found } });

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum Internal {
        Ready { found: u64 },
    }
    wire_names!(["stake"] enum Internal tag "status" {
        Ready { found },
    } witness {
        Self::Ready { found: 0 },
    });

    #[derive(serde::Serialize, serde::Deserialize)]
    struct InternalReady {
        #[serde(rename = "storage_bytes")]
        found: u64,
    }
    wire_names!(["stake"] struct InternalReady { found });

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum InternalHeld {
        Ready(InternalReady),
    }
    wire_names!(["stake"] enum InternalHeld tag "status" {
        Ready(ready),
    } witness {
        Self::Ready(InternalReady { found: 0 }),
    });

    #[derive(serde::Deserialize)]
    struct ReadByName {
        count: u64,
    }
    wire_names!(struct ReadByName flat { count });

    #[derive(serde::Serialize, serde::Deserialize)]
    struct HeldBody {
        found: u64,
    }
    wire_names!(["stake"] struct HeldBody { found });

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum InternalNewtype {
        Ready(HeldBody),
        Done,
    }
    wire_names!(["stake"] enum InternalNewtype tag "status" {
        Ready(ready),
        Done,
    } witness {
        Self::Ready(HeldBody { found: 1 }),
        Self::Done,
    });

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum WrongTag {
        Done,
    }
    wire_names!(["stake"] enum WrongTag tag "verdict" {
        Done,
    } witness {
        Self::Done,
    });

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum Repeated {
        Done,
        Held,
    }
    wire_names!(["stake"] enum Repeated tag "status" {
        Done,
        Held,
    } witness {
        Self::Done,
        Self::Done,
    });

    #[derive(serde::Deserialize)]
    struct NotFollowed {
        hidden: u64,
    }

    #[derive(serde::Deserialize)]
    struct WithLeaf {
        count: u64,
        keyword: NotFollowed,
    }
    wire_names!(["tx"] struct WithLeaf { count, keyword: leaf });

    fn row(holder: &'static str, name: &'static str) -> Name {
        Name { holder, name }
    }

    #[test]
    fn a_type_gives_its_names_and_those_it_holds() {
        let names = Names::of::<Outer>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(
            names.rows,
            [
                row("tx", "count"),
                row("tx", "outputs"),
                row("output", "index")
            ]
        );
    }

    #[test]
    fn a_flattened_fields_names_stand_in_its_place() {
        let names = Names::of::<Flattened>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(names.rows, [row("output", "index"), row("tx", "count")]);
    }

    #[test]
    fn an_external_enum_gives_its_variants_fields() {
        let names = Names::of::<Tagged>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert!(names.tags.is_empty());
        assert_eq!(names.rows, [row("stake", "found"), row("output", "index")]);
    }

    /// A wire name that is not the Rust name is a fault, so the rendering
    /// cannot show one name while the wire carries another. The same fault
    /// is reached through a flatten and through an externally tagged variant,
    /// and through the plain struct an internally tagged variant holds.
    #[test]
    fn a_renamed_field_is_a_fault() {
        for names in [
            Names::of::<Renamed>(),
            Names::of::<RenamedParams>(),
            Names::of::<RenamedVariant>(),
            Names::of::<InternalHeld>(),
        ] {
            assert!(
                names
                    .faults
                    .iter()
                    .any(|fault| fault.contains("storage_bytes")),
                "{:?}",
                names.faults
            );
        }
    }

    /// An internally tagged enum has no field list of its own. Naming a
    /// variant's fields there is a fault; they belong on the struct it holds.
    #[test]
    fn an_internally_tagged_enum_does_not_list_its_own_fields() {
        let names = Names::of::<Internal>();
        assert!(
            names.faults.iter().any(|fault| fault.contains("Ready")),
            "{:?}",
            names.faults
        );
    }

    /// Removing `flatten` makes serde read the wrapper by its own names.
    /// The table would keep publishing the inner names, and the wire would
    /// nest them. That is a fault.
    #[test]
    fn a_flat_struct_serde_reads_by_name_is_a_fault() {
        let names = Names::of::<ReadByName>();
        assert!(
            names
                .faults
                .iter()
                .any(|fault| fault.contains("marked flat")),
            "{:?}",
            names.faults
        );
    }

    /// The tag is proved by the witness values, one per variant. A key the
    /// witnesses do not carry, and two witnesses of one variant, are faults.
    #[test]
    fn an_internally_tagged_newtype_proves_the_tag_its_witnesses_carry() {
        let names = Names::of::<InternalNewtype>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(names.tags, [row("stake", "status")]);
        assert!(names.rows.contains(&row("stake", "found")));

        let wrong = Names::of::<WrongTag>();
        assert!(
            wrong.faults.iter().any(|fault| fault.contains("verdict")),
            "{:?}",
            wrong.faults
        );

        let repeated = Names::of::<Repeated>();
        assert!(
            repeated
                .faults
                .iter()
                .any(|fault| fault.contains("repeats")),
            "{:?}",
            repeated.faults
        );
    }

    /// A leaf field's name is published. What it holds is not walked, so a
    /// keyword this crate does not own adds no dependency and no names.
    #[test]
    fn a_leaf_field_publishes_its_name_and_not_what_it_holds() {
        let names = Names::of::<WithLeaf>();
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(names.rows, [row("tx", "count"), row("tx", "keyword")]);
        // The value is real. The table's rows are what say it was not walked.
        let held = WithLeaf {
            count: 1,
            keyword: NotFollowed { hidden: 2 },
        };
        assert_eq!(held.count, 1);
        assert_eq!(held.keyword.hidden, 2);
    }

    /// The keys a reply function adds are the keys of a value it produced.
    #[test]
    fn an_assembled_reply_is_held_to_the_value_it_produces() {
        let carried = serde_json::json!({"index": 0, "extra": "stand-in"});
        let mut names = Names::default();
        names.assembled::<Inner>("output", &["extra"], &carried);
        assert!(names.faults.is_empty(), "{:?}", names.faults);
        assert_eq!(names.rows, [row("output", "extra")]);

        let mut missing = Names::default();
        missing.assembled::<Inner>("output", &["extra"], &serde_json::json!({"index": 0}));
        assert!(
            missing.faults.iter().any(|fault| fault.contains("extra")),
            "{:?}",
            missing.faults
        );

        let mut extra = Names::default();
        extra.assembled::<Inner>("output", &[], &serde_json::json!({"index": 0, "other": 1}));
        assert!(
            extra.faults.iter().any(|fault| fault.contains("other")),
            "{:?}",
            extra.faults
        );
    }
}
