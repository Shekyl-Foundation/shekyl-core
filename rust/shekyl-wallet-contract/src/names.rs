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
//! that only flattens other structs, and an internally tagged enum,
//! publish the names of those structs. An externally tagged enum's variant
//! fields are held equal to the lists serde reads for those variants. A
//! key the handler inserts beside a struct is named there; it is not a
//! field serde reads.

use serde::de::{value::Error, Deserialize, Deserializer, Visitor};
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
    /// The field lists serde reads for an externally tagged enum, one per
    /// variant in declaration order. Set for the span of [`Self::begin_enum`]
    /// and cleared by [`Self::end_enum`].
    enum_fields: Option<Vec<&'static [&'static str]>>,
    /// The next variant [`Self::enum_variant`] checks.
    enum_at: usize,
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

    /// Start checking an enum's variants against the field lists serde reads.
    ///
    /// The macro emits this, then one [`enum_variant`](Self::enum_variant)
    /// per variant in declaration order, then [`end_enum`](Self::end_enum),
    /// before it follows any payload. An internally tagged enum has no such
    /// lists; a variant that still names its own fields is a fault, and the
    /// fields belong on the plain struct it holds.
    pub fn begin_enum<T: for<'de> Deserialize<'de>>(&mut self) {
        self.enum_fields = serde_enum_fields::<T>();
        self.enum_at = 0;
    }

    /// Check one variant's field names, in the order [`begin_enum`](Self::begin_enum)
    /// saw the variants, and publish them under `holder`.
    pub fn enum_variant(
        &mut self,
        holder: &'static str,
        variant: &'static str,
        listed: &[&'static str],
    ) {
        match &self.enum_fields {
            Some(read) => {
                let got = read.get(self.enum_at).copied();
                self.enum_at += 1;
                match got {
                    Some(fields) if fields == listed => {}
                    Some(fields) => self.faults.push(format!(
                        "{variant}: lists {listed:?}, and serde reads {fields:?}"
                    )),
                    None => self.faults.push(format!(
                        "{variant}: lists {listed:?}, and serde has no variant in that position"
                    )),
                }
            }
            None if !listed.is_empty() => self.faults.push(format!(
                "{variant}: lists {listed:?}, and serde does not read an externally tagged enum. \
                 The fields belong on the plain struct the variant holds"
            )),
            None => {}
        }
        for name in listed {
            self.name(holder, name);
        }
    }

    /// The enum listed a different number of variants than serde reads.
    pub fn end_enum(&mut self, type_name: &str) {
        if let Some(read) = self.enum_fields.take() {
            if self.enum_at != read.len() {
                self.faults.push(format!(
                    "{type_name}: lists {} variants, and serde reads {}",
                    self.enum_at,
                    read.len()
                ));
            }
        }
        self.enum_at = 0;
    }
}

/// A type whose names on the wire are known.
pub trait WireNames {
    /// Add the names this type puts on the wire. A scalar or a keyword has
    /// none.
    fn collect(_names: &mut Names) {}
}

/// The type is a value with no names of its own: a scalar, or one keyword.
#[macro_export]
macro_rules! wire_values {
    ($($value:ty),* $(,)?) => {
        $(impl $crate::names::WireNames for $value {})*
    };
}

wire_values!(
    (),
    bool,
    u32,
    u64,
    i64,
    String,
    AtomicUnitsString,
    shekyl_economics::FeePriority,
    shekyl_tor_status::OnionCause,
    crate::stake_request::StakePosture,
    crate::transfer_state::TransferState,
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
/// A struct lists its fields. Fields serde flattens into the object go in
/// `flat`, and a key the handler writes itself goes in `inserted`:
///
/// ```ignore
/// wire_names!(["tx"] struct TxAlarmView { id, alarm, sent_height });
/// wire_names!(["stake"] struct StakeParams flat { choice, call });
/// ```
///
/// An enum lists every variant in its own form. One tagged inside the
/// object names its tag and follows each payload, which is a plain struct
/// when the variant has fields. One tagged outside has no tag, and its
/// struct variants' fields are held equal to the lists serde reads
/// (`INPUT_GRAMMAR.md` IG-Q70):
///
/// ```ignore
/// wire_names!(["stake"] enum UnstakeResult tag "verdict" {
///     Stopped(stopped), Withdrawn,
/// });
/// ```
#[macro_export]
macro_rules! wire_names {
    (
        [$holder:literal] struct $name:ident { $($field:ident),* $(,)? }
        $(inserted { $($inserted:ident),* $(,)? })?
    ) => {
        const _: fn(&$name) = |v| { let $name { $($field: _,)* } = v; };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                names.object::<Self>($holder, &[$(stringify!($field)),*]);
                $(names.follow(|v: &Self| &v.$field);)*
                $($(names.name($holder, stringify!($inserted));)*)?
            }
        }
    };
    // A struct that flattens others is read as a map, so serde has no field
    // list for it. It publishes nothing of its own: each flattened struct is
    // plain, and that struct's own list is what serde reads.
    (
        [$holder:literal] struct $name:ident flat { $($flat:ident),* $(,)? }
    ) => {
        const _: fn(&$name) = |v| { let $name { $($flat: _,)* } = v; };
        const _: &'static str = $holder;
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                $(names.follow(|v: &Self| &v.$flat);)*
            }
        }
    };
    (
        [$holder:literal] enum $name:ident $(tag $tag:literal)? {
            $($variant:ident $(($payload:ident))? $({ $($field:ident),* $(,)? })?),* $(,)?
        }
    ) => {
        const _: fn(&$name) = |v| match v {
            $($name::$variant $(($payload))? $({ $($field: _),* })? => { $(let _ = $payload;)? })*
        };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                $(names.name($holder, $tag);)?
                names.begin_enum::<Self>();
                $(
                    names.enum_variant(
                        $holder,
                        stringify!($variant),
                        &[$($(stringify!($field)),*)?],
                    );
                )*
                names.end_enum(std::any::type_name::<Self>());
                $(
                    $(names.follow_variant(|v: &Self| {
                        // A one-variant enum makes the fallback unreachable.
                        #[allow(unreachable_patterns)]
                        match v {
                            Self::$variant($payload) => Some($payload),
                            _ => None,
                        }
                    });)?
                    $($(
                        names.follow_variant(|v: &Self| {
                            // A one-variant enum makes the fallback unreachable.
                            #[allow(unreachable_patterns)]
                            match v {
                                Self::$variant { $field, .. } => Some($field),
                                _ => None,
                            }
                        });
                    )*)?
                )*
            }
        }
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
    wire_names!(["tx"] struct Flattened flat { inner, own });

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
    wire_names!(["stake"] struct RenamedParams flat { call });

    #[derive(serde::Deserialize)]
    enum Tagged {
        Ready { found: Inner },
        Held(Inner),
        Nothing,
    }
    wire_names!(["stake"] enum Tagged tag "status" { Ready { found }, Held(inner), Nothing });

    #[derive(serde::Deserialize)]
    enum RenamedVariant {
        Ready {
            #[serde(rename = "storage_bytes")]
            found: u64,
        },
    }
    wire_names!(["stake"] enum RenamedVariant { Ready { found } });

    #[derive(serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum Internal {
        Ready { found: u64 },
    }
    wire_names!(["stake"] enum Internal tag "status" { Ready { found } });

    #[derive(serde::Deserialize)]
    struct InternalReady {
        #[serde(rename = "storage_bytes")]
        found: u64,
    }
    wire_names!(["stake"] struct InternalReady { found });

    #[derive(serde::Deserialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum InternalHeld {
        Ready(InternalReady),
    }
    wire_names!(["stake"] enum InternalHeld tag "status" { Ready(ready) });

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
    fn an_enum_gives_its_tag_and_its_variants_fields() {
        let names = Names::of::<Tagged>();
        assert_eq!(
            names.rows,
            [
                row("stake", "status"),
                row("stake", "found"),
                row("output", "index")
            ]
        );
        // Each form is built once, so the sample has no dead variant.
        let inner = || Inner { index: 0 };
        let built = [
            Tagged::Ready { found: inner() },
            Tagged::Held(inner()),
            Tagged::Nothing,
        ];
        assert_eq!(built.len(), 3);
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
}
