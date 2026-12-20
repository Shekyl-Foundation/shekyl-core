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
//! method's two types, so every name a client can send or read is reachable
//! from the table. The grammar's walk gate reads the rendering; no table of
//! names is kept by hand.
//!
//! The macro changes nothing a type serializes. It lists a struct's fields
//! by a pattern with no `..`, so a field cannot be added without being
//! listed, and [`Names::object`] holds the list equal to the one serde
//! reads the type by, so a `rename` cannot hide a wire name either.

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
/// wire_names!(["stake"] struct StakeParams { password } flat { choice });
/// ```
///
/// An enum lists every variant in its own form. One tagged inside the
/// object names its tag; one tagged outside has none, its variants being
/// keywords (`INPUT_GRAMMAR.md` IG-Q70):
///
/// ```ignore
/// wire_names!(["stake"] enum UnstakeResult tag "verdict" {
///     Stopped { onion_down }, Withdrawn,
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
    // Serde lists no fields for a type it flattens into, so the pattern is
    // the only check here.
    (
        [$holder:literal] struct $name:ident { $($field:ident),* $(,)? }
        flat { $($flat:ident),* $(,)? }
    ) => {
        const _: fn(&$name) = |v| { let $name { $($field: _,)* $($flat: _,)* } = v; };
        impl $crate::names::WireNames for $name {
            fn collect(names: &mut $crate::names::Names) {
                $(names.follow(|v: &Self| &v.$flat);)*
                $(
                    names.name($holder, stringify!($field));
                    names.follow(|v: &Self| &v.$field);
                )*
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
                $(
                    $(names.follow_variant(|v: &Self| match v {
                        Self::$variant($payload) => Some($payload),
                        _ => None,
                    });)?
                    $($(
                        names.name($holder, stringify!($field));
                        names.follow_variant(|v: &Self| match v {
                            Self::$variant { $field, .. } => Some($field),
                            _ => None,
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
    struct Flattened {
        #[serde(flatten)]
        inner: Inner,
        count: u64,
    }
    wire_names!(["tx"] struct Flattened { count } flat { inner });

    enum Tagged {
        Ready { found: Inner },
        Held(Inner),
        Nothing,
    }
    wire_names!(["stake"] enum Tagged tag "status" { Ready { found }, Held(inner), Nothing });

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
    /// cannot show one name while the wire carries another.
    #[test]
    fn a_renamed_field_is_a_fault() {
        let names = Names::of::<Renamed>();
        assert_eq!(names.faults.len(), 1, "{:?}", names.faults);
        assert!(
            names.faults[0].contains("storage_bytes"),
            "{:?}",
            names.faults
        );
    }
}
