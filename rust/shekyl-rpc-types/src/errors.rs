// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The error registry (`RPC_WIRE.md` RW-Q3).
//!
//! A failure is only ever the JSON-RPC error object. Its numeric code is a
//! class a client branches on, and its `data` carries one typed diagnostic
//! (a stable dotted code, its parameters, and one English rendering, IG-11)
//! or, for a configuration refusal, the list of those diagnostics.
//!
//! The registry is closed: a code not here is not one this daemon sends.
//! Bad params and internal faults take JSON-RPC's own reserved codes; the
//! other classes sit in its server-error range. A name that is no method is
//! JSON-RPC's own method-not-found ([`METHOD_NOT_FOUND`]), which is not a
//! class: the call never reached a method.
//!
//! Each refusal's diagnostic code is dotted (`INPUT_GRAMMAR.md` IG-Q86): its
//! first segment names what refused, a glossary subject, or `grant` or
//! `bound` for the two classes no method owns. A client branches on the
//! class and the code, never on the English.

use serde::{Deserialize, Serialize};

/// What kind of failure an error is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// The request's parameters do not parse, or name nothing.
    BadParams,
    /// The method understood the request and declines it.
    RefusedByMethod,
    /// The caller's grant does not cover the method, or the method is an
    /// armed lever the daemon was not started armed for.
    OutsideTheGrant,
    /// The request asks for more than one request may.
    OverResourceBound,
    /// The node cannot answer yet; asking again later may succeed.
    NotReady,
    /// The node's store faulted while answering.
    StoreFault,
    /// Anything else: a defect in the node.
    Internal,
}

impl ErrorClass {
    /// Every class, in registry order.
    pub const ALL: [Self; 7] = [
        Self::BadParams,
        Self::RefusedByMethod,
        Self::OutsideTheGrant,
        Self::OverResourceBound,
        Self::NotReady,
        Self::StoreFault,
        Self::Internal,
    ];

    /// The class's code on the wire.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self {
            Self::BadParams => -32_602,
            Self::RefusedByMethod => -32_001,
            Self::OutsideTheGrant => -32_002,
            Self::OverResourceBound => -32_003,
            Self::NotReady => -32_004,
            Self::StoreFault => -32_005,
            Self::Internal => -32_603,
        }
    }

    /// The class a wire code names, if it names one.
    #[must_use]
    pub fn of_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.code() == code)
    }

    /// The name a person reads. This is the contract; [`Debug`] is not.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BadParams => "BadParams",
            Self::RefusedByMethod => "RefusedByMethod",
            Self::OutsideTheGrant => "OutsideTheGrant",
            Self::OverResourceBound => "OverResourceBound",
            Self::NotReady => "NotReady",
            Self::StoreFault => "StoreFault",
            Self::Internal => "Internal",
        }
    }
}

/// JSON-RPC's own code for a name that is no method (an old name, an
/// alias, a path). Not an [`ErrorClass`]: the call never reached a method.
pub use crate::endpoint::METHOD_NOT_FOUND;

/// The widest a [`Diagnostic`]'s `code` is on the wire, in UTF-8 bytes.
/// A code is a dotted constant; the longest this tree writes is far
/// inside it.
pub const DIAGNOSTIC_CODE_MAX: usize = 64;
/// The widest a [`Diagnostic`]'s `message` is on the wire, in UTF-8
/// bytes, here and as the error object's own `message`. The longest fixed
/// text a diagnostic writes is about 430 bytes; the rest is room for the
/// values it names, a path among them.
pub const DIAGNOSTIC_MESSAGE_MAX: usize = 2048;
/// The most entries a [`Diagnostic`]'s `parameter` map has on the wire.
/// The most any diagnostic in this tree names is nine.
pub const DIAGNOSTIC_PARAMETER_COUNT_MAX: usize = 16;
/// The widest a parameter's name is on the wire, in UTF-8 bytes.
pub const DIAGNOSTIC_PARAMETER_NAME_MAX: usize = 64;
/// The widest a parameter's value is on the wire, in UTF-8 bytes: room
/// for a path.
pub const DIAGNOSTIC_PARAMETER_VALUE_MAX: usize = 1024;

/// The most bytes a string of `bytes` UTF-8 bytes takes as a JSON string,
/// its quotes included. The worst byte is a control character, which JSON
/// writes as the six bytes `\u00XX`.
#[must_use]
pub const fn json_text_max(bytes: usize) -> usize {
    6 * bytes + 2
}

/// The most bytes a [`Diagnostic`] takes as JSON, as `serde_json` writes
/// it with no whitespace. A reader that bounds a reply holding a
/// diagnostic bounds it by this.
pub const DIAGNOSTIC_JSON_MAX: usize = {
    let entry = json_text_max(DIAGNOSTIC_PARAMETER_NAME_MAX)
        + 1
        + json_text_max(DIAGNOSTIC_PARAMETER_VALUE_MAX);
    r#"{"code":,"parameter":{},"message":}"#.len()
        + json_text_max(DIAGNOSTIC_CODE_MAX)
        + DIAGNOSTIC_PARAMETER_COUNT_MAX * entry
        + (DIAGNOSTIC_PARAMETER_COUNT_MAX - 1)
        + json_text_max(DIAGNOSTIC_MESSAGE_MAX)
};

/// The most bytes a JSON-RPC error object this daemon writes takes:
/// `{"code":c,"message":m,"data":d}` with `d` a [`Diagnostic`]. The
/// envelope around it (`jsonrpc`, and the caller's own `id`) is not
/// counted.
pub const ERROR_OBJECT_JSON_MAX: usize = r#"{"code":,"message":,"data":}"#.len()
    + I64_JSON_MAX
    + json_text_max(DIAGNOSTIC_MESSAGE_MAX)
    + DIAGNOSTIC_JSON_MAX;

/// The widest an `i64` is in JSON: `-9223372036854775808`.
const I64_JSON_MAX: usize = 20;

/// What a cut text ends with, inside its maximum.
const CUT_MARK: &str = "\u{2026}";

/// `text`, or, when it is wider than `max` bytes, its head cut on a
/// character boundary and ending in `…`, `max` bytes at most.
#[must_use]
pub fn bounded_text(text: &str, max: usize) -> std::borrow::Cow<'_, str> {
    if text.len() <= max {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut cut = max.saturating_sub(CUT_MARK.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = text.get(..cut).unwrap_or_default();
    std::borrow::Cow::Owned(format!("{head}{CUT_MARK}"))
}

/// The typed diagnostic an error's `data` carries (IG-11), and a reply's
/// `cause` where a state is explained (`mine_status`).
///
/// Never wider on the wire than its maximums ([`DIAGNOSTIC_JSON_MAX`]):
/// the constructors cut what they are given, and serializing cuts again,
/// so a diagnostic whose public fields were written directly is held to
/// them too. A text is cut with [`bounded_text`]; a map past
/// [`DIAGNOSTIC_PARAMETER_COUNT_MAX`] keeps its first entries in name
/// order.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "DiagnosticAsRead")]
pub struct Diagnostic {
    /// The stable dotted code, such as `mine.address.unset`.
    pub code: String,
    /// The named facts the message is built from (IG-F20: a map, each name
    /// once).
    pub parameter: std::collections::BTreeMap<String, String>,
    /// The one English rendering.
    pub message: String,
}

/// A diagnostic as a reader finds it, before its maximums are checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticAsRead {
    code: String,
    parameter: std::collections::BTreeMap<String, String>,
    message: String,
}

impl TryFrom<DiagnosticAsRead> for Diagnostic {
    type Error = String;

    /// A reader refuses a diagnostic past its maximums: an honest daemon
    /// never sends one.
    fn try_from(read: DiagnosticAsRead) -> Result<Self, String> {
        let past = |what: &str, len: usize, max: usize| {
            Err(format!(
                "a diagnostic's {what} of {len} past its maximum of {max}"
            ))
        };
        if read.code.len() > DIAGNOSTIC_CODE_MAX {
            return past("code", read.code.len(), DIAGNOSTIC_CODE_MAX);
        }
        if read.message.len() > DIAGNOSTIC_MESSAGE_MAX {
            return past("message", read.message.len(), DIAGNOSTIC_MESSAGE_MAX);
        }
        if read.parameter.len() > DIAGNOSTIC_PARAMETER_COUNT_MAX {
            return past(
                "parameter count",
                read.parameter.len(),
                DIAGNOSTIC_PARAMETER_COUNT_MAX,
            );
        }
        for (name, value) in &read.parameter {
            if name.len() > DIAGNOSTIC_PARAMETER_NAME_MAX {
                return past("parameter name", name.len(), DIAGNOSTIC_PARAMETER_NAME_MAX);
            }
            if value.len() > DIAGNOSTIC_PARAMETER_VALUE_MAX {
                return past(
                    "parameter value",
                    value.len(),
                    DIAGNOSTIC_PARAMETER_VALUE_MAX,
                );
            }
        }
        Ok(Self {
            code: read.code,
            parameter: read.parameter,
            message: read.message,
        })
    }
}

impl crate::schema::Schema for Diagnostic {
    fn shape() -> crate::schema::Shape {
        use crate::schema::{Field, Shape};
        let field = |name, shape| Field {
            name,
            under: None,
            shape,
        };
        use crate::schema::Bound;
        let text = |max| Shape::bounded(Bound::Bytes(max), Shape::Scalar("text"));
        Shape::Object {
            holder: "diagnostic",
            fields: vec![
                field("code", text(DIAGNOSTIC_CODE_MAX)),
                field(
                    "parameter",
                    Shape::bounded(
                        Bound::Keys {
                            entries: DIAGNOSTIC_PARAMETER_COUNT_MAX,
                            key_bytes: DIAGNOSTIC_PARAMETER_NAME_MAX,
                        },
                        Shape::Map {
                            keys: None,
                            value: Box::new(text(DIAGNOSTIC_PARAMETER_VALUE_MAX)),
                        },
                    ),
                ),
                field("message", text(DIAGNOSTIC_MESSAGE_MAX)),
            ],
            parts: Vec::new(),
            choice: Vec::new(),
        }
    }
}

impl Diagnostic {
    /// A diagnostic with no parameters yet, its code and message cut to
    /// their maximums.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: owned_within(code.into(), DIAGNOSTIC_CODE_MAX),
            parameter: std::collections::BTreeMap::new(),
            message: owned_within(message.into(), DIAGNOSTIC_MESSAGE_MAX),
        }
    }

    /// Adds a named parameter, its name and value cut to their maximums.
    /// A name given twice keeps the last value. A new name past
    /// [`DIAGNOSTIC_PARAMETER_COUNT_MAX`] entries is not added.
    #[must_use]
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = owned_within(key.into(), DIAGNOSTIC_PARAMETER_NAME_MAX);
        if self.parameter.len() < DIAGNOSTIC_PARAMETER_COUNT_MAX
            || self.parameter.contains_key(&key)
        {
            let value = owned_within(value.into(), DIAGNOSTIC_PARAMETER_VALUE_MAX);
            self.parameter.insert(key, value);
        }
        self
    }

    /// The message as the wire carries it, here and as an error object's
    /// own `message`: never wider than [`DIAGNOSTIC_MESSAGE_MAX`].
    #[must_use]
    pub fn wire_message(&self) -> String {
        bounded_text(&self.message, DIAGNOSTIC_MESSAGE_MAX).into_owned()
    }
}

/// `text` cut to `max` bytes, reusing it when it fits.
fn owned_within(text: String, max: usize) -> String {
    match bounded_text(&text, max) {
        std::borrow::Cow::Borrowed(_) => text,
        std::borrow::Cow::Owned(cut) => cut,
    }
}

impl Serialize for Diagnostic {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        use serde::ser::SerializeStruct;
        /// The map, cut to its maximums.
        struct Parameters<'a>(&'a std::collections::BTreeMap<String, String>);
        impl Serialize for Parameters<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let kept = self.0.iter().take(DIAGNOSTIC_PARAMETER_COUNT_MAX);
                let mut map = serializer.serialize_map(Some(kept.len()))?;
                for (name, value) in kept {
                    map.serialize_entry(
                        &bounded_text(name, DIAGNOSTIC_PARAMETER_NAME_MAX),
                        &bounded_text(value, DIAGNOSTIC_PARAMETER_VALUE_MAX),
                    )?;
                }
                map.end()
            }
        }
        let mut out = serializer.serialize_struct("Diagnostic", 3)?;
        out.serialize_field("code", &bounded_text(&self.code, DIAGNOSTIC_CODE_MAX))?;
        out.serialize_field("parameter", &Parameters(&self.parameter))?;
        out.serialize_field(
            "message",
            &bounded_text(&self.message, DIAGNOSTIC_MESSAGE_MAX),
        )?;
        out.end()
    }
}

/// A failure as the wire carries it: the class, and the diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    /// The class: the error object's `code`.
    pub class: ErrorClass,
    /// The diagnostic: the error object's `data`, and its `message`.
    pub diagnostic: Diagnostic,
}

impl RpcError {
    /// A failure of `class` with `diagnostic`.
    #[must_use]
    pub const fn new(class: ErrorClass, diagnostic: Diagnostic) -> Self {
        Self { class, diagnostic }
    }

    /// The line a person reads: the class's name and the diagnostic's code.
    ///
    /// The English rendering stays on [`Diagnostic::message`]. It is for a
    /// log, never for this line, and never what a caller matches.
    #[must_use]
    pub fn report(&self) -> String {
        format!("{} {}", self.class.name(), self.diagnostic.code)
    }
}

/// Read a JSON-RPC `error` object.
///
/// The class comes from the numeric code ([`ErrorClass::of_code`]), and
/// `data` is a [`Diagnostic`] or a list of configuration
/// [`crate::options::Refusal`]s. An object with no class, or no readable
/// diagnostic, is not one this daemon sends: `None`.
#[must_use]
pub fn read_error_object(error: &serde_json::Value) -> Option<RpcError> {
    let class = ErrorClass::of_code(error.get("code")?.as_i64()?)?;
    let diagnostic = diagnostic_from_data(error.get("data")?)?;
    Some(RpcError { class, diagnostic })
}

/// Whether a JSON-RPC `error` object is method-not-found.
#[must_use]
pub fn is_method_not_found(error: &serde_json::Value) -> bool {
    error.get("code").and_then(serde_json::Value::as_i64) == Some(METHOD_NOT_FOUND)
}

/// One diagnostic, or the configuration-refusal list `option_set` carries
/// in `data`. Every code in the list is kept: a reader that takes only the
/// object's `message` loses the stable codes.
fn diagnostic_from_data(data: &serde_json::Value) -> Option<Diagnostic> {
    if let Ok(one) = serde_json::from_value::<Diagnostic>(data.clone()) {
        return Some(one);
    }
    let refusals = serde_json::from_value::<Vec<crate::options::Refusal>>(data.clone()).ok()?;
    if refusals.is_empty() {
        return None;
    }
    let code = refusals
        .iter()
        .map(|refusal| refusal.code.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let message = refusals
        .iter()
        .map(|refusal| refusal.message.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let mut diagnostic = Diagnostic::new(code, message);
    diagnostic.parameter.clone_from(&refusals[0].parameter);
    Some(diagnostic)
}

/// The refusal in a JSON body, when the body is a JSON-RPC error object.
#[must_use]
pub fn read_refusal(body: &[u8]) -> Option<RpcError> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    read_error_object(value.get("error")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_its_own_code_and_reads_back() {
        let mut codes = std::collections::BTreeSet::new();
        for class in ErrorClass::ALL {
            assert!(codes.insert(class.code()), "{class:?} shares a code");
            assert_eq!(ErrorClass::of_code(class.code()), Some(class));
        }
        for retired in [-1, -2, -5, -9, -19, -22, -24, -25, -26] {
            assert_eq!(
                ErrorClass::of_code(retired),
                None,
                "{retired} is not a class"
            );
        }
        assert_eq!(ErrorClass::of_code(METHOD_NOT_FOUND), None);
    }

    /// The operator line is the class name and the code. The English
    /// rendering is not part of it, so a caller cannot match on prose.
    #[test]
    fn the_operator_line_is_the_class_and_the_code() {
        let refusal = RpcError::new(
            ErrorClass::OutsideTheGrant,
            Diagnostic::new("rpc.grant", "english the operator must not see"),
        );
        assert_eq!(refusal.report(), "OutsideTheGrant rpc.grant");
        assert_eq!(refusal.class.name(), "OutsideTheGrant");
    }

    /// `option_set` carries `data` as a list of configuration refusals.
    /// Reading that list as one diagnostic loses every stable code.
    #[test]
    fn a_configuration_refusal_list_keeps_every_code() {
        let error = serde_json::json!({
            "code": ErrorClass::RefusedByMethod.code(),
            "message": "english the caller must not match",
            "data": [{
                "code": "config.value.range",
                "option": "data-dir",
                "source": "runtime",
                "parameter": {"name": "data-dir"},
                "message": "data-dir cannot change while running"
            }]
        });
        let read = read_error_object(&error).expect("a refusal list is a diagnostic");
        assert_eq!(read.class, ErrorClass::RefusedByMethod);
        assert_eq!(read.diagnostic.code, "config.value.range");
        assert_eq!(
            read.diagnostic.message,
            "data-dir cannot change while running"
        );
        assert_eq!(
            read.diagnostic.parameter,
            [("name".to_owned(), "data-dir".to_owned())].into()
        );
    }

    /// JSON-RPC 2.0 reserves -32602 and -32603 for these two meanings, and
    /// -32000 to -32099 for the server's own.
    #[test]
    fn the_codes_sit_where_json_rpc_reserves_them() {
        assert_eq!(ErrorClass::BadParams.code(), -32_602);
        assert_eq!(ErrorClass::Internal.code(), -32_603);
        for class in [
            ErrorClass::RefusedByMethod,
            ErrorClass::OutsideTheGrant,
            ErrorClass::OverResourceBound,
            ErrorClass::NotReady,
            ErrorClass::StoreFault,
        ] {
            assert!((-32_099..=-32_000).contains(&class.code()), "{class:?}");
        }
    }

    /// A diagnostic at every maximum, each byte a control character (the
    /// widest byte in JSON), serializes to exactly [`DIAGNOSTIC_JSON_MAX`]:
    /// the stated maximum is reached, so it is the bound and not a guess.
    ///
    /// Red edit: drop the count's commas from [`DIAGNOSTIC_JSON_MAX`].
    #[test]
    fn a_diagnostic_at_every_maximum_is_exactly_the_stated_json_maximum() {
        // Each name a distinct control character, then control characters
        // to the maximum: every byte the widest JSON byte. JSON writes
        // `\b`, `\t`, `\n`, `\f` and `\r` in two bytes, so not those.
        let six_wide: Vec<char> = (1u8..0x20)
            .filter(|b| ![8, 9, 10, 12, 13].contains(b))
            .map(char::from)
            .collect();
        let wide = |bytes: usize, tag: usize| {
            let mut text = String::from(six_wide[tag]);
            text.push_str(&"\u{1}".repeat(bytes - 1));
            text
        };
        let full = Diagnostic {
            code: "\u{1}".repeat(DIAGNOSTIC_CODE_MAX),
            parameter: (0..DIAGNOSTIC_PARAMETER_COUNT_MAX)
                .map(|n| {
                    (
                        wide(DIAGNOSTIC_PARAMETER_NAME_MAX, n),
                        "\u{1}".repeat(DIAGNOSTIC_PARAMETER_VALUE_MAX),
                    )
                })
                .collect(),
            message: "\u{1}".repeat(DIAGNOSTIC_MESSAGE_MAX),
        };
        let json = serde_json::to_string(&full).expect("serializes");
        assert_eq!(json.len(), DIAGNOSTIC_JSON_MAX);
        let back: Diagnostic = serde_json::from_str(&json).expect("reads back");
        assert_eq!(back, full, "a diagnostic inside its maximums is sent whole");
    }

    /// Past every maximum, written straight to the public fields so no
    /// constructor cut it, the wire still carries no more than the maximums:
    /// each text cut on a character boundary and ending in the mark, and
    /// the map's first entries by name.
    ///
    /// Red edit: serialize `message` uncut.
    #[test]
    fn past_every_maximum_the_wire_is_cut_to_them() {
        // Two-byte characters, so a byte cut could land inside one.
        let over = |bytes: usize| "\u{e9}".repeat(bytes);
        let past = Diagnostic {
            code: over(DIAGNOSTIC_CODE_MAX),
            parameter: (0..DIAGNOSTIC_PARAMETER_COUNT_MAX + 5)
                .map(|n| {
                    (
                        format!("{n:03}{}", over(DIAGNOSTIC_PARAMETER_NAME_MAX)),
                        over(DIAGNOSTIC_PARAMETER_VALUE_MAX),
                    )
                })
                .collect(),
            message: over(DIAGNOSTIC_MESSAGE_MAX),
        };
        let json = serde_json::to_string(&past).expect("serializes");
        assert!(json.len() <= DIAGNOSTIC_JSON_MAX, "{} bytes", json.len());
        let sent: Diagnostic = serde_json::from_str(&json).expect("reads back");
        let cut = |text: &str, max: usize| {
            assert!(text.len() <= max, "{} > {max}", text.len());
            assert!(text.ends_with(CUT_MARK), "{text}");
        };
        cut(&sent.code, DIAGNOSTIC_CODE_MAX);
        cut(&sent.message, DIAGNOSTIC_MESSAGE_MAX);
        assert_eq!(sent.parameter.len(), DIAGNOSTIC_PARAMETER_COUNT_MAX);
        for (n, (name, value)) in sent.parameter.iter().enumerate() {
            assert!(name.starts_with(&format!("{n:03}")), "{name}");
            cut(name, DIAGNOSTIC_PARAMETER_NAME_MAX);
            cut(value, DIAGNOSTIC_PARAMETER_VALUE_MAX);
        }
        assert_eq!(past.wire_message(), sent.message);
    }

    /// The constructors cut what they are given, so the message a caller
    /// copies into the error object's own `message` is inside the maximum
    /// too; a name past the count is not added, and an existing name still
    /// takes its new value.
    #[test]
    fn the_constructors_hold_the_maximums() {
        let mut built = Diagnostic::new("c".repeat(100), "m".repeat(5000));
        assert!(built.code.len() <= DIAGNOSTIC_CODE_MAX);
        assert!(built.message.len() <= DIAGNOSTIC_MESSAGE_MAX);
        assert!(built.message.ends_with(CUT_MARK));
        for n in 0..DIAGNOSTIC_PARAMETER_COUNT_MAX + 3 {
            built = built.param(format!("{n:02}"), "v".repeat(2000));
        }
        assert_eq!(built.parameter.len(), DIAGNOSTIC_PARAMETER_COUNT_MAX);
        assert!(built
            .parameter
            .values()
            .all(|v| v.len() <= DIAGNOSTIC_PARAMETER_VALUE_MAX));
        built = built.param("00", "again");
        assert_eq!(built.parameter["00"], "again");
        let short = Diagnostic::new("a.b", "short").param("k", "v");
        assert_eq!(short.message, "short");
        assert_eq!(short.parameter["k"], "v");
    }
}
