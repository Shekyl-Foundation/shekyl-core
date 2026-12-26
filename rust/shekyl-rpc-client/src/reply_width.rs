// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The most bytes a reply of a given shape takes as JSON, read from the
//! shape (`shekyl_rpc_types::schema`).
//!
//! Every leaf's width comes from the shape: a number's from its kind, a
//! keyword's from the longest word in its set, a text's and a list's from
//! the maximum the shape states on it ([`Shape::Bounded`]). A leaf with no
//! stated maximum has no width, and neither has any reply holding it: a
//! reader cannot bound that reply, and [`largest_json`] answers `None`.
//!
//! The width is of the JSON `serde_json` writes, with no whitespace, as the
//! daemon writes it. A text is counted at its worst bytes, control
//! characters, which JSON writes as six bytes each
//! ([`json_text_max`]).

use std_shims::vec::Vec;

use shekyl_rpc_types::errors::json_text_max;
use shekyl_rpc_types::schema::{Bound, Field, Shape};

/// The widest a number of each kind is in JSON: `u64::MAX` and
/// `i64::MIN` are 20 bytes each.
const NUMBER: usize = 20;

/// The text kinds: a string a shape bounds by its UTF-8 bytes.
const TEXT_KINDS: [&str; 5] = ["text", "address", "endpoint", "path", "name"];

/// The most bytes a value of `shape` takes as JSON, with the request
/// switches in `on` turned on, and `each(parameter)` entries in a list
/// holding one for each item of that request parameter. `None` when a leaf
/// states no maximum, or `each` gives no count for a parameter it is asked.
#[must_use]
pub fn largest_json(
    shape: &Shape,
    on: &[&str],
    each: &dyn Fn(&str) -> Option<usize>,
) -> Option<usize> {
    match shape {
        Shape::Scalar(kind) => scalar(kind),
        Shape::OneOf(words) => words.iter().map(|word| word.len() + 2).max(),
        Shape::Null => Some("null".len()),
        Shape::Empty => Some("{}".len()),
        Shape::Nullable(inner) => Some(largest_json(inner, on, each)?.max("null".len())),
        Shape::Either(left, right) => {
            Some(largest_json(left, on, each)?.max(largest_json(right, on, each)?))
        }
        // A field shown only to some callers is counted as shown; a field
        // the request did not ask for is left out of its object by
        // `object`; and a request's optional parameter is never in a reply.
        Shape::Hidden { inner, .. } | Shape::Optional(inner) | Shape::Asked { inner, .. } => {
            largest_json(inner, on, each)
        }
        Shape::Object {
            fields,
            parts,
            choice,
            ..
        } => {
            let mut present: Vec<&Field> = fields.iter().collect();
            present.extend(parts.iter().flat_map(|part| part.fields.iter()));
            let mut widest_choice = None;
            for group in choice {
                let width = object(&group.iter().collect::<Vec<_>>(), on, each)?;
                widest_choice = Some(widest_choice.unwrap_or(0).max(width));
            }
            let own = object(&present, on, each)?;
            match widest_choice {
                // The choice's fields sit in the same braces as the rest.
                Some(group) if group > 2 && own > 2 => Some(own + group - 2 + 1),
                Some(group) if own == 2 => Some(group),
                _ => Some(own),
            }
        }
        Shape::Tagged { tag, variants, .. } => variants
            .iter()
            .map(|(word, fields)| {
                let own = object(&fields.iter().collect::<Vec<_>>(), on, each)?;
                let tag_field = tag.len() + 3 + word.len() + 2;
                Some(if own == 2 {
                    tag_field + 2
                } else {
                    own + tag_field + 1
                })
            })
            .try_fold(0, |widest, width| Some(widest.max(width?))),
        Shape::States(states) => states
            .iter()
            .map(|(name, payload)| {
                let value = match payload {
                    Some(shape) => largest_json(shape, on, each)?,
                    None => "null".len(),
                };
                Some(2 + name.len() + 3 + value)
            })
            .try_fold(0, |widest, width| Some(widest.max(width?))),
        // A map with a fixed set of keys may carry every one of them.
        Shape::Map {
            keys: Some(keys),
            value,
        } => {
            let value = largest_json(value, on, each)?;
            Some(listing(keys.iter().map(|key| key.len() + 3 + value)))
        }
        // A list, or a map of runtime keys, holds as many as its bound says,
        // and with no bound has no width.
        Shape::List(_) | Shape::Map { keys: None, .. } => None,
        Shape::Bounded { bound, inner } => bounded(*bound, inner, on, each),
    }
}

/// The JSON width of one scalar kind with no stated maximum of its own.
fn scalar(kind: &str) -> Option<usize> {
    match kind {
        "integer" | "height" | "count" | "time" | "duration" | "size" | "rate" | "micro"
        | "milli" | "signed" => Some(NUMBER),
        "switch" => Some("false".len()),
        // 64 hex digits in quotes.
        "hash" => Some(64 + 2),
        // `0x` and at most 32 hex digits, in quotes.
        "hex128" => Some(2 + 32 + 2),
        // An amount is a `u64` of atomic units written as a decimal string.
        "amount" => Some(NUMBER + 2),
        _ => None,
    }
}

/// The width of `inner` under `bound`.
fn bounded(
    bound: Bound,
    inner: &Shape,
    on: &[&str],
    each: &dyn Fn(&str) -> Option<usize>,
) -> Option<usize> {
    // A number whose type is narrower than its kind: the wider of its two
    // ends, the sign counted.
    if let (Bound::Range { least, most }, Shape::Scalar(_)) = (bound, inner) {
        return Some(decimal_width(least)?.max(decimal_width(most)?));
    }
    match inner {
        // A bound on a field that may be `null`, or shown only to some, or
        // asked, is a bound on what it holds.
        Shape::Nullable(held) => Some(bounded(bound, held, on, each)?.max("null".len())),
        Shape::Hidden { inner: held, .. }
        | Shape::Asked { inner: held, .. }
        | Shape::Optional(held) => bounded(bound, held, on, each),
        Shape::Scalar("bytes") => match bound {
            // Base64, padded: four characters for each three bytes.
            Bound::Bytes(bytes) => Some(4 * bytes.div_ceil(3) + 2),
            _ => None,
        },
        Shape::Scalar(kind) if TEXT_KINDS.contains(kind) => match bound {
            Bound::Bytes(bytes) => Some(json_text_max(bytes)),
            _ => None,
        },
        Shape::List(entry) => {
            let count = match bound {
                Bound::Entries(count) => count,
                Bound::Each(parameter) => each(parameter)?,
                // A count the reader holds and shares with sibling lists
                // (`shard_coverage`'s) is no width of the shape's: that
                // read's bound is built by its caller.
                Bound::Bytes(_)
                | Bound::Keys { .. }
                | Bound::Reader { .. }
                | Bound::Range { .. } => return None,
            };
            let entry = largest_json(entry, on, each)?;
            Some(listing(core::iter::repeat_n(entry, count)))
        }
        Shape::Map { keys: None, value } => match bound {
            Bound::Keys { entries, key_bytes } => {
                let value = largest_json(value, on, each)?;
                Some(listing(core::iter::repeat_n(
                    json_text_max(key_bytes) + 1 + value,
                    entries,
                )))
            }
            _ => None,
        },
        // A fixed-key map, or anything else, is its own width.
        other => largest_json(other, on, each),
    }
}

/// How many characters `value` takes in decimal, its sign included.
fn decimal_width(value: i128) -> Option<usize> {
    let digits = value
        .unsigned_abs()
        .checked_ilog10()
        .map_or(Some(1), |log| usize::try_from(log).ok()?.checked_add(1))?;
    digits.checked_add(usize::from(value < 0))
}

/// An object's width: its braces, and each present field's name and value.
/// A field a switch selects is present only when the switch is on.
fn object(fields: &[&Field], on: &[&str], each: &dyn Fn(&str) -> Option<usize>) -> Option<usize> {
    let mut widths = Vec::with_capacity(fields.len());
    for field in fields {
        if let Some(switch) = asked_by(&field.shape) {
            if !on.contains(&switch) {
                continue;
            }
        }
        widths.push(field.name.len() + 3 + largest_json(&field.shape, on, each)?);
    }
    Some(listing(widths.into_iter()))
}

/// The switch that selects a field, when one does.
fn asked_by(shape: &Shape) -> Option<&'static str> {
    match shape {
        Shape::Asked { switch, .. } => Some(switch),
        Shape::Bounded { inner, .. } | Shape::Hidden { inner, .. } => asked_by(inner),
        _ => None,
    }
}

/// Items in brackets or braces, separated by commas.
fn listing(items: impl Iterator<Item = usize>) -> usize {
    let mut width = 2;
    let mut count = 0;
    for item in items {
        width += item;
        count += 1;
    }
    width + count.max(1) - 1
}
