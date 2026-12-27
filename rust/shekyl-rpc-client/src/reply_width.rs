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
//! Two maxima are not on the shape, and [`Width`] carries them. A list
//! with one entry per request item ([`Bound::Each`](shekyl_rpc_types::schema::Bound::Each)),
//! or a list whose length the reader counts
//! ([`Bound::Reader`](shekyl_rpc_types::schema::Bound::Reader)), takes its
//! count from [`Width::each`]. A `bytes` field whose honest length is
//! below the shape's maximum takes that length from [`Width::bytes`].
//! Sibling lists that share one reader count are one budget: every entry
//! is counted in the wider list, and the others are empty.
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

/// What a reply's width is read under: the switches the request turned on,
/// the counts the shape does not state, and any `bytes` field shorter than
/// its shape maximum.
pub struct Width<'a> {
    /// Request switches that are on. A field another switch selects is
    /// absent.
    pub on: &'a [&'a str],
    /// The count of a [`Bound::Each`] parameter or a [`Bound::Reader`]
    /// count, by the name the shape states. `None` when this reply has no
    /// such list, or this name is not one of them.
    pub each: &'a dyn Fn(&str) -> Option<usize>,
    /// The decoded length of a `bytes` field `(holder, name)`, in place of
    /// the shape's maximum. `None` keeps the shape's maximum.
    pub bytes: &'a dyn Fn(&str, &str) -> Option<usize>,
}

impl<'a> Width<'a> {
    /// A reply whose every list and `bytes` field states its own maximum.
    #[must_use]
    pub fn stated(on: &'a [&'a str]) -> Self {
        Self {
            on,
            each: &|_| None,
            bytes: &|_, _| None,
        }
    }
}

/// The most bytes a value of `shape` takes as JSON under `width`. `None`
/// when a leaf states no maximum and `width` does not supply it.
#[must_use]
pub fn largest_json(shape: &Shape, width: &Width<'_>) -> Option<usize> {
    value_width(shape, width, "", "")
}

/// The most base64 characters, quotes not counted, that `parts` strings
/// can take when their decoded lengths sum to at most `bytes`. Each string
/// pads by at most two decoded bytes, so the sum of the paddings is at
/// most two per string. `None` when the product does not fit `usize`.
#[must_use]
pub fn base64_digits(bytes: usize, parts: usize) -> Option<usize> {
    if parts == 0 || bytes == 0 {
        return Some(0);
    }
    let groups = bytes.checked_add(parts.checked_mul(2)?)? / 3;
    groups.checked_mul(4)
}

/// `shape`'s width. `holder` and `field` name the object field whose value
/// this is, so a `bytes` override can find it; empty at the root.
fn value_width(shape: &Shape, width: &Width<'_>, holder: &str, field: &str) -> Option<usize> {
    match shape {
        Shape::Scalar(kind) => scalar(kind),
        Shape::OneOf(words) => words.iter().map(|word| word.len() + 2).max(),
        Shape::Null => Some("null".len()),
        Shape::Empty => Some("{}".len()),
        Shape::Nullable(inner) => Some(value_width(inner, width, holder, field)?.max("null".len())),
        Shape::Either(left, right) => Some(
            value_width(left, width, holder, field)?.max(value_width(right, width, holder, field)?),
        ),
        // A field shown only to some callers is counted as shown; a field
        // the request did not ask for is left out of its object by
        // `object`; and a request's optional parameter is never in a reply.
        Shape::Hidden { inner, .. } | Shape::Optional(inner) | Shape::Asked { inner, .. } => {
            value_width(inner, width, holder, field)
        }
        Shape::Object {
            holder,
            fields,
            parts,
            choice,
            ..
        } => {
            let mut present: Vec<&Field> = fields.iter().collect();
            present.extend(parts.iter().flat_map(|part| part.fields.iter()));
            let mut widest_choice = None;
            for group in choice {
                let group_width = object(holder, &group.iter().collect::<Vec<_>>(), width)?;
                widest_choice = Some(widest_choice.unwrap_or(0).max(group_width));
            }
            let own = object(holder, &present, width)?;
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
                let own = object("", &fields.iter().collect::<Vec<_>>(), width)?;
                let tag_field = tag.len() + 3 + word.len() + 2;
                Some(if own == 2 {
                    tag_field + 2
                } else {
                    own + tag_field + 1
                })
            })
            .try_fold(0, |widest, group| Some(widest.max(group?))),
        Shape::States(states) => states
            .iter()
            .map(|(name, payload)| {
                let value = match payload {
                    Some(shape) => value_width(shape, width, holder, field)?,
                    None => "null".len(),
                };
                Some(2 + name.len() + 3 + value)
            })
            .try_fold(0, |widest, group| Some(widest.max(group?))),
        // A map with a fixed set of keys may carry every one of them.
        Shape::Map {
            keys: Some(keys),
            value,
        } => {
            let value = value_width(value, width, holder, field)?;
            Some(listing(keys.iter().map(|key| key.len() + 3 + value)))
        }
        // A list, or a map of runtime keys, holds as many as its bound says,
        // and with no bound has no width.
        Shape::List(_) | Shape::Map { keys: None, .. } => None,
        Shape::Bounded { bound, inner } => bounded(*bound, inner, width, holder, field),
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
    width: &Width<'_>,
    holder: &str,
    field: &str,
) -> Option<usize> {
    // A number whose type is narrower than its kind: the wider of its two
    // ends, the sign counted.
    if let (Bound::Range { least, most }, Shape::Scalar(_)) = (bound, inner) {
        return Some(decimal_width(least)?.max(decimal_width(most)?));
    }
    match inner {
        // A bound on a field that may be `null`, or shown only to some, or
        // asked, is a bound on what it holds.
        Shape::Nullable(held) => {
            Some(bounded(bound, held, width, holder, field)?.max("null".len()))
        }
        Shape::Hidden { inner: held, .. }
        | Shape::Asked { inner: held, .. }
        | Shape::Optional(held) => bounded(bound, held, width, holder, field),
        Shape::Scalar("bytes") => match bound {
            // Base64, padded, in quotes: four characters for each three
            // bytes, or the caller's shorter length.
            Bound::Bytes(stated) => {
                let bytes = (width.bytes)(holder, field).unwrap_or(stated);
                Some(4 * bytes.div_ceil(3) + 2)
            }
            _ => None,
        },
        Shape::Scalar(kind) if TEXT_KINDS.contains(kind) => match bound {
            Bound::Bytes(bytes) => Some(json_text_max(bytes)),
            _ => None,
        },
        Shape::List(entry) => {
            let count = match bound {
                Bound::Entries(count) => count,
                // One entry per request item, or the reader's own count
                // when this list is read on its own. An object that shares
                // the count across sibling lists accounts for that itself.
                Bound::Each(parameter)
                | Bound::Reader {
                    count: parameter, ..
                } => (width.each)(parameter)?,
                Bound::Bytes(_) | Bound::Keys { .. } | Bound::Range { .. } => return None,
            };
            let entry = value_width(entry, width, holder, field)?;
            Some(listing(core::iter::repeat_n(entry, count)))
        }
        Shape::Map { keys: None, value } => match bound {
            Bound::Keys { entries, key_bytes } => {
                let value = value_width(value, width, holder, field)?;
                Some(listing(core::iter::repeat_n(
                    json_text_max(key_bytes) + 1 + value,
                    entries,
                )))
            }
            _ => None,
        },
        // A fixed-key map, or anything else, is its own width.
        other => value_width(other, width, holder, field),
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

/// One list whose length is the reader's count, shared with `with`.
struct SharedList<'a> {
    name: &'a str,
    count: &'static str,
    with: &'static [&'static str],
    entry: usize,
}

/// An object's width: its braces, and each present field's name and value.
/// A field a switch selects is present only when the switch is on. Lists
/// that share one reader count are one budget.
fn object(holder: &str, fields: &[&Field], width: &Width<'_>) -> Option<usize> {
    let mut widths = Vec::with_capacity(fields.len());
    let mut shared: Vec<SharedList<'_>> = Vec::new();
    for field in fields {
        if let Some(switch) = asked_by(&field.shape) {
            if !width.on.contains(&switch) {
                continue;
            }
        }
        if reader_list(&field.shape).is_some() {
            shared.push(shared_list(field, width, holder)?);
            continue;
        }
        widths.push(field.name.len() + 3 + value_width(&field.shape, width, holder, field.name)?);
    }
    widths.extend(shared_widths(&shared, width)?);
    Some(listing(widths.into_iter()))
}

/// `field` when it is a reader-counted list, with its entry's width.
fn shared_list<'a>(field: &'a Field, width: &Width<'_>, holder: &str) -> Option<SharedList<'a>> {
    let (count, with, entry) = reader_list(&field.shape)?;
    Some(SharedList {
        name: field.name,
        count,
        with,
        entry: value_width(entry, width, holder, field.name)?,
    })
}

/// A reader-counted list: the count's name, the siblings it is shared
/// with, and one entry's shape.
fn reader_list(shape: &Shape) -> Option<(&'static str, &'static [&'static str], &Shape)> {
    match shape {
        Shape::Bounded {
            bound: Bound::Reader { count, with },
            inner,
        } => Some((*count, with, list_entry(inner)?)),
        Shape::Asked { inner, .. } | Shape::Hidden { inner, .. } | Shape::Optional(inner) => {
            reader_list(inner)
        }
        _ => None,
    }
}

/// The entry of a list shape, through a wrapper that does not change it.
fn list_entry(shape: &Shape) -> Option<&Shape> {
    match shape {
        Shape::List(entry) => Some(entry),
        Shape::Asked { inner, .. } | Shape::Hidden { inner, .. } | Shape::Optional(inner) => {
            list_entry(inner)
        }
        _ => None,
    }
}

/// The field widths of reader-counted lists. Lists that name one count are
/// one budget: all of the entries sit in the widest list, and the others
/// are empty. `None` when a count is not given, or a list names a sibling
/// this object does not hold.
fn shared_widths(lists: &[SharedList<'_>], width: &Width<'_>) -> Option<Vec<usize>> {
    let mut widths = Vec::new();
    let mut counted: Vec<&str> = Vec::new();
    for list in lists {
        if counted.contains(&list.count) {
            continue;
        }
        counted.push(list.count);
        let group: Vec<&SharedList<'_>> = lists
            .iter()
            .filter(|other| other.count == list.count)
            .collect();
        let names: Vec<&str> = group.iter().map(|other| other.name).collect();
        for other in &group {
            for sibling in other.with {
                if !names.contains(sibling) {
                    return None;
                }
            }
        }
        let count = (width.each)(list.count)?;
        let widest = group.iter().map(|other| other.entry).max()?;
        let mut assigned = false;
        for other in &group {
            let entries = if !assigned && other.entry == widest {
                assigned = true;
                count
            } else {
                0
            };
            let list_width = listing(core::iter::repeat_n(other.entry, entries));
            widths.push(other.name.len() + 3 + list_width);
        }
    }
    Some(widths)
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
