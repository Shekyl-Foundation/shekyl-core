// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Each fixed reply the wallet reads states its bound, and its largest
//! reply fits it (Rick, 2026-12-26).
//!
//! The largest reply is made from the reply's shape alone: every number at
//! its widest, every keyword the longest in its set, every text at its
//! stated maximum in control characters (six bytes each in JSON), every
//! list full. It must be a reply the type reads, and its JSON must be as
//! long as `reply_width::largest_json` says, so the width is reached and
//! not only bounded. The largest refusal is made the same way from the
//! diagnostic's shape, and is read as a refusal under every fixed bound.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;

use serde_json::{json, Map, Value};
use shekyl_rpc_client::reply_width::largest_json;
use shekyl_rpc_client::{wire, ReplyBound, Rpc, RpcError, RpcMethod, REPLY_ENVELOPE_MAX};
use shekyl_rpc_types::errors::{Diagnostic, ErrorClass, DIAGNOSTIC_MESSAGE_MAX};
use shekyl_rpc_types::kinds::NoParams;
use shekyl_rpc_types::schema::{unbounded_leaves, Bound, Field, Schema, Shape, WALLET_READS};

fn block_on<F: Future>(future: F) -> F::Output {
    // Nothing here yields, so nothing is woken.
    let mut cx = Context::from_waker(Waker::noop());
    let mut future = Box::pin(future);
    loop {
        if let Poll::Ready(out) = Pin::new(&mut future).poll(&mut cx) {
            return out;
        }
    }
}

/// A daemon that answers every call with one canned body.
#[derive(Clone)]
struct Canned(Vec<u8>);

impl Rpc for Canned {
    fn post(&self, _body: Vec<u8>) -> impl Send + Future<Output = Result<Vec<u8>, RpcError>> {
        let reply = self.0.clone();
        async move { Ok(reply) }
    }
}

/// No list in a fixed reply is as long as its request.
fn none(_: &str) -> Option<usize> {
    None
}

/// A text of `bytes` UTF-8 bytes at its widest in JSON: control
/// characters, six bytes each.
fn widest_text(bytes: usize) -> String {
    "\u{1}".repeat(bytes)
}

/// The `index`-th of a map's runtime keys, `bytes` long: distinct for
/// every index, each byte a control character.
fn widest_key(index: usize, bytes: usize) -> String {
    let mut key = String::with_capacity(bytes);
    let mut rest = index;
    for _ in 0..bytes {
        // Thirty-one control characters, U+0001 to U+001F.
        let digit = u32::try_from(rest % 31).expect("below 31") + 1;
        key.push(char::from_u32(digit).expect("a control character"));
        rest /= 31;
    }
    assert_eq!(rest, 0, "{bytes} bytes name too few keys for {index}");
    key
}

/// The width the generator and `largest_json` agree on for `shape`.
fn width(shape: &Shape, on: &[&str]) -> usize {
    largest_json(shape, on, &none).expect("every leaf states its maximum")
}

/// The value of `shape` whose JSON is longest.
fn largest(shape: &Shape, on: &[&str]) -> Value {
    match shape {
        Shape::Scalar(kind) => scalar(kind),
        Shape::OneOf(words) => {
            Value::from(*words.iter().max_by_key(|word| word.len()).expect("a word"))
        }
        Shape::Null => Value::Null,
        Shape::Empty => json!({}),
        Shape::Nullable(inner) => {
            if width(inner, on) >= "null".len() {
                largest(inner, on)
            } else {
                Value::Null
            }
        }
        Shape::Either(left, right) => {
            if width(left, on) >= width(right, on) {
                largest(left, on)
            } else {
                largest(right, on)
            }
        }
        Shape::Hidden { inner, .. } | Shape::Optional(inner) | Shape::Asked { inner, .. } => {
            largest(inner, on)
        }
        Shape::Object {
            fields,
            parts,
            choice,
            ..
        } => {
            let mut object = Map::new();
            let mut present: Vec<&Field> = fields.iter().collect();
            present.extend(parts.iter().flat_map(|part| part.fields.iter()));
            if let Some(group) = choice
                .iter()
                .max_by_key(|group| fields_width(&group.iter().collect::<Vec<_>>(), on))
            {
                present.extend(group.iter());
            }
            fill(&mut object, &present, on);
            Value::Object(object)
        }
        Shape::Tagged { tag, variants, .. } => {
            let (word, fields) = variants
                .iter()
                .max_by_key(|(word, fields)| {
                    word.len() + fields_width(&fields.iter().collect::<Vec<_>>(), on)
                })
                .expect("a variant");
            let mut object = Map::new();
            object.insert((*tag).to_owned(), Value::from(*word));
            fill(&mut object, &fields.iter().collect::<Vec<_>>(), on);
            Value::Object(object)
        }
        Shape::States(states) => {
            let (name, payload) = states
                .iter()
                .max_by_key(|(name, payload)| {
                    name.len()
                        + payload
                            .as_ref()
                            .map_or("null".len(), |shape| width(shape, on))
                })
                .expect("a state");
            let value = payload
                .as_ref()
                .map_or(Value::Null, |shape| largest(shape, on));
            let mut state = Map::new();
            state.insert((*name).to_owned(), value);
            Value::Object(state)
        }
        Shape::Map {
            keys: Some(keys),
            value,
        } => Value::Object(
            keys.iter()
                .map(|key| ((*key).to_owned(), largest(value, on)))
                .collect(),
        ),
        Shape::List(_) | Shape::Map { keys: None, .. } => {
            panic!("a list or a map of runtime keys with no stated maximum")
        }
        Shape::Bounded { bound, inner } => bounded(*bound, inner, on),
    }
}

/// The largest value of `inner` under `bound`.
fn bounded(bound: Bound, inner: &Shape, on: &[&str]) -> Value {
    match (bound, inner) {
        // `null` when what it holds is shorter, as the width counts it.
        (_, Shape::Nullable(held)) => {
            let value = bounded(bound, held, on);
            if value.to_string().len() < "null".len() {
                Value::Null
            } else {
                value
            }
        }
        (_, Shape::Hidden { inner: held, .. } | Shape::Asked { inner: held, .. }) => {
            bounded(bound, held, on)
        }
        (Bound::Bytes(bytes), Shape::Scalar("bytes")) => {
            serde_json::to_value(shekyl_rpc_types::kinds::Bytes(vec![0xFF; bytes]))
                .expect("bytes serialize")
        }
        (Bound::Bytes(bytes), Shape::Scalar(_)) => Value::from(widest_text(bytes)),
        // The end with more characters, the sign counted.
        (Bound::Range { least, most }, Shape::Scalar(_)) => {
            let widest = if least.to_string().len() > most.to_string().len() {
                least
            } else {
                most
            };
            serde_json::from_str(&widest.to_string()).expect("an integer in JSON")
        }
        (Bound::Entries(count), Shape::List(entry)) => {
            Value::Array(vec![largest(entry, on); count])
        }
        (Bound::Keys { entries, key_bytes }, Shape::Map { keys: None, value }) => Value::Object(
            (0..entries)
                .map(|index| (widest_key(index, key_bytes), largest(value, on)))
                .collect(),
        ),
        (_, other @ Shape::Map { keys: Some(_), .. }) => largest(other, on),
        (bound, other) => panic!("no largest value of {other:?} under {bound:?}"),
    }
}

/// Each number at its widest, a hash and a hex number at their full
/// length.
fn scalar(kind: &str) -> Value {
    match kind {
        "integer" | "height" | "count" | "time" | "duration" | "size" | "rate" | "micro"
        | "milli" => Value::from(u64::MAX),
        "signed" => Value::from(i64::MIN),
        "switch" => Value::from(false),
        "hash" => Value::from("f".repeat(64)),
        "hex128" => Value::from(format!("0x{}", "f".repeat(32))),
        "amount" => Value::from(u64::MAX.to_string()),
        other => panic!("a {other} with no stated maximum"),
    }
}

/// `fields` into `object`, leaving out a field no switch in `on` asked.
fn fill(object: &mut Map<String, Value>, fields: &[&Field], on: &[&str]) {
    for field in fields {
        if asked_by(&field.shape).is_some_and(|switch| !on.contains(&switch)) {
            continue;
        }
        object.insert(field.name.to_owned(), largest(&field.shape, on));
    }
}

/// The width of `fields` as an object.
fn fields_width(fields: &[&Field], on: &[&str]) -> usize {
    width(
        &Shape::Object {
            holder: "",
            fields: fields.iter().map(|field| (*field).clone()).collect(),
            parts: Vec::new(),
            choice: Vec::new(),
        },
        on,
    )
}

/// The switch that selects a field, when one does.
fn asked_by(shape: &Shape) -> Option<&'static str> {
    match shape {
        Shape::Asked { switch, .. } => Some(switch),
        Shape::Bounded { inner, .. } | Shape::Hidden { inner, .. } => asked_by(inner),
        _ => None,
    }
}

/// The switches the wallet turns on for `M`.
fn switches<M: RpcMethod>() -> &'static [&'static str] {
    WALLET_READS
        .iter()
        .find(|read| read.method == M::NAME)
        .unwrap_or_else(|| panic!("{} is a read the wallet makes", M::NAME))
        .switches
}

/// The daemon's largest refusal: the error object at its widest, its code
/// the widest class's.
fn largest_refusal() -> Value {
    let code = ErrorClass::ALL
        .into_iter()
        .map(ErrorClass::code)
        .max_by_key(|code| code.to_string().len())
        .expect("a class");
    json!({
        "code": code,
        "message": widest_text(DIAGNOSTIC_MESSAGE_MAX),
        "data": largest(&Diagnostic::shape(), &[]),
    })
}

/// `M`'s largest reply is a reply, reaches the width its shape states, and
/// is read under its bound through the wallet's client; one byte more is
/// refused as past it; and the largest refusal is read as a refusal under
/// it.
fn fits<M: RpcMethod>(request: M::Request)
where
    M::Request: Send + Clone,
    M::Reply: core::fmt::Debug,
{
    let on = switches::<M>();
    let shape = <M::Reply as Schema>::shape();
    assert_eq!(
        unbounded_leaves(&shape, on),
        Vec::<String>::new(),
        "{}",
        M::NAME
    );
    let result = largest(&shape, on);
    let written = serde_json::to_vec(&result).expect("a value serializes");
    assert_eq!(
        written.len(),
        width(&shape, on),
        "{}: the width is reached",
        M::NAME
    );
    let reply: M::Reply = serde_json::from_value(result.clone())
        .unwrap_or_else(|e| panic!("{}: the largest reply is not one: {e}", M::NAME));
    let rewritten = serde_json::to_vec(&reply).expect("a reply serializes");
    assert!(rewritten.len() <= written.len(), "{}", M::NAME);

    let bound = ReplyBound::of::<M>().unwrap_or_else(|| panic!("{} states a bound", M::NAME));
    let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 0, "result": result}))
        .expect("an envelope serializes");
    assert!(body.len() <= bound.get(), "{}", M::NAME);
    block_on(Canned(body).call_fixed::<M>(request.clone()))
        .unwrap_or_else(|e| panic!("{}: the largest reply is read: {e:?}", M::NAME));

    let past = vec![b' '; bound.get() + 1];
    let refused = block_on(Canned(past).call_fixed::<M>(request.clone()));
    assert!(
        matches!(refused, Err(RpcError::ReplyPastBound(_))),
        "{}: {refused:?}",
        M::NAME
    );

    let refusal = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": u64::MAX, "error": largest_refusal(),
    }))
    .expect("an envelope serializes");
    assert!(refusal.len() <= bound.get(), "{}", M::NAME);
    let answered = block_on(Canned(refusal).call_or_refusal_fixed::<M>(request));
    assert!(
        matches!(answered, Ok(Err(_))),
        "{}: the largest refusal is read as one: {answered:?}",
        M::NAME
    );
}

/// The largest refusal and the envelope stay inside what the bound gives
/// them. Red edit: count the id at 19 characters in `REPLY_ENVELOPE_MAX`,
/// and the widest id's envelope is past it.
#[test]
fn the_largest_refusal_fits_the_room_its_bound_gives_it() {
    let refusal = serde_json::to_vec(&largest_refusal()).expect("a refusal serializes");
    assert!(refusal.len() <= shekyl_rpc_types::errors::ERROR_OBJECT_JSON_MAX);
    let envelope = br#"{"jsonrpc":"2.0","id":18446744073709551615,"result":}"#.len();
    assert!(envelope <= REPLY_ENVELOPE_MAX);
}

/// **Each fixed reply the wallet reads fits its bound at its largest, and
/// so does the largest refusal.** Red edits: count a hash at 64 bytes in
/// `reply_width::scalar`, and the width is not reached; in
/// `ReplyBound::answer`, leave out the error object, and the largest
/// refusal is past every fixed read's bound.
#[test]
fn every_fixed_read_s_largest_reply_fits_its_bound() {
    use wire::block::{BlockSelect, HeaderSelect};
    use wire::shared::Selector;
    fits::<wire::Version>(NoParams);
    fits::<wire::ChainHeight>(NoParams);
    fits::<wire::Fee>(NoParams);
    fits::<wire::BlockHeaderShow>(HeaderSelect(BlockSelect {
        select: Selector::Height(shekyl_rpc_types::kinds::Height(7)),
        pow: true,
        prune: None,
        section: None,
    }));
    fits::<wire::TxSubmit>(wire::tx::TxBody {
        body: shekyl_rpc_types::kinds::Bytes(vec![0; 4]),
    });
    fits::<wire::DaemonStatus>(NoParams);
    fits::<wire::ShardFetch>(wire::archival::ShardId {
        id: shekyl_rpc_types::kinds::Integer(7),
    });
}

/// The reads whose reply grows with their request, each bounded by its
/// caller from that request (`shekyl-engine-core`'s `reply_bounds`).
const BUILT_FROM_THE_REQUEST: [&str; 5] = [
    "block_show",
    "tx_list",
    "chain_spent",
    "shard_show",
    "shard_coverage",
];

/// The fixed reads above, by name.
fn fixed() -> [&'static str; 7] {
    [
        <wire::Version as RpcMethod>::NAME,
        <wire::ChainHeight as RpcMethod>::NAME,
        <wire::Fee as RpcMethod>::NAME,
        <wire::BlockHeaderShow as RpcMethod>::NAME,
        <wire::TxSubmit as RpcMethod>::NAME,
        <wire::DaemonStatus as RpcMethod>::NAME,
        <wire::ShardFetch as RpcMethod>::NAME,
    ]
}

/// **Every read the wallet makes is fixed or built from its request, and
/// none is both.** A read the RPC types add to `WALLET_READS` fails here
/// until it is one or the other. Red edit: drop `shard_fetch` from
/// `fixed`.
#[test]
fn every_wallet_read_is_fixed_or_built_from_its_request() {
    let listed: BTreeSet<&str> = WALLET_READS.iter().map(|read| read.method).collect();
    let fixed: BTreeSet<&str> = fixed().into_iter().collect();
    let built: BTreeSet<&str> = BUILT_FROM_THE_REQUEST.into_iter().collect();
    assert!(fixed.is_disjoint(&built));
    assert_eq!(listed, fixed.union(&built).copied().collect());
}
