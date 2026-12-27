// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How many bytes a daemon's reply to one call may hold, checked as the
//! reply is read (rule 44).
//!
//! A daemon's reply is untrusted bytes, and reading one to its end lets the
//! daemon size the caller's allocation. A caller that knows the largest
//! honest reply to its call asks the call under that bound
//! ([`crate::Rpc::call_bounded`]); a transport that reads the reply stops
//! once it passes the bound ([`crate::Rpc::post_bounded`]), and the call
//! fails as [`RpcError::ReplyPastBound`] ([`ReplyBound::exceeded`]), whose
//! remedy is a malformed reply's.

use shekyl_rpc_types::errors::ERROR_OBJECT_JSON_MAX;
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::schema::{Schema, WALLET_READS};

use crate::reply_width::Width;
use crate::RpcError;

/// The most bytes a reply's envelope adds around its result or its error:
/// `{"jsonrpc":"2.0","id":…,"result":…}`, the id this client wrote (a
/// number, or a string of a few characters) at most a `u64`'s 20 bytes.
/// `"error"` is as long as `"result"`.
pub const REPLY_ENVELOPE_MAX: usize = r#"{"jsonrpc":"2.0","id":,"result":}"#.len() + 20;

/// The most bytes a call's reply body may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyBound(usize);

impl ReplyBound {
    /// A bound of `bytes` bytes of reply body.
    #[must_use]
    pub const fn bytes(bytes: usize) -> Self {
        Self(bytes)
    }

    /// A reply whose result takes at most `result` bytes: its envelope,
    /// and the larger of the result and the largest error object the
    /// daemon writes (`ERROR_OBJECT_JSON_MAX`), as one reply carries one or
    /// the other. `None` when that does not fit `usize`.
    #[must_use]
    pub const fn answer(result: usize) -> Option<Self> {
        let body = if result > ERROR_OBJECT_JSON_MAX {
            result
        } else {
            ERROR_OBJECT_JSON_MAX
        };
        match body.checked_add(REPLY_ENVELOPE_MAX) {
            Some(bytes) => Some(Self(bytes)),
            None => None,
        }
    }

    /// The bound of `M`'s reply as the wallet reads it: its result at its
    /// largest, from the reply's shape with the switches the wallet turns on
    /// for `M` (`WALLET_READS`), answered as [`Self::answer`].
    ///
    /// `None` when the wallet does not read `M`, or when its reply holds a
    /// leaf whose shape states no maximum, or a list as long as something
    /// the request asks: such a read's bound is [`Self::of_width`].
    #[must_use]
    pub fn of<M: RpcMethod>() -> Option<Self> {
        let read = WALLET_READS.iter().find(|read| read.method == M::NAME)?;
        Self::of_width::<M>(&Width::stated(read.switches))
    }

    /// The bound of `M`'s reply under `width`: the shape's own maxima, the
    /// request's counts and any shorter `bytes` field. `None` when a leaf
    /// still states no maximum.
    #[must_use]
    pub fn of_width<M: RpcMethod>(width: &Width<'_>) -> Option<Self> {
        let result = crate::reply_width::largest_json(&<M::Reply as Schema>::shape(), width)?;
        Self::answer(result)
    }

    /// The bound in bytes.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }

    /// A reply past this bound, as the wallet's error: no honest reply to
    /// the call is this long.
    #[must_use]
    pub const fn exceeded(self) -> RpcError {
        RpcError::ReplyPastBound(self)
    }
}
