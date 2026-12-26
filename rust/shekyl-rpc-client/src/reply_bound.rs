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

use crate::RpcError;

/// The most bytes a call's reply body may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyBound(usize);

impl ReplyBound {
    /// A bound of `bytes` bytes of reply body.
    #[must_use]
    pub const fn bytes(bytes: usize) -> Self {
        Self(bytes)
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
