// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A reply read under a [`ReplyBound`]: the transport's side of
//! [`shekyl_rpc_client::Rpc::post_bounded`]. The owner's leg and the
//! channel stop reading once a reply passes its bound.

use shekyl_rpc_client::{ReplyBound, RpcError};

/// Room a reply read under a bound has around its body: the HTTP head, and
/// a chunked body's framing. Hyper writes a chunk's length in hex with two
/// line ends, a few bytes per chunk of kilobytes, well inside a body's own
/// length again.
const FRAMING_ROOM: usize = 64 * 1024;

/// The most bytes of a whole HTTP reply, head and framing included, read
/// for a body of `bound`: twice the body, and the room around it. The
/// body's own length is checked against the bound once it is decoded.
pub(crate) const fn framed(bound: ReplyBound) -> usize {
    bound.get().saturating_mul(2).saturating_add(FRAMING_ROOM)
}

/// A reply read under an optional bound: its body, or the bound it passed.
#[derive(Debug)]
pub(crate) enum Bounded<T> {
    /// The reply, inside the bound.
    Within(T),
    /// The reply passed the bound, and was read no further.
    Over(ReplyBound),
}

impl<T> Bounded<T> {
    /// The reply, or the wallet's error for one past its bound.
    pub(crate) fn answer(self) -> Result<T, RpcError> {
        match self {
            Self::Within(reply) => Ok(reply),
            Self::Over(bound) => Err(bound.exceeded()),
        }
    }
}
