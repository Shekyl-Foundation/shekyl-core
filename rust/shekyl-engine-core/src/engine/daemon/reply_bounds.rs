// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The longest honest reply to each daemon read whose reply grows with what
//! it asks for, checked as the reply is read (rule 44, Rick 2026-12-26).
//!
//! A daemon's reply is untrusted bytes. Read to its end, a reply lets the
//! daemon size the wallet's allocation. Each read here is asked through
//! [`Rpc::call_bounded`] under the largest reply an honest daemon can send
//! it, so a longer one is refused before the rest is read
//! ([`shekyl_rpc_client::ReplyBound::exceeded`], a daemon breaking the
//! protocol).
//!
//! The bound is on the JSON-RPC reply body: the wire's encoding of each
//! item (`bytes` is base64), each item's other fields, and the envelope.

use shekyl_rpc_client::{wire, ReplyBound, Rpc, RpcError};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::wire::chain::SpentQuery;
use shekyl_rpc_types::wire::tx::TxListQuery;
use shekyl_wire::transaction::MAX_TX_SIZE;

/// The most bytes a valid block holds:
/// [`BLOCK_WEIGHT_MAX_BYTES`](shekyl_economics::BLOCK_WEIGHT_MAX_BYTES).
/// A block's bytes are at most its weight, since every transaction's
/// serialized length is at most its weight.
const MAX_BLOCK_BYTES: usize = {
    let max = shekyl_economics::BLOCK_WEIGHT_MAX_BYTES;
    // A block weight is at most `u32::MAX`, so it fits `usize` on every
    // target the workspace builds for.
    assert!(max <= 4_294_967_295);
    #[allow(clippy::cast_possible_truncation)]
    let max = max as usize;
    max
};

/// How many transactions one `tx_list` asks for: as many of the largest a
/// transaction can be ([`MAX_TX_SIZE`]) as fit one maximum block, so the
/// reply to one request is never longer than a block's.
pub(crate) const TXS_PER_REQUEST: usize = MAX_BLOCK_BYTES / MAX_TX_SIZE;

const _: () = assert!(TXS_PER_REQUEST >= 1);
const _: () = assert!(TXS_PER_REQUEST * MAX_TX_SIZE <= MAX_BLOCK_BYTES);

/// The figure at the provisional maximum block weight: 4,000,000 / 1,000,000.
const _: () = assert!(TXS_PER_REQUEST == 4);

/// The length of `n` bytes as padded base64 (RFC 4648 §4), the wire's one
/// encoding of the `bytes` kind.
const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Room for one `tx_list` entry's fields besides its body, its slot's
/// separator included: the id and the two operand hashes as hex, the
/// archival size, the pool bit, the mined height, confirmations and time,
/// and at most [`MAX_OUTPUTS`](shekyl_wire::transaction::MAX_OUTPUTS)
/// output indices, each a `u64` in decimal, with their field names. A
/// test holds the largest such entry to it.
const TX_ENTRY_FIELDS: usize = 2 * 1024;

/// Room for the JSON-RPC envelope around a reply's `result`.
const ENVELOPE: usize = 1024;

/// The longest honest `tx_list` reply for `count` ids, pruned or whole.
fn tx_list_reply(count: usize) -> ReplyBound {
    let entry = base64_len(MAX_TX_SIZE) + TX_ENTRY_FIELDS;
    ReplyBound::bytes(ENVELOPE + count * entry)
}

/// The ids of one `tx_list`, at most [`TXS_PER_REQUEST`] of them: the only
/// way the engine asks for transactions by id, so no request can carry
/// more, and each is read under the reply its count allows.
pub(crate) struct TxListBatch(TxListQuery);

impl TxListBatch {
    /// A request for `ids`, the whole transactions or, under `prune`, the
    /// skeletons.
    ///
    /// # Errors
    ///
    /// [`RpcError::InternalError`] for more than [`TXS_PER_REQUEST`] ids:
    /// the caller did not chunk them.
    pub(crate) fn of(ids: Vec<HashHex>, prune: bool) -> Result<Self, RpcError> {
        if ids.len() > TXS_PER_REQUEST {
            return Err(RpcError::InternalError(format!(
                "a tx_list of {} ids, past the {TXS_PER_REQUEST} one request may carry",
                ids.len()
            )));
        }
        Ok(Self(TxListQuery { id: ids, prune }))
    }

    /// Ask `rpc`, reading the reply no further than the longest honest one
    /// for this many ids.
    ///
    /// # Errors
    ///
    /// As [`Rpc::call`], and a reply past the bound.
    pub(crate) async fn list<R: Rpc>(self, rpc: &R) -> Result<wire::tx::TxList, RpcError> {
        let bound = tx_list_reply(self.0.id.len());
        rpc.call_bounded::<wire::TxList>(self.0, bound).await
    }
}

/// Room for one `chain_spent` entry: its longest keyword, `"unspent"`, with
/// its quotes and the separator after it.
const SPENT_ENTRY: usize = 16;

/// The longest honest `chain_spent` reply for `count` key images: one
/// keyword each.
fn chain_spent_reply(count: usize) -> ReplyBound {
    ReplyBound::bytes(ENVELOPE + count * SPENT_ENTRY)
}

/// Where each of `key_images` is spent, read under the reply their count
/// allows. A caller pages at
/// [`MAX_SPENT_KEY_IMAGES`](shekyl_rpc_types::wire::chain::MAX_SPENT_KEY_IMAGES).
///
/// # Errors
///
/// As [`Rpc::call`], and a reply past the bound.
pub(crate) async fn chain_spent<R: Rpc>(
    rpc: &R,
    key_images: Vec<HashHex>,
) -> Result<Vec<wire::chain::Spent>, RpcError> {
    let bound = chain_spent_reply(key_images.len());
    rpc.call_bounded::<wire::ChainSpent>(
        SpentQuery {
            key_image: key_images,
        },
        bound,
    )
    .await
}

/// The longest honest `shard_show` reply for a shard whose frame is at
/// most `frame_ceiling` bytes, which the caller knows from its own scan of
/// the shard's members: the frame in base64, and the envelope, which also
/// holds a refusal.
///
/// # Errors
///
/// [`RpcError::InternalError`] for a ceiling past what this platform can
/// address.
pub(crate) fn shard_show_reply(frame_ceiling: u64) -> Result<ReplyBound, RpcError> {
    usize::try_from(frame_ceiling)
        .ok()
        .and_then(|ceiling| ceiling.div_ceil(3).checked_mul(4))
        .and_then(|frame| frame.checked_add(ENVELOPE))
        .map(ReplyBound::bytes)
        .ok_or_else(|| {
            RpcError::InternalError(format!(
                "a shard frame of {frame_ceiling} bytes is past what this platform can read"
            ))
        })
}

#[cfg(test)]
#[path = "reply_bounds_tests.rs"]
mod tests;
