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

use shekyl_rpc_client::reply_width::{base64_digits, largest_json, Width};
use shekyl_rpc_client::{wire, ReplyBound, Rpc, RpcError};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::NoParams;
use shekyl_rpc_types::kinds::{EachOf, Height};
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::schema::Schema;
use shekyl_rpc_types::wire::block::{BlockSelect, BlockShowSelect, BLOCK_TX_MAX};
use shekyl_rpc_types::wire::chain::SpentQuery;
use shekyl_rpc_types::wire::shared::Selector;
use shekyl_rpc_types::wire::tx::TxListQuery;
use shekyl_types::archival::{shard_of, ArchivalLength, SHARD_LENGTH};
use shekyl_types::BlockHeight;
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

/// `bound`, or the platform's refusal when the shape's width does not fit.
fn require(
    bound: Option<ReplyBound>,
    what: impl FnOnce() -> String,
) -> Result<ReplyBound, RpcError> {
    bound.ok_or_else(|| {
        RpcError::InternalError(format!("{} is past what this platform can read", what()))
    })
}

/// `M`'s reply with `on` switches and `count` entries in the list the
/// shape names `parameter`.
fn counted<M: RpcMethod>(
    on: &[&str],
    parameter: &'static str,
    count: usize,
    what: impl FnOnce() -> String,
) -> Result<ReplyBound, RpcError> {
    let width = Width {
        on,
        each: &|name| (name == parameter).then_some(count),
        bytes: &|_, _| None,
    };
    require(ReplyBound::of_width::<M>(&width), what)
}

/// The longest honest `tx_list` reply for `count` ids. `prune` is the
/// request's switch: the skeleton's operand fields are in the reply only
/// when it is on, and the bound counts them then.
fn tx_list_reply(count: usize, prune: bool) -> Result<ReplyBound, RpcError> {
    let on: &[&str] = if prune { &["prune"] } else { &[] };
    counted::<wire::TxList>(
        on,
        shekyl_rpc_types::kinds::EachId::PARAMETER,
        count,
        || format!("a tx_list of {count} ids"),
    )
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
        let bound = tx_list_reply(self.0.id.len(), self.0.prune)?;
        rpc.call_bounded::<wire::TxList>(self.0, bound).await
    }
}

/// The longest honest `chain_spent` reply for `count` key images: one
/// keyword each, as the reply's shape states.
fn chain_spent_reply(count: usize) -> Result<ReplyBound, RpcError> {
    counted::<wire::ChainSpent>(
        &[],
        shekyl_rpc_types::kinds::EachKeyImage::PARAMETER,
        count,
        || format!("a chain_spent of {count} key images"),
    )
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
    let bound = chain_spent_reply(key_images.len())?;
    rpc.call_bounded::<wire::ChainSpent>(
        SpentQuery {
            key_image: key_images,
        },
        bound,
    )
    .await
    .map(shekyl_rpc_types::kinds::Each::into_vec)
}

/// The longest honest `shard_show` reply for a shard whose frame is at
/// most `frame_ceiling` bytes, which the caller knows from its own scan of
/// the shard's members. The frame stands in for the shape's body maximum;
/// every other field is the shape's own width. A ceiling past the shape's
/// maximum is read as that maximum: the daemon writes no longer body.
///
/// # Errors
///
/// [`RpcError::InternalError`] for a ceiling past what this platform can
/// address, or a shape the width cannot read.
pub(crate) fn shard_show_reply(frame_ceiling: u64) -> Result<ReplyBound, RpcError> {
    let Some(ceiling) = usize::try_from(frame_ceiling).ok() else {
        return require(None, || format!("a shard frame of {frame_ceiling} bytes"));
    };
    let frame = ceiling.min(shekyl_rpc_types::wire::archival::SHARD_BODY_MAX);
    let width = Width {
        on: &[],
        each: &|_| None,
        bytes: &|holder, field| (holder == "shard" && field == "body").then_some(frame),
    };
    require(ReplyBound::of_width::<wire::ShardShow>(&width), || {
        format!("a shard frame of {frame_ceiling} bytes")
    })
}

/// The longest honest `block_show` reply that leaves the section out
/// (IG-Q136). Every field is the reply shape's own width. The transaction
/// bodies are the one exception: together they are at most one maximum
/// block, which is tighter than [`BLOCK_TX_MAX`] bodies each at a
/// transaction's own maximum, so those fields are counted empty and the
/// block's bytes are added once, split across the bodies with each body's
/// padding. `prune` counts the skeleton's operand fields when the request
/// asked for them.
fn block_show_reply(prune: bool) -> Result<ReplyBound, RpcError> {
    let on: &[&str] = if prune { &["prune"] } else { &[] };
    let width = Width {
        on,
        each: &|_| None,
        // The block's own body keeps the shape's maximum. Each transaction
        // body is filled in below, from the one block they share.
        bytes: &|holder, field| (holder == "tx" && field == "body").then_some(0),
    };
    let result =
        largest_json(&<wire::BlockShow as RpcMethod>::Reply::shape(), &width).and_then(|fields| {
            base64_digits(MAX_BLOCK_BYTES, BLOCK_TX_MAX)
                .and_then(|bodies| fields.checked_add(bodies))
        });
    require(result.and_then(ReplyBound::answer), || "a block".to_owned())
}

/// The block at `height`, without its section, read under
/// [`block_show_reply`]: its bytes, and each of its other transactions
/// whole, or pruned under `prune`. The request leaves the section out, so
/// the reply's length follows the block's weight and nothing else.
///
/// # Errors
///
/// As [`Rpc::call`], and a reply past the bound
/// ([`RpcError::ReplyPastBound`]).
pub(crate) async fn block_show<R: Rpc>(
    rpc: &R,
    height: u64,
    prune: bool,
) -> Result<wire::block::Block, RpcError> {
    rpc.call_bounded::<wire::BlockShow>(
        BlockShowSelect(BlockSelect {
            select: Selector::Height(Height(height)),
            pow: false,
            prune: Some(prune),
            section: Some(false),
        }),
        block_show_reply(prune)?,
    )
    .await
}

/// The most shards one block can close: its archival bytes are at most a
/// maximum block's, which pass at most `⌈MAX_BLOCK_BYTES / SHARD_LENGTH⌉`
/// shard ends, and one more for the end the block starts just short of.
const SHARDS_PER_BLOCK: u64 = {
    let block = MAX_BLOCK_BYTES as u64;
    block.div_ceil(SHARD_LENGTH.to_raw()) + 1
};

/// The figure at the provisional maximum block weight and shard length:
/// ⌈4,000,000 / 3,000,000⌉ + 1.
const _: () = assert!(SHARDS_PER_BLOCK == 3);

/// The most shards a `shard_coverage` reply can name to a wallet whose
/// persona scan has checked `checked` archival bytes through its first
/// `scanned` blocks (an exclusive end), and whose ledger reaches
/// `ledger_tip` (Rick, 2026-12-26): the shards the checked bytes have
/// passed, the one they are in, and for each block the ledger holds past
/// the scan, and one more, the most a block can close. A node that names
/// more is ahead of the wallet: sync first. `None` past `u64`.
pub(crate) fn coverage_shards(
    checked: ArchivalLength,
    scanned: BlockHeight,
    ledger_tip: Option<BlockHeight>,
) -> Option<u64> {
    let ledger_count = match ledger_tip {
        Some(tip) => tip.to_raw().checked_add(1)?,
        None => 0,
    };
    let past_the_scan = ledger_count
        .saturating_sub(scanned.to_raw())
        .checked_add(1)?;
    shard_of(checked)
        .to_raw()
        .checked_add(1)?
        .checked_add(past_the_scan.checked_mul(SHARDS_PER_BLOCK)?)
}

/// The longest honest `shard_coverage` reply naming at most `shards`
/// shards. The two lists share that count, and the shape prices each
/// entry; the width puts every entry in the wider list.
fn shard_coverage_reply(shards: u64) -> Result<ReplyBound, RpcError> {
    let Some(count) = usize::try_from(shards).ok() else {
        return require(None, || format!("a coverage of {shards} shards"));
    };
    // The count's name is the shape's (`Coverage`'s `reader` bound).
    let width = Width {
        on: &[],
        each: &|name| (name == "coverage_shards").then_some(count),
        bytes: &|_, _| None,
    };
    require(ReplyBound::of_width::<wire::ShardCoverage>(&width), || {
        format!("a coverage of {shards} shards")
    })
}

/// Every closed shard and how it is held, read under the reply `shards`
/// shards allow ([`coverage_shards`]). A reply that is longer, or that
/// names more shards, is [`RpcError::ReplyPastBound`].
///
/// # Errors
///
/// As [`Rpc::call`], and a reply past the bound.
pub(crate) async fn shard_coverage<R: Rpc>(
    rpc: &R,
    shards: u64,
) -> Result<wire::archival::Coverage, RpcError> {
    let bound = shard_coverage_reply(shards)?;
    let coverage = rpc
        .call_bounded::<wire::ShardCoverage>(NoParams, bound)
        .await?;
    let named = u64::try_from(coverage.shard.len() + coverage.unfinal.len()).unwrap_or(u64::MAX);
    if named > shards {
        return Err(bound.exceeded());
    }
    Ok(coverage)
}

#[cfg(test)]
#[path = "reply_bounds_tests.rs"]
mod tests;
