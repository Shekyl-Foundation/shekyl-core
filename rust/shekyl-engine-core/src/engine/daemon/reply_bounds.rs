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
use shekyl_rpc_types::kinds::Height;
use shekyl_rpc_types::kinds::NoParams;
use shekyl_rpc_types::wire::block::{BlockSelect, BlockShowSelect};
use shekyl_rpc_types::wire::chain::SpentQuery;
use shekyl_rpc_types::wire::shared::Selector;
use shekyl_rpc_types::wire::tx::TxListQuery;
use shekyl_types::archival::{shard_of, ArchivalLength, SHARD_LENGTH};
use shekyl_types::BlockHeight;
use shekyl_wire::block::MAX_BLOCK_HEADER_SIZE;
use shekyl_wire::transaction::weight::MAX_BLOCK_TXS;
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

/// A reply whose result takes at most `result` bytes, its envelope and
/// the daemon's largest refusal included ([`ReplyBound::answer`]); `what`
/// names the read when that does not fit this platform.
fn answer(result: Option<usize>, what: impl FnOnce() -> String) -> Result<ReplyBound, RpcError> {
    result.and_then(ReplyBound::answer).ok_or_else(|| {
        RpcError::InternalError(format!("{} is past what this platform can read", what()))
    })
}

/// The longest honest `tx_list` reply for `count` ids, pruned or whole.
fn tx_list_reply(count: usize) -> Result<ReplyBound, RpcError> {
    let entry = base64_len(MAX_TX_SIZE) + TX_ENTRY_FIELDS;
    answer(count.checked_mul(entry), || {
        format!("a tx_list of {count} ids")
    })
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
        let bound = tx_list_reply(self.0.id.len())?;
        rpc.call_bounded::<wire::TxList>(self.0, bound).await
    }
}

/// Room for one `chain_spent` entry: its longest keyword, `"unspent"`, with
/// its quotes and the separator after it.
const SPENT_ENTRY: usize = 16;

/// The longest honest `chain_spent` reply for `count` key images: one
/// keyword each.
fn chain_spent_reply(count: usize) -> Result<ReplyBound, RpcError> {
    answer(count.checked_mul(SPENT_ENTRY), || {
        format!("a chain_spent of {count} key images")
    })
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

/// A shard body's fields around its base64: the widest id, a `u64`
/// as decimal, and the names and quotes.
const SHARD_BODY_FIELDS: usize = r#"{"id":,"body":""}"#.len() + 20;

/// The longest honest `shard_show` reply for a shard whose frame is at
/// most `frame_ceiling` bytes, which the caller knows from its own scan of
/// the shard's members: the frame in base64 with the body's fields, or the
/// largest refusal, in the envelope.
///
/// # Errors
///
/// [`RpcError::InternalError`] for a ceiling past what this platform can
/// address.
pub(crate) fn shard_show_reply(frame_ceiling: u64) -> Result<ReplyBound, RpcError> {
    answer(
        usize::try_from(frame_ceiling)
            .ok()
            .and_then(|ceiling| ceiling.div_ceil(3).checked_mul(4))
            .and_then(|body| body.checked_add(SHARD_BODY_FIELDS)),
        || format!("a shard frame of {frame_ceiling} bytes"),
    )
}

/// The most bytes an honest block's own bytes take: its header, its
/// coinbase, which is no longer than any transaction, and one id for each
/// of at most [`MAX_BLOCK_TXS`] other transactions.
const MAX_BLOCK_BLOB: usize = MAX_BLOCK_HEADER_SIZE + MAX_TX_SIZE + MAX_BLOCK_TXS * 32;

/// Room for a block header's fields, the `pow` hash included: two
/// versions, the time, the nonce, the height, the depth, the weights, the
/// count and the reward as decimal, the difficulties as hex, and six hashes
/// as hex, with their field names. A test holds the largest to it.
const BLOCK_HEADER_FIELDS: usize = 2 * 1024;

/// Room for one block transaction's fields besides its body, its separator
/// and its body's padding included: the id, the two operand hashes and the
/// archival size under `prune`. A test holds the largest to it.
const BLOCK_TX_FIELDS: usize = 512;

/// Room for a block's own fields besides its header, its bytes and its
/// transactions: the first output's index, the draws and the cumulative
/// archival length. A test holds the largest to it.
const BLOCK_FIELDS: usize = 512;

/// The longest honest `block_show` result that leaves out the section
/// (IG-Q136), whole or pruned: the header, the block's own bytes, and at
/// most [`MAX_BLOCK_TXS`] transactions whose bytes together are at most a
/// maximum block's, each with its fields (Rick, 2026-12-26).
const BLOCK_SHOW_RESULT: usize = BLOCK_HEADER_FIELDS
    + BLOCK_FIELDS
    + base64_len(MAX_BLOCK_BLOB)
    + base64_len(MAX_BLOCK_BYTES)
    + MAX_BLOCK_TXS * BLOCK_TX_FIELDS;

/// The figure at the provisional maximum block weight: 6,837,464 bytes,
/// a maximum block's transactions and its own bytes in base64, and each
/// transaction's fields.
const _: () = assert!(BLOCK_SHOW_RESULT == 6_837_464);

/// A `block_show` reply's bound: [`BLOCK_SHOW_RESULT`] in its envelope.
const BLOCK_SHOW_REPLY: ReplyBound = match ReplyBound::answer(BLOCK_SHOW_RESULT) {
    Some(bound) => bound,
    None => panic!("a block's reply fits usize"),
};

/// The block at `height`, without its section, read under
/// [`BLOCK_SHOW_REPLY`]: its bytes, and each of its other transactions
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
        BLOCK_SHOW_REPLY,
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

/// Room for one `shard_coverage` entry, its separator included: the larger
/// of a final shard's row (its id, its bonded and served counts, its
/// freeze height, its scarcity and its expected profit) and a closed shard
/// not yet final (its id, its closing and final heights). A test holds the
/// largest of each to it.
const COVERAGE_ENTRY: usize = 256;

/// Room for a `shard_coverage` reply's own fields besides its two lists:
/// the height, the leaf and frozen counts, the settled epoch, the budget
/// and the work. A test holds the largest to it.
const COVERAGE_FIELDS: usize = 512;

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
/// shards, final or not.
fn shard_coverage_reply(shards: u64) -> Result<ReplyBound, RpcError> {
    answer(
        usize::try_from(shards)
            .ok()
            .and_then(|shards| shards.checked_mul(COVERAGE_ENTRY))
            .and_then(|entries| entries.checked_add(COVERAGE_FIELDS)),
        || format!("a coverage of {shards} shards"),
    )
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
