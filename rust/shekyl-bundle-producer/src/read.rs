// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One challenge read through the daemon's fetch scheduler
//! (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §5.1–§5.3).
//!
//! The read is the scheduler's ordinary nonce read: the same request
//! builder, header, stall and 400 moves, timeouts and outcome type every
//! caller has. What is the producer's own is the nonce, the persona the
//! draw named, and the key the receipt verifies under. The holder is named
//! under the **receipt key** from the bond record, as the verifier's step 8
//! opens it, so a verified read is a receipt and nothing else is.
//!
//! # How long a read can take
//!
//! A read the producer has started holds one of the client's slots, and
//! the producer starts no more reads than [`READS_AT_ONCE`]. The node sizes
//! its one client to these plus the shard view's lane, and views hold no
//! more than their lane (IG-Q90), so a started read never waits for a
//! slot. It
//! first waits its start delay, below [`READ_START_SPREAD`] (one block
//! interval), and is then at most [`NeedBudget::fetches_per_holder`]
//! fetches of the drawn persona, each at most [`Timeouts::fetch_ceiling`],
//! with a descriptor fetch of at most [`DESCRIPTOR_FETCH_LIMIT`] before
//! each stall redial (`SF-D14`): [`READ_CEILING`], 2,340 s at the
//! production bounds, or [`READ_CEILING_BLOCKS`] (20) blocks at the target
//! interval. A read
//! planned at the filing deadline `h + W₂ − M` therefore ends before
//! `h + W₂ − 1`, the last tip that still files it, whenever blocks arrive
//! at the target interval; the build fails if a bound changes so that it
//! would not. A run of fast blocks during a read that stalls every fetch
//! to its limit is the case `h + W₂ − 1` files without it.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use shekyl_archival_fetch_sched::{
    DiscardTxs, FetchError, FetchScheduler, FetchTarget, Holder, HolderSource, NeedBudget,
    ReadFailure, ServingEndpoint, ShardFacts, SuppliedNonce, Timeouts, DESCRIPTOR_FETCH_LIMIT,
    MAX_INFLIGHT,
};
use shekyl_archival_retention::BundleRecord;
use shekyl_types::BlockCount;

use crate::outcome::ReadOutcome;
use crate::producer::DueRead;
use crate::{FILING_MARGIN, READ_START_SPREAD};

/// The budget every challenge read runs under. A nonce read dials only
/// the drawn persona, so the holder count does not enter; the stall
/// redials and the one fresh anchor after a 400 do.
pub const CHALLENGE_BUDGET: NeedBudget = NeedBudget::DEFAULT;

/// The bounds of the client challenge reads run on, which the node builds
/// with them.
pub const CHALLENGE_TIMEOUTS: Timeouts = Timeouts::DEFAULT;

/// How many reads the producer has started at once. The node's one fetch
/// client has these slots beside the shard view's lane, which views never
/// exceed, so a started read finds a free slot.
pub const READS_AT_ONCE: NonZeroUsize =
    NonZeroUsize::new(MAX_INFLIGHT).expect("the client has at least one slot");

/// The longest one challenge read can take once started, its start delay
/// included (module docs).
pub const READ_CEILING: Duration = READ_START_SPREAD
    .saturating_add(
        CHALLENGE_TIMEOUTS
            .fetch_ceiling()
            .saturating_mul(CHALLENGE_BUDGET.fetches_per_holder()),
    )
    .saturating_add(DESCRIPTOR_FETCH_LIMIT.saturating_mul(CHALLENGE_BUDGET.stall_redials));

/// [`READ_CEILING`] in blocks at the target interval
/// (`daa_target_seconds`), rounded up.
pub const READ_CEILING_BLOCKS: BlockCount = {
    let whole = READ_CEILING.as_secs();
    let seconds = if READ_CEILING.subsec_nanos() == 0 {
        whole
    } else {
        whole + 1
    };
    BlockCount::from_raw(seconds.div_ceil(shekyl_difficulty::T_SECONDS))
};

// A read started at `h + W₂ − M` ends before `h + W₂ − 1` at the target
// interval: `M − READ_CEILING_BLOCKS − 1` blocks of the margin are left
// for inclusion latency and an ordinary reorg.
const _: () = assert!(
    READ_CEILING_BLOCKS.to_raw() + 1 < FILING_MARGIN.to_raw(),
    "a challenge read's ceiling no longer fits inside the filing margin"
);

/// The holder a due read dials: the drawn persona, at its record's
/// endpoint, under its receipt key.
#[must_use]
pub fn receipt_holder(due: &DueRead) -> Holder {
    Holder {
        id: due.persona,
        target: FetchTarget {
            endpoint: ServingEndpoint::from_record_bytes(due.endpoint),
            verifying_key: due.receipt_key.clone(),
        },
    }
}

/// Read `due` and say how it ended.
///
/// A verified body is a pass: the scheduler verified the receipt under
/// the draw's receipt key over the transcript with this read's nonce and
/// stream, which is the verifier's step 8 on the same bytes. The record
/// is that read's `attempt`, its header's anchor, the body's delivery
/// digest and the receipt.
pub async fn read_due<F: ShardFacts, H: HolderSource>(
    scheduler: &FetchScheduler<F, H>,
    due: &DueRead,
) -> ReadOutcome {
    match attempt_due(scheduler, due).await {
        Ok(record) => ReadOutcome::Pass(Box::new(record)),
        Err(failure) => classify(&failure),
    }
}

/// [`read_due`], with the failure itself when the read did not pass: the
/// pass record, or what the scheduler reported. For a caller that logs why
/// a read ended (the ingest crate's task does, at info).
///
/// # Errors
///
/// The scheduler's [`ReadFailure`]; a receipt of another width than the
/// record holds is a malformed envelope.
pub async fn attempt_due<F: ShardFacts, H: HolderSource>(
    scheduler: &FetchScheduler<F, H>,
    due: &DueRead,
) -> Result<BundleRecord, ReadFailure> {
    let nonce = SuppliedNonce {
        stream: due.key.stream,
        nonce: due.nonce,
    };
    let read = scheduler
        .read_from_nonce(
            &receipt_holder(due),
            due.shard,
            nonce,
            Arc::new(DiscardTxs),
            CHALLENGE_BUDGET,
        )
        .await?;
    let receipt = read.shard.signature().to_canonical_bytes();
    let receipt = receipt.try_into().map_err(|_| ReadFailure::Exhausted {
        attempts: vec![shekyl_archival_fetch_sched::Attempt {
            holder: due.persona,
            error: FetchError::Malformed(shekyl_archival_fetch_sched::Malformed::Envelope),
        }],
    })?;
    Ok(BundleRecord {
        attempt: due.key.attempt,
        anchor_height: read.header.anchor_height(),
        delivery_digest: *read.shard.delivery_digest(),
        receipt,
    })
}

/// A failed read in the producer's two classes (§5.3).
///
/// The scheduler dials only the named persona on a nonce read, so the
/// attempts are that persona's, in order, and the last one is how the
/// read ended. A stall there is stall-class. Anything the requester could
/// not do before dialling — its own facts, its anchor, its own Tor —
/// completed no exchange either, and is read again the same way.
#[must_use]
pub fn classify(failure: &ReadFailure) -> ReadOutcome {
    match failure {
        ReadFailure::Exhausted { attempts } => match attempts.last().map(|a| &a.error) {
            Some(FetchError::Stall(_)) | None => ReadOutcome::Stall,
            Some(_) => ReadOutcome::Refused,
        },
        ReadFailure::Facts(_)
        | ReadFailure::Draw(_)
        | ReadFailure::Open { .. }
        | ReadFailure::NoAnchor { .. }
        | ReadFailure::NoHolders { .. }
        | ReadFailure::TorDown => ReadOutcome::Stall,
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
