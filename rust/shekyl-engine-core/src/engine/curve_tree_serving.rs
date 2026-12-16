// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona serving host's messages to the curve-tree actor (SH-2): the
//! serve-set pin, the CompleteTree prefix declaration, and the store facts
//! and pruned-segment scan its witness reads. Each is a store write or a
//! read that has to describe one moment of the store, so each rides the
//! actor's message loop, which is the store's one writer. Carved from
//! `curve_tree_actor.rs`, whose child module this is.

use kameo::message::{Context, Message};
use shekyl_curve_tree::{BlockHeight, ClientError, PostureDeclaration, SegmentPin};

use super::{collapse_send_error, CurveTreeActor, CurveTreeHandle, CurveTreeHandleError};

/// Actor message for the persona serving host's pin (SH-2): pin every shard
/// in `shard_ids`, release `release_ids`, and report the pin set after.
///
/// **The store the pins landed in is this actor's.** `shekyl-p-host`'s
/// `ServeSetPinner` contract is that the report names the store the pins
/// were written to, and every later reading names it too. This actor owns
/// one store for its life ([`CurveTreeHandle::store_identity`]); an
/// in-place rebuild resumes over that store and keeps the actor, so the
/// pins and every later [`ReadStoreFacts`] through the same handle are
/// about the same store. No handle on the store leaves the actor.
///
/// The pin is a **store write**, which is why it lives here at all: the
/// actor's message loop is what serializes writes on the single-writer redb
/// store, so a serving host reaching the store directly would be a second
/// writer beside the one this actor exists to be.
pub(crate) struct PinServeSet {
    /// Shard ids from the connected bond record, in the record's order.
    pub shard_ids: Vec<u64>,
    /// Shard ids whose pins the caller has determined are releasable — absent
    /// from the record across two consecutive settlement-epoch opens, so the
    /// last epoch the pair could have been drawn in closed a full epoch ago.
    /// The gate is the caller's (`EngineServeSetPinner::releasable`, where the
    /// reasoning lives); this message only carries its result.
    ///
    /// Carried on the same message as the pin rather than sent as its own so
    /// the two land in one actor turn, in the one order that is safe: pin the
    /// current set, *then* release. Empty on most refreshes.
    pub release_ids: Vec<u64>,
}

/// What one serve-set reconcile reports back.
///
/// `pinned_now` is the input the *next* reconcile needs: a refresh can only
/// tell which pins are stale by comparing the store's pin set against the
/// record it just read, and only the actor can see the former. Returning it
/// here keeps the whole reconcile at one round trip per refresh — the release
/// then lags by one refresh, which against an epoch-scale gate is not a lag
/// that means anything.
pub(crate) struct PinServeSetReply {
    /// Per-member pin outcome, paired with its shard id, in caller order.
    pub outcomes: Vec<(u64, SegmentPin)>,
    /// Every shard id pinned in the store *after* this reconcile.
    pub pinned_now: Vec<u64>,
    /// How many pins this reconcile actually removed.
    pub released: usize,
}

/// Actor message for the **CompleteTree prefix** serve-set: declare the
/// prune-disabled posture, then read the freeze cursor — one message, in
/// that order (`COMPLETETREE_ACTIVATION.md` D-1/D-5, RR-2).
///
/// The corpus sibling of [`PinServeSet`], and deliberately a **separate
/// message rather than a mode flag on it**: the two arms take and return
/// different things (a shard list and per-member outcomes versus no input
/// and a cursor), and a flag would rebuild inside one message the very
/// conflation the two-armed `ReportedSet` was split to remove.
///
/// # Why the order is the message, not the caller's discipline
///
/// `ServeSetPinner`'s prefix contract is **declare-before-report**: the
/// `PostureDeclaration` a report carries is the loss detector for the gap a
/// re-declaring refresh repairs, so it has to be the answer the store gave
/// *for this report*, and the cursor has to be the one that declaration
/// vouches for. Both run here, in this order, so no caller can get the
/// sequence wrong and no caller can pair a declaration with a cursor read
/// from a different moment.
///
/// **The handler invocation is the atomicity unit** — the same guarantee
/// [`AssembleTx`](super::AssembleTx) documents for read-path snapshots and [`PinServeSet`]
/// relies on for pin-then-release. The cursor moves only through this
/// actor's own ingest / truncate / rollback messages, kameo processes one
/// message at a time, and the store is opened exclusively — so nothing can
/// advance the freeze prefix between the declaration and the read. Two
/// store calls rather than one redb transaction, therefore, with the
/// property the transaction would have bought delivered by the serialization
/// that already governs every other write on this actor.
pub(crate) struct PinCompleteTreePrefix;

/// What [`PinCompleteTreePrefix`] reports: the declaration answer and the
/// prefix length it vouches for.
pub(crate) struct PinCompleteTreePrefixReply {
    /// What the store found when this call declared the posture —
    /// `NewlyDeclared` from an already-serving wallet is the evidence a
    /// one-way flag was lost, which the witness answers with the corpus
    /// integrity scan.
    pub declaration: PostureDeclaration,
    /// The burial-gated freeze cursor: the obligation is `[0, frozen_count)`.
    pub frozen_count: u64,
}

/// Actor message reading what the serving host's witness checks, in one
/// handler invocation so the readings describe one moment of the store:
/// the ingest tip, the posture flag, the freeze cursor, and which members
/// of `claimed` have lost their pin rows.
///
/// These are the reads a `ServingReader` used to make from beside the
/// actor (*records-was, until 2026-11-02*); asked by message, nothing
/// outside the actor holds the store open (`CURVE_TREE_CLIENT.md` §11).
pub(crate) struct ReadStoreFacts {
    /// The members whose pin rows to check.
    pub claimed: Vec<u64>,
}

/// What [`ReadStoreFacts`] reads.
pub(crate) struct StoreFactsReply {
    /// The store's ingest tip.
    pub sync_tip_height: BlockHeight,
    /// Whether the prune-disabled posture is declared.
    pub prune_disabled: bool,
    /// The burial-gated freeze cursor.
    pub next_freeze_seg: u64,
    /// The members of `claimed` whose pin row is gone.
    pub members_missing_pins: Vec<u64>,
}

/// Actor message for the corpus integrity scan: the frozen segments the
/// store has already pruned. O(D); the witness asks for it only where its
/// policy runs the scan.
pub(crate) struct ScanPrunedFrozenSegments;

impl Message<PinServeSet> for CurveTreeActor {
    type Reply = Result<PinServeSetReply, ClientError>;

    async fn handle(
        &mut self,
        msg: PinServeSet,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // **Pin before release, always.** Both run on the actor's own object,
        // so nothing else interleaves — but the order still matters, because a
        // release that ran first would leave a window in which a shard this
        // refresh still owes is unpinned and prunable. Pinning first makes the
        // only reachable transient an *extra* pin, which fails toward
        // retention. Same asymmetry §9.7 item 5 rules for the verbs themselves.
        let outcomes = self.client().pin_serve_set(&msg.shard_ids)?;
        let released = if msg.release_ids.is_empty() {
            0
        } else {
            self.client().release_pins(&msg.release_ids)?
        };
        Ok(PinServeSetReply {
            outcomes,
            pinned_now: self.client().pinned_shard_ids()?,
            released,
        })
    }
}

impl Message<PinCompleteTreePrefix> for CurveTreeActor {
    type Reply = Result<PinCompleteTreePrefixReply, ClientError>;

    async fn handle(
        &mut self,
        _msg: PinCompleteTreePrefix,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // **Declare before read, always** — see the message doc. The
        // declaration is idempotent and one-way, so re-declaring costs an
        // MVCC read in the steady state and the durable write happens once.
        let declaration = self.client().set_prune_disabled()?;
        let frozen_count = self.client().next_freeze_seg()?;
        Ok(PinCompleteTreePrefixReply {
            declaration,
            frozen_count,
        })
    }
}

impl Message<ReadStoreFacts> for CurveTreeActor {
    type Reply = Result<StoreFactsReply, ClientError>;

    async fn handle(
        &mut self,
        msg: ReadStoreFacts,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let client = self.client();
        Ok(StoreFactsReply {
            sync_tip_height: client.sync_tip_height()?,
            prune_disabled: client.prune_disabled()?,
            next_freeze_seg: client.next_freeze_seg()?,
            members_missing_pins: client.members_missing_pins(&msg.claimed)?,
        })
    }
}

impl Message<ScanPrunedFrozenSegments> for CurveTreeActor {
    type Reply = Result<Vec<u64>, ClientError>;

    async fn handle(
        &mut self,
        _msg: ScanPrunedFrozenSegments,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.client().pruned_frozen_segments()
    }
}

impl CurveTreeHandle {
    /// Pin a persona's serve-set (SH-2) in this actor's store — see
    /// [`PinServeSet`].
    ///
    /// # Errors
    ///
    /// [`CurveTreeHandleError::Client`] wrapping the store's refusal (an
    /// unrepresentable shard id, or a store fault), and
    /// [`CurveTreeHandleError::Unavailable`] on a stopped actor.
    pub(crate) async fn pin_serve_set(
        &self,
        shard_ids: Vec<u64>,
        release_ids: Vec<u64>,
    ) -> Result<PinServeSetReply, CurveTreeHandleError> {
        self.actor_ref()
            .ask(PinServeSet {
                shard_ids,
                release_ids,
            })
            .await
            .map_err(collapse_send_error)
    }

    /// Read the store facts the serving host's witness checks — see
    /// [`ReadStoreFacts`].
    ///
    /// # Errors
    ///
    /// [`CurveTreeHandleError::Client`] wrapping a store fault, and
    /// [`CurveTreeHandleError::Unavailable`] on a stopped actor.
    pub(crate) async fn store_facts(
        &self,
        claimed: Vec<u64>,
    ) -> Result<StoreFactsReply, CurveTreeHandleError> {
        self.actor_ref()
            .ask(ReadStoreFacts { claimed })
            .await
            .map_err(collapse_send_error)
    }

    /// Run the corpus integrity scan — see [`ScanPrunedFrozenSegments`].
    ///
    /// # Errors
    ///
    /// [`CurveTreeHandleError::Client`] wrapping a store fault, and
    /// [`CurveTreeHandleError::Unavailable`] on a stopped actor.
    pub(crate) async fn pruned_frozen_segments(&self) -> Result<Vec<u64>, CurveTreeHandleError> {
        self.actor_ref()
            .ask(ScanPrunedFrozenSegments)
            .await
            .map_err(collapse_send_error)
    }

    /// Declare the CompleteTree serving posture and read the prefix it
    /// vouches for — see [`PinCompleteTreePrefix`] for why both halves ride
    /// one message and why the handler invocation is the atomicity unit.
    ///
    /// # Errors
    ///
    /// [`CurveTreeHandleError::Client`] wrapping a store fault, and
    /// [`CurveTreeHandleError::Unavailable`] on a stopped actor.
    pub(crate) async fn pin_complete_tree_prefix(
        &self,
    ) -> Result<PinCompleteTreePrefixReply, CurveTreeHandleError> {
        self.actor_ref()
            .ask(PinCompleteTreePrefix)
            .await
            .map_err(collapse_send_error)
    }
}
