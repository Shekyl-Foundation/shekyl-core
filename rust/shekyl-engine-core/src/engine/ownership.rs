// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Telling the curve tree which outputs are the wallet's.
//!
//! The tree captures membership-path material only for outputs it has been
//! told about (`CT6_PROVING_STATE.md` §11.9, §11.12, §11.13), and the wallet
//! is the only party that knows. Two sites tell it, with one derivation from
//! the wallet's persisted state (Rick, 2026-12-06):
//!
//! - **the load step**, when the wallet loads, on the curve-tree client
//!   before its actor exists ([`load_ownership`]): every output the ledger
//!   and the persona's seals name. The client keeps its registry in memory
//!   and resumes with none, so this is where what a send can spend is
//!   derived; the store kept the captures, and the step resolves each held
//!   output against them;
//! - **the refresh's ingest**, between its rollback and its first fold
//!   (`merge::curve_tree_ingest_scan_result`), through [`curve_tree_offer`]
//!   with [`Engine::owned_outputs`]: the same derivation with the result's
//!   detections layered on, and every output of a transaction the persona
//!   built and has not yet seen mined, named by `(tx_hash, vout, O)` for the
//!   ingest to complete as it assigns gindexes. The refresh updates what the
//!   load derived; it does not create it.
//!
//! A spend registers nothing (`CA-7`): it selects only what the tree serves.
//!
//! # What only the session holds
//!
//! One registration is not derivable at load: a persona output the ingest
//! matched to an expectation, from the block that mined it until the
//! persona's scan seals it as a funding record. The tree keeps no transaction
//! hash for an ingested leaf, and matching by key alone would take a copied
//! key ([`shekyl_curve_tree::CurveTreeClient::set_expected_outputs`]). Across
//! a restart in that window the output is registered when its record is
//! sealed, late, and its closed chunks are rebuilt from the leaves. The
//! persona cannot spend it before then either: it spends from sealed records.
//!
//! # Why inside the ingest
//!
//! Capture rides the fold: a chunk that closes over a registered output is
//! written as it closes, for nothing, and one that closed before the
//! registration has to be rebuilt from its leaves. So the registration has
//! to be in place before the fold reaches the output's leaf, and one scan
//! result spans everything from the ledger's height to the tip — after a
//! day offline, or on a restore, that is every output the scan found, most
//! of them drained inside the same result. Registering after the ingest
//! makes every one of those late.
//!
//! - *After the rollback*, because a reorg rebinds gindexes: offered before
//!   it, the new chain's pair would be judged against the old chain's leaf
//!   and reported stale.
//! - *Before the first fold*, for the reason above.
//! - *Inside the recovering wrapper*, because a client rebuilt in place
//!   starts with an empty registry: the retry re-offers the set before it
//!   folds the rest of the range, and a poisoned client fails this call
//!   with the same rebuild-recoverable fault the ingest's own calls do.
//!
//! # Whose outputs
//!
//! "The wallet's" is two sets, because two identities spend through one
//! tree: the principal's ledger transfers, and the funding outputs the
//! staking persona `P` holds, which live in `P`'s sealed scan state and
//! never enter the ledger.
//!
//! `P`'s scan has no site of its own, and cannot usefully have one: it sweeps
//! only blocks `ARCHIVAL_REORG_DEPTH_BLOCKS` behind the tip
//! (`pscan/start.rs`, `DEFAULT_PSCAN_CADENCE`), and a leaf drains one lock
//! window after its block, so `P` learns of an output long after the drain
//! and a registration made there is late. What makes `P`'s outputs early is
//! that `P` built the transactions that create them: their signed bytes sit
//! in `P`'s pending records from before the first send until the scan
//! confirms them, and [`PersonaSeals::expected_outputs`] names every
//! output of those to the tree ahead of the block (§11.13). A refresh reads
//! the records the stake lifecycle's owner published
//! ([`Engine::pending_records`]); the load reads the file, which no owner
//! has opened yet. The scan seal
//! remains the fallback — for an output the wallet did not build, and for a
//! restart between a transaction's mining and the scan's confirmation.

use super::stake_lifecycle::PendingAtOpen;
use crate::engine::{
    curve_tree_actor::{CurveTreeHandle, OfferOwned, OfferReply},
    diagnostics::{DiagnosticSink, RefreshDiagnostic},
    ledger_owner::{LedgerHandle, LedgerStopped},
    merge::map_curve_tree_handle_error,
    sealing_keys::StateWrapKey,
    traits::DaemonEngine,
    Engine, EngineSignerKind, RefreshError,
};
use crate::scan::{DetectedTransfer, ScanResult};
use shekyl_curve_tree::ExpectedOutput;
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockHeight, KeyImage};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One owned output as the curve tree registers it: `(gindex, O)`.
///
/// The pair, not the number alone, because a gindex is a name a reorg
/// re-derives and `O` is the identity that survives it
/// (`CT6_PROVING_STATE.md` §11.9).
pub(crate) type OwnedOutput = (shekyl_curve_tree::Gindex, shekyl_curve_tree::OneTimePubkey);

/// What the refresh offers the curve tree, and whether part of it is missing.
pub(crate) struct OwnedSet {
    /// Every pair the wallet could name.
    pub(crate) outputs: Vec<OwnedOutput>,
    /// Every output of a transaction the persona built and has not yet seen
    /// mined — named by transaction and position, for the tree to register
    /// as it assigns their gindexes ([`Self::expected`]'s derivation is
    /// [`PersonaSeals::expected_outputs`]).
    pub(crate) expected: Vec<ExpectedOutput>,
    /// One of the persona's seals could not be read, so its funding outputs
    /// are not in [`Self::outputs`] or its pending transactions not in
    /// [`Self::expected`]. Carried rather than only logged where it is
    /// found, so the refresh can raise it as an event
    /// ([`OwnedSet::report`]).
    pub(crate) persona_seal_unreadable: bool,
}

// The persona's scan depth covers the tree's rollback margin (Rick,
// 2026-12-05). The scan prunes a funding record when it sees the spend and
// reads only blocks its depth behind the tip, so a persona output leaves the
// offer, and the sweep takes its captures, once the spend is that deep. The
// depth is `effective_archival_reorg_depth_blocks()`, which is
// `ARCHIVAL_REORG_DEPTH_BLOCKS` (720) on every network, and the margin
// (`SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`) is defined as that same constant, so
// the two are equal. A regtest process armed with
// `dev-archival-reorg-depth` scans at a smaller depth (the lever
// takes 1..=720); there a persona output's captures can go before the
// margin, and a reorg deeper than the lever costs that output a rebuild when
// it is offered again, nothing more.
const _: () = assert!(
    shekyl_archival_retention::ARCHIVAL_REORG_DEPTH_BLOCKS
        >= shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS,
    "the persona's scan depth must cover the curve tree's rollback margin"
);

impl OwnedSet {
    /// Raise [`RefreshDiagnostic::PersonaSealUnreadable`] if the set is
    /// short of the persona's outputs.
    ///
    /// Reading an unreadable seal as empty keeps the principal's refresh
    /// running, and it also quietly moves the persona back onto the
    /// spend-time registration this module exists to avoid. That is a
    /// degraded state someone should be able to see, not only a line in a
    /// log.
    pub(crate) fn report(&self, sink: &impl DiagnosticSink) {
        if self.persona_seal_unreadable {
            sink.emit(RefreshDiagnostic::PersonaSealUnreadable);
        }
    }
}

/// The registration pair for a ledger transfer — the same wrapping of the
/// compressed key `transfer::support::assemble_input` uses, so the registry
/// and the spend cannot name one output two ways.
pub(crate) fn owned_output(td: &shekyl_engine_state::TransferDetails) -> OwnedOutput {
    (
        td.global_output_index,
        shekyl_curve_tree::OneTimePubkey::from_bytes(td.key.compress().to_bytes()),
    )
}

/// One of `P`'s funding outputs as a membership-path input.
///
/// The single conversion from a sealed funding record to the tree's types:
/// the drain, the claim, the release and the bond-post all assemble through
/// it, and [`owned_p_output`] is its first two fields — so what `P`
/// registers and what `P` spends are one derivation and cannot disagree.
pub(crate) fn p_assemble_input(
    record: &shekyl_engine_state::pscan_state::PFundingOutputRecord,
) -> shekyl_curve_tree::AssembleInput {
    shekyl_curve_tree::AssembleInput {
        gindex: record.gindex,
        output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(record.output_key),
        commitment: shekyl_curve_tree::CommitmentBytes::from_bytes(record.commitment),
    }
}

/// The registration pair for one of `P`'s funding outputs
/// ([`p_assemble_input`]'s own `(gindex, O)`).
pub(crate) fn owned_p_output(
    record: &shekyl_engine_state::pscan_state::PFundingOutputRecord,
) -> OwnedOutput {
    let input = p_assemble_input(record);
    (input.gindex, input.output_key)
}

/// Every output of a wallet-built transaction, as the tree expects it:
/// `(tx_hash, vout, O)` straight off the signed bytes.
///
/// Empty, with a warning, when the bytes do not parse whole — they are this
/// wallet's own assembly, so that is a defect, and the outputs will still
/// be registered from the scan seal once the persona's scan reaches them.
pub(crate) fn expected_outputs_of(tx_bytes: &[u8]) -> Vec<ExpectedOutput> {
    let mut cursor = tx_bytes;
    let tx = match shekyl_wire::Transaction::read(&mut cursor) {
        Ok(tx) if cursor.is_empty() => tx,
        Ok(_) => {
            tracing::warn!("curve tree: a sealed pending transaction has trailing bytes");
            return Vec::new();
        }
        Err(detail) => {
            tracing::warn!(%detail, "curve tree: a sealed pending transaction does not parse");
            return Vec::new();
        }
    };
    let tx_hash = tx.hash();
    tx.prefix
        .outputs
        .iter()
        .enumerate()
        .map(|(vout, output)| ExpectedOutput {
            tx_hash,
            vout: u64::try_from(vout).expect("a vout index fits u64"),
            output_key: shekyl_curve_tree::OneTimePubkey::from_bytes(output.key),
        })
        .collect()
}

/// The registration pair for an output the scan has just detected.
///
/// The merge will build this output's ledger row from the same two
/// accessors (`TransferDetails::from_wallet_output`), and
/// `merge::tests::a_detection_and_its_ledger_row_name_one_pair` holds the two
/// derivations equal — a pair registered from the detection has to be the
/// pair [`owned_output`] re-offers from the row on every later refresh, or
/// the second would read as a different output.
pub(crate) fn detected_output(detected: &DetectedTransfer) -> OwnedOutput {
    (
        shekyl_curve_tree::Gindex::from_raw(detected.output.wallet_output().index_on_blockchain()),
        shekyl_curve_tree::OneTimePubkey::from_bytes(
            detected.output.wallet_output().key().compress().to_bytes(),
        ),
    )
}

/// Offer the whole set in one actor round-trip ([`CurveTreeHandle::offer_owned`]),
/// between the ingest's rollback and its first fold.
///
/// The release rides the same round-trip and runs only when the set is whole:
/// with a persona seal unreadable, the persona's outputs are missing from the
/// offer and would read as finished with.
pub(crate) async fn curve_tree_offer(
    curve_tree: &CurveTreeHandle,
    set: &OwnedSet,
) -> Result<shekyl_curve_tree::OwnershipSync, RefreshError> {
    let reply = curve_tree
        .offer_owned(
            set.expected.clone(),
            set.outputs.clone(),
            !set.persona_seal_unreadable,
        )
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    note_offer(&reply);
    Ok(reply.sync)
}

/// Log what an offer did: its registration's notes, and a sweep that
/// released anything.
fn note_offer(reply: &OfferReply) {
    note_ownership_sync(&reply.sync);
    if let Some(sweep) = reply
        .sweep
        .filter(|s| s.registrations_dropped > 0 || s.bodies_deleted > 0)
    {
        tracing::info!(
            registrations_dropped = sweep.registrations_dropped,
            bodies_deleted = sweep.bodies_deleted,
            "curve tree: captures no held output needs were swept"
        );
    }
}

/// Log a stale registration and a reconciliation, when the sync reports one.
fn note_ownership_sync(sync: &shekyl_curve_tree::OwnershipSync) {
    if !sync.stale.is_empty() {
        tracing::warn!(
            stale = sync.stale.len(),
            "curve tree: registrations whose key disagrees with the tree; the \
             wallet's view is behind the chain and the rescan will re-offer them"
        );
    }
    if let Some(report) = sync.reconciliation {
        tracing::info!(
            after_drain = sync.after_drain,
            positions_resolved = report.positions_resolved,
            chunks_written = report.chunks_written,
            leaves_rebuilt = report.leaves_rebuilt,
            "curve tree: late registrations reconciled"
        );
    }
}

/// Register `outputs` without replacing the expectation set.
///
/// The refresh offers both through [`curve_tree_offer`]. A probe and the
/// transfer suite's registration pass must leave expectations in place. A
/// stale pair is logged, not an error, and the rescan re-offers the right
/// key. The lib target does not compile these callers.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "pair registration that must not replace expectations; its callers are cfg(test)"
    )
)]
pub(crate) async fn curve_tree_sync_owned(
    curve_tree: &CurveTreeHandle,
    outputs: &[OwnedOutput],
) -> Result<shekyl_curve_tree::OwnershipSync, RefreshError> {
    if outputs.is_empty() {
        return Ok(shekyl_curve_tree::OwnershipSync::default());
    }
    let sync = curve_tree
        .sync_owned(outputs.to_vec())
        .await
        .map_err(|e| map_curve_tree_handle_error(&e))?;
    note_ownership_sync(&sync);
    Ok(sync)
}

/// A ledger row as the offer reads it: its pair, its key image, and
/// `Some(final)` once it is spent (a spend in flight has no height and is
/// not final).
pub(crate) type LedgerRow = (OwnedOutput, Option<KeyImage>, Option<bool>);

/// Whether a spend seen at `spent_at` is final for an offer made at
/// `held_at`, one past the last block the offer has seen (`synced + 1` at
/// load, the result's end on a refresh).
///
/// Final is below every block a reorg can replace. A reorg replaces at most
/// [`shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`] blocks, the
/// chain's reorg depth: the daemon retires the alternatives at or below
/// `tip − depth`, so the block at `tip − depth + 1` is the deepest one a
/// switch still reaches. With the tip at `held_at − 1`, the spend is final
/// once `held_at − spent_at` is past the depth.
fn spend_is_final(held_at: BlockHeight, spent_at: BlockHeight) -> bool {
    held_at.to_raw().saturating_sub(spent_at.to_raw())
        > shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS
}

/// The ledger's rows below `below`, read for an offer made at `held_at`.
///
/// `below` is where the result's range starts, and the ledger is not read
/// at or above it: a row there is one the result re-derives, and so is a
/// spend. A row below the range whose spend the ledger records at or above
/// it is held as spent and not final, whatever the spend's depth at
/// `held_at`. On a reorg the range starts at the fork and runs to the tip,
/// as far past the fork as the wallet was behind, and the merge is about to
/// rewind that spend; whether the new chain spends the output is the
/// result's own observation to judge ([`Engine::owned_outputs`]'s
/// `finished_here`). At load `below` is `held_at`, past every recorded
/// spend.
///
/// The rows are the wallet's own transfers and what releases paid to its
/// exit keys: the tree registers an output by its place and its key, under
/// whichever key set the wallet owns it.
pub(crate) fn ledger_rows(
    ledger: &shekyl_engine_state::LedgerBlock,
    below: BlockHeight,
    held_at: BlockHeight,
) -> Vec<LedgerRow> {
    ledger
        .transfers()
        .iter()
        .chain(ledger.exit_transfers().iter().map(|held| &held.details))
        .filter(|td| td.block_height < below)
        .map(|td| {
            let spent = td.spent.then(|| {
                td.spent_height
                    .is_some_and(|spent_at| spent_at < below && spend_is_final(held_at, spent_at))
            });
            (owned_output(td), td.key_image, spent)
        })
        .collect()
}

/// What an offer reads of the persona: its pending records and its scan
/// state.
struct PersonaSeals<'a> {
    file: &'a shekyl_engine_file::WalletFile,
    wrap: &'a StateWrapKey,
    /// The persona's pending records as the caller read them, or what that
    /// read said when it failed. The load takes the open's one read of the
    /// file ([`PersonaSeals::at_load`]). A refresh reads the records the
    /// stake lifecycle's owner published ([`Engine::pending_records`]):
    /// the owner publishes each save before it hears the save is done, and
    /// it sends a transaction only after that, so a record is here before
    /// its transaction can reach a block.
    pending: Result<Arc<PendingPostBlock>, String>,
}

impl<'a> PersonaSeals<'a> {
    /// The seals as the load reads them, before any stake lifecycle owner
    /// exists: the pending records are those the open read
    /// (`stake_lifecycle/opened.rs`).
    fn at_load(
        file: &'a shekyl_engine_file::WalletFile,
        wrap: &'a StateWrapKey,
        pending_at_open: &PendingAtOpen,
    ) -> Self {
        let pending = pending_at_open
            .published()
            .map_err(|fault| fault.to_string());
        Self {
            file,
            wrap,
            pending,
        }
    }

    /// Every output of every transaction the persona has built and not yet
    /// seen confirmed, from its pending records.
    ///
    /// The records hold the signed transaction bytes, saved before the
    /// first send and retired only on the persona scan's evidence that the
    /// transaction confirmed — about the archival reorg depth after it was
    /// mined, which is when its outputs appear in the scan seal as funding
    /// records. So an expectation lives exactly as long as the tree needs
    /// it, and nothing new is persisted.
    ///
    /// Every output of each is offered, not a chosen subset: a bond post's
    /// and a claim's outputs all go to the persona's base, a release's
    /// return to it, and a drain's go to the persona (its change) or to the
    /// principal (its payment) — all this wallet's. The principal's are
    /// also found by its own scan, and a pair offered twice is one pair.
    ///
    /// A record whose bytes do not parse is skipped, not fatal: the bytes
    /// were this wallet's own assembly, so that is a defect to log, and
    /// the output is still registered from the scan seal later. Records
    /// that could not be read are `None`, as for [`Self::funding_outputs`].
    fn expected_outputs(&self) -> Option<Vec<ExpectedOutput>> {
        let block = match &self.pending {
            Ok(block) => block,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "curve tree: the persona's pending records could not be \
                     read; the outputs of its unconfirmed transactions are \
                     not expected, and nothing is swept, until they read"
                );
                return None;
            }
        };
        let pending = block
            .posts()
            .iter()
            .map(|p| p.tx_bytes.as_slice())
            .chain(block.claims().iter().map(|c| c.tx_bytes.as_slice()))
            .chain(block.drains().iter().map(|d| d.tx_bytes.as_slice()))
            .chain(block.releases().iter().map(|r| r.tx_bytes.as_slice()));
        let mut expected = Vec::new();
        for bytes in pending {
            expected.extend(expected_outputs_of(bytes));
        }
        Some(expected)
    }

    /// `P`'s held funding outputs, from its sealed scan state.
    ///
    /// The seal's funding set is already unspent-only — the scan prunes a
    /// record when it sees the spend (`PScanState::funding_outputs`) — so it
    /// is offered whole. An absent seal is a wallet that has never scanned
    /// as `P`, and is empty.
    ///
    /// A seal that cannot be opened or decoded is **logged and read as
    /// empty**, which is the opposite of every staking read and deliberate.
    /// Those reads decide what the wallet tells its user it holds, so they
    /// fail closed; this one decides what the tree holds served. Missing it
    /// leaves `P`'s outputs unregistered, so `P`'s spends wait as still
    /// syncing, and the offer is not whole, so nothing is swept, until the
    /// seal reads again. Failing instead would stop the principal's open and
    /// refresh on the state of `P`'s file, and the principal does not depend
    /// on `P`.
    ///
    /// `None` is that case, so the caller can say so ([`OwnedSet::report`]);
    /// the user's own view of it is the staking read, which opens the same
    /// file the same way and fails closed.
    ///
    /// Small synchronous file I/O, once per offer, of the same class as the
    /// staking reads' own opens.
    fn funding_outputs(&self) -> Option<Vec<OwnedOutput>> {
        let sealed = self
            .file
            .open_pscan_state(self.wrap.as_bytes())
            .map_err(|e| e.to_string())
            .and_then(|body| {
                body.map(|bytes| {
                    shekyl_engine_state::pscan_state::PScanState::from_postcard_bytes(&bytes)
                        .map_err(|e| e.to_string())
                })
                .transpose()
            });
        match sealed {
            Ok(Some(state)) => Some(state.funding_outputs().iter().map(owned_p_output).collect()),
            Ok(None) => Some(Vec::new()),
            Err(detail) => {
                tracing::warn!(
                    %detail,
                    "curve tree: the persona scan seal could not be read; its \
                     funding outputs are not registered, and nothing is swept, \
                     until it reads"
                );
                None
            }
        }
    }
}

impl OwnedSet {
    /// What the persisted state names: the ledger `rows` still held, then
    /// `P`'s funding outputs and the persona's expectations from its seals.
    ///
    /// A row leaves the set once it is flagged spent and final, or once
    /// `finished` says its key image's spend is final. The one derivation
    /// the load step and every refresh make ([`held_at_load`],
    /// [`Engine::owned_outputs`]), so the two cannot name the wallet's
    /// outputs two ways.
    fn from_persisted(
        rows: Vec<LedgerRow>,
        finished: impl Fn(&KeyImage) -> bool,
        seals: &PersonaSeals<'_>,
    ) -> Self {
        let mut outputs: Vec<OwnedOutput> = rows
            .into_iter()
            .filter(|(_, ki, flagged)| {
                flagged != &Some(true) && !ki.as_ref().is_some_and(&finished)
            })
            .map(|(pair, _, _)| pair)
            .collect();
        // The pending seal before the scan seal, in the order the persona
        // writes them (`PendingPostBlock`'s removal-ordering contract): a
        // record retired between the two reads has its outputs in the scan
        // seal by then, so nothing falls between.
        let expected = seals.expected_outputs();
        let persona = seals.funding_outputs();
        let persona_seal_unreadable = expected.is_none() || persona.is_none();
        outputs.extend(persona.unwrap_or_default());
        Self {
            outputs,
            expected: expected.unwrap_or_default(),
            persona_seal_unreadable,
        }
    }
}

/// What the wallet holds when it loads, from its persisted state alone: every
/// ledger row not spent and final at the ledger's synced height, and the
/// persona's funding outputs and expectations from its seals.
///
/// The set [`load_ownership`] offers. A load has no scan result, so this is
/// [`Engine::owned_outputs`]'s derivation with nothing layered on it: the
/// ledger's rows, all of them below the height after its synced one, read
/// at that height.
fn held_at_load(ledger: &shekyl_engine_state::WalletLedger, seals: &PersonaSeals<'_>) -> OwnedSet {
    // The height a refresh's result would start at, as the merge reads it:
    // genesis when nothing is scanned. A tip at the last representable
    // height, which no chain reaches, saturates there.
    let held_at = ledger.ledger.height().map_or(BlockHeight::ZERO, |tip| {
        tip.saturating_add(shekyl_types::BlockCount::ONE)
    });
    let rows = ledger_rows(&ledger.ledger, held_at, held_at);
    OwnedSet::from_persisted(rows, |_| false, seals)
}

/// The load step: derive what the wallet holds from its persisted state
/// and offer it to the curve-tree client, before the client's actor exists
/// (Rick, 2026-12-06).
///
/// The client keeps its registry in memory and resumes with none, so this is
/// where the wallet's outputs become served: each held output registers after
/// its drain and [`shekyl_curve_tree::CurveTreeClient::reconcile_captures`]
/// resolves its position against the captures the store kept, rebuilding
/// only a chunk that is missing. The spend-ready set a send and the balance
/// read is derived here; every refresh updates it, and none creates it.
/// [`Engine::assemble`](crate::engine::Engine) calls this for every path that
/// loads a wallet, a new one included.
///
/// It is also the sweep's first complete offer, and it is whole only when
/// the persisted state can name everything the store may hold captures for:
///
/// - both persona seals read ([`OwnedSet::persona_seal_unreadable`]);
/// - the tree has not ingested past the ledger's synced height. A process
///   that ended between a block's tree commit and the ledger's save leaves
///   the tree ahead, holding captures for outputs only the rescan of those
///   blocks will name.
///
/// Short of either, nothing is swept until a refresh offers the whole set.
///
/// # Errors
///
/// The client's own: a poisoned client, a store read or write the
/// reconciliation or the sweep needs, a recomputed chunk that disagrees with
/// a stored one, drift between the client's two views. The open reports each
/// as the store fault it is ([`shekyl_curve_tree::ClientError::open_fault`]).
pub(crate) fn load_ownership(
    client: &mut shekyl_curve_tree::CurveTreeClient,
    ledger: &shekyl_engine_state::WalletLedger,
    file: &shekyl_engine_file::WalletFile,
    wrap: &StateWrapKey,
    pending_at_open: &PendingAtOpen,
) -> Result<OfferReply, shekyl_curve_tree::ClientError> {
    let set = held_at_load(ledger, &PersonaSeals::at_load(file, wrap, pending_at_open));
    // A tree that ingested a block the ledger never scanned is ahead.
    let synced = ledger.ledger.height();
    let tree_within_ledger = client
        .ingested_tip_height()
        .is_none_or(|tip| synced.is_some_and(|synced| tip <= synced));
    let whole = !set.persona_seal_unreadable && tree_within_ledger;
    if !tree_within_ledger {
        tracing::info!(
            "curve tree: the tree is ahead of the wallet's saved height; nothing is \
             swept until a refresh rescans those blocks"
        );
    }
    let reply = OfferOwned {
        expected: set.expected,
        outputs: set.outputs,
        whole,
    }
    .apply(client)?;
    note_offer(&reply);
    Ok(reply)
}

#[allow(private_bounds)]
impl<
        S: EngineSignerKind,
        D: DaemonEngine,
        E: super::traits::EconomicsEngine,
        R: super::traits::RefreshEngine,
        P: super::traits::PendingTxEngine,
    > Engine<S, D, LedgerHandle, E, R, P>
{
    /// Every output the wallet will hold once `result` has merged, as
    /// registration pairs, for the ingest of that same result; and every
    /// ledger output it has finished with, for the tree to release.
    ///
    /// [`held_at_load`]'s derivation, with the result layered on:
    ///
    /// 1. **The ledger's transfers below the result's range.** A row at or
    ///    above the range start is one this result re-derives — the range
    ///    starts at the fork on a reorg, and one past the ledger's height
    ///    otherwise — so offering it would register a pair the merge is
    ///    about to rewind.
    /// 2. **`P`'s held funding outputs** ([`PersonaSeals::funding_outputs`]).
    /// 3. **What `result` detected.** These are not in the ledger yet — the
    ///    merge follows the ingest — and they are the outputs the fold is
    ///    about to reach.
    ///
    /// **Held until the spend is final.** A ledger output or detection stays
    /// in the offer while it is unspent, and after it is spent until no
    /// reorg can replace the spend's block (`spend_is_final`: below the
    /// deepest of the last [`shekyl_curve_tree::SEGMENT_FREEZE_REORG_MARGIN_BLOCKS`]
    /// blocks the result has seen), because a reorg that does makes it
    /// spendable again and its captures are what it would spend with. Past
    /// that it leaves the offer, and the tree's sweep deletes its
    /// captures (Rick, 2026-12-04: spent rows dropped at confirmed depth).
    /// A spend in flight has no height and is held, and so is a spend the
    /// ledger records at or above the range start, which the result
    /// re-derives as it does a row there (`ledger_rows`). "Spent" is read
    /// against this result too: a ledger row the merge has not yet flagged, or a
    /// detection, whose key image the result saw spent, is judged by the
    /// height the result saw it at. The result's key images are every input
    /// in its range, unfiltered, so the test is made the other way round: the
    /// wallet's own key images (ledger rows and detections, a small set) are
    /// collected once, and the result's list is walked once against them —
    /// linear in the result, never the product.
    ///
    /// `P`'s funding outputs need no such test: the persona's scan prunes a
    /// record when it sees the spend, and it reads only blocks its reorg
    /// depth behind the tip, so a record leaves the offer once its spend is
    /// that deep, which covers the margin (the assertion above [`OwnedSet`]'s
    /// impl).
    ///
    /// Sent whole on every refresh. A re-offer of a held pair is
    /// `AlreadyHeld` and costs a map lookup, and sending it every time is
    /// what keeps the tree's view of ownership from drifting. A whole offer
    /// is also the tree's sweep: it keeps exactly the captures the offered
    /// and expected outputs need and deletes the rest
    /// ([`shekyl_curve_tree::CurveTreeClient::sweep_captures`]), which is
    /// how a spent output's captures go (Rick, 2026-12-05).
    ///
    /// The ledger's rows come from one question to the ledger owner, before
    /// the seal is opened: nothing here needs the two reads to be one
    /// instant — a pair missed by a moment is offered by the next refresh.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub(crate) async fn owned_outputs(
        &self,
        result: &ScanResult,
    ) -> Result<OwnedSet, LedgerStopped> {
        let range_start = result.processed_height_range.start;
        let held_at = result.processed_height_range.end;
        let rows = self.ledger.ownership_rows(range_start, held_at).await?;
        // The spends this result observed of what is being offered, with the
        // height each was seen at.
        let own: BTreeSet<KeyImage> = rows
            .iter()
            .filter_map(|(_, ki, _)| *ki)
            .chain(result.new_transfers.iter().map(|d| *d.output.key_image()))
            .collect();
        let spent_here: BTreeMap<KeyImage, BlockHeight> = result
            .spent_key_images
            .iter()
            .filter(|observed| own.contains(&observed.key_image))
            .map(|observed| (observed.key_image, observed.block_height))
            .collect();
        let finished_here = |ki: &KeyImage| {
            spent_here
                .get(ki)
                .is_some_and(|spent_at| spend_is_final(held_at, *spent_at))
        };

        let seals = PersonaSeals {
            file: &self.persistence,
            wrap: self.state_wrap_key(),
            pending: self.pending_records().map_err(|error| error.to_string()),
        };
        let mut set = OwnedSet::from_persisted(rows, finished_here, &seals);
        set.outputs.extend(
            result
                .new_transfers
                .iter()
                .filter(|detected| !finished_here(detected.output.key_image()))
                .map(detected_output),
        );
        // Every output of a release this result carries for the exit-key
        // scan. Which of them the exit keys own is the key owner's to say,
        // at the merge, after the tree has passed these blocks; so all of
        // them are offered now, by their public place and key. The next
        // refresh offers only the rows the merge kept, and the tree drops
        // the rest with its sweep.
        set.outputs.extend(
            result
                .exit_releases
                .iter()
                .flat_map(|release| release.candidates.outputs())
                .map(|(gindex, key)| {
                    (
                        shekyl_curve_tree::Gindex::from_raw(gindex),
                        shekyl_curve_tree::OneTimePubkey::from_bytes(key),
                    )
                }),
        );
        Ok(set)
    }
}

#[cfg(test)]
#[path = "ownership_tests.rs"]
mod tests;

// Sibling of `tests`: the path sits beside this file, and the harness is `tests::`.
#[cfg(test)]
#[path = "ownership_expected.rs"]
mod expected_outputs;
