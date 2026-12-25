// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Step 3 of the send-journal reconciler.
//!
//! The confirm edge has already run. This pass reads the carried inputs
//! once and does two jobs that share that reading:
//!
//! - A row still locking its inputs, which the confirm edge can never
//!   reach, leaves the held projection. A foreign spend is evidence
//!   ([`SendJournalBlock::mark_presumed_dead`]). No input in the ledger,
//!   once the scan has passed the dispatch height, is the absence of
//!   evidence ([`SendJournalBlock::mark_out_of_view`]).
//! - A row already out of view, whose coins the ledger holds again,
//!   re-enters the state it left ([`SendJournalBlock::note_inputs_visible`]).
//!   Absence keeps it out of view. The end date is not read here: while
//!   the coins are unseen it is not evidence, and a row this pass restores
//!   to a locking state meets the end step afterwards.
//!
//! [`CarriedView`] is this pass's reading. The read-side standing that
//! answers a user ("are these coins free?") is a different classification
//! and lives with that answer. One input present is visible here even
//! when another is absent; releasing on "some input is gone" would drop a
//! live self-link defence. One input still present always resolves: this
//! send confirms and that key image matches, the watchdog horizon
//! releases it, or a foreign transaction takes the input. A spend of a
//! replayed input cannot sit below the scan floor: the input was funded
//! at or above the floor, and its spend is later still.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_types::BlockHeight;

use crate::ledger_block::{KeySet, LedgerBlock};
use crate::send_journal_block::{CoinsReturn, SendJournalBlock, SendState};

/// What the ledger holds of one row's carried inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CarriedView {
    /// Another transaction spent at least one carried input.
    Superseded,
    /// The ledger holds none of them. An empty input list is this: the
    /// row claims nothing a later scan can return.
    Absent,
    /// At least one is present, and none was spent by another transaction.
    Visible,
}

/// Which edge the row is on. The two sets are disjoint: an out-of-view
/// row locks nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowEdge {
    /// Still locking its carried inputs. Forward only.
    Locking,
    /// Already out of view. Return only.
    Unseen,
}

/// One candidate, copied out of the row so the pass can mutate afterwards.
struct Candidate {
    txid: [u8; 32],
    edge: RowEdge,
    gindexes: Vec<u64>,
    /// The key set the inputs are owned under: the one list read for them.
    signer: KeySet,
    dispatched_at: BlockHeight,
}

/// The transition this pass will apply, decided before any row changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transition {
    PresumedDead,
    OutOfView,
    Returned(CoinsReturn),
}

/// Apply step 3. `ledger` and `send_journal` are the two blocks the
/// caller split out of the wallet ledger.
pub(crate) fn apply(ledger: &LedgerBlock, send_journal: &mut SendJournalBlock) {
    let candidates = candidates(send_journal);
    if candidates.is_empty() {
        return;
    }
    let evidence = input_evidence(ledger, &candidates);
    let synced = ledger.height();
    let transitions: Vec<([u8; 32], Transition)> = candidates
        .iter()
        .filter_map(|candidate| {
            transition(candidate, view_of(candidate, &evidence), synced)
                .map(|step| (candidate.txid, step))
        })
        .collect();
    for (txid, step) in transitions {
        match step {
            Transition::PresumedDead => send_journal.mark_presumed_dead(&txid),
            Transition::OutOfView => send_journal.mark_out_of_view(&txid),
            Transition::Returned(found) => send_journal.note_inputs_visible(&txid, found),
        }
    }
}

fn candidates(send_journal: &SendJournalBlock) -> Vec<Candidate> {
    send_journal
        .rows
        .iter()
        .filter_map(|(txid, row)| {
            let edge = if row.is_in_flight() {
                RowEdge::Locking
            } else if matches!(row.state, SendState::OutOfView { .. }) {
                RowEdge::Unseen
            } else {
                return None;
            };
            Some(Candidate {
                txid: *txid,
                edge,
                gindexes: row.inputs.iter().map(|input| input.gindex).collect(),
                signer: row.signer,
                dispatched_at: row.dispatched_at_height,
            })
        })
        .collect()
}

/// What the ledger holds of one carried input, named by the key set it
/// is owned under and its global index.
type Evidence = BTreeMap<(KeySet, u64), Option<[u8; 32]>>;

/// `(key set, gindex) → the txid that spent it`, for the carried inputs
/// the candidates name. Key presence is "the input is in the ledger".
/// Each candidate's inputs are read from its own key set's list and from
/// no other ([`LedgerBlock::outputs_of`]).
fn input_evidence(ledger: &LedgerBlock, candidates: &[Candidate]) -> Evidence {
    let mut wanted: BTreeMap<KeySet, BTreeSet<u64>> = BTreeMap::new();
    for candidate in candidates {
        wanted
            .entry(candidate.signer)
            .or_default()
            .extend(candidate.gindexes.iter().copied());
    }
    let mut evidence = BTreeMap::new();
    for (signer, gindexes) in wanted {
        for transfer in ledger.outputs_of(signer) {
            let gindex = transfer.global_output_index.to_raw();
            if gindexes.contains(&gindex) {
                evidence.insert(
                    (signer, gindex),
                    transfer
                        .spending_tx_hash
                        .as_ref()
                        .map(|hash| hash.to_bytes()),
                );
            }
        }
    }
    evidence
}

fn view_of(candidate: &Candidate, evidence: &Evidence) -> CarriedView {
    let mut any_present = false;
    for gindex in &candidate.gindexes {
        let Some(held) = evidence.get(&(candidate.signer, *gindex)) else {
            continue;
        };
        any_present = true;
        if held.is_some_and(|spender| spender != candidate.txid) {
            return CarriedView::Superseded;
        }
    }
    if any_present {
        CarriedView::Visible
    } else {
        CarriedView::Absent
    }
}

fn transition(
    candidate: &Candidate,
    view: CarriedView,
    synced: Option<BlockHeight>,
) -> Option<Transition> {
    match (candidate.edge, view) {
        (RowEdge::Locking, CarriedView::Superseded) => Some(Transition::PresumedDead),
        // The height guard is what keeps a rescan that is still replaying
        // from reading as "gone." It does not apply to a row already out
        // of view: that row left only after the guard had passed.
        (RowEdge::Locking, CarriedView::Absent)
            if synced.is_some_and(|synced| synced >= candidate.dispatched_at) =>
        {
            Some(Transition::OutOfView)
        }
        (RowEdge::Unseen, CarriedView::Superseded) => {
            Some(Transition::Returned(CoinsReturn::SpentElsewhere))
        }
        (RowEdge::Unseen, CarriedView::Visible) => Some(Transition::Returned(CoinsReturn::Present)),
        // Visible while locking: the confirm edge can still fire, or one
        // input is still the self-link defence. Absent before the dispatch
        // height: the replay has not arrived. Absent while unseen: the
        // coins have not come back, and an empty input list never will.
        (RowEdge::Locking, CarriedView::Visible | CarriedView::Absent)
        | (RowEdge::Unseen, CarriedView::Absent) => None,
    }
}
