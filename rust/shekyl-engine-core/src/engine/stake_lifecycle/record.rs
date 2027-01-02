// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persisted record and the state, each made from the other
//! (`STAKE_LIFECYCLE.md` `SLO-3`, §6.0 "Spawn" step 1).
//!
//! The owner decodes the record into the state once, at `L1`, and encodes the
//! state into it at every save. An in-flight stage is encoded as the saved
//! stage its row in §5.2 names, so after a restart it resumes from there.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    PendingDrain, PendingEmissionClaim, PendingPostBlock, PendingPostParts, PendingPostState,
    PendingRelease,
};
use shekyl_types::{BlockCount, PCanonicalId, PSlot};

use super::event::Tick;
use super::serving::{serving_at_load, ServingAtLoad};
use super::state::{
    AfterPost, Counters, Drained, Heard, Kind, Open, OpenStake, Persona, Record, Sealed, SentPost,
    Stage, State, Wallet,
};

/// What `L1` carries besides the file: the ledger's and the scan's facts
/// the spawn task asked for (§6.0 "Spawn"), so the handler asks nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoadFacts {
    /// The ledger's bonded slots, each with its persona.
    pub(crate) bonded: BTreeMap<PSlot, PCanonicalId>,
    /// The ledger's stops, among the bonded slots.
    pub(crate) stopped: BTreeSet<PSlot>,
    /// The scan's pending releases: personas whose release confirmed.
    pub(crate) released: BTreeSet<PCanonicalId>,
    /// The personas the saved scan holds a retired record for: the scan's
    /// record of a retirement the owner ordered, read back so the owner can
    /// finish one a crash interrupted (`C6`). Not chain evidence. The
    /// scan's prune drops a retired persona's pending release, so this is
    /// read before [`Self::released`] and [`Self::stopped`].
    pub(crate) retired: BTreeSet<PCanonicalId>,
    /// The session's reorg depth.
    pub(crate) reorg_depth: BlockCount,
}

/// Why the file and the facts do not make a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LoadError {
    /// Two stakes in the file name one slot.
    #[error("the pending file holds two stakes for one slot")]
    SlotTwice,
    /// A record names a persona with no stake and no bond.
    #[error("the pending file holds a record for a persona the wallet does not hold")]
    UnknownPersona,
    /// Two records of one kind name one persona.
    #[error("the pending file holds two records of one kind for one persona")]
    RecordTwice,
    /// Two reservations in the file hold one output (`Disjoint
    /// reservations`): two records, or a record and a stake's funding.
    #[error("the pending file reserves one output twice")]
    ReservedTwice,
}

/// The persona a signed post in the file has serving, when the chain names
/// none ([`serving_at_load`]).
///
/// A persona begins serving at its due, before its post is signed, and
/// serves until the post confirms or ends: the post leaves only while its
/// onion is up (`SINGLE_STAKE_ENTRY.md` SV-Q4), and a stake due after it
/// waits for it to stop (SV-Q7). The chain names a persona to serve only
/// once its post is found, so across a restart the signed post is what says
/// its persona serves. A post the ledger holds a stop or a release for does
/// not: its confirmation lands there, and it never serves (`AfterPost`).
/// One persona serves (§6.6): the lowest slot.
fn posting_slot(
    personas: &BTreeMap<PSlot, Persona>,
    after_post: &BTreeMap<PSlot, AfterPost>,
) -> Option<PSlot> {
    personas.iter().find_map(|(slot, persona)| {
        let posting = matches!(persona.stage, Stage::Unsent(_) | Stage::Sent(_));
        (posting && !after_post.contains_key(slot)).then_some(*slot)
    })
}

/// Whether the persona `id` at `slot` may be the one that serves at a load
/// (`serving.rs`): the scan matched its bond with no Release since, no
/// retired record names it, and the file does not hold its serving ended
/// (an ended plan, a slashed exit, or either drained). The owner ends a
/// slashed persona's serving in the session, and a load keeps it ended.
fn bond_live(
    personas: &BTreeMap<PSlot, Persona>,
    facts: &LoadFacts,
    snapshot: &Tick,
    slot: PSlot,
    id: &PCanonicalId,
) -> bool {
    let ended = personas.get(&slot).is_some_and(|persona| {
        matches!(
            persona.stage,
            Stage::Ended(_) | Stage::Slashed(_) | Stage::Drained(_)
        )
    });
    snapshot.scan.bond_live(id)
        && !facts.released.contains(id)
        && !facts.retired.contains(id)
        && !snapshot.retired.contains(id)
        && !ended
}

/// Put the persona `id` at `slot`, in `stage`; a slot holds one.
fn put(
    personas: &mut BTreeMap<PSlot, Persona>,
    slot: PSlot,
    id: PCanonicalId,
    stage: Stage,
) -> Result<(), LoadError> {
    if personas.contains_key(&slot) {
        return Err(LoadError::SlotTwice);
    }
    personas.insert(
        slot,
        Persona {
            id,
            stage,
            park: None,
            claims_read: None,
            reading: None,
            zero_kept: None,
            release_wait: None,
        },
    );
    Ok(())
}

/// What the pending file alone decodes to, before the ledger's and the
/// scan's facts: the open stake, each stake the file holds as a persona,
/// and each sealed record under the persona it names.
pub(super) struct FromFile {
    open: Open,
    next: Counters,
    personas: BTreeMap<PSlot, Persona>,
    sealed: BTreeMap<(PCanonicalId, Kind), Record>,
    outcomes: Vec<shekyl_engine_state::pending_post_block::StakingOutcome>,
}

/// Decode `block` alone, and refuse what the file alone shows: two stakes
/// for one slot, two records of one kind for one persona, and one output
/// reserved twice. The open runs this on the file it read
/// (`super::opened`), and every load runs it first ([`decode`]), so a rule
/// of the file has this one copy. A record whose persona only the ledger
/// can name is the load's to judge.
pub(super) fn decode_file(block: PendingPostBlock) -> Result<FromFile, LoadError> {
    let PendingPostParts {
        unfunded,
        plans,
        ended_plans,
        slashed_exits,
        posts,
        claims,
        drains,
        releases,
        outcomes,
    } = block.into_parts();

    let mut next = Counters::default();
    let open = match unfunded {
        Some(stake) => Open::Gathering(OpenStake {
            stake,
            opening: next.opening(),
            approved: false,
            need: None,
        }),
        None => Open::None,
    };

    let mut personas: BTreeMap<PSlot, Persona> = BTreeMap::new();
    for plan in plans {
        let (slot, id) = (plan.p_slot, plan.persona);
        let stage = if plan.funding_gindexes.is_empty() {
            Stage::Unresolved {
                plan,
                funding: None,
                resent: false,
            }
        } else {
            Stage::Planned(plan)
        };
        put(&mut personas, slot, id, stage)?;
    }
    for post in posts {
        let (slot, id) = (post.p_slot, post.persona);
        let stage = match post.state {
            PendingPostState::Pending => Stage::Unsent(post),
            PendingPostState::Dispatched { .. } => Stage::Sent(SentPost {
                post,
                heard: Heard::Unjudged,
            }),
        };
        put(&mut personas, slot, id, stage)?;
    }
    for ended in ended_plans {
        let (slot, id) = (ended.p_slot, ended.persona);
        put(&mut personas, slot, id, Stage::Ended(ended))?;
    }
    for exit in slashed_exits {
        let (slot, id) = (exit.p_slot, exit.persona);
        put(&mut personas, slot, id, Stage::Slashed(exit))?;
    }
    let mut records = BTreeMap::new();
    let sealed = claims
        .into_iter()
        .map(|c| (Kind::Claim, sealed_claim(c)))
        .chain(drains.into_iter().map(|d| (Kind::Drain, sealed_drain(d))))
        .chain(
            releases
                .into_iter()
                .map(|r| (Kind::Release, sealed_release(r))),
        );
    for (kind, sealed) in sealed {
        if records
            .insert((sealed.persona, kind), Record::Sealed(sealed))
            .is_some()
        {
            return Err(LoadError::RecordTwice);
        }
    }

    // The owner reserves an output once, and every round's start rests on
    // that: a file that reserves one twice is not one it wrote.
    let mut held = BTreeSet::new();
    if !super::rules::reservations(&records, &personas).all(|gindex| held.insert(gindex)) {
        return Err(LoadError::ReservedTwice);
    }

    Ok(FromFile {
        open,
        next,
        personas,
        sealed: records,
        outcomes,
    })
}

/// Decode `block` and `facts` into the state, before the snapshot pass,
/// and read who serves (`serving.rs`).
pub(super) fn decode(
    block: PendingPostBlock,
    facts: &LoadFacts,
    snapshot: &Tick,
) -> Result<(State, ServingAtLoad), LoadError> {
    let FromFile {
        open,
        next,
        mut personas,
        sealed,
        outcomes,
    } = decode_file(block)?;

    let mut after_post = BTreeMap::new();
    for (slot, id) in &facts.bonded {
        // The scan holds a retired record for it: the owner ordered its
        // retirement and a crash came before the ledger's. Its pending
        // release went with the scan's prune, so this is read first (`C6`
        // finishes it).
        if facts.retired.contains(id) {
            if !personas.contains_key(slot) {
                put(&mut personas, *slot, *id, Stage::Drained(Drained::Released))?;
            }
            continue;
        }
        let after = if facts.released.contains(id) {
            Some(AfterPost::Exited)
        } else if facts.stopped.contains(slot) {
            Some(AfterPost::Stopped)
        } else {
            None
        };
        if personas.contains_key(slot) {
            // A post the scan has not matched yet: the snapshot pass moves
            // it, to where the ledger says.
            if let Some(after) = after {
                after_post.insert(*slot, after);
            }
            continue;
        }
        let stage = match after {
            Some(AfterPost::Exited) => Stage::Exited,
            Some(AfterPost::Stopped) => Stage::Stopped,
            None => Stage::Bonded,
        };
        put(&mut personas, *slot, *id, stage)?;
    }

    // An ended plan or a slashed exit the scan retired waits only for the
    // ledger's retirement (`C6`).
    for persona in personas.values_mut() {
        if !facts.retired.contains(&persona.id) {
            continue;
        }
        let stage = std::mem::replace(&mut persona.stage, Stage::Drained(Drained::Released));
        persona.stage = match stage {
            Stage::Ended(ended) => Stage::Drained(Drained::Plan(ended)),
            Stage::Slashed(exit) => Stage::Drained(Drained::Slashed(exit)),
            other => other,
        };
    }

    // The chain's serving persona, or with none the one a signed post
    // names: it served at its post's due.
    let serving = serving_at_load(&facts.bonded, &facts.stopped, |slot, id| {
        bond_live(&personas, facts, snapshot, slot, id)
    });
    let active = serving
        .slot()
        .or_else(|| posting_slot(&personas, &after_post));

    let slot_of: BTreeMap<PCanonicalId, PSlot> =
        personas.iter().map(|(slot, p)| (p.id, *slot)).collect();
    // Each record goes under its persona's slot. The file holds one of a
    // kind for a persona ([`decode_file`]), and a persona has one slot.
    let mut records = BTreeMap::new();
    for ((persona, kind), record) in sealed {
        let slot = *slot_of.get(&persona).ok_or(LoadError::UnknownPersona)?;
        records.insert((slot, kind), record);
    }

    let state = State {
        open,
        personas,
        records,
        wallet: Wallet {
            active,
            outcomes,
            synced: snapshot.scan.frontier(),
            tip: snapshot.tip,
            reorg_depth: facts.reorg_depth,
            after_post,
        },
        save: None,
        next,
        closed: false,
    };
    Ok((state, serving))
}

fn sealed_claim(c: PendingEmissionClaim) -> Sealed {
    let PendingEmissionClaim {
        persona,
        tx_bytes,
        spent_gindexes,
        state,
        reference_height,
        terminal,
    } = c;
    Sealed {
        persona,
        tx_bytes,
        gindexes: spent_gindexes,
        state,
        reference_height,
        terminal,
        heard: None,
    }
}

fn sealed_drain(d: PendingDrain) -> Sealed {
    let PendingDrain {
        persona,
        tx_bytes,
        funding_gindexes,
        state,
        reference_height,
        terminal,
    } = d;
    Sealed {
        persona,
        tx_bytes,
        gindexes: funding_gindexes,
        state,
        reference_height,
        terminal,
        heard: None,
    }
}

fn sealed_release(r: PendingRelease) -> Sealed {
    let PendingRelease {
        persona,
        tx_bytes,
        funding_gindexes,
        state,
        reference_height,
        terminal,
    } = r;
    Sealed {
        persona,
        tx_bytes,
        gindexes: funding_gindexes,
        state,
        reference_height,
        terminal,
        heard: None,
    }
}

/// Encode the state into the record a save seals.
pub(super) fn encode(state: &State) -> PendingPostBlock {
    let mut parts = PendingPostParts {
        unfunded: match &state.open {
            Open::None => None,
            Open::Gathering(open) | Open::Building { stake: open, .. } => Some(open.stake.clone()),
        },
        outcomes: state.wallet.outcomes.clone(),
        ..PendingPostParts::default()
    };
    for persona in state.personas.values() {
        match &persona.stage {
            Stage::Unresolved { plan, .. } | Stage::Planned(plan) | Stage::Proving { plan, .. } => {
                parts.plans.push(plan.clone());
            }
            Stage::Unsent(post)
            | Stage::Resigning { post, .. }
            | Stage::Sent(SentPost { post, .. }) => {
                parts.posts.push(post.clone());
            }
            Stage::Ended(ended) | Stage::Drained(Drained::Plan(ended)) => {
                parts.ended_plans.push(ended.clone());
            }
            Stage::Slashed(exit) | Stage::Drained(Drained::Slashed(exit)) => {
                parts.slashed_exits.push(exit.clone());
            }
            // The ledger and the scan hold these.
            Stage::Bonded | Stage::Stopped | Stage::Exited | Stage::Drained(Drained::Released) => {}
        }
    }
    for ((_, kind), record) in &state.records {
        let Record::Sealed(sealed) = record else {
            // A round in flight is not saved; it resumes as `R0`.
            continue;
        };
        let Sealed {
            persona,
            tx_bytes,
            gindexes,
            state: dispatch,
            reference_height,
            terminal,
            heard: _,
        } = sealed.clone();
        match kind {
            Kind::Claim => parts.claims.push(PendingEmissionClaim {
                persona,
                tx_bytes,
                spent_gindexes: gindexes,
                state: dispatch,
                reference_height,
                terminal,
            }),
            Kind::Drain => parts.drains.push(PendingDrain {
                persona,
                tx_bytes,
                funding_gindexes: gindexes,
                state: dispatch,
                reference_height,
                terminal,
            }),
            Kind::Release => parts.releases.push(PendingRelease {
                persona,
                tx_bytes,
                funding_gindexes: gindexes,
                state: dispatch,
                reference_height,
                terminal,
            }),
        }
    }
    PendingPostBlock::from_parts(parts)
}
