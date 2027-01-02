// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stake engine hosts the stake lifecycle's owner (`STAKE_LIFECYCLE.md`
//! §3, §6.0 "Spawn").
//!
//! The persona scan's feed (`pscan/owner_feed.rs`) loads the owner at the
//! scan's start and hands the loaded host here ([`HostOwner`]); every
//! sweep is a tick ([`OwnerTick`]). A user's ask reaches the owner through
//! [`OwnerAsk`] and is answered by it once. The close is `L2`
//! ([`OwnerClose`]); a closed owner takes no more events, so the next scan
//! start after a close that did not finish hosts a new one, loaded from
//! the records the closed one last wrote.
//!
//! What the pending file holds is published on the engine's watch
//! ([`StakeEngine::written`]) from the engine's spawn: the records the
//! wallet's open read (`stake_lifecycle/opened.rs`), then each record the
//! owner's saves wrote. The owner's load, the staking read, the stake
//! request and an open stake's gather take it from there. Nothing reads
//! the file after the open.
//!
//! A load that fails is kept with its cause ([`OwnerLoadFailed`]) until an
//! owner is hosted, and an ask with no owner to answer it is refused with
//! that cause, never as a wallet not yet synced.

use std::sync::Arc;

use kameo::message::{Context, Message};
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::BlockCount;
use tokio::sync::oneshot;

use super::super::owner_world::OwnerWorld;
use super::super::stake_lifecycle::{
    AskId, Effect, Host, Reply, StakeRecordsFault, Tick, WorldEvent,
};
use super::owner::Owner;
use super::StakeEngine;

/// What the pending file holds, as the staking read sees it: the records
/// the wallet's open read, then each the owner's saves wrote. The open's
/// fault when it read none: no owner loads in that session, so no save
/// replaces it.
pub(crate) type Written = Result<Arc<PendingPostBlock>, StakeRecordsFault>;

/// Why no owner is loaded, when a load failed: the open's read of the
/// pending file, or the last load at a scan start or a sweep. `None` while
/// an owner is hosted, and before any load has been tried.
pub(crate) type Unloaded = Option<StakeRecordsFault>;

/// Host the owner the feed loaded. `effects` are those its load returned.
pub(crate) struct HostOwner {
    pub(crate) host: Host,
    pub(crate) effects: Vec<Effect>,
    pub(crate) world: Arc<dyn OwnerWorld>,
}

impl Message<HostOwner> for StakeEngine {
    /// Whether this owner is now hosted: `false` when an open owner already
    /// is, which the feed then ticks.
    type Reply = bool;

    async fn handle(&mut self, msg: HostOwner, ctx: &mut Context<Self, Self::Reply>) -> bool {
        if let Some(mut closed) = self.owner.take() {
            if !closed.host.closed() {
                self.owner = Some(closed);
                return false;
            }
            // A close that did not finish left its owner closed; the one
            // loaded since replaces it, once its saves are written.
            closed.stop().await;
        }
        let HostOwner {
            host,
            effects,
            world,
        } = msg;
        // The owner loaded from the published records, so they are there
        // before any of its rounds can look. The load held: its fault, if
        // an earlier one failed, is over.
        self.unloaded.send_replace(None);
        let mut owner = Box::new(Owner::new(host, world, self.written.clone()));
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
        true
    }
}

/// `T1`: the persona scan's tick.
pub(crate) struct OwnerTick(pub(crate) Box<Tick>);

impl Message<OwnerTick> for StakeEngine {
    /// Whether an open owner took the tick: `false` asks the feed to load
    /// one.
    type Reply = bool;

    async fn handle(&mut self, msg: OwnerTick, ctx: &mut Context<Self, Self::Reply>) -> bool {
        let Some(mut owner) = self.owner.take() else {
            return false;
        };
        if owner.host.closed() {
            // A close that did not finish left its owner closed. Its saves
            // are written before the feed reads the file to load the next.
            owner.stop().await;
            return false;
        }
        owner.note_tip(msg.0.tip);
        let effects = owner.host.event(WorldEvent::Tick(msg.0));
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
        true
    }
}

/// A user's ask: the event made from the id the host gives it.
pub(crate) struct OwnerAsk(pub(crate) Box<dyn FnOnce(AskId) -> WorldEvent + Send>);

impl Message<OwnerAsk> for StakeEngine {
    /// The answer to wait for, or `None` when no open owner is hosted.
    type Reply = Option<oneshot::Receiver<Reply>>;

    async fn handle(
        &mut self,
        msg: OwnerAsk,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Option<oneshot::Receiver<Reply>> {
        let mut owner = self.owner.take()?;
        if owner.host.closed() {
            self.owner = Some(owner);
            return None;
        }
        let (answer, effects) = owner.host.ask(msg.0);
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
        Some(answer)
    }
}

/// An event from the world that is neither a tick nor an ask: the scan
/// swept (`Poke`), or the serving lane is down (`E1`). An owner not hosted,
/// or closed, takes none: the next tick's load reads the world again.
pub(crate) struct OwnerEvent(pub(crate) WorldEvent);

impl Message<OwnerEvent> for StakeEngine {
    type Reply = ();

    async fn handle(&mut self, msg: OwnerEvent, ctx: &mut Context<Self, Self::Reply>) {
        let Some(mut owner) = self.owner.take() else {
            return;
        };
        let effects = owner.host.event(msg.0);
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
    }
}

/// `E1`: the serving lane is down, its last host proven gone. The gap a
/// plan that waited for the drop begins after is drawn here, from the OS
/// (`SINGLE_STAKE_ENTRY.md` SV-Q7), and the owner decides who takes it:
/// only a plan whose entry gap awaits the drop, and none while a persona
/// serves by the owner's state (the lane is down at open too, before the
/// persona serving at open has begun its host). A failed draw delivers
/// nothing, and the next tick that sees the lane down draws again.
pub(crate) struct ServingLaneDown;

impl Message<ServingLaneDown> for StakeEngine {
    type Reply = ();

    async fn handle(&mut self, _msg: ServingLaneDown, ctx: &mut Context<Self, Self::Reply>) {
        let Some(mut owner) = self.owner.take() else {
            return;
        };
        match super::actor::draw_gap_from_os() {
            Ok(gap) => {
                let gap = BlockCount::from_raw(gap);
                let awaited = owner.host.awaits_the_drop();
                let effects = owner.host.event(WorldEvent::ServingDown { gap });
                // The owner gave the gap: the plan that waited for the drop
                // waits for it no more. The acceptance walk reads this line
                // for the draw (`regtest_e2e_sv_walk.rs`).
                if awaited && !owner.host.awaits_the_drop() {
                    tracing::info!(
                        gap = gap.to_raw(),
                        "staking: the persona that served has stopped; a due stake begins \
                         after its gap"
                    );
                }
                self.carry(&mut owner, ctx.actor_ref(), effects);
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "staking: the entry gap after the serving lane went down was not drawn; \
                     the next tick draws again"
                );
            }
        }
        self.owner = Some(owner);
    }
}

/// `L2`: the wallet closes; the owner's rounds end.
pub(crate) struct OwnerClose;

impl Message<OwnerClose> for StakeEngine {
    type Reply = ();

    async fn handle(&mut self, _msg: OwnerClose, ctx: &mut Context<Self, Self::Reply>) {
        let Some(mut owner) = self.owner.take() else {
            return;
        };
        let effects = owner.host.event(WorldEvent::Close);
        self.carry(&mut owner, ctx.actor_ref(), effects);
        self.owner = Some(owner);
    }
}

/// A load of the owner failed for this cause. Kept until an owner is
/// hosted, so an ask meanwhile is refused with it.
pub(crate) struct OwnerLoadFailed(pub(crate) StakeRecordsFault);

impl Message<OwnerLoadFailed> for StakeEngine {
    type Reply = ();

    async fn handle(&mut self, msg: OwnerLoadFailed, _ctx: &mut Context<Self, Self::Reply>) {
        // An owner hosted since the load failed answers its own asks.
        if self.owner.as_ref().is_none_or(|owner| owner.host.closed()) {
            self.unloaded.send_replace(Some(msg.0));
        }
    }
}
