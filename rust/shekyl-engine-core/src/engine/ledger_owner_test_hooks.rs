// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger owner's test hooks, split from `ledger_owner.rs` by the
//! decomposition ratchet. A child module, so it reaches the owner's private
//! items without widening them; built only for tests and `test-helpers`.

use kameo::message::Context;

use super::super::refresh::LedgerSnapshot;
use super::*;

/// Test hooks: an owner that saves nothing, and a test's way to arrange or
/// read the owner's state. A closure message exists only here; production
/// messages name what they do.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target uses a subset")]
impl LedgerHandle {
    /// An owner over `state` that saves nothing ([`NoSaveStore`]).
    pub(crate) fn for_test(state: LedgerState) -> Self {
        Self::spawn(state, Box::new(NoSaveStore))
    }

    /// An owner over an empty wallet under the default reorg depth.
    pub(crate) fn empty_for_test() -> Self {
        Self::for_test(LedgerState::empty_for_test())
    }

    /// An owner over `ledger`, with empty indexes under the default reorg
    /// depth.
    pub(crate) fn of_wallet_for_test(ledger: WalletLedger) -> Self {
        let mut state = LedgerState::empty_for_test();
        state.ledger = ledger;
        Self::for_test(state)
    }

    /// Run `look` on the owner's state, on the owner's thread, and wait for
    /// its answer. Blocks the calling thread, which may be any thread but
    /// the owner's own: the owner runs on its own runtime, so a test's
    /// runtime may block on it. A panic in `look` (a failed assertion) is
    /// caught on the owner, which keeps running, and raised again here.
    pub(crate) fn with_state<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut LedgerState) -> T + Send + 'static,
        T: Send + 'static,
    {
        let (answered, answer) = std::sync::mpsc::sync_channel(1);
        let owner = self.clone();
        self.home.runtime().spawn(async move {
            let reply = owner.ask(WithState(look)).await;
            // The waiting test thread is the only receiver.
            let _sent = answered.send(reply);
        });
        match answer
            .recv()
            .expect("the owner's runtime ran the question")
            .expect("the ledger owner runs while a test holds its handle")
        {
            Ok(answer) => answer,
            // An assertion that failed on the owner's thread fails the test
            // here, with its own message.
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Hold the owner in one step until the returned hold is released, so a
    /// test can order what waits behind it. Returns once the owner is in the
    /// step.
    pub(crate) async fn hold_for_test(&self) -> LedgerHold {
        let (busy, held) = std::sync::mpsc::sync_channel::<()>(0);
        let (release, released) = std::sync::mpsc::sync_channel::<()>(0);
        let owner = self.clone();
        let holder = tokio::spawn(async move {
            // The test's release (or its drop) ends the step either way.
            let _answered = owner
                .ask(WithState(move |_: &mut LedgerState| {
                    busy.send(()).expect("the test waits for the owner");
                    let _released = released.recv();
                }))
                .await;
        });
        tokio::task::spawn_blocking(move || held.recv())
            .await
            .expect("the wait runs")
            .expect("the owner took the step");
        LedgerHold { release, holder }
    }

    /// [`Self::with_state`] over the wallet ledger alone.
    pub(crate) fn with_wallet_ledger<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut WalletLedger) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.with_state(move |state| look(&mut state.ledger))
    }

    /// [`Self::with_state`] over the ledger block alone.
    pub(crate) fn with_ledger_block<T, F>(&self, look: F) -> T
    where
        F: FnOnce(&mut shekyl_engine_state::LedgerBlock) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.with_state(move |state| look(&mut state.ledger.ledger))
    }

    /// Wait until a task spawned now on the owner's runtime has run: every
    /// task a `Drop` handed to [`Self::spawn_detached`] from outside that
    /// runtime before this call has had its first turn by then. Tells a
    /// test that a detached task which never suspends has finished.
    pub(crate) async fn settle_detached(&self) {
        let (ran, done) = tokio::sync::oneshot::channel();
        self.spawn_detached(async move {
            // The waiting test is the only receiver.
            let _sent = ran.send(());
        });
        done.await.expect("the owner's runtime ran the marker");
    }

    /// The snapshot a pending engine opens over, read now.
    pub(crate) fn snapshot_now(&self) -> LedgerSnapshot {
        self.with_state(|state| LedgerSnapshot::from_ledger(&state.ledger.ledger))
    }

    /// The journal's in-flight spend locks, as the owner holds them.
    pub(crate) fn spend_locks_for_test(&self) -> InFlightSpendLocks {
        self.with_state(|state| state.ledger.spend_locks())
    }

    /// A copy of the owner's state as it stands, for a test to read at
    /// leisure: what a read message answers, in full. The ledger is copied
    /// through its own codec, since its rows wipe themselves and are not
    /// `Clone`.
    pub(crate) fn state_copy(&self) -> StateCopy {
        self.with_state(|state| StateCopy {
            ledger: WalletLedger::from_postcard_bytes(
                &state
                    .ledger
                    .to_postcard_bytes()
                    .expect("the owner's ledger encodes"),
            )
            .expect("the owner's ledger decodes"),
            send_end: state.send_end,
            slots_adopted_this_session: state.slots_adopted_this_session.clone(),
        })
    }
}

/// [`LedgerHandle::state_copy`]'s answer, named as the owner's state is.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target reads a subset")]
pub(crate) struct StateCopy {
    /// The wallet ledger.
    pub(crate) ledger: WalletLedger,
    /// The session's send end rule.
    pub(crate) send_end: shekyl_engine_state::SendEndRule,
    /// The slots bond-watch adopted this session.
    pub(crate) slots_adopted_this_session: BTreeSet<u32>,
}

/// The ledger owner held in one step ([`LedgerHandle::hold_for_test`]).
#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target uses a subset")]
pub(crate) struct LedgerHold {
    release: std::sync::mpsc::SyncSender<()>,
    holder: tokio::task::JoinHandle<()>,
}

#[cfg(any(test, feature = "test-helpers"))]
#[allow(dead_code, reason = "each test target uses a subset")]
impl LedgerHold {
    /// Let the owner go, and wait until it has left the step.
    pub(crate) async fn release(self) {
        let Self { release, holder } = self;
        tokio::task::spawn_blocking(move || release.send(()))
            .await
            .expect("the release runs")
            .expect("the owner is in the step");
        holder.await.expect("the holder ran");
    }
}

/// [`LedgerHandle::with_state`]'s message.
#[cfg(any(test, feature = "test-helpers"))]
pub(super) struct WithState<F>(pub(super) F);

#[cfg(any(test, feature = "test-helpers"))]
impl<F, T> Message<WithState<F>> for LedgerActor
where
    F: FnOnce(&mut LedgerState) -> T + Send + 'static,
    T: Send + 'static,
{
    type Reply = Answer<std::thread::Result<T>>;

    async fn handle(
        &mut self,
        msg: WithState<F>,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let state = &mut self.state;
        Ok(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            move || (msg.0)(state),
        )))
    }
}

/// Test hooks on the engine: its ledger owner, and a copy of its ledger.
#[cfg(any(test, feature = "test-helpers"))]
#[allow(private_bounds, dead_code, reason = "each test target uses a subset")]
impl<S, D, E, R, P, F> crate::engine::Engine<S, D, LedgerHandle, E, R, P, F>
where
    S: crate::engine::EngineSignerKind,
    D: crate::engine::traits::DaemonEngine,
    E: crate::engine::traits::EconomicsEngine,
    R: crate::engine::traits::RefreshEngine,
    P: crate::engine::traits::PendingTxEngine,
    F: crate::engine::traits::PersistenceEngine,
{
    /// A copy of the wallet ledger as the owner holds it now
    /// ([`LedgerHandle::state_copy`]).
    pub(crate) fn ledger_copy(&self) -> WalletLedger {
        self.ledger.state_copy().ledger
    }

    /// The engine's ledger owner, for a test that arranges its state
    /// ([`LedgerHandle::with_state`]).
    pub(crate) fn ledger_owner(&self) -> &LedgerHandle {
        &self.ledger
    }
}
