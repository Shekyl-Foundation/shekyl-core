// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The supervisor's requests to Tor, run off its loop (`TOR_SUPERVISOR.md`
//! §4.11; Rick, 2026-11-10: the supervisor never awaits Tor).
//!
//! The core sends one request at a time and holds its reply bound. The loop
//! hands the request to a task holding a clone of the control actor
//! ([`ControlAsker`]) and goes straight back to its inbox. The task posts
//! the answer as [`Arrival::Reply`], tagged with the number the core gave
//! the request ([`Core::in_flight`]). The loop folds the answer's inputs and
//! then [`Input::Replied`] with that number. An answer whose number the core
//! no longer waits on is from a request the core gave up on; it is not
//! folded, and what it holds is ended: a Tor stopped, a directory retired.
//!
//! The reap and the launch hold a Tor or a directory. Each runs after the
//! one before it has finished ([`Drive::hold_later`]), so a late launch's
//! directory is not swept by the next, and the stop waits for the last of
//! them. A launch waits for Tor's first reply with no clock of its own: the
//! core's bound decides, and when the core gives up on it, or the host
//! stops, the driver abandons it ([`Drive::abandon_launch`]).
//!
//! What a request needs from the loop is read when it is sent: the control,
//! the service, the rounds' directories, the CSPRNG draws. A request the loop
//! can answer at once (no control, no forward listener) is answered on the
//! loop, with the same inputs and the same `Replied`.
//!
//! [`Arrival::Reply`]: super::inbox::Arrival::Reply
//! [`Core::in_flight`]: shekyl_tor_control_client::supervisor::Core::in_flight

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::{
    Beside, ControlAsker, DaemonTorConfig, DaemonTorControl, DaemonTorPublishError,
    DaemonTorStartError, InstanceEnd, InstanceHost, KeptDataDir, OnionPow, ProcessLaunch,
    RootRefused, RouteMark, Said, SpawnError,
};
use shekyl_tor_control_client::control::{
    parse_bootstrap_progress, parse_consensus_valid_after, parse_network_view,
    parse_service_descriptor, parse_socks_listeners, parse_traffic_read, Command, ControlReply,
    RelayFingerprint, ServiceId, ServingListener, UploadRounds,
};
use shekyl_tor_control_client::supervisor::{
    Action, DirectoryAnswer, DirectoryFetch, DirectoryPlan, Input, Launch, REPLY_BOUND,
};
use shekyl_tor_control_client::vanguard_rotation::{
    VanguardManager, VanguardsAbort, VanguardsActive,
};

use super::inbox::{Arrival, Forward};
use super::{
    consensus_sample, incarnation, input_of_ask, sample_keys, space_short, sweep_stale_data_dirs,
    Drive, CONSENSUS_VALID_AFTER,
};

/// Where a task's lines go: the loop's inbox, said when the loop takes
/// them, in the order they were posted (`TOR_SUPERVISOR_LIFT_ROUND.md` §0.3
/// item 8). Posting never waits, and what the loop has not taken at the
/// stop is said there.
#[derive(Clone)]
pub(super) struct Lines(super::inbox::Poster);

impl Lines {
    pub(super) fn say(&self, said: Said) {
        self.0.post(Arrival::Said(said));
    }
}

/// A request's answer, posted back to the loop.
pub(super) enum Answer {
    /// Inputs ready to fold, after the lines the task said: the lines travel
    /// in the answer, so they are said in order with what it answers.
    Inputs { inputs: Vec<Input>, said: Vec<Said> },
    /// The reap: the ended incarnation's directory, kept for the next launch.
    Reaped(KeptDataDir),
    /// The launch: the incarnation, or why not, with the directory to keep.
    Launched(Result<DaemonTorControl, (DaemonTorStartError, Option<KeptDataDir>)>),
    /// A launch held back before it started (too little space), with the
    /// kept directory handed back.
    Held {
        input: Input,
        kept: Option<KeptDataDir>,
    },
    /// The sample's reply and, when it was answered, the consensus clock's
    /// with the wall time read beside it.
    Sampled {
        /// Whether the sample asked Tor's network view (Running only).
        reads_network: bool,
        sample: Result<ControlReply, DaemonTorStartError>,
        consensus: Option<(Result<ControlReply, DaemonTorStartError>, Option<u64>)>,
    },
    /// `ADD_ONION`'s outcome, on the route it was sent on. A refusal's lines
    /// are built when the task posts the answer ([`Self::onion_added`]), so
    /// a live fold and a stale answer say the same line. A success carries
    /// none: a stale success tells no one (§0.3 item 9).
    Added {
        mark: RouteMark,
        /// The service Tor took, or the lines that say why it refused.
        outcome: Result<ServiceId, Vec<Said>>,
    },
    /// A guard pin's outcome, and the manager it took, coming home. A
    /// managed pin is a witness or a fault. `took` is the pin's awake time
    /// from its send, on the clock the reply bound runs on.
    Guards {
        manager: Box<VanguardManager>,
        outcome: Result<VanguardsActive, VanguardsAbort>,
        took: Duration,
    },
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Inputs { .. } => "Inputs",
            Self::Reaped(_) => "Reaped",
            Self::Held { .. } => "Held",
            Self::Launched(Ok(_)) => "Launched",
            Self::Launched(Err(_)) => "LaunchFailed",
            Self::Sampled { .. } => "Sampled",
            Self::Added { .. } => "Added",
            Self::Guards { .. } => "Guards",
        })
    }
}

/// What an answer still holds once its lines are taken. The lines are said
/// on the loop; ending a Tor or a directory waits, so that runs off it.
enum Held {
    /// The answer held nothing.
    None,
    /// A Tor to stop. Boxed: the control is the large variant, and this
    /// enum also carries the empty and directory arms.
    Tor(Box<DaemonTorControl>),
    /// A directory to retire.
    Directory(KeptDataDir),
}

impl Held {
    /// The ending's lines: a retired directory, when the retirement has one.
    async fn finish(self) -> Vec<Said> {
        let retirement = match self {
            Self::None => None,
            Self::Tor(control) => (*control).shutdown().await.retirement,
            Self::Directory(kept) => kept.retire().await,
        };
        retirement.map(Said::Retirement).into_iter().collect()
    }
}

impl Answer {
    /// Inputs ready to fold, with nothing said.
    pub(super) fn inputs(inputs: Vec<Input>) -> Self {
        Self::Inputs {
            inputs,
            said: Vec::new(),
        }
    }

    /// `ADD_ONION` answered on `mark`. A refusal becomes
    /// [`Said::NotPublished`] here, once, and both paths that take the
    /// answer say that line.
    pub(super) fn onion_added(
        mark: RouteMark,
        outcome: Result<ServiceId, DaemonTorPublishError>,
    ) -> Self {
        Self::Added {
            mark,
            outcome: outcome.map_err(|error| vec![Said::NotPublished(error)]),
        }
    }

    /// The lines this answer says when it is not folded, and what it still
    /// holds. A success says nothing. A refusal says why. An
    /// [`Self::Inputs`] answer says the lines its task carried, ahead of
    /// anything the ending says.
    fn unfold(self) -> (Vec<Said>, Held) {
        match self {
            Self::Inputs { said, .. }
            | Self::Added {
                outcome: Err(said), ..
            } => (said, Held::None),
            Self::Launched(Ok(control)) => {
                (vec![Said::LaunchDiscarded], Held::Tor(Box::new(control)))
            }
            Self::Reaped(kept)
            | Self::Held {
                kept: Some(kept), ..
            }
            | Self::Launched(Err((_, Some(kept)))) => (Vec::new(), Held::Directory(kept)),
            Self::Added { outcome: Ok(_), .. }
            | Self::Held { kept: None, .. }
            | Self::Launched(Err((_, None)))
            | Self::Sampled { .. }
            | Self::Guards { .. } => (Vec::new(), Held::None),
        }
    }

    /// End what this answer holds, and return what is said when it is not
    /// folded. A Tor is stopped and a directory retired.
    pub(super) async fn discard(self) -> Vec<Said> {
        let (mut said, held) = self.unfold();
        said.extend(held.finish().await);
        said
    }
}

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// Send the request `action` names: the core has just put it in flight.
    /// Returns what the loop answers at once, `Replied` last; empty when a
    /// task answers. `Err` when the action needs a managed Tor and this
    /// supervisor runs none; that return changes nothing.
    pub(super) fn send(&mut self, action: Action) -> Result<Vec<Input>, InstanceEnd> {
        // A fault folded between the core sending this request and the loop
        // reaching it has cleared it: there is nothing to send.
        let Some(number) = self.core.in_flight() else {
            return Ok(Vec::new());
        };
        let answered = match action {
            Action::Reap => self.send_reap(number),
            Action::Spawn(launch) => self.send_launch(number, launch)?,
            Action::SubscribeEvents => self.send_subscribe(number),
            Action::Sample => self.send_sample(number),
            Action::SetConfAvoidDiskWrites => self.send_defer(number),
            Action::RepublishOnion => self.send_delete(number),
            Action::AddOnion => self.send_add(number)?,
            Action::RefetchDescriptor => self.send_refetch(number),
            Action::CheckDirectories => self.send_check(number),
            Action::FetchFromDirectory { hsdir } => self.send_fetch(number, hsdir),
            Action::PinGuards => self.send_pin(number)?,
            other => unreachable!("{other:?} is not a request"),
        };
        Ok(match answered {
            Some(mut inputs) => {
                inputs.push(Input::Replied { number });
                // The answer's own decisions lead the tail that was waiting
                // on this request. The fold that consumes `inputs` ends
                // with `Replied`.
                self.core.begin_reply_fold();
                inputs
            }
            None => Vec::new(),
        })
    }

    /// Run `ask` off the loop and post its answer for `number`.
    pub(super) fn answer_later(
        &self,
        number: u64,
        ask: impl Future<Output = Answer> + Send + 'static,
    ) {
        let poster = self.poster.clone();
        tokio::spawn(async move {
            let answer = Box::new(ask.await);
            poster.post(Arrival::Reply { number, answer });
        });
    }

    /// Run `work`, which holds a Tor or a directory, once the last such
    /// work has finished, and post its answer for `number`. An answer that
    /// cannot be posted (the loop has gone) is discarded here; with the
    /// loop gone, nothing hears its lines.
    fn hold_later(&mut self, number: u64, work: impl Future<Output = Answer> + Send + 'static) {
        let poster = self.poster.clone();
        self.hold(async move {
            let answer = Box::new(work.await);
            if let Err(answer) = poster.deliver(number, answer) {
                drop(answer.discard().await);
            }
        });
    }

    /// Where this driver's tasks post their lines.
    pub(super) fn lines(&self) -> Lines {
        Lines(self.poster.clone())
    }

    /// Run `work` once the last work that holds a Tor or a directory has
    /// finished. The driver keeps this one as the last: the next waits for
    /// it, and so does the stop.
    pub(super) fn hold(&mut self, work: impl Future<Output = ()> + Send + 'static) {
        let before = self.held.take();
        let lines = self.lines();
        self.held = Some(tokio::spawn(async move {
            if let Some(before) = before {
                if let Err(error) = before.await {
                    lines.say(Said::EarlierWorkEnded(error));
                }
            }
            work.await;
        }));
    }

    /// Abandon the launch in flight when the core no longer waits on it,
    /// or every launch when `stopping`: its wait for Tor's first reply
    /// ends, and its task stops that Tor and retires its directory.
    pub(super) fn abandon_launch(&mut self, stopping: bool) {
        let waited = self
            .launch
            .as_ref()
            .is_some_and(|(number, _)| !stopping && self.core.in_flight() == Some(*number));
        if waited {
            return;
        }
        if let Some((_, abandon)) = self.launch.take() {
            // Set whether or not the task still listens: it may have finished.
            abandon.send_replace(true);
        }
    }

    pub(super) fn asker(&self) -> Option<ControlAsker> {
        self.control.as_ref().map(DaemonTorControl::asker)
    }

    /// Stop and reap the incarnation that ended, off the loop: the owning
    /// connection closes and Tor is given its grace to exit (killed past
    /// it), so a frozen Tor holds this task, not the loop. The directory
    /// comes back in the answer, kept for the launch that follows.
    fn send_reap(&mut self, number: u64) -> Option<Vec<Input>> {
        self.cancel_probe();
        // The pin confirmed on this Tor goes with it.
        self.witness = None;
        let Some(control) = self.control.take() else {
            return Some(Vec::new());
        };
        // The stop's own death is not a second fault.
        self.generation = self.generation.wrapping_add(1);
        let lines = self.lines();
        self.hold_later(number, async move {
            let stopped = control.stop_for_respawn().await;
            lines.say(Said::Kept(stopped.saved));
            Answer::Reaped(stopped.directory)
        });
        None
    }

    /// Launch off the loop, once the work before it has finished. The
    /// directory work goes with it: a fresh directory replaces the kept one
    /// (its sweep and retirement), and the free space is read after that. A
    /// launch the space holds back hands the kept directory back with its
    /// answer. The wait for Tor's first reply has no clock: it ends when the
    /// driver abandons the launch, and the task then stops that Tor and
    /// retires its directory itself, so the next launch, which waits for
    /// this task, finds nothing of it.
    ///
    /// The root is claimed first, before anything is written in it. A
    /// claim that cannot make the directory answers at once as an unusable
    /// directory; a refused one is the supervisor's end.
    fn send_launch(
        &mut self,
        number: u64,
        launch: Launch,
    ) -> Result<Option<Vec<Input>>, InstanceEnd> {
        let Some(root) = self.claimed_root()? else {
            return Ok(Some(vec![Input::DirectoryUnusable { space: None }]));
        };
        let Launch { binary, directory } = launch;
        // The guards are this boot's, read before anything a launch changes.
        let guard_state = self.managed.guard_state.clone();
        // The listener the onion forwards to, which holds this launch's Tor
        // when it serves only that Tor (`SH-14`). The host binds it and
        // posts it before the instance starts.
        let listener = self
            .forward
            .as_ref()
            .map_or_else(ServingListener::none, Forward::listener);
        // The core reaps an incarnation before the next launch, so none is
        // held here; one that is would be lost by the launch, so it is
        // stopped first, in the same order.
        if let Some(stray) = self.control.take() {
            self.generation = self.generation.wrapping_add(1);
            let lines = self.lines();
            self.hold(async move {
                let stopped = stray.stop_for_respawn().await;
                lines.say(Said::Kept(stopped.saved));
                if let Some(retirement) = stopped.directory.retire().await {
                    lines.say(Said::Retirement(retirement));
                }
            });
        }
        // The policy read against the directory actually held. A fresh
        // policy retires a held per-boot directory; a kept policy reuses one;
        // either with nothing held creates one. A durable directory is
        // reused whatever the policy.
        let dirs = self.dirs;
        let plan = dirs.plan(directory, self.kept.take());
        let events = self.events.clone();
        let socks_timeout = self.socks_timeout;
        let free_space = self.free_space;
        let (abandon, abandoned) = watch::channel(false);
        self.launch = Some((number, abandon));
        let lines = self.lines();
        self.hold_later(number, async move {
            let (retired, reuse) = match plan {
                DirectoryPlan::Retire(previous) => {
                    if let Some(retirement) = previous.replace().await {
                        lines.say(Said::Retirement(retirement));
                    }
                    (true, None)
                }
                DirectoryPlan::New => (false, None),
                DirectoryPlan::Reuse(directory) => (false, Some(directory)),
            };
            // With no directory reused, the root is swept of earlier
            // incarnations, unless the retirement just swept it. A reused
            // directory is left as it is. The sweep never reaches a durable
            // directory: its name is outside the sweep's prefix.
            let held = reuse.is_some();
            if !held && !retired {
                sweep_stale_data_dirs(&root, None);
            }
            // A directory this launch makes takes the cache's copy too.
            let new_directory = !held && dirs.makes_one(&root);
            if let Some(input) =
                space_short(&root, new_directory, free_space, |said| lines.say(said))
            {
                return Answer::Held { input, kept: reuse };
            }
            let mut waiting = abandoned.clone();
            // A driver that has gone abandons the launch too.
            let until = async move {
                drop(waiting.wait_for(|abandon| *abandon).await);
            };
            // The control's own awaiting methods take this bound. The
            // driver asks through `ControlAsker` and calls none of them.
            let launched = match reuse {
                Some(directory) => DaemonTorControl::spawn_into(
                    directory,
                    ProcessLaunch {
                        tor_binary: binary,
                        events,
                        reply_deadline: REPLY_BOUND,
                        socks_timeout,
                        guard_state,
                        listener: listener.clone(),
                    },
                    until,
                )
                .await
                .map_err(|failure| (failure.error, Some(failure.directory))),
                None => match DaemonTorControl::spawn_keeping(
                    DaemonTorConfig {
                        tor_binary: binary,
                        root,
                        dirs,
                        events,
                        reply_deadline: REPLY_BOUND,
                        socks_timeout,
                        guard_state,
                        listener: listener.clone(),
                    },
                    until,
                )
                .await
                {
                    Ok(up) => Ok(up),
                    Err(SpawnError::DataDir(error)) => {
                        Err((DaemonTorStartError::DataDir(error), None))
                    }
                    Err(SpawnError::Launch(failure)) => {
                        Err((failure.error, Some(failure.directory)))
                    }
                },
            };
            let answer = Answer::Launched(launched);
            if *abandoned.borrow() || abandoned.has_changed().is_err() {
                for said in answer.discard().await {
                    lines.say(said);
                }
                return Answer::inputs(Vec::new());
            }
            answer
        });
        Ok(None)
    }

    fn send_subscribe(&self, number: u64) -> Option<Vec<Input>> {
        let Some(asker) = self.asker() else {
            return Some(vec![Input::ControlEnded]);
        };
        self.answer_later(number, async move {
            let said = match asker.ask(Command::supervisor_events()).await {
                Ok(_) => Vec::new(),
                Err(error) => vec![Said::EventsNotSubscribed(error)],
            };
            Answer::Inputs {
                inputs: Vec::new(),
                said,
            }
        });
        None
    }

    /// The sample, then the consensus clock: `consensus/valid-after` against
    /// this machine's wall time, read beside the reply (§4.2). An ask that
    /// fails is a process fault; Tor having no consensus yet is no input.
    fn send_sample(&self, number: u64) -> Option<Vec<Input>> {
        let Some(asker) = self.asker() else {
            return Some(vec![Input::ControlEnded]);
        };
        let reads_network = self.core.reads_network();
        self.answer_later(number, async move {
            let sample = asker
                .ask(Command::GetInfo(sample_keys(reads_network)))
                .await;
            let consensus = if sample.is_ok() {
                let asked = asker
                    .ask(Command::GetInfo(vec![CONSENSUS_VALID_AFTER.to_owned()]))
                    .await;
                let wall = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|elapsed| elapsed.as_secs());
                Some((asked, wall))
            } else {
                None
            };
            Answer::Sampled {
                reads_network,
                sample,
                consensus,
            }
        });
        None
    }

    fn send_defer(&self, number: u64) -> Option<Vec<Input>> {
        let Some(asker) = self.asker() else {
            return Some(Vec::new());
        };
        self.answer_later(number, async move {
            let said = match asker.defer_disk_writes().await {
                Ok(()) => Vec::new(),
                Err(error) => vec![Said::DiskWritesKept(error)],
            };
            Answer::Inputs {
                inputs: Vec::new(),
                said,
            }
        });
        None
    }

    /// `DEL_ONION`, the first half of a (re)publish. No forward listener
    /// means nothing to publish to: the core sends no `ADD_ONION` after it.
    fn send_delete(&mut self, number: u64) -> Option<Vec<Input>> {
        let onion = Arc::clone(&self.managed.onion);
        let Some(asker) = self.asker() else {
            return Some(vec![Input::ControlEnded]);
        };
        if self.forward.is_none() {
            return Some(vec![Input::ForwardAbsent]);
        }
        self.say(Said::Republishing);
        self.answer_later(number, async move {
            match asker.delete_onion(&onion).await {
                Ok(()) => Answer::inputs(Vec::new()),
                Err(error) => Answer::Inputs {
                    inputs: vec![Input::OnionRejected],
                    said: vec![Said::NotPublished(error)],
                },
            }
        });
        None
    }

    /// `ADD_ONION`, the second half. The service and a fresh round
    /// tracker are this onion's from the send: Tor uploads as soon as it
    /// takes the service, and its `HS_DESC` events can reach the inbox
    /// before the reply does. A publish starts the rounds afresh, since a
    /// round left open by the deleted service is not this one's. A refused
    /// add publishes nothing, so no event reaches the new tracker.
    pub(super) fn send_add(&mut self, number: u64) -> Result<Option<Vec<Input>>, InstanceEnd> {
        let boot = &self.managed;
        let onion = Arc::clone(&boot.onion);
        // An onion that keeps its guards is published only through the pin
        // confirmed on this Tor (`TSR-W1`); a per-boot onion's Tor keeps its
        // own, and publishes on its control.
        let asker = if boot.guard_state.is_some() {
            let Some(witness) = &self.witness else {
                return Err(InstanceEnd::UnpinnedPublish);
            };
            self.control.as_ref().map(|_| ControlAsker::pinned(witness))
        } else {
            self.asker()
        };
        let Some(asker) = asker else {
            return Ok(Some(vec![Input::ControlEnded]));
        };
        let Some(forward) = self.forward.clone() else {
            return Ok(Some(vec![Input::ForwardAbsent]));
        };
        // The core asks for the route before the onion, and the route is up
        // as soon as it is asked for; a publish with none is a broken
        // promise between the core and this driver.
        let Some(mark) = self.route else {
            return Err(InstanceEnd::UnroutedPublish);
        };
        let service = onion.service_id().clone();
        self.rounds = Some(match &self.rounds {
            Some(previous) => previous.next_publication(service.clone()),
            None => UploadRounds::new(service.clone()),
        });
        self.service = Some(service);
        let ports = self.ports;
        self.answer_later(number, async move {
            let outcome = match forward {
                Forward::Loopback(at) => {
                    asker
                        .add_onion(
                            &onion,
                            ports.virtual_port,
                            at,
                            ports.max_streams,
                            OnionPow::Enabled,
                        )
                        .await
                }
                #[cfg(windows)]
                Forward::TorOnly { at, .. } => {
                    asker
                        .add_onion(
                            &onion,
                            ports.virtual_port,
                            at,
                            ports.max_streams,
                            OnionPow::Enabled,
                        )
                        .await
                }
                #[cfg(unix)]
                Forward::Unix(path) => {
                    asker
                        .add_onion_unix(
                            &onion,
                            ports.virtual_port,
                            path,
                            ports.max_streams,
                            OnionPow::Enabled,
                        )
                        .await
                }
            };
            Answer::onion_added(mark, outcome)
        });
        Ok(None)
    }

    /// `HSFETCH` this node's own onion after a first probe miss: Tor refreshes
    /// its client view of that one address (`TSR-Q14`). Whatever Tor answers,
    /// the second probe follows, a fresh delay later.
    fn send_refetch(&mut self, number: u64) -> Option<Vec<Input>> {
        let draw = self.draw();
        let (Some(asker), Some(service)) = (self.asker(), self.service.clone()) else {
            return Some(vec![Input::DescriptorRefetched { draw }]);
        };
        self.answer_later(number, async move {
            let said = match asker.ask(Command::HsFetch(service)).await {
                Ok(reply) if reply.status() == 250 => Said::RefetchTaken,
                Ok(reply) => Said::RefetchRefused {
                    status: reply.status(),
                },
                Err(error) => Said::RefetchNotAsked(error),
            };
            Answer::Inputs {
                inputs: vec![Input::DescriptorRefetched { draw }],
                said: vec![said],
            }
        });
        None
    }

    /// A probe's check: every upload of the latest round that reached a
    /// directory, confirmed or not, each with its own CSPRNG draw, read now;
    /// this service's current descriptor, asked off the loop (§4.5). No
    /// control, or no service yet, is no descriptor; an ask that fails is a
    /// process fault.
    fn send_check(&mut self, number: u64) -> Option<Vec<Input>> {
        // The list and the open-upload reading are one moment: which rounds
        // are young chooses what the list holds, and the check keeps this
        // reading rather than the live rounds, which may end while the
        // descriptor below is being read.
        let open_uploads = self.core.open_uploads(self.now());
        let fetches: Vec<DirectoryFetch> = self
            .rounds
            .as_ref()
            .map(|rounds| {
                rounds
                    .directories(open_uploads.young())
                    .into_iter()
                    .map(|upload| DirectoryFetch {
                        upload,
                        draw: self.draws.next_u64(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (Some(asker), Some(service)) = (self.asker(), self.service.clone()) else {
            return Some(vec![Input::DirectoriesDrawn {
                fetches,
                ours: None,
                open_uploads,
            }]);
        };
        self.answer_later(number, async move {
            let key = format!("hs/service/desc/id/{}", service.as_str());
            match asker.ask(Command::GetInfo(vec![key])).await {
                Ok(reply) => {
                    let ours = parse_service_descriptor(&reply);
                    let said = match &ours {
                        Some(ours) => Said::CheckDescriptor {
                            descriptor_id: ours.descriptor_id.clone(),
                            revision_counter: ours.revision_counter,
                        },
                        None => Said::CheckNoDescriptor {
                            status: reply.status(),
                        },
                    };
                    Answer::Inputs {
                        inputs: vec![Input::DirectoriesDrawn {
                            fetches,
                            ours,
                            open_uploads,
                        }],
                        said: vec![said],
                    }
                }
                Err(error) => Answer::Inputs {
                    inputs: vec![input_of_ask(&error)],
                    said: vec![Said::CheckNotAsked(error)],
                },
            }
        });
        None
    }

    /// `HSFETCH` this node's onion from one directory. Tor accepting it
    /// (`250`) starts that fetch's answer window. A refusal, or no control
    /// or service to ask with, is unusable here, so the check does not wait
    /// on it.
    fn send_fetch(&self, number: u64, hsdir: RelayFingerprint) -> Option<Vec<Input>> {
        let unusable = Input::DirectoryAnswered {
            hsdir,
            descriptor_id: None,
            answer: DirectoryAnswer::Unusable,
        };
        let (Some(asker), Some(service)) = (self.asker(), self.service.clone()) else {
            return Some(vec![unusable]);
        };
        self.answer_later(number, async move {
            let (input, said) = match asker
                .ask(Command::HsFetchFrom {
                    service,
                    server: hsdir,
                })
                .await
            {
                Ok(reply) if reply.status() == 250 => {
                    (Input::DirectoryFetchAccepted { hsdir }, Vec::new())
                }
                Ok(reply) => (
                    unusable,
                    vec![Said::FetchRefused {
                        status: reply.status(),
                        hsdir,
                    }],
                ),
                Err(error) => (unusable, vec![Said::FetchNotAsked { hsdir, error }]),
            };
            Answer::Inputs {
                inputs: vec![input],
                said,
            }
        });
        None
    }

    /// An answer arrived for request `number`. Folded with `Replied` last
    /// when the core still waits on that number; otherwise dropped, and a
    /// Tor launched for it is stopped so it does not outlive the request.
    pub(super) fn answered(&mut self, number: u64, answer: Answer) -> Vec<Input> {
        // A pin's manager comes home whatever the core still waits on.
        let answer = match answer {
            Answer::Guards {
                manager,
                outcome,
                took,
            } => {
                return self.guards_answered(number, *manager, outcome, took);
            }
            other => other,
        };
        if self.core.in_flight() != Some(number) {
            // A request the core gave up on: whatever it holds is ended off
            // the loop, before the next launch's directory work, so no Tor
            // and no directory outlives it.
            // Its lines are said all the same: the task said them whether or
            // not the core still waited.
            // The lines are said here. A Tor or a directory ends off the
            // loop, and its ending's lines follow. A success says nothing.
            let (said, held) = answer.unfold();
            match held {
                Held::None => {
                    for line in said {
                        self.say(line);
                    }
                }
                held => {
                    let lines = self.lines();
                    self.hold(async move {
                        let mut said = said;
                        said.extend(held.finish().await);
                        for line in said {
                            lines.say(line);
                        }
                    });
                }
            }
            return Vec::new();
        }
        // Before the fold. The answer's decisions then lead the tail.
        self.core.begin_reply_fold();
        let mut inputs = match answer {
            Answer::Inputs { inputs, said } => {
                for said in said {
                    self.say(said);
                }
                inputs
            }
            Answer::Reaped(kept) => {
                self.kept = Some(kept);
                Vec::new()
            }
            Answer::Held { input, kept } => {
                self.kept = kept;
                vec![input]
            }
            Answer::Launched(launched) => vec![self.launched(launched)],
            Answer::Sampled {
                reads_network,
                sample,
                consensus,
            } => self.sampled(reads_network, sample, consensus),
            Answer::Added { mark, outcome } => vec![self.added(mark, outcome)],
            // Answered above.
            Answer::Guards { .. } => Vec::new(),
        };
        inputs.push(Input::Replied { number });
        inputs
    }

    pub(super) fn launched(
        &mut self,
        launched: Result<DaemonTorControl, (DaemonTorStartError, Option<KeptDataDir>)>,
    ) -> Input {
        match launched {
            Ok(up) => {
                self.generation = self.generation.wrapping_add(1);
                tokio::spawn(incarnation(
                    self.generation,
                    up.death(),
                    up.watch_bootstrap(),
                    self.poster.clone(),
                ));
                self.control = Some(up);
                // A pin confirmed on the Tor before this one is not this
                // one's.
                self.witness = None;
                Input::Spawned
            }
            Err((error, directory)) => {
                if let Some(directory) = directory {
                    self.kept = Some(directory);
                }
                match error {
                    DaemonTorStartError::DataDir(source) => {
                        // The status names the directory and carries no
                        // reason, so the log does.
                        self.say(Said::RootUnusable(RootRefused::Unusable {
                            path: self.root.path().to_path_buf(),
                            source,
                        }));
                        Input::DirectoryUnusable { space: None }
                    }
                    _ => Input::SpawnFailed,
                }
            }
        }
    }

    fn sampled(
        &mut self,
        reads_network: bool,
        sample: Result<ControlReply, DaemonTorStartError>,
        consensus: Option<(Result<ControlReply, DaemonTorStartError>, Option<u64>)>,
    ) -> Vec<Input> {
        let reply = match sample {
            Ok(reply) => reply,
            Err(error) => return vec![input_of_ask(&error)],
        };
        let socks = parse_socks_listeners(&reply);
        if let (Some(socks), Some(control)) = (socks, self.control.as_mut()) {
            control.set_socks(socks);
        }
        let mut inputs = vec![Input::DirectorySample {
            progress: parse_bootstrap_progress(&reply),
            socks,
            read: parse_traffic_read(&reply),
        }];
        if reads_network {
            let view = parse_network_view(&reply);
            // Tor's view is what the next blocked-link run records (`TSR-Q14`):
            // said when it changes, not with every sample.
            if view != self.network_view {
                self.say(Said::NetworkView(view));
                self.network_view = view;
            }
            inputs.push(Input::NetworkView(view));
        }
        if let Some((asked, wall)) = consensus {
            let parsed = match &asked {
                Ok(reply) => Ok(parse_consensus_valid_after(reply)),
                Err(error) => Err(error),
            };
            // The directory sample already read is still folded. A fault
            // ends the incarnation after it.
            match consensus_sample(parsed, wall) {
                Ok(Some(clock)) => inputs.push(clock),
                Ok(None) => {}
                Err(fault) => inputs.push(fault),
            }
        }
        inputs
    }

    /// A live `ADD_ONION` answer. Whoever keeps facts beside the instance
    /// hears every successful publish, before the core folds it (§0.3
    /// item 9). A stale answer never reaches here: its refusal is the line
    /// [`Answer::onion_added`] already carries, said by [`Answer::discard`].
    fn added(&mut self, mark: RouteMark, outcome: Result<ServiceId, Vec<Said>>) -> Input {
        match outcome {
            Ok(service) => {
                self.beside.published(mark, &service);
                Input::OnionPublished
            }
            Err(said) => {
                for line in said {
                    self.say(line);
                }
                Input::OnionRejected
            }
        }
    }
}
