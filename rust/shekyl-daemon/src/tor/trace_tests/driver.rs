// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stand-in driver for one trace world: it answers the managed Tor's
//! actions as the daemon's driver does, one request in flight, the answer's
//! decisions leading the tail.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{
    DescriptorKey, RoundUpload, ServiceDescriptor, UploadEnd,
};
use shekyl_tor_control_client::supervisor::{
    Action, Core, DirectoryAnswer, DirectoryFetch, GuardExpiry, Input, OpenUploads, RoundTally,
};
use shekyl_tor_status::render;

use super::{
    fingerprint, note, Event, Later, Seen, World, DATA_DIR, DESCRIPTOR_ID, MINUTE, REVISION, SECOND,
};

impl World {
    pub(super) fn perform(&mut self, seen: Vec<Seen>, now: u64) {
        let mut queue: VecDeque<Seen> = seen.into();
        while let Some(item) = queue.pop_front() {
            if self.stopped {
                return;
            }
            let inline = self.act(item, now);
            let mut produced = Vec::new();
            for input in inline {
                produced.extend(self.fold(Event::Tor(input), now));
            }
            for item in produced.into_iter().rev() {
                queue.push_front(item);
            }
        }
    }

    /// Act on one item: say it, answer it at once, or send it and answer
    /// it later.
    fn act(&mut self, item: Seen, now: u64) -> Vec<Input> {
        let action = match item {
            Seen::Path(reading) => {
                note(&mut self.trace, format_args!("  path {reading:?}"));
                return Vec::new();
            }
            Seen::Act(action) => action,
        };
        match action {
            Action::Announce => {
                let warn = !self.coupled.hiding();
                let text = render(&self.coupled.view(now), Some(DATA_DIR));
                note(
                    &mut self.trace,
                    format_args!("  announce warn={warn} {text}"),
                );
                Vec::new()
            }
            Action::SayProgress => {
                let text = render(&self.coupled.view(now), Some(DATA_DIR));
                note(&mut self.trace, format_args!("  progress {text}"));
                Vec::new()
            }
            Action::StopChild => {
                note(&mut self.trace, format_args!("  act StopChild"));
                self.stopped = true;
                Vec::new()
            }
            Action::Probe
                if !self
                    .coupled
                    .core()
                    .is_some_and(|core| core.action_stands(&Action::Probe)) =>
            {
                note(&mut self.trace, format_args!("  withheld Probe"));
                Vec::new()
            }
            action @ (Action::Reap
            | Action::Spawn(_)
            | Action::SubscribeEvents
            | Action::Sample
            | Action::SetConfAvoidDiskWrites
            | Action::RepublishOnion
            | Action::AddOnion
            | Action::RefetchDescriptor
            | Action::CheckDirectories
            | Action::FetchFromDirectory { .. }
            | Action::PinGuards) => {
                note(&mut self.trace, format_args!("  send {action:?}"));
                self.send(&action, now);
                Vec::new()
            }
            other => {
                note(&mut self.trace, format_args!("  act {other:?}"));
                self.answer_at_once(&other, now)
            }
        }
    }

    /// The answers the driver folds in the same pass.
    fn answer_at_once(&mut self, action: &Action, now: u64) -> Vec<Input> {
        match action {
            Action::CheckPin => match self.draws.within(0, 19) {
                0 => vec![Input::PinRefused],
                1 => vec![Input::BundleMissing],
                _ => vec![Input::PinAccepted {
                    binary: VerifiedTorBinary::unchecked_for_test(PathBuf::from(
                        "/opt/shekyl/tor/tor",
                    ))
                    .into(),
                }],
            },
            Action::Publish(_) => {
                if self.draws.chance(5) {
                    self.later(
                        now + 5 * SECOND,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::EndpointReady,
                        },
                    );
                    vec![Input::HostAbsent]
                } else {
                    vec![Input::RouteInstalled]
                }
            }
            Action::Probe => {
                if self.draws.chance(10) {
                    return vec![Input::ProbeNotDialed];
                }
                if self.draws.chance(70) {
                    let travel = self.draws.within(2 * SECOND, 75 * SECOND);
                    self.later(
                        now + travel,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::ProbeArrived {
                                minted_at: now,
                                arrived_at: now + travel,
                                asleep: shekyl_timing_engine::Asleep::NONE,
                            },
                        },
                    );
                }
                vec![Input::ProbeDialed { minted_at: now }]
            }
            Action::ProbeAfterJump => vec![Input::JumpProbeDrawn {
                draw: self.draws.next(),
            }],
            Action::WatchState => {
                let at = now + self.draws.within(2 * SECOND, 20 * SECOND);
                self.later(
                    at,
                    Later::Incarnation {
                        generation: self.generation,
                        input: Input::StateFileAppeared,
                    },
                );
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Send a request: its answer comes later, tagged with its number.
    fn send(&mut self, action: &Action, now: u64) {
        let Some(number) = self.coupled.core().and_then(Core::in_flight) else {
            return;
        };
        let latency = self.draws.within(SECOND / 50, SECOND / 3);
        let inputs = match action {
            Action::Spawn(_) => {
                self.generation += 1;
                self.progress = 0;
                if self.draws.chance(5) {
                    vec![Input::SpawnFailed]
                } else {
                    self.bootstrap(now + latency);
                    vec![Input::Spawned]
                }
            }
            Action::Sample => {
                if self.draws.chance(2) {
                    // No answer: the reply bound decides.
                    return;
                }
                self.read += self.draws.within(1_000, 200_000);
                let wall = Self::wall(now);
                vec![
                    Input::DirectorySample {
                        progress: Some(self.progress),
                        socks: Some("127.0.0.1:9150".parse().expect("socks")),
                        read: Some(self.read),
                    },
                    Input::ConsensusClock {
                        valid_after: wall.saturating_sub(self.draws.within(0, 3_000)),
                        wall,
                    },
                ]
            }
            Action::AddOnion => match self.draws.within(0, 24) {
                0 => vec![Input::OnionRejected],
                1 => vec![Input::ForwardAbsent],
                _ => {
                    self.rounds(now + latency);
                    vec![Input::OnionPublished]
                }
            },
            Action::RefetchDescriptor => vec![Input::DescriptorRefetched {
                draw: self.draws.next(),
            }],
            Action::CheckDirectories => {
                let count = self.draws.within(0, 4);
                let fetches = (0..count)
                    .map(|place| DirectoryFetch {
                        upload: RoundUpload {
                            hsdir: fingerprint(place),
                            descriptor_id: DESCRIPTOR_ID.to_owned(),
                            descriptor: DescriptorKey::new(0),
                            ended: if self.draws.chance(85) {
                                UploadEnd::Uploaded
                            } else {
                                UploadEnd::Failed
                            },
                        },
                        draw: self.draws.next(),
                    })
                    .collect();
                vec![Input::DirectoriesDrawn {
                    fetches,
                    ours: self.draws.chance(90).then(|| ServiceDescriptor {
                        descriptor_id: DESCRIPTOR_ID.to_owned(),
                        revision_counter: REVISION,
                    }),
                    open_uploads: OpenUploads::default(),
                }]
            }
            Action::FetchFromDirectory { hsdir } => {
                let hsdir = *hsdir;
                let asked = now + latency + SECOND / 2;
                self.later(
                    asked,
                    Later::Incarnation {
                        generation: self.generation,
                        input: Input::DirectoryAsked {
                            hsdir,
                            descriptor_id: DESCRIPTOR_ID.to_owned(),
                        },
                    },
                );
                if !self.draws.chance(15) {
                    let answer = match self.draws.within(0, 9) {
                        0 | 1 => DirectoryAnswer::NotFound,
                        2 => DirectoryAnswer::Other,
                        _ => DirectoryAnswer::Received {
                            revision_counter: Some(REVISION),
                        },
                    };
                    let at = asked + self.draws.within(SECOND, 70 * SECOND);
                    self.later(
                        at,
                        Later::Incarnation {
                            generation: self.generation,
                            input: Input::DirectoryAnswered {
                                hsdir,
                                descriptor_id: Some(DESCRIPTOR_ID.to_owned()),
                                answer,
                            },
                        },
                    );
                }
                vec![Input::DirectoryFetchAccepted { hsdir }]
            }
            Action::PinGuards => {
                if self.draws.chance(10) {
                    vec![Input::GuardsUnfilled]
                } else {
                    let wall = Self::wall(now);
                    vec![Input::GuardsPinned {
                        next_expiry: Some(GuardExpiry::at(
                            UNIX_EPOCH + Duration::from_secs(wall + 24 * 3_600),
                        )),
                        wall,
                    }]
                }
            }
            _ => Vec::new(),
        };
        self.later(now + latency, Later::Reply { number, inputs });
    }

    /// A launched Tor's bootstrap: its progress, then the ready gate.
    fn bootstrap(&mut self, from: u64) {
        let generation = self.generation;
        let mut at = from;
        for progress in [10_u8, 45, 75, 90] {
            at += self.draws.within(SECOND, 8 * SECOND);
            self.later(
                at,
                Later::Incarnation {
                    generation,
                    input: Input::BootstrapNoted { progress },
                },
            );
        }
        at += self.draws.within(SECOND, 20 * SECOND);
        self.later(
            at,
            Later::Incarnation {
                generation,
                input: Input::BootstrapComplete,
            },
        );
    }

    /// The descriptor rounds a publish starts, and the later rounds Tor
    /// uploads on its own while the incarnation lives.
    fn rounds(&mut self, from: u64) {
        let generation = self.generation;
        let mut start = from;
        for _ in 0..3 {
            for place in [0_u64, 1] {
                let descriptor = DescriptorKey::new(place);
                let began = start + self.draws.within(SECOND, 4 * SECOND);
                let first = began + self.draws.within(SECOND / 2, 3 * SECOND);
                let ended = first + self.draws.within(2 * SECOND, 15 * SECOND);
                let begun = 6;
                let uploaded = u32::try_from(self.draws.within(0, 6)).expect("small");
                let refused = u32::try_from(self.draws.within(0, u64::from(begun - uploaded)))
                    .expect("small");
                for (at, input) in [
                    (began, Input::UploadRoundStarted { descriptor }),
                    (
                        first,
                        Input::FirstUploaded {
                            descriptor,
                            draw: self.draws.next(),
                        },
                    ),
                    (
                        ended,
                        Input::UploadRoundEnded {
                            descriptor,
                            tally: RoundTally {
                                uploaded,
                                refused,
                                begun,
                            },
                            draw: self.draws.next(),
                        },
                    ),
                ] {
                    self.later(at, Later::Incarnation { generation, input });
                }
            }
            start += self.draws.within(30 * MINUTE, 90 * MINUTE);
        }
    }
}
