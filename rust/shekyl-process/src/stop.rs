// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The stop triggers every Shekyl program takes: `shekyld`,
//! `shekyl-wallet-rpc`, `shekyl-cli` and `shekyl-rpc-tunnel`
//! (`DAEMON_CONFIG_CUTOVER.md` §2.2 step 9; Rick, 2026-11-20).
//!
//! - **Unix:** `SIGTERM`, `SIGINT` and `SIGHUP`. **Windows:** every console
//!   event (Ctrl-C, Ctrl-Break, the window's close, logoff and shutdown).
//!   A program the service manager started takes no console event: its
//!   stops are the manager's stop and pre-shutdown controls, delivered by
//!   `service_control` on the manager's thread
//!   (`Inherited::under_service_manager`; both are built on Windows only).
//!   The first stop is a clean one: the program closes what it holds and
//!   exits.
//! - **A second stop exits at once** with [`EXIT_SECOND_STOP`] and no
//!   cleanup (Rick, 2026-10-14, restated 2026-11-20): `SIGINT`, `SIGTERM`
//!   or any Windows console event after the first stop. **A `SIGHUP` never
//!   counts as the second stop** (Rick, 2026-11-21): the escape exists for
//!   a person pressing Ctrl-C again, and a closing terminal under bash
//!   sends two hangups, the kernel's and the shell's, 0.1 ms apart. Every program is safe to kill: its next start takes over
//!   or clears what a kill left.
//! - **An inherited ignore is kept** ([`Inherited`], read before any handler
//!   is installed). On Unix an ignored `SIGINT` is not taken and the start
//!   says so once (IG-14); an ignored `SIGHUP` (`nohup`) is not taken and
//!   nothing is said. Windows has no read of the inherited ignore-Ctrl-C
//!   attribute, so a Windows start names the stops that always work.
//!
//! [`Stops::arm`] opens the streams on a thread of their own, with a
//! runtime of their own, for the process's life. A Windows service opens
//! none: nothing there arrives on a stream, and a console handler would
//! stop the service when some other account logs off. A program's runtimes
//! can end, and a second stop must still exit at once: the program's
//! runtime shuts down before its last steps (the lock's release, the log's
//! flush), and a stream nobody polls neither exits nor lets Windows end
//! the process with the status ruled. The first stop waits in [`Stops`]
//! until the program asks for it, so one that arrives before the program's
//! first wait is kept.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::sync::watch;

/// The exit status of a second stop: 128 plus `SIGINT`, the status a
/// shell gives a program its interrupt ended.
pub const EXIT_SECOND_STOP: i32 = 130;

/// The exit status of a program a first stop ended once it had closed what
/// it holds: the same 128 plus `SIGINT`. A host whose main thread is not
/// waiting on the work the stop ended (`shekyl-cli` over its self-hosted
/// wallet server) exits with it, and so does that server's watcher, so the
/// status does not depend on which of them ends the process first.
pub const EXIT_STOPPED: i32 = 130;

/// A stop trigger the operating system delivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// `SIGINT`: Ctrl-C in the program's terminal.
    #[cfg(unix)]
    Interrupt,
    /// `SIGTERM`: a service manager's stop.
    #[cfg(unix)]
    Terminate,
    /// `SIGHUP`: the program's terminal closed.
    #[cfg(unix)]
    Hangup,
    /// Ctrl-C in the program's console.
    #[cfg(windows)]
    CtrlC,
    /// Ctrl-Break in the program's console.
    #[cfg(windows)]
    CtrlBreak,
    /// The program's console window closed.
    #[cfg(windows)]
    WindowClose,
    /// The user logged off.
    #[cfg(windows)]
    Logoff,
    /// The system is shutting down.
    #[cfg(windows)]
    Shutdown,
    /// The service manager's stop control (`SERVICE_CONTROL_STOP`).
    #[cfg(windows)]
    ServiceStop,
    /// The service manager's pre-shutdown control
    /// (`SERVICE_CONTROL_PRESHUTDOWN`): the system is about to shut down,
    /// and waits for the service's stop.
    #[cfg(windows)]
    Preshutdown,
}

impl Trigger {
    /// The trigger's name, as the programs report it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Interrupt => "SIGINT",
            #[cfg(unix)]
            Self::Terminate => "SIGTERM",
            #[cfg(unix)]
            Self::Hangup => "SIGHUP",
            #[cfg(windows)]
            Self::CtrlC => "Ctrl-C",
            #[cfg(windows)]
            Self::CtrlBreak => "Ctrl-Break",
            #[cfg(windows)]
            Self::WindowClose => "window close",
            #[cfg(windows)]
            Self::Logoff => "logoff",
            #[cfg(windows)]
            Self::Shutdown => "shutdown",
            #[cfg(windows)]
            Self::ServiceStop => "the service stop",
            #[cfg(windows)]
            Self::Preshutdown => "the system's shutdown",
        }
    }
}

impl Trigger {
    /// Whether this trigger, arriving after the first stop, exits at once.
    /// Every trigger but `SIGHUP` does (Rick, 2026-11-21). A service
    /// control never arrives second: the dispatcher accepts no control once
    /// the service is stopping.
    #[must_use]
    pub fn counts_as_a_second_stop(self) -> bool {
        match self {
            #[cfg(unix)]
            Self::Hangup => false,
            #[cfg(unix)]
            Self::Interrupt | Self::Terminate => true,
            #[cfg(windows)]
            Self::CtrlC
            | Self::CtrlBreak
            | Self::WindowClose
            | Self::Logoff
            | Self::Shutdown
            | Self::ServiceStop
            | Self::Preshutdown => true,
        }
    }
}

impl fmt::Display for Trigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the start can know about inherited requests to ignore a stop,
/// fixed before this process installs a handler.
///
/// On Unix the requests are `SIG_IGN` dispositions. A non-interactive
/// background list (`sh -c 'p &'`) and `trap "" INT` ignore `SIGINT`;
/// `nohup` ignores `SIGHUP`. An interactive `&` sets neither. On Windows
/// the request is the inherited ignore-Ctrl-C attribute, which has no
/// documented read; `start /b` does not set it. A Windows program the
/// service manager started takes no console event at all
/// (`Self::under_service_manager`, built on Windows only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inherited {
    /// `SIGINT` was `SIG_IGN`: it is not taken, and the start says so.
    #[cfg(unix)]
    interrupt_ignored: bool,
    /// `SIGHUP` was `SIG_IGN`: it is not taken, and nothing is said.
    #[cfg(unix)]
    hangup_ignored: bool,
    /// The service manager started this process: its stop and pre-shutdown
    /// controls are the stops, and no console event is taken. The system
    /// sends every service process the console's logoff event whenever any
    /// account logs off, and its shutdown event after the pre-shutdown
    /// control, so a service that took them would stop at someone else's
    /// logoff and read the shutdown as a second stop.
    #[cfg(windows)]
    service_manager: bool,
}

impl Inherited {
    /// The observation, before anything in the process installs a handler.
    #[must_use]
    pub fn at_start() -> Self {
        #[cfg(unix)]
        {
            Self {
                interrupt_ignored: is_ignored(libc::SIGINT),
                hangup_ignored: is_ignored(libc::SIGHUP),
            }
        }
        #[cfg(windows)]
        {
            Self {
                service_manager: false,
            }
        }
    }

    /// A process the service manager started (`StartServiceCtrlDispatcherW`
    /// connected): its stops are the controls [`service_control`] delivers,
    /// and no console event is taken.
    #[cfg(windows)]
    #[must_use]
    pub fn under_service_manager() -> Self {
        Self {
            service_manager: true,
        }
    }

    /// No inherited ignore: every trigger is taken. For tests that are not
    /// about an inherited ignore.
    #[must_use]
    pub fn none() -> Self {
        #[cfg(unix)]
        {
            Self {
                interrupt_ignored: false,
                hangup_ignored: false,
            }
        }
        #[cfg(windows)]
        {
            Self {
                service_manager: false,
            }
        }
    }

    /// Whether this process takes `trigger`: `false` only for a stop its
    /// start inherited an ignore of, which a child it spawns inherits too.
    /// `SIGTERM` is always taken. Windows cannot read its one request, so
    /// every console event reads as taken there, except by a process the
    /// service manager started, which takes the service controls alone.
    #[must_use]
    pub fn takes(self, trigger: Trigger) -> bool {
        match trigger {
            #[cfg(unix)]
            Trigger::Interrupt => !self.interrupt_ignored,
            #[cfg(unix)]
            Trigger::Hangup => !self.hangup_ignored,
            #[cfg(unix)]
            Trigger::Terminate => true,
            #[cfg(windows)]
            Trigger::CtrlC
            | Trigger::CtrlBreak
            | Trigger::WindowClose
            | Trigger::Logoff
            | Trigger::Shutdown => !self.service_manager,
            #[cfg(windows)]
            Trigger::ServiceStop | Trigger::Preshutdown => self.service_manager,
        }
    }

    /// The IG-14 line this start owes, naming `program`, if it owes one.
    ///
    /// Unix owes a line only when `SIGINT` was ignored. Windows owes its
    /// line on every start, because the attribute cannot be read, except
    /// under the service manager, which has no console and stops the
    /// service its own way.
    #[must_use]
    pub fn line(self, program: &str) -> Option<String> {
        #[cfg(unix)]
        {
            self.observed_line(program)
        }
        #[cfg(windows)]
        {
            (!self.service_manager).then(|| {
                format!(
                    "Stop {program} with Ctrl-Break or by closing its window. Ctrl-C stops it \
                 too, unless the program that started it asked for Ctrl-C to be ignored, \
                 which Windows does not let {program} read."
                )
            })
        }
    }

    /// The line for an ignore this start observed: Unix's, never Windows'
    /// every-start line. For an interactive program, whose console is the
    /// operator's own (`shekyl-cli`; Rick, 2026-11-20).
    #[must_use]
    pub fn observed_line(self, program: &str) -> Option<String> {
        #[cfg(unix)]
        {
            self.interrupt_ignored.then(|| {
                format!(
                    "Ctrl-C is off because the program that started {program} asked for it. \
                     Stop it with SIGTERM or the service stop."
                )
            })
        }
        #[cfg(windows)]
        {
            let _ = program;
            None
        }
    }
}

/// `true` when `signal`'s disposition is `SIG_IGN` at the time of the call.
/// A failed read is `false`, so the signal is taken.
#[cfg(unix)]
#[allow(unsafe_code)]
fn is_ignored(signal: libc::c_int) -> bool {
    // SAFETY: `sigaction` with a null new action only reads the current
    // disposition into `current`, a local of the type it writes; a zeroed
    // `sigaction` is a valid value of that plain C struct.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: as above; `signal` is one of the valid numbers this module
    // passes.
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &raw mut current) };
    read == 0 && current.sa_sigaction == libc::SIG_IGN
}

/// How [`Stops::first`] ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstStop {
    /// This arm's first stop.
    Stop(Trigger),
    /// A later [`Stops::arm`] replaced this arm. A stop already stored on
    /// it is not delivered: that stop belongs to the start that was replaced.
    Replaced,
}

/// The armed stops, as one program start sees them. Cloned handles see the
/// same first stop.
#[derive(Clone, Debug)]
pub struct Stops {
    first: watch::Receiver<Option<Trigger>>,
}

/// One arm's first stop. The owner sends the first trigger here, and exits
/// at once on a trigger that finds one already sent.
type Arm = Arc<watch::Sender<Option<Trigger>>>;

/// The arm the owner reports to: the latest [`Stops::arm`]'s.
static CURRENT: Mutex<Option<Arm>> = Mutex::new(None);

/// Whether the owner thread opened its streams: `Err` holds the kind and
/// words of the refusal, for every later arm to return.
static OWNER: OnceLock<Result<(), (io::ErrorKind, String)>> = OnceLock::new();

impl Stops {
    /// Take the stop triggers `inherited` allows, for the process's life.
    ///
    /// The first call opens the streams on the owner's thread. A Windows
    /// service (`Inherited::under_service_manager`, built on Windows only)
    /// opens none: its stops arrive through `service_control` on the service
    /// manager's thread.
    /// A platform that refuses a stream refuses this call and every later
    /// one. A later call (a test that starts a program twice in one process)
    /// starts a fresh arm on the same streams. The previous arm's
    /// [`Stops::first`] ends [`FirstStop::Replaced`] and does not yield a
    /// stop it had stored. `inherited` is the first call's.
    ///
    /// # Errors
    /// The operating system refused a stream, or the owner's thread or
    /// runtime could not start.
    pub fn arm(inherited: Inherited) -> io::Result<Self> {
        let (sender, first) = watch::channel(None);
        *CURRENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(sender));
        OWNER
            .get_or_init(|| start_owner(inherited).map_err(|e| (e.kind(), e.to_string())))
            .clone()
            .map_err(|(kind, words)| io::Error::new(kind, words))?;
        Ok(Self { first })
    }

    /// This arm's first stop, at once when it has already arrived.
    /// [`FirstStop::Replaced`] when a later [`Self::arm`] has taken the
    /// streams, including when this arm already held a stop: that stop is
    /// not this wait's to deliver.
    pub async fn first(&mut self) -> FirstStop {
        wait_for_first(&mut self.first).await
    }
}

/// The next stop stored in `slot`, or [`FirstStop::Replaced`] when every
/// sender is gone. The closed check comes before the stored value: a
/// replaced arm's stop belongs to the start that was replaced.
async fn wait_for_first(slot: &mut watch::Receiver<Option<Trigger>>) -> FirstStop {
    loop {
        if slot.has_changed().is_err() {
            return FirstStop::Replaced;
        }
        // Copy the stop out so the watch borrow ends before the close is
        // checked again: the sender can close between the two reads.
        let stored = *slot.borrow_and_update();
        if let Some(trigger) = stored {
            if slot.has_changed().is_err() {
                return FirstStop::Replaced;
            }
            return FirstStop::Stop(trigger);
        }
        if slot.changed().await.is_err() {
            return FirstStop::Replaced;
        }
    }
}

/// A trigger, from the owner's thread: the first stop of the current arm,
/// or a second stop, which exits at once. A `SIGHUP` after the first stop
/// is not a second stop: it is dropped. Returns whether an arm took it:
/// before the first [`Stops::arm`] nothing does.
fn deliver(trigger: Trigger) -> bool {
    let arm = CURRENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    deliver_to(arm, trigger)
}

/// [`deliver`], to `arm`.
fn deliver_to(arm: Option<Arm>, trigger: Trigger) -> bool {
    let Some(arm) = arm else {
        return false;
    };
    if arm.borrow().is_some() {
        if trigger.counts_as_a_second_stop() {
            exit_at_once();
        }
        return true;
    }
    arm.send_replace(Some(trigger));
    true
}

/// A stop the Windows service manager sent. These are the only stops a
/// service takes: a console event is not one of them, so it cannot be
/// delivered here.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceControl {
    /// `SERVICE_CONTROL_STOP`.
    Stop,
    /// `SERVICE_CONTROL_PRESHUTDOWN`: the system is about to shut down, and
    /// waits for the service's stop.
    Preshutdown,
}

/// A control the service manager sent this process, delivered as every
/// other trigger is. Called on the dispatcher's thread by the program's
/// control handler, which must return at once: this only stores the stop.
/// Returns whether the program took it. Before the program armed its stops
/// it does not, and the dispatcher ends the process, as a Unix stop that
/// arrives before the handlers are installed does.
#[cfg(windows)]
#[must_use]
pub fn service_control(control: ServiceControl) -> bool {
    let trigger = match control {
        ServiceControl::Stop => Trigger::ServiceStop,
        ServiceControl::Preshutdown => Trigger::Preshutdown,
    };
    deliver(trigger)
}

/// Ends this process now, with [`EXIT_SECOND_STOP`], running nothing: no
/// destructor, no exit handler, no flush. Every program is safe to kill.
#[allow(unsafe_code)]
fn exit_at_once() -> ! {
    #[cfg(unix)]
    {
        // SAFETY: `_exit` ends the process; it reads and writes no memory
        // of ours and does not return.
        unsafe { libc::_exit(EXIT_SECOND_STOP) }
    }
    #[cfg(windows)]
    {
        crate::harden::end_process(EXIT_SECOND_STOP);
        // `TerminateProcess` on the calling process does not return.
        std::process::abort()
    }
}

/// Starts the owner's thread and waits until its streams are open. A
/// Windows service has no stream to open: its controls arrive on the
/// service manager's thread through `service_control`, and opening a
/// console stream would install the process's console handler.
fn start_owner(inherited: Inherited) -> io::Result<()> {
    #[cfg(windows)]
    if inherited.service_manager {
        return Ok(());
    }
    let (opened, opening) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    std::thread::Builder::new()
        .name("shekyl-stops".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    drop(opened.send(Err(e)));
                    return;
                }
            };
            runtime.block_on(async move {
                let mut streams = match Streams::open(inherited) {
                    Ok(streams) => streams,
                    Err(e) => {
                        drop(opened.send(Err(e)));
                        return;
                    }
                };
                drop(opened.send(Ok(())));
                loop {
                    deliver(streams.next().await);
                }
            });
        })?;
    opening
        .recv()
        .map_err(|_| io::Error::other("the stop owner ended before it opened its streams"))?
}

/// The open streams. On Unix an inherited ignore leaves its stream unopened,
/// so its disposition stays `SIG_IGN`.
#[cfg(unix)]
struct Streams {
    terminate: tokio::signal::unix::Signal,
    interrupt: Option<tokio::signal::unix::Signal>,
    hangup: Option<tokio::signal::unix::Signal>,
}

#[cfg(unix)]
impl Streams {
    fn open(inherited: Inherited) -> io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        let taken = |trigger: Trigger, kind: SignalKind| -> io::Result<_> {
            if inherited.takes(trigger) {
                signal(kind).map(Some)
            } else {
                Ok(None)
            }
        };
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: taken(Trigger::Interrupt, SignalKind::interrupt())?,
            hangup: taken(Trigger::Hangup, SignalKind::hangup())?,
        })
    }

    /// The next trigger. An unopened stream's arm is disabled.
    async fn next(&mut self) -> Trigger {
        tokio::select! {
            _ = self.terminate.recv() => Trigger::Terminate,
            Some(()) = fired(self.interrupt.as_mut()) => Trigger::Interrupt,
            Some(()) = fired(self.hangup.as_mut()) => Trigger::Hangup,
        }
    }
}

/// `Some` when `stream` was opened and then fired; `None` at once when it
/// was not opened, which disables the caller's `select` arm.
#[cfg(unix)]
async fn fired(stream: Option<&mut tokio::signal::unix::Signal>) -> Option<()> {
    stream?.recv().await
}

/// Every console event. A service never builds one: opening these streams
/// installs the process's console handler, and the system sends every
/// service the console's logoff event whenever any account logs off.
/// Opening `ctrl_c` does not clear the inherited ignore-Ctrl-C attribute,
/// and Windows withholds Ctrl-C while it is set. The window's close, logoff
/// and shutdown end the process when the handler returns; tokio parks the
/// handler's thread instead, so the program's clean stop runs inside the
/// system's grace period.
#[cfg(windows)]
struct Streams {
    ctrl_c: tokio::signal::windows::CtrlC,
    ctrl_break: tokio::signal::windows::CtrlBreak,
    close: tokio::signal::windows::CtrlClose,
    logoff: tokio::signal::windows::CtrlLogoff,
    shutdown: tokio::signal::windows::CtrlShutdown,
}

#[cfg(windows)]
impl Streams {
    fn open(inherited: Inherited) -> io::Result<Self> {
        use tokio::signal::windows;
        // `start_owner` does not call this for a service. A call that did
        // would install the console handler the early return exists to avoid.
        if inherited.service_manager {
            return Err(io::Error::other(
                "a service opens no console stream; its stops are service controls",
            ));
        }
        Ok(Self {
            ctrl_c: windows::ctrl_c()?,
            ctrl_break: windows::ctrl_break()?,
            close: windows::ctrl_close()?,
            logoff: windows::ctrl_logoff()?,
            shutdown: windows::ctrl_shutdown()?,
        })
    }

    async fn next(&mut self) -> Trigger {
        tokio::select! {
            _ = self.ctrl_c.recv() => Trigger::CtrlC,
            _ = self.ctrl_break.recv() => Trigger::CtrlBreak,
            _ = self.close.recv() => Trigger::WindowClose,
            _ = self.logoff.recv() => Trigger::Logoff,
            _ = self.shutdown.recv() => Trigger::Shutdown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a start says about an interrupt. On Unix only an ignored
    /// `SIGINT` is said, naming the program and the stop that works; an
    /// ignored `SIGHUP` alone says nothing, and an ignored trigger is not
    /// taken while `SIGTERM` always is. On Windows every console start names
    /// the stops that always work, except where the operator's own console
    /// is the program's, and every console event is taken; a start under the
    /// service manager says nothing and takes the service controls alone,
    /// never a console event (another account's logoff reaches every
    /// service). Red edits: say the Unix line when `SIGINT` is taken, say a
    /// line for `nohup`, drop the program's name, take an ignored trigger,
    /// refuse a Windows console event at a console, or take a logoff under
    /// the service manager.
    #[test]
    fn the_start_names_the_program_and_the_stops_that_work() {
        assert_eq!(Inherited::none().observed_line("shekyld"), None);
        #[cfg(unix)]
        {
            assert_eq!(Inherited::none().line("shekyld"), None);
            let nohup = Inherited {
                interrupt_ignored: false,
                hangup_ignored: true,
            };
            assert_eq!(nohup.line("shekyld"), None, "nohup is not announced");
            assert!(!nohup.takes(Trigger::Hangup) && nohup.takes(Trigger::Interrupt));
            let background = Inherited {
                interrupt_ignored: true,
                hangup_ignored: false,
            };
            let line = background
                .line("shekyl-wallet-rpc")
                .expect("an ignored SIGINT is said");
            assert_eq!(
                line,
                "Ctrl-C is off because the program that started shekyl-wallet-rpc asked for \
                 it. Stop it with SIGTERM or the service stop."
            );
            assert_eq!(background.observed_line("shekyl-wallet-rpc"), Some(line));
            assert!(!background.takes(Trigger::Interrupt) && background.takes(Trigger::Hangup));
            for ignored in [nohup, background] {
                assert!(ignored.takes(Trigger::Terminate), "SIGTERM is always taken");
            }
        }
        #[cfg(windows)]
        {
            let line = Inherited::none()
                .line("shekyl-rpc-tunnel")
                .expect("every Windows start names its stops");
            assert!(
                line.starts_with(
                    "Stop shekyl-rpc-tunnel with Ctrl-Break or by closing its window."
                ) && line.ends_with("which Windows does not let shekyl-rpc-tunnel read."),
                "{line}"
            );
            let console = [
                Trigger::CtrlC,
                Trigger::CtrlBreak,
                Trigger::WindowClose,
                Trigger::Logoff,
                Trigger::Shutdown,
            ];
            let service = [Trigger::ServiceStop, Trigger::Preshutdown];
            for start in [Inherited::none(), Inherited::at_start()] {
                for trigger in console {
                    assert!(start.takes(trigger), "a console start takes {trigger}");
                }
                for trigger in service {
                    assert!(!start.takes(trigger), "a console start has no {trigger}");
                }
            }
            let served = Inherited::under_service_manager();
            assert_eq!(served.line("shekyld"), None, "a service has no console");
            for trigger in console {
                assert!(!served.takes(trigger), "a service takes no {trigger}");
            }
            for trigger in service {
                assert!(served.takes(trigger), "a service takes {trigger}");
            }
        }
    }

    /// The names the programs report, one per trigger.
    #[test]
    fn every_trigger_has_its_name() {
        #[cfg(unix)]
        let all = [
            (Trigger::Interrupt, "SIGINT"),
            (Trigger::Terminate, "SIGTERM"),
            (Trigger::Hangup, "SIGHUP"),
        ];
        #[cfg(windows)]
        let all = [
            (Trigger::CtrlC, "Ctrl-C"),
            (Trigger::CtrlBreak, "Ctrl-Break"),
            (Trigger::WindowClose, "window close"),
            (Trigger::Logoff, "logoff"),
            (Trigger::Shutdown, "shutdown"),
            (Trigger::ServiceStop, "the service stop"),
            (Trigger::Preshutdown, "the system's shutdown"),
        ];
        for (trigger, name) in all {
            assert_eq!(trigger.to_string(), name);
        }
    }

    fn one_trigger() -> Trigger {
        #[cfg(unix)]
        {
            Trigger::Terminate
        }
        #[cfg(windows)]
        {
            Trigger::CtrlC
        }
    }

    /// A service control is the stop, and arming a service opens no console
    /// stream: the delivery is this call, on the caller's thread. Red edit:
    /// drop the `deliver` in `service_control`, and the wait times out.
    #[cfg(windows)]
    #[test]
    fn a_service_control_is_delivered_without_a_console_stream() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let mut stops = Stops::arm(Inherited::under_service_manager()).expect("the arm");
            assert!(service_control(ServiceControl::Stop), "the arm took it");
            let delivered =
                tokio::time::timeout(std::time::Duration::from_secs(2), stops.first()).await;
            assert_eq!(
                delivered,
                Ok(FirstStop::Stop(Trigger::ServiceStop)),
                "the service stop did not arrive"
            );
        });
    }

    /// A stop before any arm is taken by none, and the caller hears so: the
    /// Windows dispatcher then ends the process, as a Unix stop before the
    /// handlers are installed does. An arm takes the first stop, and a
    /// repeat that is not a second stop. Red edit: answer `true` with no
    /// arm, and a service stop during the node's store open is lost.
    #[test]
    fn a_stop_before_any_arm_is_taken_by_none() {
        let trigger = one_trigger();
        assert!(!deliver_to(None, trigger));
        let (sender, _held) = watch::channel(None::<Trigger>);
        let arm: Arm = Arc::new(sender);
        assert!(deliver_to(Some(arm.clone()), trigger));
        assert_eq!(*arm.borrow(), Some(trigger));
        #[cfg(unix)]
        assert!(deliver_to(Some(arm), Trigger::Hangup));
    }

    /// A live arm delivers the stop it holds. A replaced arm ends, and a
    /// stop already stored on it is not delivered: the sender is closed
    /// before the value is read. Red edit: return the stored stop after
    /// the sender is gone (`first` borrows before it notices the close).
    #[test]
    fn a_replaced_arm_ends_without_delivering_its_stored_stop() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let trigger = one_trigger();
            let (sender, mut live) = watch::channel(Some(trigger));
            assert_eq!(wait_for_first(&mut live).await, FirstStop::Stop(trigger));
            drop(sender);

            let (sender, mut replaced) = watch::channel(Some(trigger));
            drop(sender);
            assert_eq!(wait_for_first(&mut replaced).await, FirstStop::Replaced);

            let (sender, mut empty) = watch::channel(None::<Trigger>);
            drop(sender);
            assert_eq!(wait_for_first(&mut empty).await, FirstStop::Replaced);
        });
    }
}
