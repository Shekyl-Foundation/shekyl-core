// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A program's side of the service manager (RT-W14,
//! `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D1): the dispatcher a service process
//! enters at its start, the control handler, and the states it reports.
//!
//! [`dispatch`] connects this process to the service manager
//! (`StartServiceCtrlDispatcherW`), which runs the program's body on a
//! thread of its own with a [`Status`] to report on. Started outside the
//! service manager, the connect fails at once and nothing runs
//! ([`DispatchFault::NotUnderManager`]).
//!
//! - **Starting:** `SERVICE_START_PENDING`, reported as soon as the
//!   handler is registered and then a checkpoint per [`Status::starting`],
//!   accepting the stop and pre-shutdown controls: a start is as long as
//!   the open of a store the last stop did not close, and a stop must reach
//!   it. A start report once the state has moved on is not made.
//! - **Running:** [`Status::running`], once the program can be reached,
//!   unless a stop came first; it accepts the same two controls.
//! - **Stopping:** the handler reports `SERVICE_STOP_PENDING` itself, before
//!   it hands the control on, so a second stop finds a service that accepts
//!   none; [`Status::stopping`] advances the checkpoint through the
//!   program's teardown. A stop the program does not take, because it has
//!   not yet armed its stops (the node arms them once its store is open),
//!   ends the process, as a Unix stop that arrives before a program
//!   installs its handlers does: the handler reports the service stopped,
//!   cleanly, so the service manager does not read the end as a failure
//!   and start it again, and answers the control; the dispatcher, which
//!   returns once the service is stopped, then ends the process. Ended
//!   inside the handler, the process would break the pipe the control
//!   came on, and the caller would read the stop as failed
//!   (`ERROR_BROKEN_PIPE`, measured on a Windows host). Every Shekyl
//!   program is safe to kill; its next start repairs what a kill left.
//! - **Stopped:** when the body returns, with its exit status: `NO_ERROR`
//!   for 0, otherwise `ERROR_SERVICE_SPECIFIC_ERROR` with the status as the
//!   service-specific code. Nothing runs after it but the dispatcher's
//!   return.
//!
//! - **Start arguments:** the body is handed the arguments the start
//!   gave after the service's name, read within bounds
//!   ([`StartArguments`]). The program judges them; they are never its
//!   command line, which is the one the service was registered with.
//!
//! The service is registered `SERVICE_WIN32_OWN_PROCESS`, so the table's
//! one entry needs no name, and the handler is registered under whatever
//! name the service manager passes the service's main function.

#![cfg(windows)]

use std::ffi::{c_void, OsString};
use std::io;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

use crate::sid::last_error;

/// A control the service manager sent, which the program takes as a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// `SERVICE_CONTROL_STOP`.
    Stop,
    /// `SERVICE_CONTROL_PRESHUTDOWN`: the system shuts down once the
    /// service stops, or once the service's pre-shutdown timeout passes.
    Preshutdown,
}

/// Why [`dispatch`] ran nothing.
#[derive(Debug)]
pub enum DispatchFault {
    /// The service manager did not start this process
    /// (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`): it runs at a console.
    NotUnderManager,
    /// The service manager refused, with the OS error.
    Os(io::Error),
}

impl std::fmt::Display for DispatchFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUnderManager => f.write_str("the service manager did not start this process"),
            Self::Os(error) => write!(f, "the service manager refused: {error}"),
        }
    }
}

impl std::error::Error for DispatchFault {}

/// The controls a starting or running service accepts: the stop and the
/// pre-shutdown. A stopping one accepts none.
const STOPS: u32 = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN;

/// The controls a service accepts in `state`.
const fn accepted_in(state: u32) -> u32 {
    if state == SERVICE_START_PENDING || state == SERVICE_RUNNING {
        STOPS
    } else {
        0
    }
}

/// The most arguments a start may pass after the service's name and still
/// be read: more is [`StartArguments::Over`]. No Shekyl service takes
/// more than one.
pub const START_ARGUMENTS_MAX: usize = 4;

/// The longest start argument read, in UTF-16 units: a longer one is
/// [`StartArguments::Over`].
pub const START_ARGUMENT_UNITS_MAX: usize = 256;

/// The arguments this start was given after the service's name
/// (`StartServiceW`'s), which the service manager passes the service's
/// main function. Whoever may start the service chose them, so they are
/// read within bounds and judged by the program, never taken as its
/// command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartArguments {
    /// Each argument, as given; empty for a start that gave none.
    Given(Vec<OsString>),
    /// More than [`START_ARGUMENTS_MAX`] arguments, one longer than
    /// [`START_ARGUMENT_UNITS_MAX`], or a null one.
    Over,
}

/// The program's body: it runs on the service manager's thread, reports on
/// `Status`, and returns the process's exit status.
type Body = Box<dyn FnOnce(&'static Status, StartArguments) -> i32 + Send>;

/// What [`dispatch`] hands the service's main function and its handler.
struct Dispatch {
    body: Option<Body>,
    on_control: fn(Control) -> bool,
    start_hint: Duration,
    stop_hint: Duration,
    /// The body's exit status, once it returned.
    exit: Option<i32>,
    /// Why the handler could not be registered, when it could not.
    unregistered: Option<u32>,
    /// A stop the program did not take came: the process ends once the
    /// dispatcher returns.
    end: bool,
}

/// Set once per process by [`dispatch`]: a process enters the dispatcher
/// once.
static DISPATCH: Mutex<Option<Dispatch>> = Mutex::new(None);

/// An empty name, for a service's main function the service manager passed
/// none.
static NO_NAME: [u16; 1] = [0];

/// The status handle, once the service's main function registered its
/// handler.
static STATUS: OnceLock<Status> = OnceLock::new();

fn dispatch_state() -> std::sync::MutexGuard<'static, Option<Dispatch>> {
    DISPATCH.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `body` as this process's service, under the service manager, with
/// the arguments the start gave after the service's name. Blocks
/// until the body has returned and its stop is reported; returns the body's
/// exit status. The start is reported, with `start_hint`, before the body
/// runs: the service manager's own report, made before the process
/// connected, is not the service's. `on_control` is called on the
/// dispatcher's thread for each stop or pre-shutdown control, after the
/// handler reported `SERVICE_STOP_PENDING` with `stop_hint` as its wait
/// hint, and must return at once: whether the program took the stop. One
/// it did not take, made before the program armed its stops, is reported
/// stopped and answered, and the process ends when the dispatcher returns;
/// this does not return then. A process enters this once.
///
/// # Errors
///
/// [`DispatchFault::NotUnderManager`] when the service manager did not
/// start this process, or [`DispatchFault::Os`] when it refused the connect
/// or the handler's registration. Either way the body has not run.
#[allow(unsafe_code)]
pub fn dispatch(
    body: impl FnOnce(&'static Status, StartArguments) -> i32 + Send + 'static,
    on_control: fn(Control) -> bool,
    start_hint: Duration,
    stop_hint: Duration,
) -> Result<i32, DispatchFault> {
    *dispatch_state() = Some(Dispatch {
        body: Some(Box::new(body)),
        on_control,
        start_hint,
        stop_hint,
        exit: None,
        unregistered: None,
        end: false,
    });
    // The one entry's name is ignored for an own-process service, but it
    // may not be null.
    let mut no_name: [u16; 1] = [0];
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: no_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` ends with the null entry the call requires, and it
    // and the name it points at live until the call returns, which is
    // after every service in the process has stopped.
    let connected = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    let code = (connected == 0).then(last_error);
    let ended = dispatch_state().take();
    // The service is stopped and the control answered; the body may still
    // be opening the store, and nothing of it runs on.
    if ended.as_ref().is_some_and(|state| state.end) {
        end_now();
    }
    if let Some(code) = code {
        return Err(if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            DispatchFault::NotUnderManager
        } else {
            DispatchFault::Os(os_error(code))
        });
    }
    match ended {
        Some(Dispatch {
            exit: Some(exit), ..
        }) => Ok(exit),
        Some(Dispatch {
            unregistered: Some(code),
            ..
        }) => Err(DispatchFault::Os(os_error(code))),
        _ => Err(DispatchFault::Os(io::Error::other(
            "the service manager returned without running the service",
        ))),
    }
}

/// The service's main function: register the handler, run the body, report
/// its stop.
#[allow(unsafe_code)]
unsafe extern "system" fn service_main(argc: u32, argv: *mut PWSTR) {
    // The service's name, as the service manager passes it first; an
    // own-process service's handler accepts any.
    let name: *const u16 = if argc > 0 && !argv.is_null() {
        // SAFETY: the service manager passes `argc` valid string pointers.
        unsafe { *argv }
    } else {
        NO_NAME.as_ptr()
    };
    // SAFETY: `name` is a null-terminated string the service manager owns
    // for the call; the handler is a `'static` function and takes no
    // context.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name, Some(handler), std::ptr::null()) };
    if handle.is_null() {
        let code = last_error();
        if let Some(state) = dispatch_state().as_mut() {
            state.unregistered = Some(code);
        }
        return;
    }
    let status = STATUS.get_or_init(|| Status::new(handle));
    let taken = dispatch_state()
        .as_mut()
        .and_then(|state| Some((state.body.take()?, state.start_hint)));
    let Some((body, start_hint)) = taken else {
        return;
    };
    // SAFETY: the service manager passes `argc` valid string pointers, or
    // a null vector when the start gave no arguments.
    let arguments = unsafe { start_arguments(argc, argv) };
    // The service's first report, before anything of the body runs.
    drop(status.starting(start_hint));
    let exit = body(status, arguments);
    if let Some(state) = dispatch_state().as_mut() {
        state.exit = Some(exit);
    }
    // Last: the service manager may end the process once it reads this.
    drop(status.stopped(exit));
}

/// The arguments after `argv[0]`, the service's name: each read up to
/// [`START_ARGUMENT_UNITS_MAX`] units, at most [`START_ARGUMENTS_MAX`] of
/// them.
///
/// # Safety
///
/// `argv` is null, or points at `argc` pointers, each null or at a
/// NUL-terminated UTF-16 string, as the service manager passes them.
#[allow(unsafe_code)]
unsafe fn start_arguments(argc: u32, argv: *mut PWSTR) -> StartArguments {
    use std::os::windows::ffi::OsStringExt;

    let Ok(count) = usize::try_from(argc) else {
        return StartArguments::Over;
    };
    if argv.is_null() || count <= 1 {
        return StartArguments::Given(Vec::new());
    }
    if count - 1 > START_ARGUMENTS_MAX {
        return StartArguments::Over;
    }
    let mut given = Vec::with_capacity(count - 1);
    for index in 1..count {
        // SAFETY: `index < argc`, and `argv` holds `argc` pointers.
        let argument = unsafe { *argv.add(index) };
        if argument.is_null() {
            return StartArguments::Over;
        }
        let mut len = 0;
        // SAFETY: the string is NUL-terminated, and the read stops at its
        // NUL or one unit past the bound, whichever comes first.
        while len <= START_ARGUMENT_UNITS_MAX && unsafe { *argument.add(len) } != 0 {
            len += 1;
        }
        if len > START_ARGUMENT_UNITS_MAX {
            return StartArguments::Over;
        }
        // SAFETY: the `len` units before the NUL were just read.
        let units = unsafe { std::slice::from_raw_parts(argument, len) };
        given.push(OsString::from_wide(units));
    }
    StartArguments::Given(given)
}

/// The control handler, on the dispatcher's thread.
#[allow(unsafe_code)]
unsafe extern "system" fn handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    answer(control)
}

/// The handler's answer to one control. A stop the program did not take
/// marks the process to end once the dispatcher returns, which it does
/// once the service is reported stopped and this answer is given.
fn answer(control: u32) -> u32 {
    let (code, then) = handle_control(control);
    if then == Then::End {
        if let Some(state) = dispatch_state().as_mut() {
            state.end = true;
        }
    }
    code
}

/// What the handler does once it has answered a control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    /// Returns: the program has the stop, or there was none.
    Return,
    /// Returns, and the process ends when the dispatcher does: the program
    /// could not take the stop, and the service is reported stopped.
    End,
}

/// What [`handler`] does with one control code. Stop and pre-shutdown are
/// handed to the program after the status says stopping; one the program
/// does not take is reported stopped and ends the process after the
/// handler answered it. An interrogate
/// is acknowledged; anything else is refused.
fn handle_control(control: u32) -> (u32, Then) {
    let stop = match control {
        SERVICE_CONTROL_STOP => Control::Stop,
        SERVICE_CONTROL_PRESHUTDOWN => Control::Preshutdown,
        SERVICE_CONTROL_INTERROGATE => return (NO_ERROR, Then::Return),
        _ => return (ERROR_CALL_NOT_IMPLEMENTED, Then::Return),
    };
    let (on_control, hint) = match dispatch_state().as_ref() {
        Some(state) => (state.on_control, state.stop_hint),
        None => return (NO_ERROR, Then::Return),
    };
    // Stopping before the program hears it: a second control finds a
    // service that accepts none, and a start report after it is not made.
    if let Some(status) = STATUS.get() {
        drop(status.stopping(hint));
    }
    if on_control(stop) {
        return (NO_ERROR, Then::Return);
    }
    // Stopped, as a clean stop, before the end: an end the service manager
    // saw first would be a failure, and its failure actions would start
    // the service again.
    if let Some(status) = STATUS.get() {
        drop(status.stopped(0));
    }
    (NO_ERROR, Then::End)
}

/// End this process at once, running nothing; the service is reported
/// stopped and its last control answered.
#[allow(unsafe_code)]
fn end_now() -> ! {
    // SAFETY: the pseudo-handle of this process, which needs no close; the
    // call does not return when it ends the calling process.
    unsafe { TerminateProcess(GetCurrentProcess(), 0) };
    std::process::abort()
}

/// What the service reports to the service manager, from any thread.
pub struct Status {
    handle: SERVICE_STATUS_HANDLE,
    /// The state last reported and its checkpoint.
    reported: Mutex<(u32, u32)>,
}

// SAFETY: a status handle is not a pointer this process dereferences: it is
// the service manager's token for `SetServiceStatus`, which may be called on
// any thread, and every report is serialized by `reported`'s lock.
#[allow(unsafe_code)]
unsafe impl Send for Status {}
// SAFETY: as above; `&Status` only reaches `SetServiceStatus` under the lock.
#[allow(unsafe_code)]
unsafe impl Sync for Status {}

impl Status {
    fn new(handle: SERVICE_STATUS_HANDLE) -> Self {
        Self {
            handle,
            reported: Mutex::new((SERVICE_START_PENDING, 0)),
        }
    }

    /// `SERVICE_START_PENDING`, the next checkpoint, and `hint`: how long
    /// the service manager may wait for the next report. Once the service
    /// has reported another state (running, stopping), a start report is
    /// late, and is not made.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn starting(&self, hint: Duration) -> io::Result<()> {
        let mut reported = self.lock();
        if reported.0 != SERVICE_START_PENDING {
            return Ok(());
        }
        self.pending(&mut reported, SERVICE_START_PENDING, hint)
    }

    /// `SERVICE_RUNNING`, accepting the stop and pre-shutdown controls.
    /// Once the service reported its stop, the stop came during the start:
    /// the report is not made, and the program takes the stop.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn running(&self) -> io::Result<()> {
        let mut reported = self.lock();
        if reported.0 != SERVICE_START_PENDING {
            return Ok(());
        }
        *reported = (SERVICE_RUNNING, 0);
        self.report(
            SERVICE_RUNNING,
            accepted_in(SERVICE_RUNNING),
            NO_ERROR,
            0,
            0,
            Duration::ZERO,
        )
    }

    /// `SERVICE_STOP_PENDING`, the next checkpoint, and `hint`.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn stopping(&self, hint: Duration) -> io::Result<()> {
        self.pending(&mut self.lock(), SERVICE_STOP_PENDING, hint)
    }

    /// Report `state` under the lock its caller holds: the next checkpoint
    /// of the state last reported, or the first of a new one.
    fn pending(&self, reported: &mut (u32, u32), state: u32, hint: Duration) -> io::Result<()> {
        let checkpoint = if reported.0 == state {
            reported.1.saturating_add(1)
        } else {
            1
        };
        *reported = (state, checkpoint);
        self.report(state, accepted_in(state), NO_ERROR, 0, checkpoint, hint)
    }

    /// `SERVICE_STOPPED`, with `exit` as the process's exit status.
    fn stopped(&self, exit: i32) -> io::Result<()> {
        let mut reported = self.lock();
        *reported = (SERVICE_STOPPED, 0);
        let (win32, specific) = if exit == 0 {
            (NO_ERROR, 0)
        } else {
            // A Windows exit status is a `DWORD`: the bits are the code.
            (ERROR_SERVICE_SPECIFIC_ERROR, exit.cast_unsigned())
        };
        self.report(SERVICE_STOPPED, 0, win32, specific, 0, Duration::ZERO)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (u32, u32)> {
        self.reported.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[allow(unsafe_code)]
    fn report(
        &self,
        state: u32,
        accepted: u32,
        win32: u32,
        specific: u32,
        checkpoint: u32,
        hint: Duration,
    ) -> io::Result<()> {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: win32,
            dwServiceSpecificExitCode: specific,
            dwCheckPoint: checkpoint,
            dwWaitHint: u32::try_from(hint.as_millis()).unwrap_or(u32::MAX),
        };
        // SAFETY: the handle is the one `RegisterServiceCtrlHandlerExW`
        // returned, valid for the process's life; `status` is a local.
        let ok = unsafe { SetServiceStatus(self.handle, &raw const status) };
        if ok == 0 {
            return Err(os_error(last_error()));
        }
        Ok(())
    }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::{accepted_in, handle_control, Control, Dispatch, Then, STOPS};
    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_STOP,
    };

    /// Controls this test has handed on. One test touches the process's
    /// dispatcher state.
    static HANDED: Mutex<Vec<Control>> = Mutex::new(Vec::new());

    /// A program that has armed its stops: it takes each.
    fn record(control: Control) -> bool {
        HANDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(control);
        true
    }

    /// A program that has not armed them yet.
    fn not_armed(control: Control) -> bool {
        let _taken = record(control);
        false
    }

    fn ended() -> bool {
        super::dispatch_state()
            .as_ref()
            .is_some_and(|state| state.end)
    }

    fn handed_to(on_control: fn(Control) -> bool) {
        *super::dispatch_state() = Some(Dispatch {
            body: None,
            on_control,
            start_hint: std::time::Duration::from_secs(60),
            stop_hint: std::time::Duration::from_secs(60),
            exit: None,
            unregistered: None,
            end: false,
        });
    }

    /// Stop and pre-shutdown are handed to the program. An interrogate is
    /// acknowledged and not handed on. Any other control is refused. A stop
    /// the program does not take, made before it armed its stops, ends the
    /// process once the dispatcher returns: the handler answers first, and
    /// marks the end. One test, because each case sets the process's
    /// dispatcher state. Red edits: drop the `on_control` call, and nothing
    /// is recorded; hand an interrogate on, and the record is not the
    /// stops; return without ending on a stop the program did not take, and
    /// a stop during the open of a store is lost while the service reports
    /// that it is stopping; or drop the mark, and the dispatcher returns to
    /// a process that runs on.
    #[test]
    fn a_stop_and_a_preshutdown_are_handed_to_the_program() {
        *super::dispatch_state() = Some(Dispatch {
            body: None,
            on_control: record,
            start_hint: std::time::Duration::from_secs(60),
            stop_hint: std::time::Duration::from_secs(60),
            exit: None,
            unregistered: None,
            end: false,
        });
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                *super::dispatch_state() = None;
            }
        }
        let _clear = Clear;
        HANDED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();

        let answered = (NO_ERROR, Then::Return);
        assert_eq!(handle_control(SERVICE_CONTROL_INTERROGATE), answered);
        assert_eq!(super::answer(SERVICE_CONTROL_STOP), NO_ERROR);
        assert!(!ended(), "a stop the program took ends nothing");
        assert_eq!(handle_control(SERVICE_CONTROL_PRESHUTDOWN), answered);
        assert_eq!(
            handle_control(0),
            (ERROR_CALL_NOT_IMPLEMENTED, Then::Return)
        );

        handed_to(not_armed);
        assert_eq!(super::answer(SERVICE_CONTROL_STOP), NO_ERROR);
        assert!(ended(), "the dispatcher's return ends the process");
        assert_eq!(
            handle_control(SERVICE_CONTROL_PRESHUTDOWN),
            (NO_ERROR, Then::End)
        );
        assert_eq!(handle_control(SERVICE_CONTROL_INTERROGATE), answered);

        assert_eq!(
            HANDED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_slice(),
            &[
                Control::Stop,
                Control::Preshutdown,
                Control::Stop,
                Control::Preshutdown
            ]
        );
    }

    /// A starting service accepts the stop, as a running one does: a start
    /// is as long as the open of a store the last stop did not close, and
    /// the service manager refuses a stop to a service that accepts none
    /// (`ERROR_INVALID_SERVICE_CONTROL`, measured on a Windows host). A
    /// stopping one accepts none. Red edit: accept nothing while starting,
    /// and `sc stop` cannot stop a node repairing its store.
    #[test]
    fn a_starting_service_accepts_the_stop() {
        use windows_sys::Win32::System::Services::{
            SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING,
        };
        assert_eq!(accepted_in(SERVICE_START_PENDING), STOPS);
        assert_eq!(accepted_in(SERVICE_RUNNING), STOPS);
        assert_eq!(accepted_in(SERVICE_STOP_PENDING), 0);
    }

    /// Once a stop came during the start, the running report is not made:
    /// the program takes the stop instead. The handle is no service's, so
    /// a report made fails. Red edit: drop the state check in `running`,
    /// and a node stopped during its start reports running after stopping.
    #[test]
    fn a_running_report_is_not_made_once_a_stop_came() {
        use super::Status;
        use std::time::Duration;
        use windows_sys::Win32::System::Services::SERVICE_STOP_PENDING;

        let status = Status::new(std::ptr::null_mut());
        assert!(status.stopping(Duration::from_secs(60)).is_err());
        status.running().expect("the running report is not made");
        assert_eq!(*status.lock(), (SERVICE_STOP_PENDING, 1));
    }

    /// A start report is made while the start is pending, and not once the
    /// service has reported another state: the store's progress reports
    /// from the opening thread, and a late one must not take a running
    /// service back to starting. The handle is no service's, so every
    /// report the system is asked to make fails, which is how the test
    /// tells a report made from one not made. Red edit: drop the state
    /// check in `starting`, and the late report is made (and fails here).
    #[test]
    fn a_start_report_is_not_made_once_the_state_moved_on() {
        use super::Status;
        use std::time::Duration;
        use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};

        let status = Status::new(std::ptr::null_mut());
        assert!(
            status.starting(Duration::from_secs(60)).is_err(),
            "a pending start's report is made"
        );
        assert_eq!(*status.lock(), (SERVICE_START_PENDING, 1));
        assert!(status.running().is_err(), "the running report is made");
        status
            .starting(Duration::from_secs(60))
            .expect("a late start report is not made");
        assert_eq!(*status.lock(), (SERVICE_RUNNING, 0));
    }
}
