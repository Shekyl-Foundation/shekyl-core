// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The service manager (RT-W14, `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D2):
//! register a service, set what `CreateServiceW` cannot, read every setting
//! back, and start, query, stop and delete it, and end its process when it
//! takes no stop.
//!
//! Each call here is one service-manager API behind a safe signature; the
//! order of an install and the policy it applies are the install library's.
//! Nothing here adopts an existing service: [`Manager::create`] answers
//! [`CreateFault::Exists`] for a name already registered.

#![cfg(windows)]

use std::ffi::c_void;
use std::io;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
    ERROR_INVALID_PARAMETER, ERROR_INVALID_SERVICE_CONTROL, ERROR_PROCESS_ABORTED,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR, ERROR_SHUTDOWN_IN_PROGRESS, HANDLE, NO_ERROR, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceObjectSecurity, QueryServiceStatusEx, SetServiceObjectSecurity, StartServiceW,
    QUERY_SERVICE_CONFIGW, SC_ACTION, SC_ACTION_NONE, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_PRESHUTDOWN_INFO, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_PRESHUTDOWN_INFO,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING,
    SERVICE_SID_INFO, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};

use crate::sddl::{sddl_of, OwnerOnlyDescriptor};
use crate::sid::last_error;

/// `SERVICE_SID_TYPE_RESTRICTED`: the service SID in the token, which is
/// also write-restricted, so the service writes only where its own SID (or
/// Everyone, or the logon SID) is granted write. `winsvc.h` defines it as
/// `0x2 | SERVICE_SID_TYPE_UNRESTRICTED`; `windows-sys` names only `NONE`.
pub const SERVICE_SID_TYPE_RESTRICTED: u32 = 3;

/// `DELETE`, the standard right `DeleteService` needs.
const DELETE: u32 = 0x0001_0000;
/// `READ_CONTROL`, to read the service's descriptor.
const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`, to change it.
const WRITE_DAC: u32 = 0x0004_0000;

/// Every right an install or a removal uses on its own service.
const INSTALL_ACCESS: u32 = SERVICE_CHANGE_CONFIG
    | SERVICE_QUERY_CONFIG
    | SERVICE_QUERY_STATUS
    | SERVICE_START
    | SERVICE_STOP
    | DELETE
    | READ_CONTROL
    | WRITE_DAC;

/// The service manager on this machine.
pub struct Manager(Handle);

/// A service, open with the rights an install uses, or with query rights
/// alone ([`Manager::open_to_query`]).
pub struct Service(Handle);

/// Why [`Manager::create`] registered nothing.
#[derive(Debug)]
pub enum CreateFault {
    /// A service of that name is already registered; it is not adopted.
    Exists,
    /// The service manager refused, with the OS error.
    Os(io::Error),
}

impl std::fmt::Display for CreateFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exists => f.write_str("a service of that name is already registered"),
            Self::Os(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CreateFault {}

/// What [`Manager::create`] registers.
#[derive(Clone, Debug)]
pub struct ServiceSpec<'a> {
    /// The service's name, which is also its virtual account's.
    pub name: &'a str,
    /// The name the service manager shows.
    pub display_name: &'a str,
    /// The command line, the executable's path already quoted.
    pub command_line: &'a str,
    /// The account, `NT SERVICE\<name>`, which takes no password.
    pub account: &'a str,
}

/// Bit 29 of a service-specific exit code: the code is the application's.
/// Windows has no message for such a code, so Event Viewer shows the number
/// rather than a system message that shares it (Rick, 2026-12-15). Without
/// the bit, a 7024 rendered the node's refusal, status 2, as "The system
/// cannot find the file specified."
const APPLICATION_CODE: u32 = 0x2000_0000;

/// The service-specific code a stopped service reports for its process's
/// exit status `exit`, with [`APPLICATION_CODE`] set. Event Viewer's 7024
/// shows a refusal (status 2) as `%%536870914`, and `sc queryex` shows
/// `SERVICE_EXIT_CODE 536870914 (0x20000002)`. The node's status is the
/// shown number less 536870912 (`0x20000000`), which is the low digits of
/// the hex form: 1 is a failure, 2 a refusal that the node's log file
/// names, and 4 a refused wallet. The process's own exit status is
/// unchanged.
fn service_code(exit: i32) -> u32 {
    exit.cast_unsigned() | APPLICATION_CODE
}

/// The `dwWin32ExitCode` and `dwServiceSpecificExitCode` a service reports
/// as it stops with the process's exit status `exit`: `NO_ERROR` for 0,
/// otherwise `ERROR_SERVICE_SPECIFIC_ERROR` and its [`service_code`].
pub(crate) fn stop_report(exit: i32) -> (u32, u32) {
    if exit == 0 {
        (NO_ERROR, 0)
    } else {
        (ERROR_SERVICE_SPECIFIC_ERROR, service_code(exit))
    }
}

/// The process exit status a stopped service's code reports:
/// [`service_code`] read back, with [`APPLICATION_CODE`] cleared.
fn exit_status_of(specific: u32) -> u32 {
    specific & !APPLICATION_CODE
}

/// Why [`Service::start_with`] did not start the service.
#[derive(Debug)]
pub enum StartFault {
    /// `ERROR_SERVICE_ALREADY_RUNNING`: it is starting, running or
    /// stopping.
    AlreadyRunning,
    /// Any other failure.
    Os(io::Error),
}

impl std::fmt::Display for StartFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("the service is not stopped"),
            Self::Os(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StartFault {}

/// A service's state, as `QueryServiceStatusEx` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// `SERVICE_STOPPED`, with its Win32 and service-specific exit codes.
    Stopped {
        /// `dwWin32ExitCode`.
        win32: u32,
        /// `dwServiceSpecificExitCode`, as the process's exit status: the
        /// [`service_code`] the service reported, read back.
        specific: u32,
    },
    /// `SERVICE_START_PENDING`, at this checkpoint.
    StartPending(Progress),
    /// `SERVICE_STOP_PENDING`, at this checkpoint.
    StopPending(Progress),
    /// `SERVICE_RUNNING`.
    Running,
    /// `SERVICE_CONTINUE_PENDING`.
    ContinuePending,
    /// `SERVICE_PAUSE_PENDING`.
    PausePending,
    /// `SERVICE_PAUSED`.
    Paused,
    /// A state this build does not name, by its number.
    Other(u32),
}

/// Why a service-manager query failed, for a presence check (RT-W14;
/// Rick, 2026-12-14). The Win32 codes live here, beside the service
/// manager; a caller matches the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryFault {
    /// `ERROR_ACCESS_DENIED`.
    AccessDenied,
    /// `ERROR_SHUTDOWN_IN_PROGRESS`: this computer is shutting down.
    ShuttingDown,
    /// Any other failure.
    Other,
}

impl QueryFault {
    /// The class of `error`.
    #[must_use]
    pub fn of(error: &io::Error) -> Self {
        match error.raw_os_error() {
            Some(code) if code == win32_error(ERROR_ACCESS_DENIED) => Self::AccessDenied,
            Some(code) if code == win32_error(ERROR_SHUTDOWN_IN_PROGRESS) => Self::ShuttingDown,
            _ => Self::Other,
        }
    }

    /// An error [`Self::of`] classifies as `self`. [`Self::Other`] is
    /// `ERROR_INVALID_FUNCTION`, which is neither a denial nor a shutdown.
    #[must_use]
    pub fn as_io_error(self) -> io::Error {
        let code = match self {
            Self::AccessDenied => ERROR_ACCESS_DENIED,
            Self::ShuttingDown => ERROR_SHUTDOWN_IN_PROGRESS,
            Self::Other => ERROR_INVALID_FUNCTION,
        };
        io::Error::from_raw_os_error(win32_error(code))
    }
}

/// A Win32 error code as `io::Error::raw_os_error` reports it.
fn win32_error(code: u32) -> i32 {
    i32::try_from(code).expect("a Win32 error code fits in i32")
}

/// A pending service's progress, as it last reported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// `dwCheckPoint`.
    pub checkpoint: u32,
    /// `dwWaitHint`.
    pub hint: Duration,
}

/// How the service manager answered a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAnswer {
    /// The stop was sent to the service, or the service was not running.
    Sent,
    /// The service takes no stop in the state it is in: it accepts none
    /// there (`ERROR_INVALID_SERVICE_CONTROL`, as a start that reports no
    /// accepted control answers), or it is already stopping
    /// (`ERROR_SERVICE_CANNOT_ACCEPT_CTRL`).
    NotNow,
}

/// What [`Service::end_process`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessEnd {
    /// The service's process was ended, and has exited.
    Ended,
    /// The service had no process, or its process changed between the
    /// reads: nothing was ended.
    NoProcess,
}

/// How the service manager starts the service. A value this install asks
/// for has a name; any other comes back as [`StartMode::Other`] with the
/// number the service manager stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    /// `SERVICE_AUTO_START`. `delayed` is the delayed-auto-start flag.
    Automatic {
        /// Whether the automatic start waits until the boot's own work is done.
        delayed: bool,
    },
    /// A start type other than automatic, by its number.
    Other {
        /// `dwStartType`.
        start_type: u32,
        /// The delayed-auto-start flag, which the service manager stores
        /// beside the start type.
        delayed: bool,
    },
}

/// The process model the service manager recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessKind {
    /// `SERVICE_WIN32_OWN_PROCESS`.
    Own,
    /// Another service type, by its number.
    Other(u32),
}

/// Where the service SID sits in the service's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidKind {
    /// [`SERVICE_SID_TYPE_RESTRICTED`].
    Restricted,
    /// Another disposition, by its number.
    Other(u32),
}

/// One failure action, in the order the service manager stores them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureAction {
    /// `SC_ACTION_RESTART`, after `delay`.
    Restart(Duration),
    /// `SC_ACTION_NONE`: the service manager leaves the service stopped.
    /// Its delay is not read.
    None,
    /// Another action type, by its number, after `delay`.
    Other {
        /// `SC_ACTION::Type`.
        kind: i32,
        /// `SC_ACTION::Delay`.
        delay: Duration,
    },
}

/// A service's settings, read back after an install. Each field is the
/// value the service manager stored, named with the same constants the
/// calls that wrote it used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `lpBinaryPathName`: the command line.
    pub command_line: String,
    /// `lpServiceStartName`: the account.
    pub account: String,
    /// How the service starts.
    pub start: StartMode,
    /// What kind of process it is.
    pub process: ProcessKind,
    /// Its service SID.
    pub sid: SidKind,
    /// The required privileges, in order.
    pub privileges: Vec<String>,
    /// The failure actions' reset period.
    pub failure_reset: Duration,
    /// Each failure action, in order.
    pub failure_actions: Vec<FailureAction>,
    /// Whether a stop the service reports with an error counts as a
    /// failure, as a process that ends without reporting its stop does.
    pub failure_on_error_stop: bool,
    /// How long the system waits for the service's stop at shutdown.
    pub preshutdown_timeout: Duration,
}

impl std::fmt::Display for StartMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Automatic { delayed: true } => f.write_str("automatic, delayed"),
            Self::Automatic { delayed: false } => f.write_str("automatic"),
            Self::Other {
                start_type,
                delayed: true,
            } => write!(f, "start type {start_type}, delayed"),
            Self::Other {
                start_type,
                delayed: false,
            } => write!(f, "start type {start_type}"),
        }
    }
}

impl std::fmt::Display for ProcessKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Own => f.write_str("its own process"),
            Self::Other(kind) => write!(f, "type {kind}"),
        }
    }
}

impl std::fmt::Display for SidKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Restricted => f.write_str("restricted"),
            Self::Other(kind) => write!(f, "type {kind}"),
        }
    }
}

impl std::fmt::Display for FailureAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Restart(delay) => write!(f, "restart after {}", delay_words(*delay)),
            Self::None => f.write_str("no action"),
            Self::Other { kind, delay } => {
                write!(f, "action {kind} after {}", delay_words(*delay))
            }
        }
    }
}

/// A delay as a person reads it: whole seconds, or milliseconds when the
/// delay is not a whole number of seconds. [`FailureAction`]'s text and a
/// read-back of the failure reset both use it.
#[must_use]
pub fn delay_words(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{} s", duration.as_secs())
    } else {
        format!("{} ms", duration.as_millis())
    }
}

fn start_mode(start_type: u32, delayed: bool) -> StartMode {
    if start_type == SERVICE_AUTO_START {
        StartMode::Automatic { delayed }
    } else {
        StartMode::Other {
            start_type,
            delayed,
        }
    }
}

fn process_kind(service_type: u32) -> ProcessKind {
    if service_type == SERVICE_WIN32_OWN_PROCESS {
        ProcessKind::Own
    } else {
        ProcessKind::Other(service_type)
    }
}

fn sid_kind(sid_type: u32) -> SidKind {
    if sid_type == SERVICE_SID_TYPE_RESTRICTED {
        SidKind::Restricted
    } else {
        SidKind::Other(sid_type)
    }
}

fn failure_action(kind: i32, delay: Duration) -> FailureAction {
    match kind {
        SC_ACTION_RESTART => FailureAction::Restart(delay),
        SC_ACTION_NONE => FailureAction::None,
        _ => FailureAction::Other { kind, delay },
    }
}

impl Manager {
    /// The service manager, with the right to register a service (an
    /// administrator's).
    ///
    /// # Errors
    ///
    /// The OS error: access denied for an account that is not elevated.
    pub fn to_install() -> io::Result<Self> {
        open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
    }

    /// The service manager, with the right to connect, which every account
    /// holds.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn to_query() -> io::Result<Self> {
        open_manager(SC_MANAGER_CONNECT)
    }

    /// Register `spec` as an automatic, own-process service that runs as its
    /// account, with no password. An existing service of that name is
    /// [`CreateFault::Exists`], never reused.
    ///
    /// # Errors
    ///
    /// [`CreateFault`].
    #[allow(unsafe_code)]
    pub fn create(&self, spec: &ServiceSpec<'_>) -> Result<Service, CreateFault> {
        let name = wide(spec.name);
        let display = wide(spec.display_name);
        let command = wide(spec.command_line);
        let account = wide(spec.account);
        // SAFETY: every string is NUL-terminated and outlives the call; the
        // optional parameters are null; a returned handle is owned by
        // `Handle`, which closes it.
        let handle = unsafe {
            CreateServiceW(
                self.0 .0,
                name.as_ptr(),
                display.as_ptr(),
                INSTALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                account.as_ptr(),
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            return Err(match last_error() {
                ERROR_SERVICE_EXISTS => CreateFault::Exists,
                code => CreateFault::Os(os_error(code)),
            });
        }
        Ok(Service(Handle(handle)))
    }

    /// The service `name`, open with the rights an install or a removal
    /// uses; `None` when no such service is registered.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn open(&self, name: &str) -> io::Result<Option<Service>> {
        self.open_with(name, INSTALL_ACCESS)
    }

    /// The service `name`, open to read its status alone; `None` when no
    /// such service is registered.
    ///
    /// # Errors
    ///
    /// The OS error, an access denial included: a denial is never "no
    /// service".
    pub fn open_to_query(&self, name: &str) -> io::Result<Option<Service>> {
        self.open_with(name, SERVICE_QUERY_STATUS)
    }

    #[allow(unsafe_code)]
    fn open_with(&self, name: &str, access: u32) -> io::Result<Option<Service>> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and outlives the call; a returned
        // handle is owned by `Handle`.
        let handle = unsafe { OpenServiceW(self.0 .0, name.as_ptr(), access) };
        if handle.is_null() {
            return match last_error() {
                ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
                code => Err(os_error(code)),
            };
        }
        Ok(Some(Service(Handle(handle))))
    }
}

impl Service {
    /// Give the service a restricted service SID.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn set_sid_type(&self, sid_type: u32) -> io::Result<()> {
        let info = SERVICE_SID_INFO {
            dwServiceSidType: sid_type,
        };
        self.change(SERVICE_CONFIG_SERVICE_SID_INFO, (&raw const info).cast())
    }

    /// Hold the service's token to `privileges` alone.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn set_required_privileges(&self, privileges: &[&str]) -> io::Result<()> {
        let mut list = multi_string(privileges);
        let info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: list.as_mut_ptr(),
        };
        self.change(
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            (&raw const info).cast(),
        )
    }

    /// What the service manager does after each failure, `actions` in
    /// turn (the last repeats for every later failure), counting failures
    /// afresh after `reset` without one. [`Settings::failure_actions`] reads
    /// the same list back.
    ///
    /// # Errors
    ///
    /// The OS error; [`io::ErrorKind::InvalidInput`] for a delay or a reset
    /// beyond what the service manager stores.
    pub fn set_failure_actions(
        &self,
        actions: &[FailureAction],
        reset: Duration,
    ) -> io::Result<()> {
        let millis = |delay: Duration| u32::try_from(delay.as_millis()).map_err(|_| too_long());
        let mut actions = actions
            .iter()
            .map(|action| {
                Ok(match *action {
                    FailureAction::Restart(delay) => SC_ACTION {
                        Type: SC_ACTION_RESTART,
                        Delay: millis(delay)?,
                    },
                    FailureAction::None => SC_ACTION {
                        Type: SC_ACTION_NONE,
                        Delay: 0,
                    },
                    FailureAction::Other { kind, delay } => SC_ACTION {
                        Type: kind,
                        Delay: millis(delay)?,
                    },
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let info = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: u32::try_from(reset.as_secs()).map_err(|_| too_long())?,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: u32::try_from(actions.len()).map_err(|_| too_long())?,
            lpsaActions: actions.as_mut_ptr(),
        };
        self.change(SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const info).cast())
    }

    /// Whether a stop the service reports with a nonzero exit code counts
    /// as a failure, so the failure actions run for it too; otherwise they
    /// run only for a process that ends without reporting its stop.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn set_failure_on_error_stop(&self, on: bool) -> io::Result<()> {
        let info = SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: i32::from(on),
        };
        self.change(
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&raw const info).cast(),
        )
    }

    /// How long the system waits for the service's stop once it has sent
    /// the pre-shutdown control.
    ///
    /// # Errors
    ///
    /// The OS error; [`io::ErrorKind::InvalidInput`] for a timeout beyond
    /// what the service manager stores.
    pub fn set_preshutdown_timeout(&self, timeout: Duration) -> io::Result<()> {
        let info = SERVICE_PRESHUTDOWN_INFO {
            dwPreshutdownTimeout: u32::try_from(timeout.as_millis()).map_err(|_| too_long())?,
        };
        self.change(SERVICE_CONFIG_PRESHUTDOWN_INFO, (&raw const info).cast())
    }

    /// Delay the service's automatic start past the boot's own.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn set_delayed_start(&self, delayed: bool) -> io::Result<()> {
        let info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: i32::from(delayed),
        };
        self.change(
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            (&raw const info).cast(),
        )
    }

    #[allow(unsafe_code)]
    fn change(&self, level: SERVICE_CONFIG, info: *const c_void) -> io::Result<()> {
        // SAFETY: `info` points at the structure `level` names, alive for the
        // call; the handle is open with `SERVICE_CHANGE_CONFIG`.
        let ok = unsafe { ChangeServiceConfig2W(self.0 .0, level, info) };
        if ok == 0 {
            return Err(os_error(last_error()));
        }
        Ok(())
    }

    /// Every setting an install makes, read back from the service manager.
    ///
    /// # Errors
    ///
    /// The OS error.
    #[allow(unsafe_code)]
    pub fn settings(&self) -> io::Result<Settings> {
        let config = query_sized(|buffer, len, needed| {
            // SAFETY: `buffer` is `len` bytes, aligned for the structure
            // (`query` allocates `u64`s); `needed` is a local.
            unsafe { QueryServiceConfigW(self.0 .0, buffer.cast(), len, needed) }
        })?;
        // SAFETY: the buffer holds a `QUERY_SERVICE_CONFIGW` the call filled,
        // its strings inside the same buffer, which lives to the end of this
        // function.
        let (command_line, account, start_type, service_type) = unsafe {
            let c = &*config.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            (
                optional_wide(c.lpBinaryPathName),
                optional_wide(c.lpServiceStartName),
                c.dwStartType,
                c.dwServiceType,
            )
        };
        let delayed = self.query_config2(SERVICE_CONFIG_DELAYED_AUTO_START_INFO, |b| {
            // SAFETY: the buffer holds the structure the level names.
            unsafe { (*b.cast::<SERVICE_DELAYED_AUTO_START_INFO>()).fDelayedAutostart != 0 }
        })?;
        let sid_type = self.query_config2(SERVICE_CONFIG_SERVICE_SID_INFO, |b| {
            // SAFETY: as above.
            unsafe { (*b.cast::<SERVICE_SID_INFO>()).dwServiceSidType }
        })?;
        let privileges = self.query_config2(SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, |b| {
            // SAFETY: as above; the list is a double-NUL-terminated string
            // inside the buffer, or null.
            unsafe {
                read_multi_string(
                    (*b.cast::<SERVICE_REQUIRED_PRIVILEGES_INFOW>()).pmszRequiredPrivileges,
                )
            }
        })?;
        let (failure_reset, failure_actions) =
            self.query_config2(SERVICE_CONFIG_FAILURE_ACTIONS, |b| {
                // SAFETY: as above; `lpsaActions` points at `cActions`
                // entries inside the buffer, or is null.
                unsafe {
                    let f = &*b.cast::<SERVICE_FAILURE_ACTIONSW>();
                    let count =
                        usize::try_from(f.cActions).expect("a failure-action count fits in usize");
                    let actions = if f.lpsaActions.is_null() {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(f.lpsaActions, count)
                            .iter()
                            .map(|a| (a.Type, Duration::from_millis(u64::from(a.Delay))))
                            .collect()
                    };
                    (Duration::from_secs(u64::from(f.dwResetPeriod)), actions)
                }
            })?;
        let failure_actions = failure_actions
            .into_iter()
            .map(|(kind, delay)| failure_action(kind, delay))
            .collect();
        let failure_on_error_stop =
            self.query_config2(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, |b| {
                // SAFETY: as above.
                unsafe {
                    (*b.cast::<SERVICE_FAILURE_ACTIONS_FLAG>()).fFailureActionsOnNonCrashFailures
                        != 0
                }
            })?;
        let preshutdown_timeout = self.query_config2(SERVICE_CONFIG_PRESHUTDOWN_INFO, |b| {
            // SAFETY: as above.
            let millis = unsafe { (*b.cast::<SERVICE_PRESHUTDOWN_INFO>()).dwPreshutdownTimeout };
            Duration::from_millis(u64::from(millis))
        })?;
        Ok(Settings {
            command_line,
            account,
            start: start_mode(start_type, delayed),
            process: process_kind(service_type),
            sid: sid_kind(sid_type),
            privileges,
            failure_reset,
            failure_actions,
            failure_on_error_stop,
            preshutdown_timeout,
        })
    }

    #[allow(unsafe_code)]
    fn query_config2<T>(
        &self,
        level: SERVICE_CONFIG,
        read: impl FnOnce(*const u64) -> T,
    ) -> io::Result<T> {
        let buffer = query_sized(|buffer, len, needed| {
            // SAFETY: `buffer` is `len` bytes and aligned; `needed` a local.
            unsafe { QueryServiceConfig2W(self.0 .0, level, buffer, len, needed) }
        })?;
        Ok(read(buffer.as_ptr()))
    }

    /// The service's DACL, as SDDL (the OS's canonical form).
    ///
    /// # Errors
    ///
    /// The OS error.
    #[allow(unsafe_code)]
    pub fn dacl_sddl(&self) -> io::Result<String> {
        let descriptor = query_sized(|buffer, len, needed| {
            // SAFETY: `buffer` is `len` bytes; `needed` a local.
            unsafe {
                QueryServiceObjectSecurity(
                    self.0 .0,
                    DACL_SECURITY_INFORMATION,
                    buffer.cast(),
                    len,
                    needed,
                )
            }
        })?;
        // SAFETY: the buffer holds the self-relative descriptor the call
        // filled, alive across this call.
        unsafe {
            sddl_of(
                descriptor.as_ptr().cast_mut().cast(),
                DACL_SECURITY_INFORMATION,
            )
        }
        .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Replace the service's DACL with the one in `sddl`.
    ///
    /// # Errors
    ///
    /// The descriptor does not parse, or the OS error.
    #[allow(unsafe_code)]
    pub fn set_dacl_sddl(&self, sddl: &str) -> io::Result<()> {
        let descriptor =
            OwnerOnlyDescriptor::from_sddl(sddl).map_err(|e| io::Error::other(e.to_string()))?;
        // SAFETY: the descriptor is live for the call; the handle is open
        // with `WRITE_DAC`.
        let ok = unsafe {
            SetServiceObjectSecurity(
                self.0 .0,
                DACL_SECURITY_INFORMATION,
                descriptor.descriptor_ptr(),
            )
        };
        if ok == 0 {
            return Err(os_error(last_error()));
        }
        Ok(())
    }

    /// Ask the service manager to start the service.
    ///
    /// # Errors
    ///
    /// The OS error.
    #[allow(unsafe_code)]
    pub fn start(&self) -> io::Result<()> {
        // SAFETY: no arguments; the handle is open with `SERVICE_START`.
        let ok = unsafe { StartServiceW(self.0 .0, 0, std::ptr::null()) };
        if ok == 0 {
            return Err(os_error(last_error()));
        }
        Ok(())
    }

    /// Ask the service manager to start the service, passing `arguments`
    /// after the service's name to its main function
    /// ([`crate::dispatcher::StartArguments`]).
    ///
    /// # Errors
    ///
    /// [`StartFault::AlreadyRunning`] when the service is not stopped, or
    /// the OS error.
    #[allow(unsafe_code)]
    pub fn start_with(&self, arguments: &[&str]) -> Result<(), StartFault> {
        let wides: Vec<Vec<u16>> = arguments.iter().map(|argument| wide(argument)).collect();
        let pointers: Vec<*const u16> = wides.iter().map(Vec::as_ptr).collect();
        let count = u32::try_from(pointers.len())
            .map_err(|_| StartFault::Os(io::Error::other("too many start arguments")))?;
        // SAFETY: `pointers` holds `count` NUL-terminated strings, which
        // `wides` keeps alive through the call; the handle is open with
        // `SERVICE_START`.
        let ok = unsafe { StartServiceW(self.0 .0, count, pointers.as_ptr()) };
        if ok == 0 {
            return Err(match last_error() {
                ERROR_SERVICE_ALREADY_RUNNING => StartFault::AlreadyRunning,
                code => StartFault::Os(os_error(code)),
            });
        }
        Ok(())
    }

    /// Ask the service to stop. A service that is not running is done
    /// ([`StopAnswer::Sent`]); one that takes no control in its state is
    /// [`StopAnswer::NotNow`].
    ///
    /// # Errors
    ///
    /// The OS error.
    #[allow(unsafe_code)]
    pub fn stop(&self) -> io::Result<StopAnswer> {
        let mut status = SERVICE_STATUS {
            dwServiceType: 0,
            dwCurrentState: 0,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: `status` is a local; the handle is open with `SERVICE_STOP`.
        let ok = unsafe { ControlService(self.0 .0, SERVICE_CONTROL_STOP, &raw mut status) };
        if ok == 0 {
            return match last_error() {
                ERROR_SERVICE_NOT_ACTIVE => Ok(StopAnswer::Sent),
                ERROR_INVALID_SERVICE_CONTROL | ERROR_SERVICE_CANNOT_ACCEPT_CTRL => {
                    Ok(StopAnswer::NotNow)
                }
                code => Err(os_error(code)),
            };
        }
        Ok(StopAnswer::Sent)
    }

    /// The service's state.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn state(&self) -> io::Result<State> {
        let status = self.status()?;
        let progress = Progress {
            checkpoint: status.dwCheckPoint,
            hint: Duration::from_millis(u64::from(status.dwWaitHint)),
        };
        Ok(match status.dwCurrentState {
            SERVICE_STOPPED => State::Stopped {
                win32: status.dwWin32ExitCode,
                specific: exit_status_of(status.dwServiceSpecificExitCode),
            },
            SERVICE_START_PENDING => State::StartPending(progress),
            SERVICE_STOP_PENDING => State::StopPending(progress),
            SERVICE_RUNNING => State::Running,
            SERVICE_CONTINUE_PENDING => State::ContinuePending,
            SERVICE_PAUSE_PENDING => State::PausePending,
            SERVICE_PAUSED => State::Paused,
            other => State::Other(other),
        })
    }

    /// The id of the service's process, while it has one.
    ///
    /// # Errors
    ///
    /// The OS error.
    pub fn process_id(&self) -> io::Result<Option<u32>> {
        let id = self.status()?.dwProcessId;
        Ok((id != 0).then_some(id))
    }

    /// End the service's process at once, as a person's "end task" does,
    /// with `ERROR_PROCESS_ABORTED`, the status the service manager gives a
    /// service process that ends without reporting its stop; then wait up
    /// to `within` for it to exit. It is for a service that takes no stop.
    ///
    /// The process ended is the service's: it is opened by the id the
    /// service manager reports, and that report is read again once the
    /// handle is held. An id is reused only after every handle to the
    /// process it named is closed, and the service manager holds one to its
    /// service's process, so a process that still has the service's id
    /// while this one is held is that process.
    ///
    /// # Errors
    ///
    /// The OS error, or [`io::ErrorKind::TimedOut`] when the process has
    /// not exited within `within`.
    #[allow(unsafe_code)]
    pub fn end_process(&self, within: Duration) -> io::Result<ProcessEnd> {
        let Some(id) = self.process_id()? else {
            return Ok(ProcessEnd::NoProcess);
        };
        // SAFETY: no pointer arguments; the handle is checked below.
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, id) };
        if raw.is_null() {
            return match last_error() {
                // No process has the id any more: it exited.
                ERROR_INVALID_PARAMETER => Ok(ProcessEnd::NoProcess),
                code => Err(os_error(code)),
            };
        }
        let process = ProcessHandle(raw);
        if self.process_id()? != Some(id) {
            return Ok(ProcessEnd::NoProcess);
        }
        // SAFETY: the handle is open with `PROCESS_TERMINATE`.
        if unsafe { TerminateProcess(process.0, ERROR_PROCESS_ABORTED) } == 0 {
            let code = last_error();
            // A process already exiting refuses the call; it has ended.
            return if process.wait(Duration::ZERO)? {
                Ok(ProcessEnd::Ended)
            } else {
                Err(os_error(code))
            };
        }
        if process.wait(within)? {
            Ok(ProcessEnd::Ended)
        } else {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "the service's process did not exit within {} s of its end",
                    within.as_secs()
                ),
            ))
        }
    }

    /// The service's status and process, as `QueryServiceStatusEx` gives
    /// them.
    #[allow(unsafe_code)]
    fn status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let buffer = query_sized(|buffer, len, needed| {
            // SAFETY: `buffer` is `len` bytes and aligned; `needed` a local.
            unsafe { QueryServiceStatusEx(self.0 .0, SC_STATUS_PROCESS_INFO, buffer, len, needed) }
        })?;
        if buffer.len() * 8 < std::mem::size_of::<SERVICE_STATUS_PROCESS>() {
            return Err(os_error(ERROR_INSUFFICIENT_BUFFER));
        }
        // SAFETY: the buffer is aligned for `u64`, at least as long as a
        // `SERVICE_STATUS_PROCESS`, and holds the one the call filled.
        Ok(unsafe { *buffer.as_ptr().cast::<SERVICE_STATUS_PROCESS>() })
    }

    /// Mark the service for deletion; the service manager removes it once
    /// every handle to it is closed and it has stopped. A service already
    /// marked is done.
    ///
    /// # Errors
    ///
    /// The OS error.
    #[allow(unsafe_code)]
    pub fn delete(&self) -> io::Result<()> {
        // SAFETY: the handle is open with `DELETE`.
        let ok = unsafe { DeleteService(self.0 .0) };
        if ok == 0 {
            return match last_error() {
                ERROR_SERVICE_MARKED_FOR_DELETE => Ok(()),
                code => Err(os_error(code)),
            };
        }
        Ok(())
    }
}

/// Call a service-manager query that sizes its own buffer, once to size
/// and once to fill, into `u64`s so every structure in it is aligned.
fn query_sized(call: impl Fn(*mut u8, u32, *mut u32) -> i32) -> io::Result<Vec<u64>> {
    let mut needed: u32 = 0;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..2 {
        let len = u32::try_from(buffer.len() * 8).map_err(|_| too_long())?;
        if call(buffer.as_mut_ptr().cast(), len, &raw mut needed) != 0 {
            return Ok(buffer);
        }
        let code = last_error();
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(os_error(code));
        }
        buffer = vec![0u64; (needed as usize).div_ceil(8)];
    }
    Err(os_error(ERROR_INSUFFICIENT_BUFFER))
}

/// A process handle, closed on drop.
struct ProcessHandle(HANDLE);

impl ProcessHandle {
    /// Whether the process exited within `within`.
    #[allow(unsafe_code)]
    fn wait(&self, within: Duration) -> io::Result<bool> {
        // `INFINITE` is a wait without end; any longer bound is cut to the
        // longest finite one.
        let millis =
            u32::try_from(within.as_millis()).map_or(INFINITE - 1, |m| m.min(INFINITE - 1));
        // SAFETY: the handle is open with `SYNCHRONIZE`.
        match unsafe { WaitForSingleObject(self.0, millis) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(os_error(last_error())),
        }
    }
}

impl Drop for ProcessHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: a handle `OpenProcess` returned, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A service-manager handle, closed on drop.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: a handle `OpenSCManagerW`, `CreateServiceW` or
        // `OpenServiceW` returned, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

#[allow(unsafe_code)]
fn open_manager(access: u32) -> io::Result<Manager> {
    // SAFETY: null machine and database name: this machine's active
    // database. A returned handle is owned by `Handle`.
    let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    if handle.is_null() {
        return Err(os_error(last_error()));
    }
    Ok(Manager(Handle(handle)))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A `REG_MULTI_SZ`-shaped list: each string NUL-terminated, then one more
/// NUL.
fn multi_string(items: &[&str]) -> Vec<u16> {
    let mut list: Vec<u16> = items
        .iter()
        .flat_map(|item| item.encode_utf16().chain(std::iter::once(0)))
        .collect();
    list.push(0);
    list
}

/// # Safety
/// `p` is null or a double-NUL-terminated list of wide strings.
#[allow(unsafe_code)]
unsafe fn read_multi_string(p: *const u16) -> Vec<String> {
    let mut items = Vec::new();
    if p.is_null() {
        return items;
    }
    let mut at = p;
    loop {
        // SAFETY: the caller's contract: each item ends in a NUL, and the
        // list in a second.
        let item = unsafe { crate::sid::wide_to_string(at) };
        if item.is_empty() {
            return items;
        }
        // SAFETY: the item and its NUL were just read.
        at = unsafe { at.add(item.encode_utf16().count() + 1) };
        items.push(item);
    }
}

/// # Safety
/// `p` is null or a NUL-terminated wide string.
#[allow(unsafe_code)]
unsafe fn optional_wide(p: *const u16) -> String {
    if p.is_null() {
        String::new()
    } else {
        // SAFETY: the caller's contract.
        unsafe { crate::sid::wide_to_string(p) }
    }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

fn too_long() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "a value is beyond what the service manager stores",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::{
        SC_ACTION_NONE, SC_ACTION_RESTART, SERVICE_AUTO_START, SERVICE_WIN32_OWN_PROCESS,
    };

    /// A stopped service's code carries bit 29, so Windows shows the number
    /// and not a system message that shares it, and it reads back as the
    /// process's exit status; a clean end reports no code. The dispatcher
    /// reports what [`stop_report`] gives. Red edit: report the bare status,
    /// and 2 is "The system cannot find the file specified." in Event
    /// Viewer.
    #[test]
    fn a_stop_code_is_the_applications_and_reads_back_as_the_exit_status() {
        assert_eq!(stop_report(0), (NO_ERROR, 0));
        assert_eq!(stop_report(2), (ERROR_SERVICE_SPECIFIC_ERROR, 0x2000_0002));
        assert_eq!(stop_report(2).1, 536_870_914);
        for exit in [1, 2, 4] {
            let (win32, code) = stop_report(exit);
            assert_eq!(win32, ERROR_SERVICE_SPECIFIC_ERROR, "{exit}");
            assert_ne!(code & APPLICATION_CODE, 0, "{exit}");
            assert_eq!(exit_status_of(code), exit.cast_unsigned());
        }
    }

    /// The privilege list is one NUL per item and one more; read back, it
    /// is the same list. Red edit: drop the final NUL, and the reader runs
    /// past the list.
    #[test]
    fn a_privilege_list_round_trips() {
        let list = multi_string(&["SeChangeNotifyPrivilege", "SeTimeZonePrivilege"]);
        assert_eq!(list.last(), Some(&0));
        // SAFETY: `list` is double-NUL-terminated.
        #[allow(unsafe_code)]
        let read = unsafe { read_multi_string(list.as_ptr()) };
        assert_eq!(read, ["SeChangeNotifyPrivilege", "SeTimeZonePrivilege"]);
    }

    /// A query error is its class: access denied, the computer shutting
    /// down, or anything else. The codes stay in this module. Red edit:
    /// compare a raw `5` in the presence crate, and the next reader
    /// re-mints the number.
    #[test]
    fn a_query_error_is_its_class() {
        use std::io::Error;
        use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;

        for fault in [
            QueryFault::AccessDenied,
            QueryFault::ShuttingDown,
            QueryFault::Other,
        ] {
            assert_eq!(QueryFault::of(&fault.as_io_error()), fault);
        }
        assert_eq!(
            QueryFault::of(&Error::from_raw_os_error(super::win32_error(
                ERROR_INVALID_PARAMETER
            ))),
            QueryFault::Other
        );
    }

    /// The numbers the install writes come back as the names it asked for.
    /// Anything else keeps its number, so a read-back can say what arrived.
    /// Red edit: compare the raw `dwStartType` in the install crate, and
    /// this name is no longer the value both sides share.
    #[test]
    fn recorded_settings_use_the_writers_constants() {
        assert_eq!(
            start_mode(SERVICE_AUTO_START, true),
            StartMode::Automatic { delayed: true }
        );
        assert_eq!(
            start_mode(SERVICE_AUTO_START.wrapping_add(1), false),
            StartMode::Other {
                start_type: SERVICE_AUTO_START.wrapping_add(1),
                delayed: false,
            }
        );
        assert_eq!(process_kind(SERVICE_WIN32_OWN_PROCESS), ProcessKind::Own);
        assert_eq!(sid_kind(SERVICE_SID_TYPE_RESTRICTED), SidKind::Restricted);
        let restart = failure_action(SC_ACTION_RESTART, Duration::from_secs(10));
        assert_eq!(restart, FailureAction::Restart(Duration::from_secs(10)));
        assert_eq!(restart.to_string(), "restart after 10 s");
        let none = failure_action(SC_ACTION_NONE, Duration::ZERO);
        assert_eq!(none, FailureAction::None);
        assert_eq!(none.to_string(), "no action");
        assert_eq!(
            StartMode::Automatic { delayed: true }.to_string(),
            "automatic, delayed"
        );
        assert_eq!(ProcessKind::Own.to_string(), "its own process");
        assert_eq!(SidKind::Restricted.to_string(), "restricted");
        assert_eq!(delay_words(Duration::from_millis(1500)), "1500 ms");
    }
}
