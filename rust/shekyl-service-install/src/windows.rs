// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The install's Windows calls, in the order the crate's documentation
//! gives (D2), each through `shekyl-win-sec`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shekyl_win_sec::install::{
    account_sid, canonical_sddl, create_directory, create_key, delete_key, foreign_writers,
    is_elevated, key_exists, key_sddl, move_aside, path_kind, path_sddl, subkeys, CreateFault,
    Entry, PathKind,
};
use shekyl_win_sec::service::{
    self as scm, delay_words, FailureAction, Manager, ProcessKind, Progress, Service, ServiceSpec,
    SidKind, StartMode, State, SERVICE_SID_TYPE_RESTRICTED,
};

use crate::{
    aside, network_dir_sddl, network_key_sddl, os, other_starters, parent_key_sddl, release,
    root_sddl, same_key_access, tunnel, wait, with_status_for_all, Controls, Failed, Goal, Judged,
    NodeParts, Pending, Plan, Refusal, Released, Report, ServiceState, StopAnswer, Subkeys,
    Writable, FAILURE_ON_ERROR_STOP, FAILURE_RESET, POLL, PRESHUTDOWN_TIMEOUT, PRIVILEGES,
    RESTART_DELAYS,
};

/// One thing this install made, undone in reverse when a later step fails.
enum Made {
    Service(String),
    Directory(PathBuf),
    Key(String),
}

/// Install the node's service: register it, make its data home and its
/// rendezvous subkey, each read back, then start it and wait until it
/// reports `SERVICE_RUNNING`, which it does once its rendezvous record is
/// published. A failure after the registration, the start's included,
/// undoes what this call made.
///
/// # Errors
///
/// [`Failed`]: the step's [`Refusal`], and what the undo left.
pub fn install(plan: &Plan) -> Result<Report, Box<Failed>> {
    undoing(|made, report| {
        prepare(plan, made, report)?;
        start(plan)
    })
}

/// Install the tunnel's service: register it, make its directory, and start
/// it once to make its key ([`tunnel`]). It is left stopped, since it has no
/// configuration yet and no node holds its key: the next system start, or an
/// administrator, starts it. Returns the key's fingerprint with the report. A
/// key a kept directory holds is kept, and its fingerprint is the one
/// returned.
///
/// # Errors
///
/// [`Failed`]: the step's [`Refusal`], and what the undo left.
pub fn install_tunnel(plan: &Plan) -> Result<(Report, String), Box<Failed>> {
    let mut fingerprint = String::new();
    let report = undoing(|made, report| {
        prepare(plan, made, report)?;
        fingerprint = make_key(plan)?;
        Ok(())
    })?;
    Ok((report, fingerprint))
}

/// Run the tunnel's service to the end of its key's creation, and read the
/// fingerprint it left. One from an earlier install is removed first, so
/// what is read is this run's.
fn make_key(plan: &Plan) -> Result<String, Refusal> {
    let file = tunnel::fingerprint_file(&plan.data_dir, plan.network);
    match std::fs::remove_file(&file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(os("removing the earlier fingerprint")(error));
        }
        Ok(()) | Err(_) => {}
    }
    start_to_end(plan, &[tunnel::KEY_CREATE])?;
    tunnel::read_fingerprint(&file).map_err(|found| Refusal::Key {
        found,
        log_dir: plan.data_dir.clone(),
    })
}

/// Run `steps`, undoing what they made when they fail.
fn undoing(
    steps: impl FnOnce(&mut Vec<Made>, &mut Report) -> Result<(), Refusal>,
) -> Result<Report, Box<Failed>> {
    let mut made = Vec::new();
    let mut report = Report::default();
    match steps(&mut made, &mut report) {
        Ok(()) => Ok(report),
        Err(refusal) => Err(Box::new(Failed {
            refusal,
            report,
            undone: !made.is_empty(),
            left: undo(made),
        })),
    }
}

/// Register the service and make its directory and, for a node, its data
/// home's root and its rendezvous subkey, each read back; everything but
/// the start.
fn prepare(plan: &Plan, made: &mut Vec<Made>, report: &mut Report) -> Result<(), Refusal> {
    require_elevated()?;
    check_install_path(plan, report)?;
    let command_line = plan.command_line()?;
    let manager = Manager::to_install().map_err(os("opening the service manager"))?;
    if manager
        .open(&plan.name)
        .map_err(os("reading the services"))?
        .is_some()
    {
        return Err(Refusal::Installed(plan.name.clone()));
    }
    if let Some(node) = &plan.node {
        check_keys(node)?;
    }
    make(plan, &manager, &command_line, made, report)
}

fn make(
    plan: &Plan,
    manager: &Manager,
    command_line: &str,
    made: &mut Vec<Made>,
    report: &mut Report,
) -> Result<(), Refusal> {
    let account = plan.account();
    let service = manager
        .create(&ServiceSpec {
            name: &plan.name,
            display_name: &plan.display_name,
            command_line,
            account: &account,
        })
        .map_err(|fault| match fault {
            scm::CreateFault::Exists => Refusal::Installed(plan.name.clone()),
            scm::CreateFault::Os(error) => os("registering the service")(error),
        })?;
    made.push(Made::Service(plan.name.clone()));
    configure(&service)?;
    check_settings(&service, command_line, &account)?;
    share_status(&service)?;
    check_starters(&service)?;

    let sid = account_sid(&account)
        .map_err(os("reading the service's account"))?
        .ok_or_else(|| Refusal::Os {
            step: "reading the service's account",
            error: format!("{account} does not resolve"),
        })?;
    let sid = sid.as_str();

    if let Some(node) = &plan.node {
        home(&node.root, &root_sddl(), made, report)?;
    }
    home(&plan.data_dir, &network_dir_sddl(sid), made, report)?;

    let Some(node) = &plan.node else {
        return Ok(());
    };
    for key in [&node.shekyl_key, &node.rendezvous_key] {
        if !key_exists(key).map_err(os("reading the registry"))? {
            new_key(key, &parent_key_sddl(), made)?;
        }
    }
    new_key(&node.network_key(), &network_key_sddl(sid), made)
}

fn configure(service: &Service) -> Result<(), Refusal> {
    service
        .set_sid_type(SERVICE_SID_TYPE_RESTRICTED)
        .map_err(os("restricting the service's SID"))?;
    service
        .set_required_privileges(PRIVILEGES)
        .map_err(os("setting the service's privileges"))?;
    set_failure_policy(service, &RESTART_DELAYS)?;
    service
        .set_preshutdown_timeout(PRESHUTDOWN_TIMEOUT)
        .map_err(os("setting the service's shutdown wait"))?;
    service
        .set_delayed_start(true)
        .map_err(os("delaying the service's start"))
}

/// Every setting the install made, as the service manager holds it.
/// Compared as the values the writer stored, and rendered only when one
/// differs.
fn check_settings(service: &Service, command_line: &str, account: &str) -> Result<(), Refusal> {
    let settings = service
        .settings()
        .map_err(os("reading the service's settings"))?;
    same("command line", command_line, settings.command_line.as_str())?;
    same("account", account, settings.account.as_str())?;
    same(
        "start",
        &StartMode::Automatic { delayed: true },
        &settings.start,
    )?;
    same("process", &ProcessKind::Own, &settings.process)?;
    same("SID", &SidKind::Restricted, &settings.sid)?;
    if settings
        .privileges
        .iter()
        .map(String::as_str)
        .ne(PRIVILEGES.iter().copied())
    {
        return Err(read_back(
            "privileges",
            &PRIVILEGES.join(", "),
            &settings.privileges.join(", "),
        ));
    }
    if settings.failure_reset != FAILURE_RESET {
        return Err(read_back(
            "failure reset",
            &delay_words(FAILURE_RESET),
            &delay_words(settings.failure_reset),
        ));
    }
    let actions = failure_actions(&RESTART_DELAYS);
    if settings.failure_actions != actions {
        return Err(read_back(
            "failure actions",
            &action_words(&actions),
            &action_words(&settings.failure_actions),
        ));
    }
    same(
        "failure on an error stop",
        &FAILURE_ON_ERROR_STOP,
        &settings.failure_on_error_stop,
    )?;
    if settings.preshutdown_timeout != PRESHUTDOWN_TIMEOUT {
        return Err(read_back(
            "shutdown wait",
            &delay_words(PRESHUTDOWN_TIMEOUT),
            &delay_words(settings.preshutdown_timeout),
        ));
    }
    Ok(())
}

/// `asked` and `found` as the words a person reads when a read-back differs.
fn same<T: PartialEq + std::fmt::Display + ?Sized>(
    what: &str,
    asked: &T,
    found: &T,
) -> Result<(), Refusal> {
    if asked == found {
        Ok(())
    } else {
        Err(read_back(what, &asked.to_string(), &found.to_string()))
    }
}

fn read_back(what: &str, asked: &str, found: &str) -> Refusal {
    Refusal::Mismatch {
        what: format!("The service's {what}"),
        asked: asked.to_owned(),
        found: found.to_owned(),
    }
}

/// What the service manager does when the service fails: a restart after
/// each of `restart_delays`, then no action, kept for [`FAILURE_RESET`]; a
/// stop the service reports with a nonzero exit code counts as a failure
/// ([`FAILURE_ON_ERROR_STOP`]). So a node that keeps refusing its start
/// ends stopped, its exit code readable, and is not started again until the
/// operator starts it. An install passes [`RESTART_DELAYS`]; shekyld's
/// test of that cycle passes shorter ones, and everything else is this.
///
/// # Errors
///
/// [`Refusal::Os`] naming the setting the service manager refused.
pub fn set_failure_policy(service: &Service, restart_delays: &[Duration]) -> Result<(), Refusal> {
    service
        .set_failure_actions(&failure_actions(restart_delays), FAILURE_RESET)
        .map_err(os("setting the service's failure actions"))?;
    service
        .set_failure_on_error_stop(FAILURE_ON_ERROR_STOP)
        .map_err(os("counting an error stop as a failure"))
}

/// The failure actions [`set_failure_policy`] writes and an install reads
/// back: a restart after each of `restart_delays`, then no action, which
/// the service manager repeats for every later failure.
pub(crate) fn failure_actions(restart_delays: &[Duration]) -> Vec<FailureAction> {
    restart_delays
        .iter()
        .copied()
        .map(FailureAction::Restart)
        .chain([FailureAction::None])
        .collect()
}

fn action_words(actions: &[FailureAction]) -> String {
    if actions.is_empty() {
        "none".to_owned()
    } else {
        actions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Authenticated Users can read whether the service runs. The stock
/// descriptor often already says so; when it does not, the install adds
/// the grant and reads the descriptor back. The read-back is the same
/// question either way: the grant is present.
fn share_status(service: &Service) -> Result<(), Refusal> {
    let dacl = service
        .dacl_sddl()
        .map_err(os("reading the service's permissions"))?;
    if let Some(widened) = with_status_for_all(&dacl) {
        service
            .set_dacl_sddl(&widened)
            .map_err(os("letting every account read the service's state"))?;
    }
    let found = service
        .dacl_sddl()
        .map_err(os("reading the service's permissions"))?;
    if with_status_for_all(&found).is_some() {
        return Err(read_back(
            "state",
            "readable by every account",
            "not readable by every account",
        ));
    }
    Ok(())
}

/// Only Administrators and SYSTEM may start the service, or give
/// themselves the right to (`other_starters`): a start may run the console
/// key's reset (IG-Q88). Read back from the descriptor the service manager
/// holds, after the status grant is written.
fn check_starters(service: &Service) -> Result<(), Refusal> {
    let dacl = service
        .dacl_sddl()
        .map_err(os("reading the service's permissions"))?;
    match other_starters(&dacl) {
        Ok(others) if others.is_empty() => Ok(()),
        Ok(others) => Err(read_back(
            "start permission",
            "Administrators and SYSTEM alone",
            &others.join(", "),
        )),
        Err(unread) => Err(read_back(
            "start permission",
            "Administrators and SYSTEM alone",
            &unread,
        )),
    }
}

/// The data home at `path`: kept when it is exactly the installer's,
/// created when missing, and anything else moved aside and reported first.
fn home(path: &Path, sddl: &str, made: &mut Vec<Made>, report: &mut Report) -> Result<(), Refusal> {
    let asked = canonical_sddl(sddl).map_err(os("building a descriptor"))?;
    match path_kind(path).map_err(os("reading the data home"))? {
        PathKind::Missing => {}
        PathKind::Directory if path_sddl(path).map_err(os("reading the data home"))? == asked => {
            return Ok(());
        }
        PathKind::Directory | PathKind::ReparsePoint | PathKind::File => {
            let seconds = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            let to = aside(path, seconds);
            move_aside(path, &to).map_err(|error| Refusal::Aside {
                path: path.to_path_buf(),
                to: to.clone(),
                error: error.to_string(),
            })?;
            report.moved_aside.push((path.to_path_buf(), to));
        }
    }
    create_directory(path, sddl).map_err(|fault| match fault {
        // Something took the name between the read and the create.
        CreateFault::Exists => Refusal::Path {
            path: path.to_path_buf(),
            found: "it appeared while the install ran; install again".to_owned(),
        },
        CreateFault::Os(error) => os("creating the data home")(error),
    })?;
    made.push(Made::Directory(path.to_path_buf()));
    let found = path_sddl(path).map_err(os("reading the data home"))?;
    if found != asked {
        return Err(Refusal::Mismatch {
            what: path.display().to_string(),
            asked,
            found,
        });
    }
    Ok(())
}

fn new_key(key: &str, sddl: &str, made: &mut Vec<Made>) -> Result<(), Refusal> {
    create_key(key, sddl).map_err(|fault| match fault {
        CreateFault::Exists => Refusal::KeyExists(key.to_owned()),
        CreateFault::Os(error) => os("creating a registry key")(error),
    })?;
    made.push(Made::Key(key.to_owned()));
    let asked = canonical_sddl(sddl).map_err(os("building a descriptor"))?;
    let found = key_sddl(key).map_err(os("reading the registry"))?;
    if found != asked {
        return Err(Refusal::Mismatch {
            what: format!(r"HKEY_LOCAL_MACHINE\{key}"),
            asked,
            found,
        });
    }
    Ok(())
}

/// The keys an install relies on, before anything is made: a rendezvous
/// key that exists admits what the installer's descriptor does
/// ([`same_key_access`]; no install amends one), and the network's subkey
/// does not exist. A refused key is named with its subkeys, which its
/// deletion takes with it, or with why they could not be listed: the
/// refusal and its remedy stand either way.
fn check_keys(node: &NodeParts) -> Result<(), Refusal> {
    if key_exists(&node.rendezvous_key).map_err(os("reading the registry"))? {
        let asked = canonical_sddl(&parent_key_sddl()).map_err(os("building a descriptor"))?;
        let found = key_sddl(&node.rendezvous_key).map_err(os("reading the registry"))?;
        if !same_key_access(&asked, &found) {
            return Err(Refusal::KeyDescriptor {
                key: node.rendezvous_key.clone(),
                subkeys: subkeys(&node.rendezvous_key).map_or_else(
                    |error| Subkeys::Unlisted(error.to_string()),
                    Subkeys::Listed,
                ),
            });
        }
    }
    if key_exists(&node.network_key()).map_err(os("reading the registry"))? {
        return Err(Refusal::KeyExists(node.network_key()));
    }
    Ok(())
}

/// Undo what an install made. The service is stopped and marked for
/// deletion before the directories and keys it writes, so a process that
/// is still starting is not left running after its record is gone. A
/// directory that now holds anything (the node's log of a failed start)
/// stays; it carries exactly the installer's descriptor. The refusal that
/// caused the undo stays the one reported; whatever could not be removed,
/// a service that did not stop included, is returned, named for a person.
fn undo(made: Vec<Made>) -> Vec<String> {
    let mut left = Vec::new();
    let mut rest = Vec::new();
    for thing in made.into_iter().rev() {
        match thing {
            Made::Service(name) => release_service(&name, &mut left),
            other => rest.push(other),
        }
    }
    for thing in rest {
        match thing {
            Made::Directory(path) => {
                drop(std::fs::remove_dir(path));
            }
            Made::Key(key) => {
                if delete_key(&key).is_err() {
                    left.push(format!(r"HKEY_LOCAL_MACHINE\{key}"));
                }
            }
            // Taken out above, before the resources it writes.
            Made::Service(_) => {}
        }
    }
    left
}

/// Take `name` down for good ([`release`]). A service that is not taken
/// down is named in `left`; it is marked for deletion all the same, so it
/// does not start at the next boot.
fn release_service(name: &str, left: &mut Vec<String>) {
    let Ok(manager) = Manager::to_install() else {
        left.push(format!("the service {name}"));
        return;
    };
    let service = match manager.open(name) {
        Ok(Some(service)) => service,
        Ok(None) => return,
        Err(_) => {
            left.push(format!("the service {name}"));
            return;
        }
    };
    if release(&service, std::thread::sleep, POLL).is_err() {
        left.push(format!("the service {name}"));
    }
}

impl Controls for Service {
    fn state(&self) -> std::io::Result<ServiceState> {
        Service::state(self).map(neutral)
    }

    fn stop(&self) -> std::io::Result<StopAnswer> {
        Service::stop(self).map(|answer| match answer {
            scm::StopAnswer::Sent => StopAnswer::Sent,
            scm::StopAnswer::NotNow => StopAnswer::NotNow,
        })
    }

    fn delete(&self) -> std::io::Result<()> {
        Service::delete(self)
    }

    fn end_process(&self, within: Duration) -> std::io::Result<()> {
        Service::end_process(self, within).map(drop)
    }
}

/// Start the registered service and wait until it reports
/// `SERVICE_RUNNING`.
fn start(plan: &Plan) -> Result<(), Refusal> {
    let manager = Manager::to_install().map_err(os("opening the service manager"))?;
    let service = manager
        .open(&plan.name)
        .map_err(os("opening the service"))?
        .ok_or_else(|| Refusal::NotInstalled(plan.name.clone()))?;
    service.start().map_err(os("starting the service"))?;
    wait(
        || service.state().map(neutral),
        std::thread::sleep,
        POLL,
        Goal::Running {
            log_dir: &plan.data_dir,
        },
    )
}

/// Start the registered, stopped service with `arguments` after its name,
/// and wait until it has stopped by itself, for as long as its start
/// reports progress ([`Goal::Ended`]): the console key's reset (IG-Q88),
/// and the tunnel's key creation.
/// The service's own command line names everything else; its result is
/// the service's to report, not its stop's.
///
/// # Errors
///
/// [`Refusal::NotInstalled`], [`Refusal::NotStopped`] when it is starting,
/// running or stopping, [`Refusal::Start`] when it ran or stalled, or the
/// step that failed.
pub fn start_to_end(plan: &Plan, arguments: &[&str]) -> Result<(), Refusal> {
    let manager = Manager::to_install().map_err(os("opening the service manager"))?;
    let service = manager
        .open(&plan.name)
        .map_err(os("opening the service"))?
        .ok_or_else(|| Refusal::NotInstalled(plan.name.clone()))?;
    if !matches!(
        service.state().map_err(os("reading the service's state"))?,
        State::Stopped { .. }
    ) {
        return Err(Refusal::NotStopped(plan.name.clone()));
    }
    service.start_with(arguments).map_err(|fault| match fault {
        scm::StartFault::AlreadyRunning => Refusal::NotStopped(plan.name.clone()),
        scm::StartFault::Os(error) => os("starting the service")(error),
    })?;
    wait(
        || service.state().map(neutral),
        std::thread::sleep,
        POLL,
        Goal::Ended {
            log_dir: &plan.data_dir,
        },
    )
}

/// Take the service down for good ([`release`]) and, for a node, delete its
/// rendezvous subkey; with `data`, the service's directory too. A node's
/// root (`%ProgramData%\shekyl`) and the `HKLM\SOFTWARE\Shekyl` key stay,
/// by design (Rick, 2026-12-15). A kept root cannot be taken over, since
/// only Administrators and SYSTEM can change it, and the next install
/// reuses it. Deleting it would let any user create the folder before the
/// next install, since every user may add a folder to `%ProgramData%`.
/// Returns how the service was taken down, or `None` when no service was
/// registered.
///
/// # Errors
///
/// [`Refusal::NotInstalled`] when nothing of it is left, or the step that
/// failed.
pub fn remove(plan: &Plan, data: bool) -> Result<Option<Released>, Refusal> {
    require_elevated()?;
    let manager = Manager::to_install().map_err(os("opening the service manager"))?;
    let service = manager
        .open(&plan.name)
        .map_err(os("opening the service"))?;
    let network_key = plan.node.as_ref().map(NodeParts::network_key);
    let key = match &network_key {
        Some(key) => key_exists(key).map_err(os("reading the registry"))?,
        None => false,
    };
    if service.is_none() && !key && !(data && plan.data_dir.exists()) {
        return Err(Refusal::NotInstalled(plan.name.clone()));
    }
    let released = match service {
        Some(service) => Some(release(&service, std::thread::sleep, POLL)?),
        None => None,
    };
    if let Some(key) = &network_key {
        delete_key(key).map_err(os("deleting the service's registry key"))?;
    }
    if data {
        match std::fs::remove_dir_all(&plan.data_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(os("deleting the service's data")(error)),
        }
    }
    Ok(released)
}

fn neutral(state: State) -> ServiceState {
    match state {
        State::Stopped { win32, specific } => ServiceState::Stopped { win32, specific },
        State::StartPending(at) => ServiceState::StartPending(pending(at)),
        State::Running => ServiceState::Running,
        State::StopPending(at) => ServiceState::StopPending(pending(at)),
        _ => ServiceState::Other,
    }
}

const fn pending(at: Progress) -> Pending {
    Pending {
        checkpoint: at.checkpoint,
        hint: at.hint,
    }
}

fn require_elevated() -> Result<(), Refusal> {
    if is_elevated().map_err(os("reading this process's token"))? {
        Ok(())
    } else {
        Err(Refusal::NotElevated)
    }
}

/// The executable, Tor's when it is there, and every directory above them:
/// each that others can write is named in the report, and the install goes
/// on (D2 step 2; Rick, 2026-12-16). A link among them is refused.
fn check_install_path(plan: &Plan, report: &mut Report) -> Result<(), Refusal> {
    if path_kind(&plan.exe).map_err(os("reading the install directory"))? != PathKind::File {
        return Err(Refusal::NoExecutable(plan.exe.clone()));
    }
    let tor_present = match &plan.node {
        Some(node) => {
            path_kind(&node.tor).map_err(os("reading the install directory"))? != PathKind::Missing
        }
        None => false,
    };
    for (path, judged) in plan.path_checks(tor_present) {
        let kind = path_kind(&path).map_err(os("reading the install directory"))?;
        if kind == PathKind::ReparsePoint {
            return Err(Refusal::Path {
                path,
                found: "it is a link to somewhere else".to_owned(),
            });
        }
        let entry = match judged {
            Judged::File => Entry::File,
            Judged::Holder => Entry::Holder,
            Judged::Above => Entry::Above,
        };
        let writers = foreign_writers(&path, entry).map_err(|e| Refusal::Os {
            step: "reading the install directory's permissions",
            error: e.to_string(),
        })?;
        if !writers.is_empty() {
            report.writable.push(Writable { path, writers });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
