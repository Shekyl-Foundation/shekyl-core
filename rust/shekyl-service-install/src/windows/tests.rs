// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The install against the real service manager, registry and file
//! system. Each test needs an elevated session (CI's Windows runner is
//! one) and names its own service, keys and directories, removed on drop,
//! so it never touches a node's. The service's program is `cmd.exe`, an
//! executable only the platform can write, which is not a service: the
//! tests install without the start, and one shows a start that fails.

use std::path::PathBuf;
use std::time::Duration;

use shekyl_network::Network;
use shekyl_win_sec::install::{delete_key, key_exists};
use shekyl_win_sec::service::Manager;

use super::*;

/// A test's own plan, and its cleanup.
struct Scratch {
    plan: Plan,
    base: PathBuf,
}

impl Scratch {
    fn new(test: &str) -> Self {
        assert!(
            is_elevated().expect("this process's token"),
            "this test registers a service and writes under HKEY_LOCAL_MACHINE; run it from \
             an elevated session (CI's runner is one)"
        );
        let tag = format!("{test}-{}", std::process::id());
        let base = std::env::temp_dir().join(format!("shekyl-install-{tag}"));
        std::fs::create_dir_all(&base).expect("the test's directory");
        let system = std::env::var_os("SystemRoot").expect("SystemRoot");
        let exe = PathBuf::from(system).join("System32").join("cmd.exe");
        let root = base.join("home");
        let mut plan = Plan::daemon(Network::Testnet, exe, root.clone(), root.join("testnet"));
        plan.name = format!("shekyl-test-{tag}");
        plan.display_name.clone_from(&plan.name);
        let parts = plan.node.as_mut().expect("a node's parts");
        parts.shekyl_key = format!(r"SOFTWARE\Shekyl\Test-{tag}");
        parts.rendezvous_key = format!(r"{}\Rendezvous", parts.shekyl_key);
        // The parent of the test's own keys, which a real install finds or
        // makes as `SOFTWARE\Shekyl`. The tests run together, so one of
        // them creates it and the others find it.
        ensure_parent_key();
        Self { plan, base }
    }
}

/// What only a node's service has, of `plan`.
fn node(plan: &Plan) -> &NodeParts {
    plan.node.as_ref().expect("a node's parts")
}

/// `SOFTWARE\Shekyl`, once per process. A second creator finds it already
/// there; that is the same outcome as this process having made it.
fn ensure_parent_key() {
    use std::sync::Mutex;
    static GATE: Mutex<()> = Mutex::new(());
    let _hold = GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if key_exists(r"SOFTWARE\Shekyl").unwrap() {
        return;
    }
    match create_key(r"SOFTWARE\Shekyl", &parent_key_sddl()) {
        Ok(()) | Err(CreateFault::Exists) => {}
        Err(error) => panic!("SOFTWARE\\Shekyl: run the tests elevated ({error})"),
    }
}

/// An install without the start: everything [`install`] makes, undone on
/// a failure as it is.
fn prepared(plan: &Plan) -> Result<Report, Box<Failed>> {
    undoing(|made, report| prepare(plan, made, report))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Ok(manager) = Manager::to_install() {
            if let Ok(Some(service)) = manager.open(&self.plan.name) {
                drop(service.delete());
            }
        }
        if let Some(node) = &self.plan.node {
            drop(delete_key(&node.network_key()));
            drop(delete_key(&node.rendezvous_key));
            drop(delete_key(&node.shekyl_key));
        }
        drop(std::fs::remove_dir_all(&self.base));
    }
}

/// Two restarts, then no action: a service that keeps failing ends stopped
/// (Rick, 2026-12-11). Red edit: drop the trailing `None`, and the service
/// manager repeats the last restart for every later failure.
#[test]
fn a_service_that_keeps_failing_ends_stopped() {
    assert_eq!(
        failure_actions(&RESTART_DELAYS),
        [
            FailureAction::Restart(Duration::from_secs(10)),
            FailureAction::Restart(Duration::from_secs(60)),
            FailureAction::None,
        ]
    );
}

/// An install registers the service as D2 says and reads every setting
/// back; its data home and subkey carry exactly their descriptors; every
/// account may read its state; an installed service that is not started
/// reads as absent to the side-by-side check (RT-W14 D5); and a removal
/// takes the service, the subkey and, asked to, the data away. Red edits:
/// drop `set_delayed_start`, and the read-back refuses the install and
/// undoes it; map `SERVICE_STOPPED` to a fault in the presence check, and
/// the stopped service is not absent.
#[test]
fn an_install_makes_what_it_says_and_a_removal_takes_it_away() {
    let scratch = Scratch::new("full");
    let plan = &scratch.plan;
    let report = prepared(plan).expect("the install");
    assert_eq!(report, Report::default(), "nothing was found in place");

    let manager = Manager::to_install().unwrap();
    let service = manager.open(&plan.name).unwrap().expect("registered");
    let settings = service.settings().unwrap();
    assert_eq!(settings.command_line, plan.command_line().unwrap());
    assert!(settings.command_line.starts_with('"'), "the path is quoted");
    assert_eq!(settings.account, plan.account());
    assert_eq!(settings.start, StartMode::Automatic { delayed: true });
    assert_eq!(settings.process, ProcessKind::Own);
    assert_eq!(settings.sid, SidKind::Restricted);
    assert_eq!(settings.privileges, PRIVILEGES);
    assert_eq!(settings.failure_reset, FAILURE_RESET);
    assert_eq!(settings.failure_actions, failure_actions(&RESTART_DELAYS));
    assert!(
        settings.failure_on_error_stop,
        "a refused start is a failure"
    );
    assert_eq!(
        settings.preshutdown_timeout, PRESHUTDOWN_TIMEOUT,
        "a shutdown waits for the clean stop"
    );
    assert_eq!(
        settings.failure_actions.last(),
        Some(&FailureAction::None),
        "a service that keeps failing ends stopped"
    );
    assert_eq!(with_status_for_all(&service.dacl_sddl().unwrap()), None);
    assert_eq!(
        shekyl_rpc_rendezvous::PresenceAt::service(plan.name.clone()).check(),
        Ok(shekyl_rpc_rendezvous::Presence::Absent),
        "a stopped service is absent: a node run as its user may start"
    );

    let sid = account_sid(&plan.account())
        .unwrap()
        .expect("the account resolves");
    assert_eq!(
        path_sddl(&plan.data_dir).unwrap(),
        canonical_sddl(&network_dir_sddl(sid.as_str())).unwrap()
    );
    assert_eq!(
        path_sddl(&node(plan).root).unwrap(),
        canonical_sddl(&root_sddl()).unwrap()
    );
    assert_eq!(
        key_sddl(&node(plan).network_key()).unwrap(),
        canonical_sddl(&network_key_sddl(sid.as_str())).unwrap()
    );
    drop(service);

    remove(plan, true).expect("the removal");
    assert!(service_gone(plan), "the removal takes the service away");
    assert!(!key_exists(&node(plan).network_key()).unwrap());
    assert!(!plan.data_dir.exists());
    assert!(node(plan).root.exists(), "the root stays");
}

/// The longest a removed service may stay registered here. `DeleteService`
/// marks a service; the manager removes it once the last handle closes,
/// which lags the call by an amount nothing bounds (a Windows host's run of
/// `a_foreign_home_held_open_stops_the_install` saw it still registered at
/// once). Generous: a service that is never removed fails the test at this
/// bound instead of passing.
const REMOVED_WITHIN: Duration = Duration::from_secs(30);

/// Whether the service the plan names is gone within [`REMOVED_WITHIN`],
/// asked of the manager every 100 ms.
fn service_gone(plan: &Plan) -> bool {
    let manager = Manager::to_install().unwrap();
    let start = std::time::Instant::now();
    loop {
        if manager.open(&plan.name).unwrap().is_none() {
            return true;
        }
        if start.elapsed() >= REMOVED_WITHIN {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A second install after a removal that kept the data keeps the network's
/// directory, which is exactly the installer's; a data home made by anyone
/// else is moved aside and reported, never adopted. Red edit: keep any
/// directory found in place, and the second assertion fails.
#[test]
fn a_kept_home_is_kept_and_a_foreign_one_moves_aside() {
    let scratch = Scratch::new("kept");
    let plan = &scratch.plan;
    prepared(plan).expect("the first install");
    std::fs::write(plan.data_dir.join("chain"), b"kept").unwrap_or(());
    remove(plan, false).expect("the removal");
    std::thread::sleep(Duration::from_secs(2));
    let report = prepared(plan).expect("the second install");
    assert_eq!(
        report,
        Report::default(),
        "the kept home is the installer's"
    );
    remove(plan, true).expect("the removal");

    // A root made with the default, inherited descriptor: not the
    // installer's.
    std::thread::sleep(Duration::from_secs(2));
    std::fs::remove_dir_all(&node(plan).root).unwrap();
    std::fs::create_dir(&node(plan).root).unwrap();
    let report = prepared(plan).expect("the install");
    assert_eq!(report.moved_aside.len(), 1);
    assert_eq!(report.moved_aside[0].0, node(plan).root);
    assert!(report.moved_aside[0].1.exists());
    remove(plan, true).expect("the removal");
}

/// A foreign data home that cannot be moved aside, because a program holds
/// a file in it without sharing its deletion, stops the install: it is
/// never adopted, the install is undone, and the refusal names the folder
/// (RT-P8 item 6: an unelevated racer holding its squat did this on a
/// Windows host). Red edit: on a failed move, go on to create the home,
/// and the install finds the foreign folder in place.
#[test]
fn a_foreign_home_held_open_stops_the_install() {
    use shekyl_win_sec::replace::{create_staged, StagedDescriptor};

    let scratch = Scratch::new("held");
    let plan = &scratch.plan;
    std::fs::create_dir_all(&node(plan).root).unwrap();
    let planted = node(plan).root.join("planted");
    // Open from here to the end, sharing reading alone.
    let held = create_staged(&planted, StagedDescriptor::Inherited).unwrap();
    let failed = prepared(plan).unwrap_err();
    assert!(
        matches!(&failed.refusal, Refusal::Aside { path, .. } if *path == node(plan).root),
        "{failed}"
    );
    assert_eq!(failed.refusal.code(), "service.path");
    assert!(failed.undone, "{failed}");
    assert_eq!(failed.left, Vec::<String>::new(), "{failed}");
    assert!(planted.exists(), "the foreign folder is left as it was");
    assert!(service_gone(plan), "the undo takes the service away");
    drop(held);
}

/// An executable a non-administrator can replace is named, and the install
/// goes on (Rick, 2026-12-16): this test's own binary sits in a build
/// directory the account owns. Which of the binary and the folders above
/// it others can write depends on the host (a CI runner's binary is not,
/// its folders are), so the report must name at least one, and only those.
/// Red edit: push nothing to `report.writable`, and the report names
/// nothing.
#[test]
fn an_executable_others_can_write_is_named_and_the_install_goes_on() {
    let mut scratch = Scratch::new("path");
    scratch.plan.exe = std::env::current_exe().unwrap();
    let report = prepared(&scratch.plan).unwrap_or_else(|failed| panic!("{failed}"));
    let exe = &scratch.plan.exe;
    assert!(!report.writable.is_empty(), "{report:?}");
    assert!(
        report
            .writable
            .iter()
            .all(|writable| exe.starts_with(&writable.path) && !writable.writers.is_empty()),
        "{report:?}"
    );
    // Each account is told by name with its SID after it, not by SID
    // alone: the account that built this binary owns it and has a name.
    assert!(
        report
            .writable
            .iter()
            .flat_map(|writable| &writable.writers)
            .any(|writer| !writer.starts_with("S-1-") && writer.contains(" (S-1-")),
        "{report:?}"
    );
    assert!(Manager::to_install()
        .unwrap()
        .open(&scratch.plan.name)
        .unwrap()
        .is_some());
}

/// A network subkey that already exists is someone else's: refused before
/// the service is registered, and left as it was. Red edit: drop
/// `check_keys`, and the service is registered first.
#[test]
fn an_existing_subkey_is_refused_before_anything_is_made() {
    let scratch = Scratch::new("key");
    let plan = &scratch.plan;
    for key in [&node(plan).shekyl_key, &node(plan).rendezvous_key] {
        shekyl_win_sec::install::create_key(key, &parent_key_sddl()).unwrap();
    }
    shekyl_win_sec::install::create_key(&node(plan).network_key(), &parent_key_sddl()).unwrap();
    let refused = prepared(plan).unwrap_err();
    assert_eq!(
        refused.refusal,
        Refusal::KeyExists(node(plan).network_key())
    );
    assert!(!refused.undone, "{refused}");
    assert!(Manager::to_install()
        .unwrap()
        .open(&plan.name)
        .unwrap()
        .is_none());
    assert!(key_exists(&node(plan).network_key()).unwrap());
}

/// A key a test made, deleted on drop. Declared after the test's
/// [`Scratch`], it goes first: a key with a subkey cannot be deleted.
struct Gone(String);

impl Drop for Gone {
    fn drop(&mut self) {
        drop(delete_key(&self.0));
    }
}

/// A rendezvous key whose list carries the auto-inherit flag, with the
/// installer's entries in another order, as a Windows host's did, is the
/// installer's (Rick, 2026-12-18): the install goes on. A list given at
/// the key's creation loses the flag, so the test writes the list again
/// the way a permissions tool does, and reads the flag back. Red edit:
/// compare the descriptors as strings in `check_keys`, and the key is
/// refused.
#[test]
fn a_rendezvous_key_with_the_auto_inherit_flag_is_kept() {
    let scratch = Scratch::new("inherit");
    let plan = &scratch.plan;
    let parts = node(plan);
    create_key(&parts.shekyl_key, &parent_key_sddl()).unwrap();
    let reordered = "O:BAG:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";
    create_key(&parts.rendezvous_key, reordered).unwrap();
    shekyl_win_sec::install::rewrite_key_dacl(&parts.rendezvous_key, reordered).unwrap();
    let found = key_sddl(&parts.rendezvous_key).unwrap();
    assert!(
        found.contains("D:PAI("),
        "the key carries the flag: {found}"
    );
    assert_ne!(
        found,
        canonical_sddl(&parent_key_sddl()).unwrap(),
        "the key is not the installer's string"
    );
    prepared(plan).unwrap_or_else(|failed| panic!("{failed}"));
    assert!(key_exists(&parts.network_key()).unwrap());
}

/// A rendezvous key with an entry the installer did not give it is
/// refused before anything is made, named with the subkeys its deletion
/// would take, and left as it was. Red edit: drop the entries from
/// `same_key_access`, and the install goes on.
#[test]
fn a_rendezvous_key_with_another_entry_is_refused_with_its_subkeys() {
    let scratch = Scratch::new("entry");
    let plan = &scratch.plan;
    let parts = node(plan);
    create_key(&parts.shekyl_key, &parent_key_sddl()).unwrap();
    create_key(
        &parts.rendezvous_key,
        &format!("{}(A;CI;KA;;;AU)", parent_key_sddl()),
    )
    .unwrap();
    let other = format!(r"{}\other", parts.rendezvous_key);
    create_key(&other, &parent_key_sddl()).unwrap();
    let _other = Gone(other.clone());
    let refused = prepared(plan).unwrap_err();
    assert_eq!(
        refused.refusal,
        Refusal::KeyDescriptor {
            key: parts.rendezvous_key.clone(),
            subkeys: Subkeys::Listed(vec!["other".to_owned()]),
        }
    );
    assert!(!refused.undone, "{refused}");
    assert!(Manager::to_install()
        .unwrap()
        .open(&plan.name)
        .unwrap()
        .is_none());
    assert!(key_exists(&other).unwrap());
    assert!(!key_exists(&parts.network_key()).unwrap());
}

/// A key made with a list that gives no one any right: its owner,
/// Administrators, may still write the list, so on drop it is given the
/// installer's list and deleted. Declared after the test's [`Scratch`].
struct Shut(String);

impl Drop for Shut {
    fn drop(&mut self) {
        drop(shekyl_win_sec::install::rewrite_key_dacl(
            &self.0,
            &parent_key_sddl(),
        ));
        drop(delete_key(&self.0));
    }
}

/// A rendezvous key whose subkeys an administrator may not list is still
/// refused as a key the installer did not make, with its remedy, and says
/// its subkeys could not be listed. Its owner may read its descriptor, but
/// its list grants no one the right to list subkeys. Red edit: return the
/// listing's error with `?` in `check_keys`, and the refusal is
/// `service.os`.
#[test]
fn a_rendezvous_key_whose_subkeys_cannot_be_listed_is_still_refused() {
    let scratch = Scratch::new("shut");
    let plan = &scratch.plan;
    let parts = node(plan);
    create_key(&parts.shekyl_key, &parent_key_sddl()).unwrap();
    create_key(&parts.rendezvous_key, "O:BAG:BAD:P").unwrap();
    let _shut = Shut(parts.rendezvous_key.clone());
    assert!(
        shekyl_win_sec::install::subkeys(&parts.rendezvous_key).is_err(),
        "no one may list the key's subkeys"
    );
    let refused = prepared(plan).unwrap_err();
    match &refused.refusal {
        Refusal::KeyDescriptor {
            key,
            subkeys: Subkeys::Unlisted(_),
        } => assert_eq!(key, &parts.rendezvous_key),
        other => panic!("{other:?}"),
    }
    assert_eq!(refused.refusal.code(), "service.registry");
    assert!(!refused.undone, "{refused}");
    assert!(Manager::to_install()
        .unwrap()
        .open(&plan.name)
        .unwrap()
        .is_none());
}

/// A start that does not reach `SERVICE_RUNNING` undoes the install: no
/// service is left to restart at every boot, and the subkey and the empty
/// directories go. `cmd.exe` never answers the service manager, so its
/// start fails once the manager stops waiting for it. Red edit: return
/// `start`'s refusal from `install` without the undo, and the service is
/// still registered.
#[test]
fn a_failed_start_undoes_the_install() {
    let scratch = Scratch::new("start");
    let plan = &scratch.plan;
    let failed = install(plan).unwrap_err();
    assert!(failed.undone, "{failed}");
    assert_eq!(failed.left, Vec::<String>::new(), "{failed}");
    assert!(
        matches!(failed.refusal.code(), "service.os" | "service.start"),
        "{failed}"
    );
    assert!(service_gone(plan), "the undo takes the service away");
    assert!(!key_exists(&node(plan).network_key()).unwrap());
    assert!(!plan.data_dir.exists());
}

/// The tunnel's plan makes a service and its own directory, whose
/// descriptor admits the tunnel's account alone beside the platform's, and
/// no registry key. A start that cannot make the key undoes the install.
/// `cmd.exe` never answers the service manager, so the key is never made.
/// Red edit: return the fingerprint's refusal from `install_tunnel` without
/// the undo, and the service is still registered.
#[test]
fn a_tunnel_whose_key_is_not_made_is_undone() {
    let mut scratch = Scratch::new("tunnel");
    let home = scratch.base.join(tunnel::HOME);
    scratch.plan = Plan {
        name: scratch.plan.name.clone(),
        display_name: scratch.plan.display_name.clone(),
        ..Plan::tunnel(Network::Testnet, scratch.plan.exe.clone(), home.clone())
    };
    let plan = &scratch.plan;
    prepared(plan).expect("the tunnel's service and directory");
    let sid = account_sid(&plan.account())
        .unwrap()
        .expect("the account resolves");
    assert_eq!(
        path_sddl(&home).unwrap(),
        canonical_sddl(&network_dir_sddl(sid.as_str())).unwrap()
    );
    remove(plan, true).expect("the removal");
    assert!(service_gone(plan), "the removal takes the service away");
    assert!(!home.exists(), "with its data, the directory goes too");

    let failed = install_tunnel(plan).unwrap_err();
    assert!(failed.undone, "{failed}");
    assert_eq!(failed.left, Vec::<String>::new(), "{failed}");
    assert!(service_gone(plan), "the undo takes the service away");
    assert!(!home.exists(), "an empty directory goes with the undo");
}
