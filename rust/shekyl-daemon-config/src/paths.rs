// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The default paths (`DAEMON_CONFIG_CUTOVER.md` §2.4, §2.5; IG-13).
//!
//! On Linux, FreeBSD and macOS the configuration file lives under
//! `/etc/shekyl/`. The run mode selects the root the data and log defaults
//! derive from: the account's own for a run-as-user daemon (the passwd home
//! plus `.shekyl`, or `LocalAppData\Shekyl` on Windows), and the service's
//! data home with `service`, a fixed root per platform that the service
//! manager or the installer creates and the daemon only checks
//! ([`check_service_data_home`]; Rick, 2026-11-14): `/var/lib/shekyl` on
//! Linux, `/var/db/shekyl` on FreeBSD and macOS, `%ProgramData%\shekyl` on
//! Windows.

use std::path::{Path, PathBuf};

use shekyl_options::{Code, Diagnostic, Source};

#[cfg(unix)]
use crate::directory::{require_service_account, DirectoryFacts, OWNER_ONLY_DIR_MODE};
use crate::network::Network;
use shekyl_rpc_rendezvous::SERVICE_DATA_HOME;

use crate::platform::{Platform, RunMode};

/// The daemon's root for this run mode, or the refusal when the account
/// has no home (`config.path.no-home`) or the service root is absent
/// (`config.service.root`).
///
/// # Errors
/// The typed refusal, naming the option it blocks.
pub fn root(platform: &Platform, mode: RunMode, option: &str) -> Result<PathBuf, Diagnostic> {
    match mode {
        RunMode::User => platform
            .home
            .as_deref()
            .map(shekyl_os_account::per_account_root_in)
            .ok_or_else(|| Diagnostic::new(Code::PathNoHome, Source::Machine).option(option)),
        RunMode::Service => platform
            .service_parent
            .as_deref()
            .map(|parent| parent.join(SERVICE_DATA_HOME))
            .ok_or_else(|| no_service_parent(option)),
    }
}

/// `config.service.root` when the machine reports no parent for a
/// service's data home. There is no resolved path to print, so the
/// refusal names the folder that is missing rather than a variable's
/// spelling (Rick, 2026-12-15): on Windows the ProgramData known folder,
/// which Windows did not report.
fn no_service_parent(option: &str) -> Diagnostic {
    let (path, found) = if cfg!(windows) {
        (
            format!("{SERVICE_DATA_HOME} in the ProgramData folder"),
            "Windows reported no ProgramData folder",
        )
    } else {
        ("(none)".to_owned(), "no machine-wide data root is reported")
    };
    Diagnostic::new(Code::ServiceRoot, Source::Machine)
        .option(option)
        .param("path", path)
        .param("found", found)
}

/// A service's data home, checked and never created (Rick, 2026-11-14): the
/// service's root, as a service takes no `data-dir` (Rick, 2026-12-11).
/// A run-as-user daemon is not checked here.
///
/// On Unix the root exists, it is not a link, it is owned by the daemon's
/// account, its mode is 0700, and the daemon is not root. The network's
/// data directory `data_dir`, when it exists, is
/// [`shekyl_os_account::directory::account_alone`]: the fact the console
/// leg's bind and [`crate::Lock::creatable`] hold it to, so a set-id bit is
/// not a refusal and a directory another account can enter is. A missing
/// network directory passes; the start makes it.
///
/// On Windows the root and, when it exists, the network directory are
/// directories rather than reparse points, and each carries the installer's
/// descriptor (`shekyl-service-install`'s `root_sddl`, and `network_dir_sddl`
/// of this process's account). A directory someone loosened after the
/// install is refused the same way a Unix directory another account can
/// enter is. A missing network directory passes; the start makes it. Tor's
/// own directories are judged when they are opened, which refuses a reparse
/// point.
///
/// # Errors
///
/// `config.service.root`, naming the path and the condition that failed.
pub fn check_service_data_home(
    platform: &Platform,
    mode: RunMode,
    data_dir: &Path,
) -> Result<(), Diagnostic> {
    #[cfg(unix)]
    {
        check_service_data_home_as(
            platform,
            mode,
            data_dir,
            rustix::process::geteuid().as_raw(),
        )
    }
    #[cfg(windows)]
    {
        check_service_data_home_windows(platform, mode, data_dir)
    }
}

/// The console key's reset runs as the account its files belong to, and
/// is refused for any other with its own code (IG-Q88): on Linux, FreeBSD
/// and macOS, the owner of the network's data directory and no other
/// account, root included; on Windows, the network's service account, as
/// whom the service manager runs the reset an administrator asked for
/// (`check_console_key_reset_elevated`, built on Windows). Checked before the service's
/// data home is, so a reset from the wrong account is told who runs it,
/// not that the home is not its own.
///
/// # Errors
/// [`Code::ConsoleKeyResetAccount`], naming what this run is and who runs
/// the reset.
pub fn check_console_key_reset_account(
    data_dir: &Path,
    network: crate::network::Network,
) -> Result<(), Diagnostic> {
    #[cfg(unix)]
    {
        let _ = network;
        check_console_key_reset_account_as(data_dir, rustix::process::geteuid().as_raw())
    }
    #[cfg(windows)]
    {
        let _ = data_dir;
        let account = format!(
            r"NT SERVICE\{}",
            shekyl_rpc_rendezvous::daemon_service_name(network)
        );
        let service = shekyl_win_sec::install::account_sid(&account).map_err(|error| {
            reset_account_refusal(format!("the account {account} cannot be read: {error}"))
        })?;
        let me = shekyl_win_sec::current_user_sid().map_err(|error| {
            reset_account_refusal(format!("this run's account cannot be read: {error}"))
        })?;
        match service {
            Some(service) if service == me => Ok(()),
            Some(_) => Err(reset_account_refusal(format!(
                "this run is not the service's account {account}"
            ))),
            None => Err(reset_account_refusal(format!(
                "the service's account {account} does not exist: the service is not installed"
            ))),
        }
    }
}

/// On Windows an administrator asks for the reset, and the service manager
/// runs it in the network's service (IG-Q88; Rick, 2026-12-15): the run at
/// the console is refused unless it is elevated.
///
/// # Errors
/// [`Code::ConsoleKeyResetAccount`]: this run is not elevated, or whether
/// it is cannot be read.
#[cfg(windows)]
pub fn check_console_key_reset_elevated() -> Result<(), Diagnostic> {
    match shekyl_win_sec::install::is_elevated() {
        Ok(true) => Ok(()),
        Ok(false) => Err(reset_account_refusal("this run is not elevated".to_owned())),
        Err(error) => Err(reset_account_refusal(format!(
            "whether this run is elevated cannot be read: {error}"
        ))),
    }
}

/// [`check_console_key_reset_account`] on Unix, for the account `me`.
#[cfg(unix)]
fn check_console_key_reset_account_as(data_dir: &Path, me: u32) -> Result<(), Diagnostic> {
    use std::os::unix::fs::MetadataExt;
    let shown = data_dir.display();
    if me == crate::directory::ROOT_ACCOUNT {
        return Err(reset_account_refusal(format!(
            "this run is root, and the files of {shown} are the service account's"
        )));
    }
    match std::fs::symlink_metadata(data_dir) {
        Ok(meta) if meta.uid() == me => Ok(()),
        Ok(meta) => Err(reset_account_refusal(format!(
            "{shown} belongs to account {}, and this run is account {me}",
            meta.uid()
        ))),
        Err(error) => Err(reset_account_refusal(format!(
            "{shown}, whose owner runs the reset, cannot be read: {error}"
        ))),
    }
}

pub(crate) fn reset_account_refusal(found: String) -> Diagnostic {
    Diagnostic::new(Code::ConsoleKeyResetAccount, Source::Machine)
        .option(crate::table::ConsoleSession::ConsoleKeyReset.name())
        .param("found", found)
        .param(
            "account",
            format!("run it {}", crate::command::reset_account()),
        )
}

/// [`check_service_data_home`] on Windows: the installer's descriptors, read
/// back. The account is this process's, which under the service manager is
/// the service's own.
#[cfg(windows)]
fn check_service_data_home_windows(
    platform: &Platform,
    mode: RunMode,
    data_dir: &Path,
) -> Result<(), Diagnostic> {
    use shekyl_service_install::{network_dir_sddl, root_sddl};
    use shekyl_win_sec::install::{path_kind, PathKind};

    if mode != RunMode::Service {
        return Ok(());
    }
    let home = root(platform, mode, "service")?;
    let refuse = |path: &Path, found: String| {
        Diagnostic::new(Code::ServiceRoot, Source::Machine)
            .option("service")
            .param("path", path.display().to_string())
            .param("found", found)
    };
    require_installer_directory(&home, &root_sddl(), &refuse)?;
    match path_kind(data_dir).map_err(|error| refuse(data_dir, error.to_string()))? {
        PathKind::Missing => Ok(()),
        PathKind::Directory => {
            let sid = shekyl_win_sec::current_user_sid()
                .map_err(|error| refuse(data_dir, error.to_string()))?;
            require_installer_directory(data_dir, &network_dir_sddl(sid.as_str()), &refuse)
        }
        PathKind::ReparsePoint => Err(refuse(data_dir, "is a reparse point".to_owned())),
        PathKind::File => Err(refuse(data_dir, "is a file".to_owned())),
    }
}

/// `path` is a directory, not a reparse point, carrying `sddl` as the
/// installer writes it.
#[cfg(windows)]
fn require_installer_directory(
    path: &Path,
    sddl: &str,
    refuse: &impl Fn(&Path, String) -> Diagnostic,
) -> Result<(), Diagnostic> {
    use shekyl_win_sec::install::{canonical_sddl, path_kind, path_sddl, PathKind};

    match path_kind(path).map_err(|error| refuse(path, error.to_string()))? {
        PathKind::Directory => {}
        PathKind::Missing => return Err(refuse(path, "is not there".to_owned())),
        PathKind::ReparsePoint => return Err(refuse(path, "is a reparse point".to_owned())),
        PathKind::File => return Err(refuse(path, "is a file".to_owned())),
    }
    let found = path_sddl(path).map_err(|error| refuse(path, error.to_string()))?;
    let asked = canonical_sddl(sddl).map_err(|error| refuse(path, error.to_string()))?;
    if found == asked {
        Ok(())
    } else {
        Err(refuse(
            path,
            format!("its access list is {found}, not the installer's {asked}"),
        ))
    }
}

/// [`check_service_data_home`] for the account `me`: the account is an
/// input, so each case is tested as the account it is about.
#[cfg(unix)]
fn check_service_data_home_as(
    platform: &Platform,
    mode: RunMode,
    data_dir: &Path,
    me: u32,
) -> Result<(), Diagnostic> {
    if mode != RunMode::Service {
        return Ok(());
    }
    let home = root(platform, mode, "data-dir")?;
    let refuse = |path: &Path, found: String| {
        Diagnostic::new(Code::ServiceRoot, Source::Machine)
            .option("service")
            .param("path", path.display().to_string())
            .param("found", found)
    };
    require_service_account(me).map_err(|found| refuse(&home, found))?;
    service_owned(&home, me).map_err(|found| refuse(&home, found))?;
    // The network directory is the console's socket directory. It is the
    // account-alone fact, not the home's exact 0700: a set-id bit the home
    // refuses is not another account entering. Only a directory that is not
    // there yet passes unjudged; the start makes it 0700.
    match shekyl_os_account::directory::account_alone(data_dir, me) {
        Ok(_)
        | Err(shekyl_os_account::directory::AccountAloneFault::Walk(
            shekyl_os_account::directory::DirectoryFault::Missing,
        )) => Ok(()),
        Err(fault) => Err(refuse(
            data_dir,
            fault.clause(Some(&data_dir.display().to_string())),
        )),
    }
}

/// `dir` is a directory, not a link, owned by `me`, mode 0700; otherwise the
/// clause naming what it is instead.
#[cfg(unix)]
fn service_owned(dir: &Path, me: u32) -> Result<(), String> {
    let shown = dir.display().to_string();
    let facts = DirectoryFacts::inspect(dir)
        .and_then(|facts| facts.require_owner(me))
        .map_err(|fault| fault.clause(Some(&shown)))?;
    if facts.is_owner_only_mode() {
        Ok(())
    } else {
        Err(format!(
            "{shown} has mode {:04o}, not {OWNER_ONLY_DIR_MODE:04o}",
            facts.mode()
        ))
    }
}

/// The configuration file's name for a network: `shekyld-<network>.toml`.
fn config_file_name(network: Network) -> String {
    format!("shekyld-{}.toml", network.name())
}

/// The configuration file's default path for a network: under
/// `/etc/shekyl` on Linux, FreeBSD and macOS; on Windows, the account's
/// root for a run-as-user daemon, and for a service its network's data
/// directory (Rick, 2026-12-15). That folder admits only its own service,
/// Administrators and SYSTEM, and a file an administrator creates or saves
/// there inherits its access list, so the service reads it and no other
/// account does.
///
/// # Errors
/// On Windows, the root's refusal; never on Unix, where the path is fixed.
pub fn config_file_default(
    platform: &Platform,
    mode: RunMode,
    network: Network,
) -> Result<PathBuf, Diagnostic> {
    let file = config_file_name(network);
    if !cfg!(windows) {
        return Ok(Path::new("/etc/shekyl").join(file));
    }
    let root = root(platform, mode, "config-file")?;
    Ok(match mode {
        RunMode::User => root.join(file),
        RunMode::Service => data_dir_default(&root, network).join(file),
    })
}

/// Where a Windows service's configuration file was before it moved into
/// its network's folder: the service's root. A file there is refused,
/// never read, so a node does not start on defaults while its operator's
/// file sits where it is no longer looked for. `None` where nothing moved:
/// a run-as-user daemon, and every service off Windows.
///
/// # Errors
/// The root's refusal.
pub fn config_file_old(
    platform: &Platform,
    mode: RunMode,
    network: Network,
) -> Result<Option<PathBuf>, Diagnostic> {
    if !cfg!(windows) || mode != RunMode::Service {
        return Ok(None);
    }
    Ok(Some(
        root(platform, mode, "config-file")?.join(config_file_name(network)),
    ))
}

/// [`config_file_old`]'s refusal: a file at `old`, the configuration file
/// now at `new` (`config.file.old-path`).
#[must_use]
pub fn config_file_old_refusal(old: &Path, new: &Path) -> Diagnostic {
    Diagnostic::new(Code::FileOldPath, Source::Machine)
        .option("config-file")
        .param("path", old.display().to_string())
        .param("new", new.display().to_string())
}

/// The default data directory: the network's name under the root, for
/// every network and in both run modes (Rick, 2026-12-11).
#[must_use]
pub fn data_dir_default(root: &Path, network: Network) -> PathBuf {
    root.join(network.name())
}

/// The default log file: `shekyld-<network>.log` in the default data
/// directory.
#[must_use]
pub fn log_file_default(root: &Path, network: Network) -> PathBuf {
    data_dir_default(root, network).join(format!("shekyld-{}.log", network.name()))
}

#[cfg(test)]
mod tests {
    /// The console key's reset runs as the data directory's owner and no
    /// other account, root included, and a data directory that is not there
    /// has no owner to run it: each refuses with its own code, naming who
    /// runs the reset. Red edit: drop the root test, and root, owning the
    /// directory, is let through.
    #[cfg(unix)]
    #[test]
    fn the_reset_runs_as_the_data_directorys_owner_alone() {
        use std::os::unix::fs::MetadataExt;
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("regtest");
        std::fs::create_dir(&data).unwrap();
        let owner = std::fs::metadata(&data).unwrap().uid();
        let refused = |dir: &Path, me: u32| {
            let refusal = super::check_console_key_reset_account_as(dir, me).expect_err("refused");
            assert_eq!(refusal.code, Code::ConsoleKeyResetAccount);
            refusal.render()
        };
        if owner != 0 {
            super::check_console_key_reset_account_as(&data, owner).expect("the owner runs it");
            let other = refused(&data, owner + 1);
            assert!(
                other.contains(&format!("belongs to account {owner}")),
                "{other}"
            );
        }
        let root = refused(&data, 0);
        assert!(root.contains("this run is root"), "{root}");
        assert!(
            root.contains(&crate::command::reset_account()),
            "the refusal says who runs it: {root}"
        );
        // Root is refused before the directory is read, so the missing
        // directory is read as an account that is not root: CI runs as root.
        let not_root = if owner == 0 { 1 } else { owner };
        let missing = refused(&parent.path().join("stagenet"), not_root);
        assert!(missing.contains("cannot be read"), "{missing}");
    }

    /// On Windows the reset runs in the network's service, as its account:
    /// any other account, an administrator's included, is refused with the
    /// reset's own code, naming the service's account. The console run is
    /// refused unless it is elevated. Which way the second goes is the
    /// session's: CI's Windows daemon job runs elevated. Red edit: let an
    /// elevated run through the first, as before.
    #[cfg(windows)]
    #[test]
    fn the_reset_runs_as_the_services_account() {
        let parent = tempfile::tempdir().unwrap();
        let refusal =
            super::check_console_key_reset_account(parent.path(), crate::Network::Regtest)
                .expect_err("a test is not the regtest service's account");
        assert_eq!(refusal.code, Code::ConsoleKeyResetAccount);
        let said = refusal.render();
        assert!(said.contains(r"NT SERVICE\shekyld-regtest"), "{said}");
        assert!(said.contains("as an administrator"), "{said}");

        let asked = super::check_console_key_reset_elevated();
        if shekyl_win_sec::install::is_elevated().unwrap() {
            asked.expect("an elevated run");
        } else {
            let refusal = asked.expect_err("an unelevated run");
            assert_eq!(refusal.code, Code::ConsoleKeyResetAccount);
            assert!(refusal.render().contains("not elevated"));
        }
    }

    /// A service's data home is checked, never created, as its own account:
    /// each condition refuses with `config.service.root` naming it, and a
    /// run-as-user daemon is not checked. Red edit: drop the mode test, and
    /// the 0750 home is accepted.
    #[cfg(unix)]
    #[test]
    fn a_service_data_home_is_checked_and_never_created() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = tempfile::tempdir().unwrap();
        let platform = Platform {
            service_parent: Some(parent.path().to_path_buf()),
            ..Platform::default()
        };
        let home = parent.path().join("shekyl");
        let found = |r: Result<(), Diagnostic>| {
            let d = r.expect_err("refused");
            assert_eq!(d.code, Code::ServiceRoot);
            d.get("found").unwrap_or_default().to_owned()
        };
        let network = home.join("testnet");
        let check = |uid| check_service_data_home_as(&platform, RunMode::Service, &network, uid);

        assert!(found(check(4242)).contains("does not exist"));
        assert!(!home.exists(), "the check created nothing");
        std::fs::create_dir(&home).unwrap();
        // An ordinary account's own home, whoever runs the tests: run as
        // root, the home is given to an ordinary uid.
        let me = std::fs::metadata(&home).unwrap().uid();
        let me = if me == 0 {
            std::os::unix::fs::chown(&home, Some(4242), None).unwrap();
            4242
        } else {
            me
        };
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(found(check(me)).contains("not 0700"));
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        check(me).expect("the service's own 0700 home");
        assert!(found(check(me + 1)).contains("owned by uid"));
        assert!(found(check(0)).contains("runs as root"));

        // The home itself a link: refused, wherever it points.
        let linked_parent = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&home, linked_parent.path().join("shekyl")).unwrap();
        let linked = Platform {
            service_parent: Some(linked_parent.path().to_path_buf()),
            ..Platform::default()
        };
        let linked_network = linked_parent.path().join("shekyl").join("testnet");
        assert!(found(check_service_data_home_as(
            &linked,
            RunMode::Service,
            &linked_network,
            me
        ))
        .contains("symbolic link"));

        check_service_data_home_as(&platform, RunMode::User, &network, me)
            .expect("a run-as-user daemon is not checked here");

        // The network's data directory in the default layout, held to the
        // console leg's account-alone fact: absent passes (the start makes
        // it 0700); a link, or a mode another account can enter, is named.
        // Set-id and the sticky bit are not that. Red edit: require exact
        // 0700, and the 2700 directory is refused.
        check(me).expect("no network directory yet");
        let elsewhere = parent.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &network).unwrap();
        let refused = check(me).expect_err("a linked network directory");
        assert_eq!(refused.get("path"), network.to_str());
        assert!(found(Err(refused)).contains("symbolic link"));
        std::fs::remove_file(&network).unwrap();
        std::fs::create_dir(&network).unwrap();
        // The home's account owns it, as the home was given above when the
        // tests run as root, so the mode is what this case judges. It takes
        // this process's group too: a new directory takes its parent's group
        // on FreeBSD (the temporary directory's is `wheel`), and an account
        // outside that group may not set the set-group-id bit below.
        std::os::unix::fs::chown(
            &network,
            Some(me),
            Some(rustix::process::getegid().as_raw()),
        )
        .unwrap();
        std::fs::set_permissions(&network, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(found(check(me)).contains("other accounts can enter"));
        for mode in [0o700, 0o2700, 0o1700] {
            std::fs::set_permissions(&network, std::fs::Permissions::from_mode(mode)).unwrap();
            check(me).expect("no other account can enter");
        }

        // A network directory that cannot be read is refused, never taken
        // for an absent one. Not as root, which reads through any mode. Red
        // edit: `symlink_metadata(..).is_ok()` in place of the `Missing` arm.
        if !rustix::process::geteuid().is_root() {
            let sealed = home.join("sealed");
            std::fs::create_dir(&sealed).unwrap();
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable = sealed.join("testnet");
            let refused = check_service_data_home_as(&platform, RunMode::Service, &unreadable, me);
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(found(refused).contains("cannot be read"));
        }
    }

    use super::*;

    /// A machine that reports no parent for a service's data home has no
    /// path to print, so the refusal names the folder that is missing and
    /// never a variable's spelling such as `%ProgramData%` (Rick,
    /// 2026-12-15).
    #[test]
    fn a_missing_service_parent_is_named_not_spelled_as_a_variable() {
        let d = root(&Platform::default(), RunMode::Service, "service").expect_err("refused");
        assert_eq!(d.code, Code::ServiceRoot);
        let path = d.get("path").expect("a path").to_owned();
        assert!(!path.contains('%'), "{path}");
        if cfg!(windows) {
            assert_eq!(
                path,
                format!("{SERVICE_DATA_HOME} in the ProgramData folder")
            );
            assert_eq!(
                d.get("found"),
                Some("Windows reported no ProgramData folder")
            );
        } else {
            assert_eq!(path, "(none)");
        }
    }

    fn platform() -> Platform {
        Platform {
            home: Some(PathBuf::from("/srv/op")),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        }
    }

    #[test]
    fn the_root_is_the_account_home_and_no_home_refuses() {
        let r = root(&platform(), RunMode::User, "data-dir").unwrap();
        assert!(r.ends_with(if cfg!(windows) { "Shekyl" } else { ".shekyl" }));
        let d = root(&Platform::default(), RunMode::User, "data-dir").unwrap_err();
        assert_eq!(d.code, Code::PathNoHome);
        assert_eq!(d.option.as_deref(), Some("data-dir"));
    }

    #[test]
    fn the_service_root_is_the_service_parent_or_a_refusal() {
        let d = root(&platform(), RunMode::Service, "log-file").unwrap_err();
        assert_eq!(d.code, Code::ServiceRoot);
        let p = Platform {
            home: None,
            service_parent: Some(PathBuf::from("C:/ProgramData")),
            session_dir: None,
            service_rendezvous: None,
        };
        assert_eq!(
            root(&p, RunMode::Service, "log-file").unwrap(),
            PathBuf::from("C:/ProgramData/shekyl")
        );
    }

    /// Every network's data directory is its name under the root, mainnet
    /// included, and its log file sits inside it. Red edit: return the
    /// root itself for mainnet, and the first row fails.
    #[test]
    fn defaults_follow_the_network() {
        let r = Path::new("/r");
        for (network, dir) in [
            (Network::Mainnet, "/r/mainnet"),
            (Network::Testnet, "/r/testnet"),
            (Network::Stagenet, "/r/stagenet"),
            (Network::Regtest, "/r/regtest"),
        ] {
            assert_eq!(data_dir_default(r, network), PathBuf::from(dir));
            assert_eq!(
                log_file_default(r, network),
                PathBuf::from(format!("{dir}/shekyld-{}.log", network.name()))
            );
        }
        #[cfg(not(windows))]
        for mode in [RunMode::User, RunMode::Service] {
            assert_eq!(
                config_file_default(&Platform::default(), mode, Network::Testnet).unwrap(),
                PathBuf::from("/etc/shekyl/shekyld-testnet.toml")
            );
            assert_eq!(
                config_file_old(&Platform::default(), mode, Network::Testnet).unwrap(),
                None
            );
        }
    }

    /// A Windows service's configuration file is in its network's folder,
    /// and only a service has an old path, its root's. A run-as-user
    /// daemon's stays in its root. Red edits: keep the service's file in the
    /// root, and the first assertion fails; give a run-as-user daemon an old
    /// path, and its own file is refused.
    #[cfg(windows)]
    #[test]
    fn a_windows_services_configuration_is_in_its_network_folder() {
        let p = Platform {
            home: Some(PathBuf::from("C:/Users/a")),
            service_parent: Some(PathBuf::from("C:/ProgramData")),
            ..Platform::default()
        };
        let root = root(&p, RunMode::Service, "config-file").unwrap();
        assert_eq!(
            config_file_default(&p, RunMode::Service, Network::Testnet).unwrap(),
            root.join("testnet").join("shekyld-testnet.toml")
        );
        assert_eq!(
            config_file_old(&p, RunMode::Service, Network::Testnet).unwrap(),
            Some(root.join("shekyld-testnet.toml"))
        );
        let user = super::root(&p, RunMode::User, "config-file").unwrap();
        assert_eq!(
            config_file_default(&p, RunMode::User, Network::Testnet).unwrap(),
            user.join("shekyld-testnet.toml")
        );
        assert_eq!(
            config_file_old(&p, RunMode::User, Network::Testnet).unwrap(),
            None
        );
    }

    /// A Windows service home is the installer's directory, checked and
    /// never created. The network directory passes when it is absent or
    /// carries this process's descriptor, and a loosened list, a reparse
    /// point's stand-in (a file), or a missing home is `config.service.root`.
    /// A run-as-user daemon is not checked. Red edit: accept any existing
    /// directory, and the loosened home passes. It makes the installer's
    /// home, owned by Administrators, so it needs an elevated session.
    #[cfg(windows)]
    #[test]
    fn a_windows_service_home_must_be_the_installers() {
        use shekyl_service_install::{network_dir_sddl, root_sddl};
        use shekyl_win_sec::install::{create_directory, is_elevated};

        assert!(
            is_elevated().expect("this process's token"),
            "this test makes a directory owned by Administrators, as the installer does; run it \
             from an elevated session (CI's runner is one)"
        );
        let parent = tempfile::tempdir().unwrap();
        let platform = Platform {
            service_parent: Some(parent.path().to_path_buf()),
            ..Platform::default()
        };
        let home = parent.path().join("shekyl");
        let network = home.join("testnet");
        let found = |result: Result<(), Diagnostic>| {
            let diagnostic = result.expect_err("refused");
            assert_eq!(diagnostic.code, Code::ServiceRoot);
            diagnostic.get("found").unwrap_or_default().to_owned()
        };

        assert!(
            found(check_service_data_home(
                &platform,
                RunMode::Service,
                &network
            ))
            .contains("is not there"),
            "a missing home"
        );
        check_service_data_home(&platform, RunMode::User, &network).expect("a user is not checked");

        create_directory(&home, &root_sddl()).expect("the installer's home");
        check_service_data_home(&platform, RunMode::Service, &network)
            .expect("a missing network directory is made at the start");

        let sid = shekyl_win_sec::current_user_sid().expect("this process's account");
        create_directory(&network, &network_dir_sddl(sid.as_str())).expect("the network directory");
        check_service_data_home(&platform, RunMode::Service, &network)
            .expect("the installer's network directory");

        let loosened = home.join("loose");
        create_directory(&loosened, &root_sddl()).expect("a directory with the root's list");
        assert!(
            found(check_service_data_home(
                &platform,
                RunMode::Service,
                &loosened
            ))
            .contains("not the installer's"),
            "the network directory is not the root's list"
        );

        let file = home.join("a-file");
        std::fs::write(&file, b"not a directory").unwrap();
        assert!(
            found(check_service_data_home(&platform, RunMode::Service, &file))
                .contains("is a file")
        );
    }
}
