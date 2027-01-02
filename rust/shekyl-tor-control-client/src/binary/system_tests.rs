// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the system tor's check (TB-14).

use super::*;

/// The floor the tests hold a tor to.
const FLOOR: TorVersion = TorVersion {
    major: 0,
    minor: 4,
    micro: 9,
    patch: 2,
};

/// The FreeBSD row's shape; the on-disk tests ask a stand-in through it.
#[cfg(unix)]
fn system() -> SystemTor<'static> {
    SystemTor {
        path: "/usr/local/bin/tor",
        floor: FLOOR,
        install: "pkg install tor",
        upgrade: "pkg upgrade tor",
    }
}

#[test]
fn a_version_is_four_numbers_before_any_tag_or_note() {
    let release = TorVersion {
        major: 0,
        minor: 4,
        micro: 9,
        patch: 18,
    };
    assert_eq!(TorVersion::parse("0.4.9.18"), Some(release));
    assert_eq!(
        TorVersion::parse("0.4.9.18 (git-1a2b3c4d5e6f7a8b)"),
        Some(release)
    );
    assert_eq!(
        TorVersion::parse("0.4.9.2-alpha"),
        Some(TorVersion {
            patch: 2,
            ..release
        })
    );
    assert_eq!(
        TorVersion::parse("0.4.10.1-alpha-dev (git-00)"),
        Some(TorVersion {
            micro: 10,
            patch: 1,
            ..release
        })
    );
}

#[test]
fn a_version_that_is_not_four_small_numbers_is_refused() {
    for text in [
        "",
        "0.4.9",
        "0.4.9.18.1",
        "0.4..18",
        "0.4.9.x",
        "0.4.9.+1",
        "0.4.9.-1",
        "0.4.9.65536",
        "0.4.9.000018",
        " 0.4.9.18",
        "v0.4.9.18",
        "0.4.9.18\u{0660}",
    ] {
        assert_eq!(TorVersion::parse(text), None, "{text:?}");
    }
}

#[test]
fn the_floor_compares_numbers_not_text() {
    let parse = |text| TorVersion::parse(text).expect("a version");
    assert!(parse("0.4.9.13") > FLOOR);
    assert!(parse("0.4.9.10") > parse("0.4.9.9"));
    assert!(parse("0.4.10.0") > parse("0.4.9.99"));
    assert!(parse("0.4.9.2-alpha") >= FLOOR);
    assert!(parse("0.4.8.24") < FLOOR);
    assert!(parse("0.4.9.1-alpha") < FLOOR);
}

#[test]
fn the_version_line_yields_tors_version_text() {
    let answer = "Tor version 0.4.9.18.\nThis build of Tor is covered by the GNU General \
                  Public License (https://www.gnu.org/licenses/gpl-3.0.en.html)\nTor is \
                  running on FreeBSD with Libevent 2.1.12-stable, OpenSSL 3.0.16, Zlib \
                  1.3.1, Liblzma N/A, Libzstd N/A and BSD 1500068 as libc.\n";
    assert_eq!(version_text(answer), Some("0.4.9.18"));
    assert_eq!(
        version_text("Tor version 0.4.9.18 (git-1a2b3c4d5e6f7a8b).\n"),
        Some("0.4.9.18 (git-1a2b3c4d5e6f7a8b)")
    );
    assert_eq!(
        version_text("[warn] something tor said first\nTor version 0.4.9.18.\n"),
        Some("0.4.9.18"),
        "a warning before the version line"
    );
    assert_eq!(version_text("Tor version 0.4.9.18\n"), None, "no full stop");
    assert_eq!(version_text("tor version 0.4.9.18.\n"), None);
    assert_eq!(version_text(""), None);
}

#[test]
fn the_module_line_is_exact() {
    assert!(has_pow_module(
        "relay: yes\ndirauth: yes\ndircache: yes\npow: yes\n"
    ));
    assert!(!has_pow_module(
        "relay: yes\ndirauth: yes\ndircache: yes\npow: no\n"
    ));
    assert!(!has_pow_module("relay: yes\n"));
    assert!(!has_pow_module("pow: yes please\n"));
    assert!(!has_pow_module(" pow: yes\n"));
}

#[cfg(unix)]
#[test]
fn a_component_owned_by_another_account_or_writable_by_others_is_refused() {
    let path = Path::new("/usr/local/bin/tor");
    assert_eq!(judge(path, 0, 0o100_755, 0), Ok(()));
    assert_eq!(judge(path, 0, 0o040_755, 0), Ok(()));
    assert_eq!(
        judge(path, 1001, 0o100_755, 0),
        Err(TorBinaryError::NotSystemOwned {
            path: path.to_path_buf(),
            owner: 1001,
        })
    );
    for mode in [0o100_775, 0o100_757, 0o040_777, 0o041_777, 0o100_765] {
        assert_eq!(
            judge(path, 0, mode, 0),
            Err(TorBinaryError::WritableByOthers(path.to_path_buf())),
            "{mode:o}"
        );
    }
}

#[cfg(unix)]
mod on_disk {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// The account running the test, which owns what the test writes.
    fn me(dir: &Path) -> u32 {
        std::fs::metadata(dir).expect("the test directory").uid()
    }

    /// A stand-in tor: a shell script answering `--version` and
    /// `--list-modules` as `body` says.
    fn stand_in(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("tor");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write the stand-in");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("make it executable");
        std::fs::canonicalize(path).expect("canonical")
    }

    /// The answers a packaged tor gives, at `version`, with `pow`.
    fn tor_answering(dir: &Path, version: &str, pow: &str) -> PathBuf {
        stand_in(
            dir,
            &format!(
                "case \"$1\" in\n\
                 --version) echo 'Tor version {version}.'; echo 'Tor is running on FreeBSD.' ;;\n\
                 --list-modules) printf 'relay: yes\\ndirauth: yes\\ndircache: yes\\npow: {pow}\\n' ;;\n\
                 *) exit 1 ;;\n\
                 esac"
            ),
        )
    }

    const BOUND: Duration = Duration::from_secs(5);

    /// The root is root's and no one else's. On a root that keeps no access
    /// lists (UFS without ACLs, as the FreeBSD CI image is) that is the mode
    /// alone, never an error.
    #[test]
    fn the_root_directory_is_the_systems() {
        assert_eq!(owned_by(Path::new("/"), SYSTEM_OWNER), Ok(()));
    }

    #[test]
    fn a_writable_directory_above_the_file_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let open = dir.path().join("open");
        std::fs::create_dir(&open).expect("mkdir");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let tor = tor_answering(&open, "0.4.9.18", "yes");
        let owner = me(dir.path());
        // The file itself is the test's and not writable by others; the
        // directory holding it is, and the walk stops there.
        assert_eq!(
            owned_by(&tor, owner),
            Err(TorBinaryError::WritableByOthers(
                std::fs::canonicalize(&open).expect("canonical")
            ))
        );
    }

    /// Let the account `nobody` write `path` through an NFSv4 access-list
    /// entry (ZFS, as FreeBSD installs it), and check that the mode does not
    /// show it, so only the access list can refuse it.
    #[cfg(target_os = "freebsd")]
    fn grant_nobody_write(path: &Path) {
        let mut cmd = std::process::Command::new("setfacl");
        cmd.args(["-m", "user:nobody:write_data::allow"]).arg(path);
        // This test binary also launches tor: the child starts under the
        // spawn lock with standard input, output and error only, as `ask` does.
        shekyl_spawn::inherit::stdio_only(&mut cmd);
        let granted = shekyl_spawn::spawn_lock::status(&mut cmd).expect("run setfacl");
        assert!(
            granted.success(),
            "setfacl on {}: {granted}; the scratch directory must be on a file system that keeps access lists (ZFS, or UFS with ACLs)",
            path.display()
        );
        let mode = std::fs::metadata(path).expect("stat").mode();
        assert_eq!(
            mode & 0o022,
            0,
            "{}: the entry is in the mode {mode:o}",
            path.display()
        );
    }

    /// The mode is not the whole of who may write: an access-list entry
    /// letting another account write the tor, or add a file to a directory
    /// above it, is refused, and the refusal names that component (Rick,
    /// 2026-12-25). Red edit: drop the access-list read from `owned_by`,
    /// and the walk passes both.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn a_component_with_an_extra_write_entry_is_refused_and_named() {
        let base = tempfile::tempdir().expect("tempdir");
        let owner = me(base.path());

        // On the tor itself.
        let file_case = base.path().join("file");
        std::fs::create_dir(&file_case).expect("mkdir");
        let tor = tor_answering(&file_case, "0.4.9.18", "yes");
        grant_nobody_write(&tor);
        assert_eq!(
            owned_by(&tor, owner),
            Err(TorBinaryError::ExtendedAccessList(tor.clone()))
        );

        // On a directory above it: the tor is clean, the directory holding
        // it lets `nobody` add a file.
        let dir_case = base.path().join("dir");
        std::fs::create_dir(&dir_case).expect("mkdir");
        std::fs::set_permissions(&dir_case, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let tor = tor_answering(&dir_case, "0.4.9.18", "yes");
        // On a directory, `write_data` is the right to add a file to it.
        grant_nobody_write(&dir_case);
        assert_eq!(
            owned_by(&tor, owner),
            Err(TorBinaryError::ExtendedAccessList(
                std::fs::canonicalize(&dir_case).expect("canonical")
            ))
        );
    }

    #[test]
    fn a_file_the_system_does_not_own_is_refused_before_it_is_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A stand-in that would leave a mark if it were run.
        let mark = dir.path().join("ran");
        let tor = stand_in(dir.path(), &format!("touch '{}'", mark.display()));
        let owner = me(dir.path());
        if owner == SYSTEM_OWNER {
            // Run as root, the file is the system's; the temporary
            // directory above it is what refuses it.
            assert!(matches!(
                verify(&tor, &system()),
                Err(TorBinaryError::WritableByOthers(_) | TorBinaryError::NotSystemOwned { .. })
            ));
        } else {
            assert_eq!(
                verify(&tor, &system()),
                Err(TorBinaryError::NotSystemOwned { path: tor, owner })
            );
        }
        assert!(!mark.exists(), "the check ran a file it had refused");
    }

    #[test]
    fn a_tor_at_or_above_the_floor_with_proof_of_work_is_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        for version in [
            "0.4.9.2-alpha",
            "0.4.9.13",
            "0.4.9.18 (git-1a2b3c4d5e6f7a8b)",
        ] {
            let tor = tor_answering(dir.path(), version, "yes");
            let verified = identify(tor.clone(), &system(), BOUND).expect(version);
            assert_eq!(verified.as_path(), tor);
            assert_eq!(verified.version(), version);
        }
    }

    #[test]
    fn a_tor_below_the_floor_is_refused_naming_the_upgrade() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tor = tor_answering(dir.path(), "0.4.8.24", "yes");
        let refused = identify(tor.clone(), &system(), BOUND).expect_err("below the floor");
        assert_eq!(
            refused,
            TorBinaryError::BelowFloor {
                path: tor,
                found: TorVersion::parse("0.4.8.24").expect("a version"),
                floor: FLOOR,
                upgrade: "pkg upgrade tor".to_owned(),
            }
        );
        assert!(refused.to_string().contains("`pkg upgrade tor`"));
    }

    #[test]
    fn a_tor_without_proof_of_work_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tor = tor_answering(dir.path(), "0.4.9.18", "no");
        assert_eq!(
            identify(tor.clone(), &system(), BOUND),
            Err(TorBinaryError::NoProofOfWork {
                path: tor,
                upgrade: "pkg upgrade tor".to_owned(),
            })
        );
    }

    #[test]
    fn an_answer_that_is_not_tors_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cases: [(&str, AskFailure); 5] = [
            ("echo 'Tor version 0.4.9.18'", AskFailure::Unreadable),
            ("echo 'Tor version banana.'", AskFailure::Unreadable),
            ("printf '\\377\\376\\n'", AskFailure::Unreadable),
            ("exit 3", AskFailure::Failed),
            ("head -c 5000 /dev/zero | tr '\\0' 'x'", AskFailure::TooLong),
        ];
        for (body, why) in cases {
            let tor = stand_in(dir.path(), body);
            assert_eq!(
                identify(tor.clone(), &system(), BOUND),
                Err(TorBinaryError::VersionUnread { path: tor, why }),
                "{body}"
            );
        }
    }

    #[test]
    fn a_file_that_does_not_exit_is_stopped_at_the_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tor = stand_in(dir.path(), "exec sleep 60");
        let started = Instant::now();
        assert_eq!(
            identify(tor.clone(), &system(), Duration::from_millis(200)),
            Err(TorBinaryError::VersionUnread {
                path: tor,
                why: AskFailure::Unfinished,
            })
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the bound held"
        );
    }

    #[test]
    fn the_asked_tor_sees_none_of_the_parents_environment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tor = stand_in(
            dir.path(),
            "env > \"$(dirname \"$0\")/env\"; echo 'Tor version 0.4.9.18.'",
        );
        // Only `--version`'s answer matters here; the module answer is the
        // same script's, so it names no module, after the environment was read.
        let refused = identify(tor, &system(), BOUND);
        assert!(
            matches!(refused, Err(TorBinaryError::NoProofOfWork { .. })),
            "{refused:?}"
        );
        let seen = std::fs::read_to_string(dir.path().join("env")).expect("the env dump");
        let names: Vec<&str> = seen
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .filter(|name| !["PWD", "SHLVL", "_", "OLDPWD"].contains(name))
            .collect();
        assert_eq!(names, ["OPENSSL_CONF"], "{seen}");
    }
}
