// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wrapping-key stores: the install's choice, its record, and each
//! store's fetch, with stand-in programs for `systemd-creds` and
//! `systemctl`. The real programs were measured on systemd 257 with a TPM
//! and on systemd 255 without one (2026-12-28; the PR's test notes).

use std::os::unix::fs::PermissionsExt;

use shekyl_crypto_pq::account::Network;
use shekyl_crypto_pq::archival_p::PersonaBodyStoreKey;

use super::systemd::EncryptFailure;
use super::*;
use crate::BlockStore;

const NET: Network = Network::Testnet;
const UNIT: &str = "shekyl-stakerd.service";

fn unit() -> UnitName {
    UnitName::new(UNIT).expect("a unit name")
}

/// This test's own account: what a new directory is made with, so the
/// install's `chown` is to an owner this account may name.
fn me() -> HalfAccount {
    use std::os::unix::fs::MetadataExt;
    let made = tempfile::tempdir().expect("a temporary directory");
    let meta = std::fs::metadata(made.path()).expect("metadata");
    HalfAccount {
        uid: meta.uid(),
        gid: meta.gid(),
    }
}

/// A keystore directory only this account can enter.
fn store_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    dir
}

/// A stand-in program at `dir/name` running `body` under `/bin/sh`. Each
/// call appends its arguments, and `env` when this test's `HOME` reached
/// it, to `dir/<name>.log`. `HOME` is the witness because the test has it
/// and no shell sets it for itself (dash sets a default `PATH` when there
/// is none). The environment is cleared, so every program the stand-in
/// runs is named by its path.
///
/// This process never opens the program for writing. The script is written
/// under a name nothing runs and copied to the program's name by `/bin/cp`,
/// which has exited before anything runs it. Tests run on parallel threads,
/// and a fork on one inherits every descriptor open on the others until it
/// execs: a program open for writing in it cannot be run ("Text file busy").
fn stand_in(dir: &Path, name: &str, body: &str) -> PathBuf {
    assert!(
        std::env::var_os("HOME").is_some(),
        "the stand-in's environment witness needs this test to have HOME"
    );
    let path = dir.join(name);
    let log = dir.join(format!("{name}.log"));
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{log}'\n[ -z \"$HOME\" ] || echo env >> '{log}'\n{body}\n",
        log = log.display()
    );
    let source = dir.join(format!("{name}.script"));
    std::fs::write(&source, script).expect("write the stand-in's script");
    let copied = std::process::Command::new("/bin/cp")
        .arg(&source)
        .arg(&path)
        .status()
        .expect("run /bin/cp");
    assert!(copied.success(), "copy the stand-in into place");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// What the stand-in at `dir/name` was called with, one line a call.
fn calls(dir: &Path, name: &str) -> Vec<String> {
    std::fs::read_to_string(dir.join(format!("{name}.log")))
        .map(|log| log.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// A `systemd-creds` that "encrypts" by copying its input to the output
/// file, and "decrypts" by printing the file when the name is the one
/// encrypted with, as the real one checks.
const CREDS: &str = r#"case "$1" in
 encrypt) /bin/cat ;;
 --user) [ "$2" = decrypt ] || exit 8
   [ "$3" = "--name=wrapping-key" ] || { echo "Name in credential doesn't match expectations." >&2; exit 1; }
   /bin/cat ;;
 has-tpm2) echo yes ;;
 *) exit 9 ;;
esac"#;

/// The stand-ins, with systemd's marker absent (the tests that read the
/// host make it) and the unit's credential directory under `programs`.
fn tools(programs: &Path, creds_body: &str) -> Tools {
    Tools {
        systemd_creds: stand_in(programs, "systemd-creds", creds_body),
        systemctl: stand_in(programs, "systemctl", "exit 9"),
        credentials_root: programs.join("run-credentials"),
        booted: programs.join("run-systemd-system"),
        unit_credentials: programs.join("credstore.encrypted"),
    }
}

fn opened(dir: &tempfile::TempDir) -> BlockStore {
    BlockStore::open(dir.path()).expect("open")
}

fn fetched(dir: &tempfile::TempDir, tools: &Tools) -> Fetched {
    opened(dir).wrapping_key_with(tools, &mut reserve(&PersonaWrappingKey::NEED))
}

fn reserve(need: &shekyl_locked_pages::Need) -> shekyl_locked_pages::Reservation {
    crate::test_arena::reserve(need)
}

/// The install, its key drawn from the test arena.
fn install_t(
    dir: &Path,
    account: HalfAccount,
    store: &WrappingStore,
    tools: &Tools,
) -> Result<(), InstallError> {
    install_with(
        dir,
        account,
        store,
        tools,
        &mut reserve(&PersonaWrappingKey::NEED),
    )
}

fn key(fetched: Fetched) -> PersonaWrappingKey {
    match fetched {
        Fetched::Key(key) => key,
        other => panic!("expected the key, got {other:?}"),
    }
}

/// Two keys are the same key when each opens what the other sealed.
fn same_key(a: &PersonaWrappingKey, b: &PersonaWrappingKey) -> bool {
    let body =
        PersonaBodyStoreKey::generate_in(&mut reserve(&PersonaBodyStoreKey::NEED)).expect("random");
    let sealed = body
        .seal(a, NET, &mut reserve(&PersonaBodyStoreKey::PLAINTEXT_NEED))
        .expect("seal");
    PersonaBodyStoreKey::open(&sealed, b, NET, &mut reserve(&PersonaBodyStoreKey::NEED)).is_ok()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// The install chooses by systemd's version alone: 256 and later scope a
/// credential to the account, 251 to 255 load it into the unit, and below
/// 251, or with no systemd, a key file: 250 has no `has-tpm2`. The TPM chooses the binding, never
/// the store. Red edit: take 255 for the account credential.
#[test]
fn the_store_follows_systemds_version() {
    let cases = [
        (None, false, WrappingStore::KeyFile),
        (Some(249), true, WrappingStore::KeyFile),
        (Some(250), true, WrappingStore::KeyFile),
        (
            Some(251),
            false,
            WrappingStore::UnitCredential {
                unit: unit(),
                binding: CredentialBinding::HostKey,
            },
        ),
        (
            Some(255),
            true,
            WrappingStore::UnitCredential {
                unit: unit(),
                binding: CredentialBinding::TpmAndHostKey,
            },
        ),
        (
            Some(256),
            false,
            WrappingStore::AccountCredential {
                binding: CredentialBinding::HostKey,
            },
        ),
        (
            Some(257),
            true,
            WrappingStore::AccountCredential {
                binding: CredentialBinding::TpmAndHostKey,
            },
        ),
    ];
    for (systemd, tpm, want) in cases {
        assert_eq!(
            WrappingStore::choose(systemd, tpm, unit()),
            want,
            "{systemd:?} {tpm}"
        );
    }
}

/// What the status read names for each store (STS-Q7 point 1).
#[test]
fn the_status_read_names_the_binding_in_effect() {
    let shown = |store: WrappingStore| store.binding_shown();
    assert_eq!(
        shown(WrappingStore::AccountCredential {
            binding: CredentialBinding::TpmAndHostKey
        }),
        "a credential bound to the TPM and the host key"
    );
    assert_eq!(
        shown(WrappingStore::UnitCredential {
            unit: unit(),
            binding: CredentialBinding::HostKey
        }),
        "a credential bound to the host key"
    );
    assert_eq!(shown(WrappingStore::KeyFile), "a key file");
}

/// Every store reads back from its record as it was written.
#[test]
fn each_record_reads_back_as_written() {
    for store in [
        WrappingStore::AccountCredential {
            binding: CredentialBinding::TpmAndHostKey,
        },
        WrappingStore::AccountCredential {
            binding: CredentialBinding::HostKey,
        },
        WrappingStore::UnitCredential {
            unit: unit(),
            binding: CredentialBinding::TpmAndHostKey,
        },
        WrappingStore::UnitCredential {
            unit: unit(),
            binding: CredentialBinding::HostKey,
        },
        WrappingStore::KeyFile,
    ] {
        let text = store.record();
        assert!(text.len() < RECORD_LIMIT);
        assert_eq!(
            WrappingStore::from_record(&text).expect("reads back"),
            store
        );
    }
}

/// A record is refused by what is wrong in it, and nothing in it is read as
/// a default (rule 44). Red edit: read an unknown binding as the host key.
#[test]
fn a_record_is_refused_by_what_is_wrong() {
    let header = RECORD_HEADER;
    let refused = |text: &str| WrappingStore::from_record(text).expect_err(text);
    assert!(matches!(
        refused(&format!("{header}\nstore key-file")),
        RecordError::Malformed(_)
    ));
    assert!(matches!(
        refused("shekyl-wrapping-store 2\nstore key-file\n"),
        RecordError::Malformed(_)
    ));
    assert!(matches!(
        refused(&format!("{header}\nstore floppy\n")),
        RecordError::Store(word) if word == "floppy"
    ));
    assert!(matches!(
        refused(&format!("{header}\nstore account-credential\nbinding none\n")),
        RecordError::Binding(word) if word == "none"
    ));
    assert!(matches!(
        refused(&format!("{header}\nstore account-credential\n")),
        RecordError::Missing("binding")
    ));
    assert!(matches!(
        refused(&format!(
            "{header}\nstore unit-credential\nbinding host-key\nunit {UNIT}\n"
        )),
        RecordError::Missing("unit")
    ));
    assert!(matches!(
        refused(&format!("{header}\nstore key-file\nbinding host-key\n")),
        RecordError::Malformed(_)
    ));
    for unit in [
        "../root.service",
        "x",
        ".service",
        "-x.service",
        "a/b.service",
    ] {
        assert!(matches!(
            refused(&format!(
                "{header}\nstore unit-credential\nunit {unit}\nbinding host-key\n"
            )),
            RecordError::Unit(_)
        ));
    }
}

/// A unit name is taken only when its unit credential's file can be
/// named: the longest one taken, with `.wrapping-key` and the staged
/// `.creating`, fits a file name's 255 bytes, and one byte more is
/// refused. Red edit: take systemd's 255 bytes as `UNIT_NAME_LIMIT`.
#[test]
fn a_unit_name_is_taken_only_when_its_credential_can_be_named() {
    let stem = |len: usize| "a".repeat(len - ".service".len());
    let longest = format!("{}.service", stem(UNIT_NAME_LIMIT));
    let unit = UnitName::new(&longest).expect("the longest name taken");
    let staged =
        unit_credential_name(&unit).len() + shekyl_os_account::private_file::CREATING_SUFFIX.len();
    assert!(staged <= FILE_NAME_LIMIT, "{staged} bytes");
    assert!(matches!(
        UnitName::new(&format!("{}.service", stem(UNIT_NAME_LIMIT + 1))),
        Err(RecordError::Unit(_))
    ));
}

/// A record longer than any written is refused, unread past its limit.
#[test]
fn a_record_longer_than_any_written_is_refused() {
    let dir = store_dir();
    let record = dir.path().join(RECORD_FILE);
    std::fs::write(&record, vec![b'a'; RECORD_LIMIT + 100]).expect("write");
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(matches!(
        opened(&dir).wrapping_store(),
        Err(RecordError::TooLong)
    ));
}

/// A half never installed has no record: its key is absent, and no
/// program runs.
#[test]
fn with_no_record_the_key_is_absent_and_nothing_runs() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), "exit 0");
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Absent(Absent::Record)
    ));
    assert!(calls(programs.path(), "systemd-creds").is_empty());
}

/// The key-file store: the install writes the key and the record, each the
/// half's account's own and reachable by it alone, and the half reads the
/// same key back each time. Neither the install nor the fetch runs a
/// program: the half never works the store out again (ruled 2026-12-27).
/// Red edit: have the fetch ask `systemctl --version` and choose again.
#[test]
fn the_key_file_store_gives_back_the_installed_key_and_runs_nothing() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools).expect("install");
    assert_eq!(mode(&dir.path().join(KEY_FILE)), 0o600);
    assert_eq!(mode(&dir.path().join(RECORD_FILE)), 0o600);
    assert_eq!(
        opened(&dir).wrapping_store().expect("read"),
        Some(WrappingStore::KeyFile)
    );

    let first = key(fetched(&dir, &tools));
    let second = key(fetched(&dir, &tools));
    assert!(same_key(&first, &second));
    assert!(calls(programs.path(), "systemd-creds").is_empty());
    assert!(calls(programs.path(), "systemctl").is_empty());

    std::fs::remove_file(dir.path().join(KEY_FILE)).expect("remove");
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Absent(Absent::Key)
    ));
}

/// A key file of any other length is refused by its length.
#[test]
fn a_key_file_of_another_length_is_refused() {
    for found in [31, 33] {
        let dir = store_dir();
        let programs = store_dir();
        let tools = tools(programs.path(), CREDS);
        install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools).expect("install");
        let path = dir.path().join(KEY_FILE);
        std::fs::write(&path, vec![7u8; found]).expect("write");
        assert!(
            matches!(
                fetched(&dir, &tools),
                Fetched::Refused(Refusal::Length { found: got }) if got == found
            ),
            "{found}"
        );
    }
}

/// A key file another account can read is refused, not repaired.
#[test]
fn a_key_file_others_can_read_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools).expect("install");
    let path = dir.path().join(KEY_FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Refused(Refusal::File(KeyFileError::Exposed(..)))
    ));
    assert_eq!(mode(&path), 0o644, "refused, not repaired");
}

/// The account credential (systemd 256 and later). The install encrypts
/// with the key on standard input, scoped to the account, bound with no PCR
/// policy, under the credential's name; the half decrypts it as itself with
/// the same name and a cleared environment, and gets the installed key back.
/// The key is in no argument. Red edits: drop `--tpm2-pcrs=`; decrypt
/// without `--name`.
#[test]
fn the_account_credential_is_encrypted_and_decrypted_as_measured() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::TpmAndHostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let credential = dir.path().join(ACCOUNT_CREDENTIAL_FILE);
    assert_eq!(mode(&credential), 0o600);

    let first = key(fetched(&dir, &tools));
    let second = key(fetched(&dir, &tools));
    assert!(same_key(&first, &second));

    let calls = calls(programs.path(), "systemd-creds");
    let uid = me().uid;
    assert_eq!(
        calls,
        [
            format!(
                "encrypt --with-key=host+tpm2 --name=wrapping-key --tpm2-pcrs= --uid={uid} - -"
            ),
            "--user decrypt --name=wrapping-key - -".to_owned(),
            "--user decrypt --name=wrapping-key - -".to_owned(),
        ],
        "no call carries the key or an environment"
    );
}

/// A credential bound to the host key alone carries no PCR option.
#[test]
fn a_host_key_credential_takes_no_pcr_option() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let calls = calls(programs.path(), "systemd-creds");
    assert!(calls[0].starts_with("encrypt --with-key=host --name=wrapping-key --uid="));
}

/// A credential `systemd-creds` will not decrypt is refused, with what it
/// said for the alarm; the half is not stopped by it.
#[test]
fn a_refused_decrypt_keeps_what_systemd_creds_said() {
    let dir = store_dir();
    let programs = store_dir();
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools(programs.path(), CREDS)).expect("install");
    let refusing = tools(
        programs.path(),
        "echo 'Encrypted file is scoped to a user, but no user selected.' >&2; exit 1",
    );
    match fetched(&dir, &refusing) {
        Fetched::Refused(Refusal::Decrypt { status, said }) => {
            assert_eq!(status.code(), Some(1));
            assert_eq!(
                said,
                "Encrypted file is scoped to a user, but no user selected."
            );
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
}

/// A decrypt that prints anything but 32 bytes is refused by its length,
/// and nothing past 33 bytes is read. Red edit: accept the first 32 bytes
/// of a longer output. The stand-in reads its input before it prints, as
/// `systemd-creds decrypt` does: one that exits successfully without
/// reading can break the pipe first, and that is refused as the write's
/// failure, not by the length.
#[test]
fn a_decrypt_of_another_length_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools(programs.path(), CREDS)).expect("install");
    for (printed, found) in [(31, 31), (40, 33), (1_000_000, 33)] {
        let printing = tools(
            programs.path(),
            &format!("/bin/cat > /dev/null; /usr/bin/head -c {printed} /dev/zero"),
        );
        assert!(
            matches!(
                fetched(&dir, &printing),
                Fetched::Refused(Refusal::Length { found: got }) if got == found
            ),
            "{printed}"
        );
    }
}

/// With its credential gone, the account credential's key is absent and
/// `systemd-creds` is not run.
#[test]
fn an_absent_account_credential_is_absent_and_nothing_runs() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    std::fs::remove_file(dir.path().join(ACCOUNT_CREDENTIAL_FILE)).expect("remove");
    let before = calls(programs.path(), "systemd-creds").len();
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Absent(Absent::Key)
    ));
    assert_eq!(calls(programs.path(), "systemd-creds").len(), before);
}

/// The unit credential (systemd 251 to 255). The install encrypts a
/// credential the unit loads, scoped to no account, into systemd's
/// encrypted credential directory under the unit's name, making that
/// directory this account's alone when it is absent; nothing of it is in
/// the keystore's directory. The half reads the decrypted copy at
/// `/run/credentials/<unit>/wrapping-key`, the path built from the record
/// and not from the service manager's environment (rule 83). A unit
/// started with no credential, as its fallback is, finds none. Red edits:
/// read `$CREDENTIALS_DIRECTORY`; write the credential in the keystore's
/// directory.
#[test]
fn the_unit_credential_is_read_at_its_fixed_path() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::UnitCredential {
        unit: unit(),
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let made = tools
        .unit_credentials
        .join(format!("{UNIT}.{CREDENTIAL_NAME}"));
    assert_eq!(mode(&tools.unit_credentials), 0o700);
    assert_eq!(mode(&made), 0o600);
    assert_eq!(
        unit_credential_file(&unit()),
        Path::new(UNIT_CREDENTIAL_DIRECTORY).join(format!("{UNIT}.{CREDENTIAL_NAME}"))
    );
    let mut in_keystore: Vec<_> = std::fs::read_dir(dir.path())
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    in_keystore.sort();
    assert_eq!(
        in_keystore,
        [RECORD_FILE],
        "only the record is the keystore's"
    );
    assert_eq!(
        calls(programs.path(), "systemd-creds"),
        ["encrypt --with-key=host --name=wrapping-key - -".to_owned()]
    );
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Absent(Absent::Key)
    ));

    // What systemd hands the unit: the decrypted key at the fixed path.
    let handed = tools.credentials_root.join(UNIT);
    std::fs::create_dir_all(&handed).expect("mkdir");
    let copy = handed.join(CREDENTIAL_NAME);
    std::fs::copy(&made, &copy).expect("copy");
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    let first = key(fetched(&dir, &tools));
    let second = key(fetched(&dir, &tools));
    assert!(same_key(&first, &second));
    assert_eq!(
        calls(programs.path(), "systemd-creds").len(),
        1,
        "the fetch runs nothing"
    );
}

/// A store already recorded is not replaced: a second install is refused
/// and the first key still opens what it sealed. Red edit: drop the
/// record check.
#[test]
fn an_install_over_a_record_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools).expect("install");
    let before = key(fetched(&dir, &tools));
    assert!(matches!(
        install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools),
        Err(InstallError::Recorded(_))
    ));
    let after = key(fetched(&dir, &tools));
    assert!(same_key(&before, &after));
}

/// A failed encrypt leaves no record, so nothing reads a store that was
/// not made, and keeps what `systemd-creds` said.
#[test]
fn a_failed_encrypt_records_nothing() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), "echo 'TPM2 not supported' >&2; exit 1");
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::TpmAndHostKey,
    };
    match install_t(dir.path(), me(), &store, &tools) {
        Err(InstallError::Encrypt { said, .. }) => assert_eq!(said, "TPM2 not supported"),
        other => panic!("expected the refusal, got {other:?}"),
    }
    assert!(matches!(opened(&dir).wrapping_store(), Ok(None)));
}

/// A `systemd-creds` that refuses before reading its input breaks the
/// key's pipe, or not, as the two processes happen to run (the build VM saw
/// the broken pipe in 5 of 30 runs). Its refusal is the answer either way,
/// and a failed write is reported only when the program succeeded. Red
/// edit: judge the write first.
#[test]
fn a_refused_encrypt_is_the_answer_over_a_broken_pipe() {
    use std::os::unix::process::ExitStatusExt;
    let failed = ExitStatus::from_raw(1 << 8);
    let succeeded = ExitStatus::from_raw(0);
    let broken = || Err(io::Error::from(io::ErrorKind::BrokenPipe));
    for written in [broken(), Ok(())] {
        match systemd::encrypt_verdict(failed, "TPM2 not supported".to_owned(), written) {
            Err(EncryptFailure::Refused { status, said }) => {
                assert_eq!(status.code(), Some(1));
                assert_eq!(said, "TPM2 not supported");
            }
            other => panic!("expected the refusal, got {other:?}"),
        }
    }
    assert!(matches!(
        systemd::encrypt_verdict(succeeded, String::new(), broken()),
        Err(EncryptFailure::Write(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
    assert!(systemd::encrypt_verdict(succeeded, String::new(), Ok(())).is_ok());
}

/// systemd's version is the first line's second word.
#[test]
fn systemds_version_is_read_from_its_first_line() {
    assert_eq!(
        systemd::systemd_version("systemd 257 (257.13-1~deb13u1)\n+PAM +AUDIT\n"),
        Some(257)
    );
    assert_eq!(
        systemd::systemd_version("systemd 255 (255.4-1ubuntu8.19)"),
        Some(255)
    );
    assert_eq!(systemd::systemd_version(""), None);
    assert_eq!(systemd::systemd_version("launchd 1"), None);
    assert_eq!(systemd::systemd_version("systemd two"), None);
}

/// The install's host reading. No systemd is its marker directory absent,
/// and then nothing is run. Where it is present, the version is `systemctl
/// --version`'s, and from 251 on the TPM is `has-tpm2`'s first word, whose
/// exit status is the set of what is missing (systemd's source, 251 to
/// 255), so a failure and "no" can share it: `yes` is a TPM, `no` and
/// `partial` none. Red edit: read the TPM from the exit status.
#[test]
fn the_install_reads_the_host() {
    let programs = store_dir();
    let mut tools = tools(programs.path(), CREDS);
    let host = |systemd, tpm| Host { systemd, tpm };
    assert_eq!(systemd::detect(&tools).expect("read"), host(None, false));
    assert!(calls(programs.path(), "systemctl").is_empty());
    assert!(calls(programs.path(), "systemd-creds").is_empty());

    std::fs::create_dir(&tools.booted).expect("systemd's marker");
    tools.systemctl = stand_in(
        programs.path(),
        "systemctl",
        "echo 'systemd 255 (255.4-1ubuntu8.19)'",
    );
    assert_eq!(
        systemd::detect(&tools).expect("read"),
        host(Some(255), true)
    );
    for (said, exit) in [("no", 31), ("partial", 3)] {
        tools.systemd_creds = stand_in(
            programs.path(),
            "systemd-creds",
            &format!("echo {said}; echo -firmware; exit {exit}"),
        );
        assert_eq!(
            systemd::detect(&tools).expect("read"),
            host(Some(255), false),
            "{said}"
        );
    }

    // From systemd 258 on, `systemd-creds has-tpm2` first logs that it now
    // redirects to `systemd-analyze` (`creds.c`, `log_notice`): on standard
    // error, which the probe does not read.
    tools.systemctl = stand_in(programs.path(), "systemctl", "echo 'systemd 259 (259.1)'");
    tools.systemd_creds = stand_in(
        programs.path(),
        "systemd-creds",
        "echo \"The 'systemd-creds has-tpm2' command has been replaced by \
         'systemd-analyze has-tpm2'. Redirecting invocation.\" >&2; echo yes",
    );
    assert_eq!(
        systemd::detect(&tools).expect("read"),
        host(Some(259), true)
    );

    tools.systemctl = stand_in(programs.path(), "systemctl", "echo 'systemd 250 (250.3)'");
    let before = calls(programs.path(), "systemd-creds").len();
    assert_eq!(
        systemd::detect(&tools).expect("read"),
        host(Some(250), false)
    );
    assert_eq!(
        calls(programs.path(), "systemd-creds").len(),
        before,
        "below 251 there is no credential to bind, so no TPM is asked for"
    );
}

/// A probe that fails is a refusal naming it, never "no systemd" or "no
/// TPM": systemd's marker present and `systemctl` absent, failing, or
/// naming no version; `has-tpm2` refused as an unknown command, killed,
/// silent, or writing past its limit. Red edits:
/// take a failed `systemctl` for no systemd; take a failed `has-tpm2` for
/// no TPM.
#[test]
fn a_probe_that_fails_refuses_the_install() {
    let programs = store_dir();
    let mut tools = tools(programs.path(), CREDS);
    std::fs::create_dir(&tools.booted).expect("systemd's marker");

    tools.systemctl = programs.path().join("absent");
    for body in [
        "",
        "exit 1",
        "echo 'launchd 1'",
        "/usr/bin/head -c 5000 /dev/zero",
    ] {
        if !body.is_empty() {
            tools.systemctl = stand_in(programs.path(), "systemctl", body);
        }
        assert!(
            matches!(systemd::detect(&tools), Err(DetectError::Version { .. })),
            "{body:?}"
        );
    }

    tools.systemctl = stand_in(programs.path(), "systemctl", "echo 'systemd 251 (251.4)'");
    for body in [
        "echo 'Unknown command verb has-tpm2.' >&2; exit 1",
        "kill -9 $$",
        "exit 0",
        "/usr/bin/head -c 5000 /dev/zero",
    ] {
        tools.systemd_creds = stand_in(programs.path(), "systemd-creds", body);
        match systemd::detect(&tools) {
            Err(DetectError::Tpm { version: 251, .. }) => {}
            other => panic!("{body:?}: expected the TPM probe's refusal, got {other:?}"),
        }
    }
}

/// A decrypt that fails and also writes past a key is the refusal, with
/// what `systemd-creds` said. The length is the answer only when the
/// program succeeded. Red edit: judge the length first.
#[test]
fn a_refused_decrypt_that_also_writes_is_the_refusal() {
    let dir = store_dir();
    let programs = store_dir();
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools(programs.path(), CREDS)).expect("install");
    let refusing = tools(
        programs.path(),
        "/usr/bin/head -c 40 /dev/zero; echo 'no' >&2; exit 1",
    );
    match fetched(&dir, &refusing) {
        Fetched::Refused(Refusal::Decrypt { status, said }) => {
            assert_eq!(status.code(), Some(1));
            assert_eq!(said, "no");
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
}

/// A credential another account can read is refused, and `systemd-creds`
/// is not run. Red edit: decrypt it anyway.
#[test]
fn an_account_credential_others_can_read_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let path = dir.path().join(ACCOUNT_CREDENTIAL_FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let before = calls(programs.path(), "systemd-creds").len();
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Refused(Refusal::File(KeyFileError::Exposed(..)))
    ));
    assert_eq!(calls(programs.path(), "systemd-creds").len(), before);
    assert_eq!(mode(&path), 0o644, "refused, not repaired");
}

/// A link at the credential's name is refused, not followed, and
/// `systemd-creds` is not run.
#[test]
fn an_account_credential_that_is_a_link_is_not_followed() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let credential = dir.path().join(ACCOUNT_CREDENTIAL_FILE);
    let elsewhere = store_dir();
    let target = elsewhere.path().join("credential");
    std::fs::copy(&credential, &target).expect("copy");
    std::fs::remove_file(&credential).expect("remove");
    std::os::unix::fs::symlink(&target, &credential).expect("symlink");
    let before = calls(programs.path(), "systemd-creds").len();
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Refused(Refusal::File(KeyFileError::Exposed(..)))
    ));
    assert_eq!(calls(programs.path(), "systemd-creds").len(), before);
}

/// A credential longer than one wrapping key's envelope is refused unread
/// past the limit, and `systemd-creds` is not run.
#[test]
fn an_account_credential_past_its_limit_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    let store = WrappingStore::AccountCredential {
        binding: CredentialBinding::HostKey,
    };
    install_t(dir.path(), me(), &store, &tools).expect("install");
    let path = dir.path().join(ACCOUNT_CREDENTIAL_FILE);
    let found = systemd::CREDENTIAL_CIPHERTEXT_LIMIT + 1;
    std::fs::write(&path, vec![b'a'; found]).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let before = calls(programs.path(), "systemd-creds").len();
    assert!(matches!(
        fetched(&dir, &tools),
        Fetched::Refused(Refusal::Credential { found: got }) if got == found
    ));
    assert_eq!(calls(programs.path(), "systemd-creds").len(), before);
}

/// The install refuses a directory the block store would refuse, and
/// writes nothing.
#[test]
fn an_install_refuses_a_directory_others_can_enter() {
    let dir = store_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).expect("chmod");
    let programs = store_dir();
    let tools = tools(programs.path(), "exit 9");
    match install_t(dir.path(), me(), &WrappingStore::KeyFile, &tools) {
        Err(InstallError::Directory { why, .. }) => assert!(why.contains("0750"), "{why}"),
        other => panic!("expected the directory refusal, got {other:?}"),
    }
    assert!(calls(programs.path(), "systemd-creds").is_empty());
    assert!(dir.path().join(RECORD_FILE).symlink_metadata().is_err());
}

/// The install judges the directory as the half's account, which opens
/// it, and not as the account running the install, the superuser. A
/// directory this account owns is refused for another account. Red edit:
/// judge it as this process's account.
#[test]
fn an_install_judges_the_directory_as_the_halfs() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), "exit 9");
    let half = HalfAccount {
        uid: me().uid.checked_add(1).expect("another uid"),
        gid: me().gid,
    };
    match install_t(dir.path(), half, &WrappingStore::KeyFile, &tools) {
        Err(InstallError::Directory { why, .. }) => {
            assert!(why.contains(&format!("(uid {})", half.uid)), "{why}");
        }
        other => panic!("expected the directory refusal, got {other:?}"),
    }
    assert!(calls(programs.path(), "systemd-creds").is_empty());
    assert!(dir.path().join(RECORD_FILE).symlink_metadata().is_err());
    assert!(dir.path().join(KEY_FILE).symlink_metadata().is_err());
}

/// The staged file is given to the half's account through its creating
/// handle. A link another process puts at the staged name before the
/// commit leaves its target's mode as it was: nothing after the create
/// names the staged file to change it. The superuser's half of this, the
/// owner, is the probe on a real install. Red edit: set the mode by the
/// staged path after `staged` runs.
#[test]
fn a_link_at_the_staged_name_leaves_its_target_alone() {
    let dir = store_dir();
    let elsewhere = store_dir();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, b"not the half's").expect("write");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let record = dir.path().join(RECORD_FILE);
    let planted = std::cell::Cell::new(false);
    publish_staged(&record, b"record", Some(me()), |staged| {
        std::fs::remove_file(staged).expect("remove the staged file");
        std::os::unix::fs::symlink(&target, staged).expect("plant the link");
        planted.set(true);
    })
    .expect("publish");
    assert!(
        planted.get(),
        "the link was planted between create and commit"
    );
    assert_eq!(mode(&target), 0o644, "the target's mode is untouched");
    assert_eq!(std::fs::read(&target).expect("read"), b"not the half's");
}

/// The published file is the half's, mode `0600`. As this account the
/// owner is the one it would have anyway; the change to another account
/// needs the superuser and is shown by the install's probe on a real
/// systemd host (the PR's test notes).
#[test]
fn a_published_file_is_the_halfs_with_its_mode() {
    use std::os::unix::fs::MetadataExt;
    let dir = store_dir();
    let record = dir.path().join(RECORD_FILE);
    publish(&record, b"record", Some(me())).expect("publish");
    let meta = std::fs::symlink_metadata(&record).expect("metadata");
    assert!(meta.file_type().is_file());
    assert_eq!((meta.uid(), meta.gid()), (me().uid, me().gid));
    assert_eq!(meta.mode() & 0o777, 0o600);
}

/// systemd's credential directory that others can enter is refused, and
/// the unit's credential is not written there. Red edit: drop its
/// judgment.
#[test]
fn a_unit_credential_directory_others_can_enter_is_refused() {
    let dir = store_dir();
    let programs = store_dir();
    let tools = tools(programs.path(), CREDS);
    std::fs::create_dir(&tools.unit_credentials).expect("mkdir");
    std::fs::set_permissions(
        &tools.unit_credentials,
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("chmod");
    let store = WrappingStore::UnitCredential {
        unit: unit(),
        binding: CredentialBinding::HostKey,
    };
    match install_t(dir.path(), me(), &store, &tools) {
        Err(InstallError::Directory { dir: refused, .. }) => {
            assert_eq!(refused, tools.unit_credentials);
        }
        other => panic!("expected the directory refusal, got {other:?}"),
    }
    assert!(calls(programs.path(), "systemd-creds").is_empty());
    assert!(std::fs::read_dir(&tools.unit_credentials)
        .expect("list")
        .next()
        .is_none());
    assert!(dir.path().join(RECORD_FILE).symlink_metadata().is_err());
}

/// The install's lock is the directory itself: a second holder blocks,
/// and dropping the first releases it. The install holds that lock from
/// its look at the record until the record is written.
///
/// A lock belongs to the open file, and a fork on another test's thread
/// holds a copy of every descriptor open here until it execs, which keeps
/// the lock past its drop. So this test runs itself again, alone on one
/// thread in a process of its own, where nothing forks, and checks there.
#[test]
fn the_install_lock_is_the_directory() {
    const ALONE: &str = "SHEKYL_KEYSTORE_LOCK_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let run = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "wrapping::tests::the_install_lock_is_the_directory",
                "--test-threads=1",
            ])
            .env(ALONE, "1")
            .output()
            .expect("run this test alone");
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && said.contains("test result: ok. 1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&run.stderr)
        );
        return;
    }
    let dir = store_dir();
    let held = lock_directory(dir.path()).expect("lock");
    let again = std::fs::File::open(dir.path()).expect("open");
    assert!(matches!(
        again.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(held);
    again.try_lock().expect("the lock released with its holder");
}
