// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The block store against the real file system, with blocks
//! `shekyl-crypto-pq` sealed.

use std::path::Path;

use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use std::sync::OnceLock;

use shekyl_crypto_pq::archival_p::{
    derive_exit_keys, derive_persona_handoff, derive_slot_claim_anchors, InArena,
    PersonaBlockError, PersonaBlockKind, PersonaBodyStoreKey, PersonaCustodyBlock,
    PersonaServingBlock, PersonaWrappingKey,
};
use shekyl_locked_pages::{Need, OnRefusal, Plan, Reservation, Started};
use shekyl_os_account::private_file::CREATING_SUFFIX;
use shekyl_persona_keystore::{BlockStore, Removed, StoreError, StoredBlock};

const NET: Network = Network::Testnet;
const MASTER_SEED: [u8; MASTER_SEED_BYTES] = [0x5a; MASTER_SEED_BYTES];

/// This test process's arena (Rick, 2027-01-02, the persona PR, item 12):
/// the production start, then the arena's, once, run unlocked, with a plan
/// summed from the `Need`s these tests draw. Step 3 folds the two calls.
fn started() -> Started {
    static STARTED: OnceLock<Started> = OnceLock::new();
    *STARTED.get_or_init(|| {
        shekyl_process::start("shekyl-persona-keystore-block-store-tests")
            .expect("the test process hardens");
        let plan = [
            PersonaWrappingKey::NEED,
            PersonaBodyStoreKey::NEED,
            PersonaBodyStoreKey::PLAINTEXT_NEED,
            PersonaCustodyBlock::<InArena>::NEED,
            PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED,
            PersonaServingBlock::<InArena>::NEED,
            PersonaServingBlock::<InArena>::PLAINTEXT_NEED,
        ]
        .iter()
        .fold(Plan::new(), |plan, need| plan.need(need, 16));
        shekyl_locked_pages::start(&plan, OnRefusal::RunUnlocked)
            .expect("a start that may run unlocked is not refused")
    })
}

/// One unit of `need`, in the arena or past it in ordinary memory.
fn reserve(need: &Need) -> Reservation {
    let started = started();
    let unprotected = started
        .unprotected()
        .expect("a start that may run unlocked holds the capability");
    started.arena().reserve_or_unprotected(need, unprotected)
}

fn wrapping_key() -> PersonaWrappingKey {
    PersonaWrappingKey::from_bytes_in(&mut reserve(&PersonaWrappingKey::NEED), &[0x11; 32])
}

fn open_custody(
    bytes: &[u8],
    key: &PersonaWrappingKey,
    p_slot: u32,
) -> Result<PersonaCustodyBlock<InArena>, PersonaBlockError> {
    PersonaCustodyBlock::open(
        bytes,
        key,
        NET,
        p_slot,
        &mut reserve(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED),
        &mut reserve(&PersonaCustodyBlock::<InArena>::NEED),
    )
}

fn open_serving(
    bytes: &[u8],
    key: &PersonaWrappingKey,
    p_slot: u32,
) -> Result<PersonaServingBlock<InArena>, PersonaBlockError> {
    PersonaServingBlock::open(
        bytes,
        key,
        NET,
        p_slot,
        &mut reserve(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED),
        &mut reserve(&PersonaServingBlock::<InArena>::NEED),
    )
}

/// A directory only this account can enter. `tempfile` asks for `0777`
/// and the umask narrows it, so a umask of `002` leaves `0775`: the mode
/// is set here, as the half's install sets its store's.
fn store_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    dir
}

fn sealed_custody(p_slot: u32) -> Vec<u8> {
    let (custody, _) = derive_persona_handoff(
        &MASTER_SEED,
        &derive_exit_keys(&MASTER_SEED, NET, p_slot).expect("exit keys"),
        &derive_slot_claim_anchors(&MASTER_SEED, NET, p_slot),
    )
    .expect("derive");
    PersonaCustodyBlock::from_handoff(
        &custody.to_handoff().expect("handoff"),
        NET,
        p_slot,
        &mut reserve(&PersonaCustodyBlock::<InArena>::NEED),
    )
    .expect("read")
    .seal(
        &wrapping_key(),
        &mut reserve(&PersonaCustodyBlock::<InArena>::PLAINTEXT_NEED),
    )
    .expect("seal")
}

fn sealed_serving(p_slot: u32) -> Vec<u8> {
    let (_, serving) = derive_persona_handoff(
        &MASTER_SEED,
        &derive_exit_keys(&MASTER_SEED, NET, p_slot).expect("exit keys"),
        &derive_slot_claim_anchors(&MASTER_SEED, NET, p_slot),
    )
    .expect("derive");
    PersonaServingBlock::from_handoff(
        &serving.to_handoff(),
        NET,
        p_slot,
        &mut reserve(&PersonaServingBlock::<InArena>::NEED),
    )
    .expect("read")
    .seal(
        &wrapping_key(),
        &mut reserve(&PersonaServingBlock::<InArena>::PLAINTEXT_NEED),
    )
    .expect("seal")
}

#[test]
fn each_kind_is_written_read_and_opened() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    let key = wrapping_key();

    store
        .write(StoredBlock::Custody(3), &sealed_custody(3))
        .expect("write custody");
    store
        .write(StoredBlock::Serving(3), &sealed_serving(3))
        .expect("write serving");
    let body_key = PersonaBodyStoreKey::generate_in(&mut reserve(&PersonaBodyStoreKey::NEED))
        .expect("generate");
    store
        .write(
            StoredBlock::BodyStore,
            &body_key
                .seal(
                    &key,
                    NET,
                    &mut reserve(&PersonaBodyStoreKey::PLAINTEXT_NEED),
                )
                .expect("seal"),
        )
        .expect("write body store");

    let (custody, serving) = derive_persona_handoff(
        &MASTER_SEED,
        &derive_exit_keys(&MASTER_SEED, NET, 3).expect("exit keys"),
        &derive_slot_claim_anchors(&MASTER_SEED, NET, 3),
    )
    .expect("derive");
    let read = store
        .read(StoredBlock::Custody(3))
        .expect("read")
        .expect("stored");
    let opened = open_custody(&read, &key, 3).expect("opens");
    assert_eq!(
        opened.to_handoff().expect("handoff").as_bytes(),
        custody.to_handoff().expect("handoff").as_bytes()
    );
    let read = store
        .read(StoredBlock::Serving(3))
        .expect("read")
        .expect("stored");
    let opened = open_serving(&read, &key, 3).expect("opens");
    assert_eq!(
        opened.to_handoff().as_bytes(),
        serving.to_handoff().as_bytes()
    );
    let read = store
        .read(StoredBlock::BodyStore)
        .expect("read")
        .expect("stored");
    let opened =
        PersonaBodyStoreKey::open(&read, &key, NET, &mut reserve(&PersonaBodyStoreKey::NEED))
            .expect("opens");
    assert_eq!(opened.key_bytes(), body_key.key_bytes());
}

#[test]
fn a_block_not_stored_reads_as_none() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    assert!(store.read(StoredBlock::Custody(1)).expect("read").is_none());
    assert!(store.read(StoredBlock::BodyStore).expect("read").is_none());
}

#[test]
fn a_stored_block_is_never_replaced() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    let first = sealed_custody(4);
    store
        .write(StoredBlock::Custody(4), &first)
        .expect("first write");
    // A second seal of the same block takes a fresh nonce, so its bytes
    // differ from the first's.
    let second = sealed_custody(4);
    assert_ne!(first, second);
    match store.write(StoredBlock::Custody(4), &second) {
        Err(StoreError::Exists { block }) => assert_eq!(block, StoredBlock::Custody(4)),
        other => panic!("expected Exists, got {other:?}"),
    }
    let read = store
        .read(StoredBlock::Custody(4))
        .expect("read")
        .expect("stored");
    assert_eq!(read.as_slice(), first.as_slice());
}

/// A block's slot is its authenticated header's (Rick, 2026-12-26): slot
/// 1's block copied to slot 2's file is refused when opened, naming both.
#[test]
fn a_block_copied_to_another_slot_is_refused_naming_both_slots() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    store
        .write(StoredBlock::Custody(2), &sealed_custody(1))
        .expect("write");

    let read = store
        .read(StoredBlock::Custody(2))
        .expect("read")
        .expect("slot 1's block is found under slot 2's name");
    assert_eq!(
        open_custody(&read, &wrapping_key(), 2).expect_err("refused"),
        PersonaBlockError::Slot {
            expected: 2,
            found: 1
        }
    );
}

/// A file longer than its kind's sealed form is read one byte past it and
/// refused by length when opened; the rest is not read.
#[test]
fn a_file_longer_than_its_kind_is_refused_by_length() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    let mut long = sealed_serving(6);
    long.extend_from_slice(&[0u8; 4096]);
    store.write(StoredBlock::Serving(6), &long).expect("write");

    let read = store
        .read(StoredBlock::Serving(6))
        .expect("read")
        .expect("stored");
    let sealed = PersonaBlockKind::Serving.sealed_bytes();
    assert_eq!(read.len(), sealed + 1);
    assert_eq!(
        open_serving(&read, &wrapping_key(), 6).expect_err("refused"),
        PersonaBlockError::Length {
            expected: sealed,
            got: sealed + 1
        }
    );
}

#[test]
fn a_removed_block_is_gone_and_a_second_removal_finds_nothing() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    store
        .write(StoredBlock::Serving(8), &sealed_serving(8))
        .expect("write");
    assert_eq!(
        store.remove(StoredBlock::Serving(8)).expect("remove"),
        Removed::Removed
    );
    assert!(store.read(StoredBlock::Serving(8)).expect("read").is_none());
    assert_eq!(
        store.remove(StoredBlock::Serving(8)).expect("remove"),
        Removed::Absent
    );
    assert!(only_entries(dir.path()).is_empty());
}

/// A crash between the staged file's link and its unlink leaves the block
/// under two names. The read clears the staged one; a removal takes both.
#[cfg(unix)]
#[test]
fn a_crash_left_staged_name_is_cleared_by_a_read_and_taken_by_a_removal() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    store
        .write(StoredBlock::Custody(5), &sealed_custody(5))
        .expect("write");
    let live = dir.path().join("custody-5");
    let staged = dir.path().join(format!("custody-5{CREATING_SUFFIX}"));

    std::fs::hard_link(&live, &staged).expect("link");
    store
        .read(StoredBlock::Custody(5))
        .expect("read")
        .expect("stored");
    assert_eq!(only_entries(dir.path()), vec!["custody-5".to_owned()]);

    std::fs::hard_link(&live, &staged).expect("link");
    assert_eq!(
        store.remove(StoredBlock::Custody(5)).expect("remove"),
        Removed::Removed
    );
    assert!(only_entries(dir.path()).is_empty());
}

/// A crash before the staged file was put in place leaves only the staged
/// name. The block is not stored, and its persona's end still takes it.
#[test]
fn a_create_cut_short_is_not_stored_and_its_removal_takes_the_staged_name() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    let staged = dir.path().join(format!("serving-9{CREATING_SUFFIX}"));
    std::fs::write(&staged, sealed_serving(9)).expect("staged");

    assert!(store.read(StoredBlock::Serving(9)).expect("read").is_none());
    assert_eq!(
        store.remove(StoredBlock::Serving(9)).expect("remove"),
        Removed::Removed
    );
    assert!(only_entries(dir.path()).is_empty());
}

#[cfg(unix)]
#[test]
fn a_directory_others_can_enter_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = store_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).expect("chmod");
    match BlockStore::open(dir.path()) {
        Err(StoreError::Directory { why, .. }) => assert!(why.contains("0750"), "{why}"),
        other => panic!("expected Directory, got {other:?}"),
    }
}

/// BUILTIN\Users, which a Windows test grants a right on the store.
#[cfg(windows)]
const BUILTIN_USERS: &str = "S-1-5-32-545";

/// The store's directory after BUILTIN\Users is granted `right` on it, and
/// the refusal its open gives.
#[cfg(windows)]
fn refusal_after_granting_users(right: &str) -> String {
    let dir = store_dir();
    BlockStore::open(dir.path()).expect("the account's own directory opens");
    let status = std::process::Command::new("icacls")
        .arg(dir.path())
        .arg("/grant")
        .arg(format!("*{BUILTIN_USERS}:({right})"))
        .status()
        .expect("icacls runs");
    assert!(status.success(), "icacls {status}");
    match BlockStore::open(dir.path()) {
        Err(StoreError::Directory { why, .. }) => why,
        other => panic!("expected Directory, got {other:?}"),
    }
}

/// A directory in which BUILTIN\Users may delete an entry is refused,
/// naming that principal.
#[cfg(windows)]
#[test]
fn a_directory_others_can_remove_entries_of_is_refused() {
    let why = refusal_after_granting_users("DC");
    assert!(
        why.contains(BUILTIN_USERS) && why.contains("remove"),
        "{why}"
    );
}

/// A directory in which BUILTIN\Users may add a file is refused, naming
/// that principal: it could plant a file at the name of a block not yet
/// stored, which could then never be stored.
#[cfg(windows)]
#[test]
fn a_directory_others_can_add_a_file_to_is_refused() {
    let why = refusal_after_granting_users("WD");
    assert!(why.contains(BUILTIN_USERS) && why.contains("add"), "{why}");
}

/// A directory BUILTIN\Users may list is refused, naming that principal:
/// the names say which personas the half holds.
#[cfg(windows)]
#[test]
fn a_directory_others_can_list_is_refused() {
    let why = refusal_after_granting_users("RD");
    assert!(why.contains(BUILTIN_USERS) && why.contains("list"), "{why}");
}

#[test]
fn a_missing_directory_is_refused() {
    let dir = store_dir();
    let missing = dir.path().join("absent");
    assert!(matches!(
        BlockStore::open(&missing),
        Err(StoreError::Directory { .. })
    ));
}

/// A block file another account can read is refused at the read, not
/// repaired.
#[cfg(unix)]
#[test]
fn a_block_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    store
        .write(StoredBlock::Custody(7), &sealed_custody(7))
        .expect("write");
    let live = dir.path().join("custody-7");
    assert_eq!(
        std::fs::metadata(&live).expect("stat").permissions().mode() & 0o777,
        0o600
    );
    std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(matches!(
        store.read(StoredBlock::Custody(7)),
        Err(StoreError::Read {
            block: StoredBlock::Custody(7),
            ..
        })
    ));
}

/// A link at a block's name is refused, not followed.
#[cfg(unix)]
#[test]
fn a_link_at_a_block_name_is_refused() {
    let dir = store_dir();
    let store = BlockStore::open(dir.path()).expect("open");
    let elsewhere = store_dir();
    let target = elsewhere.path().join("block");
    std::fs::write(&target, sealed_custody(2)).expect("target");
    std::os::unix::fs::symlink(&target, dir.path().join("custody-2")).expect("symlink");
    assert!(matches!(
        store.read(StoredBlock::Custody(2)),
        Err(StoreError::Read { .. })
    ));
}

fn only_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf-8")
        })
        .collect();
    names.sort();
    names
}
