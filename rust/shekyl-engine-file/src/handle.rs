// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `WalletFile`: high-level lifecycle for a Shekyl v1 wallet pair.
//!
//! This module assembles the primitives from [`crate::atomic`],
//! [`crate::lock`], [`crate::payload`], [`crate::paths`], and the
//! envelope layer in [`shekyl_crypto_pq::wallet_envelope`] into a
//! single opinionated API:
//!
//! ```text
//! WalletFile::create(base, password, …, initial_ledger) → Handle
//! WalletFile::open  (base, password)                    → (Handle, OpenOutcome)
//! handle.save_state     (wrap_key_region_2, &ledger)           → ()
//! handle.rotate_password(old, new, new_kdf_opt)               → ()
//! ```
//!
//! The handle owns:
//!
//! - The decrypted [`OpenedKeysFile`] for read-only metadata
//!   (creation_timestamp, restore_height_hint, network, …).
//! - The session-cached HKDF `wrap_key_region_2`, derived once at
//!   open/create so steady-state `save_state` avoids Argon2id (amended
//!   `docs/WALLET_FILE_FORMAT_V1.md` §4.3 / PR 6 F5(b)).
//! - The keys-file *bytes* (for region-2 AAD binding), behind a
//!   [`Mutex`] so trait-shaped `&self` saves and rotation serialize.
//!
//! # Thread safety
//!
//! Saves of `.wallet` may come from any thread, and the newest state wins.
//! Each seal is numbered while the caller still borrows the ledger it
//! reads, one lock is held across each whole replace of the file, and a
//! seal older than the one on disk is not written
//! ([`StateWrite::Superseded`]). So a seal whose write was put off
//! ([`WalletFile::seal_ledger`]) cannot undo a save made since: a send's
//! record, saved before its bytes are broadcast, stays on disk.
//! Concurrent reads of the cached `OpenedKeysFile`
//! metadata are safe (all fields are immutable bytes). Two handles
//! against the same wallet pair cannot coexist in the same process by
//! construction: the keys-file lock will refuse the second `acquire`.
//!
//! # Backup and quiescent copy (G4)
//!
//! Do not copy the wallet directory while the lock on the keys file
//! (`<base>.keys`, where `base` is the `.wallet` path) is held (for example
//! during an open wallet-RPC session). Use `Engine::close` (or process
//! shutdown that runs the close flush) and copy from the filesystem, or
//! [`WalletFile::save_as`] to a quiescent destination path.
//!
//! # This commit's scope
//!
//! Per the plan split ("2h happy-path"): `create`, `save_state`,
//! `rotate_password`, and the **happy path** of `open`. Error-branch
//! opens (lost-`.wallet` rescan recovery, pre-v1 refusal, network
//! mismatch, capability dispatch) live in 2i.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::{Zeroize, Zeroizing};

use shekyl_address::Network;
use shekyl_crypto_pq::wallet_envelope::FILE_KEK_BYTES;
use shekyl_crypto_pq::wallet_envelope::{
    derive_wrap_key_region_2, open_keys_file, open_state_file,
    open_state_file_with_wrap_key_region_2, rewrap_keys_file_password, seal_keys_file,
    seal_state_file, seal_state_file_with_wrap_key_region_2, CapabilityContent, KdfParams,
    OpenedKeysFile, EXPECTED_CLASSICAL_ADDRESS_BYTES,
};
use shekyl_engine_state::{
    BookkeepingBlock, LedgerBlock, StakingBlock, SyncStateBlock, TxMetaBlock, WalletLedger,
};
use shekyl_types::{BlockCount, BlockHeight};

use shekyl_os_account::private_file::sync_dir;

use crate::atomic::{atomic_write_file, atomic_write_file_with, Durability, Unconfirmed};
use crate::capability::Capability;
use crate::error::WalletFileError;
use crate::lock::KeysFileLock;
use crate::overrides::SafetyOverrides;
use crate::paths::{
    keys_path_from, multisig_state_path_from, pending_post_path_from, pscan_state_path_from,
    staking_outcomes_path_from, state_path_from,
};
use crate::payload::{decode_payload, encode_payload, PayloadKind};

/// Outcome of a successful [`WalletFile::open`]. The happy path
/// returns [`Self::StateLoaded`] with the ledger decoded from `.wallet`.
/// The lost-state recovery path ([`Self::StateLost`]) is returned when
/// `.wallet` is missing (`io::ErrorKind::NotFound`) but `.wallet.keys`
/// is intact; the caller receives a fresh empty ledger pre-seeded with
/// the rescan floor from the keys file, and is expected to drive a
/// full-history refresh and then `save_state` the rebuilt ledger.
///
/// # Recovery policy (2i-happy)
///
/// We trigger the rescan path **only** on `NotFound`. Other failure
/// modes (truncation, bad magic, AEAD-auth failure, seed-block
/// mismatch) refuse loudly — they indicate either tampering, a
/// corrupt disk, or a paired-with-wrong-keys scenario, and silently
/// discarding the state would mask the signal. 2i-errors will refine
/// this policy if we decide mid-write-crash truncation should also be
/// recoverable (see spec §4.4).
///
/// # Why not merge into `WalletLedger`?
///
/// We could overload by returning just `WalletLedger` and letting the
/// caller infer "did this come from disk?" from the ledger's contents.
/// We don't, because a freshly-seeded empty ledger and a persisted
/// wallet still at height 0 are value-indistinguishable — no field of
/// `WalletLedger` separates them. The discriminator here is structural
/// (did we load state from disk, or seed it?), not state-derived, so it
/// belongs in the return type, not in a field the caller must interpret.
#[derive(Debug)]
pub enum OpenOutcome {
    /// `.wallet` was present and decoded successfully. The ledger is
    /// the caller's persisted state.
    StateLoaded(WalletLedger),

    /// `.wallet` was missing. A fresh ledger has been constructed with
    /// `sync_state.restore_from_height` set from the keys file's
    /// `restore_height_hint`. The caller should:
    ///
    /// 1. Treat in-memory state as empty (no transfers, no
    ///    bookkeeping).
    /// 2. Start a rescan from `restore_from_height`.
    /// 3. Persist the rebuilt ledger via [`WalletFile::save_state`].
    StateLost {
        ledger: WalletLedger,
        restore_from_height: u64,
    },
}

impl OpenOutcome {
    /// Borrow the ledger regardless of which branch fired. Convenient
    /// for call sites that only want the state and will separately
    /// check [`Self::is_lost`] to decide whether to kick off a rescan.
    pub fn ledger(&self) -> &WalletLedger {
        match self {
            Self::StateLoaded(l) | Self::StateLost { ledger: l, .. } => l,
        }
    }

    /// Consume the outcome and return the ledger, discarding the
    /// recovery-path signal. Use only if you really don't need to
    /// distinguish the two cases.
    pub fn into_ledger(self) -> WalletLedger {
        match self {
            Self::StateLoaded(l) | Self::StateLost { ledger: l, .. } => l,
        }
    }

    /// True when the state file was missing and a rescan is required.
    pub fn is_lost(&self) -> bool {
        matches!(self, Self::StateLost { .. })
    }
}

/// Parameters for creating a fresh wallet. Grouped into a struct so the
/// constructor signature stays readable and so fields can be extended
/// later without cascading changes through call sites.
///
/// Borrows everything it can so no secrets are duplicated on the stack.
pub struct CreateParams<'a> {
    /// Base path. `.keys` is appended for the seed file; the base
    /// itself is used for the state file. See [`crate::paths`].
    pub base_path: &'a Path,
    /// User-supplied password. Stretched to `wrap_key` via Argon2id.
    pub password: &'a [u8],
    /// Network binding for the wallet. Persisted in the envelope's
    /// AAD and cross-checked by [`WalletFile::open`] against the
    /// caller-supplied `expected_network`, so a wallet bound to one
    /// chain can never be silently opened as another.
    pub network: Network,
    /// FULL / VIEW_ONLY / HARDWARE_OFFLOAD. Envelope discriminates
    /// `cap_content` layout from this value.
    pub capability: &'a CapabilityContent<'a>,
    /// Seconds since Unix epoch at wallet creation.
    pub creation_timestamp: u64,
    /// Block height at wallet creation; used as the rescan floor on
    /// the lost-`.wallet` recovery path.
    pub restore_height_hint: u32,
    /// Canonical 65-byte classical address — `version(1) || spend_pk(32)
    /// || view_pk(32)`. The envelope cross-checks this at open time
    /// against the address it would derive from `cap_content` under
    /// the declared network.
    pub expected_classical_address: &'a [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
    /// Argon2id cost parameters. `KdfParams::default()` gives the
    /// V3.0 OWASP-memory-constrained profile.
    pub kdf: KdfParams,
    /// Initial ledger state. A fresh wallet's ledger is usually
    /// [`WalletLedger::empty`], but the API accepts an arbitrary
    /// starting state so tests and restore flows can seed specific
    /// ledger shapes without a subsequent `save_state`.
    pub initial_ledger: &'a WalletLedger,
}

/// A point-in-time copy of an open wallet's sealed `.wallet.keys` bytes,
/// from [`WalletFile::sealed_keys_envelope`]. Ciphertext as it sits on
/// disk — Argon2id-sealed, not a key, but an offline guessing target — that
/// can verify a password without the handle, the file, or any lock. It
/// wipes on drop, like the handle's own copy, and is deliberately not
/// `Clone`: a second copy is a second snapshot, taken when it is needed.
pub struct SealedKeysEnvelope(Zeroizing<Vec<u8>>);

impl SealedKeysEnvelope {
    /// Verify `password` against the envelope: the full KDF + AEAD auth
    /// check, after which the opened material drops (zeroize-on-drop). A
    /// wrong password surfaces as the same envelope error
    /// [`WalletFile::open`] would produce.
    ///
    /// The intended caller is a credentialed close-and-reopen choreography
    /// (the RPC first-stake entry), which must refuse a wrong password
    /// **before** tearing down the open wallet it is about to reopen —
    /// verify-then-close, so a mistyped password can never log the user
    /// out. Read-only: nothing is created, written, or locked.
    pub fn verify_password(&self, password: &[u8]) -> Result<(), WalletFileError> {
        let _opened = open_keys_file(password, &self.0)?;
        Ok(())
    }
}

/// Opaque handle representing one opened wallet pair. Drop releases
/// the keys-file lock.
///
/// Mutable on-disk coordination: keys-file bytes updated by
/// [`rotate_password`](WalletFile::rotate_password). Held behind a
/// [`Mutex`] so trait-shaped `&self` saves and rotation can serialize
/// (PR 6 / §2.6 Round 3 note).
struct WalletFileState {
    /// The sealed envelope as read under the lock; wiped on drop — not a
    /// key, but an offline guessing target, and redacted from `Debug` for
    /// the same reason.
    keys_file_bytes: Zeroizing<Vec<u8>>,
    /// The keys-file lock. Under the same mutex as the bytes because a
    /// password rotation replaces both together: the lock is held on an
    /// inode, rotation replaces the inode, so the lock on the staged file
    /// is swapped in with the cache update, in one critical section.
    lock: KeysFileLock,
    /// How many seals of `.wallet` this handle has numbered.
    seals: u64,
    /// The number of the seal `.wallet` holds; zero until this handle
    /// replaces the file.
    on_disk: u64,
}

impl WalletFileState {
    /// Seal `ledger` under the next number. The caller's borrow of the
    /// ledger is what makes the numbers follow the ledger's changes: no
    /// change lands between reading it and numbering it.
    fn seal(
        &mut self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        ledger: &WalletLedger,
    ) -> Result<NumberedSeal, WalletFileError> {
        ledger.preflight_save()?;
        let body = ledger.to_postcard_bytes()?;
        let framed = encode_payload(PayloadKind::WalletLedgerPostcard, &body)?;
        let bytes = seal_state_file_with_wrap_key_region_2(
            wrap_key_region_2,
            &self.keys_file_bytes,
            &framed,
        )?;
        Ok(self.number(bytes))
    }

    /// Give sealed bytes the next number.
    fn number(&mut self, bytes: Vec<u8>) -> NumberedSeal {
        self.seals += 1;
        NumberedSeal {
            number: self.seals,
            bytes,
        }
    }

    /// Replace `path` with `seal`. `&mut self` is the handle's lock, held
    /// across the whole replace: every write of one target stages under one
    /// name, so two at once could rename a half-written file into place.
    ///
    /// An error left the file as it was, so the number on disk moves only
    /// when the rename landed, confirmed durable or not.
    fn replace(&mut self, path: &Path, seal: &NumberedSeal) -> Result<Durability, WalletFileError> {
        let durability = atomic_write_file(path, &seal.bytes)?;
        self.on_disk = seal.number;
        Ok(durability)
    }
}

/// `.wallet`'s next bytes, and their place in the order the handle sealed.
struct NumberedSeal {
    number: u64,
    bytes: Vec<u8>,
}

/// Lock a handle's state. Poisoned means a save or a rotation panicked
/// part-way, and the handle cannot say what is on disk.
fn lock_state(state: &Mutex<WalletFileState>) -> MutexGuard<'_, WalletFileState> {
    state.lock().expect("wallet file mutex poisoned")
}

/// `Debug` is hand-rolled to redact the cached keys-file bytes so the
/// sealed-but-AAD-visible fields never land in a panic message.
pub struct WalletFile {
    keys_path: PathBuf,
    state_path: PathBuf,
    /// The `P`-isolated archival-scan state path (`.wallet.pscan`, 2d-1 SP-5) —
    /// a sibling of `state_path`, sealed under the same region-2 envelope but a
    /// structurally separate file (the firewall keeps `P`'s scan state out of the
    /// principal ledger).
    pscan_path: PathBuf,
    /// The `P`-isolated pending-bond-post path (`.wallet.pending`, WI-2
    /// D-A4) — a sibling seal beside `pscan_path` with a different writer
    /// (the bond-assemble path), so each sealed file stays single-writer.
    pending_path: PathBuf,
    /// The staking endings' path (`.wallet.outcomes`), written by the one
    /// store that writes `pending_path`.
    outcomes_path: PathBuf,
    state: Arc<Mutex<WalletFileState>>,
    opened_keys: Zeroizing<OpenedKeysFileOwned>,
    /// Decoded once at open/create time so the public `network()` and
    /// `capability()` accessors can be infallible.
    network: Network,
    capability: Capability,
    /// CLI-ephemeral overrides applied at this `open`. Die with the
    /// handle; never persisted. `create` seeds this with
    /// [`SafetyOverrides::none`] because `create` is a provisioning
    /// operation, not a user-facing session start.
    overrides: SafetyOverrides,
    /// HKDF-derived region-2 wrap key, cached for the session so
    /// [`Self::save_state`] does not re-run Argon2id.
    wrap_key_region_2: Zeroizing<[u8; FILE_KEK_BYTES]>,
}

impl std::fmt::Debug for WalletFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletFile")
            .field("keys_path", &self.keys_path)
            .field("state_path", &self.state_path)
            .field("pscan_path", &self.pscan_path)
            .field("pending_path", &self.pending_path)
            .field("outcomes_path", &self.outcomes_path)
            .field("state", &"<redacted>")
            .field("opened_keys", &"<redacted>")
            .field("network", &self.network)
            .field("capability", &self.capability)
            .field("overrides", &self.overrides)
            .field("wrap_key_region_2", &"<redacted>")
            .finish()
    }
}

/// `OpenedKeysFile` itself holds `Zeroizing` fields; we wrap the whole
/// thing in `Zeroizing` so on drop we overwrite the struct's bytes too.
/// Needed because `OpenedKeysFile` does not implement `ZeroizeOnDrop`
/// at the struct level (only its secret-bearing fields are wiped).
struct OpenedKeysFileOwned(OpenedKeysFile);

impl zeroize::Zeroize for OpenedKeysFileOwned {
    fn zeroize(&mut self) {
        // cap_content is Zeroizing<Vec<u8>> and wipes on drop already;
        // here we belt-and-braces zero the whole struct footprint for
        // any future secrets that land in it without a dedicated
        // Zeroize impl (e.g. if we added a [u8; 32] derived key).
        self.0.cap_content.zeroize();
        // Public-ish fields; zeroizing them avoids leaving any
        // fingerprint in memory snapshots.
        self.0.creation_timestamp = 0;
        self.0.restore_height_hint = 0;
        self.0.expected_classical_address.zeroize();
        self.0.seed_block_tag.zeroize();
        // `file_kek` is the 32-byte key that decrypts region 1 and
        // every `.wallet`. Its `Zeroizing<[u8; 32]>` container already
        // wipes on drop; this extra call zeroes the bytes eagerly so
        // they do not linger between the "we're done with the handle"
        // signal and the actual struct drop. Belt-and-braces, matches
        // `cap_content` above.
        self.0.file_kek.zeroize();
    }
}

/// A ledger sealed for `.wallet`, not yet written.
///
/// [`WalletFile::seal_ledger`] builds it. [`Self::write`] is the disk I/O,
/// and it borrows nothing the caller still holds.
///
/// It shares the handle's state, the keys-file lock included, so the wallet
/// cannot be opened again while this is unwritten: a write that outlived
/// its handle would otherwise replace what the next one saved.
pub struct SealedStateFile {
    path: PathBuf,
    seal: NumberedSeal,
    state: Arc<Mutex<WalletFileState>>,
}

/// What [`SealedStateFile::write`] did.
#[derive(Debug)]
pub enum StateWrite {
    /// The state file now holds this seal.
    Written(Durability),
    /// The state file already holds a later seal of the same ledger, which
    /// has everything this one had. Nothing was written.
    Superseded,
}

impl SealedStateFile {
    /// Atomically replace the state file with these bytes, unless it holds
    /// a later seal.
    pub fn write(self) -> Result<StateWrite, WalletFileError> {
        let mut state = lock_state(&self.state);
        if self.seal.number < state.on_disk {
            return Ok(StateWrite::Superseded);
        }
        state
            .replace(&self.path, &self.seal)
            .map(StateWrite::Written)
    }
}

impl WalletFile {
    /// Create a fresh wallet pair on disk.
    ///
    /// 1. Refuse if the keys file already exists.
    /// 2. Seal the keys file in memory and write it atomically.
    /// 3. Acquire the lock on the newly-written keys file.
    /// 4. Seal the initial state file (keys bytes + SWSP-framed
    ///    postcard payload) and write it atomically.
    ///
    /// A crash between (2) and (4) leaves a `.wallet.keys` alone on
    /// disk; the next open will hit the lost-`.wallet` rescan path
    /// (2i).
    pub fn create(params: &CreateParams<'_>) -> Result<Self, WalletFileError> {
        // A group wallet is its own handle (`GroupWalletFile`); refused before
        // anything is written.
        if !matches!(params.capability, CapabilityContent::Full { .. }) {
            return Err(WalletFileError::GroupWalletKeysFile);
        }
        prepare_new_wallet_path(params.base_path)?;
        let keys_path = keys_path_from(params.base_path);
        let state_path = state_path_from(params.base_path);
        let pscan_path = pscan_state_path_from(params.base_path);
        let pending_path = pending_post_path_from(params.base_path);
        let outcomes_path = staking_outcomes_path_from(params.base_path);

        let keys_bytes = seal_keys_file(
            params.password,
            params.network.code(),
            params.capability,
            params.creation_timestamp,
            params.restore_height_hint,
            params.expected_classical_address,
            params.kdf,
        )?;

        atomic_write_file(&keys_path, &keys_bytes)?;

        let lock = KeysFileLock::acquire(&keys_path)?;

        let opened = open_keys_file(params.password, &keys_bytes)?;
        // Re-decode from `opened` rather than trusting `params.network`
        // so the handle reflects exactly what the AAD says — if the
        // envelope ever silently drops the byte, we find out here
        // instead of when a cross-chain bug lands in production.
        let network = decode_network(opened.network)?;
        let capability = Capability::from_envelope_byte(opened.capability_mode)?;
        debug_assert_eq!(
            network, params.network,
            "envelope round-trip must preserve the network byte"
        );

        let body = params.initial_ledger.to_postcard_bytes()?;
        let framed = encode_payload(PayloadKind::WalletLedgerPostcard, &body)?;
        let state_bytes = seal_state_file(params.password, &keys_bytes, &framed)?;
        atomic_write_file(&state_path, &state_bytes)?;

        let wrap_key_region_2 =
            derive_wrap_key_region_2(&opened.file_kek, &opened.expected_classical_address);

        Ok(Self {
            keys_path,
            state_path,
            pscan_path,
            pending_path,
            outcomes_path,
            state: Arc::new(Mutex::new(WalletFileState {
                keys_file_bytes: Zeroizing::new(keys_bytes),
                lock,
                seals: 0,
                on_disk: 0,
            })),
            opened_keys: Zeroizing::new(OpenedKeysFileOwned(opened)),
            network,
            capability,
            // Provisioning path: no user session → no overrides.
            overrides: SafetyOverrides::none(),
            wrap_key_region_2,
        })
    }

    /// Open an existing wallet pair. Returns the handle plus an
    /// [`OpenOutcome`] that tells the caller whether the state file
    /// was loaded from disk or synthesized because `.wallet` was
    /// missing.
    ///
    /// # Network binding
    ///
    /// `expected_network` is enforced against the AAD-committed network
    /// byte in the keys file. A mismatch returns
    /// [`WalletFileError::NetworkMismatch`] **before** `.wallet` is
    /// read, so a misfiled testnet wallet can never be accidentally
    /// served as mainnet (or vice versa).
    ///
    /// # Recovery scope (2i-happy)
    ///
    /// The only recovery trigger in this commit is `.wallet` returning
    /// `io::ErrorKind::NotFound`. That one case is handled by
    /// constructing a fresh [`WalletLedger`] whose sync-state block
    /// has `restore_from_height` populated from the keys-file's
    /// `restore_height_hint` (widened from `u32` to `u64` because the
    /// sync-state block uses the wider type for long-term chain-height
    /// headroom).
    ///
    /// Other failure modes — truncated `.wallet`, bad magic,
    /// AEAD-auth failure, seed-block mismatch — refuse loudly. A
    /// silent rescan on AEAD-auth-failed bytes would mask tampering;
    /// a silent rescan on bad magic would mask a misfiled companion
    /// file.
    ///
    /// # Safety overrides
    ///
    /// `overrides` supplies the session-override layer (see
    /// `docs/WALLET_SETTINGS.md` §3). The struct
    /// is `Copy` and stored on the handle for the session. GUI callers
    /// pass [`SafetyOverrides::none`]. CLI callers may pass a
    /// non-empty struct; on open, every active field produces a
    /// `tracing::warn!` line naming the field, the override value,
    /// and the network default, so operators running under any
    /// subscriber see the deviation loudly.
    pub fn open(
        base_path: &Path,
        password: &[u8],
        expected_network: Network,
        overrides: SafetyOverrides,
    ) -> Result<(Self, OpenOutcome), WalletFileError> {
        let keys_path = keys_path_from(base_path);
        let state_path = state_path_from(base_path);
        let pscan_path = pscan_state_path_from(base_path);
        let pending_path = pending_post_path_from(base_path);
        let outcomes_path = staking_outcomes_path_from(base_path);

        // Before the lock opens the keys file: it is this account's alone,
        // and a link at its name is refused, not followed.
        crate::family::keep_keys_file_private(base_path)?;
        // One handle: the read goes through the handle that holds the lock.
        // On Windows the lock is mandatory for the locked byte, so a
        // `std::fs::read(&keys_path)` here — a second handle — failed every
        // open with `ERROR_LOCK_VIOLATION` (see `lock.rs`).
        let (lock, keys_bytes) = KeysFileLock::acquire_and_read(&keys_path)?;
        // Under the lock, before anything past the keys file is read: every
        // file of this wallet is this account's alone, however it got here.
        crate::family::keep_family_private(base_path)?;
        let opened = open_keys_file(password, &keys_bytes)?;

        // Network-mismatch refusal happens BEFORE `.wallet` is touched
        // so we don't spend an Argon2id derivation on a wallet we
        // already know we will refuse. Also avoids any possibility of
        // a cross-chain `.wallet` being even speculatively considered.
        let network = decode_network(opened.network)?;
        if network != expected_network {
            return Err(WalletFileError::NetworkMismatch {
                expected: expected_network,
                found: network,
            });
        }
        let capability = Capability::from_envelope_byte(opened.capability_mode)?;

        let outcome = match std::fs::read(&state_path) {
            Ok(state_bytes) => {
                let plaintext: Zeroizing<Vec<u8>> =
                    open_state_file(password, &keys_bytes, &state_bytes)?;
                let framed = decode_payload(&plaintext)?;
                // Currently only one kind; `from_byte` has already rejected
                // anything else, so a `match` here would be a single arm.
                // When V3.1 introduces a second kind the dispatch will
                // live here.
                let ledger = WalletLedger::from_postcard_bytes(framed.body)?;
                OpenOutcome::StateLoaded(ledger)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let restore_from_height = u64::from(opened.restore_height_hint);
                tracing::warn!(
                    target: "shekyl_engine_file",
                    state_path = %state_path.display(),
                    restore_from_height,
                    "state cache missing; rebuilding ledger from chain from restore_height_hint"
                );
                let ledger = WalletLedger::new(
                    LedgerBlock::empty(),
                    BookkeepingBlock::empty(),
                    TxMetaBlock::empty(),
                    SyncStateBlock::new(BlockHeight::from_raw(restore_from_height), None),
                    StakingBlock::empty(),
                );
                OpenOutcome::StateLost {
                    ledger,
                    restore_from_height,
                }
            }
            Err(e) => return Err(WalletFileError::Io(e)),
        };

        // Emit WARN lines for any active override before returning
        // so the session log unambiguously records the deviation
        // regardless of what the caller does next.
        overrides.log_warn_if_active(network);

        let wrap_key_region_2 =
            derive_wrap_key_region_2(&opened.file_kek, &opened.expected_classical_address);

        let handle = Self {
            keys_path,
            state_path,
            pscan_path,
            pending_path,
            outcomes_path,
            state: Arc::new(Mutex::new(WalletFileState {
                keys_file_bytes: keys_bytes,
                lock,
                seals: 0,
                on_disk: 0,
            })),
            opened_keys: Zeroizing::new(OpenedKeysFileOwned(opened)),
            network,
            capability,
            overrides,
            wrap_key_region_2,
        };
        Ok((handle, outcome))
    }

    /// The sealed keys envelope as this open handle holds it: the bytes it
    /// read under its lock at open, kept current by
    /// [`Self::rotate_password`] — exactly the envelope a fresh open would
    /// see, without re-reading the file. A snapshot, so a rotation after
    /// it is taken is not reflected; take it when it is needed.
    ///
    /// Handed out as a value rather than verified in place for two reasons
    /// `lock.rs` records. On Windows the lock this handle holds is
    /// mandatory for the locked byte, so a path read — a second handle —
    /// fails with `ERROR_LOCK_VIOLATION` for every password, right or
    /// wrong; the first version of password verification did exactly that,
    /// reachable only from the RPC first-stake entry, so the bug was "stake
    /// is impossible on Windows". And the verification is an Argon2id
    /// derivation: a caller that reaches this handle through a lock of its
    /// own (the RPC's engine lock) takes the snapshot under that lock and
    /// verifies after releasing it, so the KDF never holds the handle's
    /// other users up.
    #[must_use]
    pub fn sealed_keys_envelope(&self) -> SealedKeysEnvelope {
        SealedKeysEnvelope(
            self.state
                .lock()
                .expect("wallet file mutex poisoned")
                .keys_file_bytes
                .clone(),
        )
    }

    /// Rewrite `.wallet` with the given ledger state. Does **not**
    /// touch `.wallet.keys`; write-once is enforced by construction
    /// (the function physically never names that path as a write
    /// target) and belt-and-braces by the atomic-write helper.
    ///
    /// Seals with HKDF-derived `wrap_key_region_2` (session-cached on
    /// the handle via [`Self::session_wrap_key_region_2`]; no Argon2id
    /// on the save path — amended `docs/WALLET_FILE_FORMAT_V1.md` §4.3).
    /// Returns the write's durability once the rename has landed.
    /// [`Durability::Unconfirmed`] is still an applied write: the bytes are
    /// the new file, and only the rename's durability is unconfirmed (the
    /// post-rename parent-directory fsync missed, or on Windows the volume
    /// is not NTFS; the reason says which).
    /// A caller that would broadcast on this save must require
    /// [`Durability::Confirmed`] and must not undo the applied record.
    pub fn save_state(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        ledger: &WalletLedger,
    ) -> Result<Durability, WalletFileError> {
        // Sealed and written under one hold of the lock, so no later seal
        // can reach the disk between the two: the durability returned is
        // this ledger's own.
        let mut state = lock_state(&self.state);
        let seal = state.seal(wrap_key_region_2, ledger)?;
        state.replace(&self.state_path, &seal)
    }

    /// Seal `ledger` into the bytes [`SealedStateFile::write`] puts on disk.
    ///
    /// The seal reads the ledger and the keys-file cache. The write does
    /// not, so a caller can drop those locks before the disk I/O. A save made
    /// in between is kept: the write then finds it on disk and does nothing
    /// ([`StateWrite::Superseded`]). [`Self::save_state`] is the two steps
    /// together, for a caller that must know its own ledger reached the disk.
    pub fn seal_ledger(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        ledger: &WalletLedger,
    ) -> Result<SealedStateFile, WalletFileError> {
        let seal = lock_state(&self.state).seal(wrap_key_region_2, ledger)?;
        Ok(SealedStateFile {
            path: self.state_path.clone(),
            seal,
            state: Arc::clone(&self.state),
        })
    }

    /// Seal and atomically write `P`'s scan state to the `P`-isolated
    /// `.wallet.pscan` file (2d-1 SP-5).
    ///
    /// Reuses [`Self::save_state`]'s region-2 envelope and session-cached
    /// `wrap_key_region_2`, but a **distinct** [`PayloadKind::PScanStatePostcard`]
    /// — so a swapped `.wallet` / `.wallet.pscan` is a loud refusal on load, not a
    /// postcard decode at a random offset. `body` is the postcard-encoded
    /// `PScanState` (the engine layer owns its serialization, mirroring how
    /// `save_state` takes an already-postcard-able `WalletLedger`). Crash-atomic
    /// via [`atomic_write_file`]; this is the write half of the SP-2 discipline.
    pub fn save_pscan_state(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        body: &[u8],
    ) -> Result<(), WalletFileError> {
        let framed = encode_payload(PayloadKind::PScanStatePostcard, body)?;
        let keys_file_bytes = self
            .state
            .lock()
            .expect("wallet file mutex poisoned")
            .keys_file_bytes
            .clone();
        let sealed =
            seal_state_file_with_wrap_key_region_2(wrap_key_region_2, &keys_file_bytes, &framed)?;
        atomic_write_file(&self.pscan_path, &sealed)?;
        Ok(())
    }

    /// Load `P`'s scan state from `.wallet.pscan` using the session-cached
    /// `wrap_key_region_2` (no password needed at runtime).
    ///
    /// Returns `Ok(None)` when the file does not exist yet — a wallet that has
    /// never scanned as `P` — so the caller can start from
    /// `PScanState::genesis()`. `Ok(Some(body))` is the postcard-encoded
    /// `PScanState` for the engine layer to decode. Refuses a wrong payload kind
    /// ([`WalletFileError::UnexpectedPayloadKind`]) — the swap-detection guard.
    pub fn open_pscan_state(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    ) -> Result<Option<Vec<u8>>, WalletFileError> {
        let file_bytes = match std::fs::read(&self.pscan_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(WalletFileError::Io(e)),
        };
        let keys_file_bytes = self
            .state
            .lock()
            .expect("wallet file mutex poisoned")
            .keys_file_bytes
            .clone();
        let framed = open_state_file_with_wrap_key_region_2(
            wrap_key_region_2,
            &keys_file_bytes,
            &file_bytes,
        )?;
        let decoded = decode_payload(&framed)?;
        if decoded.payload_kind != PayloadKind::PScanStatePostcard {
            return Err(WalletFileError::UnexpectedPayloadKind {
                expected: PayloadKind::PScanStatePostcard as u8,
                got: decoded.payload_kind as u8,
            });
        }
        Ok(Some(decoded.body.to_vec()))
    }

    /// The `.wallet.pscan` (`P`-isolated scan state) path.
    pub fn pscan_path(&self) -> &Path {
        &self.pscan_path
    }

    /// Seal and atomically write the pending-bond-post block to the
    /// `P`-isolated `.wallet.pending` file (WI-2 D-A4).
    ///
    /// Same region-2 envelope and session-cached `wrap_key_region_2` as
    /// [`Self::save_pscan_state`], but a **distinct**
    /// [`PayloadKind::PendingPostBlockPostcard`] — a swapped sibling is a loud
    /// refusal on load. `body` is the postcard-encoded `PendingPostBlock` (the
    /// engine layer owns its serialization). Crash-atomic via
    /// [`atomic_write_file`]; this is the persist half of the
    /// persist-before-dispatch invariant (SP-T4 pin P-2).
    pub fn save_pending_posts(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        body: &[u8],
    ) -> Result<Durability, WalletFileError> {
        let framed = encode_payload(PayloadKind::PendingPostBlockPostcard, body)?;
        let sealed = self.seal_sibling(wrap_key_region_2, &framed)?;
        atomic_write_file(&self.pending_path, &sealed)
    }

    /// Remove `.wallet.pending`: nothing in it is live, and a wallet of
    /// another version would refuse it (Rick, 2026-12-19). A file that is
    /// not there is removed.
    ///
    /// [`Durability::Unconfirmed`] when the folder could not be synced after
    /// the removal: a power cut can bring the last saved records back.
    ///
    /// # Errors
    ///
    /// [`WalletFileError::Io`] when the removal itself failed: the file is
    /// still there.
    pub fn remove_pending_posts(&self) -> Result<Durability, WalletFileError> {
        remove_sibling(&self.pending_path)
    }

    /// Load the pending-bond-post block from `.wallet.pending` using the
    /// session-cached `wrap_key_region_2`.
    ///
    /// Returns `Ok(None)` when the file does not exist — a wallet with no
    /// stake, claim or exit in progress — so the caller starts from
    /// `PendingPostBlock::empty()`. Refuses a wrong payload kind
    /// ([`WalletFileError::UnexpectedPayloadKind`]) — the swap-detection guard.
    pub fn open_pending_posts(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    ) -> Result<Option<Vec<u8>>, WalletFileError> {
        self.open_sibling(
            wrap_key_region_2,
            &self.pending_path,
            PayloadKind::PendingPostBlockPostcard,
        )
    }

    /// The `.wallet.pending` (`P`-isolated pending-bond-post) path.
    pub fn pending_path(&self) -> &Path {
        &self.pending_path
    }

    /// Seal and atomically write how the wallet's staking records ended to
    /// `.wallet.outcomes`, as [`Self::save_pending_posts`] does its file.
    /// `body` is the postcard-encoded `StakingOutcomes`.
    pub fn save_staking_outcomes(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        body: &[u8],
    ) -> Result<Durability, WalletFileError> {
        let framed = encode_payload(PayloadKind::StakingOutcomesPostcard, body)?;
        let sealed = self.seal_sibling(wrap_key_region_2, &framed)?;
        atomic_write_file(&self.outcomes_path, &sealed)
    }

    /// Remove `.wallet.outcomes`: no ending is left to report. As
    /// [`Self::remove_pending_posts`].
    ///
    /// # Errors
    ///
    /// [`WalletFileError::Io`] when the removal itself failed.
    pub fn remove_staking_outcomes(&self) -> Result<Durability, WalletFileError> {
        remove_sibling(&self.outcomes_path)
    }

    /// Load the staking endings from `.wallet.outcomes`, as
    /// [`Self::open_pending_posts`] loads its file. `Ok(None)`: no ending.
    pub fn open_staking_outcomes(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
    ) -> Result<Option<Vec<u8>>, WalletFileError> {
        self.open_sibling(
            wrap_key_region_2,
            &self.outcomes_path,
            PayloadKind::StakingOutcomesPostcard,
        )
    }

    /// The `.wallet.outcomes` (staking endings) path.
    pub fn staking_outcomes_path(&self) -> &Path {
        &self.outcomes_path
    }

    /// Seal `framed` for one of the wallet's sibling files.
    fn seal_sibling(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        framed: &[u8],
    ) -> Result<Vec<u8>, WalletFileError> {
        let keys_file_bytes = self
            .state
            .lock()
            .expect("wallet file mutex poisoned")
            .keys_file_bytes
            .clone();
        Ok(seal_state_file_with_wrap_key_region_2(
            wrap_key_region_2,
            &keys_file_bytes,
            framed,
        )?)
    }

    /// Open the sibling file at `path`, whose payload must be `kind`.
    /// `Ok(None)` when there is no file.
    fn open_sibling(
        &self,
        wrap_key_region_2: &[u8; FILE_KEK_BYTES],
        path: &Path,
        kind: PayloadKind,
    ) -> Result<Option<Vec<u8>>, WalletFileError> {
        let file_bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(WalletFileError::Io(e)),
        };
        let keys_file_bytes = self
            .state
            .lock()
            .expect("wallet file mutex poisoned")
            .keys_file_bytes
            .clone();
        let framed = open_state_file_with_wrap_key_region_2(
            wrap_key_region_2,
            &keys_file_bytes,
            &file_bytes,
        )?;
        let decoded = decode_payload(&framed)?;
        if decoded.payload_kind != kind {
            return Err(WalletFileError::UnexpectedPayloadKind {
                expected: kind as u8,
                got: decoded.payload_kind as u8,
            });
        }
        Ok(Some(decoded.body.to_vec()))
    }

    /// Rotate the wallet password. Rewrites `.wallet.keys` with a
    /// fresh wrap salt/nonce and re-encrypts `file_kek` under the new
    /// password; region 1 of `.wallet.keys` and every byte of
    /// `.wallet` remain byte-identical (see §4.2 of the spec).
    ///
    /// The handle's cached `keys_file_bytes` is updated so subsequent
    /// `save_state` calls use the rotated bytes (their tag of region 1
    /// is the same, so the anti-swap AAD binding to `.wallet` is
    /// unchanged).
    pub fn rotate_password(
        &self,
        old_password: &[u8],
        new_password: &[u8],
        new_kdf: Option<KdfParams>,
    ) -> Result<(), WalletFileError> {
        let mut state = self.state.lock().expect("wallet file mutex poisoned");
        let new_keys_bytes =
            rewrap_keys_file_password(old_password, new_password, &state.keys_file_bytes, new_kdf)?;
        // The lock must follow the inode. The atomic write replaces the file
        // at `keys_path` with a fresh one, and a lock on the old inode guards
        // nothing once the path names another — a second `open` after
        // rotation used to succeed. The staged file is locked before it is
        // renamed into place, so from the instant the path names it, it is
        // already ours; the old lock drops when `state.lock` is replaced,
        // on an inode the path no longer names.
        let (new_lock, _durability) =
            atomic_write_file_with(&self.keys_path, &new_keys_bytes, |staged| {
                KeysFileLock::acquire_staged(staged, &self.keys_path)
            })?;
        state.keys_file_bytes = Zeroizing::new(new_keys_bytes);
        state.lock = new_lock;
        Ok(())
    }

    /// Relocate the wallet pair to a new base path, atomically within
    /// a single filesystem.
    ///
    /// # Operation
    ///
    /// 1. Refuse if either target path (`<new_base>.keys` or
    ///    `<new_base>`) already exists. Mirrors the write-once posture
    ///    of [`Self::create`]; the caller (CLI / GUI) is expected to
    ///    confirm overwrite-intent before reaching this layer.
    /// 2. Pre-flight cross-filesystem check (POSIX `st_dev`
    ///    comparison): if the target's parent directory lives on a
    ///    different filesystem from the current keys file, return
    ///    [`WalletFileError::SaveAsCrossFilesystem`] **before** any
    ///    on-disk mutation. `rename(2)` is atomic only within a single
    ///    filesystem, and a fallback copy + fsync + unlink dance would
    ///    have an observable window where the file exists at both
    ///    locations or neither — we refuse that silently.
    /// 3. Pre-encode the state file (preflight invariants + postcard +
    ///    SWSP frame + AEAD seal) so a failure here leaves the original
    ///    pair untouched.
    /// 4. `rename(self.keys_path, new_keys_path)`. Atomic. The keys-file
    ///    lock follows the open file description through the rename
    ///    (POSIX `flock(2)` is per-OFD, Windows `LockFileEx` is per-
    ///    handle), so we do **not** need to release-and-reacquire.
    ///    `EXDEV` is converted to
    ///    [`WalletFileError::SaveAsCrossFilesystem`] defensively; a
    ///    well-behaved pre-flight should have caught it already, but
    ///    layered filesystems (overlayfs, bind mounts) can fool the
    ///    `st_dev` comparison.
    /// 5. Atomically write the new state file at `new_state_path`.
    /// 6. Best-effort delete the original state file. A failure here is
    ///    surfaced as a `tracing::warn!` (the wallet is correctly
    ///    relocated; the old file is just stranded clutter).
    /// 7. Update `self.keys_path` and `self.state_path` to the new
    ///    locations.
    ///
    /// On any failure between steps 4 and 5 the wallet is partially
    /// relocated: keys at new path, state at old path. The next open
    /// from the new base path triggers the lost-`.wallet` recovery
    /// flow (2i-happy), which rebuilds state from a rescan; the next
    /// open from the old base path fails with "keys file missing"
    /// because the file was in fact renamed. Both outcomes are safe.
    ///
    /// # Password
    ///
    /// `password` is the wallet's *current* password. `save_as` uses
    /// the envelope's password path to seal the relocated state file
    /// (one-time Argon2id at relocation). Steady-state
    /// [`Self::save_state`] uses session-cached `wrap_key_region_2`
    /// instead. Use [`Self::rotate_password`] separately if you also
    /// want to change the password — `save_as` does not couple the two.
    ///
    /// # Companion files
    ///
    /// `<base>.address.txt` is **not** relocated by this method: it is
    /// a UX cosmetic regenerated on demand by the caller. We deliberately
    /// keep `save_as` tightly scoped to the canonical wallet pair so the
    /// atomicity guarantee is precise.
    pub fn save_as(
        &mut self,
        new_base_path: &Path,
        password: &[u8],
        ledger: &WalletLedger,
    ) -> Result<(), WalletFileError> {
        let new_keys_path = keys_path_from(new_base_path);
        let new_state_path = state_path_from(new_base_path);

        if new_keys_path.exists() {
            return Err(WalletFileError::SaveAsTargetExists {
                path: new_keys_path,
            });
        }
        if new_state_path.exists() {
            return Err(WalletFileError::SaveAsTargetExists {
                path: new_state_path,
            });
        }

        // Pre-flight cross-fs detection. Returns `Ok(())` on POSIX when
        // the source and target's parent live on the same `st_dev`;
        // returns `Ok(())` on Windows after a best-effort drive-letter
        // comparison (the `EXDEV` translation in step 4 is the safety
        // net for cases the pre-flight cannot catch).
        cross_fs_preflight(&self.keys_path, &new_keys_path)?;

        // Pre-encode so a failure during postcard/seal does NOT leave
        // the pair half-relocated.
        ledger.preflight_save()?;
        let body = ledger.to_postcard_bytes()?;
        let framed = encode_payload(PayloadKind::WalletLedgerPostcard, &body)?;
        // Held to the end of the move. It takes the next number, so a seal
        // made before the move finds itself superseded and does not bring
        // the old path's state file back.
        let mut state = lock_state(&self.state);
        let bytes = seal_state_file(password, &state.keys_file_bytes, &framed)?;
        let seal = state.number(bytes);

        // Step 4: rename keys file. Atomic within a filesystem; the
        // advisory lock survives the rename (per-OFD on POSIX, per-
        // handle on Windows). `EXDEV` translation is the belt-and-
        // suspenders for layered filesystems whose `st_dev` lies.
        // CLIPPY: disallowed_methods — save_as moves the keys file, not a replace.
        #[allow(
            clippy::disallowed_methods,
            reason = "save_as moves the locked keys file to a new name that must not exist, keeping its inode and lock; not a file replace"
        )]
        let moved = std::fs::rename(&self.keys_path, &new_keys_path);
        match moved {
            Ok(()) => {}
            Err(e) if is_cross_device_error(&e) => {
                return Err(WalletFileError::SaveAsCrossFilesystem {
                    from_path: self.keys_path.clone(),
                    target: new_keys_path,
                });
            }
            Err(e) => {
                return Err(WalletFileError::save_step(
                    shekyl_os_account::private_file::Step::Rename,
                    new_keys_path,
                    e,
                ));
            }
        }

        // Step 5: write new state file atomically.
        state.replace(&new_state_path, &seal)?;

        // Step 6: best-effort cleanup of stranded old state file.
        match std::fs::remove_file(&self.state_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(
                    target: "shekyl_engine_file",
                    old_state_path = %self.state_path.display(),
                    error = %e,
                    "save_as: failed to remove stranded old state file; safe to delete manually",
                );
            }
        }

        // Step 7: update internal bookkeeping. The lock's stored path
        // still references the old location for diagnostics — that is
        // intentional clutter; the OFD itself is the authoritative
        // lock holder.
        self.keys_path = new_keys_path;
        self.state_path = new_state_path;

        Ok(())
    }

    /// Path to the `.wallet.keys` file backing this handle.
    pub fn keys_path(&self) -> &Path {
        &self.keys_path
    }

    /// Path to the `.wallet` file backing this handle.
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Wallet cluster base path (the `.wallet` file path). Alias for
    /// [`Self::state_path`] per `PersistenceEngine::base_path` (PR 6 C2b).
    pub fn base_path(&self) -> &Path {
        &self.state_path
    }

    /// Read-only view of the decrypted keys-file metadata.
    pub fn opened_keys(&self) -> &OpenedKeysFile {
        &self.opened_keys.0
    }

    /// Session-cached HKDF `wrap_key_region_2` for region-2 state sealing.
    #[must_use]
    pub fn session_wrap_key_region_2(&self) -> &[u8; FILE_KEK_BYTES] {
        &self.wrap_key_region_2
    }

    /// Replace in-memory keys-file bytes without writing disk.
    ///
    /// Used by integration tests that model orchestrator/cache drift relative to
    /// the on-disk keys pair. Production callers must not use this.
    #[doc(hidden)]
    pub fn replace_keys_file_bytes_in_memory_for_tests(&self, bytes: Vec<u8>) {
        self.state
            .lock()
            .expect("wallet file mutex poisoned")
            .keys_file_bytes = Zeroizing::new(bytes);
    }

    /// Zeroize transient `file_kek` after HKDF session subkeys are cached
    /// on the orchestrator (amended `WALLET_FILE_FORMAT_V1` §4.1 / PR 6 §5.9).
    pub fn zeroize_transient_file_kek(&mut self) {
        self.opened_keys.0.file_kek.zeroize();
    }

    /// Network this wallet is bound to. Decoded once at open/create
    /// time; never fails. Callers should branch on this value (rather
    /// than re-decoding `opened_keys().network`) so the dependency on
    /// the envelope's byte layout stays contained in one place.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Capability profile of this wallet. Always [`Capability::Full`] —
    /// the only capability of this handle (rule 23; decision log 2026-09-07) — but
    /// decoded through the typed parse boundary at open/create time so
    /// "capability was validated" stays a type-level fact.
    pub fn capability(&self) -> Capability {
        self.capability
    }

    /// Canonical 65-byte classical address committed in the keys
    /// file's AAD (`version(1) || spend_pk(32) || view_pk(32)`).
    /// Stable for the wallet's lifetime.
    pub fn expected_classical_address(&self) -> &[u8; EXPECTED_CLASSICAL_ADDRESS_BYTES] {
        &self.opened_keys.0.expected_classical_address
    }

    /// Unix-epoch seconds at wallet creation. Persisted in the AAD so
    /// the UX can display "Engine created on …" without trusting the
    /// state file.
    pub fn creation_timestamp(&self) -> u64 {
        self.opened_keys.0.creation_timestamp
    }

    /// Block-height floor for full-history rescans. Also the value
    /// seeded into [`crate::OpenOutcome::StateLost::restore_from_height`]
    /// on the lost-`.wallet` recovery path.
    pub fn restore_height_hint(&self) -> u32 {
        self.opened_keys.0.restore_height_hint
    }

    /// Raw CLI-ephemeral overrides captured at `open` time. Callers
    /// typically do not need this — prefer the `effective_*`
    /// accessors below, which already overlay the overrides on the
    /// defaults. Exposed for diagnostics, dry-run tools,
    /// and for the FFI layer to surface "any override active?" to C++.
    pub fn overrides(&self) -> SafetyOverrides {
        self.overrides
    }

    /// Minimum confirmations before a transfer is treated as final.
    /// Equals [`WalletSafetyConstants::max_reorg_depth`] unless a CLI
    /// override raised it for this session.
    ///
    /// [`WalletSafetyConstants::max_reorg_depth`]: shekyl_engine_state::WalletSafetyConstants::max_reorg_depth
    pub fn effective_max_reorg_depth(&self) -> BlockCount {
        self.overrides.effective_max_reorg_depth()
    }

    /// Starting height for a from-scratch scan. Applies only on paths
    /// that do not have a persisted `SyncStateBlock` to anchor them
    /// (fresh wallet, lost-`.wallet` recovery, explicit rescan).
    /// See `docs/WALLET_SETTINGS.md` §3.
    pub fn effective_skip_to_height(&self) -> BlockHeight {
        self.overrides.effective_skip_to_height()
    }

    /// Refresh cursor used when the wallet opens without a
    /// `SyncStateBlock`. Mirrors `effective_skip_to_height` but
    /// scoped to the recovery path per the audit doc §3.3.
    pub fn effective_refresh_from_block_height(&self) -> BlockHeight {
        self.overrides.effective_refresh_from_block_height()
    }
}

/// Decode the envelope's raw network byte into a typed [`Network`].
///
/// Extracted as a free function so both `create` (which re-validates
/// the byte that just went through `seal_keys_file`) and `open` (which
/// vets a byte read from disk) share one implementation, keeping the
/// defensive-decode path auditable in a single place.
/// Ready `base_path` for a new wallet, solo or group: its directory exists,
/// no keys file is there, and the orphaned sibling files of a wallet deleted
/// from this path are gone.
fn prepare_new_wallet_path(base_path: &Path) -> Result<(), WalletFileError> {
    if let Some(dir) = base_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        // Only absence is "missing". Any other failure to read the
        // directory keeps its own cause, so a permission refusal is not
        // reported as a directory to create.
        match std::fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(io::Error::from(io::ErrorKind::NotADirectory).into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(WalletFileError::DirectoryMissing {
                    dir: dir.to_path_buf(),
                });
            }
            Err(e) => return Err(e.into()),
        }
    }
    let keys_path = keys_path_from(base_path);

    if keys_path.exists() {
        return Err(WalletFileError::KeysFileAlreadyExists { path: keys_path });
    }

    // A freshly created wallet must start with no sibling of a wallet that
    // was deleted from this path. Those files were sealed under the old
    // wallet's keys, so the new wallet could never open them: `.wallet.pscan`
    // (a re-scan rebuilds it), `.wallet.pending` (a prior wallet's post, not
    // this one's), `.wallet.outcomes` (how a prior wallet's posts ended), and
    // `.wallet.multisig` (a prior group's ceremony records).
    // This runs only when `.wallet.keys` is absent, so each sibling here is
    // an orphan.
    for path in [
        pscan_state_path_from(base_path),
        pending_post_path_from(base_path),
        staking_outcomes_path_from(base_path),
        multisig_state_path_from(base_path),
    ] {
        remove_orphaned_sibling(&path)?;
    }
    // What stays under the name (an earlier wallet's stores, a copy a
    // person kept) is made this account's alone as an open makes it, before
    // anything of the new wallet is written: a refusal leaves no keys file
    // behind. Every file this create writes is private from its first byte.
    crate::family::keep_family_private(base_path)?;
    Ok(())
}

/// Remove a sibling file and sync its folder, so the removal survives a
/// power cut. Absence is the removal's own end state, and needs no sync: a
/// removal that was not synced when it was made was reported then.
///
/// On Windows there is no folder to sync, so nothing confirms a removal
/// there: one lost to a power cut brings the last saved records back, which
/// the next open reads as a restart before the removal.
fn remove_sibling(path: &Path) -> Result<Durability, WalletFileError> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Durability::Confirmed),
        Err(e) => return Err(WalletFileError::Io(e)),
    }
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
    Ok(match sync_dir(folder.unwrap_or_else(|| Path::new("."))) {
        Ok(()) => Durability::Confirmed,
        Err(e) => Durability::Unconfirmed(Unconfirmed::DirectoryNotSynced(e)),
    })
}

/// Delete an orphaned sibling. Absence is the clean slate; any other error
/// is the removal's own.
fn remove_orphaned_sibling(path: &Path) -> Result<(), WalletFileError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WalletFileError::Io(e)),
    }
}

fn decode_network(v: u8) -> Result<Network, WalletFileError> {
    Network::from_code(v).ok_or(WalletFileError::UnknownNetwork(v))
}

/// Best-effort pre-flight detection of a cross-filesystem `save_as`
/// before any on-disk mutation. POSIX uses `st_dev` comparison via the
/// safe [`std::os::unix::fs::MetadataExt`] trait. Windows compares the
/// path roots (drive letter / UNC prefix) as a coarse approximation —
/// the rename's `EXDEV` translation in `save_as` is the safety net for
/// cases this approximation cannot detect.
///
/// Returns `Ok(())` when the source and target are believed to live on
/// the same filesystem. Returns
/// [`WalletFileError::SaveAsCrossFilesystem`] when they are known to
/// differ. I/O failures (e.g. parent directory missing) are surfaced as
/// [`WalletFileError::Io`].
fn cross_fs_preflight(source: &Path, target: &Path) -> Result<(), WalletFileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let target_parent = target.parent().ok_or_else(|| {
            WalletFileError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "save_as target has no parent directory: {}",
                    target.display()
                ),
            ))
        })?;
        let src_dev = std::fs::metadata(source)?.dev();
        let dst_dev = std::fs::metadata(target_parent)?.dev();
        if src_dev != dst_dev {
            return Err(WalletFileError::SaveAsCrossFilesystem {
                from_path: source.to_path_buf(),
                target: target.to_path_buf(),
            });
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        // Windows: compare the first path component (drive letter or
        // UNC server share). This is a deliberately coarse check; the
        // safety net is the rename's `ERROR_NOT_SAME_DEVICE` (17)
        // translation in `is_cross_device_error`.
        let src_root = source.components().next();
        let dst_root = target.components().next();
        if src_root != dst_root {
            return Err(WalletFileError::SaveAsCrossFilesystem {
                from_path: source.to_path_buf(),
                target: target.to_path_buf(),
            });
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        // Unknown platform: skip pre-flight; rely on the `EXDEV`
        // translation in `is_cross_device_error` after the rename
        // attempt.
        let _ = (source, target);
        Ok(())
    }
}

/// Translate a `rename(2)` `io::Error` into the cross-filesystem
/// signal. POSIX `EXDEV` is `18` on Linux/macOS/FreeBSD; Windows
/// `ERROR_NOT_SAME_DEVICE` is `17`. The standard library does not yet
/// stabilize a portable `io::ErrorKind::CrossesDevices`, so we match
/// `raw_os_error()` directly.
fn is_cross_device_error(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        // `EXDEV = 18` on every Unix we support (Linux, macOS, FreeBSD).
        e.raw_os_error() == Some(18)
    }
    #[cfg(windows)]
    {
        // `ERROR_NOT_SAME_DEVICE = 17`.
        e.raw_os_error() == Some(17)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

// A group wallet's handle (R-30): a child module, for the keys-file wrapper
// and the helpers it shares with the solo handle.
#[path = "group_wallet_file.rs"]
mod group_wallet_file;
pub use group_wallet_file::{GroupCreateParams, GroupOpenOutcome, GroupWalletFile};

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_engine_state::WalletLedger;

    /// Build a reasonable `CreateParams`-input bundle. `master_seed` is
    /// arbitrary bytes: the envelope layer does not interpret the FULL
    /// capability content beyond its length, so this is sufficient for
    /// orchestrator-level tests. End-to-end cryptographic correctness
    /// is covered by the envelope's own tests.
    struct Fixture {
        master_seed: [u8; 32],
        address: [u8; EXPECTED_CLASSICAL_ADDRESS_BYTES],
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                master_seed: [0x11; 32],
                address: {
                    let mut a = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
                    a[0] = 0x01; // version byte
                    a
                },
            }
        }

        fn capability(&self) -> CapabilityContent<'_> {
            CapabilityContent::Full {
                seed: &self.master_seed,
            }
        }

        fn fast_kdf() -> KdfParams {
            // KAT-profile Argon2id: 256 KiB, t=1, p=1. Production
            // wallets use the defaults; this shaves ~1s/test.
            KdfParams {
                m_log2: 0x08,
                t: 1,
                p: 1,
            }
        }
    }

    /// Default network used by every test that does not exercise the
    /// network-binding logic directly. Kept as a module-level `const`
    /// so a sweep over all tests reveals exactly which ones care about
    /// the value (grep for `TEST_NETWORK`).
    const TEST_NETWORK: Network = Network::Testnet;

    fn make_params<'a>(
        fx: &'a Fixture,
        base: &'a Path,
        password: &'a [u8],
        ledger: &'a WalletLedger,
        cap: &'a CapabilityContent<'a>,
    ) -> CreateParams<'a> {
        CreateParams {
            base_path: base,
            password,
            network: TEST_NETWORK,
            capability: cap,
            creation_timestamp: 0x6000_0000,
            restore_height_hint: 0,
            expected_classical_address: &fx.address,
            kdf: Fixture::fast_kdf(),
            initial_ledger: ledger,
        }
    }

    #[test]
    fn create_clears_a_stale_orphaned_pscan_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        // An orphaned `.wallet.pscan` from a prior wallet deleted at this base path
        // (its `.wallet.keys` is gone, so `create` proceeds past the keys guard).
        let pscan = pscan_state_path_from(&base);
        std::fs::write(&pscan, b"stale orphaned pscan bytes").unwrap();
        assert!(pscan.exists(), "precondition: stale .wallet.pscan present");

        let handle = {
            let params = make_params(&fx, &base, b"correct horse battery staple", &ledger, &cap);
            WalletFile::create(&params).expect("create must succeed over a stale .wallet.pscan")
        };

        // The orphan (sealed under the old wallet's keys, unreadable here) is cleared
        // so the fresh wallet starts in a consistent "never scanned as P" state.
        assert!(
            !pscan.exists(),
            "create must remove an orphaned .wallet.pscan for a clean-slate wallet"
        );
        drop(handle);
    }

    #[test]
    fn create_open_roundtrip_empty_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"correct horse battery staple", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        // Drop the handle so the keys-file lock is released for open.
        drop(handle);

        let (handle2, outcome) = WalletFile::open(
            &base,
            b"correct horse battery staple",
            TEST_NETWORK,
            SafetyOverrides::none(),
        )
        .expect("open");
        assert_eq!(handle2.keys_path(), keys_path_from(&base));
        assert_eq!(handle2.state_path(), state_path_from(&base));
        assert!(
            !outcome.is_lost(),
            "fresh create→open must go through StateLoaded"
        );
        let ledger2 = outcome.into_ledger();
        assert_eq!(ledger2.format_version, ledger.format_version);
        assert_eq!(ledger2.ledger.block_version, ledger.ledger.block_version);
    }

    #[test]
    fn save_state_is_idempotent_across_handles() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();
        handle.save_state(&wk, &ledger).expect("save1");
        handle.save_state(&wk, &ledger).expect("save2");
        drop(handle);

        let (_, outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");
        let ledger_back = outcome.into_ledger();
        assert_eq!(ledger_back.format_version, ledger.format_version);
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .expect("the file")
            .permissions()
            .mode()
            & 0o7777
    }

    #[cfg(unix)]
    fn loosen(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o664)).expect("chmod");
    }

    /// A wallet whose files other accounts can read (an earlier build made
    /// its curve-tree store at the umask's mode; a copy took its tool's)
    /// has every one of them its account's alone after an open, and opens.
    /// Red edit: drop the `keep_family_private` call from `open`, and each
    /// file keeps mode `0664`.
    #[cfg(unix)]
    #[test]
    fn an_open_makes_a_loose_wallets_files_its_accounts_alone() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        drop(WalletFile::create(&params).expect("create"));
        let store = crate::paths::curve_tree_store_path_from(&base);
        std::fs::write(&store, b"a store an earlier build made").expect("write");
        let files = [state_path_from(&base), keys_path_from(&base), store];
        for file in &files {
            loosen(file);
        }

        let (_, outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");

        assert!(!outcome.is_lost(), "the state file is read as it was");
        for file in &files {
            assert_eq!(mode_of(file), 0o600, "{}", file.display());
        }
    }

    /// A wrong password still leaves the files private: the sweep runs
    /// before the password is tried, so no failed open leaves a loose file
    /// as it found it.
    #[cfg(unix)]
    #[test]
    fn an_open_with_a_wrong_password_still_tightens_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        drop(WalletFile::create(&params).expect("create"));
        loosen(&keys_path_from(&base));

        assert!(WalletFile::open(&base, b"not it", TEST_NETWORK, SafetyOverrides::none()).is_err());

        assert_eq!(mode_of(&keys_path_from(&base)), 0o600);
    }

    /// A link at one of the wallet's file names refuses the open by the
    /// file's kind, changes nothing the link points to, and holds no lock
    /// afterwards: with the link gone the wallet opens.
    #[cfg(unix)]
    #[test]
    fn an_open_refuses_a_wallet_one_of_whose_files_is_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        drop(WalletFile::create(&params).expect("create"));
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"somebody's").expect("write");
        loosen(&elsewhere);
        let link = crate::paths::curve_tree_store_path_from(&base);
        std::os::unix::fs::symlink(&elsewhere, &link).expect("a link");

        let refused = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
            .map(drop)
            .expect_err("a link is refused");

        assert!(
            matches!(
                refused,
                WalletFileError::NotPrivate {
                    file: crate::FamilyFile::CurveTree,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(mode_of(&elsewhere), 0o664);
        std::fs::remove_file(&link).expect("remove the link");
        WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
            .expect("the refusal held no lock");
    }

    /// A keys file other accounts can read and its owner cannot write (a
    /// copy from read-only media arrives so) is made private before the
    /// lock opens it for writing, and the wallet opens. Red edit: drop the
    /// `keep_keys_file_private` call from `open`, and the open fails at the
    /// lock with the file still mode `0444`.
    #[cfg(unix)]
    #[test]
    fn an_open_tightens_a_keys_file_its_owner_cannot_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        drop(WalletFile::create(&params).expect("create"));
        let keys = keys_path_from(&base);
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o444)).expect("chmod");

        WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");

        assert_eq!(mode_of(&keys), 0o600);
    }

    /// A link at the keys file's name is refused as the keys file before
    /// anything opens it. The file it points to is held locked here, as a
    /// wallet open elsewhere holds its keys file: an open that followed the
    /// link would answer that the wallet is open already. A link that
    /// points nowhere is the same refusal, not a missing file. Red edit:
    /// drop the `keep_keys_file_private` call from `open` and the
    /// `refuse_link` from the lock's open, and the first open answers
    /// `AlreadyLocked` and the second an I/O error.
    #[cfg(unix)]
    #[test]
    fn an_open_refuses_a_link_at_the_keys_name_and_never_follows_it() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        drop(WalletFile::create(&params).expect("create"));
        let keys = keys_path_from(&base);
        let elsewhere = dir.path().join("elsewhere.keys");
        // A copy, so no rename is needed: the name then becomes the link.
        std::fs::copy(&keys, &elsewhere).expect("copy");
        std::fs::remove_file(&keys).expect("remove");
        std::os::unix::fs::symlink(&elsewhere, &keys).expect("a link");
        let held = KeysFileLock::acquire(&elsewhere).expect("the target, locked");

        for target in ["a locked file", "nothing"] {
            let refused = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
                .map(drop)
                .expect_err("a link is refused");
            assert!(
                matches!(
                    refused,
                    WalletFileError::NotPrivate {
                        file: crate::FamilyFile::Keys,
                        cause: shekyl_os_account::private_file::KeepError::NotPlain,
                    }
                ),
                "a link to {target}: {refused:?}"
            );
            // The second pass: the same link, now pointing nowhere.
            if elsewhere.exists() {
                std::fs::remove_file(&elsewhere).expect("remove the target");
            }
        }
        drop(held);
    }

    /// A new wallet's name can have files under it already, an earlier
    /// wallet's store among them. A create makes them private, and one it
    /// cannot make private refuses before the keys file is written, so the
    /// name can be created once the file is dealt with.
    #[cfg(unix)]
    #[test]
    fn a_create_tightens_what_was_under_the_name_and_a_refusal_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let store = crate::paths::curve_tree_store_path_from(&base);
        let link = crate::paths::p_store_path_from(&base);
        std::fs::write(&store, b"an earlier wallet's store").expect("write");
        loosen(&store);
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).expect("a link");

        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        let refused = WalletFile::create(&params)
            .map(drop)
            .expect_err("a link is refused");
        assert!(
            matches!(
                refused,
                WalletFileError::NotPrivate {
                    file: crate::FamilyFile::PStore,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(!keys_path_from(&base).exists(), "no keys file was written");

        std::fs::remove_file(&link).expect("remove the link");
        drop(WalletFile::create(&params).expect("create"));
        assert_eq!(mode_of(&store), 0o600);
    }

    /// A ledger that differs from [`WalletLedger::empty`] by one stopped
    /// slot, to tell two saves apart on disk.
    fn ledger_with_stopped_slot(slot: u32) -> WalletLedger {
        let mut ledger = WalletLedger::empty();
        ledger.staking.stopped_slots.insert(slot);
        ledger
    }

    fn reopened_ledger(base: &Path) -> WalletLedger {
        let (_, outcome) =
            WalletFile::open(base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");
        assert!(!outcome.is_lost(), "the state file is there");
        outcome.into_ledger()
    }

    /// A chunk is sealed, a send saves its record and broadcasts, then the
    /// chunk's write runs: the send's record stays on disk. Red edit: drop
    /// the number check in `SealedStateFile::write`.
    #[test]
    fn a_seal_written_after_a_later_save_does_not_undo_it() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let older = WalletLedger::empty();
        let newer = ledger_with_stopped_slot(7);

        let handle =
            WalletFile::create(&make_params(&fx, &base, b"pw", &older, &cap)).expect("create");
        let wk = *handle.session_wrap_key_region_2();
        let sealed = handle.seal_ledger(&wk, &older).expect("seal the chunk");
        handle.save_state(&wk, &newer).expect("save the send");
        let late = sealed.write().expect("the chunk's write");
        assert!(matches!(late, StateWrite::Superseded), "{late:?}");
        drop(handle);

        assert_eq!(
            reopened_ledger(&base).staking.stopped_slots,
            newer.staking.stopped_slots,
            "the later save is what the next open reads"
        );
    }

    /// A seal nothing has overtaken is written, and so is one sealed after
    /// another save. Red edit: refuse every seal in `SealedStateFile::write`.
    #[test]
    fn a_seal_that_is_still_the_newest_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let older = WalletLedger::empty();
        let newer = ledger_with_stopped_slot(7);

        let handle =
            WalletFile::create(&make_params(&fx, &base, b"pw", &older, &cap)).expect("create");
        let wk = *handle.session_wrap_key_region_2();
        handle.save_state(&wk, &older).expect("an earlier save");
        let sealed = handle.seal_ledger(&wk, &newer).expect("seal");
        let written = sealed.write().expect("write");
        assert!(matches!(written, StateWrite::Written(_)), "{written:?}");
        drop(handle);

        assert_eq!(
            reopened_ledger(&base).staking.stopped_slots,
            newer.staking.stopped_slots
        );
    }

    /// A save that failed left the older file in place, so it overtakes
    /// nothing: a seal made before it is still written. Red edit: move
    /// `on_disk` before the write in `WalletFileState::replace`.
    #[test]
    fn a_failed_save_does_not_supersede_an_earlier_seal() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let kept = ledger_with_stopped_slot(7);

        let handle = WalletFile::create(&make_params(
            &fx,
            &base,
            b"pw",
            &WalletLedger::empty(),
            &cap,
        ))
        .expect("create");
        let wk = *handle.session_wrap_key_region_2();
        let sealed = handle.seal_ledger(&wk, &kept).expect("seal");
        // A directory where the staged file goes: the save cannot stage.
        let staged = shekyl_os_account::private_file::staged_path(handle.state_path());
        std::fs::create_dir(&staged).expect("block the staged file");
        handle
            .save_state(&wk, &ledger_with_stopped_slot(8))
            .expect_err("the save cannot stage its file");
        std::fs::remove_dir(&staged).expect("unblock the staged file");
        let written = sealed.write().expect("write");
        assert!(matches!(written, StateWrite::Written(_)), "{written:?}");
        drop(handle);

        assert_eq!(
            reopened_ledger(&base).staking.stopped_slots,
            kept.staking.stopped_slots
        );
    }

    /// A seal made before the wallet moved does not bring the old path's
    /// state file back. Red edit: write `save_as`'s state file without
    /// `WalletFileState::replace`.
    #[test]
    fn a_seal_made_before_save_as_is_not_written_at_the_old_path() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let moved = dir.path().join("y.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let older = WalletLedger::empty();
        let newer = ledger_with_stopped_slot(7);

        let mut handle =
            WalletFile::create(&make_params(&fx, &base, b"pw", &older, &cap)).expect("create");
        let wk = *handle.session_wrap_key_region_2();
        let sealed = handle.seal_ledger(&wk, &older).expect("seal");
        handle.save_as(&moved, b"pw", &newer).expect("move");
        let late = sealed.write().expect("the late write");
        assert!(matches!(late, StateWrite::Superseded), "{late:?}");
        assert!(!state_path_from(&base).exists(), "nothing at the old path");
        drop(handle);

        assert_eq!(
            reopened_ledger(&moved).staking.stopped_slots,
            newer.staking.stopped_slots
        );
    }

    /// The wallet cannot be opened again while a seal of it is unwritten:
    /// the next handle numbers its own seals, so it could not refuse this
    /// one. Red edit: drop the shared state from `SealedStateFile`.
    #[test]
    fn an_unwritten_seal_keeps_the_wallet_locked() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle =
            WalletFile::create(&make_params(&fx, &base, b"pw", &ledger, &cap)).expect("create");
        let wk = *handle.session_wrap_key_region_2();
        let sealed = handle.seal_ledger(&wk, &ledger).expect("seal");
        drop(handle);
        let refused = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none());
        assert!(
            matches!(refused, Err(WalletFileError::AlreadyLocked { .. })),
            "the unwritten seal holds the keys-file lock"
        );
        sealed.write().expect("write");
        reopened_ledger(&base);
    }

    #[test]
    fn pscan_state_seals_and_opens_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();

        // A wallet that never scanned as P ⇒ no .wallet.pscan ⇒ None, not error.
        assert!(
            handle
                .open_pscan_state(&wk)
                .expect("open absent pscan")
                .is_none(),
            "absent .wallet.pscan must be None"
        );

        // Seal an opaque P-state body (the engine owns postcard); read it back.
        let body = b"opaque-postcard-pscan-state".to_vec();
        handle.save_pscan_state(&wk, &body).expect("save pscan");
        let back = handle
            .open_pscan_state(&wk)
            .expect("open pscan")
            .expect("present");
        assert_eq!(back, body, ".wallet.pscan round-trips the sealed body");

        // It is a distinct sibling file, not the principal state file.
        assert_eq!(handle.pscan_path(), pscan_state_path_from(&base));
        assert_ne!(handle.pscan_path(), handle.state_path());
        assert!(handle.pscan_path().exists());
    }

    #[test]
    fn pscan_loader_refuses_a_swapped_principal_state_file() {
        // A `.wallet` (kind 0x01) dropped into the `.wallet.pscan` slot decrypts
        // under the same region-2 key but must be refused on the kind byte — the
        // swap-detection guard.
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();
        std::fs::copy(handle.state_path(), handle.pscan_path()).expect("copy principal → pscan");

        let err = handle
            .open_pscan_state(&wk)
            .expect_err("a swapped principal state file must be refused");
        assert!(
            matches!(
                err,
                WalletFileError::UnexpectedPayloadKind {
                    expected: 0x02,
                    got: 0x01
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn pending_posts_seal_and_open_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();

        // A wallet that never assembled a bond post ⇒ no .wallet.pending ⇒ None.
        assert!(
            handle
                .open_pending_posts(&wk)
                .expect("open absent pending")
                .is_none(),
            "absent .wallet.pending must be None"
        );

        // Seal an opaque pending-post body (the engine owns postcard); read back.
        let body = b"opaque-postcard-pending-post-block".to_vec();
        handle.save_pending_posts(&wk, &body).expect("save pending");
        let back = handle
            .open_pending_posts(&wk)
            .expect("open pending")
            .expect("present");
        assert_eq!(back, body, ".wallet.pending round-trips the sealed body");

        // Distinct sibling of both the principal state and the pscan seal.
        assert_eq!(handle.pending_path(), pending_post_path_from(&base));
        assert_ne!(handle.pending_path(), handle.state_path());
        assert_ne!(handle.pending_path(), handle.pscan_path());
        assert!(handle.pending_path().exists());
    }

    #[test]
    fn pending_loader_refuses_a_swapped_pscan_file() {
        // A `.wallet.pscan` (kind 0x02) dropped into the `.wallet.pending` slot
        // decrypts under the same region-2 key but must be refused on the kind
        // byte — the sibling-swap guard.
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();
        handle
            .save_pscan_state(&wk, b"pscan-body")
            .expect("save pscan");
        std::fs::copy(handle.pscan_path(), handle.pending_path()).expect("copy pscan → pending");

        let err = handle
            .open_pending_posts(&wk)
            .expect_err("a swapped pscan file must be refused");
        assert!(
            matches!(
                err,
                WalletFileError::UnexpectedPayloadKind {
                    expected: 0x03,
                    got: 0x02
                }
            ),
            "got {err:?}"
        );
    }

    /// A removed pending file is gone, reads as none, and can be written
    /// again; removing it twice is the same answer.
    #[test]
    fn a_removed_pending_file_reads_as_none_and_can_be_saved_again() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();
        handle.save_pending_posts(&wk, b"live").expect("save");
        for _ in 0..2 {
            assert!(matches!(
                handle.remove_pending_posts().expect("remove"),
                Durability::Confirmed
            ));
            assert!(!handle.pending_path().exists());
            assert!(handle.open_pending_posts(&wk).expect("open").is_none());
        }
        handle
            .save_pending_posts(&wk, b"live again")
            .expect("save again");
        assert_eq!(
            handle.open_pending_posts(&wk).expect("open").as_deref(),
            Some(b"live again".as_slice())
        );
    }

    /// The endings' file round-trips beside the pending one, and neither
    /// loads in the other's place.
    #[test]
    fn staking_outcomes_round_trip_and_refuse_a_swapped_pending_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let wk = *handle.session_wrap_key_region_2();
        assert!(handle.open_staking_outcomes(&wk).expect("open").is_none());

        handle.save_staking_outcomes(&wk, b"ends").expect("save");
        assert_eq!(
            handle.staking_outcomes_path(),
            staking_outcomes_path_from(&base)
        );
        assert_eq!(
            handle.open_staking_outcomes(&wk).expect("open").as_deref(),
            Some(b"ends".as_slice())
        );
        assert!(!handle.pending_path().exists());

        handle.save_pending_posts(&wk, b"live").expect("save");
        std::fs::copy(handle.pending_path(), handle.staking_outcomes_path()).expect("swap");
        assert!(matches!(
            handle.open_staking_outcomes(&wk),
            Err(WalletFileError::UnexpectedPayloadKind {
                expected: 0x06,
                got: 0x03
            })
        ));

        handle.remove_staking_outcomes().expect("remove");
        assert!(handle.open_staking_outcomes(&wk).expect("open").is_none());
    }

    #[test]
    fn create_clears_a_stale_orphaned_pending_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        // An orphaned `.wallet.pending` from a prior wallet deleted at this
        // base path — sealed under keys the new wallet can never derive.
        let pending = pending_post_path_from(&base);
        std::fs::write(&pending, b"stale orphaned pending bytes").unwrap();
        let outcomes = staking_outcomes_path_from(&base);
        std::fs::write(&outcomes, b"stale orphaned endings").unwrap();
        assert!(
            pending.exists(),
            "precondition: stale .wallet.pending present"
        );

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create must succeed over a stale .wallet.pending")
        };
        let _ = handle;
        assert!(
            !pending.exists(),
            "create must remove an orphaned .wallet.pending for a clean-slate wallet"
        );
        assert!(!outcomes.exists(), "and an orphaned .wallet.outcomes");
    }

    #[test]
    fn save_state_never_rewrites_keys_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let keys_path = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let handle = WalletFile::create(&params).expect("create");
            handle.keys_path().to_path_buf()
        };

        // Both reads happen with NO wallet handle open, and that is the whole
        // shape of this oracle. The keys-file lock is mandatory on Windows
        // (`LockFileEx` covers byte 0), so `std::fs::read` on the path while a
        // handle is live fails with `ERROR_LOCK_VIOLATION` — the platform fact
        // pinned by `lock::tests::path_read_while_locked_is_platform_dependent`.
        // Reading the handle's cached envelope instead would be worse than
        // wrong: it would make this test blind to exactly the on-disk rewrite
        // it exists to detect. So the handle is closed around each read.
        //
        // Re-opening between them is sound because `open` only *reads* the
        // keys file (`KeysFileLock::acquire_and_read`); its sole writers are
        // `create`, `rotate_password` and `save_as`.
        let keys_before = std::fs::read(&keys_path).expect("read .wallet.keys unlocked");

        let (handle, _) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("reopen");
        let wk = *handle.session_wrap_key_region_2();
        for _ in 0..8 {
            handle.save_state(&wk, &ledger).expect("save");
        }
        drop(handle);

        let keys_after = std::fs::read(&keys_path).expect("read .wallet.keys unlocked");
        assert_eq!(
            keys_before, keys_after,
            "`.wallet.keys` bytes MUST be byte-identical across auto-saves"
        );
    }

    #[test]
    fn rotate_password_preserves_region1_and_state() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let (keys_path, state_path) = {
            let params = make_params(&fx, &base, b"old", &ledger, &cap);
            let handle = WalletFile::create(&params).expect("create");
            (
                handle.keys_path().to_path_buf(),
                handle.state_path().to_path_buf(),
            )
        };

        // Read with no handle open — see `save_state_never_rewrites_keys_file`
        // for why the cached envelope is not an acceptable substitute here.
        let state_before = std::fs::read(&state_path).expect("read .wallet unlocked");
        let keys_before = std::fs::read(&keys_path).expect("read .wallet.keys unlocked");

        let (handle, _) =
            WalletFile::open(&base, b"old", TEST_NETWORK, SafetyOverrides::none()).expect("reopen");
        handle
            .rotate_password(b"old", b"new", None)
            .expect("rotate");
        drop(handle);

        let keys_after = std::fs::read(&keys_path).expect("read .wallet.keys unlocked");
        let state_after = std::fs::read(&state_path).expect("read .wallet unlocked");

        // Wrap layer changes; region 1 (nonce + ct + tag) stays.
        assert_ne!(
            &keys_before[30..54],
            &keys_after[30..54],
            "wrap_nonce/wrap_ct must change on rotation"
        );
        assert_eq!(
            &keys_before[102..],
            &keys_after[102..],
            "region 1 (nonce + ct + tag) must be byte-identical after rotation"
        );
        assert_eq!(
            state_before, state_after,
            "`.wallet` must be untouched by rotation"
        );

        // The write-holding handle was already dropped above, for the read.
        // Old password now rejected.
        assert!(WalletFile::open(&base, b"old", TEST_NETWORK, SafetyOverrides::none()).is_err());
        // New password works.
        let (_, _) = WalletFile::open(&base, b"new", TEST_NETWORK, SafetyOverrides::none())
            .expect("open-with-new-pw");
    }

    /// The envelope snapshot answers from the bytes the open handle holds:
    /// the open password passes, a wrong one is the envelope error `open`
    /// gives (the RPC maps it to `InvalidPassword`), and a snapshot taken
    /// after a rotation moves the answer with it, without a reopen — while
    /// the snapshot taken before it still answers for the old password,
    /// which is what "point in time" means. No path is involved, so there
    /// is no second handle to collide with the mandatory lock on Windows;
    /// that property is the signature's, not something this Linux-run test
    /// observes — the first version read the path and was found by the
    /// Windows scouting run, not by a test. The edit that turns this red
    /// is `rotate_password` not updating the cached bytes.
    #[test]
    fn sealed_keys_envelope_verifies_through_the_open_handle() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let handle = {
            let params = make_params(&fx, &base, b"old", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };

        let before = handle.sealed_keys_envelope();
        before
            .verify_password(b"old")
            .expect("the open password verifies");
        assert!(
            matches!(
                before.verify_password(b"wrong"),
                Err(WalletFileError::Envelope(_))
            ),
            "a wrong password must be the envelope error the RPC maps to InvalidPassword"
        );

        handle
            .rotate_password(b"old", b"new", None)
            .expect("rotate");
        let after = handle.sealed_keys_envelope();
        after
            .verify_password(b"new")
            .expect("the rotated password verifies through the same handle");
        assert!(
            matches!(
                after.verify_password(b"old"),
                Err(WalletFileError::Envelope(_))
            ),
            "the pre-rotation password must no longer verify"
        );
        before
            .verify_password(b"old")
            .expect("a snapshot is a point in time: the earlier one still answers for then");
    }

    /// A missing directory is named as such, before anything is written —
    /// not the `NotFound` of whichever write runs first.
    #[test]
    fn create_into_a_missing_directory_is_directory_missing() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent");
        let base = absent.join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        match WalletFile::create(&params) {
            Err(WalletFileError::DirectoryMissing { dir: named }) => assert_eq!(named, absent),
            other => panic!("expected DirectoryMissing, got {other:?}"),
        }
        assert!(!absent.exists(), "nothing was created");
    }

    /// A file where the wallet directory should be is not "missing": it is
    /// there, and nothing can be created inside it.
    #[test]
    fn create_under_a_file_is_not_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let occupied = dir.path().join("occupied");
        std::fs::write(&occupied, b"not a directory").unwrap();
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let base = occupied.join("x.wallet");
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        match WalletFile::create(&params) {
            Err(WalletFileError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NotADirectory);
            }
            other => panic!("expected Io(NotADirectory), got {other:?}"),
        }
    }

    /// A directory that cannot be read keeps its own cause — the remedy is
    /// permissions, not creating a directory that exists.
    #[cfg(unix)]
    #[test]
    fn create_under_an_unreadable_directory_keeps_the_permission_cause() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A superuser reads through any mode bits; the refusal cannot be
        // staged there, so the test asserts only where it can.
        let probe = std::fs::metadata(locked.join("inner"));
        let staged = matches!(&probe, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied);
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let base = locked.join("inner").join("x.wallet");
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        let outcome = WalletFile::create(&params);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if staged {
            match outcome {
                Err(WalletFileError::Io(e)) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
                }
                other => panic!("expected Io(PermissionDenied), got {other:?}"),
            }
        }
    }

    #[test]
    fn create_refuses_existing_keys_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create1");
        }
        let params = make_params(&fx, &base, b"pw", &ledger, &cap);
        let err = WalletFile::create(&params).expect_err("create2 must refuse");
        match err {
            WalletFileError::KeysFileAlreadyExists { path } => {
                assert_eq!(path, keys_path_from(&base));
            }
            other => panic!("expected KeysFileAlreadyExists, got {other:?}"),
        }
    }

    #[test]
    fn lock_is_released_on_handle_drop() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let _h = WalletFile::create(&params).expect("create");
        }
        // Handle dropped; lock released. Re-open must succeed.
        let (_, _) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("reopen");
    }

    #[test]
    fn second_open_while_first_holds_lock_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let _first = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        let err = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
            .expect_err("second open must fail");
        match err {
            WalletFileError::AlreadyLocked { path } => {
                assert_eq!(path, keys_path_from(&base));
            }
            other => panic!("expected AlreadyLocked, got {other:?}"),
        }
    }

    /// The lock must follow the keys file across a password rotation: the
    /// rotation replaces the inode at the path (tmp → fsync → rename), and
    /// a lock left on the old inode guards nothing once the path names a
    /// new one — a second `open` would succeed and two handles would mutate
    /// one wallet. The staged file is therefore locked before it is renamed
    /// into place. Observed red before that fix: the second open succeeded.
    /// The edit that turns this red again is locking after the rename (or
    /// not at all) in `rotate_password`.
    #[test]
    fn second_open_after_rotation_is_still_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        let handle = {
            let params = make_params(&fx, &base, b"old", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        handle
            .rotate_password(b"old", b"new", None)
            .expect("rotate");

        let err = WalletFile::open(&base, b"new", TEST_NETWORK, SafetyOverrides::none())
            .expect_err("a second open after rotation must still be refused");
        assert!(
            matches!(err, WalletFileError::AlreadyLocked { .. }),
            "expected AlreadyLocked after rotation, got {err:?}"
        );

        drop(handle);
        let (_, _) = WalletFile::open(&base, b"new", TEST_NETWORK, SafetyOverrides::none())
            .expect("once the first handle drops, the rotated wallet opens");
    }

    /// Recovery path per spec §4.5: `.wallet.keys` is intact but
    /// `.wallet` is missing. We should return `StateLost` with a
    /// fresh empty ledger whose `restore_from_height` matches the
    /// keys-file's `restore_height_hint` (widened u32→u64).
    #[test]
    fn open_with_missing_state_returns_lost() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        const RESTORE_HINT: u32 = 1_234_567;
        {
            let mut params = make_params(&fx, &base, b"pw", &ledger, &cap);
            params.restore_height_hint = RESTORE_HINT;
            let _h = WalletFile::create(&params).expect("create");
        }
        // Kill the state file; keys file remains.
        let state_path = state_path_from(&base);
        std::fs::remove_file(&state_path).expect("remove .wallet");
        assert!(keys_path_from(&base).exists(), "keys file must still exist");
        assert!(!state_path.exists(), ".wallet must be gone");

        let (_handle, outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");
        match outcome {
            OpenOutcome::StateLost {
                ledger,
                restore_from_height,
            } => {
                assert_eq!(restore_from_height, u64::from(RESTORE_HINT));
                assert_eq!(
                    ledger.sync_state.restore_from_height,
                    BlockHeight::from_raw(u64::from(RESTORE_HINT)),
                    "fresh ledger must inherit restore_height_hint from keys file"
                );
                // Fresh ledger: no transfers, no tx_meta, no bookkeeping.
                assert!(ledger.ledger.transfers.is_empty());
                assert!(ledger.tx_meta.tx_keys.is_empty());
                assert!(ledger.bookkeeping.primary_label.is_none());
            }
            OpenOutcome::StateLoaded(_) => panic!("expected StateLost for missing .wallet"),
        }
    }

    /// After a rescan-recovery open, calling `save_state` must
    /// successfully write a fresh `.wallet`, which is then readable on
    /// the next open as a normal `StateLoaded`.
    #[test]
    fn save_after_state_lost_persists_and_reopens_as_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let _h = WalletFile::create(&params).expect("create");
        }
        std::fs::remove_file(state_path_from(&base)).expect("remove .wallet");

        let rebuilt = {
            let (handle, outcome) =
                WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
                    .expect("open-lost");
            assert!(outcome.is_lost());
            let ledger = outcome.into_ledger();
            let wk = *handle.session_wrap_key_region_2();
            handle.save_state(&wk, &ledger).expect("save");
            ledger
        };

        let (_handle, outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
                .expect("open-loaded");
        assert!(!outcome.is_lost(), "after save, open must see StateLoaded");
        let reloaded = outcome.into_ledger();
        assert_eq!(reloaded.format_version, rebuilt.format_version);
        assert_eq!(
            reloaded.sync_state.restore_from_height,
            rebuilt.sync_state.restore_from_height,
        );
    }

    /// A truncated `.wallet` (exists but too short for the envelope
    /// header) is **not** treated as a recovery trigger in 2i-happy.
    /// The envelope's `TooShort` error is surfaced loudly so the user
    /// can decide whether this is a mid-write crash (spec §4.4, which
    /// 2i-errors may decide to auto-recover) or disk corruption. This
    /// test pins the current conservative policy.
    #[test]
    fn truncated_state_file_refuses_not_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let _h = WalletFile::create(&params).expect("create");
        }
        std::fs::write(state_path_from(&base), b"\x00\x00\x00").expect("truncate .wallet");

        let err = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
            .expect_err("must refuse");
        match err {
            WalletFileError::Envelope(_) => { /* expected: TooShort / BadMagic surfaced */ }
            other => panic!(
                "expected Envelope refusal on truncated .wallet, got {other:?} \
                 (recovery policy must not silently swallow tampered/corrupt bytes)"
            ),
        }
    }

    /// 2i-errors / pre-v1 refusal: a file at the keys path whose bytes
    /// don't start with `SHEKYLWT` must surface the envelope's
    /// `BadMagic` unchanged. Callers below the handle (FFI, C++ glue)
    /// rely on this one-to-one mapping to render a "this is not a
    /// Shekyl v1 wallet" message rather than masking it as a generic
    /// I/O error.
    #[test]
    fn open_refuses_non_shekyl_magic() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("garbage.wallet");
        // Write a wrong-magic file at the keys path long enough to
        // clear the envelope's `expect_at_least(OFF_REGION1_CT)`
        // length-floor check, so the failure path we exercise here is
        // specifically the magic check ("this file is well-sized but
        // is not a Shekyl v1 wallet") and not a generic TooShort on
        // an obviously-truncated input. 512 bytes is well past
        // `OFF_REGION1_CT`.
        let mut garbage = vec![0u8; 512];
        garbage[..8].copy_from_slice(b"NOTSHEKY");
        std::fs::write(keys_path_from(&base), &garbage).expect("write garbage keys file");

        let err = WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none())
            .expect_err("non-Shekyl magic must be refused");
        match err {
            WalletFileError::Envelope(e) => {
                // Envelope crate's error taxonomy: `BadMagic` is the
                // canonical "this is not a Shekyl v1 wallet" signal.
                // We match on the Display string rather than the enum
                // to avoid coupling this crate's tests to every
                // future variant of `WalletEnvelopeError`.
                let msg = e.to_string();
                assert!(
                    msg.contains("magic"),
                    "expected envelope error to mention magic mismatch, got: {msg}"
                );
            }
            other => panic!("expected Envelope(BadMagic), got {other:?}"),
        }
    }

    /// 2i-errors / network-mismatch: a keys file created on one
    /// network must be refused when `open` is called with any other
    /// network, **before** `.wallet` is touched (so a cross-chain
    /// `.wallet` cannot be even speculatively considered).
    #[test]
    fn open_refuses_network_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        // Create bound to Testnet (via `make_params`), then try to
        // open it as Mainnet.
        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            assert_eq!(params.network, Network::Testnet, "fixture precondition");
            let _h = WalletFile::create(&params).expect("create");
        }
        let err = WalletFile::open(&base, b"pw", Network::Mainnet, SafetyOverrides::none())
            .expect_err("mainnet open of testnet wallet must refuse");
        match err {
            WalletFileError::NetworkMismatch { expected, found } => {
                assert_eq!(expected, Network::Mainnet);
                assert_eq!(found, Network::Testnet);
            }
            other => panic!("expected NetworkMismatch, got {other:?}"),
        }
    }

    /// Capability accessor contract: a freshly created wallet exposes
    /// `Capability::Full` (this handle's only capability, rule 23) through the
    /// typed accessor, alongside the other decoded-once metadata.
    #[test]
    fn handle_exposes_capability_and_network() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();

        let handle = {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            WalletFile::create(&params).expect("create")
        };
        assert_eq!(handle.capability(), Capability::Full);
        assert_eq!(handle.network(), TEST_NETWORK);
        assert_eq!(handle.creation_timestamp(), 0x6000_0000);
        assert_eq!(handle.restore_height_hint(), 0);
        assert_eq!(handle.expected_classical_address()[0], 0x01);
    }

    /// 2k.2 contract: when `open` receives `SafetyOverrides::none()`
    /// the handle's `effective_*` accessors must return the network's
    /// hardcoded defaults — i.e. the no-override path is transparent.
    #[test]
    fn open_without_overrides_exposes_network_defaults() {
        use shekyl_engine_state::WalletSafetyConstants;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let _h = WalletFile::create(&params).expect("create");
        }
        let (handle, _outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, SafetyOverrides::none()).expect("open");

        assert_eq!(handle.overrides(), SafetyOverrides::none());
        let k = WalletSafetyConstants::DEFAULTS;
        assert_eq!(handle.effective_max_reorg_depth(), k.max_reorg_depth);
        assert_eq!(handle.effective_skip_to_height(), k.default_skip_to_height);
        assert_eq!(
            handle.effective_refresh_from_block_height(),
            k.default_refresh_from_block_height,
        );
    }

    /// 2k.2 contract: an active override must flow through to the
    /// `effective_*` accessors without affecting any other field, and
    /// must survive beyond the `open` call on the handle. This pins
    /// the "request-scoped but handle-lifetimed" policy documented in
    /// `docs/WALLET_SETTINGS.md` §3 and in the `overrides` module
    /// header.
    #[test]
    fn open_with_overrides_propagates_to_effective_accessors() {
        use shekyl_engine_state::{ReorgDepthOverride, WalletSafetyConstants};
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.wallet");
        let fx = Fixture::new();
        let cap = fx.capability();
        let ledger = WalletLedger::empty();
        {
            let params = make_params(&fx, &base, b"pw", &ledger, &cap);
            let _h = WalletFile::create(&params).expect("create");
        }

        let overrides = SafetyOverrides {
            max_reorg_depth: Some(
                ReorgDepthOverride::new(BlockCount::from_raw(25)).expect("above the lock window"),
            ),
            skip_to_height: Some(12_345),
            refresh_from_block_height: None,
        };
        let (handle, _outcome) =
            WalletFile::open(&base, b"pw", TEST_NETWORK, overrides).expect("open");

        // Overrides survive on the handle.
        assert_eq!(handle.overrides(), overrides);
        // Overridden fields take the override's value.
        assert_eq!(handle.effective_max_reorg_depth(), BlockCount::from_raw(25));
        assert_eq!(
            handle.effective_skip_to_height(),
            BlockHeight::from_raw(12_345)
        );
        // Non-overridden field still reads the network default.
        let k = WalletSafetyConstants::DEFAULTS;
        assert_eq!(
            handle.effective_refresh_from_block_height(),
            k.default_refresh_from_block_height,
        );
    }
}
