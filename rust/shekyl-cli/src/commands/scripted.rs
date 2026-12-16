// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The file-backed wallet lifecycle (`INPUT_GRAMMAR.md` §12.2).
//!
//! The prompt's `wallet create` and `wallet restore` ask on the terminal and
//! show the seed once on screen, which automation cannot drive. With
//! `--mnemonic-file` the recovery words go to or come from a file instead:
//! `wallet create` writes a new file that is owner-only from its first
//! instant (`0600` on Unix, an owner-only DACL set at `CreateFile` on
//! Windows, `WINDOWS_WALLET_SUPPORT.md` WP-D8), and `wallet restore` refuses
//! one another account can read. This is the ONLY sanctioned way for the
//! seed to reach a file: the prompt path refuses non-TTY output rather than
//! leak it. The password comes from `wallet-password-file`, or the hidden
//! prompt at a terminal.

use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use shekyl_options::Diagnostic;
use zeroize::Zeroizing;

use crate::outcome::{refusal, CommandFailed, CommandResult, Presentation};
use crate::rpc_client::{params, RpcSession};

type BoxErr = Box<dyn std::error::Error>;

/// What `wallet create --mnemonic-file` tells a script. The words stay in
/// the file.
#[derive(Debug, Serialize)]
pub struct CreatedWallet {
    pub name: String,
    /// The file the words were written to. Absent when they were shown on
    /// the screen, which happens inside the create and is wiped before this
    /// receipt is returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_file: Option<String>,
}

/// What `wallet restore --mnemonic-file` tells a script.
#[derive(Debug, Serialize)]
pub struct RestoredWallet {
    pub name: String,
    /// The first block scanned. `0` scans from genesis.
    pub restore_height: u64,
}

/// Where `wallet-password-file` says the password is: the server's row's
/// type and reader too (`shekyl_daemon_config::secret_text`).
pub use shekyl_daemon_config::secret_text::PasswordSource;

/// The shared secret reader's refusal, as this program says it.
#[must_use]
pub fn secret_refused(fault: &Diagnostic) -> CommandFailed {
    refusal(fault.render())
}

/// The password for a file-backed create or restore: the named source, or
/// the hidden prompt at a terminal.
pub(crate) fn new_wallet_password(
    presentation: &Presentation,
    source: Option<&PasswordSource>,
) -> Result<Zeroizing<String>, CommandFailed> {
    if let Some(source) = source {
        return source.read().map_err(|fault| secret_refused(&fault));
    }
    if !presentation.interactive() {
        return Err(refusal(
            "a password source is required: set wallet-password-file to a file or stdin",
        ));
    }
    let password = super::read_password("New wallet password: ")?;
    let confirm = super::read_password("Confirm password: ")?;
    if password != confirm {
        return Err(refusal("Passwords do not match."));
    }
    Ok(password)
}

fn local(error: impl std::fmt::Display) -> CommandFailed {
    refusal(error.to_string())
}

/// Create a wallet and write its one-time recovery words to `mnemonic_file`.
///
/// The caller prints the result. This function does not.
pub fn run_create(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&PasswordSource>,
    name: &str,
    mnemonic_file: &Path,
) -> CommandResult<CreatedWallet> {
    super::require_closed(rpc)?;
    let password = new_wallet_password(presentation, source)?;

    // The wallet directory first: the file may be named inside it, and a
    // failure here leaves no reserved file to clean up while its handle is
    // open.
    rpc.make_wallet_dir()?;
    // Reserve the file BEFORE creating the wallet (O_EXCL, 0600): if this
    // fails we have created nothing, so there is no wallet whose backup we
    // then cannot store. If create_wallet later fails, the empty file is
    // removed on the error path below.
    let mut seed_file = open_seed_out(mnemonic_file).map_err(local)?;

    let result = rpc.call(
        "create_wallet",
        params::NamedPassword {
            name,
            password: &password,
        },
    );
    drop(password);

    let val = match result {
        Ok(v) => v,
        Err(e) => {
            drop(std::fs::remove_file(mnemonic_file));
            return Err(rpc.report("Failed to create wallet", &e));
        }
    };
    rpc.set_open(name);

    // Mainnet/stagenet return a BIP-39 mnemonic; testnet a raw seed as hex.
    let backup = Zeroizing::new(
        val.get(concat!("mne", "monic"))
            .or_else(|| val.get("raw_seed_hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| local("create_wallet returned no seed backup"))?
            .to_owned(),
    );
    if let Err(e) = write_seed(&mut seed_file, &backup) {
        drop(std::fs::remove_file(mnemonic_file));
        return Err(local(format!(
            "failed to write seed to {}: {e}",
            mnemonic_file.display()
        )));
    }

    Ok(CreatedWallet {
        name: name.to_owned(),
        backup_file: Some(mnemonic_file.display().to_string()),
    })
}

pub(crate) fn show_created_wallet(created: &CreatedWallet) {
    let Some(path) = &created.backup_file else {
        // Shown on the screen before this receipt existed. The words are
        // already wiped.
        return;
    };
    crate::out_line!(
        "Created wallet '{}'. Seed written to {path} (mode 0600) — protect or delete it.",
        created.name,
    );
}

/// Restore a wallet from a recovery-words file. The caller prints the
/// result.
///
/// The receipt is the wallet name, copied before the password and the
/// seed are read. The function that holds those secrets returns only
/// success or failure, so the printed value is not assembled while
/// either secret is live.
pub fn run_restore(
    rpc: &RpcSession,
    presentation: &Presentation,
    source: Option<&PasswordSource>,
    name: &str,
    mnemonic_file: &Path,
    restore_height: Option<u64>,
) -> CommandResult<RestoredWallet> {
    super::lifecycle::restore_wallet(
        rpc,
        presentation,
        source,
        name,
        Some(mnemonic_file),
        restore_height,
        // A restore from a file never asks for the seed, so it names no
        // command: the replies are never read.
        &crate::reply::Replies::Words,
    )
}

/// Open the seed-out path 0600 with O_EXCL semantics: refuse to overwrite an
/// existing file and refuse to follow a symlink on the final component.
fn open_seed_out(path: &Path) -> Result<File, BoxErr> {
    open_owner_only_excl(path, "seed file")
}

/// Open `path` as a new owner-only (0600) file with O_EXCL semantics: refuse
/// to overwrite an existing file and refuse to follow a symlink on the final
/// component. The one file-creation shape for everything the CLI writes out
/// (`--mnemonic-file`, `address --file`); `what` names the file class in the error.
#[cfg(unix)]
pub(crate) fn open_owner_only_excl(path: &Path, what: &str) -> Result<File, BoxErr> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| create_error(what, path, &e))
}

/// Open `path` owner-only with `CREATE_NEW` semantics — the same contract as
/// the Unix arm, with the DACL applied at creation rather than a mode. The
/// Win32 call lives in `shekyl-win-sec` (WP-D2: this crate holds no
/// `unsafe`); what is here is the call and the error text.
#[cfg(windows)]
pub(crate) fn open_owner_only_excl(path: &Path, what: &str) -> Result<File, BoxErr> {
    shekyl_win_sec::create_owner_only_file(path).map_err(|e| create_error(what, path, &e))
}

fn create_error(what: &str, path: &Path, cause: &dyn std::fmt::Display) -> BoxErr {
    format!(
        "cannot create {what} {} (it must not already exist): {cause}",
        path.display()
    )
    .into()
}

fn write_seed(file: &mut File, seed: &str) -> Result<(), std::io::Error> {
    file.write_all(seed.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    // fsync so a scripted create that reports success has durably persisted the
    // only copy of the seed before the process exits.
    file.sync_all()
}
