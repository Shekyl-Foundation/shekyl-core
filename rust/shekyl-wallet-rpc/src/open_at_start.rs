// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet the server opens at start (`wallet-file` and
//! `wallet-password-file`; `STAKING_WALLET_RESTART.md` SWR-Q1, SWR-Q2).
//!
//! A per-user service runs the server, and the wallet it opens is the one a
//! seed stakes from, so a restart serves again with no one at the keyboard.
//! The open is the `open_wallet` handler's own body
//! ([`crate::lifecycle::open_named`]), run after the listener is bound and
//! before it takes a request: a refused open serves nothing.
//!
//! A refusal of the wallet or its password file ends the process with
//! [`EXIT_WALLET_REFUSED`], from the start and from `config-verify` alike,
//! so the service manager's start limit shows the cause. Whether to try
//! again is the service manager's: a wallet another process holds is
//! refused now and can open on a later try.

use std::path::Path;

use shekyl_daemon_config::exit::EXIT_WALLET_REFUSED;
use shekyl_daemon_config::secret_text::PasswordSource;
use shekyl_engine_file::paths::{keys_path_from, wallet_base_in};

use crate::config::OpenAtStart;
use crate::error::WalletRpcError;
use crate::tenant::TenantState;

/// The wallet named to open at start, or its password file, was refused:
/// the process ends with [`EXIT_WALLET_REFUSED`]. The text says which and
/// why, never the password.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct WalletRefused(String);

impl WalletRefused {
    /// The status the process ends with.
    pub const EXIT: i32 = EXIT_WALLET_REFUSED;
}

/// What `config-verify` can check of the wallet named to open at start
/// without opening it (IG-Q63: the checks a start makes, connecting to
/// nothing and creating nothing): the password file is one only this
/// account can read and holds text, and the wallet's files are there. The
/// password itself, the wallet's network and a lock another process holds
/// are found only by the open, which decrypts and locks.
///
/// `stdin` is not read here: its one line is the start's.
///
/// # Errors
///
/// [`WalletRefused`], naming the option and the file.
pub fn verify(wallet_dir: &Path, open: &OpenAtStart) -> Result<(), WalletRefused> {
    if let PasswordSource::File(_) = &open.password {
        drop(
            open.password
                .read()
                .map_err(|fault| WalletRefused(fault.render()))?,
        );
    }
    let base = wallet_base_in(wallet_dir, &open.name);
    if !keys_path_from(&base).exists() {
        return Err(WalletRefused(format!(
            "wallet-file names {}, whose wallet files are not there",
            base.display()
        )));
    }
    Ok(())
}

/// Read the password and open the wallet as the server's tenant.
///
/// # Errors
///
/// [`WalletRefused`] when the password file or the wallet is refused
/// ([`refuses_the_wallet`]); otherwise the open's own failure, which the
/// process ends with as a runtime failure.
pub(crate) async fn open(
    tenants: &tokio::sync::Mutex<TenantState>,
    open: OpenAtStart,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let OpenAtStart { name, password } = open;
    // One line of standard input blocks; the runtime keeps serving others.
    let password = tokio::task::block_in_place(|| password.read())
        .map_err(|fault| WalletRefused(fault.render()))?;
    match crate::lifecycle::open_named(tenants, name.clone(), password.as_bytes()).await {
        Ok(_) => Ok(()),
        Err(e) if refuses_the_wallet(&e) => {
            Err(Box::new(WalletRefused(format!("wallet-file {name}: {e}"))))
        }
        Err(e) => Err(format!("the wallet {name} could not be opened at start: {e}").into()),
    }
}

/// Whether the open's failure is the wallet's or its password's, which a
/// restart with the same files cannot change, or a lock another process
/// holds. Everything else (the disk, the stake engine, serving's start) is
/// a runtime failure.
fn refuses_the_wallet(e: &WalletRpcError) -> bool {
    matches!(
        e,
        WalletRpcError::WalletFileNotFound
            | WalletRpcError::InvalidPassword
            | WalletRpcError::InvalidParams(_)
            | WalletRpcError::WalletNetworkMismatch { .. }
            | WalletRpcError::WalletLockedElsewhere
            | WalletRpcError::WalletDirMissing
            | WalletRpcError::WalletFileAccessDenied
            | WalletRpcError::WalletFileCorrupt
            | WalletRpcError::WalletFileVersionUnsupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wallet's and its password's failures end the start with the
    /// wallet's status; a fault of the machine does not. Red edit: drop
    /// `InvalidPassword` from the set, and a wrong password reads as a
    /// runtime failure.
    #[test]
    fn a_wallet_refusal_is_told_from_a_runtime_failure() {
        for refused in [
            WalletRpcError::WalletFileNotFound,
            WalletRpcError::InvalidPassword,
            WalletRpcError::WalletLockedElsewhere,
            WalletRpcError::WalletFileCorrupt,
        ] {
            assert!(refuses_the_wallet(&refused), "{refused}");
        }
        for failed in [
            WalletRpcError::WalletFileIoFailed,
            WalletRpcError::InternalError("serving".to_owned()),
        ] {
            assert!(!refuses_the_wallet(&failed), "{failed}");
        }
    }

    /// `config-verify` refuses a wallet whose files are not there and a
    /// password file another account can read, and passes a wallet that is
    /// there with a private password file.
    #[cfg(unix)]
    #[test]
    fn verify_checks_the_password_file_and_the_wallet_without_opening_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = dir.path().join("pw");
        std::fs::write(&pw, "hunter2\n").expect("write");
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let open = OpenAtStart {
            name: "seed".to_owned(),
            password: PasswordSource::File(pw.clone()),
        };

        let missing = verify(dir.path(), &open).expect_err("no wallet files");
        assert!(missing.to_string().contains("seed.wallet"), "{missing}");

        let keys = keys_path_from(&wallet_base_in(dir.path(), "seed"));
        std::fs::write(&keys, b"not read").expect("write");
        verify(dir.path(), &open).expect("a wallet that is there and a private password file");

        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let exposed = verify(dir.path(), &open).expect_err("a password file others can read");
        assert!(
            exposed.to_string().contains("wallet-password-file"),
            "{exposed}"
        );
        assert!(!exposed.to_string().contains("hunter2"), "{exposed}");
    }
}
