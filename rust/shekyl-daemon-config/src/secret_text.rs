// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A secret the wallet binaries read from a file the operator names:
//! `wallet-password-file` and `mnemonic-file` (`INPUT_GRAMMAR.md` §12.2,
//! IG-Q24). `shekyl-cli` and `shekyl-wallet-rpc` read them here, so the
//! two binaries' rows refuse the same files and read the same password
//! from the same bytes.
//!
//! A file is judged by the rule a configuration file holding a secret is
//! judged by ([`crate::file::secret_file_reader`]), through the handle it is
//! then read from, so the file judged is the file read.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use shekyl_options::{Code, Diagnostic, Source};
use zeroize::Zeroizing;

/// The keyword `wallet-password-file` takes for one line of standard input.
pub const PASSWORD_STDIN: &str = "stdin";

/// Who may read a password or recovery-words file, as a refusal names them:
/// the configuration file's rule for a file holding a secret.
#[cfg(unix)]
pub const SECRET_FILE_READERS: &str =
    "this account and root (0600, or 0640 with a group only this account is in)";
/// Who may read a password or recovery-words file, as a refusal names them:
/// the configuration file's rule for a file holding a secret.
#[cfg(windows)]
pub const SECRET_FILE_READERS: &str = "this account, SYSTEM and Administrators";

/// The longest password or recovery-words file read. Recovery words are a
/// few hundred bytes, and a file past this is not one of these.
pub const SECRET_FILE_BYTES_MAX: u64 = 64 * 1024;

/// What standard input is called in a refusal.
const STANDARD_INPUT: &str = "standard input";

/// Where `wallet-password-file` says the password is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordSource {
    /// A file only this account can read.
    File(PathBuf),
    /// One line of standard input.
    Stdin,
}

impl PasswordSource {
    /// Read the password into a wiped buffer. A single trailing newline
    /// (`\n` or `\r\n`) is stripped, the common shape of a piped line or of
    /// a file written with `echo`, and no other whitespace, so a password
    /// may hold spaces.
    ///
    /// # Errors
    ///
    /// The file is missing, another account can read it, it is not text, or
    /// standard input has no line left; each names `wallet-password-file`.
    pub fn read(&self) -> Result<Zeroizing<String>, Diagnostic> {
        const OPTION: &str = "wallet-password-file";
        let mut password = match self {
            Self::File(path) => read_secret_text(path, OPTION)?,
            Self::Stdin => {
                let mut line = Zeroizing::new(String::new());
                let read = std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| unreadable(OPTION, STANDARD_INPUT, e.to_string()))?;
                if read == 0 {
                    return Err(unreadable(
                        OPTION,
                        STANDARD_INPUT,
                        "it has no line left".to_owned(),
                    ));
                }
                line
            }
        };
        strip_one_trailing_newline(&mut password);
        Ok(password)
    }
}

/// The text of a secret file, refused with a typed code when anyone but
/// this account can read it. Checked and read through one handle, so the
/// file judged is the file read.
///
/// # Errors
///
/// `config.file.missing`, `config.file.secret-readable` or
/// `config.file.unreadable` (unreadable, longer than
/// [`SECRET_FILE_BYTES_MAX`], or not UTF-8), each naming `option` and the
/// path, never the contents.
pub fn read_secret_text(path: &Path, option: &str) -> Result<Zeroizing<String>, Diagnostic> {
    let shown = path.display().to_string();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Diagnostic::new(Code::FileMissing, Source::Cli)
                .option(option)
                .param("path", shown));
        }
        Err(e) => return Err(unreadable(option, &shown, e.to_string())),
    };
    if let Some(principal) = crate::file::secret_file_reader(&file, path) {
        return Err(Diagnostic::new(Code::FileSecretReadable, Source::Machine)
            .option(option)
            .param("path", shown)
            .param("principal", principal)
            .param("permitted", SECRET_FILE_READERS));
    }
    // Sized up front: a buffer that grew would leave a copy of the secret in
    // the allocation it left, which `Zeroizing` never sees.
    let capacity = usize::try_from(SECRET_FILE_BYTES_MAX).map_or(usize::MAX, |max| max + 1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(SECRET_FILE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(option, &shown, e.to_string()))?;
    if bytes.len() as u64 > SECRET_FILE_BYTES_MAX {
        return Err(unreadable(
            option,
            &shown,
            format!("it is longer than {SECRET_FILE_BYTES_MAX} bytes"),
        ));
    }
    match std::str::from_utf8(&bytes) {
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        // Never what the bytes were.
        Err(_) => Err(unreadable(
            option,
            &shown,
            "it is not UTF-8 text".to_owned(),
        )),
    }
}

/// `config.file.unreadable` for `option`'s source at `shown`.
fn unreadable(option: &str, shown: &str, error: String) -> Diagnostic {
    Diagnostic::new(Code::FileUnreadable, Source::Machine)
        .option(option)
        .param("path", shown.to_owned())
        .param("error", error)
}

/// Strip one trailing `\n` or `\r\n`, and nothing else.
fn strip_one_trailing_newline(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A password or recovery-words file another account can read is
    /// refused with the typed code, naming the file and not its contents;
    /// a private one is read with one trailing newline off. Red edit: drop
    /// the `secret_file_reader` check, and the 0644 file is read.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_another_account_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pw");
        std::fs::write(&path, "hunter2\n").expect("write");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let refused = PasswordSource::File(path.clone())
            .read()
            .expect_err("a world-readable file");
        assert_eq!(refused.code, Code::FileSecretReadable);
        let said = refused.render();
        assert!(said.contains("pw"), "{said}");
        assert!(!said.contains("hunter2"), "{said}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let password = PasswordSource::File(path).read().expect("a private file");
        assert_eq!(password.as_str(), "hunter2");
    }

    /// A missing file and an oversized one are refused by name, and neither
    /// is taken for an empty password. The missing file's refusal names the
    /// option that named it, not the configuration file.
    #[cfg(unix)]
    #[test]
    fn a_missing_or_oversized_secret_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = read_secret_text(&dir.path().join("none"), "wallet-password-file")
            .expect_err("a missing file");
        assert_eq!(missing.code, Code::FileMissing);
        let said = missing.render();
        assert!(said.contains("wallet-password-file"), "{said}");
        assert!(!said.contains("configuration file"), "{said}");

        let long = dir.path().join("long");
        let size = usize::try_from(SECRET_FILE_BYTES_MAX).expect("fits") + 1;
        std::fs::write(&long, vec![b'a'; size]).expect("write");
        std::fs::set_permissions(&long, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let oversized =
            read_secret_text(&long, "wallet-password-file").expect_err("an oversized file");
        assert_eq!(oversized.code, Code::FileUnreadable);
        assert!(oversized.render().contains("longer than"), "{oversized:?}");
    }

    /// The Windows twin of the two tests above: a private file is read with
    /// its `\r\n` off; a grant of read to Authenticated Users is refused
    /// with the typed code, naming the file and not its contents; a missing
    /// file names its option and an oversized one is refused. The file is
    /// written with an explicit owner-only DACL (`write_private`), so the
    /// test does not depend on what the temporary directory's ACL passes
    /// down. Red edit: skip the reader check, and the granted file is read.
    #[cfg(windows)]
    #[test]
    fn a_secret_file_another_account_can_read_is_refused_on_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pw");
        shekyl_os_account::private_file::write_private(&path, b"hunter2\r\n").expect("write");
        let password = PasswordSource::File(path.clone())
            .read()
            .expect("a private file");
        assert_eq!(password.as_str(), "hunter2");

        let granted = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-11:R"])
            .output()
            .expect("run icacls");
        assert!(granted.status.success(), "{granted:?}");
        let refused = PasswordSource::File(path)
            .read()
            .expect_err("a file Authenticated Users can read");
        assert_eq!(refused.code, Code::FileSecretReadable);
        let said = refused.render();
        assert!(said.contains("pw"), "{said}");
        assert!(said.contains(SECRET_FILE_READERS), "{said}");
        assert!(!said.contains("hunter2"), "{said}");

        let missing = read_secret_text(&dir.path().join("none"), "wallet-password-file")
            .expect_err("a missing file");
        assert_eq!(missing.code, Code::FileMissing);
        let said = missing.render();
        assert!(said.contains("wallet-password-file"), "{said}");
        assert!(!said.contains("configuration file"), "{said}");

        let long = dir.path().join("long");
        let size = usize::try_from(SECRET_FILE_BYTES_MAX).expect("fits") + 1;
        shekyl_os_account::private_file::write_private(&long, &vec![b'a'; size]).expect("write");
        let oversized =
            read_secret_text(&long, "wallet-password-file").expect_err("an oversized file");
        assert_eq!(oversized.code, Code::FileUnreadable);
        assert!(oversized.render().contains("longer than"), "{oversized:?}");
    }

    #[test]
    fn strips_exactly_one_trailing_newline() {
        let mut s = "hunter2\n".to_string();
        strip_one_trailing_newline(&mut s);
        assert_eq!(s, "hunter2");

        let mut crlf = "hunter2\r\n".to_string();
        strip_one_trailing_newline(&mut crlf);
        assert_eq!(crlf, "hunter2");

        // Only one newline is stripped, and internal/leading spaces survive.
        let mut spaced = " pass word \n\n".to_string();
        strip_one_trailing_newline(&mut spaced);
        assert_eq!(spaced, " pass word \n");

        // No trailing newline: unchanged (supports `printf '%s'`).
        let mut bare = "nonewline".to_string();
        strip_one_trailing_newline(&mut bare);
        assert_eq!(bare, "nonewline");
    }
}
