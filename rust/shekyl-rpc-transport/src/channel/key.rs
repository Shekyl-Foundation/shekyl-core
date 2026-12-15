// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! This client's key file, and a daemon's public bundle as text and as a
//! file.

use shekyl_rpc_channel::handshake::{StaticKeypair, StaticPublic};

/// This client's key at `path`, checked to be this account's alone
/// (`shekyl_os_account::private_file`); `None` when there is none.
///
/// # Errors
///
/// The file is unreadable, readable by another account, or not a key.
pub fn read_client_key(path: &std::path::Path) -> Result<Option<StaticKeypair>, String> {
    let Some(bytes) =
        shekyl_os_account::private_file::read_private(path).map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    StaticKeypair::from_key_file(&bytes)
        .map(Some)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// A new key at `path`, this account's alone in the creating call (IG-Q109);
/// refused if anything is there.
///
/// # Errors
///
/// Something is at `path`, or the key could not be made or written.
pub fn create_client_key(path: &std::path::Path) -> Result<StaticKeypair, String> {
    publish_client_key(path)?.ok_or_else(|| {
        format!(
            "{} already holds a key; showing it prints its fingerprint",
            path.display()
        )
    })
}

/// Whether [`load_or_create_client_key`] read the key or made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOrigin {
    /// The key was already at the path.
    Read,
    /// This call made it: the node has not enrolled it yet.
    Created,
}

/// This client's key at `path`, made on first use, without dialing (RT-W12
/// D2). Concurrent callers agree on one key: a creator that loses the race
/// reads the winner's. The one load-or-create every wallet client uses.
///
/// # Errors
///
/// As [`read_client_key`], or the key could not be made or written.
pub fn load_or_create_client_key(
    path: &std::path::Path,
) -> Result<(StaticKeypair, KeyOrigin), String> {
    if let Some(key) = read_client_key(path)? {
        return Ok((key, KeyOrigin::Read));
    }
    match publish_client_key(path)? {
        Some(key) => Ok((key, KeyOrigin::Created)),
        None => read_client_key(path)?
            .map(|key| (key, KeyOrigin::Read))
            .ok_or_else(|| {
                format!(
                    "rpc-key-file {} disappeared during creation",
                    path.display()
                )
            }),
    }
}

/// Publish complete owner-only bytes without replacing a concurrent creator.
/// The private staging directory is on the same filesystem as the final key.
pub(super) fn publish_client_key(path: &std::path::Path) -> Result<Option<StaticKeypair>, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    shekyl_os_account::create_account_dir_all(parent).map_err(at)?;
    let stage = tempfile::tempdir_in(parent).map_err(at)?;
    let source = stage.path().join("key");
    let key = StaticKeypair::generate().map_err(|e| e.to_string())?;
    shekyl_os_account::private_file::write_private(&source, &key.to_key_file())
        .map_err(|e| e.to_string())?;
    match std::fs::hard_link(&source, path) {
        Ok(()) => {
            shekyl_os_account::private_file::sync_dir(parent).map_err(at)?;
            Ok(Some(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(at(e)),
    }
}

/// A fingerprint as `rpc client list` prints one, so the operator pastes it
/// into `rpc client add` unchanged.
#[must_use]
pub fn fingerprint_hex(key: &StaticPublic) -> String {
    hex::encode(key.fingerprint().as_bytes())
}

/// A bundle's length in bytes: the X25519 key, then the ML-KEM-768
/// encapsulation key.
pub const BUNDLE_LEN: usize =
    shekyl_rpc_channel::X25519_PUBLIC_LEN + shekyl_rpc_channel::MLKEM768_EK_LEN;

/// A bundle's text length ([`bundle_text`]): padded base64 of
/// [`BUNDLE_LEN`] bytes.
pub const BUNDLE_TEXT_LEN: usize = BUNDLE_LEN.div_ceil(3) * 4;

/// The most bytes of a bundle file that are read. The file holds the
/// bundle's text and the whitespace an export or an editor leaves around
/// it, which [`bundle_from_text`] trims; twice the text is room for any
/// such. A longer file is not a bundle, and is refused without being read
/// whole (rule 44).
pub const BUNDLE_FILE_MAX: usize = 2 * BUNDLE_TEXT_LEN;

/// A daemon's public bundle from its bytes: the X25519 key, then the
/// ML-KEM-768 encapsulation key. Each half takes its exact length; any
/// other total is not a bundle.
#[must_use]
pub fn bundle_from_bytes(bytes: &[u8]) -> Option<StaticPublic> {
    let (x25519, mlkem) = bytes.split_at_checked(shekyl_rpc_channel::X25519_PUBLIC_LEN)?;
    StaticPublic::from_parts(x25519.try_into().ok()?, mlkem.try_into().ok()?).ok()
}

/// A bundle's bytes, as [`bundle_from_bytes`] reads them.
#[must_use]
pub fn bundle_bytes(bundle: &StaticPublic) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(BUNDLE_LEN);
    bytes.extend_from_slice(bundle.x25519());
    bytes.extend_from_slice(bundle.mlkem_ek());
    bytes
}

/// Why a bundle file gave no bundle.
#[derive(Debug)]
pub enum BundleFileFault {
    /// The file could not be opened or read.
    Unreadable(std::io::Error),
    /// The file is not a bundle as [`bundle_text`] prints one: other text,
    /// not UTF-8, or longer than [`BUNDLE_FILE_MAX`].
    NotABundle,
}

/// The bundle in the file at `path`, reading at most one byte past
/// [`BUNDLE_FILE_MAX`] of it.
///
/// # Errors
///
/// [`BundleFileFault`]: the file is unreadable, or holds no bundle.
pub fn read_bundle_file(path: &std::path::Path) -> Result<StaticPublic, BundleFileFault> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(BundleFileFault::Unreadable)?;
    // The cap plus one byte, so a longer file is seen to be longer. A cap
    // this platform cannot count in a read length reads no bundle: the cap
    // fails closed, never open.
    let limit = u64::try_from(BUNDLE_FILE_MAX + 1).map_err(|_| BundleFileFault::NotABundle)?;
    let mut text = String::new();
    match file.take(limit).read_to_string(&mut text) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            return Err(BundleFileFault::NotABundle)
        }
        Err(e) => return Err(BundleFileFault::Unreadable(e)),
    }
    if text.len() > BUNDLE_FILE_MAX {
        return Err(BundleFileFault::NotABundle);
    }
    bundle_from_text(&text).ok_or(BundleFileFault::NotABundle)
}

/// A daemon's bundle as `rpc bundle show` prints it and a
/// `daemon-bundle-file` holds it: the `bytes` kind's base64 (IG-6).
#[must_use]
pub fn bundle_text(bundle: &[u8]) -> String {
    serde_json::to_value(shekyl_rpc_types::kinds::Bytes(bundle.to_vec()))
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The bundle [`bundle_text`] printed, read back.
#[must_use]
pub fn bundle_from_text(text: &str) -> Option<StaticPublic> {
    let bytes: shekyl_rpc_types::kinds::Bytes =
        serde_json::from_value(serde_json::Value::String(text.trim().to_owned())).ok()?;
    bundle_from_bytes(&bytes.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_creators_publish_one_complete_identity() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("identity").join("rpc-client.key");
        let start = std::sync::Barrier::new(8);
        let keys = std::thread::scope(|scope| {
            let attempts: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        publish_client_key(&file).unwrap()
                    })
                })
                .collect();
            attempts
                .into_iter()
                .filter_map(|attempt| attempt.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(keys.len(), 1);
        let stored = read_client_key(&file).unwrap().unwrap();
        assert_eq!(
            stored.public().fingerprint(),
            keys[0].public().fingerprint()
        );
    }

    /// A bundle printed as `rpc bundle show` prints it reads back as the
    /// same keys, and a short or mangled one does not. Red edit: print it as
    /// hex in `bundle_text`, and it does not read back.
    #[test]
    fn a_printed_bundle_reads_back() {
        let key = StaticKeypair::generate().unwrap();
        let public = key.public();
        let mut bytes = public.x25519().to_vec();
        bytes.extend_from_slice(public.mlkem_ek());
        let text = bundle_text(&bytes);
        let read = bundle_from_text(&text).expect("the bundle");
        assert_eq!(read.fingerprint(), public.fingerprint());
        assert!(bundle_from_text(&bundle_text(&bytes[..bytes.len() - 1])).is_none());
        assert!(bundle_from_text("not base64!").is_none());
        assert_eq!(text.len(), BUNDLE_TEXT_LEN);
        assert_eq!(bundle_bytes(&read), bytes);
    }

    /// A bundle file is read whole up to [`BUNDLE_FILE_MAX`], whitespace
    /// around the text included, and a longer one is refused as no bundle
    /// though it starts with one. Red edit: drop the length check in
    /// `read_bundle_file` (the long file then reads as the bundle).
    #[test]
    fn a_bundle_file_is_read_up_to_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let key = StaticKeypair::generate().unwrap();
        let text = bundle_text(&bundle_bytes(key.public()));
        let padded = format!("{text}{}", "\n".repeat(BUNDLE_FILE_MAX - text.len()));
        let at_cap = dir.path().join("at-cap.txt");
        std::fs::write(&at_cap, &padded).unwrap();
        let read = read_bundle_file(&at_cap).expect("a bundle at the cap");
        assert_eq!(read.fingerprint(), key.public().fingerprint());

        let past = dir.path().join("past-cap.txt");
        std::fs::write(&past, format!("{padded}\n")).unwrap();
        assert!(matches!(
            read_bundle_file(&past),
            Err(BundleFileFault::NotABundle)
        ));
        let binary = dir.path().join("binary.txt");
        std::fs::write(&binary, [0xff, 0xfe]).unwrap();
        assert!(matches!(
            read_bundle_file(&binary),
            Err(BundleFileFault::NotABundle)
        ));
        assert!(matches!(
            read_bundle_file(&dir.path().join("absent.txt")),
            Err(BundleFileFault::Unreadable(_))
        ));
    }
}
