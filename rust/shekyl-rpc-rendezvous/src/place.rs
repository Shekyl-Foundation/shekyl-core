// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a run-as-me daemon's rendezvous is, and what a Windows rendezvous
//! record says (`docs/design/RPC_CHANNEL.md` RT-15, §7.1). The daemon that
//! publishes it and the client that resolves "this computer" read this one
//! module, so the two cannot disagree on a path or a record.
//!
//! - **The directory.** Unix: the account's session directory, as it is
//!   (the daemon asserts its owner and mode before binding). Windows:
//!   `Shekyl\rendezvous` under the account's local application data folder.
//!   Reading the account's root is the caller's (the platform interface,
//!   never the environment, IG-Q14); composing the directory from it is
//!   here.
//! - **The file.** `shekyl-<name>.sock` (the socket itself) on Unix,
//!   `shekyl-<name>` (the record) on Windows, `<name>` being
//!   [`crate::rendezvous_name`]'s.
//! - **The record** (Windows): three lines, `shekyl-rendezvous 1`, `pipe
//!   \\.\pipe\shekyl-owner-<32 hex>` and `session <logon SID>`.
//! - **A wallet server's record** (Windows): the same three lines under its
//!   own format line, pipe namespace and file name ([`RecordKind`]), in the
//!   same directory: `shekyl-wallet-<name>`, `<name>` being the network's
//!   name for the default instance (`STAKING_WALLET_RESTART.md` §2.3). A
//!   record is read only as the kind its reader expects, so neither
//!   program can take the other's pipe for its own.
//! - **A service's record** (every platform; IG-Q105): format 2, always
//!   published. `channel` and `bundle` are present only when the channel
//!   is on, and `view` only when the view listener is on, in the service's
//!   machine-wide rendezvous directory under [`service_file_name`]
//!   ([`ServiceRecord`]; Rick, 2026-11-17).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::RendezvousName;

/// A Windows record's first line: its format and version.
pub const RECORD_FORMAT: &str = "shekyl-rendezvous 1";

/// The owner's pipe's namespace prefix; the rest of the name is drawn at
/// random on each start.
pub const PIPE_PREFIX: &str = r"\\.\pipe\shekyl-owner-";

/// A wallet server's record's first line: its format and version.
pub const WALLET_RECORD_FORMAT: &str = "shekyl-wallet-rendezvous 1";

/// A wallet server's pipe's namespace prefix; the rest of the name is drawn
/// at random on each start. Apart from `shekyl-win-sec`'s in-process
/// prefix, whose names go on with the account's SID.
pub const WALLET_PIPE_PREFIX: &str = r"\\.\pipe\shekyl-wallet-server-";

/// Which server a Windows record names. Each kind has its own format line,
/// pipe namespace and file name, so a reader that expects one kind reads
/// nothing of the other's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// A run-as-me daemon's owner's leg (`RPC_CHANNEL.md` §7.1).
    Owner,
    /// A wallet server listening on its account's pipe for a network
    /// (`STAKING_WALLET_RESTART.md` §2.3).
    WalletServer,
}

impl RecordKind {
    /// The record's first line.
    #[must_use]
    pub const fn format(self) -> &'static str {
        match self {
            Self::Owner => RECORD_FORMAT,
            Self::WalletServer => WALLET_RECORD_FORMAT,
        }
    }

    /// The namespace the record's pipe must be in.
    #[must_use]
    pub const fn pipe_prefix(self) -> &'static str {
        match self {
            Self::Owner => PIPE_PREFIX,
            Self::WalletServer => WALLET_PIPE_PREFIX,
        }
    }

    /// The record's file name in the account's rendezvous directory.
    #[must_use]
    pub fn file_name(self, name: &RendezvousName) -> String {
        match self {
            Self::Owner => format!("shekyl-{name}"),
            Self::WalletServer => format!("shekyl-wallet-{name}"),
        }
    }
}

/// A service's console pipe's namespace prefix (`RPC_CHANNEL.md` RT-O37);
/// the rest of the name is drawn at random on each start and written in the
/// data directory, where only the service account and an administrator
/// read it.
pub const CONSOLE_PIPE_PREFIX: &str = r"\\.\pipe\shekyl-console-";

/// A service's record's first line: its format and version. Version 2
/// (Rick, 2026-11-17): the record is always published, and its channel and
/// view lines are each present only when that listener is on.
pub const SERVICE_RECORD_FORMAT: &str = "shekyl-service-rendezvous 2";

/// The rendezvous directory's name inside an account's Windows data home
/// (`Shekyl\rendezvous`, [`account_dir`]). A Windows service has no such
/// directory: its record is a registry value ([`RENDEZVOUS_KEY`]).
pub const RENDEZVOUS_DIR: &str = "rendezvous";

/// The service's data home's name under the platform's service parent:
/// `/var/lib/shekyl`, `/var/db/shekyl`, `%ProgramData%\shekyl`. The launch-recipe gate
/// (`scripts/ci/check_launch_recipes.py`) reads this constant, so the
/// packaged unit's `StateDirectory` and the FreeBSD script's prestart name
/// the directory the daemon checks.
pub const SERVICE_DATA_HOME: &str = "shekyl";

/// Linux (`RuntimeDirectory=shekyl`). The launch-recipe gate does not
/// read this one; the unit's `RuntimeDirectory` is that check.
const LINUX_SERVICE_RENDEZVOUS: &str = "/run/shekyl";

/// FreeBSD (`contrib/packaging/freebsd/shekyld`). `/var/run` is FreeBSD's;
/// the base system has no `/run`. The launch-recipe gate reads this
/// constant and requires the rc.d script to create it.
const FREEBSD_SERVICE_RENDEZVOUS: &str = "/var/run/shekyl";

/// macOS (`contrib/packaging/macos/shekyld-install`). The launch-recipe
/// gate reads this constant and requires the installer to create it.
const MACOS_SERVICE_RENDEZVOUS: &str = "/Library/Application Support/Shekyl";

/// The fixed rendezvous directory for `os` (`std::env::consts::OS`), or
/// `None` when that operating system has none. Windows has none: there the
/// service's record is a registry value (`ServiceRecordAt::Registry`;
/// Rick, 2026-11-18).
fn fixed_service_rendezvous(os: &str) -> Option<&'static str> {
    match os {
        "linux" => Some(LINUX_SERVICE_RENDEZVOUS),
        "freebsd" => Some(FREEBSD_SERVICE_RENDEZVOUS),
        "macos" => Some(MACOS_SERVICE_RENDEZVOUS),
        _ => None,
    }
}

/// The service's rendezvous directory on Linux, FreeBSD and macOS, fixed
/// per platform (`RPC_CHANNEL.md` §7.1): what the installer or the service
/// manager creates. `None` on Windows, whose record is a registry value.
///
/// The one definition (Rick, 2026-11-18): the daemon that publishes a
/// service's record and every client that resolves "this computer" read
/// it here, so no client assembles it and none can leave it out.
#[must_use]
pub fn service_rendezvous() -> Option<PathBuf> {
    fixed_service_rendezvous(std::env::consts::OS).map(PathBuf::from)
}

/// The key under `HKEY_LOCAL_MACHINE` that holds a Windows service's
/// rendezvous records: one subkey per network ([`network_key`]), each
/// writable by its own network's service alone (RT-W14 D3, ruled
/// 2026-12-10). The installer creates them; the daemon checks its own.
pub const RENDEZVOUS_KEY: &str = r"SOFTWARE\Shekyl\Rendezvous";

/// `network`'s subkey of `rendezvous_key` ([`RENDEZVOUS_KEY`], or a test's
/// own): the one composition the installer creates, the daemon publishes
/// in and every client reads.
#[must_use]
pub fn network_key(rendezvous_key: &str, network: shekyl_network::Network) -> String {
    format!(r"{rendezvous_key}\{}", network.name())
}

/// How the bytes at a service's record compare with the ones a publisher wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishedBytes {
    /// Nothing is published.
    Clear,
    /// The published bytes are the ones compared.
    Same,
    /// Something else is published.
    Other,
}

/// Where a service's rendezvous record is: a file in the service's
/// rendezvous directory on Linux, FreeBSD and macOS, and on Windows a value
/// under its network's subkey of [`RENDEZVOUS_KEY`] (Rick, 2026-11-18): a local
/// account can hold a world-readable file open without delete sharing and
/// so block the service's publish, and nothing holds a registry value.
/// [`Self::published_bytes`] compares what a publisher wrote, and
/// [`crate::Present::record`] is how a client reads the bytes, after a
/// presence check opened this place. Both go through one reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceRecordAt {
    /// A file.
    File(PathBuf),
    /// A value under `HKEY_LOCAL_MACHINE`, in the 64-bit view.
    #[cfg(windows)]
    Registry {
        /// The key, relative to `HKEY_LOCAL_MACHINE`.
        key: String,
        /// The value's name: the record's file name elsewhere.
        value: String,
    },
}

impl ServiceRecordAt {
    /// The file `service_record_path(dir, network_id, instance)`.
    #[must_use]
    pub fn file(
        dir: &Path,
        network_id: &[u8; crate::NETWORK_ID_LEN],
        instance: &crate::Instance,
    ) -> Self {
        Self::File(service_record_path(dir, network_id, instance))
    }

    /// The registry value for `network_id` and `instance` under `key`
    /// (its network's [`network_key`], or a test's own).
    #[cfg(windows)]
    #[must_use]
    pub fn registry(
        key: &str,
        network_id: &[u8; crate::NETWORK_ID_LEN],
        instance: &crate::Instance,
    ) -> Self {
        Self::Registry {
            key: key.to_owned(),
            value: service_file_name(&crate::rendezvous_name(network_id, instance)),
        }
    }

    /// How the bytes published here compare with `expected`, for the daemon
    /// that wrote them: it removes the record on a clean stop only while
    /// this is [`PublishedBytes::Same`]. The bytes themselves are not
    /// returned. A client reads them through [`crate::Present::record`],
    /// once a presence check opened this place.
    ///
    /// # Errors
    ///
    /// The record is there and could not be read.
    pub fn published_bytes(&self, expected: &[u8]) -> std::io::Result<PublishedBytes> {
        match self.read_through_presence()? {
            None => Ok(PublishedBytes::Clear),
            Some(held) if held == expected => Ok(PublishedBytes::Same),
            Some(_) => Ok(PublishedBytes::Other),
        }
    }

    /// The record's bytes, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// The record is there and could not be read (a denied read is not an
    /// absent node).
    pub(crate) fn read_through_presence(&self) -> std::io::Result<Option<Vec<u8>>> {
        match self {
            Self::File(path) => match std::fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            #[cfg(windows)]
            Self::Registry { key, value } => {
                shekyl_win_sec::registry::RendezvousKey::new(key).read(value)
            }
        }
    }
}

impl std::fmt::Display for ServiceRecordAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(f, "{}", path.display()),
            #[cfg(windows)]
            Self::Registry { key, value } => write!(f, r"HKEY_LOCAL_MACHINE\{key}, value {value}"),
        }
    }
}

/// This machine's service record for `network` and `instance`: the file
/// in [`service_rendezvous`], or on Windows the value under the network's
/// subkey.
#[must_use]
pub fn service_record_at(
    network: shekyl_network::Network,
    instance: &crate::Instance,
) -> Option<ServiceRecordAt> {
    let network_id = network.network_id();
    #[cfg(windows)]
    {
        Some(ServiceRecordAt::registry(
            &network_key(RENDEZVOUS_KEY, network),
            &network_id,
            instance,
        ))
    }
    #[cfg(not(windows))]
    {
        service_rendezvous().map(|dir| ServiceRecordAt::file(&dir, &network_id, instance))
    }
}

/// The rendezvous file's name in its directory: the socket on Unix, the
/// record on Windows.
#[must_use]
pub fn file_name(name: &RendezvousName) -> String {
    if cfg!(windows) {
        RecordKind::Owner.file_name(name)
    } else {
        format!("shekyl-{name}.sock")
    }
}

/// Where the wallet server of `network_id` publishes its record in the
/// account's rendezvous directory `dir`, and where a client reads it: one
/// per network, under the default instance's name. The server publishes
/// there and the client reads there, through this one function.
#[must_use]
pub fn wallet_record_path(dir: &Path, network_id: &[u8; crate::NETWORK_ID_LEN]) -> PathBuf {
    dir.join(RecordKind::WalletServer.file_name(&crate::rendezvous_name(
        network_id,
        &crate::Instance::Default,
    )))
}

/// A service's record's name in the service's rendezvous directory:
/// `shekyl-<name>` on every platform, a file and never a socket.
#[must_use]
pub fn service_file_name(name: &RendezvousName) -> String {
    format!("shekyl-{name}")
}

/// The daemon's static key, in the network's data directory (RT-O34).
pub const CHANNEL_KEY_FILE: &str = "rpc-channel.key";

/// The daemon's public bundle, in the network's data directory: the X25519
/// key then the ML-KEM-768 encapsulation key, what `rpc_bundle_show` replies.
pub const CHANNEL_BUNDLE_FILE: &str = "rpc-channel.bundle";

/// A service's console key, in the network's data directory (§5).
pub const CONSOLE_KEY_FILE: &str = "rpc-console.key";

/// A service's console leg on Unix: a socket in the network's data
/// directory (RT-O37).
pub const CONSOLE_SOCKET_FILE: &str = "rpc-console.sock";

/// The file naming a service's console pipe on Windows, in the network's
/// data directory (RT-O37).
pub const CONSOLE_PIPE_FILE: &str = "rpc-console.pipe";

/// Where a service's console leg is named for its data directory `dir`:
/// the socket on Unix, the pipe's file on Windows. The service binds there
/// and the CLI dials there, through this one function.
#[must_use]
pub fn console_leg_place(dir: &Path) -> PathBuf {
    dir.join(if cfg!(windows) {
        CONSOLE_PIPE_FILE
    } else {
        CONSOLE_SOCKET_FILE
    })
}

/// Where a service's record is: [`service_file_name`] in the service's
/// rendezvous directory `dir`, under the RT-O10 name of `network_id` and
/// `instance`. The daemon publishes there and a client on the same
/// machine reads there, through this one function.
#[must_use]
pub fn service_record_path(
    dir: &Path,
    network_id: &[u8; crate::NETWORK_ID_LEN],
    instance: &crate::Instance,
) -> PathBuf {
    dir.join(service_file_name(&crate::rendezvous_name(
        network_id, instance,
    )))
}

/// The default rendezvous directory for an account whose root is `root`:
/// on Unix the session directory itself, on Windows `Shekyl\rendezvous`
/// under the local application data folder.
#[must_use]
pub fn account_dir(root: &Path) -> PathBuf {
    if cfg!(windows) {
        shekyl_os_account::per_account_root_in(root).join(RENDEZVOUS_DIR)
    } else {
        root.to_path_buf()
    }
}

/// A Windows rendezvous record: the pipe a server serves its account on, and
/// the logon session that pipe admits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Which server the record names.
    pub kind: RecordKind,
    /// The pipe, in its kind's namespace ([`RecordKind::pipe_prefix`]).
    pub pipe: String,
    /// The logon session's SID, as a string.
    pub session: String,
}

impl Record {
    /// The record's bytes, as its server publishes them.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!(
            "{}\npipe {}\nsession {}\n",
            self.kind.format(),
            self.pipe,
            self.session
        )
        .into_bytes()
    }

    /// Read a record of `kind`. `None` for anything that is not one: another
    /// kind, format or version, a missing line, or a pipe outside the kind's
    /// namespace.
    #[must_use]
    pub fn parse(kind: RecordKind, bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines();
        if lines.next()? != kind.format() {
            return None;
        }
        let pipe = lines.next()?.strip_prefix("pipe ")?.to_owned();
        let session = lines.next()?.strip_prefix("session ")?.to_owned();
        pipe.starts_with(kind.pipe_prefix()).then_some(Self {
            kind,
            pipe,
            session,
        })
    }
}

/// A service's channel, as its record names it: the loopback address a
/// client on this machine dials, and the daemon's public bundle, which the
/// client pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceChannel {
    /// The loopback address the service's channel listener answers on.
    pub address: SocketAddr,
    /// The daemon's public bundle: its X25519 key, then its ML-KEM-768
    /// encapsulation key.
    pub bundle: Vec<u8>,
}

/// A service's record (`RPC_CHANNEL.md` §7.1, as amended 2026-11-17). A
/// service always publishes one, so a client on this machine can tell that
/// "this computer"'s node is a service; what the record names is what the
/// service serves: its channel when `rpc-listen` is on, its view listener
/// when `rpc-view-listen` is on, either, both or neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRecord {
    /// The channel, when the service listens on it.
    pub channel: Option<ServiceChannel>,
    /// The plaintext view listener a wallet on this machine is told to name
    /// as its `daemon-address`, when the service has one.
    pub view: Option<SocketAddr>,
}

impl ServiceRecord {
    /// The record's bytes, as the service publishes them: the format line,
    /// then `channel` and `bundle` together when the channel is on, then
    /// `view` when the view listener is on.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut text = format!("{SERVICE_RECORD_FORMAT}\n");
        if let Some(channel) = &self.channel {
            text.push_str(&format!("channel {}\nbundle ", channel.address));
            for byte in &channel.bundle {
                text.push(hex_digit(byte >> 4));
                text.push(hex_digit(byte & 0x0f));
            }
            text.push('\n');
        }
        if let Some(view) = self.view {
            text.push_str(&format!("view {view}\n"));
        }
        text.into_bytes()
    }

    /// Read a record. `None` for anything that is not one: another format or
    /// version, a line out of order or malformed, a channel without its
    /// bundle, an empty bundle, a view address that is not loopback, or
    /// anything after the last line.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines().peekable();
        if lines.next()? != SERVICE_RECORD_FORMAT {
            return None;
        }
        let channel = match lines.peek().and_then(|l| l.strip_prefix("channel ")) {
            Some(address) => {
                let address = address.parse().ok()?;
                lines.next();
                let hex = lines.next()?.strip_prefix("bundle ")?.as_bytes();
                if hex.is_empty() || hex.len() % 2 != 0 {
                    return None;
                }
                let bundle = hex
                    .chunks_exact(2)
                    .map(|pair| Some(hex_value(pair[0])? << 4 | hex_value(pair[1])?))
                    .collect::<Option<Vec<u8>>>()?;
                Some(ServiceChannel { address, bundle })
            }
            None => None,
        };
        let view = match lines.next() {
            Some(line) => {
                let view: SocketAddr = line.strip_prefix("view ")?.parse().ok()?;
                if !view.ip().is_loopback() {
                    return None;
                }
                Some(view)
            }
            None => None,
        };
        if lines.next().is_some() {
            return None;
        }
        Some(Self { channel, view })
    }
}

/// The lowercase hex digit for `nibble` (below 16).
fn hex_digit(nibble: u8) -> char {
    char::from(b"0123456789abcdef"[usize::from(nibble & 0x0f)])
}

/// The value of a lowercase hex digit; an uppercase one is not a record's.
fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        record_of(RecordKind::Owner)
    }

    fn record_of(kind: RecordKind) -> Record {
        Record {
            kind,
            pipe: format!("{}{}", kind.pipe_prefix(), "ab".repeat(16)),
            session: "S-1-5-5-0-123456".to_owned(),
        }
    }

    #[test]
    fn a_record_reads_back_as_written() {
        for kind in [RecordKind::Owner, RecordKind::WalletServer] {
            let r = record_of(kind);
            assert_eq!(Record::parse(kind, &r.bytes()), Some(r));
        }
    }

    /// A record is read only as its own kind: a wallet server's is no
    /// daemon's and a daemon's no wallet server's, whatever the pipe says.
    /// Red edit: let `parse` accept either format line, and each kind reads
    /// the other's record.
    #[test]
    fn a_record_of_one_kind_is_none_as_the_other() {
        let owner = record_of(RecordKind::Owner).bytes();
        let wallet = record_of(RecordKind::WalletServer).bytes();
        assert_eq!(Record::parse(RecordKind::WalletServer, &owner), None);
        assert_eq!(Record::parse(RecordKind::Owner, &wallet), None);
        // Its own format line with the other's pipe is refused too.
        let crossed = String::from_utf8(wallet)
            .unwrap()
            .replace(WALLET_PIPE_PREFIX, PIPE_PREFIX);
        assert_eq!(
            Record::parse(RecordKind::WalletServer, crossed.as_bytes()),
            None
        );
    }

    /// The wallet server's record has its own file beside the daemon's, for
    /// the same network. Red edit: give it the owner's file name, and the
    /// two programs publish to one path.
    #[test]
    fn the_wallet_record_is_not_the_daemons_file() {
        let id = [7u8; crate::NETWORK_ID_LEN];
        let dir = Path::new("rendezvous");
        let wallet = wallet_record_path(dir, &id);
        let owner = dir.join(file_name(&crate::rendezvous_name(
            &id,
            &crate::Instance::Default,
        )));
        assert_ne!(wallet, owner);
        assert!(wallet
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("shekyl-wallet-")));
    }

    /// Red edit: drop the prefix check, and the pipe outside the owner's
    /// namespace is read as a record.
    #[test]
    fn anything_but_a_record_is_none() {
        let good = String::from_utf8(record().bytes()).unwrap();
        for bad in [
            good.replace("shekyl-rendezvous 1", "shekyl-rendezvous 2"),
            good.replace(r"\\.\pipe\shekyl-owner-", r"\\.\pipe\elsewhere-"),
            good.replace("session ", "sesion "),
            good.lines().take(2).collect::<Vec<_>>().join("\n"),
            String::new(),
        ] {
            assert_eq!(
                Record::parse(RecordKind::Owner, bad.as_bytes()),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(Record::parse(RecordKind::Owner, &[0xff, 0xfe]), None);
    }

    fn channel() -> ServiceChannel {
        ServiceChannel {
            address: "127.0.0.1:28100".parse().unwrap(),
            bundle: vec![0xab, 0x01, 0xf0],
        }
    }

    /// A service's record has a fixed form: the bytes below are the ones a
    /// client reads, with each part present only when its listener is on.
    #[test]
    fn a_service_record_reads_back_as_written() {
        for (record, bytes) in [
            (
                ServiceRecord {
                    channel: Some(channel()),
                    view: Some("127.0.0.1:11030".parse().unwrap()),
                },
                &b"shekyl-service-rendezvous 2\nchannel 127.0.0.1:28100\nbundle ab01f0\nview 127.0.0.1:11030\n"[..],
            ),
            (
                ServiceRecord {
                    channel: Some(channel()),
                    view: None,
                },
                &b"shekyl-service-rendezvous 2\nchannel 127.0.0.1:28100\nbundle ab01f0\n"[..],
            ),
            (
                ServiceRecord {
                    channel: None,
                    view: Some("[::1]:11030".parse().unwrap()),
                },
                &b"shekyl-service-rendezvous 2\nview [::1]:11030\n"[..],
            ),
            (
                ServiceRecord {
                    channel: None,
                    view: None,
                },
                &b"shekyl-service-rendezvous 2\n"[..],
            ),
        ] {
            assert_eq!(record.bytes(), bytes);
            assert_eq!(ServiceRecord::parse(bytes), Some(record));
        }
    }

    /// Red edit: let `parse` accept a trailing line, and the record with
    /// one more line is read.
    #[test]
    fn anything_but_a_service_record_is_none() {
        let good = "shekyl-service-rendezvous 2\nchannel 127.0.0.1:28100\nbundle ab01\nview 127.0.0.1:11030\n";
        assert!(ServiceRecord::parse(good.as_bytes()).is_some());
        for bad in [
            good.replace("rendezvous 2", "rendezvous 1"),
            good.replace("channel ", "chanel "),
            good.replace("127.0.0.1:28100", "localhost:28100"),
            good.replace("bundle ab01", "bundle ab0"),
            good.replace("bundle ab01", "bundle AB01"),
            good.replace("bundle ab01", "bundle zz01"),
            good.replace("bundle ab01", "bundle "),
            good.replace("view 127.0.0.1:11030", "view 192.0.2.1:11030"),
            good.replace("view ", "veiw "),
            "shekyl-service-rendezvous 2\nview 127.0.0.1:11030\nchannel 127.0.0.1:28100\nbundle ab01\n".to_owned(),
            "shekyl-service-rendezvous 2\nchannel 127.0.0.1:28100\n".to_owned(),
            format!("{good}extra\n"),
            String::new(),
        ] {
            assert_eq!(ServiceRecord::parse(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn the_file_and_the_directory_are_the_platforms() {
        let name = crate::rendezvous_name(&[7; crate::NETWORK_ID_LEN], &crate::Instance::Default);
        let file = file_name(&name);
        assert!(file.starts_with("shekyl-"), "{file}");
        assert_eq!(file.ends_with(".sock"), !cfg!(windows), "{file}");
        assert_eq!(service_file_name(&name), format!("shekyl-{name}"));
        let root = Path::new("root");
        if cfg!(windows) {
            assert_eq!(account_dir(root), root.join("Shekyl").join("rendezvous"));
        } else {
            assert_eq!(account_dir(root), root);
        }
    }
}

/// The service rendezvous rows, on every host. A `cfg!` ladder would leave
/// FreeBSD's path unexecuted on the Linux runners, and a second copy of that
/// ladder would stay green when both copies moved together.
#[cfg(test)]
mod service_directories {
    use std::path::PathBuf;

    use super::{
        fixed_service_rendezvous, network_key, service_record_at, service_rendezvous,
        PublishedBytes, ServiceRecordAt, RENDEZVOUS_KEY,
    };
    use crate::Instance;

    /// Every platform's directory is the ruled one (`RPC_CHANNEL.md`
    /// §7.1), and Windows has none: its record is a registry value (Rick,
    /// 2026-11-18). Red edit: return another FreeBSD path from
    /// `fixed_service_rendezvous` and this fails on a Linux runner.
    #[test]
    fn every_platforms_service_rendezvous_directory_is_the_ruled_one() {
        assert_eq!(fixed_service_rendezvous("linux"), Some("/run/shekyl"));
        assert_eq!(fixed_service_rendezvous("freebsd"), Some("/var/run/shekyl"));
        assert_eq!(
            fixed_service_rendezvous("macos"),
            Some("/Library/Application Support/Shekyl")
        );
        assert_eq!(fixed_service_rendezvous("windows"), None);
        assert_eq!(fixed_service_rendezvous("openbsd"), None);
        assert_eq!(
            service_rendezvous(),
            fixed_service_rendezvous(std::env::consts::OS).map(PathBuf::from)
        );
    }

    /// This machine's record is the file in the platform's directory on
    /// Linux, FreeBSD and macOS, and on Windows the value under its
    /// network's subkey of the rendezvous key, one subkey per network.
    /// Red edits: return the file on Windows, and a reader there looks for
    /// a record nothing publishes; or read the shared key, which another
    /// network's service could write.
    #[test]
    fn this_machine_s_record_is_the_file_or_the_registry_value() {
        let network = shekyl_network::Network::Testnet;
        let network_id = network.network_id();
        let at = service_record_at(network, &Instance::Default);
        assert_eq!(
            network_key(RENDEZVOUS_KEY, network),
            r"SOFTWARE\Shekyl\Rendezvous\testnet"
        );
        #[cfg(windows)]
        assert_eq!(
            at,
            Some(ServiceRecordAt::registry(
                r"SOFTWARE\Shekyl\Rendezvous\testnet",
                &network_id,
                &Instance::Default
            ))
        );
        #[cfg(not(windows))]
        assert_eq!(
            at,
            service_rendezvous().map(|dir| ServiceRecordAt::file(
                &dir,
                &network_id,
                &Instance::Default
            ))
        );
    }

    /// A record file read through the one reader: its bytes, and `None`
    /// when absent.
    #[test]
    fn a_record_file_is_read_and_an_absent_one_is_none() {
        let dir = std::env::temp_dir().join(format!("shekyl-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let network_id = [1u8; crate::NETWORK_ID_LEN];
        let at = ServiceRecordAt::file(&dir, &network_id, &Instance::Default);
        assert_eq!(at.read_through_presence().unwrap(), None);
        let path = super::service_record_path(&dir, &network_id, &Instance::Default);
        std::fs::write(&path, b"record").unwrap();
        assert_eq!(
            at.read_through_presence().unwrap().as_deref(),
            Some(&b"record"[..])
        );
        assert_eq!(at.published_bytes(b"record").unwrap(), PublishedBytes::Same);
        assert_eq!(at.published_bytes(b"other").unwrap(), PublishedBytes::Other);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
