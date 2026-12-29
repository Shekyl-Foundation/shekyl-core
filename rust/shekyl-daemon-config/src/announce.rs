// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The required announcements (IG-14): the effective-configuration line,
//! every development lever set, and the posture line. They reach the log
//! and standard error at every start whatever the level; they are not log
//! events.

use shekyl_options::{Source, Table, Visibility};

use crate::load::ConfigFileFate;
use crate::resolve::Resolved;
use crate::sections::{Clearnet, DaemonConfig, Tor};

/// Every value and its source, in table order, as one line. A secret shows
/// as `set`, never its text; `mine-address` shows shortened to its first
/// and last eight characters, and `option show` gives the full value under
/// its grant (Rick, 2026-11-02). The configuration file leads: the file
/// that was read, `none` when none was asked for, or the default path at
/// which no file was found.
#[must_use]
pub fn effective_configuration(
    table: &Table,
    resolved: &Resolved,
    config_file: &ConfigFileFate,
) -> String {
    let mut parts = Vec::with_capacity(resolved.values.len() + 1);
    parts.push(match config_file {
        ConfigFileFate::Read(path) => format!("config-file={} (cli)", path.display()),
        ConfigFileFate::None => "config-file=none (cli)".to_owned(),
        ConfigFileFate::DefaultAbsent(path) => {
            format!("config-file=none-at:{} (default)", path.display())
        }
    });
    // The config-file row is the first part above, with the path's fate.
    for row in table
        .rows
        .iter()
        .filter(|r| r.is_live() && r.name != "config-file")
    {
        if let Some((value, source)) = resolved.values.get(row.name) {
            let shown = match source {
                Source::Cli => "cli".to_owned(),
                Source::File { line, .. } => format!("file:{line}"),
                Source::Default => "default".to_owned(),
                Source::Runtime => "runtime".to_owned(),
                Source::Machine => "machine".to_owned(),
            };
            let value = match row.name {
                "mine-address" => shortened(&value.render()),
                _ => value.render(),
            };
            parts.push(format!("{}={value} ({shown})", row.name));
        }
    }
    format!("effective configuration: {}", parts.join(" "))
}

/// The first and last eight characters of an address, joined by `…`; an
/// address of sixteen or fewer is whole.
fn shortened(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 16 {
        return text.to_owned();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}…{tail}")
}

/// One line per development lever set (IG-8).
#[must_use]
pub fn dev_levers(table: &Table, resolved: &Resolved) -> Vec<String> {
    table
        .rows
        .iter()
        .filter(|r| matches!(r.visibility, Visibility::Dev { .. }))
        .filter(|r| !matches!(resolved.source(r.name), None | Some(Source::Default)))
        .filter_map(|r| {
            resolved
                .get(r.name)
                .map(|v| format!("development lever set: {}={}", r.name, v.render()))
        })
        .collect()
}

/// The posture line: offline, clearnet-only, Tor-only, or both; whether
/// clearnet is dial-only; and a plaintext listener beyond loopback, which
/// the table refuses and so never appears.
#[must_use]
pub fn posture(config: &DaemonConfig) -> String {
    let mut parts = Vec::new();
    match (&config.clearnet, &config.tor) {
        (Clearnet::Off, Tor::Off) => parts.push("offline: no clearnet and no Tor".to_owned()),
        (Clearnet::Off, _) => parts.push("Tor-only: clearnet is off".to_owned()),
        (Clearnet::On { listen, .. }, Tor::Off) => {
            parts.push("clearnet-only: Tor is off".to_owned());
            if listen.is_empty() {
                parts.push("clearnet dial-only: no listener".to_owned());
            }
        }
        (Clearnet::On { listen, .. }, _) => {
            parts.push("clearnet and Tor".to_owned());
            if listen.is_empty() {
                parts.push("clearnet dial-only: no listener".to_owned());
            }
        }
    }
    if let Clearnet::On { advertise, .. } = &config.clearnet {
        if advertise.is_empty() {
            parts.push("clearnet address not advertised".to_owned());
        }
    }
    match &config.tor {
        Tor::Managed {
            onion_key: None, ..
        } => parts.push("Tor managed: a per-boot onion".to_owned()),
        Tor::Managed {
            onion_key: Some(_), ..
        } => parts.push("Tor managed: a persistent onion".to_owned()),
        Tor::Operator { onion: Some(_), .. } => parts.push("Tor operator: an onion".to_owned()),
        Tor::Operator { onion: None, .. } => parts.push("Tor operator: dial-only".to_owned()),
        Tor::Off => {}
    }
    format!("posture: {}", parts.join("; "))
}

/// The lines a start announces and the configuration check repeats
/// (IG-14, IG-Q61).
///
/// The effective configuration leads. The development levers, the posture
/// and the walk's warnings follow, in that order. No line carries the
/// `shekyld:` prefix: standard error, the log and the check each add it.
pub struct Announcements {
    /// The effective-configuration line.
    pub effective: String,
    /// Development levers, the posture, then the walk's warnings.
    pub rest: Vec<String>,
}

impl Announcements {
    /// Every line, the effective configuration first.
    #[must_use]
    pub fn into_lines(self) -> Vec<String> {
        let mut lines = Vec::with_capacity(1 + self.rest.len());
        lines.push(self.effective);
        lines.extend(self.rest);
        lines
    }
}

/// [`Announcements`] for one resolution and the warnings the walk carried.
#[must_use]
pub fn announcements(
    table: &Table,
    resolved: &Resolved,
    config_file: &ConfigFileFate,
    config: &DaemonConfig,
    warnings: &[String],
) -> Announcements {
    let mut rest = dev_levers(table, resolved);
    rest.push(posture(config));
    rest.extend(warnings.iter().cloned());
    Announcements {
        effective: effective_configuration(table, resolved, config_file),
        rest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;
    use crate::platform::{Platform, RunMode};
    use crate::resolve::{choosers, resolve};
    use crate::sections::build;
    use crate::table::TABLE;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn resolved_only(cli: &[&str], file: &str) -> Resolved {
        let args: Vec<OsString> = cli.iter().map(OsString::from).collect();
        let cli = shekyl_options::read_cli(&TABLE, args).unwrap();
        let (network, _mode) = choosers(&cli);
        let given =
            shekyl_options::read_file(&TABLE, Path::new("/etc/shekyl/x.toml"), file).unwrap();
        resolve(&TABLE, network, cli, given).unwrap()
    }

    fn setup(cli: &[&str], file: &str) -> (Resolved, DaemonConfig) {
        let args: Vec<OsString> = cli.iter().map(OsString::from).collect();
        let cli = shekyl_options::read_cli(&TABLE, args).unwrap();
        let (network, mode) = choosers(&cli);
        let given =
            shekyl_options::read_file(&TABLE, Path::new("/etc/shekyl/x.toml"), file).unwrap();
        let mut resolved = resolve(&TABLE, network, cli, given).unwrap();
        let platform = Platform {
            home: Some(PathBuf::from("/srv/op")),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        };
        let config = build(&mut resolved, network, mode, &platform, None).unwrap();
        (resolved, config)
    }

    /// The line is rendered from the resolved values after the build has
    /// named every derived default. A secret row shows as `set` and its
    /// value never prints (DC-Q7: the SOCKS pair).
    #[test]
    fn the_line_shows_every_value_with_its_source_and_never_a_secret() {
        let mut resolved = resolved_only(
            &[
                "--network",
                "regtest",
                "--dev-difficulty",
                "7",
                "--tor",
                "operator",
                "--tor-socks",
                "127.0.0.1:9050",
            ],
            "tor-socks-username = \"u\"\ntor-socks-password = \"hunter2\"\nlog-level = \"info\"\n",
        );
        let platform = Platform {
            home: Some(PathBuf::from("/srv/op")),
            service_parent: None,
            session_dir: None,
            service_rendezvous: None,
        };
        let built = build(
            &mut resolved,
            Network::Regtest,
            RunMode::User,
            &platform,
            None,
        );
        assert!(built.is_ok(), "a SOCKS pair with its proxy builds");
        let line = effective_configuration(
            &TABLE,
            &resolved,
            &ConfigFileFate::DefaultAbsent("/etc/shekyl/shekyld-regtest.toml".into()),
        );
        assert!(line.starts_with("effective configuration: config-file=none-at:/etc/shekyl/shekyld-regtest.toml (default)"), "{line}");
        assert!(line.contains("dev-difficulty=7 (cli)"), "{line}");
        assert!(line.contains("log-level=info (file:3)"), "{line}");
        assert!(line.contains("tor-socks-username=set (file:1)"), "{line}");
        assert!(line.contains("tor-socks-password=set (file:2)"), "{line}");
        assert!(!line.contains("hunter2"), "{line}");
        assert!(
            line.contains("p2p-upload-max=unlimited (default)"),
            "{line}"
        );
        let root = crate::paths::root(&platform, RunMode::User, "data-dir").unwrap();
        let data = crate::paths::data_dir_default(&root, Network::Regtest);
        let log = crate::paths::log_file_default(&root, Network::Regtest);
        assert!(
            line.contains(&format!("data-dir={} (default)", data.display())),
            "{line}"
        );
        assert!(
            line.contains(&format!("log-file={} (default)", log.display())),
            "{line}"
        );
        assert!(
            line.contains("clearnet-listen=0.0.0.0:14021 (default)"),
            "{line}"
        );
        assert!(
            !line.contains("rpc-listen="),
            "a node run as its owner has no channel listener: {line}"
        );
        assert!(!line.contains("tor-file="), "{line}");
        assert!(resolved.get("tor-file").is_none());
        assert!(line.contains("mine=off (default)"), "{line}");
        assert!(
            !line.contains("mine-address="),
            "unset rows do not print: {line}"
        );
        let levers = dev_levers(&TABLE, &resolved);
        assert_eq!(
            levers,
            vec!["development lever set: dev-difficulty=7".to_owned()]
        );
    }

    /// The startup line names the file that was read, the default path at
    /// which none was found, or that none was asked for. Red edit: report
    /// [`ConfigFileFate::DefaultAbsent`] for [`ConfigFileFate::None`].
    #[test]
    fn the_line_says_when_no_file_was_asked_for() {
        let (resolved, _) = setup(&["--tor", "off"], "");
        let none = effective_configuration(&TABLE, &resolved, &ConfigFileFate::None);
        assert!(
            none.starts_with("effective configuration: config-file=none (cli)"),
            "{none}"
        );
        let absent = effective_configuration(
            &TABLE,
            &resolved,
            &ConfigFileFate::DefaultAbsent("/etc/x.toml".into()),
        );
        assert!(
            absent.contains("config-file=none-at:/etc/x.toml (default)"),
            "{absent}"
        );
        let read = effective_configuration(
            &TABLE,
            &resolved,
            &ConfigFileFate::Read("/srv/shekyld.toml".into()),
        );
        assert!(
            read.contains("config-file=/srv/shekyld.toml (cli)"),
            "{read}"
        );
    }

    /// `mine-address` prints shortened: the first and last eight characters
    /// and nothing of the middle. Red edit: print the full address.
    #[test]
    fn the_mine_address_prints_shortened() {
        let text = shekyl_address::ShekylAddress::new(
            shekyl_address::Network::Mainnet,
            [0xaa; 32],
            [0xbb; 32],
            [0xee; shekyl_address::MSG_SIGN_PK_LEN],
            [0xa5; shekyl_address::CLAIM_ANCHOR_LEN],
            vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN],
        )
        .encode()
        .unwrap();
        let (resolved, _) = setup(&["--mine-address", &text, "--tor", "off"], "");
        let line = effective_configuration(
            &TABLE,
            &resolved,
            &ConfigFileFate::DefaultAbsent("/etc/x.toml".into()),
        );
        let want = format!(
            "mine-address={}…{} (cli)",
            &text[..8],
            &text[text.len() - 8..]
        );
        assert!(line.contains(&want), "{line}");
        assert!(!line.contains(&text[8..text.len() - 8]), "{line}");
        assert_eq!(shortened("sixteen-chars-ok"), "sixteen-chars-ok");
    }

    /// The armed-lever switch announces itself in exactly this text.
    /// Harnesses match the line, and
    /// `scripts/ci/check_armed_lever_launchers.py` holds every copy of it
    /// to this assertion.
    #[test]
    fn the_armed_lever_switch_announces_itself() {
        let (resolved, _) = setup(&["--network", "regtest", "--tor", "off", "--dev-rpc"], "");
        assert_eq!(
            dev_levers(&TABLE, &resolved),
            vec!["development lever set: dev-rpc=true".to_owned()]
        );
    }

    #[test]
    fn the_posture_names_the_connectors_and_dial_only() {
        let (_, c) = setup(&[], "");
        assert_eq!(posture(&c), "posture: clearnet and Tor; clearnet address not advertised; Tor managed: a per-boot onion");
        let key = std::env::temp_dir().join("hs_ed25519_secret_key");
        let (_, c) = setup(&["--tor-onion-key-file", key.to_str().unwrap()], "");
        assert_eq!(posture(&c), "posture: clearnet and Tor; clearnet address not advertised; Tor managed: a persistent onion");
        let (_, c) = setup(&["--clearnet", "off", "--tor", "off"], "");
        assert_eq!(posture(&c), "posture: offline: no clearnet and no Tor");
        let (_, c) = setup(&["--clearnet-listen", "none", "--tor", "off"], "");
        assert_eq!(posture(&c), "posture: clearnet-only: Tor is off; clearnet dial-only: no listener; clearnet address not advertised");
        let _ = RunMode::User;
        let _ = Network::Mainnet;
    }

    /// Start and the check share this order: the effective configuration,
    /// then the levers, the posture and the walk's warnings.
    #[test]
    fn the_announcements_lead_with_the_effective_configuration() {
        let (resolved, config) = setup(&["--network", "regtest", "--dev-difficulty", "7"], "");
        let warnings = vec!["warning: managed Tor: example".to_owned()];
        let announced = announcements(
            &TABLE,
            &resolved,
            &ConfigFileFate::DefaultAbsent("/etc/shekyl/shekyld-regtest.toml".into()),
            &config,
            &warnings,
        );
        assert!(announced.effective.starts_with("effective configuration: "));
        let posture_at = announced
            .rest
            .iter()
            .position(|line| line.starts_with("posture:"))
            .expect("the posture is one of the lines");
        assert!(announced.rest[..posture_at]
            .iter()
            .any(|line| line.starts_with("development lever set: ")));
        assert_eq!(
            announced.rest.last().map(String::as_str),
            Some("warning: managed Tor: example")
        );
        let lines = announced.into_lines();
        assert!(lines[0].starts_with("effective configuration: "));
        assert!(lines.len() > 1);
    }
}
