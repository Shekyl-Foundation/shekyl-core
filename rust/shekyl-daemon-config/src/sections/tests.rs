// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use shekyl_options::{Code, Diagnostic, Source, Value};

use super::{
    build, link_limits, log_location_writable, read_ban_file, Ban, Clearnet, DaemonConfig, Onion,
    Socks, SocksCredential, Tor,
};
use crate::network::Network;
use crate::platform::{Platform, RunMode};
use crate::resolve::{choosers, resolve};
use crate::table::TABLE;

/// A fixture path that is absolute on the host running the test: `unix`
/// as written on Unix, `C:` and backslashes on Windows, where `/srv/op` is
/// not absolute and the path kinds refuse it (DC-F40). A TOML fixture
/// quotes the result with `'…'`, the literal string, so the backslashes
/// are not escapes.
fn abs(unix: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", unix.replace('/', "\\"))
    } else {
        unix.to_owned()
    }
}

/// The per-account root under the fixture home: `Shekyl` on Windows,
/// `.shekyl` elsewhere (IG-13).
fn home_root() -> PathBuf {
    PathBuf::from(abs("/srv/op")).join(if cfg!(windows) { "Shekyl" } else { ".shekyl" })
}

fn platform() -> Platform {
    Platform {
        home: Some(PathBuf::from(abs("/srv/op"))),
        service_parent: Some(PathBuf::from(abs("/var/lib"))),
        session_dir: None,
        service_rendezvous: None,
    }
}

fn build_from(cli: &[&str], file: &str) -> Result<DaemonConfig, Vec<Diagnostic>> {
    let args: Vec<OsString> = cli.iter().map(OsString::from).collect();
    let cli = shekyl_options::read_cli(&TABLE, args)?;
    let (network, mode) = choosers(&cli);
    let given = shekyl_options::read_file(&TABLE, Path::new("/etc/shekyl/x.toml"), file)?;
    let mut resolved = resolve(&TABLE, network, cli, given)?;
    build(&mut resolved, network, mode, &platform(), None)
}

fn codes(r: Result<DaemonConfig, Vec<Diagnostic>>) -> Vec<(Code, String)> {
    r.expect_err("expected refusals")
        .into_iter()
        .map(|d| (d.code, d.option.unwrap_or_default()))
        .collect()
}

#[test]
fn the_defaults_build_a_managed_tor_clearnet_node_on_mainnet() {
    let c = build_from(&[], "").unwrap();
    assert_eq!(c.network, Network::Mainnet);
    assert_eq!(c.data_dir, home_root().join("mainnet"));
    assert_eq!(
        c.logging.file,
        home_root().join("mainnet").join("shekyld-mainnet.log")
    );
    assert_eq!(c.logging.directive().as_str(), "warn");
    assert_eq!(
        c.tor,
        Tor::Managed {
            binary: None,
            onion_key: None
        }
    );
    assert!(
        matches!(&c.clearnet, Clearnet::On { listen, socks: None, advertise } if listen.len() == 1 && listen[0].port() == 11021 && advertise.is_empty())
    );
    assert!(c.rpc.channel_listen.is_empty());
    assert!(c.rpc.view_listen.is_empty());
    assert_eq!(c.rpc.connections_max.get(), 25);
    assert_eq!(c.p2p.upload_max, None);
    assert!(c.dev.sync);
    assert!(!c.offline());
}

#[test]
fn explicit_paths_are_taken_as_given_and_defaults_follow_the_network() {
    let c = build_from(
        &["--network", "testnet", "--data-dir", &abs("/srv/chain")],
        &format!("log-file = '{}'\n", abs("/var/log/s.log")),
    )
    .unwrap();
    assert_eq!(c.data_dir, PathBuf::from(abs("/srv/chain")));
    assert_eq!(c.logging.file, PathBuf::from(abs("/var/log/s.log")));
    assert!(matches!(&c.clearnet, Clearnet::On { listen, .. } if listen[0].port() == 12021));
}

#[test]
fn no_home_refuses_each_path_that_needs_it_and_not_an_explicit_one() {
    let args: Vec<OsString> = ["--data-dir", &abs("/srv/chain")]
        .iter()
        .map(OsString::from)
        .collect();
    let cli = shekyl_options::read_cli(&TABLE, args).unwrap();
    let mut resolved = resolve(&TABLE, Network::Mainnet, cli, Vec::new()).unwrap();
    let d = build(
        &mut resolved,
        Network::Mainnet,
        RunMode::User,
        &Platform::default(),
        None,
    )
    .unwrap_err();
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].code, d[0].option.as_deref()),
        (Code::PathNoHome, Some("log-file"))
    );
}

#[test]
fn an_operator_tor_needs_its_socks_and_an_onion_needs_its_listener() {
    assert_eq!(
        codes(build_from(&["--tor", "operator"], "")),
        vec![(Code::ValueRequires, "tor".into())]
    );
    let c = build_from(&["--tor", "operator", "--tor-socks", "127.0.0.1:9050"], "").unwrap();
    assert!(matches!(c.tor, Tor::Operator { onion: None, .. }));
    let host = shekyl_onion_v3_hostname();
    let d = codes(build_from(
        &[
            "--tor",
            "operator",
            "--tor-socks",
            "127.0.0.1:9050",
            "--tor-onion",
            &format!("{host}:11021"),
        ],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueRequires, "tor-onion".into())]);
    let c = build_from(
        &[
            "--tor",
            "operator",
            "--tor-socks",
            "127.0.0.1:9050",
            "--tor-onion",
            &format!("{host}:11021"),
            "--tor-onion-listen",
            "127.0.0.1:41021",
        ],
        "",
    )
    .unwrap();
    assert!(matches!(
        c.tor,
        Tor::Operator {
            onion: Some(Onion {
                virtual_port: 11021,
                ..
            }),
            ..
        }
    ));
}

/// A valid v3 onion: the Ed25519 base point's hostname.
fn shekyl_onion_v3_hostname() -> String {
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    shekyl_onion_v3::v3_onion_hostname(&b)
}

/// **A child that asks for nothing confirms a parent that refuses it**
/// (Rick, 2026-11-18). `clearnet off` with `clearnet-listen none` or
/// `clearnet-advertise none` is no clearnet, said twice, on the command
/// line or in the file. `p2p-peer none` and `p2p-closed-peer none` beside
/// both connectors off confirm the same way. An endpoint under an off
/// connector is still a request and a conflict (the test below). Red edit:
/// in `Value::bearing`, classify an empty list as `Request`.
#[test]
fn an_absence_confirms_a_parent_that_refuses_the_row() {
    let c = build_from(
        &[
            "--clearnet",
            "off",
            "--clearnet-listen",
            "none",
            "--clearnet-advertise",
            "none",
            "--p2p-peer",
            "none",
            "--p2p-closed-peer",
            "none",
            "--tor",
            "off",
        ],
        "",
    )
    .expect("absence beside an off connector is accepted");
    assert!(c.offline());
    let c = build_from(
        &["--clearnet", "off", "--tor", "off"],
        "clearnet-listen = \"none\"\nclearnet-advertise = \"none\"\n",
    )
    .expect("the same from the file");
    assert!(c.offline());
}

#[test]
fn a_connector_that_is_off_cannot_carry_its_endpoints_or_its_peers() {
    let d = codes(build_from(
        &["--tor", "off", "--tor-socks", "127.0.0.1:9050"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "tor-socks".into())]);
    let d = codes(build_from(
        &["--clearnet", "off", "--clearnet-listen", "0.0.0.0:11021"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "clearnet-listen".into())]);
    let d = codes(build_from(
        &["--clearnet", "off", "--clearnet-advertise", "8.8.8.8:1"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "clearnet-advertise".into())]);
    let d = codes(build_from(
        &["--clearnet", "off", "--p2p-peer", "8.8.8.8:11021"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "p2p-peer".into())]);
    let d = codes(build_from(
        &["--tor-file", &abs("/opt/tor"), "--tor", "off"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "tor-file".into())]);
    let c = build_from(&["--clearnet", "off", "--tor", "off"], "").unwrap();
    assert!(c.offline());
}

/// **`tor-onion-key-file` is the managed Tor's, and only its.** Under
/// `tor = managed` (the default) the path reaches `Tor::Managed`; under
/// `tor = off` and `tor = operator` it is a conflict, as `tor-file` is. Red
/// edit: drop either `CHILDREN` row, or the read in `managed_binary`.
#[test]
fn the_onion_key_file_is_the_managed_tors_alone() {
    let key = abs("/var/lib/shekyl/onion/hs_ed25519_secret_key");
    let c = build_from(&["--tor-onion-key-file", &key], "").unwrap();
    assert_eq!(
        c.tor,
        Tor::Managed {
            binary: None,
            onion_key: Some(PathBuf::from(&key)),
        }
    );
    let d = codes(build_from(
        &["--tor-onion-key-file", &key, "--tor", "off"],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "tor-onion-key-file".into())]);
    let d = codes(build_from(
        &[
            "--tor-onion-key-file",
            &key,
            "--tor",
            "operator",
            "--tor-socks",
            "127.0.0.1:9050",
        ],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueConflict, "tor-onion-key-file".into())]);
}

#[test]
fn socks_credentials_need_each_other_and_their_endpoint() {
    let d = codes(build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        "clearnet-socks-username = \"u\"\n",
    ));
    assert_eq!(
        d,
        vec![(Code::ValueRequires, "clearnet-socks-username".into())],
        "a username names the password it needs"
    );
    let d = codes(build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        "clearnet-socks-password = \"p\"\n",
    ));
    assert_eq!(
        d,
        vec![(Code::ValueRequires, "clearnet-socks-password".into())]
    );
    let d = codes(build_from(
        &[],
        "clearnet-socks-username = \"u\"\nclearnet-socks-password = \"p\"\n",
    ));
    assert_eq!(
        d,
        vec![
            (Code::ValueRequires, "clearnet-socks-username".into()),
            (Code::ValueRequires, "clearnet-socks-password".into())
        ],
        "a pair without its proxy names the proxy"
    );
    let c = build_from(&["--clearnet-socks", "127.0.0.1:1080"], "").unwrap();
    assert!(matches!(
        c.clearnet,
        Clearnet::On {
            socks: Some(Socks { endpoint, credential: None }),
            ..
        } if endpoint.port() == 1080
    ));
}

#[test]
fn a_socks_pair_is_carried_to_its_proxy_and_never_shown() {
    let c = build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        "clearnet-socks-username = \"u\"\nclearnet-socks-password = \"hunter2\"\n",
    )
    .unwrap();
    let Clearnet::On {
        socks: Some(Socks {
            credential: Some(credential),
            ..
        }),
        ..
    } = &c.clearnet
    else {
        panic!("the clearnet proxy carries its pair: {:?}", c.clearnet);
    };
    assert_eq!(credential.username(), b"u");
    assert_eq!(credential.password(), b"hunter2");
    assert!(
        !format!("{c:?}").contains("hunter2"),
        "the configuration's Debug shows no secret"
    );
    let c = build_from(
        &["--tor", "operator", "--tor-socks", "127.0.0.1:9050"],
        "tor-socks-username = \"op\"\ntor-socks-password = \"pw\"\n",
    )
    .unwrap();
    assert!(matches!(
        &c.tor,
        Tor::Operator {
            socks: Socks { credential: Some(credential), .. },
            ..
        } if credential.username() == b"op" && credential.password() == b"pw"
    ));
}

#[test]
fn a_socks_pair_is_one_to_255_bytes_each_as_rfc_1929_carries_it() {
    // Empty: the grammar refuses an empty secret before the sections read it.
    let d = codes(build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        "clearnet-socks-username = \"\"\nclearnet-socks-password = \"p\"\n",
    ));
    assert_eq!(
        d,
        vec![(Code::ValueSyntax, "clearnet-socks-username".into())]
    );
    // Longer than RFC 1929's one-byte length can carry.
    let long = "x".repeat(SocksCredential::MAX_BYTES + 1);
    let d = build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        &format!("clearnet-socks-username = \"{long}\"\nclearnet-socks-password = \"{long}\"\n"),
    )
    .unwrap_err();
    let found: Vec<(Code, String)> = d
        .iter()
        .map(|d| (d.code, d.option.clone().unwrap_or_default()))
        .collect();
    assert_eq!(
        found,
        vec![
            (Code::ValueRange, "clearnet-socks-username".into()),
            (Code::ValueRange, "clearnet-socks-password".into())
        ]
    );
    assert!(
        !format!("{d:?}").contains(&long),
        "a refusal never prints the secret"
    );
    let most = "x".repeat(SocksCredential::MAX_BYTES);
    assert!(build_from(
        &["--clearnet-socks", "127.0.0.1:1080"],
        &format!("clearnet-socks-username = \"{most}\"\nclearnet-socks-password = \"{most}\"\n"),
    )
    .is_ok());
}

#[test]
fn advertise_takes_one_endpoint_per_family() {
    let d = codes(build_from(
        &[
            "--clearnet-advertise",
            "8.8.8.8:1",
            "--clearnet-advertise",
            "9.9.9.9:1",
        ],
        "",
    ));
    assert_eq!(d, vec![(Code::ValueRange, "clearnet-advertise".into())]);
    assert!(build_from(
        &[
            "--clearnet-advertise",
            "8.8.8.8:1",
            "--clearnet-advertise",
            "[2a01:4f8::1]:1"
        ],
        ""
    )
    .is_ok());
}

#[test]
fn a_mining_address_is_checked_against_the_network() {
    let d = codes(build_from(&["--mine-address", "shekyl1notanaddress"], ""));
    assert_eq!(d, vec![(Code::ValueSyntax, "mine-address".into())]);
}

#[test]
fn log_categories_become_the_owners_directive() {
    let c = build_from(
        &[
            "--log-level",
            "info",
            "--log-category",
            "p2p=debug",
            "--log-category",
            "rpc=trace",
        ],
        "",
    )
    .unwrap();
    let d = c.logging.directive();
    assert!(d.as_str().starts_with("info,"), "{d}");
    assert!(
        d.as_str().contains("shekyl_dialer=debug")
            && d.as_str().contains("shekyl_daemon_rpc=trace"),
        "{d}"
    );
    let sink = c.logging.file_sink();
    assert_eq!(sink.filename_prefix, "shekyld-mainnet.log");
}

/// A C++ log category is not a subsystem: the key is refused where it is
/// read, on the command line and in the file, so a configuration written
/// for the C++ daemon fails at start instead of filtering nothing.
#[test]
fn a_cxx_log_category_is_refused_as_a_key() {
    let cli = build_from(&["--log-category", "net=debug"], "").unwrap_err();
    assert_eq!(cli[0].option.as_deref(), Some("log-category"), "{cli:?}");
    let file = build_from(&[], "log-category = { blockchain = \"debug\" }\n").unwrap_err();
    assert_eq!(file[0].option.as_deref(), Some("log-category"), "{file:?}");
    // The same form with a subsystem key is the user guide's example, and
    // builds: the refusal is the key's.
    let ok = build_from(&[], "log-category = { p2p = \"debug\", tor = \"trace\" }\n").unwrap();
    assert!(ok
        .logging
        .directive()
        .as_str()
        .contains("shekyl_dialer=debug"));
}

/// A view listener given an address alone binds at the network's view port,
/// the channel port plus one (Rick, 2026-11-17); a port given is kept; the file
/// takes the same spelling.
#[test]
fn a_view_listener_without_a_port_takes_the_network_view_port() {
    let c = build_from(&["--rpc-view-listen", "127.0.0.1"], "").unwrap();
    assert_eq!(c.rpc.view_listen, vec!["127.0.0.1:11030".parse().unwrap()]);
    let c = build_from(&["--network", "testnet", "--rpc-view-listen", "::1"], "").unwrap();
    assert_eq!(c.rpc.view_listen, vec!["[::1]:12030".parse().unwrap()]);
    let c = build_from(&["--rpc-view-listen", "127.0.0.1:2000"], "").unwrap();
    assert_eq!(c.rpc.view_listen, vec!["127.0.0.1:2000".parse().unwrap()]);
    let c = build_from(&[], "rpc-view-listen = [\"127.0.0.1\"]\n").unwrap();
    assert_eq!(c.rpc.view_listen, vec!["127.0.0.1:11030".parse().unwrap()]);
}

/// The plaintext full-access listener is deleted (RT-W12 D7): the name is
/// refused, on the command line and in the file, and the refusal names
/// where its callers went. An operator's unit file gives it with its
/// address, and that is one refusal: the address is the retired row's,
/// not a stray word. Red edit: restore the row as public, and both starts
/// build; or record the row as taking nothing, and the command line gains
/// a `config.cli.syntax` for the address.
#[test]
fn the_admin_listener_is_refused_and_names_its_successors() {
    for result in [
        build_from(&["--rpc-admin-listen", "127.0.0.1:11029"], ""),
        build_from(&[], "rpc-admin-listen = [\"127.0.0.1:11029\"]\n"),
    ] {
        let refusals = result.expect_err("the admin listener is refused");
        assert_eq!(
            refusals
                .iter()
                .map(|d| (d.code, d.option.clone().unwrap_or_default()))
                .collect::<Vec<_>>(),
            vec![(Code::NameRejected, "rpc-admin-listen".into())]
        );
        let text = refusals[0].to_string();
        assert!(
            text.contains("rpc-listen") && text.contains("rpc-view-listen"),
            "{text}"
        );
    }
}

#[test]
fn the_ban_file_is_read_at_parse_and_a_bad_line_is_named() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("bans");
    std::fs::write(
        &p,
        "# comment\n10.0.0.0/8 # a subnet\n8.8.8.8\n9.9.9.9:11021\n\n",
    )
    .unwrap();
    let c = build_from(&["--p2p-ban-file", p.to_str().unwrap()], "").unwrap();
    assert_eq!(c.p2p.bans.len(), 3);
    assert_eq!(c.p2p.bans[0], Ban::Subnet(Ipv4Addr::new(10, 0, 0, 0), 8));
    assert!(matches!(c.p2p.bans[2], Ban::Peer(endpoint) if endpoint.port() == 11021));
    std::fs::write(&p, "8.8.8.8\nnot an address\n").unwrap();
    let e = read_ban_file(&p).unwrap_err();
    assert_eq!(e.code, Code::BanFileLine);
    assert_eq!(e.get("line"), Some("2"));
    // The ban table is keyed by IP: an onion line is refused, not read
    // and silently never applied.
    std::fs::write(
        &p,
        format!("8.8.8.8\n{}:11021\n", shekyl_onion_v3_hostname()),
    )
    .unwrap();
    let e = read_ban_file(&p).unwrap_err();
    assert_eq!((e.code, e.get("line")), (Code::BanFileLine, Some("2")));
    let e = read_ban_file(&d.path().join("missing")).unwrap_err();
    assert_eq!(e.code, Code::BanFileUnreadable);
}

#[test]
fn the_log_location_is_created_or_refused() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("logs").join("shekyld-mainnet.log");
    log_location_writable(&f).unwrap();
    assert!(f.is_file());
    let blocked = d.path().join("file");
    std::fs::write(&blocked, "").unwrap();
    let e = log_location_writable(&blocked.join("x.log")).unwrap_err();
    assert_eq!(e.code, Code::LogUnwritable);
}

#[test]
fn notify_commands_and_levers_are_carried() {
    let c = build_from(
        &[
            "--network",
            "regtest",
            "--dev-difficulty",
            "1",
            "--dev-sync",
            "off",
        ],
        &format!(
            "notify-block = ['{}', '{{height}}']\n",
            abs("/usr/bin/logger")
        ),
    )
    .unwrap();
    assert_eq!(
        c.notify.block.as_deref(),
        Some(&[abs("/usr/bin/logger"), "{height}".to_owned()][..])
    );
    assert_eq!(c.dev.difficulty, Some(1));
    assert!(!c.dev.sync);
    assert_eq!(c.mine.threads, None, "auto");
}

/// `mine` defaults off; `on` needs `mine-address`, refused at parse naming
/// that row (IG-11; Rick, 2026-11-02); an address alone starts nothing.
/// Red edit: let `mine = on` build without an address.
#[test]
fn mine_on_needs_an_address_and_an_address_alone_starts_nothing() {
    let c = build_from(&[], "").unwrap();
    assert!(!c.mine.start);
    assert_eq!(
        codes(build_from(&["--mine", "on"], "")),
        vec![(Code::ValueRequires, "mine".into())]
    );
    let refused = build_from(&["--mine", "on"], "").unwrap_err();
    assert_eq!(
        refused[0].params,
        vec![("requires", "mine-address".to_owned())]
    );
    assert_eq!(
        codes(build_from(&["--mine", "maybe"], "")),
        vec![(Code::ValueWord, "mine".into())]
    );
    let text = shekyl_address::ShekylAddress::new(
        shekyl_address::Network::Mainnet,
        [0xaa; 32],
        [0xbb; 32],
        [0xee; shekyl_address::MSG_SIGN_PK_LEN],
        vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN],
    )
    .encode()
    .unwrap();
    let c = build_from(&["--mine-address", &text], "").unwrap();
    assert!(!c.mine.start, "an address alone starts nothing");
    let c = build_from(&["--mine", "on", "--mine-address", &text], "").unwrap();
    assert!(c.mine.start);
    let c = build_from(&["--mine", "off", "--mine-address", &text], "").unwrap();
    assert!(!c.mine.start);
}

/// The decode's keys stay with the address. The miner assembles from them
/// and does not parse the text a second time.
#[test]
fn a_mining_address_keeps_the_decoded_keys() {
    let addr = shekyl_address::ShekylAddress::new(
        shekyl_address::Network::Mainnet,
        [0xaa; 32],
        [0xbb; 32],
        [0xee; shekyl_address::MSG_SIGN_PK_LEN],
        vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN],
    );
    let text = addr.encode().unwrap();
    let c = build_from(&["--mine-address", &text], "").unwrap();
    let mined = c.mine.address.expect("the address decoded");
    assert_eq!(mined.text, text);
    assert_eq!(mined.spend, [0xaa; 32]);
    assert_eq!(mined.view, [0xbb; 32]);
    assert_eq!(mined.ml_kem, vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN]);
    assert_eq!(
        mined.x25519,
        shekyl_crypto_pq::montgomery::ed25519_pk_to_x25519_pk(&[0xbb; 32]).unwrap(),
        "the coinbase's X25519 half is the view key's image"
    );
}

/// An address whose keys no coinbase can pay is refused at the row, once:
/// the C++ decode's checks (`coinbase_recipient`), and the full address.
#[test]
fn a_mining_address_a_coinbase_cannot_pay_is_refused() {
    let off_curve = (2u8..=255)
        .map(|y| {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| {
            shekyl_crypto_pq::account::coinbase_recipient(
                bytes,
                &[0xbb; 32],
                &[0xcc; shekyl_address::PQC_PAYLOAD_LEN],
            ) == Err(shekyl_crypto_pq::account::RecipientRefused::SpendKeyNotAPoint)
        })
        .expect("about half of all encodings are not points");
    let address = |spend: [u8; 32], ml_kem: Vec<u8>| {
        shekyl_address::ShekylAddress::new(
            shekyl_address::Network::Mainnet,
            spend,
            [0xbb; 32],
            [0xee; shekyl_address::MSG_SIGN_PK_LEN],
            ml_kem,
        )
    };
    let full = address(off_curve, vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN])
        .encode()
        .unwrap();
    let malformed = address([0xaa; 32], vec![0xff; shekyl_address::PQC_PAYLOAD_LEN])
        .encode()
        .unwrap();
    let display = address([0xaa; 32], vec![0xcc; shekyl_address::PQC_PAYLOAD_LEN])
        .encode_classical_display()
        .unwrap();
    for (text, reason) in [
        (full, "spend key is not a valid curve point"),
        (malformed, "ML-KEM-768 key is not a well-formed"),
        (display, "mine to the full address"),
    ] {
        let refused = build_from(&["--mine-address", &text], "").expect_err("refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].code, Code::ValueSyntax);
        assert_eq!(refused[0].option.as_deref(), Some("mine-address"));
        let expected = refused[0]
            .params
            .iter()
            .find(|(key, _)| *key == "expected")
            .map(|(_, value)| value.as_str());
        assert!(
            expected.is_some_and(|said| said.contains(reason)),
            "{reason}: {expected:?}"
        );
    }
}

/// A row the table fills is not replaced with a quieter default when it is
/// missing. `rpc-connections-max` in particular must not become 1.
#[test]
fn a_missing_defaulted_row_is_a_fault() {
    let cli = shekyl_options::read_cli(&TABLE, std::iter::empty::<OsString>()).unwrap();
    let (network, mode) = choosers(&cli);
    let mut resolved = resolve(&TABLE, network, cli, Vec::new()).unwrap();
    resolved.values.remove("rpc-connections-max");
    resolved.values.remove("log-level");
    let err = build(&mut resolved, network, mode, &platform(), None).unwrap_err();
    assert!(err.iter().any(|d| {
        d.code == Code::ValueSyntax && d.option.as_deref() == Some("rpc-connections-max")
    }));
    assert!(err
        .iter()
        .any(|d| d.code == Code::ValueSyntax && d.option.as_deref() == Some("log-level")));
}

/// A rate the constructor did not admit is a fault, not an unlimited link.
#[test]
fn a_rate_of_the_wrong_arm_is_not_unlimited() {
    let cli = shekyl_options::read_cli(&TABLE, std::iter::empty::<OsString>()).unwrap();
    let (network, _) = choosers(&cli);
    let mut resolved = resolve(&TABLE, network, cli, Vec::new()).unwrap();
    resolved
        .values
        .insert("p2p-upload-max", (Value::Integer(1), Source::Cli));
    let err = link_limits(&resolved).unwrap_err();
    assert!(err
        .iter()
        .any(|d| d.code == Code::ValueSyntax && d.option.as_deref() == Some("p2p-upload-max")));
    let (upload, download) = link_limits(
        &resolve(
            &TABLE,
            Network::Mainnet,
            shekyl_options::read_cli(&TABLE, std::iter::empty::<OsString>()).unwrap(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!((upload, download), (None, None));
}

/// An integer past `u32::MAX` is the row's range, not a count of 1.
#[test]
fn a_count_past_u32_is_a_range_fault() {
    let cli = shekyl_options::read_cli(&TABLE, std::iter::empty::<OsString>()).unwrap();
    let (network, mode) = choosers(&cli);
    let mut resolved = resolve(&TABLE, network, cli, Vec::new()).unwrap();
    resolved.values.insert(
        "rpc-connections-max",
        (Value::Integer(u64::from(u32::MAX) + 1), Source::Cli),
    );
    let err = build(&mut resolved, network, mode, &platform(), None).unwrap_err();
    assert!(err.iter().any(|d| {
        d.code == Code::ValueRange && d.option.as_deref() == Some("rpc-connections-max")
    }));
}

/// The values a default start uses are in the map, with source `default`.
/// `tor-file` stays absent: it is a search, not a path this build invents.
/// Clearnet off does not name a listen the process does not open.
#[test]
fn derived_defaults_are_in_the_map_and_clearnet_off_names_no_listen() {
    let mut resolved = resolve(
        &TABLE,
        Network::Mainnet,
        shekyl_options::read_cli(&TABLE, std::iter::empty::<OsString>()).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let config = build(
        &mut resolved,
        Network::Mainnet,
        RunMode::User,
        &platform(),
        None,
    )
    .unwrap();
    for name in ["data-dir", "log-file", "clearnet-listen"] {
        assert_eq!(resolved.source(name), Some(&Source::Default), "{name}");
    }
    assert!(resolved.get("tor-file").is_none());
    // A node run as its owner has the owner's socket, not a channel.
    assert!(resolved.get("rpc-listen").is_none());
    assert_eq!(
        resolved.get("data-dir").map(Value::render).as_deref(),
        Some(config.data_dir.display().to_string()).as_deref()
    );

    let mut off = resolve(
        &TABLE,
        Network::Mainnet,
        shekyl_options::read_cli(
            &TABLE,
            ["--clearnet", "off", "--tor", "off"]
                .into_iter()
                .map(OsString::from),
        )
        .unwrap(),
        Vec::new(),
    )
    .unwrap();
    build(&mut off, Network::Mainnet, RunMode::User, &platform(), None).unwrap();
    assert!(off.get("clearnet-listen").is_none());
    assert_eq!(off.source("data-dir"), Some(&Source::Default));
}

/// A `shekyld.toml` saved by a Windows editor ends its lines with CRLF.
/// `file::open` reads the bytes as they are (`read_to_string`, no
/// conversion) and `read_file` parses them as TOML, which treats CRLF as
/// a newline, so the CRLF text builds the same configuration as its LF
/// twin, and a refusal in it names the same line (review 3 §3 of the
/// Rust-binary PR; DC-F42). Red edit: make the parser refuse `\r`.
#[test]
fn a_crlf_file_builds_what_its_lf_twin_builds() {
    let lf = format!(
        "log-level = 'debug'\nmine-threads = 2\nnotify-block = ['{}', '{{height}}']\n",
        abs("/usr/bin/logger")
    );
    let crlf = lf.replace('\n', "\r\n");
    assert!(crlf.contains("\r\n") && !lf.contains('\r'));
    let from_lf = build_from(&[], &lf).unwrap();
    let from_crlf = build_from(&[], &crlf).unwrap();
    assert_eq!(from_crlf, from_lf);
    assert_eq!(from_crlf.mine.threads.map(std::num::NonZero::get), Some(2));

    let bad = "log-level = 'debug'\r\nmine-threads = 'two'\r\n";
    let refused = build_from(&[], bad).unwrap_err();
    assert_eq!(
        refused[0].option.as_deref(),
        Some("mine-threads"),
        "{refused:?}"
    );
    assert!(
        matches!(&refused[0].source, Source::File { line: 2, .. }),
        "{:?}",
        refused[0].source
    );
}

/// A named instance is a second node and keeps its own state, so it names
/// its own data directory (`RPC_CHANNEL.md` §7.1). Red edit: drop the
/// `given("data-dir")` check and the first assertion fails.
#[test]
fn a_named_instance_needs_its_own_data_directory() {
    assert_eq!(
        codes(build_from(&["--instance", "bench"], "")),
        vec![(Code::ValueRequires, "instance".into())]
    );
    let c = build_from(
        &["--instance", "bench", "--data-dir", &abs("/srv/bench")],
        "",
    )
    .unwrap();
    assert_eq!(
        c.rpc.instance,
        shekyl_rpc_rendezvous::Instance::Named(
            shekyl_rpc_rendezvous::InstanceName::parse("bench").unwrap()
        )
    );
    assert_eq!(
        build_from(&[], "").unwrap().rpc.instance,
        shekyl_rpc_rendezvous::Instance::Default
    );
}

/// A service's data directory is its fixed root's, one per network, so
/// `data-dir` is refused with `service`, from either surface; so is a named
/// instance, a second node that needs a data directory of its own (Rick,
/// 2026-12-11). Red edit: drop the run-mode rule after `taken_path` in
/// `build`, and the given directory builds.
#[cfg(not(windows))]
#[test]
fn a_service_takes_no_data_directory_and_no_instance() {
    let conflict = |option: &str| vec![(Code::ValueConflict, option.to_owned())];
    assert_eq!(
        codes(build_from(&["--service", "--data-dir", "/srv/chain"], "")),
        conflict("data-dir")
    );
    assert_eq!(
        codes(build_from(&["--service"], "data-dir = \"/srv/chain\"\n")),
        conflict("data-dir")
    );
    assert_eq!(
        codes(build_from(&["--service", "--instance", "bench"], "")),
        conflict("instance")
    );
    let c = build_from(&["--service", "--network", "testnet"], "").unwrap();
    assert_eq!(c.data_dir, PathBuf::from("/var/lib/shekyl/testnet"));
}

/// The instance name's rule is the channel crate's, and `default` names
/// the default instance (`RPC_CHANNEL.md` §7.1).
#[test]
fn an_instance_name_outside_the_rule_is_refused_at_parse() {
    for bad in ["default", "Bench", "-bench", "a_b", "seventeen-chars-x"] {
        let refused =
            build_from(&["--instance", bad, "--data-dir", &abs("/srv/bench")], "").expect_err(bad);
        assert_eq!(refused.len(), 1, "{bad}");
        assert_eq!(refused[0].code, Code::ValueRange, "{bad}");
        assert_eq!(refused[0].option.as_deref(), Some("instance"), "{bad}");
    }
}

/// A service serves no owner socket, so a socket directory with `service`
/// is refused rather than ignored (IG-Q105). Red edit: drop the conflict and
/// the service start builds.
#[cfg(not(windows))]
#[test]
fn a_service_is_given_no_socket_directory() {
    let paths = ["--log-file", "/var/log/shekyl/shekyld.log"];
    let mut with_dir = vec!["--service", "--rpc-socket-dir", "/run/shekyl"];
    with_dir.extend(paths);
    assert_eq!(
        codes(build_from(&with_dir, "")),
        vec![(Code::ValueConflict, "rpc-socket-dir".into())]
    );
    let mut service = vec!["--service"];
    service.extend(paths);
    let c = build_from(&service, "").unwrap();
    assert_eq!(c.run_mode, RunMode::Service);
    assert_eq!(c.rpc.socket_dir, None);
    let c = build_from(&["--rpc-socket-dir", "/run/shekyl"], "").unwrap();
    assert_eq!(c.rpc.socket_dir, Some(PathBuf::from("/run/shekyl")));
}

/// The channel's listeners are any address, a wildcard included (RT-14).
/// A node run as its owner has none by default: its owner uses the socket.
#[test]
fn the_channel_listens_where_it_is_told_and_nowhere_by_default() {
    assert!(build_from(&[], "").unwrap().rpc.channel_listen.is_empty());
    let c = build_from(&["--rpc-listen", "0.0.0.0:28100"], "").unwrap();
    assert_eq!(
        c.rpc.channel_listen,
        vec!["0.0.0.0:28100".parse::<std::net::SocketAddr>().unwrap()]
    );
}

/// A service listens on the channel at loopback and the network's channel
/// port by default, and its record names it (RT-W12 D7); `none` turns it
/// off and an explicit address replaces it. Red edit: write the default
/// whatever the run mode, and the run-as-me default above is not empty.
#[cfg(not(windows))]
#[test]
fn a_service_listens_on_the_loopback_channel_by_default() {
    let service = [
        "--service",
        "--network",
        "testnet",
        "--log-file",
        "/var/log/shekyl/shekyld.log",
    ];
    let c = build_from(&service, "").unwrap();
    assert_eq!(
        c.rpc.channel_listen,
        vec![std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            Network::Testnet.ports().channel
        ))]
    );
    let c = build_from(&service, "rpc-listen = \"none\"\n").unwrap();
    assert!(c.rpc.channel_listen.is_empty());
    let c = build_from(&service, "rpc-listen = [\"0.0.0.0:28100\"]\n").unwrap();
    assert_eq!(
        c.rpc.channel_listen,
        vec!["0.0.0.0:28100".parse::<std::net::SocketAddr>().unwrap()]
    );
}

/// Only a service has a console key, so its reset is refused in any other
/// run mode (IG-Q88). Red edit: drop the run-mode rule in
/// `session_section`, and the run-as-user reset builds.
#[cfg(not(windows))]
#[test]
fn the_console_key_reset_is_a_services() {
    assert_eq!(
        codes(build_from(&["--rpc-console-key-reset"], "")),
        vec![(Code::ValueRequires, "rpc-console-key-reset".into())]
    );
    let c = build_from(
        &[
            "--service",
            "--rpc-console-key-reset",
            "--log-file",
            "/var/log/shekyl/shekyld.log",
        ],
        "",
    )
    .unwrap();
    assert!(c.session.console_key_reset);
}

/// On Windows the owner's rendezvous directory is fixed, so a socket
/// directory is refused with its own code (Rick, 2026-11-14).
#[cfg(windows)]
#[test]
fn a_socket_directory_is_refused_on_windows() {
    let d = codes(build_from(
        &[
            "--rpc-socket-dir",
            &abs("/srv/s"),
            "--data-dir",
            &abs("/srv/chain"),
        ],
        &format!("log-file = '{}'\n", abs("/var/log/s.log")),
    ));
    assert!(
        d.contains(&(Code::SocketDirPlatform, "rpc-socket-dir".into())),
        "{d:?}"
    );
}

/// The owning connection (IG-Q106) is the command line's alone, never a
/// standard stream's number, and never a service's: the service manager
/// holds a service's life. Red edit: drop the conflict in
/// `session_section`, and the service start builds.
#[cfg(not(windows))]
#[test]
fn the_owning_connection_is_the_command_lines_and_not_a_services() {
    assert_eq!(
        codes(build_from(&[], "owning-connection = 5\n")),
        vec![(Code::ValueSurface, "owning-connection".into())]
    );
    for standard in ["0", "1", "2"] {
        assert_eq!(
            codes(build_from(&["--owning-connection", standard], "")),
            vec![(Code::ValueRange, "owning-connection".into())],
            "{standard}"
        );
    }
    assert_eq!(
        codes(build_from(
            &[
                "--service",
                "--owning-connection",
                "5",
                "--log-file",
                "/var/log/shekyl/shekyld.log",
            ],
            ""
        )),
        vec![(Code::ValueConflict, "owning-connection".into())]
    );
    let c = build_from(&["--owning-connection", "5"], "").unwrap();
    assert_eq!(c.session.owning_connection, Some(5));
    assert_eq!(build_from(&[], "").unwrap().session.owning_connection, None);
}

/// On Windows `service` also answers the service manager, whose dispatcher
/// is RT-W14's, so the switch is refused there as the reserved row was.
#[cfg(windows)]
#[test]
fn a_windows_start_refuses_service_until_rt_w14() {
    let d = codes(build_from(
        &["--service"],
        &format!("log-file = '{}'\n", abs("/var/log/s.log")),
    ));
    assert!(
        d.contains(&(Code::ServicePlatform, "service".into())),
        "{d:?}"
    );
}

/// A wallet binary writes no log file unless `log-file` names one (Rick,
/// 2026-11-23), at the same filter either way, and a named file takes the
/// `log-size-max` budget. Red edit: fall back to a default path when
/// `log-file` is unset, and the first assertion fails.
#[test]
fn a_log_file_is_written_only_when_named() {
    use crate::resolve::resolve;
    let resolved = |list: &[&str]| {
        let cli = shekyl_options::read_cli(&TABLE, list.iter().map(std::ffi::OsString::from))
            .expect("the arguments");
        resolve(&TABLE, Network::Mainnet, cli, Vec::new()).expect("resolved")
    };
    let unnamed = crate::logging_to_named_file(&resolved(&[
        "--log-level",
        "info",
        "--log-category",
        "rpc=debug",
    ]))
    .expect("the rows");
    assert!(unnamed.file_sink.is_none(), "no file unless one is named");
    assert!(unnamed.directive.as_str().starts_with("info,"));
    assert!(unnamed
        .directive
        .as_str()
        .contains("shekyl_rpc_transport=debug"));

    let log_file = abs("/var/log/shekyl/wallet.log");
    let named = crate::logging_to_named_file(&resolved(&[
        "--log-file",
        &log_file,
        "--log-size-max",
        "8MiB",
    ]))
    .expect("the rows");
    let sink = named.file_sink.expect("the named file");
    assert_eq!(sink.filename_prefix, "wallet.log");
    assert_eq!(sink.retained_bytes, Some(8 << 20));
    assert_eq!(named.directive.as_str(), "warn");
}
