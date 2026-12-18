// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::*;

const RATE: Kind = Kind::Quantity {
    dimension: Dimension::Rate,
    min: 1,
    keywords: &["unlimited"],
};
const BYTES: Kind = Kind::Quantity {
    dimension: Dimension::Bytes,
    min: 1,
    keywords: &[],
};
const THREADS: Kind = Kind::Integer {
    min: 1,
    keywords: &["auto"],
};
const ENDPOINT: Kind = Kind::Endpoint(EndpointRule::Any);
const LOOPBACK: Kind = Kind::Endpoint(EndpointRule::Loopback);
const LISTEN: Kind = Kind::Listen(EndpointRule::Loopback);
const ENDPOINTS: Kind = Kind::List(&ENDPOINT);

fn code(r: Result<Value, Fault>) -> Code {
    r.expect_err("expected a refusal").code
}

#[test]
fn quantities_take_iec_units_and_refuse_the_ambiguous_ones() {
    assert_eq!(BYTES.parse_text("1GiB"), Ok(Value::Bytes(1 << 30)));
    assert_eq!(RATE.parse_text("2MiB/s"), Ok(Value::Rate(2 << 20)));
    assert_eq!(RATE.parse_text("unlimited"), Ok(Value::Word("unlimited")));
    assert_eq!(code(BYTES.parse_text("1GB")), Code::ValueUnit);
    assert_eq!(code(BYTES.parse_text("1 GiB")), Code::ValueUnit);
    assert_eq!(code(RATE.parse_text("0B/s")), Code::ValueRange);
    assert_eq!(code(BYTES.parse_text("-1GiB")), Code::ValueSyntax);
    assert_eq!(
        code(BYTES.parse_text("99999999999999TiB")),
        Code::ValueRange
    );
}

#[test]
fn a_rendered_quantity_parses_back_to_the_same_value() {
    for text in ["1GiB", "648000000B", "3MiB", "1KiB"] {
        let v = BYTES.parse_text(text).expect(text);
        assert_eq!(BYTES.parse_text(&v.render()), Ok(v.clone()), "{text}");
    }
    let v = RATE.parse_text("5MiB/s").unwrap();
    assert_eq!(v.render(), "5MiB/s");
}

#[test]
fn an_integer_is_plain_decimal_at_least_its_minimum_or_a_keyword() {
    assert_eq!(THREADS.parse_text("4"), Ok(Value::Integer(4)));
    assert_eq!(THREADS.parse_text("auto"), Ok(Value::Word("auto")));
    assert_eq!(code(THREADS.parse_text("0")), Code::ValueRange);
    assert_eq!(code(THREADS.parse_text("+4")), Code::ValueSyntax);
    assert_eq!(code(THREADS.parse_text("1_000")), Code::ValueSyntax);
    assert_eq!(
        code(THREADS.parse_file(&toml::Value::Integer(-2))),
        Code::ValueRange
    );
}

#[test]
fn endpoints_are_literal_addresses_with_a_nonzero_port() {
    assert!(ENDPOINT.parse_text("127.0.0.1:11029").is_ok());
    assert!(ENDPOINT.parse_text("[::1]:11029").is_ok());
    assert_eq!(
        code(ENDPOINT.parse_text("localhost:11029")),
        Code::ValueSyntax
    );
    assert_eq!(code(ENDPOINT.parse_text("127.0.0.1:0")), Code::ValueRange);
    assert_eq!(code(LOOPBACK.parse_text("0.0.0.0:11029")), Code::ValueRange);
    assert!(LOOPBACK.parse_text("[::1]:1").is_ok());
}

#[test]
fn global_unicast_excludes_every_reserved_range() {
    for not in [
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "198.18.0.1",
        "203.0.113.5",
        "0.0.0.0",
        "255.255.255.255",
        "240.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
    ] {
        assert!(!is_global_unicast(not.parse().unwrap()), "{not}");
    }
    for yes in ["8.8.8.8", "45.77.66.189", "2a01:4f8::1"] {
        assert!(is_global_unicast(yes.parse().unwrap()), "{yes}");
    }
}

#[test]
fn a_list_is_repeated_on_the_cli_and_none_is_the_empty_list() {
    let two = ENDPOINTS
        .parse_cli(&["127.0.0.1:1".into(), "[::1]:2".into()])
        .unwrap();
    assert!(matches!(two, Value::List(ref v) if v.len() == 2));
    assert_eq!(
        ENDPOINTS.parse_cli(&["none".into()]),
        Ok(Value::List(Vec::new()))
    );
    assert_eq!(
        code(ENDPOINTS.parse_cli(&["none".into(), "127.0.0.1:1".into()])),
        Code::ValueRange
    );
    assert_eq!(
        ENDPOINTS.parse_file(&toml::Value::String("none".into())),
        Ok(Value::List(Vec::new()))
    );
    assert_eq!(
        code(ENDPOINTS.parse_file(&toml::Value::Array(Vec::new()))),
        Code::ValueSyntax
    );
}

#[test]
fn a_scalar_given_twice_on_the_cli_is_refused() {
    assert_eq!(
        code(THREADS.parse_cli(&["2".into(), "3".into()])),
        Code::CliRepeated
    );
}

#[test]
fn origins_are_explicit_and_never_a_wildcard() {
    assert_eq!(
        Kind::Origin.parse_text("https://Example.org:8443"),
        Ok(Value::Origin("https://example.org:8443".into()))
    );
    assert!(Kind::Origin.parse_text("http://[::1]:8080").is_ok());
    assert_eq!(code(Kind::Origin.parse_text("*")), Code::ValueRange);
    for bad in [
        "https://example.org/",
        "ftp://x",
        "https://",
        "https://a b",
        "example.org",
    ] {
        assert_eq!(
            code(Kind::Origin.parse_text(bad)),
            Code::ValueSyntax,
            "{bad}"
        );
    }
}

#[test]
fn a_peer_endpoint_takes_an_onion_only_with_a_valid_checksum() {
    let host = shekyl_onion_v3::v3_onion_hostname(&curve25519_basepoint());
    let good = format!("{host}:18083");
    assert!(matches!(
        Kind::PeerEndpoint(PeerRule::OnionOnly).parse_text(&good),
        Ok(Value::Peer(PeerEndpoint::Onion { .. }))
    ));
    let mut broken = host.clone();
    broken.replace_range(0..1, if broken.starts_with('a') { "b" } else { "a" });
    assert_eq!(
        code(Kind::PeerEndpoint(PeerRule::Any).parse_text(&format!("{broken}:18083"))),
        Code::ValueSyntax
    );
    assert_eq!(
        code(Kind::PeerEndpoint(PeerRule::OnionOnly).parse_text("8.8.8.8:1")),
        Code::ValueSyntax
    );
}

/// The compressed Ed25519 base point: a valid, non-small-order key.
fn curve25519_basepoint() -> [u8; 32] {
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    b
}

/// A fixture path that is absolute on the host running the test: `unix`
/// as written on Unix, `C:` and backslashes on Windows, where `/bin/x` is
/// not absolute and the path kinds refuse it for that before anything else
/// (DC-F40).
fn abs(unix: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", unix.replace('/', "\\"))
    } else {
        unix.to_owned()
    }
}

#[test]
fn commands_are_file_only_arrays_with_named_placeholders() {
    const NOTIFY: Kind = Kind::Command {
        placeholders: &["height", "hash"],
    };
    let ok = toml::Value::Array(vec![
        toml::Value::String(abs("/usr/bin/logger")),
        toml::Value::String("block {height} {hash} 100%".into()),
    ]);
    assert!(matches!(NOTIFY.parse_file(&ok), Ok(Value::Command(ref a)) if a.len() == 2));
    let unknown = toml::Value::Array(vec![
        toml::Value::String(abs("/bin/x")),
        toml::Value::String("{height} {txid}".into()),
    ]);
    assert_eq!(code(NOTIFY.parse_file(&unknown)), Code::ValuePlaceholder);
    let unmatched = toml::Value::Array(vec![
        toml::Value::String(abs("/bin/x")),
        toml::Value::String("{height".into()),
    ]);
    assert_eq!(code(NOTIFY.parse_file(&unmatched)), Code::ValueSyntax);
    let relative = toml::Value::Array(vec![toml::Value::String("logger".into())]);
    assert_eq!(code(NOTIFY.parse_file(&relative)), Code::ValueSyntax);
    assert_eq!(code(NOTIFY.parse_cli(&[abs("/bin/x")])), Code::ValueSurface);
    assert_eq!(
        code(NOTIFY.parse_file(&toml::Value::String(format!(
            "{} {{height}}",
            abs("/bin/x")
        )))),
        Code::ValueSyntax
    );
}

#[test]
fn a_path_is_absolute_only() {
    assert!(matches!(
        Kind::PATH.parse_text(&abs("/etc/shekyl")),
        Ok(Value::Path(_))
    ));
    assert_eq!(code(Kind::PATH.parse_text("etc/shekyl")), Code::ValueSyntax);
    assert_eq!(code(Kind::PATH.parse_text("./x")), Code::ValueSyntax);
    // `none` is a word only where the row takes it; elsewhere it is a
    // relative path, refused.
    assert_eq!(code(Kind::PATH.parse_text("none")), Code::ValueSyntax);
}

/// A path row that names a default file may take `none`: no file at all.
/// The word is never read as a path. The row names the word; [`Kind::PATH`]
/// does not. Red edit: drop the keyword check in `Kind::Path`'s parse
/// (`none` is refused as a relative path).
#[test]
fn a_path_row_may_take_none_for_no_file() {
    let or_none = Kind::Path {
        keywords: &["none"],
    };
    assert_eq!(or_none.parse_text("none"), Ok(Value::Word("none")));
    assert!(matches!(
        or_none.parse_text(&abs("/etc/shekyl/shekyld-mainnet.toml")),
        Ok(Value::Path(_))
    ));
    assert_eq!(code(or_none.parse_text("None")), Code::ValueSyntax);
}

/// A value the operator set either confirms a parent that refuses its row
/// or asks for something that parent forbids. Absence is the empty
/// collection, the word `none`, the word `off`, or a switch that is off.
/// The integer `0` is a request. Red edit: classify an empty list as
/// [`Bearing::Request`].
#[test]
fn a_value_that_asks_for_nothing_confirms() {
    let confirm = |value: Value| assert_eq!(value.bearing(), Bearing::Confirmation, "{value:?}");
    let request = |value: Value| assert_eq!(value.bearing(), Bearing::Request, "{value:?}");

    confirm(Value::List(Vec::new()));
    confirm(Value::Map(BTreeMap::new()));
    confirm(Value::Word("none"));
    confirm(Value::Word("off"));
    confirm(Value::Switch(false));
    confirm(
        Kind::List(&ENDPOINT)
            .parse_cli(&["none".to_owned()])
            .expect("`none` is the empty list"),
    );

    request(Value::List(vec![Value::Integer(0)]));
    request(Value::Map(BTreeMap::from([(
        "k".into(),
        Value::Integer(1),
    )])));
    request(Value::Word("on"));
    request(Value::Word("unlimited"));
    request(Value::Switch(true));
    request(Value::Integer(0));
    request(Value::Path(PathBuf::from(abs("/etc/shekyl"))));
}

#[test]
fn a_secret_never_shows_its_text() {
    let v = Kind::Secret
        .parse_file(&toml::Value::String("hunter2".into()))
        .unwrap();
    assert_eq!(v.render(), "set");
    assert!(!format!("{v:?}").contains("hunter2"));
    assert_eq!(
        code(Kind::Secret.parse_cli(&["hunter2".into()])),
        Code::ValueSurface
    );
}

#[test]
fn a_map_takes_key_value_pairs_from_its_closed_key_set() {
    const LEVEL: Kind = Kind::OneOf(&["error", "warn", "info"]);
    const CATEGORIES: Kind = Kind::Map {
        keys: MapKeys {
            binary: "shekyl-test",
            taken: &["net", "rpc"],
            known: &["net", "rpc", "wallet"],
        },
        value: &LEVEL,
    };
    let v = CATEGORIES
        .parse_cli(&["net=info".into(), "rpc=error".into()])
        .unwrap();
    assert_eq!(v.render(), "net=info rpc=error");
    assert_eq!(
        CATEGORIES.parse_cli(&["none".into()]),
        Ok(Value::Map(BTreeMap::new()))
    );
    // A key the owner knows and this binary does not take names the binary
    // and lists what it takes; a key nobody knows is a stray word. Red edit:
    // drop the `known` check from `insert_key`.
    let not_taken = CATEGORIES
        .parse_cli(&["wallet=info".into()])
        .unwrap_err()
        .at("log-category", crate::Source::Cli);
    assert_eq!(not_taken.code, Code::ValueKeyNotTaken);
    assert_eq!(not_taken.get("binary"), Some("shekyl-test"));
    assert_eq!(not_taken.get("words"), Some("`net`, `rpc`"));
    assert!(
        not_taken
            .render()
            .contains("`shekyl-test` does not take 'wallet'"),
        "{}",
        not_taken.render()
    );
    let stray = CATEGORIES
        .parse_cli(&["store=info".into()])
        .unwrap_err()
        .at("log-category", crate::Source::Cli);
    assert_eq!(stray.code, Code::ValueWord);
    assert_eq!(stray.get("words"), Some("`net`, `rpc`"));
    assert_eq!(
        code(CATEGORIES.parse_cli(&["net".into()])),
        Code::ValueSyntax
    );
    assert_eq!(
        code(CATEGORIES.parse_cli(&["net=loud".into()])),
        Code::ValueWord
    );
}

const DURATION: Kind = Kind::Quantity {
    dimension: Dimension::Duration,
    min: 0,
    keywords: &[],
};

#[test]
fn a_duration_is_an_integer_and_an_ig6_unit() {
    assert_eq!(
        DURATION.parse_text("5min"),
        Ok(Value::Duration(std::time::Duration::from_secs(5 * 60)))
    );
    assert_eq!(
        DURATION.parse_text("30s"),
        Ok(Value::Duration(std::time::Duration::from_secs(30)))
    );
    assert_eq!(code(DURATION.parse_text("5m")), Code::ValueUnit);
}

#[test]
fn a_hash_is_64_hexadecimal_characters() {
    let hex = "ab".repeat(32);
    assert_eq!(Kind::Hash.parse_text(&hex), Ok(Value::Hash(hex.clone())));
    assert_eq!(
        Kind::Hash.parse_text(&hex.to_ascii_uppercase()),
        Ok(Value::Hash(hex))
    );
    assert_eq!(code(Kind::Hash.parse_text("abcd")), Code::ValueSyntax);
    assert_eq!(
        code(Kind::Hash.parse_text(&"z".repeat(64))),
        Code::ValueSyntax
    );
}

/// An account is named whole: an authority, one backslash, a name. A name
/// alone has its own code, since Windows would look it up in more than one
/// place. Red edit: accept a text with no backslash in `parse_account`.
#[test]
fn an_account_is_named_whole() {
    for whole in [
        r"DESKTOP\alice",
        r"NT SERVICE\shekyl-explorer",
        r"CORP\Build Agents",
    ] {
        assert_eq!(
            Kind::Account.parse_text(whole),
            Ok(Value::Account(whole.to_owned()))
        );
        assert_eq!(Value::Account(whole.to_owned()).render(), whole);
    }
    for alone in ["alice", "Everyone", "alice@corp.example", ""] {
        assert_eq!(
            code(Kind::Account.parse_text(alone)),
            Code::ValueAccountUnqualified,
            "{alone:?}"
        );
    }
    for broken in [
        r"\alice",
        r"DESKTOP\",
        r"DESKTOP\\alice",
        r"A\B\c",
        r"DESKTOP\ alice",
        "DESKTOP\\al\nice",
    ] {
        assert_eq!(
            code(Kind::Account.parse_text(broken)),
            Code::ValueSyntax,
            "{broken:?}"
        );
    }
}

#[test]
fn a_name_is_kept_as_given_when_its_owners_rule_holds() {
    const SHORT: Kind = Kind::Name(NameRule {
        describe: "a name of at most three letters",
        check: |name| {
            if name.len() <= 3 && name.bytes().all(|b| b.is_ascii_lowercase()) {
                Ok(())
            } else {
                Err("at most three lower-case letters")
            }
        },
    });
    assert_eq!(SHORT.parse_text("abc"), Ok(Value::Name("abc".to_owned())));
    let refused = SHORT.parse_text("abcd").unwrap_err();
    assert_eq!(refused.code, Code::ValueRange);
    assert!(refused
        .params
        .contains(&("rule", "at most three lower-case letters".to_owned())));
    assert_eq!(
        SHORT.parse_file(&toml::Value::String("ab".to_owned())),
        Ok(Value::Name("ab".to_owned()))
    );
    assert_eq!(
        code(SHORT.parse_file(&toml::Value::Integer(1))),
        Code::ValueSyntax
    );
}

/// A listener takes an endpoint, or an address alone whose port its owner
/// names; the address rule holds either way, and a bracket without a port,
/// a hostname or a zero port is refused.
#[test]
fn a_listener_is_an_endpoint_or_an_address_alone() {
    assert_eq!(
        LISTEN.parse_text("127.0.0.1").unwrap(),
        Value::Host("127.0.0.1".parse().unwrap())
    );
    assert_eq!(
        LISTEN.parse_text("::1").unwrap(),
        Value::Host("::1".parse().unwrap())
    );
    assert_eq!(
        LISTEN.parse_text("127.0.0.1:11030").unwrap(),
        Value::Endpoint("127.0.0.1:11030".parse().unwrap())
    );
    assert_eq!(
        LISTEN.parse_text("127.0.0.1").unwrap().render(),
        "127.0.0.1"
    );
    assert_eq!(code(LISTEN.parse_text("0.0.0.0")), Code::ValueRange);
    assert_eq!(code(LISTEN.parse_text("0.0.0.0:11030")), Code::ValueRange);
    assert_eq!(code(LISTEN.parse_text("127.0.0.1:0")), Code::ValueRange);
    assert_eq!(code(LISTEN.parse_text("[::1]")), Code::ValueSyntax);
    assert_eq!(code(LISTEN.parse_text("localhost")), Code::ValueSyntax);
}
