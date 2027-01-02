// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wire shape and its renderer (`docs/design/TOR_STATUS_CRATE.md` §6).

use std::collections::HashSet;
use std::mem::discriminant;

use crate::*;

/// A managed Tor bootstrapping with nothing wrong.
fn managed() -> TorStatus {
    TorStatus {
        posture: Posture {
            tor: TorSetting::Managed,
            clearnet: Clearnet::Off,
        },
        origination: Origination::Connecting,
        sync_connector: vec![],
        tor_quiet: None,
        tor: Some(ManagedTor {
            state: TorState::Bootstrapping,
            cause: None,
            age: 12,
            respawn_count: 0,
            progress: Some(30),
            flagged: false,
            fix: vec![].into(),
            onion: None,
            bootstrap: None,
            carriage: Carriage::Gone,
        }),
    }
}

fn with_tor(change: impl FnOnce(&mut ManagedTor)) -> TorStatus {
    let mut status = managed();
    change(status.tor.as_mut().expect("managed"));
    status
}

fn unknown(tag: &str) -> String {
    tag.to_owned()
}

// Exhaustive matches: a variant added without a sample below does not
// compile, and the sample lists are checked to cover every arm.

fn cause_arm(cause: &TorCause) -> u8 {
    match cause {
        TorCause::OutboundBlocked => 0,
        TorCause::DirectoryUnreachable => 1,
        TorCause::ClockSkew(_) => 2,
        TorCause::DescriptorLimit(_) => 3,
        TorCause::Exited(_) => 4,
        TorCause::Unanswered => 5,
        TorCause::LaunchFailed => 6,
        TorCause::InstallDefect => 7,
        TorCause::Missing => 8,
        TorCause::Unavailable => 9,
        TorCause::Unusable(_) => 10,
        TorCause::OnionRefused => 11,
        TorCause::Stranded => 12,
        TorCause::Unknown { .. } => 13,
    }
}

fn causes() -> Vec<TorCause> {
    vec![
        TorCause::OutboundBlocked,
        TorCause::DirectoryUnreachable,
        TorCause::ClockSkew(None),
        TorCause::ClockSkew(Some(Skew::Measured(-259_201))),
        TorCause::ClockSkew(Some(Skew::Minimum(7_200))),
        TorCause::ClockSkew(Some(Skew::Unknown {
            tag: unknown("estimated"),
        })),
        TorCause::DescriptorLimit(4_096),
        TorCause::Exited(Some(1)),
        TorCause::Exited(None),
        TorCause::Unanswered,
        TorCause::LaunchFailed,
        TorCause::InstallDefect,
        TorCause::Missing,
        TorCause::Unavailable,
        TorCause::Unusable(None),
        TorCause::Unusable(Some(Unusable::Exhausted {
            free: 1_000_000,
            needed: 70_000_000,
        })),
        TorCause::Unusable(Some(Unusable::Unwritable)),
        TorCause::Unusable(Some(Unusable::Unknown {
            tag: unknown("read-only"),
        })),
        TorCause::OnionRefused,
        TorCause::Stranded,
        TorCause::Unknown {
            tag: unknown("melted"),
        },
    ]
}

fn onion_cause_arm(cause: &OnionCause) -> u8 {
    match cause {
        OnionCause::ProbeMissed => 0,
        OnionCause::UploadsRefused => 1,
        OnionCause::DescriptorMissing => 2,
        OnionCause::ClockBehind(_) => 3,
        OnionCause::PublishedElsewhere => 5,
        OnionCause::GuardsRefused => 6,
        OnionCause::GuardsUnfilled => 7,
        OnionCause::NetworkDown => 8,
        OnionCause::Unchecked => 9,
        OnionCause::Unknown { .. } => 4,
    }
}

fn onion_causes() -> Vec<OnionCause> {
    vec![
        OnionCause::ProbeMissed,
        OnionCause::UploadsRefused,
        OnionCause::DescriptorMissing,
        OnionCause::ClockBehind(3_600),
        OnionCause::PublishedElsewhere,
        OnionCause::GuardsRefused,
        OnionCause::GuardsUnfilled,
        OnionCause::NetworkDown,
        OnionCause::Unchecked,
        OnionCause::Unknown {
            tag: unknown("blinded"),
        },
    ]
}

fn quiet_arm(quiet: &TorQuiet) -> u8 {
    match quiet {
        TorQuiet::Unreached { .. } => 0,
        TorQuiet::Unknown { .. } => 1,
    }
}

fn quiets() -> Vec<TorQuiet> {
    vec![
        TorQuiet::Unreached { age: 130 },
        TorQuiet::Unknown {
            tag: unknown("muted"),
        },
    ]
}

/// Every keyword set's known variants and one unknown.
fn with_unknown<T>(known: Vec<T>, unknown: T) -> Vec<T> {
    let mut all = known;
    all.push(unknown);
    all
}

/// A status for every variant of every set on the wire.
fn table() -> Vec<TorStatus> {
    let mut table = Vec::new();
    for tor in with_unknown(
        TorSetting::known(),
        TorSetting::Unknown {
            tag: unknown("bridge"),
        },
    ) {
        let mut status = managed();
        status.posture.tor = tor;
        table.push(status);
    }
    for clearnet in with_unknown(
        Clearnet::known(),
        Clearnet::Unknown {
            tag: unknown("lan"),
        },
    ) {
        let mut status = managed();
        status.posture.clearnet = clearnet;
        table.push(status);
    }
    for origination in with_unknown(
        Origination::known(),
        Origination::Unknown {
            tag: unknown("mixnet"),
        },
    ) {
        let mut status = managed();
        status.origination = origination;
        table.push(status);
    }
    for connector in with_unknown(
        Connector::known(),
        Connector::Unknown {
            tag: unknown("i2p"),
        },
    ) {
        let mut status = managed();
        status.sync_connector = vec![connector];
        table.push(status);
    }
    for quiet in quiets() {
        let mut status = managed();
        status.tor_quiet = Some(quiet);
        if let Some(tor) = status.tor.as_mut() {
            tor.state = TorState::Usable;
            tor.progress = None;
        }
        table.push(status);
    }
    for state in with_unknown(
        TorState::known(),
        TorState::Unknown {
            tag: unknown("dormant"),
        },
    ) {
        table.push(with_tor(|tor| tor.state = state));
    }
    for cause in causes() {
        table.push(with_tor(|tor| tor.cause = Some(cause)));
    }
    for fix in with_unknown(
        Fix::known(),
        Fix::Unknown {
            tag: unknown("reinstall"),
        },
    ) {
        table.push(with_tor(|tor| {
            tor.cause = Some(TorCause::Missing);
            tor.fix = vec![fix].into();
        }));
    }
    for carriage in with_unknown(
        Carriage::known(),
        Carriage::Unknown {
            tag: unknown("partial"),
        },
    ) {
        let carriage_status = with_tor(|tor| tor.carriage = carriage);
        table.push(carriage_status);
    }
    for state in with_unknown(
        OnionState::known(),
        OnionState::Unknown {
            tag: unknown("hidden"),
        },
    ) {
        table.push(with_tor(|tor| {
            tor.onion = Some(Onion {
                state,
                age: 40,
                cause: None,
                directory: None,
            });
        }));
    }
    for directory in with_unknown(
        OnionDirectory::known(),
        OnionDirectory::Unknown {
            tag: unknown("split"),
        },
    ) {
        table.push(with_tor(|tor| {
            tor.onion = Some(Onion {
                state: OnionState::Reachable,
                age: 40,
                cause: None,
                directory: Some(directory),
            });
        }));
    }
    for cause in onion_causes() {
        table.push(with_tor(|tor| {
            tor.onion = Some(Onion {
                state: OnionState::Unreachable,
                age: 40,
                cause: Some(cause),
                directory: None,
            });
        }));
    }
    for pace in with_unknown(
        Pace::known(),
        Pace::Unknown {
            tag: unknown("racing"),
        },
    ) {
        for download in [None, Some(0), Some(48_000)] {
            table.push(with_tor(|tor| {
                tor.bootstrap = Some(Bootstrap {
                    pace: pace.clone(),
                    unchanged: 75,
                    download,
                    window: 30,
                });
            }));
        }
    }
    table.push(TorStatus {
        tor: None,
        posture: Posture {
            tor: TorSetting::Operator,
            clearnet: Clearnet::On,
        },
        origination: Origination::AddressHiding,
        sync_connector: vec![Connector::Clearnet, Connector::Tor],
        tor_quiet: None,
    });
    table
}

/// **The table covers every arm.** Fails when a sample list leaves out a
/// variant the exhaustive matches above name.
#[test]
fn the_table_covers_every_arm() {
    let table = table();
    let seen = |arms: &dyn Fn(&TorStatus) -> Option<u8>| -> HashSet<u8> {
        table.iter().filter_map(arms).collect()
    };
    let causes = seen(&|s| s.tor.as_ref()?.cause.as_ref().map(cause_arm));
    assert_eq!(causes.len(), 14, "{causes:?}");
    let onion = seen(&|s| {
        s.tor
            .as_ref()?
            .onion
            .as_ref()?
            .cause
            .as_ref()
            .map(onion_cause_arm)
    });
    assert_eq!(onion.len(), 10, "{onion:?}");
    let quiet = seen(&|s| s.tor_quiet.as_ref().map(quiet_arm));
    assert_eq!(quiet.len(), 2, "{quiet:?}");
    let skews: HashSet<_> = causes_of(&table)
        .filter_map(|cause| match cause {
            TorCause::ClockSkew(Some(skew)) => Some(discriminant(skew)),
            _ => None,
        })
        .collect();
    assert_eq!(skews.len(), 3);
    let unusable: HashSet<_> = causes_of(&table)
        .filter_map(|cause| match cause {
            TorCause::Unusable(Some(kind)) => Some(discriminant(kind)),
            _ => None,
        })
        .collect();
    assert_eq!(unusable.len(), 3);
}

fn causes_of(table: &[TorStatus]) -> impl Iterator<Item = &TorCause> {
    table
        .iter()
        .filter_map(|status| status.tor.as_ref()?.cause.as_ref())
}

/// **Round trip:** every status in the table encodes, decodes to itself,
/// and renders the same before and after. Fails if an encoder and its
/// decoder disagree on any keyword or payload.
#[test]
fn every_status_round_trips() {
    for status in table() {
        let wire = serde_json::to_string(&status).expect("encodes");
        let back: TorStatus = serde_json::from_str(&wire).expect("decodes");
        assert_eq!(back, status, "{wire}");
        assert_eq!(
            render(&back, Some("/data/tor")),
            render(&status, Some("/data/tor")),
            "{wire}"
        );
    }
}

/// `names_clock` is the clock sentence, not a mention of a clock or a date.
/// A blocked path says "date and time" and a stranded bootstrap says "clock",
/// and neither is the sentence. A figure this build does not know is not one
/// either, unless the onion's own check still is. Red edit:
/// `render(status, None).contains("clock")`.
#[test]
fn names_clock_is_the_clock_sentence() {
    let speak = |cause: Option<TorCause>, onion: Option<OnionCause>| {
        with_tor(|tor| {
            tor.cause = cause;
            tor.onion = onion.map(|cause| Onion {
                state: OnionState::Unreachable,
                age: 9,
                cause: Some(cause),
                directory: None,
            });
        })
    };
    let ahead = speak(Some(TorCause::ClockSkew(Some(Skew::Measured(3_600)))), None);
    assert!(names_clock(&ahead), "{}", render(&ahead, None));
    assert!(
        render(&ahead, None).contains("ahead of the Tor network"),
        "a clock ahead of Tor is still the clock sentence"
    );
    assert!(names_clock(&speak(
        Some(TorCause::ClockSkew(Some(Skew::Measured(-3_600)))),
        None,
    )));
    assert!(names_clock(&speak(
        Some(TorCause::ClockSkew(Some(Skew::Minimum(7_200)))),
        None,
    )));
    assert!(names_clock(&speak(Some(TorCause::ClockSkew(None)), None)));
    assert!(!names_clock(&speak(
        Some(TorCause::ClockSkew(Some(Skew::Unknown {
            tag: unknown("estimated"),
        }))),
        None,
    )));
    assert!(names_clock(&speak(
        Some(TorCause::ClockSkew(Some(Skew::Unknown {
            tag: unknown("estimated"),
        }))),
        Some(OnionCause::ClockBehind(3_600)),
    )));
    assert!(names_clock(&speak(
        None,
        Some(OnionCause::ClockBehind(3_600))
    )));

    let blocked = speak(Some(TorCause::OutboundBlocked), None);
    let blocked_text = render(&blocked, None);
    assert!(blocked_text.contains("date and time"), "{blocked_text}");
    assert!(!names_clock(&blocked), "{blocked_text}");

    let stranded = speak(Some(TorCause::Stranded), None);
    let stranded_text = render(&stranded, None);
    assert!(stranded_text.contains("clock"), "{stranded_text}");
    assert!(!names_clock(&stranded), "{stranded_text}");

    let mut unmanaged = managed();
    unmanaged.tor = None;
    assert!(!names_clock(&unmanaged));
}

/// **The wire is §23's shape:** one-key objects, null for no cause, ages as
/// integers. Fails if a payload is encoded under another key or nesting.
#[test]
fn the_wire_is_the_ruled_shape() {
    let status = with_tor(|tor| {
        tor.cause = Some(TorCause::ClockSkew(Some(Skew::Measured(-5))));
        tor.onion = Some(Onion {
            state: OnionState::Unreachable,
            age: 40,
            cause: Some(OnionCause::ClockBehind(3_600)),
            directory: None,
        });
    });
    let value = serde_json::to_value(&status).expect("encodes");
    assert_eq!(value["posture"]["tor"], "managed");
    assert_eq!(value["origination"], "connecting");
    assert_eq!(value["tor"]["cause"]["clock-skew"]["measured"], -5);
    assert_eq!(value["tor"]["onion"]["cause"]["clock-behind"], 3_600);
    assert_eq!(value["tor"]["age"], 12);
    assert!(value["tor_quiet"].is_null());
    let quiet = serde_json::to_value(TorQuiet::Unreached { age: 130 }).expect("encodes");
    assert_eq!(quiet, serde_json::json!({"unreached": {"age": 130}}));
    let hold = serde_json::to_value(TorCause::Unusable(Some(Unusable::Exhausted {
        free: 1,
        needed: 2,
    })))
    .expect("encodes");
    assert_eq!(
        hold,
        serde_json::json!({"unusable": {"exhausted": {"free": 1, "needed": 2}}})
    );
    let certificates = serde_json::to_value(TorCause::ClockSkew(None)).expect("encodes");
    assert_eq!(certificates, serde_json::json!({"clock-skew": null}));
    // The refused file stays in the daemon's log (Rick, 2026-11-12).
    let defect = serde_json::to_value(TorCause::InstallDefect).expect("encodes");
    assert_eq!(defect, serde_json::json!({"install-defect": null}));
}

/// **An unknown keyword decodes, in every set, and the rest of the reply is
/// intact.** Each line plants one keyword this build does not know; the
/// reply decodes, the planted value is `Unknown` with its tag, the other
/// fields read as encoded, and the line says the update sentence. Fails if
/// a decoder refuses an unknown keyword, which would fail the whole reply.
#[test]
fn an_unknown_keyword_decodes_and_says_so() {
    let base = serde_json::to_value(managed()).expect("encodes");
    let plants: [(&str, serde_json::Value); 9] = [
        ("/posture/clearnet", serde_json::json!("lan")),
        ("/origination", serde_json::json!("mixnet")),
        ("/sync_connector", serde_json::json!(["i2p"])),
        ("/tor_quiet", serde_json::json!({"muted": null})),
        ("/tor/state", serde_json::json!("dormant")),
        ("/tor/cause", serde_json::json!({"melted": {"heat": 9}})),
        ("/tor/carriage", serde_json::json!("partial")),
        (
            "/tor/onion",
            serde_json::json!({"state": "unreachable", "age": 4, "cause": {"blinded": 1}}),
        ),
        (
            "/tor/bootstrap",
            serde_json::json!({"pace": "racing", "unchanged": 1, "download": null, "window": 30}),
        ),
    ];
    for (pointer, planted) in plants {
        let mut value = base.clone();
        *value.pointer_mut(pointer).expect("the field") = planted;
        let status: TorStatus = serde_json::from_value(value).unwrap_or_else(|error| {
            panic!("{pointer}: an unknown keyword failed the reply: {error}")
        });
        assert_eq!(
            status.tor.as_ref().map(|tor| tor.respawn_count),
            Some(0),
            "{pointer}: the rest of the reply"
        );
        let line = render(&status, None);
        assert!(line.contains(UNKNOWN_SENTENCE), "{pointer}: {line}");
        assert_eq!(
            line.matches(UNKNOWN_SENTENCE).count(),
            1,
            "{pointer}: {line}"
        );
    }
    let mut value = base;
    *value.pointer_mut("/tor/cause").expect("cause") = serde_json::json!({"melted": null});
    let status: TorStatus = serde_json::from_value(value).expect("decodes");
    assert_eq!(
        status.tor.and_then(|tor| tor.cause),
        Some(TorCause::Unknown {
            tag: "melted".to_owned()
        })
    );
}

/// **A cause carries one key.** Two keys are refused: the variant is the
/// one key (IG-Q70). Fails if a second key is read as detail.
#[test]
fn a_cause_with_two_keys_is_refused() {
    let two = serde_json::json!({"missing": null, "unavailable": null});
    assert!(serde_json::from_value::<TorCause>(two).is_err());
}

/// **An unknown origination fails closed** (Rick, 2026-11-12). A reply
/// carrying an origination keyword this build does not know never reads as
/// address-hiding through the accessors a send decision uses, whatever the
/// posture. Fails if an unknown keyword is read as hiding.
#[test]
fn an_unknown_origination_never_reads_as_address_hiding() {
    let mut status = managed();
    status.origination = serde_json::from_value(serde_json::json!("mixnet")).expect("decodes");
    for tor in TorSetting::known() {
        status.posture.tor = tor;
        assert!(!status.own_tx_hides_address(), "{:?}", status.posture);
    }
}

/// **An unknown posture fails closed** (Rick, 2026-11-12): with
/// `origination` address-hiding, a `posture.tor` or `posture.clearnet` this
/// build does not know, or Tor `off`, does not read as hiding, and the reply
/// renders the update sentence. Fails if the send decision trusts the
/// origination alone, or reads either half of the posture as known.
#[test]
fn an_unknown_posture_never_reads_as_address_hiding() {
    let mut status = with_tor(|tor| tor.carriage = Carriage::Carries);
    status.origination = Origination::AddressHiding;
    assert!(status.own_tx_hides_address());
    status.posture.tor = serde_json::from_value(serde_json::json!("bridge")).expect("decodes");
    assert!(!status.own_tx_hides_address());
    assert!(render(&status, None).contains(UNKNOWN_SENTENCE));
    status.posture.tor = TorSetting::Off;
    assert!(!status.own_tx_hides_address());
    for tor in [TorSetting::Managed, TorSetting::Operator] {
        status.posture.tor = tor;
        status.posture.clearnet =
            serde_json::from_value(serde_json::json!("relay-only")).expect("decodes");
        assert!(!status.own_tx_hides_address(), "{:?}", status.posture);
        assert!(render(&status, None).contains(UNKNOWN_SENTENCE));
    }
}

/// **An operator's Tor speaks from origination alone, with no fix** (Rick,
/// 2026-11-12). With no managed Tor, address-hiding says Tor carries the
/// traffic; connecting says the node waits and holds; nothing offers a
/// managed fix. Fails if the renderer needs a managed object to speak.
#[test]
fn an_operators_tor_speaks_from_origination_alone() {
    let mut status = TorStatus {
        posture: Posture {
            tor: TorSetting::Operator,
            clearnet: Clearnet::Off,
        },
        origination: Origination::AddressHiding,
        sync_connector: vec![Connector::Tor],
        tor_quiet: None,
        tor: None,
    };
    assert_eq!(
        render(&status, None),
        "Tor is carrying this node's traffic."
    );
    status.origination = Origination::Connecting;
    let line = render(&status, None);
    assert!(
        line.starts_with("This node is waiting for Tor and holding"),
        "{line}"
    );
    assert!(!line.contains("Restore the bundled Tor"), "{line}");
    status.origination = Origination::Rebuilding;
    assert!(render(&status, None).starts_with("This node is holding its own transactions."));
}

/// **A null percent is never printed** (Rick, 2026-11-12; RK-D23: 0 is a
/// sample). The renderer speaks the bootstrap exactly when `progress` is on
/// the wire, whatever the state says. Fails if the renderer keeps its own
/// rule for when the bootstrap is spoken, or prints a missing percent as 0%.
#[test]
fn a_bootstrap_with_no_percent_prints_none() {
    let status = with_tor(|tor| {
        tor.state = TorState::Bootstrapping;
        tor.progress = None;
    });
    let line = render(&status, None);
    assert!(!line.contains('%'), "{line}");
    assert!(!line.contains("fetching the network directory"), "{line}");

    let impaired = with_tor(|tor| {
        tor.state = TorState::Impaired;
        tor.progress = Some(0);
    });
    let line = render(&impaired, None);
    assert!(
        line.contains("fetching the network directory (0%)"),
        "{line}"
    );
}

/// **The data directory is named only when the caller passes it** (Rick,
/// 2026-11-12: only a caller holding `config`). Fails if the renderer names
/// a path the caller did not give, or drops one it did.
#[test]
fn the_data_directory_is_named_only_when_given() {
    let status = with_tor(|tor| {
        tor.state = TorState::Waiting;
        tor.cause = Some(TorCause::Unusable(Some(Unusable::Exhausted {
            free: 1_000_000,
            needed: 70_000_000,
        })));
    });
    let named = render(&status, Some("/var/lib/shekyl/tor"));
    assert!(
        named.contains(
            "Tor's data directory /var/lib/shekyl/tor has 1.0 MB free and Tor needs 70.0 MB."
        ),
        "{named}"
    );
    let unnamed = render(&status, None);
    assert!(
        unnamed.contains("Tor's data directory has 1.0 MB free"),
        "{unnamed}"
    );
    assert!(names_data_dir(&status));
    assert!(!names_data_dir(&managed()));
}

/// **Clearnet-only names both settings and what the open network costs**
/// (Rick, 2027-01-02). The words belong to the fix, so every cause that
/// offers it says them. Red edit: drop "with clearnet on", or the line
/// about someone watching the network.
#[test]
fn clearnet_only_names_both_settings_and_what_the_open_network_costs() {
    assert_eq!(
        fix_sentence(&Fix::ClearnetOnly),
        Some(
            "Or turn Tor off, with clearnet on, and send over the open network. \
             The link is encrypted, but the peers this node connects to will see \
             your address, and someone watching your network line may tell when you send."
        )
    );
}

/// **A cause's fix list is the sentence family the renderer speaks.** The
/// node offers from the same list (`TorCause::fix_list`). A network cause
/// says the node cannot reach Tor; an install cause has its install
/// sentence; every other cause has neither. Red edit: classify
/// `OutboundBlocked` as install, or speak the reach sentence for a clock skew.
#[test]
fn a_cause_s_fix_list_is_the_sentence_family_the_renderer_speaks() {
    const REACH: &str = "This node cannot reach the Tor network.";
    for cause in causes() {
        let status = with_tor(|tor| {
            tor.state = TorState::Impaired;
            tor.cause = Some(cause.clone());
            tor.progress = None;
            tor.fix = vec![].into();
        });
        let line = render(&status, None);
        match cause.fix_list() {
            Some(FixList::Network) => {
                assert!(line.contains(REACH), "{cause:?}: {line}");
                assert!(install_sentence(&cause).is_none(), "{cause:?}");
            }
            Some(FixList::Install) => {
                let sentence = install_sentence(&cause).expect("an install cause has its words");
                assert!(line.contains(sentence), "{cause:?}: {line}");
                assert!(!line.contains(REACH), "{cause:?}: {line}");
            }
            None => {
                assert!(install_sentence(&cause).is_none(), "{cause:?}");
                assert!(!line.contains(REACH), "{cause:?}: {line}");
            }
        }
    }
}

/// **Each fix has its own words, and the status line is those words
/// joined** (Rick, 2026-11-17). A client that offers the fixes one by one
/// (the GUI's Settings) says each as the line does. Every fix this build
/// knows has a sentence; one it does not know has none, and the line says
/// the update sentence in its place. Fails if the line's fixes are written
/// anywhere but `fix_sentence`.
#[test]
fn the_fixes_sentence_is_each_fix_s_own_words_joined() {
    let fixes = Fix::known();
    let each: Vec<&str> = fixes
        .iter()
        .map(|fix| fix_sentence(fix).expect("a known fix has its words"))
        .collect();
    assert_eq!(
        each.iter().collect::<HashSet<_>>().len(),
        fixes.len(),
        "each fix says something of its own"
    );
    let status = with_tor(|tor| {
        tor.state = TorState::Waiting;
        tor.cause = Some(TorCause::Missing);
        tor.progress = None;
        tor.fix = fixes.clone().into();
    });
    let line = render(&status, None);
    assert!(line.ends_with(&each.join(" ")), "{line}");

    let later: Fix =
        serde_json::from_value(serde_json::json!("a-fix-from-later")).expect("decodes");
    assert_eq!(fix_sentence(&later), None);
    let status = with_tor(|tor| {
        tor.state = TorState::Waiting;
        tor.cause = Some(TorCause::Missing);
        tor.progress = None;
        tor.fix = vec![Fix::RestoreManaged, later].into();
    });
    let line = render(&status, None);
    assert!(
        line.contains(fix_sentence(&Fix::RestoreManaged).expect("known"))
            && line.ends_with(UNKNOWN_SENTENCE),
        "{line}"
    );
}

/// **The version flag says a neutral fact, and the node's fix says the
/// remedy** (Rick, 2026-12-24, TB-14): the flag's sentence names no bundle
/// and no package, and the line ends with the remedy the node chose, for a
/// system Tor or a bundled one. The edits that make this red: the flag's
/// sentence naming one source's remedy, or a flagged line dropping its fix.
#[test]
fn the_flag_is_a_neutral_fact_and_its_remedy_is_the_node_s_fix() {
    for remedy in [Fix::SystemPackage, Fix::UpgradeShekyl] {
        let status = with_tor(|tor| {
            tor.state = TorState::Usable;
            tor.progress = None;
            tor.carriage = Carriage::Carries;
            tor.flagged = true;
            tor.fix = vec![remedy.clone()].into();
        });
        let line = render(&status, None);
        assert!(
            line.contains("The Tor network no longer recommends this Tor version."),
            "{line}"
        );
        assert!(
            line.ends_with(fix_sentence(&remedy).expect("a known fix")),
            "{line}"
        );
        assert!(
            !line.contains("bundled Tor.") || remedy == Fix::UpgradeShekyl,
            "{line}"
        );
    }
}

/// **One fate, and the line says it** (Rick, 2026-11-17). Over every
/// origination, every carriage (and none), and every `tor` and `clearnet`
/// setting, known and unknown, `own_tx_fate` gives one fate, the line's
/// first sentence is that fate's, and `own_tx_hides_address` is the fate
/// being hidden. Hidden is exactly: Tor on, `address-hiding`, and under a
/// managed Tor a link that still carries (`carries` or `open-only`). With
/// `address-hiding` and a carriage of `gone` the node is holding, and the
/// accessor once said hiding. An unknown fate is said in one of two ways:
/// the update sentence where a keyword is one this build does not know,
/// and the contradiction sentence where every keyword is known and they do
/// not fit together. Red edits: in `own_tx_fate`, read `Carriage::Gone` as
/// hidden; in the renderer, send the contradiction case to the update
/// sentence.
#[test]
fn every_combination_has_one_fate_and_the_line_says_it() {
    use crate::render::{CARRYING, CARRYING_OPEN_ONLY, HOLDING, OFFLINE, OPEN_NETWORK, WAITING};

    /// The fate the line's first sentence speaks.
    fn spoken(line: &str) -> OwnTxFate {
        if line.starts_with(CARRYING) || line.starts_with(CARRYING_OPEN_ONLY) {
            OwnTxFate::Hidden
        } else if line.starts_with(HOLDING) || line.starts_with(WAITING) {
            OwnTxFate::Held
        } else if line.starts_with(OPEN_NETWORK) {
            OwnTxFate::OpenNetwork
        } else if line.starts_with(OFFLINE) {
            OwnTxFate::Offline
        } else {
            OwnTxFate::Unknown
        }
    }

    let word = |tag: &str| serde_json::json!(tag);
    let mut originations = Origination::known();
    originations.push(serde_json::from_value(word("mixnet")).expect("decodes"));
    let mut carriages: Vec<Option<Carriage>> = Carriage::known().into_iter().map(Some).collect();
    carriages.push(Some(serde_json::from_value(word("half")).expect("decodes")));
    carriages.push(None);
    let mut tors = TorSetting::known();
    tors.push(serde_json::from_value(word("bridge")).expect("decodes"));
    let mut clearnets = Clearnet::known();
    clearnets.push(serde_json::from_value(word("relay-only")).expect("decodes"));

    let mut hidden = HashSet::new();
    let mut contradictions = HashSet::new();
    let mut seen = HashSet::new();
    let mut combinations = 0;
    for origination in &originations {
        for carriage in &carriages {
            for tor in &tors {
                for clearnet in &clearnets {
                    let status = TorStatus {
                        posture: Posture {
                            tor: tor.clone(),
                            clearnet: clearnet.clone(),
                        },
                        origination: origination.clone(),
                        sync_connector: vec![Connector::Tor],
                        tor_quiet: None,
                        tor: carriage.clone().map(|carriage| ManagedTor {
                            state: TorState::Usable,
                            cause: None,
                            age: 12,
                            respawn_count: 0,
                            progress: None,
                            flagged: false,
                            fix: vec![].into(),
                            onion: None,
                            bootstrap: None,
                            carriage,
                        }),
                    };
                    let fate = status.own_tx_fate();
                    let line = render(&status, None);
                    let what =
                        format!("{origination:?}, {carriage:?}, {tor:?}, {clearnet:?}: {line}");
                    assert_eq!(spoken(&line), fate, "{what}");
                    assert_eq!(
                        status.own_tx_hides_address(),
                        fate == OwnTxFate::Hidden,
                        "{what}"
                    );
                    // Unknown is said in one of two ways, never both: a
                    // keyword this build does not know asks for an update;
                    // known keywords that do not fit together are a report
                    // that contradicts itself, which no update cures.
                    if fate == OwnTxFate::Unknown {
                        let updates = line.contains(UNKNOWN_SENTENCE);
                        let contradicts = line.starts_with(CONTRADICTS_SENTENCE);
                        assert_eq!(updates, status.has_unknown(), "{what}");
                        assert_eq!(contradicts, !status.has_unknown(), "{what}");
                        if contradicts {
                            contradictions.insert((
                                origination.clone(),
                                carriage.is_some(),
                                tor.clone(),
                            ));
                        }
                    } else {
                        assert!(!line.contains(CONTRADICTS_SENTENCE), "{what}");
                    }
                    // A setting this build does not know is never read past.
                    if matches!(tor, TorSetting::Unknown { .. })
                        || matches!(clearnet, Clearnet::Unknown { .. })
                    {
                        assert_eq!(fate, OwnTxFate::Unknown, "{what}");
                    }
                    if fate == OwnTxFate::Hidden {
                        hidden.insert((origination.clone(), carriage.clone(), tor.clone()));
                    }
                    seen.insert(fate);
                    combinations += 1;
                }
            }
        }
    }
    assert_eq!(combinations, 6 * 5 * 4 * 3);

    // A held node with a connector configured and no session on any yet
    // is not syncing *yet* (Rick, 2026-11-17): every held combination,
    // again with nothing syncing. Held needs Tor on, so a connector is
    // always configured there. Red edit: drop the `configured` arm in
    // `held_sentence` (the line says "It is not syncing.").
    let mut held_cases = 0;
    for origination in &originations {
        for carriage in &carriages {
            for tor in &tors {
                for clearnet in &clearnets {
                    let status = TorStatus {
                        posture: Posture {
                            tor: tor.clone(),
                            clearnet: clearnet.clone(),
                        },
                        origination: origination.clone(),
                        sync_connector: vec![],
                        tor_quiet: None,
                        tor: carriage.clone().map(|carriage| ManagedTor {
                            state: TorState::Usable,
                            cause: None,
                            age: 12,
                            respawn_count: 0,
                            progress: None,
                            flagged: false,
                            fix: vec![].into(),
                            onion: None,
                            bootstrap: None,
                            carriage,
                        }),
                    };
                    if status.own_tx_fate() != OwnTxFate::Held {
                        continue;
                    }
                    let line = render(&status, None);
                    assert!(
                        line.contains(crate::render::NOT_SYNCING_YET),
                        "{origination:?}, {carriage:?}, {tor:?}, {clearnet:?}: {line}"
                    );
                    assert!(!line.contains("It is not syncing."), "{line}");
                    held_cases += 1;
                }
            }
        }
    }
    assert!(held_cases > 0);
    assert_eq!(seen.len(), 5, "every fate is reached: {seen:?}");

    // Hidden, whole: under either clearnet setting.
    let hiding = Origination::AddressHiding;
    let mut want = HashSet::new();
    for carriage in [Carriage::Carries, Carriage::OpenOnly] {
        want.insert((hiding.clone(), Some(carriage), TorSetting::Managed));
    }
    for carriage in &carriages {
        want.insert((hiding.clone(), carriage.clone(), TorSetting::Operator));
    }
    assert_eq!(hidden, want);

    // The contradictions, whole: an origination that needs Tor with Tor
    // off, whatever else the reply carries; and `address-hiding` under a
    // managed setting with no `tor` object.
    let mut want = HashSet::new();
    for origination in [
        Origination::AddressHiding,
        Origination::Connecting,
        Origination::Rebuilding,
    ] {
        for has_tor_object in [true, false] {
            want.insert((origination.clone(), has_tor_object, TorSetting::Off));
        }
    }
    want.insert((Origination::AddressHiding, false, TorSetting::Managed));
    assert_eq!(contradictions, want);

    // The fates by name, one sample each.
    let fate = |origination: Origination, tor: TorSetting, carriage: Option<Carriage>| {
        let mut status = managed();
        status.origination = origination;
        status.posture.tor = tor;
        match carriage {
            Some(carriage) => status.tor.as_mut().expect("managed").carriage = carriage,
            None => status.tor = None,
        }
        status.own_tx_fate()
    };
    let managed_tor = TorSetting::Managed;
    assert_eq!(
        fate(hiding.clone(), managed_tor.clone(), Some(Carriage::Gone)),
        OwnTxFate::Held
    );
    assert_eq!(
        fate(
            Origination::Connecting,
            managed_tor.clone(),
            Some(Carriage::Gone)
        ),
        OwnTxFate::Held
    );
    assert_eq!(
        fate(Origination::Rebuilding, TorSetting::Operator, None),
        OwnTxFate::Held
    );
    assert_eq!(
        fate(Origination::ClearnetOnly, TorSetting::Off, None),
        OwnTxFate::OpenNetwork
    );
    assert_eq!(
        fate(Origination::Offline, TorSetting::Off, None),
        OwnTxFate::Offline
    );
    // Not readable as any of them: an origination that needs Tor with Tor
    // off, and `address-hiding` under a managed setting with no `tor`
    // object, a reply the node does not send.
    assert_eq!(
        fate(hiding.clone(), TorSetting::Off, None),
        OwnTxFate::Unknown
    );
    assert_eq!(
        fate(Origination::Connecting, TorSetting::Off, None),
        OwnTxFate::Unknown
    );
    assert_eq!(fate(hiding, managed_tor, None), OwnTxFate::Unknown);
}

/// **The persona's words speak of the stake, and `unchecked` is not said as
/// unreachable.** Every known cause has a sentence, none names a node, a
/// peer or an address, and each differs from the rest. `unchecked` says
/// the wallet may still be reachable. A missed probe under a full serving
/// cap points at the serving row and not at Tor's publishing. A cause this
/// build does not know has no sentence. Fails if the node's words reach a
/// staker, if a stale check is told as a failed one, or if an operator
/// under load is sent to look at Tor.
#[test]
fn the_personas_onion_words_are_the_stakes() {
    let mut said = Vec::new();
    for cause in onion_causes() {
        let sentence = persona_onion_sentence(&cause, 12_000, false);
        if matches!(cause, OnionCause::Unknown { .. }) {
            assert_eq!(sentence, None);
            continue;
        }
        let sentence = sentence.expect("a known cause has words");
        for banned in ["node", "peer", ".onion", "descriptor"] {
            assert!(!sentence.contains(banned), "{cause:?}: {sentence}");
        }
        assert!(sentence.contains("stake"), "{cause:?}: {sentence}");
        assert!(!said.contains(&sentence), "{cause:?} repeats another cause");
        said.push(sentence);
    }

    let unchecked = persona_onion_sentence(&OnionCause::Unchecked, 12_000, false).expect("words");
    assert!(
        unchecked.contains("It may still be reachable"),
        "{unchecked}"
    );
    assert!(unchecked.contains("3 h 20 min"), "{unchecked}");
    assert!(!unchecked.contains("cannot reach"), "{unchecked}");

    let full = persona_onion_sentence(&OnionCause::ProbeMissed, 30, true).expect("words");
    assert!(full.contains("Answering challenges"), "{full}");
    assert!(!full.contains("published again"), "{full}");
}

/// A node's words name the node, and a staking wallet's clock sentence
/// names "this computer" (Rick, 2026-12-23). A node is often read on
/// another computer than the one it runs on (the GUI's remote node); a
/// wallet's words are read on its own. Every status in the table is
/// rendered, and every onion cause the wallet says. Fails if a node
/// sentence says "this computer" or "this machine", or if the two
/// constants are merged back so the wallet's ending changes.
#[test]
fn a_node_names_the_node_and_a_wallet_names_this_computer() {
    let table = table();
    assert!(!table.is_empty());
    for status in &table {
        let text = render(status, Some("/data/tor")).to_lowercase();
        assert!(
            !text.contains("this computer") && !text.contains("this machine"),
            "{text}"
        );
    }
    let wallet = persona_onion_sentence(&OnionCause::ClockBehind(3_600), 0, false)
        .expect("the wallet says the clock");
    assert!(
        wallet.contains("this computer's clock is at least")
            && wallet.contains("Check this computer's date and time."),
        "{wallet}"
    );
}

/// **A reader never stores an unknown keyword whole** (Rick, 2026-12-26):
/// a keyword or a state's key this build does not know is kept cut to
/// `UNKNOWN_TAG_MAX` bytes, and the reply still reads.
///
/// Red edit: keep `other.to_owned()` in the keyword set's reader.
#[test]
fn an_unknown_keyword_is_kept_cut() {
    let long = "x".repeat(UNKNOWN_TAG_MAX * 10);
    let setting: TorSetting = serde_json::from_value(serde_json::json!(long)).expect("reads");
    let TorSetting::Unknown { tag } = setting else {
        panic!("an unknown keyword");
    };
    assert!(
        tag.len() <= UNKNOWN_TAG_MAX && tag.ends_with('\u{2026}'),
        "{tag}"
    );
    let skew: Skew = serde_json::from_value(serde_json::json!({ long.clone(): 5 })).expect("reads");
    let Skew::Unknown { tag } = skew else {
        panic!("an unknown state");
    };
    assert!(tag.len() <= UNKNOWN_TAG_MAX, "{tag}");
    let short: TorSetting = serde_json::from_value(serde_json::json!("bridged")).expect("reads");
    assert_eq!(
        short,
        TorSetting::Unknown {
            tag: "bridged".to_owned()
        }
    );
}

/// **A keyword list holds each keyword once, at most its set's size**: its
/// writer drops a repeat, and a reader refuses a list past the set's size.
///
/// Red edit: make `KeywordList`'s reader accept any count.
#[test]
fn a_keyword_list_is_held_to_its_sets_size() {
    let fixes = KeywordList::from(vec![Fix::Operator, Fix::Operator, Fix::ClearnetOn]);
    assert_eq!(&*fixes, &[Fix::Operator, Fix::ClearnetOn]);
    let past: Vec<&str> = Fix::KEYWORDS
        .iter()
        .copied()
        .chain(std::iter::once("operator"))
        .collect();
    assert!(serde_json::from_value::<KeywordList<Fix>>(serde_json::json!(past)).is_err());
    let all: KeywordList<Fix> =
        serde_json::from_value(serde_json::json!(Fix::KEYWORDS)).expect("the whole set reads");
    assert_eq!(all.len(), KeywordList::<Fix>::MAX);
}
