// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The presence socket's checks, on Unix.

use std::os::unix::net::UnixListener;

use super::super::*;

fn place() -> (tempfile::TempDir, PresenceAt) {
    let dir = tempfile::tempdir().unwrap();
    let at = PresenceAt(Place::Socket {
        dir: dir.path().to_path_buf(),
        socket: dir.path().join("shekyl-test.presence"),
    });
    (dir, at)
}

fn socket(at: &PresenceAt) -> &Path {
    #[allow(
        irrefutable_let_patterns,
        reason = "without the test-override feature the socket is Unix's only place"
    )]
    let Place::Socket { socket, .. } = &at.0
    else {
        panic!("{at} is not a socket place");
    };
    socket
}

/// A service at `at` that answers each connection with `answer`
/// (nothing, when `None`) and holds it `hold` before closing.
fn service(
    at: &PresenceAt,
    answer: Option<u8>,
    hold: std::time::Duration,
) -> std::thread::JoinHandle<()> {
    use std::io::Write;
    let listener = UnixListener::bind(socket(at)).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        if let Some(byte) = answer {
            stream.write_all(&[byte]).unwrap();
        }
        std::thread::sleep(hold);
    })
}

/// The directory's owner answering "running" is presence, and only
/// then is the record read. Red edit: return `Absent` after the
/// peer check, and a running service is missed.
#[test]
fn the_owner_answering_running_is_presence() {
    let (dir, at) = place();
    let answered = service(
        &at,
        Some(ServiceState::Running.byte()),
        std::time::Duration::ZERO,
    );
    let record = ServiceRecordAt::File(dir.path().join("shekyl-test"));
    let Ok(Presence::Serving(present)) = at.open(record, PRESENCE_ANSWER_WITHIN) else {
        panic!("the directory's owner answering running is presence");
    };
    answered.join().unwrap();
    assert_eq!(present.record().unwrap(), None);
    std::fs::write(dir.path().join("shekyl-test"), b"record").unwrap();
    assert_eq!(present.record().unwrap().as_deref(), Some(&b"record"[..]));
}

/// A service answers and closes at once, and its state is still read,
/// every time. On macOS a socket whose peer has closed refuses a socket
/// option (`EINVAL`), so the answer's timeout is set before the connect.
/// This test cannot place the service's close between the check's
/// connect and a later option deterministically: on a macOS host the
/// check won that race in every round with the option set after the
/// connect too. So it guards the answer-and-close path on every
/// platform, and the ordering rests on the platform fact, measured on a
/// macOS host on 2026-12-14: the option fails once the peer has closed,
/// the peer's account is still read, and a timeout set before the
/// connect reads the byte.
#[test]
fn a_service_that_answers_and_closes_at_once_is_read() {
    const ROUNDS: usize = 200;
    let (_dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    let answering = std::thread::spawn(move || {
        use std::io::Write;
        for _ in 0..ROUNDS {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&[ServiceState::Running.byte()]).unwrap();
        }
    });
    for round in 0..ROUNDS {
        let found = at.check();
        assert_eq!(found, Ok(Presence::Serving(Seen)), "round {round}");
    }
    answering.join().unwrap();
}

/// "Starting" and "stopping" are the service's own words: each
/// state byte is read as itself, and a byte this build does not
/// know is its own fault. Red edits: read `Starting` as serving,
/// and a client reads a record not yet published; read an unknown
/// byte as absence, and a newer service is started beside.
#[test]
fn each_state_is_the_service_s_own_word() {
    for (byte, want) in [
        (
            ServiceState::Starting.byte(),
            Ok(Presence::Held(Held::Starting)),
        ),
        (
            ServiceState::Stopping.byte(),
            Ok(Presence::Held(Held::Stopping)),
        ),
    ] {
        let (_dir, at) = place();
        let answered = service(&at, Some(byte), std::time::Duration::ZERO);
        assert_eq!(at.check(), want, "byte {byte}");
        answered.join().unwrap();
    }
    for byte in [0, 4, 255] {
        assert_eq!(ServiceState::from_byte(byte), None);
        let (_dir, at) = place();
        let answered = service(&at, Some(byte), std::time::Duration::ZERO);
        let fault = at.check().expect_err("an unknown state is a fault");
        assert!(matches!(fault, PresenceFault::UnknownState(_)), "{fault:?}");
        assert_eq!(fault.code(), "presence.state");
        answered.join().unwrap();
    }
}

/// A service that takes the connection and says nothing is present
/// and unconfirmed: one that closes at once, and one that holds the
/// connection past [`PRESENCE_ANSWER_WITHIN`], which bounds the
/// check. Red edit: read the byte with no timeout, and the second
/// check hangs.
#[test]
fn an_answer_with_no_state_is_unconfirmed_in_time() {
    let (_dir, at) = place();
    let answered = service(&at, None, std::time::Duration::ZERO);
    assert!(matches!(
        at.check(),
        Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))
    ));
    answered.join().unwrap();

    let (_dir, at) = place();
    let answered = service(&at, None, PRESENCE_ANSWER_WITHIN * 3);
    let started = std::time::Instant::now();
    let found = at.check();
    assert!(
        matches!(found, Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))),
        "{found:?}"
    );
    assert!(started.elapsed() < PRESENCE_ANSWER_WITHIN * 2);
    answered.join().unwrap();

    // A caller's shorter budget is the wait. Red edit: ignore
    // `within` and use `PRESENCE_ANSWER_WITHIN`, and this check
    // takes the full second.
    let (_dir, at) = place();
    let answered = service(&at, None, PRESENCE_ANSWER_WITHIN * 3);
    let budget = std::time::Duration::from_millis(50);
    let started = std::time::Instant::now();
    let found = at.check_within(budget);
    assert!(
        matches!(found, Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))),
        "{found:?}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_millis(400),
        "a 50 ms budget took {:?}",
        started.elapsed()
    );
    answered.join().unwrap();
}

/// Absent is exactly "refused" or "no file": nothing there, a
/// socket left by a crash, a file of the owner's that is not a
/// socket, no directory, and a file where the directory would be.
/// The file that is not a socket is read by its type: macOS answers a
/// connect to it with `ENOTSOCK`, not a refusal. Red edits: read a
/// refused connection as a fault, and a crash blocks every run-as-me
/// start; drop the type check, and on macOS that file reads as an
/// error.
#[test]
fn refused_and_no_file_are_absent() {
    let (dir, at) = place();
    assert_eq!(at.check(), Ok(Presence::Absent));
    drop(UnixListener::bind(socket(&at)).unwrap());
    assert!(socket(&at).exists(), "the dead socket's file stays");
    assert_eq!(at.check(), Ok(Presence::Absent));
    std::fs::remove_file(socket(&at)).unwrap();
    std::fs::write(socket(&at), b"not a socket").unwrap();
    assert_eq!(at.check(), Ok(Presence::Absent));

    let gone = PresenceAt(Place::Socket {
        dir: PathBuf::from("/nonexistent-shekyl-rendezvous"),
        socket: PathBuf::from("/nonexistent-shekyl-rendezvous/shekyl-test.presence"),
    });
    assert_eq!(gone.check(), Ok(Presence::Absent));
    let file = dir.path().join("a-file");
    std::fs::write(&file, b"").unwrap();
    let under_a_file = PresenceAt(Place::Socket {
        socket: file.join("shekyl-test.presence"),
        dir: file,
    });
    assert_eq!(under_a_file.check(), Ok(Presence::Absent));
}

/// An account other than the directory's owner at the service's
/// place is a fault, never absence. Red edit: drop the owner check,
/// and any account that can place a socket there passes for the
/// service.
#[test]
fn another_account_at_the_place_is_a_fault() {
    let (_dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    let other = shekyl_os_account::effective_uid().wrapping_add(1);
    let fault = check_socket_of(other, socket(&at), PRESENCE_ANSWER_WITHIN).expect_err("a fault");
    assert!(
        matches!(fault, PresenceFault::NotTheService(_)),
        "{fault:?}"
    );
    assert_eq!(fault.code(), "presence.owner");
    drop(listener);
}

/// A denied access is a fault: the socket in a directory this
/// account may not search. Red edit: read a denied stat as
/// absence, and a run-as-me node starts beside a service it cannot
/// see.
#[test]
fn a_denied_access_is_a_fault() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(
        shekyl_os_account::effective_uid(),
        0,
        "run as an account a denied directory denies (root is denied nothing)"
    );
    let (dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    let found = at.check();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let fault = found.expect_err("a fault");
    assert!(matches!(fault, PresenceFault::AccessDenied(_)), "{fault:?}");
    assert_eq!(fault.code(), "presence.denied");
    drop(listener);
}

/// **A full accept queue is presence** (Rick, 2026-12-14): never a
/// fault, never absence, and quick. Linux answers a connection to a
/// listener whose queue is full with `EAGAIN`; the test fills the
/// queue of a listener that never accepts. Red edits: read
/// `EAGAIN` as absence, and a flood of connections lets a run-as-me
/// node start beside the service; read it as a fault, and the flood
/// stops a running node.
#[cfg(target_os = "linux")]
#[test]
fn a_full_queue_is_presence() {
    let (_dir, at) = place();
    let address = socket2::SockAddr::unix(socket(&at)).unwrap();
    let listener =
        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    listener.bind(&address).unwrap();
    listener.listen(1).unwrap();
    let mut queued = Vec::new();
    loop {
        let stream =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        stream.set_nonblocking(true).unwrap();
        match stream.connect(&address) {
            Ok(()) => queued.push(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("filling the queue: {e}"),
        }
        assert!(queued.len() < 1_000, "the queue never filled");
    }
    let started = std::time::Instant::now();
    let found = at.check();
    let Ok(Presence::Unconfirmed(why)) = found else {
        panic!("a full queue is presence, unconfirmed: {found:?}");
    };
    assert_eq!(why.code(), "presence.queue-full");
    assert!(started.elapsed() < PRESENCE_ANSWER_WITHIN);
    drop(listener);
}
