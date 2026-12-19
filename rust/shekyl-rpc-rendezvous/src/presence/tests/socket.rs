// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The presence socket's checks, on Unix.

use std::os::unix::net::{UnixDatagram, UnixListener};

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
/// and unconfirmed: one that closes each connection at once (looked at
/// twice, as a socket that closed is), and one that holds the connection
/// past [`PRESENCE_ANSWER_WITHIN`], which bounds the check. Red edit: read
/// the byte with no timeout, and the second check hangs.
#[test]
fn an_answer_with_no_state_is_unconfirmed_in_time() {
    let (_dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    let answered = std::thread::spawn(move || {
        for _ in 0..2 {
            drop(listener.accept().unwrap());
        }
    });
    let found = at.check();
    assert!(
        matches!(found, Ok(Presence::Unconfirmed(Unconfirmed::NoState(_)))),
        "{found:?}"
    );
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
/// socket left by a crash (with its live socket's file, or a file
/// that is not a socket at that name), a file of the owner's that is
/// not a socket, no directory, and a file where the directory would
/// be.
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
    // A crash leaves the live socket's file too.
    drop(UnixDatagram::bind(service_live_path(socket(&at))).unwrap());
    assert_eq!(at.check(), Ok(Presence::Absent));
    std::fs::remove_file(service_live_path(socket(&at))).unwrap();
    std::fs::write(service_live_path(socket(&at)), b"not a socket").unwrap();
    assert_eq!(at.check(), Ok(Presence::Absent));
    std::fs::remove_file(service_live_path(socket(&at))).unwrap();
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

/// A refusal while the service holds its live socket is its full
/// queue, on every Unix: here the presence socket is one a crash
/// left, so every connect to it is refused, and the live socket is
/// held. Red edit: read a refusal as absence without the live socket,
/// and on FreeBSD and macOS a flood lets a run-as-me node start beside
/// the service.
#[test]
fn a_refusal_with_the_live_socket_held_is_a_full_queue() {
    let (_dir, at) = place();
    drop(UnixListener::bind(socket(&at)).unwrap());
    let live = UnixDatagram::bind(service_live_path(socket(&at))).unwrap();
    let found = at.check();
    let Ok(Presence::Unconfirmed(why)) = found else {
        panic!("a refusal with the live socket held is presence: {found:?}");
    };
    assert_eq!(why.code(), "presence.queue-full");
    drop(live);
    assert_eq!(at.check(), Ok(Presence::Absent));
}

/// A live socket of another account's is a fault, as the presence
/// socket's is. Red edit: skip the live socket's owner check, and a
/// file another account placed there would read as the service.
#[test]
fn another_account_s_live_socket_is_a_fault() {
    let (_dir, at) = place();
    let live = service_live_path(socket(&at));
    let _held = UnixDatagram::bind(&live).unwrap();
    let other = shekyl_os_account::effective_uid().wrapping_add(1);
    let fault = check_live_of(other, socket(&at), &live).expect_err("a fault");
    assert!(
        matches!(fault, PresenceFault::NotTheService(_)),
        "{fault:?}"
    );
    assert_eq!(fault.code(), "presence.owner");
}

/// The directory a root run of [`a_denied_access_is_a_fault`] hands
/// the child it runs the check in.
const DENIED_DIR: &str = "SHEKYL_TEST_PRESENCE_DENIED_DIR";

/// The account a root run drops to for the check: `nobody`'s uid and
/// gid on Linux and FreeBSD. Any account but root is denied the
/// directory; this one need not exist.
const UNPRIVILEGED: u32 = 65_534;

/// This test as libtest names it, for the child a root run starts.
const DENIED_TEST: &str = "presence::tests::socket::a_denied_access_is_a_fault";

/// A denied access is a fault: the socket in a directory this account
/// may not search. Root is denied nothing, so a root run (CI's
/// container) runs the check in a child dropped to another account: a
/// copy of this test binary, so the build's own path cannot deny it
/// first. Red edits: read a denied stat as absence, and a run-as-me
/// node starts beside a service it cannot see; run the check as root,
/// and the root run finds the service instead.
#[test]
fn a_denied_access_is_a_fault() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    if let Some(dir) = std::env::var_os(DENIED_DIR) {
        let dir = PathBuf::from(dir);
        let at = PresenceAt(Place::Socket {
            socket: dir.join("shekyl-test.presence"),
            dir,
        });
        assert_ne!(
            shekyl_os_account::effective_uid(),
            0,
            "the child is not root"
        );
        assert_denied(at.check());
        return;
    }
    let (dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    let deny = || std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000));
    let restore = || std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700));
    if shekyl_os_account::effective_uid() == 0 {
        let copy = tempfile::tempdir().unwrap();
        std::fs::set_permissions(copy.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let test = copy.path().join("presence-test");
        std::fs::copy(std::env::current_exe().unwrap(), &test).unwrap();
        std::fs::set_permissions(&test, std::fs::Permissions::from_mode(0o755)).unwrap();
        deny().unwrap();
        let ran = std::process::Command::new(&test)
            .args(["--exact", DENIED_TEST, "--nocapture"])
            .env(DENIED_DIR, dir.path())
            .uid(UNPRIVILEGED)
            .gid(UNPRIVILEGED)
            .status();
        restore().unwrap();
        let ran = ran.unwrap();
        assert!(ran.success(), "the check as another account: {ran}");
    } else {
        deny().unwrap();
        let found = at.check();
        restore().unwrap();
        assert_denied(found);
    }
    drop(listener);
}

/// What [`a_denied_access_is_a_fault`]'s check must find.
fn assert_denied(found: Result<Presence, PresenceFault>) {
    let fault = found.expect_err("a fault");
    assert!(matches!(fault, PresenceFault::AccessDenied(_)), "{fault:?}");
    assert_eq!(fault.code(), "presence.denied");
}

/// **A full accept queue is presence** (Rick, 2026-12-14): never a
/// fault, never absence, and quick. The test fills the queue of a
/// listener that never accepts, with the service's live socket held
/// beside it. Linux answers the next connection with `EAGAIN`;
/// FreeBSD and macOS refuse it, as they refuse a socket a crash left,
/// and the live socket tells the two apart. Red edits: read `EAGAIN`
/// as absence, or a refusal as absence without the live socket, and a
/// flood of connections lets a run-as-me node start beside the
/// service; read either as a fault, and the flood stops a running
/// node.
#[test]
fn a_full_queue_is_presence() {
    let (_dir, at) = place();
    let _live = UnixDatagram::bind(service_live_path(socket(&at))).unwrap();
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
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                break
            }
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

/// Wait until a connection is queued at `listener`, which nothing accepts.
fn queued(listener: &UnixListener) {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};

    let mut ready = [PollFd::new(listener, PollFlags::IN)];
    let within = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    assert_eq!(
        poll(&mut ready, Some(&within)).unwrap(),
        1,
        "no check connected within 10 s"
    );
}

/// A check started on its own thread at `at`.
fn checking(at: &PresenceAt) -> std::thread::JoinHandle<Result<Presence, PresenceFault>> {
    let at = at.clone();
    std::thread::spawn(move || at.check_within(PRESENCE_ANSWER_WITHIN))
}

/// **Every wording of an ended connection is the one ending** (a
/// FreeBSD 15.1 run, 2026-12-19): a queued check reads a reset on Linux and
/// FreeBSD 14 and a broken pipe on FreeBSD 15. A read that ran out of time
/// is not an ending: the service may yet answer. Red edit: take only the
/// reset, and on FreeBSD 15 a killed service's check is an error with no
/// second look.
#[test]
fn every_wording_of_an_ended_connection_is_an_ending() {
    use std::io::ErrorKind;

    for ended in [
        ErrorKind::ConnectionReset,
        ErrorKind::BrokenPipe,
        ErrorKind::NotConnected,
    ] {
        assert!(peer_gone(&ended.into()), "{ended:?}");
    }
    for not_ended in [
        ErrorKind::WouldBlock,
        ErrorKind::TimedOut,
        ErrorKind::PermissionDenied,
    ] {
        assert!(!peer_gone(&not_ended.into()), "{not_ended:?}");
    }
}

/// **A service that closes a check's connection without taking it is
/// looked at once more** (Rick, 2026-12-18): a killed service's socket
/// closes with the check queued, and the second look finds the socket it
/// left with nothing listening, which is absent. Red edit: decide on the
/// first look in `check_socket_of`, and the check is unconfirmed.
#[test]
fn a_check_the_service_closes_unanswered_looks_once_more() {
    let (_dir, at) = place();
    let listener = UnixListener::bind(socket(&at)).unwrap();
    let check = checking(&at);
    queued(&listener);
    drop(listener);
    assert_eq!(check.join().unwrap(), Ok(Presence::Absent));
}

/// **The second look's answer stands**: a service that closes the second
/// connection unanswered too leaves the check unconfirmed, as that look
/// read it, and there is no third look. Red edit: look a third
/// time, and the check waits on a socket no one queues at, then reads it
/// absent.
#[test]
fn the_second_look_s_answer_stands() {
    let (_dir, at) = place();
    let first = UnixListener::bind(socket(&at)).unwrap();
    let check = checking(&at);
    queued(&first);
    // A second socket at the place before the first closes, so the second
    // look is queued there.
    std::fs::remove_file(socket(&at)).unwrap();
    let second = UnixListener::bind(socket(&at)).unwrap();
    drop(first);
    queued(&second);
    drop(second);
    let found = check.join().unwrap();
    let Ok(Presence::Unconfirmed(Unconfirmed::NoState(why))) = found else {
        panic!("the second look ended with nothing said: {found:?}");
    };
    assert!(why.contains("closed without saying its state"), "{why}");
}
