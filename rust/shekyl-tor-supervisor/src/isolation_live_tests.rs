// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! **Two instances in two processes share nothing** (`TOR_SUPERVISOR_LIFT_ROUND.md`
//! §5.1, `TSR-Q20`): the isolation test, on real Tor, across processes, as
//! production runs them.
//!
//! One test function plays two parts. Run by the test runner, it is the
//! parent: it starts each instance as a child process, this same test
//! binary re-run on this one test with [`ROLE_ENV`] set, and drives them
//! through their standard input and output. Run with [`ROLE_ENV`] set, it is
//! one daemon-style instance ([`LiveInstance`]) in the root [`ROOT_ENV`]
//! names: it says what its host hears on standard output, one report each
//! after [`LINE`], and does what each line of its standard input asks. A
//! closed standard input is a stop, so a parent that dies stops its
//! children and their Tors.
//!
//! In `L2` the two are daemon-style instances; `TSR-W3` runs it again with
//! the daemon and a persona. It runs outside CI wherever CI cannot carry it
//! (the crate's README, "The isolation gate").

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_p2p_session::NonceTake;
use shekyl_tor_control_client::control::ServiceId;
use shekyl_tor_control_client::outside_kill::kill_tor_named_by;
use shekyl_tor_control_client::supervisor::Inbound;
use tokio::sync::mpsc;

use shekyl_transport_layer::ConnectorId;

use crate::live_instance::{tail, Heard, LiveInstance, Next};
use crate::root::LOCK_FILE_NAME;
use crate::{DataDirs, RouteDown};

/// Set in a child: which part it plays.
const ROLE_ENV: &str = "SHEKYL_ISOLATION_ROLE";
/// The one part a child plays.
const ROLE_INSTANCE: &str = "instance";
/// Set in a child: the root its instance claims.
const ROOT_ENV: &str = "SHEKYL_ISOLATION_ROOT";
/// This test's path in the test binary, which a child is re-run on.
const THIS_TEST: &str = "isolation_live_tests::two_instances_in_two_processes_share_nothing";
/// The mark before a child's report on a line of its standard output; the
/// report runs from it to the line's end. Anything else on its standard
/// output is the test runner's own, and the runner writes `test <name> ... `
/// without a line end before the test's first output, so the mark is
/// looked for anywhere in a line, not only at its start.
const LINE: &str = "@@ ";

/// How long an instance has to bootstrap, publish and hear its own probe.
/// Not a supervisor bound.
const REACHABLE_BOUND: Duration = Duration::from_secs(900);
/// How long a child has for anything else it is asked.
const STEP_BOUND: Duration = Duration::from_secs(300);
/// How long a child has to end once its standard input closes.
const EXIT_BOUND: Duration = Duration::from_secs(60);
/// How many times the parent has A dial B before the refusal must be heard.
const CROSS_DIALS: u32 = 5;

/// A directory the test plants in B's root under the sweep's prefix: a
/// sweep that reached B's root would remove it. Not B's live directory.
const CANARY: &str = "ephemeral-tor-canary";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Tor binary via SHEKYL_TEST_TOR_BINARY (three instances in child processes, four bootstraps, network)"]
async fn two_instances_in_two_processes_share_nothing() {
    match std::env::var(ROLE_ENV) {
        Ok(role) if role == ROLE_INSTANCE => instance_part().await,
        Ok(role) => panic!("{ROLE_ENV}={role} is no part of this test"),
        Err(_) => parent_part().await,
    }
}

// ---- The child: one instance, driven by its standard input ----

/// One instance in the root [`ROOT_ENV`] names, until its standard input
/// closes or asks for the stop, or until it ends by itself.
async fn instance_part() {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).expect("the child's root"));
    let mut instance = LiveInstance::start(&root, DataDirs::PerBoot).await;
    let (asked_tx, mut asked) = mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if asked_tx.send(line).is_err() {
                return;
            }
        }
        // Standard input closed: the parent is gone or done.
        let _sent = asked_tx.send("stop".to_owned());
    });
    let mut held = Vec::new();
    loop {
        let asked_line = tokio::select! {
            next = instance.next_or_end() => match next {
                Next::Heard(heard) => {
                    say(&line_of(&heard));
                    continue;
                }
                Next::Ended(ended) => {
                    say(&format!("ended {ended:?}"));
                    return;
                }
                Next::Quiet => {
                    // The host is gone and the instance has not ended: wait
                    // for the parent's stop.
                    asked.recv().await
                }
            },
            line = asked.recv() => line,
        };
        let line = asked_line.unwrap_or_else(|| "stop".to_owned());
        let mut words = line.split_whitespace();
        match words.next() {
            Some("mint") => {
                let nonce = instance.mint();
                say(&format!("nonce {}", hex(nonce.bytes())));
                held.push(nonce);
            }
            Some("dial") => {
                let onion =
                    ServiceId::parse(words.next().expect("an onion")).expect("a service id");
                let nonce = unhex(words.next().expect("a nonce"));
                let dial = instance.dial(&onion, &nonce).await;
                say(&format!("dialed {dial:?}"));
            }
            Some("take") => {
                let nonce = unhex(words.next().expect("a nonce"));
                let take = instance.nonces.take(ConnectorId::Tor, &nonce);
                say(&format!("took-here {}", take_word(take)));
            }
            Some("stop") | None => {
                drop(held);
                let ended = instance.stop().await;
                say(&format!("ended {ended:?}"));
                return;
            }
            Some(other) => panic!("a child is not asked {other:?}"),
        }
    }
}

/// Write one report line and flush it: the parent reads it as it comes.
fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{LINE}{line}").expect("the parent reads");
    out.flush().expect("the parent reads");
}

fn line_of(heard: &Heard) -> String {
    match heard {
        Heard::RouteUp(mark) => format!("route-up {}", mark.get()),
        Heard::RouteDown(mark, cause) => format!("route-down {} {cause:?}", mark.get()),
        Heard::Published(mark, onion) => format!("published {} {}", mark.get(), onion.as_str()),
        Heard::Inbound(mark, verdict) => {
            format!("inbound {} {}", mark.get(), verdict_word(verdict))
        }
        Heard::Took(take) => format!("took {}", take_word(*take)),
        Heard::Said(said) => format!("said {said}"),
    }
}

fn verdict_word(verdict: &Inbound) -> &'static str {
    match verdict {
        Inbound::NotOffered => "not-offered",
        Inbound::Publishing { .. } => "publishing",
        Inbound::Reachable { .. } => "reachable",
        Inbound::Unreachable { .. } => "unreachable",
    }
}

fn take_word(take: NonceTake) -> &'static str {
    match take {
        NonceTake::NotOurs => "not-ours",
        NonceTake::SelfConnection => "self-connection",
        NonceTake::Probe { .. } => "probe",
        NonceTake::MisroutedProbe => "misrouted",
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _written = write!(out, "{byte:02x}");
        out
    })
}

fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "a nonce is 32 bytes");
    let mut nonce = [0u8; 32];
    for (at, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).expect("hex");
    }
    nonce
}

// ---- The parent: two instances, then a third on one root ----

/// One child process and the report lines it has written.
struct Part {
    name: &'static str,
    process: Child,
    asks: Option<ChildStdin>,
    lines: mpsc::UnboundedReceiver<String>,
    /// Every report read so far, for the checks that look back.
    read: Vec<String>,
    /// Every line the child wrote, reports and the test runner's own: the
    /// run's record, kept for a failure's message.
    transcript: Arc<Mutex<Vec<String>>>,
}

impl Part {
    /// Start a child on `root`.
    fn start(name: &'static str, root: &Path) -> Self {
        let mut command = Command::new(std::env::current_exe().expect("the test binary"));
        command
            .args([
                "--exact",
                THIS_TEST,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROLE_ENV, ROLE_INSTANCE)
            .env(ROOT_ENV, root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut process = shekyl_spawn::spawn_lock::spawn(&mut command).expect("the child starts");
        let asks = process.stdin.take();
        let out = process.stdout.take().expect("the child's output");
        let (tx, lines) = mpsc::unbounded_channel();
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&transcript);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { return };
                kept.lock().expect("the transcript").push(line.clone());
                if let Some((_, report)) = line.split_once(LINE) {
                    if tx.send(report.to_owned()).is_err() {
                        return;
                    }
                }
            }
        });
        Self {
            name,
            process,
            asks,
            lines,
            read: Vec::new(),
            transcript,
        }
    }

    /// Ask the child to do `line`.
    fn ask(&mut self, line: &str) {
        let asks = self.asks.as_mut().expect("the child is asked");
        writeln!(asks, "{line}").expect("the child reads");
        asks.flush().expect("the child reads");
    }

    /// The first report line `pick` takes, within `within`. Panics naming
    /// `what`.
    async fn until<T>(
        &mut self,
        within: Duration,
        what: &str,
        mut pick: impl FnMut(&str) -> Option<T>,
    ) -> T {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let line = tokio::time::timeout_at(deadline, self.lines.recv()).await;
            let Ok(Some(line)) = line else {
                panic!(
                    "{}: {what}: not reported within {within:?}; its last lines:\n{}",
                    self.name,
                    self.last_lines()
                );
            };
            let found = pick(&line);
            self.read.push(line);
            if let Some(found) = found {
                return found;
            }
        }
    }

    /// Read what has arrived, without waiting.
    fn drain(&mut self) {
        while let Ok(line) = self.lines.try_recv() {
            self.read.push(line);
        }
    }

    /// The onion published, then the instance's own probe recognised and
    /// the onion judged reachable. The onion, once both are seen.
    async fn reachable(&mut self) -> String {
        let onion = self
            .until(REACHABLE_BOUND, "its onion published", |line| {
                line.strip_prefix("published ")
                    .and_then(|rest| rest.split_whitespace().nth(1))
                    .map(str::to_owned)
            })
            .await;
        self.until(REACHABLE_BOUND, "its own probe recognised", |line| {
            (line == "took probe").then_some(())
        })
        .await;
        self.until(REACHABLE_BOUND, "its onion reachable", |line| {
            line.ends_with(" reachable").then_some(())
        })
        .await;
        onion
    }

    /// Close the child's standard input, which is its stop, and wait for
    /// its end line and its exit.
    async fn stop(mut self) -> String {
        self.asks.take();
        let ended = self
            .until(EXIT_BOUND, "its end", |line| {
                line.strip_prefix("ended ").map(str::to_owned)
            })
            .await;
        self.wait_exit();
        ended
    }

    /// Wait for the process to exit, killing it past [`EXIT_BOUND`].
    fn wait_exit(&mut self) {
        let deadline = std::time::Instant::now() + EXIT_BOUND;
        while std::time::Instant::now() < deadline {
            if self
                .process
                .try_wait()
                .expect("the child's status")
                .is_some()
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _killed = self.process.kill();
        let _reaped = self.process.wait();
        panic!(
            "{}: did not exit within {EXIT_BOUND:?}; its last lines:\n{}",
            self.name,
            self.last_lines()
        );
    }

    /// The end of the child's record.
    fn last_lines(&self) -> String {
        tail(&self.transcript.lock().expect("the transcript"))
    }
}

impl Drop for Part {
    /// A part the test did not stop, a failed test's, is stopped here: its
    /// standard input closes, and past the bound it is killed. Its Tor ends
    /// with it (the owning control connection).
    fn drop(&mut self) {
        self.asks.take();
        let deadline = std::time::Instant::now() + EXIT_BOUND;
        while std::time::Instant::now() < deadline {
            if matches!(self.process.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _killed = self.process.kill();
        let _reaped = self.process.wait();
    }
}

/// One entry of a [`snapshot`].
#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Directory,
    /// A file and its bytes.
    File(Vec<u8>),
    /// The root's lock file, by name only: the claim holds it locked, and on
    /// Windows that lock is mandatory, so another handle cannot read it
    /// (`root.rs`, "Platform semantics").
    Lock,
}

/// Every entry under `root`, by path relative to it. `live` (a directory
/// Tor is writing) is listed by name only.
fn snapshot(root: &Path, live: Option<&Path>) -> Vec<(PathBuf, Entry)> {
    fn walk(root: &Path, dir: &Path, live: Option<&Path>, into: &mut Vec<(PathBuf, Entry)>) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("a directory")
            .map(|entry| entry.expect("an entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let relative = path
                .strip_prefix(root)
                .expect("under the root")
                .to_path_buf();
            if path.is_dir() {
                into.push((relative, Entry::Directory));
                if Some(path.as_path()) != live {
                    walk(root, &path, live, into);
                }
            } else if dir == root && relative.as_os_str() == LOCK_FILE_NAME {
                into.push((relative, Entry::Lock));
            } else {
                let bytes = std::fs::read(&path).expect("a file");
                into.push((relative, Entry::File(bytes)));
            }
        }
    }
    let mut into = Vec::new();
    walk(root, root, live, &mut into);
    into
}

/// The live per-boot directory in `root`: the one `ephemeral-tor-` entry
/// that is a directory, not a tombstone and not the test's [`CANARY`].
fn live_directory(root: &Path) -> PathBuf {
    let live: Vec<PathBuf> = std::fs::read_dir(root)
        .expect("the root")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with("ephemeral-tor-")
                            && !name.ends_with(".tomb")
                            && name != CANARY
                    })
        })
        .collect();
    assert_eq!(
        live.len(),
        1,
        "one live directory in {}: {live:?}",
        root.display()
    );
    live.into_iter().next().expect("one")
}

/// The parent's part.
///
/// 1. A and B start in their own roots; each publishes, recognises its own
///    probe and is reachable (the test's subject, rule 47).
/// 2. A nonce A minted, written by A through Tor to B's onion, reaches B's
///    listener and B's table refuses it; A's own table recognises the same
///    bytes.
/// 3. A's Tor is killed and respawns; then A is stopped and started again,
///    and that start's sweep runs in A's root. Through both, B's root is
///    unchanged, B's route never falls, and B still recognises its own
///    nonce through its onion.
/// 4. A third instance on A's root is refused, `Held`, by the real lock,
///    and the running A does not notice.
async fn parent_part() {
    let parent = tempfile::tempdir().expect("tempdir");
    // Neither root's path is part of the other's, so a kill named by one
    // root's path never matches the other's Tor.
    let root_a = parent.path().join("alpha");
    let root_b = parent.path().join("bravo");

    // 1. Both reachable.
    let mut a = Part::start("A", &root_a);
    let mut b = Part::start("B", &root_b);
    let onion_a = a.reachable().await;
    let onion_b = b.reachable().await;
    assert_ne!(onion_a, onion_b, "two instances, two onions");

    // 2. A's nonce, presented to B, is refused by B; A's table knows it.
    a.ask("mint");
    let nonce = a
        .until(STEP_BOUND, "a nonce minted", |line| {
            line.strip_prefix("nonce ").map(str::to_owned)
        })
        .await;
    let mut refused = false;
    for _ in 0..CROSS_DIALS {
        a.ask(&format!("dial {onion_b} {nonce}"));
        a.until(STEP_BOUND, "the dial to B's onion ends", |line| {
            line.starts_with("dialed ").then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        b.drain();
        if b.read.iter().any(|line| line == "took not-ours") {
            refused = true;
            break;
        }
    }
    assert!(
        refused,
        "B's listener read A's nonce and B's table refused it, within {CROSS_DIALS} dials"
    );
    assert!(
        !b.read.iter().any(|line| line == "took misrouted"),
        "B never held A's nonce on any connector"
    );
    a.ask(&format!("take {nonce}"));
    a.until(STEP_BOUND, "A's own table asked", |line| {
        (line == "took-here probe").then_some(())
    })
    .await;

    // 3. A's churn, and B through it.
    let canary = root_b.join(CANARY);
    std::fs::create_dir(&canary).expect("a canary in B's root, under the sweep's prefix");
    let live_b = live_directory(&root_b);
    let before = snapshot(&root_b, Some(&live_b));

    assert!(kill_tor_named_by(&root_a), "A's Tor is found and killed");
    a.until(STEP_BOUND, "A's route falls", |line| {
        (line.starts_with("route-down ") && line.ends_with(&format!("{:?}", RouteDown::Exited)))
            .then_some(())
    })
    .await;
    let again = a.reachable().await;
    assert_eq!(again, onion_a, "A's respawn republishes A's onion");
    let ended = a.stop().await;
    assert_eq!(ended, "Ok(())", "A stops cleanly");

    let stale_a = root_a.join("ephemeral-tor-stale");
    std::fs::create_dir(&stale_a).expect("a stale entry in A's root");
    let mut a2 = Part::start("A2", &root_a);
    a2.reachable().await;
    assert!(!stale_a.exists(), "A's second start swept its own root");

    b.drain();
    assert!(
        !b.read.iter().any(|line| line.starts_with("route-down ")),
        "B's Tor never fell: {:?}",
        b.read
    );
    assert_eq!(live_directory(&root_b), live_b, "B's directory is the same");
    assert!(live_b.join("state").is_file(), "B's Tor keeps its state");
    assert_eq!(
        snapshot(&root_b, Some(&live_b)),
        before,
        "nothing in B's root moved"
    );
    b.ask("mint");
    let own = b
        .until(STEP_BOUND, "a nonce of B's", |line| {
            line.strip_prefix("nonce ").map(str::to_owned)
        })
        .await;
    let mut recognised = false;
    for _ in 0..CROSS_DIALS {
        b.ask(&format!("dial {onion_b} {own}"));
        b.until(STEP_BOUND, "B's dial to its own onion ends", |line| {
            line.starts_with("dialed ").then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        b.drain();
        let since_mint = b
            .read
            .iter()
            .rposition(|line| line.starts_with("nonce "))
            .expect("the mint");
        if b.read[since_mint..].iter().any(|line| line == "took probe") {
            recognised = true;
            break;
        }
    }
    assert!(recognised, "B's onion and table still answer B");

    // 4. One root, two claims.
    let c = Part::start("C", &root_a);
    let ended = c.stop_by_itself().await;
    assert!(
        ended.starts_with("Err(TorRoot(Held("),
        "the second claim on A's root is refused by the lock: {ended}"
    );
    a2.drain();
    assert!(
        !a2.read.iter().any(|line| line.starts_with("route-down ")),
        "A's Tor never fell: {:?}",
        a2.read
    );

    assert_eq!(a2.stop().await, "Ok(())", "A stops cleanly");
    assert_eq!(b.stop().await, "Ok(())", "B stops cleanly");
    assert!(canary.is_dir(), "no sweep reached B's root");
    assert!(
        !kill_tor_named_by(parent.path()),
        "no Tor of this test outlives its instance"
    );
}

impl Part {
    /// The end line of a child that ends without being asked, and its exit.
    async fn stop_by_itself(mut self) -> String {
        let ended = self
            .until(STEP_BOUND, "its end", |line| {
                line.strip_prefix("ended ").map(str::to_owned)
            })
            .await;
        self.asks.take();
        self.wait_exit();
        ended
    }
}
