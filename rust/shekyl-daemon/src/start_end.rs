// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where a start's lines go, and the exit that follows them.
//!
//! Every refusal and failure of the start sequence goes through
//! [`StartEnd`], so a service, whose standard error the operator may never
//! see, leaves why it did not start where its log is. A run that keeps a
//! [`Transcript`] — a console key's reset the service manager ran — keeps
//! each line there too, for the result record.

use std::io::Write;
use std::sync::Arc;

use shekyl_daemon_config::exit::{EXIT_FAILED, EXIT_REFUSED};
use shekyl_options::Diagnostic;

/// One line for the operator. Help and version use standard output; a
/// refusal or a failure uses standard error. A closed stream does not
/// change the exit status.
pub(crate) fn tell(out: &mut impl Write, line: &str) {
    drop(writeln!(out, "{line}"));
}

/// The lines a run says, kept for the person who asked for it elsewhere.
pub(crate) type Transcript = Arc<std::sync::Mutex<Vec<String>>>;

/// The one way a start ends refused or failed: each line on standard
/// error, prefixed with the daemon's name, and in the log file when it
/// can be opened.
pub(crate) struct StartEnd {
    /// Where the lines go.
    pub(crate) sink: Sink,
    /// Where they are kept as well, when someone else reads them.
    transcript: Option<Transcript>,
}

/// Where [`StartEnd`]'s lines go.
pub(crate) enum Sink {
    /// Before the configuration names a log file, and in `--config-verify`,
    /// which writes nothing: standard error alone.
    Stderr,
    /// The configuration named this log file and the logger is not running
    /// yet: the lines are appended to it as the logger would append them,
    /// the file created at `0600` when its directory exists.
    LogFile(std::path::PathBuf),
    /// The logger runs: its two sinks carry the lines, flushed before the
    /// exit.
    Logger,
}

impl StartEnd {
    /// Standard error, with no transcript: before a run is told apart.
    pub(crate) const STDERR: Self = Self {
        sink: Sink::Stderr,
        transcript: None,
    };

    /// The logger, with no transcript.
    pub(crate) const LOGGER: Self = Self {
        sink: Sink::Logger,
        transcript: None,
    };

    /// A log file, with no transcript: a refusal the service makes before
    /// its run is told apart.
    #[cfg(windows)]
    pub(crate) fn log_file(path: std::path::PathBuf) -> Self {
        Self {
            sink: Sink::LogFile(path),
            transcript: None,
        }
    }

    /// Standard error, keeping each line in `transcript` when there is one.
    pub(crate) fn stderr(transcript: Option<Transcript>) -> Self {
        Self {
            sink: Sink::Stderr,
            transcript,
        }
    }

    /// A result the run reports on standard output: the console key's reset
    /// done. Kept in the transcript too.
    pub(crate) fn report(&self, line: &str) {
        tell(&mut std::io::stdout(), line);
        self.keep(&[line.to_owned()]);
    }

    fn keep(&self, lines: &[String]) {
        if let Some(transcript) = &self.transcript {
            transcript
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(lines);
        }
    }

    /// A refusal: its diagnostics, and [`EXIT_REFUSED`].
    pub(crate) fn refuse(&self, diagnostics: &[Diagnostic]) -> i32 {
        self.say(
            &diagnostics
                .iter()
                .map(Diagnostic::render)
                .collect::<Vec<_>>(),
        );
        EXIT_REFUSED
    }

    /// A failure: its line, and [`EXIT_FAILED`].
    pub(crate) fn fail(&self, line: String) -> i32 {
        self.say(&[line]);
        EXIT_FAILED
    }

    fn say(&self, lines: &[String]) {
        self.keep(lines);
        let prefix = crate::PROGRAM;
        match &self.sink {
            Sink::Stderr => {
                for line in lines {
                    tell(&mut std::io::stderr(), &format!("{prefix}: {line}"));
                }
            }
            Sink::LogFile(path) => {
                for line in lines {
                    tell(&mut std::io::stderr(), &format!("{prefix}: {line}"));
                }
                // A log that cannot be opened is left unwritten; standard
                // error has the lines.
                drop(shekyl_logging::append_before_start(path, lines));
            }
            Sink::Logger => {
                for line in lines {
                    shekyl_logging::announce(&format!("{prefix}: {line}"), line);
                }
                let _flushed = shekyl_logging::flush(shekyl_logging::FLUSH_WITHIN);
            }
        }
    }

    /// A start fault of the RPC's set-up, at its open (before the node) or
    /// its start (after it): a file held open past the wait
    /// (`config.replace.held-open`), a read-only one
    /// (`config.replace.read-only`) and a missing or exposed rendezvous key
    /// (`config.service.rendezvous-key`) are refusals; anything else fails
    /// with `context` before its words.
    pub(crate) fn rpc_fault(
        &self,
        fault: shekyl_daemon_rpc::run::StartFault,
        data_dir: &std::path::Path,
        context: &str,
    ) -> i32 {
        match fault {
            shekyl_daemon_rpc::run::StartFault::HeldOpen(held) => {
                self.refuse(&[shekyl_daemon_config::replace::held_open_refusal(
                    &held, data_dir,
                )])
            }
            shekyl_daemon_rpc::run::StartFault::ReadOnly(path) => {
                self.refuse(&[shekyl_daemon_config::replace::read_only_refusal(&path)])
            }
            shekyl_daemon_rpc::run::StartFault::Refused(why) => {
                self.fail(format!("{context}: {why}"))
            }
            shekyl_daemon_rpc::run::StartFault::RendezvousKey { key, found } => {
                self.refuse(&[shekyl_daemon_rpc::run::rendezvous_key_refusal(&key, &found)])
            }
        }
    }
}
