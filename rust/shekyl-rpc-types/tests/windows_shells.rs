// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A one-shot's whole line, typed into each Windows shell, reaches the file
//! it names (Rick, 2026-12-15): Windows PowerShell 5.1, PowerShell 7 and
//! `cmd` each run the line [`Command::invocation_for`] renders, with this
//! test's own binary standing in for `shekyl-cli`, and the binary reports
//! the words it received. PowerShell must deliver every value exactly.
//! `cmd` must deliver a bare or double-quoted value exactly, and a value in
//! PowerShell's single quotes must fail closed there: the word `cmd` passes
//! names no file, so the run opens nothing.
//!
//! The files are real and their names hold what each shell reads: spaces,
//! `%`, `$`, `$(...)`, a backtick, a single quote, `&`, `^`, `;`, `#`, a
//! comma and a leading `@`. It runs on a Windows host; elsewhere there is
//! no Windows shell, and the binary lists no test.
//!
//! Not a libtest harness: the binary is also the stand-in it runs. It
//! reads libtest's arguments, answers the listing a test runner asks every
//! test binary for (`--list --format terse`, which cargo-nextest runs before
//! any test), and runs its one test when the arguments select it.

/// The first word that makes this binary the stand-in for `shekyl-cli`.
const ECHO: &str = "--echo";

/// The file the stand-in writes the words it received to, in its working
/// folder, as a JSON array.
const RECEIVED: &str = "received.json";

/// The one test's name, as a runner lists and selects it.
const TEST: &str = "each_shell_delivers_the_line_as_written";

/// libtest's options that take a value, as `--name value` or
/// `--name=value` (`-Z value` or `-Zvalue`): the value is the option's,
/// never a filter.
const VALUED: [&str; 7] = [
    "--format",
    "--logfile",
    "--test-threads",
    "--skip",
    "--color",
    "--shuffle-seed",
    "-Z",
];

/// What libtest's arguments ask of the binary's one test.
#[derive(Default)]
struct Asked {
    list: bool,
    exact: bool,
    ignored: bool,
    include_ignored: bool,
    filters: Vec<String>,
    skips: Vec<String>,
}

impl Asked {
    fn read(args: &[String]) -> Self {
        let mut asked = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with('-') => (name, Some(value)),
                _ => (arg.as_str(), None),
            };
            if VALUED.contains(&name) {
                let value = inline.or_else(|| args.next().map(String::as_str));
                if let (true, Some(value)) = (name == "--skip", value) {
                    asked.skips.push(value.to_owned());
                }
                continue;
            }
            match name {
                "--list" => asked.list = true,
                "--exact" => asked.exact = true,
                "--ignored" => asked.ignored = true,
                "--include-ignored" => asked.include_ignored = true,
                _ if !arg.starts_with('-') => asked.filters.push(arg.clone()),
                _ => {}
            }
        }
        asked
    }

    fn names_the_test(&self, pattern: &str) -> bool {
        if self.exact {
            pattern == TEST
        } else {
            TEST.contains(pattern)
        }
    }

    /// Whether the test is selected: it is never an ignored one.
    fn selects(&self) -> bool {
        (!self.ignored || self.include_ignored)
            && (self.filters.is_empty() || self.filters.iter().any(|f| self.names_the_test(f)))
            && !self.skips.iter().any(|skip| self.names_the_test(skip))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(ECHO) {
        let words = serde_json::to_string(&args[1..]).expect("words encode");
        std::fs::write(RECEIVED, words).expect("the stand-in writes what it received");
        return;
    }
    let asked = Asked::read(&args);
    let selected = cfg!(windows) && asked.selects();
    if asked.list {
        if selected {
            println!("{TEST}: test");
        }
    } else if selected {
        #[cfg(windows)]
        windows::run();
    }
}

#[cfg(windows)]
mod windows {
    use super::{ECHO, RECEIVED};
    use shekyl_network::Network;
    use shekyl_rpc_types::operator::{Command, RunTarget, WalletPlace, PROGRAM};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process;

    /// Wallet files whose names hold what a Windows shell reads.
    const FILES: [&str; 16] = [
        "plain.wallet",
        "a b.wallet",
        "a&b(c)^d;e.wallet",
        "#hash.wallet",
        "a,b.wallet",
        "@at.wallet",
        "it's here.wallet",
        "{brace} ~x.wallet",
        "100%.wallet",
        "%PATH%.wallet",
        "a$b c.wallet",
        "a$(b).wallet",
        "a`b.wallet",
        "it's $x.wallet",
        "a$b&c.wallet",
        "a=b+c.wallet",
    ];

    /// Wallet folders, one whose path ends in a separator.
    const DIRS: [&str; 2] = ["a b dir", "dir $x"];

    #[derive(Clone, Copy)]
    enum Shell {
        /// Windows PowerShell 5.1, which every Windows has.
        PowerShell51,
        /// PowerShell 7.
        PowerShell7,
        Cmd,
    }

    impl Shell {
        const ALL: [Self; 3] = [Self::PowerShell51, Self::PowerShell7, Self::Cmd];

        fn name(self) -> &'static str {
            match self {
                Self::PowerShell51 => "powershell.exe",
                Self::PowerShell7 => "pwsh.exe",
                Self::Cmd => "cmd.exe",
            }
        }

        /// The PowerShell's major version, which the test holds to the one
        /// it means to run.
        fn major(self) -> Option<&'static str> {
            match self {
                Self::PowerShell51 => Some("5"),
                Self::PowerShell7 => Some("7"),
                Self::Cmd => None,
            }
        }

        /// Runs `line` in `folder` as the reader would type it.
        fn run(self, line: &str, folder: &Path) -> process::Output {
            match self {
                Self::PowerShell51 | Self::PowerShell7 => {
                    let script = folder.join("line.ps1");
                    std::fs::write(&script, format!("{line}\r\nexit $LASTEXITCODE\r\n"))
                        .expect("script written");
                    process::Command::new(self.name())
                        .args(["-NoLogo", "-NoProfile", "-NonInteractive"])
                        .args(["-ExecutionPolicy", "Bypass", "-File"])
                        .arg(&script)
                        .current_dir(folder)
                        .output()
                }
                // `/s` strips the outer quotes and runs the rest as typed.
                Self::Cmd => process::Command::new(self.name())
                    .raw_arg(format!("/d /s /c \"{line}\""))
                    .current_dir(folder)
                    .output(),
            }
            .unwrap_or_else(|error| panic!("{} did not start: {error}", self.name()))
        }

        /// The line with `program` in `shekyl-cli`'s place.
        fn line(self, rendered: &str, program: &Path) -> String {
            let rest = rendered
                .strip_prefix(PROGRAM)
                .expect("a line starts with the program");
            let program = program.to_str().expect("the test binary's path is text");
            match self {
                Self::PowerShell51 | Self::PowerShell7 => {
                    format!("& '{}' {ECHO}{rest}", program.replace('\'', "''"))
                }
                Self::Cmd => format!("\"{program}\" {ECHO}{rest}"),
            }
        }
    }

    pub(super) fn run() {
        let program = std::env::current_exe().expect("the test binary's path");
        let root = std::env::temp_dir().join(format!("shekyl-windows-shells-{}", process::id()));
        std::fs::create_dir_all(&root).expect("scratch folder");
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("working folder");

        for shell in Shell::ALL {
            if let Some(major) = shell.major() {
                let version = process::Command::new(shell.name())
                    .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
                    .arg("$PSVersionTable.PSVersion.Major")
                    .output()
                    .unwrap_or_else(|error| panic!("{} did not start: {error}", shell.name()));
                let found = String::from_utf8_lossy(&version.stdout);
                assert_eq!(
                    found.trim(),
                    major,
                    "{} is not version {major}",
                    shell.name()
                );
            }
        }

        // Each target: its option, the path the run resolved, and the text
        // the shell must deliver.
        let mut targets: Vec<(&str, PathBuf, String)> = Vec::new();
        for name in FILES {
            let path = root.join(name);
            std::fs::write(&path, b"").expect("wallet file created");
            let text = path.to_str().expect("text path").to_owned();
            targets.push(("wallet-file", path, text));
        }
        for name in DIRS {
            let path = root.join(name);
            std::fs::create_dir_all(&path).expect("wallet folder created");
            let text = path.to_str().expect("text path").to_owned();
            // A trailing separator, which the line drops.
            targets.push(("wallet-dir", PathBuf::from(format!("{text}\\")), text));
        }

        let mut failures = Vec::new();
        let mut checked = 0_usize;
        for (option, path, expected) in &targets {
            let place = if *option == "wallet-file" {
                WalletPlace::File(path)
            } else {
                WalletPlace::Dir(path)
            };
            let target = RunTarget {
                wallet: Some(place),
                ..RunTarget::on(Network::Testnet)
            };
            let rendered = Command::WalletOpen { name: "alice" }.invocation_for(&target);
            let single_quoted = rendered.contains(&format!(" --{option} '"));
            for shell in Shell::ALL {
                let line = shell.line(&rendered, &program);
                let received = work.join(RECEIVED);
                // A stale report would read as this run's.
                if received.exists() {
                    std::fs::remove_file(&received).expect("stale report removed");
                }
                let output = shell.run(&line, &work);
                let Ok(words) = std::fs::read_to_string(&received) else {
                    failures.push(format!(
                        "{}: the stand-in did not run for {line}\n  stderr: {}",
                        shell.name(),
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                    continue;
                };
                let words: Vec<String> = serde_json::from_str(&words).expect("words decode");
                let value = words
                    .iter()
                    .position(|word| *word == format!("--{option}"))
                    .and_then(|at| words.get(at + 1));
                checked += 1;
                match (shell, single_quoted) {
                    (Shell::Cmd, true) => {
                        // Fails closed: what cmd passed names no file.
                        let names_a_file = value
                            .is_some_and(|value| value == expected || work.join(value).exists());
                        if names_a_file {
                            failures.push(format!(
                                "cmd.exe: {line}\n  passed {value:?}, which names a file"
                            ));
                        }
                    }
                    _ => {
                        if value != Some(expected) {
                            failures.push(format!(
                                "{}: {line}\n  passed {value:?}, not {expected:?}",
                                shell.name()
                            ));
                        }
                    }
                }
            }
        }

        if let Err(error) = std::fs::remove_dir_all(&root) {
            eprintln!("windows_shells: {} not removed: {error}", root.display());
        }
        assert_eq!(
            checked,
            targets.len() * Shell::ALL.len(),
            "every line ran:\n{}",
            failures.join("\n")
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        println!(
            "windows_shells: {} lines through {} shells, each value delivered or, in cmd, refused",
            targets.len(),
            Shell::ALL.len()
        );
    }
}
