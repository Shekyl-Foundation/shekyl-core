// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A one-shot's whole line, typed into either Windows PowerShell, reaches
//! the file it names (Rick, 2026-12-15). Every line printed on Windows is a
//! PowerShell line, and `cmd` is not supported. Windows PowerShell 5.1 and
//! PowerShell 7 each run the line [`Command::invocation_for`] renders, with
//! `windows-shell-echo` standing in for `shekyl-cli`, and the stand-in
//! reports the words it received. Both must deliver every value exactly.
//!
//! The files are real and their names hold what PowerShell reads: spaces,
//! `%`, `$`, `$(...)`, `$x&calc`, a backtick, a single quote, the
//! typographic quotes PowerShell also takes for one (`‘ ’ ‚ ‛`), `&`, `^`,
//! `;`, `#`, a comma and `@`, the last two also at a value's start. It runs on a Windows host. Elsewhere there is
//! no Windows shell, and this file lists no test: a test that ran nothing
//! would read as a pass.

/// The stand-in's first word, the same word `windows-shell-echo` reads.
#[cfg(windows)]
const ECHO: &str = "--echo";

/// The file the stand-in writes, in the working folder.
#[cfg(windows)]
const RECEIVED: &str = "received.json";

#[cfg(windows)]
mod windows {
    use super::{ECHO, RECEIVED};
    use shekyl_network::Network;
    use shekyl_rpc_types::operator::{Command, RunTarget, WalletPlace, PROGRAM};
    use std::path::{Path, PathBuf};
    use std::process;

    /// Wallet files whose names hold what a Windows shell reads.
    const FILES: [&str; 19] = [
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
        "$x&calc.wallet",
        "it\u{2019}s.wallet",
        "\u{2018}a\u{2019} \u{201A}b\u{201B}.wallet",
        "a=b+c.wallet",
    ];

    /// Relative wallet paths, so a value can start with what PowerShell
    /// reads at a word's start: `@`, a splat, and `,`, the array operator
    /// (Rick, 2026-12-15). The stand-in reports words, so no file is needed.
    const RELATIVE: [&str; 3] = ["@lead.wallet", ",lead.wallet", "a,b,c.wallet"];

    /// Wallet folders, one whose path ends in a separator.
    const DIRS: [&str; 2] = ["a b dir", "dir $x"];

    #[derive(Clone, Copy)]
    enum Shell {
        /// Windows PowerShell 5.1, which every Windows has.
        PowerShell51,
        /// PowerShell 7.
        PowerShell7,
    }

    impl Shell {
        const ALL: [Self; 2] = [Self::PowerShell51, Self::PowerShell7];

        fn name(self) -> &'static str {
            match self {
                Self::PowerShell51 => "powershell.exe",
                Self::PowerShell7 => "pwsh.exe",
            }
        }

        /// The PowerShell's major version, which the test holds to the one
        /// it means to run.
        fn major(self) -> &'static str {
            match self {
                Self::PowerShell51 => "5",
                Self::PowerShell7 => "7",
            }
        }

        /// Runs `line` in `folder` as the reader would type it, from a
        /// script in UTF-8 with a byte-order mark: Windows PowerShell 5.1
        /// reads a script without one in the system's code page, which
        /// would change a typographic quote before the line is read.
        fn run(self, line: &str, folder: &Path) -> process::Output {
            let script = folder.join("line.ps1");
            std::fs::write(&script, format!("\u{FEFF}{line}\r\nexit $LASTEXITCODE\r\n"))
                .expect("script written");
            process::Command::new(self.name())
                .args(["-NoLogo", "-NoProfile", "-NonInteractive"])
                .args(["-ExecutionPolicy", "Bypass", "-File"])
                .arg(&script)
                .current_dir(folder)
                .output()
                .unwrap_or_else(|error| panic!("{} did not start: {error}", self.name()))
        }

        /// The line with the stand-in in `shekyl-cli`'s place.
        fn line(rendered: &str, program: &Path) -> String {
            let rest = rendered
                .strip_prefix(PROGRAM)
                .expect("a line starts with the program");
            let program = program.to_str().expect("the stand-in's path is text");
            format!("& '{}' {ECHO}{rest}", program.replace('\'', "''"))
        }
    }

    /// Each PowerShell delivers every value of the line as it was written.
    #[test]
    fn each_shell_delivers_the_line_as_written() {
        let program = PathBuf::from(env!("CARGO_BIN_EXE_windows-shell-echo"));
        let root = std::env::temp_dir().join(format!("shekyl-windows-shells-{}", process::id()));
        std::fs::create_dir_all(&root).expect("scratch folder");
        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("working folder");

        for shell in Shell::ALL {
            let major = shell.major();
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

        // Each target: its option, the path the run resolved, and the text
        // the shell must deliver.
        let mut targets: Vec<(&str, PathBuf, String)> = Vec::new();
        for name in FILES {
            let path = root.join(name);
            std::fs::write(&path, b"").expect("wallet file created");
            let text = path.to_str().expect("text path").to_owned();
            targets.push(("wallet-file", path, text));
        }
        for name in RELATIVE {
            targets.push(("wallet-file", PathBuf::from(name), name.to_owned()));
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
                WalletPlace::File(path.clone())
            } else {
                WalletPlace::Dir(path.clone())
            };
            let target = RunTarget {
                wallet: Some(place),
                ..RunTarget::on(Network::Testnet)
            };
            let rendered = Command::WalletOpen { name: "alice" }.invocation_for(&target);
            let line = Shell::line(&rendered, &program);
            for shell in Shell::ALL {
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
                if value != Some(expected) {
                    failures.push(format!(
                        "{}: {line}\n  passed {value:?}, not {expected:?}",
                        shell.name()
                    ));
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
            "windows_shells: {} lines through {} PowerShells, each value delivered as written",
            targets.len(),
            Shell::ALL.len()
        );
    }
}
