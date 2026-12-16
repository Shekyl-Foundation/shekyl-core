// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Every `shekyld` command a Shekyl program prints for a person to type: one
//! owner, spelled from the daemon's own table, so the program name, each
//! option and the default network are the rows' and never typed twice
//! (`INPUT_GRAMMAR.md` IG-Q88).
//!
//! A line leaves `--network` out on the network row's default, mainnet, and
//! names every other network, as `shekyl-cli`'s lines do (IG-Q87): a testnet
//! operator who runs a printed line never reaches mainnet's node, and a
//! mainnet operator is not handed a longer line than the one they would type.
//!
//! `scripts/ci/check_operator_commands.py` refuses `shekyld` command text
//! written anywhere else in the Rust tree.

use shekyl_options::Default;

use crate::table::{ConsoleSession, TABLE};
use crate::Network;

/// The account a service runs as on Linux, FreeBSD and macOS: the one the
/// packages and installers create, and the owner of every network's data
/// directory. A console key's reset runs as it there.
pub const SERVICE_ACCOUNT: &str = "shekyl";

/// The `service` row's name.
const SERVICE: &str = "service";
/// The `network` row's name.
const NETWORK: &str = "network";

/// A command a program prints for a person to type to `shekyld`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonCommand {
    /// Start a node this account runs on `network`.
    Start,
    /// Replace a stopped service's console key (IG-Q88).
    ConsoleKeyReset,
}

impl DaemonCommand {
    /// Every command, for a test that walks them.
    pub const ALL: [Self; 2] = [Self::Start, Self::ConsoleKeyReset];

    /// The whole line on `network`: the program, `--service` for a
    /// service's command, `--network <network>` unless `network` is the
    /// network row's default, then the command's own switch.
    #[must_use]
    pub fn line(self, network: Network) -> String {
        let mut line = TABLE.binary.to_owned();
        if self == Self::ConsoleKeyReset {
            push_switch(&mut line, SERVICE);
        }
        if network != default_network() {
            push_switch(&mut line, NETWORK);
            line.push(' ');
            line.push_str(network.name());
        }
        if self == Self::ConsoleKeyReset {
            push_switch(&mut line, ConsoleSession::ConsoleKeyReset.name());
        }
        line
    }
}

/// What a person does to replace a service's console key on `network`, the
/// line inside the words that say to stop the service first and which
/// account runs it.
#[must_use]
pub fn console_key_reset(network: Network) -> String {
    format!(
        "stop the node's service, then, {}, run: {}",
        reset_account(),
        DaemonCommand::ConsoleKeyReset.line(network)
    )
}

/// Who runs a console key's reset on this platform, as a sentence names it.
#[must_use]
pub fn reset_account() -> String {
    if cfg!(windows) {
        "as an administrator".to_owned()
    } else {
        format!("as the account {SERVICE_ACCOUNT}")
    }
}

/// The network a `shekyld` run is on without `--network`: the network
/// row's default.
#[must_use]
pub fn default_network() -> Network {
    match TABLE.row(NETWORK).map(|row| &row.default) {
        Some(Default::Value(name)) => {
            Network::from_name(name).expect("the network row's default is a network")
        }
        _ => unreachable!("the daemon's table has a network row with a default"),
    }
}

fn push_switch(line: &mut String, name: &str) {
    assert!(
        TABLE.row(name).is_some(),
        "`{name}` is a row of the daemon's table"
    );
    line.push_str(" --");
    line.push_str(name);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one place the spelling is pinned. Mainnet, the default, is left
    /// out; every other network is named. Red edit: name the network on
    /// mainnet too, and the first line fails.
    #[test]
    fn a_line_names_the_program_the_service_and_the_network() {
        assert_eq!(
            DaemonCommand::ConsoleKeyReset.line(Network::Mainnet),
            "shekyld --service --rpc-console-key-reset"
        );
        assert_eq!(
            DaemonCommand::ConsoleKeyReset.line(Network::Testnet),
            "shekyld --service --network testnet --rpc-console-key-reset"
        );
        assert_eq!(DaemonCommand::Start.line(Network::Mainnet), "shekyld");
        assert_eq!(
            DaemonCommand::Start.line(Network::Stagenet),
            "shekyld --network stagenet"
        );
    }

    /// The words say to stop the service first and name the account the
    /// reset runs as on this platform.
    #[test]
    fn the_reset_says_stop_first_and_whose_account() {
        let said = console_key_reset(Network::Testnet);
        assert!(
            said.starts_with("stop the node's service, then, "),
            "{said}"
        );
        assert!(said.ends_with(&DaemonCommand::ConsoleKeyReset.line(Network::Testnet)));
        if cfg!(windows) {
            assert!(said.contains("as an administrator"), "{said}");
        } else {
            assert!(said.contains("as the account shekyl"), "{said}");
        }
    }

    /// The default is the network row's, and every row a line names is a
    /// row of the table.
    #[test]
    fn the_lines_read_the_table() {
        assert_eq!(default_network(), Network::Mainnet);
        for command in DaemonCommand::ALL {
            for network in Network::ALL {
                let _line = command.line(network);
            }
        }
    }
}
