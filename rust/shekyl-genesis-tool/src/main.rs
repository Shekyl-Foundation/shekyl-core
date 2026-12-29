// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `geblock` — genesis build/verify CLI. Thin clap dispatcher; all logic
//! lives in the `shekyl_genesis_tool` library so the integration tests can
//! drive it directly.
//!
//! Contract inherited from the retired C++ `genesis_builder`: the built
//! genesis tx hex goes to **stdout**, every diagnostic goes to **stderr**.

#![deny(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use clap::{Parser, Subcommand};
use shekyl_address::Network;
use shekyl_genesis_tool::builder::build_genesis_tx;
use shekyl_genesis_tool::recipients::{load_and_validate, RecipientsFile};
use shekyl_genesis_tool::rederive::{read_custody, rederive};
use shekyl_genesis_tool::table::{
    mint_time, recorded_timestamp, verify, write_pins, write_regtest_recipients, Rebuilt,
};
use shekyl_genesis_tool::wallets::{Ceremony, Cohort};
use shekyl_genesis_tool::GenesisToolError;

/// Genesis build/verify tool — deterministic Rust replacement for the
/// retired C++ genesis_builder.
#[derive(Parser)]
#[command(name = "geblock", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate one uniform cohort of genesis wallets: custody files (seeds,
    /// 0600) and a recipients-JSON skeleton carrying each address and the
    /// amount it is paid. Seeds stay in the custody files. A network's
    /// recipients file is its allocation; this makes the wallets for one
    /// cohort of it.
    GenWallets {
        /// Target network: mainnet | testnet | stagenet | regtest.
        #[arg(long, value_parser = parse_network)]
        network: Network,
        /// How many wallets to make (genesis pays each one output).
        #[arg(long)]
        count: usize,
        /// What genesis pays each wallet, in atomic units (1 SKL = 10⁹).
        #[arg(long)]
        amount_atomic: u64,
        /// The published label; wallet n is labelled "LABEL n".
        #[arg(long)]
        label: String,
        /// New output directory on user-secured storage (must not already
        /// exist). Refused inside any git tree; published atomically as 0700.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Build the genesis coinbase tx from a recipients file; hex to stdout.
    Build {
        /// Target network: mainnet | testnet | stagenet | regtest.
        #[arg(long, value_parser = parse_network)]
        network: Network,
        /// Recipients file (default: REPO/config/genesis_recipients.NET.json).
        #[arg(long)]
        recipients: Option<PathBuf>,
    },
    /// Mint the named networks' genesis now: stamp each with the clock's
    /// current second and write its pins
    /// (rust/shekyl-network/genesis/NET.{tx.hex,timestamp,hash}). The
    /// other networks keep theirs. A mint is a regenesis of that network.
    Mint {
        /// A network to mint: mainnet | testnet | stagenet | regtest; repeat
        /// for each. There is no default: every network is named.
        #[arg(long = "network", value_parser = parse_network, required = true)]
        networks: Vec<Network>,
    },
    /// Rebuild every network's genesis from its recipients file at its
    /// recorded mint time and write the network table's pins. Never reads
    /// the clock: a network with no recorded mint time is refused.
    Pin,
    /// Rebuild every network's genesis from its recipients file at its
    /// recorded mint time and compare it with the network table this binary
    /// was compiled with.
    Verify,
    /// Write regtest's recipients file from its committed test seeds.
    RegtestRecipients,
    /// Re-derive a network's recipients file from the custody files its
    /// custodians hold (NI-R11): each row keeps its label and amount and
    /// takes the address its seed derives today. A custody file names its
    /// row by the address it was issued with, or by its header's label
    /// where that row's string was re-encoded since. Every row needs one
    /// file and every file one row. Prints each row's new address; no seed
    /// is printed.
    Rederive {
        /// Target network: mainnet | testnet | stagenet | regtest.
        #[arg(long, value_parser = parse_network)]
        network: Network,
        /// A custody file `gen-wallets` wrote; repeat for each row.
        #[arg(long = "custody", required = true)]
        custody: Vec<PathBuf>,
        /// Recipients file, rewritten in place (default:
        /// REPO/config/genesis_recipients.NET.json).
        #[arg(long)]
        recipients: Option<PathBuf>,
    },
}

/// Clap value parser: delegates to [`Network::from_str`] (one spelling
/// per network).
fn parse_network(s: &str) -> Result<Network, String> {
    Network::from_str(s).map_err(|e| e.to_string())
}

/// Repo root as seen at compile time (`rust/shekyl-genesis-tool` → repo).
/// Correct for `cargo run` and locally built binaries; a binary copied to
/// another machine needs the explicit path flags.
fn default_repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn default_recipients(explicit: Option<PathBuf>, net: Network) -> PathBuf {
    explicit.unwrap_or_else(|| {
        default_repo_root()
            .join("config")
            .join(format!("genesis_recipients.{}.json", net.name()))
    })
}

fn run(cmd: Cmd) -> Result<(), GenesisToolError> {
    match cmd {
        Cmd::GenWallets {
            network,
            count,
            amount_atomic,
            label,
            out_dir,
        } => {
            // The cohort is checked before any seed is drawn. Publish then
            // writes exactly the wallets that draw produced.
            let cohort = Cohort::new(count, amount_atomic, label)?;
            let ceremony = Ceremony::generate(network, cohort)?;
            let skeleton = ceremony.publish(&out_dir)?;
            for w in ceremony.wallets() {
                println!("wallet {:02}: {}", w.index, w.address);
            }
            eprintln!(
                "\n{count} fresh {net} wallet(s) written to {dir}\n\
                 - custody files hold the ONLY copy of each seed; move them to \
                 offline storage now\n\
                 - restore-verify each wallet from its seed before committing \
                 to the allocation\n\
                 - recipients skeleton (addresses and the amount each is paid, \
                 safe to commit; seeds stay in the custody files): {skel}",
                count = ceremony.wallets().len(),
                net = network.name(),
                dir = out_dir.display(),
                skel = skeleton.display(),
            );
            Ok(())
        }
        Cmd::Build {
            network,
            recipients,
        } => {
            let path = default_recipients(recipients, network);
            let recipients = load_and_validate(&path, network)?;
            let built = build_genesis_tx(network, &recipients)?;
            eprintln!(
                "genesis coinbase [{net}]: {n} outputs, tx hash {hash}, {len} hex chars",
                net = network.name(),
                n = recipients.len(),
                hash = hex::encode(built.tx_hash),
                len = built.hex.len(),
            );
            println!("{}", built.hex);
            Ok(())
        }
        Cmd::Mint { networks } => {
            let root = default_repo_root();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| GenesisToolError::Invalid("the clock is before 1970".into()))?
                .as_secs();
            let timestamp = mint_time(now)?;
            for net in networks {
                report_pinned(net, &write_pins(&root, net, timestamp)?);
            }
            eprintln!("rebuild to compile the new pins into the table");
            Ok(())
        }
        Cmd::Pin => {
            let root = default_repo_root();
            for net in Network::ALL {
                let timestamp = recorded_timestamp(&root, net)?;
                report_pinned(net, &write_pins(&root, net, timestamp)?);
            }
            eprintln!("rebuild to compile the new pins into the table");
            Ok(())
        }
        Cmd::Verify => {
            let root = default_repo_root();
            let mut all_ok = true;
            for net in Network::ALL {
                let check = verify(&root, net)?;
                let ok = check.tx_matches && check.timestamp_matches && check.hash_matches;
                all_ok &= ok;
                eprintln!(
                    "{net}: {verdict}",
                    net = check.network,
                    verdict = if ok {
                        "OK"
                    } else if !check.tx_matches {
                        "MISMATCH (transaction)"
                    } else if !check.timestamp_matches {
                        "MISMATCH (mint time: rebuild to compile the recorded one)"
                    } else {
                        "MISMATCH (block hash)"
                    },
                );
            }
            if all_ok {
                Ok(())
            } else {
                Err(GenesisToolError::Invalid(
                    "the network table's genesis is not what the recipients files rebuild".into(),
                ))
            }
        }
        Cmd::RegtestRecipients => {
            let path = write_regtest_recipients(&default_repo_root())?;
            eprintln!("wrote {}", path.display());
            Ok(())
        }
        Cmd::Rederive {
            network,
            custody,
            recipients,
        } => {
            let path = default_recipients(recipients, network);
            let body = std::fs::read_to_string(&path).map_err(|e| {
                GenesisToolError::Invalid(format!("cannot read {}: {e}", path.display()))
            })?;
            let file: RecipientsFile = serde_json::from_str(&body)?;
            let held = custody
                .iter()
                .map(|c| read_custody(c, network))
                .collect::<Result<Vec<_>, _>>()?;
            let rederived = rederive(network, &file, &held)?;
            let mut out = serde_json::to_string_pretty(&rederived)?;
            out.push('\n');
            std::fs::write(&path, out)?;
            // The written file must be one `build` accepts.
            load_and_validate(&path, network)?;
            for row in &rederived.recipients {
                println!("{}: {}", row.label, row.address);
            }
            eprintln!("wrote {}", path.display());
            Ok(())
        }
    }
}

/// One network's freshly written pins, to stdout: the mint time those
/// pins record, and the block hash.
fn report_pinned(net: Network, rebuilt: &Rebuilt) {
    println!(
        "{net}: mint time {ts}, block {hash}{provisional}",
        ts = rebuilt.timestamp.get(),
        hash = hex::encode(rebuilt.block_hash),
        provisional = if net.genesis().provisional() {
            " (provisional: rebuilt from recipients that are not final)"
        } else {
            ""
        },
    );
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("geblock: {e}");
            ExitCode::FAILURE
        }
    }
}
