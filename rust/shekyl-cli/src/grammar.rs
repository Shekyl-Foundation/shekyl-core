// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Parse a prompt line into a [`ResolvedCommand`].
//!
//! The command path comes from [`crate::catalog`]. This module only reads
//! the arguments that path leaves behind. A retired spelling prints the
//! new line and does not run. Monero-deleted commands keep their own
//! refusals.

use crate::catalog::{self, split_flags, usage, CommandId, Split, Walk};
use crate::commands::StakeTarget;
use crate::config::conflict;
use crate::resolve::{
    diag, parse_flag_str, parse_invoice_expiry, raw_remainder, refused, reject_removed_command,
    reject_removed_flags, unix_now, BlockRef, Enroll, FeePriority, FlagValue, RequestFilter,
    ResolvedCommand, Service, View,
};
use shekyl_rpc_types::wire::rpc::CeilingWord;

/// How a free-form tail is recovered.
///
/// A line keeps the spacing between words: `sign hello  world` is one
/// message with two spaces. Argv words already have shell boundaries, and
/// one word may contain spaces because the shell quoted it.
#[derive(Clone, Copy)]
enum Tail<'a> {
    Line(&'a str),
    Argv(&'a [&'a str]),
}

/// Parse one prompt, script, or pipe line. Empty input is an unknown
/// command with an empty name, which the prompt loop never submits.
pub fn parse(line: &str) -> ResolvedCommand {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    parse_words(&tokens, Tail::Line(line))
}

/// Parse one-shot argv. The shell has already split the words, so joining
/// them and splitting the line again would throw away a quoted space.
pub fn parse_argv(argv: &[String]) -> ResolvedCommand {
    let tokens: Vec<&str> = argv.iter().map(String::as_str).collect();
    parse_words(&tokens, Tail::Argv(&tokens))
}

fn parse_words(tokens: &[&str], tail: Tail<'_>) -> ResolvedCommand {
    if tokens.is_empty() {
        return ResolvedCommand::Unknown { cmd: String::new() };
    }
    if let Some(msg) = reject_removed_command(tokens[0], &tokens[1..]) {
        return diag(msg);
    }
    if let Some(msg) = catalog::retired_message(tokens) {
        return diag(msg);
    }
    match catalog::walk(tokens) {
        Walk::Ready { id, rest } => {
            if let Some(msg) = removed_flag_in_options(id, tokens) {
                return diag(msg);
            }
            parse_ready(id, tail, rest)
        }
        Walk::NeedVerb { id } => diag(catalog::need_verb(id)),
        Walk::UnknownVerb { id, word } => diag(catalog::unknown_verb(id, word)),
        Walk::Unknown { word } => ResolvedCommand::Unknown { cmd: word },
    }
}

/// Removed flags and `--no-confirm`, looked for only where a token is an
/// option. `sign`, `verify`, and `tx note` take a free-form tail, and a
/// word in that tail is the message, including one that looks like a flag.
fn removed_flag_in_options(id: CommandId, tokens: &[&str]) -> Option<String> {
    let options = match id {
        CommandId::Sign => &tokens[..1.min(tokens.len())],
        CommandId::Verify | CommandId::TxNote => &tokens[..3.min(tokens.len())],
        _ => tokens,
    };
    if let Some(msg) = reject_removed_flags(options) {
        return Some(msg);
    }
    if options
        .iter()
        .any(|token| *token == "--no-confirm" || token.starts_with("--no-confirm="))
    {
        return Some("--no-confirm → --yes".to_string());
    }
    None
}

fn message_after(tail: Tail<'_>, skip: usize) -> Option<String> {
    match tail {
        Tail::Line(line) => raw_remainder(line, skip).map(str::to_owned),
        Tail::Argv(tokens) => {
            let rest = tokens.get(skip..).filter(|rest| !rest.is_empty())?;
            Some(rest.join(" "))
        }
    }
}

#[allow(clippy::enum_glob_use)]
fn parse_ready(id: CommandId, tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    use CommandId::*;
    match id {
        Help => parse_help(args),
        Exit => bare(id, args, ResolvedCommand::Exit),
        Balance => bare(id, args, ResolvedCommand::Balance),
        Status => bare(id, args, ResolvedCommand::Status),
        Chain => bare(id, args, ResolvedCommand::ChainHealth),
        ChainHeight => bare(id, args, ResolvedCommand::Daemon(View::ChainHeight)),
        ChainDifficulty => bare(id, args, ResolvedCommand::Daemon(View::ChainDifficulty)),
        ChainStats => parse_chain_stats(args),
        ChainAlt => bare(id, args, ResolvedCommand::Daemon(View::ChainAlt)),
        ChainSpent => one_word(id, args, parse_chain_spent),
        ChainCoinbaseSum => parse_header_span(CommandId::ChainCoinbaseSum, args, |from, to| {
            View::ChainCoinbaseSum { from, to }
        }),
        BlockShow => one_word(id, args, parse_block_show),
        BlockHeaderList => parse_header_list(args),
        PeerList => parse_peer_list(args),
        PeerStats => bare(id, args, ResolvedCommand::Daemon(View::PeerStats)),
        PeerConnections => bare(id, args, ResolvedCommand::Daemon(View::PeerConnections)),
        P2pStats => bare(id, args, ResolvedCommand::Daemon(View::P2pStats)),
        SyncStatus => bare(id, args, ResolvedCommand::Daemon(View::SyncStatus)),
        DaemonStatus => bare(id, args, ResolvedCommand::Daemon(View::DaemonStatus)),
        TxpoolStats => bare(id, args, ResolvedCommand::Daemon(View::TxpoolStats)),
        TxpoolList => parse_txpool_list(args),
        TxpoolFlush => parse_txpool_flush(args),
        BanList => bare(id, args, ResolvedCommand::Daemon(View::BanList)),
        BanAdd => parse_ban_add(args),
        BanRemove => one_word(id, args, |ip| {
            parse_host(ip, View::BanRemove { ip: ip.to_owned() })
        }),
        BanShow => one_word(id, args, |ip| {
            parse_host(ip, View::BanShow { ip: ip.to_owned() })
        }),
        OptionSet => parse_option_set(args),
        OptionShow => parse_option_show(args),
        RpcClientAdd => parse_client_ceiling(RpcClientAdd, args, |fingerprint, ceiling| {
            Enroll::ClientAdd {
                fingerprint,
                ceiling,
            }
        }),
        RpcClientSet => parse_client_ceiling(RpcClientSet, args, |fingerprint, ceiling| {
            Enroll::ClientSet {
                fingerprint,
                ceiling,
            }
        }),
        RpcClientRemove => one_word(id, args, |word| match parse_hash(word) {
            Ok(fingerprint) => ResolvedCommand::Enroll(Enroll::ClientRemove { fingerprint }),
            Err(message) => diag(message),
        }),
        RpcClientList => bare(id, args, ResolvedCommand::Enroll(Enroll::ClientList)),
        RpcBundleShow => bare(id, args, ResolvedCommand::Enroll(Enroll::BundleShow)),
        RpcKeyCreate => bare(id, args, ResolvedCommand::Enroll(Enroll::KeyCreate)),
        RpcKeyShow => bare(id, args, ResolvedCommand::Enroll(Enroll::KeyShow)),
        ServiceDaemonInstall => parse_service_install(args),
        ServiceDaemonRemove => parse_service_remove(id, args, |data| {
            crate::resolve::Service::DaemonRemove { data }
        }),
        ServiceTunnelInstall => {
            if args.is_empty() {
                ResolvedCommand::Service(crate::resolve::Service::TunnelInstall)
            } else {
                diag(usage(id))
            }
        }
        ServiceTunnelRemove => parse_service_remove(id, args, |data| {
            crate::resolve::Service::TunnelRemove { data }
        }),
        DaemonStop => bare(id, args, ResolvedCommand::Daemon(View::DaemonStop)),
        TxRelay => one_word(id, args, parse_tx_relay),
        Version => bare(id, args, ResolvedCommand::Version),
        Wallet => bare(id, args, ResolvedCommand::Wallet),
        Stake => bare(id, args, ResolvedCommand::Stake),
        WalletCreate => parse_create(args),
        WalletOpen => one_word(id, args, |name| ResolvedCommand::Open {
            filename: name.to_string(),
        }),
        WalletClose => bare(id, args, ResolvedCommand::Close),
        WalletRestore => parse_restore(args),
        WalletPassword => bare(id, args, ResolvedCommand::Password),
        WalletRefresh => bare(id, args, ResolvedCommand::Refresh),
        WalletRescan => parse_rescan(args),
        Address => parse_address(args),
        Fee => parse_fee(args),
        Send => parse_send(args),
        TxList => parse_tx_list(args),
        TxShow => parse_tx_show(id, args),
        TxNote => parse_tx_note(tail, args),
        TxAbandon => one_word(id, args, |txid| ResolvedCommand::Abandon {
            txid: txid.to_string(),
        }),
        TxAlarm => bare(id, args, ResolvedCommand::TxAlarm),
        TxResend => one_word(id, args, |txid| ResolvedCommand::TxResend {
            txid: txid.to_string(),
        }),
        RequestNew => parse_request_new(args),
        RequestList => parse_request_list(args),
        UriMake => parse_uri_make(args),
        UriRead => one_word(id, args, |uri| ResolvedCommand::ParseUri {
            uri: uri.to_string(),
        }),
        StakeBalance => bare(id, args, ResolvedCommand::StakedBalance),
        StakeOutputs => bare(id, args, ResolvedCommand::StakedOutputs),
        StakeAvailable => bare(id, args, ResolvedCommand::DrainBalance),
        StakeAdd => parse_stake_add(id, args),
        StakeReturn => parse_amount_yes(id, args, |amount, yes| ResolvedCommand::Drain {
            amount,
            yes,
        }),
        StakeRelease => parse_yes_only(id, args, |yes| ResolvedCommand::Unstake { yes }),
        StakeCollect => parse_yes_only(id, args, |yes| ResolvedCommand::CollectUnstaked { yes }),
        StakeJoin => parse_stake_join(args),
        StakeConfirm => parse_yes_only(id, args, |yes| ResolvedCommand::StakeConfirm { yes }),
        StakeCancel => bare(id, args, ResolvedCommand::StakeCancel),
        StakeAcknowledge => one_word(id, args, parse_stake_acknowledge),
        ShardListAll => bare(id, args, ResolvedCommand::ShardListAll),
        ShardListMine => bare(id, args, ResolvedCommand::ShardListMine),
        ShardShow => one_id(id, args, |shard_id| ResolvedCommand::ShardShow { shard_id }),
        ShardFetch => parse_shard_fetch(args),
        ShardAlarm => bare(id, args, ResolvedCommand::ShardAlarm),
        OperatorAlarm => bare(id, args, ResolvedCommand::OperatorAlarm),
        OperatorAlarmAcknowledge => match args {
            [raw] => match raw.parse::<u64>() {
                Ok(incident) => ResolvedCommand::OperatorAlarmAcknowledge { incident },
                Err(_) => diag(format!("{}: {raw:?} is not an incident number", usage(id))),
            },
            _ => diag(usage(id)),
        },
        MineStart => parse_mine_start(args),
        MineStop => bare(id, args, ResolvedCommand::MineStop),
        MineStatus => bare(id, args, ResolvedCommand::MineStatus),
        ProvePayment => parse_prove_payment(tail, args),
        ProveReserve => parse_prove_reserve(tail, args),
        CheckPayment => parse_check_payment(tail, args),
        CheckReserve => parse_check_reserve(tail, args),
        Sign => parse_sign(tail),
        Verify => parse_verify(tail, args),
        // Subjects. `walk` asks for a verb before this match; the arm keeps
        // the match exhaustive if that ever changes.
        Tx | Request | Uri | Shard | ShardList | Operator | Mine | Prove | Check | Block
        | BlockHeader | Peer | P2p | Sync | Daemon | Txpool | ChainCoinbase | Ban | Option
        | Rpc | RpcClient | RpcBundle | RpcKey | Service | ServiceDaemon | ServiceTunnel => {
            diag(catalog::need_verb(id))
        }
    }
}

/// 64 hexadecimal characters, [`shekyl_options::Kind::Hash`] (IG-Q23).
fn parse_hash(word: &str) -> Result<String, String> {
    match shekyl_options::Kind::Hash.parse_text(word) {
        Ok(shekyl_options::Value::Hash(hash)) => Ok(hash),
        _ => Err(format!("{word:?} is not a hash")),
    }
}

/// A height or a count: a `u64`, with no sign.
fn parse_u64(name: &str, word: &str) -> Result<u64, String> {
    word.parse::<u64>()
        .map_err(|_| format!("{name} takes an integer"))
}

fn parse_chain_stats(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::ChainStats, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::ChainStats));
    }
    let Some(value) = split.value("--last") else {
        return diag(usage(CommandId::ChainStats));
    };
    match parse_u64("--last", value) {
        Ok(last) => ResolvedCommand::Daemon(View::ChainStats { last }),
        Err(message) => diag(message),
    }
}

fn parse_chain_spent(word: &str) -> ResolvedCommand {
    match parse_hash(word) {
        Ok(hash) => ResolvedCommand::Daemon(View::ChainSpent { hash }),
        Err(_) => diag(format!("{word:?} is not a hash")),
    }
}

fn parse_block_show(word: &str) -> ResolvedCommand {
    if word.len() == 64 {
        return match parse_hash(word) {
            Ok(hash) => ResolvedCommand::Daemon(View::BlockShow(BlockRef::Hash(hash))),
            Err(_) => diag(format!("{word:?} is not a block hash or a block number")),
        };
    }
    match parse_u64("block show", word) {
        Ok(height) => ResolvedCommand::Daemon(View::BlockShow(BlockRef::Height(height))),
        Err(_) => diag(format!("{word:?} is not a block hash or a block number")),
    }
}

fn parse_header_list(args: &[&str]) -> ResolvedCommand {
    parse_header_span(CommandId::BlockHeaderList, args, |from, to| {
        View::BlockHeaderList { from, to }
    })
}

fn parse_header_span(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(u64, u64) -> View,
) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(id));
    }
    let (Some(from), Some(to)) = (split.value("--from"), split.value("--to")) else {
        return diag(usage(id));
    };
    let from = match parse_u64("--from", from) {
        Ok(height) => height,
        Err(message) => return diag(message),
    };
    let to = match parse_u64("--to", to) {
        Ok(height) => height,
        Err(message) => return diag(message),
    };
    if from > to {
        return diag("--from is after --to".to_owned());
    }
    ResolvedCommand::Daemon(build(from, to))
}

fn parse_tx_relay(word: &str) -> ResolvedCommand {
    match parse_hash(word) {
        Ok(hash) => ResolvedCommand::Daemon(View::TxRelay { hash }),
        Err(_) => diag(format!("{word:?} is not a hash")),
    }
}

fn parse_service_install(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::ServiceDaemonInstall, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::ServiceDaemonInstall));
    }
    let fingerprint = match split.value("--rpc-client-fingerprint").map(parse_hash) {
        None => None,
        Some(Ok(fingerprint)) => Some(fingerprint),
        Some(Err(message)) => return diag(message),
    };
    ResolvedCommand::Service(Service::DaemonInstall { fingerprint })
}

fn parse_service_remove(
    id: CommandId,
    args: &[&str],
    removal: impl FnOnce(bool) -> Service,
) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(id));
    }
    ResolvedCommand::Service(removal(split.has("--data")))
}

fn parse_txpool_list(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::TxpoolList, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::TxpoolList));
    }
    ResolvedCommand::Daemon(View::TxpoolList {
        short: split.has("--short"),
    })
}

fn parse_txpool_flush(args: &[&str]) -> ResolvedCommand {
    match args {
        [] => ResolvedCommand::Daemon(View::TxpoolFlush { id: None }),
        [word] => match parse_hash(word) {
            Ok(hash) => ResolvedCommand::Daemon(View::TxpoolFlush { id: Some(hash) }),
            Err(_) => diag(format!("{word:?} is not a hash")),
        },
        _ => diag(usage(CommandId::TxpoolFlush)),
    }
}

fn parse_host(word: &str, view: View) -> ResolvedCommand {
    if host_token(word) {
        ResolvedCommand::Daemon(view)
    } else {
        diag(format!("{word:?} is not an IP address"))
    }
}

fn host_token(word: &str) -> bool {
    word.parse::<std::net::IpAddr>().is_ok()
}

/// `rpc client add|set <fingerprint> --ceiling <word>...` (IG-Q87): the
/// fingerprint a hash, the ceiling one or more grant or preset keywords,
/// the flag repeated (IG-6). Add also takes a single positional ceiling (RT-W12).
fn parse_client_ceiling(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(String, Vec<CeilingWord>) -> Enroll,
) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let flagged = split.values("--ceiling");
    let (fingerprint, words) = match split.positional.as_slice() {
        [fingerprint] if !flagged.is_empty() => (fingerprint, flagged.as_slice()),
        [fingerprint, word] if id == CommandId::RpcClientAdd && flagged.is_empty() => {
            (fingerprint, std::slice::from_ref(word))
        }
        _ => return diag(usage(id)),
    };
    let fingerprint = match parse_hash(fingerprint) {
        Ok(fingerprint) => fingerprint,
        Err(message) => return diag(message),
    };
    let mut ceiling = Vec::with_capacity(words.len());
    for word in words {
        match CeilingWord::from_name(word) {
            Some(known) => ceiling.push(known),
            None => {
                return diag(format!(
                    "{word:?} is not a grant or a preset; one of: {}",
                    CeilingWord::ALL
                        .iter()
                        .map(|known| known.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            }
        }
    }
    ResolvedCommand::Enroll(build(fingerprint, ceiling))
}

fn parse_ban_add(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::BanAdd, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let [ip] = split.positional.as_slice() else {
        return diag(usage(CommandId::BanAdd));
    };
    if !host_token(ip) {
        return diag(format!("{ip:?} is not an IP address"));
    }
    let duration = match split.value("--duration") {
        None => None,
        Some(value) => match crate::resolve::parse_ig6_duration_secs(value) {
            Ok(seconds) => Some(seconds),
            Err(message) => return diag(message),
        },
    };
    ResolvedCommand::Daemon(View::BanAdd {
        ip: (*ip).to_owned(),
        duration,
    })
}

fn parse_option_set(args: &[&str]) -> ResolvedCommand {
    match args {
        [name, value] => ResolvedCommand::Daemon(View::OptionSet {
            name: (*name).to_owned(),
            value: (*value).to_owned(),
        }),
        _ => diag(usage(CommandId::OptionSet)),
    }
}

fn parse_option_show(args: &[&str]) -> ResolvedCommand {
    match args {
        [] => ResolvedCommand::Daemon(View::OptionShow { name: None }),
        [name] => ResolvedCommand::Daemon(View::OptionShow {
            name: Some((*name).to_owned()),
        }),
        _ => diag(usage(CommandId::OptionShow)),
    }
}

fn parse_peer_list(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::PeerList, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::PeerList));
    }
    let mut white = split.has("--white");
    let mut gray = split.has("--gray");
    if !white && !gray {
        white = true;
        gray = true;
    }
    let max = match split.value("--max") {
        Some(value) => match parse_u64("--max", value) {
            Ok(max) => Some(max),
            Err(message) => return diag(message),
        },
        None => None,
    };
    ResolvedCommand::Daemon(View::PeerList { white, gray, max })
}

fn bare(id: CommandId, args: &[&str], command: ResolvedCommand) -> ResolvedCommand {
    if args.is_empty() {
        command
    } else {
        diag(usage(id))
    }
}

fn one_word(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(&str) -> ResolvedCommand,
) -> ResolvedCommand {
    match args {
        [word] => build(word),
        _ => diag(usage(id)),
    }
}

fn one_id(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(u64) -> ResolvedCommand,
) -> ResolvedCommand {
    match args {
        [raw] => match raw.parse::<u64>() {
            Ok(shard_id) => build(shard_id),
            Err(_) => diag(format!("{}: {raw:?} is not a shard id", usage(id))),
        },
        _ => diag(usage(id)),
    }
}

fn flags<'a>(id: CommandId, args: &'a [&'a str]) -> Result<Split<'a>, ResolvedCommand> {
    split_flags(args, catalog::flags_of(id)).map_err(diag)
}

fn parse_help(args: &[&str]) -> ResolvedCommand {
    if args.is_empty() {
        ResolvedCommand::Help
    } else {
        ResolvedCommand::HelpCommand {
            topic: args.join(" "),
        }
    }
}

/// `--mnemonic-file`: an absolute path (IG-6), like every path option.
fn mnemonic_file_of(split: &Split<'_>) -> Result<Option<std::path::PathBuf>, ResolvedCommand> {
    let Some(raw) = split.value("--mnemonic-file") else {
        return Ok(None);
    };
    match shekyl_options::Kind::PATH.parse_text(raw) {
        Ok(shekyl_options::Value::Path(path)) => Ok(Some(path)),
        _ => Err(diag(format!(
            "--mnemonic-file expects an absolute path, got {raw:?}"
        ))),
    }
}

fn parse_create(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::WalletCreate, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let [name] = split.positional.as_slice() else {
        return diag(usage(CommandId::WalletCreate));
    };
    match mnemonic_file_of(&split) {
        Ok(mnemonic_file) => ResolvedCommand::Create {
            filename: (*name).to_string(),
            mnemonic_file,
        },
        Err(command) => command,
    }
}

/// `wallet restore <name>`. The words come from `--mnemonic-file` or the
/// hidden prompt, never this line (IG-Q24), so a line with more positionals
/// is refused with the usage, which does not repeat them.
fn parse_restore(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::WalletRestore, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let [name] = split.positional.as_slice() else {
        return diag(usage(CommandId::WalletRestore));
    };
    let mnemonic_file = match mnemonic_file_of(&split) {
        Ok(path) => path,
        Err(command) => return command,
    };
    let restore_height = match split.value("--wallet-restore-height") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(height) => Some(height),
            Err(_) => {
                return diag(format!(
                    "--wallet-restore-height expects a block number, got {raw:?}"
                ));
            }
        },
    };
    ResolvedCommand::Restore {
        filename: (*name).to_string(),
        mnemonic_file,
        restore_height,
    }
}

fn parse_rescan(args: &[&str]) -> ResolvedCommand {
    match args {
        [] => ResolvedCommand::Rescan { hard: false },
        ["hard"] => ResolvedCommand::Rescan { hard: true },
        _ => diag(usage(CommandId::WalletRescan)),
    }
}

fn parse_address(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::Address, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::Address));
    }
    let full = split.has("--full");
    let out = split.value("--out").map(str::to_owned);
    if full && out.is_some() {
        return diag("address: use --full or --out <path>, not both");
    }
    ResolvedCommand::Address { full, out }
}

fn parse_shard_fetch(args: &[&str]) -> ResolvedCommand {
    let id = CommandId::ShardFetch;
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let shard_id = match split.positional.as_slice() {
        [raw] => match raw.parse::<u64>() {
            Ok(shard_id) => shard_id,
            Err(_) => return diag(format!("{}: {raw:?} is not a shard id", usage(id))),
        },
        _ => return diag(usage(id)),
    };
    let png = split.value("--png").map(str::to_owned);
    // The edge length is judged here, before the command runs: a size the
    // renderer would refuse must not cost the daemon a fetch first.
    let size = match split.value("--size") {
        None => None,
        Some(raw) => match raw.parse::<u32>() {
            Ok(size) => {
                if let Err(e) = shekyl_shard_visual::check_render_size(size) {
                    return diag(format!("shard fetch: --size {e}"));
                }
                Some(size)
            }
            Err(_) => {
                return diag(format!(
                    "shard fetch: --size expects a pixel edge length, got {raw:?}"
                ))
            }
        },
    };
    if size.is_some() && png.is_none() {
        return diag("shard fetch: --size needs --png <path>; nothing is drawn without it");
    }
    ResolvedCommand::ShardFetch {
        shard_id,
        png,
        size,
    }
}

fn parse_fee(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::Fee, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::Fee));
    }
    let count = |name: &str| -> Result<Option<i64>, String> {
        match split.value(name) {
            None => Ok(None),
            Some(raw) => match raw.parse::<u64>() {
                Ok(value) => match i64::try_from(value) {
                    Ok(value) => Ok(Some(value)),
                    Err(_) => Err(format!("fee: {name} is too large")),
                },
                Err(_) => Err(format!("fee: {name} expects a count, got {raw:?}")),
            },
        }
    };
    match (count("--inputs"), count("--outputs")) {
        (Ok(n_inputs), Ok(n_outputs)) => ResolvedCommand::Fee {
            n_inputs,
            n_outputs,
        },
        (Err(message), _) | (_, Err(message)) => diag(message),
    }
}

fn parse_send(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::Send, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let priority = match split.value("--priority") {
        None => FeePriority::default(),
        Some(word) => match FeePriority::from_name(word) {
            Some(tier) => tier,
            None => {
                return diag(format!(
                    "send: --priority expects economy, standard, or high, got {word:?}"
                ));
            }
        },
    };
    match split.positional.as_slice() {
        [amount, dest] => match crate::commands::parse_amount(amount) {
            Some(amount) => ResolvedCommand::Transfer {
                dest: (*dest).to_string(),
                amount,
                priority,
                yes: split.has("--yes"),
            },
            None => diag(format!("send: invalid amount {amount:?}")),
        },
        _ => diag("send: need <amount> <address>"),
    }
}

fn parse_tx_show(id: CommandId, args: &[&str]) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    match split.positional.as_slice() {
        [txid] => ResolvedCommand::ShowTransfer {
            txid: (*txid).to_string(),
            body: split.has("--body"),
        },
        _ => diag(usage(id)),
    }
}

fn parse_tx_list(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::TxList, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::TxList));
    }
    let incoming = split.has("--in");
    let outgoing = split.has("--out");
    let unmatched = split.has("--unmatched");
    if incoming && outgoing {
        return diag("tx list: use --in or --out, not both");
    }
    if unmatched && outgoing {
        return diag("tx list: --unmatched is incoming only; drop --out");
    }
    ResolvedCommand::Transfers {
        incoming,
        outgoing,
        unmatched,
    }
}

fn parse_tx_note(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    match args {
        [txid] => ResolvedCommand::GetTxNote {
            txid: (*txid).to_string(),
        },
        [txid, ..] => match message_after(tail, 3) {
            Some(note) => ResolvedCommand::SetTxNote {
                txid: (*txid).to_string(),
                note,
            },
            None => diag(usage(CommandId::TxNote)),
        },
        _ => diag(usage(CommandId::TxNote)),
    }
}

fn parse_request_new(args: &[&str]) -> ResolvedCommand {
    let expiry = match parse_flag_str(args, "--expiry") {
        FlagValue::Absent => None,
        FlagValue::Set(raw) => match parse_invoice_expiry(&raw, unix_now()) {
            Some(ts) => Some(ts),
            None => {
                return diag(format!(
                    "request new: --expiry expects unix seconds or a duration (1h, 5min, 7d), got {raw:?}"
                ));
            }
        },
        FlagValue::Invalid(raw) => {
            return diag(format!(
                "request new: --expiry expects unix seconds or a duration (1h, 5min, 7d), got {raw:?}"
            ));
        }
    };
    let split = match flags(CommandId::RequestNew, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if split.positional.len() >= 2 {
        if let Some(amount) = crate::commands::parse_amount(split.positional[0]) {
            ResolvedCommand::RequestNew {
                amount,
                label: split.positional[1..].join(" "),
                expiry,
            }
        } else {
            diag(format!(
                "request new: invalid amount {:?}",
                split.positional[0]
            ))
        }
    } else {
        diag(usage(CommandId::RequestNew))
    }
}

fn parse_request_list(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::RequestList, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::RequestList));
    }
    let matched = split.has("--matched");
    let all = split.has("--all");
    if matched && all {
        return diag("request list: use --matched or --all, not both");
    }
    let filter = if all {
        RequestFilter::All
    } else if matched {
        RequestFilter::Matched
    } else {
        RequestFilter::Pending
    };
    ResolvedCommand::RequestsList { filter }
}

fn parse_uri_make(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::UriMake, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if !split.positional.is_empty() {
        return diag(usage(CommandId::UriMake));
    }
    let address = split.value("--address").map(str::to_owned);
    let label = split.value("--label").map(str::to_owned);
    let amount = match split.value(catalog::AMOUNT) {
        None => None,
        Some(raw) => match crate::commands::parse_amount(raw) {
            Some(amount) => Some(amount),
            None => return diag(format!("uri make: invalid amount {raw:?}")),
        },
    };
    ResolvedCommand::MakeUri {
        address,
        amount,
        label,
    }
}

fn parse_amount_yes(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(u64, bool) -> ResolvedCommand,
) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    match split.positional.as_slice() {
        [one] => match crate::commands::parse_amount(one) {
            Some(amount) => build(amount, split.has("--yes")),
            None => diag(format!("{}: invalid amount {one:?}", usage(id))),
        },
        _ => diag(usage(id)),
    }
}

/// `stake add <amount>|--archival-size <size> [--archival-complete-tree]
/// [--yes] [--archival-acknowledge <phrase>]`.
///
/// The amount or the storage, never both: each decides the other
/// (`MARKET_STAKE_ENTRY.md` SL-D10).
///
/// The phrase has spaces and a line is split on them, so
/// `--archival-acknowledge` takes the rest of the line, words joined by one
/// space. A quoted argv word is the same phrase.
fn parse_stake_add(id: CommandId, args: &[&str]) -> ResolvedCommand {
    let flag = catalog::ARCHIVAL_ACKNOWLEDGE;
    let at = args
        .iter()
        .position(|token| *token == flag || token.starts_with(&format!("{flag}=")));
    let (head, acknowledge) = match at {
        None => (args, None),
        Some(at) => {
            let mut words: Vec<&str> = Vec::new();
            if let Some(inline) = args[at].strip_prefix(&format!("{flag}=")) {
                words.push(inline);
            }
            words.extend_from_slice(&args[at + 1..]);
            let phrase = words.join(" ");
            if phrase.trim().is_empty() {
                return diag(format!("{flag} expects the phrase. {}", usage(id)));
            }
            (&args[..at], Some(phrase))
        }
    };
    let split = match flags(id, head) {
        Ok(split) => split,
        Err(command) => return command,
    };
    let complete_tree = split.has(catalog::ARCHIVAL_COMPLETE_TREE);
    if acknowledge.is_some() && !complete_tree {
        return diag(format!(
            "{flag} accepts the terms of {}, which this line does not give.",
            catalog::ARCHIVAL_COMPLETE_TREE
        ));
    }
    let size = split.value(catalog::ARCHIVAL_SIZE);
    // The storage decides the shards and the amount, so nothing that also
    // decides one stands beside it (IG-Q126).
    if size.is_some() {
        let beside = if complete_tree {
            Some("`--archival-complete-tree` is given: that stake holds every shard")
        } else if split.positional.is_empty() {
            None
        } else {
            Some("an amount is given: each decides the other")
        };
        if let Some(beside) = beside {
            return refused(&conflict(catalog::ARCHIVAL_SIZE, beside));
        }
    }
    let target = match (split.positional.as_slice(), size) {
        ([one], None) => match crate::commands::parse_amount(one) {
            Some(amount) if complete_tree => StakeTarget::CompleteTree {
                amount,
                acknowledge,
            },
            Some(amount) => StakeTarget::Amount(amount),
            None => return diag(format!("{}: invalid amount {one:?}", usage(id))),
        },
        ([], Some(raw)) => match shekyl_daemon_config::BYTES.parse_text(raw) {
            Ok(shekyl_options::Value::Bytes(bytes)) => StakeTarget::Storage(bytes),
            Err(fault) => {
                return refused(&fault.at(catalog::ARCHIVAL_SIZE, shekyl_options::Source::Cli));
            }
            Ok(other) => {
                return diag(format!(
                    "{} expects a size such as 500GiB, got {other:?}",
                    catalog::ARCHIVAL_SIZE
                ))
            }
        },
        _ => return diag(usage(id)),
    };
    ResolvedCommand::StakeAdd {
        target,
        yes: split.has("--yes"),
    }
}

fn parse_yes_only(
    id: CommandId,
    args: &[&str],
    build: impl FnOnce(bool) -> ResolvedCommand,
) -> ResolvedCommand {
    let split = match flags(id, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if split.positional.is_empty() {
        build(split.has("--yes"))
    } else {
        diag(usage(id))
    }
}

/// `stake join <shard-id>... [--amount <amount>] [--yes]`.
///
/// The amount is the money to put on the list, as the wallet RPC's `stake`
/// takes it beside `shard`; without one the stake is what the list needs.
fn parse_stake_join(args: &[&str]) -> ResolvedCommand {
    let split = match flags(CommandId::StakeJoin, args) {
        Ok(split) => split,
        Err(command) => return command,
    };
    if split.positional.is_empty() {
        return diag(usage(CommandId::StakeJoin));
    }
    let mut ids: Vec<u64> = Vec::with_capacity(split.positional.len());
    for raw in &split.positional {
        match raw.parse::<u64>() {
            Ok(id) => {
                if ids.contains(&id) {
                    return diag(format!("stake join: shard {id} was named twice"));
                }
                ids.push(id);
            }
            Err(_) => return diag(format!("stake join: {raw:?} is not a shard id")),
        }
    }
    let amount = match split.value(catalog::AMOUNT) {
        None => None,
        Some(raw) => match crate::commands::parse_amount(raw) {
            Some(amount) => Some(amount),
            None => return diag(format!("stake join: invalid amount {raw:?}")),
        },
    };
    ResolvedCommand::StakeJoin {
        shard_ids: ids,
        amount,
        yes: split.has("--yes"),
    }
}

/// The word a person types for each kind of ending, as bare `stake`
/// renders it, onto the wire kind. The user never sees `drain` or `exit`.
fn parse_stake_acknowledge(word: &str) -> ResolvedCommand {
    let kind = match word {
        "stake" => "stake",
        "claim" => "claim",
        "return" => "drain",
        "release" => "exit",
        other => {
            return diag(format!(
                "stake acknowledge: {other:?} is not one of stake, claim, return, release"
            ))
        }
    };
    ResolvedCommand::AcknowledgeStakingOutcome { kind }
}

fn parse_mine_start(args: &[&str]) -> ResolvedCommand {
    let threads = match args {
        [] | ["auto"] => None,
        [token] => match token.parse::<u64>() {
            Ok(count) if count >= 1 => Some(count),
            _ => {
                return diag(format!(
                    "mine start: threads must be a positive number or \"auto\", got {token:?}"
                ));
            }
        },
        _ => return diag(usage(CommandId::MineStart)),
    };
    ResolvedCommand::MineStart { threads }
}

/// A proof file's path: absolute, the path kind (IG-6). `None` for any
/// other word, which the caller refuses with its usage.
fn proof_path(raw: &str) -> Option<std::path::PathBuf> {
    match shekyl_options::Kind::PATH.parse_text(raw) {
        Ok(shekyl_options::Value::Path(path)) => Some(path),
        _ => None,
    }
}

/// A proof command's refusal when the word in the path's place is not an
/// absolute path. The word is not repeated: the likeliest wrong word is a
/// proof pasted in the old place, and a proof is never printed.
fn not_a_path(id: CommandId) -> ResolvedCommand {
    diag(format!(
        "{}: the proof file must be an absolute path; a proof is never given on the command line",
        usage(id)
    ))
}

/// `prove reserve`'s first word was neither an amount nor a path. The word
/// is not repeated, for the same reason as [`not_a_path`].
fn not_amount_or_path(id: CommandId) -> ResolvedCommand {
    diag(format!(
        "{}: the first word must be an amount or an absolute path; a proof is never given on the command line",
        usage(id)
    ))
}

fn parse_prove_payment(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    let id = CommandId::ProvePayment;
    if let Some(message) = refuse_flag("prove", args) {
        return diag(message);
    }
    let [txid, address, raw_path, ..] = args else {
        return diag(usage(id));
    };
    let Some(path) = proof_path(raw_path) else {
        return not_a_path(id);
    };
    ResolvedCommand::GetTxProof {
        txid: (*txid).to_string(),
        address: (*address).to_string(),
        path,
        message: message_after(tail, 5),
    }
}

/// `prove reserve [amount] <path> [message...]`: the first word is the
/// path when it is one (a path is absolute, so it is never an amount),
/// and otherwise the amount, with the path next.
fn parse_prove_reserve(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    let id = CommandId::ProveReserve;
    if let Some(message) = refuse_flag("prove", args) {
        return diag(message);
    }
    let Some(first) = args.first() else {
        return diag(usage(id));
    };
    if let Some(path) = proof_path(first) {
        return ResolvedCommand::GetReserveProof {
            amount: None,
            path,
            message: message_after(tail, 3),
        };
    }
    let Some(amount) = crate::commands::parse_amount(first) else {
        return not_amount_or_path(id);
    };
    let Some(raw_path) = args.get(1) else {
        return diag(usage(id));
    };
    let Some(path) = proof_path(raw_path) else {
        return not_a_path(id);
    };
    ResolvedCommand::GetReserveProof {
        amount: Some(amount),
        path,
        message: message_after(tail, 4),
    }
}

fn parse_check_payment(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    let id = CommandId::CheckPayment;
    if let Some(message) = refuse_flag("check", args) {
        return diag(message);
    }
    let [txid, address, raw_path, ..] = args else {
        return diag(usage(id));
    };
    let Some(path) = proof_path(raw_path) else {
        return not_a_path(id);
    };
    ResolvedCommand::CheckTxProof {
        txid: (*txid).to_string(),
        address: (*address).to_string(),
        path,
        message: message_after(tail, 5),
    }
}

fn parse_check_reserve(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    let id = CommandId::CheckReserve;
    if let Some(message) = refuse_flag("check", args) {
        return diag(message);
    }
    let [address, raw_path, ..] = args else {
        return diag(usage(id));
    };
    let Some(path) = proof_path(raw_path) else {
        return not_a_path(id);
    };
    ResolvedCommand::CheckReserveProof {
        address: (*address).to_string(),
        path,
        message: message_after(tail, 4),
    }
}

fn refuse_flag(verb: &str, args: &[&str]) -> Option<String> {
    args.iter().find(|arg| arg.starts_with('-')).map(|_| {
        format!(
            "{verb}: this command takes no flags — a flag-shaped word would bind into the message"
        )
    })
}

fn parse_sign(tail: Tail<'_>) -> ResolvedCommand {
    match message_after(tail, 1) {
        Some(message) => ResolvedCommand::Sign { message },
        None => diag(usage(CommandId::Sign)),
    }
}

fn parse_verify(tail: Tail<'_>, args: &[&str]) -> ResolvedCommand {
    if args.len() < 3 {
        return diag(usage(CommandId::Verify));
    }
    match message_after(tail, 3) {
        Some(message) => ResolvedCommand::Verify {
            address: args[0].to_string(),
            signature: args[1].to_string(),
            message,
        },
        None => diag(usage(CommandId::Verify)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on this platform, and a relative one.
    const ABS: &str = if cfg!(windows) {
        r"C:\proofs\r.proof"
    } else {
        "/proofs/r.proof"
    };
    const REL: &str = "proofs/r.proof";

    /// The four proof commands take the proof file at its place as an
    /// absolute path, and the words after it as the message; a relative
    /// path is refused, and `prove reserve` reads its first word as the
    /// path when it is one, else as the amount. Red edit: take the
    /// proof's place as text, and a relative path parses.
    #[test]
    fn the_proof_commands_take_an_absolute_proof_file() {
        let abs = std::path::PathBuf::from(ABS);
        let txid = "ab".repeat(32);
        match parse(&format!("prove payment {txid} addr {ABS} for the invoice")) {
            ResolvedCommand::GetTxProof { path, message, .. } => {
                assert_eq!(path, abs);
                assert_eq!(message.as_deref(), Some("for the invoice"));
            }
            other => panic!("prove payment: {other:?}"),
        }
        match parse(&format!("check payment {txid} addr {ABS}")) {
            ResolvedCommand::CheckTxProof { path, message, .. } => {
                assert_eq!(path, abs);
                assert_eq!(message, None);
            }
            other => panic!("check payment: {other:?}"),
        }
        match parse(&format!("prove reserve {ABS} audit 2026")) {
            ResolvedCommand::GetReserveProof {
                amount,
                path,
                message,
            } => {
                assert_eq!(amount, None);
                assert_eq!(path, abs);
                assert_eq!(message.as_deref(), Some("audit 2026"));
            }
            other => panic!("prove reserve: {other:?}"),
        }
        match parse(&format!("prove reserve 12.5 {ABS} audit")) {
            ResolvedCommand::GetReserveProof {
                amount,
                path,
                message,
            } => {
                assert!(amount.is_some());
                assert_eq!(path, abs);
                assert_eq!(message.as_deref(), Some("audit"));
            }
            other => panic!("prove reserve with an amount: {other:?}"),
        }
        match parse(&format!("check reserve addr {ABS} audit")) {
            ResolvedCommand::CheckReserveProof { path, message, .. } => {
                assert_eq!(path, abs);
                assert_eq!(message.as_deref(), Some("audit"));
            }
            other => panic!("check reserve: {other:?}"),
        }
        for refused in [
            format!("prove payment {txid} addr {REL}"),
            format!("check payment {txid} addr {REL}"),
            format!("prove reserve {REL}"),
            format!("prove reserve 12.5 {REL}"),
            "prove reserve 12.5".to_owned(),
            format!("check reserve addr {REL}"),
            "check reserve addr shekylreserveproof1.AAAA".to_owned(),
        ] {
            assert!(
                matches!(parse(&refused), ResolvedCommand::Diagnostic { .. }),
                "{refused}: {:?}",
                parse(&refused)
            );
        }
        // A proof pasted where the file goes, as the old syntax took it,
        // is refused without being printed back.
        let pasted = format!("shekylreserveproof1.{}", "A".repeat(64));
        for line in [
            format!("check reserve addr {pasted} audit"),
            format!("check payment {txid} addr {pasted}"),
            format!("prove reserve {pasted}"),
            format!("prove payment {txid} addr {pasted}"),
        ] {
            match parse(&line) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(
                        !message.contains(&pasted),
                        "the refusal printed the proof: {message}"
                    );
                }
                other => panic!("{line}: {other:?}"),
            }
        }
    }

    #[test]
    fn the_wallet_enrollment_command_sets_only_the_named_ceiling() {
        let fingerprint = "ab".repeat(32);
        let command = format!("rpc client add {fingerprint} wallet");
        match parse(&command) {
            ResolvedCommand::Enroll(Enroll::ClientAdd {
                fingerprint: got,
                ceiling,
            }) => {
                assert_eq!(got, fingerprint);
                assert_eq!(ceiling, vec![CeilingWord::Wallet]);
            }
            other => panic!("expected wallet enrollment, got {other:?}"),
        }
        for invalid in [
            format!("{command} --ceiling admin"),
            format!("{command} admin"),
            format!("rpc client add {fingerprint} unknown"),
            format!("rpc client set {fingerprint} wallet"),
        ] {
            assert!(
                !matches!(parse(&invalid), ResolvedCommand::Enroll(_)),
                "{invalid}"
            );
        }
    }

    /// The service words (IG-Q123): install takes an optional fingerprint,
    /// a hash, checked here so a bad one refuses before anything is made;
    /// remove takes the `--data` switch; neither takes a positional. The
    /// tunnel's (IG-Q125) are the same, its install with no option. Red
    /// edit: keep the fingerprint's text unchecked, and `not-a-hash` parses.
    #[test]
    fn the_service_words_take_a_hash_and_a_switch() {
        let fingerprint = "ab".repeat(32);
        let service = |line: &str| match parse(line) {
            ResolvedCommand::Service(word) => word,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(
            service(&format!(
                "service daemon install --rpc-client-fingerprint {fingerprint}"
            )),
            Service::DaemonInstall {
                fingerprint: Some(fingerprint.clone()),
            }
        );
        assert_eq!(
            service("service daemon install"),
            Service::DaemonInstall { fingerprint: None }
        );
        assert_eq!(
            service("service daemon remove --data"),
            Service::DaemonRemove { data: true }
        );
        assert_eq!(
            service("service daemon remove"),
            Service::DaemonRemove { data: false }
        );
        assert_eq!(service("service tunnel install"), Service::TunnelInstall);
        assert_eq!(
            service("service tunnel remove"),
            Service::TunnelRemove { data: false }
        );
        assert_eq!(
            service("service tunnel remove --data"),
            Service::TunnelRemove { data: true }
        );
        for invalid in [
            "service tunnel install --data",
            "service tunnel install mainnet",
            "service tunnel remove all",
            "service tunnel",
            "service daemon install --rpc-client-fingerprint not-a-hash",
            "service daemon install testnet",
            "service daemon remove --data now",
            "service daemon install --data",
            "service daemon",
            "service",
        ] {
            assert!(
                !matches!(parse(invalid), ResolvedCommand::Service(_)),
                "{invalid}"
            );
        }
    }

    /// The enrollment words (IG-Q87): a ceiling is the flag repeated
    /// (IG-6), each a grant or a preset, and at least one; the fingerprint
    /// a hash. Red edit: let `record` refuse a repeated `List` flag, and the
    /// two-word ceiling is "given twice".
    #[test]
    fn the_enrollment_words_take_a_hash_and_a_repeated_ceiling() {
        let fingerprint = "ab".repeat(32);
        match parse(&format!(
            "rpc client add {fingerprint} --ceiling view --ceiling submit"
        )) {
            ResolvedCommand::Enroll(Enroll::ClientAdd {
                fingerprint: got,
                ceiling,
            }) => {
                assert_eq!(got, fingerprint);
                assert_eq!(ceiling, vec![CeilingWord::View, CeilingWord::Submit]);
            }
            other => panic!("expected rpc client add, got {other:?}"),
        }
        assert!(matches!(
            parse(&format!("rpc client set {fingerprint} --ceiling admin")),
            ResolvedCommand::Enroll(Enroll::ClientSet { .. })
        ));
        // The command a wallet prints for a missing grant parses back to the
        // ceiling it was spelled from: one spelling, read by this grammar.
        let raw = [0xab_u8; 32];
        for ceiling in [
            shekyl_rpc_grants::Preset::Wallet
                .grants()
                .union(shekyl_rpc_grants::GrantSet::of(&[
                    shekyl_rpc_grants::Grant::MiningControl,
                ])),
            shekyl_rpc_grants::GrantSet::ALL,
        ] {
            let fingerprint = hex::encode(raw);
            let printed = shekyl_rpc_types::operator::Command::ClientSet {
                fingerprint: &fingerprint,
                ceiling: shekyl_rpc_types::operator::Ceiling::Grants(ceiling),
            }
            .words();
            match parse(&printed) {
                ResolvedCommand::Enroll(Enroll::ClientSet {
                    fingerprint: got,
                    ceiling: parsed,
                }) => {
                    assert_eq!(got, hex::encode(raw));
                    assert_eq!(CeilingWord::expand(&parsed), ceiling, "{printed}");
                }
                other => panic!("expected rpc client set from {printed}, got {other:?}"),
            }
        }
        assert!(matches!(
            parse(&format!("rpc client remove {fingerprint}")),
            ResolvedCommand::Enroll(Enroll::ClientRemove { .. })
        ));
        for words in [
            "rpc client list",
            "rpc bundle show",
            "rpc key create",
            "rpc key show",
        ] {
            assert!(
                matches!(parse(words), ResolvedCommand::Enroll(_)),
                "{words}"
            );
        }
        for refused in [
            format!("rpc client add {fingerprint}"),
            format!("rpc client add {fingerprint} --ceiling viewer"),
            "rpc client add abc --ceiling view".to_owned(),
            "rpc client".to_owned(),
        ] {
            assert!(
                !matches!(parse(&refused), ResolvedCommand::Enroll(_)),
                "{refused}"
            );
        }
    }

    /// `operator alarm` runs bare; `acknowledge` takes one incident number
    /// and refuses anything else.
    #[test]
    fn operator_alarm_and_its_acknowledgment_parse() {
        assert!(matches!(
            parse("operator alarm"),
            ResolvedCommand::OperatorAlarm
        ));
        assert!(matches!(
            parse("operator alarm acknowledge 7"),
            ResolvedCommand::OperatorAlarmAcknowledge { incident: 7 }
        ));
        for refused in [
            "operator alarm acknowledge",
            "operator alarm acknowledge seven",
            "operator alarm acknowledge 7 8",
            "operator alarm now",
        ] {
            assert!(
                !matches!(
                    parse(refused),
                    ResolvedCommand::OperatorAlarm
                        | ResolvedCommand::OperatorAlarmAcknowledge { .. }
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn tx_alarm_and_tx_resend_parse() {
        assert!(matches!(parse("tx alarm"), ResolvedCommand::TxAlarm));
        assert!(matches!(parse("shard alarm"), ResolvedCommand::ShardAlarm));
        match parse("tx resend abcdef") {
            ResolvedCommand::TxResend { txid } => assert_eq!(txid, "abcdef"),
            other => panic!("expected tx resend, got {other:?}"),
        }
    }

    #[test]
    fn tx_show_takes_the_id_and_an_optional_body() {
        match parse("tx show abcdef --body") {
            ResolvedCommand::ShowTransfer { txid, body } => {
                assert_eq!(txid, "abcdef");
                assert!(body);
            }
            other => panic!("expected tx show, got {other:?}"),
        }
        match parse("tx show --body abcdef") {
            ResolvedCommand::ShowTransfer { txid, body } => {
                assert_eq!(txid, "abcdef");
                assert!(body);
            }
            other => panic!("expected the flag before the id, got {other:?}"),
        }
        match parse("tx show abcdef") {
            ResolvedCommand::ShowTransfer { body, .. } => assert!(!body),
            other => panic!("expected tx show without --body, got {other:?}"),
        }
    }

    #[test]
    fn a_daemon_word_keeps_the_renderers_path_and_chain_alone_stays_the_wallet() {
        match parse("chain") {
            ResolvedCommand::ChainHealth => {}
            other => panic!("bare chain is the wallet's report, got {other:?}"),
        }
        match parse("chain height") {
            ResolvedCommand::Daemon(View::ChainHeight) => {}
            other => panic!("expected chain height, got {other:?}"),
        }
        match parse("block header list --to 3 --from 1") {
            ResolvedCommand::Daemon(View::BlockHeaderList { from: 1, to: 3 }) => {}
            other => panic!("expected the header list, got {other:?}"),
        }
        match parse("peer list --max 4") {
            ResolvedCommand::Daemon(View::PeerList {
                white: true,
                gray: true,
                max: Some(4),
            }) => {}
            other => panic!("expected peer list, got {other:?}"),
        }
        match parse("chain stats") {
            ResolvedCommand::Diagnostic { .. } => {}
            other => panic!("chain stats needs --last, got {other:?}"),
        }
    }

    #[test]
    fn transfer_retires_to_send() {
        match parse("transfer 1.0 addr") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("send <amount> <address>"), "{message}");
            }
            other => panic!("expected diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn send_takes_exactly_two_positionals_and_named_priority() {
        match parse("send 1.5 addr --priority economy") {
            ResolvedCommand::Transfer {
                amount,
                priority,
                yes,
                ..
            } => {
                assert_eq!(amount, 1_500_000_000);
                assert_eq!(priority, FeePriority::Economy);
                assert!(!yes);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse("send 1 addr --priority 2"),
            ResolvedCommand::Diagnostic { .. }
        ));
        // One spelling per tier (IG-1): the uppercase names and the retired
        // `priority` are no tier.
        for word in ["HIGH", "Standard", "priority", "PRIORITY"] {
            assert!(
                matches!(
                    parse(&format!("send 1 addr --priority {word}")),
                    ResolvedCommand::Diagnostic { .. }
                ),
                "{word}"
            );
        }
        for (word, tier) in [
            ("economy", FeePriority::Economy),
            ("standard", FeePriority::Standard),
            ("high", FeePriority::High),
        ] {
            match parse(&format!("send 1 addr --priority {word}")) {
                ResolvedCommand::Transfer { priority, .. } => assert_eq!(priority, tier),
                other => panic!("{word}: {other:?}"),
            }
        }
        assert!(matches!(
            parse("send 1 addr typo"),
            ResolvedCommand::Diagnostic { .. }
        ));
        assert!(matches!(
            parse("uri make garbage"),
            ResolvedCommand::Diagnostic { .. }
        ));
    }

    /// The person types the words bare `stake` shows; the wire kind is
    /// the server's. A slot or an unknown word is refused at parse.
    #[test]
    fn stake_acknowledge_maps_the_typed_word_to_the_wire_kind() {
        for (word, kind) in [
            ("stake", "stake"),
            ("claim", "claim"),
            ("return", "drain"),
            ("release", "exit"),
        ] {
            match parse(&format!("stake acknowledge {word}")) {
                ResolvedCommand::AcknowledgeStakingOutcome { kind: got } => {
                    assert_eq!(got, kind, "{word}")
                }
                other => panic!("{word}: {other:?}"),
            }
        }
        for line in [
            "stake acknowledge",
            "stake acknowledge drain",
            "stake acknowledge stake 0",
        ] {
            assert!(
                matches!(parse(line), ResolvedCommand::Diagnostic { .. }),
                "{line}"
            );
        }
    }

    #[test]
    fn stake_bare_is_a_read_and_join_names_ids() {
        assert!(matches!(parse("stake"), ResolvedCommand::Stake));
        match parse("stake join 3 3") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("twice"), "{message}")
            }
            other => panic!("{other:?}"),
        }
        match parse("stake join 4 9") {
            ResolvedCommand::StakeJoin {
                shard_ids,
                amount: None,
                yes: false,
            } => assert_eq!(shard_ids, vec![4, 9]),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse("stake join 4 --yes"),
            ResolvedCommand::StakeJoin { yes: true, .. }
        ));
        assert!(matches!(
            parse("stake release --yes"),
            ResolvedCommand::Unstake { yes: true }
        ));
        match parse("stake exit") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("stake release"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match parse("unstake") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("stake release"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match parse("stake foundation") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(
                    message.contains("stake add <amount> --archival-complete-tree"),
                    "{message}"
                );
                assert!(message.contains("no reward"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// `stake add` is the one way to stake, the Foundation posture is a
    /// flag on it, and the phrase is the rest of the line. Red edits: drop
    /// the cut at `--archival-acknowledge`, and the phrase's words are
    /// read as positionals; drop the posture check, and a phrase with no
    /// `--archival-complete-tree` stakes on the market.
    #[test]
    fn stake_add_carries_the_posture_and_the_phrase() {
        assert_eq!(
            format!("{:?}", parse("stake add 5")),
            format!(
                "{:?}",
                ResolvedCommand::StakeAdd {
                    target: StakeTarget::Amount(5_000_000_000),
                    yes: false,
                }
            )
        );
        let phrase = Some("serve without reward".to_owned());
        for line in [
            "stake add 5 --archival-complete-tree --yes --archival-acknowledge serve without reward",
            "stake add 5 --yes --archival-complete-tree --archival-acknowledge=serve without reward",
        ] {
            match parse(line) {
                ResolvedCommand::StakeAdd {
                    target:
                        StakeTarget::CompleteTree {
                            amount: 5_000_000_000,
                            acknowledge,
                        },
                    yes: true,
                } => assert_eq!(acknowledge, phrase, "{line}"),
                other => panic!("{line}: {other:?}"),
            }
        }
        let argv: Vec<String> = [
            "stake",
            "add",
            "5",
            "--archival-complete-tree",
            "--archival-acknowledge",
            "serve without reward",
        ]
        .map(str::to_owned)
        .to_vec();
        match parse_argv(&argv) {
            ResolvedCommand::StakeAdd {
                target: StakeTarget::CompleteTree { acknowledge, .. },
                yes: false,
            } => assert_eq!(acknowledge, phrase),
            other => panic!("{other:?}"),
        }
        match parse("stake add 5 --archival-complete-tree") {
            ResolvedCommand::StakeAdd {
                target:
                    StakeTarget::CompleteTree {
                        acknowledge: None, ..
                    },
                ..
            } => {}
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse("stake add --archival-size 3MiB --yes"),
            ResolvedCommand::StakeAdd {
                target: StakeTarget::Storage(0x30_0000),
                yes: true,
            }
        ));
        for line in [
            "stake add",
            "stake add 5 --archival-size 3MiB",
            "stake add --archival-size 3MB",
            "stake add --archival-size 3MiB --archival-complete-tree",
            "stake add 5 --archival-acknowledge serve without reward",
            "stake add 5 --archival-complete-tree --archival-acknowledge",
            "stake add --archival-complete-tree",
            "stake add 5 6",
        ] {
            assert!(
                matches!(parse(line), ResolvedCommand::Diagnostic { .. }),
                "{line}"
            );
        }
    }

    /// Storage beside an amount or beside the complete tree is refused with
    /// the typed code a script can read (IG-11, IG-Q126). Red edit: answer
    /// with the usage line.
    #[test]
    fn storage_beside_another_way_in_is_a_typed_refusal() {
        for (line, beside) in [
            ("stake add 5 --archival-size 3MiB", "an amount is given"),
            (
                "stake add --archival-size 3MiB --archival-complete-tree",
                "`--archival-complete-tree` is given",
            ),
            (
                "stake add 5 --archival-size 3MiB --archival-complete-tree",
                "`--archival-complete-tree` is given",
            ),
        ] {
            match parse(line) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(message.contains("config.value.conflict"), "{message}");
                    assert!(message.contains("`--archival-size`"), "{message}");
                    assert!(message.contains(beside), "{message}");
                }
                other => panic!("{line}: {other:?}"),
            }
        }
        // A bad unit and a size below the byte kind's minimum keep the
        // parser's own code (IG-11). Red edit: replace the fault with a
        // usage line.
        for (line, code) in [
            ("stake add --archival-size 3MB", "config.value.unit"),
            ("stake add --archival-size 0B", "config.value.range"),
        ] {
            match parse(line) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(message.contains(code), "{message}");
                    assert!(message.contains("`--archival-size`"), "{message}");
                }
                other => panic!("{line}: {other:?}"),
            }
        }
    }

    /// A named list may carry the money to put on it, as the wallet RPC's
    /// `stake` takes `amount` beside `shard`. Red edit: drop the flag.
    #[test]
    fn stake_join_carries_an_amount_for_its_list() {
        match parse("stake join 4 9 --amount 1.7 --yes") {
            ResolvedCommand::StakeJoin {
                shard_ids,
                amount: Some(1_700_000_000),
                yes: true,
            } => assert_eq!(shard_ids, [4, 9]),
            other => panic!("{other:?}"),
        }
        for line in ["stake join --amount 1.7", "stake join 4 --amount x"] {
            assert!(
                matches!(parse(line), ResolvedCommand::Diagnostic { .. }),
                "{line}"
            );
        }
    }

    #[test]
    fn shard_list_requires_which() {
        match parse("shard list") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("shard list all"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse("shard list all"),
            ResolvedCommand::ShardListAll
        ));
        assert!(matches!(
            parse("shard list mine"),
            ResolvedCommand::ShardListMine
        ));
    }

    #[test]
    fn shard_fetch_takes_an_id_and_draws_only_when_asked() {
        assert!(matches!(
            parse("shard fetch 7"),
            ResolvedCommand::ShardFetch {
                shard_id: 7,
                png: None,
                size: None,
            }
        ));
        match parse("shard fetch 7 --png out.png --size 256") {
            ResolvedCommand::ShardFetch {
                shard_id,
                png,
                size,
            } => {
                assert_eq!(shard_id, 7);
                assert_eq!(png.as_deref(), Some("out.png"));
                assert_eq!(size, Some(256));
            }
            other => panic!("{other:?}"),
        }
        // A size without a file to draw into is a contradiction, not a
        // default.
        match parse("shard fetch 7 --size 256") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("--png"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // A size the renderer would refuse is refused here, before the
        // daemon is asked to fetch anything.
        for raw in ["0", "4097"] {
            match parse(&format!("shard fetch 7 --png out.png --size {raw}")) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(message.contains("invalid render size"), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
        match parse("shard fetch seven") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("not a shard id"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse("shard fetch 7 --png out.png --size big"),
            ResolvedCommand::Diagnostic { .. }
        ));
        assert!(matches!(
            parse("shard fetch"),
            ResolvedCommand::Diagnostic { .. }
        ));
    }

    #[test]
    fn tx_list_unmatched_rejects_out() {
        assert!(matches!(
            parse("tx list --unmatched --out"),
            ResolvedCommand::Diagnostic { .. }
        ));
        match parse("tx list --in --unmatched") {
            ResolvedCommand::Transfers {
                incoming,
                unmatched,
                outgoing,
            } => {
                assert!(incoming && unmatched && !outgoing);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn no_confirm_does_not_run() {
        match parse("send 1 addr --no-confirm") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("--yes"), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cold_sign_and_sweep_stay_removed() {
        for line in ["sweep_all", "sign_transfer", "seed", "account"] {
            assert!(
                matches!(parse(line), ResolvedCommand::Diagnostic { .. }),
                "{line}"
            );
        }
    }

    /// The user-freeze commands a Monero user would type are REJECTED: each
    /// is refused with its reason and the decision (2026-11-15), never sent
    /// to the server or read as an unknown command.
    #[test]
    fn the_user_freeze_commands_are_refused_with_their_reason() {
        for line in ["freeze", "thaw 0", "frozen"] {
            match parse(line) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(message.contains("no user-set hold"), "{line}: {message}");
                    assert!(message.contains("2026-11-15"), "{line}: {message}");
                }
                other => panic!("{line}: {other:?}"),
            }
        }
    }

    /// The coin-selection settings a Monero user would `set` are REJECTED
    /// (2026-11-21): each, in Monero's spelling and the deleted prefs
    /// file's, is refused with its reason and the decision, never sent to
    /// the server. Any other `set` stays an unknown command.
    ///
    /// The names are the ruled list, written here rather than read from
    /// `resolve::COIN_SELECTION_SETTINGS`, so a name dropped from the code
    /// still fails; the set equality below catches one added there and not
    /// pinned here.
    #[test]
    fn the_coin_selection_settings_are_refused_with_their_reason() {
        const RULED: [&str; 10] = [
            "min-outputs-count",
            "min-outputs-value",
            "ignore-outputs-above",
            "ignore-outputs-below",
            "merge-destinations",
            "min_output_count",
            "min_output_value",
            "ignore_outputs_above",
            "ignore_outputs_below",
            "merge_destinations",
        ];
        let ruled: std::collections::BTreeSet<&str> = RULED.into_iter().collect();
        let refused: std::collections::BTreeSet<&str> = crate::resolve::COIN_SELECTION_SETTINGS
            .iter()
            .copied()
            .collect();
        assert_eq!(refused, ruled, "the code refuses exactly the ruled names");
        for name in RULED {
            let line = format!("set {name} 1");
            match parse(&line) {
                ResolvedCommand::Diagnostic { message } => {
                    assert!(message.contains(name), "{line}: {message}");
                    assert!(message.contains("becomes a pattern"), "{line}: {message}");
                    assert!(message.contains("2026-11-21"), "{line}: {message}");
                }
                other => panic!("{line}: {other:?}"),
            }
        }
        assert!(
            matches!(parse("set ask-password 0"), ResolvedCommand::Unknown { .. }),
            "another set is no REJECTED name"
        );
    }

    #[test]
    fn sign_keeps_internal_spaces() {
        match parse("sign hello   world") {
            ResolvedCommand::Sign { message } => assert_eq!(message, "hello   world"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn help_topic_is_the_rest_of_the_line() {
        match parse("help stake join") {
            ResolvedCommand::HelpCommand { topic } => assert_eq!(topic, "stake join"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rpc_method_names_are_not_commands() {
        assert!(matches!(
            parse("get_balance"),
            ResolvedCommand::Unknown { .. }
        ));
    }

    #[test]
    fn rescan_hard_still_reaches_the_single_rescan() {
        assert!(matches!(
            parse("wallet rescan"),
            ResolvedCommand::Rescan { hard: false }
        ));
        assert!(matches!(
            parse("wallet rescan hard"),
            ResolvedCommand::Rescan { hard: true }
        ));
        assert!(matches!(
            parse("wallet rescan soft"),
            ResolvedCommand::Diagnostic { .. }
        ));
    }

    #[test]
    fn mine_start_accepts_a_count_or_auto() {
        assert!(matches!(
            parse("mine start"),
            ResolvedCommand::MineStart { threads: None }
        ));
        assert!(matches!(
            parse("mine start auto"),
            ResolvedCommand::MineStart { threads: None }
        ));
        assert!(matches!(
            parse("mine start 2"),
            ResolvedCommand::MineStart { threads: Some(2) }
        ));
        assert!(matches!(
            parse("mine start 0"),
            ResolvedCommand::Diagnostic { .. }
        ));
        assert!(matches!(
            parse("mine stop now"),
            ResolvedCommand::Diagnostic { .. }
        ));
    }

    #[test]
    fn a_value_flag_does_not_consume_the_next_flag() {
        match parse("address --out --full") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("expects a value"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match parse("address --out=--full") {
            ResolvedCommand::Address { full, out } => {
                assert!(!full);
                assert_eq!(out.as_deref(), Some("--full"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_free_form_tail_keeps_flag_shaped_words() {
        match parse("sign release --no-confirm") {
            ResolvedCommand::Sign { message } => assert_eq!(message, "release --no-confirm"),
            other => panic!("{other:?}"),
        }
        match parse("verify addr sig release --account") {
            ResolvedCommand::Verify { message, .. } => {
                assert_eq!(message, "release --account");
            }
            other => panic!("{other:?}"),
        }
        match parse("tx note abc mentions --account") {
            ResolvedCommand::SetTxNote { note, .. } => {
                assert_eq!(note, "mentions --account");
            }
            other => panic!("{other:?}"),
        }
        match parse("send 1 addr --no-confirm") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("--yes"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        match parse("send 1 addr --account") {
            ResolvedCommand::Diagnostic { message } => {
                assert!(message.contains("removed flag"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn one_shot_words_keep_a_space_the_shell_quoted() {
        match parse_argv(&[
            "address".to_owned(),
            "--out".to_owned(),
            "/tmp/my address.txt".to_owned(),
        ]) {
            ResolvedCommand::Address { full, out } => {
                assert!(!full);
                assert_eq!(out.as_deref(), Some("/tmp/my address.txt"));
            }
            other => panic!("{other:?}"),
        }
        match parse_argv(&["sign".to_owned(), "hello  world".to_owned()]) {
            ResolvedCommand::Sign { message } => assert_eq!(message, "hello  world"),
            other => panic!("{other:?}"),
        }
    }
}
