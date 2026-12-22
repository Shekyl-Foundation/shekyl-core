// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Parse-time command resolution.
//!
//! The parser turns raw user input into `ResolvedCommand` values with all
//! parameters baked in. After parsing, the command struct is immutable and
//! self-describing -- no handler reads session state during execution.
//!
//! The wallet2-era commands (accounts, key images, secret display, sweep) are
//! **removed**, not stubbed: they resolve to `Diagnostic` with a message that
//! names the replacement or the reason (rule 60; WI-RPC-2b deletions).

use shekyl_types::Timestamp;

/// The send-fee tier: the one tier set, defined beside the fee ladder.
pub use shekyl_economics::FeePriority;

/// Which payment requests `request list` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFilter {
    Pending,
    Matched,
    All,
}

impl RequestFilter {
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Matched => "MATCHED",
            Self::All => "ALL",
        }
    }
}

/// A block named by its hash or by its height. A 64-character hex string is
/// the hash; anything else that is a `u64` is the height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockRef {
    /// 64 lowercase hexadecimal characters.
    Hash(String),
    /// A chain height.
    Height(u64),
}

/// One daemon word (`INPUT_GRAMMAR.md` §13), with its arguments already
/// checked. The renderer is called with this value; it does not parse again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// `chain height`.
    ChainHeight,
    /// `chain difficulty`.
    ChainDifficulty,
    /// `chain stats --last`.
    ChainStats {
        /// How many recent blocks the summary covers.
        last: u64,
    },
    /// `chain alt`.
    ChainAlt,
    /// `chain spent <key-image>`. `hash` is 64 lowercase hex characters.
    ChainSpent {
        /// The key image.
        hash: String,
    },
    /// `block show <hash|height>`.
    BlockShow(BlockRef),
    /// `block header list --from --to`, inclusive heights, `from` not after `to`.
    BlockHeaderList {
        /// First height.
        from: u64,
        /// Last height.
        to: u64,
    },
    /// `peer list`. Neither switch means both lists.
    PeerList {
        /// Include the white list.
        white: bool,
        /// Include the gray list.
        gray: bool,
        /// Per-list cap. `None` is the whole list.
        max: Option<u64>,
    },
    /// `peer stats`.
    PeerStats,
    /// `peer connections`.
    PeerConnections,
    /// `p2p stats`.
    P2pStats,
    /// `sync status`.
    SyncStatus,
    /// `daemon status`.
    DaemonStatus,
    /// `txpool stats`.
    TxpoolStats,
    /// `chain coinbase sum --from --to`.
    ChainCoinbaseSum {
        /// First height.
        from: u64,
        /// Last height.
        to: u64,
    },
    /// `tx relay <id>`.
    TxRelay {
        /// The transaction id.
        hash: String,
    },
    /// `txpool list [--short]`.
    TxpoolList {
        /// Hashes only.
        short: bool,
    },
    /// `txpool flush [id]`. `None` flushes the pool.
    TxpoolFlush {
        /// One transaction, or the whole pool.
        id: Option<String>,
    },
    /// `ban list`.
    BanList,
    /// `ban add`. `duration` is seconds.
    BanAdd {
        /// The host, or an IPv4 subnet.
        ip: String,
        /// How long, when the ban is not until lifted.
        duration: Option<u64>,
    },
    /// `ban remove`.
    BanRemove {
        /// The host.
        ip: String,
    },
    /// `ban show`.
    BanShow {
        /// The host.
        ip: String,
    },
    /// `option set`.
    OptionSet {
        /// The option name.
        name: String,
        /// The value text.
        value: String,
    },
    /// `option show`.
    OptionShow {
        /// One row, or every row the caller may see.
        name: Option<String>,
    },
    /// `daemon stop`.
    DaemonStop,
}

impl View {
    /// The word, for the command's displayed name.
    #[must_use]
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::ChainHeight => "chain height",
            Self::ChainDifficulty => "chain difficulty",
            Self::ChainStats { .. } => "chain stats",
            Self::ChainAlt => "chain alt",
            Self::ChainSpent { .. } => "chain spent",
            Self::BlockShow(_) => "block show",
            Self::BlockHeaderList { .. } => "block header list",
            Self::PeerList { .. } => "peer list",
            Self::PeerStats => "peer stats",
            Self::PeerConnections => "peer connections",
            Self::P2pStats => "p2p stats",
            Self::SyncStatus => "sync status",
            Self::DaemonStatus => "daemon status",
            Self::TxpoolStats => "txpool stats",
            Self::ChainCoinbaseSum { .. } => "chain coinbase sum",
            Self::TxRelay { .. } => "tx relay",
            Self::TxpoolList { .. } => "txpool list",
            Self::TxpoolFlush { .. } => "txpool flush",
            Self::BanList => "ban list",
            Self::BanAdd { .. } => "ban add",
            Self::BanRemove { .. } => "ban remove",
            Self::BanShow { .. } => "ban show",
            Self::OptionSet { .. } => "option set",
            Self::OptionShow { .. } => "option show",
            Self::DaemonStop => "daemon stop",
        }
    }
}

/// The words that enroll clients on a node, and this client's own channel
/// key (`INPUT_GRAMMAR.md` IG-Q87, IG-Q109).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enroll {
    /// `rpc client add <fingerprint> <word>` or a repeated `--ceiling <word>`.
    ClientAdd {
        fingerprint: String,
        ceiling: Vec<shekyl_rpc_types::wire::rpc::CeilingWord>,
    },
    /// `rpc client set <fingerprint> --ceiling <word>...`.
    ClientSet {
        fingerprint: String,
        ceiling: Vec<shekyl_rpc_types::wire::rpc::CeilingWord>,
    },
    /// `rpc client remove <fingerprint>`.
    ClientRemove { fingerprint: String },
    /// `rpc client list`.
    ClientList,
    /// `rpc bundle show`.
    BundleShow,
    /// `rpc key create`: this client's key, for a node on another host.
    KeyCreate,
    /// `rpc key show`: this client's fingerprint.
    KeyShow,
}

impl Enroll {
    /// The words, as the person typed them.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::ClientAdd { .. } => "rpc client add",
            Self::ClientSet { .. } => "rpc client set",
            Self::ClientRemove { .. } => "rpc client remove",
            Self::ClientList => "rpc client list",
            Self::BundleShow => "rpc bundle show",
            Self::KeyCreate => "rpc key create",
            Self::KeyShow => "rpc key show",
        }
    }
}

/// The words that install this computer's node, or its RPC tunnel, as a
/// Windows service and remove it (`INPUT_GRAMMAR.md` IG-Q123, IG-Q125;
/// `RPC_CHANNEL_RT_W14_PREFLIGHT.md` D2, D7). They run before any session: an installer runs them, and an install
/// needs no wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// `service daemon install [--rpc-client-fingerprint <fingerprint>]`:
    /// the fingerprint, when given, is enrolled with the `wallet` preset
    /// once the service runs.
    DaemonInstall { fingerprint: Option<String> },
    /// `service daemon remove [--data]`: with `--data`, the network's data
    /// directory goes too.
    DaemonRemove { data: bool },
    /// `service tunnel install`: the tunnel's key is made, its fingerprint
    /// printed, and the service left stopped until it is configured.
    TunnelInstall,
    /// `service tunnel remove [--data]`: with `--data`, the tunnel's
    /// directory, its key and configuration in it, goes too.
    TunnelRemove { data: bool },
}

impl Service {
    /// The words, as the person typed them.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::DaemonInstall { .. } => "service daemon install",
            Self::DaemonRemove { .. } => "service daemon remove",
            Self::TunnelInstall => "service tunnel install",
            Self::TunnelRemove { .. } => "service tunnel remove",
        }
    }
}

/// A fully-resolved command ready for execution.
#[derive(Debug)]
pub enum ResolvedCommand {
    // -- Lifecycle --
    Create {
        filename: String,
        /// `--mnemonic-file`: the words go to this new file, not the screen.
        mnemonic_file: Option<std::path::PathBuf>,
    },
    Open {
        filename: String,
    },
    Close,
    Restore {
        filename: String,
        /// `--mnemonic-file`: the words come from this file, not the prompt.
        mnemonic_file: Option<std::path::PathBuf>,
        /// `--wallet-restore-height`.
        restore_height: Option<u64>,
    },
    Refresh,
    Status,
    Help,
    /// `help <command>` — the one-command usage block (CU-2).
    HelpCommand {
        topic: String,
    },
    Exit,

    // -- Balance / address --
    Balance,
    /// `address [--full | --out <path>]` (CU-4). The default is the short
    /// display form; `full` prints the whole ~2,030-character string;
    /// `out` writes it to a new 0600 file instead of the terminal.
    Address {
        full: bool,
        out: Option<String>,
    },

    // -- Transfers --
    Transfer {
        dest: String,
        amount: u64,
        /// Wire tier. An absent `--priority` is [`FeePriority::Standard`],
        /// which is the server default the CLI used to leave unnamed.
        priority: FeePriority,
        /// Script-only confirmation skip. On a TTY it is not honored.
        yes: bool,
    },
    Transfers {
        incoming: bool,
        outgoing: bool,
        unmatched: bool,
    },
    ShowTransfer {
        txid: String,
        /// Fetch the serialized bytes from the daemon.
        body: bool,
    },
    GetTxNote {
        txid: String,
    },
    SetTxNote {
        txid: String,
        /// Taken verbatim from the input line (like `sign`): the note is
        /// user-authored text, and a token re-join would collapse the
        /// whitespace the user typed into it.
        note: String,
    },
    /// Give up on a dispatched send (`abandon_tx`, PR-SJ-3).
    Abandon {
        txid: String,
    },
    /// The held sends that need the user's decision (`tx_alarm`, A19).
    TxAlarm,
    /// Resend a held send's saved bytes, by the user's decision
    /// (`tx_resend`, A19).
    TxResend {
        txid: String,
    },

    // -- Receiving (payment requests / URIs, WI-RPC-1) --
    RequestNew {
        amount: u64,
        label: String,
        /// Invoice expiry as wall-clock Unix seconds (`Timestamp`, RTN-6).
        /// Accepts an absolute unix timestamp or a relative duration
        /// (`1h`, `5min`, `7d`) resolved at parse time. The JSON-RPC wire
        /// still carries a raw integer.
        expiry: Option<Timestamp>,
    },
    RequestsList {
        filter: RequestFilter,
    },
    MakeUri {
        address: Option<String>,
        amount: Option<u64>,
        label: Option<String>,
    },
    ParseUri {
        uri: String,
    },

    // -- Staking (WI-RPC-1) --
    /// Bare `stake`: posture, bond state, and the returnable amount.
    /// Not a write.
    Stake,
    /// `stake join <shard-id>...` — stake on exactly these shards
    /// (`MARKET_STAKE_ENTRY.md` SL-D9), with `amount` on them when one is
    /// given.
    StakeJoin {
        shard_ids: Vec<u64>,
        amount: Option<u64>,
        yes: bool,
    },
    /// `stake confirm` — agree to fund the stake that waits, after its terms
    /// are shown again (`MARKET_STAKE_ENTRY.md` SL-D19).
    StakeConfirm {
        yes: bool,
    },
    /// `stake cancel` — end the stake that waits before it is funded
    /// (SL-D11). It moves no money, so it asks nothing.
    StakeCancel,
    StakedBalance,
    StakedOutputs,

    /// `stake add` — stake an amount, or an amount of storage, in one call
    /// that funds the stake and plans its bond (`SINGLE_STAKE_ENTRY.md`
    /// SV-Q1). Cover is system-drawn and the `P` destination never appears
    /// on the wire.
    StakeAdd {
        target: crate::commands::StakeTarget,
        yes: bool,
    },

    // -- Archival principal staking actions (WI-RPC-5) --
    /// `drain_balance` — the aggregate drainable staking amount, or an
    /// honest "syncing" (never a zero that would lie, rule 82 / F-D2).
    DrainBalance,
    /// `drain <amount>` — move staking funds back to this wallet. No fee,
    /// destination, or slot parameter exists, by contract (the
    /// anti-fingerprint pin): the fee is the canonical P-lane fee and
    /// the destination is this wallet's primary address, both engine-side.
    Drain {
        amount: u64,
        yes: bool,
    },
    /// `unstake` — post the permanent exit for the staked bond (PR-C).
    /// No arguments exist, by contract: the persona, fee, and amount are
    /// all engine-resolved, and the CLI's job is the irreversibility
    /// confirmation.
    Unstake {
        yes: bool,
    },
    /// `collect_unstaked` — sweep the released exit collateral back to
    /// this wallet, one pass at a time. No arguments, by contract.
    CollectUnstaked {
        yes: bool,
    },
    /// `acknowledge_staking_outcome` — clear the active persona's last
    /// ending of one kind. `kind` is the wire value.
    AcknowledgeStakingOutcome {
        kind: &'static str,
    },
    ShardListAll,
    ShardListMine,
    ShardShow {
        shard_id: u64,
    },
    /// `shard fetch <id> [--png <path>] [--size <n>]`: the shard's view
    /// through the wallet's daemon (a real fetch), optionally rendered to
    /// a new PNG. `size` without `png` is refused at parse.
    ShardFetch {
        shard_id: u64,
        png: Option<String>,
        size: Option<u32>,
    },
    /// `shard alarm`: the shards this wallet's bond owes that its body
    /// store did not hold or could not verify this session (`WSS-Q17`).
    ShardAlarm,
    /// `operator alarm`: every condition the wallet watches for its
    /// operator, and the faults waiting for acknowledgment (OA-1).
    OperatorAlarm,
    /// `operator alarm acknowledge <incident>`: clear a fault whose
    /// condition has cleared, by the incident `operator alarm` showed.
    OperatorAlarmAcknowledge {
        incident: u64,
    },

    // -- Fees (WI-RPC-1) --
    Fee {
        n_inputs: Option<i64>,
        n_outputs: Option<i64>,
    },

    ChainHealth,
    /// A daemon word (`INPUT_GRAMMAR.md` §13). The arguments are typed.
    Daemon(View),
    /// An enrollment word (IG-Q87) or this client's channel key (IG-Q109),
    /// reached on its own leg, never the plaintext listener
    /// (`RPC_CHANNEL.md` §5; [`crate::enroll`]).
    Enroll(Enroll),
    /// A service word (IG-Q123), run before any session ([`Service`]).
    Service(Service),

    // -- Proofs (WI-RPC-3 surface). A proof is a file, never a word on
    // the line: `path` is where `prove` writes it and `check` reads it.
    GetTxProof {
        txid: String,
        address: String,
        path: std::path::PathBuf,
        message: Option<String>,
    },
    CheckTxProof {
        txid: String,
        address: String,
        path: std::path::PathBuf,
        message: Option<String>,
    },
    GetReserveProof {
        amount: Option<u64>,
        path: std::path::PathBuf,
        message: Option<String>,
    },
    CheckReserveProof {
        address: String,
        path: std::path::PathBuf,
        message: Option<String>,
    },

    // -- Message signing (PR-SM-2) --
    Sign {
        message: String,
    },
    Verify {
        address: String,
        signature: String,
        /// Required, not `Option`: the RPC contract treats an absent
        /// message as the empty string, and silently substituting `""`
        /// for a forgotten argument would turn an incomplete command
        /// into a confident false "INVALID" verdict (rule 82). Empty-
        /// message signatures remain verifiable over the RPC directly.
        message: String,
    },

    // -- Mining control (CU-3; the daemon does the hashing) --
    MineStart {
        /// `None` is the wallet-convenience default (`min(cores, 4)`),
        /// spelled `auto` on the command line.
        threads: Option<u64>,
    },
    MineStop,
    MineStatus,

    // -- Meta --
    Password,
    Rescan {
        hard: bool,
    },
    Version,
    /// `wallet` — the wallet summary (height, balance, address).
    Wallet,

    // -- Unknown --
    /// An unrecognized command token (the `other` catch-all). Rendered as
    /// `"Unknown command: <cmd>. Type help ..."`.
    Unknown {
        cmd: String,
    },
    /// A parse-time diagnostic already formatted for the user: a usage error,
    /// removed-surface guidance, or a bad flag value. Kept distinct from
    /// `Unknown` so the dispatcher never has to guess which one it holds
    /// (previously disambiguated by a fragile whitespace heuristic).
    Diagnostic {
        message: String,
    },
}

impl ResolvedCommand {
    /// The line parsed as a proof command, so the proof's place holds a
    /// path rather than a pasted proof. History keeps that line.
    #[must_use]
    pub(crate) fn has_proof_path(&self) -> bool {
        matches!(
            self,
            Self::GetTxProof { .. }
                | Self::CheckTxProof { .. }
                | Self::GetReserveProof { .. }
                | Self::CheckReserveProof { .. }
        )
    }
}

/// The verbatim remainder of `input` after its first `n` whitespace-
/// delimited tokens, with the separating whitespace run stripped.
///
/// This is the message grammar for `sign` / `verify`: the message binds
/// into the signature byte-for-byte, so internal whitespace must survive
/// exactly as typed — re-joining the tokens would collapse it and make a
/// genuine signature unverifiable. The REPL trims the line
/// before parsing, so there is no trailing-whitespace ambiguity to
/// resolve here. `None` when fewer than `n` tokens exist or nothing
/// follows them.
pub(crate) fn raw_remainder(input: &str, n: usize) -> Option<&str> {
    let mut rest = input.trim_start();
    for _ in 0..n {
        let end = rest.find(char::is_whitespace)?;
        rest = rest[end..].trim_start();
    }
    (!rest.is_empty()).then_some(rest)
}

// ---------------------------------------------------------------------------
// Removed-surface rejection (rule 60 / rule 82: fail loud with guidance)
// ---------------------------------------------------------------------------

/// Reject removed wallet2-era flags instead of silently ignoring them.
pub(crate) fn reject_removed_flags(args: &[&str]) -> Option<String> {
    const REMOVED: &[(&str, &str)] = &[
        (
            "--subaddr-index",
            "subaddresses were deleted; the wallet has a single primary address",
        ),
        (
            "--subaddr-indices",
            "subaddresses were deleted; the wallet has a single primary address",
        ),
        (
            "--account",
            "accounts were deleted; use payment requests (\"request new\") to \
             attribute incoming payments",
        ),
        (
            "--do-not-relay",
            "not offered. It was step 1 of the Monero cold-signing workflow, \
             which Shekyl rejects permanently (an FCMP++ witness needs the \
             live chain). For fees use \"fee\"; transfer already shows the \
             built transaction and waits for confirmation — decline to \
             discard without broadcasting",
        ),
    ];
    for arg in args {
        for (flag, reason) in REMOVED {
            if arg == flag || arg.starts_with(&format!("{flag}=")) {
                return Some(format!("removed flag {flag}: {reason}"));
            }
        }
    }
    None
}

/// Reject removed wallet2-era commands with a message naming the replacement
/// or the reason (WI-RPC-2b deletions; `docs/CLI_PARITY_MATRIX.md`).
pub(crate) fn reject_removed_command(cmd: &str, args: &[&str]) -> Option<String> {
    let removed = match cmd {
        "account" => Some(
            "accounts were removed; the wallet has a single primary address. \
             Use \"address\" and payment requests (\"request new\") for \
             receive attribution.",
        ),
        "address" if args.first().copied() == Some("new") => Some(
            "\"address new\" was removed with the account model; the wallet \
             has a single primary address. Use \"request new\" to hand out \
             per-payer URIs.",
        ),
        "seed" | "viewkey" | "spendkey" => Some(
            "secret-displaying commands were removed: the wallet RPC \
             deliberately has no secret-egress surface. Your seed backup is \
             shown exactly once, at create/restore time.",
        ),
        "export_key_images" | "import_key_images" => Some(
            "key-image export/import was removed; Phase 2d sync bundles \
             replace the wallet2-era key-image workflow.",
        ),
        "get_tx_key" | "check_tx_key" => Some(
            "raw per-transaction-key export was rejected in the proofs \
             contract: the key is a bearer credential over the whole \
             transaction. Use \"prove payment\" / \"check payment\".",
        ),
        "sweep_all" => Some(
            "sweep_all was removed: no native sweep surface exists yet \
             (see docs/FOLLOWUPS.md for the reopening criterion).",
        ),
        "describe_transfer" | "sign_transfer" | "submit_transfer" => Some(
            "cold signing is not offered: an FCMP++ membership witness needs \
             the live curve tree, so an offline signer cannot deliver the \
             isolation the workflow claims. Rejected permanently \
             (V3_WALLET_DECISION_LOG.md 2026-09-07). Cold storage is your \
             seed phrase.",
        ),
        "freeze" | "thaw" | "frozen" => Some(
            "the wallet has no user-set hold on outputs: FCMP++ hides which \
             outputs a spend uses, and the wallet's own reservations keep \
             built and staking-held outputs out of selection. Rejected \
             (V3_WALLET_DECISION_LOG.md 2026-11-15).",
        ),
        "set" => {
            return args
                .first()
                .filter(|name| COIN_SELECTION_SETTINGS.contains(name))
                .map(|name| format!("removed setting {name}: {COIN_SELECTION_REJECTED}"));
        }
        _ => None,
    };
    removed.map(|reason| format!("removed command {cmd}: {reason}"))
}

/// The coin-selection settings a Monero user would `set`, in Monero's
/// spelling and in the deleted prefs file's: REJECTED (Rick, 2026-11-21).
pub(crate) const COIN_SELECTION_SETTINGS: &[&str] = &[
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

/// Why the coin-selection settings are refused (Rick, 2026-11-21, for the
/// reason given for the user freeze, 2026-11-15).
const COIN_SELECTION_REJECTED: &str = "the wallet selects coins the same way \
     for every wallet: a human choice on a visible transaction parameter \
     becomes a pattern, while deterministic selection gives every wallet the \
     same shapes. Rejected (V3_WALLET_DECISION_LOG.md 2026-11-21).";

// ---------------------------------------------------------------------------
// Flag extraction helpers
// ---------------------------------------------------------------------------

/// Outcome of parsing an optional flag that carries a typed value.
///
/// Unlike an `Option<T>` return, this keeps "not given" and "given but
/// unparseable" distinct. The old `extract_flag_*` helpers collapsed both into
/// `None`, so a typo'd `--expiry tomorrow` / `--inputs five` was silently
/// dropped and the command ran with a wrong/default value (rule 82). Callers
/// must handle `Invalid` — the compiler no longer lets it be ignored.
pub(crate) enum FlagValue<T> {
    Absent,
    Set(T),
    Invalid(String),
}

/// Locate `flag` in `args` and return its raw value, accepting both spellings:
/// `--flag value` (two tokens) and `--flag=value` (one token). A bare trailing
/// `--flag` (or `--flag=`) yields `Some("")` — a present-but-empty value, not a
/// silent absence. `None` means the flag is not present at all.
pub(crate) fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    for (i, arg) in args.iter().enumerate() {
        if *arg == flag {
            return Some(args.get(i + 1).copied().unwrap_or(""));
        }
        if let Some(value) = arg
            .strip_prefix(flag)
            .and_then(|rest| rest.strip_prefix('='))
        {
            return Some(value);
        }
    }
    None
}

pub(crate) fn unix_now() -> Timestamp {
    Timestamp::from_raw(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
}

/// Absolute unix seconds, or an IG-6 duration (`30s`/`5min`/`1h`/`7d`)
/// added to `now`. Invoice expiry is wall-clock, not block height (RTN-6).
/// `5m` is refused: the unit is `min`.
pub(crate) fn parse_invoice_expiry(raw: &str, now: Timestamp) -> Option<Timestamp> {
    if let Ok(secs) = raw.parse::<u64>() {
        // A bare integer below INVOICE_UNIX_FLOOR is a height-shaped
        // leftover of the pre-RTN-6 CLI (`--expiry <height>`). Refuse
        // it rather than minting a 1970 timestamp.
        return Timestamp::from_invoice_unix(secs);
    }
    let duration = parse_ig6_duration_secs(raw).ok()?;
    now.checked_add_secs(duration)
}

/// An IG-6 duration, in whole seconds. `ms` rounds up to the next second.
pub(crate) fn parse_ig6_duration_secs(raw: &str) -> Result<u64, String> {
    const DURATION: shekyl_options::Kind = shekyl_options::Kind::Quantity {
        dimension: shekyl_options::Dimension::Duration,
        min: 0,
        keywords: &[],
    };
    match DURATION.parse_text(raw.trim()) {
        Ok(shekyl_options::Value::Duration(duration)) => {
            let millis = u64::try_from(duration.as_millis())
                .map_err(|_| format!("{raw:?} is not a duration"))?;
            Ok(millis.div_ceil(1000))
        }
        Err(fault) => Err(fault.at("--duration", shekyl_options::Source::Cli).render()),
        Ok(_) => Err(format!("{raw:?} is not a duration")),
    }
}

/// Construct a formatted parse-time [`ResolvedCommand::Diagnostic`].
pub(crate) fn diag(message: impl Into<String>) -> ResolvedCommand {
    ResolvedCommand::Diagnostic {
        message: message.into(),
    }
}

/// A typed refusal (IG-11), rendered with its code.
pub(crate) fn refused(fault: &shekyl_options::Diagnostic) -> ResolvedCommand {
    diag(fault.render())
}

/// A string flag. A present-but-empty value (`--flag`, `--flag=`) is
/// `Invalid`, not an accepted empty string (rule 82).
pub(crate) fn parse_flag_str(args: &[&str], flag: &str) -> FlagValue<String> {
    match flag_value(args, flag) {
        None => FlagValue::Absent,
        Some("") => FlagValue::Invalid(String::new()),
        Some(v) => FlagValue::Set(v.to_owned()),
    }
}
