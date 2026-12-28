# shekyl-cli / simplewallet Parity Matrix

simplewallet registered **81** commands via `m_cmd_binder.set_handler`.

**This matrix is a capability ledger, not a gate.** It was written as the
Phase 3 deletion gate, and that gate is discharged: `src/simplewallet/` was
deleted at `a36224bde`, so its verification recipe (`grep -c
m_cmd_binder.set_handler src/simplewallet/simplewallet.cpp`) no longer
resolves and the count above is historical. What the matrix tracks now is
which capabilities `shekyl-cli` carries — so a **Planned** row is an open
capability, never a blocker on deleting C++ that no longer exists.

## Legend

- **Covered**: shekyl-cli has a working equivalent.
- **Out of scope**: Command is Monero-inherited dead code or irrelevant to Shekyl. Reason documented.
- **Planned**: Equivalent is designed but not yet built in `shekyl-cli`. Usually that is because the RPC surface it needs has not landed (RESERVED refusal in the CLI names the gate; carriers in `docs/FOLLOWUPS.md` §"WI-RPC-2b deferrals"). Where the RPC *has* landed and only the CLI command is outstanding, the row's note says so — those are unblocked, not gated.

> **Note (2026-07-19, WI-RPC-1).** Rows 1–4's `account` / `--subaddr-index` /
> `address new` / `--subaddr-indices` language is **wallet2-era** and does not
> map to the Shekyl-native model: Shekyl has a single `ShekylAddress` with no
> subaddresses and no accounts. The Shekyl-native receive-attribution surface
> is the **payment request** — an opaque `rid` on the `shekyl:` URI — served
> by `shekyl-wallet-rpc` (`create_payment_request`, `list_payment_requests`,
> `make_uri`, `parse_uri`; contract in
> [`docs/api/wallet_rpc.yaml`](api/wallet_rpc.yaml)).

> **Note (2026-07-22, WI-RPC-2a/2b).** The migration the WI-RPC-1 note
> anticipated has landed. `shekyl-cli` is off wallet2 and is a JSON-RPC
> client of `shekyl-wallet-rpc` (Shape B — self-hosted in-process over a
> private UDS, or `--wallet-rpc-endpoint`); the matrix below is reconciled against the
> WI-RPC-2b command set. The wallet2-era account/subaddress, key-image,
> secret-display, and sweep rows are closed **Out of scope
> (deleted-by-design)** — those commands refuse at parse time with guidance
> naming the Shekyl-native replacement (rule 60; WI-RPC-1 pin 1). Commands
> whose native surface is designed but not landed are **Planned** and answer
> with a RESERVED refusal naming their gate.
>
> **Update (2026-07-23, WI-RPC-2a review fixes).** For scripting/automation
> the CLI now also has non-interactive `create` / `restore` **subcommands**
> (`shekyl-cli --wallet-password-file <path|stdin> wallet create <name> --mnemonic-file <path>`;
> `wallet restore <name> --mnemonic-file <path> …`). The seed reaches a file **only**
> through the explicit `--mnemonic-file` (0600, O_EXCL); the interactive `create`
> refuses to print the seed to a non-TTY (pipe/redirect/log) rather than leak
> it — so the `seed`-safety row's guarantee now holds on every path.

## Parity matrix (32 covered, 3 rejected, 1 deleted, 45 out of scope)

| # | simplewallet command | shekyl-cli equivalent | Status | Notes |
|---|---|---|---|---|
| 1 | `account` | N/A | Out of scope | Deleted-by-design (rule 60): no account model in Shekyl. Parse-time refusal points at payment requests |
| 2 | `address` | `address` | Covered | Single primary `ShekylAddress`; `address new` deleted — payment requests (`request new`) replace subaddress attribution |
| 3 | `balance` | `balance` | Covered | Native `get_balance`; `--account` flag deleted |
| 4 | `transfer` | `send <amount> <address>` | Covered | Native build→confirm→submit/discard flow (`build_pending_tx`/`submit_pending_tx`/`discard_pending_tx`). `--priority` is `economy`, `standard`, or `high`. `--yes` skips confirmation only when stdin is not a terminal. |
| 5 | `show_transfers` | `tx list` | Covered | Native `get_transfers`. The Id column is what `tx show` takes. |
| 6 | `show_transfer` | `tx show <id>` | Covered | Native `get_transfer_by_id`. Prints both the row id and the transaction hash. |
| 7 | `sweep_all` | N/A | Out of scope | Deleted-by-design: no Engine sweep surface; FOLLOWUPS "`sweep_all`" row carries the reopening criterion (Engine-level `build_sweep_tx`, specced contract-first) |
| 8 | `stake` | `stake` (read); `stake join <shard-id>...` | Covered | Bare `stake` reads posture, bond state, and the returnable amount. `stake join` stakes on the shards it names (`stake` with `shard`, and `amount` from `--amount`), after `stake_quote`'s terms are shown and confirmed. |
| 8a | `stake --complete-tree-foundation` | `stake add <amount> --archival-complete-tree` | Covered | A flag on the staking verb since 2026-12-09 (`SINGLE_STAKE_ENTRY.md` SV-Q1; it was a startup option, which staked at every launch). Unbounded disk, no reward. The terms print first (on stderr when stdout is JSON). A terminal requires the typed phrase `serve without reward`; a script requires the line to end with `--archival-acknowledge serve without reward`, and the password comes from `wallet-password-file`. `stake foundation` names this spelling and does not run. The GUI never sends the posture. |
| 9 | `unstake` | `stake release` | Covered | **Shipped with PR-C (2026-09-03)** as `stake exit`; the live verb is `stake release` (2026-10-04). `stake exit` and `unstake` are retired spellings. No-argument grammar, by contract: the persona is engine-resolved (the wire never names a slot), the fee is the canonical P-lane fee, and the release covers the whole bonded total (consensus's exact-debit rule). The CLI carries the irreversibility confirmation (CLI-side, never RPC-side; `--yes` on a script or one-shot, ignored on an interactive terminal) and, on success, the completion guidance: run `stake collect` once the release confirms. |
| 10 | `claim_rewards` | N/A | Out of scope | No manual claim step by design: emission claims are assembled and dispatched engine-side (WI-2/WI-3 orchestration); rewards surface in `staked_balance` |
| 11 | `staking_info` | `stake` | Covered | Bare `stake` is the read (`staking_info` plus the returnable amount), including the records in progress and how each kind last ended. `stake balance` / `stake outputs` are the breakdowns. |
| 12 | `chain_health` | `chain` | Covered | Via independent DaemonClient |
| 13 | `seed` | N/A | Out of scope | Deleted-by-design: no secret-egress RPC. The mnemonic is shown once, at create/restore, under `display.rs` terminal safety |
| 14 | `viewkey` | N/A | Out of scope | Deleted-by-design: no secret-egress RPC |
| 15 | `spendkey` | N/A | Out of scope | Deleted-by-design: no secret-egress RPC |
| 16 | `export_key_images` | N/A | Out of scope | Deleted-by-design: Phase 2d `UnsignedTxBundle`/`SignedTxBundle` bundles replace the key-image workflow (locked) |
| 17 | `import_key_images` | N/A | Out of scope | Deleted-by-design: as row 16 |
| 18 | `get_tx_key` | N/A | Out of scope | Deleted-by-design (WI-RPC-3): raw per-tx-key export is REJECTED in the proofs contract (`docs/api/wallet_rpc.yaml` method registry) — the key is a bearer credential over the whole tx; refuses at parse time pointing at `prove payment` / `check payment` |
| 19 | `check_tx_key` | N/A | Out of scope | As row 18 |
| 20 | `get_tx_proof` | `prove payment` | Covered | Native DLEQ tx proof, direction auto-selected (OUTBOUND/INBOUND) by decoded-address comparison (WI-RPC-3); prints the contract's disclosure warnings at generation |
| 21 | `check_tx_proof` | `check payment` | Covered | Wallet-less verification against the chain (WI-RPC-3); the proof is read from a file the user names, never typed. The old spelling diagnoses and does not run |
| 22 | `get_reserve_proof` | `prove reserve` | Covered | All-balance or amount-bounded (WI-RPC-3, FULL wallet). Grammar is `prove reserve [amount] <path> [message...]`; the proof goes to a new file at `<path>`, readable by this account alone: an amount-shaped first token binds as the bound, so the CLI echoes the bound amount and exact challenge message at generation; flag-shaped tokens (e.g. Monero's `--all`) are refused with a usage error rather than bound into the message. Prints the key-image-beacon warning |
| 23 | `check_reserve_proof` | `check reserve` | Covered | Wallet-less verification with daemon spent-status reporting (WI-RPC-3). The old spelling diagnoses and does not run |
| 24 | `sign` | `sign` | Covered | Native `sign_message` (PR-SM-2): the ratified nested hybrid (SLH-DSA-192s inner / spend-Schnorr outer, [`WALLET_MESSAGE_SIGNING.md`](design/WALLET_MESSAGE_SIGNING.md) §7). Multi-second by design (~4 s floor); the CLI prints the expectation before the call |
| 25 | `verify` | `verify` | Covered | Native `verify_message` (PR-SM-2), **session-less** — works with no wallet open (SM-R-6). Signature pastes are kept out of readline history; `@path` reads a file so a mail-wrapped 21.7 KB line does not have to survive the REPL tokenizer. Live end to end since the fork-(ii) address layout landed (2026-08-15): every address carries the 48-byte signing anchor |
| 26 | `sign_transfer` | N/A | Rejected (permanent) | Cold signing is rejected **permanently** (decision log 2026-09-07, superseding the A4 post-genesis deferral): an FCMP++ membership witness needs the live curve tree, so the offline half cannot deliver the isolation the workflow claims. Cold *storage* is the seed phrase. Parse-time refusal in the CLI; `export_unsigned`/`submit_signed` stay `status: REJECTED` in [`wallet_rpc.yaml`](api/wallet_rpc.yaml)'s method registry so the names cannot be re-minted |
| 27 | `submit_transfer` | N/A | Rejected (permanent) | As row 26 |
| 28 | `password` | `wallet password` | Covered | Native `change_password` flow, old-first |
| 29 | `rescan_bc` | `wallet rescan [hard]` | Covered | Native `rescan_blockchain`, a request to the sync leg (`ENGINE_CADENCE_DRIVER.md` §3 leg 7). `hard` is accepted for wallet2 muscle memory and reported as equivalent — Shekyl has one rescan, which already rebuilds every scan-derived fact |
| 30 | `refresh` | `wallet refresh` | Covered | Native `refresh` |
| 31 | `save` | `save` | Covered | Informative: state persists crash-atomically after every operation; nothing to save |
| 32 | `status` | `status` | Covered | Native wallet + daemon sync heights |
| 33 | `wallet_info` | `wallet` | Covered | Native `get_wallet_info` aggregate (WI-RPC-4). `engine_info` diagnoses and does not run |
| 34 | `version` | `version` | Covered | CLI version + `get_version` from the connected server |
| 35 | `help` | `help` | Covered | Categorized; names the RESERVED set and its gates |
| 36 | `bc_height` | `status` | Covered | Height shown in status |
| 37 | `fee` | `fee` | Covered | Native `get_default_fee_priority` tier quotes + `estimate_tx_size_and_weight` (WI-RPC-1). Principal lane only — P-lane fees are canonical, never user-facing |
| 38 | `set_daemon` | `--daemon-endpoint` | Covered | Startup option, not a runtime change; `--wallet-rpc-endpoint` selects an external wallet-RPC |
| 39 | `incoming_transfers` | `tx list` / `tx list --in --unmatched` | Covered | `tx list` lists ledger rows; unattributed receives via `get_transfers` attribution filter (WI-RPC-4). `history` diagnoses as `tx list --in --unmatched` |
| 40 | `restore_height` | `restore` | Covered | Native `restore_wallet` (BIP-39 + optional `restore_height`) |
| 41 | `address_book` | N/A | Out of scope | Monero feature, not used in Shekyl |
| 42 | `apropos` | N/A | Out of scope | Help search, low value |
| 43 | `donate` | N/A | Out of scope | Monero donation address |
| 44 | `encrypted_seed` | N/A | Out of scope | Encrypted seed export not needed with display.rs safety |
| 45 | `export_outputs` | N/A | Out of scope | Removed by construction: the cold-coordination flow it served is rejected permanently with cold signing (decision log 2026-09-07), and FCMP++ membership proofs need no per-wallet output export |
| 46 | `export_transfers` | N/A | Out of scope | CSV export, low priority |
| 47 | `freeze` | N/A | Out of scope | REJECTED (decision log 2026-11-15): the wallet has no user-set hold on outputs. FCMP++ hides which outputs a spend uses, any human choice on a visible parameter becomes a pattern, and the wallet's own reservations keep built and staking-held outputs out of selection. `shekyl-cli` refuses the command with this reason, and the wallet RPC refuses the method |
| 48 | `frozen` | N/A | Out of scope | As row 47 |
| 49 | `get_description` | N/A | Out of scope | Wallet description, trivial metadata |
| 50 | `get_tx_note` | `tx note <txid>` | Covered | Native `get_tx_note` (PR-SA-4 / SJ-DQ-7); CLI landed WI-RPC-5. An absent note is also the answer for an unknown txid — the note store carries no existence claim |
| 51 | `hw_key_images_sync` | N/A | Out of scope | Hardware wallet, not supported |
| 52 | `hw_reconnect` | N/A | Out of scope | Hardware wallet, not supported |
| 53 | `import_outputs` | N/A | Out of scope | As row 45 |
| 54 | `integrated_address` | N/A | Out of scope | Shekyl uses different addressing |
| 55 | `lock` | N/A | Out of scope | Wallet locking, low priority |
| 56 | `net_stats` | N/A | Out of scope | Network stats, daemon concern |
| 57 | `payment_id` | N/A | Out of scope | Payment IDs deprecated |
| 58 | `payments` | N/A | Out of scope | Payment ID lookup, deprecated |
| 59 | `public_nodes` | N/A | Deleted | Daemon `/get_public_nodes` removed (operator-to-operator RPC; `docs/DAEMON_RPC_RUST.md`) |
| 60 | `rescan_spent` | N/A | Out of scope | Spent output rescan; folds into the row-29 rescan surface when it lands |
| 61 | `rpc_payment_info` | N/A | Out of scope | RPC payment, Monero feature removed |
| 62 | `save_bc` | N/A | Out of scope | Blockchain save, daemon concern |
| 63 | `save_watch_only` | N/A | Rejected (permanent) | ViewOnly wallets are REJECTED (decision log 2026-09-07): FCMP++ is not a chain window, watching your own incoming is not a product, and view material cannot reconstruct the address (`msg_sign_pk` is seed-derived). Reserve proofs serve the auditor use case |
| 64 | `scan_tx` | N/A | Out of scope | Single-tx scan, low priority |
| 65 | `set` | N/A | Out of scope | Runtime settings, replaced by CLI flags |
| 66 | `set_description` | N/A | Out of scope | Wallet description, trivial metadata |
| 67 | `set_log` | `log-level`, `log-category` | Covered | Startup options, on the command line or in the file |
| 68 | `set_tx_key` | N/A | Out of scope | Manual tx key injection, niche |
| 69 | `set_tx_note` | `tx note <txid> <text...>` | Covered | Native `set_tx_note` (PR-SA-4 / SJ-DQ-7); CLI landed WI-RPC-5. The note is the verbatim line remainder; a missing note is a usage error, never a silent clear (the wire's empty-note clear stays RPC-only). 4096-UTF-8-byte ceiling |
| 70 | `show_qr_code` | N/A | Out of scope | QR display, GUI concern |
| 71 | `start_mining` | `mine start [threads\|auto]` | Covered | CU-3 ([`design/CLI_USABILITY.md`](design/CLI_USABILITY.md)): the CLI **controls** mining; the daemon still does the hashing — no RandomX runs in the wallet, which is what the original "Out of scope" was protecting. `start_mining` diagnoses and does not run. Loopback is the silent default; a named remote daemon is allowed, and `mine start` reminds that mining will run on that machine's CPU. Unrestricted RPC; no open wallet (IG-Q21); pays the daemon's `mine-address`; the shell sends only the thread count; the daemon owns the threads past CLI exit |
| 72 | `start_mining_for_rpc` | N/A | Out of scope | RPC mining, removed. Unchanged by row 71: this was the wallet-RPC *doing* mining, which stays out |
| 73 | `stop_mining` | `mine stop` | Covered | As row 71; `mine status` reports state, threads, hash rate. `stop_mining` and `mining_status` diagnose and do not run |
| 74 | `stop_mining_for_rpc` | N/A | Out of scope | As row 72 |
| 75 | `sweep_account` | N/A | Out of scope | Sweep deleted with row 7; no account model regardless |
| 76 | `sweep_below` | N/A | Out of scope | Dust sweeping, niche |
| 77 | `sweep_single` | N/A | Out of scope | Single output sweep, niche |
| 78 | `sweep_unmixable` | N/A | Out of scope | Monero mixin rules, not applicable |
| 79 | `thaw` | N/A | Out of scope | As row 47 |
| 80 | `unspent_outputs` | N/A | Out of scope | UTXO listing, low priority |
| 81 | `welcome` | N/A | Out of scope | Interactive tutorial, replaced by help |

## Shekyl-native commands with no simplewallet ancestor

Capabilities `shekyl-cli` carries that the wallet2-era CLI never had. Same
legend; numbered `S<n>` so the 81 historical rows stay stable.

| # | shekyl-cli command | RPC method | Status | Notes |
|---|---|---|---|---|
| S1 | `request new` / `request list` / `uri make` / `uri read` | `create_payment_request` etc. | Covered | The payment-request receive-attribution surface (WI-RPC-1); replaces accounts/subaddresses per the 2026-07-19 note above. `make_uri` and `parse_uri` diagnose and do not run |
| S2 | `tx abandon <txid>` | `abandon_tx` | Covered | Give up on a dispatched send (PR-SJ-3); CLI landed WI-RPC-5. The copy states that input locks stay held until confirmed-absent evidence releases them, and a late confirmation flips the row back to CONFIRMED |
| S3 | `stake add <amount>`, `stake add --archival-size <size>` | `stake_quote`, `stake` | Covered | Stake in one call (`SINGLE_STAKE_ENTRY.md` SV-Q1, 2026-12-09): the wallet draws the shards the amount or the storage covers, shows the terms, funds a new persona with one structured output and plans its bond, which posts automatically. Cover is system-drawn, no `P` address or slot on the wire or the screen. Prints the bounded-cover line and the GF-7 change-co-presence disclosure before confirming (residual carried in [`FOLLOWUPS.md`](FOLLOWUPS.md)): the debit exceeds the amount by a system-drawn privacy cover under 0.75 SKL that lands in the staking balance (bound rendered from the enforcing constant; the exact draw is never shown pre-send) |
| S4 | `stake available` | N/A | Out of scope | Not offered (`MARKET_STAKE_ENTRY.md` SL-D13): nothing moves out of a stake before its release, so there is no amount to show. `get_drain_balance` is REJECTED in the wallet RPC's method registry. The words are a retired spelling and answer with `stake release`, then `stake collect` |
| S5 | `stake return <amount>` | N/A | Out of scope | Not offered (`MARKET_STAKE_ENTRY.md` SL-D13): a stake comes back whole, once, after its release. A return the user times while the stake serves is a repeated drain, and repeated drains form a cluster. `drain` is REJECTED in the method registry. The words are a retired spelling, as S4's |
| S6 | `stake release` | `unstake` | Covered | Post the permanent release for the staked bond (PR-C). Live verb `stake release` (2026-10-04); `stake exit` and `unstake` are retired spellings. No arguments, by contract; the CLI states the irreversibility and confirms before firing. A script or one-shot honors `--yes` and refuses without it |
| S7 | `stake collect` | `collect_unstaked` | Covered | Collect one released stake back into this wallet (PR-C). No arguments. A pass drains what the release paid to that stake's exit keys, less the fee, or it refuses; it is the drain the wallet also sends by itself while it is open (`INPUT_GRAMMAR.md` IG-Q135). The CLI renders `swept`, and `another_pool_remains`: something uncollected remains, another stake's exit keys or outputs this sweep did not take |
| S8 | `stake acknowledge <stake\|claim\|return\|release>` | `acknowledge_staking_outcome` | Covered | Clear the endings of one kind that `stake` showed, for every staking identity, through the newest one shown (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q2, §7.3). The kind words are the ones `stake` prints; the CLI maps `return` and `release` to the wire's `drain` and `exit` and sends the height it last showed as `through_height`, refusing when nothing of that kind has been shown. No slot argument, by contract. Command word RULED 2026-10-17 (`INPUT_GRAMMAR.md` §12.3) |
