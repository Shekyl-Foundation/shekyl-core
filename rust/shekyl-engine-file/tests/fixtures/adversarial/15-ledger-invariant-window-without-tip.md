<!--
Copyright (c) 2025-2026, The Shekyl Foundation

All rights reserved.
BSD-3-Clause
-->

# 15 — Ledger violates `INV_REORG_TRAIL_MONOTONIC`

**Layer:** wallet-ledger / invariants
(`shekyl-engine-state::invariants`)
**Test:** `ledger_invariant_window_without_tip_is_refused`
**Expected refusal:** `WalletFileError::Ledger(WalletLedgerError::InvariantFailed)`

## Construction

1. Build a `WalletLedger` whose per-block version gates and
   postcard shape are all valid, but whose aggregate state
   violates `INV_REORG_TRAIL_MONOTONIC`: the ledger block keeps a
   block in its reorg window and has no tip.
2. Serialize to postcard, wrap in SWSP, seal as region 2.
3. Open.

## Rationale

Each layer in isolation validates (the block versions are all
current, the postcard decodes, the SWSP frame is well-formed), but
the *aggregate* is inconsistent: a reorg window is a suffix of the
scanned range, and a ledger with no tip has scanned nothing. The
only layer with enough context to see it is
`WalletLedger::check_invariants`, which is the gate added in
commit 3.6 of the hardening pass.

This test is the one that justifies the invariant gate at the
open path: a refusal at open time turns a silent data-integrity
bug into a typed refusal.
