// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One listed transaction's proofs judged as [`crate::form`] judges them at
//! its slot (`judge_proofs`: CEN-I15's FCMP++ verify against the claimed
//! reference, with J26 and J27's verify half), and nothing else of the
//! stateless stage. A bench times it apart from `form`, to read the
//! membership proof's share of a block (PB-D1's phase split, Rick
//! 2026-12-11); `form` itself carries no timer. Not a production API.
//!
//! The return is the verdict [`judge_slot_stateless`](crate::judge_slot_stateless)
//! gets from `judge_proofs` at that slot. `Ok(None)` means the proof was
//! not judged: no proof row, a null CT, a missing claim, or a depth the
//! verifier will not size. A caller that is timing the verify refuses that
//! arm. Returning a bool would count it as verified.

use shekyl_network::ChainNetwork;
use shekyl_wire::Transaction;

use crate::block::{ReferenceClaims, VerifiedReference};
use crate::coverage::RuleCoverage;
use crate::rules::proofs::judge_proofs;
use crate::rules::TxContext;
use crate::verdict::{TxSlot, Verdict};

/// The proofs of the transaction at listed slot `n`, judged against
/// `claims` on `network`, as `form` judges them.
///
/// `Ok(Some(_))` was verified. `Ok(None)` was not judged. `Err` is the
/// refusal `form` would raise at the slot, including a transaction that
/// does not classify.
pub fn listed_proof(
    tx: &Transaction,
    n: usize,
    network: ChainNetwork,
    claims: &ReferenceClaims,
) -> Verdict<Option<VerifiedReference>> {
    let mut coverage = RuleCoverage::EMPTY;
    let cx = TxContext::derive(tx, TxSlot::Listed(n), &mut coverage)?.on_network(network);
    judge_proofs(&cx, claims, &mut coverage)
}
