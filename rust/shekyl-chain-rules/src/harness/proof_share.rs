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

use shekyl_network::NetworkId;
use shekyl_wire::Transaction;

use crate::block::ReferenceClaims;
use crate::coverage::RuleCoverage;
use crate::rules::proofs::judge_proofs;
use crate::rules::TxContext;
use crate::verdict::TxSlot;

/// The proofs of the transaction at listed slot `n`, judged against
/// `claims` on `network`, as `form` judges them. `true` when they verify
/// (or the transaction carries none to verify against a claim), `false`
/// when `form` would refuse the slot on them.
#[must_use]
pub fn proofs_verify(
    tx: &Transaction,
    n: usize,
    network: NetworkId,
    claims: &ReferenceClaims,
) -> bool {
    let mut coverage = RuleCoverage::EMPTY;
    let Ok(cx) = TxContext::derive(tx, TxSlot::Listed(n), &mut coverage) else {
        return false;
    };
    judge_proofs(&cx.on_network(network), claims, &mut coverage).is_ok()
}
