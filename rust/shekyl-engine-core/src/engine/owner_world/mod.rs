// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the stake lifecycle's owner reaches outside the stake engine
//! (`STAKE_LIFECYCLE.md` `SLO-6`).
//!
//! The owner never waits on another owner in a handler (`OW-R4`). An effect
//! that reads or acts on the world runs in a task, and its answer comes back
//! to the owner as an event. This module is that work, one file a kind:
//!
//! - [`reference`](mod@reference): the block a proof round is anchored to (`D4`);
//! - [`claim`]: a claim round (`C8`, `R1`);
//! - [`fates`]: the fates of plans' funding sends (`D3`);
//! - [`ledger`]: the ledger owner's answer to a park (`D1`, `D2`);
//! - [`submit`]: a saved record's submit, and the node's answer (`N1` to
//!   `N5`).

#![expect(
    dead_code,
    reason = "the stake engine hosts the owner in a later commit of this change"
)]

pub(crate) mod claim;
pub(crate) mod fates;
pub(crate) mod ledger;
pub(crate) mod reference;
pub(crate) mod submit;
