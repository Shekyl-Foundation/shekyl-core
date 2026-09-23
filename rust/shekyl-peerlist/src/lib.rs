// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The peerlist as data.
//!
//! **Gray holds hypotheses, white holds observations, and the only operator
//! that moves an entry between them is a dial.** That rule is
//! `LV3_CONNECTION_OBJECT.md` §2.11's closing sentence, and this crate exists
//! so that it is a property of the type system rather than a sentence someone
//! has to have read.
//!
//! # Why a type and not a review rule
//!
//! `P2P_3_SLICE_1_PEERLIST_BRIEF.md` §0: the C++ daemon **already holds this
//! invariant**, correctly, at eight independent sites — the sole white insert
//! is `append_with_peer_white`, its four callers are all dial-backed, one of
//! them carries an explicit `!m_is_income` guard, the operator path refuses to
//! write a timestamp it did not observe, and the save path has no white member
//! to write. Nothing here is repairing a defect.
//!
//! The type exists because **eight correct decisions do not make the ninth
//! correct.** Each of those sites states the rule again in its own words, and
//! each could have been written the other way by an author with no access to
//! the other seven.
//!
//! # The test a promotion has to pass
//!
//! §5a, in two parts, both encoded in [`entry::complete_dial`]'s signature:
//!
//! - **(a) Provenance** — this node initiated a connection to *this exact
//!   address*, and it answered. "Initiated" rules out anything a peer brought
//!   to us. "This exact address" rules out an address learned *during* the
//!   exchange, which is the difference between gossiping an address and
//!   adopting one.
//! - **(b) Entitlement** — the policy grants promotion for this dial. The seed
//!   path satisfies (a) in full and still confers nothing, so
//!   [`entry::DialPurpose::HarvestPeerlist`] exists to make *"this dial
//!   happened and confers nothing"* representable. A one-part test gets that
//!   case wrong, in the permissive direction.
//!
//! # Scope
//!
//! Slice 1 is the data structure. No sockets, no connection object, no
//! admission ceiling, no discovery policy, and no FFI — those are slices 2
//! through 5. The dial itself is not here either: this crate consumes a dial's
//! *result* and has no opinion about how one is made.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod address;
pub mod entry;
pub mod list;
pub mod store;

pub use address::{PeerAddress, Zone};
pub use entry::{complete_dial, DialOutcome, DialPurpose, Hypothesis, Observed, Reached};
pub use list::{Limits, Peerlist};
