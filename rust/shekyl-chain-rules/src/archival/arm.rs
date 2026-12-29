// Copyright (c) 2025-2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! Which arm a bond post is, classified once.
//!
//! The sequence (`judge_bond_post`) and the fold (`Transition::apply_input`)
//! both ask that question. They used to answer it separately — the fold
//! through [`BondPostKind::from_u8`](shekyl_archival_retention::BondPostKind::from_u8),
//! the sequence through two raw kind bytes — so a kind no arm names could
//! pass the sequence and meet CEN-L7 only at the fold. One classifier means
//! the two cannot disagree about which arm a post is, or about there being
//! none.

use shekyl_archival_retention::BondPostKind as RetentionKind;
use shekyl_types::archival::ReceiptSignPk;
use shekyl_types::ExitOutputsHash;
use shekyl_wire::transaction::{BondPost, BondPostKind as WireKind};

/// A bond post the retention crate has an arm for.
///
/// [`BondArm::of`] returns `None` for a post no arm names: `Other` carrying
/// JoinMarket's own tag (the decoder already reads wire `5` as
/// [`WireKind::JoinMarket`]), or a byte [`RetentionKind::from_u8`] does not
/// name. Both the sequence and the fold refuse that under CEN-L7, at the
/// post's vin. The fold's arm is the belt under the sequence's.
#[derive(Debug)]
pub(crate) enum BondArm<'a> {
    /// A JoinMarket: the credit that opens a record. What the join commits
    /// travels on the wire variant, not beside it.
    JoinMarket {
        post: &'a BondPost,
        terms: JoinTerms<'a>,
    },
    /// A Release: the debit that empties a record.
    Release { post: &'a BondPost },
    /// A Reinstate: the credit that closes an open bad interval.
    Reinstate { post: &'a BondPost },
}

/// What a JoinMarket commits to its record, and nothing else writes: the
/// bond-spend key, the receipt key, the serving endpoint and the hash of
/// the release's two outputs (`REGISTERED_EXIT_OUTPUTS.md` REO-D1).
#[derive(Clone, Copy, Debug)]
pub(crate) struct JoinTerms<'a> {
    pub(crate) bond_spend_pk: &'a [u8],
    pub(crate) receipt_sign_pk: &'a ReceiptSignPk,
    pub(crate) endpoint: [u8; 32],
    pub(crate) exit_outputs: &'a ExitOutputsHash,
}

impl<'a> BondArm<'a> {
    /// The arm `post` is, or `None` when no arm names its kind.
    pub(crate) fn of(post: &'a BondPost) -> Option<Self> {
        match &post.kind {
            WireKind::JoinMarket {
                bond_spend_pk,
                receipt_sign_pk,
                endpoint,
                exit_outputs,
            } => Some(Self::JoinMarket {
                post,
                terms: JoinTerms {
                    bond_spend_pk,
                    receipt_sign_pk,
                    endpoint: *endpoint,
                    exit_outputs,
                },
            }),
            WireKind::Other(kind) => match RetentionKind::from_u8(*kind) {
                Ok(RetentionKind::Release) => Some(Self::Release { post }),
                Ok(RetentionKind::Reinstate) => Some(Self::Reinstate { post }),
                // `Other(5)` cannot come off the wire: the decoder reads the
                // JoinMarket tag as the variant. An unknown byte — the
                // retired keyless `0` among them, which the decoder refuses
                // before this — is a post no fold applies.
                Ok(RetentionKind::JoinMarket) | Err(_) => None,
            },
        }
    }

    /// The post this arm was classified from.
    pub(crate) fn post(&self) -> &'a BondPost {
        match self {
            Self::JoinMarket { post, .. } | Self::Release { post } | Self::Reinstate { post } => {
                post
            }
        }
    }
}
