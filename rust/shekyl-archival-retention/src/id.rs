// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `P_canonical_id` derivation (emission §6.1; `ARCHIVAL_CONSENSUS_STATE.md`).

use shekyl_network::{envelope::NameDomain, NameId};
use shekyl_types::PCanonicalId;

/// The persona id's domain: framed under the network's name, since the
/// id is derived from a key (NI-R15; OKC-Q1 slice 2, Rick 2026-12-27).
pub const P_CANONICAL_ID: NameDomain<1> = NameDomain::new(b"shekyl/archival-p-id-v2");

/// `P_canonical_id = frame("shekyl/archival-p-id-v2", name_id,
/// [hybrid_sign_pk canonical bytes])`, 32 bytes.
///
/// `name` is the network's `name_id`: the network the key was derived
/// for, as the wallet knows it, or the validator's network
/// ([`shekyl_network::ChainNetwork::name`]). There is no default, so a
/// persona's id on one network is not its id on another.
///
/// Returns the domain newtype [`PCanonicalId`]; a wire struct that needs the raw
/// bytes converts at its edge with [`PCanonicalId::as_bytes`].
#[must_use]
pub fn p_canonical_id_from_hybrid_pubkey(name: &NameId, hybrid_pubkey: &[u8]) -> PCanonicalId {
    PCanonicalId::from_bytes(P_CANONICAL_ID.frame(name, [hybrid_pubkey]).into_bytes())
}
