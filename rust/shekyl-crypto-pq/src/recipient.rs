// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Who a solo output is built to.
//!
//! The spend point, the view key's Montgomery image, the encapsulation
//! key and the claim anchor are one recipient. An output constructor
//! takes a [`SoloRecipient`], so a caller cannot hand it one persona's
//! spend key and another's anchor.

use shekyl_address::ShekylAddress;

use crate::claim_key::ClaimAnchor;
use crate::montgomery::ed25519_pk_to_x25519_pk;
use crate::CryptoError;

/// The public material one solo output is paid to.
///
/// `view_x25519` and `claim_anchor` are owned: the Montgomery image is
/// computed here when the caller still holds an Edwards view key, and
/// the anchor is `Copy`. The spend point and the encapsulation key are
/// borrowed from the value that owns them.
#[derive(Clone, Copy)]
pub struct SoloRecipient<'a> {
    spend_key: &'a [u8; 32],
    view_x25519: [u8; 32],
    ml_kem_ek: &'a [u8],
    claim_anchor: ClaimAnchor,
}

impl<'a> SoloRecipient<'a> {
    /// A recipient whose view key is already the Montgomery image.
    ///
    /// The four values are one recipient. A destination
    /// ([`crate::archival_p::PersonaDestination::recipient`],
    /// [`crate::archival_p::ExitDestination::recipient`]) is how a produced key set
    /// becomes one; this constructor is how a caller that already holds
    /// the image assembles it without mapping again.
    #[must_use]
    pub fn mapped(
        spend_key: &'a [u8; 32],
        view_x25519: &[u8; 32],
        ml_kem_ek: &'a [u8],
        claim_anchor: ClaimAnchor,
    ) -> Self {
        Self {
            spend_key,
            view_x25519: *view_x25519,
            ml_kem_ek,
            claim_anchor,
        }
    }

    /// The recipient `address` names. The Edwards view key is mapped
    /// once, here.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyMaterial`] when the view key is not a
    /// canonical point other than the identity.
    pub fn of_address(address: &'a ShekylAddress) -> Result<Self, CryptoError> {
        Self::of_edwards(
            &address.spend_key,
            &address.view_key,
            &address.ml_kem_encap_key,
            ClaimAnchor::from_wire_unverified(address.claim_anchor),
        )
    }

    /// A recipient named by an Edwards view key. [`Self::of_address`] is
    /// this for an address. The map is [`ed25519_pk_to_x25519_pk`].
    ///
    /// # Errors
    ///
    /// As [`ed25519_pk_to_x25519_pk`].
    pub fn of_edwards(
        spend_key: &'a [u8; 32],
        view_edwards: &[u8; 32],
        ml_kem_ek: &'a [u8],
        claim_anchor: ClaimAnchor,
    ) -> Result<Self, CryptoError> {
        Ok(Self::mapped(
            spend_key,
            &ed25519_pk_to_x25519_pk(view_edwards)?,
            ml_kem_ek,
            claim_anchor,
        ))
    }

    /// The spend point.
    #[must_use]
    pub fn spend_key(self) -> &'a [u8; 32] {
        self.spend_key
    }

    /// The view key's Montgomery image.
    #[must_use]
    pub fn view_x25519(self) -> [u8; 32] {
        self.view_x25519
    }

    /// The ML-KEM-768 encapsulation key.
    #[must_use]
    pub fn ml_kem_ek(self) -> &'a [u8] {
        self.ml_kem_ek
    }

    /// The claim anchor the output's record binds.
    #[must_use]
    pub fn claim_anchor(self) -> ClaimAnchor {
        self.claim_anchor
    }
}
