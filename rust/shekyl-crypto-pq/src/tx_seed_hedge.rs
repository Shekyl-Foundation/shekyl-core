// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The hedge on a wallet's transaction seed ([`crate::tx_key::TxKey::hedged`]).
//!
//! A transaction's seed is everything secret its outputs are built from
//! ([`crate::tx_key`]). A wallet that drew it straight from the OS would
//! trust one source for all of it. When that source repeats, for example
//! after a virtual machine is restored from a snapshot, two transactions
//! get one seed:
//!
//! - one `R` on the chain in both, which links them to one sender;
//! - one KEM root, so a payment proof that discloses the seed of one
//!   discloses the other's, and every output of the second opens to the
//!   proof's reader.
//!
//! The hedge mixes the OS's draw with the spend it is for, under a key only
//! the wallet holds:
//!
//! ```text
//! seed = HKDF-SHA-512(salt = hedge_key, ikm = fresh)
//!            .expand(LABEL_TX_SEED_HEDGE ‖ intent, 32)
//! ```
//!
//! - **`fresh`** is 32 bytes from the OS. A failed draw is an error and
//!   no key ([`crate::rng`]: a transaction seed is key material, so it
//!   never falls back to zeros).
//! - **`hedge_key`** ([`TxSeedHedgeKey`]) is derived once under the
//!   network's `salt_for` and held by whoever signs: the key owner's from
//!   the master seed ([`LABEL_TX_SEED_HEDGE_KEY`]), a persona's from its
//!   custody block's wide spend seed ([`LABEL_PERSONA_TX_SEED_HEDGE_KEY`]),
//!   so the staking service, which holds the block and not the master
//!   seed, holds it too. An observer who can predict `fresh` still does not
//!   hold it, so cannot predict the seed.
//! - **`intent`** ([`SpendIntent`]) is the spend's public statement: its key
//!   images in the order the transaction carries them, each output's payee
//!   and amount in the order the builder was handed them, and the fee. Two
//!   transactions that land spend different key images, so a repeated
//!   `fresh` still gives two seeds. Two builds of one spend to different
//!   payees differ in their outputs, so a rebuilt send never repeats `R`
//!   either.
//!
//! The intent is public data and is framed as public data is: the signing
//! envelope's `frame`, bound to the chain's network id, each output's payee
//! first reduced to a 32-byte digest so the list is fixed-width.

use hkdf::Hkdf;
use sha2::Sha512;
use shekyl_network::envelope::{Framed32, IdDomain};
use shekyl_network::NetworkId;
use zeroize::Zeroizing;

use shekyl_heap_secret::HeapSecret;

use crate::account::{KeyBytes, Lent, Network, SaltForKey, MASTER_SEED_BYTES};
use crate::tx_key::TX_KEY_LEN;

/// HKDF-SHA-512 info for the hedge key, under `salt_for(network)` with
/// the master seed as IKM (module docs).
pub const LABEL_TX_SEED_HEDGE_KEY: &[u8] = b"shekyl/tx-seed-hedge-key-v1";

/// HKDF-SHA-512 info for a persona's hedge key, under `salt_for(network)`
/// with the persona's 64-byte wide spend seed as IKM (module docs). The
/// slot is bound through the seed.
pub const LABEL_PERSONA_TX_SEED_HEDGE_KEY: &[u8] = b"shekyl/persona-tx-seed-hedge-key-v1";

/// HKDF-SHA-512 info prefix of a hedged seed: `info = label ‖ intent`
/// (module docs).
pub const LABEL_TX_SEED_HEDGE: &[u8] = b"shekyl/tx-seed-hedge-v1";

/// A spend's intent: `frame(this domain, network_id, [key images, outputs,
/// u64_le(fee)])`. The key images field is the concatenation of the 32-byte
/// images in the transaction's order. The outputs field is the
/// concatenation of each output's [`SPEND_INTENT_OUTPUT`] digest, in the
/// order the builder was handed them.
pub const SPEND_INTENT: IdDomain<3> = IdDomain::new(b"shekyl/tx-spend-intent-v1");

/// One output of a spend's intent: `frame(this domain, network_id, [payee,
/// u64_le(amount)])`, where `payee` is the builder's encoding of who the
/// output pays ([`SpendIntent::new`]).
pub const SPEND_INTENT_OUTPUT: IdDomain<2> = IdDomain::new(b"shekyl/tx-spend-intent-output-v1");

/// The key owner's hedge key (module docs). Moved, never copied: no
/// `Clone`, no `Debug` bytes. [`TxSeedHedgeKey::wipe`] clears it in place,
/// and drop clears it again.
///
/// `B` is where the key lives, as for [`SaltForKey`]: the heap (the
/// default; the wallet's key, and a persona's the wallet derives),
/// [`TxSeedHedgeKeyInArena`] (a persona's the staking service holds), or
/// [`TxSeedHedgeKeyRef`], either of them lent to [`crate::tx_key::TxKey::hedged`].
/// Each is a key made by a `salt_for` derivation: the lent form comes only
/// from [`TxSeedHedgeKey::lend`].
pub struct TxSeedHedgeKey<B: KeyBytes<32> = HeapSecret<32>>(SaltForKey<32, B>);

/// A persona's hedge key in a slot of the locked arena (`SECRET_STORAGE.md`):
/// the staking service's form, drawn from its reservation.
pub type TxSeedHedgeKeyInArena = TxSeedHedgeKey<shekyl_locked_pages::HeapSecret<32>>;

/// A hedge key lent from the heap or from an arena slot
/// ([`TxSeedHedgeKey::lend`]).
pub type TxSeedHedgeKeyRef<'a> = TxSeedHedgeKey<Lent<'a, 32>>;

impl<B: KeyBytes<32>> core::fmt::Debug for TxSeedHedgeKey<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TxSeedHedgeKey([REDACTED])")
    }
}

impl TxSeedHedgeKey {
    /// Derive the key from the master seed, once, when the wallet opens.
    #[must_use]
    pub fn derive(master_seed: &[u8; MASTER_SEED_BYTES], network: Network) -> Self {
        Self(SaltForKey::derive(
            master_seed,
            network,
            LABEL_TX_SEED_HEDGE_KEY,
        ))
    }

    /// A persona's hedge key, from its custody seeds' 64-byte wide spend
    /// seed (never the reduced scalar), once, where its custody keys are
    /// built: the wallet's derivation and a loaded custody block give the
    /// same key (Rick, 2026-12-29).
    pub(crate) fn of_persona_spend_seed(spend_wide: &[u8; 64], network: Network) -> Self {
        Self(SaltForKey::derive(
            spend_wide,
            network,
            LABEL_PERSONA_TX_SEED_HEDGE_KEY,
        ))
    }

    /// Wipe the key in place. The key owner's stop calls this; drop wipes
    /// the same bytes again.
    pub fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl TxSeedHedgeKeyInArena {
    /// The arena's unit: one 32-byte slot.
    pub const NEED: shekyl_locked_pages::Need =
        shekyl_locked_pages::Need::new("TxSeedHedgeKeyInArena").bytes::<32>(1);

    /// [`TxSeedHedgeKey::of_persona_spend_seed`] into a slot drawn from
    /// `reservation`: the staking service's custody keys.
    pub(crate) fn of_persona_spend_seed_in(
        reservation: &mut shekyl_locked_pages::Reservation,
        spend_wide: &[u8; 64],
        network: Network,
    ) -> Self {
        Self(SaltForKey::derive_in(
            reservation,
            spend_wide,
            network,
            LABEL_PERSONA_TX_SEED_HEDGE_KEY,
        ))
    }

    /// Wipe the key in place. Drop wipes the slot again.
    pub fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl<B: KeyBytes<32>> TxSeedHedgeKey<B> {
    /// The key, lent to [`crate::tx_key::TxKey::hedged`].
    #[must_use]
    pub fn lend(&self) -> TxSeedHedgeKeyRef<'_> {
        TxSeedHedgeKey(self.0.lend())
    }
}

impl<'a> TxSeedHedgeKeyRef<'a> {
    /// The key, for [`hedged_seed`].
    pub(crate) fn key(self) -> SaltForKey<32, Lent<'a, 32>> {
        self.0
    }
}

// Only the lent form is `Copy`; a derive would ask it of the owned forms
// too.
#[allow(clippy::expl_impl_clone_on_copy)]
impl Clone for TxSeedHedgeKeyRef<'_> {
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for TxSeedHedgeKeyRef<'_> {}

/// One output as a spend's intent names it: the builder's encoding of its
/// payee, and its amount.
#[derive(Clone, Copy, Debug)]
pub struct IntentOutput<'a> {
    /// Who the output pays, as the builder encodes it.
    pub payee: &'a [u8],
    /// What it pays, in atomic units.
    pub amount: u64,
}

/// A spend's intent (module docs): a public digest, so it orders, compares
/// and prints as the frame it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendIntent(Framed32);

impl SpendIntent {
    /// The intent of a spend on the chain `network`, of `key_images` in the
    /// transaction's order, paying `outputs` in the order the builder is
    /// handed them, at `fee`.
    #[must_use]
    pub fn new(
        network: &NetworkId,
        key_images: &[[u8; 32]],
        outputs: &[IntentOutput<'_>],
        fee: u64,
    ) -> Self {
        let images = key_images.concat();
        let outputs: Vec<u8> = outputs
            .iter()
            .flat_map(|output| {
                SPEND_INTENT_OUTPUT
                    .frame(network, [output.payee, &output.amount.to_le_bytes()])
                    .into_bytes()
            })
            .collect();
        Self(SPEND_INTENT.frame(network, [&images, &outputs, &fee.to_le_bytes()]))
    }

    /// The digest's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// The hedged seed of `intent` under `key` from the OS's draw `fresh`
/// (module docs). Pure, so the vectors pin it.
pub(crate) fn hedged_seed(
    key: SaltForKey<32, Lent<'_, 32>>,
    fresh: &[u8; 32],
    intent: &[u8; 32],
) -> Zeroizing<[u8; TX_KEY_LEN]> {
    let mut info = [0u8; LABEL_TX_SEED_HEDGE.len() + 32];
    info[..LABEL_TX_SEED_HEDGE.len()].copy_from_slice(LABEL_TX_SEED_HEDGE);
    info[LABEL_TX_SEED_HEDGE.len()..].copy_from_slice(intent);
    let mut seed = Zeroizing::new([0u8; TX_KEY_LEN]);
    Hkdf::<Sha512>::new(Some(key.as_bytes()), fresh)
        .expand(&info, seed.as_mut())
        .expect("32 bytes is a valid HKDF-SHA-512 output length");
    seed
}

#[cfg(test)]
#[path = "tx_seed_hedge_tests.rs"]
mod tests;
