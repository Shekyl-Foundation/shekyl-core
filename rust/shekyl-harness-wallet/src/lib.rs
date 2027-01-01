// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The harness's wallet side: the deterministic miner every fixture
//! coinbase pays, the recipients a scenario pays and the owners who
//! recover what they were paid, and a coinbase composed as that wallet
//! will scan it. The spending half — the tree walk, the prover, the
//! signer — is `shekyl-harness-spender`, which depends on this crate.
//!
//! # Why a crate, and why this one is wallet-side only
//!
//! The rules crate's `harness` feature builds the coinbase every fixture
//! block carries, and the store's and the ingest's tests spend those
//! coinbases through a real prover. One wallet therefore has to be
//! reachable from both sides — the composer that pays it and the spender
//! that scans and spends what it was paid — and the rules crate's no-store
//! belt (`check_chain_rules_no_store.sh`, over normal **and** dev edges)
//! forbids the rules crate from reaching `shekyl-curve-tree`, which the
//! spender needs for the tree walk and `redb`-backs. So the identities and
//! the composition live here, with nothing of the tree in the closure, and
//! the spending half lives in a sibling crate that depends on this one.
//!
//! # The second-oracle property
//!
//! `coinbase::paying` composes a coinbase from the same two owners
//! `shekyl-block-template` composes its own from —
//! [`shekyl_crypto_pq::output::construct_output`] for the output and
//! [`shekyl_wire::tx_extra::build_coinbase_extra`] for the `extra` — and
//! shares no code with the template above those owners. It is written from
//! the census, not copied from the template: a test that validates both a
//! template's coinbase and a fixture's is judging two independent
//! producers against one validator, and a composition defect in either is
//! a disagreement the validator reports rather than a shared blind spot.
//! The template is production; this crate is not, and it must never become
//! what the template reads.
//!
//! # Determinism
//!
//! Every value here is a function of a seed and a height. The miner is the
//! regtest account [`HARNESS_SEED`] derives ([`MinerWallet::harness`]): the
//! keys come out of `account_from_seed` under regtest's name, as a wallet
//! restored from the same seed on regtest derives them, and this crate only
//! copies them (`CHAIN_FORGE.md` §6, `CF-R15`). So the same coinbase bytes
//! come out of every test run and every crate — a fixture pinned in one
//! place is the fixture every other place builds — and a chain the harness
//! mines is spendable by the production wallet stack. The crate has no
//! derivation of its own (`NETWORK_IDENTITY.md` NI-R7).

#![forbid(unsafe_code)]

/// The fixture coinbase pins its transaction key per height
/// (`shekyl_crypto_pq::TxKey::seeded`), so it exists only under this
/// crate's TEST_ONLY `seeded-rng` feature, which the rules crate's
/// `harness` feature and the test crates' dev edges enable.
#[cfg(feature = "seeded-rng")]
pub mod coinbase;

use std::sync::LazyLock;

use shekyl_crypto_pq::account::{account_from_seed, Network, SEED_BYTES};
use shekyl_crypto_pq::archival_p::{ArchivalPKeys, ExitDestination, ExitKeys};
use shekyl_crypto_pq::claim_key::ClaimAnchor;
use shekyl_crypto_pq::kem::{HybridKemSecretKey, ML_KEM_768_DK_LEN};
use zeroize::Zeroizing;

/// The seed the harness miner is derived from. **Public, and regtest-only**
/// (`CHAIN_FORGE.md` §6, `CF-R15`): this wallet exists so tests can spend
/// what fixtures pay, and a secret that every test binary carries is not a
/// secret. Anyone who restores it can spend every coinbase a regtest chain
/// paid [`MinerWallet::harness`], and that is intended: a test
/// chain's coins are worth nothing off regtest. Its regtest addresses carry
/// regtest's prefixes, which a mainnet, testnet or stagenet wallet refuses
/// as another network's (`tests::the_regtest_miners_address_is_refused_off_regtest`).
/// Never pay a seed derived from it on any other network.
pub const HARNESS_SEED: [u8; 32] = *b"shekyl-harness-wallet-miner-v1\0\0";

/// Blocks the live regtest wallet leaves above its P-scan horizon. A forged
/// wallet fixture must leave the same room for a shard to become visible.
pub const PSCAN_TEST_REORG_DEPTH: u64 = 4;

/// What a payer needs of a wallet: the three public keys an output is
/// addressed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// The Edwards spend public key (`B`).
    pub spend_public: [u8; 32],
    /// X25519 half of the hybrid KEM target.
    pub x25519_pk: [u8; 32],
    /// ML-KEM-768 encapsulation key.
    pub ml_kem_ek: Vec<u8>,
    /// The claim anchor an output's record binds (`OKC-D2`).
    pub claim_anchor: ClaimAnchor,
}

impl Recipient {
    /// A persona's base address — where its backing and fee outputs live
    /// (`ARCHIVAL_BOND_CONSTRUCTION.md`: funded by a plain payment to `P`).
    #[must_use]
    pub fn persona(keys: &ArchivalPKeys) -> Self {
        Self {
            spend_public: *keys.custody.spend_pk.as_canonical_bytes(),
            x25519_pk: keys.custody.x25519_pk,
            ml_kem_ek: keys.custody.ml_kem_ek.to_vec(),
            claim_anchor: *keys.payment_destination().anchor(),
        }
    }

    /// A slot's exit keys — where its release pays the bond back
    /// (`REGISTERED_EXIT_OUTPUTS.md` REO-D4).
    #[must_use]
    pub fn exit(exit: &ExitDestination) -> Self {
        Self {
            spend_public: *exit.spend_pk().as_canonical_bytes(),
            x25519_pk: *exit.x25519_pk(),
            ml_kem_ek: exit.ml_kem_ek().to_vec(),
            claim_anchor: *exit.anchor(),
        }
    }
}

/// What a wallet needs to recognise and spend an output paid to it: the
/// scanner's two decapsulation secrets, and the spend pair. Borrowed, so
/// the secrets stay where their owner wipes them.
pub struct Owner<'a> {
    /// The X25519 decapsulation scalar (the view secret).
    pub x25519_sk: &'a [u8; 32],
    /// The ML-KEM-768 decapsulation key.
    pub ml_kem_dk: &'a [u8],
    /// The Edwards spend public key the output was addressed to.
    pub spend_public: &'a [u8; 32],
    /// The Edwards spend secret `b`; `x = ho + b` is the one-time secret.
    pub spend_secret: &'a [u8; 32],
}

impl Owner<'_> {
    /// A miner's wallet.
    #[must_use]
    pub fn miner(wallet: &MinerWallet) -> Owner<'_> {
        Owner {
            x25519_sk: &wallet.kem_secret.x25519,
            ml_kem_dk: &wallet.kem_secret.ml_kem,
            spend_public: &wallet.recipient.spend_public,
            spend_secret: &wallet.spend_secret,
        }
    }

    /// A persona, over the same secrets the engine's
    /// `derive_p_source_secrets_bundle` reads.
    #[must_use]
    pub fn persona(keys: &ArchivalPKeys) -> Owner<'_> {
        Owner {
            x25519_sk: keys.custody.view_sk.as_canonical_bytes(),
            ml_kem_dk: keys.custody.ml_kem_dk.as_canonical_bytes(),
            spend_public: keys.custody.spend_pk.as_canonical_bytes(),
            spend_secret: keys.custody.spend_sk.as_canonical_bytes(),
        }
    }

    /// A slot's exit keys: what spends the two outputs its release paid
    /// ([`Recipient::exit`], `REGISTERED_EXIT_OUTPUTS.md` REO-D4).
    #[must_use]
    pub fn exit(keys: &ExitKeys) -> Owner<'_> {
        Owner {
            x25519_sk: keys.view_sk().as_canonical_bytes(),
            ml_kem_dk: keys.ml_kem_dk().as_canonical_bytes(),
            spend_public: keys.spend_pk().as_canonical_bytes(),
            spend_secret: keys.spend_sk().as_canonical_bytes(),
        }
    }
}

/// A miner's wallet, secrets included: the Edwards spend pair and the
/// hybrid KEM decapsulation keys the coinbase's `0x06` field is
/// encapsulated to. Kept whole rather than reduced to its
/// [`Recipient`] because the point of the harness paying a wallet is that
/// a test can later spend what it was paid.
pub struct MinerWallet {
    /// The Edwards spend secret `b`; `spend_public = b·G`.
    spend_secret: Zeroizing<[u8; 32]>,
    /// The hybrid KEM decapsulation keys.
    kem_secret: HybridKemSecretKey,
    /// The public half, as a payer sees it.
    recipient: Recipient,
}

impl MinerWallet {
    /// The wallet `seed` derives on `network`, through the wallet's own
    /// derivation (`account_from_seed`, NI-R7): the account's spend pair,
    /// its view scalar as the X25519 decapsulation secret (the scanner's,
    /// as [`Owner::persona`] reads a persona's), and its ML-KEM-768 pair.
    /// The same wallet a user restoring `seed` on `network` holds, so a
    /// chain paying it is spendable by the production wallet stack.
    ///
    /// # Panics
    ///
    /// If the account derivation fails, which it does only for a view
    /// scalar on a low-order point: negligible, and a broken primitive
    /// rather than a seed to handle.
    #[must_use]
    pub fn from_account(seed: &[u8; SEED_BYTES], network: Network) -> Self {
        let (_master, keys) =
            account_from_seed(seed, network).expect("the account derivation is total");
        // Into the fields. A deref of `as_canonical_bytes` would leave an
        // unwiped copy of the secret (rule 35).
        let mut spend_secret = Zeroizing::new([0u8; 32]);
        spend_secret.copy_from_slice(keys.spend_sk.as_canonical_bytes());
        let mut kem_secret = HybridKemSecretKey {
            x25519: [0u8; 32],
            ml_kem: vec![0u8; ML_KEM_768_DK_LEN],
        };
        kem_secret
            .x25519
            .copy_from_slice(keys.view_sk.as_canonical_bytes());
        kem_secret
            .ml_kem
            .copy_from_slice(keys.ml_kem_dk.as_canonical_bytes());
        Self {
            spend_secret,
            kem_secret,
            recipient: Recipient {
                spend_public: *keys.spend_pk.as_canonical_bytes(),
                x25519_pk: keys.x25519_pk,
                ml_kem_ek: keys.ml_kem_ek.to_vec(),
                claim_anchor: keys.claim_anchor(),
            },
        }
    }

    /// The harness miner — [`from_account`](Self::from_account) over
    /// [`HARNESS_SEED`] on [`Network::Regtest`], derived once per process
    /// (`CHAIN_FORGE.md` §6). Every `coinbase::paying` call the rules
    /// harness makes and every forged chain pays this wallet.
    #[must_use]
    pub fn harness() -> &'static MinerWallet {
        static HARNESS: LazyLock<MinerWallet> =
            LazyLock::new(|| MinerWallet::from_account(&HARNESS_SEED, Network::Regtest));
        &HARNESS
    }

    /// The public half, as a payer addresses it.
    #[must_use]
    pub fn recipient(&self) -> &Recipient {
        &self.recipient
    }

    /// The Edwards spend secret `b`.
    #[must_use]
    pub fn spend_secret(&self) -> &[u8; 32] {
        &self.spend_secret
    }

    /// The hybrid KEM decapsulation keys.
    #[must_use]
    pub fn kem_secret(&self) -> &HybridKemSecretKey {
        &self.kem_secret
    }
}

impl core::fmt::Debug for MinerWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MinerWallet")
            .field("spend_secret", &"[REDACTED]")
            .field("kem_secret", &self.kem_secret)
            .field("recipient", &self.recipient)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_harness_miner_is_a_function_of_its_seed() {
        let again = MinerWallet::from_account(&HARNESS_SEED, Network::Regtest);
        assert_eq!(MinerWallet::harness().recipient(), again.recipient());
        assert_eq!(MinerWallet::harness().spend_secret(), again.spend_secret());
        assert_eq!(
            MinerWallet::harness().kem_secret().ml_kem,
            again.kem_secret().ml_kem
        );
    }

    #[test]
    fn two_seeds_are_two_wallets() {
        let other = MinerWallet::from_account(&[0x11; 32], Network::Regtest);
        assert_ne!(MinerWallet::harness().recipient(), other.recipient());
    }

    /// The harness miner is the account the wallet derives from the seed
    /// on regtest, key for key, and no other network's.
    #[test]
    fn the_harness_miner_is_the_seeds_regtest_account() {
        let (_master, account) =
            account_from_seed(&HARNESS_SEED, Network::Regtest).expect("derives");
        let miner = MinerWallet::harness();
        assert_eq!(
            miner.recipient().spend_public,
            *account.spend_pk.as_canonical_bytes()
        );
        assert_eq!(miner.recipient().x25519_pk, account.x25519_pk);
        assert_eq!(miner.recipient().ml_kem_ek, account.ml_kem_ek.to_vec());
        assert_eq!(miner.spend_secret(), account.spend_sk.as_canonical_bytes());
        assert_eq!(
            &miner.kem_secret().x25519,
            account.view_sk.as_canonical_bytes()
        );
        for other in [Network::Mainnet, Network::Testnet, Network::Stagenet] {
            assert_ne!(
                MinerWallet::from_account(&HARNESS_SEED, other).recipient(),
                miner.recipient(),
                "{other}"
            );
        }
    }

    /// The public seed's regtest address is regtest's alone: the wallet's
    /// payment decoder takes it on regtest and refuses it on every other
    /// network as another network's, because its prefix is regtest's
    /// (`HARNESS_SEED`'s docs; `CHAIN_FORGE.md` §6).
    #[test]
    fn the_regtest_miners_address_is_refused_off_regtest() {
        use shekyl_address::{AddressError, PaymentAddress};

        let (_master, account) =
            account_from_seed(&HARNESS_SEED, Network::Regtest).expect("derives");
        let encoded = account
            .to_address(Network::Regtest)
            .encode()
            .expect("the address encodes");
        assert!(
            encoded.starts_with(Network::Regtest.prefixes().classical),
            "{encoded}"
        );
        let accepted = PaymentAddress::decode(&encoded, Network::Regtest)
            .expect("regtest takes its own address");
        assert_eq!(
            accepted.as_address().spend_key,
            MinerWallet::harness().recipient().spend_public
        );
        for other in [Network::Mainnet, Network::Testnet, Network::Stagenet] {
            assert!(
                !encoded.starts_with(other.prefixes().classical),
                "{other}'s prefix is not regtest's"
            );
            match PaymentAddress::decode(&encoded, other) {
                Err(AddressError::NetworkMismatch {
                    addr_net,
                    expected_net,
                }) => {
                    assert_eq!(addr_net, Network::Regtest, "{other}");
                    assert_eq!(expected_net, other);
                }
                refused => panic!("{other} did not refuse regtest's address: {refused:?}"),
            }
        }
    }
}
