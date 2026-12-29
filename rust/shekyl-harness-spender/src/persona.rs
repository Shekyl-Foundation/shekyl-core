// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An archival persona and the bond posts it rides on a spend.
//!
//! What is real: the persona's keys (`derive_archival_p_keys`, the wallet's
//! derivation from a master seed and a slot); the post
//! (`build_join_market_vin` / `build_release_vin`, the constructors
//! `shekyl-engine-core`'s `AssembleBond` / `AssembleRelease` call, so the
//! vin carries the identity key, the derived `P_canonical_id`, the
//! floor-priced total and the genesis-frozen term side); and the
//! transaction around it ([`Spender::spend_coinbase_posting`](crate::Spender::spend_coinbase_posting): funding
//! spend, two confidential outputs, `sign_transaction_with_terms` with the
//! post's term on its side, the bond slot last in `pqc_auths` and signed
//! by the named key — the identity key for a credit, `bond_spend_sk` for a
//! debit, GF-1's one visible fact). CEN-H21 judges the balance with the
//! terms, CEN-I18 verifies every slot's signature, CEN-J27 judges the
//! funding spend's reference and proof as CEN-I13/I15 judge a regular
//! spend's, and CEN-L7 judges the post over the store's view — the same
//! path a wallet's post takes.
//!
//! This was the ingest's `scenario_archival::Persona`. It moved here with
//! CEN-J27 (`CHAIN_RULES_SLICE_6.md` §5 row 6): once the funding half of a
//! bond post is judged, a fixture join — a filler spend with a post on it
//! — connects nowhere, and the store's tests need a real one as much as
//! the ingest's.
//!
//! The vin-to-wire mapping is
//! [`shekyl_archival_bond_builder::bond_post_input`]: every
//! [`shekyl_archival_retention::BondKind`] has one image there, and this
//! module calls it. The wallet's `wire_bond_post_input` is the producer
//! policy over that same function.

use shekyl_archival_bond_builder::{bond_post_input, build_join_market_vin, build_release_vin};
use shekyl_archival_retention::{
    p_canonical_id_from_hybrid_pubkey, ArchivalBondPostVin, HoldingsDescriptor, HoldingsKind,
    ShardSet,
};
use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{
    derive_archival_p_keys, derive_exit_keys, derive_slot_claim_anchors, ArchivalPKeys,
};
use shekyl_crypto_pq::exit_outputs::{exit_outputs_hash, release_outputs_ahead};
use shekyl_crypto_pq::signature::SCHEME_DOMAIN_PQC_AUTH_TX;
use shekyl_network::NetworkId;
use shekyl_tx_builder::{InputTerm, OutputTerm};
use shekyl_types::archival::{BondRecord, Holdings, ReceiptSignPk};
use shekyl_types::{ExitOutputsHash, PCanonicalId, SigningPayloadHash};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::BondPost;
use shekyl_wire::Input;

use crate::draw::MlDsaDraw;
use crate::PostedBond;

/// The harness's persona master seed. Any 64 bytes; fixed so the personas
/// (and their canonical ids) are the same in every run and every crate —
/// the ingest's replica fixtures name them by id.
const MASTER: [u8; MASTER_SEED_BYTES] = [0x51; MASTER_SEED_BYTES];

/// An archival persona: the keys a wallet derives for slot `p_slot`.
pub struct Persona {
    /// The persona's keys. The custody half carries the release key and
    /// the exit destination its release pays (`REGISTERED_EXIT_OUTPUTS.md`
    /// REO-D4), so this type holds neither.
    keys: ArchivalPKeys,
    /// Where this persona's signatures draw ML-DSA's randomness: the OS, or
    /// a signing seed (`Self::with_signing_seed`, `seeded-rng`).
    draw: MlDsaDraw,
}

impl Persona {
    /// Derive the persona at `p_slot` from the harness's master seed, under
    /// mainnet's name: the personas of the chains that mine their own
    /// genesis, whose fixtures pin these ids. A chain that carries a
    /// network's identity derives its personas under that network's name
    /// ([`Self::on`]).
    #[must_use]
    pub fn at(p_slot: u32) -> Self {
        Self::on(Network::Mainnet, p_slot)
    }

    /// Derive the persona at `p_slot` from the harness's master seed under
    /// `network`'s name, as a wallet of that network derives it (`NI-R10`;
    /// `CHAIN_FORGE.md` §6).
    #[must_use]
    pub fn on(network: Network, p_slot: u32) -> Self {
        Self::from_master(&MASTER, network, p_slot)
    }

    /// Derive the persona at `p_slot` from `master` under `network`'s name:
    /// a chain's own personas, keyed by its plan rather than by the master
    /// every fixture shares (`CHAIN_FORGE.md` §6: the forge's personas
    /// derive from `seed_for(plan_seed, role, index)`).
    ///
    /// # Panics
    ///
    /// If the derivation fails, which a 64-byte master never makes it do.
    #[must_use]
    pub fn from_master(master: &[u8; MASTER_SEED_BYTES], network: Network, p_slot: u32) -> Self {
        let keys = derive_archival_p_keys(
            master,
            &derive_exit_keys(master, network, p_slot).expect("exit keys derive"),
            &derive_slot_claim_anchors(master, network, p_slot),
        )
        .expect("a master seed derives a persona");
        Self {
            keys,
            draw: MlDsaDraw::default(),
        }
    }

    /// This persona with every signature it makes (its identity signature,
    /// the bond slots its posts sign) drawing ML-DSA's randomness from
    /// `seed`, so a chain built twice from one seed carries the same
    /// signatures (`CHAIN_FORGE.md` §5.3, seam T4). `seeded-rng` only.
    #[cfg(feature = "seeded-rng")]
    #[must_use]
    pub fn with_signing_seed(mut self, seed: &[u8; 32]) -> Self {
        self.draw = MlDsaDraw::seeded(seed);
        self
    }

    /// The whole bundle, owned: for a test that hands the persona's keys to
    /// a holder of its own — a stake actor whose staged receipt capability
    /// serves as this persona (the bundle producer's gate test).
    #[must_use]
    pub fn into_keys(self) -> ArchivalPKeys {
        self.keys
    }

    /// The whole bundle — what the emission claim's assembly signs and
    /// scans with, and what [`crate::Owner::persona`] reads to source the
    /// outputs a coinbase spend paid it.
    #[must_use]
    pub fn keys(&self) -> &ArchivalPKeys {
        &self.keys
    }

    /// The identity key, canonical bytes — `hybrid_public_key` on every
    /// post, and the bond slot's key on a credit.
    #[must_use]
    pub fn identity(&self) -> Vec<u8> {
        self.keys
            .bond_post_keys()
            .identity_pk()
            .to_canonical_bytes()
            .expect("the identity key encodes")
    }

    /// The GF-1 debit authorizer, canonical bytes — `bond_spend_pk` on a
    /// JoinMarket, and the bond slot's key on a Release.
    #[must_use]
    pub fn bond_spend(&self) -> Vec<u8> {
        self.keys
            .bond_post_keys()
            .bond_spend_pk()
            .to_canonical_bytes()
            .expect("the bond-spend key encodes")
    }

    /// The receipt key — `receipt_sign_pk` on a JoinMarket ([`Self::join`]
    /// commits it) and on the bond record that join writes.
    #[must_use]
    pub fn receipt_key(&self) -> ReceiptSignPk {
        self.keys.bond_post_keys().receipt_pk().to_receipt_sign_pk()
    }

    /// `P_canonical_id`, derived from the identity key under the name of
    /// the network the persona was derived for, as the verifier derives it.
    #[must_use]
    pub fn id(&self) -> PCanonicalId {
        p_canonical_id_from_hybrid_pubkey(&self.keys.net().name_id(), &self.identity())
    }

    /// The identity key's signature over a slot's signing hash — what the
    /// emission slot of this persona's claim carries (CEN-J20 keys that
    /// slot with the identity; CEN-I18 verifies it), for a harness that
    /// builds the claim's body itself (the rules fixture's
    /// `signed_claiming`).
    #[must_use]
    pub fn identity_signature(&self, payload: &SigningPayloadHash) -> Vec<u8> {
        self.draw.sign(
            &self.keys.custody.hybrid_sign_sk,
            SCHEME_DOMAIN_PQC_AUTH_TX,
            payload.as_bytes(),
        )
    }

    /// The hash of this slot's release's two outputs on the chain whose id
    /// is `network`: the exit keys paid under the release key, built ahead
    /// as a wallet builds them (`REGISTERED_EXIT_OUTPUTS.md` REO-D4). What
    /// [`Self::join`] registers and [`Self::release`] pays.
    ///
    /// The custody half's own [`exit_outputs_hash`](shekyl_crypto_pq::archival_p::PersonaCustodyKeys::exit_outputs_hash)
    /// hashes under the network its keys were derived for. A harness chain
    /// is judged under its own id (a forged genesis's, or the harness id),
    /// so this hashes the same two outputs under `network`.
    #[must_use]
    pub fn exit_outputs(&self, network: &NetworkId) -> ExitOutputsHash {
        let custody = &self.keys.custody;
        let outputs = release_outputs_ahead(&custody.release_tx_key(), custody.exit_destination())
            .expect("the slot's release outputs build ahead");
        exit_outputs_hash(network, &outputs)
    }

    /// A JoinMarket over `holdings` at `endpoint` on the chain whose id is
    /// `network`, through the production constructor: the total is the
    /// floor of the holdings, the credit is the total, the slot is the
    /// identity key's. The post (wire `post_kind` 5) commits
    /// [`Self::receipt_key`] and registers [`Self::exit_outputs`], as a
    /// wallet's does.
    #[must_use]
    pub fn join(
        &self,
        holdings: HoldingsDescriptor,
        endpoint: [u8; 32],
        network: &NetworkId,
    ) -> PostedBond<'_> {
        let built = build_join_market_vin(
            self.keys.bond_post_keys(),
            holdings,
            endpoint,
            self.exit_outputs(network),
        )
        .expect("the production constructor builds the join");
        PostedBond::signed_by(
            bond_post_input(built.vin()),
            None,
            Some(built.credit_term()),
            built.vin().hybrid_public_key.clone(),
            &self.keys.custody.hybrid_sign_sk,
        )
        .drawing(&self.draw)
    }

    /// A Release of `record_bonded_total`, through the production
    /// constructor: the debit is the whole balance, the slot is
    /// `bond_spend_pk`'s and `bond_spend_sk` signs it. The spend it rides
    /// is built under the slot's release key and pays both outputs to the
    /// slot's exit keys: the outputs [`Self::join`] registered.
    #[must_use]
    pub fn release(&self, record_bonded_total: u64) -> PostedBond<'_> {
        let built = build_release_vin(self.keys.bond_post_keys(), record_bonded_total)
            .expect("the production constructor builds the release");
        PostedBond::signed_by(
            bond_post_input(built.vin()),
            Some(built.debit_term()),
            None,
            self.bond_spend(),
            &self.keys.custody.bond_spend_sk,
        )
        .drawing(&self.draw)
        .paying_exit(&self.keys.custody)
    }

    /// The Reinstate vin for `record` — the shape
    /// [`verify_reinstate_bond_post`](shekyl_archival_retention::verify_reinstate_bond_post)
    /// reads: zero money (no credit, no debit, the record's total
    /// unchanged) over exactly the holdings the record holds, under the
    /// 2026-09-20 immutable-bond ruling. No wallet constructor exists for
    /// a Reinstate (`build_reinstate_vin` is not in the builder crate;
    /// `PRINCIPAL_STAKE_LIFECYCLE.md` §5 item 2), so the harness assembles
    /// the vin through the retention crate's own constructor; when the
    /// producer lands this is the site that calls it instead. Split from
    /// [`Self::reinstate`] so a test can hand the same vin to the
    /// wallet-side verify and the fold.
    #[must_use]
    pub fn reinstate_vin(&self, record: &BondRecord) -> ArchivalBondPostVin {
        let holdings = match &record.holdings {
            Holdings::CompleteTree => complete_tree(),
            Holdings::ShardSet(held) => {
                shard_set(held.as_slice().iter().map(|h| h.shard.to_raw()).collect())
            }
        };
        ArchivalBondPostVin::reinstate(
            self.identity(),
            self.id().to_bytes(),
            holdings,
            record.bonded_total.to_raw(),
            0,
            0,
        )
    }

    /// A Reinstate of `record` ([`Self::reinstate_vin`]) riding a spend:
    /// no term on either side, the identity key in the slot — a credit
    /// arm's key (gate-4 §9.11), as the C++ `apply_archival_reinstate`'s
    /// authorizer.
    #[must_use]
    pub fn reinstate(&self, record: &BondRecord) -> PostedBond<'_> {
        PostedBond::signed_by(
            bond_post_input(&self.reinstate_vin(record)),
            None,
            None,
            self.identity(),
            &self.keys.custody.hybrid_sign_sk,
        )
        .drawing(&self.draw)
    }

    /// A Release `BondPost` with the production constructor's fields, for
    /// [`Self::post_by_hand`] to mutate — what [`Self::release`] carries,
    /// before the caller changes one thing. Through `post_by_hand` the
    /// **identity** key signs the slot where `release` signs with
    /// `bond_spend_sk`: a Release under the wrong key, which is the J13
    /// fixture (`CHAIN_RULES_SLICE_8.md` §5 row 4).
    #[must_use]
    pub fn release_post(&self, record_bonded_total: u64) -> BondPost {
        let built = build_release_vin(self.keys.bond_post_keys(), record_bonded_total)
            .expect("the production constructor builds the release");
        let Input::BondPost(post) = bond_post_input(built.vin()) else {
            unreachable!("a vin maps to a bond post");
        };
        *post
    }

    /// A post shaped by hand — for the posts no constructor emits (an
    /// unknown kind; a compact join holding nothing or a shard twice; a
    /// post whose `p_canonical_id` hint names another persona; a Release
    /// under the identity key). The identity key signs the slot; the
    /// terms are the post's own `bond_credit` / `bond_debit`, so CEN-H21
    /// balances and the refusal that fires — or the connect that should
    /// not — is the arm under test, not the balance.
    #[must_use]
    pub fn post_by_hand(&self, post: BondPost) -> PostedBond<'_> {
        let credit = (post.bond_credit != 0)
            .then(|| OutputTerm::new(AtomicUnits::from_raw(post.bond_credit)));
        let debit =
            (post.bond_debit != 0).then(|| InputTerm::new(AtomicUnits::from_raw(post.bond_debit)));
        PostedBond::signed_by(
            Input::BondPost(Box::new(post)),
            debit,
            credit,
            self.identity(),
            &self.keys.custody.hybrid_sign_sk,
        )
        .drawing(&self.draw)
    }

    /// A JoinMarket `BondPost` with the production constructor's fields,
    /// for [`Self::post_by_hand`] to mutate: what a join *would* carry for
    /// `holdings` on the chain whose id is `network`, before the caller
    /// changes one thing.
    #[must_use]
    pub fn join_post(
        &self,
        holdings: HoldingsDescriptor,
        endpoint: [u8; 32],
        network: &NetworkId,
    ) -> BondPost {
        let built = build_join_market_vin(
            self.keys.bond_post_keys(),
            holdings,
            endpoint,
            self.exit_outputs(network),
        )
        .expect("the production constructor builds the join");
        let Input::BondPost(post) = bond_post_input(built.vin()) else {
            unreachable!("a vin maps to a bond post");
        };
        *post
    }
}

/// A compact shard-set holding.
#[must_use]
pub fn shard_set(ids: Vec<u64>) -> HoldingsDescriptor {
    HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(ids).expect("distinct, under the cap"),
    }
}

/// A complete-tree holding.
#[must_use]
pub fn complete_tree() -> HoldingsDescriptor {
    HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::new(Vec::new()).expect("empty"),
    }
}

/// Seam T4 for the persona (`CHAIN_FORGE.md` §5.3). The signing seed is the
/// persona's own role: a post's slot and the identity signature come out of
/// it, and a spend's seeds do not. One seed, one signature; the signature
/// verifies under the key the production signer derives.
#[cfg(all(test, feature = "seeded-rng"))]
mod tests {
    use shekyl_crypto_pq::account::Network;
    use shekyl_crypto_pq::signature::{verify_pqc_auth, HYBRID_SCHEME_ID_ED25519_ML_DSA_65};
    use shekyl_types::SigningPayloadHash;

    use super::{complete_tree, Persona};

    #[test]
    fn a_signing_seed_fixes_the_identity_signature_and_the_bond_slot() {
        let payload = SigningPayloadHash::from_bytes([0x3c; 64]);
        let network = shekyl_network::Network::Regtest.network_id();
        let sign = |seed: [u8; 32]| {
            let persona = Persona::on(Network::Regtest, 1).with_signing_seed(&seed);
            let identity = persona.identity_signature(&payload);
            let identity_pk = persona.identity();
            let post = persona.join(complete_tree(), [0x44; 32], &network);
            let slot = post.sign_slot(&payload);
            (identity, identity_pk, slot, post.slot_pk)
        };
        let (identity, identity_pk, slot, slot_pk) = sign([7; 32]);
        let (identity_again, _, slot_again, _) = sign([7; 32]);
        let (identity_other, _, slot_other, _) = sign([8; 32]);
        assert_eq!(
            identity, identity_again,
            "one signing seed, one identity signature"
        );
        assert_eq!(slot, slot_again, "one signing seed, one bond slot");
        assert_ne!(
            identity, identity_other,
            "another signing seed, another identity signature"
        );
        assert_ne!(slot, slot_other, "another signing seed, another bond slot");
        verify_pqc_auth(
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &identity_pk,
            &identity,
            &payload,
            &network,
        )
        .expect("the identity signature verifies");
        verify_pqc_auth(
            HYBRID_SCHEME_ID_ED25519_ML_DSA_65,
            &slot_pk,
            &slot,
            &payload,
            &network,
        )
        .expect("the bond slot verifies");
        let open = Persona::on(Network::Regtest, 1).identity_signature(&payload);
        assert_ne!(
            identity, open,
            "a persona without a signing seed draws from the OS"
        );
    }
}
