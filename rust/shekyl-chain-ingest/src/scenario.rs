// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The scenario driver — a scripted chain over the production stack
//! (`CHAIN_RULES_SLICE_6.md` §5.3, RULED 2026-09-24).
//!
//! `mine(n)` builds each block the way a miner does: ask the connector
//! what the chain is ([`TemplateFacts`] — the tip, the root at the
//! connecting height, the parent's emission, the F20 window and the C2
//! median, all read on the view the validator will judge against and
//! through the validator's own definitions), price a coinbase with
//! `shekyl-block-template`, `form` it under a substrate, and `Apply` it.
//! The block that lands is one the validator admitted; everything the store
//! recorded is the verdict's; nothing here writes state a rule reads back.
//! That is what makes a chain built
//! here a **witness** rather than a fixture (`50-testing.mdc`): every rule
//! that has landed judged every block, and a rule that lands later judges
//! the same blocks again.
//!
//! # One event at a time — and what that does not cover
//!
//! Template generation is serial: a miner cannot build `h + 1` until `h`
//! is connected, because `h + 1`'s header carries the root *after* `h`
//! and its coinbase is priced at `h`'s record. The driver models that path
//! faithfully — template, form, connect, repeat — and so exercises
//! `form → validate → connect` and **deliberately not the sequencer's
//! lookahead**. Replay-with-a-trace (`pipeline::run` over a corpus) covers
//! that. Two instruments, two subjects: scenario coverage is not ingest
//! end-to-end coverage, and a test that wants the pipeline's concurrency
//! judged uses the replay.
//!
//! # What is real and what is placeholder
//!
//! Real: the template, the coinbase and its hybrid-KEM output, the
//! validator, the store, the burn fold. Under a
//! [`ProductionPow`](crate::pow::ProductionPow) the PoW is real RandomX at the fixed regtest difficulty; the default
//! [`Clocked`] over the harness longhash keeps the clock deterministic and
//! the hash free. Nothing is a placeholder any more: the curve-tree root
//! stopped being one with DRS-E3, the two medians with slice 7 commit 4,
//! and the frozen-segment count and the burn with slice 7 wave B — each
//! read through the validator's own definition on the view it judges
//! against, and the producer's ledger of what it priced (`Priced`, handed
//! to `connect` through `Composed`) went with the last of them.

#[path = "scenario_settlement_audit.rs"]
mod settlement_audit;

use shekyl_crypto_pq::TxKey;
use std::future::Future;
use std::sync::Arc;

use kameo::actor::ActorRef;
use kameo::error::SendError;
use kameo::message::Message;
use kameo::reply::Reply;
use shekyl_block_template::{
    build, EmissionOperands, MinerKeys, Template, TemplateContext, TemplateError,
};
use shekyl_chain_rules::{
    form, seed_height, Candidate, CenRow, FormAttempt, FormClaims, ReferenceClaims, RuleSet,
    StructurallyValid, Target,
};
use shekyl_chain_store::apply_policy::ApplyPolicy;
use shekyl_chain_store::store::ChainStore;
use shekyl_economics::EconomicParams;
use shekyl_harness_wallet::MinerWallet;
use shekyl_types::archival::BondRecord;
use shekyl_types::{
    BlockHash, BlockHeight, CurveTreeRoot, PCanonicalId, SectionRoot, SettlementEpoch, Timestamp,
};
use shekyl_units::AtomicUnits;
use shekyl_wire::{Block, Transaction};
use tokio::sync::Notify;

use crate::connector::{
    AltBlocksHeld, Applied, Apply, BondRecordOf, BudgetAccruingOf, ChainFacts, Connector,
    ConnectorArgs, ConnectorTask, Digest, HashAt, HeaderAt, Launched, OfferAlt, Offered,
    RefusePromotion, Reorganize, Rewind, Rewound, RootAt, RunFault, SwitchPlan, Switched,
    TableRows, TemplateFacts,
};
use crate::pow::Pow;
use crate::schedule::ChainRules;
use crate::target::TargetLedger;
use crate::test_support::{open_store, open_store_under, tmp, TestPath};

#[path = "scenario_types.rs"]
mod types;

pub use types::{
    Clocked, FreeHash, Mined, NextBlock, PoolPassage, ReorgTiming, StepOutcome, Unconnected,
    CLOCK_START,
};

/// Launch a connector whose task the caller keeps. The driver opens its
/// own writable stores, so a start fault is a driver defect.
fn launch_connector(args: ConnectorArgs) -> Launched {
    Connector::launch(args).expect("the driver's store starts a connector")
}

/// The driver. Owns the connector (and through it the store) and the
/// clock; every block it mines pays the harness miner.
pub struct Scenario<P> {
    connector: ActorRef<Connector>,
    /// The connector's ranker wake. This driver is the ranker: [`Self::asked`]
    /// drains a permit a write stored and ranks before it returns, so a
    /// rewind and a refused promotion rank the same way a connect does.
    ranked: Arc<Notify>,
    /// The connector's task, joined on [`close`](Self::close) and
    /// [`reopen`](Self::reopen) so the store it owns is dropped before the
    /// file is touched (`test_support::JoinedConnector`'s reason).
    task: Option<ConnectorTask>,
    /// How this driver's store is opened, again on [`reopen`](Self::reopen).
    opener: Box<dyn Fn(&std::path::Path) -> ChainStore + Send + Sync>,
    shard_closes: settlement_audit::ShardCloseWalk,
    substrate: Clocked<P>,
    /// The harness miner (`shekyl-harness-wallet`): the one wallet the
    /// rules fixture, the store's tests and this driver all pay, so a
    /// spend the spender builds over any of their chains is of an output
    /// the same secrets recover.
    wallet: &'static MinerWallet,
    /// The template's view of the miner, built once from the wallet's
    /// public half.
    miner: MinerKeys,
    params: EconomicParams,
    rules: ChainRules,
    next_tx_secret: u64,
    /// The headers the next target claim reads, extended as each block
    /// connects — the pipeline's ledger, filled the same way (`target`).
    targets: TargetLedger,
    /// The store the connector writes, for a reader the test builds over
    /// it (the bundle producer's fetch facts). Released with the
    /// connector, so a reopen finds the file free.
    store: Option<Arc<ChainStore>>,
    /// When set, each template draws its `0x0C` commitment from this ring,
    /// as the node's template does: the block can then be opened by the
    /// bundle producer (`SO-D12` increment 4c).
    witness: Option<Arc<shekyl_bundle_producer::WitnessRing>>,
    /// A commitment the next template carries instead, once: a test that
    /// holds the witness key and seed itself.
    next_commitment: Option<shekyl_types::archival::DrawCommitment>,
    /// The pool owner's door the connector tells of each committed write
    /// ([`ConnectorArgs::pool`]); `None` until [`Self::wire_pool`].
    pool: Option<shekyl_mempool::owner::NodeDoor>,
    /// The directory this scenario's store lives in. Last, so it drops
    /// after the store this struct holds. [`Self::close`] joins the
    /// connector; dropping the task handle detaches that task.
    path: TestPath,
}

/// Where the template counter starts on an adopted store: above any count
/// of templates a forging makes.
const ADOPTED_STORE_TX_SECRETS: u64 = 1 << 40;

/// The rules every scenario runs under: regtest at fixed difficulty one,
/// so a nonce of zero satisfies any longhash — real or free — and the
/// subject stays the chain, not the search. The driver mines its own
/// block 0, so its chain is held to no genesis pin. The bench path's
/// fixtures are chains this driver mined, so they use the same constant
/// ([`ChainRules::HARNESS_REGTEST`]).
pub(crate) const RULES: ChainRules = ChainRules::HARNESS_REGTEST;

impl Scenario<FreeHash> {
    /// A scenario over the free longhash, at a fresh store named `name`.
    pub fn open(name: &str) -> Self {
        Self::open_with(name, FreeHash)
    }
}

impl<P: Pow> Scenario<P> {
    /// Run `job` as one hashing job on `seed`, as the ingest forms a
    /// block: the driver's clock, and `seed`'s cache under a production
    /// pow. The driver has no stop, so the job is always granted.
    fn job<R>(
        &self,
        seed: BlockHash,
        job: impl for<'job> FnOnce(&crate::pow::RunJob<'job, P::Fault>) -> R,
    ) -> R {
        static NEVER_STOPS: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        self.substrate
            .run(shekyl_hasher::Class::Chain, seed, &NEVER_STOPS, job)
            .expect("the driver's hasher runs for the driver's life")
    }

    /// Send the ranked list for the store as it is now, as the service's
    /// ranker does after a write (`window::rank`), with no frontier. A
    /// free longhash ignores it. [`Self::asked`] calls this when a write
    /// woke the ranker. A test whose hasher the connector does not drive
    /// calls it itself.
    pub fn rank(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let snap = store.begin_read().expect("the driver's store reads");
        let list = crate::cache_window::ranked_on(&snap, self.rules, None)
            .unwrap_or_else(|read| panic!("the driver's store ranks: {read:?}"));
        if let Some(list) = list {
            self.substrate.rank(list);
        }
        // Always, quiet or not: no more than the cap exist (HA-R5).
        if let Some(resident) = self.substrate.resident() {
            let resident = resident.borrow();
            assert!(
                resident.caches.len() <= shekyl_hasher::CAP,
                "more caches than the cap: {resident:?}"
            );
        }
    }

    /// HA-R5 at the end of a run on a production pow: once the hasher is
    /// quiet ([`shekyl_hasher::Resident::quiet`], the core's own fact) it
    /// holds exactly the seeds the store's list names, and nothing when
    /// the store has no block. This does not rank. A write that did not
    /// wake the ranker fails here. A free longhash has no hasher, and
    /// this does nothing.
    async fn quiet_holds_the_list(&self) {
        let (Some(store), Some(resident)) = (&self.store, self.substrate.resident()) else {
            return;
        };
        let snap = store.begin_read().expect("the driver's store reads");
        let list = crate::cache_window::ranked_on(&snap, self.rules, None)
            .unwrap_or_else(|read| panic!("the driver's store ranks: {read:?}"));
        drop(snap);
        let named = crate::test_support::named_seeds(list.as_ref());
        // Bounded. A hasher that never rests fails here with what it
        // holds and this list. One that rests on the wrong seeds fails
        // the comparison below, and does not sit out the bound: the
        // ranker has already been given its writes.
        let quiet = crate::test_support::quiet_resident(resident)
            .await
            .unwrap_or_else(|unquiet| unquiet.expected(&list));
        let held = crate::test_support::held_seeds(&quiet);
        assert_eq!(
            held, named,
            "a quiet hasher holds the seeds its last list names (HA-R5); the list: {list:?}"
        );
    }

    /// A scenario over `pow`'s longhash, at a fresh store named `name`.
    pub fn open_with(name: &str, pow: P) -> Self {
        Self::open_under_with(name, pow, RULES, |path| open_store(path))
    }

    /// A scenario under `rules` rather than [`RULES`] — a levered regtest
    /// schedule, with the store opened under that schedule's pair the way
    /// the daemon opens it (`test_support::open_store_under`, `ARW-15`).
    /// The callers are the chains that need a slash deadline inside what a
    /// test can mine: slice 8's reinstate measurement
    /// (`archival_slash_tests`, the open interval only a slash writes).
    pub fn open_under(name: &str, pow: P, rules: ChainRules) -> Self {
        Self::open_under_with(name, pow, rules, move |path| {
            open_store_under(
                path,
                &rules.in_force(BlockHeight::from_raw(0)),
                ApplyPolicy::Full,
            )
        })
    }

    fn open_under_with(
        name: &str,
        pow: P,
        rules: ChainRules,
        store: impl Fn(&std::path::Path) -> ChainStore + Send + Sync + 'static,
    ) -> Self {
        let path = tmp(name);
        let opened: Arc<ChainStore> = store(path.path()).into();
        let ranked = Arc::new(Notify::new());
        let Launched {
            actor: connector,
            task,
        } = launch_connector(ConnectorArgs {
            store: Arc::clone(&opened),
            rules,
            bundle_queued: None,
            ranked: Some(Arc::clone(&ranked)),
            pool: None,
        });
        Self {
            connector,
            ranked,
            task: Some(task),
            opener: Box::new(store),
            shard_closes: settlement_audit::ShardCloseWalk::default(),
            substrate: Clocked::new(pow),
            wallet: MinerWallet::harness(),
            miner: {
                let recipient = MinerWallet::harness().recipient();
                MinerKeys {
                    spend_public: recipient.spend_public,
                    x25519_pk: recipient.x25519_pk,
                    ml_kem_ek: recipient.ml_kem_ek.clone(),
                    claim_anchor: recipient.claim_anchor,
                }
            },
            params: shekyl_economics::economic_params().clone(),
            rules,
            next_tx_secret: 1,
            targets: TargetLedger::new(),
            store: Some(opened),
            witness: None,
            next_commitment: None,
            pool: None,
            path,
        }
    }

    /// The next template carries `commitment` as its `0x0C`, once.
    pub fn commit_next(&mut self, commitment: shekyl_types::archival::DrawCommitment) {
        self.next_commitment = Some(commitment);
    }

    /// Draw every later template's commitment from `witness`.
    pub fn draw_from(&mut self, witness: Arc<shekyl_bundle_producer::WitnessRing>) {
        self.witness = Some(witness);
    }

    /// The store the connector writes.
    ///
    /// # Panics
    ///
    /// Between a stop and a start of the connector, which only
    /// [`reopen`](Self::reopen) makes, and it starts it again.
    pub fn store(&self) -> Arc<ChainStore> {
        Arc::clone(self.store.as_ref().expect("the connector's store is open"))
    }

    /// The rules this chain is judged by.
    pub fn rules(&self) -> ChainRules {
        self.rules
    }

    /// The connector, for a test that wants to ask it something directly.
    ///
    /// A write through this reference wakes the ranker and does not rank
    /// by itself. The next scenario ask drains that wake. Call [`Self::rank`]
    /// before reading residency when nothing else will ask.
    pub const fn connector(&self) -> &ActorRef<Connector> {
        &self.connector
    }

    /// Ask the connector, then rank when that ask woke the ranker.
    ///
    /// The reply is the actor's, unchanged: a [`Result`](Result) reply is
    /// the handler's `Ok`, and a mailbox failure is the [`SendError`]. The
    /// connector stores a wake before `ask` returns, so the poll sees a
    /// write that already happened and does not wait. A read stores none.
    /// A write made through [`Self::connector`] leaves its permit here, and
    /// this ranks the store as it stands now.
    async fn asked<M>(
        &self,
        msg: M,
    ) -> Result<
        <<Connector as Message<M>>::Reply as Reply>::Ok,
        SendError<M, <<Connector as Message<M>>::Reply as Reply>::Error>,
    >
    where
        Connector: Message<M>,
        M: Send + 'static,
        <Connector as Message<M>>::Reply: Reply,
    {
        let reply = self.connector.ask(msg).await;
        self.rank_if_woken();
        reply
    }

    /// Rank when the connector has stored a wake since the last drain.
    fn rank_if_woken(&self) {
        let mut pending = std::pin::pin!(self.ranked.notified());
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        if std::pin::Pin::as_mut(&mut pending).poll(&mut cx).is_ready() {
            self.rank();
        }
    }

    /// The miner every block of this scenario pays, secrets included.
    pub const fn wallet(&self) -> &'static MinerWallet {
        self.wallet
    }

    /// What the chain is now, as the producer reads it.
    pub async fn facts(&self) -> Result<ChainFacts, RunFault> {
        self.asked(TemplateFacts).await.map_err(handler_error)
    }

    /// Mine `n` empty blocks; every one must land.
    pub async fn mine(&mut self, n: u64) -> Vec<Mined> {
        let mut mined = Vec::with_capacity(usize::try_from(n).expect("fits"));
        for _ in 0..n {
            mined.push(
                self.mine_listing(Vec::new())
                    .await
                    .unwrap_or_else(|outcome| panic!("an empty block always lands: {outcome}")),
            );
        }
        mined
    }

    /// Build the next block listing `listed`, form it, and apply it.
    /// A refusal is returned, not panicked: some scenarios ask for one.
    /// The settlement schedule this chain runs: its rules' at genesis, which
    /// a regtest schedule keeps at every height.
    pub fn settlement_schedule(&self) -> shekyl_chain_rules::SettlementSchedule {
        self.rules.in_force(BlockHeight::ZERO).settlement_schedule()
    }

    pub async fn mine_listing(&mut self, listed: Vec<Transaction>) -> Result<Mined, StepOutcome> {
        let next = self.next_template(listed).await?;
        self.connect_template(next).await
    }

    /// The next block's template listing `listed`, with the seed and the
    /// target the producer claims for it — what a miner is handed. Its
    /// nonce is the template's; [`connect_template`](Self::connect_template)
    /// connects whatever block the caller puts back in it.
    pub async fn next_template(
        &mut self,
        listed: Vec<Transaction>,
    ) -> Result<NextBlock, StepOutcome> {
        let facts = self.facts().await.map_err(StepOutcome::Connector)?;
        let now = self.substrate.tick();
        let template = self
            .template(&facts, now, &listed)
            .map_err(StepOutcome::Template)?;
        let height = facts.connecting;
        let (seed, target) = self.claimed_seed_and_target(height).await?;
        Ok(NextBlock {
            height,
            template,
            seed,
            target,
        })
    }

    /// Form `next`'s block and apply it: the connector's own door, the way
    /// [`mine_listing`](Self::mine_listing) applies what it built.
    pub async fn connect_template(&mut self, next: NextBlock) -> Result<Mined, StepOutcome> {
        let (height, formed, kept) = self.form_next(next)?;
        let applied = self.apply_formed(height, formed).await?;
        self.mined(height, applied, kept)
    }

    /// Mine the next block listing `listed`, carrying every queued bundle
    /// inside its window as its section: the references under the root
    /// they make, and their bodies. `validate` admits them (CEN-J29
    /// through J37) and the verdict's admissions come back with the block,
    /// through `connector_bundles::ApplyAdmitting`, which reports them and
    /// takes the admitted entries out of the queue. The block template
    /// builds the same section with `fill_section` at C4.
    ///
    /// # Errors
    ///
    /// A refused block, as [`Self::mine_listing`]'s.
    pub async fn mine_admitting(
        &mut self,
        listed: Vec<Transaction>,
    ) -> Result<(Mined, Vec<shekyl_chain_rules::Admitted>), StepOutcome> {
        let next = self.next_template(listed).await?;
        self.connect_next_admitting(next).await
    }

    /// [`Self::connect_template`] carrying every queued bundle inside the
    /// block's window as its section, as [`Self::mine_admitting`] does. A
    /// block re-formed from a popped block's template carries the same
    /// section when the pop returned its bundles to the queue, so it hashes
    /// the same.
    ///
    /// # Errors
    ///
    /// A refused block, as [`Self::mine_listing`]'s.
    pub async fn connect_next_admitting(
        &mut self,
        next: NextBlock,
    ) -> Result<(Mined, Vec<shekyl_chain_rules::Admitted>), StepOutcome> {
        let section = self.queued_section(next.height);
        let (height, formed, kept) = self.form_next_carrying(next, section)?;
        let out = self
            .asked(crate::connector::ApplyAdmitting {
                height,
                formed: Ok(formed),
            })
            .await
            .map_err(handler_error)
            .map_err(StepOutcome::Connector)?;
        Ok((self.mined(height, out.applied, kept)?, out.admitted))
    }

    /// [`Self::connect_next_admitting`] carrying `section` rather than the
    /// queue's: the references and the bodies the caller hands in, the
    /// header's root set to the root they make. The block is judged by the
    /// connector's own door, so a section the queue would never have packed
    /// (a tampered bundle, CHAIN_FORGE.md `CF-R16`) meets the rules that
    /// judge a block's section at connect (CEN-J29 through J37).
    ///
    /// # Errors
    ///
    /// A refused block, as [`Self::mine_listing`]'s.
    pub async fn connect_next_carrying(
        &mut self,
        next: NextBlock,
        section: (
            Vec<shekyl_archival_retention::BundleRef>,
            Vec<shekyl_archival_retention::BundleBody>,
        ),
    ) -> Result<(Mined, Vec<shekyl_chain_rules::Admitted>), StepOutcome> {
        let (height, formed, kept) = self.form_next_carrying(next, Some(section))?;
        let out = self
            .asked(crate::connector::ApplyAdmitting {
                height,
                formed: Ok(formed),
            })
            .await
            .map_err(handler_error)
            .map_err(StepOutcome::Connector)?;
        Ok((self.mined(height, out.applied, kept)?, out.admitted))
    }

    /// The section the node's template would carry at `height`: the
    /// production [`crate::template::section`], `fill_section` over the
    /// queue on one snapshot. `None` when it packs nothing.
    fn queued_section(
        &self,
        height: BlockHeight,
    ) -> Option<(
        Vec<shekyl_archival_retention::BundleRef>,
        Vec<shekyl_archival_retention::BundleBody>,
    )> {
        let store = self.store();
        let snap = store.begin_read().expect("the scenario's store reads");
        let section = crate::template::section(&snap, height, &self.rules.in_force(height))
            .unwrap_or_else(|stop| panic!("the template's section reads: {stop:?}"))?;
        let refs = section
            .references
            .as_slice()
            .iter()
            .map(|bytes| {
                shekyl_archival_retention::BundleRef::decode(bytes).expect("a packed reference")
            })
            .collect();
        Some((refs, section.bodies))
    }

    /// Form `next`'s block. What the caller applies it through is its own.
    fn form_next(
        &mut self,
        next: NextBlock,
    ) -> Result<(BlockHeight, StructurallyValid, Formed), StepOutcome> {
        self.form_next_carrying(next, None)
    }

    /// [`Self::form_next`] for a block carrying `section`: its references
    /// and bodies, with the header's root set to the root they make before
    /// the block is hashed.
    fn form_next_carrying(
        &mut self,
        next: NextBlock,
        section: Option<(
            Vec<shekyl_archival_retention::BundleRef>,
            Vec<shekyl_archival_retention::BundleBody>,
        )>,
    ) -> Result<(BlockHeight, StructurallyValid, Formed), StepOutcome> {
        let NextBlock {
            height,
            mut template,
            seed,
            target,
        } = next;
        let (bundle_references, bundle_bodies) = match section {
            None => (None, Vec::new()),
            Some((refs, bodies)) => {
                let root = shekyl_archival_retention::section_root(&refs)
                    .expect("a queue's section is countable");
                template.block.header.section_root = shekyl_types::SectionRoot::from_bytes(root);
                let references = shekyl_types::archival::BundleReferences::new(
                    refs.iter()
                        .map(shekyl_archival_retention::BundleRef::encode)
                        .collect(),
                )
                .expect("a non-empty section");
                (Some(references), bodies)
            }
        };
        let candidate = Candidate::new(template.block.clone(), template.transactions.clone())
            .with_bundle_references(bundle_references.clone())
            .with_bundle_bodies(bundle_bodies.clone());
        let formed = self.form_at(height, candidate, seed, target)?;
        Ok((
            height,
            formed,
            Formed {
                template,
                seed,
                target,
                bundle_references,
                bundle_bodies,
            },
        ))
    }

    /// Form `candidate` at `height` under this chain's claims.
    ///
    /// Nothing the producer priced is handed to `connect`: the reward it
    /// priced is judged by F14b/F18, the burn by F17, and both are recorded
    /// from the verdict. The third claim is read off this driver's ledger
    /// (its window covers CEN-I11's). A block that lists nothing — a table
    /// genesis — claims nothing. The form is one hashing job on `seed`, as
    /// the ingest's is.
    fn form_at(
        &mut self,
        height: BlockHeight,
        candidate: Candidate,
        seed: BlockHash,
        target: Target,
    ) -> Result<StructurallyValid, StepOutcome> {
        let rule_set = self.rules.in_force(height);
        let references = match ReferenceClaims::from_headers(&self.targets, height, &candidate) {
            Ok(references) => references,
            Err(never) => match never {},
        };
        let network = self.network();
        self.job(seed, |job| {
            form(
                candidate,
                &FormClaims {
                    rule_set: &rule_set,
                    seed,
                    target,
                    references: &references,
                    network,
                },
                job,
                FormAttempt::FIRST,
            )
        })
        .expect("the driver's substrate does not fault")
        .map_err(StepOutcome::Refused)
    }

    /// Apply one formed block through the connector's door.
    async fn apply_formed(
        &self,
        height: BlockHeight,
        formed: StructurallyValid,
    ) -> Result<Applied, StepOutcome> {
        self.asked(Apply(vec![(height, Ok(formed))]))
            .await
            .map_err(handler_error)
            .map_err(StepOutcome::Connector)
    }

    /// The connected block's header joins the window the next claim reads.
    /// A refused block never does, so a later mine claims against the
    /// chain.
    fn record_header(&mut self, height: BlockHeight, block: &Block, target: Target) {
        self.targets
            .extend(height, block, target)
            .unwrap_or_else(|corrupt| panic!("the scenario's chain is consistent: {corrupt}"));
        self.targets.forget_below_window_of(height);
    }

    /// What one applied block came to, and its header in the ledger.
    fn mined(
        &mut self,
        height: BlockHeight,
        applied: crate::connector::Applied,
        kept: Formed,
    ) -> Result<Mined, StepOutcome> {
        let Formed {
            template,
            seed,
            target,
            bundle_references,
            bundle_bodies,
        } = kept;
        if let Some((_, refused)) = applied.refused {
            return Err(StepOutcome::Refused(refused));
        }
        self.record_header(height, &template.block, target);
        let (_, hash) = applied.connected[0];
        let judged_by = CenRow::ALL
            .iter()
            .copied()
            .filter(|row| applied.exercised.contains(row.as_str()))
            .collect();
        let (_, emission) = applied.emission[0];
        let (_, weights) = applied.weights[0];
        let (_, archival) = applied
            .archival
            .into_iter()
            .next()
            .expect("one connected block carries one archival delta");
        if !archival.gathers().is_empty() {
            let store = self.store();
            let snapshot = store
                .begin_read()
                .expect("read the committed settling block");
            self.shard_closes.check(&snapshot, height);
            settlement_audit::check(&snapshot, &self.rules.in_force(height), height, &archival);
        }
        Ok(Mined {
            height,
            hash,
            template,
            judged_by,
            emission,
            weights,
            archival,
            seed,
            target,
            bundle_references,
            bundle_bodies,
            pool_passage: PoolPassage::NotOffered,
        })
    }

    /// Advance the driver's clock by one block interval without mining, so
    /// two drivers that mined the same prefix build different blocks from
    /// here on — how a test makes a second branch.
    pub fn idle(&self) {
        self.substrate.tick();
    }

    /// The `following_degraded` latch, `None` while it is clear.
    /// The most recent switch deeper than the lock window, as the connector
    /// publishes it.
    pub async fn last_deep_reorg(&self) -> Option<crate::connector::DeepReorg> {
        let watch = self
            .asked(crate::connector::WatchDeepReorg)
            .await
            .expect("the deep-reorg watch");
        let held = *watch.borrow();
        held
    }

    pub async fn following_degraded(&self) -> Option<shekyl_chain_store::codec::FollowingDegraded> {
        let watch = self
            .asked(crate::connector::WatchLatch)
            .await
            .expect("the latch watch");
        let held = *watch.borrow();
        held
    }

    /// How many alternative blocks the store holds (`AltBlocksHeld`, AL6).
    pub async fn alt_blocks_held(&self) -> Result<u64, RunFault> {
        self.asked(AltBlocksHeld).await.map_err(handler_error)
    }

    /// The logical-state digest of the store (`Digest`).
    pub async fn digest(&self) -> Result<crate::trace::Digest, RunFault> {
        self.asked(Digest).await.map_err(handler_error)
    }

    /// Offer `mined` — a block another driver mined on another branch — as
    /// an alternative arrival: formed here under this driver's substrate
    /// with the seed and target its producer claimed, then [`OfferAlt`].
    /// No reference claims: the cheap tier judges headers (CEN-K4), and
    /// the proofs are verified at promotion, where the plan carries the
    /// claims ([`SwitchPlan::references_for`]).
    pub async fn offer(&self, mined: &Mined) -> Result<Offered, RunFault> {
        let formed = self
            .job(mined.seed, |job| {
                form(
                    mined.candidate(),
                    &FormClaims {
                        rule_set: &self.rules.in_force(mined.height),
                        seed: mined.seed,
                        target: mined.target,
                        references: &ReferenceClaims::EMPTY,
                        network: self.rules.trust().network(),
                    },
                    job,
                    FormAttempt::FIRST,
                )
            })
            .expect("the driver's substrate does not fault")
            .expect("a block another driver connected forms");
        self.asked(OfferAlt(formed)).await.map_err(handler_error)
    }

    /// Build the next block on `facts` without connecting it.
    ///
    /// Formed under [`ReferenceClaims::EMPTY`]: signatures and the
    /// range-proof batch run, the membership proofs do not. The header
    /// joins this driver's target ledger, so the next claim reads a block
    /// the store has never held. Nothing is applied, and the ledger is not
    /// trimmed — the header is not in the store, and a later connected
    /// claim is what bounds the window.
    pub async fn assemble_unconnected(
        &mut self,
        facts: &ChainFacts,
        listed: &[Transaction],
    ) -> Result<Unconnected, StepOutcome> {
        let now = self.substrate.tick();
        let height = facts.connecting;
        let (seed, target) = self.claimed_seed_and_target(height).await?;
        let template = self
            .template(facts, now, listed)
            .map_err(StepOutcome::Template)?;
        let candidate = Candidate::new(template.block.clone(), template.transactions.clone());
        let formed = self
            .job(seed, |job| {
                form(
                    candidate.clone(),
                    &FormClaims {
                        rule_set: &self.rules.in_force(height),
                        seed,
                        target,
                        references: &ReferenceClaims::EMPTY,
                        network: self.rules.trust().network(),
                    },
                    job,
                    FormAttempt::FIRST,
                )
            })
            .expect("the driver's substrate does not fault")
            .map_err(StepOutcome::Refused)?;
        self.targets
            .extend(height, &template.block, target)
            .unwrap_or_else(|corrupt| panic!("the scenario's chain is consistent: {corrupt}"));
        Ok(Unconnected {
            height,
            hash: formed.hash(),
            candidate,
            seed,
            target,
        })
    }

    /// Offer `block` the way [`Self::offer`] offers a connected one: formed
    /// again here under empty reference claims, then [`OfferAlt`].
    pub async fn offer_unconnected(&self, block: &Unconnected) -> Result<Offered, RunFault> {
        let formed = self
            .job(block.seed, |job| {
                form(
                    block.candidate.clone(),
                    &FormClaims {
                        rule_set: &self.rules.in_force(block.height),
                        seed: block.seed,
                        target: block.target,
                        references: &ReferenceClaims::EMPTY,
                        network: self.rules.trust().network(),
                    },
                    job,
                    FormAttempt::FIRST,
                )
            })
            .expect("the driver's substrate does not fault")
            .expect("a block assembled under empty claims forms");
        self.asked(OfferAlt(formed)).await.map_err(handler_error)
    }

    /// Carry out `plan` (DRS-E5 §2.3 step 1, then [`Reorganize`]): form the
    /// demoted blocks unless the verdict is the checkpoint's, and the alt
    /// entries from their rows' blocks, witnesses and listed bodies (the
    /// store's, AL8). A promoted block `form` refuses under the plan's claims is
    /// [`RefusePromotion`]: the failing suffix is removed and nothing is
    /// popped. A demoted block this node connected forms without claims; a
    /// refusal there is an invariant, not a verdict. After
    /// [`Switched::Done`], the header ledger drops every height above the
    /// fork, so the next claim reloads the chain this switch connected.
    pub async fn reorganize(&mut self, plan: &SwitchPlan) -> Result<Switched, RunFault> {
        self.reorganize_timed(plan)
            .await
            .map(|(switched, _)| switched)
    }

    /// [`Self::reorganize`], reporting how long the forming (step 1, the
    /// RandomX) and the [`Reorganize`] message (the judging, the closure)
    /// each took — the switch PR's cap-depth measurement. A switch that
    /// lands drops the losing branch from the header ledger
    /// ([`Self::reorganize`]).
    pub async fn reorganize_timed(
        &mut self,
        plan: &SwitchPlan,
    ) -> Result<(Switched, ReorgTiming), RunFault> {
        let started = std::time::Instant::now();
        static NEVER_STOPS: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let formed_plan = match crate::plan_form::form_plan(
            plan,
            self.rules,
            &self.substrate,
            &NEVER_STOPS,
        ) {
            Ok(formed) => formed,
            Err(crate::plan_form::PlanStop::Stopped) => {
                unreachable!("the driver has no stop")
            }
            Err(crate::plan_form::PlanStop::Substrate(fault)) => {
                panic!("the driver's substrate does not fault: {fault:?}")
            }
            Err(crate::plan_form::PlanStop::Refused(refusal)) => {
                let formed = started.elapsed();
                if refusal.demoted {
                    let (hash, refused) = (refusal.hash, refusal.refused);
                    panic!(
                        "a demoted block this node connected forms without reference claims: {refused} ({hash:?})"
                    );
                }
                let started = std::time::Instant::now();
                let switched = self
                    .asked(RefusePromotion {
                        tip: plan.tip,
                        alt_tip: plan.alt_tip,
                        hash: refusal.hash,
                        refused: refusal.refused,
                    })
                    .await
                    .map_err(handler_error)?;
                return Ok((
                    switched,
                    ReorgTiming {
                        form: formed,
                        switch: started.elapsed(),
                    },
                ));
            }
        };
        let crate::plan_form::FormedPlan { demoted, promoted } = formed_plan;
        let formed = started.elapsed();
        let started = std::time::Instant::now();
        let switched = self
            .asked(Reorganize {
                tip: plan.tip,
                alt_tip: plan.alt_tip,
                demoted,
                promoted,
            })
            .await
            .map_err(handler_error)?;
        if let Switched::Done(_) = &switched {
            // The ledger still holds the losing branch above the fork. A
            // later claim reloads only the heights it lacks, so those
            // headers have to leave before the next block is priced against
            // this chain. The seed is read from the store at each mine;
            // there is no seed ledger to drop. A refusal, the cap, or the
            // floor leaves the chain where it was, and the ledger with it.
            self.targets.rewind_to(plan.root.height);
        }
        Ok((
            switched,
            ReorgTiming {
                form: formed,
                switch: started.elapsed(),
            },
        ))
    }

    /// Pop the chain back to `to`.
    pub async fn rewind_to(&mut self, to: BlockHeight) -> Result<Rewound, RunFault> {
        self.targets.rewind_to(to);
        self.asked(Rewind { to }).await.map_err(handler_error)
    }

    /// The block's identity at `height`, if recorded.
    pub async fn hash_at(&self, height: BlockHeight) -> Result<Option<BlockHash>, RunFault> {
        self.asked(HashAt { height }).await.map_err(handler_error)
    }

    /// The store's curve-tree root going into `height` (`RootAt`).
    pub async fn root_at(&self, height: BlockHeight) -> Result<Option<CurveTreeRoot>, RunFault> {
        self.asked(RootAt { height }).await.map_err(handler_error)
    }

    /// `persona`'s bond record as the store holds it (`BondRecordOf`).
    pub async fn bond_record(&self, persona: PCanonicalId) -> Result<Option<BondRecord>, RunFault> {
        self.asked(BondRecordOf { persona })
            .await
            .map_err(handler_error)
    }

    /// `epoch`'s accruing budget as the store holds it (`BudgetAccruingOf`).
    pub async fn budget_accruing(
        &self,
        epoch: SettlementEpoch,
    ) -> Result<Option<AtomicUnits>, RunFault> {
        self.asked(BudgetAccruingOf { epoch })
            .await
            .map_err(handler_error)
    }

    /// Stop the connector and join its task, so the store it owns is dropped
    /// before the file is opened again ([`Self::reopen`], [`Self::with_store`]).
    async fn stop_connector(&mut self) {
        let _already_stopped = self.connector.stop_gracefully().await.is_err();
        if let Some(task) = self.task.take() {
            drop(task.await.expect("the connector task joins"));
        }
        self.store = None;
    }

    /// A fresh connector over the store at [`Self`]'s path, under the same rules.
    fn start_connector(&mut self) {
        let opened: Arc<ChainStore> = (self.opener)(self.path.path()).into();
        self.connector_over(opened);
    }

    /// A connector over `store`, under the same rules, telling the wired
    /// pool's owner of each committed write.
    fn connector_over(&mut self, store: Arc<ChainStore>) {
        let Launched {
            actor: connector,
            task,
        } = launch_connector(ConnectorArgs {
            store: Arc::clone(&store),
            rules: self.rules,
            bundle_queued: None,
            ranked: Some(Arc::clone(&self.ranked)),
            pool: self.pool.clone(),
        });
        self.task = Some(task);
        self.connector = connector;
        self.store = Some(store);
    }

    /// Restart the connector over the same store, telling `pool` what each
    /// committed write does to the tip, as the node's service wires it
    /// ([`ConnectorArgs::pool`]): for a test that drives the pool's owner
    /// itself. `None` unwires it. The store stays open across the restart,
    /// as the owner over it holds it too.
    pub async fn wire_pool(&mut self, pool: Option<shekyl_mempool::owner::NodeDoor>) {
        let store = self.store();
        self.stop_connector().await;
        self.pool = pool;
        self.connector_over(store);
    }

    /// Space the next blocks `seconds` apart instead of the DAA's target:
    /// a chain mined faster or slower than its difficulty asks.
    pub fn space_blocks(&self, seconds: core::num::NonZeroU64) {
        self.substrate.set_interval(seconds);
    }

    /// Stop the connector and start it again over the same store under
    /// `rules`: the chain so far, continued under another rule set (a
    /// window built at a fixed difficulty, then judged by LWMA-1).
    pub async fn continue_under(&mut self, rules: ChainRules) {
        self.stop_connector().await;
        self.rules = rules;
        self.start_connector();
    }

    /// Stop the connector, release the store, remove the file. On a
    /// production pow, first hold the hasher to HA-R5. The writes ranked
    /// it; this checks that they did, and does not send the list again.
    pub async fn close(mut self) {
        self.quiet_holds_the_list().await;
        self.stop_connector().await;
    }

    /// Stop the connector and release the store, run `edit` on the file —
    /// a test's out-of-band change, made where no writer is live — and
    /// start a fresh connector over the reopened store. The clock, the
    /// wallet and the template counter carry over.
    pub async fn reopen(&mut self, edit: impl FnOnce(&std::path::Path)) {
        self.stop_connector().await;
        edit(self.path.path());
        self.start_connector();
    }

    /// Reopen a scenario with the supplied operator retention for a branch test.
    #[cfg(test)]
    pub(crate) async fn retain_undo(&mut self, retention: shekyl_types::BlockCount) {
        let rules = self.rules.in_force(BlockHeight::ZERO);
        let horizons = shekyl_chain_store::store::Horizons::new(
            rules.settlement_schedule().blocks(),
            retention,
            rules.reorg_cap(),
        )
        .expect("the scenario's retention is inside its epoch");
        self.stop_connector().await;
        self.opener = Box::new(move |path| {
            ChainStore::with_horizons(path, ApplyPolicy::Full, horizons)
                .expect("reopen with test retention")
        });
        self.start_connector();
    }

    /// Continue this driver on a store `place` writes over its file: a
    /// snapshot's copy (`crate::snapshot`). The clock moves to the tip's
    /// time, and the template counter past any a forging used, so a coinbase
    /// mined here never repeats a key the snapshot's chain paid.
    pub async fn adopt_store(
        &mut self,
        place: impl FnOnce(&std::path::Path),
        tip_timestamp: Timestamp,
    ) {
        self.reopen(place).await;
        self.substrate.set_now(tip_timestamp);
        self.next_tx_secret = ADOPTED_STORE_TX_SECRETS;
    }

    /// A sibling of the block `facts` is for: the template listing `listed`
    /// at `now`, built as this driver builds its own and taking the next
    /// counter, with its commitment the counter's (no witness draw), and
    /// not connected. The chain forge's control beside a measured block:
    /// the same parent, the same bodies, no section (`CHAIN_FORGE.md`
    /// `CF-7`).
    ///
    /// # Errors
    ///
    /// [`TemplateError`]: the production builder's refusal.
    pub fn sibling_template(
        &mut self,
        facts: &ChainFacts,
        now: Timestamp,
        listed: &[Transaction],
    ) -> Result<Template, TemplateError> {
        let counter = self.next_tx_secret;
        self.next_tx_secret += 1;
        build_template(
            self.rules,
            &self.params,
            &self.miner,
            counter,
            facts,
            now,
            listed,
            None,
        )
    }

    /// Continue the template counter after `tip`, the counter the adopted
    /// chain's tip was built with: a forging resumed from a snapshot of its
    /// own chain mines the blocks a forging from genesis mines from there
    /// (`CHAIN_FORGE.md` `CF-7`). Only such a forging calls it; any other
    /// adopted store keeps [`Self::adopt_store`]'s counter, above every
    /// one its chain used.
    pub fn continue_templates_after(&mut self, tip: u64) {
        self.next_tx_secret = tip + 1;
    }

    /// Every table of the store as stored bytes (`TableRows`), for a
    /// differential against another driver's store.
    pub async fn table_rows(
        &self,
    ) -> Result<
        std::collections::BTreeMap<&'static str, shekyl_chain_store::store::RawRows>,
        RunFault,
    > {
        self.asked(TableRows).await.map_err(handler_error)
    }

    /// The seed and target an honest producer claims for `height`.
    ///
    /// The seed is the identity at the seed height, or the null hash below
    /// the first epoch (CEN-D3). The target is the validator's derivation
    /// over the headers below `height`, the store answering what the ledger
    /// lacks (`target` module docs).
    async fn claimed_seed_and_target(
        &mut self,
        height: BlockHeight,
    ) -> Result<(BlockHash, Target), StepOutcome> {
        let seed = match seed_height(height) {
            None => BlockHash::NULL,
            Some(at) => self
                .asked(HashAt { height: at })
                .await
                .map_err(handler_error)
                .map_err(StepOutcome::Connector)?
                .expect("the seed height is below the tip"),
        };
        let rule_set = self.rules.in_force(height);
        for at in self.targets.missing_for(height) {
            let record = self
                .asked(HeaderAt { height: at })
                .await
                .map_err(handler_error)
                .map_err(StepOutcome::Connector)?
                .expect("the window is below the tip");
            self.targets.record(at, record);
        }
        let target = self
            .targets
            .claim(height, &rule_set)
            .unwrap_or_else(|corrupt| panic!("the scenario's chain is consistent: {corrupt}"));
        Ok((seed, target))
    }

    /// The template for `facts`, listing `listed`, at clock `now`.
    fn template(
        &mut self,
        facts: &ChainFacts,
        now: Timestamp,
        listed: &[Transaction],
    ) -> Result<Template, TemplateError> {
        let counter = self.next_tx_secret;
        self.next_tx_secret += 1;
        let drawn = self.next_commitment.take().or_else(|| {
            self.witness.as_ref().map(|witness| {
                witness
                    .draw(facts.connecting)
                    .expect("the OS draws a witness key and seed")
            })
        });
        build_template(
            self.rules,
            &self.params,
            &self.miner,
            counter,
            facts,
            now,
            listed,
            drawn,
        )
    }
}

/// What a formed block keeps for its [`Mined`] after it is applied.
struct Formed {
    template: Template,
    seed: BlockHash,
    target: Target,
    bundle_references: Option<shekyl_types::archival::BundleReferences>,
    bundle_bodies: Vec<shekyl_archival_retention::BundleBody>,
}

/// The scenario's template for `facts`, listing `listed`, at clock `now`:
/// the production builder over the harness miner, with the coinbase secret
/// taken from `counter` so two templates never share it. The draw
/// commitment is `drawn` when the scenario draws from a witness ring
/// ([`Scenario::draw_from`]): the block is then one the bundle producer can
/// open. Otherwise it is taken from `counter` too, and nothing opens it:
/// the driver holds no witness key or seed for it, so the block's draws are
/// never revealed.
#[allow(clippy::too_many_arguments)] // the template's operands, and the commitment it may take
pub fn build_template(
    rules: ChainRules,
    params: &EconomicParams,
    miner: &MinerKeys,
    counter: u64,
    facts: &ChainFacts,
    now: Timestamp,
    listed: &[Transaction],
    drawn: Option<shekyl_types::archival::DrawCommitment>,
) -> Result<Template, TemplateError> {
    // The coinbase's key, pinned per block by the driver's counter.
    let mut pinned = [0u8; 32];
    pinned[..8].copy_from_slice(&counter.to_le_bytes());
    let tx_key = TxKey::seeded(pinned);
    let mut commitment = *shekyl_wire::tx_extra::CONFORMING_DRAW_COMMITMENT.as_bytes();
    commitment[..8].copy_from_slice(&counter.to_le_bytes());
    if let Some(drawn) = drawn {
        commitment = *drawn.as_bytes();
    }
    let rule_set: RuleSet = rules.in_force(facts.connecting);
    build(&TemplateContext {
        height: facts.connecting,
        previous: facts.previous,
        curve_tree_root: facts.curve_tree_root,
        // The driver's blocks admit no bundle until the template fills a
        // section (the switch's C4), so every template commits the empty
        // section's root, the root CEN-J29 compares a block with no
        // references against.
        section_root: SectionRoot::from_bytes(shekyl_archival_retention::empty_section_root()),
        major_version: rule_set.header_major_version(),
        now,
        median_timestamp: facts.median_timestamp,
        unlock_window: rule_set.mined_money_unlock_window(),
        emission: EmissionOperands {
            already_generated_coins: facts.parent_coins_generated,
            total_burned: facts.total_burned,
            // CEN-G6b: the effective median the validator will judge
            // this block's weight against, read on the same view.
            median_weight: facts.medians.effective_median.to_raw(),
            tx_volume: facts.tx_volume,
            // CEN-F17's `n`, as the validator reads it: the shards the
            // parent chain has closed, read on the same view by the
            // validator's own definition.
            closed_shards: facts.closed_shards,
        },
        params,
        miner,
        tx_key: &tx_key,
        extra_nonce: [0; shekyl_wire::tx_extra::COINBASE_NONCE_BYTES],
        draw_commitment: shekyl_wire::tx_extra::DrawCommitment::from_bytes(commitment),
        listed,
    })
}

/// The reply error's handler arm, or a panic on a transport failure — the
/// actor is in-process and a dead mailbox is a test-harness defect.
fn handler_error<M>(e: kameo::error::SendError<M, RunFault>) -> RunFault {
    match e {
        kameo::error::SendError::HandlerError(fault) => fault,
        other => panic!("connector mailbox: {other}"),
    }
}

#[path = "scenario_pool.rs"]
mod pool;
pub use pool::{ListingFault, PoolRefused};

/// The chain that carries a network's identity: regtest's table genesis as
/// block 0, its miner and its id (`CHAIN_FORGE.md` §6, `CF-1a`).
#[path = "scenario_genesis.rs"]
mod genesis;

#[cfg(test)]
#[path = "scenario_tests.rs"]
mod scenario_tests;

/// The identity test's four locks on a chain carrying regtest's identity
/// (`CHAIN_FORGE.md` §6).
#[cfg(test)]
#[path = "scenario_identity_tests.rs"]
mod scenario_identity_tests;
