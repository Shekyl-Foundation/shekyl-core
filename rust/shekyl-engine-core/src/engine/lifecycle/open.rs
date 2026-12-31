// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Create and open entry points for [`Engine<SoloSigner>`](crate::engine::Engine).

use std::path::Path;

use shekyl_address::Network;
use shekyl_crypto_pq::account::{account_from_seed, rederive_account};
use shekyl_crypto_pq::tx_key_store::TxKeyStoreKeys;
use shekyl_crypto_pq::wallet_envelope::{CapabilityContent, EXPECTED_CLASSICAL_ADDRESS_BYTES};
use shekyl_engine_file::paths::txkeys_path_from;
use shekyl_engine_file::tx_key_store::{Leftover, TxKeyStoreFile};
use shekyl_engine_file::{
    CreateParams as FileCreateParams, OpenOutcome, SafetyOverrides, WalletFile,
};
use shekyl_engine_state::{LedgerIndexes, WalletLedger};
use shekyl_types::BlockHeight;

use crate::engine::error::{KeyError, OpenError};
use crate::engine::stake_engine::PSlot;
use crate::engine::{Capability, DaemonClient, Engine, SoloSigner};

use super::support::{
    check_address_derivation, check_spend_key, is_default_overrides, map_wallet_file_error,
    rederivation_failure_detail,
};
use super::{CapabilityInput, Credentials, EngineCreateParams, OpenedEngine, StakeIntent};

impl Engine<SoloSigner> {
    /// Create a fresh V3.0 wallet pair on disk and return the open
    /// handle.
    ///
    /// On success, the returned wallet is ready for refresh: the file
    /// envelope, the derived [`AllKeysBlob`](shekyl_crypto_pq::account::AllKeysBlob), an empty
    /// [`WalletLedger`], a freshly-rebuilt [`LedgerIndexes`], the
    /// caller-supplied preferences, and the daemon client are all in
    /// place.
    ///
    /// # Capability
    ///
    /// [`CapabilityInput`] has only the FULL arm — the only capability
    /// (rule 23; decision log 2026-09-07).
    ///
    /// # Errors
    ///
    /// - [`OpenError::DerivationSelfCheckFailed`] when this binary fails its
    ///   address-derivation self-check. Nothing has been derived or written.
    /// - [`OpenError::Io`] for filesystem / envelope failures
    ///   (including the keys-file-already-exists case).
    /// - [`OpenError::Key`] for re-derivation failures (envelope's
    ///   own `expected_classical_address` cross-check).
    pub fn create(params: EngineCreateParams<'_>, daemon: DaemonClient) -> Result<Self, OpenError> {
        check_address_derivation()?;

        let EngineCreateParams {
            base_path,
            credentials,
            network,
            capability,
            creation_timestamp,
            restore_height_hint,
            kdf,
            overrides,
        } = params;

        let CapabilityInput::Full { seed } = capability;

        // Derive the AllKeysBlob first so we can compute the
        // expected_classical_address that the wallet-file's AAD
        // commits to. The envelope cross-checks this on every open,
        // so getting it right here is load-bearing.
        let (master_seed_64, blob) = account_from_seed(seed, network).map_err(|e| {
            OpenError::Key(KeyError::Primitive {
                detail: rederivation_failure_detail(&e),
            })
        })?;
        // Before the wallet file exists: a refused key leaves nothing
        // behind, and only checked keys reach `assemble`.
        let blob = check_spend_key(blob)?;

        // The keys of the wallet's sends are sealed under keys derived from
        // the seed and the network, derived once here (rule 30) and moved
        // into the key owner. A transaction-key file already under this
        // name is kept only when it is this wallet's: a restore from the
        // seed then proves the sends it holds. Any other refuses the create
        // and is named, never deleted or renamed (Rick, 2026-12-29).
        let tx_key_store = TxKeyStoreKeys::derive(&master_seed_64, network);
        match TxKeyStoreFile::leftover(&txkeys_path_from(base_path), &tx_key_store) {
            Ok(Leftover::None) => {}
            Ok(Leftover::ThisWallets) => tracing::info!(
                file = "tx-keys",
                "a transaction-key file of this wallet's seed is kept: the sends it holds \
                 can be proven"
            ),
            Err(cause) => return Err(OpenError::TxKeysLeftover { cause }),
        }

        // The envelope stores (and AAD-commits, and KEK-binds) the 65-byte
        // `version ‖ spend ‖ view` PREFIX of the classical bytes — the
        // `msg_sign_pk` tail is deterministic from the same seed and adds
        // no mismatch-detection power, and keeping the stored bytes
        // prefix-shaped kept every pre-layout wallet file openable.
        let mut expected_classical_address = [0u8; EXPECTED_CLASSICAL_ADDRESS_BYTES];
        expected_classical_address.copy_from_slice(
            &blob.keys().classical_address_bytes[..EXPECTED_CLASSICAL_ADDRESS_BYTES],
        );

        let mut initial_ledger = WalletLedger::empty();
        if restore_height_hint > 0 {
            initial_ledger.sync_state.restore_from_height =
                BlockHeight::from_raw(u64::from(restore_height_hint));
        }
        let cap_content = CapabilityContent::Full { seed };

        let file_params = FileCreateParams {
            base_path,
            password: credentials.password(),
            network,
            capability: &cap_content,
            creation_timestamp,
            restore_height_hint,
            expected_classical_address: &expected_classical_address,
            kdf,
            initial_ledger: &initial_ledger,
        };

        let mut file =
            WalletFile::create(&file_params).map_err(|e| map_wallet_file_error(e, network))?;

        // The `WalletFile::create` provisioning path doesn't accept
        // overrides directly — the handle starts with `none()`. Apply
        // the caller's overrides by re-opening… no: `create` returns
        // a handle ready for use. Overrides are session-state, and
        // the create path is provisioning. Persist the requested
        // override profile for the immediate post-create session by
        // discarding the create handle and reopening once with the
        // overrides applied.
        //
        // (`WalletFile::create` internally uses `SafetyOverrides::none`
        // and there is no public mutator. The reopen pays one extra
        // Argon2id pass on the create path, which is fine: create is
        // a once-per-wallet operation.)
        if !is_default_overrides(&overrides) {
            // Drop the create-time handle so the advisory lock is
            // released; reopen will reacquire under the same OFD
            // semantics.
            drop(file);
            let (reopened, _outcome) =
                WalletFile::open(base_path, credentials.password(), network, overrides)
                    .map_err(|e| map_wallet_file_error(e, network))?;
            file = reopened;
        }

        let indexes = LedgerIndexes::rebuild_from_ledger(&initial_ledger.ledger);

        Self::assemble(
            file,
            blob,
            &master_seed_64,
            tx_key_store,
            initial_ledger,
            indexes,
            daemon,
            network,
            Capability::Full,
            // SA-R1-d: first-stake is a credentialed post-create `stake` call,
            // never a create-time flag.
            None,
        )
    }

    /// Open an existing FULL-capability wallet.
    ///
    /// # Errors
    ///
    /// - [`OpenError::IncorrectPassword`] when the envelope refuses
    ///   the password.
    /// - [`OpenError::NetworkMismatch`] when the wallet file declares
    ///   a different network from `network`.
    /// - [`OpenError::Io`] for any other wallet-file failure — including
    ///   a file bearing a non-FULL capability byte, which the envelope
    ///   layer refuses at open (FULL is the only capability, rule 23).
    /// - [`OpenError::Key`] for re-derivation failures including the
    ///   public-bytes cross-check against the envelope's
    ///   `expected_classical_address`.
    pub fn open_full(
        base_path: &Path,
        credentials: &Credentials<'_>,
        network: Network,
        daemon: DaemonClient,
        overrides: SafetyOverrides,
    ) -> Result<OpenedEngine<SoloSigner>, OpenError> {
        Self::open_full_inner(base_path, credentials, network, daemon, overrides, None)
    }

    /// [`Self::open_full`] carrying a transient [`StakeIntent`]
    /// (SA-R1-a, `ARCHIVAL_STAKE_ACTIVATION_PLAN.md` §5.6/§5.7): the
    /// StakeEngine spawns for `{slot} ∪ lookahead` even though
    /// `staking_enabled` is still false, so `stake` has an
    /// actor to derive, scan and assemble against. The intent exists only as this
    /// call parameter — it is never persisted, and the sole production
    /// caller is the credentialed `stake` RPC's open-with-intent (the
    /// firewall pin: a sticky intent would derive personas for a
    /// non-staker).
    pub fn open_full_with_stake_intent(
        base_path: &Path,
        credentials: &Credentials<'_>,
        network: Network,
        daemon: DaemonClient,
        overrides: SafetyOverrides,
        intent_slot: u32,
    ) -> Result<OpenedEngine<SoloSigner>, OpenError> {
        Self::open_full_inner(
            base_path,
            credentials,
            network,
            daemon,
            overrides,
            Some(StakeIntent::for_slot(PSlot::from_raw(intent_slot))),
        )
    }

    fn open_full_inner(
        base_path: &Path,
        credentials: &Credentials<'_>,
        network: Network,
        daemon: DaemonClient,
        overrides: SafetyOverrides,
        stake_intent: Option<StakeIntent>,
    ) -> Result<OpenedEngine<SoloSigner>, OpenError> {
        check_address_derivation()?;

        let (file, outcome) =
            WalletFile::open(base_path, credentials.password(), network, overrides)
                .map_err(|e| map_wallet_file_error(e, network))?;

        // Capability is FULL by construction: the envelope refuses any
        // other byte at open, and `WalletFile::capability()` is the typed
        // proof. Read it through the accessor so the parse boundary stays
        // exercised.
        let capability = file.capability();
        debug_assert_eq!(capability, Capability::Full);

        // Pull the seed out of the FULL-mode envelope and re-derive
        // every key. This is the load-bearing step: the
        // re-derived bytes must match the AAD-committed
        // `expected_classical_address` or we refuse loudly.
        let inputs = file.extract_rederivation_inputs();

        let blob = rederive_account(&inputs.master_seed_64, network).map_err(|e| {
            OpenError::Key(KeyError::Primitive {
                detail: rederivation_failure_detail(&e),
            })
        })?;

        // Public-bytes cross-check: the envelope's AAD commits to the
        // 65-byte `version ‖ spend ‖ view` classical PREFIX; rederive must
        // produce the same. Prefix-only by design (see the create path):
        // the `msg_sign_pk` tail is deterministic from the same seed, so
        // the prefix detects a seed/file mismatch at full strength.
        if blob.classical_address_bytes[..EXPECTED_CLASSICAL_ADDRESS_BYTES]
            != *file.expected_classical_address()
        {
            return Err(OpenError::Key(KeyError::PublicBytesMismatch));
        }
        let blob = check_spend_key(blob)?;

        let (ledger, restored_from) = match outcome {
            OpenOutcome::StateLoaded(ledger) => (ledger, None),
            OpenOutcome::StateLost {
                ledger,
                restore_from_height,
            } => (ledger, Some(restore_from_height)),
        };
        let indexes = LedgerIndexes::rebuild_from_ledger(&ledger.ledger);

        let wallet = Self::assemble(
            file,
            blob,
            &inputs.master_seed_64,
            TxKeyStoreKeys::derive(&inputs.master_seed_64, network),
            ledger,
            indexes,
            daemon,
            network,
            capability,
            stake_intent,
        )?;

        Ok(match restored_from {
            None => OpenedEngine::Loaded(wallet),
            Some(from_height) => OpenedEngine::Restored {
                wallet,
                from_height,
            },
        })
    }
}
