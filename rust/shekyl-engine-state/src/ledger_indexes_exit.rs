// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The exit outputs' key-image index.
//!
//! Exit outputs live in [`LedgerBlock::exit_transfers`](crate::LedgerBlock::exit_transfers),
//! apart from the wallet's own transfers, because every reader of that
//! list assumes the wallet's own keys. Their key images are this index.
//! Marking one spent, clearing that mark, and rewinding a confirmation
//! go through [`TransferDetails`](crate::TransferDetails)'s spend methods,
//! the same ones the wallet's own index uses.

use tracing::warn;

use super::LedgerIndexes;
use crate::ledger_block::{ExitTransfer, LedgerBlock};

impl LedgerIndexes {
    /// Rebuild the exit outputs' key-image index from the ledger.
    pub(super) fn index_exit_transfers(&mut self, ledger: &LedgerBlock) {
        self.exit_key_images.clear();
        for (idx, exit) in ledger.exit_transfers.iter().enumerate() {
            if let Some(key_image) = exit.details.key_image {
                self.exit_key_images.insert(key_image, idx);
            }
        }
    }

    /// Add the outputs one release paid to a slot's exit keys.
    ///
    /// Call it for a release in a block before that block's
    /// [`Self::ingest_block`](LedgerIndexes::ingest_block), which moves the
    /// tip. A row is identified by its transaction and its place in it, so
    /// a release offered twice adds nothing the second time. A row with no
    /// key image is refused: an exit output is spent by its key image and
    /// by nothing else. A row whose record differs
    /// ([`TransferDetails::record_differs`](crate::TransferDetails::record_differs))
    /// is logged at warn when it is added, with its slot and transaction.
    ///
    /// Returns how many rows were added.
    pub fn ingest_exit_transfers(
        &mut self,
        ledger: &mut LedgerBlock,
        transfers: Vec<ExitTransfer>,
    ) -> usize {
        let mut added = 0;
        for exit in transfers {
            let Some(key_image) = exit.details.key_image else {
                warn!(
                    tx = hex::encode(exit.details.tx_hash),
                    "exit output with no key image -- skipping"
                );
                continue;
            };
            let held = ledger.exit_transfers.iter().any(|row| {
                row.details.tx_hash == exit.details.tx_hash
                    && row.details.internal_output_index == exit.details.internal_output_index
            });
            if held || self.exit_key_images.contains_key(&key_image) {
                continue;
            }
            if exit.details.record_differs() {
                // Said once, when the row joins the ledger: a release
                // offered again adds no row and says nothing.
                warn!(
                    slot = exit.slot,
                    tx = hex::encode(exit.details.tx_hash),
                    output = exit.details.internal_output_index.to_raw(),
                    "the release paid this slot's exit keys with a record that is not the slot's; \
                     the output is kept, stays spendable and is marked to be moved"
                );
            }
            self.exit_key_images
                .insert(key_image, ledger.exit_transfers.len());
            ledger.exit_transfers.push(exit);
            added += 1;
        }
        debug_assert!(
            self.check_invariants(ledger).is_ok(),
            "invariant violated after ingest_exit_transfers: {}",
            self.check_invariants(ledger).unwrap_err()
        );
        added
    }

    /// Every exit output carries a key image, and the index holds exactly
    /// those, each at its own row.
    pub(super) fn check_exit_index(&self, ledger: &LedgerBlock) -> Result<(), String> {
        if self.exit_key_images.len() != ledger.exit_transfers.len() {
            return Err(format!(
                "exit_key_images.len()={} but exit_transfers.len()={}",
                self.exit_key_images.len(),
                ledger.exit_transfers.len()
            ));
        }
        for (idx, exit) in ledger.exit_transfers.iter().enumerate() {
            let indexed = exit
                .details
                .key_image
                .and_then(|key_image| self.exit_key_images.get(&key_image));
            if indexed != Some(&idx) {
                return Err(format!(
                    "exit_transfers[{idx}] is not indexed under its key image"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "ledger_indexes_exit_tests.rs"]
mod tests;
