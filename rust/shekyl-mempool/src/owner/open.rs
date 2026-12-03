// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One open of the chain at its tip.
//!
//! Every judgement reads the store the same way: a snapshot, its view, the
//! tip, and the rule set at the connecting height. A read that fails is
//! [`ChainUnreadable`], and the body passed here does not run. What the
//! caller does with that failure is its own.

use shekyl_chain_rules::{HeaderView, RuleSet, Tip};
use shekyl_chain_store::store::{ChainStore, ReadSnapshot, SnapshotView};

use super::reading::RulesAt;

/// The chain could not be read, or its tip could not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ChainUnreadable;

/// Open `store` at its tip under `rules` and run `then` while the snapshot
/// is held.
///
/// # Errors
///
/// [`ChainUnreadable`] when the snapshot or the tip cannot be read. `then`
/// does not run.
pub(super) fn with_chain<T>(
    store: &ChainStore,
    rules: &RulesAt,
    then: impl FnOnce(&ReadSnapshot<'_>, &SnapshotView<'_>, Option<Tip>, &RuleSet) -> T,
) -> Result<T, ChainUnreadable> {
    let snap = store.begin_read().map_err(|_| ChainUnreadable)?;
    let view = SnapshotView::new(&snap);
    let tip = HeaderView::tip(&view).map_err(|_| ChainUnreadable)?;
    let rule_set = rules(Tip::connecting_height(tip.as_ref()));
    Ok(then(&snap, &view, tip, &rule_set))
}
