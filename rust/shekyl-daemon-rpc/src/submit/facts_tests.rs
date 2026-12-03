// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The key-image class each reading records (`DAEMON_SUBMIT_VERDICT.md`
//! §3.2): every arm of [`classify`], over a chain and a pool that answer
//! only what each case plants.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_chain_rules::{AtHeight, Tip};
use shekyl_types::{BlockHash, BlockHeight, CurveTreeRoot, KeyImage, PCanonicalId, TxHash};

use super::{classify, ChainFacts, FactsUnread, KeyImageConflict, PoolFacts};

/// A chain that has spent `spent` and holds nothing else.
struct Chain {
    spent: BTreeSet<KeyImage>,
}

impl ChainFacts for Chain {
    fn tip(&self) -> Result<Option<Tip>, FactsUnread> {
        Ok(None)
    }
    fn tx_height(&self, _txid: &TxHash) -> Result<Option<BlockHeight>, FactsUnread> {
        Ok(None)
    }
    fn has_key_image(&self, image: &KeyImage) -> Result<bool, FactsUnread> {
        Ok(self.spent.contains(image))
    }
    fn height_of(&self, _hash: &BlockHash) -> Result<Option<BlockHeight>, FactsUnread> {
        Ok(None)
    }
    fn root_at(&self, _height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, FactsUnread> {
        Ok(AtHeight::AboveTip)
    }
    fn depth_at(&self, _height: BlockHeight) -> Result<AtHeight<u8>, FactsUnread> {
        Ok(AtHeight::AboveTip)
    }
    fn bond(&self, _persona: &PCanonicalId) -> Result<Option<(u64, Vec<u64>)>, FactsUnread> {
        Ok(None)
    }
}

/// A pool whose entries spend the planted images, each shown or not.
struct Pool {
    spenders: BTreeMap<KeyImage, (TxHash, bool)>,
}

impl PoolFacts for Pool {
    fn presence(&self, _txid: &TxHash) -> Option<bool> {
        None
    }
    fn spender(&self, image: &KeyImage) -> Option<(TxHash, bool)> {
        self.spenders.get(image).copied()
    }
}

/// Each arm: spent on the chain is another's whatever the pool holds; the
/// submission's own entry is `OwnTx` when shown and `Free` when held
/// unshown; another entry is `Other` when shown and `Embargoed` when held
/// unshown; nothing spending it is `Free`. Red edit: swap the two unshown
/// arms; the own-unshown and other-unshown cases fail.
#[test]
fn each_key_image_class_follows_the_spender_and_its_public_bit() {
    let (own, other) = (TxHash::from_bytes([1; 32]), TxHash::from_bytes([2; 32]));
    let image = KeyImage::from_bytes([9; 32]);
    let class = |on_chain: bool, spender: Option<(TxHash, bool)>| {
        let chain = Chain {
            spent: on_chain.then_some(image).into_iter().collect(),
        };
        let pool = Pool {
            spenders: spender.map(|s| (image, s)).into_iter().collect(),
        };
        classify(&chain, &pool, &own, &image).expect("a planted chain reads")
    };
    for (what, on_chain, spender, expected) in [
        (
            "spent on the chain",
            true,
            Some((own, true)),
            KeyImageConflict::Other,
        ),
        (
            "its own, shown",
            false,
            Some((own, true)),
            KeyImageConflict::OwnTx,
        ),
        (
            "its own, unshown",
            false,
            Some((own, false)),
            KeyImageConflict::Free,
        ),
        (
            "another's, shown",
            false,
            Some((other, true)),
            KeyImageConflict::Other,
        ),
        (
            "another's, unshown",
            false,
            Some((other, false)),
            KeyImageConflict::Embargoed,
        ),
        ("nobody's", false, None, KeyImageConflict::Free),
    ] {
        assert_eq!(class(on_chain, spender), expected, "{what}");
    }
}
