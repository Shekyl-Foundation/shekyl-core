// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona's pair: the two coins a claim, a release and the exit drain
//! spend, and which of them a claim proves as its backing
//! (`MARKET_STAKE_ENTRY.md` SL-D13).
//!
//! Consensus fixes how many coins those transactions spend
//! ([`PERSONA_SPENDS`]) and cannot see which ones a membership proof names.
//! Which ones is a rule every producer must follow alike, or a forged chain
//! carries a claim no wallet makes. So the rule has one definition, here,
//! over whatever a producer holds for a coin: the wallet its funding
//! records, the chain forge and the scenario driver output keys.

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;

/// The two coins a persona holds: the outputs of the last transaction that
/// paid it, its bond post, its claim or its release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersonaPair<C> {
    /// The coin a claim proves as its backing: the later of the two.
    pub backing: C,
    /// The other coin.
    pub other: C,
}

/// The coins given were not exactly [`PERSONA_SPENDS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{coins} coins are not a persona's pair of {PERSONA_SPENDS}")]
pub struct NotAPair {
    /// How many coins were given.
    pub coins: usize,
}

impl<C> PersonaPair<C> {
    /// The pair `coins` make, where `position` is each coin's place in the
    /// chain: the coin at the higher position is the backing.
    ///
    /// The two coins share a transaction, so any order that follows the
    /// transaction's own outputs designates the same backing: the global
    /// output index and the index in the transaction both do. `position`
    /// must differ between the two coins, as either index does.
    ///
    /// `coins` is every coin of the persona's own, so that a third one is
    /// refused and never left out of a spend unseen.
    ///
    /// # Errors
    ///
    /// [`NotAPair`] when `coins` are not exactly [`PERSONA_SPENDS`].
    pub fn designate<K: Ord>(
        coins: impl IntoIterator<Item = C>,
        position: impl Fn(&C) -> K,
    ) -> Result<Self, NotAPair> {
        let coins: Vec<C> = coins.into_iter().collect();
        let [first, second] = <[C; PERSONA_SPENDS]>::try_from(coins)
            .map_err(|coins| NotAPair { coins: coins.len() })?;
        Ok(if position(&first) > position(&second) {
            Self {
                backing: first,
                other: second,
            }
        } else {
            Self {
                backing: second,
                other: first,
            }
        })
    }

    /// The pair as two spends, in chain order.
    #[must_use]
    pub fn into_spends(self) -> [C; PERSONA_SPENDS] {
        [self.other, self.backing]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The backing is the later coin, whatever order the coins arrive in.
    #[test]
    fn the_later_coin_is_the_backing() {
        for coins in [[7_u64, 8], [8, 7]] {
            let pair = PersonaPair::designate(coins, |c| *c).expect("two coins");
            assert_eq!((pair.backing, pair.other), (8, 7));
            assert_eq!(pair.into_spends(), [7, 8]);
        }
    }

    /// Any other count refuses and says what it was.
    #[test]
    fn another_count_is_not_a_pair() {
        for coins in [vec![], vec![1_u64], vec![1, 2, 3]] {
            let count = coins.len();
            assert_eq!(
                PersonaPair::designate(coins, |c| *c),
                Err(NotAPair { coins: count })
            );
        }
    }
}
