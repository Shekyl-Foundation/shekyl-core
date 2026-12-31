// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The archival half of [`ChainView`](crate::view::ChainView), as one macro.
//!
//! [`archival_reads!`](crate::archival_reads!) is `#[macro_export]`, so it is named
//! `shekyl_chain_rules::archival_reads` wherever this module is loaded.

/// Implement every archival [`ChainView`](crate::ChainView) read (A1–A9, A11–A23) as one policy.
///
/// Three policies, one method list. A new archival read is added here, once;
/// every view that expands the macro then implements it. A view that answers
/// from real rows (the store's `BatchView`) writes its own methods and
/// does not expand this.
///
/// * `archival_reads!(empty)` — no bonds: `None`, empty, `false`. The `Ok` is any `Self::Fault`, including [`Infallible`](core::convert::Infallible).
///   Two reads answer the row an open with no bonds records, because the
///   count treats absence as a hole. `block_draws` is
///   `Some(BlockDraws::ZERO)`: a height that drew nothing.
///   `support_row` is `Some(SupportRow::EMPTY)`: a height that seated
///   nobody and left nothing owed. `drawable_digest`
///   is [`crate::DrawableEpoch::empty`]'s digest for the epoch asked. The store
///   answers `None` for a height or an epoch never written, and that
///   absence is the hole.
/// * `archival_reads!(mock chain)` — the harness's planted claim, shard-close, price,
///   budget, total and watermark rows. Other archival reads have the empty policy.
/// * `archival_reads!(empty, shard_close_row from <path>, r_market from <path>,
///   sigma_work from <path>, budget from <path>, slash_watermark from <path>)`
///   reads only those five planted values.
/// * `archival_reads!(fault <expr>)` — every read returns `Err(<expr>)`.
///   The expression is pasted into each method, so it is a unit constructor
///   or another value that is cheap to repeat.
/// * `archival_reads!(delegate <field>)` — each read is `self.<field>.the_method(...)`.
///   `<field>` names the inner view; the expansion writes `self` inside each method.
///
/// Paths are absolute so the expansion compiles in this crate and in a
/// downstream test view (`shekyl-chain-ingest`'s grown tree) without matching
/// imports.
#[macro_export]
macro_rules! archival_reads {
    (empty) => {
        $crate::archival_reads!(@methods {empty});
    };
    (
        empty,
        shard_close_row from $($closes:ident).+,
        r_market from $($price:ident).+,
        sigma_work from $($sigma:ident).+,
        budget from $($budget:ident).+,
        slash_watermark from $($mark:ident).+
    ) => {
        $crate::archival_reads!(
            @methods {planted $($closes).+ ; $($price).+ ; $($sigma).+ ; $($budget).+ ; $($mark).+}
        );
    };
    (mock $chain:ident) => {
        $crate::archival_reads!(@methods {mock $chain});
    };
    (fault $err:expr) => {
        $crate::archival_reads!(@methods {fault $err});
    };
    (delegate $inner:ident) => {
        $crate::archival_reads!(@methods {delegate $inner});
    };
    // Every read delegated but the support index, which the view answers
    // through its own infallible method `$own` (a test that plants support
    // draws).
    (delegate $inner:ident, support_issued from $own:ident) => {
        $crate::archival_reads!(@methods {delegate_support $inner $own});
    };
    // The same, and the bond record too, through `$record` (a test that
    // plants one persona's record).
    (delegate $inner:ident, bond_record from $record:ident, support_issued from $own:ident) => {
        $crate::archival_reads!(@methods {delegate_record_support $inner $record $own});
    };
    (@methods $policy:tt) => {
        // One signature list. `@emit` writes the whole method, receiver and
        // body together: a nested macro may not name `self`.
        $crate::archival_reads!(@emit $policy; bond_record;
            (persona: &shekyl_types::PCanonicalId);
            (::core::option::Option<shekyl_types::archival::BondRecord>);
            (persona);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; slash_log_after;
            (
                persona: &shekyl_types::PCanonicalId,
                height: shekyl_types::BlockHeight,
                floor: $crate::SlashLogFloor
            );
            (::std::vec::Vec<shekyl_types::archival::SlashLogEntry>);
            (persona, height, floor);
            (::std::vec::Vec::new()));
        $crate::archival_reads!(@emit $policy; shard_close_row;
            (shard: shekyl_types::ShardId);
            (::core::option::Option<shekyl_types::BlockHeight>);
            (shard);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; market_member;
            (persona: &shekyl_types::PCanonicalId, epoch: shekyl_types::SettlementEpoch,
             floor: $crate::EpochFloor<$crate::Claimable>);
            (::core::option::Option<shekyl_types::archival::ServedCount>);
            (persona, epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; r_market;
            (
                shard: shekyl_types::ShardId,
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (::core::option::Option<shekyl_types::archival::RMarket>);
            (shard, epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; sigma_work;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (::core::option::Option<shekyl_types::archival::SigmaWorkMilli>);
            (epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; budget;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (::core::option::Option<shekyl_units::AtomicUnits>);
            (epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; last_settled_slash_epoch;
            ();
            (::core::option::Option<shekyl_types::SettlementEpoch>);
            ();
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; bond_records;
            ();
            (::std::vec::Vec<(shekyl_types::PCanonicalId, shekyl_types::archival::BondRecord)>);
            ();
            (::std::vec::Vec::new()));
        $crate::archival_reads!(@emit $policy; slash_applied;
            (
                persona: &shekyl_types::PCanonicalId,
                shard: shekyl_types::ShardId,
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Settling>
            );
            (bool);
            (persona, shard, epoch, floor);
            (false));
        $crate::archival_reads!(@emit $policy; budget_accruing;
            (epoch: shekyl_types::SettlementEpoch);
            (::core::option::Option<shekyl_units::AtomicUnits>);
            (epoch);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; settlement_row;
            (
                persona: &shekyl_types::PCanonicalId,
                shard: shekyl_types::ShardId,
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (::core::option::Option<shekyl_types::archival::SettlementRow>);
            (persona, shard, epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; issued_draws;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Settling>
            );
            (::std::vec::Vec<shekyl_types::archival::IndexedDraw>);
            (epoch, floor);
            (::std::vec::Vec::new()));
        $crate::archival_reads!(@emit $policy; support_issued;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Settling>
            );
            (::std::vec::Vec<shekyl_types::archival::IndexedDraw>);
            (epoch, floor);
            (::std::vec::Vec::new()));
        $crate::archival_reads!(@emit $policy; support_settlement;
            (
                persona: &shekyl_types::PCanonicalId,
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (::core::option::Option<shekyl_types::archival::SettlementRow>);
            (persona, epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; issued_digest;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Settling>
            );
            (shekyl_types::archival::IssuedDigest);
            (epoch, floor);
            (shekyl_types::archival::IssuedDigest::ZERO));
        $crate::archival_reads!(@emit $policy; served_at;
            (
                persona: &shekyl_types::PCanonicalId,
                epochs: &::std::collections::BTreeSet<shekyl_types::SettlementEpoch>,
                floor: $crate::EpochFloor<$crate::Claimable>
            );
            (
                ::std::collections::BTreeMap<
                    shekyl_types::SettlementEpoch,
                    ::std::vec::Vec<shekyl_types::ShardId>,
                >
            );
            (persona, epochs, floor);
            (::std::collections::BTreeMap::new()));
        $crate::archival_reads!(@emit $policy; block_draws;
            (height: shekyl_types::BlockHeight, floor: $crate::BlockDrawsFloor);
            (::core::option::Option<shekyl_types::archival::BlockDraws>);
            (height, floor);
            (::core::option::Option::Some(shekyl_types::archival::BlockDraws::ZERO)));
        $crate::archival_reads!(@emit $policy; support_row;
            (height: shekyl_types::BlockHeight, floor: $crate::BlockDrawsFloor);
            (::core::option::Option<shekyl_types::archival::SupportRow>);
            (height, floor);
            (::core::option::Option::Some(shekyl_types::archival::SupportRow::EMPTY)));
        $crate::archival_reads!(@emit $policy; drawable_digest;
            (
                epoch: shekyl_types::SettlementEpoch,
                floor: $crate::EpochFloor<$crate::Settling>
            );
            (::core::option::Option<shekyl_types::archival::DrawableDigest>);
            (epoch, floor);
            (::core::option::Option::None));
        $crate::archival_reads!(@emit $policy; release_journal_after;
            (height: shekyl_types::BlockHeight, floor: $crate::ReleaseJournalFloor);
            (::std::vec::Vec<shekyl_types::archival::ReleasedRecord>);
            (height, floor);
            (::std::vec::Vec::new()));
        $crate::archival_reads!(@emit $policy; slash_log_rows_after;
            (height: shekyl_types::BlockHeight, floor: $crate::SlashLogFloor);
            (::std::vec::Vec<shekyl_types::archival::LoggedSlash>);
            (height, floor);
            (::std::vec::Vec::new()));
    };
    // `block_draws` is the method table's `Some(BlockDraws::ZERO)`: the
    // zero row does not depend on the height. `support_row` is
    // `Some(SupportRow::EMPTY)` for the same reason. `drawable_digest` does
    // depend on the epoch, so both bondless policies share one body. The
    // store answers `None` for an epoch never written; that absence is
    // the hole.
    (@emit {empty}; drawable_digest; ($($params:tt)*); ($ok:ty); ($epoch:expr, $floor:expr); ($empty:expr)) => {
        $crate::archival_reads!(@empty_digest ($($params)*); $ok; $epoch; $floor);
    };
    (@emit {empty}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $($arg),*);
            ::core::result::Result::Ok($empty)
        }
    };
    (@emit {mock $chain:ident}; bond_record; ($($params:tt)*); ($ok:ty); ($persona:expr); ($empty:expr)) => {
        fn bond_record(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            Ok(self.$chain.bonds.get($persona).cloned())
        }
    };
    (@emit {mock $chain:ident}; bond_records; ($($params:tt)*); ($ok:ty); (); ($empty:expr)) => {
        fn bond_records(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            Ok(self.$chain.bonds.iter().map(|(&id, record)| (id, record.clone())).collect())
        }
    };
    (@emit {mock $chain:ident}; market_member; ($($params:tt)*); ($ok:ty); ($persona:expr, $epoch:expr, $floor:expr); ($empty:expr)) => {
        fn market_member(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            Ok(self.$chain.members.get(&(*$persona, $epoch)).copied())
        }
    };
    (@emit {mock $chain:ident}; settlement_row; ($($params:tt)*); ($ok:ty); ($persona:expr, $shard:expr, $epoch:expr, $floor:expr); ($empty:expr)) => {
        fn settlement_row(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            Ok(self.$chain.settlements.get(&(*$persona, $epoch)).and_then(|rows| rows.get(&$shard)).copied())
        }
    };
    (@emit {mock $chain:ident}; served_at; ($($params:tt)*); ($ok:ty); ($persona:expr, $epochs:expr, $floor:expr); ($empty:expr)) => {
        fn served_at(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            Ok(self.$chain.served_rows($persona, $epochs))
        }
    };
    (@emit {mock $chain:ident}; $name:ident; $($rest:tt)*) => {
        $crate::archival_reads!(@emit {planted $chain.shard_closes ; $chain.r_market ; $chain.sigma_works ; $chain.budgets ; $chain.slash_watermark}; $name; $($rest)*);
    };
    // Planted rows are values the close and the slash pass wrote. The
    // floor is the store's to compare, and a planted view keeps every row
    // it was given, so these arms `@touch` the floor and read their map.
    // A nested arm cannot name `self` (the note on `@methods`), so the
    // lookup stays here, `.copied()` for each row. `r_market`,
    // `sigma_work` and `budget` are those maps, and an absent key stays
    // `None`. `last_settled_slash_epoch` reads its field. Every other
    // archival read is `empty`'s.
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; shard_close_row; ($($params:tt)*); ($ok:ty); ($shard:expr); ($empty:expr)) => {
        fn shard_close_row(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            Ok(self.$($closes).+.get(&$shard).copied())
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; r_market; ($($params:tt)*); ($ok:ty); ($shard:expr, $epoch:expr, $floor:expr); ($empty:expr)) => {
        fn r_market(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            ::core::result::Result::Ok(self.$($price).+.get(&($shard, $epoch)).copied())
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; sigma_work; ($($params:tt)*); ($ok:ty); ($epoch:expr, $floor:expr); ($empty:expr)) => {
        fn sigma_work(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            ::core::result::Result::Ok(self.$($sigma).+.get(&$epoch).copied())
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; budget; ($($params:tt)*); ($ok:ty); ($epoch:expr, $floor:expr); ($empty:expr)) => {
        fn budget(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            ::core::result::Result::Ok(self.$($budget).+.get(&$epoch).copied())
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; last_settled_slash_epoch; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn last_settled_slash_epoch(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            ::core::result::Result::Ok(self.$($mark).+)
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; drawable_digest; ($($params:tt)*); ($ok:ty); ($epoch:expr, $floor:expr); ($empty:expr)) => {
        $crate::archival_reads!(@empty_digest ($($params)*); $ok; $epoch; $floor);
    };
    (@empty_digest ($($params:tt)*); $ok:ty; $epoch:expr; $floor:expr) => {
        fn drawable_digest(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $floor);
            ::core::result::Result::Ok(::core::option::Option::Some(
                shekyl_archival_retention::DrawableEpoch::empty($epoch).digest()
            ))
        }
    };
    (@emit {planted $($closes:ident).+ ; $($price:ident).+ ; $($sigma:ident).+ ; $($budget:ident).+ ; $($mark:ident).+}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $($arg),*);
            ::core::result::Result::Ok($empty)
        }
    };
    (@emit {fault $err:expr}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            $crate::archival_reads!(@touch $($arg),*);
            ::core::result::Result::Err($err)
        }
    };
    (@emit {delegate_support $inner:ident $own:ident}; support_issued; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn support_issued(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            ::core::result::Result::Ok(self.$own($($arg),*))
        }
    };
    (@emit {delegate_support $inner:ident $own:ident}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            self.$inner.$name($($arg),*)
        }
    };
    (@emit {delegate_record_support $inner:ident $record:ident $own:ident}; bond_record; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn bond_record(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            ::core::result::Result::Ok(self.$record($($arg),*))
        }
    };
    (@emit {delegate_record_support $inner:ident $record:ident $own:ident}; support_issued; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn support_issued(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            ::core::result::Result::Ok(self.$own($($arg),*))
        }
    };
    (@emit {delegate_record_support $inner:ident $record:ident $own:ident}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            self.$inner.$name($($arg),*)
        }
    };
    (@emit {delegate $inner:ident}; $name:ident; ($($params:tt)*); ($ok:ty); ($($arg:expr),*); ($empty:expr)) => {
        fn $name(&self, $($params)*) -> ::core::result::Result<$ok, Self::Fault> {
            self.$inner.$name($($arg),*)
        }
    };
    (@touch) => {};
    (@touch $($arg:expr),+) => {
        let _ = ($($arg,)*);
    };
}
