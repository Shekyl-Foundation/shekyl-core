// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Select work before dispatch. The annual price history is always complete.
use super::{observations::Summary, AnnualMarket, SimParams, HORIZON_YEARS};
use serde::Serialize;
use shekyl_staking_sim::placement::{self, Placement, Role};
use std::collections::BTreeSet;

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    On,
    Off,
}

#[derive(Default, Serialize)]
pub(crate) struct PlacementScope {
    mode: Mode,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    years: BTreeSet<u64>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    roles: BTreeSet<Role>,
}

impl PlacementScope {
    pub(super) fn full(&self) -> bool {
        matches!(self.mode, Mode::On) && self.years.is_empty() && self.roles.is_empty()
    }

    pub(super) fn parse(args: &[String]) -> Result<Self, String> {
        let mut scope = Self::default();
        let mut mode = None;
        for arg in args.iter().filter(|a| a.starts_with("--placement")) {
            let Some((key, value)) = arg.split_once('=') else {
                return Err("placement options require a value after '='".into());
            };
            match key {
                "--placement" => {
                    if mode.is_some() {
                        return Err("give --placement only once".into());
                    }
                    mode = Some(match value {
                        "on" => Mode::On,
                        "off" => Mode::Off,
                        _ => return Err("use --placement=on or --placement=off".into()),
                    });
                }
                "--placement-year" => {
                    let year = value
                        .parse::<u64>()
                        .ok()
                        .filter(|y| !value.starts_with('+') && (1..=HORIZON_YEARS).contains(y))
                        .ok_or_else(|| format!("use a placement year from 1 to {HORIZON_YEARS}"))?;
                    if !scope.years.insert(year) {
                        return Err("give each placement year only once".into());
                    }
                }
                "--placement-role" => {
                    let role = match value {
                        "accessibility" => Role::Accessibility,
                        "claim-capacity" => Role::ClaimCapacity,
                        "wire-maximum-control" => Role::WireMaximumControl,
                        _ => return Err("choose accessibility, claim-capacity or wire-maximum-control for --placement-role".into()),
                    };
                    if !scope.roles.insert(role) {
                        return Err("give each placement role only once".into());
                    }
                }
                _ => return Err(format!("unexpected Goal 6 option {key}")),
            }
        }
        scope.mode = mode.unwrap_or_default();
        if matches!(scope.mode, Mode::Off) && (!scope.years.is_empty() || !scope.roles.is_empty()) {
            return Err("remove the year and role filters when using --placement=off".into());
        }
        Ok(scope)
    }

    pub(super) fn place<'a>(
        &self,
        history: impl Iterator<Item = &'a AnnualMarket>,
        params: &SimParams,
        observations: &mut Vec<Summary>,
    ) -> Result<Option<Placement>, String> {
        if matches!(self.mode, Mode::Off) {
            return Ok(None);
        }
        let markets: Vec<_> = history
            .filter(|m| self.years.is_empty() || self.years.contains(&m.input.snapshot.year))
            .collect();
        let mut years = Vec::with_capacity(markets.len());
        for result in crate::parallel::map(&markets, |m| {
            let mut summaries = Vec::new();
            let year = m.placement(
                |role| self.roles.is_empty() || self.roles.contains(&role),
                |market| summaries.push(Summary::read(market, params)),
            )?;
            Ok::<_, String>((year, summaries))
        }) {
            let (year, summaries) = result?;
            years.push(year);
            observations.extend(summaries);
        }
        if !self.years.is_empty() {
            return Ok(Some(placement::sample(years)));
        }
        let inputs: Vec<_> = markets.iter().map(|m| &m.input).collect();
        placement::history(&inputs, years).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::market_year::{tests::tiny_market, Purpose};
    use serde_json::{json, to_value};

    fn scope(args: &[&str]) -> Result<PlacementScope, String> {
        let mut argv = vec!["--goal6".to_owned()];
        argv.extend(args.iter().map(|s| s.to_string()));
        super::super::select(crate::engine::SimParams::default(), &argv).map(|(_, _, scope)| scope)
    }

    #[test]
    fn invalid_filters_do_not_silently_run_the_full_history() {
        for args in [
            &["--placement-year=0"][..],
            &["--placement-year=136"],
            &["--placement-year=+1"],
            &["--placement-year=1,2"],
            &["--placement-year=1", "--placement-year=01"],
            &["--placement-role"],
            &["--placement-role=unknown"],
            &[
                "--placement-role=claim-capacity",
                "--placement-role=claim-capacity",
            ],
            &["--placement=maybe"],
            &["--placement=off", "--placement=on"],
            &["--placement=off", "--placement-year=10"],
            &["--placement-role=accessibility", "--placement=off"],
            &["--placement-years=30"],
        ] {
            assert!(scope(args).is_err(), "{args:?}");
        }
        assert!(scope(&["--placement=on"]).unwrap().full());
    }

    #[test]
    fn observes_only_selected_zero_cost_wallets_even_when_no_one_enters() {
        let mut market = tiny_market();
        market.price(Purpose::Yearly).unwrap();
        let run = |args: &[&str]| {
            let mut summaries = Vec::new();
            scope(args)
                .unwrap()
                .place(
                    std::iter::once(&market),
                    &SimParams::default(),
                    &mut summaries,
                )
                .unwrap();
            to_value(summaries).unwrap()
        };
        for arg in [
            "--placement=off",
            "--placement-year=2",
            "--placement-role=claim-capacity",
        ] {
            assert_eq!(run(&[arg]), json!([]));
        }
        let summary = run(&["--placement-year=1", "--placement-role=accessibility"]);
        assert_eq!(summary.as_array().unwrap().len(), 3);
        for row in summary.as_array().unwrap() {
            assert_eq!(row["role"], "accessibility");
            assert_eq!(row["size"], 10);
            assert_eq!(row["personas"], 0);
            assert_eq!(row["pairs"], 0);
            assert_eq!(row["holder_counts_by_age_epochs"], json!({"2": {"0": 10}}));
            assert_eq!(row["persona_work_milli"], json!({}));
            assert_eq!(row["credited_milli"], 0);
            assert_eq!(row["pooled_milli"], 0);
            assert_eq!(row["rounding_bound_milli"], 0);
            assert_eq!(row["historical_age_zero_milli"], 10_000);
        }
    }

    #[test]
    fn filters_restrict_dispatch_and_withhold_first_years_on_samples() {
        let mut market = tiny_market();
        market.price(Purpose::Yearly).unwrap();
        let run = |args: &[&str]| {
            let s = scope(args).unwrap();
            to_value(
                s.place(std::iter::once(&market), &SimParams::default(), &mut vec![])
                    .unwrap(),
            )
            .unwrap()
        };
        let full = run(&[]);
        let role = run(&["--placement-role=accessibility"]);
        assert_eq!(role["first_years"], full["first_years"]);
        assert_eq!(role["first_years"].as_array().unwrap().len(), 99);
        assert_eq!(role["years"][0]["cells"], full["years"][0]["cells"]);
        assert_eq!(role["years"][0]["unavailable"], json!([]));

        let sampled = run(&[
            "--placement-year=135",
            "--placement-year=1",
            "--placement-role=wire-maximum-control",
            "--placement-role=accessibility",
        ]);
        assert_eq!(sampled["first_years"], json!(null));
        assert_eq!(sampled["years"].as_array().unwrap().len(), 1);
        assert_eq!(
            sampled["years"][0]["unavailable"],
            json!(["wire_maximum_control"])
        );
        assert_eq!(sampled["years"][0]["cells"], role["years"][0]["cells"]);
        let capacity = run(&["--placement-role=claim-capacity"]);
        assert_eq!(
            capacity["years"][0]["unavailable"],
            json!(["claim_capacity"])
        );
        assert_eq!(capacity["years"][0]["cells"], json!([]));

        // Invalid inputs would fail validation if either path dispatched work.
        market.input.blocks_per_year = 0;
        let run = |arg| {
            scope(&[arg]).unwrap().place(
                std::iter::once(&market),
                &SimParams::default(),
                &mut vec![],
            )
        };
        assert!(run("--placement=on").is_err());
        assert!(run("--placement=off").unwrap().is_none());
        assert_eq!(
            to_value(run("--placement-year=2").unwrap()).unwrap()["years"],
            json!([])
        );
    }
}
