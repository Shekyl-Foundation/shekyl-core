#![deny(unsafe_code)]
mod admission;
mod baseline;
mod block_space;
mod budget;
mod budget_scenarios;
mod burden;
mod calibration;
mod cartel;
mod chain_cursor;
mod committed_fixture;
mod distribution;
mod draw_capacity;
mod economy;
mod engine;
mod escalation;
mod esr10;
mod eup4;
mod exact_f64;
mod fee_bar;
mod fee_floor;
mod fee_horizon;
mod fee_ladder;
mod fee_model;
mod fee_signal;
mod goal6;
mod grouping;
mod growth_gate;
mod growth_trace;
mod honest_step;
mod horizon;
mod jg_grid;
mod launch;
mod market_year;
mod median_window;
mod miner_stuffer;
mod mn_feasibility;
mod parallel;
mod population;
mod proxy;
mod redistribution;
mod rng;
mod rung_mix;
mod secret_draw;
mod secret_draw_production;
mod seed_spread;
mod step_response;
mod stranding;
mod swing;
mod volume_window;
mod whole_economy;
mod window_stuffer;
// The `RecordedChainFixture` recorder is test-substrate only: it
// generates / verifies `docs/test_vectors/economics/*.json` for the
// `EconomicsEngine` C4 differential (`docs/design/STAGE_1_PR_7_ECONOMICS_ENGINE.md`
// §5.4). Gated `#[cfg(test)]` so its `pub` surface does not become
// dead code in the production `sim` binary.
#[cfg(test)]
mod record;
mod scenarios;
mod stage2;

use budget::run_budget_scenario;
use budget_scenarios::all_budget_scenarios;
use engine::{run_scenario, ScenarioResult, SimParams};
use scenarios::{all_scenarios, gate7_scenarios};
use std::io::Write;

/// Runs all economics simulation scenarios and writes results as JSON to stdout.
///
/// **Output convention**: Machine-readable JSON goes to **stdout** (pipe-friendly).
/// Human-readable progress and summaries go to **stderr** via `eprintln!`.
/// This lets callers do `cargo run -p shekyl-economics-sim > results.json`
/// while still seeing progress on the terminal.
///
/// `--launch` reads the four year-one stuffing paths without placement.
///
/// `--goal6` reads one full history. Select it with `--scenario=NAME`
/// (baseline by default). `--miner-net` tests the alternative template.
/// Keep yearly pricing with `--placement=off`, or restrict placement
/// with repeatable `--placement-year=YEAR` and `--placement-role=ROLE`.
/// The long run is manual only.
///
/// `--gate7` runs the gate-7 locked-supply re-pricing set
/// (`STAKER_ARCHIVAL_SIM.md` §Iteration-5 scope) for the staking simulator to price.
///
/// `--fb1c-c2` runs the archival-funding demand-insulation set
/// (`REWARD_EMISSION_E3_GATING_ROUND.md` §9.9 disposition-(b) rule-21 reopen;
/// `budget.rs`): measures how much `budget(E)` swings with tx volume under the
/// shipped disposition (a) versus the demand-insulated (b) counterfactual.
///
/// `--control-flat-fee` runs any fee-consuming mode on the control arm: one
/// flat fee per transaction, the fee the `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md`
/// §12.13–§12.14 tables were measured on. Without it the run charges the
/// production ladder (`fee_model.rs`). Every such report names its arm.
///
/// `--control-steady-traffic` runs any mode on the `steady` control's
/// traffic: every block offered its scenario's demand. Without it each
/// block draws standard traffic around that demand
/// (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.35). The baseline printed beside
/// a `--set` cell runs on the same arm.
///
/// `--seed-spread` runs `--stage2`, `--esr10` or `--eup4` (or one
/// instrument) at every declared seed of standard traffic and prints the
/// reports merged: each figure that differs as its median and `[its range]`
/// (`seed_spread.rs`). On demand; the pins carry the canonical seed.
/// The run's overrides: every `--set set.field=value`, in order
/// (`baseline.rs`). Parsed and applied before any mode runs.
fn overrides_from_args() -> Result<Vec<baseline::Override>, baseline::OverrideError> {
    let args: Vec<String> = std::env::args().collect();
    let mut overrides = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--set" {
            let text = args.get(i + 1).map_or("", String::as_str);
            overrides.push(baseline::Override::parse(text)?);
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(overrides)
}

/// Refuse a run and exit before any fold.
fn refuse(reason: &str) -> ! {
    eprintln!("shekyl-economics-sim: {reason}");
    std::process::exit(2);
}

/// Every named mode and modifier but the instruments (`eup4::Instrument`).
/// A run that names its own cells takes none of the others
/// ([`sole_run_conflict`]). A mode added in `main` is added here.
const NAMED_RUNS: &[&str] = &[
    "--stage2",
    "--esr10",
    "--eup4",
    "--jg-grid",
    "--fb1c-c2",
    "--fee-ladder",
    "--fee-floor",
    "--secret-draw",
    "--secret-draw-production",
    "--draw-capacity",
    "--gate7",
    "--goal6",
    "--launch",
    "--placement",
    "--placement-year",
    "--placement-role",
    "--miner-net",
    "--seed-spread",
    "--control-flat-fee",
    "--control-steady-traffic",
    "--economies",
    "--economies-slice",
    "--growth-trace",
];

/// The other flag the run `own` refuses, when `args` asks for it and for
/// another mode, a control flag, or `--seed-spread`. `None` when `own` is
/// absent or is the only one. A run that names its own cells returns before
/// the others, so a flag it let through would be printed and not run.
fn sole_run_conflict<'a>(
    own: &str,
    args: impl IntoIterator<Item = &'a str>,
) -> Option<&'static str> {
    // A modifier with an inline value conflicts by option name.
    let args: Vec<&str> = args
        .into_iter()
        .map(|arg| arg.split_once('=').map_or(arg, |(key, _)| key))
        .collect();
    if !args.contains(&own) {
        return None;
    }
    if let Some(flag) = NAMED_RUNS
        .iter()
        .copied()
        .find(|flag| *flag != own && args.contains(flag))
    {
        return Some(flag);
    }
    eup4::Instrument::ALL
        .into_iter()
        .map(eup4::Instrument::flag)
        .find(|flag| args.contains(flag))
}

fn main() {
    let control = std::env::args().any(|a| a == "--control-flat-fee");
    let steady = std::env::args().any(|a| a == "--control-steady-traffic");
    let arm = |mut params: SimParams| {
        if control {
            params.fee = SimParams::section_12_14_control().fee;
        }
        if steady {
            params = params.on_steady();
        }
        params
    };
    let overrides = overrides_from_args().unwrap_or_else(|e| refuse(&e.to_string()));
    let params =
        arm(SimParams::with_overrides(overrides).unwrap_or_else(|e| refuse(&e.to_string())));

    // Every report starts with the baseline's three digests and the run's
    // overrides (ESR-16 completion, ruling 6).
    let mut header = String::new();
    baseline::write_header(&mut header, params.overrides()).expect("String sink is infallible");
    eprint!("{header}");

    // A sweep cell is a `--stage2` or `--esr10` run: each prints a cell
    // beside its baseline. Every other mode reads the shipped baseline, so
    // an override there would change nothing it prints, or change it with
    // no baseline beside it.
    let stage2 = std::env::args().any(|a| a == "--stage2");
    let esr10 = std::env::args().any(|a| a == "--esr10");
    // EUP-4 prep 2 (§5.32): `--eup4` runs every instrument; each
    // instrument's own mode runs it alone, and only that mode takes a cell.
    let eup4 = std::env::args().any(|a| a == "--eup4");
    let instrument = eup4::Instrument::ALL
        .into_iter()
        .find(|i| std::env::args().any(|a| a == i.flag()));
    let jg = std::env::args().any(|a| a == "--jg-grid");
    // §5.38: the slice takes a cell, printed beside the slice at
    // production's values. The full table does not: its committed table is
    // the production arm.
    let economies_slice = std::env::args().any(|a| a == "--economies-slice");
    if !params.overrides().is_empty()
        && !stage2
        && !esr10
        && instrument.is_none()
        && !jg
        && !economies_slice
    {
        refuse(
            "overrides are read by --stage2, --esr10, --economies-slice and each instrument's own \
             mode only: each prints a cell beside its baseline",
        );
    }
    // §5.36: the growth under standard traffic, traced. It names its own
    // four runs (both zones, on standard traffic and on steady), so it
    // takes no other mode, no control flag and no spread.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|arg| arg == "--launch") {
        if argv.len() != 1 {
            refuse("--launch runs alone on its four named traffic paths");
        }
        let reports = launch::run(&params);
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &reports).expect("write launch readings");
        writeln!(out).expect("write failed");
        return;
    }
    if argv.iter().any(|arg| arg == "--goal6") {
        let (params, scenario, placement) =
            goal6::select(params, &argv).unwrap_or_else(|reason| refuse(&reason));
        let (report, timing) = goal6::run(
            &params,
            &scenario,
            goal6::BudgetTargets::default(),
            placement,
        )
        .unwrap_or_else(|reason| refuse(&reason));
        eprintln!("--goal6 {timing}");
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &report).expect("write Goal 6 readings");
        writeln!(out).expect("write failed");
        return;
    }
    if argv.iter().any(|arg| arg.starts_with("--placement")) {
        refuse("placement options require --goal6");
    }
    if argv
        .iter()
        .any(|arg| arg.starts_with("--scenario=") || arg == "--miner-net")
    {
        refuse("--scenario=NAME and --miner-net require --goal6");
    }
    if argv.iter().any(|arg| arg == "--draw-capacity") {
        let report = draw_capacity::report(&params, &argv).unwrap_or_else(|reason| refuse(reason));
        println!("{report}");
        return;
    }
    if let Some(flag) = sole_run_conflict("--growth-trace", argv.iter().map(String::as_str)) {
        refuse(&format!(
            "--growth-trace runs its own four folds (both zones, on standard traffic and on \
             steady): it takes no other mode, no control flag and no --seed-spread; \
             refusing {flag}"
        ));
    }
    // §5.37: the three economies graded whole. It names its own cells
    // (every economy, rule, scenario, zone and seed), so it takes no other
    // mode, no control flag and no spread. The check above has refused an
    // override on the full table; the slice's is checked against its reach.
    if economies_slice || argv.iter().any(|arg| arg == "--economies") {
        let mode = if economies_slice {
            "--economies-slice"
        } else {
            "--economies"
        };
        if let Some(flag) = sole_run_conflict(mode, argv.iter().map(String::as_str)) {
            refuse(&format!(
                "{mode} runs its own cells on standard traffic at every declared seed: it takes \
                 no other mode, no control flag and no --seed-spread; refusing {flag}"
            ));
        }
        let started = std::time::Instant::now();
        let mut narration = String::new();
        let scope = if economies_slice {
            whole_economy::Scope::Nightly
        } else {
            whole_economy::Scope::Full
        };
        if !params.overrides().is_empty() {
            let (mode, reads) = baseline::economies_slice_reach();
            if let Err(e) =
                baseline::check_reach(params.overrides(), params.baseline(), mode, reads)
            {
                refuse(&e.to_string());
            }
        }
        let summary =
            whole_economy::run(&mut narration, &params, scope).expect("String sink is infallible");
        if params.overrides().is_empty() {
            eprint!("{narration}");
        } else {
            // §5.38: the cell beside the slice at production's values, then
            // the lifecycle view and the slice's table, both arms. The
            // cell's summary alone goes to stdout; nothing is regenerated.
            let mut baseline_narration = String::new();
            let production =
                whole_economy::run(&mut baseline_narration, &SimParams::default(), scope)
                    .expect("String sink is infallible");
            if let Some(reason) =
                baseline::unmoved_cell_refusal(&narration, &baseline_narration, "--economies-slice")
            {
                refuse(&reason);
            }
            eprint!(
                "{}",
                baseline::beside_baseline(&narration, &baseline_narration)
            );
            let mut view = String::new();
            whole_economy::write_lifecycle_view(&mut view, &summary, &production, &params)
                .expect("String sink is infallible");
            eprint!("{view}");
        }
        // The summary's canonical bytes and nothing after them: the recorded
        // SHA-256 covers exactly these, so a redirected run reads back.
        std::io::stdout()
            .lock()
            .write_all(whole_economy::summary_json(&summary).as_bytes())
            .expect("write failed");
        eprintln!("{mode} wall time: {:.0} s", started.elapsed().as_secs_f64());
        return;
    }
    if argv.iter().any(|arg| arg == "--growth-trace") {
        let mut narration = String::new();
        growth_trace::run(&mut narration, &SimParams::default())
            .expect("String sink is infallible");
        eprint!("{narration}");
        return;
    }
    if esr10 && control {
        refuse("--esr10 runs the production ladder: the flat control fee has no rungs to mix");
    }
    if (eup4 || instrument.is_some()) && control {
        refuse("the instruments name their fee arms: --control-flat-fee selects none of them");
    }
    // An override on a field the mode's report does not read would print
    // the baseline, which reads as "no effect": refused before the fold.
    let (mode, reads) = if let Some(instrument) = instrument {
        baseline::instrument_reach(instrument)
    } else if esr10 {
        baseline::esr10_reach()
    } else {
        baseline::stage2_reach(control)
    };
    if let Err(e) = baseline::check_reach(params.overrides(), params.baseline(), mode, reads) {
        refuse(&e.to_string());
    }

    if std::env::args().any(|a| a == "--seed-spread") {
        if !params.overrides().is_empty()
            || steady
            || jg
            || !(stage2 || esr10 || eup4 || instrument.is_some())
        {
            refuse(
                "--seed-spread runs --stage2, --esr10, --eup4 or one instrument on standard traffic: \
                 no --set, no --control-steady-traffic, and not --jg-grid, which prints its own seeds",
            );
        }
        // The spread merges the narrations; no seed's JSON summary is
        // written, so stdout stays empty in this mode.
        let render = |at: &SimParams| {
            let mut narration = String::new();
            if eup4 || instrument.is_some() {
                eup4::run(&mut narration, at, instrument).expect("String sink is infallible");
            } else if esr10 {
                esr10::run_esr10(&mut narration, at, &esr10::every_scenario(at))
                    .expect("String sink is infallible");
            } else {
                stage2::run_stage2(&mut narration, at).expect("String sink is infallible");
            }
            narration
        };
        eprint!("{}", seed_spread::across_seeds(&params, render));
        return;
    }

    if jg {
        // J x G (§5.33): the grid sets its own zone, w_ref and rails per
        // cell, so it takes no override and names its own fee arms.
        if !params.overrides().is_empty() || control || steady {
            refuse(
                "--jg-grid sets its own cells: it takes no --set, no --control-flat-fee and no --control-steady-traffic",
            );
        }
        let started = std::time::Instant::now();
        let mut narration = String::new();
        let summary = jg_grid::run(&mut narration, &params, jg_grid::Scope::Full)
            .expect("String sink is infallible");
        eprint!("{narration}");
        let json = serde_json::to_string_pretty(&summary).expect("JSON serialization failed");
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(json.as_bytes()).expect("write failed");
        stdout.write_all(b"\n").expect("write failed");
        eprintln!(
            "--jg-grid wall time: {:.0} s",
            started.elapsed().as_secs_f64()
        );
        return;
    }

    if eup4 || instrument.is_some() {
        let started = std::time::Instant::now();
        let mut narration = String::new();
        let summary =
            eup4::run(&mut narration, &params, instrument).expect("String sink is infallible");
        if params.overrides().is_empty() {
            eprint!("{narration}");
        } else {
            let mut baseline_narration = String::new();
            eup4::run(
                &mut baseline_narration,
                &arm(SimParams::default()),
                instrument,
            )
            .expect("String sink is infallible");
            // The reach the mode declares is the fold's; whether the cell
            // reaches this instrument's figures is read here, from the two
            // reports, so a cell never prints its baseline as a result.
            if let Some(reason) = baseline::unmoved_cell_refusal(
                &narration,
                &baseline_narration,
                instrument.map_or("--eup4", eup4::Instrument::flag),
            ) {
                refuse(&reason);
            }
            eprint!(
                "{}",
                baseline::beside_baseline(&narration, &baseline_narration)
            );
        }
        let json = serde_json::to_string_pretty(&summary).expect("JSON serialization failed");
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(json.as_bytes()).expect("write failed");
        stdout.write_all(b"\n").expect("write failed");
        eprintln!(
            "{} wall time: {:.0} s",
            instrument.map_or("--eup4", eup4::Instrument::flag),
            started.elapsed().as_secs_f64()
        );
        return;
    }

    if std::env::args().any(|a| a == "--fb1c-c2") {
        eprintln!("{}", params.fee.label());
        run_fb1c_c2(&params);
        return;
    }

    // FL instrument (`docs/design/FEE_LADDER_DERIVATION.md` §1.9): the fee
    // ladder derivation round's registered measurement set. The module
    // renders; this binary target performs the writes (stage2 precedent —
    // JSON to stdout, summary to stderr).
    if std::env::args().any(|a| a == "--fee-ladder") {
        let report = fee_ladder::report();
        let mut summary = String::new();
        fee_ladder::render_summary(&report, &mut summary);
        eprint!("{summary}");
        println!("{}", fee_ladder::render_json(&report));
        return;
    }

    // §11 confirmation set (`FEE_LADDER_DERIVATION.md` §11.5, FL-E1…FL-E3):
    // the relay floor's per-block slew on raw `C` under both SMA
    // resolutions, and FL-C7's loop through the FL-R20 served map.
    if std::env::args().any(|a| a == "--fee-floor") {
        let report = fee_floor::report();
        let mut summary = String::new();
        fee_floor::render_summary(&report, &mut summary);
        eprint!("{summary}");
        println!("{}", fee_floor::render_json(&report));
        return;
    }

    if std::env::args().any(|a| a == "--secret-draw") {
        // ESR-11's experiment (ECONOMICS_SIM_PRODUCTION_REBASE.md §5.13)
        // on ESR-13's loop at ESR-11's timing (§5.22): the secret per-block
        // draw at 0 / 10 / 30 % producer dropout, pairs short of three
        // issued draws, draws per block, and the failure window
        // re-checked. JSON to stdout, table to stderr.
        let report = secret_draw_production::Report {
            cells: secret_draw_production::esr11_timing_specs()
                .into_iter()
                .map(secret_draw_production::cell)
                .collect(),
        };
        let mut summary = String::new();
        secret_draw_production::render_summary(&mut summary, &report)
            .expect("String sink is infallible");
        eprint!("{summary}");
        println!("{}", secret_draw_production::evidence_json(&report));
        return;
    }

    if std::env::args().any(|a| a == "--secret-draw-production") {
        // ESR-13 (ECONOMICS_SIM_PRODUCTION_REBASE.md §5.17): ESR-11's epoch
        // on production's `draw_count` and `select_draw`, with a block's
        // draws issued only when its bundle is admitted. Each cell is
        // reported to stderr as it finishes, with its wall time; then the
        // table to stderr and JSON to stdout.
        let started = std::time::Instant::now();
        let mut report = secret_draw_production::Report { cells: Vec::new() };
        for pairs in secret_draw::EVIDENCE_PAIRS {
            for spec in secret_draw_production::evidence_specs(pairs) {
                let cell_started = std::time::Instant::now();
                let cell = secret_draw_production::cell(spec);
                let mut row = String::new();
                secret_draw_production::render_cell(&mut row, &cell)
                    .expect("String sink is infallible");
                eprintln!(
                    "[{:>7.1} s] {}",
                    cell_started.elapsed().as_secs_f64(),
                    row.trim_end()
                );
                report.cells.push(cell);
            }
        }
        let mut summary = String::new();
        secret_draw_production::render_summary(&mut summary, &report)
            .expect("String sink is infallible");
        eprint!("\n{summary}");
        eprintln!(
            "wall time: {:.1} s, {} seeds per cell on one thread each",
            started.elapsed().as_secs_f64(),
            secret_draw::SEEDS
        );
        println!("{}", secret_draw_production::evidence_json(&report));
        return;
    }

    // ESR-10 (`ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.29): the fee multiplier
    // and the rung mix on both `w_ref` arms. The narration to stderr, as
    // `--stage2`'s; the summary EUP-5 reads as JSON to stdout.
    if esr10 {
        let started = std::time::Instant::now();
        let mut narration = String::new();
        let rows = esr10::run_esr10(&mut narration, &params, &esr10::every_scenario(&params))
            .expect("String sink is infallible");
        if params.overrides().is_empty() {
            eprint!("{narration}");
        } else {
            let shipped = arm(SimParams::default());
            let mut baseline_narration = String::new();
            esr10::run_esr10(
                &mut baseline_narration,
                &shipped,
                &esr10::every_scenario(&shipped),
            )
            .expect("String sink is infallible");
            eprint!(
                "{}",
                baseline::beside_baseline(&narration, &baseline_narration)
            );
        }
        let json = serde_json::to_string_pretty(&rows).expect("JSON serialization failed");
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(json.as_bytes()).expect("write failed");
        stdout.write_all(b"\n").expect("write failed");
        eprintln!(
            "--esr10 wall time: {:.0} s",
            started.elapsed().as_secs_f64()
        );
        return;
    }

    if stage2 {
        // The I/O boundary lives here, in the binary target: the arm modules
        // *render* into a sink (`fmt::Write`) and `main` performs the write.
        // That keeps each report next to the model it renders — the
        // `mode_adversarial_ratio` precedent — while the debug-macro lint's
        // intent (no ad-hoc printing in non-binary source) is satisfied by
        // construction rather than by exemption.
        let mut narration = String::new();
        let mut report =
            stage2::run_stage2(&mut narration, &params).expect("String sink is infallible");
        if params.overrides().is_empty() {
            eprint!("{narration}");
        } else {
            let mut baseline_narration = String::new();
            stage2::run_stage2(&mut baseline_narration, &arm(SimParams::default()))
                .expect("String sink is infallible");
            eprint!(
                "{}",
                baseline::beside_baseline(&narration, &baseline_narration)
            );
        }
        // One JSON document, the run's own: the baseline beside it is
        // narration only.
        for a in &mut report.a4_stuffing {
            for y in &mut a.response_markets {
                y.price(market_year::Purpose::Attack(&a.candidates))
                    .unwrap_or_else(|e| refuse(&e));
            }
        }
        let json = serde_json::to_string_pretty(&report).expect("JSON serialization failed");
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(json.as_bytes()).expect("write failed");
        stdout.write_all(b"\n").expect("write failed");
        return;
    }

    let gate7 = std::env::args().any(|a| a == "--gate7");
    let configs = if gate7 {
        gate7_scenarios(&params)
    } else {
        all_scenarios(&params)
    };

    let mut results: Vec<ScenarioResult> = Vec::new();

    eprintln!("{}", params.fee.label());
    for config in configs {
        eprintln!("Running scenario: {} ...", config.name);
        let mut result = run_scenario(&params, &config);
        for y in &mut result.years {
            if let Some(market) = &mut y.market {
                market
                    .price(market_year::Purpose::Population {
                        growth: result.name == "gate7_growth",
                    })
                    .unwrap_or_else(|e| refuse(&e));
            }
        }

        eprintln!(
            "  -> {} years, final emitted: {:.2}%, total burned: {:.2} SHEKYL",
            result.years.len(),
            result.final_supply_emitted_pct,
            result.final_total_burned,
        );

        if let Some(last) = result.years.last() {
            eprintln!(
                "  -> Last year: burn={:.2}%, staker income={:.4} SKL, release={:.3}x",
                last.effective_burn_rate_pct, last.staker_income_skl, last.release_multiplier,
            );
        }

        results.push(result);
    }

    let json = serde_json::to_string_pretty(&results).expect("JSON serialization failed");
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(json.as_bytes()).expect("write failed");
    stdout.write_all(b"\n").expect("write failed");
    if gate7 {
        eprintln!("\nGate-7 scenario set complete. JSON written to stdout.");
    } else {
        eprintln!(
            "\nAll {} scenarios complete. JSON written to stdout.",
            results.len()
        );
    }
}

/// F-B1c-c2 disposition-(b) reopen evidence. Runs the demand-insulation
/// scenario set and writes per-epoch budget accounting (JSON) to stdout, with a
/// human-readable reopen verdict table to stderr.
fn run_fb1c_c2(params: &SimParams) {
    let scenarios = all_budget_scenarios(params);
    let mut results = Vec::new();

    eprintln!(
        "F-B1c-c2 disposition-(b) reopen sim — budget(E) demand-insulation\n\
         (a) = shipped, emission leg on MODULATED base_reward; \
         (b) = counterfactual, UNMODULATED subsidy\n\
         throttle = budget_a/budget_b (1.0 = no throttle); \
         uplift% = extra funding (b) would buy\n"
    );
    eprintln!(
        "{:<22} {:>10} {:>12} {:>12} {:>13}",
        "scenario", "worst_thr", "max_uplift%", "mean_uplift%", "emis_frac@wt"
    );

    for scenario in &scenarios {
        let result = run_budget_scenario(params, scenario);
        eprintln!(
            "{:<22} {:>10.4} {:>12.2} {:>12.2} {:>13.4}",
            result.name,
            result.worst_ratio_a_over_b,
            result.max_insulation_uplift_pct,
            result.mean_insulation_uplift_pct,
            result.emission_frac_at_worst_throttle,
        );
        results.push(result);
    }

    eprintln!(
        "\nReopen reading (rule 21): (b) reopens only if the throttle materially\n\
         starves the serving incentive in a plausible low-volume window.\n\
         - worst_thr: deepest budget_a/budget_b; floors at release_min (0.8x).\n\
         - max_uplift%: the most extra funding (b) could buy in any epoch.\n\
         - emis_frac@wt: emission leg's share of budget at the worst-throttle\n\
           epoch — the fee leg (1-this) is disposition-neutral, so this bounds\n\
           how much of TOTAL budget the 0.8x floor can even touch."
    );

    let json = serde_json::to_string_pretty(&results).expect("JSON serialization failed");
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(json.as_bytes()).expect("write failed");
    stdout.write_all(b"\n").expect("write failed");
    eprintln!("\nF-B1c-c2 scenario set complete. Per-epoch JSON written to stdout.");
}

#[cfg(test)]
mod tests {
    use super::{sole_run_conflict, NAMED_RUNS};

    /// The trace's own check, the one the tests below read.
    fn growth_trace_conflict<'a>(args: impl IntoIterator<Item = &'a str>) -> Option<&'static str> {
        sole_run_conflict("--growth-trace", args)
    }

    #[test]
    fn placement_values_conflict_with_standalone_runs() {
        for mode in ["--growth-trace", "--economies", "--economies-slice"] {
            for (arg, name) in [
                ("--placement=off", "--placement"),
                ("--placement-year=30", "--placement-year"),
                ("--placement-role=claim-capacity", "--placement-role"),
            ] {
                assert_eq!(sole_run_conflict(mode, [mode, arg]), Some(name));
            }
        }
    }

    #[test]
    fn growth_trace_runs_alone() {
        assert_eq!(growth_trace_conflict(["shekyl-economics-sim"]), None);
        assert_eq!(growth_trace_conflict(["--growth-trace"]), None);
        assert_eq!(
            growth_trace_conflict(["--fee-floor", "--growth-trace"]),
            Some("--fee-floor")
        );
    }

    /// Every named mode, control flag and instrument. A mode `main` grows
    /// is one of these, or the trace will run it and return.
    #[test]
    fn growth_trace_refuses_every_other_named_mode() {
        assert_eq!(
            NAMED_RUNS,
            [
                "--stage2",
                "--esr10",
                "--eup4",
                "--jg-grid",
                "--fb1c-c2",
                "--fee-ladder",
                "--fee-floor",
                "--secret-draw",
                "--secret-draw-production",
                "--draw-capacity",
                "--gate7",
                "--goal6",
                "--launch",
                "--placement",
                "--placement-year",
                "--placement-role",
                "--miner-net",
                "--seed-spread",
                "--control-flat-fee",
                "--control-steady-traffic",
                "--economies",
                "--economies-slice",
                "--growth-trace",
            ]
        );
        for flag in NAMED_RUNS.iter().filter(|flag| **flag != "--growth-trace") {
            assert_eq!(
                growth_trace_conflict(["--growth-trace", flag]),
                Some(*flag),
                "{flag}"
            );
        }
        for instrument in crate::eup4::Instrument::ALL {
            let flag = instrument.flag();
            assert_eq!(
                growth_trace_conflict(["--growth-trace", flag]),
                Some(flag),
                "{flag}"
            );
        }
    }

    /// Each economies mode runs alone. A sweep mode beside one would have
    /// let its `--set` past `main`'s override check and printed a parameter
    /// the economies did not run on; the other economies mode would have
    /// been silently dropped.
    #[test]
    fn each_economies_mode_refuses_every_other_named_run() {
        for mode in ["--economies", "--economies-slice"] {
            assert_eq!(sole_run_conflict(mode, [mode]), None);
            assert_eq!(
                sole_run_conflict(mode, [mode, "--stage2", "--set", "economic.x=1"]),
                Some("--stage2")
            );
            for flag in NAMED_RUNS.iter().filter(|flag| **flag != mode) {
                assert_eq!(sole_run_conflict(mode, [mode, flag]), Some(*flag), "{flag}");
            }
            for instrument in crate::eup4::Instrument::ALL {
                let flag = instrument.flag();
                assert_eq!(sole_run_conflict(mode, [mode, flag]), Some(flag), "{flag}");
            }
        }
    }

    /// Every flag `main` reads is the trace's own, `--set` (whose overrides
    /// `main` refuses outside the sweep modes, before the trace), or one the
    /// trace refuses. Read from this file's source, so a mode added to
    /// `main` and not to [`NAMED_RUNS`] fails here. The
    /// instruments' flags are `eup4`'s and are refused through
    /// `Instrument::ALL`.
    #[test]
    fn every_flag_main_reads_is_refused_beside_the_trace() {
        // Cut at this module's own header: a comment above `mod record`
        // names the attribute too.
        let (code, _) = include_str!("main.rs")
            .split_once("#[cfg(test)]\nmod tests {")
            .expect("main's code precedes its tests");
        let flags: Vec<&str> = code
            .match_indices("\"--")
            .filter_map(|(at, _)| {
                let rest = &code[at + 1..];
                rest.find('"').map(|end| &rest[..end])
            })
            .filter(|flag| {
                flag[2..]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            })
            .collect();
        assert!(
            flags.contains(&"--growth-trace") && flags.contains(&"--stage2"),
            "the scan reads main's flags: {flags:?}"
        );
        for flag in flags {
            assert!(
                flag == "--set" || NAMED_RUNS.contains(&flag),
                "{flag} is read by main and not refused beside --growth-trace"
            );
        }
    }
}
