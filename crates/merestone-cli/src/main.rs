//! `merestone` — durability assessment for post-quantum crypto systems.
//!
//! Three questions, three commands:
//! what is exposed (`assay`), what it costs (`budget`), what to do first (`plan`).

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

mod render;

use merestone_cbom::{ingest, Primitive};
use merestone_core::exposure::ExposureLedger;
use merestone_core::units::today_utc;
use merestone_core::{budget, human_bytes, BudgetInput};

const USAGE: &str = "\
merestone — durability assessment for post-quantum crypto systems

USAGE:
    merestone <COMMAND> [OPTIONS]

COMMANDS:
    budget    What migration costs in bytes and storage, at your throughput
    assay     Read a CycloneDX CBOM and report exposed primitives
    exposure  Read an exposure ledger and report what is actually at risk
    diff      Compare two ledgers: did exposure actually fall?
    plan      The migration phase model, or a sequenced plan from a ledger
    report    Write a full exposure brief (Markdown)
    matrix    Print the compatibility matrix (data/compat-matrix.tsv)
    help      Show this message

LEDGER FORMAT (tab-separated, used by `exposure`, `plan` and `report`):
    address_class<TAB>exposure<TAB>addresses<TAB>value
    exposure is structural | operational | compensated
    value is in the chain's smallest unit (sats for Bitcoin)

BUDGET OPTIONS:
    --tps <N>        transactions per second        [default: 1000]
    --sigs <N>       signature ops per transaction  [default: 1]
    --payload <N>    payload bytes per transaction  [default: 250]
    --years <N>      retention period in years      [default: 10]
    --peers <N>      gossip peers                   [default: 8]

ASSAY OPTIONS:
    --fail-on-vulnerable   exit non-zero if any quantum-vulnerable primitive is found

PLAN / REPORT OPTIONS:
    --out <FILE>           write Markdown to FILE instead of stdout
    --tps, --sigs, ...     same workload flags as budget

DIFF OPTIONS:
    --fail-on-increase     exit non-zero if exposure grew since the previous ledger
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("budget") => budget_cmd(&args[1..]),
        Some("assay") => assay_cmd(&args[1..]),
        Some("exposure") => exposure_cmd(&args[1..]),
        Some("diff") => diff_cmd(&args[1..]),
        Some("plan") => plan_dispatch(&args[1..]),
        Some("report") => report_cmd(&args[1..]),
        Some("matrix") => matrix_cmd(&args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command: {other}\n");
            println!("{USAGE}");
            ExitCode::FAILURE
        }
        None => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
    }
}

fn opt_u64(args: &[String], name: &str, default: u64) -> u64 {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn budget_cmd(args: &[String]) -> ExitCode {
    let input = BudgetInput {
        tx_per_second: opt_u64(args, "--tps", 1_000),
        sigs_per_tx: opt_u64(args, "--sigs", 1) as u32,
        payload_bytes_per_tx: opt_u64(args, "--payload", 250),
        retention_years: opt_u64(args, "--years", 10) as u32,
        peers: opt_u64(args, "--peers", 8) as u32,
    };

    println!(
        "merestone budget — {} tx/s · {} sig/tx · {}y retention · {} peers",
        input.tx_per_second, input.sigs_per_tx, input.retention_years, input.peers
    );
    println!();
    println!(
        "{:<20} {:>12} {:>12} {:>12} {:>11}",
        "scheme", "per second", "per day", "per year", "vs ed25519"
    );
    for b in budget::table(&input) {
        println!(
            "{:<20} {:>12} {:>12} {:>12} {:>10.1}x",
            b.scheme.name(),
            human_bytes(b.bytes_per_second),
            human_bytes(b.bytes_per_day),
            human_bytes(b.storage_bytes_per_year),
            b.scheme.multiplier_vs_ed25519()
        );
    }
    println!();
    println!("Signature bytes only. Payload, consensus overhead and indexes are extra.");
    println!("Every figure is derived from published sizes; see spec/PQM-001.adoc.");
    ExitCode::SUCCESS
}

fn assay_cmd(args: &[String]) -> ExitCode {
    let path = match args.iter().find(|a| !a.starts_with("--")) {
        Some(p) => p,
        None => {
            eprintln!("assay: expected a path to a CycloneDX CBOM file\n");
            return ExitCode::FAILURE;
        }
    };

    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("assay: cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let cbom = match ingest(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("assay: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("merestone assay — {path}");
    println!();
    println!("{:<36} {:<14} quantum", "algorithm", "primitive");
    for asset in &cbom.assets {
        let verdict = if asset.quantum_vulnerable {
            "VULNERABLE"
        } else if asset.primitive == Primitive::Other {
            "review"
        } else {
            "clear"
        };
        println!(
            "{:<36} {:<14} {}",
            asset.name,
            asset.primitive.label(),
            verdict
        );
    }
    println!();
    println!(
        "{} assets · {} vulnerable · {} unclassified",
        cbom.assets.len(),
        cbom.vulnerable(),
        cbom.unclassified()
    );

    if has_flag(args, "--fail-on-vulnerable") && cbom.vulnerable() > 0 {
        eprintln!("assay: failing because vulnerable primitives were found");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn plan_cmd() -> ExitCode {
    println!("merestone plan — the phase model (normative text in spec/PQM-001.adoc)");
    println!();
    println!("Phase 0 · MEASURE");
    println!("  Inventory every key, classify each output type, produce the exposure ledger.");
    println!(
        "  Acceptance: structural and operational exposure are separated, with value in each."
    );
    println!();
    println!("Phase 1 · PREPARE  (no funds move)");
    println!("  Ship PQ signing behind a flag; publish the capacity budget; confirm which");
    println!("  counterparties, wallets and indexers must support the new output type.");
    println!("  Acceptance: a hybrid dual-signature transaction verifies on testnet.");
    println!("  Rollback: disable the flag. Nothing on-chain has changed.");
    println!();
    println!("Phase 2 · ROTATE  (structural exposure first)");
    println!("  Move funds out of revealed-public-key outputs. A new key cannot protect");
    println!("  these, because the old key already controls them.");
    println!("  Acceptance: structural exposure reaches zero for the target set.");
    println!();
    println!("Phase 3 · ENFORCE");
    println!("  Retire classical keys where the protocol allows it; re-measure quarterly.");
    println!("  Acceptance: `merestone assay` shows no classical signature primitives");
    println!("  remaining in the signing path.");
    ExitCode::SUCCESS
}

fn matrix_cmd(args: &[String]) -> ExitCode {
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(String::as_str)
        .unwrap_or("data/compat-matrix.tsv");

    match fs::read_to_string(Path::new(path)) {
        Ok(text) => {
            for line in text.lines() {
                if line.starts_with('#') || line.trim().is_empty() {
                    continue;
                }
                let cells: Vec<&str> = line.split('\t').collect();
                println!("{}", cells.join("  ·  "));
            }
            println!();
            println!("Source: {path}. Every row carries the date it was last verified.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("matrix: cannot read {path}: {e}");
            eprintln!("matrix: run from the repository root, or pass the file path explicitly");
            ExitCode::FAILURE
        }
    }
}

/// First non-flag argument, skipping values that belong to flags.
fn positional(args: &[String]) -> Option<&str> {
    const VALUE_FLAGS: [&str; 7] = [
        "--out",
        "--tps",
        "--sigs",
        "--payload",
        "--years",
        "--peers",
        "--ledger",
    ];
    let mut expect_value = false;
    for arg in args {
        if expect_value {
            expect_value = false;
            continue;
        }
        if VALUE_FLAGS.contains(&arg.as_str()) {
            expect_value = true;
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        return Some(arg.as_str());
    }
    None
}

fn opt_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn budget_input(args: &[String]) -> BudgetInput {
    BudgetInput {
        tx_per_second: opt_u64(args, "--tps", 1_000),
        sigs_per_tx: opt_u64(args, "--sigs", 1) as u32,
        payload_bytes_per_tx: opt_u64(args, "--payload", 250),
        retention_years: opt_u64(args, "--years", 10) as u32,
        peers: opt_u64(args, "--peers", 8) as u32,
    }
}

fn load_ledger(path: &str) -> Result<ExposureLedger, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    ExposureLedger::from_tsv(&text).map_err(|e| format!("{path}: {e}"))
}

fn emit(document: &str, out: Option<&str>) -> ExitCode {
    match out {
        Some(path) => match fs::write(path, document) {
            Ok(()) => {
                println!("wrote {path}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("cannot write {path}: {e}");
                ExitCode::FAILURE
            }
        },
        None => {
            print!("{document}");
            ExitCode::SUCCESS
        }
    }
}

fn exposure_cmd(args: &[String]) -> ExitCode {
    let path = match positional(args) {
        Some(p) => p,
        None => {
            eprintln!("exposure: expected a ledger file (tab-separated)\n");
            eprintln!("  address_class<TAB>exposure<TAB>addresses<TAB>value");
            return ExitCode::FAILURE;
        }
    };
    let ledger = match load_ledger(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("exposure: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("merestone exposure - {path}");
    println!();
    print!("{}", render::exposure_table(&ledger));
    println!();
    println!("{}", render::at_risk_summary(&ledger));
    ExitCode::SUCCESS
}

fn plan_dispatch(args: &[String]) -> ExitCode {
    match positional(args) {
        None => plan_cmd(),
        Some(path) => {
            let ledger = match load_ledger(path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("plan: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let document = render::plan_markdown(path, &ledger, &today_utc());
            emit(&document, opt_value(args, "--out"))
        }
    }
}

fn report_cmd(args: &[String]) -> ExitCode {
    let path = match positional(args) {
        Some(p) => p,
        None => {
            eprintln!("report: expected a ledger file (tab-separated)\n");
            return ExitCode::FAILURE;
        }
    };
    let ledger = match load_ledger(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("report: {e}");
            return ExitCode::FAILURE;
        }
    };
    let input = budget_input(args);
    let document = render::brief_markdown(path, &ledger, &input, &today_utc());
    emit(&document, opt_value(args, "--out"))
}

/// Every non-flag argument, in order, skipping values that belong to flags.
fn positionals(args: &[String]) -> Vec<&str> {
    const VALUE_FLAGS: [&str; 7] = [
        "--out",
        "--tps",
        "--sigs",
        "--payload",
        "--years",
        "--peers",
        "--ledger",
    ];
    let mut found = Vec::new();
    let mut expect_value = false;
    for arg in args {
        if expect_value {
            expect_value = false;
            continue;
        }
        if VALUE_FLAGS.contains(&arg.as_str()) {
            expect_value = true;
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        found.push(arg.as_str());
    }
    found
}

fn diff_cmd(args: &[String]) -> ExitCode {
    let paths = positionals(args);
    if paths.len() < 2 {
        eprintln!("diff: expected two ledger files: <before.tsv> <after.tsv>\n");
        eprintln!("  merestone diff old-ledger.tsv new-ledger.tsv");
        return ExitCode::FAILURE;
    }

    let before = match load_ledger(paths[0]) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("diff: {e}");
            return ExitCode::FAILURE;
        }
    };
    let after = match load_ledger(paths[1]) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("diff: {e}");
            return ExitCode::FAILURE;
        }
    };

    let deltas = merestone_core::diff_ledgers(&before, &after);
    println!("merestone diff - {} -> {}", paths[0], paths[1]);
    println!();
    print!("{}", render::diff_table(&deltas));
    println!();
    println!("{}", merestone_core::verdict(&before, &after));

    if has_flag(args, "--fail-on-increase") && after.at_risk() > before.at_risk() {
        eprintln!("diff: exposure increased since the previous measurement");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
