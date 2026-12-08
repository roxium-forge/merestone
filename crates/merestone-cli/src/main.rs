//! `merestone` — durability assessment for post-quantum crypto systems.
//!
//! Three questions, three commands:
//! what is exposed (`assay`), what it costs (`budget`), what to do first (`plan`).

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use merestone_cbom::{ingest, Primitive};
use merestone_core::{budget, human_bytes, BudgetInput};

const USAGE: &str = "\
merestone — durability assessment for post-quantum crypto systems

USAGE:
    merestone <COMMAND> [OPTIONS]

COMMANDS:
    budget    What migration costs in bytes and storage, at your throughput
    assay     Read a CycloneDX CBOM and report exposed primitives
    plan      Print the migration phase model from spec/PQM-001
    matrix    Print the compatibility matrix (data/compat-matrix.tsv)
    help      Show this message

BUDGET OPTIONS:
    --tps <N>        transactions per second        [default: 1000]
    --sigs <N>       signature ops per transaction  [default: 1]
    --payload <N>    payload bytes per transaction  [default: 250]
    --years <N>      retention period in years      [default: 10]
    --peers <N>      gossip peers                   [default: 8]

ASSAY OPTIONS:
    --fail-on-vulnerable   exit non-zero if any quantum-vulnerable primitive is found
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("budget") => budget_cmd(&args[1..]),
        Some("assay") => assay_cmd(&args[1..]),
        Some("plan") => plan_cmd(),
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
