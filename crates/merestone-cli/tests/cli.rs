//! Integration tests: run the real binary the way a user does.
//!
//! Unit tests prove the arithmetic. These prove the tool is usable: that a
//! ledger on disk produces a report, that a bad ledger fails loudly with a line
//! number, and that the CI gate actually gates.

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_merestone");

/// Path to a file in the repository's `fixtures/` directory.
fn fixture(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop(); // crates/merestone-cli -> crates/
    path.pop(); // crates/ -> repository root
    path.push("fixtures");
    path.push(name);
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to spawn merestone")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_lists_every_command() {
    let out = run(&["help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    for command in [
        "budget", "assay", "exposure", "diff", "plan", "report", "matrix",
    ] {
        assert!(text.contains(command), "help should mention {command}");
    }
}

#[test]
fn unknown_command_fails_and_prints_usage() {
    let out = run(&["nonsense"]);
    assert!(!out.status.success(), "unknown command must exit non-zero");
    assert!(stderr(&out).contains("unknown command"));
    assert!(stdout(&out).contains("USAGE"));
}

#[test]
fn exposure_reads_a_ledger_and_separates_structural_from_operational() {
    let ledger = fixture("example-ledger.tsv");
    let out = run(&["exposure", ledger.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(text.contains("structural"));
    assert!(text.contains("operational"));
    assert!(text.contains("compensated"));
    assert!(text.contains("at risk (structural + operational)"));
    assert!(
        text.contains("412.5 BTC"),
        "largest structural class should appear"
    );
}

#[test]
fn exposure_on_a_bad_ledger_names_the_line() {
    let mut path = std::env::temp_dir();
    path.push(format!("merestone-bad-{}.tsv", std::process::id()));
    std::fs::write(&path, "P2PK\tnonsense\t1\t100\n").unwrap();

    let out = run(&["exposure", path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("line 1"), "stderr: {}", stderr(&out));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn plan_with_a_ledger_emits_ordered_markdown() {
    let ledger = fixture("example-ledger.tsv");
    let out = run(&["plan", ledger.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(text.starts_with("# Migration plan"));
    assert!(text.contains("Phase 2 - Rotate, in this order"));
    // The largest structural class must be the first rotation target.
    let phase_two = text
        .split("Phase 2 - Rotate")
        .nth(1)
        .expect("phase 2 section");
    let first_row = phase_two
        .lines()
        .find(|l| l.starts_with("| 1 |"))
        .expect("a first row");
    assert!(first_row.contains("P2PK-legacy"), "got: {first_row}");
}

#[test]
fn plan_without_a_ledger_still_prints_the_phase_model() {
    let out = run(&["plan"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("Phase 0"));
    assert!(text.contains("Phase 3"));
}

#[test]
fn report_writes_a_brief_to_a_file() {
    let ledger = fixture("example-ledger.tsv");
    let mut path = std::env::temp_dir();
    path.push(format!("merestone-brief-{}.md", std::process::id()));

    let out = run(&[
        "report",
        ledger.to_str().unwrap(),
        "--tps",
        "10000",
        "--out",
        path.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("wrote"));

    let brief = std::fs::read_to_string(&path).expect("brief should exist");
    assert!(brief.contains("# Post-quantum exposure brief"));
    assert!(brief.contains("## 1. What is exposed"));
    assert!(brief.contains("## 2. What migration costs"));
    assert!(brief.contains("## 3. What to do first"));
    assert!(
        brief.contains("ml-dsa-65"),
        "budget table should be present"
    );
    assert!(brief.contains("does not replace an audit"));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn assay_finds_vulnerable_primitives_in_a_cbom() {
    let cbom = fixture("sample-cbom.json");
    let out = run(&["assay", cbom.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(text.contains("VULNERABLE"));
    assert!(text.contains("3 vulnerable"), "text: {text}");
    assert!(text.contains("1 unclassified"));
}

#[test]
fn assay_gate_exits_non_zero_on_vulnerable_input() {
    let cbom = fixture("sample-cbom.json");
    let out = run(&["assay", cbom.to_str().unwrap(), "--fail-on-vulnerable"]);
    assert!(!out.status.success(), "the CI gate must fail the build");
    assert!(stderr(&out).contains("failing"));
}

#[test]
fn budget_reports_the_expected_order_of_magnitude() {
    let out = run(&["budget", "--tps", "10000"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("ml-dsa-65"));
    assert!(text.contains("31.56 MiB"), "10k tx/s of ML-DSA-65: {text}");
    assert!(text.contains("51.7x"));
}

#[test]
fn matrix_prints_the_compatibility_table() {
    let matrix = fixture("../data/compat-matrix.tsv");
    let out = run(&["matrix", matrix.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("QRL"));
    assert!(text.contains("by-default"));
}

#[test]
fn diff_reports_a_real_reduction_in_exposure() {
    let before = fixture("example-ledger.tsv");
    let after = fixture("example-ledger-after.tsv");
    let out = run(&["diff", before.to_str().unwrap(), after.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let text = stdout(&out);
    assert!(
        text.contains("P2PK-legacy"),
        "the rotated class must appear"
    );
    assert!(
        text.contains("P2MR-migrated"),
        "the receiving class must appear"
    );
    assert!(text.contains("reduced"), "at-risk must fall: {text}");
    // 802.5 BTC at risk before, 240 BTC after.
    assert!(text.contains("240 BTC"), "after-figure: {text}");
}

#[test]
fn diff_gate_fails_when_exposure_grows() {
    // Run the comparison backwards: that is an increase.
    let before = fixture("example-ledger-after.tsv");
    let after = fixture("example-ledger.tsv");
    let out = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--fail-on-increase",
    ]);
    assert!(!out.status.success(), "the gate must fail on growth");
    assert!(stderr(&out).contains("increased"));
}

#[test]
fn diff_without_two_paths_is_a_usage_error() {
    let out = run(&["diff", "only-one.tsv"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("expected two ledger files"));
}
