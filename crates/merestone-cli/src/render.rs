//! Rendering: plain-text tables, the sequencing plan, and the Exposure Brief.
//!
//! Output is deliberately Markdown and plain text. A report that only opens in
//! a proprietary viewer is a report that does not get read.

use merestone_core::exposure::ExposureLedger;
use merestone_core::units::{format_pct, format_sats, thousands};
use merestone_core::{budget, human_bytes, BudgetInput, ExposureClass};

/// The tool version, baked in at compile time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('~');
    out
}

/// A fixed-width exposure table for the terminal.
pub fn exposure_table(ledger: &ExposureLedger) -> String {
    let total = ledger.total_value();
    let mut out = String::new();
    out.push_str(&format!(
        "{:<28} {:<14} {:>12} {:>16} {:>8}\n",
        "address class", "exposure", "addresses", "value", "share"
    ));
    out.push_str(&"-".repeat(84));
    out.push('\n');
    for class in ledger.by_value() {
        out.push_str(&format!(
            "{:<28} {:<14} {:>12} {:>16} {:>8}\n",
            truncate(&class.name, 28),
            class.exposure.label(),
            thousands(class.addresses),
            format_sats(class.value),
            format_pct(class.value, total)
        ));
    }
    out.push_str(&"-".repeat(84));
    out.push('\n');
    out.push_str(&format!(
        "{:<28} {:<14} {:>12} {:>16} {:>8}\n",
        "total",
        "",
        thousands(ledger.total_addresses()),
        format_sats(total),
        "100.0%"
    ));
    out
}

/// Two lines that state what is actually at risk.
pub fn at_risk_summary(ledger: &ExposureLedger) -> String {
    format!(
        "at risk (structural + operational): {} of {} ({})\ncompensated: {} ({})",
        format_sats(ledger.at_risk()),
        format_sats(ledger.total_value()),
        format_pct(ledger.at_risk(), ledger.total_value()),
        format_sats(ledger.value_by(merestone_core::ExposureClass::Compensated)),
        format_pct(
            ledger.value_by(merestone_core::ExposureClass::Compensated),
            ledger.total_value()
        ),
    )
}

/// Markdown table of every scheme against one workload.
pub fn budget_table_markdown(input: &BudgetInput) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Throughput assumed: **{} tx/s**, {} signature op(s) per transaction, \
         {} bytes of payload, {} year retention, {} peers.\n\n",
        thousands(input.tx_per_second),
        input.sigs_per_tx,
        input.payload_bytes_per_tx,
        input.retention_years,
        input.peers
    ));
    out.push_str("| scheme | per second | per day | per year | vs ed25519 |\n");
    out.push_str("|---|---:|---:|---:|---:|\n");
    for row in budget::table(input) {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {:.1}x |\n",
            row.scheme.name(),
            human_bytes(row.bytes_per_second),
            human_bytes(row.bytes_per_day),
            human_bytes(row.storage_bytes_per_year),
            row.scheme.multiplier_vs_ed25519()
        ));
    }
    out.push_str("\nSignature bytes only. Payload, consensus overhead and indexes are extra.\n");
    out
}

/// The four migration phases, as Markdown sections. Shared by the plan and the
/// brief so the two can never drift apart.
fn plan_sections(ledger: &ExposureLedger) -> String {
    let mut out = String::new();

    out.push_str("## Phase 0 - Measure: complete\n\n");
    out.push_str(&format!(
        "This plan was generated from {} address classes covering {} addresses.\n\n",
        ledger.classes().len(),
        thousands(ledger.total_addresses())
    ));

    out.push_str("## Phase 1 - Prepare (no funds move)\n\n");
    out.push_str("Applies to every class below. Nothing on-chain changes in this phase.\n\n");
    out.push_str("1. Ship post-quantum signing behind a disabled flag.\n");
    out.push_str("2. Publish the capacity budget for the target output type.\n");
    out.push_str("3. Confirm which counterparties, wallets and indexers accept it.\n\n");
    out.push_str(
        "**Acceptance:** a hybrid transaction verifies on testnet. **Rollback:** \
                  disable the flag; the chain state is untouched.\n\n",
    );

    let ordered = ledger.actionable_by_value();
    out.push_str("## Phase 2 - Rotate, in this order\n\n");
    if ordered.is_empty() {
        out.push_str("Nothing to rotate: no class in this ledger is still actionable.\n\n");
    } else {
        out.push_str(
            "Ordered by value at risk. Structural classes come first, because a new \
                      key does not protect a balance whose public key is already on-chain.\n\n",
        );
        out.push_str("| # | address class | exposure | addresses | value | acceptance |\n");
        out.push_str("|---:|---|---|---:|---:|---|\n");
        for (i, class) in ordered.iter().enumerate() {
            let acceptance = match class.exposure {
                ExposureClass::Structural => {
                    "all addresses spent to a PQ-safe output type; re-measure to confirm"
                }
                ExposureClass::Operational => {
                    "rekeyed, or moved behind a signer with a written and tested process"
                }
                ExposureClass::Compensated => "none",
            };
            out.push_str(&format!(
                "| {} | `{}` | {} | {} | {} | {} |\n",
                i + 1,
                class.name,
                class.exposure.label(),
                thousands(class.addresses),
                format_sats(class.value),
                acceptance
            ));
        }
        out.push('\n');
    }

    out.push_str("## Phase 3 - Enforce\n\n");
    out.push_str(
        "Retire classical keys where the protocol allows it, then re-run this plan quarterly. \
         A plan older than the chain state it describes is a wrong plan.\n\n",
    );

    out.push_str("## Caveats\n\n");
    out.push_str(
        "- Classification follows `spec/PQM-001.adoc`. Where a rule is debatable, \
                  the spec says so rather than deciding silently.\n",
    );
    out.push_str("- This is a planning document, not an audit.\n");
    out.push_str("- Accounts are presumed unspent unless the ledger states otherwise.\n");
    out
}

/// The standalone migration plan, as Markdown.
pub fn plan_markdown(source: &str, ledger: &ExposureLedger, date: &str) -> String {
    let total = ledger.total_value();
    let mut out = String::new();
    out.push_str("# Migration plan\n\n");
    out.push_str(&format!(
        "Source ledger: `{source}`  \nGenerated: {date} by merestone {VERSION}\n\n"
    ));

    out.push_str("| exposure class | value | share |\n|---|---:|---:|\n");
    for class in ExposureClass::ALL {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            class.label(),
            format_sats(ledger.value_by(class)),
            format_pct(ledger.value_by(class), total)
        ));
    }
    out.push_str(&format!(
        "| **total** | **{}** | 100.0% |\n\n",
        format_sats(total)
    ));

    out.push_str(&plan_sections(ledger));
    out
}

/// The full exposure brief: what is exposed, what it costs, what to do first.
pub fn brief_markdown(
    source: &str,
    ledger: &ExposureLedger,
    input: &BudgetInput,
    date: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# Post-quantum exposure brief\n\n");
    out.push_str(&format!(
        "Prepared {date} with merestone {VERSION}. Source ledger: `{source}`.\n\n"
    ));

    out.push_str("## 1. What is exposed\n\n```\n");
    out.push_str(&exposure_table(ledger));
    out.push_str(&at_risk_summary(ledger));
    out.push_str("\n```\n\n");

    out.push_str("Why the split matters:\n\n");
    for class in ExposureClass::ALL {
        out.push_str(&format!(
            "- **{}** - {}\n",
            class.label(),
            class.explanation()
        ));
    }
    out.push('\n');

    out.push_str("## 2. What migration costs\n\n");
    out.push_str(&budget_table_markdown(input));
    out.push('\n');

    out.push_str("## 3. What to do first\n\n");
    out.push_str(&plan_sections(ledger));

    out.push_str("\n---\n\n");
    out.push_str(
        "Prepared by merestone, an open-source (Apache-2.0) durability assessment tool. \
         The figures above are derived from published signature sizes and from \
         the ledger supplied by the operator. merestone does not read the chain, \
         does not hold keys, and does not replace an audit.\n",
    );
    out
}

/// Signed change for one class, in BTC or "no change".
fn signed_change(delta: i128) -> String {
    if delta == 0 {
        return "no change".to_string();
    }
    let sign = if delta < 0 { "-" } else { "+" };
    format!("{sign}{}", format_sats(delta.unsigned_abs() as u64))
}

/// A table of what changed between two measurements.
pub fn diff_table(deltas: &[merestone_core::ClassDelta]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<28} {:<14} {:>16} {:>16} {:>16}\n",
        "address class", "exposure", "before", "after", "change"
    ));
    out.push_str(&"-".repeat(94));
    out.push('\n');
    for delta in deltas {
        let change = delta.delta();
        let trend = if change == 0 {
            "-"
        } else if delta.exposure == ExposureClass::Compensated {
            // Growth in a compensated class is progress, not deterioration.
            if change > 0 {
                "migrated"
            } else {
                "un-migrated"
            }
        } else if change < 0 {
            "reduced"
        } else {
            "GREW"
        };
        out.push_str(&format!(
            "{:<28} {:<14} {:>16} {:>16} {:>16}  {}\n",
            truncate(&delta.name, 28),
            delta.exposure.label(),
            format_sats(delta.before),
            format_sats(delta.after),
            signed_change(delta.delta()),
            trend
        ));
    }
    out
}
