//! Migration capacity budgets.
//!
//! Post-quantum signatures are large — ML-DSA-65 is roughly 52 times an
//! Ed25519 signature. Nobody publishes what that does to a chain at 10k
//! transactions per second, which is why this module exists: it turns a
//! signature size into bytes per second, storage per year, and gossip load.
//!
//! The arithmetic is deliberately simple and auditable. It is a planning
//! floor, not a benchmark: real numbers depend on wire format, batching and
//! compression, all of which are measured separately in `benches/`.

use crate::schemes::SigScheme;

/// Seconds in a day.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Days in a year. Fixed at 365 so results are reproducible.
pub const DAYS_PER_YEAR: u64 = 365;

/// The workload you are planning for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetInput {
    /// Sustained transactions per second.
    pub tx_per_second: u64,
    /// Signature operations per transaction (inputs, witnesses, multisig).
    pub sigs_per_tx: u32,
    /// Payload bytes per transaction, excluding signatures.
    pub payload_bytes_per_tx: u64,
    /// How many years the data must be retained.
    pub retention_years: u32,
    /// Number of peers each transaction is gossiped to.
    pub peers: u32,
}

impl Default for BudgetInput {
    fn default() -> Self {
        Self {
            tx_per_second: 1_000,
            sigs_per_tx: 1,
            payload_bytes_per_tx: 250,
            retention_years: 10,
            peers: 8,
        }
    }
}

/// The answer for one signature scheme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SchemeBudget {
    pub scheme: SigScheme,
    /// Total signature bytes carried by one transaction.
    pub sig_bytes_per_tx: u64,
    /// Signature bytes accepted per second.
    pub bytes_per_second: u64,
    pub bytes_per_day: u64,
    /// Signature bytes accumulated in one year.
    pub storage_bytes_per_year: u64,
    /// Signature bytes accumulated over the full retention period.
    pub storage_bytes_retention: u64,
    /// Signature bytes pushed to the network per second.
    pub gossip_bytes_per_second: u64,
    /// Signature bytes divided by payload bytes for one transaction.
    /// Above 1.0 means signatures are the bulk of your traffic.
    pub overhead_ratio: f64,
}

/// Compute the budget for one scheme.
pub fn compute(scheme: SigScheme, input: &BudgetInput) -> SchemeBudget {
    let sig_bytes_per_tx = scheme.signature_bytes() as u64 * input.sigs_per_tx as u64;
    let bytes_per_second = input.tx_per_second.saturating_mul(sig_bytes_per_tx);
    let bytes_per_day = bytes_per_second.saturating_mul(SECONDS_PER_DAY);
    let storage_bytes_per_year = bytes_per_day.saturating_mul(DAYS_PER_YEAR);
    let storage_bytes_retention =
        storage_bytes_per_year.saturating_mul(input.retention_years as u64);
    let gossip_bytes_per_second = bytes_per_second.saturating_mul(input.peers as u64);
    let overhead_ratio = if input.payload_bytes_per_tx == 0 {
        0.0
    } else {
        sig_bytes_per_tx as f64 / input.payload_bytes_per_tx as f64
    };

    SchemeBudget {
        scheme,
        sig_bytes_per_tx,
        bytes_per_second,
        bytes_per_day,
        storage_bytes_per_year,
        storage_bytes_retention,
        gossip_bytes_per_second,
        overhead_ratio,
    }
}

/// Compute the budget for every known scheme, for side-by-side comparison.
pub fn table(input: &BudgetInput) -> Vec<SchemeBudget> {
    SigScheme::ALL.iter().map(|s| compute(*s, input)).collect()
}

/// Format a byte count for humans, using binary units.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ten_thousand_tps() -> BudgetInput {
        BudgetInput {
            tx_per_second: 10_000,
            sigs_per_tx: 1,
            ..BudgetInput::default()
        }
    }

    #[test]
    fn ml_dsa_65_at_ten_thousand_tps_matches_hand_arithmetic() {
        let b = compute(SigScheme::MlDsa65, &ten_thousand_tps());
        // 3,309 bytes x 10,000 tx/s
        assert_eq!(b.bytes_per_second, 33_090_000);
        assert_eq!(b.bytes_per_day, 33_090_000 * 86_400);
        assert_eq!(b.storage_bytes_per_year, 33_090_000 * 86_400 * 365);
    }

    #[test]
    fn ed25519_baseline_is_two_orders_of_magnitude_cheaper() {
        let input = ten_thousand_tps();
        let ed = compute(SigScheme::Ed25519, &input);
        let pq = compute(SigScheme::MlDsa65, &input);
        assert_eq!(ed.bytes_per_second, 640_000);
        let ratio = pq.bytes_per_second as f64 / ed.bytes_per_second as f64;
        assert!(ratio > 50.0 && ratio < 53.0, "expected ~51.7x, got {ratio}");
    }

    #[test]
    fn retention_multiplies_yearly_storage() {
        let input = BudgetInput {
            retention_years: 5,
            ..ten_thousand_tps()
        };
        let b = compute(SigScheme::MlDsa65, &input);
        assert_eq!(b.storage_bytes_retention, b.storage_bytes_per_year * 5);
    }

    #[test]
    fn zero_payload_does_not_divide_by_zero() {
        let input = BudgetInput {
            payload_bytes_per_tx: 0,
            ..BudgetInput::default()
        };
        assert_eq!(compute(SigScheme::MlDsa65, &input).overhead_ratio, 0.0);
    }

    #[test]
    fn table_covers_every_scheme() {
        assert_eq!(table(&BudgetInput::default()).len(), SigScheme::ALL.len());
    }

    #[test]
    fn human_bytes_reads_like_a_report() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.00 KiB");
        assert_eq!(human_bytes(33_090_000), "31.56 MiB");
    }
}
