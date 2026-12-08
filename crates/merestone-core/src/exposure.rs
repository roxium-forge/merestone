//! Exposure classification.
//!
//! The single question this module exists to answer:
//!
//! > If I add a post-quantum key today, does the money actually become safe?
//!
//! Often the answer is no. If a public key is already recorded on-chain, an
//! attacker with a quantum computer can derive the private key from *that*
//! key and move the funds before any new key is involved. Adding a PQ key
//! protects future coins, not the ones sitting behind an already-revealed
//! key. That distinction is [`ExposureClass::Structural`].

use std::fmt;

/// Why a balance is exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExposureClass {
    /// The public key is already recorded on-chain, or is revealed the moment
    /// the output is spent. A new PQ key does not help until the funds move.
    Structural,
    /// The key is not on-chain yet, but the operational practice is unsafe:
    /// hot keys, reused addresses, custodian process, backups, signer hygiene.
    /// Fixable by procedure or by rekeying.
    Operational,
    /// Mitigated: moved behind a PQ-safe or hash-locked output, or the
    /// classical key has been retired and can no longer move the balance.
    Compensated,
}

impl ExposureClass {
    /// All classes, most urgent first.
    pub const ALL: [ExposureClass; 3] = [
        ExposureClass::Structural,
        ExposureClass::Operational,
        ExposureClass::Compensated,
    ];

    /// Stable lowercase label used in reports.
    pub const fn label(self) -> &'static str {
        match self {
            ExposureClass::Structural => "structural",
            ExposureClass::Operational => "operational",
            ExposureClass::Compensated => "compensated",
        }
    }

    /// One line an auditor or an insurer can read without a glossary.
    pub const fn explanation(self) -> &'static str {
        match self {
            ExposureClass::Structural => {
                "public key already on-chain; a new key does not protect this until the funds move"
            }
            ExposureClass::Operational => {
                "key not yet revealed, but the signing practice is unsafe"
            }
            ExposureClass::Compensated => {
                "migrated to a PQ-safe or hash-locked output, or classical key retired"
            }
        }
    }

    /// Whether this class still needs work.
    pub const fn is_actionable(self) -> bool {
        !matches!(self, ExposureClass::Compensated)
    }
}

impl fmt::Display for ExposureClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A group of addresses sharing one output type and one exposure class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressClass {
    /// Output or key type, e.g. `P2PK`, `P2PKH`, `P2TR-keypath`, `account`.
    pub name: String,
    pub exposure: ExposureClass,
    pub addresses: u64,
    /// Value held, in the chain's smallest unit (sats for Bitcoin).
    pub value: u64,
}

impl AddressClass {
    pub fn new(
        name: impl Into<String>,
        exposure: ExposureClass,
        addresses: u64,
        value: u64,
    ) -> Self {
        Self {
            name: name.into(),
            exposure,
            addresses,
            value,
        }
    }
}

/// An ordered account of everything an operator holds, by exposure class.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExposureLedger {
    classes: Vec<AddressClass>,
}

impl ExposureLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, class: AddressClass) {
        self.classes.push(class);
    }

    pub fn classes(&self) -> &[AddressClass] {
        &self.classes
    }

    pub fn total_value(&self) -> u64 {
        self.classes.iter().map(|c| c.value).sum()
    }

    pub fn total_addresses(&self) -> u64 {
        self.classes.iter().map(|c| c.addresses).sum()
    }

    pub fn value_by(&self, class: ExposureClass) -> u64 {
        self.classes
            .iter()
            .filter(|c| c.exposure == class)
            .map(|c| c.value)
            .sum()
    }

    /// Share of total value in `class`, as a percentage (0.0 - 100.0).
    pub fn percent_by(&self, class: ExposureClass) -> f64 {
        let total = self.total_value();
        if total == 0 {
            0.0
        } else {
            self.value_by(class) as f64 / total as f64 * 100.0
        }
    }

    /// Value that still needs action: structural plus operational.
    pub fn at_risk(&self) -> u64 {
        self.value_by(ExposureClass::Structural) + self.value_by(ExposureClass::Operational)
    }

    pub fn at_risk_percent(&self) -> f64 {
        self.percent_by(ExposureClass::Structural) + self.percent_by(ExposureClass::Operational)
    }
}

/// A ledger file that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError {
    /// One-based line number in the source file.
    pub line: usize,
    pub message: String,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ledger line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for LedgerError {}

/// Parse an exposure class label. Case-insensitive.
pub fn parse_exposure_class(text: &str) -> Option<ExposureClass> {
    match text.trim().to_ascii_lowercase().as_str() {
        "structural" => Some(ExposureClass::Structural),
        "operational" => Some(ExposureClass::Operational),
        "compensated" => Some(ExposureClass::Compensated),
        _ => None,
    }
}

impl ExposureLedger {
    /// Read a tab-separated ledger.
    ///
    /// Columns, in order: `address_class`, `exposure`, `addresses`, `value`.
    /// Lines starting with `#` are comments; a header line beginning with
    /// `address_class` is skipped. `value` is in the chain's smallest unit
    /// (sats for Bitcoin).
    ///
    /// Errors carry the line number, because a ledger with a silently dropped
    /// row would understate exposure — which is the one failure mode this tool
    /// exists to prevent.
    pub fn from_tsv(input: &str) -> Result<Self, LedgerError> {
        let mut ledger = ExposureLedger::new();

        for (index, raw) in input.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cells: Vec<&str> = line.split('\t').map(str::trim).collect();
            if cells.len() < 4 {
                return Err(LedgerError {
                    line: line_no,
                    message: format!("expected 4 tab-separated columns, found {}", cells.len()),
                });
            }
            if cells[0].eq_ignore_ascii_case("address_class") {
                continue;
            }

            let exposure = parse_exposure_class(cells[1]).ok_or_else(|| LedgerError {
                line: line_no,
                message: format!(
                    "unknown exposure class '{}' (expected structural, operational or compensated)",
                    cells[1]
                ),
            })?;
            let addresses = cells[2].parse::<u64>().map_err(|_| LedgerError {
                line: line_no,
                message: format!("address count '{}' is not a whole number", cells[2]),
            })?;
            let value = cells[3].parse::<u64>().map_err(|_| LedgerError {
                line: line_no,
                message: format!("value '{}' is not a whole number of base units", cells[3]),
            })?;

            ledger.push(AddressClass::new(cells[0], exposure, addresses, value));
        }

        Ok(ledger)
    }

    /// Every class, highest value first.
    pub fn by_value(&self) -> Vec<&AddressClass> {
        let mut rows: Vec<&AddressClass> = self.classes.iter().collect();
        rows.sort_by(|a, b| b.value.cmp(&a.value).then_with(|| a.name.cmp(&b.name)));
        rows
    }

    /// Classes that still need action, highest value first. This is the order
    /// the migration should follow, so it is computed rather than left to the
    /// reader to eyeball a table.
    pub fn actionable_by_value(&self) -> Vec<&AddressClass> {
        self.by_value()
            .into_iter()
            .filter(|c| c.exposure.is_actionable())
            .collect()
    }

    /// Classes in one exposure class, highest value first.
    pub fn of_class(&self, class: ExposureClass) -> Vec<&AddressClass> {
        self.by_value()
            .into_iter()
            .filter(|c| c.exposure == class)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger() -> ExposureLedger {
        let mut l = ExposureLedger::new();
        l.push(AddressClass::new(
            "P2PK",
            ExposureClass::Structural,
            1_000,
            4_000,
        ));
        l.push(AddressClass::new(
            "P2PKH-reused",
            ExposureClass::Structural,
            2_000,
            2_000,
        ));
        l.push(AddressClass::new(
            "P2WPKH-hot",
            ExposureClass::Operational,
            500,
            3_000,
        ));
        l.push(AddressClass::new(
            "P2MR",
            ExposureClass::Compensated,
            100,
            1_000,
        ));
        l
    }

    #[test]
    fn totals_add_up() {
        let l = ledger();
        assert_eq!(l.total_value(), 10_000);
        assert_eq!(l.total_addresses(), 3_600);
    }

    #[test]
    fn structural_and_operational_are_at_risk() {
        let l = ledger();
        assert_eq!(l.value_by(ExposureClass::Structural), 6_000);
        assert_eq!(l.value_by(ExposureClass::Operational), 3_000);
        assert_eq!(l.at_risk(), 9_000);
        assert!((l.at_risk_percent() - 90.0).abs() < f64::EPSILON);
    }

    #[test]
    fn compensated_value_is_not_actionable() {
        let l = ledger();
        assert!((l.percent_by(ExposureClass::Compensated) - 10.0).abs() < f64::EPSILON);
        assert!(!ExposureClass::Compensated.is_actionable());
        assert!(ExposureClass::Structural.is_actionable());
    }

    #[test]
    fn empty_ledger_does_not_divide_by_zero() {
        let l = ExposureLedger::new();
        assert_eq!(l.percent_by(ExposureClass::Structural), 0.0);
        assert_eq!(l.at_risk(), 0);
    }

    const LEDGER_TSV: &str = "\
# comment line
address_class\texposure\taddresses\tvalue
P2PK\tstructural\t1200\t41250000000
P2PKH-reused\tstructural\t8400\t9500000000
P2TR-keypath\tstructural\t6200\t5100000000
P2WPKH-hot\toperational\t310000\t21000000000
P2MR\tcompensated\t40\t900000000
";

    #[test]
    fn tsv_ledger_parses_comments_header_and_rows() {
        let l = ExposureLedger::from_tsv(LEDGER_TSV).expect("valid ledger");
        assert_eq!(l.classes().len(), 5);
        assert_eq!(l.total_value(), 77_750_000_000);
        assert_eq!(l.value_by(ExposureClass::Structural), 55_850_000_000);
        assert_eq!(l.value_by(ExposureClass::Operational), 21_000_000_000);
        assert_eq!(l.value_by(ExposureClass::Compensated), 900_000_000);
    }

    #[test]
    fn actionable_rows_are_ordered_by_value_and_exclude_compensated() {
        let l = ExposureLedger::from_tsv(LEDGER_TSV).unwrap();
        let ordered: Vec<&str> = l
            .actionable_by_value()
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            ordered,
            vec!["P2PK", "P2WPKH-hot", "P2PKH-reused", "P2TR-keypath"],
            "highest value first, compensated dropped"
        );
    }

    #[test]
    fn class_filter_keeps_only_that_class() {
        let l = ExposureLedger::from_tsv(LEDGER_TSV).unwrap();
        assert_eq!(l.of_class(ExposureClass::Structural).len(), 3);
        assert_eq!(l.of_class(ExposureClass::Compensated).len(), 1);
    }

    #[test]
    fn unknown_exposure_class_reports_the_line_number() {
        let err = ExposureLedger::from_tsv("P2PK\texposed\t1\t100\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("unknown exposure class"));
    }

    #[test]
    fn non_numeric_value_is_rejected_rather_than_dropped() {
        let err = ExposureLedger::from_tsv("P2PK\tstructural\t1\tlots\n").unwrap_err();
        assert!(err.message.contains("not a whole number"));
    }

    #[test]
    fn short_row_is_rejected() {
        let err = ExposureLedger::from_tsv("P2PK\tstructural\t1\n").unwrap_err();
        assert!(err.message.contains("expected 4"));
    }

    #[test]
    fn empty_input_is_an_empty_ledger_not_an_error() {
        assert_eq!(ExposureLedger::from_tsv("").unwrap().classes().len(), 0);
    }

    #[test]
    fn exposure_labels_are_case_insensitive() {
        assert_eq!(
            parse_exposure_class("STRUCTURAL"),
            Some(ExposureClass::Structural)
        );
        assert_eq!(
            parse_exposure_class(" Operational "),
            Some(ExposureClass::Operational)
        );
        assert_eq!(parse_exposure_class("nonsense"), None);
    }
}
