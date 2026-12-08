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
}
