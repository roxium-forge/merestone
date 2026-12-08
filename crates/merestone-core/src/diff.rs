//! Comparing two ledgers.
//!
//! The first brief tells an operator what to do. The second one, three months
//! later, is where the value is: did structural exposure actually fall, or did it
//! just get re-described? That question needs a diff, not a fresh table.

use crate::exposure::{ExposureClass, ExposureLedger};

/// How one address class changed between two measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDelta {
    pub name: String,
    pub exposure: ExposureClass,
    /// Value in the earlier ledger (0 if the class is new).
    pub before: u64,
    /// Value in the later ledger (0 if the class disappeared).
    pub after: u64,
}

impl ClassDelta {
    /// Change in base units. Negative means less exposure.
    pub fn delta(&self) -> i128 {
        self.after as i128 - self.before as i128
    }

    /// Whether the class moved in the right direction.
    pub fn improved(&self) -> bool {
        self.delta() < 0
    }

    pub fn unchanged(&self) -> bool {
        self.delta() == 0
    }
}

/// Per-class differences, ordered by the size of the change, largest first.
///
/// Classes are matched by name, so an operator who renames an output type
/// between measurements will see it as one removal and one addition. That is
/// deliberate: guessing that two differently-named classes are "the same thing"
/// is how a migration report quietly overstates progress.
pub fn diff(before: &ExposureLedger, after: &ExposureLedger) -> Vec<ClassDelta> {
    let mut out: Vec<ClassDelta> =
        Vec::with_capacity(before.classes().len() + after.classes().len());

    for class in before.classes() {
        let after_value = after
            .classes()
            .iter()
            .find(|c| c.name == class.name)
            .map(|c| c.value)
            .unwrap_or(0);
        out.push(ClassDelta {
            name: class.name.clone(),
            exposure: class.exposure,
            before: class.value,
            after: after_value,
        });
    }

    for class in after.classes() {
        if before.classes().iter().any(|c| c.name == class.name) {
            continue;
        }
        out.push(ClassDelta {
            name: class.name.clone(),
            exposure: class.exposure,
            before: 0,
            after: class.value,
        });
    }

    out.sort_by(|a, b| {
        b.delta()
            .abs()
            .cmp(&a.delta().abs())
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// One-line verdict on whether exposure actually fell.
pub fn verdict(before: &ExposureLedger, after: &ExposureLedger) -> String {
    let was = before.at_risk() as i128;
    let now = after.at_risk() as i128;
    let delta = now - was;
    let direction = if delta < 0 {
        "reduced"
    } else if delta > 0 {
        "INCREASED"
    } else {
        "unchanged"
    };
    format!(
        "at risk: {} -> {} ({} by {})",
        crate::units::format_sats(before.at_risk()),
        crate::units::format_sats(after.at_risk()),
        direction,
        crate::units::format_sats(delta.unsigned_abs() as u64)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::AddressClass;

    fn ledger(rows: &[(&str, ExposureClass, u64)]) -> ExposureLedger {
        let mut l = ExposureLedger::new();
        for (name, class, value) in rows {
            l.push(AddressClass::new(*name, *class, 1, *value));
        }
        l
    }

    #[test]
    fn a_shrinking_structural_class_is_an_improvement() {
        let before = ledger(&[("P2PK", ExposureClass::Structural, 100)]);
        let after = ledger(&[("P2PK", ExposureClass::Structural, 25)]);
        let deltas = diff(&before, &after);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].delta(), -75);
        assert!(deltas[0].improved());
        assert!(!deltas[0].unchanged());
    }

    #[test]
    fn a_removed_class_counts_as_fully_rotated() {
        let before = ledger(&[("P2PK", ExposureClass::Structural, 100)]);
        let after = ledger(&[]);
        let deltas = diff(&before, &after);
        assert_eq!(deltas[0].before, 100);
        assert_eq!(deltas[0].after, 0);
        assert!(deltas[0].improved());
    }

    #[test]
    fn a_new_class_is_reported_as_new_rather_than_matched() {
        let before = ledger(&[]);
        let after = ledger(&[("P2MR", ExposureClass::Compensated, 40)]);
        let deltas = diff(&before, &after);
        assert_eq!(deltas[0].name, "P2MR");
        assert_eq!(deltas[0].before, 0);
        assert_eq!(deltas[0].after, 40);
        assert!(!deltas[0].improved(), "exposure went up");
    }

    #[test]
    fn rows_are_ordered_by_magnitude_of_change() {
        let before = ledger(&[
            ("small", ExposureClass::Structural, 10),
            ("big", ExposureClass::Structural, 1_000),
        ]);
        let after = ledger(&[
            ("small", ExposureClass::Structural, 0),
            ("big", ExposureClass::Structural, 500),
        ]);
        let deltas = diff(&before, &after);
        assert_eq!(deltas[0].name, "big");
        assert_eq!(deltas[1].name, "small");
    }

    #[test]
    fn verdict_names_the_direction() {
        let before = ledger(&[("P2PK", ExposureClass::Structural, 1_000)]);
        let after = ledger(&[("P2PK", ExposureClass::Structural, 400)]);
        let text = verdict(&before, &after);
        assert!(text.contains("reduced"), "got: {text}");
    }

    #[test]
    fn verdict_shouts_when_exposure_grows() {
        let before = ledger(&[("P2PK", ExposureClass::Structural, 100)]);
        let after = ledger(&[("P2PK", ExposureClass::Structural, 900)]);
        assert!(verdict(&before, &after).contains("INCREASED"));
    }
}
