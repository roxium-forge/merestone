//! `merestone-core` — the two things a migration decision actually needs.
//!
//! A merestone is the fixed reference you measure everything else against.
//! This crate holds:
//!
//! * [`exposure`] — a defensible account of *what is exposed* and why.
//! * [`budget`] — what it *costs* to move, in bytes per day and per year.
//! * [`schemes`] — the signature sizes all of that arithmetic depends on.
//!
//! No dependencies, by design. Every constant is traceable to a published
//! standard, and every number is reproduced by `cargo test`.

pub mod budget;
pub mod diff;
pub mod exposure;
pub mod schemes;
pub mod units;

pub use budget::{compute, human_bytes, table, BudgetInput, SchemeBudget};
pub use diff::{diff as diff_ledgers, verdict, ClassDelta};
pub use exposure::{AddressClass, ExposureClass, ExposureLedger, LedgerError};
pub use schemes::SigScheme;
pub use units::{format_pct, format_sats, thousands};
