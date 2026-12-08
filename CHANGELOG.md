# Changelog

All notable changes to this project are recorded here. The format is loosely
[Keep a Changelog](https://keepachangelog.com/); versions follow semver.

## 0.2.0 - 2026-12-08

### Added

- `merestone exposure <ledger>` — read a tab-separated ledger of address classes
  and report what is actually at risk, separating structural from operational
  exposure instead of collapsing everything into "exposed".
- `merestone plan <ledger>` — a sequenced migration plan ordered by value at
  risk, with an acceptance test per row. Run without a ledger it still prints the
  generic phase model.
- `merestone report <ledger>` — the full exposure brief as Markdown: what is
  exposed, what migration costs, what to do first. `--out` writes a file.
- `merestone diff <before> <after>` — re-measurement. Shows what changed per
  address class and whether the at-risk total actually fell. `--fail-on-increase`
  turns it into a monitoring gate. Growth in a compensated class is reported as
  progress, not as a regression.
- `--out <FILE>` for `plan` and `report`.
- `merestone_core::units` — satoshi/BTC formatting, thousands separators, and
  civil-date conversion (no date library).
- `ExposureLedger::from_tsv`, `by_value`, `actionable_by_value`, `of_class`.
  Parse errors carry the line number, because a silently dropped row would
  understate exposure.
- `fixtures/example-ledger.tsv` and `fixtures/example-ledger-after.tsv`, a
  before/after pair that demonstrates a completed rotation.
- 14 integration tests that execute the built binary.

### Changed

- `plan` now dispatches: with a ledger it emits a real plan, without one it
  prints the phase model as before.
- `LEDGER FORMAT` documented in `--help`.

## 0.1.0 - 2026-12-07

### Added

- `merestone-core`: the structural / operational / compensated exposure model and
  the signature capacity budget, with every constant traceable to FIPS 204,
  FIPS 205, RFC 8032 or the Falcon specification.
- `merestone-cbom`: a dependency-free CycloneDX reader tolerant of the four
  scanners that already emit CBOMs, which never marks an unclassified algorithm
  as safe.
- `merestone-chain`: Bitcoin output-type rules. P2PK and taproot key-path are
  classified structural, because the public key is already on-chain.
- `merestone-cli`: `budget`, `assay`, `plan`, `matrix`.
- `spec/PQM-001.adoc`: normative definition of the exposure classes and the four
  migration phases.
- `data/compat-matrix.tsv`: what actually supports post-quantum signing today,
  dated and sourced row by row.
- Zero third-party dependencies.
