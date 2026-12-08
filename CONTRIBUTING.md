# Contributing

Thanks for looking. Two things are genuinely useful and everything else is optional.

## 1. Correct the compatibility matrix

`data/compat-matrix.tsv` is the most valuable file in this repository, because it
is the one that goes stale fastest. If a row is wrong:

* change it
* update the `verified` date to today
* put the source you checked in the `source` column

A row without a source and a date gets reverted. That rule is the only reason the
file can be trusted.

## 2. Report a misclassification

An exposure class that overstates safety is a bug. Open an issue with:

* the output type or algorithm
* the class you believe is correct
* the reasoning, ideally with a citation

## House rules

* **No dependencies.** The workspace has zero third-party crates and should stay
  that way for v0.1. A tiny tested parser beats a supply chain.
* **Every constant cites its source** in a doc comment. If a number is not
  traceable to a published standard or a measurement in `benches/`, it does not
  belong in the code.
* **Tests assert the arithmetic**, not just the shape of the output. If you change
  a formula, change the hand-calculated expectation with it.
* **Say what is unknown.** `Primitive::Other` and `OutputType::Unknown` exist so
  the tool can say "review this" instead of guessing.
* **Keep it small.** If a change doubles the non-test line count, it is probably
  two changes.

## Local checks

```bash
export SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk  # macOS only, see README
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Not in scope for v0.1

Code scanning (use the scanners listed in the README), hosted services, key
handling of any kind, and any feature that requires a network connection.
