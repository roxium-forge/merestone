# merestone - developer tasks
#
# `make` with no target runs the same checks as CI.

.PHONY: all fmt lint test build smoke brief clean

all: fmt lint test

fmt:
	cargo fmt --all

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

build:
	cargo build --release

# End-to-end run over the fixtures. If this fails, the tool is not shippable.
smoke: build
	./target/release/merestone budget --tps 10000
	./target/release/merestone exposure fixtures/example-ledger.tsv
	./target/release/merestone plan fixtures/example-ledger.tsv --out /tmp/migration-plan.md
	./target/release/merestone report fixtures/example-ledger.tsv --tps 10000 --out /tmp/exposure-brief.md
	./target/release/merestone assay fixtures/sample-cbom.json
	./target/release/merestone matrix

# Produce a brief from a ledger of your own: make brief LEDGER=path/to/ledger.tsv
brief: build
	./target/release/merestone report $(LEDGER) --tps $(or $(TPS),10000) --out exposure-brief.md

clean:
	cargo clean
