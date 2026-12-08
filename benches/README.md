# benches

The capacity figures in `spec/PQM-001.adoc` are arithmetic on published
signature sizes. They are a planning floor, not a measurement.

What belongs here, in priority order:

1. **Verify cost per scheme.** Signatures per second per core, for ML-DSA-44/65/87,
   Falcon-512/1024 and SLH-DSA, on named hardware. This is the number that decides
   whether a validator can keep up, and nobody publishes it in a comparable form.
2. **Wire overhead.** Measured transaction size versus the arithmetic floor, once
   encoding, batching and compression are accounted for.
3. **End-to-end migration rehearsal on testnet.** Phase 1 and Phase 2 of the model
   executed against a real chain, with timings.

Rules for anything added here:

* record the hardware, the toolchain version and the date
* record the exact command
* commit the raw output, not just the summary table
* if a result is surprising, publish it anyway

An empty directory with an honest README is better than a benchmark table nobody
can reproduce.
