# Every post-quantum retrofit fragments its address types

*Why the migration is riskier than the thing it is migrating away from — and
where the actual work is.*

As of December 2026, eleven of the fifty-three chains tracked by CertiK's
post-quantum register sign with a post-quantum scheme on mainnet. Three do it by
default: QRL with XMSS, Tidecoin with Falcon-512, Abelian with lattice
signatures. The other eight — NEAR, Algorand, Bittensor, Stellar, Arc, Nervos CKB,
Starknet, Cellframe — reached that column through an opt-in key, a contract-level
guard, or in two cases a single experimental transaction.

That tally is usually read as progress. It is better read as a description of a
problem, because every one of those eight is doing the same thing: adding a
post-quantum path to a ledger whose signatures were designed to be small. The
addition is where the risk lives, and almost nobody is measuring it.

## The arithmetic that forces the fragmentation

A classical output commits to a public key through a hash. A pay-to-public-key-hash
output spends with a 33-byte key and a 64-byte Ed25519 signature: about 107 bytes
of witness, which fits comfortably inside a transaction that costs a few hundred
sats.

Post-quantum signatures are not a little bigger. They are two orders of magnitude
bigger:

| Scheme | Public key | Signature | vs Ed25519 sig |
|---|---:|---:|---:|
| Ed25519 (baseline) | 32 B | 64 B | 1x |
| Falcon-512 | 897 B | ~666 B | 10x |
| Falcon-1024 | 1,793 B | ~1,280 B | 20x |
| ML-DSA-44 | 1,312 B | 2,420 B | 38x |
| ML-DSA-65 | 1,952 B | 3,309 B | 52x |
| ML-DSA-87 | 2,592 B | 4,627 B | 72x |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | 123x |

Source: FIPS 204, FIPS 205, RFC 8032, and the Falcon specification. Falcon
signatures are variable-length; the figure is the specification's nominal average.

There is no way to hide a 3,309-byte signature inside a slot designed for 64
bytes. So the retrofit introduces a **new output type alongside the old one**, and
that single decision has four consequences that are rarely stated together.

## One: the address space splits, permanently

A post-migration ledger contains two classes of coin: outputs old validators
understand, and outputs that require the new rules. Every piece of software that
touches balances now has to handle both — wallets, indexers, explorers, fee
estimators, custody systems, tax tooling, block explorers, and the recovery
procedure in a safety deposit box.

This is not a transition period. The old outputs do not disappear when the new
ones appear. Bitcoin still has unspent pay-to-public-key outputs from 2010; there
is no mechanism that sweeps them. Address-type fragmentation in a monetary system
is a permanent new class of bug, and it arrives *before* the quantum computer
does.

## Two: the old key still works, which is the whole problem

Here is the failure that matters, and it is a reasoning failure more than a
technical one.

The reason to migrate is that a classical public key can be turned into a private
key by an adversary with a cryptographically relevant quantum computer. That
adversary needs the public key. In an account-based chain the key appears the
moment the account first signs. In a UTXO chain it appears in specific output
types, or on first spend.

Now consider the intuitive move: generate a post-quantum key and start signing
with it. Does the money become safe?

**Only if the old key stops being able to move it.** Where the classical key
remains valid — because the account still authorises classical signatures, or
because an unspent output is still spendable by the old path — the attacker does
not need your new key. They derive the old private key from the old public key
and take the coins, and no amount of post-quantum signing prevents it.

This is why the classification that matters is not "does my code use
post-quantum signatures", but **"is the public key that can authorise this balance
already published?"** Those are different questions with different answers, and
the second one is the one that decides whether anyone's money is actually at risk.

Nobody publishes that number per operator. CertiK's tracker, which is the best
public dataset in this space, says plainly that it does not record whether
classical keys remain valid, and has no usage figures for any network. That is an
honest statement of scope, and it also describes the hole.

## Three: the migration is signed with the key you are worried about

To move coins out of an exposed output type, you sign a transaction with the
classical key. That is unavoidable: the chain only accepts what the current rules
authorise. So the migration itself happens inside a window during which the key
that must be protected is the key being used, in public, on-chain, to authorise
the move.

Someone holding a quantum computer does not need to attack the new output type at
all. They need only beat the migration to the old one. That is the entire
structure of the risk, and it is why ordering matters more than tooling: the
largest exposed balances move first, because they are the most attractive target
for the shortest window.

## Four: exposure is a stock, not a flow

New coins can be created post-quantum-safe from day one. The existing stock
cannot. So a chain can be "post-quantum ready" in its rules for years while a
large fraction of its value remains behind published keys. Glassnode's widely
quoted estimate — about 30% of Bitcoin's supply exposed, split into roughly 10%
structurally unsafe by output type and 20% operationally unsafe by key management
— is a stock measurement. DropsTab puts the equivalent figure at about 6.9M BTC
behind exposed public keys.

Both numbers are aggregated. For any individual operator the useful number is
theirs: how much of *my* balance sits behind a key that has already been
published, broken down by output type, in currency. That number is computable
today, from a node, with no quantum computer required — and almost no operator
has computed it.

## What a native design would have done differently

Three things, and they are worth stating even though the chains already exist:

1. **Sized the format for the signatures.** If the transaction and address formats
   are designed around a 2 KB signature from the start, there is no legacy slot to
   fit it into and no second output type to introduce later.
2. **Avoided a dual-authorisation period.** A chain that never had a classical
   signature path never has a window in which the old key can still move the
   coins. Migration risk is inherited from the retrofit, not from the cryptography.
3. **Treated aggregation as a first-class requirement.** This is the genuinely
   unsolved part. Threshold and multi-party post-quantum signatures are the
   subject of an active 2026 systematisation and of NIST's first call for
   multi-party threshold schemes; the retrofit inherits multisig designs built for
   64-byte signatures and then has to carry 3 KB ones through them. That is where
   the cost lands for exchanges and custodians, and it is not solved by choosing a
   smaller scheme.

## The honest counterpoint

If native design is cleaner, why not build one?

Because QRL has been post-quantum-native since 2018 and is the worst performer in
its own sector, down 72% while the twelve-chain "quantum ready" basket
underperformed Bitcoin. Readiness has not earned a premium anywhere. Native design
is a technically superior answer to a question the market has not yet agreed to
ask. That is not an argument against the design; it is an argument against
treating the design as the business.

Which leaves the retrofit, and the retrofit is where the money and the money at
risk both are.

## What to do on Monday

Not "pick a quantum-safe chain". The question that changes decisions is narrower:

1. List the output types you hold, and the value behind each.
2. For each, ask whether the public key that can authorise it is already on the
   ledger. If it is, classify it **structural**: a new key does not help until the
   balance moves.
3. If it is not, but the signing practice is unsafe, classify it **operational**:
   fixable by process.
4. Only then ask what the migration costs, because signature size is now the
   dominant term in your storage and fee budget.
5. Move the largest structural balances first, inside the shortest window.

Steps 1, 2 and 4 are arithmetic. They are also the steps everyone skips, in favour
of the interesting work of choosing a scheme.

`merestone` exists to do those three steps and nothing else: it reads the output
of the scanners that already exist, classifies exposure as structural, operational
or compensated, prices the migration at your throughput, and emits an ordered plan
with an acceptance test per row. The classification rules are normative and open
(`spec/PQM-001.adoc`), so they can be argued with.

---

### Sources

- CertiK post-quantum register, as summarised 2026-12-07 (11 of 53 chains on
  mainnet, 3 by default).
- FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), RFC 8032 (Ed25519), Falcon specification.
- Glassnode exposure estimate, ~30% of supply, 10% structural / 20% operational.
- DropsTab Research, ~6.9M BTC behind exposed public keys; quantum-basket
  performance, 2026-07-31.
- Google Quantum AI, March 2026: 1,200-1,450 logical qubits to break a 256-bit
  elliptic-curve key; roughly a 10x reduction in estimated resources.
- Systematisation of post-quantum multi-party signature aggregation, IACR eprint
  2026/2222.
- Executive Order 14412 (June 2026): federal post-quantum key establishment by end
  of 2030, post-quantum signatures by 31 December 2031.

