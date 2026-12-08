# Security policy

## Reporting a vulnerability

Email `genesis@roxium.org` with the details. Please do not open a public issue
for a security problem.

What to expect:

* acknowledgement within 72 hours
* an assessment within 7 days
* a fix or a documented decision, and credit if you want it

## What this tool touches

merestone reads files you point it at. It does not open network connections, does
not read environment secrets, and never handles private key material. If you find
a code path that does any of those things, that is a vulnerability, not a feature.

## Scope

* Wrong output is a security issue here. An exposure report that understates risk
  is worse than no report, so misclassification counts as a bug worth reporting.
* The JSON reader in `merestone-cbom` is parsing untrusted input by design.
  Panics, unbounded memory growth, or stack exhaustion on malformed documents are
  in scope.

## Handling ledgers

An exposure ledger is **sensitive**. It says how much you hold, where, and which
of it is weakest. Treat it like a bank statement:

* Do not commit a real ledger to a public repository. `.gitignore` covers
  `*.local.tsv` and the default output filenames, but that is a safety net, not a
  policy.
* Generated briefs contain the same figures. Same rule.
* merestone never writes your ledger anywhere except the path you pass with
  `--out`, and it never opens a network connection.
