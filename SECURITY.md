# Security policy

## Threat model

`stateward` reads **untrusted** on-disk snapshots. Every decoder is written as a hostile-input
parser: a malformed or adversarial `application.db` must produce a typed ERROR (exit 2), never a
panic, an unbounded allocation, or a wrong "verified" verdict. The decoders (`CommitInfo`, legacy
and v1 IAVL nodes, int64 values) are fuzzed continuously; discovered crashers become permanent
regression cases under `istore/testdata/fuzz/`.

`stateward` opens databases read-only and makes no network connections. The value passed to
`--expect-app-hash` is supplied by you; `stateward` fetches nothing and trusts nothing it did not
recompute from the snapshot bytes.

## Reporting a vulnerability

Report suspected vulnerabilities — especially any input that causes a panic, hang, unbounded
memory use, or an incorrect verification verdict — privately via GitHub's **"Report a
vulnerability"** (Security → Advisories) on this repository. Please include the input or a
minimal reproducer where possible. Do not open a public issue for a suspected vulnerability.

## Supported versions

The latest tagged release receives security fixes.