# ADR 0012: Independent Bundle Verifier and Semantic Negative Controls

## Context

Checking only SHA-256 checksums on serialized evidence files confirms bytes did not change after signing, but cannot detect logically forged metrics, falsified attributions, or violated domain invariants if an attacker or buggy script recomputed the manifest hashes.

## Decision

Build `crates/qf-verify/src/verifier.rs` to validate manifest hashes AND independently recompute sampled decisions through `qf-reference::ReferenceInterpreter`, enforce DNS shared-host limits, check LKG recovery invariants, and enforce network/cosmetic separation. Pair it with 6 semantic negative controls in `neg_controls.rs` that mutate meaningful fields and recompute all manifest SHA-256 hashes.

## Consequences

- Release gating requires both `verify` passing on genuine bundles and `neg-controls` rejecting 6/6 tampered bundles.
