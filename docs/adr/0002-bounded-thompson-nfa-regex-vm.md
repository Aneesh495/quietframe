# ADR 0002: Guaranteed Bounded Thompson-NFA Regex VM

## Context

User-supplied or community filter lists can contain regular expressions with nested quantifiers, backreferences, or lookarounds that trigger catastrophic backtracking (ReDoS) or unbounded memory growth during compilation or request evaluation.

## Decision

Implement `BoundedRegex` in `crates/qf-compiler/src/regex_vm.rs` using a Thompson NFA state machine with hard `max_states` (default 512) and `max_steps` (default 4096) bounds enforced by `PolicyConfigV1`. Lookaround assertions and backreferences are rejected at compile time with explicit diagnostics.

## Consequences

- Evaluation runtime is linear in input length and state count, eliminating backtracking spikes on pathological URLs.
- Rules using unsupported lookarounds or exceeding `max_states` are excluded deterministically with a clear compile-time explanation instead of crashing or hanging request evaluation.
