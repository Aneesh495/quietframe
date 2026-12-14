# ADR 0005: Deterministic Precedence Ladder and Temporary TTL Overrides

## Context

Users frequently need a safe, reversible way to unblock a broken site or verify whether an ad rule interfered with video playback without permanently disabling protection globally.

## Decision

Establish an explicit 9-level `PrecedenceTier` ordering in `crates/qf-core/src/types.rs` and `crates/qf-compiler/src/overrides.rs`:
`DefaultAllow < StandardBlock < StandardException < ImportantBlock < ImportantException < CategoryOverride < PersistentSiteOverride < TemporarySiteOverride < ProtectiveSafetyWarning`.
Temporary overrides require an `expires_at_unix` TTL and are pruned deterministically after expiration.

## Consequences

- Every blocked or allowed request produces a `SafeUndoRecipe` with an actionable 15-minute temporary allowlist command and UI toggle.
- Precedence between `$important` exceptions and site-level overrides is unambiguous and tested identically in both `qf-compiler` and `qf-reference`.
