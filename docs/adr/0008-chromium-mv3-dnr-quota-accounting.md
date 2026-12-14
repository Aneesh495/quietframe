# ADR 0008: Chromium MV3 declarativeNetRequest Priority and Eviction Accounting

## Context

Chromium Manifest V3 enforces static and dynamic rule quotas (`chromium_static_rule_quota`, `chromium_dynamic_rule_quota`) and restricts regex rules to ASCII RE2 syntax.

## Decision

Map Quietframe rule tiers cleanly onto DNR integer priorities (`400` important exception, `300` important block, `200` standard exception, `100` standard block, `1000` dynamic temporary allowlist) in `crates/qf-adapters/src/chromium_dnr.rs`, and emit `ChromiumTranslationDiagnostic` entries whenever rules exceed quota or fail ASCII RE2 constraints.

## Consequences

- Important compatibility exceptions are guaranteed to be translated before lower-priority block rules when quotas bind.
- Operators see exact evicted rule counts and reasons at compile time.
