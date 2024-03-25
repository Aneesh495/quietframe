# ADR 0001: Single Portable IR Compiled to Target Adapters

## Context

Ad and tracker blocking across Chromium MV3 (`declarativeNetRequest`), Firefox (`webRequest`), Safari Content Blockers, and local DNS requires expressing one filter policy across fundamentally different enforcement APIs. Maintaining separate parsers per platform causes rule drift, inconsistent exception precedence, and silent rule drops.

## Decision

Compile all filter lists and explicit overrides once in `crates/qf-compiler` into a deterministic intermediate representation (`CompiledPolicy` / `QFIR0001`), then translate that IR into each target adapter in `crates/qf-adapters` and `crates/qf-dns`.

## Consequences

- Exception precedence, IDNA punycode normalization, and `$badfilter` resolution are computed identically before platform translation.
- Platform limits (such as Chromium static DNR quotas or WebKit ASCII regex restrictions) surface as structured `CompileDiagnostic` records rather than silent divergence.
- Target translators remain small, deterministic, and testable against the shared IR.
