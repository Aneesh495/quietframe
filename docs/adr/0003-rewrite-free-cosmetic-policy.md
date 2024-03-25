# ADR 0003: Rewrite-Free Standard CSS Cosmetic Policy

## Context

Some blocker dialects support procedural selectors (`:has-text()`, `:xpath()`), arbitrary style injection (`#$#`), and JavaScript scriptlet injection (`##+js(...)`). Executing arbitrary scriptlets or mutating DOM responses introduces security surface, non-portable browser behavior, and breakage that is hard to reason about or undo cleanly.

## Decision

Restrict cosmetic filtering in `crates/qf-dialect/src/css.rs` and `extensions/shared/src/cosmetic_content.ts` to standard rewrite-free CSS hiding selectors (`##` and `#@#` exceptions). Reject procedural selectors, braces/style injection, and scriptlets at parse time with structured `UnsupportedDiagnostic` explanations.

## Consequences

- Cosmetic hiding is isolated cleanly in a dedicated `<style id="qf-cosmetic-style">` element that can be removed instantaneously on temporary allowlisting.
- Some dynamic ads whose containers are identifiable only via text content (`:has-text()`) remain unhidden and are reported honestly as unsupported in diagnostics and Gate G06.
