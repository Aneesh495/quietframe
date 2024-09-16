## Quietframe Prerelease v0.1.0 Notes

### Verified Scope
- **Policy Compiler & Reference Equivalence (Gate G01)**: Independent rule-by-rule `qf-reference` interpreter agrees 100% with compiled `QFIR0001` policy across 500,000+ generated rule/request pairs, curated ABP compatibility vectors, 32-state conflict precedence truth-table checks, and seeded fuzz differential suites.
- **Browser Extension Enforcement (Gates G02 & G06)**: Automated E2E verified live ad/tracker/popup blocking, rewrite-free cosmetic hiding, first-party auth/navigation survival, and shared-host preroll ad isolation vs temporary site allowlist recovery in Chromium MV3 (`Google Chrome for Testing`) and Firefox (`WebExtension` RDP).
- **Local DNS & Shared-Host Visibility (Gate G03)**: Pure-Rust RFC 1035 UDP/TCP and RFC 8484 DoH listeners maintain zero dropped queries across atomic hot reloads while explicitly disclosing same-host URL-path blindness on mixed content hosts.
- **Signed List Integrity & LKG Rollback (Gate G04)**: Cryptographic signature, digest, expiration, partial-update, and corrupt-cache fault injections preserve last-known-good policy automatically.
- **Verification & Semantic Negative Controls (Gate G05 & Verifier)**: Benchmarks confirm error-rate reduction over the supported-rules baseline, strict separation of blocked network bytes vs zero-byte cosmetic hides, and 10/10 rejections across rehashed semantic negative controls.

### Explicit Open Gate (Prerelease Status)
- **Apple Safari Live Runtime Execution**: Safari Content Blocker JSON rulesets, Xcode scaffold configuration, and schema validation pass cleanly, while live `.appex` conversion and Safari runtime execution remain **unverified** because `Xcode.app` (`safari-web-extension-converter`) is not installed on the verification build host. Consequently, `v0.1.0` is published transparently as a GitHub Prerelease.
