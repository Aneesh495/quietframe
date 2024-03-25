# Walkthrough 04: List Integrity, LKG Recovery, and Semantic Negative Controls

This walkthrough traces how Quietframe survives bad list updates and proves its independent verifier catches tampered evidence.

1. **Cryptographic Trust and Atomic Swaps**
   - [crates/qf-lists/src/manifest.rs](../../crates/qf-lists/src/manifest.rs) verifies SHA-256 digests, Ed25519 signatures, and `expires_at_unix` bounds before any list package enters compilation.
   - [crates/qf-lists/src/store.rs](../../crates/qf-lists/src/store.rs) stages updates in `TempDirGuard`, writes and fsyncs `lkg/snapshot.json` prior to atomic rename, and automatically falls back to Last-Known-Good if `active/snapshot.json` fails checksum verification.

2. **Independent Evidence Verification**
   - [crates/qf-verify/src/gates.rs](../../crates/qf-verify/src/gates.rs) generates `evidence/acceptance_bundle/` covering G01, G03, G04, G05, lab breakage replay, protective warning checks, and `acceptance_manifest.json`.
   - [crates/qf-verify/src/verifier.rs](../../crates/qf-verify/src/verifier.rs) checks every SHA-256 hash, independently recomputes sampled `DecisionTrace` outcomes through `qf-reference`, checks DNS reload zero-drop invariants, and enforces `cosmetic_never_counted_as_bytes`.

3. **Semantic Negative Controls**
   - [crates/qf-verify/src/neg_controls.rs](../../crates/qf-verify/src/neg_controls.rs) clones a passing bundle, injects 6 semantic corruptions (forged attribution, cosmetic bytes counted, falsified DNS shared-host capability, dropped LKG attribution, deflated G01 pair count, regressed baseline rate), recomputes all ordinary SHA-256 hashes, and proves `verify_acceptance_bundle` rejects 6 out of 6.
