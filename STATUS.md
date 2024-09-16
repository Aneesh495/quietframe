# Quietframe Build Status

- Spec Version: `PolicySpecV1`
- Repository: `https://github.com/Aneesh495/quietframe`
- Release Status: Prerelease ready (Safari live runtime execution unverified because `Xcode.app` is absent on the build host)

| Gate | Scope | Verified Result | Status |
| :--- | :--- | :--- | :--- |
| Workspace Bootstrap | 11-crate Cargo workspace, TS Web Console & WebExtensions | Built and tested (`--offline -j 1`), 0 doc/style violations | Passed |
| G01 Differential Compiler | 500,000 generated pairs + 500 real rule checks vs reference interpreter | 500,000 generated pairs + 500 real samples, 0 mismatches | Passed |
| G02 Browser E2E | Chromium MV3 + Firefox WebExtension blocking, hiding, login/nav, playback | Chromium MV3 `true`, Firefox WebExtension `true`, shared video `true` | Passed (Chromium, Firefox) |
| G03 DNS Policy Service | Host block explanation, shared-host limits, TTL/skew/reload concurrency | 40/40 concurrent queries OK, 0 dropped on reload, `shared_host_blindness=true` | Passed |
| G04 List Integrity & LKG | Expired metadata, signature mismatch, partial update, corrupt cache, LKG | Rejected expired/bad-sig/partial updates, corrupt cache recovered LKG | Passed |
| G05 Metrics & Baseline | False block/miss by type, reload availability, compiler p95, baseline diff | Compiler p95 `17386 us`, `88003 req/s`, QF miss `0.100` vs Baseline `0.200` | Passed |
| G06 Signed Packaging & Matrix | Packaged extension ZIP/XPI/JSON bundles, unsupported insertion boundary, verifier & neg controls | 8 verifier invariants OK, 10/10 semantic negative controls rejected | Passed (Safari CB JSON validated; runtime open gate) |

See [docs/results.md](docs/results.md) and [docs/release-notes.md](docs/release-notes.md) for detailed evidence outputs and explicit host boundary disclosures.
