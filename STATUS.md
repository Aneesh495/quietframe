# Quietframe Build Status

- Spec Version: `PolicySpecV1`
- Repository: `https://github.com/Aneesh495/quietframe`

| Gate | Scope | Status |
| :--- | :--- | :--- |
| Workspace Bootstrap | Cargo workspace, scripts, docs baseline | In Progress |
| G01 Differential Compiler | 500k generated pairs + real rule sample vs independent interpreter | Pending |
| G02 Browser E2E | Chromium MV3 + Firefox WebExtension blocking, hiding, login/nav, playback | Pending |
| G03 DNS Policy Service | Host block explanation, shared-host limits, TTL/skew/reload concurrency | Pending |
| G04 List Integrity & Rollback | Expired metadata, signature mismatch, partial update, corrupt cache, LKG | Pending |
| G05 Metrics & Baseline | False block/miss by type, reload availability, compiler p95, baseline diff | Pending |
| G06 Signed Packaging & Matrix | Packaged extension bundles, live replay, unsupported insertion case | Pending |
