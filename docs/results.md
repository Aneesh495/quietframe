# Measured Acceptance Results

All values below are generated directly from verified JSON artifacts in `evidence/acceptance_bundle/`.

## Gate Summary

| Gate | Key Measurement | Status |
| --- | --- | --- |
| G01 Differential Equivalence | 500000 generated pairs + 500 real sample checks, 0 mismatches | Passed |
| G03 DNS Policy & Shared Host | 40/40 concurrent queries OK, 0 dropped on reload, shared_host_blindness=true | Passed |
| G04 List Integrity & LKG | Expired/Sig/Partial rejected=true, Corrupt cache LKG=true, Attribution stable=true | Passed |
| G05 Benchmark & Baseline | Compiler p95=17386 us, eval=88003 req/s, QF miss=0.100 vs Baseline miss=0.200 | Passed |
| Breakage Lab Separation | Network bytes blocked=1074 B, Cosmetic hides=5, Cosmetic bytes=0 | Passed |
| Independent Verifier & Neg Controls | 8 invariants verified, 10/10 negative controls rejected | Passed |

## Per-Type Error Comparison vs Simple Baseline (Gate G05)

| Resource Type | Samples | QF False Block Rate | Baseline False Block Rate | QF Miss Rate | Baseline Miss Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Subdocument` | 20 | 0.000 | 0.000 | 0.000 | 0.000 |
| `Script` | 20 | 0.000 | 0.000 | 0.000 | 0.000 |
| `Image` | 60 | 0.000 | 0.000 | 0.167 | 0.167 |
| `XmlHttpRequest` | 40 | 0.000 | 0.000 | 0.250 | 0.250 |
| `Media` | 40 | 0.000 | 0.000 | 0.000 | 0.500 |
| `Popup` | 20 | 0.000 | 0.000 | 0.000 | 0.000 |

## Browser Quota Budgets

| Platform | Rule Limit | Translated Rules | Evicted | Unsupported |
| --- | ---: | ---: | ---: | ---: |
| `chromium_mv3` | 30000 | 3029 | 0 | 0 |
| `firefox_webext` | 150000 | 3029 | 0 | 0 |
| `safari_content_blocker` | 50000 | 3034 | 0 | 0 |

## Verified Browser E2E Coverage (G02 and G06)

- Chromium MV3 live E2E: `true`
- Firefox WebExtension live E2E: `true`
- Shared Video Host E2E: `true`
- Unsupported Mixed Stream Boundary Checked: `true`
- Safari Content Blocker Status: `compiled_json_unverified_runtime_no_xcode`
