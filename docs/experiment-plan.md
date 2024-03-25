# Experiment Plan and Acceptance Methodology

## G01: Compiler vs Independent Reference Equivalence

- Generate >= 500,000 rule/request pairs using `SplitMix64` (`seed = 20261214`, `250 rules x 2000 requests`) plus the versioned builtin rule sample.
- Exercise IDNA punycode, trailing dots, nested frame ancestors, all 13 `ResourceType` values, `$important`, `$badfilter`, duplicate rules, and `max_total_rules` quota eviction.
- Require zero mismatches between `qf-compiler` and `qf-reference`.

## G02: Live Browser E2E Coverage

- Load compiled Chromium MV3 and Firefox WebExtension packages into real browser processes.
- Verify network blocking of static banner SVGs, animated GIFs, nested iframes, tracker scripts/beacons/pixels, popup windows, and separately addressed video ads.
- Verify cosmetic hiding of overlays without counting cosmetic hides as network bytes.
- Verify login, navigation, and primary video playback remain intact, and verify layout/a11y recovery under temporary allowlists.

## G03: Local DNS Policy Service

- Verify RFC 1035 NXDOMAIN/ZeroIP blocking, TTL clamping, backward clock-skew eviction, shared-host limitation explanations, and zero dropped queries across concurrent UDP resolvers during policy hot-reload.

## G04: List Integrity and LKG Rollback

- Inject expired metadata, invalid Ed25519 signature, simulated mid-write partial file, and corrupt active disk cache; verify active policy and rule attribution stay intact and LKG restores cleanly.

## G05: Benchmark and Equal-List Baseline Comparison

- Compile a 3,000+ rule workload across 25 iterations to measure compiler p50/p95/p99, evaluation throughput, IR footprint, and per-browser quota counts.
- Compare false-block and miss rates per resource type against `BaselineEngine` on equal lists.

## G06: Packaging and Negative Controls

- Build distributable `.zip`, `.xpi`, and Safari JSON bundles with SHA-256 manifests.
- Run both `verify` and all 6 semantic negative controls (`NC01..NC06`).
