# Reproduction Guide

All Quietframe artifacts, acceptance bundles, browser E2E checks, and release packages are reproducible from the pinned workspace and `Cargo.lock`:

1. Verify toolchains and environment:
   ```bash
   make bootstrap
   make doctor
   ```
2. Run all unit, property, differential (G01 500k+), DNS concurrency (G03), and list recovery (G04) tests:
   ```bash
   make test
   ```
3. Build release binaries, compile TypeScript Web Console and extension scripts, and package `.zip`, `.xpi`, and Safari JSON bundles:
   ```bash
   make build
   make package
   ```
4. Run full acceptance campaign, independent verification, and 6 semantic negative controls:
   ```bash
   make acceptance
   make verify
   make neg-controls
   ```
5. Run live Chromium MV3 and Firefox WebExtension E2E checks and the shared-host video demonstration:
   ```bash
   make e2e
   make demo-shared-video
   ```
6. Render diagrams and run documentation style lint:
   ```bash
   make docs
   ```
