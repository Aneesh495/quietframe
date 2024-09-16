# Quietframe

Quietframe is a cross-platform ad, tracker, popup, and annoyance blocker built around an original Rust policy compiler, native WebExtensions for Chromium and Firefox, an optional local RFC 1035/8484 DNS policy service, an opt-in protective warning classifier, and a local breakage laboratory.

Instead of evaluating ad-hoc scripts independently in every target runtime or claiming DNS filtering handles per-URL rules, Quietframe compiles one typed policy model (`QFIR0001`) into explicit platform adapters and measures the network requests blocked, elements hidden, and shared-host trade-offs across every layer.

## Architecture Overview

```mermaid
flowchart LR
  Lists["Signed Filter Lists and Local Rules"] --> Dialect["Dialect AST & Linter (qf-dialect)"]
  Dialect --> ListsStore["Verified Store & LKG Rollback (qf-lists)"]
  ListsStore --> Compiler["Indexed Compiler & Bounds (qf-compiler)"]
  Compiler --> Ref["Reference Interpreter & G01 Harness (qf-reference)"]
  Compiler --> Adapters["Browser Adapters & Packager (qf-adapters)"]
  Compiler --> Dns["Local DNS / DoH Policy Service (qf-dns)"]
  Compiler --> Rep["Opt-In Protective Warning Engine (qf-reputation)"]
  Adapters --> Lab["Local Breakage Lab & Web Console (qf-lab, web/)"]
  Dns --> Lab
  Rep --> Lab
  Ref --> Verify["Acceptance & Negative Control Verifier (qf-verify)"]
  Lab --> Verify
```

See [docs/architecture.md](docs/architecture.md) for detailed subsystem contracts, thread-safety boundaries, and design diagrams.

## Core Capabilities

- **Original Policy Dialect and Bounded Compiler**: Parses typed network, exception, cosmetic, and hosts rules (`qf-dialect`), applies `$badfilter` and `$important` resolution cleanly, compiles domain tries, Aho-Corasick token prefilters, and bounded Thompson-NFA/Glushkov regex VMs (`qf-compiler`) with explicit eviction and unsupported-syntax diagnostics.
- **Differential Specification Oracle**: Verifies compiled policy equivalence across 500,000+ generated rule/request pairs (`qf-reference`), exhaustive 32-state conflict truth-table checks, and curated compatibility vectors with zero mismatches against an independent rule-by-rule interpreter.
- **Cryptographic List Lifecycle and LKG Rollback**: Validates SHA-256 content hashes, Merkle inclusion proofs, Ed25519 signatures, mirror quorum consensus, and expiration windows (`qf-lists`) before touching active policy, retaining automatic Last-Known-Good fallback on corrupt caches or malformed updates.
- **Cross-Browser WebExtensions and Explicit Parity Matrix**: Generates Chromium MV3 `declarativeNetRequest` static/dynamic rulesets, Firefox `webRequestBlocking` fast lookup bundles, and Safari Content Blocker JSON (`qf-adapters`, `extensions/`). Platform limits and unverified host constraints (Safari runtime requiring signed Xcode execution) are surfaced explicitly rather than hidden.
- **Local Optional DNS and DoH Policy Service**: Serves RFC 1035 UDP/TCP and RFC 8484 DoH JSON/wire responses (`qf-dns`) with TTL clamping, clock-skew invalidation, CIDR ACLs, atomic hot reload, and explicit same-host ad/content visibility caveats (RFC 1035 sees domains, not HTTP paths).
- **Privacy-First Protective Warning Classifier**: Evaluates signed inert fixtures and local decision trees (`qf-reputation`) only when explicitly opted in; query parameters are redacted by default and telemetry collection remains off unless explicitly enabled.
- **Breakage Laboratory and Verification Controls**: Hosts synthetic ad, GIF, overlay, tracker, nested iframe, popup, login-preservation, and shared-host video+ad scenarios (`qf-lab`), exports redacted HAR 1.2 archives and VMAP/VAST pod evaluations, separates network bytes saved from zero-byte cosmetic hides, and enforces independent SHA-256 verification rejected across 10 semantic negative controls (`qf-verify`).

## Quick Start

```bash
make bootstrap
make test
make build
make package
make demo
```

Key CLI and verification workflows:

- Run full acceptance gates (`G01`, `G03`, `G04`, `G05`, Lab Replay): `make acceptance`
- Verify acceptance bundle and browser E2E evidence (`G02`, `G06`): `make e2e && make verify`
- Prove domain-invariant enforcement against rehashed mutations: `make neg-controls`
- Run the shared-host video vs DNS demonstration: `make demo-shared-video`
- Inspect architectural diagrams and style lint: `make docs`

## Captures

Real browser extension and console captures generated during E2E execution live under [docs/captures/](docs/captures/):

- [Chromium MV3 Lab Page Blocking & Cosmetic Hiding](docs/captures/chromium_lab_blocked.png)
- [Chromium Extension Popup Attribution & Override UI](docs/captures/chromium_popup_ui.png)
- [Chromium Shared-Host Video+Ad Isolation](docs/captures/chromium_shared_video.png)
- [Local Breakage Lab & Policy Web Console](docs/captures/web_console_overview.png)

## Documentation Map

- Architecture & Data Flows: [docs/architecture.md](docs/architecture.md)
- Status & Gate Matrix: [STATUS.md](STATUS.md)
- Measured Verification Results: [docs/results.md](docs/results.md)
- Domain Semantics Specification: [docs/domain-spec.md](docs/domain-spec.md)
- Data Contracts & Wire Formats: [docs/data-contracts.md](docs/data-contracts.md)
- Operations Runbook: [docs/runbook.md](docs/runbook.md)
- Reproduction Guide: [docs/reproduction.md](docs/reproduction.md)
- Explicit System Limitations: [docs/limitations.md](docs/limitations.md)
- Experiment Plan: [docs/experiment-plan.md](docs/experiment-plan.md)
- Architecture Decision Records: [docs/adr/README.md](docs/adr/README.md)
- Diagrams (`01` to `12`): [docs/diagrams/](docs/diagrams/)
- Source-Linked Walkthroughs:
  - [Compiler and Reference Equivalence](docs/walkthroughs/01-compiler-and-reference.md)
  - [Chromium and Firefox Adapters](docs/walkthroughs/02-chromium-and-firefox-adapters.md)
  - [DNS Shared-Host Demonstration](docs/walkthroughs/03-dns-shared-host-demo.md)
  - [LKG Recovery and Semantic Negative Controls](docs/walkthroughs/04-lkg-recovery-and-neg-controls.md)
