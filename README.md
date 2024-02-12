# Quietframe

Quietframe is a cross-platform ad and tracker blocker built around an original Rust policy compiler, native WebExtensions for supported browser families, a local optional DNS policy service, and a reproducible breakage laboratory.

Instead of compiling filter syntax separately for every runtime or pretending DNS filtering equals browser-level request inspection, Quietframe compiles one typed policy model into native target adapters and measures the exact content, requests, and layout behavior each layer blocks, hides, or breaks.

## Architecture Overview

```mermaid
flowchart LR
  n0["Filter lists and local rules"]
  n1["Portable policy compiler"]
  n2["Browser and DNS adapters"]
  n3["Breakage and decision lab"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  V["Independent evidence check"]
  n0 -.-> V
  n3 -.-> V
```

See [docs/architecture.md](docs/architecture.md) for the crate boundaries, data contracts, and runtime flows.

## Quick Start

```bash
make bootstrap
make test
make demo
```

## Documentation

- Architecture and Crate Boundaries: [docs/architecture.md](docs/architecture.md)
- Status and Gate Matrix: [STATUS.md](STATUS.md)
