# Quietframe Architecture

Quietframe separates filter parsing, cryptographic list management, intermediate policy compilation, independent specification interpretation, browser adapter compilation, local DNS policy resolution, protective warning evaluation, breakage laboratory harnesses, and independent acceptance verification into eleven modular Rust crates paired with strict TypeScript WebExtension and console interfaces.

## System Data Flow

```mermaid
flowchart TB
  subgraph Trust["List Lifecycle (qf-lists)"]
    M["SignedListPackage + Ed25519 + Expiry"]
    MK["ListMerkleTree & Mirror Quorum"]
    S["Atomic ListStore + LKG Rollback"]
    M --> MK --> S
  end

  subgraph Compile["Dialect & Compiler (qf-dialect, qf-compiler)"]
    P["Lexer + Typed Network & Rewrite-Free CSS AST"]
    C["BoundedRegex NFA/DFA + DomainTrie + AC Prefilter"]
    O["Precedence & Temporary Override Engine"]
    P --> C --> O
  end

  subgraph Runtimes["Execution Adapters (qf-adapters, qf-dns, qf-reputation)"]
    CHR["Chromium MV3 DNR Static/Dynamic Rules + CSS Chunks"]
    FF["Firefox WebExtension Lookup Bundle"]
    SAF["Safari Content Blocker JSON (Host Build Only)"]
    DNS["RFC 1035 UDP/TCP & RFC 8484 DoH + Shared-Host Disclosure"]
    REP["Opt-In Decision Tree & Query-Redacted Interstitial"]
  end

  subgraph Assurance["Reference & Verification (qf-reference, qf-lab, qf-verify)"]
    RI["Independent ReferenceInterpreter + 500k Differential Harness"]
    LAB["Breakage Lab Server + VAST/VMAP + HAR 1.2 + Web Console"]
    VER["Acceptance Verifier + 10 Rehashed Semantic Negative Controls"]
  end

  S --> P
  O --> CHR
  O --> FF
  O --> SAF
  O --> DNS
  O --> REP
  P --> RI
  CHR --> LAB
  FF --> LAB
  DNS --> LAB
  REP --> LAB
  RI --> VER
  LAB --> VER
```

## Workspace Crates

| Crate | Core Responsibility | Key Contracts |
| --- | --- | --- |
| `crates/qf-core` | Versioned configuration schema, RFC 3986 URL & RFC 3492 IDNA/Punycode normalization, extended PSL eTLD+1 classifier, SHA-256/Ed25519/Base64/PEM crypto, token-bucket governor, persistent override ledger | [docs/data-contracts.md](data-contracts.md) |
| `crates/qf-dialect` | Filter lexer, typed network/cosmetic AST, CSS selector parser & specificity calculator, canonical URL pattern subsumption lattice, hosts/RPZ converter, linter, extended modifier compatibility | [docs/domain-spec.md](domain-spec.md) |
| `crates/qf-lists` | Signed list manifests, Ed25519 trust rotation & revocation store, Merkle bundle tree, N-of-M mirror quorum, verified delta patches, atomic LKG rollback store | [docs/adr/0006-atomic-lkg-list-store.md](adr/0006-atomic-lkg-list-store.md) |
| `crates/qf-compiler` | Bounded Thompson-NFA & Glushkov bit-parallel regex VM, Hopcroft-style DFA minimizer, CSR compact domain trie, AC prefilter, rule merger, cross-list shadow analyzer, `QFIR0001` codec | [docs/adr/0002-bounded-thompson-nfa-regex-vm.md](adr/0002-bounded-thompson-nfa-regex-vm.md) |
| `crates/qf-reference` | Independent canonical rule-by-rule interpreter, 500k+ differential pair generator, simple supported-rules baseline comparison, 32-state truth-table proof, seeded Xorshift64 fuzz oracle | [docs/adr/0004-independent-reference-interpreter.md](adr/0004-independent-reference-interpreter.md) |
| `crates/qf-adapters` | Chromium MV3 DNR translator, optimizer & RE2 schema validator, Firefox `webRequestBlocking` lookup compiler, Safari Content Blocker compiler, deterministic ZIP/XPI packager | [docs/adr/0008-chromium-mv3-dnr-quota-accounting.md](adr/0008-chromium-mv3-dnr-quota-accounting.md) |
| `crates/qf-dns` | RFC 1035 wire parser/serializer, EDNS0 EDE & RFC 8467 padding codecs, UDP/TCP/DoH servers, CIDR ACL split-horizon router, RFC 4592 wildcard zone, atomic hot reload, shared-host blindness notes | [docs/adr/0007-dns-shared-host-honesty.md](adr/0007-dns-shared-host-honesty.md) |
| `crates/qf-reputation` | Signed inert reputation feed loader, calibrated Bloom prefilter, cross-script homoglyph detector, local URL feature extractor, safelist guard, CSP-isolated HTML warning interstitial | [docs/adr/0010-opt-in-protective-warning-privacy.md](adr/0010-opt-in-protective-warning-privacy.md) |
| `crates/qf-lab` | Synthetic multi-class breakage fixture server, range streaming, VMAP/VAST video ad pod simulator, HAR 1.2 deterministic recorder, CSP isolation auditor, Axum Web Console API | [docs/adr/0011-network-vs-cosmetic-metrics-separation.md](adr/0011-network-vs-cosmetic-metrics-separation.md) |
| `crates/qf-verify` | Acceptance gate runner (`G01` to `G06`), independent verifier recomputing `qf-reference`, 10 semantic negative controls, HAR auditor, reload soak harness, Ed25519 acceptance signer | [docs/adr/0012-semantic-negative-controls-verifier.md](adr/0012-semantic-negative-controls-verifier.md) |
| `crates/qf-cli` | Unified CLI binary (`quietframe`) driving compile, eval, DNS daemon, lab server, shared-video demo, benchmarks, acceptance bundle, verification, negative controls, and diagnostics | [docs/runbook.md](runbook.md) |

## Architectural Diagrams and ADRs

- **Rendered Diagrams (`01` to `12`)**: [docs/diagrams/01-system-architecture.dot](diagrams/01-system-architecture.dot), [docs/diagrams/rendered/](diagrams/rendered/)
- **Decision Records (`0001` to `0012`)**: [docs/adr/README.md](adr/README.md)
- **Measured Limitations**: [docs/limitations.md](limitations.md)
