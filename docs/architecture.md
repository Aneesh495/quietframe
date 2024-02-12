# Quietframe Architecture

Quietframe separates policy parsing, list trust management, intermediate policy compilation, independent specification interpretation, target translation, DNS enforcement, protective warning analysis, and breakage measurement into eleven Rust crates paired with strict TypeScript browser and console interfaces.

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `crates/qf-core` | Versioned config schema, RFC 3986 URL normalization, RFC 3492 punycode/IDNA, eTLD+1 Public Suffix List classifier, SHA-256 and Ed25519 trust helpers, typed errors, decision trace contracts |
| `crates/qf-dialect` | Filter lexer, typed AST, network and rewrite-free cosmetic parser, modifier validator, explicit unsupported-rule explanations |
| `crates/qf-lists` | Versioned list manifests, Ed25519 signature and expiration checks, deterministic update diffing, atomic store, corrupt-cache recovery, last-known-good rollback |
| `crates/qf-compiler` | Guaranteed bounded Thompson-NFA regex VM, reversed-label domain trie, Aho-Corasick token prefilter, override precedence engine, quota eviction diagnostics, `QFIR0001` snapshot codec |
| `crates/qf-reference` | Independent canonical rule-by-rule interpreter, seeded 500k+ pair corpus generator, simple supported-rules baseline engine, differential equivalence harness |
| `crates/qf-adapters` | Chromium MV3 `declarativeNetRequest`, Firefox WebExtension MV2/MV3, Safari Content Blocker JSON, explicit platform/media capability matrix, deterministic packager |
| `crates/qf-dns` | Pure-Rust RFC 1035 packet codec, TTL and allowlist cache with clock-skew guards, atomic hot-reload UDP/TCP server, shared-host ad/content limitation explanations |
| `crates/qf-reputation` | Signed inert reputation feed loader, query-private redactor, opt-in telemetry switch, transparent local decision tree |
| `crates/qf-lab` | Synthetic multi-class fixture server (including shared-host video + separately addressed ads), HTTP Range streaming, site-owner breakage replay, network vs cosmetic separation |
| `crates/qf-verify` | Acceptance gate orchestrator (G01 to G06), independent bundle verifier, statistical benchmark suite, semantic negative controls |
| `crates/qf-cli` | Unified operator CLI (`quietframe`) wiring bootstrap, compiler, lists, DNS, lab server, benchmarks, acceptance, verification, packaging, and release checks |
