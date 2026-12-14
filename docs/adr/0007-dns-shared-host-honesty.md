# ADR 0007: Explicit Modeling of DNS Same-Host Ad/Content Blindness

## Context

DNS blockers operate at the hostname resolution layer (RFC 1035), whereas video platforms and modern sites frequently serve both primary content and separately addressed ad requests from the same hostname (for example `shared-media.qf.test/media/feature.mp4` and `shared-media.qf.test/ads/preroll-ad.mp4`).

## Decision

Restrict `crates/qf-dns/src/policy.rs` to host-wide `DomainAnchored { remainder: None }` rules without initiator or path constraints, and inspect `CompiledPolicy` for path-scoped rules targeting the queried hostname. Populate `SharedHostLimitation` in every `DnsDecision` explicitly stating `dns_can_differentiate_paths: false` when path-scoped ad/content rules exist.

## Consequences

- Quietframe never claims DNS can filter path-scoped ads on a shared content host.
- Operators and users can inspect side-by-side DNS vs browser decisions in both the CLI (`demo-shared-video`) and Web Console.
