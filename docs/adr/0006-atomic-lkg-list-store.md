# ADR 0006: Signed List Manifests, Atomic Swaps, and Last-Known-Good Rollback

## Context

Filter list updates can fail due to expired metadata, invalid or mismatched Ed25519 keys, corrupted downloads, disk-cache tampering, or mid-write process interruption. Failing open or leaving partial files on disk breaks protection or crashes the compiler.

## Decision

Require `ListManifestV1` metadata with SHA-256 content digests, Ed25519 signatures verified against pinned `TrustAnchor` keys, and explicit `expires_at_unix` checks in `crates/qf-lists`. Stage updates inside a guarded temporary directory (`TempDirGuard`), fsync before rename, back up the prior snapshot to `lkg/snapshot.json`, and reject any invalid update before mutating active state.

## Consequences

- Expired lists, bad signatures, partial writes, and corrupt caches preserve the active policy and stable rule attribution.
- Corrupt on-disk caches trigger automatic recovery from `lkg/snapshot.json` or pinned baselines.
