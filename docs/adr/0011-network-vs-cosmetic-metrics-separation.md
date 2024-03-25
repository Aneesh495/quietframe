# ADR 0011: Strict Separation of Network Bytes Blocked and Cosmetic Element Hiding

## Context

Ad blockers sometimes inflate "savings" metrics by attributing estimated asset sizes to cosmetic DOM element hiding, even though cosmetic rules hide already-loaded elements or empty layout shells without saving network transfer.

## Decision

Track `network_bytes_blocked` exclusively for requests cancelled at the network enforcement layer (`RuleAction::Block` / `RuleAction::BlockPopup`) and track `cosmetic_elements_hidden` separately in `TelemetryCounters`, `BreakageReplayReport`, and browser extension UIs. Enforce `cosmetic_never_counted_as_bytes == true` in `qf-verify`.

## Consequences

- Visual hiding of intrusive overlays reports `0` network bytes saved.
- Negative control `NC01_cosmetic_counted_as_network_bytes` proves the independent verifier rejects any report conflating cosmetic hiding with network savings.
