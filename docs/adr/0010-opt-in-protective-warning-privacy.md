# ADR 0010: Opt-In Local Decision Tree Protective Warnings and Query Redaction

## Context

Protective warnings for malicious ad redirects can leak browsing query parameters or perform unwanted remote lookups if enabled silently or backed by opaque black-box scoring.

## Decision

Default `protective_warning_opt_in = false`, `telemetry_enabled = false`, and `keep_query_details_private = true` in `PolicyConfigV1` and `PrivacySettings`. Restrict `crates/qf-reputation` to signed inert fixture feeds (`.qf.test`) and local-only URL redaction (`redact_url_for_audit`) returning a transparent 5-node `DecisionTreeStep` trace.

## Consequences

- Query strings and credentials never appear in protective warning explanations or audit logs by default.
- Users can toggle protective warnings and telemetry independently and inspect the exact decision branch that triggered any warning.
