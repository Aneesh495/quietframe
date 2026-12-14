# Quietframe Data Contracts

## `PolicyConfigV1` (`schema_version = 1`)

Validated before any state mutation (`crates/qf-core/src/config.rs`):
- `max_rules_per_list <= max_total_rules <= 500_000`
- `max_list_bytes <= 64 MiB`
- `max_regex_states <= 2048`, `max_regex_steps <= 16_384`
- `chromium_static_rule_quota`, `chromium_dynamic_rule_quota`, `firefox_rule_quota`, `safari_rule_quota`
- `dns_min_ttl_secs <= dns_max_ttl_secs`, `dns_clock_skew_tolerance_secs`
- Privacy defaults: `protective_warning_opt_in = false`, `telemetry_enabled = false`, `keep_query_details_private = true`.

## `ListManifestV1` and `SignedListPackage`

Every filter list carries `list_id`, `version`, `license`, `category`, `priority_order`, `issued_at_unix`, `expires_at_unix`, `content_sha256`, `signer_key_id`, `signature_ed25519`, and `pinned_baseline`. Canonical payload format:
`QF-LIST-V1|{schema_version}|{list_id}|{version}|{license}|{priority_order}|{issued_at_unix}|{expires_at_unix}|{content_sha256}|{pinned_baseline}`.

## `QFIR0001` Binary Snapshot

`[8-byte magic "QFIR0001"][4-byte little-endian payload length][JSON CompiledPolicy][64-byte hex SHA-256]`.

## `DecisionTrace`

Every policy evaluation returns `action`, `precedence`, `resource_type`, `category`, `rule_id`, `list_id`, `list_version`, `matched_pattern`, `expected_side_effect`, `safe_undo`, `override_applied`, and human-readable `explanation`.

## `AcceptanceManifest`

Tracks `source_git_revision`, `config_sha256`, `list_digests`, and `artifact_sha256` over all generated gate reports (`g01_differential.json`, `g01_sampled_decisions.json`, `g03_dns_report.json`, `g04_list_recovery.json`, `g05_metrics_baseline.json`, `lab_breakage_replay.json`, `protective_warning_check.json`, `platform_media_matrix.json`).
