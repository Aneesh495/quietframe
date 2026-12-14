# Walkthrough 03: Shared Video Host Comparison (DNS vs Browser Adapter)

This walkthrough traces the required shared-host video demonstration across DNS, Rust evaluation, CLI, and live browser execution.

1. **Synthetic Shared-Host Origin**
   - [crates/qf-lab/src/fixtures.rs](../../crates/qf-lab/src/fixtures.rs) defines `/shared-video`, serving both primary media (`/shared-video/media/feature.mp4`) and separately addressed video ad requests (`/shared-video/ads/preroll-ad.mp4` and `/shared-video/ads/vast.xml`) from the same host.
   - [crates/qf-lists/src/builtin.rs](../../crates/qf-lists/src/builtin.rs) pairs `*/shared-video/ads/preroll-ad.mp4$media,xmlhttprequest,category=video_ads` with `@@*/shared-video/media/feature.mp4$media,xmlhttprequest,important,category=compat`.

2. **DNS Layer Blindness Representation**
   - [crates/qf-dns/src/packet.rs](../../crates/qf-dns/src/packet.rs) parses and serializes RFC 1035 UDP/TCP DNS queries.
   - [crates/qf-dns/src/policy.rs](../../crates/qf-dns/src/policy.rs) evaluates `shared-media.qf.test` and populates `SharedHostLimitation`, reporting `has_path_level_rules_for_host = true` and `dns_can_differentiate_paths = false`.

3. **Operator Replay and Temporary Allowlist**
   - [crates/qf-cli/src/main.rs](../../crates/qf-cli/src/main.rs) (`demo-shared-video`) runs live UDP DNS and HTTP lab servers, verifies DNS reports path blindness while the browser layer blocks `/ads/preroll-ad.mp4` and allows `/media/feature.mp4`, installs a 15-minute `TemporarySite` override via the lab state, and verifies both streams load cleanly under the override.
