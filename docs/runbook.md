# Quietframe Operator Runbook

## Prerequisites and Verification

```bash
make bootstrap
make doctor
make test
```

## Running the Local Breakage Laboratory and Web Console

```bash
make demo
```

Open `http://127.0.0.1:8790/` for the Policy Console, or open `http://127.0.0.1:8790/fixtures/page/lab-suite.html` and `http://127.0.0.1:8790/shared-video` directly.

## Running the Local DNS Policy Service

```bash
./target/release/quietframe dns-serve --listen 127.0.0.1:5353
./target/release/quietframe dns-explain --host shared-media.qf.test
```

## Running the Shared Video Host Comparison Demo

```bash
make demo-shared-video
```

This runs live UDP DNS and HTTP lab servers, records the DNS path-blindness explanation vs browser ad/content differentiation, installs a temporary allowlist, and writes `evidence/shared_video_demo/shared_video_demo_report.json`.

## Running Acceptance, Browser E2E, Verification, and Negative Controls

```bash
make acceptance
make e2e
make verify
make neg-controls
```

## Failure Recovery

- If a list update fails signature verification, expires, or interrupts mid-write, `ListStore` rejects the update before touching `active/snapshot.json` and preserves the active revision and rule attribution.
- If `active/snapshot.json` becomes corrupt on disk, call `POST /api/lists/rollback` or `ListStore::reload_from_disk_or_recover` to restore `lkg/snapshot.json` or pinned baselines.
