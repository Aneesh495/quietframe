# Walkthrough 02: Native Browser Adapters, Isolated Cosmetics, and E2E Replay

This walkthrough follows one compiled policy as it is translated into browser packages and executed against local lab fixtures.

1. **Target Translation and Packaging**
   - [crates/qf-adapters/src/chromium_dnr.rs](../../crates/qf-adapters/src/chromium_dnr.rs) maps precedence tiers onto DNR integer priorities (`400`, `300`, `200`, `100`), enforces static/dynamic quotas, and records evicted rules.
   - [crates/qf-adapters/src/firefox_ext.rs](../../crates/qf-adapters/src/firefox_ext.rs) exports compiled rules and cosmetic maps for Firefox `webRequestBlocking`.
   - [crates/qf-adapters/src/safari_cb.rs](../../crates/qf-adapters/src/safari_cb.rs) translates rules to Safari Content Blocker JSON while reporting Xcode availability honestly.
   - [crates/qf-adapters/src/packager.rs](../../crates/qf-adapters/src/packager.rs) builds `dist_pkg/quietframe-chromium-mv3.zip` and `dist_pkg/quietframe-firefox-webext.xpi`.

2. **Extension Enforcement and Safe Undo**
   - [extensions/chromium/service_worker.js](../../extensions/chromium/service_worker.js) loads DNR rulesets, tracks rule attribution per tab, closes unwanted popups via `webNavigation.onCreatedNavigationTarget`, and installs priority-1000 dynamic allowlist rules with `chrome.alarms` TTL expiry.
   - [extensions/firefox/background.js](../../extensions/firefox/background.js) evaluates requests inside `browser.webRequest.onBeforeRequest` (`blocking`).
   - [extensions/shared/src/cosmetic_content.ts](../../extensions/shared/src/cosmetic_content.ts) injects `#qf-cosmetic-style` for rewrite-free hiding and runs `verifyLayoutAndA11yRecovery()` when a site is allowlisted.

3. **Browser Verification**
   - [scripts/e2e_browsers.mjs](../../scripts/e2e_browsers.mjs) drives Google Chrome for Testing and headless Firefox against [crates/qf-lab/src/server.rs](../../crates/qf-lab/src/server.rs) to verify blocking, hiding, login/navigation survival, temporary allowlist recovery, and unsupported mixed-stream boundaries.
