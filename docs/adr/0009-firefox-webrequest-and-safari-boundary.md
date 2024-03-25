# ADR 0009: Firefox webRequestBlocking Parity and Safari Xcode Boundary

## Context

Firefox continues to support `webRequestBlocking` in MV2 WebExtensions alongside DNR, while Apple Safari Content Blockers require a compiled `.appex` wrapper built via `Xcode.app` (`xcrun safari-web-extension-converter`) to install and execute in Safari.

## Decision

Target Firefox with `webRequestBlocking` + isolated cosmetic injection (`extensions/firefox/`), verified live in headless Firefox via Remote Debugging Protocol (`installTemporaryAddon`). Compile and schema-validate Safari Content Blocker JSON (`extensions/safari/content_blocker.json`), while explicitly marking live Safari execution as `UnverifiedHostEnvironment` whenever `Xcode.app` is absent.

## Consequences

- Claims in release notes and `platform_media_matrix.json` reflect only platforms actually built and verified on the host.
- Adding a signed macOS/Safari runner later requires no policy compiler changes.
