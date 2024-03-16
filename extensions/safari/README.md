# Safari Content Blocker Adapter Target

`content_blocker.json` in this directory is compiled from Quietframe's intermediate policy (`qf-adapters::safari_cb`).

## Packaging and Verification Boundary

- Apple Safari Web Extensions and Content Blocker `.appex` targets require full `Xcode.app` (`xcrun safari-web-extension-converter` and Apple developer signing) to build and load into Safari.
- On hosts with only macOS CommandLineTools (where `Xcode.app` is absent), Quietframe compiles, validates, and packages `content_blocker.json` (`dist_pkg/quietframe-safari-cb.json`) and marks live Safari browser execution as unverified (`unverified_host_environment`) in `platform_media_matrix.json` and release notes.
