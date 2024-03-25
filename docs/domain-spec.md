# Quietframe Domain Specification (`PolicySpecV1`)

## Supported Filter Dialect

Quietframe parses a typed subset of Adblock/uBlock filter syntax, Hosts syntax, and signed Quietframe list metadata headers:

1. **Network Patterns**:
   - Domain-anchored: `||example.com^`, `||example.com/ads/*`
   - Prefix-anchored: `|https://ads.example.com/`
   - Suffix-anchored: `banner.gif|`
   - Exact URL: `|https://ads.example.com/pixel.png|`
   - Wildcard/separator glob: `*/fixtures/ads/*`
   - Bounded regex: `/\/ads\/[0-9]+\.png$/`
   - Hosts entry: `0.0.0.0 tracker.example.com`
2. **Exceptions**: `@@` prefix overrides matching block rules at the same `$important` tier.
3. **Modifiers**:
   - Resource types: `document`, `subdocument`, `script`, `stylesheet`, `image`, `font`, `xmlhttprequest`, `media`, `websocket`, `ping`, `object`, `popup`, `other` (plus `~` negation).
   - Context scope: `third-party` (`3p`), `first-party` (`1p`), `domain=a.com|~b.com`, `match-case`, `important`, `badfilter`, `protective-warn`, `category=...`.
4. **Rewrite-Free Cosmetic Rules**:
   - Standard CSS hiding (`##selector`) and domain-scoped exceptions (`example.com#@#selector`).
5. **Explicitly Excluded Constructs (Compile-Time Diagnostic)**:
   - Payload/URL rewriters (`$redirect`, `$removeparam`, `$csp`, `$header`, `$replace`).
   - Scriptlet injection (`##+js(...)`), procedural selectors (`:has-text()`, `:xpath()`, `:upward()`), and style injection (`#$#`).
   - Regexes with lookarounds, backreferences, or exceeding `max_states` / `max_steps`.

## Deterministic Precedence Ladder

1. `ProtectiveSafetyWarning` (80, opt-in only)
2. `TemporarySiteOverride` (70, bounded TTL)
3. `PersistentSiteOverride` (60)
4. `CategoryOverride` (50)
5. `ImportantException` (40)
6. `ImportantBlock` (30)
7. `StandardException` (20)
8. `StandardBlock` (10)
9. `DefaultAllow` (0)
