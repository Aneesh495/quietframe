/// Low-level structural splitter for filter lines, preserving regex `/` boundaries and cosmetic markers.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawLineShape<'a> {
    Blank,
    Comment(&'a str),
    Metadata { key: &'a str, value: &'a str },
    Cosmetic {
        domains_part: &'a str,
        marker: CosmeticMarker,
        body: &'a str,
    },
    Hosts {
        sink_ip: &'a str,
        host: &'a str,
    },
    Network {
        is_exception: bool,
        pattern: &'a str,
        modifiers: Option<&'a str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosmeticMarker {
    Hide,            // ##
    HideException,   // #@#
    Procedural,      // #?#
    ProceduralEx,    // #@?#
    StyleInject,     // #$#
    StyleInjectEx,   // #@$#
    Scriptlet,       // ##+js or #@#+js
}

/// Classifies the top-level syntax shape of a single trimmed filter line.
pub fn classify_line(raw: &str) -> RawLineShape<'_> {
    let line = raw.trim();
    if line.is_empty() {
        return RawLineShape::Blank;
    }

    if let Some(after_bang) = line.strip_prefix('!') {
        let content = after_bang.trim();
        if let Some((k, v)) = content.split_once(':') {
            let key = k.trim();
            if !key.is_empty() && !key.contains(' ') && key.len() <= 32 {
                return RawLineShape::Metadata {
                    key,
                    value: v.trim(),
                };
            }
        }
        return RawLineShape::Comment(content);
    }

    // Adblock Plus bracket header like `[Adblock Plus 2.0]`
    if line.starts_with('[') && line.ends_with(']') {
        return RawLineShape::Comment(line);
    }

    // Check hosts-file lines before `#` comments (since hosts lines can have trailing `# comment`)
    if let Some((ip, host)) = try_parse_hosts_tokens(line) {
        return RawLineShape::Hosts { sink_ip: ip, host };
    }

    // Standalone `# comment` (not a cosmetic rule like `##.ad` or `#@#`)
    if line.starts_with('#')
        && !line.starts_with("##")
        && !line.starts_with("#@#")
        && !line.starts_with("#?#")
        && !line.starts_with("#$#")
        && !line.starts_with("#@?#")
        && !line.starts_with("#@$#")
    {
        return RawLineShape::Comment(line[1..].trim());
    }

    // Detect cosmetic separators in order of specificity
    const MARKERS: [(&str, CosmeticMarker); 6] = [
        ("#@?#", CosmeticMarker::ProceduralEx),
        ("#@$#", CosmeticMarker::StyleInjectEx),
        ("#@#", CosmeticMarker::HideException),
        ("#?#", CosmeticMarker::Procedural),
        ("#$#", CosmeticMarker::StyleInject),
        ("##", CosmeticMarker::Hide),
    ];

    for (sep, marker) in MARKERS {
        if let Some((domains_part, body)) = split_outside_regex(line, sep) {
            let trimmed_body = body.trim();
            let final_marker = if matches!(marker, CosmeticMarker::Hide | CosmeticMarker::HideException)
                && (trimmed_body.starts_with("+js(") || trimmed_body.starts_with("script:inject("))
            {
                CosmeticMarker::Scriptlet
            } else {
                marker
            };
            return RawLineShape::Cosmetic {
                domains_part: domains_part.trim(),
                marker: final_marker,
                body: trimmed_body,
            };
        }
    }

    let (is_exception, body) = if let Some(rest) = line.strip_prefix("@@") {
        (true, rest)
    } else {
        (false, line)
    };

    let (pattern, modifiers) = split_network_modifiers(body);
    RawLineShape::Network {
        is_exception,
        pattern,
        modifiers,
    }
}

fn try_parse_hosts_tokens(line: &str) -> Option<(&str, &str)> {
    let clean = line.split('#').next().unwrap_or(line).trim();
    if clean.is_empty() {
        return None;
    }
    let mut parts = clean.split_whitespace();
    let first = parts.next()?;
    let second = parts.next()?;
    // Reject extra positional tokens other than comments (already stripped)
    if parts.next().is_some() {
        return None;
    }
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return Some((first, second));
    }
    None
}

fn split_outside_regex<'a>(line: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    // If the line starts as a regex network rule `/.../`, do not misclassify `##` inside regex.
    if line.starts_with('/') || line.starts_with("@@/") {
        return None;
    }
    line.split_once(sep)
}

/// Splits a network rule into `(pattern, Some(modifiers))`, respecting `$` inside `/regex/` bodies.
fn split_network_modifiers(body: &str) -> (&str, Option<&str>) {
    if let Some(after_slash) = body.strip_prefix('/') {
        // Find closing unescaped `/` for regex literal
        let bytes = after_slash.as_bytes();
        let mut i = 0;
        let mut escaped = false;
        let mut in_class = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'[' {
                in_class = true;
            } else if b == b']' && in_class {
                in_class = false;
            } else if b == b'/' && !in_class {
                let close_idx = 1 + i;
                let rest = &body[close_idx + 1..];
                if let Some(mods) = rest.strip_prefix('$') {
                    return (&body[..=close_idx], Some(mods));
                }
                if rest.is_empty() {
                    return (body, None);
                }
                break;
            }
            i += 1;
        }
    }

    if let Some((pat, mods)) = body.rsplit_once('$') {
        // Guard against `$` used inside a bare query string without valid modifier look?
        // In Adblock dialect, trailing `$` starts the modifier list unless escaped (`\$`).
        if !pat.ends_with('\\') {
            return (pat, Some(mods));
        }
    }
    (body, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_regex_with_anchor_dollar_and_modifiers() {
        let shape = classify_line(r"/^https:\/\/ads\.example\.com\/[0-9]+$/$script,third-party");
        match shape {
            RawLineShape::Network {
                is_exception,
                pattern,
                modifiers,
            } => {
                assert!(!is_exception);
                assert_eq!(pattern, r"/^https:\/\/ads\.example\.com\/[0-9]+$/");
                assert_eq!(modifiers, Some("script,third-party"));
            }
            other => panic!("unexpected shape: {other:?}"),
        }
    }

    #[test]
    fn classifies_cosmetic_and_hosts_lines() {
        assert!(matches!(
            classify_line("0.0.0.0 tracker.example.com # analytics"),
            RawLineShape::Hosts {
                sink_ip: "0.0.0.0",
                host: "tracker.example.com"
            }
        ));
        assert!(matches!(
            classify_line("example.com##+js(nobab)"),
            RawLineShape::Cosmetic {
                marker: CosmeticMarker::Scriptlet,
                ..
            }
        ));
    }
}
