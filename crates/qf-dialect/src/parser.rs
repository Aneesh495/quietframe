use crate::ast::{
    CosmeticRuleAst, CosmeticSelectorKind, FilterLineKind, HostsRuleAst, ListMetadataHeader,
    NetworkPattern, NetworkRuleAst, ParseReport, ParsedLine, RuleModifiers, UnsupportedDiagnostic,
    UnsupportedModifier,
};
use crate::css::validate_cosmetic_selector;
use crate::lexer::{classify_line, CosmeticMarker, RawLineShape};
use qf_core::idna::normalize_host;
use qf_core::{PolicyCategory, ResourceType, ResourceTypeMask};

/// Parses an entire filter list text into structured metadata, rules, and unsupported diagnostics.
pub fn parse_filter_list(text: &str) -> ParseReport {
    let mut metadata = ListMetadataHeader::default();
    let mut network_rules = Vec::new();
    let mut cosmetic_rules = Vec::new();
    let mut hosts_rules = Vec::new();
    let mut unsupported = Vec::new();
    let mut comment_lines = 0usize;
    let mut blank_lines = 0usize;
    let mut total_lines = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_number = idx + 1;
        total_lines += 1;
        let parsed = parse_filter_line(raw_line, line_number);
        match parsed.kind {
            FilterLineKind::Blank => blank_lines += 1,
            FilterLineKind::Comment { .. } => comment_lines += 1,
            FilterLineKind::MetadataHeader { key, value } => {
                apply_metadata(&mut metadata, &key, &value);
            }
            FilterLineKind::NetworkRule(rule) => network_rules.push(rule),
            FilterLineKind::CosmeticRule(rule) => cosmetic_rules.push(rule),
            FilterLineKind::HostsRule(rule) => hosts_rules.push(rule),
            FilterLineKind::Unsupported(diag) => unsupported.push(diag),
        }
    }

    ParseReport {
        metadata,
        network_rules,
        cosmetic_rules,
        hosts_rules,
        unsupported,
        total_lines,
        comment_lines,
        blank_lines,
    }
}

/// Parses a single filter line into a typed `ParsedLine`.
pub fn parse_filter_line(raw: &str, line_number: usize) -> ParsedLine {
    let kind = match classify_line(raw) {
        RawLineShape::Blank => FilterLineKind::Blank,
        RawLineShape::Comment(text) => FilterLineKind::Comment {
            text: text.to_string(),
        },
        RawLineShape::Metadata { key, value } => FilterLineKind::MetadataHeader {
            key: key.to_string(),
            value: value.to_string(),
        },
        RawLineShape::Hosts { sink_ip, host } => parse_hosts_rule(raw, line_number, sink_ip, host),
        RawLineShape::Cosmetic {
            domains_part,
            marker,
            body,
        } => parse_cosmetic_rule(raw, line_number, domains_part, marker, body),
        RawLineShape::Network {
            is_exception,
            pattern,
            modifiers,
        } => parse_network_rule(raw, line_number, is_exception, pattern, modifiers),
    };
    ParsedLine { line_number, kind }
}

fn apply_metadata(meta: &mut ListMetadataHeader, key: &str, value: &str) {
    match key.to_ascii_lowercase().as_str() {
        "title" => meta.title = Some(value.to_string()),
        "version" => meta.version = Some(value.to_string()),
        "license" => meta.license = Some(value.to_string()),
        "homepage" => meta.homepage = Some(value.to_string()),
        "issued-at" | "last-modified" => meta.issued_at = Some(value.to_string()),
        "expires" | "expires-at" => meta.expires_at = Some(value.to_string()),
        "digest-sha256" => meta.digest_sha256 = Some(value.to_string()),
        "signature-ed25519" => meta.signature_ed25519 = Some(value.to_string()),
        "quietframe-schema" => {
            if let Ok(v) = value.parse::<u32>() {
                meta.schema_version = Some(v);
            }
        }
        _ => meta.extra.push((key.to_string(), value.to_string())),
    }
}

fn parse_hosts_rule(raw: &str, line_number: usize, sink_ip: &str, host: &str) -> FilterLineKind {
    match normalize_host(host) {
        Ok(norm) if !norm.is_ip_literal && norm.ascii != "localhost" => {
            FilterLineKind::HostsRule(HostsRuleAst {
                raw: raw.trim().to_string(),
                line_number,
                sink_ip: sink_ip.to_string(),
                host: norm.ascii,
            })
        }
        Ok(_) => FilterLineKind::Comment {
            text: format!("ignored loopback hosts entry: {host}"),
        },
        Err(e) => FilterLineKind::Unsupported(UnsupportedDiagnostic {
            line_number,
            raw: raw.trim().to_string(),
            construct: "hosts_entry".to_string(),
            reason: format!("invalid host in hosts rule: {e}"),
        }),
    }
}

fn parse_cosmetic_rule(
    raw: &str,
    line_number: usize,
    domains_part: &str,
    marker: CosmeticMarker,
    body: &str,
) -> FilterLineKind {
    let (include_domains, exclude_domains) = match parse_domain_list(domains_part, ',') {
        Ok(pair) => pair,
        Err(reason) => {
            return FilterLineKind::Unsupported(UnsupportedDiagnostic {
                line_number,
                raw: raw.trim().to_string(),
                construct: "cosmetic_domain_scope".to_string(),
                reason,
            });
        }
    };

    match marker {
        CosmeticMarker::Scriptlet => FilterLineKind::Unsupported(UnsupportedDiagnostic {
            line_number,
            raw: raw.trim().to_string(),
            construct: "scriptlet".to_string(),
            reason: "scriptlet injection (+js / script:inject) is excluded by Quietframe's rewrite-free cosmetic policy".to_string(),
        }),
        CosmeticMarker::Procedural | CosmeticMarker::ProceduralEx => {
            FilterLineKind::Unsupported(UnsupportedDiagnostic {
                line_number,
                raw: raw.trim().to_string(),
                construct: "procedural_cosmetic".to_string(),
                reason: "procedural cosmetic filter (#?#) is unsupported; only standard rewrite-free CSS hiding is allowed".to_string(),
            })
        }
        CosmeticMarker::StyleInject | CosmeticMarker::StyleInjectEx => {
            FilterLineKind::Unsupported(UnsupportedDiagnostic {
                line_number,
                raw: raw.trim().to_string(),
                construct: "style_injection".to_string(),
                reason: "arbitrary CSS style injection (#$#) is disallowed; use standard display-none hiding".to_string(),
            })
        }
        CosmeticMarker::Hide | CosmeticMarker::HideException => {
            let validation = validate_cosmetic_selector(body);
            if let Some(reason) = validation.unsupported_reason {
                return FilterLineKind::Unsupported(UnsupportedDiagnostic {
                    line_number,
                    raw: raw.trim().to_string(),
                    construct: format!("{:?}", validation.kind),
                    reason,
                });
            }
            FilterLineKind::CosmeticRule(CosmeticRuleAst {
                raw: raw.trim().to_string(),
                line_number,
                is_exception: marker == CosmeticMarker::HideException,
                include_domains,
                exclude_domains,
                selector: validation.normalized_selector,
                kind: CosmeticSelectorKind::StandardCss,
            })
        }
    }
}

fn parse_network_rule(
    raw: &str,
    line_number: usize,
    is_exception: bool,
    pattern_raw: &str,
    modifiers_raw: Option<&str>,
) -> FilterLineKind {
    let modifiers = match modifiers_raw {
        Some(m) => match parse_modifiers(m) {
            Ok(parsed) => parsed,
            Err(reason) => {
                return FilterLineKind::Unsupported(UnsupportedDiagnostic {
                    line_number,
                    raw: raw.trim().to_string(),
                    construct: "modifier_syntax".to_string(),
                    reason,
                });
            }
        },
        None => RuleModifiers::default(),
    };

    if !modifiers.unsupported.is_empty() {
        let names: Vec<&str> = modifiers
            .unsupported
            .iter()
            .map(|u| u.name.as_str())
            .collect();
        let reasons: Vec<&str> = modifiers
            .unsupported
            .iter()
            .map(|u| u.reason.as_str())
            .collect();
        return FilterLineKind::Unsupported(UnsupportedDiagnostic {
            line_number,
            raw: raw.trim().to_string(),
            construct: format!("modifiers({})", names.join(",")),
            reason: reasons.join("; "),
        });
    }

    let pattern = match parse_network_pattern(pattern_raw) {
        Ok(p) => p,
        Err(reason) => {
            return FilterLineKind::Unsupported(UnsupportedDiagnostic {
                line_number,
                raw: raw.trim().to_string(),
                construct: "network_pattern".to_string(),
                reason,
            });
        }
    };

    FilterLineKind::NetworkRule(NetworkRuleAst {
        raw: raw.trim().to_string(),
        line_number,
        is_exception,
        pattern,
        modifiers,
    })
}

fn parse_network_pattern(pat: &str) -> Result<NetworkPattern, String> {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        return Err("empty network pattern".to_string());
    }

    if trimmed.starts_with('/') && trimmed.ends_with('/') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.is_empty() {
            return Err("empty regex pattern".to_string());
        }
        return Ok(NetworkPattern::Regex {
            pattern: inner.to_string(),
        });
    }

    if let Some(after_domain) = trimmed.strip_prefix("||") {
        // Split host boundary at first `/`, `^`, `*`, `?`, or `:`
        let mut split_at = after_domain.len();
        let mut exact_host_only = false;
        for (idx, ch) in after_domain.char_indices() {
            if ch == '^' || ch == '/' || ch == '*' || ch == '?' || ch == ':' {
                split_at = idx;
                if ch == '^' && idx + 1 == after_domain.len() {
                    exact_host_only = true;
                }
                break;
            }
        }
        let host_part = &after_domain[..split_at];
        if host_part.is_empty() {
            return Err("domain anchor '||' missing host".to_string());
        }
        let norm = normalize_host(host_part).map_err(|e| e.to_string())?;
        let rest = &after_domain[split_at..];
        let remainder = if rest.is_empty() || (rest == "^" && exact_host_only) {
            None
        } else {
            Some(rest.to_string())
        };
        return Ok(NetworkPattern::DomainAnchored {
            domain: norm.ascii,
            remainder,
            exact_host_only,
        });
    }

    if trimmed.starts_with('|') && trimmed.ends_with('|') && trimmed.len() > 2 {
        return Ok(NetworkPattern::ExactUrl {
            url: trimmed[1..trimmed.len() - 1].to_string(),
        });
    }

    if let Some(prefix) = trimmed.strip_prefix('|') {
        return Ok(NetworkPattern::PrefixAnchored {
            prefix: prefix.to_string(),
        });
    }

    if let Some(suffix) = trimmed.strip_suffix('|') {
        return Ok(NetworkPattern::SuffixAnchored {
            suffix: suffix.to_string(),
        });
    }

    Ok(NetworkPattern::WildcardGlob {
        glob: trimmed.to_string(),
    })
}

fn parse_modifiers(raw_mods: &str) -> Result<RuleModifiers, String> {
    let mut out = RuleModifiers::default();
    let mut included_mask = ResourceTypeMask::empty();
    let mut has_included_type = false;

    for token in raw_mods.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (negated, body) = if let Some(rest) = trimmed.strip_prefix('~') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };

        let (name_raw, value_opt) = match body.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (body, None),
        };
        let name = name_raw.to_ascii_lowercase();

        match name.as_str() {
            "third-party" | "3p" => out.third_party = Some(!negated),
            "first-party" | "1p" => out.third_party = Some(negated),
            "important" => {
                if negated {
                    return Err("~important modifier is invalid".to_string());
                }
                out.important = true;
            }
            "badfilter" => out.badfilter = !negated,
            "match-case" => out.match_case = !negated,
            "popup" => {
                out.popup = !negated;
                if !negated {
                    has_included_type = true;
                    included_mask.insert(ResourceType::Popup);
                } else {
                    out.excluded_resource_types.insert(ResourceType::Popup);
                }
            }
            "document" | "doc" => {
                out.document = !negated;
                if !negated {
                    has_included_type = true;
                    included_mask.insert(ResourceType::Document);
                } else {
                    out.excluded_resource_types.insert(ResourceType::Document);
                }
            }
            "warn" | "protective-warn" => out.protective_warn = !negated,
            "domain" | "from" => {
                let val = value_opt.ok_or_else(|| format!("modifier '{name}' requires value"))?;
                let (inc, exc) = parse_domain_list(val, '|')?;
                out.include_domains.extend(inc);
                out.exclude_domains.extend(exc);
            }
            "category" => {
                let val = value_opt.ok_or_else(|| "category modifier requires value".to_string())?;
                out.category = Some(parse_category(val)?);
            }
            "redirect" | "redirect-rule" | "removeparam" | "csp" | "header" | "replace"
            | "permissions" | "uritransform" | "rewrite" => {
                out.unsupported.push(UnsupportedModifier {
                    name,
                    raw_value: value_opt.map(str::to_string),
                    reason: format!(
                        "modifier '{name_raw}' alters or rewrites response/URL payloads and is excluded from Quietframe's rewrite-free portable policy"
                    ),
                });
            }
            other => {
                if let Some(rt) = ResourceType::from_keyword(other) {
                    if negated {
                        out.excluded_resource_types.insert(rt);
                    } else {
                        has_included_type = true;
                        included_mask.insert(rt);
                    }
                } else {
                    out.unsupported.push(UnsupportedModifier {
                        name: other.to_string(),
                        raw_value: value_opt.map(str::to_string),
                        reason: format!("unrecognized filter modifier '{other}'"),
                    });
                }
            }
        }
    }

    if has_included_type {
        out.resource_types = Some(included_mask);
    }
    Ok(out)
}

fn parse_domain_list(raw: &str, sep: char) -> Result<(Vec<String>, Vec<String>), String> {
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    if raw.trim().is_empty() {
        return Ok((include, exclude));
    }
    for entry in raw.split(sep) {
        let item = entry.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(excl) = item.strip_prefix('~') {
            let norm = normalize_host(excl).map_err(|e| e.to_string())?;
            exclude.push(norm.ascii);
        } else {
            let norm = normalize_host(item).map_err(|e| e.to_string())?;
            include.push(norm.ascii);
        }
    }
    include.sort();
    include.dedup();
    exclude.sort();
    exclude.dedup();
    Ok((include, exclude))
}

fn parse_category(val: &str) -> Result<PolicyCategory, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "ads" => Ok(PolicyCategory::Ads),
        "trackers" | "privacy" => Ok(PolicyCategory::Trackers),
        "popups" => Ok(PolicyCategory::Popups),
        "video" | "video_ads" | "videoads" => Ok(PolicyCategory::VideoAds),
        "cosmetic" => Ok(PolicyCategory::Cosmetic),
        "warn" | "protective" | "protective_warn" => Ok(PolicyCategory::ProtectiveWarn),
        "compat" | "compatibility" => Ok(PolicyCategory::Compatibility),
        other => Err(format!("unknown policy category '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_filter_list_and_explains_unsupported() {
        let list = r#"
! Title: Quietframe Test List
! Version: 2026.12.14.1
! License: MIT
! Quietframe-Schema: 1
||ads.example.com^$image,third-party,domain=news.test|~admin.news.test
@@||ads.example.com/safe.png$image,important
news.test##.banner-slot
news.test#@#.allowed-slot
news.test##div:has-text(Sponsored)
||rewriter.test^$removeparam=utm_source
0.0.0.0 beacon.tracker.test
"#;
        let report = parse_filter_list(list);
        assert_eq!(report.metadata.title.as_deref(), Some("Quietframe Test List"));
        assert_eq!(report.metadata.schema_version, Some(1));
        assert_eq!(report.network_rules.len(), 2);
        assert_eq!(report.cosmetic_rules.len(), 2);
        assert_eq!(report.hosts_rules.len(), 1);
        assert_eq!(report.unsupported.len(), 2);
        assert!(report.network_rules[1].is_exception);
        assert!(report.network_rules[1].modifiers.important);
    }
}
