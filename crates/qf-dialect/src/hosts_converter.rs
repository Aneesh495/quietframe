use crate::ast::{HostsRuleAst, NetworkPattern, ParseReport};
use crate::parser::parse_filter_list;
use qf_core::idna::normalize_host;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Output dialect format produced by `convert_hosts_and_filter_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetHostsFormat {
    Sinkhole0000,
    Loopback127001,
    RpzCnameNxDomain,
    QuietFrameDomainAnchored,
}

/// Summary of hosts/RPZ/filter conversion with duplicate and localhost exclusions tracked explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionStats {
    pub input_lines: usize,
    pub emitted_hosts: usize,
    pub deduplicated_hosts: usize,
    pub skipped_reserved_hosts: usize,
    pub skipped_non_host_rules: usize,
}

/// Converted hosts/filter output bundle paired with deterministic statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsConversionResult {
    pub format: TargetHostsFormat,
    pub output_text: String,
    pub normalized_hosts: Vec<String>,
    pub stats: ConversionStats,
}

const RESERVED_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-allnodes",
    "ip6-allrouters",
];

/// Parses either a standard `/etc/hosts` blocklist OR a QuietFrame/ABP list containing
/// `||domain^` / hosts lines, deduplicates & normalizes IDNA hostnames cleanly,
/// excludes loopback/reserved host entries, and serializes to the requested `format`.
pub fn convert_to_hosts_format(
    raw_input: &str,
    format: TargetHostsFormat,
    title: &str,
) -> HostsConversionResult {
    let parsed: ParseReport = parse_filter_list(raw_input);
    let mut hosts = BTreeSet::new();
    let mut deduplicated_hosts = 0usize;
    let mut skipped_reserved_hosts = 0usize;
    let mut skipped_non_host_rules = 0usize;

    for HostsRuleAst { host, .. } in parsed.hosts_rules {
        record_candidate_host(
            &host,
            &mut hosts,
            &mut deduplicated_hosts,
            &mut skipped_reserved_hosts,
        );
    }

    for nr in parsed.network_rules {
        if nr.is_exception || nr.modifiers.badfilter {
            skipped_non_host_rules += 1;
            continue;
        }
        // Only whole-host rules (`||example.com^` with no path remainder and no site-scoping `$domain=`)
        // are safe to lift into hosts/RPZ layers without breaking unrelated URL paths.
        if !nr.modifiers.include_domains.is_empty() || !nr.modifiers.exclude_domains.is_empty() {
            skipped_non_host_rules += 1;
            continue;
        }
        match &nr.pattern {
            NetworkPattern::DomainAnchored {
                domain,
                remainder: None,
                ..
            } => {
                record_candidate_host(
                    domain,
                    &mut hosts,
                    &mut deduplicated_hosts,
                    &mut skipped_reserved_hosts,
                );
            }
            _ => skipped_non_host_rules += 1,
        }
    }

    let normalized_hosts: Vec<String> = hosts.into_iter().collect();
    let mut out = String::new();
    let comment_prefix = match format {
        TargetHostsFormat::RpzCnameNxDomain => ";",
        TargetHostsFormat::QuietFrameDomainAnchored => "!",
        TargetHostsFormat::Sinkhole0000 | TargetHostsFormat::Loopback127001 => "#",
    };
    out.push_str(&format!("{comment_prefix} QuietFrame Converted List: {title}\n"));
    out.push_str(&format!(
        "{comment_prefix} Hosts emitted: {}\n",
        normalized_hosts.len()
    ));

    for host in &normalized_hosts {
        match format {
            TargetHostsFormat::Sinkhole0000 => out.push_str(&format!("0.0.0.0 {host}\n")),
            TargetHostsFormat::Loopback127001 => out.push_str(&format!("127.0.0.1 {host}\n")),
            TargetHostsFormat::RpzCnameNxDomain => out.push_str(&format!("{host} CNAME .\n")),
            TargetHostsFormat::QuietFrameDomainAnchored => out.push_str(&format!("||{host}^\n")),
        }
    }

    HostsConversionResult {
        format,
        output_text: out,
        stats: ConversionStats {
            input_lines: raw_input.lines().count(),
            emitted_hosts: normalized_hosts.len(),
            deduplicated_hosts,
            skipped_reserved_hosts,
            skipped_non_host_rules,
        },
        normalized_hosts,
    }
}

/// Parses a raw RFC/OS hosts file strictly, returning normalized hostname -> target IP map.
pub fn parse_strict_hosts_entries(raw: &str) -> QfResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let mut tokens = no_comment.split_whitespace();
        let Some(ip) = tokens.next() else {
            continue;
        };
        if !matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            return Err(QfError::config_invalid(format!(
                "line {}: unsupported sinkhole IP `{ip}` in hosts entry",
                idx + 1
            )));
        }
        for host_tok in tokens {
            let norm = normalize_host(host_tok)?.ascii;
            if !RESERVED_HOSTS.contains(&norm.as_str()) {
                map.insert(norm, ip.to_string());
            }
        }
    }
    Ok(map)
}

fn record_candidate_host(
    raw_host: &str,
    hosts: &mut BTreeSet<String>,
    dedup: &mut usize,
    skipped_reserved: &mut usize,
) {
    let Ok(norm) = normalize_host(raw_host) else {
        return;
    };
    if RESERVED_HOSTS.contains(&norm.ascii.as_str()) {
        *skipped_reserved += 1;
        return;
    }
    if !hosts.insert(norm.ascii) {
        *dedup += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_mixed_rules_to_rpz_while_skipping_path_scoped_and_localhost() {
        let input = "\
0.0.0.0 localhost
||localhost^
0.0.0.0 tracker.qf.test
127.0.0.1 tracker.qf.test
||beacon.qf.test^
||shared-media.qf.test/ads/preroll.mp4$media
@@||safe.qf.test^
";
        let res = convert_to_hosts_format(input, TargetHostsFormat::RpzCnameNxDomain, "UnitTest");
        assert_eq!(
            res.normalized_hosts,
            vec!["beacon.qf.test".to_string(), "tracker.qf.test".to_string()]
        );
        assert_eq!(res.stats.skipped_reserved_hosts, 1);
        assert_eq!(res.stats.deduplicated_hosts, 1);
        assert_eq!(res.stats.skipped_non_host_rules, 2);
        assert!(res.output_text.contains("beacon.qf.test CNAME ."));
    }

    #[test]
    fn parses_strict_multi_hostname_lines() {
        let parsed = parse_strict_hosts_entries("0.0.0.0 a.qf.test b.qf.test # inline\n")
            .expect("parse");
        assert_eq!(parsed.get("a.qf.test").map(String::as_str), Some("0.0.0.0"));
        assert_eq!(parsed.get("b.qf.test").map(String::as_str), Some("0.0.0.0"));
    }
}
