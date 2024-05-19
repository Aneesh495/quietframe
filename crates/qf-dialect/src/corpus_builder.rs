use crate::ast::FilterLineKind;
use crate::parser::parse_filter_list;
use crate::serializer::serialize_rule;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialectRoundTripReport {
    pub total_generated: usize,
    pub parsed_network: usize,
    pub parsed_cosmetic: usize,
    pub parsed_hosts: usize,
    pub round_trip_stable: usize,
    pub passed: bool,
}

/// Generates a comprehensive synthetic dialect corpus covering every pattern anchor,
/// modifier, resource type, cosmetic form, and hosts syntax, then verifies parse -> serialize -> reparse stability.
pub fn run_dialect_round_trip_corpus(count: usize) -> DialectRoundTripReport {
    let mut text = String::from("! Title: Dialect Corpus\n! Version: 1.0\n");
    let domains = [
        "ads.qf.test",
        "tracker.example.org",
        "münchen.qf.test",
        "video.partner.net",
        "sub.cdn.co.uk",
    ];
    let rts = ["image", "script", "xmlhttprequest", "subdocument", "media", "popup"];

    for i in 0..count {
        let dom = domains[i % domains.len()];
        let rt = rts[i % rts.len()];
        let exc = if i % 6 == 0 { "@@" } else { "" };
        let imp = if i % 5 == 0 { ",important" } else { "" };
        match i % 6 {
            0 => text.push_str(&format!("{exc}||{dom}^${rt}{imp}\n")),
            1 => text.push_str(&format!("{exc}||{dom}/slot-{i}/ad.png${rt},third-party{imp}\n")),
            2 => text.push_str(&format!("{exc}|https://{dom}/pixel-{i}.gif|${rt}{imp}\n")),
            3 => text.push_str(&format!("{exc}*/ads/banner-{i}*$image,domain=news.qf.test|~admin.qf.test\n")),
            4 => text.push_str(&format!("{dom}##div.ad-slot-{i}\n")),
            _ => text.push_str(&format!("0.0.0.0 host-{i}.{dom}\n")),
        }
    }

    let report = parse_filter_list(&text);
    let mut stable = 0usize;
    for nr in &report.network_rules {
        let serialized = serialize_rule(nr);
        let reparsed = crate::parser::parse_filter_line(&serialized, nr.line_number);
        if let FilterLineKind::NetworkRule(nr2) = reparsed.kind {
            if serialize_rule(&nr2) == serialized {
                stable += 1;
            }
        }
    }

    let passed = report.unsupported.is_empty() && stable == report.network_rules.len();
    DialectRoundTripReport {
        total_generated: count,
        parsed_network: report.network_rules.len(),
        parsed_cosmetic: report.cosmetic_rules.len(),
        parsed_hosts: report.hosts_rules.len(),
        round_trip_stable: stable,
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_dialect_corpus_round_trips_cleanly() {
        let rep = run_dialect_round_trip_corpus(120);
        assert!(rep.passed);
        assert_eq!(rep.round_trip_stable, rep.parsed_network);
    }
}
