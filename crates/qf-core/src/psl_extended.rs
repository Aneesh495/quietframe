use crate::idna::normalize_host;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Rule classification matching Mozilla Public Suffix List semantics (normal, wildcard, exception).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PslRuleKind {
    Normal,
    Wildcard,
    Exception,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PslTrieNode {
    children: BTreeMap<String, usize>,
    has_normal: bool,
    has_wildcard: bool,
    has_exception: bool,
}

/// Reversed-label Public Suffix List trie supporting exact, wildcard (`*.bd`), and exception (`!www.ck`) rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PslEngine {
    nodes: Vec<PslTrieNode>,
    rule_count: usize,
}

impl Default for PslEngine {
    fn default() -> Self {
        Self::with_builtin_rules()
    }
}

impl PslEngine {
    pub fn with_builtin_rules() -> Self {
        let mut engine = Self {
            nodes: vec![PslTrieNode::default()],
            rule_count: 0,
        };
        for &rule in EXTENDED_PSL_RULES {
            engine.insert_rule(rule);
        }
        engine
    }

    pub fn insert_rule(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            return;
        }
        let (kind, body) = if let Some(exc) = trimmed.strip_prefix('!') {
            (PslRuleKind::Exception, exc)
        } else if let Some(wild) = trimmed.strip_prefix("*.") {
            (PslRuleKind::Wildcard, wild)
        } else {
            (PslRuleKind::Normal, trimmed)
        };

        let ascii = normalize_host(body)
            .map(|n| n.ascii)
            .unwrap_or_else(|_| body.to_ascii_lowercase());

        let mut cursor = 0usize;
        for label in ascii.rsplit('.') {
            if let Some(&next) = self.nodes[cursor].children.get(label) {
                cursor = next;
            } else {
                let next = self.nodes.len();
                self.nodes.push(PslTrieNode::default());
                self.nodes[cursor].children.insert(label.to_string(), next);
                cursor = next;
            }
        }
        match kind {
            PslRuleKind::Normal => self.nodes[cursor].has_normal = true,
            PslRuleKind::Wildcard => self.nodes[cursor].has_wildcard = true,
            PslRuleKind::Exception => self.nodes[cursor].has_exception = true,
        }
        self.rule_count += 1;
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Computes public suffix label length according to PSL longest-match + exception rules.
    pub fn suffix_label_count(&self, ascii_host: &str) -> usize {
        let labels: Vec<&str> = ascii_host.trim_end_matches('.').split('.').collect();
        if labels.is_empty() {
            return 0;
        }
        let mut cursor = 0usize;
        let mut matched_len = 1usize;

        for (depth, label) in labels.iter().rev().enumerate() {
            let cur_len = depth + 1;
            if self.nodes[cursor].has_wildcard {
                matched_len = matched_len.max(cur_len);
            }
            if let Some(&next) = self.nodes[cursor].children.get(*label) {
                cursor = next;
                if self.nodes[cursor].has_exception {
                    return cur_len.saturating_sub(1).max(1);
                }
                if self.nodes[cursor].has_normal {
                    matched_len = matched_len.max(cur_len);
                }
            } else {
                break;
            }
        }
        matched_len.min(labels.len())
    }

    pub fn registrable_domain(&self, raw_host: &str) -> Option<String> {
        let norm = normalize_host(raw_host).ok()?;
        if norm.is_ip_literal {
            return Some(norm.ascii);
        }
        let suf_len = self.suffix_label_count(&norm.ascii);
        if norm.labels.len() <= suf_len {
            return Some(norm.ascii);
        }
        let start = norm.labels.len() - suf_len - 1;
        Some(norm.labels[start..].join("."))
    }
}

const EXTENDED_PSL_RULES: &[&str] = &[
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "name", "pro", "aero",
    "coop", "museum", "io", "dev", "app", "ai", "co", "me", "tv", "cc", "ws", "xyz", "site",
    "online", "store", "tech", "cloud", "news", "media", "video", "stream", "live", "social",
    "blog", "shop", "club", "space", "world", "today", "works", "studio", "design", "systems",
    "de", "fr", "uk", "jp", "cn", "au", "ca", "in", "br", "nl", "se", "no", "fi", "ch", "es",
    "it", "ru", "kr", "pl", "be", "at", "dk", "nz", "sg", "hk", "tw", "mx", "ar", "cl", "za",
    "ie", "pt", "cz", "hu", "gr", "tr", "il", "ae", "sa", "id", "my", "th", "vn", "ph", "ua",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "com.br", "org.br", "net.br", "gov.br", "edu.br",
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "res.in",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr",
    "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
    "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
    "*.ck", "!www.ck", "*.bd", "*.bn", "*.kh", "*.kw", "*.mm", "*.np", "*.pg", "*.ye",
    "github.io", "githubusercontent.com", "pages.dev", "workers.dev", "r2.dev",
    "cloudfront.net", "amazonaws.com", "s3.amazonaws.com", "herokuapp.com",
    "netlify.app", "vercel.app", "fly.dev", "web.app", "firebaseapp.com",
    "blogspot.com", "wordpress.com", "tumblr.com",
    "test", "local", "localhost", "qf.test", "internal", "invalid", "example",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_wildcard_and_exception_psl_rules() {
        let psl = PslEngine::with_builtin_rules();
        assert_eq!(
            psl.registrable_domain("sub.site.co.uk").as_deref(),
            Some("site.co.uk")
        );
        // *.ck wildcard: foo.ck is a public suffix, so bar.foo.ck has eTLD+1 bar.foo.ck
        assert_eq!(
            psl.registrable_domain("a.bar.foo.ck").as_deref(),
            Some("bar.foo.ck")
        );
        // !www.ck exception: www.ck is NOT a public suffix, only .ck is -> registrable domain www.ck
        assert_eq!(
            psl.registrable_domain("sub.www.ck").as_deref(),
            Some("www.ck")
        );
    }
}
