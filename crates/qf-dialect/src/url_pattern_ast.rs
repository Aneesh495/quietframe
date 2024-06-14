use crate::ast::NetworkPattern;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Atomic segment inside a decomposed QuietFrame URL match pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UrlPatternToken {
    /// Literal substring segment (matched case-insensitively by default).
    Literal(String),
    /// Separator anchor (`^`): matches end-of-URL or any non-alphanumeric separator (`[^a-zA-Z0-9_.-%]`).
    Separator,
    /// Unbounded non-greedy wildcard (`*`) matching zero or more characters.
    Wildcard,
}

/// Canonical URL pattern structure compiled from raw filter pattern syntax.
/// Supports normalization, prefix/suffix extraction, complexity estimation,
/// and partial-order subsumption checks across rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalUrlPattern {
    pub raw: String,
    pub anchored_left: bool,
    pub anchored_right: bool,
    pub anchored_domain: Option<String>,
    pub exact_host_only: bool,
    pub tokens: Vec<UrlPatternToken>,
}

/// Partial-order relation between two canonical URL patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternSubsumption {
    /// Both patterns match the exact same URL language under canonical rules.
    Equivalent,
    /// The left pattern strictly subsumes (matches a superset of) the right pattern.
    LeftSubsumesRight,
    /// The right pattern strictly subsumes (matches a superset of) the left pattern.
    RightSubsumesLeft,
    /// Neither pattern demonstrably subsumes the other statically.
    Incomparable,
}

/// Diagnostic hint generated when decomposing or optimizing a URL pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternAnalysis {
    pub longest_literal_len: usize,
    pub wildcard_count: usize,
    pub separator_count: usize,
    pub total_tokens: usize,
    pub candidate_prefilter_grams: Vec<String>,
    pub is_trivial_match_all: bool,
}

impl CanonicalUrlPattern {
    /// Parses a filter pattern string (without rule modifiers or `@@` prefix) into a canonical representation.
    pub fn parse(raw_pattern: &str) -> QfResult<Self> {
        if raw_pattern.is_empty() {
            return Err(QfError::invalid_url("empty URL pattern"));
        }
        if raw_pattern.starts_with('/') && raw_pattern.ends_with('/') && raw_pattern.len() >= 2 {
            return Err(QfError::invalid_url(
                "regex patterns must use BoundedRegex AST rather than CanonicalUrlPattern",
            ));
        }

        let mut work = raw_pattern;
        let mut anchored_domain = None;
        let mut exact_host_only = false;
        let mut anchored_left = false;
        let mut anchored_right = false;

        if let Some(after_domain_anchor) = work.strip_prefix("||") {
            anchored_left = true;
            if let Some((host, rest, exact)) = split_domain_anchor_head(after_domain_anchor)? {
                anchored_domain = Some(host);
                exact_host_only = exact;
                work = rest;
            } else {
                return Err(QfError::invalid_url(
                    format!("invalid domain anchor in pattern `{raw_pattern}`"),
                ));
            }
        } else if let Some(after_pipe) = work.strip_prefix('|') {
            anchored_left = true;
            work = after_pipe;
        }

        if let Some(before_pipe) = work.strip_suffix('|') {
            anchored_right = true;
            work = before_pipe;
        }

        let tokens = tokenize_url_body(work);
        Ok(Self {
            raw: raw_pattern.to_string(),
            anchored_left,
            anchored_right,
            anchored_domain,
            exact_host_only,
            tokens: coalesce_tokens(tokens),
        })
    }

    /// Converts an existing `NetworkPattern` AST node into a `CanonicalUrlPattern` if non-regex.
    pub fn from_network_pattern(pat: &NetworkPattern) -> Option<Self> {
        match pat {
            NetworkPattern::DomainAnchored {
                domain,
                remainder,
                exact_host_only,
            } => {
                let mut tokens = Vec::new();
                if let Some(rem) = remainder {
                    if *exact_host_only && rem.starts_with('/') {
                        tokens = coalesce_tokens(tokenize_url_body(rem));
                    } else {
                        let sep_added = !rem.starts_with('^') && !rem.starts_with('/');
                        if sep_added {
                            tokens.push(UrlPatternToken::Separator);
                        }
                        tokens.extend(tokenize_url_body(rem));
                        tokens = coalesce_tokens(tokens);
                    }
                } else {
                    tokens.push(UrlPatternToken::Separator);
                }
                Some(Self {
                    raw: pat_to_raw(pat),
                    anchored_left: true,
                    anchored_right: false,
                    anchored_domain: Some(domain.to_ascii_lowercase()),
                    exact_host_only: *exact_host_only,
                    tokens,
                })
            }
            NetworkPattern::PrefixAnchored { prefix } => Some(Self {
                raw: format!("|{prefix}"),
                anchored_left: true,
                anchored_right: false,
                anchored_domain: None,
                exact_host_only: false,
                tokens: coalesce_tokens(tokenize_url_body(prefix)),
            }),
            NetworkPattern::SuffixAnchored { suffix } => Some(Self {
                raw: format!("{suffix}|"),
                anchored_left: false,
                anchored_right: true,
                anchored_domain: None,
                exact_host_only: false,
                tokens: coalesce_tokens(tokenize_url_body(suffix)),
            }),
            NetworkPattern::ExactUrl { url } => Some(Self {
                raw: format!("|{url}|"),
                anchored_left: true,
                anchored_right: true,
                anchored_domain: None,
                exact_host_only: false,
                tokens: coalesce_tokens(tokenize_url_body(url)),
            }),
            NetworkPattern::WildcardGlob { glob } => Some(Self {
                raw: glob.clone(),
                anchored_left: false,
                anchored_right: false,
                anchored_domain: None,
                exact_host_only: false,
                tokens: coalesce_tokens(tokenize_url_body(glob)),
            }),
            NetworkPattern::Regex { .. } => None,
        }
    }

    /// Computes complexity and candidate Aho-Corasick prefilter tokens for this pattern.
    pub fn analyze(&self, min_gram_len: usize) -> PatternAnalysis {
        let mut longest_literal_len = 0usize;
        let mut wildcard_count = 0usize;
        let mut separator_count = 0usize;
        let mut candidate_prefilter_grams = Vec::new();

        if let Some(dom) = &self.anchored_domain {
            longest_literal_len = longest_literal_len.max(dom.len());
            if dom.len() >= min_gram_len {
                candidate_prefilter_grams.push(dom.to_ascii_lowercase());
            }
        }

        for tok in &self.tokens {
            match tok {
                UrlPatternToken::Literal(s) => {
                    longest_literal_len = longest_literal_len.max(s.len());
                    if s.len() >= min_gram_len {
                        let lower = s.to_ascii_lowercase();
                        if !candidate_prefilter_grams.contains(&lower) {
                            candidate_prefilter_grams.push(lower);
                        }
                    }
                }
                UrlPatternToken::Separator => separator_count += 1,
                UrlPatternToken::Wildcard => wildcard_count += 1,
            }
        }

        let is_trivial_match_all = self.anchored_domain.is_none()
            && !self.anchored_left
            && !self.anchored_right
            && self
                .tokens
                .iter()
                .all(|t| matches!(t, UrlPatternToken::Wildcard));

        PatternAnalysis {
            longest_literal_len,
            wildcard_count,
            separator_count,
            total_tokens: self.tokens.len(),
            candidate_prefilter_grams,
            is_trivial_match_all,
        }
    }

    /// Tests whether `self` matches a candidate normalized URL using left-to-right token matching.
    pub fn matches_url(&self, url: &str, url_host: &str, match_case: bool) -> bool {
        if let Some(dom) = &self.anchored_domain {
            let host_lower = url_host.to_ascii_lowercase();
            let dom_lower = dom.to_ascii_lowercase();
            if self.exact_host_only {
                if host_lower != dom_lower {
                    return false;
                }
            } else if !is_host_or_subdomain(&host_lower, &dom_lower) {
                return false;
            }

            // Locate the host within `url` after `scheme://`
            let Some(after_scheme) = url.find("://").map(|i| i + 3) else {
                return false;
            };
            let rest_after_scheme = &url[after_scheme..];
            let Some(rel_host_idx) = rest_after_scheme.to_ascii_lowercase().find(&dom_lower) else {
                return false;
            };
            let after_domain = &rest_after_scheme[rel_host_idx + dom_lower.len()..];
            if self.tokens.is_empty() {
                return true;
            }
            return match_tokens_slice(&self.tokens, after_domain, true, self.anchored_right, match_case);
        }

        match_tokens_slice(
            &self.tokens,
            url,
            self.anchored_left,
            self.anchored_right,
            match_case,
        )
    }

    /// Computes conservative static subsumption between two canonical URL patterns.
    pub fn compare_subsumption(&self, other: &Self) -> PatternSubsumption {
        if self.canonical_signature() == other.canonical_signature() {
            return PatternSubsumption::Equivalent;
        }
        if static_subsumes(self, other) {
            return PatternSubsumption::LeftSubsumesRight;
        }
        if static_subsumes(other, self) {
            return PatternSubsumption::RightSubsumesLeft;
        }
        PatternSubsumption::Incomparable
    }

    /// Renders a normalized canonical string signature independent of redundant `*` sequences.
    pub fn canonical_signature(&self) -> String {
        let mut out = String::new();
        if let Some(dom) = &self.anchored_domain {
            out.push_str("||");
            out.push_str(&dom.to_ascii_lowercase());
            if self.exact_host_only {
                out.push('/');
            }
        } else if self.anchored_left {
            out.push('|');
        }
        for tok in &self.tokens {
            match tok {
                UrlPatternToken::Literal(s) => out.push_str(&s.to_ascii_lowercase()),
                UrlPatternToken::Separator => out.push('^'),
                UrlPatternToken::Wildcard => out.push('*'),
            }
        }
        if self.anchored_right {
            out.push('|');
        }
        out
    }
}

impl fmt::Display for CanonicalUrlPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_signature())
    }
}

fn split_domain_anchor_head(input: &str) -> QfResult<Option<(String, &str, bool)>> {
    if input.is_empty() {
        return Ok(None);
    }
    let mut split_idx = input.len();
    let mut exact = false;
    for (idx, ch) in input.char_indices() {
        if matches!(ch, '^' | '/' | '*' | '|' | '?' | '#') {
            split_idx = idx;
            exact = ch == '/';
            break;
        }
    }
    let host = input[..split_idx].trim().to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Ok(None);
    }
    let rest = &input[split_idx..];
    Ok(Some((host, rest, exact)))
}

fn tokenize_url_body(body: &str) -> Vec<UrlPatternToken> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    for ch in body.chars() {
        match ch {
            '*' => {
                if !literal.is_empty() {
                    tokens.push(UrlPatternToken::Literal(std::mem::take(&mut literal)));
                }
                tokens.push(UrlPatternToken::Wildcard);
            }
            '^' => {
                if !literal.is_empty() {
                    tokens.push(UrlPatternToken::Literal(std::mem::take(&mut literal)));
                }
                tokens.push(UrlPatternToken::Separator);
            }
            other => literal.push(other),
        }
    }
    if !literal.is_empty() {
        tokens.push(UrlPatternToken::Literal(literal));
    }
    tokens
}

fn coalesce_tokens(tokens: Vec<UrlPatternToken>) -> Vec<UrlPatternToken> {
    let mut out: Vec<UrlPatternToken> = Vec::with_capacity(tokens.len());
    for tok in tokens {
        match tok {
            UrlPatternToken::Wildcard => {
                if !matches!(out.last(), Some(UrlPatternToken::Wildcard)) {
                    out.push(UrlPatternToken::Wildcard);
                }
            }
            UrlPatternToken::Literal(s) => {
                if let Some(UrlPatternToken::Literal(prev)) = out.last_mut() {
                    prev.push_str(&s);
                } else if !s.is_empty() {
                    out.push(UrlPatternToken::Literal(s));
                }
            }
            UrlPatternToken::Separator => out.push(UrlPatternToken::Separator),
        }
    }
    out
}

fn is_separator_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'%'))
}

fn is_host_or_subdomain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn match_tokens_slice(
    tokens: &[UrlPatternToken],
    text: &str,
    anchored_left: bool,
    anchored_right: bool,
    match_case: bool,
) -> bool {
    if anchored_left {
        return match_tokens_at(tokens, text.as_bytes(), 0, anchored_right, match_case);
    }
    let bytes = text.as_bytes();
    for pos in 0..=bytes.len() {
        if match_tokens_at(tokens, bytes, pos, anchored_right, match_case) {
            return true;
        }
        if !text.is_char_boundary(pos) {
            continue;
        }
    }
    false
}

fn match_tokens_at(
    tokens: &[UrlPatternToken],
    bytes: &[u8],
    pos: usize,
    anchored_right: bool,
    match_case: bool,
) -> bool {
    if tokens.is_empty() {
        return if anchored_right {
            pos == bytes.len()
        } else {
            true
        };
    }

    match &tokens[0] {
        UrlPatternToken::Wildcard => {
            if tokens.len() == 1 {
                return true;
            }
            for next_pos in pos..=bytes.len() {
                if match_tokens_at(&tokens[1..], bytes, next_pos, anchored_right, match_case) {
                    return true;
                }
            }
            false
        }
        UrlPatternToken::Separator => {
            if pos == bytes.len() {
                // `^` matches end of URL.
                match_tokens_at(&tokens[1..], bytes, pos, anchored_right, match_case)
            } else if is_separator_byte(bytes[pos]) {
                match_tokens_at(&tokens[1..], bytes, pos + 1, anchored_right, match_case)
            } else {
                false
            }
        }
        UrlPatternToken::Literal(lit) => {
            let lit_bytes = lit.as_bytes();
            if pos + lit_bytes.len() > bytes.len() {
                return false;
            }
            let slice = &bytes[pos..pos + lit_bytes.len()];
            let eq = if match_case {
                slice == lit_bytes
            } else {
                slice.eq_ignore_ascii_case(lit_bytes)
            };
            if eq {
                match_tokens_at(
                    &tokens[1..],
                    bytes,
                    pos + lit_bytes.len(),
                    anchored_right,
                    match_case,
                )
            } else {
                false
            }
        }
    }
}

fn static_subsumes(broader: &CanonicalUrlPattern, narrower: &CanonicalUrlPattern) -> bool {
    // Same domain or broader is an unanchored substring contained in narrower's domain/literals.
    if let Some(b_dom) = &broader.anchored_domain {
        let Some(n_dom) = &narrower.anchored_domain else {
            return false;
        };
        if broader.exact_host_only && !narrower.exact_host_only {
            return false;
        }
        if !is_host_or_subdomain(n_dom, b_dom) {
            return false;
        }
        // `||example.com^` (just separator or empty tokens) subsumes `||sub.example.com/ads.js`
        if broader.tokens.len() == 1
            && matches!(broader.tokens[0], UrlPatternToken::Separator)
            && !narrower.tokens.is_empty()
            && !broader.anchored_right
        {
            return true;
        }
        return tokens_prefix_subsumes(&broader.tokens, &narrower.tokens)
            && (!broader.anchored_right || narrower.anchored_right);
    }

    if broader.anchored_left && !narrower.anchored_left {
        return false;
    }
    if broader.anchored_right && !narrower.anchored_right {
        return false;
    }

    // If broader is a single literal without anchors, check substring inclusion across narrower's domain or literals.
    if !broader.anchored_left
        && !broader.anchored_right
        && broader.tokens.len() == 1
    {
        if let UrlPatternToken::Literal(needle) = &broader.tokens[0] {
            let needle_lower = needle.to_ascii_lowercase();
            if let Some(n_dom) = &narrower.anchored_domain {
                if n_dom.to_ascii_lowercase().contains(&needle_lower) {
                    return true;
                }
            }
            return narrower.tokens.iter().any(|tok| match tok {
                UrlPatternToken::Literal(hay) => hay.to_ascii_lowercase().contains(&needle_lower),
                _ => false,
            });
        }
    }

    false
}

fn tokens_prefix_subsumes(broader: &[UrlPatternToken], narrower: &[UrlPatternToken]) -> bool {
    if broader.is_empty() {
        return true;
    }
    if broader.len() > narrower.len() {
        return false;
    }
    for (b, n) in broader.iter().zip(narrower.iter()) {
        match (b, n) {
            (UrlPatternToken::Separator, UrlPatternToken::Separator) => continue,
            (UrlPatternToken::Wildcard, _) => return true,
            (UrlPatternToken::Literal(bl), UrlPatternToken::Literal(nl)) => {
                if !nl.to_ascii_lowercase().starts_with(&bl.to_ascii_lowercase()) {
                    return false;
                }
                if bl.len() < nl.len() && broader.len() == 1 {
                    return true;
                }
                if !bl.eq_ignore_ascii_case(nl) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn pat_to_raw(pat: &NetworkPattern) -> String {
    match pat {
        NetworkPattern::DomainAnchored {
            domain,
            remainder,
            exact_host_only,
        } => {
            let mut s = format!("||{domain}");
            if *exact_host_only && !remainder.as_deref().unwrap_or("").starts_with('/') {
                s.push('/');
            }
            if let Some(rem) = remainder {
                s.push_str(rem);
            } else if !*exact_host_only {
                s.push('^');
            }
            s
        }
        NetworkPattern::PrefixAnchored { prefix } => format!("|{prefix}"),
        NetworkPattern::SuffixAnchored { suffix } => format!("{suffix}|"),
        NetworkPattern::ExactUrl { url } => format!("|{url}|"),
        NetworkPattern::WildcardGlob { glob } => glob.clone(),
        NetworkPattern::Regex { pattern } => format!("/{pattern}/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coalesces_and_matches_domain_anchored_patterns() {
        let pat = CanonicalUrlPattern::parse("||ads.qf.test**/banner^.png|").expect("parse");
        assert_eq!(pat.anchored_domain.as_deref(), Some("ads.qf.test"));
        assert!(pat.anchored_right);
        assert!(pat.matches_url(
            "https://sub.ads.qf.test/static/banner/.png",
            "sub.ads.qf.test",
            false,
        ));
        assert!(!pat.matches_url(
            "https://sub.ads.qf.test/static/banner/.png?v=2",
            "sub.ads.qf.test",
            false,
        ));
    }

    #[test]
    fn evaluates_subsumption_lattice_between_rules() {
        let broad = CanonicalUrlPattern::parse("||qf.test^").expect("broad");
        let narrow = CanonicalUrlPattern::parse("||ads.qf.test/pixel.gif|").expect("narrow");
        assert_eq!(
            broad.compare_subsumption(&narrow),
            PatternSubsumption::LeftSubsumesRight
        );
        assert_eq!(
            narrow.compare_subsumption(&broad),
            PatternSubsumption::RightSubsumesLeft
        );

        let substr = CanonicalUrlPattern::parse("doubleclick").expect("substr");
        let full = CanonicalUrlPattern::parse("||stats.doubleclick.net/pixel").expect("full");
        assert_eq!(
            substr.compare_subsumption(&full),
            PatternSubsumption::LeftSubsumesRight
        );
    }

    #[test]
    fn extracts_prefilter_grams_and_trivial_flag() {
        let wildcard = CanonicalUrlPattern::parse("***").expect("wc");
        assert!(wildcard.analyze(3).is_trivial_match_all);

        let pat = CanonicalUrlPattern::parse("||tracker.qf.test/collect/v2*beacon").expect("pat");
        let analysis = pat.analyze(4);
        assert!(!analysis.is_trivial_match_all);
        assert!(analysis.candidate_prefilter_grams.contains(&"tracker.qf.test".to_string()));
        assert!(analysis.candidate_prefilter_grams.contains(&"beacon".to_string()));
    }
}
