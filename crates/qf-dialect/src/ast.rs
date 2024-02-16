use qf_core::{PolicyCategory, ResourceTypeMask};
use serde::{Deserialize, Serialize};

/// Metadata header parsed from `! Key: Value` comments at the top of a filter list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMetadataHeader {
    pub title: Option<String>,
    pub version: Option<String>,
    pub license: Option<String>,
    pub homepage: Option<String>,
    pub issued_at: Option<String>,
    pub expires_at: Option<String>,
    pub digest_sha256: Option<String>,
    pub signature_ed25519: Option<String>,
    pub schema_version: Option<u32>,
    pub extra: Vec<(String, String)>,
}

/// Network pattern AST variants parsed from filter rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkPattern {
    /// Domain-anchored pattern (`||example.com^` or `||example.com/ads/*`).
    DomainAnchored {
        domain: String,
        remainder: Option<String>,
        exact_host_only: bool,
    },
    /// Left-anchored URL prefix (`|https://ads.example.com/`).
    PrefixAnchored { prefix: String },
    /// Right-anchored URL suffix (`banner.gif|`).
    SuffixAnchored { suffix: String },
    /// Exact full URL (`|https://ads.example.com/pixel.png|`).
    ExactUrl { url: String },
    /// General wildcard/substring glob (`*/adframe/*`).
    WildcardGlob { glob: String },
    /// Bounded regular expression pattern (`/ads\/[0-9]+\.js/`).
    Regex { pattern: String },
}

/// Explicitly tracked unsupported modifier with human-readable compile-time explanation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnsupportedModifier {
    pub name: String,
    pub raw_value: Option<String>,
    pub reason: String,
}

/// Typed modifiers attached to a network rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleModifiers {
    pub resource_types: Option<ResourceTypeMask>,
    pub excluded_resource_types: ResourceTypeMask,
    pub third_party: Option<bool>,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub important: bool,
    pub badfilter: bool,
    pub match_case: bool,
    pub popup: bool,
    pub document: bool,
    pub protective_warn: bool,
    pub category: Option<PolicyCategory>,
    pub unsupported: Vec<UnsupportedModifier>,
}

impl Default for RuleModifiers {
    fn default() -> Self {
        Self {
            resource_types: None,
            excluded_resource_types: ResourceTypeMask::empty(),
            third_party: None,
            include_domains: Vec::new(),
            exclude_domains: Vec::new(),
            important: false,
            badfilter: false,
            match_case: false,
            popup: false,
            document: false,
            protective_warn: false,
            category: None,
            unsupported: Vec::new(),
        }
    }
}

/// Typed network filter rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkRuleAst {
    pub raw: String,
    pub line_number: usize,
    pub is_exception: bool,
    pub pattern: NetworkPattern,
    pub modifiers: RuleModifiers,
}

/// Distinguishes safe rewrite-free CSS hiding from unsupported procedural or scriptlet rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CosmeticSelectorKind {
    StandardCss,
    ProceduralUnsupported,
    ScriptletUnsupported,
    StyleInjectionUnsupported,
}

/// Typed cosmetic hiding or cosmetic exception rule (`##` / `#@#`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CosmeticRuleAst {
    pub raw: String,
    pub line_number: usize,
    pub is_exception: bool,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub selector: String,
    pub kind: CosmeticSelectorKind,
}

/// Hosts-format rule (`0.0.0.0 tracker.example.com`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostsRuleAst {
    pub raw: String,
    pub line_number: usize,
    pub sink_ip: String,
    pub host: String,
}

/// Explanation for a rule or construct rejected or downgraded at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedDiagnostic {
    pub line_number: usize,
    pub raw: String,
    pub construct: String,
    pub reason: String,
}

/// Variant returned for every line in a filter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "line_kind", rename_all = "snake_case")]
pub enum FilterLineKind {
    Blank,
    Comment { text: String },
    MetadataHeader { key: String, value: String },
    NetworkRule(NetworkRuleAst),
    CosmeticRule(CosmeticRuleAst),
    HostsRule(HostsRuleAst),
    Unsupported(UnsupportedDiagnostic),
}

/// A parsed line together with its 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedLine {
    pub line_number: usize,
    pub kind: FilterLineKind,
}

/// Summary and full AST output from parsing an entire filter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseReport {
    pub metadata: ListMetadataHeader,
    pub network_rules: Vec<NetworkRuleAst>,
    pub cosmetic_rules: Vec<CosmeticRuleAst>,
    pub hosts_rules: Vec<HostsRuleAst>,
    pub unsupported: Vec<UnsupportedDiagnostic>,
    pub total_lines: usize,
    pub comment_lines: usize,
    pub blank_lines: usize,
}
