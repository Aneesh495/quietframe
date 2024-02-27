use crate::ac_matcher::AcAutomaton;
use crate::domain_trie::DomainTrie;
use crate::overrides::OverrideManager;
use crate::regex_vm::BoundedRegex;
use qf_core::crypto::sha256_hex;
use qf_core::{PolicyCategory, QfError, QfResult, ResourceTypeMask, TargetPlatform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const QFIR_MAGIC: &[u8; 8] = b"QFIR0001";

/// Severity of a compile-time diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Specific reason a rule was dropped, evicted, or flagged during compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictionReason {
    UnsupportedSyntaxOrModifier,
    RegexBoundExceeded,
    QuotaExceeded,
    CancelledByBadfilter,
    DuplicateCanonicalRule,
}

/// Compile-time explanation for unsupported, evicted, or shadowed rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileDiagnostic {
    pub severity: DiagnosticSeverity,
    pub list_id: String,
    pub line_number: usize,
    pub raw_rule: String,
    pub reason_kind: EvictionReason,
    pub explanation: String,
}

/// Quota accounting for total and per-target compilation limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaReport {
    pub total_input_rules: usize,
    pub compiled_network_rules: usize,
    pub compiled_cosmetic_rules: usize,
    pub evicted_quota_count: usize,
    pub unsupported_count: usize,
    pub badfilter_cancelled_count: usize,
    pub deduplicated_count: usize,
    pub platform_budgets: BTreeMap<String, usize>,
}

/// Pattern kind stored in compiled IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompiledPattern {
    DomainAnchored {
        domain: String,
        remainder: Option<String>,
        exact_host_only: bool,
    },
    PrefixAnchored {
        prefix: String,
    },
    SuffixAnchored {
        suffix: String,
    },
    ExactUrl {
        url: String,
    },
    WildcardGlob {
        glob: String,
    },
    Regex {
        regex_index: usize,
        pattern: String,
    },
}

/// Compiled network rule stored in the portable IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNetworkRule {
    pub id: usize,
    pub rule_id: String,
    pub list_id: String,
    pub list_version: String,
    pub list_priority: u32,
    pub raw: String,
    pub is_exception: bool,
    pub important: bool,
    pub match_case: bool,
    pub protective_warn: bool,
    pub category: PolicyCategory,
    pub pattern: CompiledPattern,
    pub resource_types: ResourceTypeMask,
    pub third_party: Option<bool>,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
}

/// Compiled rewrite-free cosmetic CSS rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledCosmeticRule {
    pub id: usize,
    pub rule_id: String,
    pub list_id: String,
    pub list_version: String,
    pub is_exception: bool,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub selector: String,
}

/// Portable compiled policy shared by CLI, DNS resolver, and browser adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    pub schema_version: u32,
    pub compiled_at_unix: u64,
    pub list_versions: BTreeMap<String, String>,
    pub network_rules: Vec<CompiledNetworkRule>,
    pub cosmetic_rules: Vec<CompiledCosmeticRule>,
    pub domain_trie: DomainTrie,
    pub ac_matcher: AcAutomaton,
    pub unindexed_rule_ids: Vec<usize>,
    pub regex_programs: Vec<BoundedRegex>,
    pub overrides: OverrideManager,
    pub quota_report: QuotaReport,
    pub diagnostics: Vec<CompileDiagnostic>,
    pub policy_sha256: String,
}

impl CompiledPolicy {
    /// Computes canonical SHA-256 digest of the compiled rule set.
    pub fn recompute_digest(&self) -> String {
        let payload = serde_json::to_vec(&(
            self.schema_version,
            &self.list_versions,
            &self.network_rules,
            &self.cosmetic_rules,
        ))
        .unwrap_or_default();
        sha256_hex(&payload)
    }

    /// Serializes to `QFIR0001` binary container with length prefix and SHA-256 integrity trailer.
    pub fn to_qfir_bytes(&self) -> QfResult<Vec<u8>> {
        let json = serde_json::to_vec(self)
            .map_err(|e| QfError::atomic_io(format!("serialize QFIR payload: {e}")))?;
        let digest = sha256_hex(&json);
        let mut out = Vec::with_capacity(8 + 4 + json.len() + 64);
        out.extend_from_slice(QFIR_MAGIC);
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        out.extend_from_slice(digest.as_bytes());
        Ok(out)
    }

    /// Deserializes and verifies a `QFIR0001` binary snapshot.
    pub fn from_qfir_bytes(bytes: &[u8]) -> QfResult<Self> {
        if bytes.len() < 8 + 4 + 64 {
            return Err(QfError::corrupt_cache("QFIR binary truncated"));
        }
        if &bytes[0..8] != QFIR_MAGIC {
            return Err(QfError::corrupt_cache("invalid QFIR0001 magic header"));
        }
        let len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if bytes.len() != 12 + len + 64 {
            return Err(QfError::corrupt_cache("QFIR payload length mismatch"));
        }
        let payload = &bytes[12..12 + len];
        let expected_hex = std::str::from_utf8(&bytes[12 + len..])
            .map_err(|_| QfError::corrupt_cache("non-UTF8 QFIR digest trailer"))?;
        let actual_hex = sha256_hex(payload);
        if actual_hex != expected_hex {
            return Err(QfError::corrupt_cache("QFIR SHA-256 checksum mismatch"));
        }
        let policy: Self = serde_json::from_slice(payload)
            .map_err(|e| QfError::corrupt_cache(format!("corrupt QFIR JSON body: {e}")))?;
        Ok(policy)
    }
}

/// Summary report emitted after compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReport {
    pub compile_micros: u64,
    pub policy_sha256: String,
    pub quota_report: QuotaReport,
    pub diagnostic_count: usize,
    pub target_platform: TargetPlatform,
}
