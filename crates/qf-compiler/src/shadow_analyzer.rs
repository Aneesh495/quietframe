use crate::ir::{CompiledNetworkRule, CompiledPattern, CompiledPolicy};
use qf_core::psl::host_matches_domain_or_sub;
use serde::{Deserialize, Serialize};

/// Diagnostic record identifying one rule shadowed or partially eclipsed by another higher-precedence rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowFinding {
    pub shadowed_rule_id: String,
    pub shadowed_list_id: String,
    pub shadowed_raw: String,
    pub shadowing_rule_id: String,
    pub shadowing_list_id: String,
    pub shadowing_raw: String,
    pub shadow_kind: ShadowKind,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowKind {
    UnscopedBlockEclipsedByBroadException,
    BroadRuleEclipsedByImportantBlock,
    IdenticalPatternHigherListPriority,
}

/// Complete cross-list conflict and shadowing report produced statically from `CompiledPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowAuditReport {
    pub policy_sha256: String,
    pub total_network_rules_scanned: usize,
    pub findings_count: usize,
    pub findings: Vec<ShadowFinding>,
}

/// Scans `policy.network_rules` statically to surface rules shadowed across lists or precedence tiers
/// (for instance, a domain block neutralized by a broader unscoped `@@` exception).
pub fn analyze_policy_shadowing(policy: &CompiledPolicy) -> ShadowAuditReport {
    let mut findings = Vec::new();
    let rules = &policy.network_rules;

    for (i, candidate) in rules.iter().enumerate() {
        for (j, dominant) in rules.iter().enumerate() {
            if i == j {
                continue;
            }
            if let Some(finding) = check_pair_shadow(candidate, dominant) {
                findings.push(finding);
                if findings.len() >= 256 {
                    break;
                }
            }
        }
        if findings.len() >= 256 {
            break;
        }
    }

    ShadowAuditReport {
        policy_sha256: policy.policy_sha256.clone(),
        total_network_rules_scanned: rules.len(),
        findings_count: findings.len(),
        findings,
    }
}

fn check_pair_shadow(
    candidate: &CompiledNetworkRule,
    dominant: &CompiledNetworkRule,
) -> Option<ShadowFinding> {
    // Case 1: Standard (non-important) block rule whose domain anchor and resource mask are
    // strictly covered by an unscoped `@@` exception on the same or parent domain.
    if !candidate.is_exception
        && !candidate.important
        && dominant.is_exception
        && dominant.include_domains.is_empty()
        && dominant.exclude_domains.is_empty()
        && (candidate.resource_types.0 & dominant.resource_types.0) == candidate.resource_types.0
        && (dominant.third_party.is_none() || dominant.third_party == candidate.third_party)
    {
        if let (
            CompiledPattern::DomainAnchored {
                domain: c_dom,
                remainder: c_rem,
                ..
            },
            CompiledPattern::DomainAnchored {
                domain: d_dom,
                remainder: d_rem,
                exact_host_only: d_exact,
            },
        ) = (&candidate.pattern, &dominant.pattern)
        {
            let domain_covered = if *d_exact && !dominant.raw.contains("||") {
                c_dom.eq_ignore_ascii_case(d_dom)
            } else {
                host_matches_domain_or_sub(c_dom, d_dom)
            };
            let rem_covered = d_rem.is_none() || d_rem == c_rem;
            if domain_covered && rem_covered {
                return Some(ShadowFinding {
                    shadowed_rule_id: candidate.rule_id.clone(),
                    shadowed_list_id: candidate.list_id.clone(),
                    shadowed_raw: candidate.raw.clone(),
                    shadowing_rule_id: dominant.rule_id.clone(),
                    shadowing_list_id: dominant.list_id.clone(),
                    shadowing_raw: dominant.raw.clone(),
                    shadow_kind: ShadowKind::UnscopedBlockEclipsedByBroadException,
                    explanation: format!(
                        "Block `{}` is neutralized whenever `{}` matches across overlapping resource types.",
                        candidate.raw, dominant.raw
                    ),
                });
            }
        }
    }

    // Case 2: Standard exception eclipsed by `$important` block on identical domain + empty remainder.
    if candidate.is_exception
        && !candidate.important
        && !dominant.is_exception
        && dominant.important
        && (candidate.resource_types.0 & dominant.resource_types.0) == candidate.resource_types.0
    {
        if let (
            CompiledPattern::DomainAnchored {
                domain: c_dom, ..
            },
            CompiledPattern::DomainAnchored {
                domain: d_dom,
                remainder: None,
                ..
            },
        ) = (&candidate.pattern, &dominant.pattern)
        {
            if host_matches_domain_or_sub(c_dom, d_dom) {
                return Some(ShadowFinding {
                    shadowed_rule_id: candidate.rule_id.clone(),
                    shadowed_list_id: candidate.list_id.clone(),
                    shadowed_raw: candidate.raw.clone(),
                    shadowing_rule_id: dominant.rule_id.clone(),
                    shadowing_list_id: dominant.list_id.clone(),
                    shadowing_raw: dominant.raw.clone(),
                    shadow_kind: ShadowKind::BroadRuleEclipsedByImportantBlock,
                    explanation: format!(
                        "Exception `{}` is overridden by higher-precedence `$important` block `{}`.",
                        candidate.raw, dominant.raw
                    ),
                });
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_parsed_rules, CompileInputList};
    use qf_core::{PolicyCategory, PolicyConfigV1};

    #[test]
    fn detects_exception_shadowing_and_important_eclipse() {
        let list = "\
||sub.ads.qf.test^$image
@@||ads.qf.test^$image
@@||critical-banner.qf.test/logo.png$image
||critical-banner.qf.test^$image,important
";
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "shadow-test".into(),
                version: "1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text: list.into(),
            }],
            vec![],
            &cfg,
            1_000,
        )
        .expect("compile");

        let report = analyze_policy_shadowing(&policy);
        assert!(report.findings.iter().any(|f| f.shadow_kind == ShadowKind::UnscopedBlockEclipsedByBroadException));
        assert!(report.findings.iter().any(|f| f.shadow_kind == ShadowKind::BroadRuleEclipsedByImportantBlock));
    }
}
