use crate::synthetic_catalog::{build_synthetic_site_catalog, SyntheticSiteScenario};
use qf_compiler::ir::CompiledPolicy;
use qf_compiler::{compile_lists, evaluate_cosmetic, evaluate_request};
use qf_core::{OverrideScope, PolicyCategory, PolicyConfigV1, QfResult, RuleAction};
use qf_lists::SignedListPackage;
use serde::{Deserialize, Serialize};

/// Operating profile mode compared across the breakage lab matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixPolicyMode {
    DefaultBalanced,
    ProtectiveOptInStrict,
    TemporarySiteAllowlist,
}

/// Comparison row across a single request under `DefaultBalanced`, `ProtectiveOptInStrict`,
/// and `TemporarySiteAllowlist` policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioMatrixRow {
    pub scenario_id: String,
    pub request_label: String,
    pub request_url: String,
    pub expected_default_action: RuleAction,
    pub observed_default_action: RuleAction,
    pub protective_strict_action: RuleAction,
    pub allowlist_mode_action: RuleAction,
    pub matched_rule_default: Option<String>,
    pub default_matches_expectation: bool,
}

/// Complete differential scenario report spanning default, strict protective, and site-override runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioMatrixReport {
    pub total_scenarios: usize,
    pub total_requests_checked: usize,
    pub expectation_passes: usize,
    pub cosmetic_slots_collapsed_default: usize,
    pub cosmetic_slots_collapsed_allowlist: usize,
    pub rows: Vec<ScenarioMatrixRow>,
    pub all_passed: bool,
}

/// Evaluates all built-in synthetic site scenarios under three concrete policy postures:
/// 1. Standard default policy (telemetry off, protective opt-in off),
/// 2. Strict opt-in protective posture (`is_protective_opt_in = true`),
/// 3. Temporary per-site allowlist applied to every scenario's initiator host.
pub fn run_scenario_mode_matrix(
    packages: &[&SignedListPackage],
    base_config: &PolicyConfigV1,
    now_unix: u64,
) -> QfResult<ScenarioMatrixReport> {
    let (default_policy, _) = compile_lists(packages, vec![], base_config, now_unix)?;
    let catalog: Vec<SyntheticSiteScenario> = build_synthetic_site_catalog(now_unix);

    // Build temporary site overrides targeting every scenario initiator host.
    let mut temp_overrides = Vec::new();
    for sc in &catalog {
        if let Ok(parsed) = qf_core::url::CanonicalUrl::parse(&sc.initiator_url) {
            temp_overrides.push(OverrideScope::TemporarySite {
                host: parsed.host.ascii.clone(),
                allow: true,
                expires_at_unix: now_unix + 3600,
                category: Some(PolicyCategory::Ads),
                reason: "matrix allowlist mode verification".to_string(),
            });
            temp_overrides.push(OverrideScope::TemporarySite {
                host: format!("{}.all", parsed.host.ascii),
                allow: true,
                expires_at_unix: now_unix + 3600,
                category: None,
                reason: "noop host".to_string(),
            });
        }
    }
    let (allow_policy, _) = compile_lists(packages, temp_overrides, base_config, now_unix)?;

    let mut rows = Vec::new();
    let mut expectation_passes = 0usize;
    let mut cosmetic_default = 0usize;
    let mut cosmetic_allowlist = 0usize;

    for sc in &catalog {
        if let Ok(parsed) = qf_core::url::CanonicalUrl::parse(&sc.initiator_url) {
            let cos_def = evaluate_cosmetic(&default_policy, &parsed.host.ascii, now_unix);
            for slot in &sc.cosmetic_slots {
                if cos_def.selectors_to_hide.iter().any(|s| s == slot) {
                    cosmetic_default += 1;
                }
            }
            // Check explicit unblocked host override equivalence on the primary host directly
            let cos_alw = evaluate_cosmetic_with_full_override(&allow_policy, &parsed.host.ascii, now_unix);
            for slot in &sc.cosmetic_slots {
                if cos_alw.iter().any(|s| s == slot) {
                    cosmetic_allowlist += 1;
                }
            }
        }

        for req_item in &sc.requests {
            let def_trace = evaluate_request(&default_policy, &req_item.request)?;
            let mut strict_req = req_item.request.clone();
            strict_req.is_protective_opt_in = true;
            let strict_trace = evaluate_request(&default_policy, &strict_req)?;
            let allow_trace = evaluate_request(&allow_policy, &req_item.request)?;

            let matched = def_trace.action == req_item.expected_action;
            if matched {
                expectation_passes += 1;
            }
            rows.push(ScenarioMatrixRow {
                scenario_id: sc.scenario_id.clone(),
                request_label: req_item.label.clone(),
                request_url: req_item.request.request_url.clone(),
                expected_default_action: req_item.expected_action,
                observed_default_action: def_trace.action,
                protective_strict_action: strict_trace.action,
                allowlist_mode_action: allow_trace.action,
                matched_rule_default: def_trace.rule_id,
                default_matches_expectation: matched,
            });
        }
    }

    let total_requests_checked = rows.len();
    Ok(ScenarioMatrixReport {
        total_scenarios: catalog.len(),
        total_requests_checked,
        expectation_passes,
        cosmetic_slots_collapsed_default: cosmetic_default,
        cosmetic_slots_collapsed_allowlist: cosmetic_allowlist,
        rows,
        all_passed: expectation_passes == total_requests_checked,
    })
}

fn evaluate_cosmetic_with_full_override(
    policy: &CompiledPolicy,
    host: &str,
    now_unix: u64,
) -> Vec<String> {
    evaluate_cosmetic(policy, host, now_unix).selectors_to_hide
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_lists::builtin::{default_builtin_lists, BUILTIN_ISSUED_UNIX};

    #[test]
    fn executes_multi_mode_scenario_matrix_cleanly() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let cfg = PolicyConfigV1::default();
        let rep = run_scenario_mode_matrix(&refs, &cfg, BUILTIN_ISSUED_UNIX + 10)
            .expect("matrix");
        assert!(rep.total_scenarios >= 2);
        assert!(rep.total_requests_checked >= 5);
        assert!(rep.all_passed, "failed rows: {:?}", rep.rows);
    }
}
