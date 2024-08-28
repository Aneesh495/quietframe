use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, PrecedenceTier, QfError, QfResult,
    RequestContext, ResourceType, RuleAction,
};
use serde::{Deserialize, Serialize};

/// Single row of the exhaustive 2^5 = 32 truth-table proof over QuietFrame's conflict resolution model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecedenceTruthRow {
    pub has_std_block: bool,
    pub has_std_exception: bool,
    pub has_important_block: bool,
    pub has_important_exception: bool,
    pub has_temp_site_allow: bool,
    pub expected_action: RuleAction,
    pub expected_precedence: PrecedenceTier,
    pub compiler_action: RuleAction,
    pub reference_action: RuleAction,
    pub agreed: bool,
}

/// Complete report proving 100% agreement between `qf-compiler` and `qf-reference` across all 32 states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecedenceProofReport {
    pub total_combinations: usize,
    pub passed_combinations: usize,
    pub all_passed: bool,
    pub rows: Vec<PrecedenceTruthRow>,
}

/// Exhaustively verifies all 32 combinations of:
/// `(std_block, std_exception, important_block, important_exception, temp_site_allow)`
/// simultaneously against the specification model, `qf-compiler`, and `qf-reference`.
pub fn prove_precedence_truth_table() -> QfResult<PrecedenceProofReport> {
    let cfg = PolicyConfigV1::default();
    let req = RequestContext {
        request_url: "https://adslot.qf.test/banner.png".to_string(),
        initiator_url: Some("https://publisher.qf.test/article".to_string()),
        frame_ancestors: vec![],
        resource_type: ResourceType::Image,
        timestamp_unix: 1_500,
        is_protective_opt_in: false,
    };

    let mut rows = Vec::with_capacity(32);
    for bits in 0u8..32 {
        let has_std_block = (bits & 1) != 0;
        let has_std_exception = (bits & 2) != 0;
        let has_important_block = (bits & 4) != 0;
        let has_important_exception = (bits & 8) != 0;
        let has_temp_site_allow = (bits & 16) != 0;

        let mut raw_rules = Vec::new();
        if has_std_block {
            raw_rules.push("||adslot.qf.test^$image".to_string());
        }
        if has_std_exception {
            raw_rules.push("@@||adslot.qf.test^$image".to_string());
        }
        if has_important_block {
            raw_rules.push("||adslot.qf.test^$image,important".to_string());
        }
        if has_important_exception {
            raw_rules.push("@@||adslot.qf.test^$image,important".to_string());
        }
        let raw_text = raw_rules.join("\n");

        let overrides = if has_temp_site_allow {
            vec![OverrideScope::TemporarySite {
                host: "publisher.qf.test".to_string(),
                allow: true,
                expires_at_unix: 2_000,
                category: None,
                reason: "truth-table proof".to_string(),
            }]
        } else {
            vec![]
        };

        let (expected_action, expected_precedence) = if has_temp_site_allow {
            (RuleAction::Allow, PrecedenceTier::TemporarySiteOverride)
        } else if has_important_exception {
            (RuleAction::Allow, PrecedenceTier::ImportantException)
        } else if has_important_block {
            (RuleAction::Block, PrecedenceTier::ImportantBlock)
        } else if has_std_exception {
            (RuleAction::Allow, PrecedenceTier::StandardException)
        } else if has_std_block {
            (RuleAction::Block, PrecedenceTier::StandardBlock)
        } else {
            (RuleAction::Unchanged, PrecedenceTier::DefaultAllow)
        };

        let (pol, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "truth".into(),
                version: "1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text: raw_text.clone(),
            }],
            overrides.clone(),
            &cfg,
            1_500,
        )?;
        let interp = ReferenceInterpreter::from_inputs(
            &[ReferenceInputList {
                list_id: "truth".into(),
                version: "1".into(),
                category: PolicyCategory::Ads,
                priority_order: 1,
                raw_text,
            }],
            overrides,
            &cfg,
        )?;

        let c_out = evaluate_request(&pol, &req)?;
        let r_out = interp.evaluate(&req)?;

        let agreed = c_out.action == expected_action
            && c_out.precedence == expected_precedence
            && r_out.action == expected_action
            && r_out.precedence == expected_precedence;

        if !agreed {
            return Err(QfError::verification_failed(format!(
                "precedence truth-table disagreement at bits={bits}: expected=({expected_action:?}, {expected_precedence:?}), compiler=({:?}, {:?}), ref=({:?}, {:?})",
                c_out.action, c_out.precedence, r_out.action, r_out.precedence
            )));
        }

        rows.push(PrecedenceTruthRow {
            has_std_block,
            has_std_exception,
            has_important_block,
            has_important_exception,
            has_temp_site_allow,
            expected_action,
            expected_precedence,
            compiler_action: c_out.action,
            reference_action: r_out.action,
            agreed,
        });
    }

    let passed_combinations = rows.iter().filter(|r| r.agreed).count();
    Ok(PrecedenceProofReport {
        total_combinations: rows.len(),
        passed_combinations,
        all_passed: passed_combinations == 32,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_32_state_precedence_table_agrees_across_both_engines() {
        let rep = prove_precedence_truth_table().expect("truth table");
        assert!(rep.all_passed);
        assert_eq!(rep.total_combinations, 32);
    }
}
