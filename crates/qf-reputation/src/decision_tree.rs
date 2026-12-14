use crate::feed::ReputationFeedV1;
use crate::privacy::{redact_url_for_audit, PrivacySettings};
use qf_core::psl::host_matches_domain_or_sub;
use qf_core::url::CanonicalUrl;
use qf_core::{ExpectedSideEffect, OverrideScope, PolicyCategory, QfResult, ResourceType, SafeUndoRecipe};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectiveEvalInput {
    pub target_url: String,
    pub redirect_chain: Vec<String>,
    pub resource_type: ResourceType,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    OptedOutNoAction,
    NonFixtureSkipped,
    SafeAllow,
    WarnInterstitial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionTreeStep {
    pub node_id: String,
    pub question: String,
    pub branch_taken: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectiveDecision {
    pub outcome: DecisionOutcome,
    pub redacted_url: String,
    pub resource_type: ResourceType,
    pub matched_list_entry: Option<String>,
    pub expected_side_effect: ExpectedSideEffect,
    pub safe_undo: Option<SafeUndoRecipe>,
    pub telemetry_recorded: bool,
    pub decision_tree: Vec<DecisionTreeStep>,
    pub explanation: String,
}

/// Evaluates an inert test URL through the transparent local decision tree.
pub fn evaluate_protective_warning(
    feed: &ReputationFeedV1,
    settings: &PrivacySettings,
    input: &ProtectiveEvalInput,
) -> QfResult<ProtectiveDecision> {
    let parsed = CanonicalUrl::parse(&input.target_url)?;
    let redacted = redact_url_for_audit(&input.target_url, settings)?;
    let mut steps = Vec::new();

    // Node 1: Opt-in check
    if !settings.protective_warning_opt_in {
        steps.push(DecisionTreeStep {
            node_id: "N1_OPT_IN".to_string(),
            question: "Is protective warning opt-in enabled?".to_string(),
            branch_taken: "false".to_string(),
            detail: "Protective warning path is disabled by default until user opts in.".to_string(),
        });
        return Ok(ProtectiveDecision {
            outcome: DecisionOutcome::OptedOutNoAction,
            redacted_url: redacted,
            resource_type: input.resource_type,
            matched_list_entry: None,
            expected_side_effect: ExpectedSideEffect::NoOperation,
            safe_undo: None,
            telemetry_recorded: false,
            decision_tree: steps,
            explanation: "Protective warnings are opted out; request left unchanged.".to_string(),
        });
    }
    steps.push(DecisionTreeStep {
        node_id: "N1_OPT_IN".to_string(),
        question: "Is protective warning opt-in enabled?".to_string(),
        branch_taken: "true".to_string(),
        detail: "User opted into local protective warning evaluation.".to_string(),
    });

    // Node 2: Inert test URL / controlled fixture guard
    let is_controlled_fixture = parsed.host.ascii.ends_with(".qf.test") || parsed.host.ascii == "localhost" || parsed.host.ascii == "127.0.0.1";
    if !is_controlled_fixture {
        steps.push(DecisionTreeStep {
            node_id: "N2_FIXTURE_SCOPE".to_string(),
            question: "Is target within controlled inert fixture scope?".to_string(),
            branch_taken: "false".to_string(),
            detail: format!("Host {} is outside controlled .qf.test fixture domain; no external probe performed.", parsed.host.ascii),
        });
        return Ok(ProtectiveDecision {
            outcome: DecisionOutcome::NonFixtureSkipped,
            redacted_url: redacted,
            resource_type: input.resource_type,
            matched_list_entry: None,
            expected_side_effect: ExpectedSideEffect::NoOperation,
            safe_undo: None,
            telemetry_recorded: false,
            decision_tree: steps,
            explanation: "Skipped non-fixture URL to preserve privacy and inert analysis boundary.".to_string(),
        });
    }
    steps.push(DecisionTreeStep {
        node_id: "N2_FIXTURE_SCOPE".to_string(),
        question: "Is target within controlled inert fixture scope?".to_string(),
        branch_taken: "true".to_string(),
        detail: "Target belongs to controlled local .qf.test fixture.".to_string(),
    });

    // Node 3: Signed reputation feed lookup
    feed.verify(input.timestamp_unix)?;
    let matched_entry = feed
        .entries
        .iter()
        .find(|e| host_matches_domain_or_sub(&parsed.host.ascii, &e.host));

    let entry_match = matched_entry.map(|e| e.list_entry_id.clone());
    steps.push(DecisionTreeStep {
        node_id: "N3_SIGNED_FEED".to_string(),
        question: "Does host match verified Ed25519 reputation feed?".to_string(),
        branch_taken: if entry_match.is_some() { "matched" } else { "no_match" }.to_string(),
        detail: match matched_entry {
            Some(e) => format!("Matched {} ({:?}, severity {})", e.list_entry_id, e.category, e.severity),
            None => "Host not present in signed inert reputation feed.".to_string(),
        },
    });

    // Node 4: Homoglyph / Punycode signal
    let homoglyph = parsed.host.mixed_script_risk || parsed.host.used_punycode;
    steps.push(DecisionTreeStep {
        node_id: "N4_HOMOGLYPH_IDNA".to_string(),
        question: "Does host exhibit punycode or mixed-script risk?".to_string(),
        branch_taken: homoglyph.to_string(),
        detail: if homoglyph {
            format!("Normalized punycode host {} flagged for inspection.", parsed.host.ascii)
        } else {
            "Pure ASCII host labels.".to_string()
        },
    });

    // Node 5: Redirect chain heuristic
    let multi_hop = input.redirect_chain.len() >= 2;
    steps.push(DecisionTreeStep {
        node_id: "N5_REDIRECT_CHAIN".to_string(),
        question: "Is redirect chain depth >= 2 hops?".to_string(),
        branch_taken: multi_hop.to_string(),
        detail: format!("Observed {} redirect hop(s).", input.redirect_chain.len()),
    });

    let should_warn = matched_entry.is_some() || (homoglyph && multi_hop);
    if should_warn {
        let host = parsed.host.ascii.clone();
        return Ok(ProtectiveDecision {
            outcome: DecisionOutcome::WarnInterstitial,
            redacted_url: redacted,
            resource_type: input.resource_type,
            matched_list_entry: entry_match.clone(),
            expected_side_effect: ExpectedSideEffect::ShowsProtectiveInterstitial,
            safe_undo: Some(SafeUndoRecipe {
                action_label: format!("Dismiss warning and allow {host} for 15 minutes"),
                override_to_apply: Some(OverrideScope::TemporarySite {
                    host: host.clone(),
                    allow: true,
                    expires_at_unix: input.timestamp_unix + 900,
                    category: Some(PolicyCategory::ProtectiveWarn),
                    reason: "protective warning safe undo".to_string(),
                }),
                cli_command: format!("quietframe allow-temp --host {host} --ttl 900"),
            }),
            telemetry_recorded: settings.telemetry_enabled,
            decision_tree: steps,
            explanation: format!(
                "Local protective warning triggered for {host} ({})",
                entry_match.as_deref().unwrap_or("homoglyph+redirect heuristic")
            ),
        });
    }

    Ok(ProtectiveDecision {
        outcome: DecisionOutcome::SafeAllow,
        redacted_url: redacted,
        resource_type: input.resource_type,
        matched_list_entry: None,
        expected_side_effect: ExpectedSideEffect::NoOperation,
        safe_undo: None,
        telemetry_recorded: settings.telemetry_enabled,
        decision_tree: steps,
        explanation: format!("Inert fixture {} cleared local decision tree.", parsed.host.ascii),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::default_inert_reputation_feed;

    #[test]
    fn decision_tree_respects_opt_in_privacy_and_inert_fixture_scope() {
        let feed = default_inert_reputation_feed().expect("feed");
        let input = ProtectiveEvalInput {
            target_url: "https://malvertising-sim.qf.test/redirect?secret=1".to_string(),
            redirect_chain: vec!["https://news.qf.test/click".into(), "https://ad.qf.test/r".into()],
            resource_type: ResourceType::Document,
            timestamp_unix: 1_765_000_100,
        };

        // Default settings: opt-in is false -> no action
        let off = evaluate_protective_warning(&feed, &PrivacySettings::default(), &input).expect("eval");
        assert_eq!(off.outcome, DecisionOutcome::OptedOutNoAction);
        assert!(!off.telemetry_recorded);

        // Opt-in enabled, telemetry still off, query stripped
        let on_private = PrivacySettings {
            protective_warning_opt_in: true,
            telemetry_enabled: false,
            keep_query_details_private: true,
        };
        let warn = evaluate_protective_warning(&feed, &on_private, &input).expect("eval");
        assert_eq!(warn.outcome, DecisionOutcome::WarnInterstitial);
        assert_eq!(warn.redacted_url, "https://malvertising-sim.qf.test");
        assert!(!warn.telemetry_recorded);
        assert_eq!(warn.decision_tree.len(), 5);
        assert!(warn.safe_undo.is_some());
    }
}
