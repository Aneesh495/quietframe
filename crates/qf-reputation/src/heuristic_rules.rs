use crate::scorer::LocalRiskFeatures;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicSignalMatch {
    pub rule_code: String,
    pub weight: u8,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicRuleEvaluation {
    pub total_weight: u16,
    pub threshold: u16,
    pub triggered: bool,
    pub matched_rules: Vec<HeuristicSignalMatch>,
}

/// Evaluates declarative local heuristic rules over extracted URL features (never inspects query params).
pub fn evaluate_local_heuristics(features: &LocalRiskFeatures) -> HeuristicRuleEvaluation {
    let mut matched = Vec::new();
    let mut total_weight: u16 = 0;

    if features.has_confusable_chars {
        total_weight += 50;
        matched.push(HeuristicSignalMatch {
            rule_code: "HR_CONFUSABLE_SCRIPT".into(),
            weight: 50,
            reason: "Hostname mixes scripts or contains Unicode homoglyph skeleton characters.".into(),
        });
    }

    if features.has_punycode && features.redirect_hops >= 2 {
        total_weight += 40;
        matched.push(HeuristicSignalMatch {
            rule_code: "HR_PUNYCODE_REDIRECT".into(),
            weight: 40,
            reason: "IDNA punycode destination reached via multi-hop redirect chain.".into(),
        });
    }

    if features.min_brand_skeleton_distance > 0 && features.min_brand_skeleton_distance <= 2 {
        total_weight += 45;
        matched.push(HeuristicSignalMatch {
            rule_code: "HR_BRAND_TYPO_SKELETON".into(),
            weight: 45,
            reason: format!(
                "Host skeleton is within edit distance {} of a protected fixture domain.",
                features.min_brand_skeleton_distance
            ),
        });
    }

    if features.label_count >= 5 && features.hyphen_count >= 3 {
        total_weight += 25;
        matched.push(HeuristicSignalMatch {
            rule_code: "HR_DEEP_HYPHENATED_SUBDOMAINS".into(),
            weight: 25,
            reason: "Excessive subdomain nesting combined with multiple hyphens.".into(),
        });
    }

    let threshold = 60u16;
    HeuristicRuleEvaluation {
        total_weight,
        threshold,
        triggered: total_weight >= threshold,
        matched_rules: matched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scorer::extract_local_risk_features;

    #[test]
    fn heuristic_engine_flags_confusable_and_punycode_redirect_fixtures() {
        let feat = extract_local_risk_features(
            "https://p\u{0430}ypal.qf.test/login",
            &[
                "https://news.qf.test/".into(),
                "https://ad.qf.test/r".into(),
            ],
        )
        .expect("features");
        let eval = evaluate_local_heuristics(&feat);
        assert!(eval.triggered);
        assert!(!eval.matched_rules.is_empty());
    }
}
