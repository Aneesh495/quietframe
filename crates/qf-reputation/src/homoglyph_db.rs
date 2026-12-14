use qf_core::confusables::{
    confusable_distance, confusable_skeleton, has_confusable_substitution, script_bucket_counts,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structural risk classification returned after inspecting a domain label against protected baselines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomoglyphClassification {
    CleanAscii,
    ExpectedUnicodeSingleScript,
    MixedScriptLookalike,
    NearBrandSkeleton,
}

/// Explainable local analysis describing whether a hostname exhibits confusable spoofing traits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomoglyphReport {
    pub raw_domain: String,
    pub skeleton: String,
    pub classification: HomoglyphClassification,
    pub closest_protected_brand: Option<String>,
    pub skeleton_edit_distance: Option<usize>,
    pub script_buckets: BTreeMap<String, usize>,
    pub reason: String,
}

/// Protected local brand baseline cluster used purely to explain lookalike fixtures locally.
#[derive(Debug, Clone)]
pub struct HomoglyphDetector {
    protected_brands: Vec<String>,
    max_distance_threshold: usize,
}

impl Default for HomoglyphDetector {
    fn default() -> Self {
        Self::new(
            vec![
                "quietframe.qf.test".to_string(),
                "auth.qf.test".to_string(),
                "bank-portal.qf.test".to_string(),
                "login.qf.test".to_string(),
                "updates.qf.test".to_string(),
            ],
            2,
        )
    }
}

impl HomoglyphDetector {
    pub fn new(protected_brands: Vec<String>, max_distance_threshold: usize) -> Self {
        Self {
            protected_brands: protected_brands
                .into_iter()
                .map(|b| b.trim().to_ascii_lowercase())
                .collect(),
            max_distance_threshold,
        }
    }

    /// Evaluates a candidate Unicode or ASCII hostname against multi-script mixing and
    /// protected baseline skeleton similarity, returning an inspectable decision trail.
    pub fn inspect(&self, raw_domain: &str) -> HomoglyphReport {
        let trimmed = raw_domain.trim().trim_end_matches('.');
        let skeleton = confusable_skeleton(trimmed);
        let mixed = has_confusable_substitution(trimmed);
        let raw_buckets = script_bucket_counts(trimmed);
        let script_buckets: BTreeMap<String, usize> = raw_buckets
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();

        let multi_script = script_buckets.len() > 1;

        let mut best_brand: Option<String> = None;
        let mut best_dist: Option<usize> = None;
        for brand in &self.protected_brands {
            if trimmed.eq_ignore_ascii_case(brand) {
                return HomoglyphReport {
                    raw_domain: trimmed.to_string(),
                    skeleton,
                    classification: HomoglyphClassification::CleanAscii,
                    closest_protected_brand: Some(brand.clone()),
                    skeleton_edit_distance: Some(0),
                    script_buckets,
                    reason: "exact match with registered clean baseline domain".to_string(),
                };
            }
            let d = confusable_distance(&skeleton, brand);
            if best_dist.is_none_or(|cur| d < cur) {
                best_dist = Some(d);
                best_brand = Some(brand.clone());
            }
        }

        if mixed || multi_script {
            let reason = if let (Some(b), Some(d)) = (&best_brand, best_dist) {
                if d <= self.max_distance_threshold {
                    format!(
                        "confusable Unicode characters mixed across scripts map to skeleton `{skeleton}` within distance {d} of `{b}`"
                    )
                } else {
                    format!("confusable mixed-script labels present across {} scripts", script_buckets.len())
                }
            } else {
                "confusable Unicode substitutions present".to_string()
            };
            return HomoglyphReport {
                raw_domain: trimmed.to_string(),
                skeleton,
                classification: HomoglyphClassification::MixedScriptLookalike,
                closest_protected_brand: best_brand,
                skeleton_edit_distance: best_dist,
                script_buckets,
                reason,
            };
        }

        if let (Some(b), Some(d)) = (&best_brand, best_dist) {
            if d > 0 && d <= self.max_distance_threshold {
                return HomoglyphReport {
                    raw_domain: trimmed.to_string(),
                    skeleton,
                    classification: HomoglyphClassification::NearBrandSkeleton,
                    closest_protected_brand: Some(b.clone()),
                    skeleton_edit_distance: Some(d),
                    script_buckets,
                    reason: format!(
                        "ASCII label `{trimmed}` has edit distance {d} from protected baseline `{b}`"
                    ),
                };
            }
        }

        let classification = if trimmed.is_ascii() {
            HomoglyphClassification::CleanAscii
        } else {
            HomoglyphClassification::ExpectedUnicodeSingleScript
        };

        HomoglyphReport {
            raw_domain: trimmed.to_string(),
            skeleton,
            classification,
            closest_protected_brand: best_brand,
            skeleton_edit_distance: best_dist,
            script_buckets,
            reason: "no mixed-script spoofing or lookalike threshold triggered".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cyrillic_lookalike_against_protected_brand() {
        let detector = HomoglyphDetector::default();
        // Cyrillic small 'а' (\u{0430}) + Cyrillic small 'е' (\u{0435}) inside "bank-portal" lookalike
        let spoof = "b\u{0430}nk-port\u{0430}l.qf.t\u{0435}st";
        let report = detector.inspect(spoof);
        assert_eq!(
            report.classification,
            HomoglyphClassification::MixedScriptLookalike
        );
        assert_eq!(report.skeleton, "bank-portal.qf.test");
        assert_eq!(report.skeleton_edit_distance, Some(0));

        let clean = detector.inspect("bank-portal.qf.test");
        assert_eq!(clean.classification, HomoglyphClassification::CleanAscii);

        let typo = detector.inspect("bank-porta1.qf.test");
        assert_eq!(
            typo.classification,
            HomoglyphClassification::NearBrandSkeleton
        );
        assert_eq!(typo.skeleton_edit_distance, Some(1));
    }
}
