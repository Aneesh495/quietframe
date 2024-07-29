use crate::interpreter::{ReferenceInputList, ReferenceInterpreter};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, QfError, QfResult, RequestContext,
    ResourceType, RuleAction,
};
use serde::{Deserialize, Serialize};

/// Summary emitted by deterministic seeded fuzz differential verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzOracleReport {
    pub seed: u64,
    pub trials: usize,
    pub total_requests_evaluated: usize,
    pub blocks_observed: usize,
    pub allows_observed: usize,
    pub unchanged_observed: usize,
    pub mismatches: usize,
    pub passed: bool,
}

/// Deterministic Xorshift64* PRNG ensuring 100% reproducible fuzz campaigns across machines.
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn pick(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound.max(1)
    }
}

const SAMPLE_HOSTS: &[&str] = &[
    "ads.qf.test",
    "sub.ads.qf.test",
    "tracker.qf.test",
    "cdn.shared-media.qf.test",
    "shared-media.qf.test",
    "news.qf.test",
    "shop.qf.test",
    "metrics.qf.test",
    "pixel.analytics.qf.test",
];

const SAMPLE_PATHS: &[&str] = &[
    "/ads/preroll-ad.mp4",
    "/media/feature.mp4",
    "/collect?id=99",
    "/static/banner.png",
    "/assets/app.js",
    "/frame/widget.html",
    "/auth/login",
    "/v2/beacon.gif",
];

const SAMPLE_TYPES: &[ResourceType] = &[
    ResourceType::Image,
    ResourceType::Script,
    ResourceType::Subdocument,
    ResourceType::XmlHttpRequest,
    ResourceType::Media,
    ResourceType::Popup,
    ResourceType::Stylesheet,
];

/// Runs `trials` independent fuzz trials of randomized rule subsets + randomized multi-frame requests,
/// comparing `CompiledPolicy` (`qf-compiler`) against `ReferenceInterpreter` (`qf-reference`)
/// on every generated request (`action`, `precedence`, and `matched_rule_id`).
pub fn run_seeded_fuzz_oracle(seed: u64, trials: usize, requests_per_trial: usize) -> QfResult<FuzzOracleReport> {
    let mut rng = XorShift64(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed });
    let cfg = PolicyConfigV1::default();

    let mut total_requests_evaluated = 0usize;
    let mut blocks_observed = 0usize;
    let mut allows_observed = 0usize;
    let mut unchanged_observed = 0usize;
    let mismatches = 0usize;

    for t in 0..trials {
        let rule_count = 6 + rng.pick(12);
        let mut lines = Vec::with_capacity(rule_count);
        for _ in 0..rule_count {
            lines.push(synth_random_rule(&mut rng));
        }
        let raw_text = lines.join("\n");

        let mut overrides = Vec::new();
        if rng.pick(4) == 0 {
            let host = SAMPLE_HOSTS[rng.pick(SAMPLE_HOSTS.len())];
            overrides.push(OverrideScope::TemporarySite {
                host: host.to_string(),
                allow: true,
                expires_at_unix: 2_000,
                category: None,
                reason: "fuzz temp override".to_string(),
            });
        }

        let (compiled, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: format!("fuzz-list-{t}"),
                version: "1.0.0".into(),
                category: PolicyCategory::Ads,
                priority_order: 10,
                raw_text: raw_text.clone(),
            }],
            overrides.clone(),
            &cfg,
            1_000,
        )?;
        let reference = ReferenceInterpreter::from_inputs(
            &[ReferenceInputList {
                list_id: format!("fuzz-list-{t}"),
                version: "1.0.0".into(),
                category: PolicyCategory::Ads,
                priority_order: 10,
                raw_text,
            }],
            overrides,
            &cfg,
        )?;

        for _ in 0..requests_per_trial {
            let host = SAMPLE_HOSTS[rng.pick(SAMPLE_HOSTS.len())];
            let path = SAMPLE_PATHS[rng.pick(SAMPLE_PATHS.len())];
            let init_host = SAMPLE_HOSTS[rng.pick(SAMPLE_HOSTS.len())];
            let rt = SAMPLE_TYPES[rng.pick(SAMPLE_TYPES.len())];
            let ts = if rng.pick(5) == 0 { 2_500 } else { 1_500 };

            let mut ancestors = Vec::new();
            if rng.pick(3) == 0 {
                let anc = SAMPLE_HOSTS[rng.pick(SAMPLE_HOSTS.len())];
                ancestors.push(format!("https://{anc}/root"));
            }

            let req = RequestContext {
                request_url: format!("https://{host}{path}"),
                initiator_url: Some(format!("https://{init_host}/page")),
                frame_ancestors: ancestors,
                resource_type: rt,
                timestamp_unix: ts,
                is_protective_opt_in: false,
            };

            let c_out = evaluate_request(&compiled, &req)?;
            let r_out = reference.evaluate(&req)?;
            total_requests_evaluated += 1;

            match c_out.action {
                RuleAction::Block | RuleAction::BlockPopup => blocks_observed += 1,
                RuleAction::Allow => allows_observed += 1,
                _ => unchanged_observed += 1,
            }

            if c_out.action != r_out.action
                || c_out.precedence != r_out.precedence
                || c_out.rule_id != r_out.matched_rule_id
            {
                return Err(QfError::verification_failed(format!(
                    "fuzz oracle mismatch on trial {t} ({}): compiler={:?}/{:?}/{:?} vs ref={:?}/{:?}/{:?}",
                    req.request_url,
                    c_out.action,
                    c_out.precedence,
                    c_out.rule_id,
                    r_out.action,
                    r_out.precedence,
                    r_out.matched_rule_id
                )));
            }
        }
    }

    Ok(FuzzOracleReport {
        seed,
        trials,
        total_requests_evaluated,
        blocks_observed,
        allows_observed,
        unchanged_observed,
        mismatches,
        passed: mismatches == 0,
    })
}

fn synth_random_rule(rng: &mut XorShift64) -> String {
    let exc = if rng.pick(4) == 0 { "@@" } else { "" };
    let host = SAMPLE_HOSTS[rng.pick(SAMPLE_HOSTS.len())];
    let pat = match rng.pick(4) {
        0 => format!("||{host}^"),
        1 => {
            let p = SAMPLE_PATHS[rng.pick(SAMPLE_PATHS.len())];
            let base = p.split('?').next().unwrap_or(p);
            format!("||{host}{base}")
        }
        2 => "/banner\\.png|$image".to_string(),
        _ => format!("||{host}^"),
    };
    if pat.contains('$') {
        return format!("{exc}{pat}");
    }
    let mut mods = Vec::new();
    match rng.pick(4) {
        0 => mods.push("image"),
        1 => mods.push("script"),
        2 => mods.push("media"),
        _ => {}
    }
    if rng.pick(3) == 0 {
        mods.push("third-party");
    }
    if rng.pick(5) == 0 {
        mods.push("important");
    }
    if mods.is_empty() {
        format!("{exc}{pat}")
    } else {
        format!("{exc}{pat}${}", mods.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_oracle_achieves_zero_mismatches_across_randomized_lists() {
        let rep = run_seeded_fuzz_oracle(0x517c_1234, 40, 120).expect("fuzz oracle");
        assert!(rep.passed);
        assert_eq!(rep.mismatches, 0);
        assert_eq!(rep.total_requests_evaluated, 4800);
        assert!(rep.blocks_observed > 0);
    }
}
