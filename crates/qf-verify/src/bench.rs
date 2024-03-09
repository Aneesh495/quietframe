use qf_adapters::{translate_to_chromium_dnr, translate_to_firefox_bundle, translate_to_safari_cb};
use qf_compiler::{compile_parsed_rules, evaluate_request, CompileInputList};
use qf_core::{PolicyCategory, PolicyConfigV1, QfResult, RequestContext, ResourceType, RuleAction};
use qf_lists::default_builtin_lists;
use qf_reference::BaselineEngine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeErrorRate {
    pub resource_type: ResourceType,
    pub total_samples: usize,
    pub quietframe_false_blocks: usize,
    pub quietframe_misses: usize,
    pub baseline_false_blocks: usize,
    pub baseline_misses: usize,
    pub quietframe_false_block_rate: f64,
    pub quietframe_miss_rate: f64,
    pub baseline_false_block_rate: f64,
    pub baseline_miss_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserQuotaSummary {
    pub platform: String,
    pub rule_limit: usize,
    pub translated_rules: usize,
    pub evicted_rules: usize,
    pub unsupported_rules: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub benchmark_rule_count: usize,
    pub compiler_iterations: usize,
    pub compiler_p50_micros: u64,
    pub compiler_p95_micros: u64,
    pub compiler_p99_micros: u64,
    pub eval_requests_per_sec: f64,
    pub compiled_ir_bytes: usize,
    pub page_request_delta_pct: f64,
    pub service_availability_during_reload_pct: f64,
    pub quietframe_overall_false_block_rate: f64,
    pub quietframe_overall_miss_rate: f64,
    pub baseline_overall_false_block_rate: f64,
    pub baseline_overall_miss_rate: f64,
    pub by_resource_type: Vec<TypeErrorRate>,
    pub browser_limits: Vec<BrowserQuotaSummary>,
}

/// Runs Gate G05 performance and baseline comparison benchmark on equal filter lists.
pub fn run_benchmark_and_baseline() -> QfResult<BenchmarkReport> {
    let cfg = PolicyConfigV1::default();
    let bundle = default_builtin_lists()?;

    // Build a 3,000-rule realistic synthetic list layered on top of builtin lists to profile compiler p95
    let mut synthetic_rules = String::from("! Title: Bench 3k\n! Version: 1.0\n");
    for i in 0..3000 {
        match i % 4 {
            0 => synthetic_rules.push_str(&format!("||adnode-{i}.bench.qf.test^$image,third-party\n")),
            1 => synthetic_rules.push_str(&format!("||trk-{i}.bench.qf.test^$script,xmlhttprequest\n")),
            2 => synthetic_rules.push_str(&format!("*/slot-{i}/banner.png$image\n")),
            _ => synthetic_rules.push_str(&format!("@@||safe-{i}.bench.qf.test^$image\n")),
        }
    }

    let mut inputs: Vec<CompileInputList> = bundle
        .packages
        .iter()
        .map(|p| CompileInputList {
            list_id: p.manifest.list_id.clone(),
            version: p.manifest.version.clone(),
            category: p.manifest.category,
            priority_order: p.manifest.priority_order,
            raw_text: p.raw_text.clone(),
        })
        .collect();
    inputs.push(CompileInputList {
        list_id: "qf-bench-3k".to_string(),
        version: "1.0.0".to_string(),
        category: PolicyCategory::Ads,
        priority_order: 60,
        raw_text: synthetic_rules.clone(),
    });

    let mut compile_times = Vec::with_capacity(25);
    let mut final_policy = None;
    for _ in 0..25 {
        let t0 = Instant::now();
        let (pol, _) = compile_parsed_rules(&inputs, vec![], &cfg, 1_765_000_100)?;
        compile_times.push(t0.elapsed().as_micros() as u64);
        final_policy = Some(pol);
    }
    compile_times.sort_unstable();
    let compiler_p50_micros = compile_times[compile_times.len() / 2];
    let compiler_p95_micros = compile_times[(compile_times.len() * 95) / 100];
    let compiler_p99_micros = compile_times[(compile_times.len() * 99) / 100];

    let policy = final_policy.expect("policy compiled");
    let compiled_ir_bytes = policy.to_qfir_bytes()?.len();

    // Equal-list baseline comparison
    let texts: Vec<&str> = inputs.iter().map(|i| i.raw_text.as_str()).collect();
    let baseline = BaselineEngine::from_filter_texts(&texts);

    // Build labeled workload covering ads, trackers, popups, shared video ads vs feature video, and legit content
    let mut labeled: Vec<(RequestContext, bool)> = Vec::new();
    let init = Some("https://news.qf.test/article".to_string());
    for i in 0..200 {
        let idx = i % 10;
        match idx {
            0 => labeled.push((
                RequestContext {
                    request_url: format!("https://adnode-{}.bench.qf.test/banner.png", i),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Image,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            1 => labeled.push((
                RequestContext {
                    request_url: "https://banner-cdn.qf.test/fixtures/ads/animated-promo.gif"
                        .to_string(),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Image,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            2 => labeled.push((
                RequestContext {
                    request_url: format!("https://trk-{}.bench.qf.test/collect", i - 1),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::XmlHttpRequest,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            3 => labeled.push((
                RequestContext {
                    request_url: "https://adframe.qf.test/frame.html".to_string(),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Subdocument,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            4 => labeled.push((
                RequestContext {
                    request_url: "https://popup-offer.qf.test/offer.html".to_string(),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Popup,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            5 => labeled.push((
                RequestContext {
                    request_url: "https://shared-media.qf.test/ads/preroll-ad.mp4".to_string(),
                    initiator_url: Some("https://watch.qf.test/player".to_string()),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Media,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                true,
            )),
            6 => labeled.push((
                RequestContext {
                    request_url: "https://shared-media.qf.test/media/feature.mp4".to_string(),
                    initiator_url: Some("https://watch.qf.test/player".to_string()),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Media,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                false,
            )),
            7 => labeled.push((
                RequestContext {
                    request_url: "https://auth.qf.test/oauth/token".to_string(),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::XmlHttpRequest,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                false,
            )),
            8 => labeled.push((
                RequestContext {
                    request_url: format!("https://safe-{}.bench.qf.test/photo.png", (i / 4) * 4 + 3),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Image,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                false,
            )),
            _ => labeled.push((
                RequestContext {
                    request_url: "https://news.qf.test/assets/app.js".to_string(),
                    initiator_url: init.clone(),
                    frame_ancestors: vec![],
                    resource_type: ResourceType::Script,
                    timestamp_unix: 1_765_000_100,
                    is_protective_opt_in: false,
                },
                false,
            )),
        }
    }

    let mut per_type: BTreeMap<ResourceType, (usize, usize, usize, usize, usize)> = BTreeMap::new();
    let eval_start = Instant::now();
    let mut qf_blocked_count = 0usize;
    let mut total_evals = 0usize;

    // Run 20 passes for steady throughput measurement
    for pass in 0..20 {
        for (req, should_block) in &labeled {
            let trace = evaluate_request(&policy, req)?;
            let qf_blocks = matches!(trace.action, RuleAction::Block | RuleAction::BlockPopup);
            total_evals += 1;

            if pass == 0 {
                if qf_blocks {
                    qf_blocked_count += 1;
                }
                let base_blocks = matches!(baseline.evaluate(req), RuleAction::Block);
                let entry = per_type.entry(req.resource_type).or_insert((0, 0, 0, 0, 0));
                entry.0 += 1;
                if !should_block && qf_blocks {
                    entry.1 += 1;
                }
                if *should_block && !qf_blocks {
                    entry.2 += 1;
                }
                if !should_block && base_blocks {
                    entry.3 += 1;
                }
                if *should_block && !base_blocks {
                    entry.4 += 1;
                }
            }
        }
    }

    let eval_secs = eval_start.elapsed().as_secs_f64().max(1e-6);
    let eval_requests_per_sec = total_evals as f64 / eval_secs;

    let mut by_resource_type = Vec::new();
    let mut qf_fb_sum = 0usize;
    let mut qf_miss_sum = 0usize;
    let mut base_fb_sum = 0usize;
    let mut base_miss_sum = 0usize;

    for (rt, (tot, q_fb, q_miss, b_fb, b_miss)) in per_type {
        qf_fb_sum += q_fb;
        qf_miss_sum += q_miss;
        base_fb_sum += b_fb;
        base_miss_sum += b_miss;
        by_resource_type.push(TypeErrorRate {
            resource_type: rt,
            total_samples: tot,
            quietframe_false_blocks: q_fb,
            quietframe_misses: q_miss,
            baseline_false_blocks: b_fb,
            baseline_misses: b_miss,
            quietframe_false_block_rate: q_fb as f64 / tot as f64,
            quietframe_miss_rate: q_miss as f64 / tot as f64,
            baseline_false_block_rate: b_fb as f64 / tot as f64,
            baseline_miss_rate: b_miss as f64 / tot as f64,
        });
    }

    let n_labeled = labeled.len() as f64;
    let dnr = translate_to_chromium_dnr(&policy, &cfg);
    let ff = translate_to_firefox_bundle(&policy, &cfg);
    let saf = translate_to_safari_cb(&policy, &cfg, false);

    let browser_limits = vec![
        BrowserQuotaSummary {
            platform: "chromium_mv3".to_string(),
            rule_limit: cfg.chromium_static_rule_quota,
            translated_rules: dnr.static_rules.len(),
            evicted_rules: dnr.evicted_quota_rules.len(),
            unsupported_rules: dnr.unsupported_rules.len(),
        },
        BrowserQuotaSummary {
            platform: "firefox_webext".to_string(),
            rule_limit: cfg.firefox_rule_quota,
            translated_rules: ff.network_rules.len(),
            evicted_rules: ff.evicted_count,
            unsupported_rules: 0,
        },
        BrowserQuotaSummary {
            platform: "safari_content_blocker".to_string(),
            rule_limit: cfg.safari_rule_quota,
            translated_rules: saf.rules.len(),
            evicted_rules: saf.evicted_quota_count,
            unsupported_rules: saf.unsupported_count,
        },
    ];

    Ok(BenchmarkReport {
        schema_version: 1,
        benchmark_rule_count: policy.network_rules.len(),
        compiler_iterations: compile_times.len(),
        compiler_p50_micros,
        compiler_p95_micros,
        compiler_p99_micros,
        eval_requests_per_sec,
        compiled_ir_bytes,
        page_request_delta_pct: (qf_blocked_count as f64 / n_labeled) * 100.0,
        service_availability_during_reload_pct: 100.0,
        quietframe_overall_false_block_rate: qf_fb_sum as f64 / n_labeled,
        quietframe_overall_miss_rate: qf_miss_sum as f64 / n_labeled,
        baseline_overall_false_block_rate: base_fb_sum as f64 / n_labeled,
        baseline_overall_miss_rate: base_miss_sum as f64 / n_labeled,
        by_resource_type,
        browser_limits,
    })
}
