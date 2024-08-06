use crate::a11y_audit::audit_all_builtin_fixtures;
use crate::har_recorder::build_har_from_replay;
use crate::profile_runner::run_lab_traffic_profiler;
use crate::replay::run_site_owner_breakage_replay;
use crate::server::LabState;
use crate::vmap_vast_sim::{build_synthetic_vast_pod, evaluate_vast_pod};
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use qf_compiler::explainer::{simulate_override_impact, trace_rule_candidates};
use qf_compiler::planner::build_compilation_plan;
use qf_adapters::adapter_parity::analyze_adapter_parity;
use qf_compiler::shadow_analyzer::analyze_policy_shadowing;
use qf_core::metrics::OpenMetricsRegistry;
use qf_core::{PolicyCategory, RequestContext, ResourceType};
use qf_dialect::linter::lint_parsed_list;
use qf_dialect::parse_filter_list;
use qf_dns::doh::evaluate_doh_json;
use qf_dns::rpz_export::export_rpz_and_hosts;
use qf_dns::{DnsBlockMode, DnsPolicyEngine};
use qf_lists::provenance::ProvenanceRegistry;
use qf_reputation::redirect_graph::analyze_redirect_chain;
use qf_reputation::scorer::extract_local_risk_features;
use serde::Deserialize;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Attaches extended observability, linting, planner, DoH, RPZ, and accessibility routes to the Lab router.
pub fn attach_extended_routes(router: Router<Arc<RwLock<LabState>>>) -> Router<Arc<RwLock<LabState>>> {
    router
        .route("/metrics", get(api_openmetrics))
        .route("/api/compiler/lint", post(api_compiler_lint))
        .route("/api/compiler/plan", get(api_compiler_plan))
        .route("/api/compiler/explain", post(api_compiler_explain))
        .route("/api/compiler/what-if", post(api_compiler_what_if))
        .route("/api/compiler/shadows", get(api_compiler_shadows))
        .route("/api/adapters/parity", get(api_adapters_parity))
        .route("/api/lists/provenance", get(api_lists_provenance))
        .route("/api/dns/rpz", get(api_dns_rpz))
        .route("/dns-query", get(api_dns_doh_json))
        .route("/api/lab/a11y", get(api_lab_a11y))
        .route("/api/lab/profile", get(api_lab_profile))
        .route("/api/lab/har", get(api_lab_har))
        .route("/api/lab/vast", get(api_lab_vast))
        .route("/api/reputation/score", post(api_reputation_score))
}

async fn api_openmetrics(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    let g = state.read().unwrap();
    let mut reg = OpenMetricsRegistry::new();
    reg.set_counter(
        "qf_compiled_network_rules",
        "Total compiled network rules",
        g.policy.network_rules.len() as u64,
    );
    reg.set_counter(
        "qf_compiled_cosmetic_rules",
        "Total compiled cosmetic rules",
        g.policy.cosmetic_rules.len() as u64,
    );
    reg.set_counter(
        "qf_lab_observed_http_hits",
        "HTTP fixture requests observed by lab origin",
        g.observed_hits.len() as u64,
    );
    reg.set_gauge(
        "qf_active_overrides",
        "Active temporary/persistent overrides",
        g.overrides.len() as f64,
    );
    let body = reg.render_openmetrics();
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

#[derive(Deserialize)]
struct LintInput {
    raw_list: String,
}

async fn api_compiler_lint(Json(body): Json<LintInput>) -> impl IntoResponse {
    let parsed = parse_filter_list(&body.raw_list);
    let lint = lint_parsed_list(&parsed);
    Json(serde_json::json!({
        "parse_summary": {
            "network_rules": parsed.network_rules.len(),
            "cosmetic_rules": parsed.cosmetic_rules.len(),
            "hosts_rules": parsed.hosts_rules.len(),
            "unsupported": parsed.unsupported,
        },
        "lint": lint,
    }))
}

async fn api_compiler_plan(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    Json(build_compilation_plan(&g.policy, &g.config))
}

#[derive(Deserialize)]
struct ExplainReq {
    request_url: String,
    initiator_url: Option<String>,
    resource_type: ResourceType,
}

async fn api_compiler_explain(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<ExplainReq>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let req = RequestContext {
        request_url: body.request_url,
        initiator_url: body.initiator_url,
        frame_ancestors: vec![],
        resource_type: body.resource_type,
        timestamp_unix: now_unix(),
        is_protective_opt_in: g.privacy.protective_warning_opt_in,
    };
    match trace_rule_candidates(&g.policy, &req, 32) {
        Ok(candidates) => (StatusCode::OK, Json(serde_json::to_value(candidates).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

#[derive(Deserialize)]
struct WhatIfReq {
    request_url: String,
    initiator_url: Option<String>,
    resource_type: ResourceType,
    override_host: String,
    allow: bool,
    category: Option<PolicyCategory>,
}

async fn api_compiler_what_if(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<WhatIfReq>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let req = RequestContext {
        request_url: body.request_url,
        initiator_url: body.initiator_url,
        frame_ancestors: vec![],
        resource_type: body.resource_type,
        timestamp_unix: now_unix(),
        is_protective_opt_in: g.privacy.protective_warning_opt_in,
    };
    match simulate_override_impact(&g.policy, &req, &body.override_host, body.allow, body.category)
    {
        Ok(sim) => (StatusCode::OK, Json(serde_json::to_value(sim).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_lists_provenance(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let pkgs = g.store.active_packages();
    match ProvenanceRegistry::from_packages(&pkgs, &[]) {
        Ok(prov) => (StatusCode::OK, Json(serde_json::to_value(prov).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_dns_rpz(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    Json(export_rpz_and_hosts(&g.policy))
}

#[derive(Deserialize)]
struct DohQueryParams {
    name: Option<String>,
    #[serde(rename = "type")]
    rtype: Option<u16>,
}

async fn api_dns_doh_json(
    State(state): State<Arc<RwLock<LabState>>>,
    Query(q): Query<DohQueryParams>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let mut engine = DnsPolicyEngine::new(g.policy.clone(), &g.config, DnsBlockMode::NxDomain, 60);
    let name = q.name.as_deref().unwrap_or("shared-media.qf.test");
    let qtype = q.rtype.unwrap_or(1);
    match evaluate_doh_json(&mut engine, name, qtype, now_unix()) {
        Ok(res) => (StatusCode::OK, Json(serde_json::to_value(res).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_lab_a11y(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let selectors: Vec<String> = g
        .policy
        .cosmetic_rules
        .iter()
        .filter(|r| !r.is_exception)
        .map(|r| r.selector.clone())
        .collect();
    Json(audit_all_builtin_fixtures(&selectors))
}

async fn api_lab_profile(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    match run_lab_traffic_profiler(&g.policy, 10, now_unix()) {
        Ok(rep) => (StatusCode::OK, Json(serde_json::to_value(rep).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_lab_har(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    match run_site_owner_breakage_replay(&g.policy, "http://127.0.0.1:8790", now_unix()) {
        Ok(rep) => {
            let har = build_har_from_replay(&rep, true);
            (StatusCode::OK, Json(serde_json::to_value(har).unwrap()))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_lab_vast(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let pod = build_synthetic_vast_pod("https://shared-media.qf.test");
    match evaluate_vast_pod(&pod, &g.policy, now_unix()) {
        Ok(eval) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "pod_title": pod.pod_title,
                "feature_video_url": pod.feature_video_url,
                "eval": eval,
                "vmap_xml_preview": pod.raw_vmap_xml,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_compiler_shadows(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    Json(analyze_policy_shadowing(&g.policy))
}

async fn api_adapters_parity(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    Json(analyze_adapter_parity(&g.policy, &g.config, false, true, true))
}

#[derive(Deserialize)]
struct ScoreReq {
    target_url: String,
    redirect_chain: Option<Vec<String>>,
}

async fn api_reputation_score(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<ScoreReq>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let chain = body.redirect_chain.unwrap_or_default();
    let features = extract_local_risk_features(&body.target_url, &chain);
    let chain_analysis = analyze_redirect_chain(&chain, &g.reputation_feed);
    match (features, chain_analysis) {
        (Ok(f), Ok(c)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "features": f, "redirect_analysis": c })),
        ),
        (Err(e), _) | (_, Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_100)
}
