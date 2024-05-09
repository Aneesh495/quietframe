use crate::fixtures::{
    animated_promo_gif, banner_static_svg, catalog_fixtures, frame_creative_html, hero_photo_svg,
    lab_suite_html, minimal_playable_webm, pixel_1x1_gif, popup_landing_html,
    shared_video_page_html, tracker_beacon_js, unsupported_stitched_html,
};
use crate::replay::run_site_owner_breakage_replay;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use qf_adapters::{build_platform_media_matrix, translate_to_chromium_dnr, translate_to_safari_cb};
use qf_compiler::ir::CompiledPolicy;
use qf_compiler::{compile_lists, evaluate_cosmetic, evaluate_request};
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, QfError, QfResult, RequestContext, ResourceType,
};
use qf_dns::{DnsBlockMode, DnsPolicyEngine};
use qf_lists::{default_builtin_lists, ListStore};
use qf_reputation::{
    default_inert_reputation_feed, evaluate_protective_warning, PrivacySettings,
    ProtectiveEvalInput, ReputationFeedV1,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedHttpHit {
    pub method: String,
    pub path: String,
    pub timestamp_unix: u64,
}

/// Shared control-plane state backing CLI, HTTP API, Web Console, and Extension sync.
pub struct LabState {
    pub config: PolicyConfigV1,
    pub store: ListStore,
    pub policy: CompiledPolicy,
    pub overrides: Vec<OverrideScope>,
    pub privacy: PrivacySettings,
    pub reputation_feed: ReputationFeedV1,
    pub web_dir: Option<PathBuf>,
    pub observed_hits: VecDeque<ObservedHttpHit>,
    pub base_origin: String,
}

impl LabState {
    pub fn init(store_dir: PathBuf, web_dir: Option<PathBuf>, base_origin: String) -> QfResult<Self> {
        let now = current_unix();
        let config = PolicyConfigV1::default();
        let bundle = default_builtin_lists()?;
        let store = ListStore::open_or_init(
            &store_dir,
            config.clone(),
            vec![bundle.trust_anchor],
            bundle.packages,
            now,
        )?;
        let active_refs = store.active_packages();
        let (policy, _) = compile_lists(&active_refs, vec![], &config, now)?;
        let reputation_feed = default_inert_reputation_feed()?;

        Ok(Self {
            config,
            store,
            policy,
            overrides: Vec::new(),
            privacy: PrivacySettings::from_config(&PolicyConfigV1::default()),
            reputation_feed,
            web_dir,
            observed_hits: VecDeque::with_capacity(256),
            base_origin,
        })
    }

    pub fn recompile(&mut self) -> QfResult<()> {
        let now = current_unix();
        let active_refs = self.store.active_packages();
        let (policy, _) = compile_lists(&active_refs, self.overrides.clone(), &self.config, now)?;
        self.policy = policy;
        Ok(())
    }

    fn record_hit(&mut self, method: &str, path: &str) {
        if self.observed_hits.len() >= 256 {
            self.observed_hits.pop_front();
        }
        self.observed_hits.push_back(ObservedHttpHit {
            method: method.to_string(),
            path: path.to_string(),
            timestamp_unix: current_unix(),
        });
    }
}

pub struct LabServerHandle {
    pub addr: SocketAddr,
    pub state: Arc<RwLock<LabState>>,
    shutdown_tx: watch::Sender<bool>,
}

impl LabServerHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub async fn start_lab_server(
    listen_addr: &str,
    store_dir: PathBuf,
    web_dir: Option<PathBuf>,
) -> QfResult<LabServerHandle> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| QfError::atomic_io(format!("bind lab HTTP server: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| QfError::atomic_io(format!("lab local_addr: {e}")))?;
    let origin = format!("http://{addr}");

    let state = Arc::new(RwLock::new(LabState::init(store_dir, web_dir, origin)?));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let app = Router::new()
        .route("/", get(serve_console_index))
        .route("/web/{*path}", get(serve_console_asset))
        .route("/fixtures/page/lab-suite.html", get(serve_lab_suite))
        .route("/fixtures/ads/banner-static.svg", get(serve_banner_svg))
        .route("/fixtures/ads/animated-promo.gif", get(serve_animated_gif))
        .route("/fixtures/ads/frame-creative.html", get(serve_frame_creative))
        .route("/fixtures/content/hero-photo.svg", get(serve_hero_svg))
        .route("/fixtures/trackers/beacon.js", get(serve_tracker_js))
        .route("/fixtures/trackers/collect", get(serve_tracker_collect))
        .route("/fixtures/trackers/pixel.gif", get(serve_pixel_gif))
        .route("/fixtures/popups/promo-landing.html", get(serve_popup_landing))
        .route("/fixtures/auth/login", post(serve_auth_login))
        .route("/fixtures/nav/article", get(serve_nav_article))
        .route("/fixtures/unsupported/stitched-stream.html", get(serve_unsupported_stitched))
        .route("/shared-video", get(serve_shared_video_page))
        .route("/shared-video/media/feature.mp4", get(serve_shared_video_feature))
        .route("/shared-video/media/stitched-segment-01.mp4", get(serve_shared_video_feature))
        .route("/shared-video/ads/preroll-ad.mp4", get(serve_shared_video_ad))
        .route("/shared-video/ads/vast.xml", get(serve_shared_vast))
        .route("/api/health", get(api_health))
        .route("/api/policy/summary", get(api_policy_summary))
        .route("/api/policy/eval", post(api_policy_eval))
        .route("/api/policy/cosmetic", get(api_cosmetic_eval))
        .route("/api/lists", get(api_lists_info))
        .route("/api/lists/rollback", post(api_lists_rollback))
        .route("/api/overrides", get(api_overrides_list))
        .route("/api/overrides/temp", post(api_add_temp_override))
        .route("/api/overrides/clear", post(api_clear_overrides))
        .route("/api/dns/compare", get(api_dns_compare))
        .route("/api/reputation/eval", post(api_reputation_eval))
        .route("/api/reputation/settings", post(api_reputation_settings))
        .route("/api/lab/replay", post(api_lab_replay))
        .route("/api/lab/hits", get(api_lab_hits))
        .route("/api/lab/hits/clear", post(api_lab_hits_clear))
        .route("/api/matrix", get(api_matrix));
    let app = crate::extended_api::attach_extended_routes(app).with_state(Arc::clone(&state));

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.changed().await;
            })
            .await;
    });

    Ok(LabServerHandle {
        addr,
        state,
        shutdown_tx,
    })
}

fn cors_response(status: StatusCode, content_type: &str, body: Vec<u8>) -> Response {
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

fn serve_range_video(headers: &HeaderMap, data: &[u8]) -> Response {
    let total = data.len();
    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range_val.strip_prefix("bytes=") {
            let (s_str, e_str) = spec.split_once('-').unwrap_or((spec, ""));
            let start: usize = s_str.parse().unwrap_or(0).min(total.saturating_sub(1));
            let end: usize = if e_str.is_empty() {
                total.saturating_sub(1)
            } else {
                e_str.parse().unwrap_or(total.saturating_sub(1)).min(total.saturating_sub(1))
            };
            let slice = if start <= end && end < total {
                data[start..=end].to_vec()
            } else {
                Vec::new()
            };
            let mut resp = cors_response(StatusCode::PARTIAL_CONTENT, "video/webm", slice);
            if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                resp.headers_mut().insert(header::CONTENT_RANGE, cr);
            }
            resp.headers_mut()
                .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            return resp;
        }
    }
    let mut resp = cors_response(StatusCode::OK, "video/webm", data.to_vec());
    resp.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp
}

async fn serve_console_index(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    let web_dir = state.read().ok().and_then(|g| g.web_dir.clone());
    if let Some(dir) = web_dir {
        let idx = dir.join("index.html");
        if let Ok(html) = std::fs::read_to_string(idx) {
            return Html(html).into_response();
        }
    }
    Html(r#"<!doctype html><html><head><title>Quietframe Lab</title></head><body><h1>Quietframe Lab API Online</h1><p><a href="/fixtures/page/lab-suite.html">Lab Suite</a> | <a href="/shared-video">Shared Video Demo</a></p></body></html>"#.to_string()).into_response()
}

async fn serve_console_asset(
    State(state): State<Arc<RwLock<LabState>>>,
    req: Request,
) -> Response {
    let path = req.uri().path().trim_start_matches("/web/");
    if path.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let web_dir = state.read().ok().and_then(|g| g.web_dir.clone());
    if let Some(dir) = web_dir {
        let full = dir.join(path);
        if let Ok(bytes) = std::fs::read(&full) {
            let ct = if path.ends_with(".js") {
                "application/javascript; charset=utf-8"
            } else if path.ends_with(".css") {
                "text/css; charset=utf-8"
            } else if path.ends_with(".html") {
                "text/html; charset=utf-8"
            } else {
                "application/octet-stream"
            };
            return cors_response(StatusCode::OK, ct, bytes);
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn serve_lab_suite(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/page/lab-suite.html");
    }
    Html(lab_suite_html()).into_response()
}

async fn serve_banner_svg(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/ads/banner-static.svg");
    }
    cors_response(StatusCode::OK, "image/svg+xml", banner_static_svg())
}

async fn serve_animated_gif(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/ads/animated-promo.gif");
    }
    cors_response(StatusCode::OK, "image/gif", animated_promo_gif())
}

async fn serve_frame_creative(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/ads/frame-creative.html");
    }
    Html(frame_creative_html()).into_response()
}

async fn serve_hero_svg(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/content/hero-photo.svg");
    }
    cors_response(StatusCode::OK, "image/svg+xml", hero_photo_svg())
}

async fn serve_tracker_js(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/trackers/beacon.js");
    }
    cors_response(StatusCode::OK, "application/javascript", tracker_beacon_js())
}

async fn serve_tracker_collect(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/trackers/collect");
    }
    cors_response(StatusCode::OK, "application/json", br#"{"collected":true}"#.to_vec())
}

async fn serve_pixel_gif(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/trackers/pixel.gif");
    }
    cors_response(StatusCode::OK, "image/gif", pixel_1x1_gif())
}

async fn serve_popup_landing(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/popups/promo-landing.html");
    }
    Html(popup_landing_html()).into_response()
}

async fn serve_auth_login(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("POST", "/fixtures/auth/login");
    }
    cors_response(
        StatusCode::OK,
        "application/json",
        br#"{"authenticated":true,"session":"qf-test-session"}"#.to_vec(),
    )
}

async fn serve_nav_article(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/nav/article");
    }
    Html("<!doctype html><html><head><title>Article Page</title></head><body><h1 id=\"article-heading\">Legitimate Article Loaded</h1></body></html>".to_string()).into_response()
}

async fn serve_unsupported_stitched(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/fixtures/unsupported/stitched-stream.html");
    }
    Html(unsupported_stitched_html()).into_response()
}

async fn serve_shared_video_page(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/shared-video");
    }
    Html(shared_video_page_html()).into_response()
}

async fn serve_shared_video_feature(
    State(state): State<Arc<RwLock<LabState>>>,
    headers: HeaderMap,
) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/shared-video/media/feature.mp4");
    }
    serve_range_video(&headers, minimal_playable_webm())
}

async fn serve_shared_video_ad(
    State(state): State<Arc<RwLock<LabState>>>,
    headers: HeaderMap,
) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/shared-video/ads/preroll-ad.mp4");
    }
    serve_range_video(&headers, minimal_playable_webm())
}

async fn serve_shared_vast(State(state): State<Arc<RwLock<LabState>>>) -> Response {
    if let Ok(mut g) = state.write() {
        g.record_hit("GET", "/shared-video/ads/vast.xml");
    }
    cors_response(
        StatusCode::OK,
        "application/xml",
        br#"<VAST version="3.0"><Ad id="qf-sim"></Ad></VAST>"#.to_vec(),
    )
}

async fn api_health(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let health = g.store.health();
    Json(serde_json::json!({
        "status": "ok",
        "policy_sha256": g.policy.policy_sha256,
        "store": health,
        "fixtures": catalog_fixtures(),
    }))
}

async fn api_policy_summary(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let dnr = translate_to_chromium_dnr(&g.policy, &g.config);
    let safari = translate_to_safari_cb(&g.policy, &g.config, false);
    Json(serde_json::json!({
        "policy_sha256": g.policy.policy_sha256,
        "list_versions": g.policy.list_versions,
        "quota_report": g.policy.quota_report,
        "diagnostics": g.policy.diagnostics,
        "chromium_dnr_count": dnr.static_rules.len(),
        "chromium_evicted_count": dnr.evicted_quota_rules.len(),
        "safari_rule_count": safari.rules.len(),
        "safari_note": safari.verification_note,
    }))
}

#[derive(Deserialize)]
struct EvalPayload {
    request_url: String,
    initiator_url: Option<String>,
    frame_ancestors: Option<Vec<String>>,
    resource_type: ResourceType,
}

async fn api_policy_eval(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<EvalPayload>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let req = RequestContext {
        request_url: body.request_url,
        initiator_url: body.initiator_url,
        frame_ancestors: body.frame_ancestors.unwrap_or_default(),
        resource_type: body.resource_type,
        timestamp_unix: current_unix(),
        is_protective_opt_in: g.privacy.protective_warning_opt_in,
    };
    match evaluate_request(&g.policy, &req) {
        Ok(trace) => (StatusCode::OK, Json(serde_json::to_value(trace).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

#[derive(Deserialize)]
struct HostQuery {
    host: Option<String>,
}

async fn api_cosmetic_eval(
    State(state): State<Arc<RwLock<LabState>>>,
    axum::extract::Query(q): axum::extract::Query<HostQuery>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let host = q.host.as_deref().unwrap_or("lab.qf.test");
    let eval = evaluate_cosmetic(&g.policy, host, current_unix());
    Json(eval)
}

async fn api_lists_info(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let manifests: Vec<_> = g
        .store
        .active_packages()
        .into_iter()
        .map(|p| p.manifest.clone())
        .collect();
    Json(serde_json::json!({
        "health": g.store.health(),
        "history": g.store.history(),
        "manifests": manifests,
    }))
}

async fn api_lists_rollback(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let mut g = state.write().unwrap();
    let now = current_unix();
    match g.store.rollback_to_lkg(now) {
        Ok(outcome) => {
            let _ = g.recompile();
            (StatusCode::OK, Json(serde_json::to_value(outcome).unwrap()))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_overrides_list(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    Json(serde_json::json!({ "overrides": g.overrides }))
}

#[derive(Deserialize)]
struct TempOverridePayload {
    host: String,
    allow: Option<bool>,
    ttl_secs: Option<u64>,
    category: Option<PolicyCategory>,
    reason: Option<String>,
}

async fn api_add_temp_override(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<TempOverridePayload>,
) -> impl IntoResponse {
    let mut g = state.write().unwrap();
    let now = current_unix();
    let scope = OverrideScope::TemporarySite {
        host: body.host,
        allow: body.allow.unwrap_or(true),
        expires_at_unix: now + body.ttl_secs.unwrap_or(900),
        category: body.category,
        reason: body
            .reason
            .unwrap_or_else(|| "web/cli temporary allowlist".to_string()),
    };
    g.overrides.push(scope.clone());
    let _ = g.recompile();
    Json(serde_json::json!({
        "added": scope,
        "policy_sha256": g.policy.policy_sha256,
        "override_count": g.overrides.len(),
    }))
}

async fn api_clear_overrides(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let mut g = state.write().unwrap();
    g.overrides.clear();
    let _ = g.recompile();
    Json(serde_json::json!({
        "cleared": true,
        "policy_sha256": g.policy.policy_sha256,
    }))
}

async fn api_dns_compare(
    State(state): State<Arc<RwLock<LabState>>>,
    axum::extract::Query(q): axum::extract::Query<HostQuery>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let host = q.host.as_deref().unwrap_or("shared-media.qf.test");
    let now = current_unix();
    let mut dns = DnsPolicyEngine::new(g.policy.clone(), &g.config, DnsBlockMode::NxDomain, 60);
    let dns_decision = dns.evaluate_host(host, now);

    let ad_trace = evaluate_request(
        &g.policy,
        &RequestContext {
            request_url: format!("https://{host}/ads/preroll-ad.mp4"),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: Vec::new(),
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
    )
    .ok();

    let media_trace = evaluate_request(
        &g.policy,
        &RequestContext {
            request_url: format!("https://{host}/media/feature.mp4"),
            initiator_url: Some("https://watch.qf.test/player".to_string()),
            frame_ancestors: Vec::new(),
            resource_type: ResourceType::Media,
            timestamp_unix: now,
            is_protective_opt_in: false,
        },
    )
    .ok();

    Json(serde_json::json!({
        "host": host,
        "dns_decision": dns_decision,
        "browser_ad_trace": ad_trace,
        "browser_media_trace": media_trace,
    }))
}

#[derive(Deserialize)]
struct RepEvalPayload {
    target_url: String,
    redirect_chain: Option<Vec<String>>,
}

async fn api_reputation_eval(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<RepEvalPayload>,
) -> impl IntoResponse {
    let g = state.read().unwrap();
    let input = ProtectiveEvalInput {
        target_url: body.target_url,
        redirect_chain: body.redirect_chain.unwrap_or_default(),
        resource_type: ResourceType::Document,
        timestamp_unix: current_unix(),
    };
    match evaluate_protective_warning(&g.reputation_feed, &g.privacy, &input) {
        Ok(dec) => (StatusCode::OK, Json(serde_json::to_value(dec).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

#[derive(Deserialize)]
struct RepSettingsPayload {
    protective_warning_opt_in: bool,
    telemetry_enabled: bool,
    keep_query_details_private: bool,
}

async fn api_reputation_settings(
    State(state): State<Arc<RwLock<LabState>>>,
    Json(body): Json<RepSettingsPayload>,
) -> impl IntoResponse {
    let mut g = state.write().unwrap();
    g.privacy = PrivacySettings {
        protective_warning_opt_in: body.protective_warning_opt_in,
        telemetry_enabled: body.telemetry_enabled,
        keep_query_details_private: body.keep_query_details_private,
    };
    Json(g.privacy.clone())
}

async fn api_lab_replay(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let report = run_site_owner_breakage_replay(&g.policy, &g.base_origin, current_unix());
    match report {
        Ok(r) => (StatusCode::OK, Json(serde_json::to_value(r).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::to_value(e).unwrap()),
        ),
    }
}

async fn api_lab_hits(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let g = state.read().unwrap();
    let hits: Vec<_> = g.observed_hits.iter().cloned().collect();
    Json(serde_json::json!({ "hits": hits }))
}

async fn api_lab_hits_clear(State(state): State<Arc<RwLock<LabState>>>) -> impl IntoResponse {
    let mut g = state.write().unwrap();
    g.observed_hits.clear();
    Json(serde_json::json!({ "cleared": true }))
}

async fn api_matrix() -> impl IntoResponse {
    Json(build_platform_media_matrix(false))
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_100)
}

#[allow(dead_code)]
fn _unused_method_marker(_m: Method) {}
