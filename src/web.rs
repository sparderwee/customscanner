use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::ip_range::{DEFAULT_IP_RANGES, DEFAULT_PORTS, IpRangeSet, format_endpoint, parse_ports};
use crate::notify::{
    ExportFormat, NotificationSettings, PasteSettings, TelegramSettings, deliver_scan_results,
    send_test_paste, send_test_telegram,
};
use crate::probe::{DEFAULT_USER_AGENT, Prober, TARGET_HOST, TARGET_URL, TargetUrl};
use crate::scanner::{
    DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT_MS, MAX_CONCURRENCY, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
    ScanEvent, ScanJob, ScanManager, ScanRequest, ScanResult, ScanStatus, format_results_csv,
    format_results_txt,
};
use crate::storage::AppConfig;
use crate::trace::TraceFields;

const INDEX_HTML: &str = include_str!("../web/dist/index.html");
const STYLE_CSS: &str = include_str!("../web/dist/assets/style.css");
const APP_JS: &str = include_str!("../web/dist/assets/app.js");

#[derive(Clone)]
pub struct AppState {
    pub manager: ScanManager,
}

pub fn build_router(manager: ScanManager) -> Router {
    let state = AppState { manager };
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/style.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        .route("/api/defaults", get(get_defaults))
        .route(
            "/api/config",
            get(get_config).put(save_config).post(save_config),
        )
        .route("/api/config/reset", post(reset_config))
        .route(
            "/api/settings/notifications",
            get(get_notification_settings)
                .put(save_notification_settings)
                .post(save_notification_settings),
        )
        .route(
            "/api/settings/notifications/test-telegram",
            post(test_telegram_settings),
        )
        .route(
            "/api/settings/notifications/test-paste",
            post(test_paste_settings),
        )
        .route("/api/preview", post(preview_targets))
        .route("/api/probe", post(single_probe))
        .route("/api/scans", get(list_scans).post(create_scan))
        .route("/api/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/api/scans/{id}/results", get(get_scan_results))
        .route("/api/scans/{id}/events", get(scan_events))
        .route("/api/scans/{id}/cancel", post(cancel_scan))
        .route("/api/scans/{id}/resume", post(resume_scan))
        .route("/api/scans/{id}/push", post(push_scan_results))
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_css() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        )],
        STYLE_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        APP_JS,
    )
}

#[derive(Serialize)]
struct DefaultsResponse {
    target_url: &'static str,
    target_host: &'static str,
    default_ip_ranges: &'static str,
    default_ports: &'static str,
    default_user_agent: &'static str,
    default_concurrency: usize,
    max_concurrency: usize,
    default_timeout_ms: u64,
    min_timeout_ms: u64,
    max_timeout_ms: u64,
}

async fn get_defaults() -> Json<DefaultsResponse> {
    Json(DefaultsResponse {
        target_url: TARGET_URL,
        target_host: TARGET_HOST,
        default_ip_ranges: DEFAULT_IP_RANGES,
        default_ports: DEFAULT_PORTS,
        default_user_agent: DEFAULT_USER_AGENT,
        default_concurrency: DEFAULT_CONCURRENCY,
        max_concurrency: MAX_CONCURRENCY,
        default_timeout_ms: DEFAULT_TIMEOUT_MS,
        min_timeout_ms: MIN_TIMEOUT_MS,
        max_timeout_ms: MAX_TIMEOUT_MS,
    })
}

#[derive(Serialize)]
struct ConfigResponse {
    config: AppConfig,
    config_path: Option<String>,
    data_dir: Option<String>,
    persistent: bool,
}

async fn get_config(State(state): State<AppState>) -> Json<ConfigResponse> {
    let config = state.manager.config().await;
    let paths = state.manager.storage_paths();
    let (config_path, data_dir) = match paths {
        Some((cfg, dir)) => (Some(cfg), Some(dir)),
        None => (None, None),
    };
    Json(ConfigResponse {
        config,
        persistent: config_path.is_some(),
        config_path,
        data_dir,
    })
}

async fn save_config(State(state): State<AppState>, Json(cfg): Json<AppConfig>) -> Response {
    match state.manager.update_config(cfg).await {
        Ok(saved) => Json(serde_json::json!({ "ok": true, "config": saved })).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn reset_config(State(state): State<AppState>) -> Response {
    match state.manager.reset_config().await {
        Ok(saved) => Json(serde_json::json!({ "ok": true, "config": saved })).into_response(),
        Err(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
struct NotificationSettingsResponse {
    notifications: NotificationSettings,
    config_path: Option<String>,
    persistent: bool,
}

async fn get_notification_settings(
    State(state): State<AppState>,
) -> Json<NotificationSettingsResponse> {
    let cfg = state.manager.config().await;
    let config_path = state.manager.storage_paths().map(|(c, _)| c);
    Json(NotificationSettingsResponse {
        notifications: cfg.notifications,
        persistent: config_path.is_some(),
        config_path,
    })
}

async fn save_notification_settings(
    State(state): State<AppState>,
    Json(notifications): Json<NotificationSettings>,
) -> Response {
    match state.manager.update_notifications(notifications).await {
        Ok(s) => Json(serde_json::json!({ "ok": true, "notifications": s })).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

fn invalid_json_response(err: serde_json::Error) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "ok": false, "error": format!("invalid JSON: {err}") })),
    )
        .into_response()
}

async fn test_telegram_settings(State(state): State<AppState>, body: Bytes) -> Response {
    let settings = if body.is_empty() {
        state.manager.config().await.notifications.telegram
    } else {
        match serde_json::from_slice::<TelegramSettings>(&body) {
            Ok(s) => s,
            Err(e) => return invalid_json_response(e),
        }
    };
    match send_test_telegram(&settings).await {
        Ok(d) => Json(serde_json::json!({ "ok": true, "delivery": d })).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response(),
    }
}

async fn test_paste_settings(State(state): State<AppState>, body: Bytes) -> Response {
    let settings = if body.is_empty() {
        state.manager.config().await.notifications.paste
    } else {
        match serde_json::from_slice::<PasteSettings>(&body) {
            Ok(s) => s,
            Err(e) => return invalid_json_response(e),
        }
    };
    match send_test_paste(&settings).await {
        Ok(d) => Json(serde_json::json!({ "ok": true, "delivery": d })).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PushTarget {
    Telegram,
    Paste,
    #[default]
    Both,
}

#[derive(Deserialize, Default)]
struct PushScanRequest {
    #[serde(default)]
    target: PushTarget,
    format: Option<ExportFormat>,
    colo: Option<String>,
    port: Option<u16>,
    q: Option<String>,
    paste: Option<PasteSettings>,
    telegram: Option<TelegramSettings>,
}

async fn push_scan_results(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(job) = state.manager.get(&id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response();
    };

    let req = if body.is_empty() {
        PushScanRequest::default()
    } else {
        match serde_json::from_slice::<PushScanRequest>(&body) {
            Ok(p) => p,
            Err(e) => return invalid_json_response(e),
        }
    };
    let include_paste = matches!(req.target, PushTarget::Paste | PushTarget::Both);
    let include_telegram = matches!(req.target, PushTarget::Telegram | PushTarget::Both);

    let mut notify_cfg = state.manager.config().await.notifications;
    if let Some(paste_override) = req.paste {
        notify_cfg.paste = paste_override;
    }
    if let Some(telegram_override) = req.telegram {
        notify_cfg.telegram = telegram_override;
    }
    let progress = job.progress().await;
    let query = ResultsQuery {
        format: None,
        colo: req.colo,
        port: req.port,
        q: req.q,
        offset: None,
        limit: None,
    };
    let filtered = filter_results(job.results().await, &query);

    let deliveries = deliver_scan_results(
        &notify_cfg,
        &progress,
        &filtered,
        include_paste,
        include_telegram,
        req.format,
    )
    .await;

    for rec in &deliveries {
        job.record_delivery(rec.clone()).await;
    }

    let any_ok = deliveries.iter().any(|d| d.ok);
    let all_ok = !deliveries.is_empty() && deliveries.iter().all(|d| d.ok);
    if any_ok {
        Json(serde_json::json!({
            "ok": all_ok,
            "deliveries": deliveries,
        }))
        .into_response()
    } else {
        let error = deliveries
            .iter()
            .map(|d| format!("{}: {}", d.channel, d.message))
            .collect::<Vec<_>>()
            .join("; ");
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "ok": false,
                "error": if error.is_empty() { "delivery failed".into() } else { error },
                "deliveries": deliveries,
            })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct PreviewRequest {
    #[serde(default)]
    target_url: String,
    ip_ranges: String,
    ports: String,
}

#[derive(Serialize)]
struct PreviewResponse {
    ok: bool,
    target_url: String,
    ipv4_count: String,
    ipv6_count: String,
    total_ips: String,
    port_count: usize,
    total_targets: String,
    sample_endpoints: Vec<String>,
    error: Option<String>,
}

async fn preview_targets(Json(req): Json<PreviewRequest>) -> Json<PreviewResponse> {
    let parsed_target = match TargetUrl::parse(&req.target_url) {
        Ok(t) => t,
        Err(msg) => {
            return Json(PreviewResponse {
                ok: false,
                target_url: req.target_url,
                ipv4_count: "0".into(),
                ipv6_count: "0".into(),
                total_ips: "0".into(),
                port_count: 0,
                total_targets: "0".into(),
                sample_endpoints: Vec::new(),
                error: Some(msg),
            });
        }
    };

    let ranges = match IpRangeSet::parse(&req.ip_ranges) {
        Ok(r) => r,
        Err(e) => {
            return Json(PreviewResponse {
                ok: false,
                target_url: parsed_target.url,
                ipv4_count: "0".into(),
                ipv6_count: "0".into(),
                total_ips: "0".into(),
                port_count: 0,
                total_targets: "0".into(),
                sample_endpoints: Vec::new(),
                error: Some(e.to_string()),
            });
        }
    };

    let ports = match parse_ports(&req.ports) {
        Ok(p) => p,
        Err(e) => {
            return Json(PreviewResponse {
                ok: false,
                target_url: parsed_target.url,
                ipv4_count: ranges.ipv4_count().to_string(),
                ipv6_count: ranges.ipv6_count().to_string(),
                total_ips: ranges.total_ips().to_string(),
                port_count: 0,
                total_targets: "0".into(),
                sample_endpoints: Vec::new(),
                error: Some(e.to_string()),
            });
        }
    };

    let total_targets = ranges.total_ips().saturating_mul(ports.len() as u128);
    let overflows = u64::try_from(total_targets).is_err();
    let first_port = ports[0];
    let sample_endpoints = ranges
        .sample_ips(5)
        .into_iter()
        .map(|ip| format_endpoint(ip, first_port))
        .collect();

    Json(PreviewResponse {
        ok: !overflows,
        target_url: parsed_target.url,
        ipv4_count: ranges.ipv4_count().to_string(),
        ipv6_count: ranges.ipv6_count().to_string(),
        total_ips: ranges.total_ips().to_string(),
        port_count: ports.len(),
        total_targets: total_targets.to_string(),
        sample_endpoints,
        error: if overflows {
            Some(format!(
                "total targets ({total_targets}) exceed 64-bit counter capacity; narrow IP ranges"
            ))
        } else {
            None
        },
    })
}

#[derive(Deserialize)]
struct SingleProbeRequest {
    #[serde(default)]
    target_url: String,
    ip: String,
    port: u16,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default)]
    insecure_tls: bool,
}

#[derive(Serialize)]
struct SingleProbeResponse {
    ok: bool,
    target_url: String,
    target_ip: String,
    port: u16,
    endpoint: String,
    latency_ms: Option<u64>,
    status_code: Option<u16>,
    trace: Option<TraceFields>,
    error: Option<String>,
}

async fn single_probe(Json(req): Json<SingleProbeRequest>) -> Response {
    let cleaned = req.ip.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = match cleaned.parse() {
        Ok(addr) => addr,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid IP address '{}'", req.ip) })),
            )
                .into_response();
        }
    };
    if req.port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "port must be between 1 and 65535" })),
        )
            .into_response();
    }
    let timeout_ms = if req.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        req.timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
    };
    let prober = match Prober::new(
        &req.target_url,
        &req.user_agent,
        Duration::from_millis(timeout_ms),
        req.insecure_tls,
    ) {
        Ok(p) => p,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    let target_url = prober.target_url().to_string();
    let endpoint = format_endpoint(ip, req.port);
    match prober.probe(ip, req.port).await {
        Ok(success) => Json(SingleProbeResponse {
            ok: true,
            target_url,
            target_ip: ip.to_string(),
            port: req.port,
            endpoint,
            latency_ms: Some(success.latency_ms),
            status_code: Some(success.status_code),
            trace: Some(success.trace),
            error: None,
        })
        .into_response(),
        Err(err) => Json(SingleProbeResponse {
            ok: false,
            target_url,
            target_ip: ip.to_string(),
            port: req.port,
            endpoint,
            latency_ms: None,
            status_code: None,
            trace: None,
            error: Some(err.to_string()),
        })
        .into_response(),
    }
}

async fn list_scans(State(state): State<AppState>) -> Json<serde_json::Value> {
    let scans = state.manager.list_progress().await;
    Json(serde_json::json!({ "scans": scans }))
}

async fn create_scan(State(state): State<AppState>, Json(req): Json<ScanRequest>) -> Response {
    match state.manager.start_scan(req).await {
        Ok(job) => {
            let detail = job.detail().await;
            (StatusCode::CREATED, Json(detail)).into_response()
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_scan(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.get(&id).await {
        Some(job) => Json(job.detail().await).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response(),
    }
}

async fn cancel_scan(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.get(&id).await {
        Some(job) => {
            job.cancel();
            let progress = job.progress().await;
            Json(serde_json::json!({ "ok": true, "progress": progress })).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response(),
    }
}

async fn resume_scan(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.resume_scan(&id).await {
        Ok(job) => {
            let detail = job.detail().await;
            Json(detail).into_response()
        }
        Err(msg) => {
            let status = if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            };
            (status, Json(serde_json::json!({ "error": msg }))).into_response()
        }
    }
}

async fn delete_scan(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.manager.delete(&id).await {
        Ok(true) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response(),
        Err(msg) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct ResultsQuery {
    format: Option<String>,
    colo: Option<String>,
    port: Option<u16>,
    q: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn get_scan_results(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ResultsQuery>,
) -> Response {
    let Some(job) = state.manager.get(&id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response();
    };

    let all_results = job.results().await;
    let filtered = filter_results(all_results, &query);
    let total_matched = filtered.len();

    let fmt = query
        .format
        .as_deref()
        .unwrap_or("json")
        .to_ascii_lowercase();

    match fmt.as_str() {
        "csv" => {
            let body = format_results_csv(&filtered);
            let filename = format!("attachment; filename=\"customscanner-{id}.csv\"");
            let mut resp = body.into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            );
            if let Ok(val) = HeaderValue::from_str(&filename) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
            }
            resp
        }
        "txt" => {
            let body = format_results_txt(&filtered);
            let filename = format!("attachment; filename=\"customscanner-{id}.txt\"");
            let mut resp = body.into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            if let Ok(val) = HeaderValue::from_str(&filename) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
            }
            resp
        }
        _ => {
            let offset = query.offset.unwrap_or(0);
            let paged: Vec<ScanResult> = if let Some(limit) = query.limit {
                filtered.into_iter().skip(offset).take(limit).collect()
            } else {
                filtered.into_iter().skip(offset).collect()
            };
            Json(serde_json::json!({
                "id": id,
                "total": total_matched,
                "results": paged,
            }))
            .into_response()
        }
    }
}

fn filter_results(results: Vec<ScanResult>, query: &ResultsQuery) -> Vec<ScanResult> {
    let colo_filter = query
        .colo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let text_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    results
        .into_iter()
        .filter(|r| {
            if let Some(port) = query.port
                && r.port != port
            {
                return false;
            }
            if let Some(ref colo) = colo_filter
                && r.trace.colo.to_ascii_uppercase() != *colo
            {
                return false;
            }
            if let Some(ref needle) = text_filter {
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    r.endpoint,
                    r.trace.ip,
                    r.trace.colo,
                    r.trace.http,
                    r.trace.tls,
                    r.trace.sni,
                    r.trace.visit_scheme
                )
                .to_ascii_lowercase();
                if !hay.contains(needle) {
                    return false;
                }
            }
            true
        })
        .collect()
}

enum SseState {
    Initial(Arc<ScanJob>, broadcast::Receiver<ScanEvent>),
    Streaming(Arc<ScanJob>, broadcast::Receiver<ScanEvent>),
    Done,
}

async fn scan_events(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(job) = state.manager.get(&id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("scan '{id}' not found") })),
        )
            .into_response();
    };

    // Subscribe before taking snapshot so no events are missed between snapshot and stream.
    let rx = job.subscribe();
    let stream = build_sse_stream(job, rx);
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

fn build_sse_stream(
    job: Arc<ScanJob>,
    rx: broadcast::Receiver<ScanEvent>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    stream::unfold(SseState::Initial(job, rx), |state| async move {
        match state {
            SseState::Initial(job, rx) => {
                let progress = job.progress().await;
                let results = job.results().await;
                let finished = progress.status != ScanStatus::Running;
                let event = encode_sse_event(&ScanEvent::Snapshot { progress, results });
                let next = if finished {
                    SseState::Done
                } else {
                    SseState::Streaming(job, rx)
                };
                Some((Ok(event), next))
            }
            SseState::Streaming(job, mut rx) => match rx.recv().await {
                Ok(ev) => {
                    let is_done = matches!(ev, ScanEvent::Done(_));
                    let sse = encode_sse_event(&ev);
                    let next = if is_done {
                        SseState::Done
                    } else {
                        SseState::Streaming(job, rx)
                    };
                    Some((Ok(sse), next))
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Resync client with a fresh full snapshot so hits are never lost.
                    let progress = job.progress().await;
                    let results = job.results().await;
                    let finished = progress.status != ScanStatus::Running;
                    let sse = encode_sse_event(&ScanEvent::Snapshot { progress, results });
                    let next = if finished {
                        SseState::Done
                    } else {
                        SseState::Streaming(job, rx)
                    };
                    Some((Ok(sse), next))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            },
            SseState::Done => None,
        }
    })
}

fn encode_sse_event(ev: &ScanEvent) -> Event {
    let name = match ev {
        ScanEvent::Snapshot { .. } => "snapshot",
        ScanEvent::Progress(_) => "progress",
        ScanEvent::Hit(_) => "hit",
        ScanEvent::Delivery(_) => "delivery",
        ScanEvent::Done(_) => "done",
    };
    let payload = serde_json::to_string(ev).unwrap_or_else(|_| "{}".into());
    Event::default().event(name).data(payload)
}
