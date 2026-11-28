use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::ip_range::{IpRangeSet, TargetCursor, format_endpoint, parse_ports};
use crate::probe::{DEFAULT_USER_AGENT, ProbeErrorKind, Prober, TARGET_URL};
use crate::trace::TraceFields;

pub const DEFAULT_CONCURRENCY: usize = 128;
pub const MAX_CONCURRENCY: usize = 5000;
pub const DEFAULT_TIMEOUT_MS: u64 = 3000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_MAX_TARGETS: u64 = 2_000_000;
pub const HARD_MAX_TARGETS: u64 = 10_000_000;
const MAX_STORED_SCANS: usize = 20;
const MAX_RECENT_FAILURES: usize = 200;
const DEFAULT_RECENT_FAILURES: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub ip_ranges: String,
    pub ports: String,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_user_agent")]
    pub user_agent: String,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default = "default_max_targets")]
    pub max_targets: u64,
    #[serde(default)]
    pub record_failures: bool,
}

fn default_concurrency() -> usize {
    DEFAULT_CONCURRENCY
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn default_user_agent() -> String {
    DEFAULT_USER_AGENT.to_string()
}

fn default_max_targets() -> u64 {
    DEFAULT_MAX_TARGETS
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBreakdown {
    pub timeout: u64,
    pub connect: u64,
    pub tls: u64,
    pub http: u64,
    pub invalid_trace: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub target_ip: String,
    pub port: u16,
    pub endpoint: String,
    pub latency_ms: u64,
    pub status_code: u16,
    pub trace: TraceFields,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedProbe {
    pub endpoint: String,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub id: String,
    pub status: ScanStatus,
    pub target_url: String,
    pub total: u64,
    pub completed: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub in_flight: u64,
    pub percent: f64,
    pub rate_per_sec: f64,
    pub elapsed_ms: u64,
    pub eta_secs: Option<u64>,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
    pub errors: ErrorBreakdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDetail {
    pub progress: ScanProgress,
    pub config: ScanRequest,
    pub total_ips: String,
    pub port_count: usize,
    pub recent_failures: Vec<FailedProbe>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ScanEvent {
    Snapshot {
        progress: ScanProgress,
        results: Vec<ScanResult>,
    },
    Progress(ScanProgress),
    Hit(ScanResult),
    Done(ScanProgress),
}

pub struct ScanJob {
    pub id: String,
    pub config: ScanRequest,
    pub total_ips: u128,
    pub port_count: usize,
    pub total: u64,
    status: RwLock<ScanStatus>,
    completed: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    in_flight: AtomicU64,
    err_timeout: AtomicU64,
    err_connect: AtomicU64,
    err_tls: AtomicU64,
    err_http: AtomicU64,
    err_invalid_trace: AtomicU64,
    started_at: Instant,
    started_at_unix_ms: u64,
    finished_at_unix_ms: AtomicU64,
    elapsed_final_ms: AtomicU64,
    results: RwLock<Vec<ScanResult>>,
    recent_failures: RwLock<VecDeque<FailedProbe>>,
    cancel: CancellationToken,
    events_tx: broadcast::Sender<ScanEvent>,
}

impl ScanJob {
    pub async fn progress(&self) -> ScanProgress {
        let status = *self.status.read().await;
        let completed = self.completed.load(Ordering::Relaxed);
        let succeeded = self.succeeded.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let in_flight = self.in_flight.load(Ordering::Relaxed);
        let finished_raw = self.finished_at_unix_ms.load(Ordering::Relaxed);
        let finished_at_unix_ms = (finished_raw > 0).then_some(finished_raw);
        let elapsed_ms = if finished_at_unix_ms.is_some() {
            self.elapsed_final_ms.load(Ordering::Relaxed)
        } else {
            self.started_at.elapsed().as_millis() as u64
        };

        let percent = if self.total == 0 {
            100.0
        } else {
            ((completed as f64 / self.total as f64) * 100.0).min(100.0)
        };
        let elapsed_secs = (elapsed_ms as f64) / 1000.0;
        let rate_per_sec = if elapsed_secs > 0.01 {
            completed as f64 / elapsed_secs
        } else {
            0.0
        };
        let eta_secs = if status == ScanStatus::Running
            && rate_per_sec > 0.1
            && completed < self.total
        {
            Some(((self.total - completed) as f64 / rate_per_sec).ceil() as u64)
        } else {
            None
        };

        ScanProgress {
            id: self.id.clone(),
            status,
            target_url: TARGET_URL.to_string(),
            total: self.total,
            completed,
            succeeded,
            failed,
            in_flight,
            percent,
            rate_per_sec,
            elapsed_ms,
            eta_secs,
            started_at_unix_ms: self.started_at_unix_ms,
            finished_at_unix_ms,
            errors: ErrorBreakdown {
                timeout: self.err_timeout.load(Ordering::Relaxed),
                connect: self.err_connect.load(Ordering::Relaxed),
                tls: self.err_tls.load(Ordering::Relaxed),
                http: self.err_http.load(Ordering::Relaxed),
                invalid_trace: self.err_invalid_trace.load(Ordering::Relaxed),
            },
        }
    }

    pub async fn detail(&self) -> ScanDetail {
        let progress = self.progress().await;
        let recent_failures = self.recent_failures.read().await.iter().cloned().collect();
        ScanDetail {
            progress,
            config: self.config.clone(),
            total_ips: self.total_ips.to_string(),
            port_count: self.port_count,
            recent_failures,
        }
    }

    pub async fn results(&self) -> Vec<ScanResult> {
        self.results.read().await.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ScanEvent> {
        self.events_tx.subscribe()
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub async fn status(&self) -> ScanStatus {
        *self.status.read().await
    }

    fn record_error_kind(&self, kind: ProbeErrorKind) {
        match kind {
            ProbeErrorKind::Timeout => self.err_timeout.fetch_add(1, Ordering::Relaxed),
            ProbeErrorKind::Connect => self.err_connect.fetch_add(1, Ordering::Relaxed),
            ProbeErrorKind::Tls => self.err_tls.fetch_add(1, Ordering::Relaxed),
            ProbeErrorKind::Http => self.err_http.fetch_add(1, Ordering::Relaxed),
            ProbeErrorKind::InvalidTrace => self.err_invalid_trace.fetch_add(1, Ordering::Relaxed),
        };
    }
}

#[derive(Clone, Default)]
pub struct ScanManager {
    inner: Arc<RwLock<ScanStore>>,
}

#[derive(Default)]
struct ScanStore {
    jobs: HashMap<String, Arc<ScanJob>>,
    order: VecDeque<String>,
}

impl ScanManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_scan(&self, req: ScanRequest) -> Result<Arc<ScanJob>, String> {
        let (ranges, ports, total, prober, normalized_req) = validate_and_prepare(req)?;

        let id = Uuid::new_v4().to_string()[..8].to_string();
        let (events_tx, _) = broadcast::channel(1024);
        let now_ms = unix_now_ms();

        let job = Arc::new(ScanJob {
            id: id.clone(),
            total_ips: ranges.total_ips(),
            port_count: ports.len(),
            total,
            config: normalized_req.clone(),
            status: RwLock::new(ScanStatus::Running),
            completed: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            err_timeout: AtomicU64::new(0),
            err_connect: AtomicU64::new(0),
            err_tls: AtomicU64::new(0),
            err_http: AtomicU64::new(0),
            err_invalid_trace: AtomicU64::new(0),
            started_at: Instant::now(),
            started_at_unix_ms: now_ms,
            finished_at_unix_ms: AtomicU64::new(0),
            elapsed_final_ms: AtomicU64::new(0),
            results: RwLock::new(Vec::new()),
            recent_failures: RwLock::new(VecDeque::new()),
            cancel: CancellationToken::new(),
            events_tx,
        });

        {
            let mut store = self.inner.write().await;
            store.jobs.insert(id.clone(), Arc::clone(&job));
            store.order.push_front(id);
            // Evict oldest completed jobs if history exceeds limit.
            while store.order.len() > MAX_STORED_SCANS {
                let mut evicted = None;
                for idx in (0..store.order.len()).rev() {
                    let candidate_id = &store.order[idx];
                    if let Some(candidate) = store.jobs.get(candidate_id)
                        && candidate.status().await != ScanStatus::Running
                    {
                        evicted = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = evicted {
                    if let Some(removed_id) = store.order.remove(idx) {
                        store.jobs.remove(&removed_id);
                    }
                } else {
                    break;
                }
            }
        }

        let cursor = Arc::new(Mutex::new(TargetCursor::new(ranges, ports, Some(total))));
        let prober = Arc::new(prober);
        let worker_count = normalized_req.concurrency.clamp(1, total as usize);
        let max_fail_buf = if normalized_req.record_failures {
            MAX_RECENT_FAILURES
        } else {
            DEFAULT_RECENT_FAILURES
        };

        let coordinator_job = Arc::clone(&job);
        tokio::spawn(async move {
            let ticker_cancel = CancellationToken::new();
            let ticker_stop = ticker_cancel.clone();
            let ticker_job = Arc::clone(&coordinator_job);
            let ticker_handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(250));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker_stop.cancelled() => break,
                        _ = interval.tick() => {
                            let snap = ticker_job.progress().await;
                            let _ = ticker_job.events_tx.send(ScanEvent::Progress(snap));
                        }
                    }
                }
            });

            let mut workers = JoinSet::new();
            for _ in 0..worker_count {
                let w_cursor = Arc::clone(&cursor);
                let w_prober = Arc::clone(&prober);
                let w_job = Arc::clone(&coordinator_job);
                workers.spawn(async move {
                    loop {
                        if w_job.cancel.is_cancelled() {
                            break;
                        }
                        let next = {
                            let mut guard = w_cursor.lock().expect("cursor mutex poisoned");
                            guard.next_target()
                        };
                        let Some((ip, port)) = next else {
                            break;
                        };

                        w_job.in_flight.fetch_add(1, Ordering::Relaxed);
                        let outcome = tokio::select! {
                            biased;
                            _ = w_job.cancel.cancelled() => None,
                            res = w_prober.probe(ip, port) => Some(res),
                        };
                        w_job.in_flight.fetch_sub(1, Ordering::Relaxed);

                        let Some(res) = outcome else {
                            break;
                        };

                        w_job.completed.fetch_add(1, Ordering::Relaxed);
                        match res {
                            Ok(success) => {
                                w_job.succeeded.fetch_add(1, Ordering::Relaxed);
                                let hit = ScanResult {
                                    target_ip: ip.to_string(),
                                    port,
                                    endpoint: format_endpoint(ip, port),
                                    latency_ms: success.latency_ms,
                                    status_code: success.status_code,
                                    trace: success.trace,
                                };
                                w_job.results.write().await.push(hit.clone());
                                let _ = w_job.events_tx.send(ScanEvent::Hit(hit));
                            }
                            Err(err) => {
                                w_job.failed.fetch_add(1, Ordering::Relaxed);
                                w_job.record_error_kind(err.kind);
                                let mut buf = w_job.recent_failures.write().await;
                                if buf.len() >= max_fail_buf {
                                    buf.pop_front();
                                }
                                buf.push_back(FailedProbe {
                                    endpoint: format_endpoint(ip, port),
                                    kind: format!("{:?}", err.kind).to_lowercase(),
                                    message: err.message,
                                });
                            }
                        }
                    }
                });
            }

            while workers.join_next().await.is_some() {}

            ticker_cancel.cancel();
            let _ = ticker_handle.await;

            let final_status = if coordinator_job.cancel.is_cancelled() {
                ScanStatus::Cancelled
            } else {
                ScanStatus::Completed
            };
            let elapsed_ms = coordinator_job.started_at.elapsed().as_millis() as u64;
            coordinator_job
                .elapsed_final_ms
                .store(elapsed_ms, Ordering::Relaxed);
            coordinator_job
                .finished_at_unix_ms
                .store(unix_now_ms(), Ordering::Relaxed);
            *coordinator_job.status.write().await = final_status;

            let final_progress = coordinator_job.progress().await;
            let _ = coordinator_job
                .events_tx
                .send(ScanEvent::Done(final_progress));
        });

        Ok(job)
    }

    pub async fn get(&self, id: &str) -> Option<Arc<ScanJob>> {
        self.inner.read().await.jobs.get(id).cloned()
    }

    pub async fn list_progress(&self) -> Vec<ScanProgress> {
        let jobs: Vec<Arc<ScanJob>> = {
            let store = self.inner.read().await;
            store
                .order
                .iter()
                .filter_map(|id| store.jobs.get(id).cloned())
                .collect()
        };
        let mut out = Vec::with_capacity(jobs.len());
        for job in jobs {
            out.push(job.progress().await);
        }
        out
    }

    pub async fn delete(&self, id: &str) -> Result<bool, String> {
        let mut store = self.inner.write().await;
        let Some(job) = store.jobs.get(id) else {
            return Ok(false);
        };
        if job.status().await == ScanStatus::Running {
            return Err("cannot delete a running scan; cancel it first".into());
        }
        store.jobs.remove(id);
        store.order.retain(|x| x != id);
        Ok(true)
    }
}

pub fn validate_and_prepare(
    mut req: ScanRequest,
) -> Result<(IpRangeSet, Vec<u16>, u64, Prober, ScanRequest), String> {
    if req.concurrency == 0 || req.concurrency > MAX_CONCURRENCY {
        return Err(format!(
            "concurrency must be between 1 and {MAX_CONCURRENCY}"
        ));
    }
    if req.timeout_ms < MIN_TIMEOUT_MS || req.timeout_ms > MAX_TIMEOUT_MS {
        return Err(format!(
            "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
        ));
    }
    if req.user_agent.trim().is_empty() {
        req.user_agent = DEFAULT_USER_AGENT.to_string();
    }
    if req.max_targets == 0 {
        req.max_targets = DEFAULT_MAX_TARGETS;
    } else if req.max_targets > HARD_MAX_TARGETS {
        req.max_targets = HARD_MAX_TARGETS;
    }

    let ranges = IpRangeSet::parse(&req.ip_ranges).map_err(|e| e.to_string())?;
    let ports = parse_ports(&req.ports).map_err(|e| e.to_string())?;
    let raw_total = ranges.total_ips().saturating_mul(ports.len() as u128);
    if raw_total == 0 {
        return Err("target set is empty".into());
    }
    if raw_total > u128::from(req.max_targets) {
        return Err(format!(
            "target count ({raw_total}) exceeds max_targets limit ({}); narrow IP ranges/ports or raise max_targets (up to {HARD_MAX_TARGETS})",
            req.max_targets
        ));
    }

    let prober = Prober::new(
        &req.user_agent,
        Duration::from_millis(req.timeout_ms),
        req.insecure_tls,
    )?;

    Ok((ranges, ports, raw_total as u64, prober, req))
}

pub fn format_results_csv(results: &[ScanResult]) -> String {
    let mut out = String::from(
        "endpoint,target_ip,port,latency_ms,status_code,ip,colo,http,tls,sni,visit_scheme\n",
    );
    for r in results {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&r.endpoint),
            csv_escape(&r.target_ip),
            r.port,
            r.latency_ms,
            r.status_code,
            csv_escape(&r.trace.ip),
            csv_escape(&r.trace.colo),
            csv_escape(&r.trace.http),
            csv_escape(&r.trace.tls),
            csv_escape(&r.trace.sni),
            csv_escape(&r.trace.visit_scheme),
        ));
    }
    out
}

pub fn format_results_txt(results: &[ScanResult]) -> String {
    let mut out = String::new();
    for r in results {
        out.push_str(&r.endpoint);
        out.push('\n');
    }
    out
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
