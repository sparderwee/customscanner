use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock, broadcast};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::ip_range::{IpRangeSet, TargetCursor, format_endpoint, parse_ports};
use crate::notify::{DeliveryRecord, NotificationSettings, deliver_scan_results};
use crate::probe::{DEFAULT_USER_AGENT, ProbeErrorKind, Prober, TARGET_URL};
use crate::storage::{AppConfig, IntervalSet, LoadedScan, ScanCheckpoint, Storage};
use crate::trace::TraceFields;

pub const DEFAULT_CONCURRENCY: usize = 128;
pub const MAX_CONCURRENCY: usize = 5000;
pub const DEFAULT_TIMEOUT_MS: u64 = 3000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_STORED_SCANS: usize = 50;
const MAX_RECENT_FAILURES: usize = 200;
const DEFAULT_RECENT_FAILURES: usize = 40;
const CHECKPOINT_TICK_EVERY: u32 = 8; // 8 * 250ms = every 2 seconds

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    #[serde(default = "default_target_url")]
    pub target_url: String,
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
    #[serde(default)]
    pub record_failures: bool,
}

fn default_target_url() -> String {
    TARGET_URL.to_string()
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Cancelled,
    Interrupted,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    pub resumable: bool,
    pub target_url: String,
    pub total: u64,
    pub completed: u64,
    pub committed_index: u64,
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
    pub deliveries: Vec<DeliveryRecord>,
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
    Delivery(DeliveryRecord),
    Done(ScanProgress),
}

struct CheckpointTracker {
    committed_index: u64,
    completed_above: IntervalSet,
}

impl CheckpointTracker {
    fn new(committed_index: u64, completed_ranges: &[(u64, u64)]) -> Self {
        let mut completed_above = IntervalSet::from_ranges(completed_ranges);
        let mut wm = committed_index;
        completed_above.advance_watermark(&mut wm);
        Self {
            committed_index: wm,
            completed_above,
        }
    }

    fn mark_completed(&mut self, index: u64) -> bool {
        if index < self.committed_index {
            return false;
        }
        if !self.completed_above.insert(index) {
            return false;
        }
        self.completed_above
            .advance_watermark(&mut self.committed_index);
        true
    }

    fn completed_total(&self) -> u64 {
        self.committed_index
            .saturating_add(self.completed_above.len())
    }

    fn snapshot(&self) -> (u64, Vec<(u64, u64)>) {
        (self.committed_index, self.completed_above.to_vec())
    }
}

struct ResumeCursor {
    cursor: TargetCursor,
    next_index: u64,
    total: u64,
    skip: IntervalSet,
}

impl ResumeCursor {
    fn new(
        ranges: IpRangeSet,
        ports: Vec<u16>,
        total: u64,
        committed_index: u64,
        completed_ranges: &[(u64, u64)],
    ) -> Self {
        let mut cursor = TargetCursor::new(ranges, ports, None);
        cursor.seek(committed_index);
        Self {
            cursor,
            next_index: committed_index,
            total,
            skip: IntervalSet::from_ranges(completed_ranges),
        }
    }

    fn next_indexed(&mut self) -> Option<(u64, (IpAddr, u16))> {
        let candidate = self.skip.next_uncompleted(self.next_index);
        if candidate >= self.total {
            return None;
        }
        if candidate != self.next_index {
            self.cursor.seek(candidate);
            self.next_index = candidate;
        }
        let target = self.cursor.next_target()?;
        let idx = self.next_index;
        self.next_index = self.next_index.saturating_add(1);
        Some((idx, target))
    }
}

struct RunState {
    status: ScanStatus,
    elapsed_base_ms: u64,
    session_started_at: Option<Instant>,
    session_base_completed: u64,
    finished_at_unix_ms: Option<u64>,
}

pub struct ScanJob {
    pub id: String,
    pub config: ScanRequest,
    pub total_ips: String,
    pub port_count: usize,
    pub total: u64,
    run_state: RwLock<RunState>,
    checkpoint_tracker: Mutex<CheckpointTracker>,
    completed: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    in_flight: AtomicU64,
    err_timeout: AtomicU64,
    err_connect: AtomicU64,
    err_tls: AtomicU64,
    err_http: AtomicU64,
    err_invalid_trace: AtomicU64,
    started_at_unix_ms: u64,
    results: RwLock<Vec<ScanResult>>,
    seen_endpoints: RwLock<HashSet<String>>,
    recent_failures: RwLock<VecDeque<FailedProbe>>,
    deliveries: RwLock<Vec<DeliveryRecord>>,
    cancel: Mutex<CancellationToken>,
    interrupted_flag: AtomicBool,
    finished_notify: Notify,
    events_tx: broadcast::Sender<ScanEvent>,
}

impl ScanJob {
    fn new_fresh(
        id: String,
        config: ScanRequest,
        total_ips: u128,
        port_count: usize,
        total: u64,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(1024);
        let now_ms = unix_now_ms();

        Self {
            id,
            config,
            total_ips: total_ips.to_string(),
            port_count,
            total,
            run_state: RwLock::new(RunState {
                status: ScanStatus::Running,
                elapsed_base_ms: 0,
                session_started_at: Some(Instant::now()),
                session_base_completed: 0,
                finished_at_unix_ms: None,
            }),
            checkpoint_tracker: Mutex::new(CheckpointTracker::new(0, &[])),
            completed: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            err_timeout: AtomicU64::new(0),
            err_connect: AtomicU64::new(0),
            err_tls: AtomicU64::new(0),
            err_http: AtomicU64::new(0),
            err_invalid_trace: AtomicU64::new(0),
            started_at_unix_ms: now_ms,
            results: RwLock::new(Vec::new()),
            seen_endpoints: RwLock::new(HashSet::new()),
            recent_failures: RwLock::new(VecDeque::new()),
            deliveries: RwLock::new(Vec::new()),
            cancel: Mutex::new(CancellationToken::new()),
            interrupted_flag: AtomicBool::new(false),
            finished_notify: Notify::new(),
            events_tx,
        }
    }

    fn from_loaded(loaded: LoadedScan) -> Self {
        let cp = loaded.checkpoint;
        let tracker = CheckpointTracker::new(cp.committed_index, &cp.completed_ranges);
        let completed = tracker.completed_total().min(cp.total);
        let succeeded = loaded.results.len() as u64;
        let failed = completed.saturating_sub(succeeded);
        let seen: HashSet<String> = loaded.results.iter().map(|r| r.endpoint.clone()).collect();
        let (events_tx, _) = broadcast::channel(1024);

        let status = if completed >= cp.total && cp.total > 0 {
            ScanStatus::Completed
        } else {
            cp.status
        };

        Self {
            id: cp.id,
            config: cp.config,
            total_ips: cp.total_ips,
            port_count: cp.port_count,
            total: cp.total,
            run_state: RwLock::new(RunState {
                status,
                elapsed_base_ms: cp.elapsed_ms,
                session_started_at: None,
                session_base_completed: completed,
                finished_at_unix_ms: cp.finished_at_unix_ms,
            }),
            checkpoint_tracker: Mutex::new(tracker),
            completed: AtomicU64::new(completed),
            succeeded: AtomicU64::new(succeeded),
            failed: AtomicU64::new(failed),
            in_flight: AtomicU64::new(0),
            err_timeout: AtomicU64::new(cp.errors.timeout),
            err_connect: AtomicU64::new(cp.errors.connect),
            err_tls: AtomicU64::new(cp.errors.tls),
            err_http: AtomicU64::new(cp.errors.http),
            err_invalid_trace: AtomicU64::new(cp.errors.invalid_trace),
            started_at_unix_ms: cp.started_at_unix_ms,
            results: RwLock::new(loaded.results),
            seen_endpoints: RwLock::new(seen),
            recent_failures: RwLock::new(VecDeque::new()),
            deliveries: RwLock::new(Vec::new()),
            cancel: Mutex::new(CancellationToken::new()),
            interrupted_flag: AtomicBool::new(false),
            finished_notify: Notify::new(),
            events_tx,
        }
    }

    pub async fn progress(&self) -> ScanProgress {
        let run = self.run_state.read().await;
        let status = run.status;
        let completed = self.completed.load(Ordering::Relaxed);
        let succeeded = self.succeeded.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let in_flight = self.in_flight.load(Ordering::Relaxed);
        let committed_index = self
            .checkpoint_tracker
            .lock()
            .expect("checkpoint tracker mutex poisoned")
            .committed_index;

        let session_elapsed_ms = run
            .session_started_at
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let elapsed_ms = run.elapsed_base_ms.saturating_add(session_elapsed_ms);

        let percent = if self.total == 0 {
            100.0
        } else {
            ((completed as f64 / self.total as f64) * 100.0).min(100.0)
        };

        let rate_per_sec = if status == ScanStatus::Running {
            let session_secs = (session_elapsed_ms as f64) / 1000.0;
            let session_done = completed.saturating_sub(run.session_base_completed);
            if session_secs > 0.01 {
                session_done as f64 / session_secs
            } else {
                0.0
            }
        } else {
            let total_secs = (elapsed_ms as f64) / 1000.0;
            if total_secs > 0.01 {
                completed as f64 / total_secs
            } else {
                0.0
            }
        };

        let eta_secs =
            if status == ScanStatus::Running && rate_per_sec > 0.1 && completed < self.total {
                Some(((self.total - completed) as f64 / rate_per_sec).ceil() as u64)
            } else {
                None
            };

        let resumable = matches!(status, ScanStatus::Interrupted | ScanStatus::Cancelled)
            && completed < self.total;

        ScanProgress {
            id: self.id.clone(),
            status,
            resumable,
            target_url: self.config.target_url.clone(),
            total: self.total,
            completed,
            committed_index,
            succeeded,
            failed,
            in_flight,
            percent,
            rate_per_sec,
            elapsed_ms,
            eta_secs,
            started_at_unix_ms: self.started_at_unix_ms,
            finished_at_unix_ms: run.finished_at_unix_ms,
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
        let deliveries = self.deliveries.read().await.clone();
        ScanDetail {
            progress,
            config: self.config.clone(),
            total_ips: self.total_ips.clone(),
            port_count: self.port_count,
            recent_failures,
            deliveries,
        }
    }

    pub async fn record_delivery(&self, record: DeliveryRecord) {
        {
            let mut list = self.deliveries.write().await;
            list.push(record.clone());
            if list.len() > 20 {
                let excess = list.len() - 20;
                list.drain(..excess);
            }
        }
        let _ = self.events_tx.send(ScanEvent::Delivery(record));
    }

    pub async fn checkpoint_snapshot(&self) -> ScanCheckpoint {
        let progress = self.progress().await;
        let (committed_index, completed_ranges) = self
            .checkpoint_tracker
            .lock()
            .expect("checkpoint tracker mutex poisoned")
            .snapshot();

        ScanCheckpoint {
            version: ScanCheckpoint::current_version(),
            id: self.id.clone(),
            status: progress.status,
            config: self.config.clone(),
            total_ips: self.total_ips.clone(),
            port_count: self.port_count,
            total: self.total,
            committed_index,
            completed_ranges,
            succeeded: progress.succeeded,
            failed: progress.failed,
            elapsed_ms: progress.elapsed_ms,
            started_at_unix_ms: self.started_at_unix_ms,
            finished_at_unix_ms: progress.finished_at_unix_ms,
            updated_at_unix_ms: unix_now_ms(),
            errors: progress.errors,
        }
    }

    pub async fn results(&self) -> Vec<ScanResult> {
        self.results.read().await.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ScanEvent> {
        self.events_tx.subscribe()
    }

    pub fn cancel(&self) {
        self.interrupted_flag.store(false, Ordering::SeqCst);
        self.cancel.lock().expect("cancel mutex poisoned").cancel();
    }

    pub fn interrupt(&self) {
        self.interrupted_flag.store(true, Ordering::SeqCst);
        self.cancel.lock().expect("cancel mutex poisoned").cancel();
    }

    pub async fn status(&self) -> ScanStatus {
        self.run_state.read().await.status
    }

    fn current_cancel_token(&self) -> CancellationToken {
        self.cancel.lock().expect("cancel mutex poisoned").clone()
    }

    fn reset_cancel_token(&self) -> CancellationToken {
        self.interrupted_flag.store(false, Ordering::SeqCst);
        let token = CancellationToken::new();
        *self.cancel.lock().expect("cancel mutex poisoned") = token.clone();
        token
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

    pub async fn wait_until_not_running(&self, timeout: Duration) {
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            if self.status().await != ScanStatus::Running {
                return;
            }
            tokio::select! {
                _ = &mut deadline => return,
                _ = self.finished_notify.notified() => {
                    if self.status().await != ScanStatus::Running {
                        return;
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct ScanManager {
    inner: Arc<RwLock<ScanStore>>,
    config: Arc<RwLock<AppConfig>>,
    storage: Option<Arc<Storage>>,
}

#[derive(Default)]
struct ScanStore {
    jobs: HashMap<String, Arc<ScanJob>>,
    order: VecDeque<String>,
}

impl Default for ScanManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(ScanStore::default())),
            config: Arc::new(RwLock::new(AppConfig::default())),
            storage: None,
        }
    }

    pub fn with_storage(storage: Storage) -> Result<Self, String> {
        let cfg = storage.load_or_init_config()?;
        let loaded_scans = storage.load_all_scans()?;

        let mut store = ScanStore::default();
        for loaded in loaded_scans.into_iter().take(MAX_STORED_SCANS) {
            let job = Arc::new(ScanJob::from_loaded(loaded));
            let id = job.id.clone();
            store.jobs.insert(id.clone(), job);
            store.order.push_back(id);
        }

        Ok(Self {
            inner: Arc::new(RwLock::new(store)),
            config: Arc::new(RwLock::new(cfg)),
            storage: Some(Arc::new(storage)),
        })
    }

    pub fn storage_paths(&self) -> Option<(String, String)> {
        self.storage.as_ref().map(|s| {
            (
                s.config_path().display().to_string(),
                s.data_dir().display().to_string(),
            )
        })
    }

    pub async fn config(&self) -> AppConfig {
        self.config.read().await.clone()
    }

    pub async fn update_config(&self, mut cfg: AppConfig) -> Result<AppConfig, String> {
        cfg.validate_and_normalize()?;
        if let Some(ref storage) = self.storage {
            let st = Arc::clone(storage);
            let cfg_clone = cfg.clone();
            tokio::task::spawn_blocking(move || st.save_config(&cfg_clone))
                .await
                .map_err(|e| format!("failed to persist config: {e}"))??;
        }
        *self.config.write().await = cfg.clone();
        Ok(cfg)
    }

    pub async fn reset_config(&self) -> Result<AppConfig, String> {
        self.update_config(AppConfig::default()).await
    }

    pub async fn update_notifications(
        &self,
        mut notifications: NotificationSettings,
    ) -> Result<NotificationSettings, String> {
        notifications.validate_and_normalize()?;
        let mut cfg = self.config().await;
        cfg.notifications = notifications;
        let saved = self.update_config(cfg).await?;
        Ok(saved.notifications)
    }

    pub async fn start_scan(&self, req: ScanRequest) -> Result<Arc<ScanJob>, String> {
        let (ranges, ports, total, prober, normalized_req) = validate_and_prepare(req)?;

        // Persist the latest scan parameters while preserving notification settings.
        let mut next_cfg = self.config().await;
        next_cfg.apply_scan_request(&normalized_req);
        let _ = self.update_config(next_cfg).await;

        let id = Uuid::new_v4().to_string()[..8].to_string();
        let job = Arc::new(ScanJob::new_fresh(
            id.clone(),
            normalized_req.clone(),
            ranges.total_ips(),
            ports.len(),
            total,
        ));

        {
            let mut store = self.inner.write().await;
            store.jobs.insert(id.clone(), Arc::clone(&job));
            store.order.push_front(id);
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

        let cancel_token = job.current_cancel_token();
        let resume_cursor = ResumeCursor::new(ranges, ports, total, 0, &[]);
        self.spawn_worker_coordinator(job.clone(), resume_cursor, prober, cancel_token)
            .await;

        Ok(job)
    }

    pub async fn resume_scan(&self, id: &str) -> Result<Arc<ScanJob>, String> {
        let Some(job) = self.get(id).await else {
            return Err(format!("scan '{id}' not found"));
        };

        let (ranges, ports, total, prober, _) = validate_and_prepare(job.config.clone())?;
        if total != job.total {
            return Err("saved scan target count no longer matches configuration".into());
        }

        let (committed_index, completed_ranges) = {
            let mut run = job.run_state.write().await;
            if run.status == ScanStatus::Running {
                return Err(format!("scan '{id}' is already running"));
            }
            let (wm, ranges_vec) = job
                .checkpoint_tracker
                .lock()
                .expect("checkpoint tracker mutex poisoned")
                .snapshot();
            let done = job.completed.load(Ordering::Relaxed);
            if done >= job.total {
                run.status = ScanStatus::Completed;
                return Err(format!("scan '{id}' is already completed"));
            }

            run.status = ScanStatus::Running;
            run.session_started_at = Some(Instant::now());
            run.session_base_completed = done;
            run.finished_at_unix_ms = None;
            (wm, ranges_vec)
        };

        let cancel_token = job.reset_cancel_token();
        let resume_cursor =
            ResumeCursor::new(ranges, ports, total, committed_index, &completed_ranges);
        self.spawn_worker_coordinator(job.clone(), resume_cursor, prober, cancel_token)
            .await;

        Ok(job)
    }

    pub async fn auto_resume_interrupted(&self) -> Vec<String> {
        let candidates: Vec<String> = {
            let store = self.inner.read().await;
            store.order.iter().cloned().collect()
        };
        let mut resumed = Vec::new();
        for id in candidates {
            if let Some(job) = self.get(&id).await
                && job.status().await == ScanStatus::Interrupted
                && self.resume_scan(&id).await.is_ok()
            {
                resumed.push(id);
            }
        }
        resumed
    }

    pub async fn shutdown_and_checkpoint(&self) {
        let jobs: Vec<Arc<ScanJob>> = {
            let store = self.inner.read().await;
            store.jobs.values().cloned().collect()
        };
        let mut running = Vec::new();
        for job in jobs {
            if job.status().await == ScanStatus::Running {
                job.interrupt();
                running.push(job);
            }
        }
        for job in running {
            job.wait_until_not_running(Duration::from_secs(3)).await;
        }
    }

    async fn spawn_worker_coordinator(
        &self,
        job: Arc<ScanJob>,
        resume_cursor: ResumeCursor,
        prober: Prober,
        cancel_token: CancellationToken,
    ) {
        let storage = self.storage.clone();
        let manager_config = Arc::clone(&self.config);
        if let Some(ref st) = storage {
            let cp = job.checkpoint_snapshot().await;
            let st_clone = Arc::clone(st);
            let _ = tokio::task::spawn_blocking(move || st_clone.save_checkpoint(&cp)).await;
        }

        let cursor = Arc::new(Mutex::new(resume_cursor));
        let prober = Arc::new(prober);
        let remaining = job
            .total
            .saturating_sub(job.completed.load(Ordering::Relaxed));
        let max_workers = usize::try_from(remaining).unwrap_or(usize::MAX).max(1);
        let worker_count = job.config.concurrency.clamp(1, max_workers);
        let max_fail_buf = if job.config.record_failures {
            MAX_RECENT_FAILURES
        } else {
            DEFAULT_RECENT_FAILURES
        };

        tokio::spawn(async move {
            let ticker_cancel = CancellationToken::new();
            let ticker_stop = ticker_cancel.clone();
            let ticker_job = Arc::clone(&job);
            let ticker_storage = storage.clone();
            let ticker_handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(250));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut ticks: u32 = 0;
                let mut last_persisted_completed = ticker_job.completed.load(Ordering::Relaxed);
                loop {
                    tokio::select! {
                        _ = ticker_stop.cancelled() => break,
                        _ = interval.tick() => {
                            ticks = ticks.wrapping_add(1);
                            let snap = ticker_job.progress().await;
                            let _ = ticker_job.events_tx.send(ScanEvent::Progress(snap));

                            if let Some(ref st) = ticker_storage
                                && ticks.is_multiple_of(CHECKPOINT_TICK_EVERY)
                            {
                                let cur_completed = ticker_job.completed.load(Ordering::Relaxed);
                                if cur_completed != last_persisted_completed {
                                    last_persisted_completed = cur_completed;
                                    let cp = ticker_job.checkpoint_snapshot().await;
                                    let st_clone = Arc::clone(st);
                                    let _ = tokio::task::spawn_blocking(move || {
                                        st_clone.save_checkpoint(&cp)
                                    })
                                    .await;
                                }
                            }
                        }
                    }
                }
            });

            let mut workers = JoinSet::new();
            for _ in 0..worker_count {
                let w_cursor = Arc::clone(&cursor);
                let w_prober = Arc::clone(&prober);
                let w_job = Arc::clone(&job);
                let w_cancel = cancel_token.clone();
                let w_storage = storage.clone();
                workers.spawn(async move {
                    loop {
                        if w_cancel.is_cancelled() {
                            break;
                        }
                        let next = {
                            let mut guard = w_cursor.lock().expect("cursor mutex poisoned");
                            guard.next_indexed()
                        };
                        let Some((idx, (ip, port))) = next else {
                            break;
                        };

                        w_job.in_flight.fetch_add(1, Ordering::Relaxed);
                        let outcome = tokio::select! {
                            biased;
                            _ = w_cancel.cancelled() => None,
                            res = w_prober.probe(ip, port) => Some(res),
                        };
                        w_job.in_flight.fetch_sub(1, Ordering::Relaxed);

                        // Aborted before completion: do NOT mark `idx` completed so recovery
                        // will re-probe this exact target.
                        let Some(res) = outcome else {
                            break;
                        };

                        let newly_completed = {
                            let mut tracker = w_job
                                .checkpoint_tracker
                                .lock()
                                .expect("checkpoint tracker mutex poisoned");
                            tracker.mark_completed(idx)
                        };
                        if !newly_completed {
                            continue;
                        }
                        w_job.completed.fetch_add(1, Ordering::Relaxed);

                        match res {
                            Ok(success) => {
                                let endpoint = format_endpoint(ip, port);
                                let is_new_hit =
                                    w_job.seen_endpoints.write().await.insert(endpoint.clone());
                                if is_new_hit {
                                    w_job.succeeded.fetch_add(1, Ordering::Relaxed);
                                    let hit = ScanResult {
                                        target_ip: ip.to_string(),
                                        port,
                                        endpoint,
                                        latency_ms: success.latency_ms,
                                        status_code: success.status_code,
                                        trace: success.trace,
                                    };
                                    w_job.results.write().await.push(hit.clone());
                                    if let Some(ref st) = w_storage {
                                        let st_clone = Arc::clone(st);
                                        let scan_id = w_job.id.clone();
                                        let hit_clone = hit.clone();
                                        let _ = tokio::task::spawn_blocking(move || {
                                            st_clone.append_result(&scan_id, &hit_clone)
                                        })
                                        .await;
                                    }
                                    let _ = w_job.events_tx.send(ScanEvent::Hit(hit));
                                }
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

            let completed_final = job.completed.load(Ordering::Relaxed);
            let final_status = if completed_final >= job.total {
                ScanStatus::Completed
            } else if cancel_token.is_cancelled() {
                if job.interrupted_flag.load(Ordering::SeqCst) {
                    ScanStatus::Interrupted
                } else {
                    ScanStatus::Cancelled
                }
            } else {
                ScanStatus::Completed
            };

            {
                let mut run = job.run_state.write().await;
                if let Some(started) = run.session_started_at.take() {
                    run.elapsed_base_ms = run
                        .elapsed_base_ms
                        .saturating_add(started.elapsed().as_millis() as u64);
                }
                run.status = final_status;
                if final_status == ScanStatus::Completed {
                    run.finished_at_unix_ms = Some(unix_now_ms());
                }
            }

            if let Some(ref st) = storage {
                let cp = job.checkpoint_snapshot().await;
                let st_clone = Arc::clone(st);
                let _ = tokio::task::spawn_blocking(move || st_clone.save_checkpoint(&cp)).await;
            }

            let final_progress = job.progress().await;
            let _ = job.events_tx.send(ScanEvent::Done(final_progress.clone()));
            job.finished_notify.notify_waiters();

            if final_status == ScanStatus::Completed {
                let notify_cfg = manager_config.read().await.notifications.clone();
                let results_snapshot = job.results().await;
                let hit_count = results_snapshot.len();
                let run_paste = notify_cfg.paste.enabled
                    && notify_cfg.paste.auto_upload
                    && (!notify_cfg.paste.only_when_hits || hit_count > 0);
                let run_telegram = notify_cfg.telegram.enabled
                    && notify_cfg.telegram.auto_send
                    && (!notify_cfg.telegram.only_when_hits || hit_count > 0);

                if run_paste || run_telegram {
                    let delivery_job = Arc::clone(&job);
                    tokio::spawn(async move {
                        let records = deliver_scan_results(
                            &notify_cfg,
                            &final_progress,
                            &results_snapshot,
                            run_paste,
                            run_telegram,
                            None,
                        )
                        .await;
                        for rec in records {
                            let ch = &rec.channel;
                            let msg = &rec.message;
                            if rec.ok {
                                tracing::info!("Auto-delivery ({ch}) succeeded: {msg}");
                            } else {
                                tracing::warn!("Auto-delivery ({ch}) failed: {msg}");
                            }
                            delivery_job.record_delivery(rec).await;
                        }
                    });
                }
            }
        });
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
            return Err("cannot delete a running scan; stop it first".into());
        }
        store.jobs.remove(id);
        store.order.retain(|x| x != id);
        drop(store);

        if let Some(ref storage) = self.storage {
            let st = Arc::clone(storage);
            let scan_id = id.to_string();
            let _ = tokio::task::spawn_blocking(move || st.delete_scan(&scan_id)).await;
        }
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

    let ranges = IpRangeSet::parse(&req.ip_ranges).map_err(|e| e.to_string())?;
    let ports = parse_ports(&req.ports).map_err(|e| e.to_string())?;
    let raw_total = ranges.total_ips().saturating_mul(ports.len() as u128);
    if raw_total == 0 {
        return Err("target set is empty".into());
    }
    let total = u64::try_from(raw_total).map_err(|_| {
        format!("target count ({raw_total}) exceeds 64-bit counter capacity; narrow IP ranges")
    })?;

    let prober = Prober::new(
        &req.target_url,
        &req.user_agent,
        Duration::from_millis(req.timeout_ms),
        req.insecure_tls,
    )?;
    req.target_url = prober.target_url().to_string();

    Ok((ranges, ports, total, prober, req))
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
