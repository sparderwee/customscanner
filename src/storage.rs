use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use http::HeaderValue;
use serde::{Deserialize, Serialize};

use crate::ip_range::{DEFAULT_IP_RANGES, DEFAULT_PORTS, IpRangeSet, parse_ports};
use crate::notify::NotificationSettings;
use crate::probe::{DEFAULT_USER_AGENT, TARGET_URL, TargetUrl};
use crate::scanner::{
    DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT_MS, ErrorBreakdown, MAX_CONCURRENCY, MAX_TIMEOUT_MS,
    MIN_TIMEOUT_MS, ScanRequest, ScanResult, ScanStatus,
};

pub const DEFAULT_DATA_DIR: &str = "customscanner-data";
const CHECKPOINT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppConfig {
    #[serde(default = "default_target_url")]
    pub target_url: String,
    #[serde(default = "default_ip_ranges")]
    pub ip_ranges: String,
    #[serde(default = "default_ports")]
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
    #[serde(default)]
    pub notifications: NotificationSettings,
}

fn default_target_url() -> String {
    TARGET_URL.to_string()
}

fn default_ip_ranges() -> String {
    DEFAULT_IP_RANGES.to_string()
}

fn default_ports() -> String {
    DEFAULT_PORTS.to_string()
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

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            target_url: default_target_url(),
            ip_ranges: default_ip_ranges(),
            ports: default_ports(),
            concurrency: default_concurrency(),
            timeout_ms: default_timeout_ms(),
            user_agent: default_user_agent(),
            insecure_tls: false,
            record_failures: false,
            notifications: NotificationSettings::default(),
        }
    }
}

impl AppConfig {
    pub fn from_scan_request(req: &ScanRequest) -> Self {
        Self {
            target_url: req.target_url.clone(),
            ip_ranges: req.ip_ranges.clone(),
            ports: req.ports.clone(),
            concurrency: req.concurrency,
            timeout_ms: req.timeout_ms,
            user_agent: req.user_agent.clone(),
            insecure_tls: req.insecure_tls,
            record_failures: req.record_failures,
            notifications: NotificationSettings::default(),
        }
    }

    pub fn apply_scan_request(&mut self, req: &ScanRequest) {
        self.target_url = req.target_url.clone();
        self.ip_ranges = req.ip_ranges.clone();
        self.ports = req.ports.clone();
        self.concurrency = req.concurrency;
        self.timeout_ms = req.timeout_ms;
        self.user_agent = req.user_agent.clone();
        self.insecure_tls = req.insecure_tls;
        self.record_failures = req.record_failures;
    }

    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        let parsed = TargetUrl::parse(&self.target_url)?;
        self.target_url = parsed.url;

        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(format!(
                "concurrency must be between 1 and {MAX_CONCURRENCY}"
            ));
        }
        if self.timeout_ms < MIN_TIMEOUT_MS || self.timeout_ms > MAX_TIMEOUT_MS {
            return Err(format!(
                "timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"
            ));
        }
        if self.user_agent.trim().is_empty() {
            self.user_agent = DEFAULT_USER_AGENT.to_string();
        } else {
            self.user_agent = self.user_agent.trim().to_string();
        }
        HeaderValue::from_str(&self.user_agent)
            .map_err(|e| format!("invalid User-Agent header value: {e}"))?;

        if !self.ip_ranges.trim().is_empty() {
            IpRangeSet::parse(&self.ip_ranges).map_err(|e| e.to_string())?;
        }
        if !self.ports.trim().is_empty() {
            parse_ports(&self.ports).map_err(|e| e.to_string())?;
        }
        self.notifications.validate_and_normalize()?;
        Ok(())
    }
}

/// Compact disjoint inclusive range set tracking completed target indices above
/// the contiguous committed watermark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntervalSet {
    ranges: BTreeMap<u64, u64>,
    count: u64,
}

impl IntervalSet {
    pub fn from_ranges(ranges: &[(u64, u64)]) -> Self {
        let mut set = Self::default();
        for &(s, e) in ranges {
            if s <= e {
                set.insert_range(s, e);
            }
        }
        set
    }

    pub fn insert(&mut self, value: u64) -> bool {
        let prev = self
            .ranges
            .range(..=value)
            .next_back()
            .map(|(&s, &e)| (s, e));
        if let Some((_, pe)) = prev
            && value <= pe
        {
            return false;
        }

        let next = self.ranges.range(value..).next().map(|(&s, &e)| (s, e));
        let merge_prev = prev.is_some_and(|(_, pe)| pe.checked_add(1) == Some(value));
        let merge_next = next.is_some_and(|(ns, _)| value.checked_add(1) == Some(ns));

        match (merge_prev, merge_next) {
            (true, true) => {
                let (ps, _) = prev.unwrap();
                let (ns, ne) = next.unwrap();
                self.ranges.remove(&ns);
                self.ranges.insert(ps, ne);
            }
            (true, false) => {
                let (ps, _) = prev.unwrap();
                self.ranges.insert(ps, value);
            }
            (false, true) => {
                let (ns, ne) = next.unwrap();
                self.ranges.remove(&ns);
                self.ranges.insert(value, ne);
            }
            (false, false) => {
                self.ranges.insert(value, value);
            }
        }

        self.count += 1;
        true
    }

    fn insert_range(&mut self, mut start: u64, mut end: u64) {
        let mut to_remove = Vec::new();
        let mut removed_count = 0u64;

        let search_start = start.saturating_sub(1);
        for (&s, &e) in self.ranges.range(..=end.saturating_add(1)) {
            if e < search_start {
                continue;
            }
            if s > end.saturating_add(1) {
                break;
            }
            start = start.min(s);
            end = end.max(e);
            to_remove.push(s);
            removed_count = removed_count.saturating_add((e - s).saturating_add(1));
        }
        for s in to_remove {
            self.ranges.remove(&s);
        }
        let added = (end - start).saturating_add(1);
        self.ranges.insert(start, end);
        self.count = self
            .count
            .saturating_sub(removed_count)
            .saturating_add(added);
    }

    pub fn advance_watermark(&mut self, watermark: &mut u64) {
        while let Some((&s, &e)) = self.ranges.first_key_value() {
            if s > *watermark {
                break;
            }
            self.ranges.remove(&s);
            let len = (e - s).saturating_add(1);
            self.count = self.count.saturating_sub(len);
            if e >= *watermark {
                *watermark = e.saturating_add(1);
            }
        }
    }

    pub fn next_uncompleted(&self, mut candidate: u64) -> u64 {
        loop {
            if let Some((_, &end)) = self.ranges.range(..=candidate).next_back()
                && candidate <= end
            {
                if end == u64::MAX {
                    return u64::MAX;
                }
                candidate = end + 1;
            } else {
                return candidate;
            }
        }
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn to_vec(&self) -> Vec<(u64, u64)> {
        self.ranges.iter().map(|(&s, &e)| (s, e)).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCheckpoint {
    pub version: u32,
    pub id: String,
    pub status: ScanStatus,
    pub config: ScanRequest,
    pub total_ips: String,
    pub port_count: usize,
    pub total: u64,
    pub committed_index: u64,
    pub completed_ranges: Vec<(u64, u64)>,
    pub succeeded: u64,
    pub failed: u64,
    pub elapsed_ms: u64,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
    pub updated_at_unix_ms: u64,
    pub errors: ErrorBreakdown,
}

impl ScanCheckpoint {
    pub fn current_version() -> u32 {
        CHECKPOINT_VERSION
    }
}

#[derive(Debug, Clone)]
pub struct LoadedScan {
    pub checkpoint: ScanCheckpoint,
    pub results: Vec<ScanResult>,
}

#[derive(Debug, Clone)]
pub struct Storage {
    data_dir: PathBuf,
    config_path: PathBuf,
    scans_dir: PathBuf,
}

impl Storage {
    pub fn new(data_dir: PathBuf, config_path: Option<PathBuf>) -> Result<Self, String> {
        let config_path = config_path.unwrap_or_else(|| data_dir.join("config.json"));
        let scans_dir = data_dir.join("scans");

        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("failed to create data dir '{}': {e}", data_dir.display()))?;
        fs::create_dir_all(&scans_dir)
            .map_err(|e| format!("failed to create scans dir '{}': {e}", scans_dir.display()))?;
        if let Some(parent) = config_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create config dir '{}': {e}", parent.display()))?;
        }

        Ok(Self {
            data_dir,
            config_path,
            scans_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn load_or_init_config(&self) -> Result<AppConfig, String> {
        if self.config_path.exists() {
            let content = fs::read_to_string(&self.config_path).map_err(|e| {
                format!(
                    "failed to read config file '{}': {e}",
                    self.config_path.display()
                )
            })?;
            let mut cfg: AppConfig = serde_json::from_str(&content).map_err(|e| {
                format!(
                    "failed to parse config file '{}': {e}",
                    self.config_path.display()
                )
            })?;
            cfg.validate_and_normalize()?;
            Ok(cfg)
        } else {
            let cfg = AppConfig::default();
            self.save_config(&cfg)?;
            Ok(cfg)
        }
    }

    pub fn save_config(&self, cfg: &AppConfig) -> Result<(), String> {
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| format!("failed to serialize config: {e}"))?;
        atomic_write(&self.config_path, json.as_bytes())
    }

    pub fn save_checkpoint(&self, checkpoint: &ScanCheckpoint) -> Result<(), String> {
        let dir = self.scan_dir(&checkpoint.id);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create scan dir '{}': {e}", dir.display()))?;
        let path = dir.join("checkpoint.json");
        let json = serde_json::to_string_pretty(checkpoint)
            .map_err(|e| format!("failed to serialize checkpoint: {e}"))?;
        atomic_write(&path, json.as_bytes())
    }

    pub fn append_result(&self, scan_id: &str, result: &ScanResult) -> Result<(), String> {
        let dir = self.scan_dir(scan_id);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create scan dir '{}': {e}", dir.display()))?;
        let path = dir.join("results.ndjson");
        let mut line = serde_json::to_string(result)
            .map_err(|e| format!("failed to serialize result: {e}"))?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("failed to append result to '{}': {e}", path.display()))?;
        Ok(())
    }

    pub fn load_all_scans(&self) -> Result<Vec<LoadedScan>, String> {
        if !self.scans_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.scans_dir)
            .map_err(|e| format!("failed to read '{}': {e}", self.scans_dir.display()))?;

        let mut loaded = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let cp_path = path.join("checkpoint.json");
            if !cp_path.exists() {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&cp_path) else {
                continue;
            };
            let Ok(mut checkpoint) = serde_json::from_str::<ScanCheckpoint>(&raw) else {
                continue;
            };

            // Any scan left in `running` state on disk was interrupted by a crash/restart.
            if checkpoint.status == ScanStatus::Running {
                checkpoint.status = ScanStatus::Interrupted;
                let _ = self.save_checkpoint(&checkpoint);
            }

            let results = load_results_ndjson(&path.join("results.ndjson"));
            loaded.push(LoadedScan {
                checkpoint,
                results,
            });
        }

        // Newest started scans first.
        loaded.sort_by(|a, b| {
            b.checkpoint
                .started_at_unix_ms
                .cmp(&a.checkpoint.started_at_unix_ms)
        });
        Ok(loaded)
    }

    pub fn delete_scan(&self, scan_id: &str) -> Result<(), String> {
        let dir = self.scan_dir(scan_id);
        if dir.exists() {
            fs::remove_dir_all(&dir)
                .map_err(|e| format!("failed to remove scan dir '{}': {e}", dir.display()))?;
        }
        Ok(())
    }

    fn scan_dir(&self, scan_id: &str) -> PathBuf {
        let safe_id: String = scan_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        self.scans_dir.join(safe_id)
    }
}

fn load_results_ndjson(path: &Path) -> Vec<ScanResult> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Ignore truncated trailing lines if the process crashed mid-write.
        if let Ok(item) = serde_json::from_str::<ScanResult>(trimmed)
            && seen.insert(item.endpoint.clone())
        {
            results.push(item);
        }
    }
    results
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp_name = format!(
        ".{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state")
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create '{}': {e}", tmp_path.display()))?;
        file.write_all(data)
            .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
        let _ = file.sync_all();
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        format!(
            "failed to rename '{}' to '{}': {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_set_merges_and_advances_watermark() {
        let mut set = IntervalSet::default();
        let mut wm = 0u64;

        assert!(set.insert(2));
        assert!(set.insert(4));
        assert!(set.insert(3));
        assert!(!set.insert(3));
        assert_eq!(set.to_vec(), vec![(2, 4)]);
        assert_eq!(set.len(), 3);
        assert_eq!(set.next_uncompleted(0), 0);
        assert_eq!(set.next_uncompleted(2), 5);

        set.advance_watermark(&mut wm);
        assert_eq!(wm, 0);

        assert!(set.insert(0));
        set.advance_watermark(&mut wm);
        assert_eq!(wm, 1);
        assert_eq!(set.to_vec(), vec![(2, 4)]);

        assert!(set.insert(1));
        set.advance_watermark(&mut wm);
        assert_eq!(wm, 5);
        assert!(set.is_empty());
    }

    #[test]
    fn interval_set_roundtrips_from_ranges() {
        let set = IntervalSet::from_ranges(&[(5, 8), (10, 12), (9, 9), (20, 22)]);
        assert_eq!(set.to_vec(), vec![(5, 12), (20, 22)]);
        assert_eq!(set.len(), 11);
        assert_eq!(set.next_uncompleted(5), 13);
        assert_eq!(set.next_uncompleted(13), 13);
        assert_eq!(set.next_uncompleted(21), 23);
    }

    #[test]
    fn config_persists_and_reloads() {
        let tmp = std::env::temp_dir().join(format!("customscanner-cfg-{}", uuid::Uuid::new_v4()));
        let storage = Storage::new(tmp.clone(), None).unwrap();
        let mut cfg = storage.load_or_init_config().unwrap();
        assert_eq!(cfg, AppConfig::default());

        cfg.target_url = "https://www.cloudflare.com/cdn-cgi/trace".into();
        cfg.concurrency = 64;
        cfg.user_agent = "PersistedUA/1.0".into();
        cfg.validate_and_normalize().unwrap();
        storage.save_config(&cfg).unwrap();

        let reloaded = storage.load_or_init_config().unwrap();
        assert_eq!(reloaded, cfg);

        let _ = fs::remove_dir_all(&tmp);
    }
}
