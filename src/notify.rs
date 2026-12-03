use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::scanner::{ScanProgress, ScanResult, format_results_csv, format_results_txt};

pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";
pub const DEFAULT_PASTE_RS_URL: &str = "https://paste.rs/";
pub const DEFAULT_PASTES_DEV_URL: &str = "https://api.pastes.dev/post";
pub const DEFAULT_PASTES_DEV_VIEW_BASE: &str = "https://pastes.dev";
pub const DEFAULT_DPASTE_URL: &str = "https://dpaste.com/api/v2/";
pub const DEFAULT_PASTE_EXPIRY_DAYS: u32 = 7;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const TELEGRAM_MAX_MESSAGE_CHARS: usize = 3900;
const TELEGRAM_MAX_CAPTION_CHARS: usize = 980;
const NOTIFY_USER_AGENT: &str = "CustomScanner/0.1";
const TEST_CSV_SAMPLE: &str = "\
endpoint,target_ip,port,latency_ms,status_code,ip,colo,http,tls,sni,visit_scheme
104.18.6.137:443,104.18.6.137,443,38,200,203.0.113.42,SJC,http/2,TLSv1.3,plaintext,https
";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    #[default]
    Txt,
    Csv,
    Json,
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Txt => "text/plain; charset=utf-8",
            Self::Csv => "text/csv; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
        }
    }

    fn dpaste_syntax(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Txt | Self::Csv => "text",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelegramSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub message_thread_id: String,
    #[serde(default = "default_telegram_api_base")]
    pub api_base_url: String,
    #[serde(default = "default_true")]
    pub auto_send: bool,
    #[serde(default = "default_true")]
    pub send_as_file: bool,
    #[serde(default = "default_true")]
    pub only_when_hits: bool,
    #[serde(default)]
    pub format: ExportFormat,
}

impl Default for TelegramSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            chat_id: String::new(),
            message_thread_id: String::new(),
            api_base_url: default_telegram_api_base(),
            auto_send: true,
            send_as_file: true,
            only_when_hits: true,
            format: ExportFormat::Txt,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PasteProvider {
    #[default]
    PasteRs,
    PastesDev,
    Dpaste,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasteSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: PasteProvider,
    #[serde(default)]
    pub custom_url: String,
    #[serde(default = "default_paste_expiry_days")]
    pub expiry_days: u32,
    #[serde(default = "default_true")]
    pub auto_upload: bool,
    #[serde(default = "default_true")]
    pub only_when_hits: bool,
    #[serde(default)]
    pub format: ExportFormat,
}

impl Default for PasteSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: PasteProvider::PasteRs,
            custom_url: String::new(),
            expiry_days: DEFAULT_PASTE_EXPIRY_DAYS,
            auto_upload: true,
            only_when_hits: true,
            format: ExportFormat::Txt,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationSettings {
    #[serde(default)]
    pub telegram: TelegramSettings,
    #[serde(default)]
    pub paste: PasteSettings,
}

impl NotificationSettings {
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        self.telegram.validate_and_normalize()?;
        self.paste.validate_and_normalize()?;
        Ok(())
    }
}

impl TelegramSettings {
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        self.bot_token = self.bot_token.trim().to_string();
        self.chat_id = self.chat_id.trim().to_string();
        self.message_thread_id = self.message_thread_id.trim().to_string();
        self.api_base_url = self.api_base_url.trim().trim_end_matches('/').to_string();
        if self.api_base_url.is_empty() {
            self.api_base_url = DEFAULT_TELEGRAM_API_BASE.to_string();
        }
        parse_http_endpoint(&self.api_base_url)
            .map_err(|e| format!("invalid Telegram API base URL: {e}"))?;

        if !self.message_thread_id.is_empty() && self.message_thread_id.parse::<i64>().is_err() {
            return Err("Telegram message_thread_id must be an integer".into());
        }
        if self.enabled {
            if self.bot_token.is_empty() {
                return Err("Telegram bot_token is required when Telegram is enabled".into());
            }
            if self.chat_id.is_empty() {
                return Err("Telegram chat_id is required when Telegram is enabled".into());
            }
        }
        Ok(())
    }

    pub fn require_credentials(&self) -> Result<(), String> {
        if self.bot_token.trim().is_empty() {
            return Err("Telegram bot token is not configured".into());
        }
        if self.chat_id.trim().is_empty() {
            return Err("Telegram chat ID is not configured".into());
        }
        if !self.message_thread_id.trim().is_empty()
            && self.message_thread_id.trim().parse::<i64>().is_err()
        {
            return Err("Telegram message_thread_id must be an integer".into());
        }
        Ok(())
    }
}

impl PasteSettings {
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        self.custom_url = self.custom_url.trim().to_string();
        if self.expiry_days == 0 {
            self.expiry_days = DEFAULT_PASTE_EXPIRY_DAYS;
        } else {
            self.expiry_days = self.expiry_days.clamp(1, 365);
        }
        if !self.custom_url.is_empty() {
            parse_http_endpoint(&self.custom_url)
                .map_err(|e| format!("invalid custom paste URL: {e}"))?;
        }
        if self.enabled && self.provider == PasteProvider::Custom && self.custom_url.is_empty() {
            return Err("custom_url is required when paste provider is set to custom".into());
        }
        Ok(())
    }

    pub fn target_endpoint(&self) -> Result<&str, String> {
        match self.provider {
            PasteProvider::PasteRs => Ok(DEFAULT_PASTE_RS_URL),
            PasteProvider::PastesDev => Ok(DEFAULT_PASTES_DEV_URL),
            PasteProvider::Dpaste => Ok(DEFAULT_DPASTE_URL),
            PasteProvider::Custom => {
                let url = self.custom_url.trim();
                if url.is_empty() {
                    Err("custom paste URL is not configured".into())
                } else {
                    Ok(url)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub channel: String,
    pub ok: bool,
    pub url: Option<String>,
    pub message: String,
    pub format: ExportFormat,
    pub hit_count: usize,
    pub timestamp_unix_ms: u64,
}

fn default_telegram_api_base() -> String {
    DEFAULT_TELEGRAM_API_BASE.to_string()
}

fn default_paste_expiry_days() -> u32 {
    DEFAULT_PASTE_EXPIRY_DAYS
}

fn default_true() -> bool {
    true
}

pub fn format_results_payload(results: &[ScanResult], format: ExportFormat) -> String {
    match format {
        ExportFormat::Txt => format_results_txt(results),
        ExportFormat::Csv => format_results_csv(results),
        ExportFormat::Json => {
            serde_json::to_string_pretty(results).unwrap_or_else(|_| "[]".to_string())
        }
    }
}

pub async fn deliver_scan_results(
    settings: &NotificationSettings,
    progress: &ScanProgress,
    results: &[ScanResult],
    include_paste: bool,
    include_telegram: bool,
    format_override: Option<ExportFormat>,
) -> Vec<DeliveryRecord> {
    let mut records = Vec::new();
    let mut paste_url: Option<String> = None;

    if include_paste {
        let fmt = format_override.unwrap_or(settings.paste.format);
        match upload_to_paste(&settings.paste, &progress.id, results, Some(fmt)).await {
            Ok(rec) => {
                paste_url = rec.url.clone();
                records.push(rec);
            }
            Err(err) => {
                records.push(DeliveryRecord {
                    channel: "paste".into(),
                    ok: false,
                    url: None,
                    message: err,
                    format: fmt,
                    hit_count: results.len(),
                    timestamp_unix_ms: unix_now_ms(),
                });
            }
        }
    }

    if include_telegram {
        let fmt = format_override.unwrap_or(settings.telegram.format);
        match push_to_telegram(
            &settings.telegram,
            progress,
            results,
            Some(fmt),
            paste_url.as_deref(),
        )
        .await
        {
            Ok(rec) => records.push(rec),
            Err(err) => {
                records.push(DeliveryRecord {
                    channel: "telegram".into(),
                    ok: false,
                    url: None,
                    message: err,
                    format: fmt,
                    hit_count: results.len(),
                    timestamp_unix_ms: unix_now_ms(),
                });
            }
        }
    }

    records
}

pub async fn upload_to_paste(
    settings: &PasteSettings,
    scan_id: &str,
    results: &[ScanResult],
    format_override: Option<ExportFormat>,
) -> Result<DeliveryRecord, String> {
    let mut cfg = settings.clone();
    cfg.validate_and_normalize()?;
    let format = format_override.unwrap_or(cfg.format);

    let payload = if results.is_empty() {
        format!("CustomScanner scan #{scan_id}: 0 matched hits.\n")
    } else {
        format_results_payload(results, format)
    };
    let title = format!("customscanner-{scan_id}.{}", format.as_str());
    let url = upload_paste_content(&cfg, &title, &payload, format).await?;

    Ok(DeliveryRecord {
        channel: "paste".into(),
        ok: true,
        url: Some(url.clone()),
        message: format!("Uploaded {} hit(s) to {url}", results.len()),
        format,
        hit_count: results.len(),
        timestamp_unix_ms: unix_now_ms(),
    })
}

pub async fn send_test_paste(settings: &PasteSettings) -> Result<DeliveryRecord, String> {
    let mut cfg = settings.clone();
    cfg.validate_and_normalize()?;
    let fmt = cfg.format;
    let ts = unix_now_ms();
    let sample = build_test_paste_sample(fmt, ts);
    let title = format!("customscanner-test.{}", fmt.as_str());
    let url = upload_paste_content(&cfg, &title, &sample, fmt).await?;

    Ok(DeliveryRecord {
        channel: "paste".into(),
        ok: true,
        url: Some(url.clone()),
        message: format!("Test paste created: {url}"),
        format: fmt,
        hit_count: 0,
        timestamp_unix_ms: ts,
    })
}

fn build_test_paste_sample(fmt: ExportFormat, ts: u64) -> String {
    match fmt {
        ExportFormat::Txt => format!("104.18.6.137:443\n104.18.7.137:8443\n# test {ts}\n"),
        ExportFormat::Csv => TEST_CSV_SAMPLE.to_string(),
        ExportFormat::Json => {
            let val = serde_json::json!([{
                "endpoint": "104.18.6.137:443",
                "target_ip": "104.18.6.137",
                "port": 443,
                "latency_ms": 38,
                "status_code": 200,
                "test_timestamp_unix_ms": ts,
            }]);
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "[]".to_string())
        }
    }
}

async fn upload_paste_content(
    settings: &PasteSettings,
    title: &str,
    content: &str,
    format: ExportFormat,
) -> Result<String, String> {
    let endpoint = settings.target_endpoint()?;
    let is_paste_rs = settings.provider == PasteProvider::PasteRs || endpoint.contains("paste.rs");

    if is_paste_rs {
        let ct = "text/plain; charset=utf-8";
        let payload = content.as_bytes().to_vec();
        if let Ok(url) = upload_paste_once(endpoint, ct, payload.clone(), format).await {
            return Ok(url);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(url) = upload_paste_once(endpoint, ct, payload, format).await {
            return Ok(url);
        }
        // Fallback to pastes.dev when paste.rs returns 400/503 due to capacity limits.
        return upload_paste_once(
            DEFAULT_PASTES_DEV_URL,
            format.content_type(),
            content.as_bytes().to_vec(),
            format,
        )
        .await;
    }

    let (content_type, body) = match settings.provider {
        PasteProvider::PasteRs => ("text/plain; charset=utf-8", content.as_bytes().to_vec()),
        PasteProvider::PastesDev => (format.content_type(), content.as_bytes().to_vec()),
        PasteProvider::Dpaste => {
            let encoded = format!(
                "content={}&syntax={}&title={}&expiry_days={}",
                form_urlencode(content),
                form_urlencode(format.dpaste_syntax()),
                form_urlencode(title),
                settings.expiry_days.clamp(1, 365),
            );
            (
                "application/x-www-form-urlencoded; charset=utf-8",
                encoded.into_bytes(),
            )
        }
        PasteProvider::Custom => (format.content_type(), content.as_bytes().to_vec()),
    };

    upload_paste_once(endpoint, content_type, body, format).await
}

async fn upload_paste_once(
    endpoint: &str,
    content_type: &str,
    body: Vec<u8>,
    format: ExportFormat,
) -> Result<String, String> {
    let resp = send_http_post(endpoint, content_type, body).await?;
    if !(200..300).contains(&resp.status) {
        let summary = summarize_error_body(&resp.body);
        return Err(format!(
            "paste upload failed with HTTP {}: {}",
            resp.status,
            if summary.is_empty() {
                "empty response"
            } else {
                &summary
            }
        ));
    }

    extract_paste_url(endpoint, resp.location.as_deref(), &resp.body, format)
}

pub async fn push_to_telegram(
    settings: &TelegramSettings,
    progress: &ScanProgress,
    results: &[ScanResult],
    format_override: Option<ExportFormat>,
    paste_url: Option<&str>,
) -> Result<DeliveryRecord, String> {
    let mut cfg = settings.clone();
    cfg.validate_and_normalize()?;
    cfg.require_credentials()?;

    let format = format_override.unwrap_or(cfg.format);
    let summary = build_telegram_summary(progress, results, paste_url);

    if cfg.send_as_file && !results.is_empty() {
        let file_content = format_results_payload(results, format);
        let filename = format!("customscanner-{}.{}", progress.id, format.as_str());
        let caption = truncate_chars(&summary, TELEGRAM_MAX_CAPTION_CHARS);
        telegram_send_document(
            &cfg,
            &caption,
            &filename,
            format.content_type(),
            file_content.as_bytes(),
        )
        .await?;

        Ok(DeliveryRecord {
            channel: "telegram".into(),
            ok: true,
            url: paste_url.map(str::to_string),
            message: format!("Sent {} ({} hit(s)) to Telegram", filename, results.len()),
            format,
            hit_count: results.len(),
            timestamp_unix_ms: unix_now_ms(),
        })
    } else {
        let text = build_telegram_inline_message(&summary, results, format);
        telegram_send_message(&cfg, &text).await?;

        Ok(DeliveryRecord {
            channel: "telegram".into(),
            ok: true,
            url: paste_url.map(str::to_string),
            message: format!("Pushed summary ({} hit(s)) to Telegram", results.len()),
            format,
            hit_count: results.len(),
            timestamp_unix_ms: unix_now_ms(),
        })
    }
}

pub async fn send_test_telegram(settings: &TelegramSettings) -> Result<DeliveryRecord, String> {
    let mut cfg = settings.clone();
    cfg.validate_and_normalize()?;
    cfg.require_credentials()?;

    let text = "CustomScanner Telegram Bot connected.\nScan summaries and results will be pushed to this chat.";
    telegram_send_message(&cfg, text).await?;

    Ok(DeliveryRecord {
        channel: "telegram".into(),
        ok: true,
        url: None,
        message: format!("Test message sent to chat {}", cfg.chat_id),
        format: cfg.format,
        hit_count: 0,
        timestamp_unix_ms: unix_now_ms(),
    })
}

async fn telegram_send_message(settings: &TelegramSettings, text: &str) -> Result<(), String> {
    let base = &settings.api_base_url;
    let token = &settings.bot_token;
    let url = format!("{base}/bot{token}/sendMessage");
    let mut payload = serde_json::json!({
        "chat_id": settings.chat_id,
        "text": truncate_chars(text, TELEGRAM_MAX_MESSAGE_CHARS),
        "disable_web_page_preview": true,
    });
    if !settings.message_thread_id.is_empty()
        && let Ok(tid) = settings.message_thread_id.parse::<i64>()
    {
        payload["message_thread_id"] = serde_json::json!(tid);
    }

    let body = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize Telegram message: {e}"))?;
    let resp = send_http_post(&url, "application/json", body)
        .await
        .map_err(|e| sanitize_telegram_error(&e, &settings.bot_token))?;
    parse_telegram_response(&resp)
}

async fn telegram_send_document(
    settings: &TelegramSettings,
    caption: &str,
    filename: &str,
    content_type: &str,
    file_bytes: &[u8],
) -> Result<(), String> {
    let base = &settings.api_base_url;
    let token = &settings.bot_token;
    let url = format!("{base}/bot{token}/sendDocument");
    let boundary = format!("CustomScannerBoundary{}", Uuid::new_v4().simple());
    let thread_id = if settings.message_thread_id.is_empty() {
        None
    } else {
        Some(settings.message_thread_id.as_str())
    };
    let body = build_multipart_document(
        &boundary,
        &settings.chat_id,
        thread_id,
        caption,
        filename,
        content_type,
        file_bytes,
    );
    let header_ct = format!("multipart/form-data; boundary={boundary}");
    let resp = send_http_post(&url, &header_ct, body)
        .await
        .map_err(|e| sanitize_telegram_error(&e, &settings.bot_token))?;
    parse_telegram_response(&resp)
}

fn parse_telegram_response(resp: &HttpResponse) -> Result<(), String> {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&resp.body) {
        if json.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            return Ok(());
        }
        if let Some(desc) = json.get("description").and_then(serde_json::Value::as_str) {
            return Err(format!("Telegram API error (HTTP {}): {desc}", resp.status));
        }
    }
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    Err(format!(
        "Telegram API request failed with HTTP {}",
        resp.status
    ))
}

fn sanitize_telegram_error(err: &str, token: &str) -> String {
    if token.is_empty() {
        err.to_string()
    } else {
        err.replace(token, "[REDACTED]")
    }
}

fn build_telegram_summary(
    progress: &ScanProgress,
    results: &[ScanResult],
    paste_url: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "CustomScanner Scan #{}", progress.id);
    let _ = writeln!(out, "Target: {}", progress.target_url);
    let _ = writeln!(
        out,
        "Status: {:?} | Probed: {}/{} ({:.1}%)",
        progress.status, progress.completed, progress.total, progress.percent
    );
    let _ = writeln!(
        out,
        "Hits: {} | Failed: {} | Elapsed: {:.1}s",
        results.len(),
        progress.failed,
        progress.elapsed_ms as f64 / 1000.0
    );

    if !results.is_empty() {
        let mut colo_counts: HashMap<&str, usize> = HashMap::new();
        for r in results {
            *colo_counts.entry(r.trace.colo.as_str()).or_insert(0) += 1;
        }
        let mut ranked: Vec<(&str, usize)> = colo_counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let top: Vec<String> = ranked
            .into_iter()
            .take(6)
            .map(|(colo, count)| format!("{colo}({count})"))
            .collect();
        if !top.is_empty() {
            let _ = writeln!(out, "Top Colos: {}", top.join(", "));
        }
    }

    if let Some(url) = paste_url {
        let _ = writeln!(out, "Temp Paste: {url}");
    }
    out.trim_end().to_string()
}

fn build_telegram_inline_message(
    summary: &str,
    results: &[ScanResult],
    format: ExportFormat,
) -> String {
    if results.is_empty() {
        return summary.to_string();
    }

    let mut out = String::from(summary);
    out.push_str("\n\n");

    match format {
        ExportFormat::Txt => {
            let mut included = 0usize;
            for r in results {
                let line = format!("{} ({}ms, {})\n", r.endpoint, r.latency_ms, r.trace.colo);
                if out.chars().count() + line.chars().count() > TELEGRAM_MAX_MESSAGE_CHARS - 48 {
                    break;
                }
                out.push_str(&line);
                included += 1;
            }
            if included < results.len() {
                let _ = write!(out, "... (+{} more hits)", results.len() - included);
            }
        }
        ExportFormat::Csv | ExportFormat::Json => {
            let body = format_results_payload(results, format);
            let remaining = TELEGRAM_MAX_MESSAGE_CHARS.saturating_sub(out.chars().count() + 32);
            if body.chars().count() <= remaining {
                out.push_str(&body);
            } else {
                out.push_str(&truncate_chars(&body, remaining));
                let _ = write!(out, "\n... (truncated, {} total hits)", results.len());
            }
        }
    }

    out.trim_end().to_string()
}

fn build_multipart_document(
    boundary: &str,
    chat_id: &str,
    thread_id: Option<&str>,
    caption: &str,
    filename: &str,
    content_type: &str,
    file_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(file_bytes.len() + 512);
    append_multipart_field(&mut body, boundary, "chat_id", chat_id);
    if let Some(tid) = thread_id
        && !tid.is_empty()
    {
        append_multipart_field(&mut body, boundary, "message_thread_id", tid);
    }
    if !caption.is_empty() {
        append_multipart_field(&mut body, boundary, "caption", caption);
    }

    let safe_filename = filename.replace(['"', '\r', '\n'], "_");
    let header_part = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{safe_filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
    );
    body.extend_from_slice(header_part.as_bytes());
    body.extend_from_slice(file_bytes);
    body.extend_from_slice(b"\r\n");
    let footer_part = format!("--{boundary}--\r\n");
    body.extend_from_slice(footer_part.as_bytes());
    body
}

fn append_multipart_field(buf: &mut Vec<u8>, boundary: &str, name: &str, value: &str) {
    let part = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
    );
    buf.extend_from_slice(part.as_bytes());
}

fn extract_paste_url(
    endpoint: &str,
    location: Option<&str>,
    body: &str,
    format: ExportFormat,
) -> Result<String, String> {
    let trimmed = body.trim();

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
        for key in ["url", "link", "paste_url", "raw_url"] {
            if let Some(val) = json.get(key).and_then(serde_json::Value::as_str)
                && !val.trim().is_empty()
            {
                return Ok(val.trim().to_string());
            }
        }
        if let Some(id) = json.get("key").and_then(serde_json::Value::as_str)
            && !id.trim().is_empty()
        {
            let clean_id = id.trim();
            if endpoint.contains("pastes.dev") {
                return Ok(format!("{DEFAULT_PASTES_DEV_VIEW_BASE}/{clean_id}"));
            }
            let base = endpoint
                .trim_end_matches('/')
                .trim_end_matches("/post")
                .trim_end_matches("/documents");
            return Ok(format!("{base}/{clean_id}"));
        }
    }

    if let Some(loc) = location {
        let loc_trimmed = loc.trim();
        if loc_trimmed.starts_with("https://") || loc_trimmed.starts_with("http://") {
            return Ok(loc_trimmed.to_string());
        }
    }

    if let Some(line) = trimmed
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("https://") || l.starts_with("http://"))
    {
        let mut out = line.to_string();
        // On paste.rs, bare /<id> serves clean text/plain for TXT and CSV, while
        // .csv triggers forced downloads and .txt wraps content in HTML. Only append .json.
        if endpoint.contains("paste.rs")
            && format == ExportFormat::Json
            && !out.ends_with(".json")
        {
            out.push_str(".json");
        }
        return Ok(out);
    }

    if !trimmed.is_empty() {
        return Ok(truncate_chars(trimmed, 240));
    }

    Err("paste service returned an empty response with no URL".into())
}

fn summarize_error_body(raw: &str) -> String {
    let mut plain = String::with_capacity(raw.len().min(256));
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                plain.push(' ');
            }
            _ if !in_tag => plain.push(ch),
            _ => {}
        }
    }
    let collapsed = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, 160)
}

struct ParsedEndpoint {
    is_https: bool,
    connect_host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_http_endpoint(raw: &str) -> Result<ParsedEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".into());
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| format!("invalid URL '{trimmed}': {e}"))?;

    let is_https = match uri.scheme_str().map(str::to_ascii_lowercase).as_deref() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("URL must start with https:// or http://".into()),
    };

    let authority = uri
        .authority()
        .ok_or_else(|| "URL must include a hostname".to_string())?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err("URL must include a hostname".into());
    }

    let connect_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let default_port = if is_https { 443 } else { 80 };
    let port = authority.port_u16().unwrap_or(default_port);
    let host_header = if port == default_port {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    Ok(ParsedEndpoint {
        is_https,
        connect_host,
        port,
        host_header,
        path_and_query,
    })
}

struct HttpResponse {
    status: u16,
    location: Option<String>,
    body: String,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn send_http_post(
    url: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<HttpResponse, String> {
    let parsed = parse_http_endpoint(url)?;
    let fut = send_http_post_inner(parsed, content_type, body);
    let secs = HTTP_TIMEOUT.as_secs();
    tokio::time::timeout(HTTP_TIMEOUT, fut)
        .await
        .map_err(|_| format!("HTTP request timed out after {secs}s"))?
}

async fn send_http_post_inner(
    parsed: ParsedEndpoint,
    content_type: &str,
    body: Vec<u8>,
) -> Result<HttpResponse, String> {
    let host = parsed.connect_host.as_str();
    let port = parsed.port;
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("failed to connect to {host}:{port}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    if parsed.is_https {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports safe default TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let server_name = ServerName::try_from(parsed.connect_host.as_str())
            .map_err(|e| format!("invalid TLS hostname '{}': {e}", parsed.connect_host))?
            .to_owned();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;

        send_http1_over_io(
            TokioIo::new(tls_stream),
            &parsed.host_header,
            &parsed.path_and_query,
            content_type,
            body,
        )
        .await
    } else {
        send_http1_over_io(
            TokioIo::new(tcp),
            &parsed.host_header,
            &parsed.path_and_query,
            content_type,
            body,
        )
        .await
    }
}

async fn send_http1_over_io<IO>(
    io: TokioIo<IO>,
    host_header: &str,
    path_and_query: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<HttpResponse, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP handshake failed: {e}"))?;
    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let content_len = body.len();
    let req = Request::builder()
        .method(Method::POST)
        .uri(path_and_query)
        .header(
            header::HOST,
            HeaderValue::from_str(host_header).map_err(|e| format!("invalid Host header: {e}"))?,
        )
        .header(header::USER_AGENT, NOTIFY_USER_AGENT)
        .header(header::ACCEPT, "*/*")
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_str(content_type)
                .map_err(|e| format!("invalid Content-Type header: {e}"))?,
        )
        .header(header::CONTENT_LENGTH, content_len)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("failed to build HTTP request: {e}"))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("HTTP request failed: {e}"))?;

    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut incoming = resp.into_body();
    let mut buf = Vec::with_capacity(512);
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|e| format!("failed to read HTTP response body: {e}"))?;
        if let Some(data) = frame.data_ref() {
            let remaining = MAX_RESPONSE_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = data.len().min(remaining);
            buf.extend_from_slice(&data[..take]);
        }
    }

    Ok(HttpResponse {
        status,
        location,
        body: String::from_utf8_lossy(&buf).to_string(),
    })
}

fn form_urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    text.chars().take(max_chars).collect()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_notification_settings() {
        let mut defaults = NotificationSettings::default();
        assert!(defaults.validate_and_normalize().is_ok());
        assert_eq!(defaults.telegram.api_base_url, DEFAULT_TELEGRAM_API_BASE);
        assert_eq!(defaults.paste.expiry_days, DEFAULT_PASTE_EXPIRY_DAYS);

        let mut bad_tg = NotificationSettings::default();
        bad_tg.telegram.enabled = true;
        assert!(bad_tg.validate_and_normalize().is_err());

        bad_tg.telegram.bot_token = "123:abc".into();
        bad_tg.telegram.chat_id = "-10042".into();
        bad_tg.telegram.message_thread_id = "not-an-int".into();
        assert!(bad_tg.validate_and_normalize().is_err());

        bad_tg.telegram.message_thread_id = "77".into();
        assert!(bad_tg.validate_and_normalize().is_ok());

        let mut bad_paste = NotificationSettings::default();
        bad_paste.paste.enabled = true;
        bad_paste.paste.provider = PasteProvider::Custom;
        assert!(bad_paste.validate_and_normalize().is_err());

        bad_paste.paste.custom_url = "https://paste.example.test/upload".into();
        bad_paste.paste.expiry_days = 999;
        assert!(bad_paste.validate_and_normalize().is_ok());
        assert_eq!(bad_paste.paste.expiry_days, 365);
    }

    #[test]
    fn encodes_form_fields_safely() {
        assert_eq!(form_urlencode("a b+c&d=e\nf"), "a+b%2Bc%26d%3De%0Af");
    }

    #[test]
    fn builds_multipart_document_payload() {
        let bytes = build_multipart_document(
            "BOUNDARY123",
            "-100123",
            Some("42"),
            "Scan summary",
            "results.txt",
            "text/plain; charset=utf-8",
            b"104.18.6.137:443\n",
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("name=\"chat_id\"\r\n\r\n-100123\r\n"));
        assert!(text.contains("name=\"message_thread_id\"\r\n\r\n42\r\n"));
        assert!(text.contains("name=\"caption\"\r\n\r\nScan summary\r\n"));
        assert!(text.contains("filename=\"results.txt\""));
        assert!(text.contains("104.18.6.137:443\n"));
        assert!(text.ends_with("--BOUNDARY123--\r\n"));
    }

    #[test]
    fn extracts_paste_urls_across_formats() {
        let rs_txt = extract_paste_url(
            DEFAULT_PASTE_RS_URL,
            None,
            "https://paste.rs/abc12\n",
            ExportFormat::Txt,
        )
        .unwrap();
        assert_eq!(rs_txt, "https://paste.rs/abc12");

        let rs_csv = extract_paste_url(
            DEFAULT_PASTE_RS_URL,
            None,
            "https://paste.rs/abc12\n",
            ExportFormat::Csv,
        )
        .unwrap();
        assert_eq!(rs_csv, "https://paste.rs/abc12");

        let rs_json = extract_paste_url(
            DEFAULT_PASTE_RS_URL,
            None,
            "https://paste.rs/abc12\n",
            ExportFormat::Json,
        )
        .unwrap();
        assert_eq!(rs_json, "https://paste.rs/abc12.json");

        let pastes_dev = extract_paste_url(
            DEFAULT_PASTES_DEV_URL,
            Some("k9cgFCeLfa"),
            r#"{"key":"k9cgFCeLfa"}"#,
            ExportFormat::Csv,
        )
        .unwrap();
        assert_eq!(pastes_dev, "https://pastes.dev/k9cgFCeLfa");

        let dpaste = extract_paste_url(
            DEFAULT_DPASTE_URL,
            Some("https://dpaste.com/XYZ99"),
            "",
            ExportFormat::Csv,
        )
        .unwrap();
        assert_eq!(dpaste, "https://dpaste.com/XYZ99");

        let json = extract_paste_url(
            "https://paste.example.test/api",
            None,
            r#"{"url":"https://paste.example.test/p/99"}"#,
            ExportFormat::Json,
        )
        .unwrap();
        assert_eq!(json, "https://paste.example.test/p/99");
    }

    #[test]
    fn truncates_utf8_without_splitting_chars() {
        let s = "hello 🌍 world";
        assert_eq!(truncate_chars(s, 7), "hello 🌍");
    }
}
