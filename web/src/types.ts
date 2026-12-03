export type ScanStatus = "running" | "completed" | "cancelled" | "interrupted";

export type ExportFormat = "txt" | "csv" | "json";
export type PasteProvider = "paste_rs" | "pastes_dev" | "dpaste" | "custom";
export type PushTarget = "telegram" | "paste" | "both";

export interface TelegramSettings {
  enabled: boolean;
  bot_token: string;
  chat_id: string;
  message_thread_id: string;
  api_base_url: string;
  auto_send: boolean;
  send_as_file: boolean;
  only_when_hits: boolean;
  format: ExportFormat;
}

export interface PasteSettings {
  enabled: boolean;
  provider: PasteProvider;
  custom_url: string;
  expiry_days: number;
  auto_upload: boolean;
  only_when_hits: boolean;
  format: ExportFormat;
}

export interface NotificationSettings {
  telegram: TelegramSettings;
  paste: PasteSettings;
}

export interface DeliveryRecord {
  channel: string;
  ok: boolean;
  url: string | null;
  message: string;
  format: ExportFormat;
  hit_count: number;
  timestamp_unix_ms: number;
}

export interface NotificationSettingsResponse {
  notifications: NotificationSettings;
  config_path: string | null;
  persistent: boolean;
}

export interface PushScanRequest {
  target: PushTarget;
  format?: ExportFormat;
  colo?: string;
  port?: number;
  q?: string;
  paste?: PasteSettings;
  telegram?: TelegramSettings;
}

export interface PushScanResponse {
  ok: boolean;
  deliveries: DeliveryRecord[];
  error?: string;
}

export interface TraceFields {
  ip: string;
  colo: string;
  http: string;
  tls: string;
  sni: string;
  visit_scheme: string;
}

export interface DefaultsResponse {
  target_url: string;
  target_host: string;
  default_ip_ranges: string;
  default_ports: string;
  default_user_agent: string;
  default_concurrency: number;
  max_concurrency: number;
  default_timeout_ms: number;
  min_timeout_ms: number;
  max_timeout_ms: number;
}

export interface AppConfig {
  target_url: string;
  ip_ranges: string;
  ports: string;
  concurrency: number;
  timeout_ms: number;
  user_agent: string;
  insecure_tls: boolean;
  record_failures: boolean;
  notifications?: NotificationSettings;
}

export interface ConfigResponse {
  config: AppConfig;
  config_path: string | null;
  data_dir: string | null;
  persistent: boolean;
}

export interface PreviewResponse {
  ok: boolean;
  target_url: string;
  ipv4_count: string;
  ipv6_count: string;
  total_ips: string;
  port_count: number;
  total_targets: string;
  sample_endpoints: string[];
  error: string | null;
}

export interface SingleProbeRequest {
  target_url: string;
  ip: string;
  port: number;
  user_agent: string;
  timeout_ms: number;
  insecure_tls: boolean;
}

export interface SingleProbeResponse {
  ok: boolean;
  target_url: string;
  target_ip: string;
  port: number;
  endpoint: string;
  latency_ms: number | null;
  status_code: number | null;
  trace: TraceFields | null;
  error: string | null;
}

export interface ErrorBreakdown {
  timeout: number;
  connect: number;
  tls: number;
  http: number;
  invalid_trace: number;
}

export interface ScanProgress {
  id: string;
  status: ScanStatus;
  resumable: boolean;
  target_url: string;
  total: number;
  completed: number;
  committed_index: number;
  succeeded: number;
  failed: number;
  in_flight: number;
  percent: number;
  rate_per_sec: number;
  elapsed_ms: number;
  eta_secs: number | null;
  started_at_unix_ms: number;
  finished_at_unix_ms: number | null;
  errors: ErrorBreakdown;
}

export interface ScanResult {
  target_ip: string;
  port: number;
  endpoint: string;
  latency_ms: number;
  status_code: number;
  trace: TraceFields;
}

export interface FailedProbe {
  endpoint: string;
  kind: string;
  message: string;
}

export interface ScanDetail {
  progress: ScanProgress;
  config: AppConfig;
  total_ips: string;
  port_count: number;
  recent_failures: FailedProbe[];
  deliveries?: DeliveryRecord[];
}

export interface ScansListResponse {
  scans: ScanProgress[];
}

export interface ScanResultsResponse {
  id: string;
  total: number;
  results: ScanResult[];
}

export type StreamMode = "Standby" | "SSE Live" | "Polling" | "Checkpointed" | "Completed" | "Finished";

export type SortKey =
  | "endpoint"
  | "latency_ms"
  | "ip"
  | "colo"
  | "http"
  | "tls"
  | "sni"
  | "visit_scheme";

export type SortDir = "asc" | "desc";

export interface ToastItem {
  id: number;
  message: string;
  tone: "info" | "success" | "warn" | "error";
}
