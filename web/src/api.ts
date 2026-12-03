import type {
  AppConfig,
  ConfigResponse,
  DefaultsResponse,
  DeliveryRecord,
  NotificationSettings,
  NotificationSettingsResponse,
  PasteSettings,
  PreviewResponse,
  PushScanRequest,
  PushScanResponse,
  ScanDetail,
  ScanProgress,
  ScanResultsResponse,
  ScansListResponse,
  SingleProbeRequest,
  SingleProbeResponse,
  TelegramSettings,
} from "./types";

async function requestJson<T>(url: string, options: RequestInit = {}): Promise<T> {
  const resp = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  const text = await resp.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    data = { error: text || `HTTP ${resp.status}` };
  }

  if (!resp.ok) {
    const errMsg = typeof data.error === "string" && data.error ? data.error : `Request failed with HTTP ${resp.status}`;
    throw new Error(errMsg);
  }

  return data as T;
}

export const api = {
  getDefaults: () => requestJson<DefaultsResponse>("/api/defaults"),

  getConfig: () => requestJson<ConfigResponse>("/api/config"),

  saveConfig: (config: AppConfig) =>
    requestJson<{ ok: boolean; config: AppConfig }>("/api/config", {
      method: "PUT",
      body: JSON.stringify(config),
    }),

  resetConfig: () =>
    requestJson<{ ok: boolean; config: AppConfig }>("/api/config/reset", {
      method: "POST",
    }),

  getNotificationSettings: () =>
    requestJson<NotificationSettingsResponse>("/api/settings/notifications"),

  saveNotificationSettings: (notifications: NotificationSettings) =>
    requestJson<{ ok: boolean; notifications: NotificationSettings }>(
      "/api/settings/notifications",
      {
        method: "PUT",
        body: JSON.stringify(notifications),
      }
    ),

  testTelegram: (settings: TelegramSettings) =>
    requestJson<{ ok: boolean; delivery: DeliveryRecord }>(
      "/api/settings/notifications/test-telegram",
      {
        method: "POST",
        body: JSON.stringify(settings),
      }
    ),

  testPaste: (settings: PasteSettings) =>
    requestJson<{ ok: boolean; delivery: DeliveryRecord }>(
      "/api/settings/notifications/test-paste",
      {
        method: "POST",
        body: JSON.stringify(settings),
      }
    ),

  pushScanResults: (scanId: string, payload: PushScanRequest) =>
    requestJson<PushScanResponse>(`/api/scans/${encodeURIComponent(scanId)}/push`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  previewTargets: (
    payload: { target_url: string; ip_ranges: string; ports: string },
    signal?: AbortSignal
  ) =>
    requestJson<PreviewResponse>("/api/preview", {
      method: "POST",
      body: JSON.stringify(payload),
      signal,
    }),

  singleProbe: (payload: SingleProbeRequest) =>
    requestJson<SingleProbeResponse>("/api/probe", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listScans: () => requestJson<ScansListResponse>("/api/scans"),

  createScan: (config: AppConfig) =>
    requestJson<ScanDetail>("/api/scans", {
      method: "POST",
      body: JSON.stringify(config),
    }),

  getScan: (scanId: string, signal?: AbortSignal) =>
    requestJson<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}`, { signal }),

  getScanResults: (scanId: string, signal?: AbortSignal) =>
    requestJson<ScanResultsResponse>(`/api/scans/${encodeURIComponent(scanId)}/results`, { signal }),

  cancelScan: (scanId: string) =>
    requestJson<{ ok: boolean; progress: ScanProgress }>(
      `/api/scans/${encodeURIComponent(scanId)}/cancel`,
      { method: "POST" }
    ),

  resumeScan: (scanId: string) =>
    requestJson<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}/resume`, {
      method: "POST",
    }),

  deleteScan: (scanId: string) =>
    requestJson<{ ok: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    }),

  buildExportUrl: (
    scanId: string,
    format: "json" | "csv" | "txt",
    filters: { colo?: string; port?: string; q?: string }
  ) => {
    const params = new URLSearchParams({ format });
    if (filters.colo) params.set("colo", filters.colo);
    if (filters.port) params.set("port", filters.port);
    if (filters.q?.trim()) params.set("q", filters.q.trim());
    return `/api/scans/${encodeURIComponent(scanId)}/results?${params.toString()}`;
  },
};
