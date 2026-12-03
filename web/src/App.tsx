import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { api } from "./api";
import { ConfigPanel } from "./components/ConfigPanel";
import { ResultsPanel } from "./components/ResultsPanel";
import { SettingsPage } from "./components/SettingsPage";
import { SingleProbeDrawer } from "./components/SingleProbeDrawer";
import { TelemetryPanel } from "./components/TelemetryPanel";
import { ToastStack } from "./components/Toast";
import { TopBar } from "./components/TopBar";
import type {
  AppConfig,
  DefaultsResponse,
  DeliveryRecord,
  FailedProbe,
  NotificationSettings,
  PasteSettings,
  PreviewResponse,
  ScanProgress,
  ScanResult,
  SingleProbeResponse,
  SortDir,
  SortKey,
  StreamMode,
  TelegramSettings,
  ToastItem,
} from "./types";
import { configsEqual } from "./utils";

const DEFAULT_NOTIFICATIONS: NotificationSettings = {
  telegram: {
    enabled: false,
    bot_token: "",
    chat_id: "",
    message_thread_id: "",
    api_base_url: "https://api.telegram.org",
    auto_send: true,
    send_as_file: true,
    only_when_hits: true,
    format: "txt",
  },
  paste: {
    enabled: false,
    provider: "paste_rs",
    custom_url: "",
    expiry_days: 7,
    auto_upload: true,
    only_when_hits: true,
    format: "txt",
  },
};

const INITIAL_CONFIG: AppConfig = {
  target_url: "https://crypto.cloudflare.com/cdn-cgi/trace",
  ip_ranges: "",
  ports: "",
  concurrency: 128,
  timeout_ms: 3000,
  user_agent: "Mozilla/5.0 (compatible; CustomScanner/0.1)",
  insecure_tls: false,
  record_failures: false,
  notifications: DEFAULT_NOTIFICATIONS,
};

function mergeNotifications(raw?: NotificationSettings | null): NotificationSettings {
  return {
    telegram: {
      ...DEFAULT_NOTIFICATIONS.telegram,
      ...(raw?.telegram ?? {}),
    },
    paste: {
      ...DEFAULT_NOTIFICATIONS.paste,
      ...(raw?.paste ?? {}),
    },
  };
}

function notificationsEqual(a: NotificationSettings | null, b: NotificationSettings): boolean {
  if (!a) return false;
  return JSON.stringify(a) === JSON.stringify(b);
}

function parseEndpointString(endpoint: string): { ip: string; port: string } {
  const trimmed = endpoint.trim();
  if (trimmed.startsWith("[")) {
    const endBracket = trimmed.indexOf("]");
    if (endBracket !== -1) {
      const ip = trimmed.slice(1, endBracket);
      const rest = trimmed.slice(endBracket + 1);
      const port = rest.startsWith(":") ? rest.slice(1) : "443";
      return { ip, port };
    }
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon !== -1 && trimmed.indexOf(":") === lastColon) {
    return { ip: trimmed.slice(0, lastColon), port: trimmed.slice(lastColon + 1) };
  }
  return { ip: trimmed, port: "443" };
}

function getInitialTheme(): "light" | "dark" {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.dataset.theme;
    if (attr === "dark" || attr === "light") return attr;
  }
  return "light";
}

function getInitialView(): "scanner" | "settings" {
  if (typeof window !== "undefined" && window.location.hash === "#settings") {
    return "settings";
  }
  return "scanner";
}

export function App() {
  const [activeView, setActiveView] = useState<"scanner" | "settings">(getInitialView);
  const [theme, setTheme] = useState<"light" | "dark">(getInitialTheme);
  const [defaults, setDefaults] = useState<DefaultsResponse | null>(null);
  const [config, setConfig] = useState<AppConfig>(INITIAL_CONFIG);
  const [savedConfig, setSavedConfig] = useState<AppConfig | null>(null);
  const [notifications, setNotifications] = useState<NotificationSettings>(DEFAULT_NOTIFICATIONS);
  const [savedNotifications, setSavedNotifications] = useState<NotificationSettings | null>(null);
  const [configPath, setConfigPath] = useState<string | null>(null);
  const [persistent, setPersistent] = useState(false);

  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [scans, setScans] = useState<ScanProgress[]>([]);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [activeProgress, setActiveProgress] = useState<ScanProgress | null>(null);
  const [streamMode, setStreamMode] = useState<StreamMode>("Standby");
  const [rateHistory, setRateHistory] = useState<number[]>([]);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [recentFailures, setRecentFailures] = useState<FailedProbe[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryRecord[]>([]);

  const [activeTab, setActiveTab] = useState<"hits" | "errors">("hits");
  const [filterQuery, setFilterQuery] = useState("");
  const [filterColo, setFilterColo] = useState("");
  const [filterPort, setFilterPort] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("latency_ms");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const [page, setPage] = useState(1);
  const [selectedEndpoint, setSelectedEndpoint] = useState<string | null>(null);

  const [isStarting, setIsStarting] = useState(false);
  const [isSavingConfig, setIsSavingConfig] = useState(false);
  const [isResettingConfig, setIsResettingConfig] = useState(false);
  const [isResuming, setIsResuming] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [pushingChannel, setPushingChannel] = useState<"telegram" | "paste" | null>(null);

  const [isSavingSettings, setIsSavingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [testingTelegram, setTestingTelegram] = useState(false);
  const [testingPaste, setTestingPaste] = useState(false);
  const [telegramTestResult, setTelegramTestResult] = useState<{
    ok: boolean;
    message: string;
    delivery?: DeliveryRecord;
  } | null>(null);
  const [pasteTestResult, setPasteTestResult] = useState<{
    ok: boolean;
    message: string;
    delivery?: DeliveryRecord;
  } | null>(null);

  const [probeOpen, setProbeOpen] = useState(false);
  const [probeIp, setProbeIp] = useState("");
  const [probePort, setProbePort] = useState("443");
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeResult, setProbeResult] = useState<SingleProbeResponse | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const targetInputRef = useRef<HTMLInputElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const seenEndpointsRef = useRef<Set<string>>(new Set());
  const hitQueueRef = useRef<ScanResult[]>([]);
  const hitFlushRafRef = useRef<number | null>(null);
  const attachGenRef = useRef(0);
  const activeStatusRef = useRef<string | null>(null);
  const toastSeqRef = useRef(0);
  const configRef = useRef(config);
  configRef.current = config;
  const notificationsRef = useRef(notifications);
  notificationsRef.current = notifications;
  const savedNotificationsRef = useRef(savedNotifications);
  savedNotificationsRef.current = savedNotifications;

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("cs-theme", theme);
    } catch {
      // ignore storage failures
    }
  }, [theme]);

  useEffect(() => {
    const onHashChange = () => {
      setActiveView(window.location.hash === "#settings" ? "settings" : "scanner");
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigateView = useCallback((view: "scanner" | "settings") => {
    setActiveView(view);
    const nextHash = view === "settings" ? "#settings" : "";
    if (window.location.hash !== nextHash) {
      window.history.replaceState(null, "", nextHash || window.location.pathname + window.location.search);
    }
  }, []);

  const notify = useCallback((message: string, tone: ToastItem["tone"] = "info") => {
    const id = ++toastSeqRef.current;
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const closeStreams = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (hitFlushRafRef.current !== null) {
      window.cancelAnimationFrame(hitFlushRafRef.current);
      hitFlushRafRef.current = null;
    }
    hitQueueRef.current = [];
  }, []);

  const pushRateSample = useCallback((rate: number) => {
    if (!Number.isFinite(rate)) return;
    setRateHistory((prev) => {
      const next = [...prev, rate];
      return next.length > 32 ? next.slice(next.length - 32) : next;
    });
  }, []);

  const replaceResults = useCallback((list: ScanResult[]) => {
    const seen = new Set<string>();
    const deduped: ScanResult[] = [];
    for (const item of list) {
      if (!seen.has(item.endpoint)) {
        seen.add(item.endpoint);
        deduped.push(item);
      }
    }
    seenEndpointsRef.current = seen;
    hitQueueRef.current = [];
    setResults(deduped);
  }, []);

  const enqueueHit = useCallback((hit: ScanResult) => {
    if (seenEndpointsRef.current.has(hit.endpoint)) return;
    seenEndpointsRef.current.add(hit.endpoint);
    hitQueueRef.current.push(hit);

    if (hitFlushRafRef.current === null) {
      hitFlushRafRef.current = window.requestAnimationFrame(() => {
        hitFlushRafRef.current = null;
        const batch = hitQueueRef.current;
        if (batch.length === 0) return;
        hitQueueRef.current = [];
        setResults((prev) => [...prev, ...batch]);
      });
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      const data = await api.listScans();
      setScans(data.scans || []);
      return data.scans || [];
    } catch {
      return null;
    }
  }, []);

  const fetchScanDetail = useCallback(
    async (scanId: string, includeResults: boolean, expectedGen?: number) => {
      const detail = await api.getScan(scanId);
      if (expectedGen !== undefined && attachGenRef.current !== expectedGen) {
        return null;
      }
      activeStatusRef.current = detail.progress.status;
      setActiveProgress(detail.progress);
      setRecentFailures(detail.recent_failures || []);
      setDeliveries(detail.deliveries || []);
      pushRateSample(detail.progress.rate_per_sec);

      if (includeResults) {
        const resData = await api.getScanResults(scanId);
        if (expectedGen !== undefined && attachGenRef.current !== expectedGen) {
          return null;
        }
        replaceResults(resData.results || []);
      }
      return detail;
    },
    [pushRateSample, replaceResults]
  );

  const attachToScan = useCallback(
    (scanId: string) => {
      closeStreams();
      const gen = ++attachGenRef.current;
      activeStatusRef.current = null;

      setActiveScanId(scanId);
      setSelectedEndpoint(null);
      setDeliveries([]);
      setPage(1);
      setRateHistory([]);
      setStreamMode("SSE Live");

      fetchScanDetail(scanId, false, gen).catch(() => {});

      const es = new EventSource(`/api/scans/${encodeURIComponent(scanId)}/events`);
      eventSourceRef.current = es;

      es.addEventListener("snapshot", (ev: MessageEvent<string>) => {
        if (attachGenRef.current !== gen) return;
        try {
          const parsed = JSON.parse(ev.data) as {
            data?: { progress: ScanProgress; results?: ScanResult[] };
          };
          if (!parsed.data) return;
          const { progress, results: snapResults } = parsed.data;
          activeStatusRef.current = progress.status;
          setActiveProgress(progress);
          pushRateSample(progress.rate_per_sec);
          replaceResults(snapResults || []);

          if (progress.status !== "running") {
            es.close();
            if (eventSourceRef.current === es) eventSourceRef.current = null;
            setStreamMode(progress.resumable ? "Checkpointed" : "Completed");
            refreshHistory();
          }
        } catch {
          // ignore malformed SSE frame
        }
      });

      es.addEventListener("progress", (ev: MessageEvent<string>) => {
        if (attachGenRef.current !== gen) return;
        try {
          const parsed = JSON.parse(ev.data) as { data?: ScanProgress };
          if (!parsed.data) return;
          activeStatusRef.current = parsed.data.status;
          setActiveProgress(parsed.data);
          pushRateSample(parsed.data.rate_per_sec);
        } catch {
          // ignore
        }
      });

      es.addEventListener("hit", (ev: MessageEvent<string>) => {
        if (attachGenRef.current !== gen) return;
        try {
          const parsed = JSON.parse(ev.data) as { data?: ScanResult };
          if (parsed.data) enqueueHit(parsed.data);
        } catch {
          // ignore
        }
      });

      es.addEventListener("delivery", (ev: MessageEvent<string>) => {
        if (attachGenRef.current !== gen) return;
        try {
          const parsed = JSON.parse(ev.data) as { data?: DeliveryRecord };
          if (parsed.data) {
            const rec = parsed.data;
            setDeliveries((prev) => [...prev.slice(-19), rec]);
            notify(rec.message, rec.ok ? "success" : "error");
          }
        } catch {
          // ignore
        }
      });

      es.addEventListener("done", (ev: MessageEvent<string>) => {
        if (attachGenRef.current !== gen) return;
        try {
          const parsed = JSON.parse(ev.data) as { data?: ScanProgress };
          if (parsed.data) {
            activeStatusRef.current = parsed.data.status;
            setActiveProgress(parsed.data);
            pushRateSample(parsed.data.rate_per_sec);
          }
        } catch {
          // ignore
        }
        closeStreams();
        setStreamMode("Finished");
        fetchScanDetail(scanId, true, gen).catch(() => {});
        refreshHistory();

        // Check once shortly after completion in case async auto-delivery finishes after SSE closes
        const n = savedNotificationsRef.current ?? notificationsRef.current;
        if ((n.paste.enabled && n.paste.auto_upload) || (n.telegram.enabled && n.telegram.auto_send)) {
          window.setTimeout(() => {
            if (attachGenRef.current === gen) {
              fetchScanDetail(scanId, false, gen).catch(() => {});
            }
          }, 2200);
        }
      });

      es.onerror = () => {
        if (attachGenRef.current !== gen) return;
        if (activeStatusRef.current && activeStatusRef.current !== "running") {
          closeStreams();
          setStreamMode("Finished");
          return;
        }
        es.close();
        if (eventSourceRef.current === es) eventSourceRef.current = null;
        setStreamMode("Polling");

        if (pollTimerRef.current === null) {
          pollTimerRef.current = window.setInterval(async () => {
            if (attachGenRef.current !== gen) return;
            try {
              const detail = await fetchScanDetail(scanId, true, gen);
              if (detail && detail.progress.status !== "running") {
                closeStreams();
                setStreamMode(detail.progress.resumable ? "Checkpointed" : "Finished");
                refreshHistory();
              }
            } catch {
              // continue polling until user switches scan
            }
          }, 1000);
        }
      };
    },
    [closeStreams, enqueueHit, fetchScanDetail, notify, pushRateSample, refreshHistory, replaceResults]
  );

  // Initial load
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [defs, cfgResp] = await Promise.all([api.getDefaults(), api.getConfig()]);
        if (cancelled) return;
        setDefaults(defs);
        setConfigPath(cfgResp.config_path);
        setPersistent(cfgResp.persistent);
        const mergedNotif = mergeNotifications(cfgResp.config.notifications);
        const normalizedCfg: AppConfig = { ...cfgResp.config, notifications: mergedNotif };
        setConfig(normalizedCfg);
        setSavedConfig(normalizedCfg);
        setNotifications(mergedNotif);
        setSavedNotifications(mergedNotif);

        const list = await refreshHistory();
        if (cancelled) return;
        if (list && list.length > 0) {
          attachToScan(list[0].id);
        }
      } catch (err) {
        if (!cancelled) {
          setFormError(`Failed to initialize UI: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    })();

    return () => {
      cancelled = true;
      closeStreams();
    };
  }, [attachToScan, closeStreams, refreshHistory]);

  // Debounced live target preview
  useEffect(() => {
    const ipRanges = config.ip_ranges.trim();
    const ports = config.ports.trim();
    const targetUrl = config.target_url.trim();

    if (!ipRanges || !ports) {
      setPreview(null);
      setPreviewError(null);
      setPreviewLoading(false);
      return;
    }

    const controller = new AbortController();
    setPreviewLoading(true);

    const timer = window.setTimeout(async () => {
      try {
        const data = await api.previewTargets(
          { target_url: targetUrl, ip_ranges: ipRanges, ports },
          controller.signal
        );
        setPreview(data);
        setPreviewError(null);
      } catch (err) {
        if (controller.signal.aborted) return;
        setPreview(null);
        setPreviewError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!controller.signal.aborted) {
          setPreviewLoading(false);
        }
      }
    }, 220);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [config.target_url, config.ip_ranges, config.ports]);

  const handleFieldChange = useCallback(<K extends keyof AppConfig>(key: K, value: AppConfig[K]) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
  }, []);

  const handleChangeTelegram = useCallback(
    <K extends keyof TelegramSettings>(key: K, value: TelegramSettings[K]) => {
      setNotifications((prev) => ({
        ...prev,
        telegram: { ...prev.telegram, [key]: value },
      }));
    },
    []
  );

  const handleChangePaste = useCallback(
    <K extends keyof PasteSettings>(key: K, value: PasteSettings[K]) => {
      setNotifications((prev) => ({
        ...prev,
        paste: { ...prev.paste, [key]: value },
      }));
    },
    []
  );

  const handleApplyPreset = useCallback(
    (kind: "default" | "cfv4" | "cfv6" | "clear") => {
      setFormError(null);
      setConfig((prev) => {
        if (kind === "default") {
          return {
            ...prev,
            ip_ranges: defaults?.default_ip_ranges ?? prev.ip_ranges,
            ports: defaults?.default_ports ?? prev.ports,
          };
        }
        if (kind === "cfv4") {
          return {
            ...prev,
            ip_ranges: "104.18.6.137, 104.18.7.137, 104.16.132.229",
            ports: "443, 8443, 2053",
          };
        }
        if (kind === "cfv6") {
          return {
            ...prev,
            ip_ranges: "2606:4700:4700::1111, 2606:4700:4700::1001",
            ports: "443, 8443",
          };
        }
        return { ...prev, ip_ranges: "", ports: "" };
      });
    },
    [defaults]
  );

  const handleStartScan = useCallback(async () => {
    setFormError(null);
    setIsStarting(true);
    try {
      const current = configRef.current;
      const payload: AppConfig = {
        target_url: current.target_url.trim(),
        ip_ranges: current.ip_ranges,
        ports: current.ports,
        concurrency: Number(current.concurrency) || 128,
        timeout_ms: Number(current.timeout_ms) || 3000,
        user_agent: current.user_agent.trim(),
        insecure_tls: Boolean(current.insecure_tls),
        record_failures: Boolean(current.record_failures),
      };
      const created = await api.createScan(payload);
      replaceResults([]);
      setRecentFailures([]);
      setDeliveries([]);
      setActiveProgress(created.progress);
      await refreshHistory();
      attachToScan(created.progress.id);
      notify(`Started scan #${created.progress.id}`, "success");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsStarting(false);
    }
  }, [attachToScan, notify, refreshHistory, replaceResults]);

  const handleStopScan = useCallback(async () => {
    if (!activeScanId) return;
    try {
      await api.cancelScan(activeScanId);
      notify(`Stopped scan #${activeScanId} (checkpoint saved)`, "warn");
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), "error");
    }
  }, [activeScanId, notify]);

  const handleResumeScan = useCallback(async () => {
    if (!activeScanId) return;
    setIsResuming(true);
    try {
      const resumed = await api.resumeScan(activeScanId);
      setActiveProgress(resumed.progress);
      await refreshHistory();
      attachToScan(resumed.progress.id);
      notify(`Resumed scan #${resumed.progress.id}`, "success");
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setIsResuming(false);
    }
  }, [activeScanId, attachToScan, notify, refreshHistory]);

  const handleRefreshScan = useCallback(async () => {
    if (!activeScanId) return;
    setIsRefreshing(true);
    try {
      await fetchScanDetail(activeScanId, true);
      await refreshHistory();
      notify("Progress refreshed", "info");
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setIsRefreshing(false);
    }
  }, [activeScanId, fetchScanDetail, notify, refreshHistory]);

  const handleDeleteScan = useCallback(async () => {
    if (!activeScanId) return;
    const deletingId = activeScanId;
    try {
      await api.deleteScan(deletingId);
      closeStreams();
      setActiveScanId(null);
      setActiveProgress(null);
      setStreamMode("Standby");
      setRateHistory([]);
      replaceResults([]);
      setRecentFailures([]);
      setDeliveries([]);
      setSelectedEndpoint(null);

      const list = await refreshHistory();
      if (list && list.length > 0) {
        attachToScan(list[0].id);
      }
      notify(`Deleted scan #${deletingId}`, "info");
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), "error");
    }
  }, [activeScanId, attachToScan, closeStreams, notify, refreshHistory, replaceResults]);

  const handleSaveConfig = useCallback(async () => {
    setFormError(null);
    setIsSavingConfig(true);
    try {
      const current = configRef.current;
      const res = await api.saveConfig({
        ...current,
        target_url: current.target_url.trim(),
        user_agent: current.user_agent.trim(),
        concurrency: Number(current.concurrency) || 128,
        timeout_ms: Number(current.timeout_ms) || 3000,
        notifications: savedNotificationsRef.current ?? notificationsRef.current,
      });
      const mergedNotif = mergeNotifications(res.config.notifications);
      const nextCfg: AppConfig = { ...res.config, notifications: mergedNotif };
      setConfig(nextCfg);
      setSavedConfig(nextCfg);
      notify("Config saved to disk", "success");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsSavingConfig(false);
    }
  }, [notify]);

  const handleResetConfig = useCallback(async () => {
    setFormError(null);
    setIsResettingConfig(true);
    try {
      const res = await api.resetConfig();
      const mergedNotif = mergeNotifications(res.config.notifications);
      const nextCfg: AppConfig = { ...res.config, notifications: mergedNotif };
      setConfig(nextCfg);
      setSavedConfig(nextCfg);
      setNotifications(mergedNotif);
      setSavedNotifications(mergedNotif);
      notify("Config reset to defaults", "info");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsResettingConfig(false);
    }
  }, [notify]);

  const handleSaveNotifications = useCallback(async () => {
    setSettingsError(null);
    setIsSavingSettings(true);
    try {
      const current = notificationsRef.current;
      const res = await api.saveNotificationSettings({
        telegram: {
          ...current.telegram,
          bot_token: current.telegram.bot_token.trim(),
          chat_id: current.telegram.chat_id.trim(),
          message_thread_id: current.telegram.message_thread_id.trim(),
          api_base_url: current.telegram.api_base_url.trim(),
        },
        paste: {
          ...current.paste,
          custom_url: current.paste.custom_url.trim(),
          expiry_days: Number(current.paste.expiry_days) || 7,
        },
      });
      const saved = mergeNotifications(res.notifications);
      setNotifications(saved);
      setSavedNotifications(saved);
      setConfig((prev) => ({ ...prev, notifications: saved }));
      setSavedConfig((prev) => (prev ? { ...prev, notifications: saved } : prev));
      notify("Delivery settings saved", "success");
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsSavingSettings(false);
    }
  }, [notify]);

  const handleResetNotifications = useCallback(() => {
    setSettingsError(null);
    setTelegramTestResult(null);
    setPasteTestResult(null);
    setNotifications(mergeNotifications(DEFAULT_NOTIFICATIONS));
    notify("Reset draft delivery settings (click Save to persist)", "info");
  }, [notify]);

  const handleTestTelegram = useCallback(async () => {
    setTestingTelegram(true);
    setTelegramTestResult(null);
    try {
      const tg = notificationsRef.current.telegram;
      const res = await api.testTelegram({
        ...tg,
        bot_token: tg.bot_token.trim(),
        chat_id: tg.chat_id.trim(),
        message_thread_id: tg.message_thread_id.trim(),
        api_base_url: tg.api_base_url.trim(),
      });
      setTelegramTestResult({
        ok: true,
        message: res.delivery.message,
        delivery: res.delivery,
      });
      notify("Telegram test message sent", "success");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setTelegramTestResult({ ok: false, message: msg });
      notify(msg, "error");
    } finally {
      setTestingTelegram(false);
    }
  }, [notify]);

  const handleTestPaste = useCallback(async () => {
    setTestingPaste(true);
    setPasteTestResult(null);
    try {
      const p = notificationsRef.current.paste;
      const res = await api.testPaste({
        ...p,
        custom_url: p.custom_url.trim(),
        expiry_days: Number(p.expiry_days) || 7,
      });
      setPasteTestResult({
        ok: true,
        message: res.delivery.message,
        delivery: res.delivery,
      });
      notify("Temporary paste test succeeded", "success");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPasteTestResult({ ok: false, message: msg });
      notify(msg, "error");
    } finally {
      setTestingPaste(false);
    }
  }, [notify]);

  const handlePushScan = useCallback(
    async (channel: "telegram" | "paste") => {
      if (!activeScanId) return;
      const draft = notificationsRef.current;

      if (
        channel === "telegram" &&
        (!draft.telegram.bot_token.trim() || !draft.telegram.chat_id.trim())
      ) {
        notify("Configure Telegram Bot token & chat ID in Settings first", "warn");
        navigateView("settings");
        return;
      }
      if (
        channel === "paste" &&
        draft.paste.provider === "custom" &&
        !draft.paste.custom_url.trim()
      ) {
        notify("Configure your custom paste URL in Settings first", "warn");
        navigateView("settings");
        return;
      }

      setPushingChannel(channel);
      try {
        if (!notificationsEqual(savedNotificationsRef.current, draft)) {
          const savedRes = await api.saveNotificationSettings({
            telegram: {
              ...draft.telegram,
              bot_token: draft.telegram.bot_token.trim(),
              chat_id: draft.telegram.chat_id.trim(),
              message_thread_id: draft.telegram.message_thread_id.trim(),
              api_base_url: draft.telegram.api_base_url.trim(),
            },
            paste: {
              ...draft.paste,
              custom_url: draft.paste.custom_url.trim(),
              expiry_days: Number(draft.paste.expiry_days) || 7,
            },
          });
          const normalized = mergeNotifications(savedRes.notifications);
          setNotifications(normalized);
          setSavedNotifications(normalized);
          setConfig((prev) => ({ ...prev, notifications: normalized }));
          setSavedConfig((prev) => (prev ? { ...prev, notifications: normalized } : prev));
        }

        const res = await api.pushScanResults(activeScanId, {
          target: channel,
          colo: filterColo || undefined,
          port: filterPort ? Number(filterPort) : undefined,
          q: filterQuery.trim() || undefined,
        });
        if (res.deliveries?.length) {
          setDeliveries((prev) => [...prev, ...res.deliveries].slice(-20));
          const last = res.deliveries[res.deliveries.length - 1];
          notify(last.message, last.ok ? "success" : "error");
        }
      } catch (err) {
        notify(err instanceof Error ? err.message : String(err), "error");
      } finally {
        setPushingChannel(null);
      }
    },
    [activeScanId, filterColo, filterPort, filterQuery, navigateView, notify]
  );

  const executeSingleProbe = useCallback(
    async (ipVal: string, portVal: string) => {
      const ip = ipVal.trim();
      const port = Number(portVal);
      if (!ip || !port) {
        notify("Enter an IP address and port (1–65535)", "warn");
        return;
      }
      setProbeLoading(true);
      setProbeError(null);
      try {
        const current = configRef.current;
        const res = await api.singleProbe({
          target_url: current.target_url.trim(),
          ip,
          port,
          user_agent: current.user_agent.trim(),
          timeout_ms: Number(current.timeout_ms) || 3000,
          insecure_tls: Boolean(current.insecure_tls),
        });
        setProbeResult(res);
      } catch (err) {
        setProbeResult(null);
        setProbeError(err instanceof Error ? err.message : String(err));
      } finally {
        setProbeLoading(false);
      }
    },
    [notify]
  );

  const handlePickSampleEndpoint = useCallback(
    (endpoint: string) => {
      const { ip, port } = parseEndpointString(endpoint);
      setProbeOpen(true);
      setProbeIp(ip);
      setProbePort(port);
      executeSingleProbe(ip, port);
    },
    [executeSingleProbe]
  );

  const handleProbeAgain = useCallback(
    (ip: string, port: number) => {
      const portStr = String(port);
      setProbeOpen(true);
      setProbeIp(ip);
      setProbePort(portStr);
      executeSingleProbe(ip, portStr);
    },
    [executeSingleProbe]
  );

  const handleTabChange = useCallback(
    (tab: "hits" | "errors") => {
      setActiveTab(tab);
      if (tab === "errors" && activeScanId) {
        fetchScanDetail(activeScanId, false).catch(() => {});
      }
    },
    [activeScanId, fetchScanDetail]
  );

  const handleToggleSort = useCallback((key: SortKey) => {
    setSortKey((prevKey) => {
      if (prevKey === key) {
        setSortDir((d) => (d === "asc" ? "desc" : "asc"));
        return prevKey;
      }
      setSortDir("asc");
      return key;
    });
  }, []);

  const topColos = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of results) {
      const c = r.trace.colo;
      if (c) counts.set(c, (counts.get(c) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([colo, count]) => ({ colo, count }))
      .sort((a, b) => b.count - a.count || a.colo.localeCompare(b.colo));
  }, [results]);

  const activeTargetUrl =
    activeProgress?.target_url ||
    preview?.target_url ||
    config.target_url.trim() ||
    defaults?.target_url ||
    "https://crypto.cloudflare.com/cdn-cgi/trace";

  const dirty = savedConfig !== null && !configsEqual(savedConfig, config);
  const settingsDirty =
    savedNotifications !== null && !notificationsEqual(savedNotifications, notifications);
  const isRunning = activeProgress?.status === "running";
  const activeIntegrationsCount =
    (notifications.telegram.enabled ? 1 : 0) + (notifications.paste.enabled ? 1 : 0);
  const telegramConfigured = Boolean(
    (savedNotifications ?? notifications).telegram.bot_token.trim() &&
      (savedNotifications ?? notifications).telegram.chat_id.trim()
  );

  return (
    <div class="app-shell">
      <TopBar
        activeView={activeView}
        activeIntegrationsCount={activeIntegrationsCount}
        targetUrl={activeTargetUrl}
        scans={scans}
        activeScanId={activeScanId}
        status={activeProgress?.status ?? "idle"}
        theme={theme}
        onChangeView={navigateView}
        onSelectScan={(id) => {
          attachToScan(id);
          if (activeView !== "scanner") navigateView("scanner");
        }}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onFocusTarget={() => {
          targetInputRef.current?.focus();
          targetInputRef.current?.select();
        }}
      />

      {activeView === "settings" ? (
        <SettingsPage
          settings={notifications}
          configPath={configPath}
          persistent={persistent}
          dirty={settingsDirty}
          isSaving={isSavingSettings}
          saveError={settingsError}
          testingTelegram={testingTelegram}
          testingPaste={testingPaste}
          telegramTestResult={telegramTestResult}
          pasteTestResult={pasteTestResult}
          onChangeTelegram={handleChangeTelegram}
          onChangePaste={handleChangePaste}
          onSave={handleSaveNotifications}
          onReset={handleResetNotifications}
          onTestTelegram={handleTestTelegram}
          onTestPaste={handleTestPaste}
          onBackToScanner={() => navigateView("scanner")}
          onDismissError={() => setSettingsError(null)}
          onNotify={notify}
        />
      ) : (
        <main class="workspace">
          <aside class="left-rail">
            <ConfigPanel
              config={config}
              defaults={defaults}
              preview={preview}
              previewLoading={previewLoading}
              previewError={previewError}
              configPath={configPath}
              persistent={persistent}
              dirty={dirty}
              formError={formError}
              isStarting={isStarting}
              isSavingConfig={isSavingConfig}
              isResettingConfig={isResettingConfig}
              isRunning={isRunning}
              targetInputRef={targetInputRef}
              onChange={handleFieldChange}
              onApplyPreset={handleApplyPreset}
              onStartScan={handleStartScan}
              onStopScan={handleStopScan}
              onSaveConfig={handleSaveConfig}
              onResetConfig={handleResetConfig}
              onDismissError={() => setFormError(null)}
              onPickSampleEndpoint={handlePickSampleEndpoint}
            />

            <SingleProbeDrawer
              open={probeOpen}
              ip={probeIp}
              port={probePort}
              loading={probeLoading}
              result={probeResult}
              error={probeError}
              onToggleOpen={() => setProbeOpen((v) => !v)}
              onChangeIp={setProbeIp}
              onChangePort={setProbePort}
              onProbe={() => executeSingleProbe(probeIp, probePort)}
              onNotify={notify}
            />
          </aside>

          <div class="right-column">
            <TelemetryPanel
              progress={activeProgress}
              streamMode={streamMode}
              rateHistory={rateHistory}
              topColos={topColos}
              activeColoFilter={filterColo}
              isResuming={isResuming}
              isRefreshing={isRefreshing}
              onResume={handleResumeScan}
              onRefresh={handleRefreshScan}
              onDelete={handleDeleteScan}
              onSelectColo={(colo) => {
                setFilterColo(colo);
                setActiveTab("hits");
                setPage(1);
              }}
              onNotify={notify}
            />

            <ResultsPanel
              activeScanId={activeScanId}
              isRunning={isRunning}
              results={results}
              recentFailures={recentFailures}
              deliveries={deliveries}
              pushingChannel={pushingChannel}
              telegramConfigured={telegramConfigured}
              activeTab={activeTab}
              filterQuery={filterQuery}
              filterColo={filterColo}
              filterPort={filterPort}
              sortKey={sortKey}
              sortDir={sortDir}
              page={page}
              selectedEndpoint={selectedEndpoint}
              onChangeTab={handleTabChange}
              onChangeQuery={(q) => {
                setFilterQuery(q);
                setPage(1);
              }}
              onChangeColo={(c) => {
                setFilterColo(c);
                setPage(1);
              }}
              onChangePort={(p) => {
                setFilterPort(p);
                setPage(1);
              }}
              onClearFilters={() => {
                setFilterQuery("");
                setFilterColo("");
                setFilterPort("");
                setPage(1);
              }}
              onToggleSort={handleToggleSort}
              onChangePage={setPage}
              onSelectEndpoint={setSelectedEndpoint}
              onProbeEndpoint={handleProbeAgain}
              onPushTelegram={() => handlePushScan("telegram")}
              onPushPaste={() => handlePushScan("paste")}
              onNotify={notify}
            />
          </div>
        </main>
      )}

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
