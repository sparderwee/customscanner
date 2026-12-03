import type { RefObject } from "preact";
import type { AppConfig, DefaultsResponse, PreviewResponse } from "../types";
import { extractHost, fmtNum } from "../utils";
import { AlertIcon, CheckCircleIcon, CloseIcon, PlayIcon, SaveIcon, StopIcon } from "./Icons";

interface ConfigPanelProps {
  config: AppConfig;
  defaults: DefaultsResponse | null;
  preview: PreviewResponse | null;
  previewLoading: boolean;
  previewError: string | null;
  configPath: string | null;
  persistent: boolean;
  dirty: boolean;
  formError: string | null;
  isStarting: boolean;
  isSavingConfig: boolean;
  isResettingConfig: boolean;
  isRunning: boolean;
  targetInputRef: RefObject<HTMLInputElement>;
  onChange: <K extends keyof AppConfig>(key: K, value: AppConfig[K]) => void;
  onApplyPreset: (kind: "default" | "cfv4" | "cfv6" | "clear") => void;
  onStartScan: () => void;
  onStopScan: () => void;
  onSaveConfig: () => void;
  onResetConfig: () => void;
  onDismissError: () => void;
  onPickSampleEndpoint: (endpoint: string) => void;
}

const TARGET_PRESETS = [
  { label: "crypto.cf", url: "https://crypto.cloudflare.com/cdn-cgi/trace" },
  { label: "www.cf", url: "https://www.cloudflare.com/cdn-cgi/trace" },
];

const UA_PRESETS = [
  { label: "Default", ua: "Mozilla/5.0 (compatible; CustomScanner/0.1)" },
  {
    label: "Chrome",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
  },
  { label: "curl", ua: "curl/8.7.1" },
];

export function ConfigPanel({
  config,
  defaults,
  preview,
  previewLoading,
  previewError,
  configPath,
  persistent,
  dirty,
  formError,
  isStarting,
  isSavingConfig,
  isResettingConfig,
  isRunning,
  targetInputRef,
  onChange,
  onApplyPreset,
  onStartScan,
  onStopScan,
  onSaveConfig,
  onResetConfig,
  onDismissError,
  onPickSampleEndpoint,
}: ConfigPanelProps) {
  const sniHost = extractHost(config.target_url);
  const maxConc = defaults?.max_concurrency ?? 5000;
  const minTimeout = defaults?.min_timeout_ms ?? 100;
  const maxTimeout = defaults?.max_timeout_ms ?? 60000;

  const previewTone = previewError
    ? "err"
    : preview === null
      ? "neutral"
      : preview.ok
        ? "ok"
        : "err";

  return (
    <section class="panel config-panel" aria-label="Batch scan configuration">
      <div class="panel-header">
        <div>
          <h2>Scan Configuration</h2>
          <p class="panel-subtitle">Pin TLS SNI &amp; Host across custom IP/port ranges</p>
        </div>
        <div class="preset-row">
          <button
            type="button"
            class="btn-chip"
            onClick={() => onApplyPreset("default")}
            title="Load built-in default IP ranges and ports"
          >
            Default
          </button>
          <button
            type="button"
            class="btn-chip"
            onClick={() => onApplyPreset("cfv4")}
            title="Quick Cloudflare IPv4 sample"
          >
            CF v4
          </button>
          <button
            type="button"
            class="btn-chip"
            onClick={() => onApplyPreset("cfv6")}
            title="Quick Cloudflare IPv6 sample"
          >
            CF v6
          </button>
          <button
            type="button"
            class="btn-chip btn-chip-ghost"
            onClick={() => onApplyPreset("clear")}
          >
            Clear
          </button>
        </div>
      </div>

      <form
        class="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          onStartScan();
        }}
      >
        <div class="field">
          <div class="field-label-row">
            <label for="targetUrlInput">Target URL</label>
            <div class="inline-links">
              {TARGET_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  class="link-btn"
                  onClick={() => onChange("target_url", p.url)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
          <input
            ref={targetInputRef}
            id="targetUrlInput"
            type="text"
            spellcheck={false}
            placeholder="https://crypto.cloudflare.com/cdn-cgi/trace"
            value={config.target_url}
            onInput={(e) => onChange("target_url", e.currentTarget.value)}
          />
          <div class="field-meta">
            <span>Must start with https://</span>
            {sniHost && (
              <span class="mono sni-note" title="Derived TLS SNI and HTTP Host header">
                SNI: {sniHost}
              </span>
            )}
          </div>
        </div>

        <div class="field">
          <div class="field-label-row">
            <label for="ipRanges">IP Ranges</label>
            <span class="field-hint">IPv4 / IPv6 / CIDR / start–end</span>
          </div>
          <textarea
            id="ipRanges"
            rows={4}
            spellcheck={false}
            placeholder="45.88.194.0/24, 103.117.100.0/24–103.117.103.0/24, 2606:4700:4700::1111"
            value={config.ip_ranges}
            onInput={(e) => onChange("ip_ranges", e.currentTarget.value)}
          />
        </div>

        <div class="field">
          <div class="field-label-row">
            <label for="portsInput">Ports</label>
            <span class="field-hint">comma/space or ranges (8000-8010)</span>
          </div>
          <textarea
            id="portsInput"
            rows={2}
            spellcheck={false}
            placeholder="443, 8443, 8080, 2086..."
            value={config.ports}
            onInput={(e) => onChange("ports", e.currentTarget.value)}
          />
        </div>

        <div class={`preview-box preview-${previewTone}`} aria-live="polite">
          <div class="preview-top">
            <div class="preview-title">
              {previewTone === "ok" && <CheckCircleIcon size={14} class="tone-success" />}
              {previewTone === "err" && <AlertIcon size={14} class="tone-danger" />}
              <span>
                {previewLoading
                  ? "Validating targets…"
                  : previewTone === "ok"
                    ? "Target Plan Valid"
                    : previewTone === "err"
                      ? "Validation Issue"
                      : "Target Preview"}
              </span>
            </div>
            {previewLoading && <span class="mini-spinner" aria-hidden="true" />}
          </div>

          <div class="preview-grid">
            <div class="preview-stat">
              <span class="preview-stat-label">IPv4</span>
              <strong class="mono">{preview ? fmtNum(preview.ipv4_count) : "0"}</strong>
            </div>
            <div class="preview-stat">
              <span class="preview-stat-label">IPv6</span>
              <strong class="mono">{preview ? fmtNum(preview.ipv6_count) : "0"}</strong>
            </div>
            <div class="preview-stat">
              <span class="preview-stat-label">Ports</span>
              <strong class="mono">{preview ? fmtNum(preview.port_count) : "0"}</strong>
            </div>
            <div class="preview-stat preview-stat-accent">
              <span class="preview-stat-label">Probes</span>
              <strong class="mono">{preview ? fmtNum(preview.total_targets) : "0"}</strong>
            </div>
          </div>

          {previewError ? (
            <div class="preview-msg">{previewError}</div>
          ) : preview && !preview.ok ? (
            <div class="preview-msg">{preview.error || "Invalid targets."}</div>
          ) : preview && preview.sample_endpoints.length > 0 ? (
            <div class="sample-chips">
              <span class="sample-label">Samples:</span>
              {preview.sample_endpoints.slice(0, 3).map((ep) => (
                <button
                  key={ep}
                  type="button"
                  class="sample-chip mono"
                  title={`Click to test ${ep} in Quick Single Probe`}
                  onClick={() => onPickSampleEndpoint(ep)}
                >
                  {ep}
                </button>
              ))}
            </div>
          ) : (
            <div class="preview-msg">Enter IP ranges and ports to calculate target counts.</div>
          )}
        </div>

        <div class="field-grid-2">
          <div class="field">
            <div class="field-label-row">
              <label for="concurrency">Concurrency</label>
              <span class="field-hint">1–{fmtNum(maxConc)}</span>
            </div>
            <input
              id="concurrency"
              type="number"
              min={1}
              max={maxConc}
              value={config.concurrency}
              onInput={(e) => {
                const v = Number(e.currentTarget.value);
                onChange("concurrency", Number.isFinite(v) ? v : 128);
              }}
            />
          </div>
          <div class="field">
            <div class="field-label-row">
              <label for="timeoutMs">Timeout (ms)</label>
              <span class="field-hint">
                {minTimeout}–{fmtNum(maxTimeout)}
              </span>
            </div>
            <input
              id="timeoutMs"
              type="number"
              min={minTimeout}
              max={maxTimeout}
              step={100}
              value={config.timeout_ms}
              onInput={(e) => {
                const v = Number(e.currentTarget.value);
                onChange("timeout_ms", Number.isFinite(v) ? v : 3000);
              }}
            />
          </div>
        </div>

        <div class="field">
          <div class="field-label-row">
            <label for="userAgent">User-Agent</label>
            <div class="inline-links">
              {UA_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  class="link-btn"
                  onClick={() => onChange("user_agent", p.ua)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
          <input
            id="userAgent"
            type="text"
            spellcheck={false}
            placeholder="Custom User-Agent header"
            value={config.user_agent}
            onInput={(e) => onChange("user_agent", e.currentTarget.value)}
          />
        </div>

        <div class="toggle-stack">
          <label class="toggle-row">
            <span class="toggle-text">
              <span class="toggle-title">Skip TLS cert verification</span>
              <span class="toggle-desc">Allow self-signed or mismatched certificates</span>
            </span>
            <span class="switch">
              <input
                type="checkbox"
                checked={config.insecure_tls}
                onChange={(e) => onChange("insecure_tls", e.currentTarget.checked)}
              />
              <span class="switch-slider" />
            </span>
          </label>

          <label class="toggle-row">
            <span class="toggle-text">
              <span class="toggle-title">Capture error samples</span>
              <span class="toggle-desc">Keep up to 200 recent probe failures for diagnosis</span>
            </span>
            <span class="switch">
              <input
                type="checkbox"
                checked={config.record_failures}
                onChange={(e) => onChange("record_failures", e.currentTarget.checked)}
              />
              <span class="switch-slider" />
            </span>
          </label>
        </div>

        {formError && (
          <div class="inline-alert" role="alert">
            <AlertIcon size={15} class="alert-icon" />
            <span class="alert-body">{formError}</span>
            <button
              type="button"
              class="alert-close"
              onClick={onDismissError}
              aria-label="Dismiss error"
            >
              <CloseIcon size={14} />
            </button>
          </div>
        )}

        <div class="action-row">
          <button type="submit" class="btn btn-primary" disabled={isStarting}>
            <PlayIcon size={14} />
            <span>{isStarting ? "Starting…" : "Start Scan"}</span>
          </button>
          <button
            type="button"
            class="btn btn-danger"
            disabled={!isRunning}
            onClick={onStopScan}
          >
            <StopIcon size={14} />
            <span>Stop</span>
          </button>
        </div>

        <div class="config-persist-bar">
          <div class="config-path-wrap" title={configPath ? `Config file: ${configPath}` : "In-memory config"}>
            <span class={`persist-dot ${dirty ? "dirty" : persistent ? "saved" : "memory"}`} />
            <span class="config-path mono">
              {configPath ?? "In-memory config"}
            </span>
            {dirty && <span class="dirty-badge">Unsaved</span>}
          </div>
          <div class="config-persist-actions">
            <button
              type="button"
              class="btn-chip"
              disabled={isSavingConfig}
              onClick={onSaveConfig}
            >
              <SaveIcon size={12} />
              <span>{isSavingConfig ? "Saving…" : "Save"}</span>
            </button>
            <button
              type="button"
              class="btn-chip btn-chip-ghost"
              disabled={isResettingConfig}
              onClick={onResetConfig}
            >
              Reset
            </button>
          </div>
        </div>
      </form>
    </section>
  );
}
