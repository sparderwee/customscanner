import { useState } from "preact/hooks";
import type {
  DeliveryRecord,
  ExportFormat,
  NotificationSettings,
  PasteProvider,
  PasteSettings,
  TelegramSettings,
} from "../types";
import { copyText } from "../utils";
import {
  AlertIcon,
  ArrowLeftIcon,
  CheckCircleIcon,
  CloseIcon,
  CopyIcon,
  ExternalLinkIcon,
  EyeIcon,
  EyeOffIcon,
  LinkIcon,
  SaveIcon,
  SendIcon,
} from "./Icons";

interface SettingsPageProps {
  settings: NotificationSettings;
  configPath: string | null;
  persistent: boolean;
  dirty: boolean;
  isSaving: boolean;
  saveError: string | null;
  testingTelegram: boolean;
  testingPaste: boolean;
  telegramTestResult: { ok: boolean; message: string; delivery?: DeliveryRecord } | null;
  pasteTestResult: { ok: boolean; message: string; delivery?: DeliveryRecord } | null;
  onChangeTelegram: <K extends keyof TelegramSettings>(key: K, value: TelegramSettings[K]) => void;
  onChangePaste: <K extends keyof PasteSettings>(key: K, value: PasteSettings[K]) => void;
  onSave: () => void;
  onReset: () => void;
  onTestTelegram: () => void;
  onTestPaste: () => void;
  onBackToScanner: () => void;
  onDismissError: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}

const FORMAT_OPTIONS: { value: ExportFormat; label: string }[] = [
  { value: "txt", label: "TXT — IP:Port endpoint list" },
  { value: "csv", label: "CSV — Full trace table" },
  { value: "json", label: "JSON — Structured trace payload" },
];

const PASTE_PROVIDERS: { value: PasteProvider; name: string; desc: string }[] = [
  { value: "paste_rs", name: "paste.rs", desc: "Plain-text paste (auto-fallback to pastes.dev)" },
  { value: "pastes_dev", name: "pastes.dev", desc: "Cloudflare-backed paste for TXT, CSV & JSON" },
  { value: "dpaste", name: "dpaste.com", desc: "Temporary paste with configurable expiry" },
  { value: "custom", name: "Custom URL", desc: "HTTP POST to your own paste or webhook" },
];

export function SettingsPage({
  settings,
  configPath,
  persistent,
  dirty,
  isSaving,
  saveError,
  testingTelegram,
  testingPaste,
  telegramTestResult,
  pasteTestResult,
  onChangeTelegram,
  onChangePaste,
  onSave,
  onReset,
  onTestTelegram,
  onTestPaste,
  onBackToScanner,
  onDismissError,
  onNotify,
}: SettingsPageProps) {
  const [showToken, setShowToken] = useState(false);

  const { telegram, paste } = settings;

  return (
    <main class="settings-stage" aria-label="Delivery and notification settings">
      <div class="settings-hero">
        <div class="settings-hero-left">
          <button type="button" class="btn-chip" onClick={onBackToScanner}>
            <ArrowLeftIcon size={13} />
            <span>Back to Scanner</span>
          </button>
          <div>
            <h1 class="settings-title">Delivery &amp; Integration Settings</h1>
            <p class="settings-subtitle">
              Push completed or filtered scan results to a Telegram Bot or temporary online paste.
            </p>
          </div>
        </div>

        <div class="settings-hero-actions">
          <div
            class="config-path-pill"
            title={configPath ? `Persisted in ${configPath}` : "In-memory configuration"}
          >
            <span class={`persist-dot ${dirty ? "dirty" : persistent ? "saved" : "memory"}`} />
            <span class="mono">{configPath ?? "In-memory config"}</span>
            {dirty && <span class="dirty-badge">Unsaved</span>}
          </div>
          <button type="button" class="btn-chip btn-chip-ghost" onClick={onReset}>
            Reset
          </button>
          <button
            type="button"
            class="btn btn-primary settings-save-btn"
            disabled={isSaving}
            onClick={onSave}
          >
            <SaveIcon size={14} />
            <span>{isSaving ? "Saving…" : "Save Settings"}</span>
          </button>
        </div>
      </div>

      {saveError && (
        <div class="inline-alert" role="alert">
          <AlertIcon size={15} class="alert-icon" />
          <span class="alert-body">{saveError}</span>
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

      <div class="settings-grid">
        {/* Telegram Bot Card */}
        <section class="panel settings-card" aria-label="Telegram Bot configuration">
          <div class="settings-card-head">
            <div class="settings-card-brand">
              <span class="integration-icon integration-telegram">
                <SendIcon size={17} />
              </span>
              <div>
                <h2>Telegram Bot</h2>
                <p class="panel-subtitle">Send scan summaries or result files via Bot API</p>
              </div>
            </div>

            <label class="master-toggle">
              <span class={`badge ${telegram.enabled ? "badge-ok" : "badge-neutral"}`}>
                {telegram.enabled ? "Enabled" : "Disabled"}
              </span>
              <span class="switch">
                <input
                  type="checkbox"
                  checked={telegram.enabled}
                  onChange={(e) => onChangeTelegram("enabled", e.currentTarget.checked)}
                />
                <span class="switch-slider" />
              </span>
            </label>
          </div>

          <div class="form-stack">
            <div class="field">
              <div class="field-label-row">
                <label for="tgBotToken">Bot Token</label>
                <span class="field-hint">from @BotFather</span>
              </div>
              <div class="password-input-wrap">
                <input
                  id="tgBotToken"
                  type={showToken ? "text" : "password"}
                  spellcheck={false}
                  autocomplete="off"
                  placeholder="123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                  value={telegram.bot_token}
                  onInput={(e) => onChangeTelegram("bot_token", e.currentTarget.value)}
                />
                <button
                  type="button"
                  class="password-toggle"
                  onClick={() => setShowToken((v) => !v)}
                  aria-label={showToken ? "Hide bot token" : "Show bot token"}
                  title={showToken ? "Hide bot token" : "Show bot token"}
                >
                  {showToken ? <EyeOffIcon size={14} /> : <EyeIcon size={14} />}
                </button>
              </div>
            </div>

            <div class="field-grid-2">
              <div class="field">
                <div class="field-label-row">
                  <label for="tgChatId">Chat ID</label>
                  <span class="field-hint">user / group / @channel</span>
                </div>
                <input
                  id="tgChatId"
                  type="text"
                  spellcheck={false}
                  placeholder="-1001234567890"
                  value={telegram.chat_id}
                  onInput={(e) => onChangeTelegram("chat_id", e.currentTarget.value)}
                />
              </div>

              <div class="field">
                <div class="field-label-row">
                  <label for="tgThreadId">Topic Thread ID</label>
                  <span class="field-hint">optional</span>
                </div>
                <input
                  id="tgThreadId"
                  type="text"
                  spellcheck={false}
                  placeholder="e.g. 42"
                  value={telegram.message_thread_id}
                  onInput={(e) => onChangeTelegram("message_thread_id", e.currentTarget.value)}
                />
              </div>
            </div>

            <div class="field-grid-2">
              <div class="field">
                <label for="tgFormat">Result Format</label>
                <select
                  id="tgFormat"
                  value={telegram.format}
                  onChange={(e) =>
                    onChangeTelegram("format", e.currentTarget.value as ExportFormat)
                  }
                >
                  {FORMAT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div class="field">
                <div class="field-label-row">
                  <label for="tgApiBase">API Base URL</label>
                  <span class="field-hint">or custom proxy</span>
                </div>
                <input
                  id="tgApiBase"
                  type="text"
                  spellcheck={false}
                  placeholder="https://api.telegram.org"
                  value={telegram.api_base_url}
                  onInput={(e) => onChangeTelegram("api_base_url", e.currentTarget.value)}
                />
              </div>
            </div>

            <div class="toggle-stack">
              <label class="toggle-row">
                <span class="toggle-text">
                  <span class="toggle-title">Auto-push on scan completion</span>
                  <span class="toggle-desc">Automatically send results when a batch scan finishes</span>
                </span>
                <span class="switch">
                  <input
                    type="checkbox"
                    checked={telegram.auto_send}
                    onChange={(e) => onChangeTelegram("auto_send", e.currentTarget.checked)}
                  />
                  <span class="switch-slider" />
                </span>
              </label>

              <label class="toggle-row">
                <span class="toggle-text">
                  <span class="toggle-title">Send results as file attachment</span>
                  <span class="toggle-desc">
                    Uses sendDocument with scan summary caption; disable for inline text message
                  </span>
                </span>
                <span class="switch">
                  <input
                    type="checkbox"
                    checked={telegram.send_as_file}
                    onChange={(e) => onChangeTelegram("send_as_file", e.currentTarget.checked)}
                  />
                  <span class="switch-slider" />
                </span>
              </label>

              <label class="toggle-row">
                <span class="toggle-text">
                  <span class="toggle-title">Only notify when hits &gt; 0</span>
                  <span class="toggle-desc">Skip auto-push when a scan finishes with zero matches</span>
                </span>
                <span class="switch">
                  <input
                    type="checkbox"
                    checked={telegram.only_when_hits}
                    onChange={(e) => onChangeTelegram("only_when_hits", e.currentTarget.checked)}
                  />
                  <span class="switch-slider" />
                </span>
              </label>
            </div>

            {telegramTestResult && (
              <div
                class={`test-result-box ${telegramTestResult.ok ? "test-result-ok" : "test-result-err"}`}
                role="status"
              >
                {telegramTestResult.ok ? (
                  <CheckCircleIcon size={15} class="tone-success" />
                ) : (
                  <AlertIcon size={15} class="tone-danger" />
                )}
                <span class="test-result-msg">{telegramTestResult.message}</span>
              </div>
            )}

            <div class="settings-card-footer">
              <span class="field-hint">Uses current form values to test connectivity</span>
              <button
                type="button"
                class="btn btn-secondary"
                disabled={testingTelegram}
                onClick={onTestTelegram}
              >
                <SendIcon size={13} />
                <span>{testingTelegram ? "Sending…" : "Send Test Message"}</span>
              </button>
            </div>
          </div>
        </section>

        {/* Online Temporary Paste Card */}
        <section class="panel settings-card" aria-label="Online temporary paste configuration">
          <div class="settings-card-head">
            <div class="settings-card-brand">
              <span class="integration-icon integration-paste">
                <LinkIcon size={17} />
              </span>
              <div>
                <h2>Online Temporary Paste</h2>
                <p class="panel-subtitle">Upload scan results and generate a shareable link</p>
              </div>
            </div>

            <label class="master-toggle">
              <span class={`badge ${paste.enabled ? "badge-ok" : "badge-neutral"}`}>
                {paste.enabled ? "Enabled" : "Disabled"}
              </span>
              <span class="switch">
                <input
                  type="checkbox"
                  checked={paste.enabled}
                  onChange={(e) => onChangePaste("enabled", e.currentTarget.checked)}
                />
                <span class="switch-slider" />
              </span>
            </label>
          </div>

          <div class="form-stack">
            <div class="field">
              <label>Paste Service Provider</label>
              <div class="provider-grid" role="radiogroup" aria-label="Paste service provider">
                {PASTE_PROVIDERS.map((p) => {
                  const selected = paste.provider === p.value;
                  return (
                    <button
                      key={p.value}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      class={`provider-card ${selected ? "selected" : ""}`}
                      onClick={() => onChangePaste("provider", p.value)}
                    >
                      <span class="provider-name mono">{p.name}</span>
                      <span class="provider-desc">{p.desc}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {paste.provider === "custom" && (
              <div class="field">
                <div class="field-label-row">
                  <label for="pasteCustomUrl">Custom Paste Endpoint URL</label>
                  <span class="field-hint">HTTP POST raw body</span>
                </div>
                <input
                  id="pasteCustomUrl"
                  type="text"
                  spellcheck={false}
                  placeholder="https://paste.example.com/upload"
                  value={paste.custom_url}
                  onInput={(e) => onChangePaste("custom_url", e.currentTarget.value)}
                />
                <span class="field-hint">
                  Parses returned URL from plain text, Location header, or JSON (url / link / key).
                </span>
              </div>
            )}

            <div class="field-grid-2">
              <div class="field">
                <label for="pasteFormat">Paste Format</label>
                <select
                  id="pasteFormat"
                  value={paste.format}
                  onChange={(e) => onChangePaste("format", e.currentTarget.value as ExportFormat)}
                >
                  {FORMAT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              {paste.provider === "dpaste" ? (
                <div class="field">
                  <div class="field-label-row">
                    <label for="pasteExpiryDays">Expiry (days)</label>
                    <span class="field-hint">1–365</span>
                  </div>
                  <input
                    id="pasteExpiryDays"
                    type="number"
                    min={1}
                    max={365}
                    value={paste.expiry_days}
                    onInput={(e) => {
                      const v = Number(e.currentTarget.value);
                      onChangePaste("expiry_days", Number.isFinite(v) ? v : 7);
                    }}
                  />
                </div>
              ) : (
                <div class="field">
                  <label>Endpoint</label>
                  <input
                    type="text"
                    readOnly
                    value={
                      paste.provider === "paste_rs"
                        ? "https://paste.rs/"
                        : paste.provider === "pastes_dev"
                          ? "https://api.pastes.dev/post"
                          : paste.custom_url || "Enter custom URL above"
                    }
                  />
                </div>
              )}
            </div>

            <div class="toggle-stack">
              <label class="toggle-row">
                <span class="toggle-text">
                  <span class="toggle-title">Auto-upload on scan completion</span>
                  <span class="toggle-desc">
                    Creates a temporary paste when finished (and includes the link in Telegram pushes)
                  </span>
                </span>
                <span class="switch">
                  <input
                    type="checkbox"
                    checked={paste.auto_upload}
                    onChange={(e) => onChangePaste("auto_upload", e.currentTarget.checked)}
                  />
                  <span class="switch-slider" />
                </span>
              </label>

              <label class="toggle-row">
                <span class="toggle-text">
                  <span class="toggle-title">Only upload when hits &gt; 0</span>
                  <span class="toggle-desc">Skip auto-upload when a scan finishes with zero matches</span>
                </span>
                <span class="switch">
                  <input
                    type="checkbox"
                    checked={paste.only_when_hits}
                    onChange={(e) => onChangePaste("only_when_hits", e.currentTarget.checked)}
                  />
                  <span class="switch-slider" />
                </span>
              </label>
            </div>

            {pasteTestResult && (
              <div
                class={`test-result-box ${pasteTestResult.ok ? "test-result-ok" : "test-result-err"}`}
                role="status"
              >
                {pasteTestResult.ok ? (
                  <CheckCircleIcon size={15} class="tone-success" />
                ) : (
                  <AlertIcon size={15} class="tone-danger" />
                )}
                <div class="test-result-content">
                  <span class="test-result-msg">{pasteTestResult.message}</span>
                  {pasteTestResult.delivery?.url && (
                    <div class="test-url-actions">
                      <a
                        href={pasteTestResult.delivery.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        class="paste-link mono"
                      >
                        <span>{pasteTestResult.delivery.url}</span>
                        <ExternalLinkIcon size={11} />
                      </a>
                      <button
                        type="button"
                        class="btn-chip"
                        onClick={async () => {
                          const url = pasteTestResult.delivery?.url || "";
                          const ok = await copyText(url);
                          onNotify(ok ? "Copied paste URL" : "Clipboard unavailable", ok ? "success" : "warn");
                        }}
                      >
                        <CopyIcon size={11} />
                        <span>Copy</span>
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div class="settings-card-footer">
              <span class="field-hint">Uploads a small test snippet and returns a temporary URL</span>
              <button
                type="button"
                class="btn btn-secondary"
                disabled={testingPaste}
                onClick={onTestPaste}
              >
                <LinkIcon size={13} />
                <span>{testingPaste ? "Uploading…" : "Test Paste Upload"}</span>
              </button>
            </div>
          </div>
        </section>
      </div>

      <section class="panel settings-info-strip" aria-label="Delivery workflow notes">
        <div class="info-item">
          <strong>Chained Paste + Telegram</strong>
          <span>
            When both Paste and Telegram auto-delivery are enabled, CustomScanner uploads the paste
            first and embeds the live link directly inside the Telegram summary.
          </span>
        </div>
        <div class="info-item">
          <strong>On-Demand Filtered Push</strong>
          <span>
            Use the <code>Telegram</code> and <code>Temp Paste</code> buttons on the Results toolbar
            to push currently filtered hits at any time — even mid-scan.
          </span>
        </div>
        <div class="info-item">
          <strong>Atomic Local Persistence</strong>
          <span>
            Credentials and delivery options are saved atomically inside <code>config.json</code> and
            preserved automatically across scans and restarts.
          </span>
        </div>
      </section>
    </main>
  );
}
