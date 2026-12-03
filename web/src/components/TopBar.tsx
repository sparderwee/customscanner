import type { ScanProgress, ScanStatus } from "../types";
import { extractHost, fmtNum, statusLabel } from "../utils";
import { MoonIcon, RadarMark, SettingsIcon, SunIcon } from "./Icons";

interface TopBarProps {
  activeView: "scanner" | "settings";
  activeIntegrationsCount: number;
  targetUrl: string;
  scans: ScanProgress[];
  activeScanId: string | null;
  status: ScanStatus | "idle";
  theme: "light" | "dark";
  onChangeView: (view: "scanner" | "settings") => void;
  onSelectScan: (scanId: string) => void;
  onToggleTheme: () => void;
  onFocusTarget: () => void;
}

export function TopBar({
  activeView,
  activeIntegrationsCount,
  targetUrl,
  scans,
  activeScanId,
  status,
  theme,
  onChangeView,
  onSelectScan,
  onToggleTheme,
  onFocusTarget,
}: TopBarProps) {
  const displayUrl = targetUrl || "https://crypto.cloudflare.com/cdn-cgi/trace";
  const sniHost = extractHost(displayUrl);

  return (
    <header class="topbar">
      <div class="topbar-inner">
        <div class="topbar-left">
          <div class="brand">
            <span class="brand-emblem">
              <RadarMark size={18} />
            </span>
            <div class="brand-copy">
              <span class="brand-name">CustomScanner</span>
              <span class="brand-sub">Edge HTTPS &amp; Trace Prober</span>
            </div>
          </div>

          <nav class="nav-switch" aria-label="Primary navigation">
            <button
              type="button"
              class={`nav-tab ${activeView === "scanner" ? "active" : ""}`}
              onClick={() => onChangeView("scanner")}
            >
              Scanner
            </button>
            <button
              type="button"
              class={`nav-tab ${activeView === "settings" ? "active" : ""}`}
              onClick={() => onChangeView("settings")}
            >
              <SettingsIcon size={13} />
              <span>Settings</span>
              {activeIntegrationsCount > 0 && (
                <span
                  class="nav-active-badge mono"
                  title={`${activeIntegrationsCount} delivery integration(s) active`}
                >
                  {activeIntegrationsCount}
                </span>
              )}
            </button>
          </nav>

          {activeView === "scanner" && (
            <button
              type="button"
              class="target-pill"
              onClick={onFocusTarget}
              title={
                sniHost
                  ? `Active HTTPS target URL (TLS SNI & Host: ${sniHost}). Click to edit.`
                  : "Active HTTPS target URL. Click to edit."
              }
            >
              <span class="target-tag">TARGET</span>
              <code class="target-url">{displayUrl}</code>
            </button>
          )}
        </div>

        <div class="topbar-right">
          <div class="history-wrap">
            <label for="scanHistory" class="sr-only">
              Scan history
            </label>
            <select
              id="scanHistory"
              class="select-compact"
              title="Switch between recent and recovered scans"
              value={activeScanId ?? ""}
              onChange={(e) => {
                const id = e.currentTarget.value;
                if (id) onSelectScan(id);
              }}
            >
              {scans.length === 0 ? (
                <option value="">No scans yet</option>
              ) : (
                scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} · {statusLabel(s.status)} · {fmtNum(s.succeeded)}/{fmtNum(s.total)}
                  </option>
                ))
              )}
            </select>
          </div>

          <div class={`status-badge status-${status}`} aria-live="polite">
            <span class="status-dot" />
            <span>{statusLabel(status)}</span>
          </div>

          <button
            type="button"
            class="icon-btn"
            onClick={onToggleTheme}
            title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          >
            {theme === "dark" ? <SunIcon size={16} /> : <MoonIcon size={16} />}
          </button>
        </div>
      </div>
    </header>
  );
}
