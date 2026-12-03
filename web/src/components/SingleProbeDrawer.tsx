import { useState } from "preact/hooks";
import type { SingleProbeResponse } from "../types";
import { copyText, latencyTier } from "../utils";
import { ChevronDownIcon, CopyIcon, ZapIcon } from "./Icons";

interface SingleProbeDrawerProps {
  open: boolean;
  ip: string;
  port: string;
  loading: boolean;
  result: SingleProbeResponse | null;
  error: string | null;
  onToggleOpen: () => void;
  onChangeIp: (ip: string) => void;
  onChangePort: (port: string) => void;
  onProbe: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}

export function SingleProbeDrawer({
  open,
  ip,
  port,
  loading,
  result,
  error,
  onToggleOpen,
  onChangeIp,
  onChangePort,
  onProbe,
  onNotify,
}: SingleProbeDrawerProps) {
  const [showRaw, setShowRaw] = useState(false);

  return (
    <section class="panel single-probe-panel" aria-label="Quick single endpoint probe">
      <button
        type="button"
        class="accordion-trigger"
        aria-expanded={open}
        onClick={onToggleOpen}
      >
        <span class="accordion-title">
          <ZapIcon size={15} class="accent-icon" />
          <span>Quick Single IP:Port Probe</span>
        </span>
        <ChevronDownIcon size={16} class={`chevron ${open ? "rotated" : ""}`} />
      </button>

      {open && (
        <div class="single-probe-body">
          <form
            class="single-probe-grid"
            onSubmit={(e) => {
              e.preventDefault();
              onProbe();
            }}
          >
            <input
              type="text"
              placeholder="104.18.6.137 or 2606:4700:4700::1111"
              spellcheck={false}
              value={ip}
              onInput={(e) => onChangeIp(e.currentTarget.value)}
              aria-label="Single probe IP address"
            />
            <input
              type="number"
              min={1}
              max={65535}
              placeholder="443"
              value={port}
              onInput={(e) => onChangePort(e.currentTarget.value)}
              aria-label="Single probe port"
            />
            <button type="submit" class="btn btn-secondary" disabled={loading}>
              {loading ? "Probing…" : "Probe"}
            </button>
          </form>

          {error && (
            <div class="probe-card probe-card-err">
              <div class="probe-card-head">
                <span class="badge badge-err">Error</span>
              </div>
              <p class="probe-err-text mono">{error}</p>
            </div>
          )}

          {result && (
            <div class={`probe-card ${result.ok ? "probe-card-ok" : "probe-card-err"}`}>
              <div class="probe-card-head">
                <div class="probe-card-meta">
                  <span class={`badge ${result.ok ? "badge-ok" : "badge-err"}`}>
                    {result.ok ? `HTTP ${result.status_code ?? 200}` : "Failed"}
                  </span>
                  <code class="mono strong">{result.endpoint}</code>
                  {result.latency_ms !== null && (
                    <span class={`latency-pill latency-${latencyTier(result.latency_ms)} mono`}>
                      {result.latency_ms} ms
                    </span>
                  )}
                </div>
                <div class="probe-card-actions">
                  <button
                    type="button"
                    class="btn-chip"
                    onClick={() => setShowRaw((v) => !v)}
                  >
                    {showRaw ? "Summary" : "JSON"}
                  </button>
                  <button
                    type="button"
                    class="btn-chip"
                    onClick={async () => {
                      const ok = await copyText(JSON.stringify(result, null, 2));
                      onNotify(ok ? "Copied probe JSON" : "Clipboard unavailable", ok ? "success" : "warn");
                    }}
                  >
                    <CopyIcon size={12} />
                  </button>
                </div>
              </div>

              {!result.ok && result.error && (
                <p class="probe-err-text mono">{result.error}</p>
              )}

              {result.ok && result.trace && !showRaw && (
                <div class="trace-kv-grid">
                  <div class="trace-kv">
                    <span>ip</span>
                    <strong class="mono">{result.trace.ip}</strong>
                  </div>
                  <div class="trace-kv">
                    <span>colo</span>
                    <strong class="mono">{result.trace.colo}</strong>
                  </div>
                  <div class="trace-kv">
                    <span>http</span>
                    <strong class="mono">{result.trace.http}</strong>
                  </div>
                  <div class="trace-kv">
                    <span>tls</span>
                    <strong class="mono">{result.trace.tls}</strong>
                  </div>
                  <div class="trace-kv">
                    <span>sni</span>
                    <strong class="mono">{result.trace.sni}</strong>
                  </div>
                  <div class="trace-kv">
                    <span>visit_scheme</span>
                    <strong class="mono">{result.trace.visit_scheme}</strong>
                  </div>
                </div>
              )}

              {(showRaw || (result.ok && !result.trace)) && (
                <pre class="probe-output">{JSON.stringify(result, null, 2)}</pre>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
