import { useEffect } from "preact/hooks";
import type { ScanResult } from "../types";
import { copyText, latencyTier } from "../utils";
import { CloseIcon, CopyIcon, ZapIcon } from "./Icons";

interface TraceInspectorProps {
  result: ScanResult;
  onClose: () => void;
  onProbeAgain: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}

export function TraceInspector({
  result,
  onClose,
  onProbeAgain,
  onNotify,
}: TraceInspectorProps) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const jsonPayload = JSON.stringify(
    {
      endpoint: result.endpoint,
      target_ip: result.target_ip,
      port: result.port,
      latency_ms: result.latency_ms,
      status_code: result.status_code,
      trace: result.trace,
    },
    null,
    2
  );

  return (
    <div class="inspector-bar" role="region" aria-label={`Trace inspector for ${result.endpoint}`}>
      <div class="inspector-header">
        <div class="inspector-title-wrap">
          <span class="inspector-title mono strong">{result.endpoint}</span>
          <span class={`latency-pill latency-${latencyTier(result.latency_ms)} mono`}>
            {result.latency_ms} ms
          </span>
          <span class="badge badge-ok mono">HTTP {result.status_code}</span>
        </div>

        <div class="inspector-actions">
          <button type="button" class="btn-chip" onClick={onProbeAgain}>
            <ZapIcon size={12} />
            <span>Re-probe</span>
          </button>
          <button
            type="button"
            class="btn-chip"
            onClick={async () => {
              const ok = await copyText(result.endpoint);
              onNotify(ok ? `Copied ${result.endpoint}` : "Clipboard unavailable", ok ? "success" : "warn");
            }}
          >
            <CopyIcon size={12} />
            <span>Endpoint</span>
          </button>
          <button
            type="button"
            class="btn-chip"
            onClick={async () => {
              const ok = await copyText(jsonPayload);
              onNotify(ok ? "Copied trace JSON" : "Clipboard unavailable", ok ? "success" : "warn");
            }}
          >
            <CopyIcon size={12} />
            <span>JSON</span>
          </button>
          <button
            type="button"
            class="btn-chip btn-chip-ghost"
            onClick={onClose}
            aria-label="Close trace inspector"
          >
            <CloseIcon size={13} />
          </button>
        </div>
      </div>

      <div class="inspector-kv-row">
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

      <pre class="inspector-pre">{jsonPayload}</pre>
    </div>
  );
}
