import type { ScanProgress, StreamMode } from "../types";
import { copyText, fmtDuration, fmtEta, fmtNum, fmtRelativeTime } from "../utils";
import { AlertIcon, PlayIcon, RefreshIcon, TrashIcon } from "./Icons";

interface ColoBucket {
  colo: string;
  count: number;
}

interface TelemetryPanelProps {
  progress: ScanProgress | null;
  streamMode: StreamMode;
  rateHistory: number[];
  topColos: ColoBucket[];
  activeColoFilter: string;
  isResuming: boolean;
  isRefreshing: boolean;
  onResume: () => void;
  onRefresh: () => void;
  onDelete: () => void;
  onSelectColo: (colo: string) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}

function ThroughputSparkline({ samples }: { samples: number[] }) {
  if (samples.length < 3) return null;
  const width = 84;
  const height = 22;
  const pad = 3;
  const minVal = Math.min(...samples);
  const maxVal = Math.max(...samples);
  const span = maxVal - minVal;
  const points = samples.map((val, idx) => {
    const x = pad + (idx / (samples.length - 1)) * (width - pad * 2);
    const norm = span < 0.01 ? 0.5 : (val - minVal) / span;
    const y = height - pad - norm * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const areaPoints = `${pad},${height - pad} ${points.join(" ")} ${width - pad},${height - pad}`;

  return (
    <svg
      class="sparkline"
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      aria-hidden="true"
    >
      <polygon points={areaPoints} class="sparkline-area" />
      <polyline points={points.join(" ")} class="sparkline-line" />
    </svg>
  );
}

export function TelemetryPanel({
  progress,
  streamMode,
  rateHistory,
  topColos,
  activeColoFilter,
  isResuming,
  isRefreshing,
  onResume,
  onRefresh,
  onDelete,
  onSelectColo,
  onNotify,
}: TelemetryPanelProps) {
  const isRunning = progress?.status === "running";
  const isResumable = Boolean(progress?.resumable);
  const pct = progress ? Math.min(100, Math.max(0, progress.percent)) : 0;
  const hitRate =
    progress && progress.completed > 0
      ? ((progress.succeeded / progress.completed) * 100).toFixed(1)
      : "0.0";
  const failRate =
    progress && progress.completed > 0
      ? ((progress.failed / progress.completed) * 100).toFixed(1)
      : "0.0";

  const streamTone =
    streamMode === "SSE Live"
      ? "live"
      : streamMode === "Polling"
        ? "warn"
        : streamMode === "Checkpointed"
          ? "warn"
          : "neutral";

  const errorChips = [
    { label: "In-Flight", value: progress?.in_flight ?? 0, tone: isRunning && (progress?.in_flight ?? 0) > 0 ? "accent" : "neutral" },
    { label: "Timeout", value: progress?.errors.timeout ?? 0, tone: (progress?.errors.timeout ?? 0) > 0 ? "amber" : "neutral" },
    { label: "Connect", value: progress?.errors.connect ?? 0, tone: (progress?.errors.connect ?? 0) > 0 ? "danger" : "neutral" },
    { label: "TLS", value: progress?.errors.tls ?? 0, tone: (progress?.errors.tls ?? 0) > 0 ? "danger" : "neutral" },
    { label: "HTTP", value: progress?.errors.http ?? 0, tone: (progress?.errors.http ?? 0) > 0 ? "amber" : "neutral" },
    { label: "Trace Mismatch", value: progress?.errors.invalid_trace ?? 0, tone: (progress?.errors.invalid_trace ?? 0) > 0 ? "neutral" : "neutral" },
  ];

  return (
    <section class="panel telemetry-panel" aria-label="Progress telemetry">
      <div class="panel-header">
        <div class="telemetry-title-group">
          <h2>Telemetry</h2>
          {progress && (
            <button
              type="button"
              class="mono-tag copyable-tag"
              title="Click to copy scan ID"
              onClick={async () => {
                const ok = await copyText(progress.id);
                onNotify(ok ? `Copied scan ID ${progress.id}` : "Clipboard unavailable", ok ? "info" : "warn");
              }}
            >
              #{progress.id}
            </button>
          )}
          <span class={`stream-pill stream-${streamTone}`}>
            <span class="stream-dot" />
            {streamMode}
          </span>
        </div>

        <div class="telemetry-controls">
          <button
            type="button"
            class="btn-chip"
            disabled={!progress || isRefreshing}
            onClick={onRefresh}
            title="Fetch latest progress and results from server"
          >
            <RefreshIcon size={12} class={isRefreshing ? "spin" : ""} />
            <span>Refresh</span>
          </button>
          {progress && !isRunning && (
            <button
              type="button"
              class="btn-chip btn-chip-danger-ghost"
              onClick={onDelete}
              title="Delete saved scan from history and disk"
            >
              <TrashIcon size={12} />
              <span>Delete</span>
            </button>
          )}
        </div>
      </div>

      {progress && isResumable && (
        <div class="recovery-banner" role="status">
          <div class="recovery-copy">
            <AlertIcon size={16} class="recovery-icon" />
            <span>
              Scan <strong class="mono">#{progress.id}</strong>{" "}
              {progress.status === "interrupted" ? "interrupted" : "paused"} at{" "}
              <strong class="mono">
                {fmtNum(progress.completed)} / {fmtNum(progress.total)}
              </strong>{" "}
              ({progress.percent.toFixed(1)}%, {fmtNum(progress.succeeded)} hits preserved). Ready to resume without duplicates.
            </span>
          </div>
          <button
            type="button"
            class="btn-chip btn-chip-accent"
            disabled={isResuming}
            onClick={onResume}
          >
            <PlayIcon size={11} />
            <span>{isResuming ? "Resuming…" : "Resume Now"}</span>
          </button>
        </div>
      )}

      <div class="progress-block">
        <div class="progress-meta">
          <div class="progress-meta-left">
            <span class="mono strong">
              {progress ? `${fmtNum(progress.completed)} / ${fmtNum(progress.total)}` : "0 / 0"}
            </span>
            <span class="progress-meta-sub">probes completed</span>
            {progress && progress.started_at_unix_ms > 0 && (
              <span class="progress-meta-time">
                · started {fmtRelativeTime(progress.started_at_unix_ms)}
              </span>
            )}
          </div>
          <span class="progress-pct mono">{pct.toFixed(1)}%</span>
        </div>

        <div
          class="progress-track"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(pct)}
        >
          <div
            class={`progress-fill ${isRunning ? "progress-fill-live" : ""} ${
              progress?.status === "completed" ? "progress-fill-done" : ""
            }`}
            style={{ width: `${pct}%` }}
          />
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card kpi-card-success">
          <div class="kpi-label">Matched Hits</div>
          <div class="kpi-value mono">{progress ? fmtNum(progress.succeeded) : "0"}</div>
          <div class="kpi-sub mono">{hitRate}% match rate</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Failed</div>
          <div class="kpi-value kpi-value-muted mono">{progress ? fmtNum(progress.failed) : "0"}</div>
          <div class="kpi-sub mono">{failRate}% of probed</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-head-row">
            <div class="kpi-label">Throughput</div>
            <ThroughputSparkline samples={rateHistory} />
          </div>
          <div class="kpi-value mono">
            {progress ? progress.rate_per_sec.toFixed(1) : "0.0"}{" "}
            <span class="kpi-unit">req/s</span>
          </div>
          <div class="kpi-sub mono">
            {progress ? `${fmtNum(progress.in_flight)} active workers` : "standby"}
          </div>
        </div>

        <div class="kpi-card">
          <div class="kpi-label">Elapsed / ETA</div>
          <div class="kpi-value mono">
            {progress ? fmtDuration(progress.elapsed_ms) : "0.0s"}{" "}
            <span class="kpi-unit">/ {fmtEta(progress?.eta_secs)}</span>
          </div>
          <div class="kpi-sub mono">
            {isRunning
              ? "streaming live"
              : progress?.status === "completed"
                ? "scan finished"
                : progress
                  ? progress.status
                  : "awaiting scan"}
          </div>
        </div>
      </div>

      <div class="telemetry-footer">
        <div class="error-strip" aria-label="Error breakdown">
          {errorChips.map((chip) => (
            <span key={chip.label} class={`err-chip err-chip-${chip.tone}`}>
              <span>{chip.label}</span>
              <strong class="mono">{fmtNum(chip.value)}</strong>
            </span>
          ))}
        </div>

        {topColos.length > 0 && (
          <div class="colo-strip" aria-label="Top matched colos">
            <span class="colo-strip-label">Top Colos</span>
            <div class="colo-pills">
              {topColos.slice(0, 8).map((c) => {
                const active = activeColoFilter === c.colo;
                return (
                  <button
                    key={c.colo}
                    type="button"
                    class={`colo-filter-pill mono ${active ? "active" : ""}`}
                    onClick={() => onSelectColo(active ? "" : c.colo)}
                    title={active ? `Clear ${c.colo} filter` : `Filter results by ${c.colo}`}
                  >
                    <span>{c.colo}</span>
                    <span class="colo-pill-count">{fmtNum(c.count)}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
