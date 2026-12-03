import type { AppConfig, ScanStatus } from "./types";

export function fmtNum(n: number | string | null | undefined): string {
  if (n === null || n === undefined) return "0";
  const str = String(n);
  if (/^\d+$/.test(str) && str.length > 15) {
    return str.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }
  const num = Number(n);
  if (!Number.isFinite(num)) return str;
  return num.toLocaleString();
}

export function fmtDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "0.0s";
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const m = Math.floor(secs / 60);
  const s = Math.floor(secs % 60);
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function fmtEta(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs)) return "—";
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  if (m < 60) return `${m}m ${s}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function fmtRelativeTime(unixMs: number | null | undefined): string {
  if (!unixMs) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - unixMs) / 1000));
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const m = Math.floor(diffSec / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function extractHost(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    return parsed.hostname || null;
  } catch {
    return null;
  }
}

export function latencyTier(ms: number): "fast" | "medium" | "slow" {
  if (ms < 150) return "fast";
  if (ms < 400) return "medium";
  return "slow";
}

export function statusLabel(status: ScanStatus | "idle"): string {
  switch (status) {
    case "running":
      return "Running";
    case "completed":
      return "Completed";
    case "cancelled":
      return "Cancelled";
    case "interrupted":
      return "Interrupted";
    default:
      return "Idle";
  }
}

export function configsEqual(a: AppConfig | null, b: AppConfig): boolean {
  if (!a) return false;
  return (
    a.target_url.trim() === b.target_url.trim() &&
    a.ip_ranges === b.ip_ranges &&
    a.ports === b.ports &&
    Number(a.concurrency) === Number(b.concurrency) &&
    Number(a.timeout_ms) === Number(b.timeout_ms) &&
    a.user_agent.trim() === b.user_agent.trim() &&
    Boolean(a.insecure_tls) === Boolean(b.insecure_tls) &&
    Boolean(a.record_failures) === Boolean(b.record_failures)
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }
}
