import { useMemo, useState } from "preact/hooks";
import { api } from "../api";
import type { DeliveryRecord, FailedProbe, ScanResult, SortDir, SortKey } from "../types";
import { copyText, fmtNum, latencyTier } from "../utils";
import {
  CloseIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  LinkIcon,
  SearchIcon,
  SendIcon,
  SortIcon,
} from "./Icons";
import { TraceInspector } from "./TraceInspector";

const PAGE_SIZE = 200;

interface ResultsPanelProps {
  activeScanId: string | null;
  isRunning: boolean;
  results: ScanResult[];
  recentFailures: FailedProbe[];
  deliveries: DeliveryRecord[];
  pushingChannel: "telegram" | "paste" | null;
  telegramConfigured: boolean;
  activeTab: "hits" | "errors";
  filterQuery: string;
  filterColo: string;
  filterPort: string;
  sortKey: SortKey;
  sortDir: SortDir;
  page: number;
  selectedEndpoint: string | null;
  onChangeTab: (tab: "hits" | "errors") => void;
  onChangeQuery: (q: string) => void;
  onChangeColo: (colo: string) => void;
  onChangePort: (port: string) => void;
  onClearFilters: () => void;
  onToggleSort: (key: SortKey) => void;
  onChangePage: (page: number) => void;
  onSelectEndpoint: (endpoint: string | null) => void;
  onProbeEndpoint: (ip: string, port: number) => void;
  onPushTelegram: () => void;
  onPushPaste: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}

const COLUMNS: { key: SortKey; label: string; numeric?: boolean }[] = [
  { key: "endpoint", label: "Endpoint (IP:Port)" },
  { key: "latency_ms", label: "Latency", numeric: true },
  { key: "ip", label: "ip" },
  { key: "colo", label: "colo" },
  { key: "http", label: "http" },
  { key: "tls", label: "tls" },
  { key: "sni", label: "sni" },
  { key: "visit_scheme", label: "visit_scheme" },
];

export function ResultsPanel({
  activeScanId,
  isRunning,
  results,
  recentFailures,
  deliveries,
  pushingChannel,
  telegramConfigured,
  activeTab,
  filterQuery,
  filterColo,
  filterPort,
  sortKey,
  sortDir,
  page,
  selectedEndpoint,
  onChangeTab,
  onChangeQuery,
  onChangeColo,
  onChangePort,
  onClearFilters,
  onToggleSort,
  onChangePage,
  onSelectEndpoint,
  onProbeEndpoint,
  onPushTelegram,
  onPushPaste,
  onNotify,
}: ResultsPanelProps) {
  const [errorKindFilter, setErrorKindFilter] = useState<string>("");

  const availableColos = useMemo(
    () => Array.from(new Set(results.map((r) => r.trace.colo))).sort(),
    [results]
  );

  const availablePorts = useMemo(
    () => Array.from(new Set(results.map((r) => r.port))).sort((a, b) => a - b),
    [results]
  );

  const filteredSorted = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    const portNum = filterPort ? Number(filterPort) : null;

    const filtered = results.filter((r) => {
      if (filterColo && r.trace.colo !== filterColo) return false;
      if (portNum !== null && r.port !== portNum) return false;
      if (q) {
        const hay = `${r.endpoint} ${r.trace.ip} ${r.trace.colo} ${r.trace.http} ${r.trace.tls} ${r.trace.sni} ${r.trace.visit_scheme}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const dir = sortDir === "asc" ? 1 : -1;
    filtered.sort((a, b) => {
      if (sortKey === "latency_ms") return (a.latency_ms - b.latency_ms) * dir;
      if (sortKey === "endpoint") return a.endpoint.localeCompare(b.endpoint) * dir;
      const va = String(a.trace[sortKey] ?? "");
      const vb = String(b.trace[sortKey] ?? "");
      return va.localeCompare(vb) * dir;
    });

    return filtered;
  }, [results, filterQuery, filterColo, filterPort, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredSorted.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const startIdx = (safePage - 1) * PAGE_SIZE;
  const pageRows = filteredSorted.slice(startIdx, startIdx + PAGE_SIZE);

  const selectedResult = useMemo(
    () => (selectedEndpoint ? results.find((r) => r.endpoint === selectedEndpoint) ?? null : null),
    [results, selectedEndpoint]
  );

  const errorKinds = useMemo(() => {
    const counts = new Map<string, number>();
    for (const err of recentFailures) {
      counts.set(err.kind, (counts.get(err.kind) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [recentFailures]);

  const visibleErrors = useMemo(() => {
    const reversed = [...recentFailures].reverse();
    if (!errorKindFilter) return reversed;
    return reversed.filter((e) => e.kind === errorKindFilter);
  }, [recentFailures, errorKindFilter]);

  const hasActiveFilters = Boolean(filterQuery.trim() || filterColo || filterPort);
  const exportDisabled = !activeScanId;

  const triggerExport = (format: "json" | "csv" | "txt") => {
    if (!activeScanId) return;
    const url = api.buildExportUrl(activeScanId, format, {
      colo: filterColo,
      port: filterPort,
      q: filterQuery,
    });
    if (format === "json") {
      window.open(url, "_blank", "noopener");
    } else {
      window.location.href = url;
    }
  };

  return (
    <section class="panel results-panel" aria-label="Scan results and errors">
      <div class="results-header">
        <div class="tab-bar" role="tablist">
          <button
            type="button"
            class={`tab-btn ${activeTab === "hits" ? "active" : ""}`}
            role="tab"
            aria-selected={activeTab === "hits"}
            onClick={() => onChangeTab("hits")}
          >
            <span>Matched Results</span>
            <span class="count-pill mono">{fmtNum(results.length)}</span>
          </button>
          <button
            type="button"
            class={`tab-btn ${activeTab === "errors" ? "active" : ""}`}
            role="tab"
            aria-selected={activeTab === "errors"}
            onClick={() => onChangeTab("errors")}
          >
            <span>Recent Errors</span>
            <span class="count-pill mono">{fmtNum(recentFailures.length)}</span>
          </button>
        </div>

        <div class="export-group">
          <button
            type="button"
            class="btn-chip btn-chip-delivery"
            disabled={exportDisabled || pushingChannel !== null}
            onClick={onPushTelegram}
            title={
              telegramConfigured
                ? "Push filtered results to Telegram Bot"
                : "Configure Telegram Bot in Settings"
            }
          >
            <SendIcon size={12} />
            <span>{pushingChannel === "telegram" ? "Pushing…" : "Telegram"}</span>
          </button>
          <button
            type="button"
            class="btn-chip btn-chip-delivery"
            disabled={exportDisabled || pushingChannel !== null}
            onClick={onPushPaste}
            title="Upload filtered results to online temporary paste"
          >
            <LinkIcon size={12} />
            <span>{pushingChannel === "paste" ? "Uploading…" : "Temp Paste"}</span>
          </button>
          <span class="toolbar-divider" aria-hidden="true" />
          <button
            type="button"
            class="btn-chip"
            disabled={filteredSorted.length === 0}
            onClick={async () => {
              const lines = filteredSorted.map((r) => r.endpoint).join("\n");
              if (!lines) return;
              const ok = await copyText(lines);
              onNotify(
                ok ? `Copied ${fmtNum(filteredSorted.length)} IP:Port endpoints` : "Clipboard unavailable",
                ok ? "success" : "warn"
              );
            }}
          >
            <CopyIcon size={12} />
            <span>Copy IP:Port</span>
          </button>
          <button
            type="button"
            class="btn-chip"
            disabled={exportDisabled}
            onClick={() => triggerExport("json")}
          >
            <DownloadIcon size={12} />
            <span>JSON</span>
          </button>
          <button
            type="button"
            class="btn-chip"
            disabled={exportDisabled}
            onClick={() => triggerExport("csv")}
          >
            <span>CSV</span>
          </button>
          <button
            type="button"
            class="btn-chip"
            disabled={exportDisabled}
            onClick={() => triggerExport("txt")}
          >
            <span>TXT</span>
          </button>
        </div>
      </div>

      {deliveries.length > 0 && (
        <div class="delivery-strip" aria-label="Recent deliveries for this scan">
          {deliveries.slice(-4).reverse().map((d, idx) => (
            <div key={`${d.channel}-${d.timestamp_unix_ms}-${idx}`} class={`delivery-chip ${d.ok ? "delivery-ok" : "delivery-err"}`}>
              <span class="delivery-channel mono">{d.channel}</span>
              {d.url ? (
                <>
                  <a
                    href={d.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    class="paste-link mono"
                  >
                    <span>{d.url}</span>
                    <ExternalLinkIcon size={11} />
                  </a>
                  <button
                    type="button"
                    class="delivery-copy-btn"
                    title="Copy paste URL"
                    onClick={async () => {
                      const ok = await copyText(d.url || "");
                      onNotify(ok ? "Copied paste URL" : "Clipboard unavailable", ok ? "success" : "warn");
                    }}
                  >
                    <CopyIcon size={11} />
                  </button>
                </>
              ) : (
                <span class="delivery-msg">{d.message}</span>
              )}
            </div>
          ))}
        </div>
      )}

      {activeTab === "hits" ? (
        <>
          <div class="filter-toolbar">
            <div class="search-input-wrap">
              <SearchIcon size={14} class="search-icon" />
              <input
                type="search"
                placeholder="Filter IP, colo, HTTP, TLS, SNI…"
                spellcheck={false}
                value={filterQuery}
                onInput={(e) => onChangeQuery(e.currentTarget.value)}
                aria-label="Filter results"
              />
              {filterQuery && (
                <button
                  type="button"
                  class="search-clear"
                  onClick={() => onChangeQuery("")}
                  aria-label="Clear search query"
                >
                  <CloseIcon size={12} />
                </button>
              )}
            </div>

            <select
              aria-label="Filter by colo"
              value={availableColos.includes(filterColo) ? filterColo : ""}
              onChange={(e) => onChangeColo(e.currentTarget.value)}
            >
              <option value="">All Colos ({availableColos.length})</option>
              {availableColos.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by port"
              value={availablePorts.includes(Number(filterPort)) ? filterPort : ""}
              onChange={(e) => onChangePort(e.currentTarget.value)}
            >
              <option value="">All Ports ({availablePorts.length})</option>
              {availablePorts.map((p) => (
                <option key={p} value={String(p)}>
                  :{p}
                </option>
              ))}
            </select>

            <div class="filter-summary-wrap">
              {hasActiveFilters && (
                <button type="button" class="link-btn" onClick={onClearFilters}>
                  Reset
                </button>
              )}
              <span class="filter-count mono">
                {fmtNum(filteredSorted.length)}
                {hasActiveFilters ? ` / ${fmtNum(results.length)}` : ""} shown
              </span>
            </div>
          </div>

          <div class="table-container">
            <table class="data-table">
              <thead>
                <tr>
                  {COLUMNS.map((col) => {
                    const activeDir = sortKey === col.key ? sortDir : null;
                    return (
                      <th
                        key={col.key}
                        class={`sortable ${col.numeric ? "num" : ""} ${
                          activeDir ? `sorted-${activeDir}` : ""
                        }`}
                        aria-sort={
                          activeDir === "asc"
                            ? "ascending"
                            : activeDir === "desc"
                              ? "descending"
                              : "none"
                        }
                        onClick={() => onToggleSort(col.key)}
                      >
                        <span class={`th-inner ${col.numeric ? "th-inner-num" : ""}`}>
                          <span>{col.label}</span>
                          <SortIcon dir={activeDir} />
                        </span>
                      </th>
                    );
                  })}
                </tr>
              </thead>
              <tbody>
                {pageRows.length === 0 ? (
                  <tr class="empty-row">
                    <td colSpan={8}>
                      {results.length === 0 ? (
                        isRunning ? (
                          <span>Scanning targets… matched endpoints will stream in live.</span>
                        ) : (
                          <span>
                            No matched endpoints yet. Configure IP ranges &amp; ports and click{" "}
                            <strong>Start Scan</strong>.
                          </span>
                        )
                      ) : (
                        <div class="empty-filtered">
                          <span>No matched endpoints fit the active filters.</span>
                          <button type="button" class="btn-chip" onClick={onClearFilters}>
                            Clear Filters
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ) : (
                  pageRows.map((r) => {
                    const isSelected = r.endpoint === selectedEndpoint;
                    const tier = latencyTier(r.latency_ms);
                    return (
                      <tr
                        key={r.endpoint}
                        class={isSelected ? "selected-row" : undefined}
                        onClick={() => onSelectEndpoint(isSelected ? null : r.endpoint)}
                      >
                        <td class="endpoint-cell">
                          <span class="endpoint-text">{r.endpoint}</span>
                          <button
                            type="button"
                            class="row-copy-btn"
                            title={`Copy ${r.endpoint}`}
                            aria-label={`Copy ${r.endpoint}`}
                            onClick={async (e) => {
                              e.stopPropagation();
                              const ok = await copyText(r.endpoint);
                              onNotify(ok ? `Copied ${r.endpoint}` : "Clipboard unavailable", ok ? "success" : "warn");
                            }}
                          >
                            <CopyIcon size={12} />
                          </button>
                        </td>
                        <td class="num">
                          <span class={`latency-pill latency-${tier}`}>{r.latency_ms} ms</span>
                        </td>
                        <td>{r.trace.ip}</td>
                        <td>
                          <span class="badge badge-colo">{r.trace.colo}</span>
                        </td>
                        <td>
                          <span class={`badge ${r.trace.http.includes("2") ? "badge-h2" : "badge-neutral"}`}>
                            {r.trace.http}
                          </span>
                        </td>
                        <td>
                          <span class={`badge ${r.trace.tls.includes("1.3") ? "badge-tls" : "badge-neutral"}`}>
                            {r.trace.tls}
                          </span>
                        </td>
                        <td class="muted-cell">{r.trace.sni}</td>
                        <td class="muted-cell">{r.trace.visit_scheme}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div class="pagination-bar">
              <span class="pagination-range mono">
                Showing {fmtNum(startIdx + 1)}–{fmtNum(Math.min(startIdx + PAGE_SIZE, filteredSorted.length))} of{" "}
                {fmtNum(filteredSorted.length)}
              </span>
              <div class="pagination-actions">
                <button
                  type="button"
                  class="btn-chip"
                  disabled={safePage <= 1}
                  onClick={() => onChangePage(safePage - 1)}
                >
                  Prev
                </button>
                <span class="mono">
                  Page {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  class="btn-chip"
                  disabled={safePage >= totalPages}
                  onClick={() => onChangePage(safePage + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      ) : (
        <>
          {errorKinds.length > 0 && (
            <div class="error-filter-bar">
              <button
                type="button"
                class={`colo-filter-pill mono ${errorKindFilter === "" ? "active" : ""}`}
                onClick={() => setErrorKindFilter("")}
              >
                <span>All</span>
                <span class="colo-pill-count">{fmtNum(recentFailures.length)}</span>
              </button>
              {errorKinds.map(([kind, count]) => (
                <button
                  key={kind}
                  type="button"
                  class={`colo-filter-pill mono ${errorKindFilter === kind ? "active" : ""}`}
                  onClick={() => setErrorKindFilter(errorKindFilter === kind ? "" : kind)}
                >
                  <span>{kind}</span>
                  <span class="colo-pill-count">{fmtNum(count)}</span>
                </button>
              ))}
            </div>
          )}

          <div class="table-container">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Endpoint</th>
                  <th>Category</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {visibleErrors.length === 0 ? (
                  <tr class="empty-row">
                    <td colSpan={3}>
                      No error samples recorded yet. Enable <strong>Capture error samples</strong> in
                      Scan Configuration to collect up to 200 recent probe failures.
                    </td>
                  </tr>
                ) : (
                  visibleErrors.map((err, idx) => (
                    <tr key={`${err.endpoint}-${idx}`}>
                      <td>{err.endpoint}</td>
                      <td>
                        <span class="badge badge-err">{err.kind}</span>
                      </td>
                      <td class="err-msg-cell">{err.message}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {selectedResult && (
        <TraceInspector
          result={selectedResult}
          onClose={() => onSelectEndpoint(null)}
          onProbeAgain={() => onProbeEndpoint(selectedResult.target_ip, selectedResult.port)}
          onNotify={onNotify}
        />
      )}
    </section>
  );
}
