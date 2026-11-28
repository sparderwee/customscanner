(() => {
  "use strict";

  const PAGE_SIZE = 200;

  const state = {
    defaults: null,
    activeScanId: null,
    activeProgress: null,
    results: [],
    seenEndpoints: new Set(),
    recentFailures: [],
    selectedEndpoint: null,
    activeTab: "hits",
    sortKey: "latency_ms",
    sortDir: "asc",
    page: 1,
    eventSource: null,
    pollTimer: null,
    previewTimer: null,
    toastTimer: null,
  };

  const el = {
    targetUrlDisplay: document.getElementById("targetUrlDisplay"),
    targetUrlInput: document.getElementById("targetUrlInput"),
    scanHistory: document.getElementById("scanHistory"),
    globalStatusBadge: document.getElementById("globalStatusBadge"),
    globalStatusText: document.getElementById("globalStatusText"),
    presetDefault: document.getElementById("presetDefault"),
    presetCfV4: document.getElementById("presetCfV4"),
    presetCfV6: document.getElementById("presetCfV6"),
    presetClear: document.getElementById("presetClear"),
    scanForm: document.getElementById("scanForm"),
    ipRanges: document.getElementById("ipRanges"),
    portsInput: document.getElementById("portsInput"),
    previewBox: document.getElementById("previewBox"),
    prevV4: document.getElementById("prevV4"),
    prevV6: document.getElementById("prevV6"),
    prevPorts: document.getElementById("prevPorts"),
    prevTotal: document.getElementById("prevTotal"),
    previewMessage: document.getElementById("previewMessage"),
    concurrency: document.getElementById("concurrency"),
    timeoutMs: document.getElementById("timeoutMs"),
    userAgent: document.getElementById("userAgent"),
    insecureTls: document.getElementById("insecureTls"),
    recordFailures: document.getElementById("recordFailures"),
    formError: document.getElementById("formError"),
    startBtn: document.getElementById("startBtn"),
    stopBtn: document.getElementById("stopBtn"),
    configPathText: document.getElementById("configPathText"),
    saveConfigBtn: document.getElementById("saveConfigBtn"),
    resetConfigBtn: document.getElementById("resetConfigBtn"),
    singleIp: document.getElementById("singleIp"),
    singlePort: document.getElementById("singlePort"),
    singleProbeBtn: document.getElementById("singleProbeBtn"),
    singleProbeOut: document.getElementById("singleProbeOut"),
    activeScanId: document.getElementById("activeScanId"),
    streamModeBadge: document.getElementById("streamModeBadge"),
    resumeBtn: document.getElementById("resumeBtn"),
    refreshBtn: document.getElementById("refreshBtn"),
    deleteScanBtn: document.getElementById("deleteScanBtn"),
    recoveryBanner: document.getElementById("recoveryBanner"),
    recoveryBannerText: document.getElementById("recoveryBannerText"),
    recoveryResumeBtn: document.getElementById("recoveryResumeBtn"),
    progressRatio: document.getElementById("progressRatio"),
    progressPercent: document.getElementById("progressPercent"),
    progressTrack: document.getElementById("progressTrack"),
    progressFill: document.getElementById("progressFill"),
    kpiHits: document.getElementById("kpiHits"),
    kpiFailed: document.getElementById("kpiFailed"),
    kpiRate: document.getElementById("kpiRate"),
    kpiTime: document.getElementById("kpiTime"),
    errInFlight: document.getElementById("errInFlight"),
    errTimeout: document.getElementById("errTimeout"),
    errConnect: document.getElementById("errConnect"),
    errTls: document.getElementById("errTls"),
    errHttp: document.getElementById("errHttp"),
    errTrace: document.getElementById("errTrace"),
    tabHits: document.getElementById("tabHits"),
    tabErrors: document.getElementById("tabErrors"),
    tabHitsCount: document.getElementById("tabHitsCount"),
    tabErrorsCount: document.getElementById("tabErrorsCount"),
    hitsToolbar: document.getElementById("hitsToolbar"),
    hitsPane: document.getElementById("hitsPane"),
    errorsPane: document.getElementById("errorsPane"),
    filterQuery: document.getElementById("filterQuery"),
    filterColo: document.getElementById("filterColo"),
    filterPort: document.getElementById("filterPort"),
    filteredSummary: document.getElementById("filteredSummary"),
    resultsBody: document.getElementById("resultsBody"),
    errorsBody: document.getElementById("errorsBody"),
    paginationBar: document.getElementById("paginationBar"),
    prevPageBtn: document.getElementById("prevPageBtn"),
    nextPageBtn: document.getElementById("nextPageBtn"),
    pageInfo: document.getElementById("pageInfo"),
    copyEndpointsBtn: document.getElementById("copyEndpointsBtn"),
    exportJsonBtn: document.getElementById("exportJsonBtn"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
    exportTxtBtn: document.getElementById("exportTxtBtn"),
    traceInspector: document.getElementById("traceInspector"),
    inspectorTitle: document.getElementById("inspectorTitle"),
    inspectorPre: document.getElementById("inspectorPre"),
    copyTraceJsonBtn: document.getElementById("copyTraceJsonBtn"),
    closeInspectorBtn: document.getElementById("closeInspectorBtn"),
    toast: document.getElementById("toast"),
  };

  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      el.toast.hidden = true;
    }, 2400);
  }

  function showFormError(msg) {
    if (!msg) {
      el.formError.hidden = true;
      el.formError.textContent = "";
      return;
    }
    el.formError.textContent = msg;
    el.formError.hidden = false;
  }

  function fmtNum(n) {
    const num = Number(n);
    if (!Number.isFinite(num)) return String(n);
    return num.toLocaleString();
  }

  function fmtDuration(ms) {
    const secs = ms / 1000;
    if (secs < 60) return `${secs.toFixed(1)}s`;
    const m = Math.floor(secs / 60);
    const s = Math.floor(secs % 60);
    if (m < 60) return `${m}m ${s}s`;
    const h = Math.floor(m / 60);
    return `${h}h ${m % 60}m`;
  }

  function fmtEta(secs) {
    if (secs === null || secs === undefined) return "—";
    if (secs < 60) return `${secs}s`;
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    if (m < 60) return `${m}m ${s}s`;
    return `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text || `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed with HTTP ${resp.status}`);
    }
    return data;
  }

  function schedulePreview() {
    clearTimeout(state.previewTimer);
    state.previewTimer = setTimeout(runPreview, 220);
  }

  async function runPreview() {
    const targetUrl = el.targetUrlInput.value.trim();
    if (targetUrl) {
      el.targetUrlDisplay.textContent = targetUrl;
    } else if (state.defaults) {
      el.targetUrlDisplay.textContent = state.defaults.target_url;
    }

    const ipRanges = el.ipRanges.value.trim();
    const ports = el.portsInput.value.trim();
    if (!ipRanges || !ports) {
      el.previewBox.className = "preview-box preview-neutral";
      el.prevV4.textContent = "0";
      el.prevV6.textContent = "0";
      el.prevPorts.textContent = "0";
      el.prevTotal.textContent = "0";
      el.previewMessage.textContent = "Enter IP ranges and ports to validate targets.";
      return;
    }

    try {
      const data = await apiJson("/api/preview", {
        method: "POST",
        body: JSON.stringify({
          target_url: targetUrl,
          ip_ranges: ipRanges,
          ports,
        }),
      });
      if (data.target_url) {
        el.targetUrlDisplay.textContent = data.target_url;
      }
      el.prevV4.textContent = fmtNum(data.ipv4_count);
      el.prevV6.textContent = fmtNum(data.ipv6_count);
      el.prevPorts.textContent = fmtNum(data.port_count);
      el.prevTotal.textContent = fmtNum(data.total_targets);

      if (data.ok) {
        el.previewBox.className = "preview-box preview-ok";
        const sample = (data.sample_endpoints || []).slice(0, 3).join(", ");
        el.previewMessage.textContent = sample
          ? `Ready. Sample endpoints: ${sample}`
          : "Targets valid.";
      } else {
        el.previewBox.className = "preview-box preview-err";
        el.previewMessage.textContent = data.error || "Invalid targets.";
      }
    } catch (err) {
      el.previewBox.className = "preview-box preview-err";
      el.previewMessage.textContent = err.message;
    }
  }

  function setStatusBadge(status) {
    const map = {
      idle: ["status-idle", "Idle"],
      running: ["status-running", "Running"],
      completed: ["status-completed", "Completed"],
      cancelled: ["status-cancelled", "Cancelled"],
      interrupted: ["status-interrupted", "Interrupted"],
    };
    const [cls, label] = map[status] || map.idle;
    el.globalStatusBadge.className = `status-badge ${cls}`;
    el.globalStatusText.textContent = label;
  }

  function renderProgress(progress) {
    state.activeProgress = progress;
    if (!progress) {
      setStatusBadge("idle");
      el.activeScanId.hidden = true;
      el.refreshBtn.disabled = true;
      el.stopBtn.disabled = true;
      el.resumeBtn.hidden = true;
      el.deleteScanBtn.hidden = true;
      el.recoveryBanner.hidden = true;
      el.progressRatio.textContent = "0 / 0";
      el.progressPercent.textContent = "0.0%";
      el.progressFill.style.width = "0%";
      el.kpiHits.textContent = "0";
      el.kpiFailed.textContent = "0";
      el.kpiRate.innerHTML = '0.0 <span class="kpi-unit">req/s</span>';
      el.kpiTime.innerHTML = '0.0s <span class="kpi-unit">/ —</span>';
      el.errInFlight.textContent = "0";
      el.errTimeout.textContent = "0";
      el.errConnect.textContent = "0";
      el.errTls.textContent = "0";
      el.errHttp.textContent = "0";
      el.errTrace.textContent = "0";
      el.exportJsonBtn.disabled = true;
      el.exportCsvBtn.disabled = true;
      el.exportTxtBtn.disabled = true;
      el.copyEndpointsBtn.disabled = true;
      return;
    }

    const isRunning = progress.status === "running";
    const isResumable = Boolean(progress.resumable);
    setStatusBadge(progress.status);
    if (progress.target_url) {
      el.targetUrlDisplay.textContent = progress.target_url;
    }
    el.activeScanId.textContent = `#${progress.id}`;
    el.activeScanId.hidden = false;
    el.refreshBtn.disabled = false;
    el.stopBtn.disabled = !isRunning;
    el.resumeBtn.hidden = !isResumable;
    el.resumeBtn.disabled = false;
    el.recoveryResumeBtn.disabled = false;
    el.deleteScanBtn.hidden = isRunning;

    if (isResumable) {
      const verb = progress.status === "interrupted" ? "interrupted" : "paused";
      el.recoveryBannerText.textContent =
        `Scan #${progress.id} ${verb} at ${fmtNum(progress.completed)} / ${fmtNum(progress.total)} ` +
        `(${progress.percent.toFixed(1)}%, ${fmtNum(progress.succeeded)} hits preserved). Ready to resume.`;
      el.recoveryBanner.hidden = false;
    } else {
      el.recoveryBanner.hidden = true;
    }

    el.progressRatio.textContent = `${fmtNum(progress.completed)} / ${fmtNum(progress.total)}`;
    el.progressPercent.textContent = `${progress.percent.toFixed(1)}%`;
    el.progressFill.style.width = `${Math.min(100, Math.max(0, progress.percent))}%`;
    el.progressTrack.setAttribute("aria-valuenow", String(Math.round(progress.percent)));

    el.kpiHits.textContent = fmtNum(progress.succeeded);
    el.kpiFailed.textContent = fmtNum(progress.failed);
    el.kpiRate.innerHTML = `${progress.rate_per_sec.toFixed(1)} <span class="kpi-unit">req/s</span>`;
    el.kpiTime.innerHTML = `${fmtDuration(progress.elapsed_ms)} <span class="kpi-unit">/ ${fmtEta(progress.eta_secs)}</span>`;

    el.errInFlight.textContent = fmtNum(progress.in_flight);
    el.errTimeout.textContent = fmtNum(progress.errors.timeout);
    el.errConnect.textContent = fmtNum(progress.errors.connect);
    el.errTls.textContent = fmtNum(progress.errors.tls);
    el.errHttp.textContent = fmtNum(progress.errors.http);
    el.errTrace.textContent = fmtNum(progress.errors.invalid_trace);

    const hasExport = Boolean(state.activeScanId);
    el.exportJsonBtn.disabled = !hasExport;
    el.exportCsvBtn.disabled = !hasExport;
    el.exportTxtBtn.disabled = !hasExport;
    el.copyEndpointsBtn.disabled = state.results.length === 0;
  }

  function syncFilterOptions() {
    const prevColo = el.filterColo.value;
    const prevPort = el.filterPort.value;

    const colos = Array.from(new Set(state.results.map((r) => r.trace.colo))).sort();
    const ports = Array.from(new Set(state.results.map((r) => r.port))).sort((a, b) => a - b);

    el.filterColo.innerHTML = '<option value="">All Colos</option>';
    for (const c of colos) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      el.filterColo.appendChild(opt);
    }
    el.filterColo.value = colos.includes(prevColo) ? prevColo : "";

    el.filterPort.innerHTML = '<option value="">All Ports</option>';
    for (const p of ports) {
      const opt = document.createElement("option");
      opt.value = String(p);
      opt.textContent = String(p);
      el.filterPort.appendChild(opt);
    }
    el.filterPort.value = ports.includes(Number(prevPort)) ? prevPort : "";
  }

  function getFilteredSortedResults() {
    const q = el.filterQuery.value.trim().toLowerCase();
    const colo = el.filterColo.value;
    const port = el.filterPort.value ? Number(el.filterPort.value) : null;

    const filtered = state.results.filter((r) => {
      if (colo && r.trace.colo !== colo) return false;
      if (port !== null && r.port !== port) return false;
      if (q) {
        const hay = `${r.endpoint} ${r.trace.ip} ${r.trace.colo} ${r.trace.http} ${r.trace.tls} ${r.trace.sni} ${r.trace.visit_scheme}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const dir = state.sortDir === "asc" ? 1 : -1;
    const key = state.sortKey;
    filtered.sort((a, b) => {
      if (key === "latency_ms") return (a.latency_ms - b.latency_ms) * dir;
      if (key === "endpoint") return a.endpoint.localeCompare(b.endpoint) * dir;
      const va = String(a.trace[key] ?? "");
      const vb = String(b.trace[key] ?? "");
      return va.localeCompare(vb) * dir;
    });

    return filtered;
  }

  function renderResultsTable() {
    el.tabHitsCount.textContent = fmtNum(state.results.length);
    el.copyEndpointsBtn.disabled = state.results.length === 0;

    const filtered = getFilteredSortedResults();
    el.filteredSummary.textContent = `${fmtNum(filtered.length)} shown`;

    document.querySelectorAll("th.sortable").forEach((th) => {
      th.classList.remove("sorted-asc", "sorted-desc");
      if (th.dataset.sort === state.sortKey) {
        th.classList.add(state.sortDir === "asc" ? "sorted-asc" : "sorted-desc");
      }
    });

    if (filtered.length === 0) {
      el.resultsBody.innerHTML =
        '<tr class="empty-row"><td colspan="8">No matched endpoints match the current filter.</td></tr>';
      el.paginationBar.hidden = true;
      return;
    }

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    const start = (state.page - 1) * PAGE_SIZE;
    const slice = filtered.slice(start, start + PAGE_SIZE);

    const frag = document.createDocumentFragment();
    for (const r of slice) {
      const tr = document.createElement("tr");
      if (r.endpoint === state.selectedEndpoint) {
        tr.classList.add("selected-row");
      }
      tr.addEventListener("click", () => inspectResult(r));

      const cells = [
        { text: r.endpoint },
        { text: `${r.latency_ms} ms`, cls: "num" },
        { text: r.trace.ip },
        { html: `<span class="badge-colo">${escapeHtml(r.trace.colo)}</span>` },
        { text: r.trace.http },
        { html: `<span class="badge-tls">${escapeHtml(r.trace.tls)}</span>` },
        { text: r.trace.sni },
        { text: r.trace.visit_scheme },
      ];

      for (const c of cells) {
        const td = document.createElement("td");
        if (c.cls) td.className = c.cls;
        if (c.html !== undefined) {
          td.innerHTML = c.html;
        } else {
          td.textContent = c.text;
        }
        tr.appendChild(td);
      }
      frag.appendChild(tr);
    }

    el.resultsBody.innerHTML = "";
    el.resultsBody.appendChild(frag);

    if (totalPages > 1) {
      el.paginationBar.hidden = false;
      el.pageInfo.textContent = `Page ${state.page} / ${totalPages}`;
      el.prevPageBtn.disabled = state.page <= 1;
      el.nextPageBtn.disabled = state.page >= totalPages;
    } else {
      el.paginationBar.hidden = true;
    }
  }

  function renderErrorsTable() {
    el.tabErrorsCount.textContent = fmtNum(state.recentFailures.length);
    if (state.recentFailures.length === 0) {
      el.errorsBody.innerHTML =
        '<tr class="empty-row"><td colspan="3">No error samples recorded yet.</td></tr>';
      return;
    }

    const frag = document.createDocumentFragment();
    const reversed = [...state.recentFailures].reverse();
    for (const err of reversed) {
      const tr = document.createElement("tr");
      const tdEp = document.createElement("td");
      tdEp.textContent = err.endpoint;

      const tdKind = document.createElement("td");
      tdKind.innerHTML = `<span class="badge-err">${escapeHtml(err.kind)}</span>`;

      const tdMsg = document.createElement("td");
      tdMsg.className = "err-msg-cell";
      tdMsg.textContent = err.message;

      tr.append(tdEp, tdKind, tdMsg);
      frag.appendChild(tr);
    }
    el.errorsBody.innerHTML = "";
    el.errorsBody.appendChild(frag);
  }

  function inspectResult(result) {
    state.selectedEndpoint = result.endpoint;
    el.inspectorTitle.textContent = `${result.endpoint} (${result.latency_ms} ms)`;
    el.inspectorPre.textContent = JSON.stringify(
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
    el.traceInspector.hidden = false;
    renderResultsTable();
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function closeStreams() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }

  function replaceResults(list) {
    state.results = [];
    state.seenEndpoints.clear();
    for (const item of list) {
      state.seenEndpoints.add(item.endpoint);
      state.results.push(item);
    }
    syncFilterOptions();
    renderResultsTable();
  }

  function appendHit(hit) {
    if (state.seenEndpoints.has(hit.endpoint)) return;
    state.seenEndpoints.add(hit.endpoint);
    state.results.push(hit);
    syncFilterOptions();
    renderResultsTable();
  }

  async function refreshHistory() {
    try {
      const data = await apiJson("/api/scans");
      const scans = data.scans || [];
      el.scanHistory.innerHTML = "";
      if (scans.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No scans yet";
        el.scanHistory.appendChild(opt);
        return;
      }
      for (const s of scans) {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = `#${s.id} · ${s.status} · ${s.succeeded}/${s.total} hits`;
        el.scanHistory.appendChild(opt);
      }
      if (state.activeScanId) {
        el.scanHistory.value = state.activeScanId;
      }
    } catch {
      // ignore transient history errors
    }
  }

  async function fetchScanDetail(scanId, includeResults = false) {
    const detail = await apiJson(`/api/scans/${encodeURIComponent(scanId)}`);
    renderProgress(detail.progress);
    state.recentFailures = detail.recent_failures || [];
    renderErrorsTable();

    if (includeResults) {
      const resData = await apiJson(`/api/scans/${encodeURIComponent(scanId)}/results`);
      replaceResults(resData.results || []);
    }
    return detail;
  }

  function attachToScan(scanId) {
    closeStreams();
    state.activeScanId = scanId;
    state.selectedEndpoint = null;
    state.page = 1;
    el.traceInspector.hidden = true;
    el.scanHistory.value = scanId;

    // Fetch detail immediately for error samples & metadata
    fetchScanDetail(scanId, false).catch(() => {});

    el.streamModeBadge.textContent = "SSE Live";
    const es = new EventSource(`/api/scans/${encodeURIComponent(scanId)}/events`);
    state.eventSource = es;

    es.addEventListener("snapshot", (ev) => {
      const parsed = JSON.parse(ev.data);
      if (parsed.data) {
        renderProgress(parsed.data.progress);
        replaceResults(parsed.data.results || []);
        if (parsed.data.progress.status !== "running") {
          es.close();
          el.streamModeBadge.textContent = parsed.data.progress.resumable
            ? "Checkpointed"
            : "Completed";
          refreshHistory();
        }
      }
    });

    es.addEventListener("progress", (ev) => {
      const parsed = JSON.parse(ev.data);
      if (parsed.data) {
        renderProgress(parsed.data);
      }
    });

    es.addEventListener("hit", (ev) => {
      const parsed = JSON.parse(ev.data);
      if (parsed.data) {
        appendHit(parsed.data);
      }
    });

    es.addEventListener("done", (ev) => {
      const parsed = JSON.parse(ev.data);
      if (parsed.data) {
        renderProgress(parsed.data);
      }
      closeStreams();
      el.streamModeBadge.textContent = "Finished";
      fetchScanDetail(scanId, true).catch(() => {});
      refreshHistory();
    });

    es.onerror = () => {
      if (state.activeProgress && state.activeProgress.status !== "running") {
        closeStreams();
        el.streamModeBadge.textContent = "Finished";
        return;
      }
      // Fallback to HTTP polling if SSE drops
      es.close();
      state.eventSource = null;
      el.streamModeBadge.textContent = "Polling";
      if (!state.pollTimer) {
        state.pollTimer = setInterval(async () => {
          try {
            const detail = await fetchScanDetail(scanId, true);
            if (detail.progress.status !== "running") {
              closeStreams();
              el.streamModeBadge.textContent = "Finished";
              refreshHistory();
            }
          } catch {
            // keep polling until manually changed
          }
        }, 1000);
      }
    };
  }

  function buildExportUrl(format) {
    const params = new URLSearchParams({ format });
    if (el.filterColo.value) params.set("colo", el.filterColo.value);
    if (el.filterPort.value) params.set("port", el.filterPort.value);
    if (el.filterQuery.value.trim()) params.set("q", el.filterQuery.value.trim());
    return `/api/scans/${encodeURIComponent(state.activeScanId)}/results?${params.toString()}`;
  }

  function applyPreset(kind) {
    if (!state.defaults) return;
    if (kind === "default") {
      el.ipRanges.value = state.defaults.default_ip_ranges;
      el.portsInput.value = state.defaults.default_ports;
    } else if (kind === "cfv4") {
      el.ipRanges.value = "104.18.6.137, 104.18.7.137, 104.16.132.229";
      el.portsInput.value = "443, 8443, 2053";
    } else if (kind === "cfv6") {
      el.ipRanges.value = "2606:4700:4700::1111, 2606:4700:4700::1001";
      el.portsInput.value = "443, 8443";
    } else if (kind === "clear") {
      el.ipRanges.value = "";
      el.portsInput.value = "";
    }
    showFormError("");
    runPreview();
  }

  function collectFormConfig() {
    return {
      target_url: el.targetUrlInput.value.trim(),
      ip_ranges: el.ipRanges.value,
      ports: el.portsInput.value,
      concurrency: Number(el.concurrency.value) || 128,
      timeout_ms: Number(el.timeoutMs.value) || 3000,
      user_agent: el.userAgent.value.trim(),
      insecure_tls: el.insecureTls.checked,
      record_failures: el.recordFailures.checked,
    };
  }

  function applyConfigToForm(cfg) {
    if (!cfg) return;
    el.targetUrlDisplay.textContent = cfg.target_url || "";
    el.targetUrlInput.value = cfg.target_url || "";
    el.ipRanges.value = cfg.ip_ranges || "";
    el.portsInput.value = cfg.ports || "";
    el.concurrency.value = cfg.concurrency ?? 128;
    el.timeoutMs.value = cfg.timeout_ms ?? 3000;
    el.userAgent.value = cfg.user_agent || "";
    el.insecureTls.checked = Boolean(cfg.insecure_tls);
    el.recordFailures.checked = Boolean(cfg.record_failures);
  }

  async function resumeActiveScan() {
    if (!state.activeScanId) return;
    el.resumeBtn.disabled = true;
    el.recoveryResumeBtn.disabled = true;
    try {
      const resumed = await apiJson(
        `/api/scans/${encodeURIComponent(state.activeScanId)}/resume`,
        { method: "POST" }
      );
      renderProgress(resumed.progress);
      await refreshHistory();
      attachToScan(resumed.progress.id);
      showToast(`Resumed scan #${resumed.progress.id}`);
    } catch (err) {
      showToast(err.message);
      el.resumeBtn.disabled = false;
      el.recoveryResumeBtn.disabled = false;
    }
  }

  function bindEvents() {
    el.presetDefault.addEventListener("click", () => applyPreset("default"));
    el.presetCfV4.addEventListener("click", () => applyPreset("cfv4"));
    el.presetCfV6.addEventListener("click", () => applyPreset("cfv6"));
    el.presetClear.addEventListener("click", () => applyPreset("clear"));

    el.targetUrlInput.addEventListener("input", schedulePreview);
    el.ipRanges.addEventListener("input", schedulePreview);
    el.portsInput.addEventListener("input", schedulePreview);

    document.querySelectorAll("[data-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        el.targetUrlInput.value = btn.dataset.target || "";
        runPreview();
      });
    });

    document.querySelectorAll("[data-ua]").forEach((btn) => {
      btn.addEventListener("click", () => {
        el.userAgent.value = btn.dataset.ua || "";
      });
    });

    el.scanForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showFormError("");
      el.startBtn.disabled = true;

      try {
        const payload = {
          target_url: el.targetUrlInput.value.trim(),
          ip_ranges: el.ipRanges.value,
          ports: el.portsInput.value,
          concurrency: Number(el.concurrency.value) || 128,
          timeout_ms: Number(el.timeoutMs.value) || 3000,
          user_agent: el.userAgent.value.trim(),
          insecure_tls: el.insecureTls.checked,
          record_failures: el.recordFailures.checked,
        };
        const created = await apiJson("/api/scans", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        replaceResults([]);
        state.recentFailures = [];
        renderErrorsTable();
        renderProgress(created.progress);
        await refreshHistory();
        attachToScan(created.progress.id);
        showToast(`Started scan #${created.progress.id}`);
      } catch (err) {
        showFormError(err.message);
      } finally {
        el.startBtn.disabled = false;
      }
    });

    el.stopBtn.addEventListener("click", async () => {
      if (!state.activeScanId) return;
      el.stopBtn.disabled = true;
      try {
        await apiJson(`/api/scans/${encodeURIComponent(state.activeScanId)}/cancel`, {
          method: "POST",
        });
        showToast(`Stopped scan #${state.activeScanId} (checkpoint saved)`);
      } catch (err) {
        showToast(err.message);
      }
    });

    el.resumeBtn.addEventListener("click", resumeActiveScan);
    el.recoveryResumeBtn.addEventListener("click", resumeActiveScan);

    el.saveConfigBtn.addEventListener("click", async () => {
      showFormError("");
      el.saveConfigBtn.disabled = true;
      try {
        const res = await apiJson("/api/config", {
          method: "PUT",
          body: JSON.stringify(collectFormConfig()),
        });
        applyConfigToForm(res.config);
        await runPreview();
        showToast("Config saved to disk");
      } catch (err) {
        showFormError(err.message);
      } finally {
        el.saveConfigBtn.disabled = false;
      }
    });

    el.resetConfigBtn.addEventListener("click", async () => {
      showFormError("");
      el.resetConfigBtn.disabled = true;
      try {
        const res = await apiJson("/api/config/reset", { method: "POST" });
        applyConfigToForm(res.config);
        await runPreview();
        showToast("Config reset to defaults");
      } catch (err) {
        showFormError(err.message);
      } finally {
        el.resetConfigBtn.disabled = false;
      }
    });

    el.deleteScanBtn.addEventListener("click", async () => {
      if (!state.activeScanId) return;
      const deletingId = state.activeScanId;
      try {
        await apiJson(`/api/scans/${encodeURIComponent(deletingId)}`, {
          method: "DELETE",
        });
        closeStreams();
        state.activeScanId = null;
        replaceResults([]);
        state.recentFailures = [];
        renderErrorsTable();
        renderProgress(null);
        await refreshHistory();
        const scansData = await apiJson("/api/scans");
        if (scansData.scans && scansData.scans.length > 0) {
          attachToScan(scansData.scans[0].id);
        }
        showToast(`Deleted scan #${deletingId}`);
      } catch (err) {
        showToast(err.message);
      }
    });

    el.refreshBtn.addEventListener("click", async () => {
      if (!state.activeScanId) return;
      try {
        await fetchScanDetail(state.activeScanId, true);
        showToast("Progress refreshed");
      } catch (err) {
        showToast(err.message);
      }
    });

    el.scanHistory.addEventListener("change", () => {
      const id = el.scanHistory.value;
      if (id) attachToScan(id);
    });

    el.tabHits.addEventListener("click", () => {
      state.activeTab = "hits";
      el.tabHits.classList.add("active");
      el.tabErrors.classList.remove("active");
      el.tabHits.setAttribute("aria-selected", "true");
      el.tabErrors.setAttribute("aria-selected", "false");
      el.hitsToolbar.hidden = false;
      el.hitsPane.hidden = false;
      el.errorsPane.hidden = true;
      renderResultsTable();
    });

    el.tabErrors.addEventListener("click", async () => {
      state.activeTab = "errors";
      el.tabErrors.classList.add("active");
      el.tabHits.classList.remove("active");
      el.tabErrors.setAttribute("aria-selected", "true");
      el.tabHits.setAttribute("aria-selected", "false");
      el.hitsToolbar.hidden = true;
      el.hitsPane.hidden = true;
      el.paginationBar.hidden = true;
      el.errorsPane.hidden = false;
      if (state.activeScanId) {
        await fetchScanDetail(state.activeScanId, false).catch(() => {});
      }
      renderErrorsTable();
    });

    el.filterQuery.addEventListener("input", () => {
      state.page = 1;
      renderResultsTable();
    });
    el.filterColo.addEventListener("change", () => {
      state.page = 1;
      renderResultsTable();
    });
    el.filterPort.addEventListener("change", () => {
      state.page = 1;
      renderResultsTable();
    });

    document.querySelectorAll("th.sortable").forEach((th) => {
      th.addEventListener("click", () => {
        const key = th.dataset.sort;
        if (state.sortKey === key) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = key;
          state.sortDir = "asc";
        }
        renderResultsTable();
      });
    });

    el.prevPageBtn.addEventListener("click", () => {
      if (state.page > 1) {
        state.page -= 1;
        renderResultsTable();
      }
    });
    el.nextPageBtn.addEventListener("click", () => {
      state.page += 1;
      renderResultsTable();
    });

    el.copyEndpointsBtn.addEventListener("click", async () => {
      const lines = getFilteredSortedResults()
        .map((r) => r.endpoint)
        .join("\n");
      if (!lines) return;
      try {
        await navigator.clipboard.writeText(lines);
        showToast("Copied filtered IP:Port list");
      } catch {
        showToast("Clipboard unavailable");
      }
    });

    el.exportJsonBtn.addEventListener("click", () => {
      if (state.activeScanId) window.open(buildExportUrl("json"), "_blank");
    });
    el.exportCsvBtn.addEventListener("click", () => {
      if (state.activeScanId) window.location.href = buildExportUrl("csv");
    });
    el.exportTxtBtn.addEventListener("click", () => {
      if (state.activeScanId) window.location.href = buildExportUrl("txt");
    });

    el.copyTraceJsonBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(el.inspectorPre.textContent);
        showToast("Copied trace JSON");
      } catch {
        showToast("Clipboard unavailable");
      }
    });
    el.closeInspectorBtn.addEventListener("click", () => {
      state.selectedEndpoint = null;
      el.traceInspector.hidden = true;
      renderResultsTable();
    });

    el.singleProbeBtn.addEventListener("click", async () => {
      const ip = el.singleIp.value.trim();
      const port = Number(el.singlePort.value);
      if (!ip || !port) {
        showToast("Enter IP and port");
        return;
      }
      el.singleProbeBtn.disabled = true;
      el.singleProbeOut.hidden = false;
      el.singleProbeOut.textContent = "Probing...";
      try {
        const res = await apiJson("/api/probe", {
          method: "POST",
          body: JSON.stringify({
            target_url: el.targetUrlInput.value.trim(),
            ip,
            port,
            user_agent: el.userAgent.value.trim(),
            timeout_ms: Number(el.timeoutMs.value) || 3000,
            insecure_tls: el.insecureTls.checked,
          }),
        });
        el.singleProbeOut.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        el.singleProbeOut.textContent = `Error: ${err.message}`;
      } finally {
        el.singleProbeBtn.disabled = false;
      }
    });
  }

  async function init() {
    bindEvents();
    try {
      const [defaults, cfgResp] = await Promise.all([
        apiJson("/api/defaults"),
        apiJson("/api/config"),
      ]);
      state.defaults = defaults;
      if (cfgResp.config_path) {
        el.configPathText.textContent = cfgResp.config_path;
        el.configPathText.title = `Config file: ${cfgResp.config_path}`;
      } else {
        el.configPathText.textContent = "In-memory config";
      }
      applyConfigToForm(cfgResp.config);
      await runPreview();

      await refreshHistory();
      const scansData = await apiJson("/api/scans");
      if (scansData.scans && scansData.scans.length > 0) {
        attachToScan(scansData.scans[0].id);
      }
    } catch (err) {
      showFormError(`Failed to initialize UI: ${err.message}`);
    }
  }

  init();
})();
