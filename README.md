# CustomScanner

A single-binary Rust batch HTTPS scanner with an embedded Web UI that probes `https://crypto.cloudflare.com/cdn-cgi/trace` (or any custom `https://` target URL) while pinning TLS SNI and HTTP `Host` to custom IPv4/IPv6 addresses and custom ports.

## Screenshots

### Light Mode

![CustomScanner Web UI — Light Mode](./screenshot-light.png)

### Dark Mode

![CustomScanner Web UI — Dark Mode](./screenshot-dark.png)

### Settings Page (Telegram Bot & Temp Paste)

![CustomScanner Settings — Telegram Bot & Online Temporary Paste](./screenshot-settings.png)

## Features

- **Custom `https://` Target URL & Endpoint Routing**: Defaults to `https://crypto.cloudflare.com/cdn-cgi/trace` and supports any custom `https://...` URL (HTTP/2 & HTTP/1.1 via ALPN), connecting directly over TCP+TLS to any custom `IPv4:port` or `[IPv6]:port` while deriving TLS SNI and HTTP `Host` from the target URL.
- **Flexible IP Range Parser**: Supports single IPv4/IPv6 addresses, CIDRs (`/24`, `/20`, `/120`, etc.), IP-to-IP ranges, and CIDR-to-CIDR ranges (`-`, `–`, `—`, `~`), such as `103.117.100.0/24–103.117.103.0/24`, with automatic deduplication/merging, automatic target count calculation, and lazy O(1)-memory streaming.
- **Custom Ports, Concurrency & User-Agent**: Supports comma/space/range port lists, configurable worker concurrency (`1..=5000`), per-request timeout, custom `User-Agent`, and optional TLS certificate verification bypass.
- **Structured Trace Output**: Extracts the exact six `/cdn-cgi/trace` fields for every matched `ip:port`:
  ```json
  {
    "ip": "203.0.113.42",
    "colo": "SJC",
    "http": "http/2",
    "tls": "TLSv1.3",
    "sni": "plaintext",
    "visit_scheme": "https"
  }
  ```
- **Persistent Configuration File**: Saves target URL, IP ranges, ports, concurrency, timeout, User-Agent, and options atomically to `config.json` (customizable via `--data-dir` / `--config`) and reloads them automatically on startup.
- **Interruption Recovery & Checkpointing**: Flushes every discovered hit immediately to append-only `results.ndjson` and saves exact interval checkpoints to `checkpoint.json` periodically and on `SIGINT`/`SIGTERM`. Crashed or stopped scans recover automatically on restart and resume without skipping targets or duplicating hits.
- **Telegram Bot & Online Temporary Paste Delivery**: Configure a Telegram Bot (token, chat ID, optional topic thread ID, custom Bot API base URL, file attachment or inline message, `TXT`/`CSV`/`JSON`) and/or an online temporary paste provider (`paste.rs` with automatic `pastes.dev` fallback, `pastes.dev`, `dpaste.com` with configurable expiry, or a custom HTTP POST endpoint) on the **Settings** page. Supports automatic delivery on scan completion (chaining the paste link directly into Telegram summaries when both are enabled), one-click manual filtered pushes from the Results toolbar, and built-in connectivity test buttons.
- **Embedded Preact Web UI & API**: Built with Preact + TypeScript + Vite and bundled directly into the Rust binary with zero external runtime assets or CDNs. Provides light/dark themes, live target validation preview with clickable sample endpoints, config persistence controls with unsaved-change tracking, interrupted-scan recovery banner & Resume button, live SSE progress + polling fallback with throughput sparkline and clickable top-colo filters, sortable/filterable results table with trace inspector, structured single-endpoint quick prober, dedicated Settings page, and JSON/CSV/TXT export.
- **GitHub Actions Builds**: Automatically formats, lints, tests, and builds release binaries for Linux (`x86_64` musl static & `aarch64`), macOS (`aarch64`), and Windows (`x86_64`) on every push, plus tagged GitHub Releases.

## Usage

### Run Embedded Web UI (default)

```bash
./customscanner --listen 127.0.0.1:8080 --data-dir ./customscanner-data
```

Add `--auto-resume` to automatically resume any interrupted scans on startup.
Open `http://127.0.0.1:8080` in your browser.

### Headless CLI Batch Scan & Recovery

```bash
./customscanner scan \
  --url "https://crypto.cloudflare.com/cdn-cgi/trace" \
  --ips "45.88.194.0/24, 103.117.100.0/24–103.117.103.0/24" \
  --ports "443, 8443, 2086, 8080" \
  --concurrency 128 \
  --timeout-ms 3000 \
  --ua "CustomScanner/1.0" \
  --format json

# Resume an interrupted scan from its saved checkpoint:
./customscanner scan --resume <scan_id>
```

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Embedded Web UI |
| `GET` | `/api/defaults` | Built-in default target URL, IP ranges, and ports |
| `GET` | `/api/config` | Read persisted `config.json` settings and storage paths |
| `PUT` | `/api/config` | Validate and save settings to `config.json` |
| `POST` | `/api/config/reset` | Reset `config.json` to built-in defaults |
| `GET` | `/api/settings/notifications` | Read Telegram Bot & online temporary paste settings |
| `PUT` | `/api/settings/notifications` | Validate and save Telegram Bot & temporary paste settings to `config.json` |
| `POST` | `/api/settings/notifications/test-telegram` | Send a connectivity test message via Telegram Bot API |
| `POST` | `/api/settings/notifications/test-paste` | Upload a test snippet to the configured temporary paste service |
| `POST` | `/api/preview` | Validate target URL, IP ranges & ports and auto-calculate target counts |
| `POST` | `/api/probe` | Immediately probe a single `ip` and `port` |
| `POST` | `/api/scans` | Start a new batch scan |
| `GET` | `/api/scans` | List recent and recovered scans |
| `GET` | `/api/scans/{id}` | Fetch detailed scan progress, recent error samples, and delivery history |
| `GET` | `/api/scans/{id}/results` | Fetch results (`?format=json\|csv\|txt`, `?colo=`, `?port=`, `?q=`) |
| `GET` | `/api/scans/{id}/events` | Server-Sent Events stream (`snapshot`, `progress`, `hit`, `delivery`, `done`) |
| `POST` | `/api/scans/{id}/push` | Push scan results (with optional filters/format) to `telegram`, `paste`, or `both` |
| `POST` | `/api/scans/{id}/cancel` | Stop an active scan and persist its checkpoint |
| `POST` | `/api/scans/{id}/resume` | Resume an interrupted or cancelled scan from its checkpoint |
| `DELETE` | `/api/scans/{id}` | Remove a non-running scan from history and disk |

## Developing the Embedded Web UI

Prebuilt static assets in `web/dist/` are committed so `cargo build` and CI require only Rust (no Node.js needed). To iterate on the Preact UI locally:

```bash
cd web
npm install
npm run dev    # Vite dev server on http://127.0.0.1:5173 (proxies /api -> 127.0.0.1:8080)
npm run build  # Typecheck and rebuild web/dist/ embedded by src/web.rs
```

## Building on GitHub

Every push to `main` runs `.github/workflows/ci.yml` (`cargo fmt`, `cargo clippy`, `cargo test`, and cross-platform release artifact builds). Pushing a version tag (e.g., `git tag v0.1.0 && git push origin v0.1.0`) triggers `.github/workflows/release.yml` to publish a GitHub Release with binaries and `SHA256SUMS.txt`.
