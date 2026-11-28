# CustomScanner

A single-binary Rust batch HTTPS scanner with an embedded Web UI that probes `https://crypto.cloudflare.com/cdn-cgi/trace` (or any custom `https://` target URL) while pinning TLS SNI and HTTP `Host` to custom IPv4/IPv6 addresses and custom ports.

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
- **Embedded Web UI & API**: Zero external runtime assets or CDNs. Provides target validation preview, live SSE progress + polling fallback, sortable/filterable results table, single-endpoint quick prober, and JSON/CSV/TXT export.
- **GitHub Actions Builds**: Automatically formats, lints, tests, and builds release binaries for Linux (`x86_64` musl static & `aarch64`), macOS (`aarch64`), and Windows (`x86_64`) on every push, plus tagged GitHub Releases.

## Usage

### Run Embedded Web UI (default)

```bash
./customscanner --listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080` in your browser.

### Headless CLI Batch Scan

```bash
./customscanner scan \
  --url "https://crypto.cloudflare.com/cdn-cgi/trace" \
  --ips "45.88.194.0/24, 103.117.100.0/24–103.117.103.0/24" \
  --ports "443, 8443, 2086, 8080" \
  --concurrency 128 \
  --timeout-ms 3000 \
  --ua "CustomScanner/1.0" \
  --format json
```

## HTTP API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Embedded Web UI |
| `GET` | `/api/defaults` | Default target URL and default IP ranges/ports |
| `POST` | `/api/preview` | Validate target URL, IP ranges & ports and auto-calculate target counts |
| `POST` | `/api/probe` | Immediately probe a single `ip` and `port` |
| `POST` | `/api/scans` | Start a new batch scan |
| `GET` | `/api/scans` | List recent scans and progress summaries |
| `GET` | `/api/scans/{id}` | Fetch detailed scan progress and recent error samples |
| `GET` | `/api/scans/{id}/results` | Fetch results (`?format=json\|csv\|txt`, `?colo=`, `?port=`, `?q=`) |
| `GET` | `/api/scans/{id}/events` | Server-Sent Events stream (`snapshot`, `progress`, `hit`, `done`) |
| `POST` | `/api/scans/{id}/cancel` | Cancel an active scan |
| `DELETE` | `/api/scans/{id}` | Remove a finished scan from history |

## Building on GitHub

Every push to `main` runs `.github/workflows/ci.yml` (`cargo fmt`, `cargo clippy`, `cargo test`, and cross-platform release artifact builds). Pushing a version tag (e.g., `git tag v0.1.0 && git push origin v0.1.0`) triggers `.github/workflows/release.yml` to publish a GitHub Release with binaries and `SHA256SUMS.txt`.
