use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls_pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use customscanner::ip_range::{DEFAULT_IP_RANGES, DEFAULT_PORTS};
use customscanner::probe::{Prober, TARGET_HOST, TARGET_URL};
use customscanner::scanner::{ErrorBreakdown, ScanManager, ScanRequest, ScanResult, ScanStatus};
use customscanner::storage::{ScanCheckpoint, Storage};
use customscanner::trace::TraceFields;
use customscanner::web::build_router;

const SAMPLE_TRACE: &str = "\
fl=123f45
h=crypto.cloudflare.com
ip=203.0.113.42
ts=1795853606.000
visit_scheme=https
uag=CustomTestUA/9.9
colo=SJC
sliver=none
http=http/1.1
loc=US
tls=TLSv1.3
sni=plaintext
warp=off
";

async fn spawn_mock_tls_server_for_host(
    cert_host: &str,
    body_text: &'static str,
) -> (u16, oneshot::Receiver<(Option<String>, String)>) {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let certified = rcgen::generate_simple_self_signed(vec![cert_host.to_string()])
        .expect("generate self-signed cert");
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server TLS cert");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let mut captured_tx = Some(tx);
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let tx_opt = captured_tx.take();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let sni = tls.get_ref().1.server_name().map(str::to_string);
                let mut req_buf = vec![0u8; 4096];
                let n = tls.read(&mut req_buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]).to_string();

                if let Some(tx) = tx_opt {
                    let _ = tx.send((sni, req_text));
                }

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_text.len(),
                    body_text
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (port, rx)
}

async fn spawn_mock_cf_tls_server() -> (u16, oneshot::Receiver<(Option<String>, String)>) {
    spawn_mock_tls_server_for_host(TARGET_HOST, SAMPLE_TRACE).await
}

async fn http_request(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    body: Option<String>,
) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect test web");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1");
    let payload = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Bytes::from(b)
    } else {
        Bytes::new()
    };

    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn prober_uses_custom_ip_port_sni_host_and_ua() {
    let (mock_port, capture_rx) = spawn_mock_cf_tls_server().await;
    let prober = Prober::new(TARGET_URL, "CustomTestUA/9.9", Duration::from_secs(3), true)
        .expect("construct insecure prober");

    let success = prober
        .probe(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_port)
        .await
        .expect("probe against local mock TLS server should succeed");

    assert_eq!(success.status_code, 200);
    assert_eq!(success.trace.ip, "203.0.113.42");
    assert_eq!(success.trace.colo, "SJC");
    assert_eq!(success.trace.http, "http/1.1");
    assert_eq!(success.trace.tls, "TLSv1.3");
    assert_eq!(success.trace.sni, "plaintext");
    assert_eq!(success.trace.visit_scheme, "https");

    let (sni, raw_req) = capture_rx.await.expect("receive captured request");
    assert_eq!(sni.as_deref(), Some("crypto.cloudflare.com"));
    let lower = raw_req.to_ascii_lowercase();
    assert!(raw_req.starts_with("GET /cdn-cgi/trace HTTP/1.1\r\n"));
    assert!(
        lower.contains("host: crypto.cloudflare.com\r\n"),
        "expected Host header without custom port, got: {raw_req}"
    );
    assert!(
        lower.contains("user-agent: customtestua/9.9\r\n"),
        "expected custom UA, got: {raw_req}"
    );
}

#[tokio::test]
async fn prober_supports_custom_https_target_urls() {
    let (mock_port, capture_rx) = spawn_mock_tls_server_for_host("custom.example.test", "ok").await;
    let prober = Prober::new(
        "https://custom.example.test/health?check=1",
        "CustomUrlAgent/1.0",
        Duration::from_secs(3),
        true,
    )
    .expect("construct custom URL prober");

    let success = prober
        .probe(IpAddr::V4(Ipv4Addr::LOCALHOST), mock_port)
        .await
        .expect("probe against custom HTTPS endpoint should succeed");

    assert_eq!(success.status_code, 200);
    assert_eq!(success.trace.ip, "127.0.0.1");
    assert_eq!(success.trace.http, "http/1.1");
    assert_eq!(success.trace.tls, "TLSv1.3");
    assert_eq!(success.trace.visit_scheme, "https");

    let (sni, raw_req) = capture_rx.await.expect("receive captured custom request");
    assert_eq!(sni.as_deref(), Some("custom.example.test"));
    let lower = raw_req.to_ascii_lowercase();
    assert!(raw_req.starts_with("GET /health?check=1 HTTP/1.1\r\n"));
    assert!(lower.contains("host: custom.example.test\r\n"));
}

#[tokio::test]
async fn web_ui_and_api_end_to_end() {
    let (mock_port, _rx) = spawn_mock_cf_tls_server().await;

    let manager = ScanManager::new();
    let app = build_router(manager);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Embedded Web UI assets
    let (status, html) = http_request(addr, Method::GET, "/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("CustomScanner"));
    assert!(html.contains("crypto.cloudflare.com/cdn-cgi/trace"));

    let (status, css) = http_request(addr, Method::GET, "/assets/style.css", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(css.contains(".workspace"));

    let (status, js) = http_request(addr, Method::GET, "/assets/app.js", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(js.contains("/api/scans"));

    // Preview default ranges + ports from user specification
    let preview_body = serde_json::json!({
        "ip_ranges": DEFAULT_IP_RANGES,
        "ports": DEFAULT_PORTS
    })
    .to_string();
    let (status, body) = http_request(addr, Method::POST, "/api/preview", Some(preview_body)).await;
    assert_eq!(status, StatusCode::OK);
    let preview: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["ipv4_count"], "8448");
    assert_eq!(preview["port_count"], 29);
    assert_eq!(preview["total_targets"], "244992");

    // Preview rejects non-https target URL
    let bad_preview = serde_json::json!({
        "target_url": "http://crypto.cloudflare.com/cdn-cgi/trace",
        "ip_ranges": "127.0.0.1",
        "ports": "443"
    })
    .to_string();
    let (status, body) = http_request(addr, Method::POST, "/api/preview", Some(bad_preview)).await;
    assert_eq!(status, StatusCode::OK);
    let bad_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bad_json["ok"], false);

    // Start a real scan against our local TLS mock on custom port
    let scan_req = ScanRequest {
        target_url: TARGET_URL.into(),
        ip_ranges: "127.0.0.1".into(),
        ports: mock_port.to_string(),
        concurrency: 4,
        timeout_ms: 3000,
        user_agent: "BatchAgent/1.0".into(),
        insecure_tls: true,
        record_failures: true,
    };
    let (status, created_body) = http_request(
        addr,
        Method::POST,
        "/api/scans",
        Some(serde_json::to_string(&scan_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_str(&created_body).unwrap();
    let scan_id = created["progress"]["id"].as_str().unwrap().to_string();

    // Poll progress until completed
    let mut final_status = ScanStatus::Running;
    for _ in 0..40 {
        let (st, detail_body) =
            http_request(addr, Method::GET, &format!("/api/scans/{scan_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        let detail: serde_json::Value = serde_json::from_str(&detail_body).unwrap();
        if detail["progress"]["status"] == "completed" {
            final_status = ScanStatus::Completed;
            assert_eq!(detail["progress"]["succeeded"], 1);
            assert_eq!(detail["progress"]["failed"], 0);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(final_status, ScanStatus::Completed);

    // Fetch JSON results and verify exact 6 trace fields
    let (st, res_body) = http_request(
        addr,
        Method::GET,
        &format!("/api/scans/{scan_id}/results"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let res_json: serde_json::Value = serde_json::from_str(&res_body).unwrap();
    assert_eq!(res_json["total"], 1);
    let trace = &res_json["results"][0]["trace"];
    assert_eq!(trace["ip"], "203.0.113.42");
    assert_eq!(trace["colo"], "SJC");
    assert_eq!(trace["http"], "http/1.1");
    assert_eq!(trace["tls"], "TLSv1.3");
    assert_eq!(trace["sni"], "plaintext");
    assert_eq!(trace["visit_scheme"], "https");

    // Fetch CSV export
    let (st, csv_body) = http_request(
        addr,
        Method::GET,
        &format!("/api/scans/{scan_id}/results?format=csv"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(csv_body.contains(
        "endpoint,target_ip,port,latency_ms,status_code,ip,colo,http,tls,sni,visit_scheme"
    ));
    assert!(csv_body.contains(&format!("127.0.0.1:{mock_port}")));
}

#[tokio::test]
async fn config_persistence_across_restarts() {
    let tmp_dir =
        std::env::temp_dir().join(format!("customscanner-persist-{}", uuid::Uuid::new_v4()));

    // First run: save custom config via HTTP API.
    {
        let storage = Storage::new(tmp_dir.clone(), None).unwrap();
        let manager = ScanManager::with_storage(storage).unwrap();
        let app = build_router(manager);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let payload = serde_json::json!({
            "target_url": "https://www.cloudflare.com/cdn-cgi/trace",
            "ip_ranges": "104.18.6.137, 104.18.7.137",
            "ports": "443, 8443",
            "concurrency": 64,
            "timeout_ms": 2500,
            "user_agent": "PersistentAgent/2.0",
            "insecure_tls": true,
            "record_failures": true
        })
        .to_string();
        let (st, body) = http_request(addr, Method::PUT, "/api/config", Some(payload)).await;
        assert_eq!(st, StatusCode::OK, "save config failed: {body}");
    }

    // Second run (simulated restart): reload from same data dir and verify config persisted.
    {
        let storage = Storage::new(tmp_dir.clone(), None).unwrap();
        let manager = ScanManager::with_storage(storage).unwrap();
        let app = build_router(manager);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (st, body) = http_request(addr, Method::GET, "/api/config", None).await;
        assert_eq!(st, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["persistent"], true);
        assert_eq!(
            json["config"]["target_url"],
            "https://www.cloudflare.com/cdn-cgi/trace"
        );
        assert_eq!(json["config"]["ip_ranges"], "104.18.6.137, 104.18.7.137");
        assert_eq!(json["config"]["ports"], "443, 8443");
        assert_eq!(json["config"]["concurrency"], 64);
        assert_eq!(json["config"]["user_agent"], "PersistentAgent/2.0");
        assert_eq!(json["config"]["insecure_tls"], true);

        let (st, _) = http_request(addr, Method::POST, "/api/config/reset", None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, reset_body) = http_request(addr, Method::GET, "/api/config", None).await;
        assert_eq!(st, StatusCode::OK);
        let reset_json: serde_json::Value = serde_json::from_str(&reset_body).unwrap();
        assert_eq!(reset_json["config"]["target_url"], TARGET_URL);
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn interrupted_scan_recovers_and_resumes_without_duplicates() {
    let tmp_dir =
        std::env::temp_dir().join(format!("customscanner-recover-{}", uuid::Uuid::new_v4()));
    let (port_a, _rx_a) = spawn_mock_cf_tls_server().await;
    let (port_b, _rx_b) = spawn_mock_cf_tls_server().await;

    // Simulate a crash mid-scan: status still `running` on disk, index 0 already completed
    // and flushed to `results.ndjson`, index 1 not yet probed.
    let storage = Storage::new(tmp_dir.clone(), None).unwrap();
    let scan_id = "crash001".to_string();
    let cfg = ScanRequest {
        target_url: TARGET_URL.into(),
        ip_ranges: "127.0.0.1".into(),
        ports: format!("{port_a}, {port_b}"),
        concurrency: 2,
        timeout_ms: 3000,
        user_agent: "RecoveryAgent/1.0".into(),
        insecure_tls: true,
        record_failures: false,
    };
    let checkpoint = ScanCheckpoint {
        version: ScanCheckpoint::current_version(),
        id: scan_id.clone(),
        status: ScanStatus::Running,
        config: cfg,
        total_ips: "1".into(),
        port_count: 2,
        total: 2,
        committed_index: 1,
        completed_ranges: Vec::new(),
        succeeded: 1,
        failed: 0,
        elapsed_ms: 150,
        started_at_unix_ms: 1_700_000_000_000,
        finished_at_unix_ms: None,
        updated_at_unix_ms: 1_700_000_000_150,
        errors: ErrorBreakdown::default(),
    };
    storage.save_checkpoint(&checkpoint).unwrap();
    storage
        .append_result(
            &scan_id,
            &ScanResult {
                target_ip: "127.0.0.1".into(),
                port: port_a,
                endpoint: format!("127.0.0.1:{port_a}"),
                latency_ms: 42,
                status_code: 200,
                trace: TraceFields {
                    ip: "203.0.113.42".into(),
                    colo: "SJC".into(),
                    http: "http/1.1".into(),
                    tls: "TLSv1.3".into(),
                    sni: "plaintext".into(),
                    visit_scheme: "https".into(),
                },
            },
        )
        .unwrap();

    // Restart server against the same storage directory.
    let restarted_storage = Storage::new(tmp_dir.clone(), None).unwrap();
    let manager = ScanManager::with_storage(restarted_storage).unwrap();
    let app = build_router(manager);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Verify scan was automatically detected as `interrupted` and `resumable`.
    let (st, detail_body) =
        http_request(addr, Method::GET, &format!("/api/scans/{scan_id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    let detail: serde_json::Value = serde_json::from_str(&detail_body).unwrap();
    assert_eq!(detail["progress"]["status"], "interrupted");
    assert_eq!(detail["progress"]["resumable"], true);
    assert_eq!(detail["progress"]["completed"], 1);
    assert_eq!(detail["progress"]["succeeded"], 1);

    // Resume the interrupted scan.
    let (st, resume_body) = http_request(
        addr,
        Method::POST,
        &format!("/api/scans/{scan_id}/resume"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "resume failed: {resume_body}");

    // Poll until completed.
    let mut done = false;
    for _ in 0..40 {
        let (st, body) =
            http_request(addr, Method::GET, &format!("/api/scans/{scan_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        let d: serde_json::Value = serde_json::from_str(&body).unwrap();
        if d["progress"]["status"] == "completed" {
            assert_eq!(d["progress"]["completed"], 2);
            assert_eq!(d["progress"]["succeeded"], 2);
            assert_eq!(d["progress"]["resumable"], false);
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done, "resumed scan did not complete in time");

    // Verify both endpoints exist with zero duplicates.
    let (st, res_body) = http_request(
        addr,
        Method::GET,
        &format!("/api/scans/{scan_id}/results"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let res_json: serde_json::Value = serde_json::from_str(&res_body).unwrap();
    assert_eq!(res_json["total"], 2);
    let endpoints: Vec<&str> = res_json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["endpoint"].as_str().unwrap())
        .collect();
    assert!(endpoints.contains(&format!("127.0.0.1:{port_a}").as_str()));
    assert!(endpoints.contains(&format!("127.0.0.1:{port_b}").as_str()));

    // Verify a subsequent restart loads the finished scan cleanly from disk.
    let final_storage = Storage::new(tmp_dir.clone(), None).unwrap();
    let final_manager = ScanManager::with_storage(final_storage).unwrap();
    let loaded_job = final_manager.get(&scan_id).await.unwrap();
    assert_eq!(loaded_job.status().await, ScanStatus::Completed);
    assert_eq!(loaded_job.results().await.len(), 2);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn spawn_mock_http_sink(
    status_line: &'static str,
    response_body: &'static str,
) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = tx.send(raw);

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (port, rx)
}

#[tokio::test]
async fn telegram_and_paste_delivery_settings_and_push() {
    let tmp_dir =
        std::env::temp_dir().join(format!("customscanner-notify-{}", uuid::Uuid::new_v4()));
    let (mock_tls_port, _tls_rx) = spawn_mock_cf_tls_server().await;
    let (tg_port, mut tg_rx) =
        spawn_mock_http_sink("200 OK", r#"{"ok":true,"result":{"message_id":42}}"#).await;
    let (paste_port, mut paste_rx) =
        spawn_mock_http_sink("201 Created", "https://paste.example.test/raw99\n").await;

    let storage = Storage::new(tmp_dir.clone(), None).unwrap();
    let manager = ScanManager::with_storage(storage).unwrap();
    let app = build_router(manager);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Save Telegram & Paste delivery settings via dedicated settings API.
    let notify_payload = serde_json::json!({
        "telegram": {
            "enabled": true,
            "bot_token": "99999:TESTTOKEN",
            "chat_id": "-100555666",
            "message_thread_id": "12",
            "api_base_url": format!("http://127.0.0.1:{tg_port}"),
            "auto_send": false,
            "send_as_file": true,
            "only_when_hits": true,
            "format": "txt"
        },
        "paste": {
            "enabled": true,
            "provider": "custom",
            "custom_url": format!("http://127.0.0.1:{paste_port}/upload"),
            "expiry_days": 7,
            "auto_upload": false,
            "only_when_hits": true,
            "format": "txt"
        }
    })
    .to_string();

    let (st, save_body) = http_request(
        addr,
        Method::PUT,
        "/api/settings/notifications",
        Some(notify_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "save settings failed: {save_body}");

    // Test Telegram & Paste connectivity endpoints.
    let (st, tg_test_body) = http_request(
        addr,
        Method::POST,
        "/api/settings/notifications/test-telegram",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "test telegram failed: {tg_test_body}");
    let tg_req = tg_rx.recv().await.expect("receive test telegram request");
    assert!(tg_req.starts_with("POST /bot99999:TESTTOKEN/sendMessage HTTP/1.1\r\n"));
    assert!(tg_req.contains("-100555666"));

    let (st, paste_test_body) = http_request(
        addr,
        Method::POST,
        "/api/settings/notifications/test-paste",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "test paste failed: {paste_test_body}");
    let paste_test_json: serde_json::Value = serde_json::from_str(&paste_test_body).unwrap();
    assert_eq!(
        paste_test_json["delivery"]["url"],
        "https://paste.example.test/raw99"
    );
    let _ = paste_rx.recv().await.expect("receive test paste request");

    // Start a scan and verify notification settings are preserved in config.json.
    let scan_req = ScanRequest {
        target_url: TARGET_URL.into(),
        ip_ranges: "127.0.0.1".into(),
        ports: mock_tls_port.to_string(),
        concurrency: 2,
        timeout_ms: 3000,
        user_agent: "NotifyTestAgent/1.0".into(),
        insecure_tls: true,
        record_failures: false,
    };
    let (st, created_body) = http_request(
        addr,
        Method::POST,
        "/api/scans",
        Some(serde_json::to_string(&scan_req).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_str(&created_body).unwrap();
    let scan_id = created["progress"]["id"].as_str().unwrap().to_string();

    for _ in 0..40 {
        let (_, body) =
            http_request(addr, Method::GET, &format!("/api/scans/{scan_id}"), None).await;
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        if detail["progress"]["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify notification settings were NOT overwritten by start_scan.
    let (st, get_notify_body) =
        http_request(addr, Method::GET, "/api/settings/notifications", None).await;
    assert_eq!(st, StatusCode::OK);
    let get_notify: serde_json::Value = serde_json::from_str(&get_notify_body).unwrap();
    assert_eq!(get_notify["notifications"]["telegram"]["enabled"], true);
    assert_eq!(get_notify["notifications"]["paste"]["enabled"], true);

    // Manually push scan results to both paste and telegram.
    let push_body = serde_json::json!({ "target": "both", "format": "txt" }).to_string();
    let (st, push_resp_body) = http_request(
        addr,
        Method::POST,
        &format!("/api/scans/{scan_id}/push"),
        Some(push_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "push failed: {push_resp_body}");
    let push_json: serde_json::Value = serde_json::from_str(&push_resp_body).unwrap();
    assert_eq!(push_json["ok"], true);
    assert_eq!(push_json["deliveries"].as_array().unwrap().len(), 2);

    let paste_req = paste_rx.recv().await.expect("receive scan paste upload");
    assert!(paste_req.contains(&format!("127.0.0.1:{mock_tls_port}")));

    let tg_doc_req = tg_rx.recv().await.expect("receive scan telegram document");
    assert!(tg_doc_req.starts_with("POST /bot99999:TESTTOKEN/sendDocument HTTP/1.1\r\n"));
    assert!(tg_doc_req.contains("https://paste.example.test/raw99"));
    assert!(tg_doc_req.contains(&format!("127.0.0.1:{mock_tls_port}")));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
