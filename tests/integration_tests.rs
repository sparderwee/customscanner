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
use customscanner::scanner::{ScanManager, ScanRequest, ScanStatus};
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
    let (mock_port, capture_rx) =
        spawn_mock_tls_server_for_host("custom.example.test", "ok").await;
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
