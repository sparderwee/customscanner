use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{
    ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::trace::TraceFields;

pub const TARGET_HOST: &str = "crypto.cloudflare.com";
pub const TARGET_PATH: &str = "/cdn-cgi/trace";
pub const TARGET_URL: &str = "https://crypto.cloudflare.com/cdn-cgi/trace";
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (compatible; CustomScanner/0.1)";

const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUrl {
    pub url: String,
    pub host: String,
    pub host_header: String,
    pub path_and_query: String,
    pub require_trace_body: bool,
}

impl TargetUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let input = if trimmed.is_empty() {
            TARGET_URL
        } else {
            trimmed
        };

        if !input
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            return Err("target URL must start with https://".into());
        }

        let uri: Uri = input
            .parse()
            .map_err(|e| format!("invalid target URL '{input}': {e}"))?;

        if !uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
        {
            return Err("target URL must start with https://".into());
        }

        let authority = uri
            .authority()
            .ok_or_else(|| "target URL must include a hostname".to_string())?;
        if authority.as_str().contains('@') {
            return Err("target URL must not contain credentials".into());
        }

        let raw_host = authority.host();
        if raw_host.is_empty() {
            return Err("target URL must include a hostname".into());
        }
        let sni_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        ServerName::try_from(sni_host.as_str())
            .map_err(|e| format!("invalid target hostname '{sni_host}': {e}"))?;

        let host_header = match authority.port_u16() {
            Some(p) if p != 443 => format!("{raw_host}:{p}"),
            _ => raw_host.to_string(),
        };
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let require_trace_body = uri.path().ends_with("/cdn-cgi/trace");
        let url = format!("https://{host_header}{path_and_query}");

        Ok(Self {
            url,
            host: sni_host,
            host_header,
            path_and_query,
            require_trace_body,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ProbeSuccess {
    pub status_code: u16,
    pub latency_ms: u64,
    pub trace: TraceFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeErrorKind {
    Timeout,
    Connect,
    Tls,
    Http,
    InvalidTrace,
}

#[derive(Debug, Clone)]
pub struct ProbeError {
    pub kind: ProbeErrorKind,
    pub message: String,
}

impl ProbeError {
    fn new(kind: ProbeErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ProbeError {}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
struct NoCertificateVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

fn build_tls_config(insecure_tls: bool) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let supported = provider.signature_verification_algorithms;

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring provider supports safe default TLS protocol versions");

    let mut cfg = if insecure_tls {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { supported }))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[derive(Clone)]
pub struct Prober {
    tls_connector: TlsConnector,
    target: TargetUrl,
    host_header: HeaderValue,
    user_agent: HeaderValue,
    timeout: Duration,
    server_name: ServerName<'static>,
}

impl Prober {
    pub fn new(
        target_url: &str,
        user_agent: &str,
        timeout: Duration,
        insecure_tls: bool,
    ) -> Result<Self, String> {
        let target = TargetUrl::parse(target_url)?;
        let ua_trimmed = user_agent.trim();
        let ua_str = if ua_trimmed.is_empty() {
            DEFAULT_USER_AGENT
        } else {
            ua_trimmed
        };
        let user_agent = HeaderValue::from_str(ua_str)
            .map_err(|e| format!("invalid User-Agent header value: {e}"))?;
        let host_header = HeaderValue::from_str(&target.host_header)
            .map_err(|e| format!("invalid target Host header: {e}"))?;
        let server_name = ServerName::try_from(target.host.as_str())
            .map_err(|e| format!("invalid target SNI host: {e}"))?
            .to_owned();
        let tls_connector = TlsConnector::from(build_tls_config(insecure_tls));

        Ok(Self {
            tls_connector,
            target,
            host_header,
            user_agent,
            timeout,
            server_name,
        })
    }

    pub fn target_url(&self) -> &str {
        &self.target.url
    }

    pub async fn probe(&self, ip: IpAddr, port: u16) -> Result<ProbeSuccess, ProbeError> {
        let started = Instant::now();
        let res = tokio::time::timeout(self.timeout, self.probe_inner(ip, port)).await;
        match res {
            Ok(Ok((status_code, trace))) => Ok(ProbeSuccess {
                status_code,
                latency_ms: started.elapsed().as_millis() as u64,
                trace,
            }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(ProbeError::new(
                ProbeErrorKind::Timeout,
                format!("request timed out after {}ms", self.timeout.as_millis()),
            )),
        }
    }

    async fn probe_inner(&self, ip: IpAddr, port: u16) -> Result<(u16, TraceFields), ProbeError> {
        let addr = SocketAddr::new(ip, port);
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| ProbeError::new(ProbeErrorKind::Connect, e.to_string()))?;
        let _ = tcp.set_nodelay(true);

        let tls_stream = self
            .tls_connector
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| ProbeError::new(ProbeErrorKind::Tls, e.to_string()))?;

        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let tls_version = format_tls_version(tls_stream.get_ref().1.protocol_version());
        let io = TokioIo::new(tls_stream);

        let (status, body_bytes) = if is_h2 {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;
            let _conn_guard = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));

            let req = Request::builder()
                .method(Method::GET)
                .uri(&self.target.url)
                .header(header::USER_AGENT, self.user_agent.clone())
                .header(header::ACCEPT, "*/*")
                .body(Empty::<Bytes>::new())
                .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;
            let status = resp.status();
            let body = read_body_limited(
                resp.into_body(),
                MAX_BODY_BYTES,
                self.target.require_trace_body,
            )
            .await?;
            (status, body)
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;
            let _conn_guard = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));

            let req = Request::builder()
                .method(Method::GET)
                .uri(&self.target.path_and_query)
                .header(header::HOST, self.host_header.clone())
                .header(header::USER_AGENT, self.user_agent.clone())
                .header(header::ACCEPT, "*/*")
                .header(header::CONNECTION, "close")
                .body(Empty::<Bytes>::new())
                .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;
            let status = resp.status();
            let body = read_body_limited(
                resp.into_body(),
                MAX_BODY_BYTES,
                self.target.require_trace_body,
            )
            .await?;
            (status, body)
        };

        if status != StatusCode::OK {
            return Err(ProbeError::new(
                ProbeErrorKind::Http,
                format!("unexpected HTTP status {}", status.as_u16()),
            ));
        }

        let trace = if self.target.require_trace_body {
            let body_text = String::from_utf8(body_bytes).map_err(|e| {
                ProbeError::new(ProbeErrorKind::InvalidTrace, format!("non-UTF8 body: {e}"))
            })?;
            TraceFields::parse(&body_text)
                .map_err(|msg| ProbeError::new(ProbeErrorKind::InvalidTrace, msg))?
        } else {
            let body_text = String::from_utf8_lossy(&body_bytes);
            TraceFields::parse(&body_text).unwrap_or_else(|_| TraceFields {
                ip: ip.to_string(),
                colo: "-".to_string(),
                http: if is_h2 { "http/2" } else { "http/1.1" }.to_string(),
                tls: tls_version,
                sni: "plaintext".to_string(),
                visit_scheme: "https".to_string(),
            })
        };

        Ok((status.as_u16(), trace))
    }
}

fn format_tls_version(ver: Option<ProtocolVersion>) -> String {
    match ver {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(other) => format!("{other:?}"),
        None => "unknown".to_string(),
    }
}

async fn read_body_limited(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
    strict_limit: bool,
) -> Result<Vec<u8>, ProbeError> {
    let mut buf = Vec::with_capacity(512);
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| ProbeError::new(ProbeErrorKind::Http, e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                if strict_limit {
                    return Err(ProbeError::new(
                        ProbeErrorKind::InvalidTrace,
                        "response body exceeded 64 KiB limit",
                    ));
                }
                let remaining = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&data[..remaining]);
                break;
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_strict_and_insecure_probers() {
        assert!(Prober::new(TARGET_URL, "CustomAgent/2.0", Duration::from_secs(2), false).is_ok());
        assert!(Prober::new("", "", Duration::from_secs(2), true).is_ok());
        assert!(Prober::new(TARGET_URL, "bad\r\nheader", Duration::from_secs(2), false).is_err());
    }

    #[test]
    fn validates_custom_https_target_urls() {
        let default = TargetUrl::parse("").unwrap();
        assert_eq!(default.url, TARGET_URL);
        assert_eq!(default.host, "crypto.cloudflare.com");
        assert!(default.require_trace_body);

        let custom_trace = TargetUrl::parse("https://www.cloudflare.com/cdn-cgi/trace").unwrap();
        assert_eq!(custom_trace.host, "www.cloudflare.com");
        assert_eq!(custom_trace.host_header, "www.cloudflare.com");
        assert_eq!(custom_trace.path_and_query, "/cdn-cgi/trace");
        assert!(custom_trace.require_trace_body);

        let custom_path = TargetUrl::parse("https://example.com/health?v=1").unwrap();
        assert_eq!(custom_path.url, "https://example.com/health?v=1");
        assert_eq!(custom_path.host, "example.com");
        assert_eq!(custom_path.path_and_query, "/health?v=1");
        assert!(!custom_path.require_trace_body);

        let root_only = TargetUrl::parse("https://example.com").unwrap();
        assert_eq!(root_only.url, "https://example.com/");
        assert_eq!(root_only.path_and_query, "/");

        assert!(TargetUrl::parse("http://crypto.cloudflare.com/cdn-cgi/trace").is_err());
        assert!(TargetUrl::parse("crypto.cloudflare.com/cdn-cgi/trace").is_err());
        assert!(TargetUrl::parse("https://").is_err());
    }
}
