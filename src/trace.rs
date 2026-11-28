use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Structured subset of Cloudflare `/cdn-cgi/trace` response fields returned
/// for every matched custom `ip:port`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceFields {
    pub ip: String,
    pub colo: String,
    pub http: String,
    pub tls: String,
    pub sni: String,
    pub visit_scheme: String,
}

impl TraceFields {
    pub fn parse(body: &str) -> Result<Self, String> {
        let mut map: HashMap<&str, &str> = HashMap::with_capacity(16);

        for raw_line in body.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err("response body is not key=value trace format".into());
            };
            map.insert(k.trim(), v.trim());
        }

        let get_req = |key: &str| -> Result<String, String> {
            match map.get(key).copied() {
                Some(v) if !v.is_empty() => Ok(v.to_string()),
                _ => Err(format!("missing required trace field '{key}'")),
            }
        };

        Ok(Self {
            ip: get_req("ip")?,
            colo: get_req("colo")?,
            http: get_req("http")?,
            tls: get_req("tls")?,
            sni: get_req("sni")?,
            visit_scheme: get_req("visit_scheme")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cloudflare_trace() {
        let body = "\
fl=480f32
h=crypto.cloudflare.com
ip=43.225.142.167
ts=1795853606.000
visit_scheme=https
uag=curl/8.7.1
colo=BKK
sliver=none
http=http/2
loc=TH
tls=TLSv1.3
sni=plaintext
warp=off
gateway=off
rbi=off
kex=X25519
";
        let fields = TraceFields::parse(body).expect("valid trace should parse");
        assert_eq!(
            fields,
            TraceFields {
                ip: "43.225.142.167".into(),
                colo: "BKK".into(),
                http: "http/2".into(),
                tls: "TLSv1.3".into(),
                sni: "plaintext".into(),
                visit_scheme: "https".into(),
            }
        );

        let json: serde_json::Value = serde_json::to_value(&fields).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 6);
        for key in ["ip", "colo", "http", "tls", "sni", "visit_scheme"] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn rejects_html_or_incomplete_body() {
        assert!(TraceFields::parse("<html><body>hello</body></html>").is_err());
        assert!(TraceFields::parse("ip=1.2.3.4\ncolo=SJC\n").is_err());
    }
}
