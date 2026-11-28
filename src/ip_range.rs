use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_IP_RANGES: &str = "45.88.194.0/24, 64.186.255.0/24, 69.63.215.0/24, \
103.117.100.0/24–103.117.103.0/24, 103.135.249.0/24, 103.135.250.0/24, \
154.12.190.0/23, 154.21.93.0/24, 154.31.116.0/22, 154.17.224.0/20, 193.110.201.0/24";

pub const DEFAULT_PORTS: &str = "9100, 5353, 21379, 80, 3128, 8888, 21116, 137, 53, 443, \
8443, 1701, 1723, 21, 22, 587, 25, 465, 445, 8080, 873, 2086, 6666, 7654, 8086, 8429, \
9200, 13128, 25565";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedEndpoint {
    V4(u32, u32),
    V6(u128, u128),
}

impl IpRangeSet {
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();

        for raw_segment in input.split([',', ';', '\n', '\r']) {
            let segment = raw_segment.split('#').next().unwrap_or("").trim();
            if segment.is_empty() {
                continue;
            }

            let normalized = normalize_range_separators(segment);
            for token in normalized.split_whitespace() {
                if token.is_empty() {
                    continue;
                }
                match parse_ip_token(token)? {
                    ParsedEndpoint::V4(start, end) => v4.push((start, end)),
                    ParsedEndpoint::V6(start, end) => v6.push((start, end)),
                }
            }
        }

        if v4.is_empty() && v6.is_empty() {
            return Err(ParseError(
                "no valid IP addresses or ranges provided".into(),
            ));
        }

        Ok(Self {
            v4: merge_u32_ranges(v4),
            v6: merge_u128_ranges(v6),
        })
    }

    pub fn ipv4_count(&self) -> u128 {
        self.v4.iter().fold(0u128, |acc, &(s, e)| {
            acc.saturating_add(u128::from(e - s) + 1)
        })
    }

    pub fn ipv6_count(&self) -> u128 {
        self.v6.iter().fold(0u128, |acc, &(s, e)| {
            let span = (e - s).saturating_add(1);
            acc.saturating_add(span)
        })
    }

    pub fn total_ips(&self) -> u128 {
        self.ipv4_count().saturating_add(self.ipv6_count())
    }

    pub fn v4_range_count(&self) -> usize {
        self.v4.len()
    }

    pub fn v6_range_count(&self) -> usize {
        self.v6.len()
    }

    pub fn iter_ips(&self) -> IpRangeIter<'_> {
        IpRangeIter {
            set: self,
            in_v6: self.v4.is_empty(),
            range_idx: 0,
            offset: 0,
        }
    }

    pub fn sample_ips(&self, limit: usize) -> Vec<IpAddr> {
        self.iter_ips().take(limit).collect()
    }

    pub fn ip_at(&self, index: u128) -> Option<IpAddr> {
        let mut rem = index;
        for &(start, end) in &self.v4 {
            let span = u128::from(end - start) + 1;
            if rem < span {
                return Some(IpAddr::V4(Ipv4Addr::from(start + rem as u32)));
            }
            rem -= span;
        }
        for &(start, end) in &self.v6 {
            let diff = end - start;
            if rem <= diff {
                return Some(IpAddr::V6(Ipv6Addr::from(start + rem)));
            }
            rem -= diff + 1;
        }
        None
    }
}

pub struct IpRangeIter<'a> {
    set: &'a IpRangeSet,
    in_v6: bool,
    range_idx: usize,
    offset: u128,
}

impl Iterator for IpRangeIter<'_> {
    type Item = IpAddr;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if !self.in_v6 {
                if let Some(&(start, end)) = self.set.v4.get(self.range_idx) {
                    let span = u128::from(end - start);
                    if self.offset <= span {
                        let ip = Ipv4Addr::from(start + self.offset as u32);
                        self.offset += 1;
                        return Some(IpAddr::V4(ip));
                    }
                    self.range_idx += 1;
                    self.offset = 0;
                } else {
                    self.in_v6 = true;
                    self.range_idx = 0;
                    self.offset = 0;
                }
            } else if let Some(&(start, end)) = self.set.v6.get(self.range_idx) {
                let span = end - start;
                if self.offset <= span {
                    let ip = Ipv6Addr::from(start + self.offset);
                    if self.offset == u128::MAX {
                        self.range_idx += 1;
                        self.offset = 0;
                    } else {
                        self.offset += 1;
                    }
                    return Some(IpAddr::V6(ip));
                }
                self.range_idx += 1;
                self.offset = 0;
            } else {
                return None;
            }
        }
    }
}

/// Streams `(IpAddr, u16)` pairs in port-outer, IP-inner order so high-concurrency
/// scans distribute traffic across distinct hosts before revisiting the same host
/// on another port.
#[derive(Debug, Clone)]
pub struct TargetCursor {
    ranges: IpRangeSet,
    ports: Vec<u16>,
    port_idx: usize,
    in_v6: bool,
    range_idx: usize,
    offset: u128,
    emitted: u64,
    limit: Option<u64>,
}

impl TargetCursor {
    pub fn new(ranges: IpRangeSet, ports: Vec<u16>, limit: Option<u64>) -> Self {
        let in_v6 = ranges.v4.is_empty();
        Self {
            ranges,
            ports,
            port_idx: 0,
            in_v6,
            range_idx: 0,
            offset: 0,
            emitted: 0,
            limit,
        }
    }

    pub fn seek(&mut self, index: u64) {
        let total_ips = self.ranges.total_ips();
        if total_ips == 0 {
            self.port_idx = self.ports.len();
            return;
        }
        let idx = u128::from(index);
        let Ok(port_idx) = usize::try_from(idx / total_ips) else {
            self.port_idx = self.ports.len();
            return;
        };
        if port_idx >= self.ports.len() {
            self.port_idx = self.ports.len();
            return;
        }
        let mut rem = idx % total_ips;
        self.port_idx = port_idx;

        for (i, &(start, end)) in self.ranges.v4.iter().enumerate() {
            let span = u128::from(end - start) + 1;
            if rem < span {
                self.in_v6 = false;
                self.range_idx = i;
                self.offset = rem;
                return;
            }
            rem -= span;
        }
        for (i, &(start, end)) in self.ranges.v6.iter().enumerate() {
            let diff = end - start;
            if rem <= diff {
                self.in_v6 = true;
                self.range_idx = i;
                self.offset = rem;
                return;
            }
            rem -= diff + 1;
        }
        self.port_idx = self.ports.len();
    }

    pub fn target_at(&self, index: u64) -> Option<(IpAddr, u16)> {
        let total_ips = self.ranges.total_ips();
        if total_ips == 0 {
            return None;
        }
        let idx = u128::from(index);
        let port_idx = usize::try_from(idx / total_ips).ok()?;
        let port = *self.ports.get(port_idx)?;
        let ip = self.ranges.ip_at(idx % total_ips)?;
        Some((ip, port))
    }

    pub fn next_target(&mut self) -> Option<(IpAddr, u16)> {
        if let Some(max) = self.limit
            && self.emitted >= max
        {
            return None;
        }

        loop {
            let port = *self.ports.get(self.port_idx)?;

            if !self.in_v6 {
                if let Some(&(start, end)) = self.ranges.v4.get(self.range_idx) {
                    let span = u128::from(end - start);
                    if self.offset <= span {
                        let ip = Ipv4Addr::from(start + self.offset as u32);
                        self.offset += 1;
                        self.emitted += 1;
                        return Some((IpAddr::V4(ip), port));
                    }
                    self.range_idx += 1;
                    self.offset = 0;
                    continue;
                }
                self.in_v6 = true;
                self.range_idx = 0;
                self.offset = 0;
                continue;
            }

            if let Some(&(start, end)) = self.ranges.v6.get(self.range_idx) {
                let span = end - start;
                if self.offset <= span {
                    let ip = Ipv6Addr::from(start + self.offset);
                    if self.offset == u128::MAX {
                        self.range_idx += 1;
                        self.offset = 0;
                    } else {
                        self.offset += 1;
                    }
                    self.emitted += 1;
                    return Some((IpAddr::V6(ip), port));
                }
                self.range_idx += 1;
                self.offset = 0;
                continue;
            }

            // Exhausted all IPs for this port; advance to the next port.
            self.port_idx += 1;
            self.in_v6 = self.ranges.v4.is_empty();
            self.range_idx = 0;
            self.offset = 0;
        }
    }
}

pub fn format_endpoint(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

pub fn parse_ports(input: &str) -> Result<Vec<u16>, ParseError> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();

    for raw_segment in input.split([',', ';', '\n', '\r']) {
        let segment = raw_segment.split('#').next().unwrap_or("").trim();
        if segment.is_empty() {
            continue;
        }

        let normalized = normalize_range_separators(segment);
        for token in normalized.split_whitespace() {
            if token.is_empty() {
                continue;
            }
            if let Some((lhs, rhs)) = split_single_range(token)? {
                let start = parse_port_num(lhs)?;
                let end = parse_port_num(rhs)?;
                if start > end {
                    return Err(ParseError(format!(
                        "invalid port range '{token}': start port {start} > end port {end}"
                    )));
                }
                for p in start..=end {
                    if seen.insert(p) {
                        ports.push(p);
                    }
                }
            } else {
                let p = parse_port_num(token)?;
                if seen.insert(p) {
                    ports.push(p);
                }
            }
        }
    }

    if ports.is_empty() {
        return Err(ParseError("no valid ports provided".into()));
    }

    Ok(ports)
}

fn parse_port_num(raw: &str) -> Result<u16, ParseError> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| ParseError(format!("invalid port '{raw}'")))?;
    if port == 0 {
        return Err(ParseError(
            "port 0 is not allowed (must be 1..=65535)".into(),
        ));
    }
    Ok(port)
}

/// Collapse whitespace surrounding range dash characters (`-`, `–`, `—`, `~`) into
/// a canonical separator (`~`) so whitespace-delimited tokens stay intact.
fn normalize_range_separators(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if is_range_sep(chars[i]) {
            while out.ends_with(char::is_whitespace) {
                out.pop();
            }
            out.push('~');
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }

    out
}

fn is_range_sep(c: char) -> bool {
    matches!(c, '-' | '\u{2013}' | '\u{2014}' | '~')
}

fn split_single_range(token: &str) -> Result<Option<(&str, &str)>, ParseError> {
    if !token.contains('~') {
        return Ok(None);
    }
    let mut parts = token.split('~');
    let lhs = parts.next().unwrap_or("");
    let rhs = parts.next().unwrap_or("");
    if parts.next().is_some() || lhs.is_empty() || rhs.is_empty() {
        return Err(ParseError(format!("malformed range expression '{token}'")));
    }
    Ok(Some((lhs, rhs)))
}

fn parse_ip_token(token: &str) -> Result<ParsedEndpoint, ParseError> {
    if let Some((lhs_raw, rhs_raw)) = split_single_range(token)? {
        let lhs = parse_single_or_cidr(lhs_raw)?;
        let rhs = parse_single_or_cidr(rhs_raw)?;
        match (lhs, rhs) {
            (ParsedEndpoint::V4(s1, _), ParsedEndpoint::V4(_, e2)) => {
                if s1 > e2 {
                    return Err(ParseError(format!(
                        "invalid IPv4 range '{token}': start exceeds end"
                    )));
                }
                Ok(ParsedEndpoint::V4(s1, e2))
            }
            (ParsedEndpoint::V6(s1, _), ParsedEndpoint::V6(_, e2)) => {
                if s1 > e2 {
                    return Err(ParseError(format!(
                        "invalid IPv6 range '{token}': start exceeds end"
                    )));
                }
                Ok(ParsedEndpoint::V6(s1, e2))
            }
            _ => Err(ParseError(format!("mismatched IPv4/IPv6 range '{token}'"))),
        }
    } else {
        parse_single_or_cidr(token)
    }
}

fn parse_single_or_cidr(raw: &str) -> Result<ParsedEndpoint, ParseError> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip_clean = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = ip_clean
            .parse()
            .map_err(|_| ParseError(format!("invalid IP in CIDR '{raw}'")))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| ParseError(format!("invalid prefix length in CIDR '{raw}'")))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ParseError(format!(
                        "invalid IPv4 prefix '/{prefix}' in '{raw}' (must be 0..=32)"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                let start = u32::from(v4) & mask;
                let end = start | !mask;
                Ok(ParsedEndpoint::V4(start, end))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ParseError(format!(
                        "invalid IPv6 prefix '/{prefix}' in '{raw}' (must be 0..=128)"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                let start = u128::from(v6) & mask;
                let end = start | !mask;
                Ok(ParsedEndpoint::V6(start, end))
            }
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| ParseError(format!("invalid IP address '{raw}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                Ok(ParsedEndpoint::V4(n, n))
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                Ok(ParsedEndpoint::V6(n, n))
            }
        }
    }
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for &(s, e) in &ranges[1..] {
        if s <= cur.1.saturating_add(1) {
            cur.1 = cur.1.max(e);
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for &(s, e) in &ranges[1..] {
        if s <= cur.1.saturating_add(1) {
            cur.1 = cur.1.max(e);
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prompt_default_ranges_and_ports() {
        let ranges = IpRangeSet::parse(DEFAULT_IP_RANGES).expect("default ranges should parse");
        // 45.88.194.0/24 (256) + 64.186.255.0/24 (256) + 69.63.215.0/24 (256)
        // + 103.117.100.0/24–103.117.103.0/24 (1024)
        // + 103.135.249.0/24 (256) + 103.135.250.0/24 (256)
        // + 154.12.190.0/23 (512) + 154.21.93.0/24 (256)
        // + 154.31.116.0/22 (1024) + 154.17.224.0/20 (4096) + 193.110.201.0/24 (256)
        assert_eq!(ranges.ipv4_count(), 8448);
        assert_eq!(ranges.ipv6_count(), 0);
        assert_eq!(ranges.total_ips(), 8448);

        let ports = parse_ports(DEFAULT_PORTS).expect("default ports should parse");
        assert_eq!(ports.len(), 29);
        assert_eq!(ports[0], 9100);
        assert_eq!(ports[ports.len() - 1], 25565);
    }

    #[test]
    fn parses_cidr_dash_ranges_and_ipv6() {
        let set = IpRangeSet::parse(
            "103.117.100.0/24 - 103.117.103.0/24, 2606:4700::1–2606:4700::4, [2606:4700:4700::1111]",
        )
        .unwrap();
        assert_eq!(set.ipv4_count(), 1024);
        assert_eq!(set.ipv6_count(), 5);
        assert_eq!(set.total_ips(), 1029);
    }

    #[test]
    fn merges_overlapping_and_adjacent_ranges() {
        let set = IpRangeSet::parse("10.0.0.1-10.0.0.5, 10.0.0.3-10.0.0.8, 10.0.0.9").unwrap();
        assert_eq!(set.ipv4_count(), 9);
        assert_eq!(set.v4_range_count(), 1);
    }

    #[test]
    fn cursor_iterates_port_outer_ip_inner() {
        let set = IpRangeSet::parse("1.1.1.1, 1.0.0.1, 2606:4700::1").unwrap();
        let ports = parse_ports("443, 8443").unwrap();
        let mut cursor = TargetCursor::new(set, ports, None);

        let mut pairs = Vec::new();
        while let Some(pair) = cursor.next_target() {
            pairs.push(pair);
        }

        assert_eq!(pairs.len(), 6);
        // First 3 targets are all IPs on port 443
        assert!(pairs[0..3].iter().all(|(_, p)| *p == 443));
        // Next 3 targets are all IPs on port 8443
        assert!(pairs[3..6].iter().all(|(_, p)| *p == 8443));
    }

    #[test]
    fn cursor_seek_and_target_at_match_sequential() {
        let set = IpRangeSet::parse("10.0.0.1-10.0.0.3, 2606:4700::1-2606:4700::2").unwrap();
        let ports = parse_ports("80, 443, 8443").unwrap();
        let mut seq_cursor = TargetCursor::new(set.clone(), ports.clone(), None);
        let mut all = Vec::new();
        while let Some(pair) = seq_cursor.next_target() {
            all.push(pair);
        }
        assert_eq!(all.len(), 15);

        let base = TargetCursor::new(set.clone(), ports.clone(), None);
        for (i, &expected) in all.iter().enumerate() {
            assert_eq!(base.target_at(i as u64), Some(expected));
            let mut seeked = TargetCursor::new(set.clone(), ports.clone(), None);
            seeked.seek(i as u64);
            assert_eq!(seeked.next_target(), Some(expected));
        }
        assert_eq!(base.target_at(15), None);
    }

    #[test]
    fn port_ranges_and_dedup() {
        let ports = parse_ports("443, 8080-8082, 443, 8443").unwrap();
        assert_eq!(ports, vec![443, 8080, 8081, 8082, 8443]);
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(IpRangeSet::parse("999.1.1.1").is_err());
        assert!(IpRangeSet::parse("10.0.0.5-10.0.0.1").is_err());
        assert!(IpRangeSet::parse("1.1.1.1-2606:4700::1").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("8080-80").is_err());
    }
}
