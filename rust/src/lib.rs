//! Argus real-ip — resolve the true client IP behind proxies/CDNs, fail-closed.
//! Byte-identical canonicalization to the Node reference (see ../spec/README.md).

use std::net::IpAddr;

mod resolver;
pub use resolver::{create_resolver, parse_cdn_ranges, Resolver, ResolverOptions, KNOWN_CDNS};

const DEFAULT_TRUSTED: &str = "127.0.0.0/8,::1/128";
const DEFAULT_ORDER: &str = "x-forwarded-for,forwarded,x-real-ip";

/// A known CDN: name, the client-IP header it sets, and its edge ranges.
#[derive(Clone)]
pub struct Cdn {
    pub name: String,
    pub header: String,
    pub ranges: Vec<String>,
}

/// Result of `detect_cdn`.
pub struct DetectedCdn {
    pub name: String,
    pub client_ip: Option<String>,
}

/// Configuration. Empty slices use defaults.
#[derive(Default)]
pub struct Options {
    pub trusted_proxies: Vec<String>,
    pub header_order: Vec<String>,
    pub demap_ipv4: Option<bool>,
    pub cdn: Vec<Cdn>,
}

fn v4_octets_no_lead(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        if !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        out[i] = n as u8;
    }
    Some(out)
}

/// Parse a (already bracket/port/zone-stripped) literal to 16 bytes + family.
fn to_bytes(s: &str) -> Option<(Vec<u8>, u8)> {
    if let Some(o) = v4_octets_no_lead(s) {
        return Some((o.to_vec(), 4));
    }
    // std handles the full v6 grammar (incl. embedded v4, ::), strict leading rules.
    if let Ok(IpAddr::V6(v6)) = s.parse::<IpAddr>() {
        return Some((v6.octets().to_vec(), 6));
    }
    None
}

fn is_v4_mapped(b: &[u8]) -> bool {
    b.len() == 16 && b[..10].iter().all(|&x| x == 0) && b[10] == 0xff && b[11] == 0xff
}

fn canonical_v6(b: &[u8]) -> String {
    let g: Vec<u16> = (0..8).map(|i| ((b[i * 2] as u16) << 8) | b[i * 2 + 1] as u16).collect();
    let mut best_start = -1i32;
    let mut best_len = 0i32;
    let mut cs = -1i32;
    let mut cl = 0i32;
    for i in 0..8 {
        if g[i] == 0 {
            if cs == -1 {
                cs = i as i32;
                cl = 1;
            } else {
                cl += 1;
            }
        } else {
            if cs != -1 && cl > best_len {
                best_start = cs;
                best_len = cl;
            }
            cs = -1;
        }
    }
    if cs != -1 && cl > best_len {
        best_start = cs;
        best_len = cl;
    }
    let hx: Vec<String> = g.iter().map(|x| format!("{:x}", x)).collect();
    if best_len >= 2 {
        let bs = best_start as usize;
        let bl = best_len as usize;
        let left = hx[..bs].join(":");
        let right = hx[bs + bl..].join(":");
        format!("{}::{}", left, right)
    } else {
        hx.join(":")
    }
}

/// Normalize a raw candidate to canonical form, or None if not a valid IP literal.
pub fn normalize(raw: &str, demap: bool) -> Option<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        let end = s.find(']')?;
        s = s[1..end].to_string();
    } else if let Some(idx) = find_v4port(&s) {
        s = idx;
    }
    if let Some(pc) = s.find('%') {
        s = s[..pc].to_string();
    }
    if let Some(o) = v4_octets_no_lead(&s) {
        return Some(format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]));
    }
    let (b, fam) = to_bytes(&s)?;
    if fam == 6 && is_v4_mapped(&b) {
        let quad = format!("{}.{}.{}.{}", b[12], b[13], b[14], b[15]);
        return Some(if demap { quad } else { format!("::ffff:{}", quad) });
    }
    Some(canonical_v6(&b))
}

/// "a.b.c.d:port" -> strip port. Returns Some(stripped) when it matches v4:port.
fn find_v4port(s: &str) -> Option<String> {
    let colon = s.rfind(':')?;
    let (head, port) = (&s[..colon], &s[colon + 1..]);
    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && v4_octets_no_lead(head).is_some() {
        Some(head.to_string())
    } else {
        None
    }
}

struct Net {
    bytes: Vec<u8>,
    fam: u8,
    bits: u32,
}

fn parse_net(entry: &str) -> Option<Net> {
    let (addr, bits) = match entry.find('/') {
        Some(i) => (&entry[..i], Some(entry[i + 1..].parse::<u32>().ok()?)),
        None => (entry, None),
    };
    let (bytes, fam) = to_bytes(addr.trim())?;
    let max = if fam == 4 { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    if bits > max {
        return None;
    }
    Some(Net { bytes, fam, bits })
}

fn bits_match(a: &[u8], b: &[u8], bits: u32) -> bool {
    for i in 0..bits {
        let byte = (i >> 3) as usize;
        let shift = 7 - (i % 8);
        if ((a[byte] >> shift) & 1) != ((b[byte] >> shift) & 1) {
            return false;
        }
    }
    true
}

/// Is `ip` covered by any trusted CIDR/literal?
pub fn is_trusted(ip: &str, trusted: &[String]) -> bool {
    let (a, fam) = match to_bytes(ip) {
        Some(x) => x,
        None => return false,
    };
    for e in trusted {
        let net = match parse_net(e) {
            Some(n) => n,
            None => continue,
        };
        if net.fam != fam {
            continue;
        }
        if bits_match(&a, &net.bytes, net.bits) {
            return true;
        }
    }
    false
}

fn get<'a>(lh: &'a std::collections::HashMap<String, Vec<String>>, name: &str) -> Option<&'a Vec<String>> {
    lh.get(&name.to_lowercase())
}

fn for_tokens(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = value.to_lowercase();
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("for=") {
        let start = search_from + rel + 4;
        let rest = &value[start..];
        let bytes: Vec<char> = rest.chars().collect();
        let mut i = 0;
        let mut tok = String::new();
        if i < bytes.len() && bytes[i] == '"' {
            i += 1;
            while i < bytes.len() && bytes[i] != '"' {
                tok.push(bytes[i]);
                i += 1;
            }
        } else {
            while i < bytes.len() && bytes[i] != ';' && bytes[i] != ',' && !bytes[i].is_whitespace() {
                tok.push(bytes[i]);
                i += 1;
            }
        }
        if !tok.is_empty() {
            out.push(tok);
        }
        search_from = start + i;
    }
    out
}

fn extract_chain(name: &str, lh: &std::collections::HashMap<String, Vec<String>>, demap: bool) -> Vec<String> {
    let vals = match get(lh, name) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    if name.to_lowercase() == "forwarded" {
        for v in vals {
            for tok in for_tokens(v) {
                if let Some(n) = normalize(&tok, demap) {
                    out.push(n);
                }
            }
        }
        return out;
    }
    for v in vals {
        for tok in v.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            if let Some(n) = normalize(t, demap) {
                out.push(n);
            }
        }
    }
    out
}

fn first_csv(vals: &[String], demap: bool) -> Option<String> {
    let v = vals.first()?;
    let tok = v.split(',').next().unwrap_or("").trim();
    normalize(tok, demap)
}

/// Authoritative: first configured CDN whose ranges contain the peer → {name, client_ip}.
pub fn detect_cdn(remote_addr: &str, headers: &[(String, String)], cdn: &[Cdn], demap: bool) -> Option<DetectedCdn> {
    if cdn.is_empty() {
        return None;
    }
    let peer = normalize(remote_addr, demap)?;
    let mut lh: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (k, v) in headers {
        lh.entry(k.to_lowercase()).or_default().push(v.clone());
    }
    for e in cdn {
        if is_trusted(&peer, &e.ranges) {
            let client_ip = lh.get(&e.header.to_lowercase()).and_then(|v| first_csv(v, demap));
            return Some(DetectedCdn { name: e.name.clone(), client_ip });
        }
    }
    None
}

/// Resolve the real client IP. Returns None when no valid IP can be determined.
pub fn real_ip(remote_addr: &str, headers: &[(String, String)], o: &Options) -> Option<String> {
    let demap = o.demap_ipv4.unwrap_or(true);
    let trusted: Vec<String> = if o.trusted_proxies.is_empty() {
        DEFAULT_TRUSTED.split(',').map(|s| s.to_string()).collect()
    } else {
        o.trusted_proxies.clone()
    };
    let order: Vec<String> = if o.header_order.is_empty() {
        DEFAULT_ORDER.split(',').map(|s| s.to_string()).collect()
    } else {
        o.header_order.clone()
    };

    let peer = normalize(remote_addr, demap)?;
    let mut lh: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (k, v) in headers {
        lh.entry(k.to_lowercase()).or_default().push(v.clone());
    }

    // CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
    for e in &o.cdn {
        if is_trusted(&peer, &e.ranges) {
            if let Some(client) = lh.get(&e.header.to_lowercase()).and_then(|v| first_csv(v, demap)) {
                return Some(client);
            }
            break; // matched but header missing/invalid → fall through to the walk
        }
    }

    // Direct / own-proxy path. CDN ranges count as trusted.
    let mut trusted_all = trusted.clone();
    for e in &o.cdn {
        trusted_all.extend(e.ranges.iter().cloned());
    }
    if !is_trusted(&peer, &trusted_all) {
        return Some(peer);
    }
    for name in &order {
        let chain = extract_chain(name, &lh, demap);
        if chain.is_empty() {
            continue;
        }
        for ip in chain.iter().rev() {
            if !is_trusted(ip, &trusted_all) {
                return Some(ip.clone());
            }
        }
        return Some(chain[0].clone());
    }
    Some(peer)
}
