//! Resolver layer: CDN registry, range parsing, and a configure-once resolver.
//! The core (`real_ip`/`detect_cdn`) stays std-only; this module uses serde_json to
//! parse the vendors' JSON range endpoints.
use crate::{detect_cdn, real_ip, Cdn, DetectedCdn, Options};
use std::cell::RefCell;
use std::collections::HashMap;

/// Built-in registry: (name, header, ranges_url). Fixed, vendor-published facts.
pub const KNOWN_CDNS: &[(&str, &str, &str)] = &[
    ("cloudflare", "cf-connecting-ip", "https://www.cloudflare.com/ips-v4"),
    ("fastly", "fastly-client-ip", "https://api.fastly.com/public-ip-list"),
    (
        "cloudfront",
        "cloudfront-viewer-address",
        "https://ip-ranges.amazonaws.com/ip-ranges.json",
    ),
    ("akamai", "true-client-ip", ""),
    (
        "azure",
        "x-azure-clientip",
        "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
    ),
];

fn known(name: &str) -> Option<(&'static str, &'static str)> {
    KNOWN_CDNS.iter().find(|c| c.0 == name).map(|c| (c.1, c.2))
}

/// Parse a fetched range body into a CIDR list, per the CDN's format.
pub fn parse_cdn_ranges(name: &str, text: &str) -> Result<Vec<String>, String> {
    let json = || serde_json::from_str::<serde_json::Value>(text).map_err(|e| e.to_string());
    match name {
        "fastly" => {
            let j = json()?;
            let mut out = Vec::new();
            for k in ["addresses", "ipv6_addresses"] {
                if let Some(a) = j.get(k).and_then(|v| v.as_array()) {
                    for x in a {
                        if let Some(s) = x.as_str() {
                            out.push(s.to_string());
                        }
                    }
                }
            }
            Ok(out)
        }
        "cloudfront" => {
            let j = json()?;
            let mut out = Vec::new();
            if let Some(p) = j.get("prefixes").and_then(|v| v.as_array()) {
                for e in p {
                    if e.get("service").and_then(|v| v.as_str()) == Some("CLOUDFRONT") {
                        if let Some(ip) = e.get("ip_prefix").and_then(|v| v.as_str()) {
                            out.push(ip.to_string());
                        }
                    }
                }
            }
            Ok(out)
        }
        "azure" => {
            let j = json()?;
            let mut out = Vec::new();
            if let Some(vals) = j.get("values").and_then(|v| v.as_array()) {
                for v in vals {
                    let n = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
                    if n.contains("azurefrontdoor") {
                        if let Some(a) = v
                            .get("properties")
                            .and_then(|p| p.get("addressPrefixes"))
                            .and_then(|x| x.as_array())
                        {
                            for x in a {
                                if let Some(s) = x.as_str() {
                                    out.push(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
            Ok(out)
        }
        _ => Ok(text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()),
    }
}

/// Options for [`create_resolver`].
pub struct ResolverOptions {
    pub auto: bool,
    pub behind: Vec<String>,
    pub explicit: Vec<Cdn>,
    pub trusted_proxies: Vec<String>,
    pub header_order: Vec<String>,
    pub demap_ipv4: Option<bool>,
    pub ttl_ms: Option<i64>,
    pub now: Option<Box<dyn Fn() -> i64>>,
}

impl Default for ResolverOptions {
    fn default() -> Self {
        ResolverOptions {
            auto: false,
            behind: Vec::new(),
            explicit: Vec::new(),
            trusted_proxies: Vec::new(),
            header_order: Vec::new(),
            demap_ipv4: None,
            ttl_ms: None,
            now: None,
        }
    }
}

/// Configure once, call per request.
pub struct Resolver {
    cdns: Vec<Cdn>,
    opts: Options,
    o: ResolverOptions,
    fetch: Box<dyn Fn(&str) -> Result<String, String>>,
    cache: RefCell<HashMap<String, (Vec<String>, i64)>>,
}

const DEFAULT_TTL: i64 = 6 * 3600 * 1000;

impl Resolver {
    pub fn resolve(&self, remote_addr: &str, headers: &[(String, String)]) -> Option<String> {
        real_ip(remote_addr, headers, &self.opts)
    }
    pub fn detect(&self, remote_addr: &str, headers: &[(String, String)]) -> Option<DetectedCdn> {
        detect_cdn(remote_addr, headers, &self.cdns, self.opts.demap_ipv4.unwrap_or(true))
    }
    pub fn cdns(&self) -> &[Cdn] {
        &self.cdns
    }
    pub fn refresh(&mut self, force: bool) {
        if let Ok(cdns) = self.build(force) {
            self.cdns = cdns.clone();
            self.opts.cdn = cdns;
        }
    }

    fn load(&self, name: &str, force: bool) -> Result<Vec<String>, String> {
        let (_, url) = known(name).ok_or_else(|| format!("real-ip: unknown CDN '{name}'"))?;
        if url.is_empty() {
            return Err(format!("real-ip: '{name}' has no published ranges endpoint"));
        }
        let now = self.o.now.as_ref().map(|f| f()).unwrap_or(0);
        let ttl = self.o.ttl_ms.unwrap_or(DEFAULT_TTL);
        if !force {
            if let Some((r, exp)) = self.cache.borrow().get(name) {
                if *exp > now {
                    return Ok(r.clone());
                }
            }
        }
        let text = (self.fetch)(url)?;
        let ranges = parse_cdn_ranges(name, &text)?;
        self.cache
            .borrow_mut()
            .insert(name.to_string(), (ranges.clone(), now + ttl));
        Ok(ranges)
    }

    fn build(&self, force: bool) -> Result<Vec<Cdn>, String> {
        let mut cdns = self.o.explicit.clone();
        for name in &self.o.behind {
            let (header, _) = match known(name) {
                Some(h) => h,
                None => {
                    if self.o.auto {
                        continue;
                    }
                    return Err(format!("real-ip: unknown CDN '{name}'"));
                }
            };
            match self.load(name, force) {
                Ok(ranges) => cdns.push(Cdn {
                    name: name.clone(),
                    header: header.to_string(),
                    ranges,
                }),
                Err(e) => {
                    if self.o.auto {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Ok(cdns)
    }
}

/// Build a resolver. `auto` loads every known CDN's ranges (detect by peer range).
pub fn create_resolver(
    mut o: ResolverOptions,
    fetch: impl Fn(&str) -> Result<String, String> + 'static,
) -> Result<Resolver, String> {
    if o.auto {
        o.behind = KNOWN_CDNS
            .iter()
            .filter(|c| !c.2.is_empty())
            .map(|c| c.0.to_string())
            .collect();
    }
    let mut r = Resolver {
        cdns: Vec::new(),
        opts: Options::default(),
        o,
        fetch: Box::new(fetch),
        cache: RefCell::new(HashMap::new()),
    };
    let cdns = r.build(false)?;
    r.opts = Options {
        trusted_proxies: r.o.trusted_proxies.clone(),
        header_order: r.o.header_order.clone(),
        demap_ipv4: r.o.demap_ipv4,
        cdn: cdns.clone(),
    };
    r.cdns = cdns;
    Ok(r)
}
