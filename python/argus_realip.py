"""Argus real-ip — resolve the real client IP behind proxies/CDNs, fail closed.

Zero dependencies. Mirrors spec/README.md and the Node reference exactly (same
canonicalization) so all ports agree byte-for-byte on ../spec/vectors/realip-v1.json.
"""

import json
import re
import time
import urllib.request

DEFAULT_TRUSTED = ["127.0.0.0/8", "::1/128"]
DEFAULT_ORDER = ["x-forwarded-for", "forwarded", "x-real-ip"]

# built-in CDN registry: fixed, vendor-published facts (header + ranges endpoint + format)
KNOWN_CDNS = {
    "cloudflare": {
        "header": "cf-connecting-ip",
        "signatures": ["cf-connecting-ip", "cf-ray"],
        "ranges_url": "https://www.cloudflare.com/ips-v4",
    },
    "fastly": {
        "header": "fastly-client-ip",
        "signatures": ["fastly-client-ip"],
        "ranges_url": "https://api.fastly.com/public-ip-list",
    },
    "cloudfront": {
        "header": "cloudfront-viewer-address",
        "signatures": ["x-amz-cf-id"],
        "ranges_url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    },
    "akamai": {"header": "true-client-ip", "signatures": ["true-client-ip"], "ranges_url": ""},
    "azure": {
        "header": "x-azure-clientip",
        "signatures": ["x-azure-clientip", "x-azure-ref"],
        "ranges_url": "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
    },
}


def parse_cdn_ranges(name, text):
    """Parse a fetched CDN range body into a CIDR list (per-CDN format; see spec/README.md)."""
    if name == "fastly":
        j = json.loads(text)
        return list(j.get("addresses", [])) + list(j.get("ipv6_addresses", []))
    if name == "cloudfront":
        j = json.loads(text)
        return [p["ip_prefix"] for p in j.get("prefixes", [])
                if p.get("service") == "CLOUDFRONT" and p.get("ip_prefix")]
    if name == "azure":
        j = json.loads(text)
        out = []
        for v in j.get("values", []):
            if "azurefrontdoor" in (v.get("name", "") or "").lower():
                out += v.get("properties", {}).get("addressPrefixes", [])
        return out
    # cloudflare and any unknown name: whitespace/comma-separated list
    return [s for s in re.split(r"[\s,]+", text) if s]

_OCTET = re.compile(r"^(0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$")
_HEX = re.compile(r"^[0-9a-fA-F]{1,4}$")
_V4PORT = re.compile(r"^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$")
_V4EMBED = re.compile(r":((?:\d{1,3}\.){3}\d{1,3})$")


def _parse_v4(s):
    parts = s.split(".")
    if len(parts) != 4:
        return None
    out = []
    for x in parts:
        if not _OCTET.match(x):
            return None
        out.append(int(x))
    return out


def _parse_v6(input_str):
    if ":" not in input_str:
        return None
    s = input_str
    embedded = None
    m = _V4EMBED.search(s)
    if m and m.group(1) and "." in m.group(1):
        v = _parse_v4(m.group(1))
        if v is None:
            return None
        embedded = [((v[0] << 8) | v[1]), ((v[2] << 8) | v[3])]
        s = s[: m.start()]
    compress = "::" in s
    if compress:
        if s.count("::") != 1:
            return None
        idx = s.index("::")
        l = s[:idx]
        r = s[idx + 2 :]
        head = [] if l == "" else l.split(":")
        tail = [] if r == "" else r.split(":")
    else:
        head = s.split(":")
        tail = []
    hv = []
    for h in head:
        if not _HEX.match(h):
            return None
        hv.append(int(h, 16))
    tv = []
    for h in tail:
        if not _HEX.match(h):
            return None
        tv.append(int(h, 16))
    ec = 2 if embedded else 0
    if compress:
        need = 8 - len(hv) - len(tv) - ec
        if need < 1:
            return None
        groups = hv + [0] * need + tv
    else:
        if len(hv) + len(tv) + ec != 8:
            return None
        groups = hv + tv
    if embedded:
        groups = groups + embedded
    if len(groups) != 8:
        return None
    b = []
    for g in groups:
        b.append((g >> 8) & 0xFF)
        b.append(g & 0xFF)
    return b


def _to_bytes(s):
    v4 = _parse_v4(s)
    if v4 is not None:
        return v4, 4
    v6 = _parse_v6(s)
    if v6 is not None:
        return v6, 6
    return None, None


def _is_v4_mapped(b):
    return all(b[i] == 0 for i in range(10)) and b[10] == 0xFF and b[11] == 0xFF


def _canonical_v6(b):
    g = [((b[i * 2] << 8) | b[i * 2 + 1]) for i in range(8)]
    best_start, best_len, cs, cl = -1, 0, -1, 0
    for i in range(8):
        if g[i] == 0:
            if cs == -1:
                cs, cl = i, 1
            else:
                cl += 1
        else:
            if cs != -1 and cl > best_len:
                best_start, best_len = cs, cl
            cs = -1
    if cs != -1 and cl > best_len:
        best_start, best_len = cs, cl
    hx = [format(x, "x") for x in g]
    if best_len >= 2:
        left = ":".join(hx[:best_start])
        right = ":".join(hx[best_start + best_len :])
        return left + "::" + right
    return ":".join(hx)


def normalize(raw, demap=True):
    s = str(raw if raw is not None else "").strip()
    if not s:
        return None
    if s[0] == "[":
        end = s.find("]")
        if end == -1:
            return None
        s = s[1:end]
    else:
        m = _V4PORT.match(s)
        if m:
            s = m.group(1)
    pc = s.find("%")
    if pc != -1:
        s = s[:pc]
    v4 = _parse_v4(s)
    if v4 is not None:
        return ".".join(str(x) for x in v4)
    v6 = _parse_v6(s)
    if v6 is None:
        return None
    if _is_v4_mapped(v6):
        quad = "%d.%d.%d.%d" % (v6[12], v6[13], v6[14], v6[15])
        return quad if demap else "::ffff:" + quad
    return _canonical_v6(v6)


def _parse_net(entry):
    slash = entry.find("/")
    addr = entry if slash == -1 else entry[:slash]
    b, fam = _to_bytes(addr.strip())
    if b is None:
        return None
    if slash == -1:
        bits = 32 if fam == 4 else 128
    else:
        try:
            bits = int(entry[slash + 1 :])
        except ValueError:
            return None
        if bits < 0 or bits > (32 if fam == 4 else 128):
            return None
    return b, fam, bits


def _bits_match(a, b, bits):
    for i in range(bits):
        byte, shift = i >> 3, 7 - (i % 8)
        if ((a[byte] >> shift) & 1) != ((b[byte] >> shift) & 1):
            return False
    return True


def is_trusted_ip(ip, trusted):
    a, fam = _to_bytes(ip)
    if a is None:
        return False
    for e in trusted:
        net = _parse_net(e)
        if net is None:
            continue
        nb, nfam, bits = net
        if nfam != fam:
            continue
        if _bits_match(a, nb, bits):
            return True
    return False


_FOR_RE = re.compile(r'for=(?:"([^"]*)"|([^;,\s]+))', re.IGNORECASE)


def _for_tokens(value):
    out = []
    for m in _FOR_RE.finditer(value):
        tok = m.group(1) if m.group(1) is not None else m.group(2)
        if tok:
            out.append(tok)
    return out


def _lower_keys(headers):
    out = {}
    for k, v in (headers or {}).items():
        if v is None:
            continue
        out[k.lower()] = v if isinstance(v, list) else [v]
    return out


def _extract_chain(name, lh, demap):
    vals = lh.get(name.lower())
    if not vals:
        return []
    out = []
    if name.lower() == "forwarded":
        for v in vals:
            for tok in _for_tokens(v):
                n = normalize(tok, demap)
                if n:
                    out.append(n)
        return out
    for v in vals:
        for tok in str(v).split(","):
            t = tok.strip()
            if not t:
                continue
            n = normalize(t, demap)
            if n:
                out.append(n)
    return out


def detect_cdn(remote_addr, headers, cdn, demap=True):
    """Authoritative: first configured CDN whose ranges contain the peer → {name, client_ip}."""
    if not cdn:
        return None
    peer = normalize(remote_addr, demap)
    if peer is None:
        return None
    lh = _lower_keys(headers)
    for entry in cdn:
        if is_trusted_ip(peer, entry["ranges"]):
            vals = lh.get(entry["header"].lower())
            v = vals[0].split(",")[0] if vals else None
            return {"name": entry["name"], "client_ip": normalize(v, demap) if v else None}
    return None


def cdn_hint(headers):
    """ADVISORY only: first known CDN whose signature header is present (for logging)."""
    lh = _lower_keys(headers)
    for name, info in KNOWN_CDNS.items():
        if any(s in lh for s in info["signatures"]):
            return name
    return None


_DEFAULT_TTL_MS = 6 * 3600 * 1000
_RANGE_CACHE = {}


def _http_get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.read().decode()


def load_cdn_ranges(name, fetch=None, ttl_ms=_DEFAULT_TTL_MS, now=None, force=False):
    """Fetch + cache a known CDN's edge ranges. Raises for unknown / no-endpoint CDNs."""
    info = KNOWN_CDNS.get(name)
    if not info:
        raise ValueError("real-ip: unknown CDN '%s'" % name)
    if not info["ranges_url"]:
        raise ValueError("real-ip: '%s' has no published ranges endpoint" % name)
    now_ms = (now or (lambda: int(time.time() * 1000)))()
    hit = _RANGE_CACHE.get(name)
    if hit and not force and hit[1] > now_ms:
        return hit[0]
    text = (fetch or _http_get)(info["ranges_url"])
    ranges = parse_cdn_ranges(name, text)
    _RANGE_CACHE[name] = (ranges, now_ms + ttl_ms)
    return ranges


def _resolve_one(b, fetch, ttl_ms, now, force, auto):
    if isinstance(b, dict):
        return b
    info = KNOWN_CDNS.get(b)
    if not info:
        if auto:
            return None
        raise ValueError("real-ip: unknown CDN '%s'" % b)
    try:
        return {"name": b, "header": info["header"],
                "ranges": load_cdn_ranges(b, fetch, ttl_ms, now, force)}
    except Exception:
        if auto:
            return None
        raise


class Resolver:
    """Configure once, call per request: resolve(peer, headers)."""

    def __init__(self, cdns, opts, behind, fetch, ttl_ms, now):
        self._cdns = cdns
        self._opts = opts
        self._behind = behind
        self._fetch = fetch
        self._ttl_ms = ttl_ms
        self._now = now

    def __call__(self, remote_addr, headers):
        return real_ip(remote_addr, headers, cdn=self._cdns, **self._opts)

    resolve = __call__

    def detect(self, remote_addr, headers):
        return detect_cdn(remote_addr, headers, self._cdns)

    @property
    def cdns(self):
        return self._cdns

    def refresh(self, force=False):
        self._cdns = [c for c in (_resolve_one(b, self._fetch, self._ttl_ms, self._now, force, False)
                                  for b in self._behind) if c]


def create_resolver(behind=None, auto=False, trusted_proxies=None, header_order=None,
                    demap_ipv4=True, fetch=None, ttl_ms=_DEFAULT_TTL_MS, now=None):
    """Build a resolver. `auto=True` loads every known CDN and detects by peer range."""
    if auto:
        items = [n for n, i in KNOWN_CDNS.items() if i["ranges_url"]]
    elif behind is None:
        items = []
    elif isinstance(behind, list):
        items = behind
    else:
        items = [behind]
    cdns = [c for c in (_resolve_one(b, fetch, ttl_ms, now, False, auto) for b in items) if c]
    opts = {"trusted_proxies": trusted_proxies, "header_order": header_order, "demap_ipv4": demap_ipv4}
    return Resolver(cdns, opts, items, fetch, ttl_ms, now)


def real_ip(remote_addr, headers, trusted_proxies=None, header_order=None, demap_ipv4=True, cdn=None):
    trusted = DEFAULT_TRUSTED if trusted_proxies is None else trusted_proxies
    order = DEFAULT_ORDER if header_order is None else header_order
    peer = normalize(remote_addr, demap_ipv4)
    if peer is None:
        return None
    lh = _lower_keys(headers)

    # CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
    if cdn:
        for entry in cdn:
            if is_trusted_ip(peer, entry["ranges"]):
                vals = lh.get(entry["header"].lower())
                v = vals[0].split(",")[0] if vals else None
                client = normalize(v, demap_ipv4) if v else None
                if client:
                    return client
                break  # matched but header missing/invalid → fall through to the walk

    # Direct / own-proxy path. CDN ranges count as trusted.
    trusted_all = list(trusted) + [r for c in (cdn or []) for r in c["ranges"]]
    if not is_trusted_ip(peer, trusted_all):
        return peer
    for name in order:
        chain = _extract_chain(name, lh, demap_ipv4)
        if not chain:
            continue
        for ip in reversed(chain):
            if not is_trusted_ip(ip, trusted_all):
                return ip
        return chain[0]
    return peer
