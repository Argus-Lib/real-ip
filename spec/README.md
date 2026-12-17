# real-ip specification

The language-neutral semantics every Argus `real-ip` port MUST implement, plus the
conformance vectors. Purpose: **resolve the true client IP address behind reverse
proxies / load balancers / CDNs**, fail-closed against header spoofing.

## Inputs

A port exposes one function:

```
realIP(remoteAddr, headers, opts) -> string | null
```

- `remoteAddr` — the direct TCP peer address (the socket). A raw IP, or bracketed
  `[ipv6]`, or `ipv4:port` / `[ipv6]:port`.
- `headers` — a case-insensitive map of request header name → value. Only forwarding
  headers matter.
- `opts` — configuration (see below). Omitted fields take their defaults.

Returns the canonical client IP string, or `null` when no valid IP can be determined.

## Options + defaults

| option | type | default | meaning |
|---|---|---|---|
| `trusted_proxies` | string[] | `["127.0.0.0/8", "::1/128"]` | CIDRs / literals whose forwarding headers we believe. **Fail closed**: empty/absent means trust nothing but the socket peer. |
| `header_order` | string[] | `["x-forwarded-for", "forwarded", "x-real-ip"]` | Which forwarding headers to consult, in priority. First header present with ≥1 valid entry wins. Add custom CDN headers (e.g. `cf-connecting-ip`) to the front to prefer them. |
| `demap_ipv4` | bool | `true` | Render IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as IPv4. |
| `cdn` | object[] | `[]` | Known CDNs: `{ name, header, ranges: [CIDR…] }`. When the socket peer is inside a CDN's `ranges`, the client IP is read from that CDN's `header` (authoritative). CDN ranges also count as trusted in the walk. See *CDN edge & direct connection*. |

## Algorithm (trusted-proxy walk)

1. `peer = normalize(remoteAddr)`. If `peer == null` → return `null` (no usable socket info).
2. If `peer` is **not** in `trusted_proxies` → **return `peer`**. The immediate connection
   is not a proxy we trust, so every forwarding header is untrustworthy (it could be forged
   by the client). This is the fail-closed rule.
3. `peer` IS trusted → consult `header_order`:
   For each header name `h` (case-insensitive):
   - Build `chain` = ordered list of client→proxy IP candidates from `h` (see *Chain building*).
   - Drop entries that fail to normalize. If `chain` is empty, continue to the next header.
   - Walk `chain` **right → left**; return the **first entry that is not a trusted proxy**.
   - If every entry in `chain` is trusted → return the **leftmost** entry `chain[0]`
     (all hops internal; best guess of the outermost client).
4. No header yielded a chain → return `peer` (the trusted proxy itself).

## Chain building

For header `h` with raw value `v` (or a list of repeated header lines):

- `h == "forwarded"` (RFC 7239): extract every `for=` parameter across all `Forwarded`
  header lines, in order. Each `for=` value may be `"quoted"`, `[ipv6]:port`, `ipv4:port`,
  `ipv6`, or `unknown`/garbage → skip non-IPs. Order is client→proxy.
- `h == "x-forwarded-for"`: split on commas, trim → client-first list.
- any other header (single or comma-list, e.g. a CDN header): split on commas, trim → list.

Normalize every candidate before use; invalid → dropped.

## CDN edge & direct connection

A **CDN** terminates the client connection and forwards to you, so the socket peer is a
CDN edge node and the real client IP arrives in a CDN-specific header. `real-ip` handles
this with the `cdn` config and two helpers. The trust anchor is always **range membership**
— a CDN header is believed **only** when the socket peer is inside that CDN's published
ranges (otherwise any client could forge it).

### `detectCdn(remoteAddr, headers, cdn) → { name, clientIp } | null`

Authoritative detection. Scan `cdn` **in order**; the first whose `ranges` contain the
socket peer wins → that CDN is in front and `clientIp` is read from its `header`
(canonicalized). Returns `null` when no configured CDN owns the peer (a direct connection,
or a CDN you did not configure).

### `cdnHint(headers) → string | null`

Advisory only — the first known CDN whose signature header(s) are present. For
logging/telemetry; **never** trust it (headers are forgeable). Known set:

| CDN | client-IP header | signature header(s) |
|---|---|---|
| cloudflare | `cf-connecting-ip` | `cf-connecting-ip`, `cf-ray` |
| cloudfront | `cloudfront-viewer-address` | `x-amz-cf-id` |
| fastly | `fastly-client-ip` | `fastly-client-ip` |
| akamai | `true-client-ip` | `true-client-ip` |
| azure | `x-azure-clientip` | `x-azure-clientip`, `x-azure-ref` |

### `realIP` with a `cdn` config

1. **CDN path** — if the socket peer is inside any configured CDN's `ranges`, return the
   client IP from that CDN's `header` (canonicalized). If that header is missing/invalid,
   fall through to step 2.
2. **Direct / own-proxy path** — the trusted-proxy walk. CDN ranges count as trusted
   (prepended), so an unconfigured CDN in front of your own LB is still walked correctly.
3. Peer not trusted → return the peer.

Thus the same call cleanly handles *behind-a-CDN*, *behind-your-own-LB*, and *direct*.

### Configuring ranges

Ranges change over time — keep them external and refresh them. Sources:
Cloudflare `https://www.cloudflare.com/ips-v4`/`ips-v6`, Fastly
`https://api.fastly.com/public-ip-list`, CloudFront
`https://ip-ranges.amazonaws.com/ip-ranges.json` (`service == CLOUDFRONT`), Azure
`ServiceTags_Public_*.json` (`AzureFrontDoor.*`). nginx equivalents: see [`docs/nginx.md`](../docs/nginx.md).

## Resolver & range loading (the ergonomic layer)

Most ports ship a `createResolver` that hides range management — configure once, call per request:

```
resolver = createResolver({ auto: true, trusted_proxies: [...] })   # per-language idiom
ip = resolver.resolve(peer, headers)
resolver.refresh()          # re-fetch (TTL-cached; refresh(force) to force)
```

- **`auto: true`** — load every known CDN's ranges and detect the one in front by the **peer's**
  range membership (never by header). The caller names no CDN, writes no header/CIDRs. Safe: a
  forged header from an out-of-range peer selects nothing.
- **`behind`** — `"cloudflare"` (a known name) or a `{name,header,ranges}` literal, or an array.
- Where the language has a stdlib HTTP client (node/python/go/php/java) the fetcher defaults to it;
  rust/cpp/lua take an injected `fetch`. All accept an injected fetcher (tests / offline).

### Registry (`KNOWN_CDNS`)

| name | header | ranges_url | `parse_cdn_ranges` format |
|---|---|---|---|
| cloudflare | `cf-connecting-ip` | `https://www.cloudflare.com/ips-v4` | whitespace/comma CIDR list |
| fastly | `fastly-client-ip` | `https://api.fastly.com/public-ip-list` | JSON `{addresses[], ipv6_addresses[]}` |
| cloudfront | `cloudfront-viewer-address` | `https://ip-ranges.amazonaws.com/ip-ranges.json` | JSON, keep `service=="CLOUDFRONT"` |
| azure | `x-azure-clientip` | (ServiceTags_Public_*.json) | JSON, keep `name` starting `AzureFrontDoor` |
| akamai | `true-client-ip` | — (none) | no published list → pass ranges explicitly |

### `parse_cdn_ranges(name, text) → CIDR[]`

Pure: a fetched body → CIDR list, per the format column. Conformance in
[`vectors/cdn-ranges-v1.json`](vectors/cdn-ranges-v1.json). Unknown name → treat `text` as a
whitespace/comma list.

## Canonicalization (`normalize` → string | null)

Byte-identical output is REQUIRED. Steps:

1. Trim. Empty → null.
2. **Bracket/port forms:**
   - `[...]...` → take text inside the first balanced brackets; drop any `:port` after `]`.
   - Else if the string is a dotted-quad IPv4 followed by `:digits` → drop the port.
   - Else (bare IPv4/IPv6) → use as-is. (A bare IPv6 has many `:`; do NOT strip a port there.)
3. Strip an IPv6 zone id: drop everything from `%` onward.
4. Parse as a **literal** IPv4 or IPv6 (no hostnames, no decimals-with-leading-zeros):
   - **IPv4:** exactly 4 dot-separated decimal octets, each 0–255, **no leading zeros**
     (`01` invalid, `0` valid). → canonical dotted-quad.
   - **IPv6:** standard grammar — up to 8 hextets (16-bit hex, leading zeros optional in
     input), at most one `::`, optional trailing embedded IPv4 dotted quad for the last 32
     bits. → 16 bytes. If neither parses → null.
5. **IPv4-mapped:** if the 16 bytes are `0…0 · 0xffff · <4 bytes>`:
   - `demap_ipv4 == true` → output the embedded IPv4 dotted-quad.
   - `demap_ipv4 == false` → output the canonical mixed form `::ffff:a.b.c.d`.
6. **IPv6 canonical text** (RFC 5952 style):
   - lowercase; each hextet printed WITHOUT leading zeros (a zero hextet is `"0"`).
   - replace the **longest** run of **≥2** consecutive zero hextets with a single `::`;
     on a length tie choose the **leftmost** run. A single zero hextet is NOT compressed.
   - all-zero address → `"::"`.

## `isTrusted(ip, trusted_proxies)`

`ip` parsed to bytes. For each entry (literal = /32 or /128; or `addr/prefix`):
match only when the family equals `ip`'s family AND `ip` shares the network prefix.
A `forwarded`/CDN address that is unparseable is never trusted.

## Conformance vectors

`vectors/realip-v1.json` — array of cases:

```json
{ "name": "...", "remoteAddr": "...", "headers": { "...": "..." },
  "config": { "trusted_proxies": ["..."], "header_order": ["..."], "demap_ipv4": true },
  "expect": "1.2.3.4" }
```

`config` may be omitted to mean all defaults. A conformant port runs each case and must
produce exactly `expect` (string, or `null`). With `"detect": true`, the case instead calls
`detectCdn(...)` and `expect` is the detected CDN **name** (string) or `null`.

## Threat model / non-goals

- This resolves an IP from headers **only as far as you trust the proxies you list**. An
  address in an untrusted chain position is treated as attacker-controlled and skipped.
- It does **not** authenticate that a trusted proxy set the header honestly (that is the
  proxy's job). It does not do geo/ASN lookup. It is not a replacement for network-level
  (L3/L4) peer identity when the socket peer is authoritative.
