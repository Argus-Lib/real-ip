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
produce exactly `expect` (string, or `null`).

## Threat model / non-goals

- This resolves an IP from headers **only as far as you trust the proxies you list**. An
  address in an untrusted chain position is treated as attacker-controlled and skipped.
- It does **not** authenticate that a trusted proxy set the header honestly (that is the
  proxy's job). It does not do geo/ASN lookup. It is not a replacement for network-level
  (L3/L4) peer identity when the socket peer is authoritative.
