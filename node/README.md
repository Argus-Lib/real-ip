# @argus-lib/real-ip

Resolve the **real client IP** behind reverse proxies and CDNs — with a
**fail-closed** trusted-proxy walk. Zero dependencies.

> Part of the [Argus](https://github.com/Argus-Lib) security family. This is the
> **Node/TypeScript** package. The same algorithm ships in 8 languages — see the
> [repository](https://github.com/Argus-Lib/real-ip) and the shared
> [spec + conformance vectors](https://github.com/Argus-Lib/real-ip/tree/main/spec).

## Why

Naive client-IP extraction trusts the **leftmost** `X-Forwarded-For` entry — which
any client can forge. Worse, blanket `trust proxy` (trust all hops) lets an attacker
**mint their own client IP**, poisoning rate-limits, bot detection, audit logs and
blocklists. `real-ip` walks the chain from the socket peer inward and returns the
first address that is **not** a proxy you explicitly trust — the closest thing to
ground truth headers can give you.

## Install

```bash
npm install @argus-lib/real-ip      # or: pnpm add / yarn add
```

## Quick start

Resolve once at startup, then call it per request:

```ts
import { createResolver } from "@argus-lib/real-ip";

// Once, at boot. `auto` fetches every known CDN's published ranges and detects
// which one is in front from the socket peer's address — you never name the CDN,
// write its header, or manage CIDRs.
const realIp = await createResolver({ auto: true });

// Per request:
const clientIp = realIp(req.socket.remoteAddress!, req.headers);
```

That is the whole integration. `auto` is **safe by construction**: the CDN is chosen
by *range membership of the socket peer*, never by a header — so a forged
`CF-Connecting-IP` arriving from an address outside Cloudflare selects nothing and is
ignored.

Prefer to be explicit?

```ts
const realIp = await createResolver({
  behind: "cloudflare",                    // name one known CDN; ranges auto-loaded
  trustedProxies: ["10.0.0.0/8"],          // your own LB / egress ranges
});
```

### Low-level (offline, no fetch, full control)

```ts
import { realIP, detectCdn, cdnHint } from "@argus-lib/real-ip";

// A direct-connection or own-proxy case — supply your trusted ranges:
realIP(req.socket.remoteAddress!, req.headers, {
  trustedProxies: ["10.0.0.0/8", "203.0.0.0/24"],
});

// CDN edge, without the resolver (you load/cache the ranges yourself):
const cf = { name: "cloudflare", header: "cf-connecting-ip", ranges: myRanges };
realIP(peer, headers, { trustedProxies: ["10.0.0.0/8"], cdn: [cf] });

cdnHint(headers);   // ADVISORY only — log this, never trust it
realIp.detect(peer, headers);   // → { name, clientIp } | null   (authoritative)
realIp.refresh();               // re-fetch ranges (TTL-guarded; refresh(true) forces)
```

## How it decides

`realIP(remoteAddr, headers, opts) → string | null`

1. Peer **not** a trusted proxy → return the peer; forwarding headers are ignored.
2. Peer trusted → walk the chosen header chain **right→left**, skipping trusted hops;
   return the first untrusted address. All-trusted → the leftmost.
3. Canonicalize IPv4/IPv6; demap `::ffff:a.b.c.d` (default on).

A CDN's edge ranges count as trusted in the walk; when the peer is inside a configured
CDN, that CDN's header is authoritative.

### Options

| option | default | meaning |
|---|---|---|
| `trustedProxies` | `["127.0.0.0/8","::1/128"]` | CIDRs/literals whose forwarding headers are believed (loopback only = fail closed) |
| `headerOrder` | `["x-forwarded-for","forwarded","x-real-ip"]` | forwarding headers, in priority |
| `demapIpv4` | `true` | render `::ffff:a.b.c.d` as IPv4 |
| `cdn` | `[]` | `CdnConfig[]`; build with `cdn("cloudflare", ranges)` (header auto-filled) |

## Built-in CDNs

`KNOWN_CDNS` ships Cloudflare, Fastly, CloudFront, Akamai and Azure — each with its
client-IP header, signature headers and published-ranges endpoint. `createResolver`
loads and caches those ranges (6h TTL, **stale-on-error**: a failed refresh keeps the
previous list). Ranges change only occasionally, so resolving is a pure in-memory
lookup on the hot path — **no per-request network**.

## API reference

**Core:** `realIP` · `normalize` · `isTrustedIp` · `detectCdn` · `cdnHint` · `cdn` · `KNOWN_CDNS`
**Resolver:** `createResolver` · `loadCdnRanges` · `parseCdnRanges` · `clearRangeCache`
**Types:** `RealIpOptions` · `CdnConfig` · `DetectedCdn` · `Resolver` · `ResolverOptions`

## nginx

The same model, expressed as nginx `real_ip_module` config per CDN (Cloudflare,
Fastly, CloudFront, Akamai, Azure, GCP) plus direct and own-LB cases, is in
[`docs/nginx.md`](https://github.com/Argus-Lib/real-ip/blob/main/docs/nginx.md).

## Threat model & limits

- This is only as trustworthy as your `trustedProxies` / CDN ranges. Add your real
  proxy/CDN ranges; the default trusts nothing but loopback.
- A header-derived IP is **not** a network identity. `real-ip` cannot detect a
  *trusted* proxy that lies, and does no geo/ASN lookup.
- Prefer the raw socket peer whenever you control the network path.

## License

Apache-2.0.
