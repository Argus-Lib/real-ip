# real-ip — resolve the true client IP behind proxies

> Part of the [Argus](https://github.com/Argus-Lib) security family.

Determine the **real client IP** from `X-Forwarded-For` / `Forwarded` / `X-Real-IP` /
CDN headers using a **fail-closed trusted-proxy walk**: only proxies you explicitly
trust are believed; every other hop is treated as attacker-controlled. Every language
lives in its own directory and passes the same [`spec/vectors`](spec/vectors).

## Why

Naive client-IP extraction trusts the leftmost `X-Forwarded-For` entry, which any client
can forge. Worse, blanket `trust proxy` (trusting all hops) lets an attacker mint their
own "client" IP, poisoning rate-limits, bot-detection, audit logs, and blocklists.
`real-ip` walks the chain from the socket inward and returns the first address that is
**not** a trusted proxy — the closest thing to ground truth you can get from headers.

## Layout

```
real-ip/
├── spec/     language-neutral algorithm + conformance vectors
│             (realip-v1.json + cdn-v1.json)
├── docs/     nginx.md — real-IP behind each CDN + direct/own-LB
├── node/     @argus-lib/real-ip  (TypeScript reference)
├── python/   zero-dependency port
├── go/       zero-dependency port
├── rust/     zero-dependency port (std only)
├── php/      zero-dependency port
├── cpp/      C++17, no OpenSSL, CMake
├── java/     skeleton (JDK17)
└── lua/      pure-Lua (no C module)
```

## Behavior (summary — full spec in [`spec/README.md`](spec/README.md))

`realIP(remoteAddr, headers, opts) → string | null`

1. If the socket peer is **not** a trusted proxy → return it (ignore forgeable headers).
2. Else walk the chosen header chain **right→left**, skipping trusted hops; return the
   first untrusted address. All-trusted → the leftmost.
3. Canonicalize IPv4/IPv6; demap `::ffff:a.b.c.d` (default on).

| option | default |
|---|---|
| `trustedProxies` | `["127.0.0.0/8","::1/128"]` (loopback only — **fail closed**) |
| `headerOrder` | `["x-forwarded-for","forwarded","x-real-ip"]` |
| `demapIpv4` | `true` |
| `cdn` | `[]` — `{name, header, ranges}`; a peer inside a CDN's ranges resolves from its header |

## CDN edge vs direct connection

`real-ip` tells the two apart by **range membership of the socket peer** (never by header
presence, which is forgeable):

- peer inside a configured **CDN** range → CDN edge → client IP from that CDN's header;
- peer inside **`trustedProxies`** → your own proxy → trusted-hop walk;
- neither → **direct** → the socket peer, headers ignored.

```ts
import { realIP, detectCdn, cdnHint } from "@argus-lib/real-ip";

const cdn = [{ name: "cloudflare", header: "cf-connecting-ip", ranges: cloudflareRanges }];

detectCdn(peer, headers, cdn);          // → { name, clientIp } | null   (authoritative)
cdnHint(headers);                        // → "cloudflare" | null          (advisory, LOG ONLY)
realIP(peer, headers, { trustedProxies: ["10.0.0.0/8"], cdn });
```

Full nginx configuration for Cloudflare / Fastly / CloudFront / Akamai / Azure / GCP — plus
the direct and own-LB cases — is in **[`docs/nginx.md`](docs/nginx.md)**.

## Node quick start

```ts
import { realIP } from "@argus-lib/real-ip";

const ip = realIP(
  req.socket.remoteAddress ?? "",      // the socket peer
  req.headers as Record<string, string | string[]>,
  { trustedProxies: ["10.0.0.0/8", "203.0.0.0/24"] }, // your LB / CDN ranges
);
```

## Conformance (all languages)

```bash
make conformance      # replays spec/vectors against every installed port
make gen-vectors      # regenerate vectors from the Node reference
```

Verified locally: **Node · Python · Go · Rust · PHP · C++**. Java/Lua build with their
toolchains. Each port must reproduce every vector's `expect` byte-for-byte.

## Threat model & limits

- Honest about its ceiling: a header-derived IP is **not** a network identity. This
  library is only as trustworthy as your `trusted_proxies` list — add your real
  reverse-proxy / CDN ranges; the default trusts nothing but loopback.
- It does not do geo/ASN lookup and cannot detect a *trusted* proxy lying.
- Prefer the raw socket peer whenever you control the network path.

## License

Apache-2.0.
