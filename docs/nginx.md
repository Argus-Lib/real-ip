# nginx real-IP behind a CDN (and directly)

How to get the **true client IP** in nginx when it sits behind a CDN or your own load
balancer — and how `real-ip` mirrors exactly the same trust model in application code.

> **The golden rule (same in nginx and `real-ip`):** only trust a forwarding header when
> the *immediate peer* (the TCP connection) is an address you listed. nginx calls that
> `set_real_ip_from`; `real-ip` calls it `trusted_proxies` / `cdn[].ranges`. A header from
> an unlisted peer is attacker-controlled and must be ignored.

---

## 1. Direct connection (no CDN) — the default, do nothing

If clients connect straight to nginx (or through a proxy you fully control on a known
network), just take the socket address. Do **not** configure `real_ip_header`; otherwise a
client can forge `X-Forwarded-For`.

```nginx
server {
    listen 443 ssl;
    # No real_ip module config: $remote_addr is the socket peer = the client.
    location / { proxy_pass http://app; proxy_set_header X-Real-IP $remote_addr; }
}
```

In `real-ip`: omit `trusted_proxies` (default = loopback only). A non-trusted peer is
returned unchanged → identical behaviour.

---

## 2. Behind your own load balancer (e.g. an upstream nginx / HAProxy / ALB)

Trust **only** the LB's address(es), and tell nginx which header the LB adds.

```nginx
# Trust the LB's IPs/CIDRs (repeat the directive per range).
set_real_ip_from 10.0.0.0/8;        # your LB subnet(s)
set_real_ip_from 192.168.0.0/16;
# If the LB is another nginx: it sets X-Forwarded-For (appends the client) — use it.
real_ip_header    X-Forwarded-For;
real_ip_recursive on;               # walk the list, skipping trusted hops
```

- `real_ip_header X-Forwarded-For` + `real_ip_recursive on` = exactly `real-ip`'s
  right→left trusted-hop walk.
- Prefer `X-Real-IP` (a single value the LB *overwrites*) if your LB sets it — it's simpler
  and un-spoofable when the LB overwrites it. `real_ip_header X-Real-IP;` (recursive off).
- `X-Forwarded-For` is append-oriented, so it MUST be paired with `real_ip_recursive on`.

In `real-ip`:

```ts
realIP(socket, headers, { trustedProxies: ["10.0.0.0/8", "192.168.0.0/16"] });
```

---

## 3. Behind a CDN — trust the CDN's ranges, read the CDN's header

When a CDN is in front, the socket peer is a **CDN edge node**, and the real client IP is in
a CDN-specific header. Trust the CDN's **published ranges** and read the matching header.

The range lists are large and change; keep them in a file and refresh periodically.
Raw sources:

| CDN | range source | client-IP header |
|---|---|---|
| Cloudflare | `https://www.cloudflare.com/ips-v4` · `…/ips-v6` | `CF-Connecting-IP` |
| Fastly | `https://api.fastly.com/public-ip-list` | `Fastly-Client-IP` |
| CloudFront | `https://ip-ranges.amazonaws.com/ip-ranges.json` (filter `service == "CLOUDFRONT"`) | `CloudFront-Viewer-Address` |
| Akamai | *not published as a stable CIDR list* — see note below | `True-Client-IP` |
| Azure Front Door | `ServiceTags_Public_*.json` (`AzureFrontDoor.Backend`) | `X-Azure-ClientIP` |
| Google Cloud CDN | `https://www.gstatic.com/ipranges/goog.json` (or `cloud.json`) | `X-Forwarded-For` (leftmost) |

### Cloudflare

```nginx
# cloudflare-ips.conf — regenerate from the URLs above (see refresh snippet)
include /etc/nginx/cloudflare-ips.conf;   # many: set_real_ip_from <cidr>;
real_ip_header    CF-Connecting-IP;
real_ip_recursive on;
```

```nginx
# cloudflare-ips.conf  (generated)
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
# … (all v4 + v6 ranges from the block list above)
```

### Fastly

```nginx
# fastly-ips.conf — one set_real_ip_from per CIDR from https://api.fastly.com/public-ip-list
include /etc/nginx/fastly-ips.conf;
real_ip_header    Fastly-Client-IP;
real_ip_recursive on;
```

### AWS CloudFront

```nginx
# cloudfront-ips.conf — one set_real_ip_from per prefix from ip-ranges.json (CLOUDFRONT)
include /etc/nginx/cloudfront-ips.conf;
real_ip_header    CloudFront-Viewer-Address;
real_ip_recursive on;
```

> CloudFront's `CloudFront-Viewer-Address` is `ip:port`. `real-ip` strips the port; nginx
> accepts it too, but if your build chokes, use `X-Forwarded-For` + `real_ip_recursive on`.

### Azure Front Door

```nginx
# azure-afd-ips.conf — set_real_ip_from for each AzureFrontDoor.Backend prefix
include /etc/nginx/azure-afd-ips.conf;
real_ip_header    X-Azure-ClientIP;
real_ip_recursive on;
```

### Google Cloud CDN / External HTTPS LB

Google does not add a dedicated client-IP header; the client IP is the **first**
`X-Forwarded-For` entry (GCLB appends). Trust the Google ranges and use XFF:

```nginx
# google-ips.conf — set_real_ip_from per prefix from goog.json
include /etc/nginx/google-ips.conf;
real_ip_header    X-Forwarded-For;
real_ip_recursive on;
```

### Akamai (no stable published CIDR list)

Akamai edge ranges are not published as a clean, stable CIDR list (they change and are
per-customer in places). Two safe options:

1. **Trust your origin's ingress only.** Put nginx behind a firewall/security-group that
   **only** Akamai can reach, then trust those named ingress hosts (or the whole origin
   subnet) and read `True-Client-IP`:
   ```nginx
   set_real_ip_from 10.0.0.0/8;       # your origin ingress, reachable only via Akamai
   real_ip_header    True-Client-IP;
   real_ip_recursive on;
   ```
2. **Akamai mTLS / Authentication header** to authenticate edge→origin (out of nginx scope).

> `real-ip`'s `detectCdn`/`cdn[].ranges` make the same trade-off: you supply the ranges you
> actually trust. For Akamai that's typically your origin ingress range, not "all Akamai".

---

## 4. Refresh the ranges (don't hard-code stale CIDRs)

```bash
# Cloudflare → nginx include
{
  curl -s https://www.cloudflare.com/ips-v4
  curl -s https://www.cloudflare.com/ips-v6
} | sed 's/^/set_real_ip_from /; s/$/;/' > /etc/nginx/cloudflare-ips.conf
nginx -t && nginx -s reload
```

The same fetch feeds `real-ip`'s `cdn[].ranges` (see [README](../README.md#cdn)).

---

## 5. The app layer — do the *same* in code, or trust a header nginx sets

Once nginx computes `$remote_addr`, pass it explicitly and have your app take it verbatim:

```nginx
proxy_set_header X-Real-IP $remote_addr;     # $remote_addr is now the true client (after real_ip)
```

```ts
// Option A — trust nginx's X-Real-IP (nginx already did the walk):
const ip = headers["x-real-ip"];

// Option B — do it in code with real-ip (no nginx real_ip module needed):
import { realIP, detectCdn } from "@argus-lib/real-ip";
const cdn = detectCdn(socketPeer, headers, myCdnRanges);      // is a CDN in front?
const ip2 = realIP(socketPeer, headers, {
  trustedProxies: ["10.0.0.0/8"],                             // your LB
  cdn: myCdnRanges,                                           // CDN edges
});
```

Doing it in **one** place (nginx *or* the app) is fine; doing it in **both** with different
trust lists is where bugs hide. `real-ip` exists so the app-layer path is as correct as the
nginx one.

### CDN vs direct — how the code tells them apart

`real-ip` decides by **range membership of the socket peer**, not by header presence:

| socket peer | result |
|---|---|
| inside a configured **CDN** range | CDN edge → client IP from the CDN's header |
| inside **`trustedProxies`** | your own proxy → trusted-hop walk over `headerOrder` |
| neither | direct connection → the socket peer, headers ignored (fail closed) |

`detectCdn(peer, headers, ranges)` returns `{ name, clientIp } | null` for an explicit
"is a CDN in front, and which" answer. `cdnHint(headers)` is a header-signature guess for
**logging only** — never trust it, since any client can send `CF-Ray`.
