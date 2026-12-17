/**
 * @argus-lib/real-ip — resolve the real client IP behind proxies/CDNs, fail-closed.
 * Reference implementation (spec: ../spec/README.md). Zero dependencies.
 */

export interface RealIpOptions {
  /** CIDRs / literals whose forwarding headers we trust. Default: loopback only. */
  trustedProxies?: string[];
  /** Forwarding headers to consult, in priority. Default: XFF, Forwarded, X-Real-IP. */
  headerOrder?: string[];
  /** Render IPv4-mapped IPv6 (::ffff:a.b.c.d) as IPv4. Default: true. */
  demapIpv4?: boolean;
  /**
   * Known CDNs. When the socket peer is inside a CDN's `ranges`, that CDN's `header`
   * is authoritative for the client IP (and its ranges count as trusted in the walk).
   */
  cdn?: CdnConfig[];
}

/** A known CDN: name, the client-IP header it sets, and its published edge ranges. */
export interface CdnConfig {
  name: string;
  header: string;
  ranges: string[];
}

const DEFAULT_TRUSTED = ["127.0.0.0/8", "::1/128"];
const DEFAULT_ORDER = ["x-forwarded-for", "forwarded", "x-real-ip"];

type Fam = 4 | 6;
interface Addr {
  bytes: number[]; // 4 or 16 octets
  fam: Fam;
}

const OCTET_NOLEADZ = /^(0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$/;

/** Parse a dotted-quad into octets, rejecting leading zeros / out-of-range. */
function parseV4(s: string): number[] | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  const out: number[] = [];
  for (const x of p) {
    if (!OCTET_NOLEADZ.test(x)) return null;
    out.push(Number(x));
  }
  return out;
}

/** Parse an IPv6 literal into 16 octets. Supports ::, embedded IPv4, zone pre-stripped. */
function parseV6(input: string): number[] | null {
  if (input.indexOf(":") === -1) return null;
  let s = input;
  let embedded: number[] | null = null;
  const m4 = /:((?:\d{1,3}\.){3}\d{1,3})$/.exec(s);
  if (m4 && m4[1]) {
    const v = parseV4(m4[1]);
    if (!v) return null;
    embedded = [(v[0]! << 8) | v[1]!, (v[2]! << 8) | v[3]!];
    s = s.slice(0, m4.index);
  }
  let head: string[];
  let tail: string[];
  const di = s.indexOf("::");
  if (di !== -1) {
    if (s.indexOf("::", di + 1) !== -1) return null;
    const l = s.slice(0, di);
    const r = s.slice(di + 2);
    head = l === "" ? [] : l.split(":");
    tail = r === "" ? [] : r.split(":");
    if (l.includes("::") || r.includes("::")) return null;
  } else {
    head = s.split(":");
    tail = [];
  }
  const hex = (arr: string[]): number[] | null => {
    const res: number[] = [];
    for (const h of arr) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
      res.push(parseInt(h, 16));
    }
    return res;
  };
  const hv = hex(head);
  const tv = hex(tail);
  if (hv === null || tv === null) return null;
  const embeddedCount = embedded ? 2 : 0;
  const groups: number[] = [...hv];
  if (di !== -1) {
    const need = 8 - hv.length - tv.length - embeddedCount;
    if (need < 1) return null;
    for (let i = 0; i < need; i++) groups.push(0);
    groups.push(...tv);
  } else {
    if (hv.length + tv.length + embeddedCount !== 8) return null;
    groups.push(...tv);
  }
  if (embedded) groups.push(embedded[0]!, embedded[1]!);
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const g of groups) {
    bytes.push((g >> 8) & 0xff, g & 0xff);
  }
  return bytes;
}

function toBytes(s: string): Addr | null {
  const v4 = parseV4(s);
  if (v4) return { bytes: v4, fam: 4 };
  const v6 = parseV6(s);
  if (v6) return { bytes: v6, fam: 6 };
  return null;
}

function isV4Mapped(b: number[]): boolean {
  for (let i = 0; i < 10; i++) if (b[i] !== 0) return false;
  return b[10] === 0xff && b[11] === 0xff;
}

/** RFC 5952-style canonical IPv6 text from 16 octets. */
function canonicalV6(b: number[]): string {
  const g: number[] = [];
  for (let i = 0; i < 8; i++) g.push(((b[i * 2]! << 8) | b[i * 2 + 1]!) >>> 0);
  let bestStart = -1;
  let bestLen = 0;
  let cs = -1;
  let cl = 0;
  for (let i = 0; i < 8; i++) {
    if (g[i] === 0) {
      if (cs === -1) {
        cs = i;
        cl = 1;
      } else cl++;
    } else {
      if (cs !== -1 && cl > bestLen) {
        bestLen = cl;
        bestStart = cs;
      }
      cs = -1;
    }
  }
  if (cs !== -1 && cl > bestLen) {
    bestLen = cl;
    bestStart = cs;
  }
  const hex = (x: number) => x.toString(16);
  if (bestLen >= 2) {
    const left = g.slice(0, bestStart).map(hex).join(":");
    const right = g.slice(bestStart + bestLen).map(hex).join(":");
    return `${left}::${right}`;
  }
  return g.map(hex).join(":");
}

/**
 * Normalize a raw candidate to canonical form, or null if not a valid IP literal.
 * Handles `[..]:port`, `a.b.c.d:port`, zone ids, IPv4-mapped demapping.
 */
export function normalize(raw: string, demap = true): string | null {
  let s = String(raw ?? "").trim();
  if (!s) return null;
  if (s[0] === "[") {
    const end = s.indexOf("]");
    if (end === -1) return null;
    s = s.slice(1, end);
  } else {
    const m = /^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/.exec(s);
    if (m && m[1]) s = m[1];
  }
  const pc = s.indexOf("%");
  if (pc !== -1) s = s.slice(0, pc);
  const v4 = parseV4(s);
  if (v4) return v4.join(".");
  const v6 = parseV6(s);
  if (!v6) return null;
  if (isV4Mapped(v6)) {
    const quad = `${v6[12]}.${v6[13]}.${v6[14]}.${v6[15]}`;
    return demap ? quad : `::ffff:${quad}`;
  }
  return canonicalV6(v6);
}

interface Net {
  bytes: number[];
  fam: Fam;
  bits: number;
}

function parseNet(entry: string): Net | null {
  const slash = entry.indexOf("/");
  const addr = slash === -1 ? entry : entry.slice(0, slash);
  const a = toBytes(addr.trim());
  if (!a) return null;
  let bits: number;
  if (slash === -1) bits = a.fam === 4 ? 32 : 128;
  else {
    const p = Number(entry.slice(slash + 1));
    if (!Number.isInteger(p) || p < 0 || p > (a.fam === 4 ? 32 : 128)) return null;
    bits = p;
  }
  return { bytes: a.bytes, fam: a.fam, bits };
}

function bitsMatch(a: number[], b: number[], bits: number): boolean {
  for (let i = 0; i < bits; i++) {
    const shift = 7 - (i % 8);
    const byte = i >> 3;
    if (((a[byte]! >> shift) & 1) !== ((b[byte]! >> shift) & 1)) return false;
  }
  return true;
}

/** Is `ip` covered by any CIDR/literal in `trusted`? */
export function isTrustedIp(ip: string, trusted: string[]): boolean {
  const a = toBytes(ip);
  if (!a) return false;
  for (const e of trusted) {
    const net = parseNet(e);
    if (!net || net.fam !== a.fam) continue;
    if (bitsMatch(a.bytes, net.bytes, net.bits)) return true;
  }
  return false;
}

function lowerKeys(headers: Record<string, string | string[] | undefined>): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v : [v];
  }
  return out;
}

/** RFC 7239 `for=` tokens from a Forwarded header value (may carry multiple comma items). */
function forTokens(value: string): string[] {
  const out: string[] = [];
  const re = /for=(?:"([^"]*)"|([^;,\s]+))/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value)) !== null) {
    const tok = m[1] ?? m[2];
    if (tok) out.push(tok);
  }
  return out;
}

function extractChain(name: string, lh: Record<string, string[]>, demap: boolean): string[] {
  const vals = lh[name.toLowerCase()];
  if (!vals) return [];
  const out: string[] = [];
  if (name.toLowerCase() === "forwarded") {
    for (const v of vals) for (const tok of forTokens(v)) {
      const n = normalize(tok, demap);
      if (n) out.push(n);
    }
    return out;
  }
  for (const v of vals) {
    for (const tok of v.split(",")) {
      const t = tok.trim();
      if (!t) continue;
      const n = normalize(t, demap);
      if (n) out.push(n);
    }
  }
  return out;
}

/**
 * Built-in CDN registry: for a known CDN, the client-IP `header` it sets is a fixed,
 * vendor-published fact — so you never hand-write it (and can't typo its case). You only
 * supply the `ranges` (which change over time). Use {@link cdn} to build a CdnConfig.
 */
export const KNOWN_CDNS: Record<
  string,
  { header: string; signatures: string[]; rangesUrl: string }
> = {
  cloudflare: {
    header: "cf-connecting-ip",
    signatures: ["cf-connecting-ip", "cf-ray"],
    rangesUrl: "https://www.cloudflare.com/ips-v4",
  },
  fastly: {
    header: "fastly-client-ip",
    signatures: ["fastly-client-ip"],
    rangesUrl: "https://api.fastly.com/public-ip-list",
  },
  cloudfront: {
    header: "cloudfront-viewer-address",
    signatures: ["x-amz-cf-id"],
    rangesUrl: "https://ip-ranges.amazonaws.com/ip-ranges.json",
  },
  akamai: {
    header: "true-client-ip",
    signatures: ["true-client-ip"],
    rangesUrl: "", // no stable published list — use your origin-ingress range
  },
  azure: {
    header: "x-azure-clientip",
    signatures: ["x-azure-clientip", "x-azure-ref"],
    rangesUrl: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
  },
};

/**
 * Build a CdnConfig from a **known** CDN name + the ranges you loaded (from
 * `rangesUrl`, refreshed periodically). The header name comes from the registry — no
 * typos. For a provider not in the registry, pass a CdnConfig literal instead.
 *
 *   import { cdn, realIP } from "@argus-lib/real-ip";
 *   const cf = cdn("cloudflare", await loadRanges(KNOWN_CDNS.cloudflare.rangesUrl));
 */
export function cdn(name: string, ranges: string[]): CdnConfig {
  const known = KNOWN_CDNS[name];
  if (!known) throw new Error(`real-ip: unknown CDN '${name}' — pass a CdnConfig {name,header,ranges}`);
  return { name, header: known.header, ranges };
}

export interface DetectedCdn {
  name: string;
  clientIp: string | null;
}

/**
 * Authoritative CDN detection: the first configured CDN whose `ranges` contain the
 * socket peer. Its `header` is then the trusted client IP. `null` if none match
 * (direct connection, or an unconfigured CDN).
 */
export function detectCdn(
  remoteAddr: string,
  headers: Record<string, string | string[] | undefined>,
  cdn: CdnConfig[] | undefined,
  demap = true,
): DetectedCdn | null {
  if (!cdn || cdn.length === 0) return null;
  const peer = normalize(remoteAddr, demap);
  if (!peer) return null;
  const lh = lowerKeys(headers);
  for (const entry of cdn) {
    if (!isTrustedIp(peer, entry.ranges)) continue;
    const raw = lh[entry.header.toLowerCase()];
    const v = raw && raw.length ? raw[0]!.split(",")[0] : undefined;
    return { name: entry.name, clientIp: v ? normalize(v, demap) : null };
  }
  return null;
}

/**
 * ADVISORY only: the first known CDN whose signature header is present. For logging —
 * headers are forgeable, so never make a trust decision on this. Use `detectCdn`.
 */
export function cdnHint(headers: Record<string, string | string[] | undefined>): string | null {
  const lh = lowerKeys(headers);
  for (const [name, info] of Object.entries(KNOWN_CDNS)) {
    if (info.signatures.some((h) => h in lh)) return name;
  }
  return null;
}

/**
 * Resolve the real client IP. See spec/README.md. Returns a canonical IP string or null.
 * With a `cdn` config: a socket peer inside a CDN's ranges resolves from that CDN's
 * header (authoritative); otherwise the trusted-proxy walk runs (CDN ranges trusted).
 */
export function realIP(
  remoteAddr: string,
  headers: Record<string, string | string[] | undefined>,
  opts: RealIpOptions = {},
): string | null {
  const demap = opts.demapIpv4 ?? true;
  const trusted = opts.trustedProxies ?? DEFAULT_TRUSTED;
  const order = opts.headerOrder ?? DEFAULT_ORDER;

  const peer = normalize(remoteAddr, demap);
  if (!peer) return null;
  const lh = lowerKeys(headers);

  // CDN edge path: a peer inside a configured CDN's ranges → that CDN's header wins.
  if (opts.cdn && opts.cdn.length > 0) {
    for (const entry of opts.cdn) {
      if (isTrustedIp(peer, entry.ranges)) {
        const raw = lh[entry.header.toLowerCase()];
        const v = raw && raw.length ? raw[0]!.split(",")[0] : undefined;
        const client = v ? normalize(v, demap) : null;
        if (client) return client;
        break; // CDN matched but header missing/invalid → fall through to the walk
      }
    }
  }

  // Direct / own-proxy path. CDN ranges count as trusted.
  const cdnRanges = (opts.cdn ?? []).flatMap((c) => c.ranges);
  const trustedAll = cdnRanges.length ? [...trusted, ...cdnRanges] : trusted;

  // Fail closed: if the socket peer isn't a trusted proxy, headers are untrustworthy.
  if (!isTrustedIp(peer, trustedAll)) return peer;

  for (const name of order) {
    const chain = extractChain(name, lh, demap);
    if (chain.length === 0) continue;
    for (let i = chain.length - 1; i >= 0; i--) {
      if (!isTrustedIp(chain[i]!, trustedAll)) return chain[i]!;
    }
    return chain[0]!; // every hop internal → outermost is the best guess
  }
  return peer;
}
