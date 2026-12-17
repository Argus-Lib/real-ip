/**
 * Ergonomics layer: fetch + cache CDN ranges and build a configured resolver once, so
 * callers don't assemble ranges/headers by hand on every request.
 *
 *   const realIp = await createResolver({ behind: "cloudflare", trustedProxies: ["10.0.0.0/8"] });
 *   const clientIp = realIp(req.socket.remoteAddress, req.headers);   // per request
 */
import {
  type CdnConfig,
  type DetectedCdn,
  type RealIpOptions,
  KNOWN_CDNS,
  detectCdn,
  realIP,
} from "./realip.js";

export interface RangeOptions {
  /** fetch implementation (defaults to globalThis.fetch). */
  fetchImpl?: typeof fetch;
  /** cache TTL in ms (default 6h). */
  ttlMs?: number;
  /** injectable clock (tests). */
  now?: () => number;
  /** force a refetch even if the cache is fresh. */
  force?: boolean;
}

interface CacheEntry {
  ranges: string[];
  expires: number;
}
const CACHE = new Map<string, CacheEntry>();
const DEFAULT_TTL = 6 * 3600_000;

function parseRanges(name: string, text: string): string[] {
  const clean = (a: string[]) => a.map((s) => s.trim()).filter(Boolean);
  switch (name) {
    case "cloudflare":
      return clean(text.split(/[\s,]+/));
    case "fastly": {
      const j = JSON.parse(text) as { addresses?: string[]; ipv6_addresses?: string[] };
      return [...(j.addresses ?? []), ...(j.ipv6_addresses ?? [])];
    }
    case "cloudfront": {
      const j = JSON.parse(text) as { prefixes?: Array<{ service?: string; ip_prefix?: string }> };
      return (j.prefixes ?? [])
        .filter((p) => p.service === "CLOUDFRONT")
        .map((p) => p.ip_prefix ?? "")
        .filter(Boolean);
    }
    case "azure": {
      const j = JSON.parse(text) as {
        values?: Array<{ name?: string; properties?: { addressPrefixes?: string[] } }>;
      };
      const out: string[] = [];
      for (const v of j.values ?? [])
        if (/AzureFrontDoor/i.test(v.name ?? "")) out.push(...(v.properties?.addressPrefixes ?? []));
      return out;
    }
    default: {
      try {
        const j = JSON.parse(text);
        if (Array.isArray(j)) return clean(j as string[]);
      } catch {
        /* not JSON */
      }
      return clean(text.split(/\s+/));
    }
  }
}

/**
 * Load a known CDN's edge ranges from its published endpoint, cached in-memory with a
 * TTL. Refresh happens automatically once the TTL lapses (or pass `force`). Throws for an
 * unknown CDN or one with no published list (e.g. Akamai — pass ranges explicitly).
 */
export async function loadCdnRanges(name: string, opts: RangeOptions = {}): Promise<string[]> {
  const known = KNOWN_CDNS[name];
  if (!known) throw new Error(`real-ip: unknown CDN '${name}'`);
  if (!known.rangesUrl)
    throw new Error(`real-ip: '${name}' has no published ranges endpoint — pass ranges explicitly`);

  const now = (opts.now ?? Date.now)();
  const hit = CACHE.get(name);
  if (hit && !opts.force && hit.expires > now) return hit.ranges;

  const doFetch = opts.fetchImpl ?? ((...a: Parameters<typeof fetch>) => globalThis.fetch(...a));
  const res = await doFetch(known.rangesUrl);
  if (!res.ok) throw new Error(`real-ip: fetching ${name} ranges failed (${res.status})`);
  const ranges = parseRanges(name, await res.text());
  CACHE.set(name, { ranges, expires: now + (opts.ttlMs ?? DEFAULT_TTL) });
  return ranges;
}

export interface ResolverOptions extends Omit<RealIpOptions, "cdn"> {
  /**
   * CDNs in front: known names (ranges fetched + cached) or explicit `CdnConfig`s.
   * Single value or array.
   */
  behind?: string | CdnConfig | Array<string | CdnConfig>;
  /** fetch / cache controls for the known-name case. */
  ranges?: RangeOptions;
}

export interface Resolver {
  /** Resolve the client IP (sync; ranges already loaded). */
  (remoteAddr: string, headers: Record<string, string | string[] | undefined>): string | null;
  /** Authoritative CDN detection for the configured CDNs. */
  detect(
    remoteAddr: string,
    headers: Record<string, string | string[] | undefined>,
  ): DetectedCdn | null;
  /** The resolved CDN configs (name + header + ranges). */
  cdn: CdnConfig[];
  /** Re-fetch the configured CDNs' ranges (respecting/forcing the TTL). */
  refresh(force?: boolean): Promise<void>;
}

/**
 * Build a resolver once (loads CDN ranges), then call it per request. The ergonomic entry point.
 */
export async function createResolver(options: ResolverOptions = {}): Promise<Resolver> {
  const behind = options.behind === undefined ? [] : Array.isArray(options.behind) ? options.behind : [options.behind];

  const resolveOne = async (b: string | CdnConfig): Promise<CdnConfig> => {
    if (typeof b === "string") {
      const known = KNOWN_CDNS[b];
      if (!known) throw new Error(`real-ip: unknown CDN '${b}'`);
      return { name: b, header: known.header, ranges: await loadCdnRanges(b, options.ranges) };
    }
    return b;
  };

  let cdnConfigs = await Promise.all(behind.map(resolveOne));

  const opts: RealIpOptions = {
    trustedProxies: options.trustedProxies,
    headerOrder: options.headerOrder,
    demapIpv4: options.demapIpv4,
    cdn: cdnConfigs,
  };

  const resolver = ((remoteAddr, headers) => realIP(remoteAddr, headers, opts)) as Resolver;
  resolver.detect = (remoteAddr, headers) => detectCdn(remoteAddr, headers, cdnConfigs);
  Object.defineProperty(resolver, "cdn", { get: () => cdnConfigs });
  resolver.refresh = async (force = false) => {
    cdnConfigs = await Promise.all(
      behind.map(async (b) =>
        typeof b === "string"
          ? { name: b, header: KNOWN_CDNS[b]!.header, ranges: await loadCdnRanges(b, { ...options.ranges, force }) }
          : b,
      ),
    );
    opts.cdn = cdnConfigs;
  };
  return resolver;
}
