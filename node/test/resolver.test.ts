import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { clearRangeCache, createResolver, loadCdnRanges, parseCdnRanges } from "../src/resolver.js";

beforeEach(() => clearRangeCache());

const here = dirname(fileURLToPath(import.meta.url));
const RANGE_CASES = JSON.parse(
  readFileSync(join(here, "../../spec/vectors/cdn-ranges-v1.json"), "utf8"),
).cases as Array<{ name: string; cdn: string; text: string; expect: string[] }>;

describe("parseCdnRanges conformance", () => {
  for (const c of RANGE_CASES) {
    it(c.name, () => {
      expect(parseCdnRanges(c.cdn, c.text)).toEqual(c.expect);
    });
  }
});

// A fake CDN range endpoint (Cloudflare-style newline list).
const CF_TEXT = "203.0.113.0/24\n2001:db8:cf::/48\n";
function fakeFetch(body: string, ok = true) {
  return vi.fn(
    async () =>
      ({ ok, status: ok ? 200 : 500, text: async () => body }) as unknown as Response,
  ) as unknown as typeof fetch;
}

describe("loadCdnRanges", () => {
  it("parses a Cloudflare-style list", async () => {
    const ranges = await loadCdnRanges("cloudflare", {
      fetchImpl: fakeFetch(CF_TEXT),
      now: () => 1_000,
    });
    expect(ranges).toEqual(["203.0.113.0/24", "2001:db8:cf::/48"]);
  });

  it("caches until the TTL expires", async () => {
    const fetchImpl = fakeFetch(CF_TEXT);
    let t = 0;
    await loadCdnRanges("cloudflare", { fetchImpl, now: () => t, ttlMs: 1000, force: true });
    await loadCdnRanges("cloudflare", { fetchImpl, now: () => (t = 500) });
    expect(fetchImpl).toHaveBeenCalledTimes(1); // cached
    await loadCdnRanges("cloudflare", { fetchImpl, now: () => (t = 2000) });
    expect(fetchImpl).toHaveBeenCalledTimes(2); // refreshed
  });

  it("throws for a CDN with no published list (akamai)", async () => {
    await expect(loadCdnRanges("akamai")).rejects.toThrow(/no published ranges/);
  });
});

describe("createResolver", () => {
  it("resolves a CDN-edge request with one call", async () => {
    const resolver = await createResolver({
      behind: "cloudflare",
      ranges: { fetchImpl: fakeFetch(CF_TEXT) },
    });
    // peer inside the CDN range → its header wins
    expect(resolver("203.0.113.10", { "CF-Connecting-IP": "192.0.2.7" })).toBe("192.0.2.7");
    // direct (peer not a CDN) → the peer, header ignored
    expect(resolver("192.0.2.55", { "CF-Connecting-IP": "10.0.0.1" })).toBe("192.0.2.55");
    expect(resolver.detect("203.0.113.10", {})?.name).toBe("cloudflare");
    expect(resolver.cdn[0]?.header).toBe("cf-connecting-ip");
  });

  it("accepts explicit CdnConfig objects (no fetch)", async () => {
    const resolver = await createResolver({
      behind: { name: "mycdn", header: "x-client-ip", ranges: ["10.1.0.0/16"] },
    });
    expect(resolver("10.1.2.3", { "x-client-ip": "198.51.100.1" })).toBe("198.51.100.1");
  });

  it("auto: detects the CDN by range, no naming, no header", async () => {
    const byUrl: Record<string, string> = {
      "cloudflare.com/ips-v4": "203.0.113.0/24\n",
      "fastly.com/public-ip-list": JSON.stringify({ addresses: ["198.51.100.0/24"] }),
      "ip-ranges.amazonaws.com": JSON.stringify({
        prefixes: [{ service: "CLOUDFRONT", ip_prefix: "192.0.2.0/24" }],
      }),
      "microsoft.com": JSON.stringify({ values: [] }),
    };
    const fetchImpl = vi.fn(async (url: unknown) => {
      const u = String(url);
      for (const [k, v] of Object.entries(byUrl))
        if (u.includes(k)) return { ok: true, status: 200, text: async () => v } as unknown as Response;
      return { ok: false, status: 404, text: async () => "" } as unknown as Response;
    }) as unknown as typeof fetch;

    const r = await createResolver({ auto: true, ranges: { fetchImpl } });
    // peer inside fastly's range → fastly header wins, without ever naming "fastly"
    expect(r("198.51.100.5", { "fastly-client-ip": "203.0.113.9" })).toBe("203.0.113.9");
    expect(r.detect("203.0.113.10", {})?.name).toBe("cloudflare");
    // direct: peer in no CDN range → the peer, header ignored
    expect(r("192.0.2.55", { "cf-connecting-ip": "1.1.1.1" })).toBe("192.0.2.55");
  });

  it("refresh keeps previous ranges when a fetch fails (stale-on-error)", async () => {
    let ok = true;
    const fetchImpl = vi.fn(async () => ({
      ok,
      status: ok ? 200 : 500,
      text: async () => "203.0.113.0/24\n",
    })) as unknown as typeof fetch;
    const r = await createResolver({ behind: "cloudflare", ranges: { fetchImpl } });
    expect(r.cdn[0]?.ranges).toEqual(["203.0.113.0/24"]);
    ok = false;
    await r.refresh(true); // fetch now fails → keep the good ranges
    expect(r.cdn[0]?.ranges).toEqual(["203.0.113.0/24"]);
  });
});
