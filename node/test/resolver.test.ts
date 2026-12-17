import { describe, expect, it, vi } from "vitest";
import { createResolver, loadCdnRanges } from "../src/resolver.js";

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
});
