import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  type CdnConfig,
  type RealIpOptions,
  cdn,
  cdnHint,
  detectCdn,
  isTrustedIp,
  normalize,
  realIP,
} from "../src/realip.js";

const here = dirname(fileURLToPath(import.meta.url));
const load = (f: string) =>
  JSON.parse(readFileSync(join(here, "../../spec/vectors", f), "utf8")).cases as Case[];
const CASES: Case[] = [...load("realip-v1.json"), ...load("cdn-v1.json")];

interface Cdn {
  name: string;
  header: string;
  ranges: string[];
}
interface Case {
  name: string;
  remoteAddr: string;
  headers: Record<string, string | string[]>;
  detect?: boolean;
  config?: {
    trusted_proxies?: string[];
    header_order?: string[];
    demap_ipv4?: boolean;
    cdn?: Cdn[];
  };
  expect: string | null;
}

function toOpts(c: Case): RealIpOptions {
  const k = c.config ?? {};
  const o: RealIpOptions = {};
  if (k.trusted_proxies) o.trustedProxies = k.trusted_proxies;
  if (k.header_order) o.headerOrder = k.header_order;
  if (k.demap_ipv4 !== undefined) o.demapIpv4 = k.demap_ipv4;
  if (k.cdn) o.cdn = k.cdn as CdnConfig[];
  return o;
}

describe("real-ip conformance vectors", () => {
  for (const c of CASES) {
    it(c.name, () => {
      if (c.detect) {
        const d = detectCdn(c.remoteAddr, c.headers, toOpts(c).cdn);
        expect(d ? d.name : null).toBe(c.expect);
      } else {
        expect(realIP(c.remoteAddr, c.headers, toOpts(c))).toBe(c.expect);
      }
    });
  }
});

describe("cdn registry", () => {
  it("supplies the vendor header (no hand-typing)", () => {
    const cf = cdn("cloudflare", ["203.0.113.0/24"]);
    expect(cf).toEqual({
      name: "cloudflare",
      header: "cf-connecting-ip",
      ranges: ["203.0.113.0/24"],
    });
    expect(cdn("cloudfront", []).header).toBe("cloudfront-viewer-address");
  });
  it("throws for an unknown CDN (use a CdnConfig literal)", () => {
    expect(() => cdn("nope", [])).toThrow(/unknown CDN/);
  });
});

describe("cdnHint (advisory)", () => {
  it("detects a CDN by signature header", () => {
    expect(cdnHint({ "cf-ray": "abc" })).toBe("cloudflare");
    expect(cdnHint({ "x-amz-cf-id": "x" })).toBe("cloudfront");
    expect(cdnHint({ "x-real-ip": "1.2.3.4" })).toBeNull();
  });
});

describe("normalize", () => {
  it("canonicalizes IPv6 (lowercase, leading-zero strip, ::)", () => {
    expect(normalize("2001:0DB8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(normalize("::")).toBe("::");
    expect(normalize("fe80:0:0:0:0:0:0:1")).toBe("fe80::1");
  });
  it("rejects malformed", () => {
    expect(normalize("010.1.1.1")).toBeNull();
    expect(normalize("999.1.1.1")).toBeNull();
    expect(normalize("2001:db8:::1")).toBeNull();
    expect(normalize("hello")).toBeNull();
    expect(normalize("")).toBeNull();
  });
});

describe("isTrustedIp", () => {
  it("v4 CIDR containment", () => {
    expect(isTrustedIp("10.1.2.3", ["10.0.0.0/8"])).toBe(true);
    expect(isTrustedIp("11.0.0.1", ["10.0.0.0/8"])).toBe(false);
    expect(isTrustedIp("203.0.113.5", ["203.0.113.5"])).toBe(true);
  });
  it("v6 CIDR + family mismatch", () => {
    expect(isTrustedIp("::1", ["::1/128"])).toBe(true);
    expect(isTrustedIp("10.0.0.1", ["::1/128"])).toBe(false);
  });
});
