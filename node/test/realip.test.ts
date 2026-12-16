import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { isTrustedIp, normalize, realIP, type RealIpOptions } from "../src/realip.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = JSON.parse(
  readFileSync(join(here, "../../spec/vectors/realip-v1.json"), "utf8"),
) as { cases: Case[] };

interface Case {
  name: string;
  remoteAddr: string;
  headers: Record<string, string | string[]>;
  config?: { trusted_proxies?: string[]; header_order?: string[]; demap_ipv4?: boolean };
  expect: string | null;
}

function toOpts(c: Case): RealIpOptions {
  const k = c.config ?? {};
  const o: RealIpOptions = {};
  if (k.trusted_proxies) o.trustedProxies = k.trusted_proxies;
  if (k.header_order) o.headerOrder = k.header_order;
  if (k.demap_ipv4 !== undefined) o.demapIpv4 = k.demap_ipv4;
  return o;
}

describe("real-ip conformance vectors", () => {
  for (const c of VECTORS.cases) {
    it(c.name, () => {
      expect(realIP(c.remoteAddr, c.headers, toOpts(c))).toBe(c.expect);
    });
  }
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
