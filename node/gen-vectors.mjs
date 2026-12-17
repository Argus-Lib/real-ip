// Regenerate the `expect` fields of spec/vectors/{realip,cdn}-v1.json from the Node
// reference, so the shared vectors always reflect the canonical implementation.
// Inputs stay curated by hand.
//   cd node && pnpm build && node gen-vectors.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { detectCdn, realIP } from "./dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const specDir = join(here, "../spec/vectors");

function toOpts(c) {
  const k = c.config ?? {};
  const o = {};
  if (k.trusted_proxies) o.trustedProxies = k.trusted_proxies;
  if (k.header_order) o.headerOrder = k.header_order;
  if (k.demap_ipv4 !== undefined) o.demapIpv4 = k.demap_ipv4;
  if (k.cdn) o.cdn = k.cdn;
  return o;
}

for (const file of ["realip-v1.json", "cdn-v1.json"]) {
  const path = join(specDir, file);
  const doc = JSON.parse(readFileSync(path, "utf8"));
  for (const c of doc.cases) {
    const opts = toOpts(c);
    if (c.detect) {
      const d = detectCdn(c.remoteAddr, c.headers, opts.cdn);
      c.expect = d ? d.name : null;
    } else {
      c.expect = realIP(c.remoteAddr, c.headers, opts);
    }
  }
  writeFileSync(path, `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`regenerated ${doc.cases.length} vectors -> ${path}`);
}
