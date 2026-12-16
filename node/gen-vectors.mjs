// Regenerate spec/vectors/realip-v1.json `expect` fields from the Node reference, so the
// shared vectors always reflect the canonical implementation. Inputs stay curated by hand.
//   cd node && pnpm build && node gen-vectors.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { realIP } from "./dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const file = join(here, "../spec/vectors/realip-v1.json");
const doc = JSON.parse(readFileSync(file, "utf8"));

for (const c of doc.cases) {
  const k = c.config ?? {};
  const opts = {};
  if (k.trusted_proxies) opts.trustedProxies = k.trusted_proxies;
  if (k.header_order) opts.headerOrder = k.header_order;
  if (k.demap_ipv4 !== undefined) opts.demapIpv4 = k.demap_ipv4;
  c.expect = realIP(c.remoteAddr, c.headers, opts);
}

writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`regenerated ${doc.cases.length} vectors -> ${file}`);
