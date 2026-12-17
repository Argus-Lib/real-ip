export {
  realIP,
  normalize,
  isTrustedIp,
  detectCdn,
  cdnHint,
  cdn,
  KNOWN_CDNS,
  type RealIpOptions,
  type CdnConfig,
  type DetectedCdn,
} from "./realip.js";
export {
  createResolver,
  loadCdnRanges,
  parseCdnRanges,
  clearRangeCache,
  type Resolver,
  type ResolverOptions,
  type RangeOptions,
} from "./resolver.js";
