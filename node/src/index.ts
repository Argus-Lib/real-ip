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
  type Resolver,
  type ResolverOptions,
  type RangeOptions,
} from "./resolver.js";
