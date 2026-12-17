package dev.argus.realip;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Resolver layer: CDN registry, range parsing (tiny built-in JSON reader — JDK has none),
 * and a configure-once resolver. Ranges are cached with a TTL, so requests never go to the
 * network — a per-request resolve is a pure in-memory lookup.
 */
public final class Resolver {
    private Resolver() {}

    /** name -> {header, rangesUrl}. Fixed, vendor-published facts. */
    public static final Map<String, String[]> KNOWN_CDNS = new LinkedHashMap<>();
    static {
        KNOWN_CDNS.put("cloudflare", new String[]{"cf-connecting-ip", "https://www.cloudflare.com/ips-v4"});
        KNOWN_CDNS.put("fastly", new String[]{"fastly-client-ip", "https://api.fastly.com/public-ip-list"});
        KNOWN_CDNS.put("cloudfront", new String[]{"cloudfront-viewer-address", "https://ip-ranges.amazonaws.com/ip-ranges.json"});
        KNOWN_CDNS.put("akamai", new String[]{"true-client-ip", ""});
        KNOWN_CDNS.put("azure", new String[]{"x-azure-clientip", "https://www.microsoft.com/en-us/download/details.aspx?id=56519"});
    }

    // ---- tiny JSON reader (objects/arrays/strings/numbers/bool/null) ----
    static final class P {
        final String s;
        int i;
        P(String s) { this.s = s; }
        Object parse() {
            ws();
            char c = s.charAt(i);
            if (c == '{') return obj();
            if (c == '[') return arr();
            if (c == '"') return str();
            if (c == 't') { i += 4; return Boolean.TRUE; }
            if (c == 'f') { i += 5; return Boolean.FALSE; }
            if (c == 'n') { i += 4; return null; }
            return num();
        }
        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        String str() {
            i++;
            StringBuilder b = new StringBuilder();
            while (s.charAt(i) != '"') {
                char c = s.charAt(i++);
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n': b.append('\n'); break;
                        case 't': b.append('\t'); break;
                        case 'r': b.append('\r'); break;
                        default: b.append(e);
                    }
                } else b.append(c);
            }
            i++;
            return b.toString();
        }
        Map<String, Object> obj() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++; ws();
            if (s.charAt(i) == '}') { i++; return m; }
            while (true) {
                ws();
                String k = str();
                ws(); i++;
                m.put(k, parse());
                ws();
                char c = s.charAt(i++);
                if (c == '}') break;
            }
            return m;
        }
        List<Object> arr() {
            List<Object> a = new ArrayList<>();
            i++; ws();
            if (s.charAt(i) == ']') { i++; return a; }
            while (true) {
                a.add(parse());
                ws();
                char c = s.charAt(i++);
                if (c == ']') break;
            }
            return a;
        }
        Double num() {
            int start = i;
            while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            return Double.parseDouble(s.substring(start, i));
        }
    }

    @SuppressWarnings("unchecked")
    public static List<String> parseCdnRanges(String name, String text) {
        List<String> out = new ArrayList<>();
        Map<String, Object> j;
        switch (name) {
            case "fastly":
                j = (Map<String, Object>) new P(text).parse();
                addAll(out, (List<Object>) j.get("addresses"));
                addAll(out, (List<Object>) j.get("ipv6_addresses"));
                return out;
            case "cloudfront":
                j = (Map<String, Object>) new P(text).parse();
                for (Object o : (List<Object>) j.get("prefixes")) {
                    Map<String, Object> p = (Map<String, Object>) o;
                    if ("CLOUDFRONT".equals(p.get("service")) && p.get("ip_prefix") != null)
                        out.add((String) p.get("ip_prefix"));
                }
                return out;
            case "azure":
                j = (Map<String, Object>) new P(text).parse();
                for (Object o : (List<Object>) j.get("values")) {
                    Map<String, Object> v = (Map<String, Object>) o;
                    if (String.valueOf(v.get("name")).toLowerCase().contains("azurefrontdoor")) {
                        Map<String, Object> props = (Map<String, Object>) v.get("properties");
                        addAll(out, (List<Object>) props.get("addressPrefixes"));
                    }
                }
                return out;
            default: // cloudflare + unknown: whitespace/comma list
                for (String t : text.split("[\\s,]+")) if (!t.isEmpty()) out.add(t);
                return out;
        }
    }

    @SuppressWarnings("unchecked")
    private static void addAll(List<String> out, List<Object> a) {
        if (a != null) for (Object o : a) out.add((String) o);
    }

    private static final Map<String, Object[]> CACHE = new ConcurrentHashMap<>(); // name -> {List<String>, expires}
    private static final long DEFAULT_TTL = 6L * 3600 * 1000;

    public static List<String> loadCdnRanges(String name, Function<String, String> fetch, long ttlMs,
                                             LongSupplier now, boolean force) {
        String[] info = KNOWN_CDNS.get(name);
        if (info == null) throw new IllegalArgumentException("real-ip: unknown CDN '" + name + "'");
        if (info[1].isEmpty()) throw new IllegalArgumentException("real-ip: '" + name + "' has no published ranges endpoint");
        long nowMs = now == null ? System.currentTimeMillis() : now.getAsLong();
        Object[] hit = CACHE.get(name);
        if (hit != null && !force && (Long) hit[1] > nowMs) return castList(hit[0]);
        String body = fetch == null ? httpGet(info[1]) : fetch.apply(info[1]);
        List<String> ranges = parseCdnRanges(name, body);
        CACHE.put(name, new Object[]{ranges, nowMs + ttlMs});
        return ranges;
    }

    @SuppressWarnings("unchecked")
    private static List<String> castList(Object o) { return (List<String>) o; }

    private static String httpGet(String url) {
        try {
            HttpClient c = HttpClient.newHttpClient();
            HttpRequest r = HttpRequest.newBuilder(URI.create(url)).GET().build();
            return c.send(r, HttpResponse.BodyHandlers.ofString()).body();
        } catch (Exception e) {
            throw new RuntimeException("real-ip: fetching " + url + " failed: " + e.getMessage(), e);
        }
    }

    public static final class ResolverImpl {
        private List<RealIp.Cdn> cdns;
        private final RealIp.Options opts;
        private final List<String> behind;
        private final Function<String, String> fetch;
        private final long ttl;
        private final LongSupplier now;

        ResolverImpl(List<RealIp.Cdn> cdns, RealIp.Options opts, List<String> behind,
                     Function<String, String> fetch, long ttl, LongSupplier now) {
            this.cdns = cdns;
            this.opts = opts;
            this.behind = behind;
            this.fetch = fetch;
            this.ttl = ttl;
            this.now = now;
            this.opts.cdn = cdns;
        }

        public String resolve(String remoteAddr, Map<String, List<String>> headers) {
            return RealIp.realIp(remoteAddr, headers, opts);
        }

        public RealIp.Cdn detect(String remoteAddr, Map<String, List<String>> headers) {
            return RealIp.detectCdn(remoteAddr, headers, cdns, opts.demapIpv4 == null || opts.demapIpv4);
        }

        public List<RealIp.Cdn> cdns() { return cdns; }

        public void refresh(boolean force) {
            List<RealIp.Cdn> next = new ArrayList<>();
            for (String b : behind) {
                RealIp.Cdn c = one(b, force, false);
                if (c != null) next.add(c);
            }
            this.cdns = next;
            this.opts.cdn = next;
        }
    }

    private static RealIp.Cdn one(String b, boolean force, boolean auto) {
        String[] info = KNOWN_CDNS.get(b);
        if (info == null) {
            if (auto) return null;
            throw new IllegalArgumentException("real-ip: unknown CDN '" + b + "'");
        }
        return new RealIp.Cdn(b, info[0], new ArrayList<>());
    }

    /** Build a resolver. auto=true loads every known CDN's ranges and detects by peer range. */
    public static ResolverImpl createResolver(boolean auto, List<Object> behind, List<String> trustedProxies,
                                              List<String> headerOrder, Boolean demapIpv4,
                                              Function<String, String> fetch, long ttlMs, LongSupplier now) {
        List<String> names = new ArrayList<>();
        List<RealIp.Cdn> explicit = new ArrayList<>();
        if (auto) {
            for (Map.Entry<String, String[]> e : KNOWN_CDNS.entrySet())
                if (!e.getValue()[1].isEmpty()) names.add(e.getKey());
        } else if (behind != null) {
            for (Object b : behind) {
                if (b instanceof String) names.add((String) b);
                else if (b instanceof RealIp.Cdn) explicit.add((RealIp.Cdn) b);
            }
        }
        long ttl = ttlMs == 0 ? DEFAULT_TTL : ttlMs;
        List<RealIp.Cdn> cdns = new ArrayList<>(explicit);
        for (String n : names) {
            String[] info = KNOWN_CDNS.get(n);
            if (info == null) { if (auto) continue; throw new IllegalArgumentException("real-ip: unknown CDN '" + n + "'"); }
            try {
                List<String> ranges = loadCdnRanges(n, fetch, ttl, now, false);
                cdns.add(new RealIp.Cdn(n, info[0], ranges));
            } catch (RuntimeException e) {
                if (!auto) throw e;
            }
        }
        RealIp.Options o = new RealIp.Options();
        o.trustedProxies = trustedProxies;
        o.headerOrder = headerOrder;
        o.demapIpv4 = demapIpv4;
        return new ResolverImpl(cdns, o, names, fetch, ttl, now);
    }
}
