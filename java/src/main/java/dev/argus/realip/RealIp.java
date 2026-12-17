package dev.argus.realip;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Argus real-ip — resolve the true client IP behind proxies/CDNs, fail-closed.
 * Faithful port of ../spec/README.md; byte-identical canonicalization to the Node
 * reference. JDK 17. Zero external dependencies (a minimal JSON reader ships in
 * {@link Conformance} for the vector replay).
 */
public final class RealIp {
    private RealIp() {}

    public static final List<String> DEFAULT_TRUSTED = List.of("127.0.0.0/8", "::1/128");
    public static final List<String> DEFAULT_ORDER =
            List.of("x-forwarded-for", "forwarded", "x-real-ip");

    private static final Pattern OCTET = Pattern.compile("^(0|[1-9]\\d?|1\\d\\d|2[0-4]\\d|25[0-5])$");
    private static final Pattern HEX = Pattern.compile("^[0-9a-fA-F]{1,4}$");
    private static final Pattern FOR_RE =
            Pattern.compile("for=(?:\"([^\"]*)\"|([^;,\\s]+))", Pattern.CASE_INSENSITIVE);

    public static final class Options {
        public List<String> trustedProxies; // null => DEFAULT_TRUSTED
        public List<String> headerOrder;    // null => DEFAULT_ORDER
        public Boolean demapIpv4;           // null => true
        public List<Cdn> cdn;               // null => none
    }

    /** A known CDN: name, the client-IP header it sets, and its edge ranges. */
    public static final class Cdn {
        public String name;
        public String header;
        public List<String> ranges;
        /** Set by {@link #detectCdn}: the client IP from this CDN's header (may be null). */
        public String detectedIp;
        public Cdn(String name, String header, List<String> ranges) {
            this.name = name;
            this.header = header;
            this.ranges = ranges;
        }
    }

    /** Advisory CDN signatures: {name, clientHeader, {signatureHeaders}}. */
    private static final String[][] CDN_SIGNATURES = {
        {"cloudflare", "cf-connecting-ip", "cf-connecting-ip", "cf-ray"},
        {"cloudfront", "cloudfront-viewer-address", "x-amz-cf-id"},
        {"fastly", "fastly-client-ip", "fastly-client-ip"},
        {"akamai", "true-client-ip", "true-client-ip"},
        {"azure", "x-azure-clientip", "x-azure-clientip", "x-azure-ref"},
    };

    static int[] parseV4(String s) {
        String[] p = s.split("\\.", -1);
        if (p.length != 4) return null;
        int[] out = new int[4];
        for (int i = 0; i < 4; i++) {
            if (!OCTET.matcher(p[i]).matches()) return null;
            out[i] = Integer.parseInt(p[i]);
        }
        return out;
    }

    /** Parse an IPv6 literal to 16 octets, or null. */
    static int[] parseV6(String in) {
        if (!in.contains(":")) return null;
        String s = in;
        int[] embedded = null;
        int last = s.lastIndexOf(':');
        String after = s.substring(last + 1);
        if (after.contains(".")) {
            int[] v4 = parseV4(after);
            if (v4 == null) return null;
            embedded = new int[]{(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]};
            s = s.substring(0, last);
        }
        boolean compress = s.contains("::");
        String[] head, tail;
        if (compress) {
            if (indexOf(s, "::", s.indexOf("::") + 1) != -1) return null; // two "::"
            int idx = s.indexOf("::");
            String l = s.substring(0, idx);
            String r = s.substring(idx + 2);
            head = l.isEmpty() ? new String[0] : l.split(":", -1);
            tail = r.isEmpty() ? new String[0] : r.split(":", -1);
        } else {
            head = s.split(":", -1);
            tail = new String[0];
        }
        List<Integer> hv = new ArrayList<>();
        for (String h : head) {
            if (!HEX.matcher(h).matches()) return null;
            hv.add(Integer.parseInt(h, 16));
        }
        List<Integer> tv = new ArrayList<>();
        for (String h : tail) {
            if (!HEX.matcher(h).matches()) return null;
            tv.add(Integer.parseInt(h, 16));
        }
        int ec = embedded != null ? 2 : 0;
        List<Integer> groups = new ArrayList<>(hv);
        if (compress) {
            int need = 8 - hv.size() - tv.size() - ec;
            if (need < 1) return null;
            for (int i = 0; i < need; i++) groups.add(0);
            groups.addAll(tv);
        } else {
            if (hv.size() + tv.size() + ec != 8) return null;
            groups.addAll(tv);
        }
        if (embedded != null) {
            groups.add(embedded[0]);
            groups.add(embedded[1]);
        }
        if (groups.size() != 8) return null;
        int[] b = new int[16];
        for (int i = 0; i < 8; i++) {
            int g = groups.get(i);
            b[i * 2] = (g >> 8) & 0xff;
            b[i * 2 + 1] = g & 0xff;
        }
        return b;
    }

    private static int indexOf(String s, String sub, int from) {
        return from >= 0 ? s.indexOf(sub, from) : -1;
    }

    /** @return {bytes, family} where family is 4 or 6, or null. */
    static Object[] toBytes(String s) {
        int[] v4 = parseV4(s);
        if (v4 != null) return new Object[]{v4, 4};
        int[] v6 = parseV6(s);
        if (v6 != null) return new Object[]{v6, 6};
        return null;
    }

    static boolean isV4Mapped(int[] b) {
        for (int i = 0; i < 10; i++) if (b[i] != 0) return false;
        return b[10] == 0xff && b[11] == 0xff;
    }

    static String canonicalV6(int[] b) {
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) g[i] = ((b[i * 2] << 8) | b[i * 2 + 1]) & 0xffff;
        int bestStart = -1, bestLen = 0, cs = -1, cl = 0;
        for (int i = 0; i < 8; i++) {
            if (g[i] == 0) {
                if (cs == -1) { cs = i; cl = 1; } else cl++;
            } else {
                if (cs != -1 && cl > bestLen) { bestStart = cs; bestLen = cl; }
                cs = -1;
            }
        }
        if (cs != -1 && cl > bestLen) { bestStart = cs; bestLen = cl; }
        String[] hx = new String[8];
        for (int i = 0; i < 8; i++) hx[i] = Integer.toHexString(g[i]);
        if (bestLen >= 2) {
            StringBuilder left = new StringBuilder();
            for (int i = 0; i < bestStart; i++) { if (i > 0) left.append(':'); left.append(hx[i]); }
            StringBuilder right = new StringBuilder();
            for (int i = bestStart + bestLen; i < 8; i++) {
                if (i > bestStart + bestLen) right.append(':');
                right.append(hx[i]);
            }
            return left + "::" + right;
        }
        return String.join(":", hx);
    }

    /** Canonicalize a raw candidate, or null. */
    public static String normalize(String raw, boolean demap) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) return null;
        if (s.charAt(0) == '[') {
            int end = s.indexOf(']');
            if (end == -1) return null;
            s = s.substring(1, end);
        } else {
            int last = s.lastIndexOf(':');
            if (last != -1) {
                String port = s.substring(last + 1);
                boolean digits = !port.isEmpty();
                for (int i = 0; i < port.length() && digits; i++)
                    if (!Character.isDigit(port.charAt(i))) digits = false;
                int[] head = parseV4(s.substring(0, last));
                if (digits && head != null) s = s.substring(0, last);
            }
        }
        int pc = s.indexOf('%');
        if (pc != -1) s = s.substring(0, pc);
        int[] v4 = parseV4(s);
        if (v4 != null) return v4[0] + "." + v4[1] + "." + v4[2] + "." + v4[3];
        int[] b = parseV6(s);
        if (b == null) return null;
        if (isV4Mapped(b)) {
            String quad = b[12] + "." + b[13] + "." + b[14] + "." + b[15];
            return demap ? quad : "::ffff:" + quad;
        }
        return canonicalV6(b);
    }

    public static String normalize(String raw) { return normalize(raw, true); }

    static boolean parseNet(String entry, int[][] bytesFamBits) {
        int slash = entry.indexOf('/');
        String addr = slash == -1 ? entry : entry.substring(0, slash);
        Object[] tb = toBytes(addr.trim());
        if (tb == null) return false;
        int[] bytes = (int[]) tb[0];
        int fam = (int) tb[1];
        int bits = fam == 4 ? 32 : 128;
        if (slash != -1) {
            try {
                bits = Integer.parseInt(entry.substring(slash + 1));
            } catch (NumberFormatException e) {
                return false;
            }
            if (bits < 0 || bits > (fam == 4 ? 32 : 128)) return false;
        }
        bytesFamBits[0] = bytes;
        bytesFamBits[1] = new int[]{fam, bits};
        return true;
    }

    static boolean bitsMatch(int[] a, int[] b, int bits) {
        for (int i = 0; i < bits; i++) {
            int byteIdx = i >> 3;
            int shift = 7 - (i % 8);
            if (((a[byteIdx] >> shift) & 1) != ((b[byteIdx] >> shift) & 1)) return false;
        }
        return true;
    }

    public static boolean isTrusted(String ip, List<String> trusted) {
        Object[] tb = toBytes(ip);
        if (tb == null) return false;
        int[] a = (int[]) tb[0];
        int fam = (int) tb[1];
        for (String e : trusted) {
            int[][] holder = new int[2][];
            if (!parseNet(e, holder)) continue;
            int[] nb = holder[0];
            if (holder[1][0] != fam) continue;
            if (bitsMatch(a, nb, holder[1][1])) return true;
        }
        return false;
    }

    static List<String> forTokens(String value) {
        List<String> out = new ArrayList<>();
        Matcher m = FOR_RE.matcher(value);
        while (m.find()) {
            String tok = m.group(1) != null ? m.group(1) : m.group(2);
            if (tok != null && !tok.isEmpty()) out.add(tok);
        }
        return out;
    }

    static List<String> extractChain(String name, Map<String, List<String>> lh, boolean demap) {
        List<String> vals = lh.get(name.toLowerCase(Locale.ROOT));
        List<String> out = new ArrayList<>();
        if (vals == null) return out;
        if (name.toLowerCase(Locale.ROOT).equals("forwarded")) {
            for (String v : vals)
                for (String tok : forTokens(v)) {
                    String n = normalize(tok, demap);
                    if (n != null) out.add(n);
                }
            return out;
        }
        for (String v : vals)
            for (String tok : v.split(",")) {
                String t = tok.trim();
                if (t.isEmpty()) continue;
                String n = normalize(t, demap);
                if (n != null) out.add(n);
            }
        return out;
    }

    private static String contentValues(List<String> vals, boolean demap) {
        if (vals == null || vals.isEmpty()) return null;
        String first = vals.get(0);
        int comma = first.indexOf(',');
        return normalize(comma == -1 ? first : first.substring(0, comma), demap);
    }

    /** ADVISORY only: first known CDN whose signature header is present (for logging). */
    public static String cdnHint(Map<String, List<String>> headers) {
        Map<String, List<String>> lh = lower(headers);
        for (String[] s : CDN_SIGNATURES) {
            for (int i = 2; i < s.length; i++) if (lh.containsKey(s[i])) return s[0];
        }
        return null;
    }

    /** Authoritative: first configured CDN whose ranges contain the peer → {name, clientIp}. */
    public static Cdn detectCdn(String remoteAddr, Map<String, List<String>> headers,
                                List<Cdn> cdn, boolean demap) {
        if (cdn == null || cdn.isEmpty()) return null;
        String peer = normalize(remoteAddr, demap);
        if (peer == null) return null;
        Map<String, List<String>> lh = lower(headers);
        for (Cdn e : cdn) {
            if (!isTrusted(peer, e.ranges)) continue;
            String ip = contentValues(lh.get(e.header.toLowerCase(Locale.ROOT)), demap);
            Cdn d = new Cdn(e.name, e.header, e.ranges);
            d.detectedIp = ip;
            return d;
        }
        return null;
    }

    private static Map<String, List<String>> lower(Map<String, List<String>> headers) {
        Map<String, List<String>> lh = new LinkedHashMap<>();
        if (headers != null)
            for (Map.Entry<String, List<String>> e : headers.entrySet())
                lh.computeIfAbsent(e.getKey().toLowerCase(Locale.ROOT), k -> new ArrayList<>())
                        .addAll(e.getValue());
        return lh;
    }

    public static String realIp(String remoteAddr, Map<String, List<String>> headers, Options opts) {
        boolean demap = opts != null && opts.demapIpv4 != null ? opts.demapIpv4 : true;
        List<String> trusted = opts != null && opts.trustedProxies != null ? opts.trustedProxies : DEFAULT_TRUSTED;
        List<String> order = opts != null && opts.headerOrder != null ? opts.headerOrder : DEFAULT_ORDER;
        List<Cdn> cdn = opts != null && opts.cdn != null ? opts.cdn : List.of();

        String peer = normalize(remoteAddr, demap);
        if (peer == null) return null;
        Map<String, List<String>> lh = lower(headers);

        // CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
        for (Cdn e : cdn) {
            if (isTrusted(peer, e.ranges)) {
                String client = contentValues(lh.get(e.header.toLowerCase(Locale.ROOT)), demap);
                if (client != null) return client;
                break; // matched but header missing/invalid → fall through to the walk
            }
        }

        // Direct / own-proxy path. CDN ranges count as trusted.
        List<String> trustedAll = new ArrayList<>(trusted);
        for (Cdn e : cdn) trustedAll.addAll(e.ranges);
        if (!isTrusted(peer, trustedAll)) return peer;

        for (String name : order) {
            List<String> chain = extractChain(name, lh, demap);
            if (chain.isEmpty()) continue;
            for (int i = chain.size() - 1; i >= 0; i--)
                if (!isTrusted(chain.get(i), trustedAll)) return chain.get(i);
            return chain.get(0);
        }
        return peer;
    }
}
