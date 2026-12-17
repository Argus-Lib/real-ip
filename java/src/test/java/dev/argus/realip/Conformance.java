package dev.argus.realip;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Replays ../spec/vectors/realip-v1.json against {@link RealIp}. Ships a tiny
 * dependency-free JSON reader so no JDK runtime can build and run it.
 * Usage: java dev.argus.realip.Conformance &lt;vectors.json&gt;
 */
public final class Conformance {

    // --- minimal JSON parser (objects/arrays/strings/numbers/bools/null) ---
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
            i++; // open quote
            StringBuilder b = new StringBuilder();
            while (s.charAt(i) != '"') {
                char c = s.charAt(i++);
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n': b.append('\n'); break;
                        case 't': b.append('\t'); break;
                        case 'r': b.append('\r'); break;
                        case '"': b.append('"'); break;
                        case '\\': b.append('\\'); break;
                        case '/': b.append('/'); break;
                        case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                        default: b.append(e);
                    }
                } else b.append(c);
            }
            i++; // close quote
            return b.toString();
        }
        Map<String, Object> obj() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++; ws();
            if (s.charAt(i) == '}') { i++; return m; }
            while (true) {
                ws();
                String k = str();
                ws();
                i++; // ':'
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
    private static List<Object> load(String path) throws Exception {
        String src = new String(Files.readAllBytes(Path.of(path)));
        Map<String, Object> doc = (Map<String, Object>) new P(src).parse();
        return (List<Object>) doc.get("cases");
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        String path = args.length > 0 ? args[0] : "../spec/vectors/realip-v1.json";
        List<Object> cases = new ArrayList<>(load(path));
        int slash = path.lastIndexOf('/');
        String dir = slash == -1 ? "" : path.substring(0, slash + 1);
        for (String extra : new String[]{"cdn-v1.json", "cdn-ranges-v1.json"}) {
            String sib = dir + extra;
            if (!sib.equals(path)) {
                try { cases.addAll(load(sib)); } catch (Exception ignore) { /* none */ }
            }
        }
        int fail = 0;
        for (Object co : cases) {
            Map<String, Object> c = (Map<String, Object>) co;
            // range-parser case: {cdn: "name", text: "...", expect: [...]}
            if (c.get("cdn") instanceof String && c.get("text") instanceof String) {
                List<String> got = Resolver.parseCdnRanges((String) c.get("cdn"), (String) c.get("text"));
                Object w = c.get("expect");
                List<String> want = w == null ? null : strList((List<Object>) w);
                if (!got.equals(want)) {
                    System.out.println("FAIL " + c.get("name") + ": " + got + " != " + want);
                    fail++;
                }
                continue;
            }
            Map<String, List<String>> headers = new LinkedHashMap<>();
            Map<String, Object> ho = (Map<String, Object>) c.get("headers");
            for (Map.Entry<String, Object> e : ho.entrySet()) {
                List<String> vals = new ArrayList<>();
                if (e.getValue() instanceof List)
                    for (Object v : (List<Object>) e.getValue()) vals.add(String.valueOf(v));
                else vals.add(String.valueOf(e.getValue()));
                headers.put(e.getKey(), vals);
            }
            RealIp.Options o = new RealIp.Options();
            List<RealIp.Cdn> cdn = new ArrayList<>();
            if (c.get("config") != null) {
                Map<String, Object> k = (Map<String, Object>) c.get("config");
                if (k.get("trusted_proxies") != null) o.trustedProxies = strList((List<Object>) k.get("trusted_proxies"));
                if (k.get("header_order") != null) o.headerOrder = strList((List<Object>) k.get("header_order"));
                if (k.get("demap_ipv4") != null) o.demapIpv4 = (Boolean) k.get("demap_ipv4");
                if (k.get("cdn") != null) {
                    for (Object eo : (List<Object>) k.get("cdn")) {
                        Map<String, Object> em = (Map<String, Object>) eo;
                        cdn.add(new RealIp.Cdn(
                                (String) em.get("name"),
                                (String) em.get("header"),
                                strList((List<Object>) em.get("ranges"))));
                    }
                    o.cdn = cdn;
                }
            }
            boolean detect = Boolean.TRUE.equals(c.get("detect"));
            String remote = (String) c.get("remoteAddr");
            String got;
            if (detect) {
                RealIp.Cdn d = RealIp.detectCdn(remote, headers, cdn, o.demapIpv4 == null || o.demapIpv4);
                got = d == null ? null : d.name;
            } else {
                got = RealIp.realIp(remote, headers, o);
            }
            Object w = c.get("expect");
            String want = w == null ? null : (String) w;
            if (!java.util.Objects.equals(got, want)) {
                System.out.println("FAIL " + c.get("name") + ": got " + got + " want " + want);
                fail++;
            }
        }
        if (fail > 0) {
            System.err.println("JAVA: " + fail + " failed");
            System.exit(1);
        }
        System.out.println("JAVA: all " + cases.size() + " vectors passed");
    }

    private static List<String> strList(List<Object> a) {
        List<String> out = new ArrayList<>();
        for (Object o : a) out.add((String) o);
        return out;
    }
}
