#include "argus/realip.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <vector>

namespace argus {
namespace realip {

static const std::vector<std::string> kDefaultTrusted = {"127.0.0.0/8", "::1/128"};
static const std::vector<std::string> kDefaultOrder = {"x-forwarded-for", "forwarded", "x-real-ip"};

static std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

static std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a])) ++a;
    while (b > a && std::isspace((unsigned char)s[b - 1])) --b;
    return s.substr(a, b - a);
}

static bool is_hex_group(const std::string& h) {
    if (h.empty() || h.size() > 4) return false;
    for (char c : h) if (!std::isxdigit((unsigned char)c)) return false;
    return true;
}

static bool parse_v4(const std::string& s, std::vector<int>& out) {
    std::vector<std::string> p = split(s, '.');
    if (p.size() != 4) return false;
    out.clear();
    for (const std::string& x : p) {
        if (x.empty() || x.size() > 3) return false;
        for (char c : x) if (!std::isdigit((unsigned char)c)) return false;
        if (x.size() > 1 && x[0] == '0') return false;  // no leading zeros
        int n = std::stoi(x);
        if (n > 255) return false;
        out.push_back(n);
    }
    return true;
}

// Parse a bracket/port/zone-stripped literal to 16 bytes. Returns false if not IPv6.
static bool parse_v6(const std::string& input, std::vector<uint8_t>& out) {
    if (input.find(':') == std::string::npos) return false;
    std::string s = input;
    bool embedded = false;
    int eg0 = 0, eg1 = 0;
    size_t last = s.rfind(':');
    std::string after = s.substr(last + 1);
    if (after.find('.') != std::string::npos) {
        std::vector<int> v4;
        if (!parse_v4(after, v4)) return false;
        eg0 = (v4[0] << 8) | v4[1];
        eg1 = (v4[2] << 8) | v4[3];
        embedded = true;
        s = s.substr(0, last);  // drop ":a.b.c.d"
    }
    size_t di = s.find("::");
    bool compress = di != std::string::npos;
    if (compress && s.find("::", di + 1) != std::string::npos) return false;
    std::string head_str = compress ? s.substr(0, di) : s;
    std::string tail_str = compress ? s.substr(di + 2) : "";

    std::vector<int> hv, tv;
    if (!head_str.empty()) {
        for (const std::string& h : split(head_str, ':')) {
            if (!is_hex_group(h)) return false;
            hv.push_back((int)std::stoul(h, nullptr, 16));
        }
    }
    if (!tail_str.empty()) {
        for (const std::string& h : split(tail_str, ':')) {
            if (!is_hex_group(h)) return false;
            tv.push_back((int)std::stoul(h, nullptr, 16));
        }
    }
    int ec = embedded ? 2 : 0;
    std::vector<int> groups = hv;
    if (compress) {
        int need = 8 - (int)hv.size() - (int)tv.size() - ec;
        if (need < 1) return false;
        for (int i = 0; i < need; ++i) groups.push_back(0);
        groups.insert(groups.end(), tv.begin(), tv.end());
    } else {
        if ((int)hv.size() + (int)tv.size() + ec != 8) return false;
        groups.insert(groups.end(), tv.begin(), tv.end());
    }
    if (embedded) {
        groups.push_back(eg0);
        groups.push_back(eg1);
    }
    if ((int)groups.size() != 8) return false;
    out.clear();
    for (int g : groups) {
        out.push_back((uint8_t)((g >> 8) & 0xff));
        out.push_back((uint8_t)(g & 0xff));
    }
    return true;
}

// ip -> bytes + family (4/6). Returns 0 on failure.
static int to_bytes(const std::string& s, std::vector<uint8_t>& b) {
    std::vector<int> v4;
    if (parse_v4(s, v4)) {
        b.assign(v4.begin(), v4.end());
        return 4;
    }
    if (parse_v6(s, b)) return 6;
    return 0;
}

static bool is_v4_mapped(const std::vector<uint8_t>& b) {
    for (int i = 0; i < 10; ++i) if (b[i] != 0) return false;
    return b[10] == 0xff && b[11] == 0xff;
}

static std::string to_hex(uint16_t x) {
    static const char* d = "0123456789abcdef";
    std::string r;
    if (x == 0) return "0";
    char buf[8];
    int n = 0;
    while (x) { buf[n++] = d[x & 0xf]; x >>= 4; }
    for (int i = n - 1; i >= 0; --i) r.push_back(buf[i]);
    return r;
}

static std::string canonical_v6(const std::vector<uint8_t>& b) {
    uint16_t g[8];
    for (int i = 0; i < 8; ++i) g[i] = (uint16_t)(((b[i * 2] << 8) | b[i * 2 + 1]) & 0xffff);
    int best_start = -1, best_len = 0, cs = -1, cl = 0;
    for (int i = 0; i < 8; ++i) {
        if (g[i] == 0) {
            if (cs == -1) { cs = i; cl = 1; } else { ++cl; }
        } else {
            if (cs != -1 && cl > best_len) { best_start = cs; best_len = cl; }
            cs = -1;
        }
    }
    if (cs != -1 && cl > best_len) { best_start = cs; best_len = cl; }
    std::string hx[8];
    for (int i = 0; i < 8; ++i) hx[i] = to_hex(g[i]);
    if (best_len >= 2) {
        std::string left, right;
        for (int i = 0; i < best_start; ++i) { if (i) left += ':'; left += hx[i]; }
        for (int i = best_start + best_len; i < 8; ++i) { if (i > best_start + best_len) right += ':'; right += hx[i]; }
        return left + "::" + right;
    }
    std::string r;
    for (int i = 0; i < 8; ++i) { if (i) r += ':'; r += hx[i]; }
    return r;
}

std::optional<std::string> normalize(const std::string& raw, bool demap) {
    std::string s = trim(raw);
    if (s.empty()) return std::nullopt;
    if (s[0] == '[') {
        size_t end = s.find(']');
        if (end == std::string::npos) return std::nullopt;
        s = s.substr(1, end - 1);
    } else {
        size_t last = s.rfind(':');
        if (last != std::string::npos) {
            std::string port = s.substr(last + 1);
            bool all_digits = !port.empty();
            for (char c : port) if (!std::isdigit((unsigned char)c)) all_digits = false;
            std::vector<int> head;
            if (all_digits && parse_v4(s.substr(0, last), head)) s = s.substr(0, last);
        }
    }
    size_t pc = s.find('%');
    if (pc != std::string::npos) s = s.substr(0, pc);
    std::vector<int> v4;
    if (parse_v4(s, v4)) {
        return std::to_string(v4[0]) + "." + std::to_string(v4[1]) + "." + std::to_string(v4[2]) + "." + std::to_string(v4[3]);
    }
    std::vector<uint8_t> b;
    if (!parse_v6(s, b)) return std::nullopt;
    if (is_v4_mapped(b)) {
        std::string quad = std::to_string(b[12]) + "." + std::to_string(b[13]) + "." + std::to_string(b[14]) + "." + std::to_string(b[15]);
        return demap ? quad : "::ffff:" + quad;
    }
    return canonical_v6(b);
}

struct Net { std::vector<uint8_t> bytes; int fam; int bits; };
static bool parse_net(const std::string& entry, Net& n) {
    size_t slash = entry.find('/');
    std::string addr = slash == std::string::npos ? entry : entry.substr(0, slash);
    std::vector<uint8_t> b;
    int fam = to_bytes(trim(addr), b);
    if (fam == 0) return false;
    int bits = fam == 4 ? 32 : 128;
    if (slash != std::string::npos) {
        std::string ps = entry.substr(slash + 1);
        if (ps.empty()) return false;
        for (char c : ps) if (!std::isdigit((unsigned char)c)) return false;
        bits = std::stoi(ps);
        if (bits < 0 || bits > (fam == 4 ? 32 : 128)) return false;
    }
    n = Net{b, fam, bits};
    return true;
}

static bool bits_match(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b, int bits) {
    for (int i = 0; i < bits; ++i) {
        int byte = i >> 3, shift = 7 - (i % 8);
        if (((a[byte] >> shift) & 1) != ((b[byte] >> shift) & 1)) return false;
    }
    return true;
}

bool is_trusted(const std::string& ip, const std::vector<std::string>& trusted) {
    std::vector<uint8_t> a;
    int fam = to_bytes(ip, a);
    if (fam == 0) return false;
    for (const std::string& e : trusted) {
        Net n;
        if (!parse_net(e, n) || n.fam != fam) continue;
        if (bits_match(a, n.bytes, n.bits)) return true;
    }
    return false;
}

static std::vector<std::string> for_tokens(const std::string& v) {
    std::vector<std::string> out;
    std::string lower;
    for (char c : v) lower.push_back((char)std::tolower((unsigned char)c));
    size_t from = 0;
    while (true) {
        size_t p = lower.find("for=", from);
        if (p == std::string::npos) break;
        size_t i = p + 4;
        std::string tok;
        if (i < v.size() && v[i] == '"') {
            ++i;
            while (i < v.size() && v[i] != '"') { tok.push_back(v[i]); ++i; }
        } else {
            while (i < v.size() && v[i] != ';' && v[i] != ',' && !std::isspace((unsigned char)v[i])) { tok.push_back(v[i]); ++i; }
        }
        if (!tok.empty()) out.push_back(tok);
        from = i;
    }
    return out;
}

static std::vector<std::string> extract_chain(const std::string& name,
                                              const std::map<std::string, std::vector<std::string>>& lh,
                                              bool demap) {
    std::string key = name;
    std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    auto it = lh.find(key);
    std::vector<std::string> out;
    if (it == lh.end()) return out;
    if (key == "forwarded") {
        for (const std::string& v : it->second)
            for (const std::string& tok : for_tokens(v)) {
                auto n = normalize(tok, demap);
                if (n) out.push_back(*n);
            }
        return out;
    }
    for (const std::string& v : it->second) {
        for (const std::string& raw : split(v, ',')) {
            std::string t = trim(raw);
            if (t.empty()) continue;
            auto n = normalize(t, demap);
            if (n) out.push_back(*n);
        }
    }
    return out;
}

static std::optional<std::string> first_csv(const std::vector<std::string>* vals, bool demap) {
    if (!vals || vals->empty()) return std::nullopt;
    std::string first = (*vals)[0];
    size_t comma = first.find(',');
    std::string tok = comma == std::string::npos ? first : first.substr(0, comma);
    return normalize(tok, demap);
}

static std::string lower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return r;
}

static std::map<std::string, std::vector<std::string>> lower_headers(
    const std::map<std::string, std::vector<std::string>>& headers) {
    std::map<std::string, std::vector<std::string>> lh;
    for (const auto& kv : headers) {
        auto& dst = lh[lower(kv.first)];
        dst.insert(dst.end(), kv.second.begin(), kv.second.end());
    }
    return lh;
}

std::optional<DetectedCdn> detect_cdn(const std::string& remote_addr,
                                      const std::map<std::string, std::vector<std::string>>& headers,
                                      const std::vector<Cdn>& cdn, bool demap) {
    if (cdn.empty()) return std::nullopt;
    auto peer = normalize(remote_addr, demap);
    if (!peer) return std::nullopt;
    auto lh = lower_headers(headers);
    for (const Cdn& e : cdn) {
        if (is_trusted(*peer, e.ranges)) {
            auto it = lh.find(lower(e.header));
            DetectedCdn d;
            d.name = e.name;
            d.client_ip = first_csv(it == lh.end() ? nullptr : &it->second, demap);
            return d;
        }
    }
    return std::nullopt;
}

std::optional<std::string> cdn_hint(const std::map<std::string, std::vector<std::string>>& headers) {
    static const std::vector<std::pair<std::string, std::vector<std::string>>> sigs = {
        {"cloudflare", {"cf-connecting-ip", "cf-ray"}},
        {"cloudfront", {"x-amz-cf-id"}},
        {"fastly", {"fastly-client-ip"}},
        {"akamai", {"true-client-ip"}},
        {"azure", {"x-azure-clientip", "x-azure-ref"}},
    };
    auto lh = lower_headers(headers);
    for (const auto& s : sigs)
        for (const std::string& h : s.second)
            if (lh.count(h)) return s.first;
    return std::nullopt;
}

std::optional<std::string> real_ip(const std::string& remote_addr,
                                   const std::map<std::string, std::vector<std::string>>& headers,
                                   const Options& opts) {
    bool demap = opts.demap_ipv4.value_or(true);
    const std::vector<std::string>& trusted = opts.trusted_proxies.empty() ? kDefaultTrusted : opts.trusted_proxies;
    const std::vector<std::string>& order = opts.header_order.empty() ? kDefaultOrder : opts.header_order;

    std::optional<std::string> peer = normalize(remote_addr, demap);
    if (!peer) return std::nullopt;
    auto lh = lower_headers(headers);

    // CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
    for (const Cdn& e : opts.cdn) {
        if (is_trusted(*peer, e.ranges)) {
            auto it = lh.find(lower(e.header));
            auto client = first_csv(it == lh.end() ? nullptr : &it->second, demap);
            if (client) return client;
            break;  // matched but header missing/invalid → fall through to the walk
        }
    }

    // Direct / own-proxy path. CDN ranges count as trusted.
    std::vector<std::string> trustedAll = trusted;
    for (const Cdn& e : opts.cdn)
        trustedAll.insert(trustedAll.end(), e.ranges.begin(), e.ranges.end());
    if (!is_trusted(*peer, trustedAll)) return peer;

    for (const std::string& name : order) {
        std::vector<std::string> chain = extract_chain(name, lh, demap);
        if (chain.empty()) continue;
        for (auto it = chain.rbegin(); it != chain.rend(); ++it)
            if (!is_trusted(*it, trustedAll)) return *it;
        return chain.front();
    }
    return peer;
}

}  // namespace realip
}  // namespace argus
