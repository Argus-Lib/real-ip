#include "argus/resolver.hpp"

#include <algorithm>
#include <cctype>

namespace argus {
namespace realip {

namespace {

// ---- tiny JSON reader (objects/arrays/strings/numbers/bool/null) ----
struct JVal {
    enum T { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;
    const JVal& at(const std::string& k) const {
        static JVal empty;
        auto it = obj.find(k);
        return it == obj.end() ? empty : it->second;
    }
};

struct JParse {
    const std::string& s;
    size_t i = 0;
    explicit JParse(const std::string& src) : s(src) {}
    void ws() { while (i < s.size() && std::isspace((unsigned char)s[i])) ++i; }
    JVal parse() {
        ws();
        if (i >= s.size()) return {};
        char c = s[i];
        if (c == '{') return obj();
        if (c == '[') return arr();
        if (c == '"') { JVal v; v.type = JVal::STR; v.str = str(); return v; }
        if (c == 't' || c == 'f') return boolean();
        if (c == 'n') { i += 4; return {}; }
        return number();
    }
    std::string str() {
        ++i;
        std::string out;
        while (i < s.size() && s[i] != '"') {
            if (s[i] == '\\') {
                ++i;
                char e = s[i++];
                switch (e) {
                    case 'n': out.push_back('\n'); break;
                    case 't': out.push_back('\t'); break;
                    case 'r': out.push_back('\r'); break;
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    default: out.push_back(e);
                }
            } else {
                out.push_back(s[i++]);
            }
        }
        if (i < s.size()) ++i;
        return out;
    }
    JVal obj() {
        JVal v; v.type = JVal::OBJ; ++i; ws();
        if (i < s.size() && s[i] == '}') { ++i; return v; }
        while (i < s.size()) {
            ws();
            std::string k = str();
            ws(); ++i;  // ':'
            v.obj[k] = parse();
            ws();
            if (i < s.size() && s[i] == ',') { ++i; continue; }
            if (i < s.size() && s[i] == '}') { ++i; break; }
            break;
        }
        return v;
    }
    JVal arr() {
        JVal v; v.type = JVal::ARR; ++i; ws();
        if (i < s.size() && s[i] == ']') { ++i; return v; }
        while (i < s.size()) {
            v.arr.push_back(parse());
            ws();
            if (i < s.size() && s[i] == ',') { ++i; continue; }
            if (i < s.size() && s[i] == ']') { ++i; break; }
            break;
        }
        return v;
    }
    JVal boolean() {
        JVal v; v.type = JVal::BOOL;
        if (s[i] == 't') { v.b = true; i += 4; } else { v.b = false; i += 5; }
        return v;
    }
    JVal number() {
        JVal v; v.type = JVal::NUM;
        size_t start = i;
        while (i < s.size() && (std::isdigit((unsigned char)s[i]) || s[i] == '-' || s[i] == '+' || s[i] == '.' || s[i] == 'e' || s[i] == 'E')) ++i;
        v.num = std::atof(s.substr(start, i - start).c_str());
        return v;
    }
};

std::string lower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return r;
}

std::vector<std::string> json_array_strings(const JVal& v) {
    std::vector<std::string> out;
    if (v.type == JVal::ARR)
        for (const JVal& e : v.arr)
            if (e.type == JVal::STR) out.push_back(e.str);
    return out;
}

}  // namespace

const CdnInfo* known_cdn(const std::string& name) {
    static const std::map<std::string, CdnInfo> reg = {
        {"cloudflare", {"cf-connecting-ip", "https://www.cloudflare.com/ips-v4"}},
        {"fastly", {"fastly-client-ip", "https://api.fastly.com/public-ip-list"}},
        {"cloudfront", {"cloudfront-viewer-address", "https://ip-ranges.amazonaws.com/ip-ranges.json"}},
        {"akamai", {"true-client-ip", ""}},
        {"azure", {"x-azure-clientip", "https://www.microsoft.com/en-us/download/details.aspx?id=56519"}},
    };
    auto it = reg.find(name);
    return it == reg.end() ? nullptr : &it->second;
}

std::vector<std::string> parse_cdn_ranges(const std::string& name, const std::string& text) {
    if (name == "fastly") {
        JVal j = JParse(text).parse();
        auto out = json_array_strings(j.at("addresses"));
        auto v6 = json_array_strings(j.at("ipv6_addresses"));
        out.insert(out.end(), v6.begin(), v6.end());
        return out;
    }
    if (name == "cloudfront") {
        JVal j = JParse(text).parse();
        std::vector<std::string> out;
        for (const JVal& p : j.at("prefixes").arr)
            if (p.at("service").str == "CLOUDFRONT") {
                const std::string& ip = p.at("ip_prefix").str;
                if (!ip.empty()) out.push_back(ip);
            }
        return out;
    }
    if (name == "azure") {
        JVal j = JParse(text).parse();
        std::vector<std::string> out;
        for (const JVal& v : j.at("values").arr)
            if (lower(v.at("name").str).find("azurefrontdoor") != std::string::npos) {
                auto a = json_array_strings(v.at("properties").at("addressPrefixes"));
                out.insert(out.end(), a.begin(), a.end());
            }
        return out;
    }
    // cloudflare + unknown: whitespace/comma list
    std::vector<std::string> out;
    std::string cur;
    auto flush = [&]() { if (!cur.empty()) { out.push_back(cur); cur.clear(); } };
    for (char c : text) {
        if (c == ',' || std::isspace((unsigned char)c)) flush();
        else cur.push_back(c);
    }
    flush();
    return out;
}

std::optional<std::vector<std::string>> Resolver::load(const std::string& name, bool force) {
    const CdnInfo* info = known_cdn(name);
    if (!info) return std::nullopt;
    if (info->ranges_url.empty()) return std::nullopt;
    long long now = o_.now ? o_.now() : 0;
    if (!force) {
        auto it = cache_.find(name);
        if (it != cache_.end() && it->second.second > now) return it->second.first;
    }
    if (!fetch_) return std::nullopt;
    auto body = fetch_(info->ranges_url);
    if (!body) return std::nullopt;
    auto ranges = parse_cdn_ranges(name, *body);
    cache_[name] = {ranges, now + o_.ttl_ms};
    return ranges;
}

std::optional<std::vector<Cdn>> Resolver::build(bool force) {
    std::vector<Cdn> cdns = o_.explicit_cdns;
    for (const std::string& name : o_.behind) {
        const CdnInfo* info = known_cdn(name);
        if (!info) {
            if (o_.auto_detect) continue;
            return std::nullopt;
        }
        auto ranges = load(name, force);
        if (!ranges) {
            if (o_.auto_detect) continue;
            return std::nullopt;
        }
        cdns.push_back({name, info->header, *ranges});
    }
    return cdns;
}

std::optional<std::string> Resolver::resolve(const std::string& remote_addr,
                                             const std::map<std::string, std::vector<std::string>>& headers) const {
    return real_ip(remote_addr, headers, opts_);
}

std::optional<DetectedCdn> Resolver::detect(const std::string& remote_addr,
                                            const std::map<std::string, std::vector<std::string>>& headers) const {
    return detect_cdn(remote_addr, headers, cdns_, opts_.demap_ipv4.value_or(true));
}

void Resolver::refresh(bool force) {
    auto cdns = build(force);
    if (cdns) {
        cdns_ = *cdns;
        opts_.cdn = cdns_;
    }
}

Resolver create_resolver(const ResolverOptions& o, FetchFn fetch) {
    Resolver r;
    r.o_ = o;
    r.fetch_ = std::move(fetch);
    if (o.auto_detect) {
        static const char* names[] = {"cloudflare", "cloudfront", "fastly", "azure"};
        for (const char* n : names) r.o_.behind.push_back(n);
    }
    auto cdns = r.build(false);
    r.cdns_ = cdns.value_or(std::vector<Cdn>{});
    r.opts_ = Options{o.trusted_proxies, o.header_order, o.demap_ipv4, r.cdns_};
    return r;
}

}  // namespace realip
}  // namespace argus
