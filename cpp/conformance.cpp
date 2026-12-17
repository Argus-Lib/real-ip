// Conformance harness: minimal JSON reader + replay ../spec/vectors/*.json.
#include "argus/realip.hpp"
#include "argus/resolver.hpp"

#include <cctype>
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

struct JVal {
    enum T { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool b = false;
    double num = 0;
    std::string str;
    std::vector<JVal> arr;
    std::map<std::string, JVal> obj;
    bool has(const std::string& k) const { return obj.count(k) > 0; }
    const JVal& at(const std::string& k) const {
        static JVal empty;
        auto it = obj.find(k);
        return it == obj.end() ? empty : it->second;
    }
};

struct Json {
    const std::string& s;
    size_t i = 0;
    explicit Json(const std::string& src) : s(src) {}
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
        // assumes s[i]=='"'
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
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case '/': out.push_back('/'); break;
                    case '\\': out.push_back('\\'); break;
                    case '"': out.push_back('"'); break;
                    case 'u': {
                        std::string hex = s.substr(i, 4); i += 4;
                        int cp = (int)std::stoul(hex, nullptr, 16);
                        if (cp < 0x80) out.push_back((char)cp);
                        else if (cp < 0x800) { out.push_back((char)(0xc0 | (cp >> 6))); out.push_back((char)(0x80 | (cp & 63))); }
                        else { out.push_back((char)(0xe0 | (cp >> 12))); out.push_back((char)(0x80 | ((cp >> 6) & 63))); out.push_back((char)(0x80 | (cp & 63))); }
                    } break;
                    default: out.push_back(e);
                }
            } else {
                out.push_back(s[i++]);
            }
        }
        if (i < s.size()) ++i;  // closing quote
        return out;
    }
    JVal obj() {
        JVal v; v.type = JVal::OBJ; ++i; ws();
        if (i < s.size() && s[i] == '}') { ++i; return v; }
        while (i < s.size()) {
            ws();
            std::string k = str();
            ws(); ++i;  // ':'
            JVal val = parse();
            v.obj[k] = val;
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
        v.num = std::stod(s.substr(start, i - start));
        return v;
    }
};

static std::vector<std::string> strs(const JVal& v) {
    std::vector<std::string> out;
    if (v.type == JVal::ARR) for (const JVal& e : v.arr) if (e.type == JVal::STR) out.push_back(e.str);
    return out;
}

static std::vector<JVal> load_cases(const std::string& path) {
    std::ifstream f(path);
    if (!f) return {};
    std::stringstream ss;
    ss << f.rdbuf();
    JVal doc = Json(ss.str()).parse();
    return doc.at("cases").arr;
}

int main(int argc, char** argv) {
    std::string path = argc > 1 ? argv[1] : "../spec/vectors/realip-v1.json";
    std::vector<JVal> cases = load_cases(path);
    size_t slash = path.find_last_of('/');
    std::string dir = slash == std::string::npos ? "" : path.substr(0, slash + 1);
    for (const char* extra : {"cdn-v1.json", "cdn-ranges-v1.json"}) {
        std::string sib = dir + extra;
        if (sib != path) {
            std::vector<JVal> more = load_cases(sib);
            cases.insert(cases.end(), more.begin(), more.end());
        }
    }
    if (cases.empty()) { std::fprintf(stderr, "no vectors at %s\n", path.c_str()); return 2; }

    int fail = 0;
    for (const JVal& c : cases) {
        // range-parser case: has a `cdn` + `text`
        if (c.at("cdn").type == JVal::STR && c.at("text").type == JVal::STR) {
            auto got = argus::realip::parse_cdn_ranges(c.at("cdn").str, c.at("text").str);
            auto want = strs(c.at("expect"));
            if (got != want) {
                std::printf("FAIL %s: range parse mismatch\n", c.at("name").str.c_str());
                ++fail;
            }
            continue;
        }
        std::map<std::string, std::vector<std::string>> headers;
        for (const auto& kv : c.at("headers").obj) {
            if (kv.second.type == JVal::STR) headers[kv.first] = {kv.second.str};
            else if (kv.second.type == JVal::ARR) headers[kv.first] = strs(kv.second);
        }
        argus::realip::Options o;
        std::vector<argus::realip::Cdn> cdn;
        if (c.has("config")) {
            const JVal& k = c.at("config");
            if (k.has("trusted_proxies")) o.trusted_proxies = strs(k.at("trusted_proxies"));
            if (k.has("header_order")) o.header_order = strs(k.at("header_order"));
            if (k.has("demap_ipv4") && k.at("demap_ipv4").type == JVal::BOOL) o.demap_ipv4 = k.at("demap_ipv4").b;
            if (k.has("cdn")) {
                for (const JVal& e : k.at("cdn").arr) {
                    argus::realip::Cdn c2;
                    c2.name = e.at("name").str;
                    c2.header = e.at("header").str;
                    c2.ranges = strs(e.at("ranges"));
                    cdn.push_back(c2);
                }
                o.cdn = cdn;
            }
        }
        bool demap = o.demap_ipv4.value_or(true);
        std::optional<std::string> got;
        if (c.at("detect").type == JVal::BOOL && c.at("detect").b) {
            auto d = argus::realip::detect_cdn(c.at("remoteAddr").str, headers, cdn, demap);
            if (d) got = d->name;
        } else {
            got = argus::realip::real_ip(c.at("remoteAddr").str, headers, o);
        }
        std::optional<std::string> want;
        if (c.at("expect").type == JVal::STR) want = c.at("expect").str;
        if (got != want) {
            std::printf("FAIL %s: got %s want %s\n", c.at("name").str.c_str(),
                        got ? ("'" + *got + "'").c_str() : "null",
                        want ? ("'" + *want + "'").c_str() : "null");
            ++fail;
        }
    }

    // offline resolver self-check (stubbed fetch)
    argus::realip::ResolverOptions ro;
    ro.auto_detect = true;
    std::string cf = "203.0.113.0/24\n2001:db8:cf::/48\n";
    auto r = argus::realip::create_resolver(ro, [&](const std::string& url) -> std::optional<std::string> {
        return url.find("cloudflare") != std::string::npos ? std::optional<std::string>(cf) : std::nullopt;
    });
    std::map<std::string, std::vector<std::string>> h = {{"cf-connecting-ip", {"192.0.2.7"}}};
    if (r.resolve("203.0.113.10", h) != std::optional<std::string>("192.0.2.7")) { std::printf("FAIL resolver edge\n"); ++fail; }
    std::map<std::string, std::vector<std::string>> h2 = {{"cf-connecting-ip", {"10.0.0.1"}}};
    if (r.resolve("192.0.2.55", h2) != std::optional<std::string>("192.0.2.55")) { std::printf("FAIL resolver direct\n"); ++fail; }

    if (fail) { std::fprintf(stderr, "CPP: %d failed\n", fail); return 1; }
    std::printf("CPP: all %zu vectors passed\n", cases.size());
    return 0;
}
