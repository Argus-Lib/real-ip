// Resolver layer for real-ip: CDN registry, range parsing, configure-once resolver.
// Header-only API; implementation in src/resolver.cpp.
#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "argus/realip.hpp"

namespace argus {
namespace realip {

struct CdnInfo {
    std::string header;
    std::string ranges_url;  // "" = no published list (e.g. akamai)
};

// Built-in registry: fixed, vendor-published facts (name -> header + ranges endpoint).
const CdnInfo* known_cdn(const std::string& name);

// Parse a fetched CDN range body into a CIDR list (per-CDN JSON/plain format).
std::vector<std::string> parse_cdn_ranges(const std::string& name, const std::string& text);

// fn(url) -> body, or an error string.
using FetchFn = std::function<std::optional<std::string>(const std::string& url)>;

struct ResolverOptions {
    bool auto_detect = false;                 // detect the CDN for you
    std::vector<std::string> behind;          // or name specific CDNs
    std::vector<Cdn> explicit_cdns;           // or full-control configs
    std::vector<std::string> trusted_proxies;
    std::vector<std::string> header_order;
    std::optional<bool> demap_ipv4;
    long long ttl_ms = 6LL * 3600 * 1000;
    std::function<long long()> now;           // injectable clock (tests)
};

// Configure once, call per request.
class Resolver {
public:
    std::optional<std::string> resolve(const std::string& remote_addr,
                                       const std::map<std::string, std::vector<std::string>>& headers) const;
    std::optional<DetectedCdn> detect(const std::string& remote_addr,
                                      const std::map<std::string, std::vector<std::string>>& headers) const;
    std::vector<Cdn> cdns() const { return cdns_; }
    void refresh(bool force = false);

    Resolver() = default;

private:
    friend Resolver create_resolver(const ResolverOptions&, FetchFn);
    ResolverOptions o_;
    std::vector<Cdn> cdns_;
    Options opts_;
    FetchFn fetch_;
    std::map<std::string, std::pair<std::vector<std::string>, long long>> cache_;

    std::optional<std::vector<std::string>> load(const std::string& name, bool force);
    std::optional<std::vector<Cdn>> build(bool force);
};

// Build a resolver. `auto_detect` loads every known CDN's ranges; `fetch` is required
// (inject an HTTP client — the std library has none).
Resolver create_resolver(const ResolverOptions& o, FetchFn fetch);

}  // namespace realip
}  // namespace argus
