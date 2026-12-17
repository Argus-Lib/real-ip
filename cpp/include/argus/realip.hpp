// Argus real-ip — resolve the true client IP behind proxies/CDNs, fail-closed.
// Header-only interface; implementation in src/realip.cpp. C++17, no external deps.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace argus {
namespace realip {

// A known CDN: name, the client-IP header it sets, and its edge ranges.
struct Cdn {
    std::string name;
    std::string header;
    std::vector<std::string> ranges;
};

// Result of detect_cdn.
struct DetectedCdn {
    std::string name;
    std::optional<std::string> client_ip;
};

struct Options {
    std::vector<std::string> trusted_proxies;  // empty => loopback-only default
    std::vector<std::string> header_order;     // empty => xff, forwarded, x-real-ip
    std::optional<bool> demap_ipv4;            // unset => true
    std::vector<Cdn> cdn;                      // known CDNs (range-gated authoritative headers)
};

// Canonicalize a raw candidate; nullopt if not a valid IP literal.
std::optional<std::string> normalize(const std::string& raw, bool demap = true);

// Is `ip` covered by any trusted CIDR/literal?
bool is_trusted(const std::string& ip, const std::vector<std::string>& trusted);

// Resolve the real client IP. `headers` maps header name -> one or more values.
std::optional<std::string> real_ip(
    const std::string& remote_addr,
    const std::map<std::string, std::vector<std::string>>& headers,
    const Options& opts = {});

// Authoritative: first configured CDN whose ranges contain the peer.
std::optional<DetectedCdn> detect_cdn(
    const std::string& remote_addr,
    const std::map<std::string, std::vector<std::string>>& headers,
    const std::vector<Cdn>& cdn,
    bool demap = true);

// ADVISORY: first known CDN whose signature header is present (logging only).
std::optional<std::string> cdn_hint(
    const std::map<std::string, std::vector<std::string>>& headers);

}  // namespace realip
}  // namespace argus
