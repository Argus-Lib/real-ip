// Argus real-ip — resolve the true client IP behind proxies/CDNs, fail-closed.
// Header-only interface; implementation in src/realip.cpp. C++17, no external deps.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace argus {
namespace realip {

struct Options {
    std::vector<std::string> trusted_proxies;  // empty => loopback-only default
    std::vector<std::string> header_order;     // empty => xff, forwarded, x-real-ip
    std::optional<bool> demap_ipv4;            // unset => true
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

}  // namespace realip
}  // namespace argus
