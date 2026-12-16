rockspec_format = "3.0"
package = "realip"
version = "0.1-1"
description = {
  summary = "Argus real client IP resolution behind proxies/CDNs (fail-closed).",
  license = "Apache-2.0",
  homepage = "https://github.com/Argus-Lib/real-ip",
}
source = {
  url = "git+https://github.com/Argus-Lib/real-ip.git",
}
dependencies = { "lua >= 5.1" }
build = {
  type = "builtin",
  modules = { realip = "argus_realip.lua" },
}
