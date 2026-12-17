-- Argus real-ip — resolve the true client IP behind proxies/CDNs, fail-closed.
-- Pure Lua (5.1/5.4 + LuaJIT), no C modules. Port of ../spec/README.md; canonicalizes
-- byte-identically to the Node reference. Bit math uses arithmetic for 5.1 compatibility.

local floor = math.floor
local mod = function(a, b) return a - floor(a / b) * b end

local M = {}
M.DEFAULT_TRUSTED = { "127.0.0.0/8", "::1/128" }
M.DEFAULT_ORDER = { "x-forwarded-for", "forwarded", "x-real-ip" }

-- built-in CDN registry: fixed, vendor-published facts (header + signatures + ranges url)
M.KNOWN_CDNS = {
  cloudflare = { header = "cf-connecting-ip", signatures = { "cf-connecting-ip", "cf-ray" },
    ranges_url = "https://www.cloudflare.com/ips-v4" },
  fastly = { header = "fastly-client-ip", signatures = { "fastly-client-ip" },
    ranges_url = "https://api.fastly.com/public-ip-list" },
  cloudfront = { header = "cloudfront-viewer-address", signatures = { "x-amz-cf-id" },
    ranges_url = "https://ip-ranges.amazonaws.com/ip-ranges.json" },
  akamai = { header = "true-client-ip", signatures = { "true-client-ip" }, ranges_url = "" },
  azure = { header = "x-azure-clientip", signatures = { "x-azure-clientip", "x-azure-ref" },
    ranges_url = "https://www.microsoft.com/en-us/download/details.aspx?id=56519" },
}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end
local function split(s, sep)
  local out, i = {}, 1
  while true do
    local j = s:find(sep, i, true)
    if not j then out[#out + 1] = s:sub(i); break end
    out[#out + 1] = s:sub(i, j - 1)
    i = j + #sep
  end
  return out
end
local function is_octet(x)
  return x ~= "" and #x <= 3 and x:match("^%d+$") ~= nil
      and not (x:len() > 1 and x:sub(1, 1) == "0") and tonumber(x) <= 255
end
local function is_hex(h)
  return h ~= "" and #h <= 4 and h:match("^[0-9a-fA-F]+$") ~= nil
end

local function parse_v4(s)
  local p = split(s, ".")
  if #p ~= 4 then return nil end
  local out = {}
  for i = 1, 4 do
    if not is_octet(p[i]) then return nil end
    out[i] = tonumber(p[i])
  end
  return out
end

local function find_last(s, sub)
  local pos = 0
  while true do
    local j = s:find(sub, pos + 1, true)
    if not j then break end
    pos = j
  end
  return pos
end

local function parse_v6(input)
  if not input:find(":", 1, true) then return nil end
  local s = input
  local embedded
  local last = find_last(s, ":")
  local after = s:sub(last + 1)
  if after:find(".", 1, true) then
    local v4 = parse_v4(after)
    if not v4 then return nil end
    embedded = { v4[1] * 256 + v4[2], v4[3] * 256 + v4[4] }
    s = s:sub(1, last - 1)
  end
  local head, tail, compress
  local di = s:find("::", 1, true)
  if di then
    if s:find("::", di + 1, true) then return nil end
    compress = true
    local l = s:sub(1, di - 1)
    local r = s:sub(di + 2)
    head = l == "" and {} or split(l, ":")
    tail = r == "" and {} or split(r, ":")
  else
    head = split(s, ":")
    tail = {}
  end
  local hv, tv = {}, {}
  for _, h in ipairs(head) do if not is_hex(h) then return nil end hv[#hv + 1] = tonumber(h, 16) end
  for _, h in ipairs(tail) do if not is_hex(h) then return nil end tv[#tv + 1] = tonumber(h, 16) end
  local ec = embedded and 2 or 0
  local groups = {}
  for _, v in ipairs(hv) do groups[#groups + 1] = v end
  if compress then
    local need = 8 - #hv - #tv - ec
    if need < 1 then return nil end
    for _ = 1, need do groups[#groups + 1] = 0 end
    for _, v in ipairs(tv) do groups[#groups + 1] = v end
  else
    if #hv + #tv + ec ~= 8 then return nil end
    for _, v in ipairs(tv) do groups[#groups + 1] = v end
  end
  if embedded then
    groups[#groups + 1] = embedded[1]
    groups[#groups + 1] = embedded[2]
  end
  if #groups ~= 8 then return nil end
  local b = {}
  for i = 1, 8 do
    b[#b + 1] = floor(groups[i] / 256)
    b[#b + 1] = mod(groups[i], 256)
  end
  return b
end

local function to_bytes(s)
  local v4 = parse_v4(s)
  if v4 then return v4, 4 end
  local v6 = parse_v6(s)
  if v6 then return v6, 6 end
  return nil, 0
end

local function is_v4_mapped(b)
  for i = 1, 10 do if b[i] ~= 0 then return false end end
  return b[11] == 0xff and b[12] == 0xff
end

local function canonical_v6(b)
  local g = {}
  for i = 0, 7 do g[i + 1] = b[i * 2 + 1] * 256 + b[i * 2 + 2] end
  local bestStart, bestLen, cs, cl = -1, 0, -1, 0
  for i = 1, 8 do
    if g[i] == 0 then
      if cs == -1 then cs = i; cl = 1 else cl = cl + 1 end
    else
      if cs ~= -1 and cl > bestLen then bestStart, bestLen = cs, cl end
      cs = -1
    end
  end
  if cs ~= -1 and cl > bestLen then bestStart, bestLen = cs, cl end
  local hx = {}
  for i = 1, 8 do hx[i] = string.format("%x", g[i]) end
  if bestLen >= 2 then
    local left = {}
    for i = 1, bestStart - 1 do left[#left + 1] = hx[i] end
    local right = {}
    for i = bestStart + bestLen, 8 do right[#right + 1] = hx[i] end
    return table.concat(left, ":") .. "::" .. table.concat(right, ":")
  end
  return table.concat(hx, ":")
end

function M.normalize(raw, demap)
  if demap == nil then demap = true end
  local s = trim(tostring(raw or ""))
  if s == "" then return nil end
  if s:sub(1, 1) == "[" then
    local endp = s:find("]", 1, true)
    if not endp then return nil end
    s = s:sub(2, endp - 1)
  else
    local last = find_last(s, ":")
    if last > 0 then
      local port = s:sub(last + 1)
      local digits = port ~= "" and port:match("^%d+$") ~= nil
      if digits and parse_v4(s:sub(1, last - 1)) then s = s:sub(1, last - 1) end
    end
  end
  local pc = s:find("%", 1, true)
  if pc then s = s:sub(1, pc - 1) end
  local v4 = parse_v4(s)
  if v4 then return v4[1] .. "." .. v4[2] .. "." .. v4[3] .. "." .. v4[4] end
  local b = parse_v6(s)
  if not b then return nil end
  if is_v4_mapped(b) then
    local quad = b[13] .. "." .. b[14] .. "." .. b[15] .. "." .. b[16]
    if demap then return quad end
    return "::ffff:" .. quad
  end
  return canonical_v6(b)
end

local function parse_net(entry)
  local slash = entry:find("/", 1, true)
  local addr = slash and entry:sub(1, slash - 1) or entry
  local b, fam = to_bytes(trim(addr))
  if not b then return nil end
  local bits = fam == 4 and 32 or 128
  if slash then
    local ps = entry:sub(slash + 1)
    if not ps:match("^%d+$") then return nil end
    bits = tonumber(ps)
    if bits < 0 or bits > (fam == 4 and 32 or 128) then return nil end
  end
  return { bytes = b, fam = fam, bits = bits }
end

local function bits_match(a, b, bits)
  for i = 0, bits - 1 do
    local byte = floor(i / 8) + 1
    local shift = 7 - mod(i, 8)
    local ab = mod(floor(a[byte] / 2 ^ shift), 2)
    local bb = mod(floor(b[byte] / 2 ^ shift), 2)
    if ab ~= bb then return false end
  end
  return true
end

function M.is_trusted(ip, trusted)
  local a, fam = to_bytes(ip)
  if not a then return false end
  for _, e in ipairs(trusted) do
    local net = parse_net(e)
    if net and net.fam == fam and bits_match(a, net.bytes, net.bits) then return true end
  end
  return false
end

-- advisory CDN signatures: { name, client header, {signature headers} }
local CDN_SIGNATURES = {
  { "cloudflare", "cf-connecting-ip", { "cf-connecting-ip", "cf-ray" } },
  { "cloudfront", "cloudfront-viewer-address", { "x-amz-cf-id" } },
  { "fastly", "fastly-client-ip", { "fastly-client-ip" } },
  { "akamai", "true-client-ip", { "true-client-ip" } },
  { "azure", "x-azure-clientip", { "x-azure-clientip", "x-azure-ref" } },
}

local function lower_headers(headers)
  local lh = {}
  for k, v in pairs(headers or {}) do
    local key = k:lower()
    lh[key] = lh[key] or {}
    if type(v) == "table" then for _, x in ipairs(v) do lh[key][#lh[key] + 1] = tostring(x) end
    else lh[key][#lh[key] + 1] = tostring(v) end
  end
  return lh
end

local function first_csv(vals, demap)
  if not vals or #vals == 0 then return nil end
  local tok = vals[1]:match("^[^,]*") or vals[1]
  return M.normalize(tok, demap)
end

-- Authoritative: first configured CDN whose ranges contain the peer → {name, client_ip}.
function M.detect_cdn(remote_addr, headers, cdn, demap)
  if demap == nil then demap = true end
  if not cdn or #cdn == 0 then return nil end
  local peer = M.normalize(remote_addr, demap)
  if not peer then return nil end
  local lh = lower_headers(headers)
  for _, e in ipairs(cdn) do
    if M.is_trusted(peer, e.ranges) then
      return { name = e.name, client_ip = first_csv(lh[e.header:lower()], demap) }
    end
  end
  return nil
end

-- ADVISORY only: first known CDN whose signature header is present (for logging).
function M.cdn_hint(headers)
  local lh = lower_headers(headers)
  for name, info in pairs(M.KNOWN_CDNS) do
    for _, sig in ipairs(info.signatures) do
      if lh[sig] then return name end
    end
  end
  return nil
end

-- ---- resolver layer (parse ranges + configure-once resolver) ----

-- tiny JSON decoder (objects/arrays/strings/numbers/bool/null)
local function decode_json(str)
  local i = 1
  local function skip() while i <= #str and str:sub(i, i):match("%s") do i = i + 1 end end
  local value
  local function stringv()
    i = i + 1
    local buf = {}
    while str:sub(i, i) ~= '"' do
      local c = str:sub(i, i)
      if c == "\\" then
        i = i + 1
        local e = str:sub(i, i)
        local map = { n = "\n", t = "\t", r = "\r", ['"'] = '"', ["\\"] = "\\", ["/"] = "/" }
        buf[#buf + 1] = map[e] or e
      else
        buf[#buf + 1] = c
      end
      i = i + 1
    end
    i = i + 1
    return table.concat(buf)
  end
  local function obj()
    local t = {}
    i = i + 1; skip()
    if str:sub(i, i) == "}" then i = i + 1; return t end
    while true do
      skip(); local k = stringv(); skip(); i = i + 1
      t[k] = value(); skip()
      local c = str:sub(i, i); i = i + 1
      if c == "}" then break end
    end
    return t
  end
  local function arr()
    local t = {}
    i = i + 1; skip()
    if str:sub(i, i) == "]" then i = i + 1; return t end
    while true do
      t[#t + 1] = value(); skip()
      local c = str:sub(i, i); i = i + 1
      if c == "]" then break end
    end
    return t
  end
  local function num()
    local start = i
    while i <= #str and str:sub(i, i):match("[-+.eE0-9]") do i = i + 1 end
    return tonumber(str:sub(start, i - 1))
  end
  value = function()
    skip()
    local c = str:sub(i, i)
    if c == "{" then return obj() end
    if c == "[" then return arr() end
    if c == '"' then return stringv() end
    if c == "t" then i = i + 4; return true end
    if c == "f" then i = i + 5; return false end
    if c == "n" then i = i + 4; return nil end
    return num()
  end
  return value()
end

--- Parse a fetched CDN range body into a CIDR list (per-CDN format).
function M.parse_cdn_ranges(name, text)
  local out = {}
  if name == "fastly" or name == "cloudfront" or name == "azure" then
    local j = decode_json(text)
    if name == "fastly" then
      for _, k in ipairs({ "addresses", "ipv6_addresses" }) do
        for _, s in ipairs(j[k] or {}) do out[#out + 1] = s end
      end
    elseif name == "cloudfront" then
      for _, p in ipairs(j.prefixes or {}) do
        if p.service == "CLOUDFRONT" and p.ip_prefix then out[#out + 1] = p.ip_prefix end
      end
    else
      for _, v in ipairs(j.values or {}) do
        if v.name and v.name:lower():find("azurefrontdoor") then
          for _, s in ipairs((v.properties or {}).addressPrefixes or {}) do out[#out + 1] = s end
        end
      end
    end
    return out
  end
  for s in text:gmatch("[^%s,]+") do out[#out + 1] = s end
  return out
end

M._range_cache = {}

--- Fetch (+ cache, TTL) a known CDN's edge ranges. `fetch(url)` -> body is required.
function M.load_cdn_ranges(name, fetch, ttl_ms, now, force)
  local info = M.KNOWN_CDNS[name]
  if not info then error("real-ip: unknown CDN '" .. name .. "'") end
  if info.ranges_url == "" then error("real-ip: '" .. name .. "' has no published ranges endpoint") end
  local now_ms = now and now() or 0
  local hit = M._range_cache[name]
  if hit and not force and hit[2] > now_ms then return hit[1] end
  local body = fetch(info.ranges_url)
  local ranges = M.parse_cdn_ranges(name, body)
  M._range_cache[name] = { ranges, now_ms + (ttl_ms or 21600000) }
  return ranges
end

--- Configure once, call per request. opts: {auto, behind, trusted_proxies, header_order, demap_ipv4}
--- `fetch(url)` is required (no HTTP client in pure Lua).
function M.create_resolver(opts, fetch)
  opts = opts or {}
  local names = {}
  if opts.auto then
    for name, info in pairs(M.KNOWN_CDNS) do
      if info.ranges_url ~= "" then names[#names + 1] = name end
    end
    table.sort(names)
  elseif opts.behind then
    names = type(opts.behind) == "table" and opts.behind or { opts.behind }
  end
  local cdns = {}
  for _, n in ipairs(names) do
    local info = M.KNOWN_CDNS[n]
    if info then
      local ok, ranges = pcall(M.load_cdn_ranges, n, fetch, opts.ttl_ms, opts.now, false)
      if ok then cdns[#cdns + 1] = { name = n, header = info.header, ranges = ranges } end
    end
  end
  local resolver = {}
  resolver.cdns = cdns
  function resolver.resolve(remote_addr, headers)
    return M.real_ip(remote_addr, headers, {
      trusted_proxies = opts.trusted_proxies, header_order = opts.header_order,
      demap_ipv4 = opts.demap_ipv4, cdn = resolver.cdns,
    })
  end
  function resolver.detect(remote_addr, headers)
    return M.detect_cdn(remote_addr, headers, resolver.cdns)
  end
  function resolver.refresh(force)
    for _, n in ipairs(names) do
      local info = M.KNOWN_CDNS[n]
      local ok, ranges = pcall(M.load_cdn_ranges, n, fetch, opts.ttl_ms, opts.now, force)
      if ok then
        for _, c in ipairs(resolver.cdns) do
          if c.name == n then c.ranges = ranges end
        end
      end
    end
  end
  return resolver
end

local function for_tokens(value)
  local out = {}
  local lower = value:lower()
  local from = 1
  while true do
    local p = lower:find("for=", from, true)
    if not p then break end
    local i = p + 4
    local tok
    if value:sub(i, i) == '"' then
      local j = value:find('"', i + 1, true) or (#value + 1)
      tok = value:sub(i + 1, j - 1)
      i = j
    else
      local j = i
      while j <= #value and value:sub(j, j) ~= ";" and value:sub(j, j) ~= ","
          and not value:sub(j, j):match("%s") do j = j + 1 end
      tok = value:sub(i, j - 1)
      i = j - 1
    end
    if tok and tok ~= "" then out[#out + 1] = tok end
    from = i + 1
  end
  return out
end

local function extract_chain(name, lh, demap)
  local key = name:lower()
  local vals = lh[key]
  local out = {}
  if not vals then return out end
  if key == "forwarded" then
    for _, v in ipairs(vals) do
      for _, tok in ipairs(for_tokens(v)) do
        local n = M.normalize(tok, demap)
        if n then out[#out + 1] = n end
      end
    end
    return out
  end
  for _, v in ipairs(vals) do
    for _, raw in ipairs(split(v, ",")) do
      local t = trim(raw)
      if t ~= "" then
        local n = M.normalize(t, demap)
        if n then out[#out + 1] = n end
      end
    end
  end
  return out
end

-- headers: table name -> string | list-of-strings. opts: {trusted_proxies,header_order,demap_ipv4,cdn}
function M.real_ip(remote_addr, headers, opts)
  opts = opts or {}
  local demap = opts.demap_ipv4
  if demap == nil then demap = true end
  local trusted = opts.trusted_proxies or M.DEFAULT_TRUSTED
  local order = opts.header_order or M.DEFAULT_ORDER
  local cdn = opts.cdn or {}
  local peer = M.normalize(remote_addr, demap)
  if not peer then return nil end
  local lh = lower_headers(headers)

  -- CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
  for _, e in ipairs(cdn) do
    if M.is_trusted(peer, e.ranges) then
      local client = first_csv(lh[e.header:lower()], demap)
      if client then return client end
      break -- matched but header missing/invalid → fall through to the walk
    end
  end

  -- Direct / own-proxy path. CDN ranges count as trusted.
  local trusted_all = {}
  for _, r in ipairs(trusted) do trusted_all[#trusted_all + 1] = r end
  for _, e in ipairs(cdn) do for _, r in ipairs(e.ranges) do trusted_all[#trusted_all + 1] = r end end
  if not M.is_trusted(peer, trusted_all) then return peer end
  for _, name in ipairs(order) do
    local chain = extract_chain(name, lh, demap)
    if #chain > 0 then
      for i = #chain, 1, -1 do
        if not M.is_trusted(chain[i], trusted_all) then return chain[i] end
      end
      return chain[1]
    end
  end
  return peer
end

return M
