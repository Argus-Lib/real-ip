-- Replays ../spec/vectors/realip-v1.json against argus_realip.lua.
-- Bundles a tiny dependency-free JSON decoder so any Lua 5.1/5.4/LuaJIT can run it.
-- Usage: lua conformance.lua [vectors.json]

package.path = "./?.lua;" .. package.path
local ri = require("argus_realip")

-- ---- minimal JSON ----
local function decode_json(str)
  local i = 1
  local function skip()
    while i <= #str and str:sub(i, i):match("%s") do i = i + 1 end
  end
  local parse
  local function value()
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
  local function stringv()
    i = i + 1
    local buf = {}
    while str:sub(i, i) ~= '"' do
      local c = str:sub(i, i)
      if c == "\\" then
        i = i + 1
        local e = str:sub(i, i)
        local map = { n = "\n", t = "\t", r = "\r", ['"'] = '"', ["\\"] = "\\", ["/"] = "/" }
        if e == "u" then
          local cp = tonumber(str:sub(i + 1, i + 4), 16)
          i = i + 4
          buf[#buf + 1] = utf8 and utf8.char(cp) or string.char(cp < 128 and cp or 63)
        else
          buf[#buf + 1] = map[e] or e
        end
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
    i = i + 1
    skip()
    if str:sub(i, i) == "}" then i = i + 1; return t end
    while true do
      skip()
      local k = stringv()
      skip()
      i = i + 1 -- ':'
      t[k] = value()
      skip()
      local c = str:sub(i, i)
      i = i + 1
      if c == "}" then break end
    end
    return t
  end
  local function arr()
    local t = {}
    i = i + 1
    skip()
    if str:sub(i, i) == "]" then i = i + 1; return t end
    while true do
      t[#t + 1] = value()
      skip()
      local c = str:sub(i, i)
      i = i + 1
      if c == "]" then break end
    end
    return t
  end
  local function num()
    local start = i
    while i <= #str and str:sub(i, i):match("[-+.eE0-9]") do i = i + 1 end
    return tonumber(str:sub(start, i - 1))
  end
  parse = value
  return value()
end

-- ---- replay ----
local path = arg[1] or "../spec/vectors/realip-v1.json"
local function load_cases(p)
    local f = assert(io.open(p, "r"))
    local doc = decode_json(f:read("*a"))
    f:close()
    return doc.cases
end

local dir = path:match("^(.*/)") or ""
local cases = load_cases(path)
-- also load the sibling cdn-v1.json + cdn-ranges-v1.json
for _, extra in ipairs({ "cdn-v1.json", "cdn-ranges-v1.json" }) do
    local sib = dir .. extra
    if sib ~= path then
        local ok, more = pcall(load_cases, sib)
        if ok then for _, c in ipairs(more) do cases[#cases + 1] = c end end
    end
end

local function strlist(a)
  local out = {}
  if type(a) == "table" then for _, v in ipairs(a) do out[#out + 1] = v end end
  return out
end

local fail = 0
for _, c in ipairs(cases) do
  local cfg = c.config or {}
  local cdn = {}
  if type(cfg.cdn) == "table" then
    for _, e in ipairs(cfg.cdn) do
      cdn[#cdn + 1] = { name = e.name, header = e.header, ranges = strlist(e.ranges) }
    end
  end
  local got
  if c.cdn and c.text then
    got = ri.parse_cdn_ranges(c.cdn, c.text)
  elseif c.detect then
    local d = ri.detect_cdn(c.remoteAddr, c.headers, cdn)
    got = d and d.name or nil
  else
    local opts = {}
    if cfg.trusted_proxies then opts.trusted_proxies = strlist(cfg.trusted_proxies) end
    if cfg.header_order then opts.header_order = strlist(cfg.header_order) end
    if cfg.demap_ipv4 ~= nil then opts.demap_ipv4 = cfg.demap_ipv4 end
    if #cdn > 0 then opts.cdn = cdn end
    got = ri.real_ip(c.remoteAddr, c.headers, opts)
  end
  local want = c.expect -- JSON null decodes to Lua nil (absent)
  if got ~= want then
    if type(got) == "table" and type(want) == "table" then
      got = table.concat(got, ",")
      want = table.concat(want, ",")
    end
  end
  if got ~= want then
    print(string.format("FAIL %s: got %s want %s", c.name, tostring(got), tostring(want)))
    fail = fail + 1
  end
end
if fail > 0 then
  io.stderr:write("LUA: " .. fail .. " failed\n")
  os.exit(1)
end
print("LUA: all " .. #cases .. " vectors passed")
