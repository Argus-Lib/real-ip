package realip

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CdnInfo is the fixed, vendor-published fact for a known CDN.
type CdnInfo struct {
	Header    string
	RangesURL string
}

// KnownCdns is the built-in registry (header + ranges endpoint). Fixed facts — you never
// hand-write the header; the ranges are fetched from RangesURL.
var KnownCdns = map[string]CdnInfo{
	"cloudflare": {"cf-connecting-ip", "https://www.cloudflare.com/ips-v4"},
	"fastly":     {"fastly-client-ip", "https://api.fastly.com/public-ip-list"},
	"cloudfront": {"cloudfront-viewer-address", "https://ip-ranges.amazonaws.com/ip-ranges.json"},
	"akamai":     {"true-client-ip", ""},
	"azure":      {"x-azure-clientip", "https://www.microsoft.com/en-us/download/details.aspx?id=56519"},
}

// ParseCdnRanges turns a fetched body into a CIDR list, per the CDN's format.
func ParseCdnRanges(name, text string) ([]string, error) {
	switch name {
	case "fastly":
		var j struct {
			Addresses []string `json:"addresses"`
			IPv6      []string `json:"ipv6_addresses"`
		}
		if err := json.Unmarshal([]byte(text), &j); err != nil {
			return nil, err
		}
		return append(j.Addresses, j.IPv6...), nil
	case "cloudfront":
		var j struct {
			Prefixes []struct {
				Service  string `json:"service"`
				IPPrefix string `json:"ip_prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal([]byte(text), &j); err != nil {
			return nil, err
		}
		var out []string
		for _, p := range j.Prefixes {
			if p.Service == "CLOUDFRONT" && p.IPPrefix != "" {
				out = append(out, p.IPPrefix)
			}
		}
		return out, nil
	case "azure":
		var j struct {
			Values []struct {
				Name       string `json:"name"`
				Properties struct {
					AddressPrefixes []string `json:"addressPrefixes"`
				} `json:"properties"`
			} `json:"values"`
		}
		if err := json.Unmarshal([]byte(text), &j); err != nil {
			return nil, err
		}
		var out []string
		for _, v := range j.Values {
			if strings.Contains(strings.ToLower(v.Name), "azurefrontdoor") {
				out = append(out, v.Properties.AddressPrefixes...)
			}
		}
		return out, nil
	default: // cloudflare + unknown: whitespace/comma list
		fields := strings.FieldsFunc(text, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		})
		var out []string
		for _, f := range fields {
			if f != "" {
				out = append(out, f)
			}
		}
		return out, nil
	}
}

// FetchFunc fetches a URL's body. Defaults to net/http.
type FetchFunc func(url string) (string, error)

func defaultFetch(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("real-ip: fetching %s failed (%d)", url, resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

type rangeEntry struct {
	ranges  []string
	expires int64
}

var (
	rangeCacheMu sync.Mutex
	rangeCache   = map[string]rangeEntry{}
)

const defaultTTLMs = int64(6 * 3600 * 1000)

// LoadCdnRanges fetches + caches a known CDN's edge ranges (TTL). Returns an error for an
// unknown CDN or one with no published list.
func LoadCdnRanges(name string, fetch FetchFunc, ttlMs int64, now func() int64, force bool) ([]string, error) {
	info, ok := KnownCdns[name]
	if !ok {
		return nil, fmt.Errorf("real-ip: unknown CDN %q", name)
	}
	if info.RangesURL == "" {
		return nil, fmt.Errorf("real-ip: %q has no published ranges endpoint", name)
	}
	if ttlMs == 0 {
		ttlMs = defaultTTLMs
	}
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	nowMs := now()
	rangeCacheMu.Lock()
	if hit, ok := rangeCache[name]; ok && !force && hit.expires > nowMs {
		rangeCacheMu.Unlock()
		return hit.ranges, nil
	}
	rangeCacheMu.Unlock()

	if fetch == nil {
		fetch = defaultFetch
	}
	text, err := fetch(info.RangesURL)
	if err != nil {
		return nil, err
	}
	ranges, err := ParseCdnRanges(name, text)
	if err != nil {
		return nil, err
	}
	rangeCacheMu.Lock()
	rangeCache[name] = rangeEntry{ranges, nowMs + ttlMs}
	rangeCacheMu.Unlock()
	return ranges, nil
}

// ResolverOptions configures NewResolver.
type ResolverOptions struct {
	Auto           bool     // detect the CDN for you (load every known CDN's ranges)
	Behind         []string // or name specific CDNs
	Explicit       []Cdn    // or full-control configs
	TrustedProxies []string
	HeaderOrder    []string
	DemapIPv4      *bool
	Fetch          FetchFunc
	TTLMs          int64
	Now            func() int64
	OnWarn         func(string)
}

// Resolver is built once and called per request.
type Resolver struct {
	cdns []Cdn
	opts Options
	o    ResolverOptions
}

// Resolve returns the client IP for a request.
func (r *Resolver) Resolve(remoteAddr string, headers map[string][]string) string {
	return RealIP(remoteAddr, headers, r.opts)
}

// Detect returns the authoritative CDN detection.
func (r *Resolver) Detect(remoteAddr string, headers map[string][]string) *DetectedCdn {
	return DetectCdn(remoteAddr, headers, r.cdns, true)
}

// Cdns returns the resolved CDN configs.
func (r *Resolver) Cdns() []Cdn { return r.cdns }

// Refresh re-fetches the configured names' ranges.
func (r *Resolver) Refresh(force bool) error {
	cdns, err := r.build(force)
	if err != nil {
		return err
	}
	r.cdns = cdns
	r.opts.Cdn = cdns
	return nil
}

func (r *Resolver) build(force bool) ([]Cdn, error) {
	cdns := append([]Cdn{}, r.o.Explicit...)
	for _, name := range r.o.Behind {
		info, ok := KnownCdns[name]
		if !ok {
			if r.o.Auto {
				continue
			}
			return nil, fmt.Errorf("real-ip: unknown CDN %q", name)
		}
		ranges, err := LoadCdnRanges(name, r.o.Fetch, r.o.TTLMs, r.o.Now, force)
		if err != nil {
			if r.o.Auto {
				if r.o.OnWarn != nil {
					r.o.OnWarn(fmt.Sprintf("real-ip: auto skipped %q: %v", name, err))
				}
				continue
			}
			return nil, err
		}
		cdns = append(cdns, Cdn{Name: name, Header: info.Header, Ranges: ranges})
	}
	return cdns, nil
}

// NewResolver builds a resolver. With Auto, loads every known CDN's ranges.
func NewResolver(o ResolverOptions) (*Resolver, error) {
	if o.Auto {
		for name, info := range KnownCdns {
			if info.RangesURL != "" {
				o.Behind = append(o.Behind, name)
			}
		}
		// deterministic order (map iteration is random)
		sortStrings(o.Behind)
	}
	r := &Resolver{o: o}
	cdns, err := r.build(false)
	if err != nil {
		return nil, err
	}
	r.cdns = cdns
	r.opts = Options{
		TrustedProxies: o.TrustedProxies,
		HeaderOrder:    o.HeaderOrder,
		DemapIPv4:      o.DemapIPv4,
		Cdn:            cdns,
	}
	return r, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
