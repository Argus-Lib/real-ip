// Package realip resolves the true client IP behind proxies/CDNs, fail-closed.
// Port of spec/README.md — byte-identical canonicalization to the Node reference.
package realip

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	reOctet   = regexp.MustCompile(`^(0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]{1,4}$`)
	reV4Port  = regexp.MustCompile(`^((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$`)
	reV4Embed = regexp.MustCompile(`:((?:\d{1,3}\.){3}\d{1,3})$`)
	reFor     = regexp.MustCompile(`(?i)for=(?:"([^"]*)"|([^;,\s]+))`)
)

// Cdn is a known CDN: name, the client-IP header it sets, and its edge ranges.
type Cdn struct {
	Name   string
	Header string
	Ranges []string
}

// Options configures resolution.
type Options struct {
	TrustedProxies []string // default: loopback only
	HeaderOrder    []string // default: x-forwarded-for, forwarded, x-real-ip
	DemapIPv4      *bool    // nil => true
	Cdn            []Cdn    // known CDNs (range-gated authoritative headers)
}

var defaultTrusted = []string{"127.0.0.0/8", "::1/128"}
var defaultOrder = []string{"x-forwarded-for", "forwarded", "x-real-ip"}

func parseV4(s string) []int {
	p := strings.Split(s, ".")
	if len(p) != 4 {
		return nil
	}
	out := make([]int, 4)
	for i, x := range p {
		if !reOctet.MatchString(x) {
			return nil
		}
		n, _ := strconv.Atoi(x)
		out[i] = n
	}
	return out
}

func parseV6(in string) []int {
	if !strings.Contains(in, ":") {
		return nil
	}
	s := in
	var embedded []int
	if m := reV4Embed.FindStringSubmatchIndex(s); m != nil {
		v := parseV4(s[m[2]:m[3]])
		if v == nil {
			return nil
		}
		embedded = []int{(v[0] << 8) | v[1], (v[2] << 8) | v[3]}
		s = s[:m[0]]
	}
	compress := strings.Contains(s, "::")
	var head, tail []string
	if compress {
		if strings.Count(s, "::") != 1 {
			return nil
		}
		idx := strings.Index(s, "::")
		l, r := s[:idx], s[idx+2:]
		if l != "" {
			head = strings.Split(l, ":")
		}
		if r != "" {
			tail = strings.Split(r, ":")
		}
	} else {
		head = strings.Split(s, ":")
	}
	hv := make([]int, 0, 8)
	for _, h := range head {
		if !reHex.MatchString(h) {
			return nil
		}
		n, _ := strconv.ParseInt(h, 16, 32)
		hv = append(hv, int(n))
	}
	tv := make([]int, 0, 8)
	for _, h := range tail {
		if !reHex.MatchString(h) {
			return nil
		}
		n, _ := strconv.ParseInt(h, 16, 32)
		tv = append(tv, int(n))
	}
	ec := 0
	if embedded != nil {
		ec = 2
	}
	var groups []int
	if compress {
		need := 8 - len(hv) - len(tv) - ec
		if need < 1 {
			return nil
		}
		groups = append(append(append([]int{}, hv...), makeZeros(need)...), tv...)
	} else {
		if len(hv)+len(tv)+ec != 8 {
			return nil
		}
		groups = append(append([]int{}, hv...), tv...)
	}
	if embedded != nil {
		groups = append(groups, embedded...)
	}
	if len(groups) != 8 {
		return nil
	}
	b := make([]int, 16)
	for i, g := range groups {
		b[i*2] = (g >> 8) & 0xff
		b[i*2+1] = g & 0xff
	}
	return b
}

func makeZeros(n int) []int {
	z := make([]int, n)
	return z
}

func toBytes(s string) ([]int, int) {
	if v := parseV4(s); v != nil {
		return v, 4
	}
	if v := parseV6(s); v != nil {
		return v, 6
	}
	return nil, 0
}

func isV4Mapped(b []int) bool {
	for i := 0; i < 10; i++ {
		if b[i] != 0 {
			return false
		}
	}
	return b[10] == 0xff && b[11] == 0xff
}

func canonicalV6(b []int) string {
	g := make([]int, 8)
	for i := 0; i < 8; i++ {
		g[i] = (b[i*2] << 8) | b[i*2+1]
	}
	bestStart, bestLen, cs, cl := -1, 0, -1, 0
	for i := 0; i < 8; i++ {
		if g[i] == 0 {
			if cs == -1 {
				cs, cl = i, 1
			} else {
				cl++
			}
		} else {
			if cs != -1 && cl > bestLen {
				bestStart, bestLen = cs, cl
			}
			cs = -1
		}
	}
	if cs != -1 && cl > bestLen {
		bestStart, bestLen = cs, cl
	}
	hx := make([]string, 8)
	for i := 0; i < 8; i++ {
		hx[i] = strconv.FormatUint(uint64(g[i]), 16)
	}
	if bestLen >= 2 {
		return strings.Join(hx[:bestStart], ":") + "::" + strings.Join(hx[bestStart+bestLen:], ":")
	}
	return strings.Join(hx, ":")
}

// Normalize parses a candidate to canonical form (or "").
func Normalize(raw string, demap bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end == -1 {
			return ""
		}
		s = s[1:end]
	} else if m := reV4Port.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if pc := strings.IndexByte(s, '%'); pc != -1 {
		s = s[:pc]
	}
	if v := parseV4(s); v != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
	}
	v := parseV6(s)
	if v == nil {
		return ""
	}
	if isV4Mapped(v) {
		quad := fmt.Sprintf("%d.%d.%d.%d", v[12], v[13], v[14], v[15])
		if demap {
			return quad
		}
		return "::ffff:" + quad
	}
	return canonicalV6(v)
}

type net struct {
	bytes []int
	fam   int
	bits  int
}

func parseNet(entry string) (net, bool) {
	slash := strings.IndexByte(entry, '/')
	addr := entry
	if slash != -1 {
		addr = entry[:slash]
	}
	b, fam := toBytes(strings.TrimSpace(addr))
	if b == nil {
		return net{}, false
	}
	bits := 32
	if fam == 6 {
		bits = 128
	}
	if slash != -1 {
		n, err := strconv.Atoi(entry[slash+1:])
		if err != nil || n < 0 || n > bits {
			return net{}, false
		}
		bits = n
	}
	return net{b, fam, bits}, true
}

func bitsMatch(a, b []int, bits int) bool {
	for i := 0; i < bits; i++ {
		shift := uint(7 - (i % 8))
		by := i >> 3
		if ((a[by] >> shift) & 1) != ((b[by] >> shift) & 1) {
			return false
		}
	}
	return true
}

// IsTrusted reports whether ip is covered by any trusted CIDR/literal.
func IsTrusted(ip string, trusted []string) bool {
	a, fam := toBytes(ip)
	if a == nil {
		return false
	}
	for _, e := range trusted {
		n, ok := parseNet(e)
		if !ok || n.fam != fam {
			continue
		}
		if bitsMatch(a, n.bytes, n.bits) {
			return true
		}
	}
	return false
}

func extractChain(name string, lh map[string][]string, demap bool) []string {
	vals, ok := lh[strings.ToLower(name)]
	if !ok {
		return nil
	}
	var out []string
	if strings.ToLower(name) == "forwarded" {
		for _, v := range vals {
			for _, mm := range reFor.FindAllStringSubmatch(v, -1) {
				tok := mm[1]
				if tok == "" {
					tok = mm[2]
				}
				if n := Normalize(tok, demap); n != "" {
					out = append(out, n)
				}
			}
		}
		return out
	}
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			if n := Normalize(t, demap); n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

// DetectedCdn is the result of DetectCdn.
type DetectedCdn struct {
	Name     string
	ClientIP string // "" when the CDN header was missing/invalid
}

// DetectCdn returns the first configured CDN whose ranges contain the socket peer, with
// the client IP from that CDN's header. nil when no configured CDN owns the peer.
func DetectCdn(remoteAddr string, headers map[string][]string, cdn []Cdn, demap bool) *DetectedCdn {
	if len(cdn) == 0 {
		return nil
	}
	peer := Normalize(remoteAddr, demap)
	if peer == "" {
		return nil
	}
	lh := map[string][]string{}
	for k, v := range headers {
		lh[strings.ToLower(k)] = v
	}
	for _, e := range cdn {
		if !IsTrusted(peer, e.Ranges) {
			continue
		}
		client := firstCsv(lh[strings.ToLower(e.Header)], demap)
		return &DetectedCdn{Name: e.Name, ClientIP: client}
	}
	return nil
}

func firstCsv(vals []string, demap bool) string {
	if len(vals) == 0 {
		return ""
	}
	tok := strings.Split(vals[0], ",")[0]
	return Normalize(tok, demap)
}

// RealIP returns the resolved client IP, or "" if undeterminable.
func RealIP(remoteAddr string, headers map[string][]string, o Options) string {
	demap := true
	if o.DemapIPv4 != nil {
		demap = *o.DemapIPv4
	}
	trusted := o.TrustedProxies
	if trusted == nil {
		trusted = defaultTrusted
	}
	order := o.HeaderOrder
	if order == nil {
		order = defaultOrder
	}
	peer := Normalize(remoteAddr, demap)
	if peer == "" {
		return ""
	}
	lh := map[string][]string{}
	for k, v := range headers {
		lh[strings.ToLower(k)] = v
	}

	// CDN edge path — peer inside a configured CDN's ranges: its header is authoritative.
	for _, e := range o.Cdn {
		if IsTrusted(peer, e.Ranges) {
			if client := firstCsv(lh[strings.ToLower(e.Header)], demap); client != "" {
				return client
			}
			break // matched but header missing/invalid → fall through to the walk
		}
	}

	// Direct / own-proxy path. CDN ranges count as trusted.
	trustedAll := trusted
	for _, e := range o.Cdn {
		trustedAll = append(trustedAll, e.Ranges...)
	}
	if !IsTrusted(peer, trustedAll) {
		return peer
	}
	for _, name := range order {
		chain := extractChain(name, lh, demap)
		if len(chain) == 0 {
			continue
		}
		for i := len(chain) - 1; i >= 0; i-- {
			if !IsTrusted(chain[i], trustedAll) {
				return chain[i]
			}
		}
		return chain[0]
	}
	return peer
}
