package realip

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type hdrs map[string][]string

func (h *hdrs) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	m := hdrs{}
	for k, v := range raw {
		var s string
		if json.Unmarshal(v, &s) == nil {
			m[k] = []string{s}
			continue
		}
		var arr []string
		if json.Unmarshal(v, &arr) == nil {
			m[k] = arr
			continue
		}
	}
	*h = m
	return nil
}

type vec struct {
	Name       string `json:"name"`
	RemoteAddr string `json:"remoteAddr"`
	Headers    hdrs   `json:"headers"`
	Detect     bool   `json:"detect"`
	Config     *struct {
		TrustedProxies []string `json:"trusted_proxies"`
		HeaderOrder    []string `json:"header_order"`
		DemapIPv4      *bool    `json:"demap_ipv4"`
		Cdn            []struct {
			Name   string   `json:"name"`
			Header string   `json:"header"`
			Ranges []string `json:"ranges"`
		} `json:"cdn"`
	} `json:"config"`
	Expect *string `json:"expect"`
}

func load(path string) []vec {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Cases []vec `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		panic(err)
	}
	return doc.Cases
}

func TestVectors(t *testing.T) {
	cases := load("../spec/vectors/realip-v1.json")
	cases = append(cases, load("../spec/vectors/cdn-v1.json")...)
	for _, c := range cases {
		o := Options{}
		var cdn []Cdn
		if c.Config != nil {
			o.TrustedProxies = c.Config.TrustedProxies
			o.HeaderOrder = c.Config.HeaderOrder
			o.DemapIPv4 = c.Config.DemapIPv4
			for _, e := range c.Config.Cdn {
				cdn = append(cdn, Cdn{Name: e.Name, Header: e.Header, Ranges: e.Ranges})
			}
			o.Cdn = cdn
		}
		want := ""
		if c.Expect != nil {
			want = *c.Expect
		}
		var got string
		if c.Detect {
			if d := DetectCdn(c.RemoteAddr, map[string][]string(c.Headers), cdn, true); d != nil {
				got = d.Name
			}
		} else {
			got = RealIP(c.RemoteAddr, map[string][]string(c.Headers), o)
		}
		if got != want {
			t.Errorf("%s: got %q want %q", c.Name, got, want)
		}
	}
}

type rangeVec struct {
	Name   string   `json:"name"`
	Cdn    string   `json:"cdn"`
	Text   string   `json:"text"`
	Expect []string `json:"expect"`
}

func TestRangeVectors(t *testing.T) {
	b, err := os.ReadFile("../spec/vectors/cdn-ranges-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []rangeVec `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		got, err := ParseCdnRanges(c.Cdn, c.Text)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if strings.Join(got, ",") != strings.Join(c.Expect, ",") {
			t.Errorf("%s: got %v want %v", c.Name, got, c.Expect)
		}
	}
}

func TestResolverAuto(t *testing.T) {
	vis := "203.0.113.0/24\n2001:db8:cf::/48\n"
	r, err := NewResolver(ResolverOptions{
		Auto:  true,
		Fetch: func(url string) (string, error) { if strings.Contains(url, "cloudflare") { return vis, nil }; return "", fmt.Errorf("skip") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Resolve("203.0.113.10", map[string][]string{"cf-connecting-ip": {"192.0.2.7"}}); got != "192.0.2.7" {
		t.Errorf("cdn edge: got %q", got)
	}
	if got := r.Resolve("192.0.2.55", map[string][]string{"cf-connecting-ip": {"10.0.0.1"}}); got != "192.0.2.55" {
		t.Errorf("direct: got %q", got)
	}
}
