package realip

import (
	"encoding/json"
	"os"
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
