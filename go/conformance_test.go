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
	Config     *struct {
		TrustedProxies []string `json:"trusted_proxies"`
		HeaderOrder    []string `json:"header_order"`
		DemapIPv4      *bool    `json:"demap_ipv4"`
	} `json:"config"`
	Expect *string `json:"expect"`
}

func TestVectors(t *testing.T) {
	b, err := os.ReadFile("../spec/vectors/realip-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []vec `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		o := Options{}
		if c.Config != nil {
			o.TrustedProxies = c.Config.TrustedProxies
			o.HeaderOrder = c.Config.HeaderOrder
			o.DemapIPv4 = c.Config.DemapIPv4
		}
		got := RealIP(c.RemoteAddr, map[string][]string(c.Headers), o)
		want := ""
		if c.Expect != nil {
			want = *c.Expect
		}
		if got != want {
			t.Errorf("%s: got %q want %q", c.Name, got, want)
		}
	}
}
