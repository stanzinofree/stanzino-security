package checks

import (
	"net/url"
	"testing"
)

func TestIsDKIMKeyRecord(t *testing.T) {
	cases := map[string]bool{
		"v=DKIM1; k=rsa; p=MIIBIjAN":   true,
		"k=rsa; p=MIIBIjAN":            true, // v= is optional (RFC 6376 §3.6.1)
		" p=MIIBIjAN ":                 true,
		"v=spf1 include:example.com":   false,
		"google-site-verification=abc": false,
		"v=DKIM2; p=MIIB":              false,
	}
	for txt, want := range cases {
		if got := isDKIMKeyRecord(txt); got != want {
			t.Errorf("isDKIMKeyRecord(%q) = %v, want %v", txt, got, want)
		}
	}
}

func TestValidRUA(t *testing.T) {
	cases := map[string]bool{
		"mailto:tls-reports@example.com": true,
		"https://reports.example.com/v1": true, // RFC 8460 §3
		"http://reports.example.com/v1":  false,
		"mailto:":                        false,
		"https://":                       false,
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := validRUA(u); got != want {
			t.Errorf("validRUA(%q) = %v, want %v", raw, got, want)
		}
	}
}
