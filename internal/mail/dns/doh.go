package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/stanzinofree/stanzino-security/internal/mail/httpx"
)

// DoHResolver queries DNS over HTTPS using the JSON application/dns-json format.
// Works from corporate networks where UDP 53 is blocked but HTTPS 443 is open.
type DoHResolver struct {
	Endpoints []string
	client    *http.Client
}

func NewDoH(timeout time.Duration) *DoHResolver {
	if timeout == 0 {
		timeout = 6 * time.Second
	}
	return &DoHResolver{
		Endpoints: []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/resolve",
			"https://dns.quad9.net:5053/dns-query",
		},
		client: httpx.New(timeout),
	}
}

type dohAnswer struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type dohResponse struct {
	Status   int         `json:"Status"`
	TC       bool        `json:"TC"`
	AD       bool        `json:"AD"`
	Answer   []dohAnswer `json:"Answer"`
	Comment  string      `json:"Comment"`
	Question []struct {
		Name string `json:"name"`
		Type uint16 `json:"type"`
	} `json:"Question"`
}

func (d *DoHResolver) query(ctx context.Context, name string, qtype uint16) (*dohResponse, error) {
	var lastErr error
	for _, endpoint := range d.Endpoints {
		u, _ := url.Parse(endpoint)
		q := u.Query()
		q.Set("name", name)
		q.Set("type", strconv.Itoa(int(qtype)))
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		req.Header.Set("User-Agent", "mailchecker-doh/1.0")

		resp, err := d.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("doh %s: http %d", endpoint, resp.StatusCode)
			continue
		}
		var dr dohResponse
		if err := json.Unmarshal(body, &dr); err != nil {
			lastErr = fmt.Errorf("doh %s: parse: %w", endpoint, err)
			continue
		}
		if dr.Status != 0 && dr.Status != 3 { // 0=NOERROR, 3=NXDOMAIN
			lastErr = fmt.Errorf("doh %s: rcode %d", endpoint, dr.Status)
			continue
		}
		return &dr, nil
	}
	return nil, lastErr
}

// TXT lookup via DoH. Strips the outer quotes that RFC-1035 requires.
func (d *DoHResolver) TXT(ctx context.Context, name string) ([]string, error) {
	r, err := d.query(ctx, name, 16)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range r.Answer {
		if a.Type != 16 {
			continue
		}
		s := a.Data
		// DoH returns TXT as one or more quoted strings separated by spaces.
		// e.g. "\"v=spf1 foo\" \"-all\"" — unquote and concatenate.
		out = append(out, unquoteTXT(s))
	}
	return out, nil
}

func unquoteTXT(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, `"`) {
		return s
	}
	var b strings.Builder
	inQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' && (i == 0 || s[i-1] != '\\'):
			inQ = !inQ
		case c == '\\' && i+1 < len(s):
			b.WriteByte(s[i+1])
			i++
		case inQ:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (d *DoHResolver) MX(ctx context.Context, name string) ([]*net.MX, error) {
	r, err := d.query(ctx, name, 15)
	if err != nil {
		return nil, err
	}
	var out []*net.MX
	for _, a := range r.Answer {
		if a.Type != 15 {
			continue
		}
		parts := strings.Fields(a.Data)
		if len(parts) != 2 {
			continue
		}
		pref, perr := strconv.ParseUint(parts[0], 10, 16)
		if perr != nil {
			continue
		}
		out = append(out, &net.MX{
			Host: strings.TrimSuffix(parts[1], "."),
			Pref: uint16(pref),
		})
	}
	return out, nil
}

func (d *DoHResolver) A(ctx context.Context, name string) ([]net.IP, error) {
	r, err := d.query(ctx, name, 1)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range r.Answer {
		if a.Type != 1 {
			continue
		}
		if ip := net.ParseIP(a.Data); ip != nil {
			out = append(out, ip)
		}
	}
	return out, nil
}

func (d *DoHResolver) AAAA(ctx context.Context, name string) ([]net.IP, error) {
	r, err := d.query(ctx, name, 28)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range r.Answer {
		if a.Type == 28 {
			if ip := net.ParseIP(a.Data); ip != nil {
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

func (d *DoHResolver) CNAME(ctx context.Context, name string) (string, error) {
	r, err := d.query(ctx, name, 5)
	if err != nil {
		return "", err
	}
	for _, a := range r.Answer {
		if a.Type == 5 {
			return strings.TrimSuffix(a.Data, "."), nil
		}
	}
	return "", nil
}

func (d *DoHResolver) NS(ctx context.Context, name string) ([]string, error) {
	r, err := d.query(ctx, name, 2)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range r.Answer {
		if a.Type == 2 {
			out = append(out, strings.TrimSuffix(a.Data, "."))
		}
	}
	return out, nil
}

func (d *DoHResolver) TLSA(ctx context.Context, name string) ([]*mdns.TLSA, bool, error) {
	r, err := d.query(ctx, name, 52)
	if err != nil {
		return nil, false, err
	}
	var out []*mdns.TLSA
	for _, a := range r.Answer {
		if a.Type != 52 {
			continue
		}
		parts := strings.Fields(a.Data)
		if len(parts) < 4 {
			continue
		}
		usage, e1 := strconv.ParseUint(parts[0], 10, 8)
		selector, e2 := strconv.ParseUint(parts[1], 10, 8)
		matching, e3 := strconv.ParseUint(parts[2], 10, 8)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		out = append(out, &mdns.TLSA{Usage: uint8(usage), Selector: uint8(selector), MatchingType: uint8(matching), Certificate: strings.Join(parts[3:], "")})
	}
	return out, r.AD, nil
}

// DNSSEC queries SOA + DNSKEY for the zone and reports whether the upstream
// validating resolver set the AD (Authenticated Data) bit and whether the zone
// publishes a DNSKEY. Two booleans cover the three states: validated, signed-
// but-broken, unsigned.
func (d *DoHResolver) DNSSEC(ctx context.Context, name string) (ad, hasDNSKEY bool, err error) {
	soa, err := d.query(ctx, name, 6) // SOA
	if err != nil {
		return false, false, err
	}
	ad = soa.AD
	key, kerr := d.query(ctx, name, 48) // DNSKEY
	if kerr == nil && key != nil {
		for _, a := range key.Answer {
			if a.Type == 48 {
				hasDNSKEY = true
				break
			}
		}
	}
	return ad, hasDNSKEY, nil
}

func (d *DoHResolver) PTR(ctx context.Context, ip net.IP) ([]string, error) {
	arpa, err := reverseArpa(ip)
	if err != nil {
		return nil, err
	}
	r, qerr := d.query(ctx, arpa, 12)
	if qerr != nil {
		return nil, qerr
	}
	var out []string
	for _, a := range r.Answer {
		if a.Type != 12 {
			continue
		}
		out = append(out, strings.TrimSuffix(a.Data, "."))
	}
	return out, nil
}

func reverseArpa(ip net.IP) (string, error) {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip4[3], ip4[2], ip4[1], ip4[0]), nil
	}
	if ip16 := ip.To16(); ip16 != nil {
		var buf strings.Builder
		for i := len(ip16) - 1; i >= 0; i-- {
			fmt.Fprintf(&buf, "%x.%x.", ip16[i]&0xF, ip16[i]>>4)
		}
		buf.WriteString("ip6.arpa")
		return buf.String(), nil
	}
	return "", fmt.Errorf("invalid ip: %s", ip)
}
