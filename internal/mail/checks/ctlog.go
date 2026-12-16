package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/httpx"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

type ctEntry struct {
	IssuerName string `json:"issuer_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
	NotAfter   string `json:"not_after"`
	EntryTS    string `json:"entry_timestamp"`
}

// CTLog queries crt.sh for certificates issued for the From-domain.
// Heuristics:
//
//	0 results in 90 days  -> INFO (cert may be older or self-managed)
//	cert flood (>10 / 7d) -> WARN (compromise-watch indicator)
//	new issuer in last 30d among many issuers -> INFO
func CTLog(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "ct-log", Refs: []string{"RFC 9162"}, Name: "CT Log", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	entries, err := fetchCTEntries(ctx, domain)
	if err != nil {
		res.Status = report.SeverityInfo
		res.Summary = "crt.sh query failed: " + err.Error()
		return res
	}
	if len(entries) == 0 {
		res.Status = report.SeverityInfo
		res.Summary = "no certificates found in CT logs for " + domain
		return res
	}

	now := time.Now()
	var last7, last30, last90 int
	issuers := map[string]int{}
	var newest time.Time

	for _, e := range entries {
		t, err := parseCTDate(e.NotBefore)
		if err != nil {
			continue
		}
		if t.After(newest) {
			newest = t
		}
		age := now.Sub(t)
		if age <= 7*24*time.Hour {
			last7++
		}
		if age <= 30*24*time.Hour {
			last30++
		}
		if age <= 90*24*time.Hour {
			last90++
		}
		issuers[shortIssuer(e.IssuerName)]++
	}

	res.Facts = append(res.Facts,
		report.Fact{Label: "CT records (total)", Value: fmt.Sprintf("%d", len(entries)), Kind: "txt"},
		report.Fact{Label: "Last 7d / 30d / 90d", Value: fmt.Sprintf("%d / %d / %d", last7, last30, last90), Kind: "txt"},
	)
	if !newest.IsZero() {
		res.Facts = append(res.Facts, report.Fact{
			Label: "Most recent issuance", Value: newest.Format("2006-01-02"), Kind: "txt",
		})
	}

	if len(issuers) > 0 {
		res.Facts = append(res.Facts, report.Fact{
			Label: "Distinct issuers", Value: fmt.Sprintf("%d", len(issuers)), Kind: "txt",
		})
		issuerList := topIssuers(issuers, 5)
		for _, it := range issuerList {
			res.Findings = append(res.Findings, report.Finding{
				ID:       "issuer",
				Severity: report.SeverityInfo,
				Title:    fmt.Sprintf("Issuer %q — %d cert(s)", it.name, it.count),
			})
		}
	}

	switch {
	case last7 > 10:
		res.Status = report.SeverityWarn
		res.Summary = fmt.Sprintf("cert flood: %d new certs in last 7 days", last7)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "issuance-burst",
			Severity:    report.SeverityWarn,
			Title:       fmt.Sprintf("Unusual certificate issuance volume, possible compromise: %d certs in 7d", last7),
			Detail:      "A burst of newly-issued certificates can indicate compromise or aggressive subdomain enumeration. Worth investigating in a forensic context.",
			Remediation: "Inspect crt.sh history; correlate against known internal CI/CD or hostname rollout activity.",
		})
	case last90 == 0 && len(entries) > 0:
		res.Status = report.SeverityInfo
		res.Summary = fmt.Sprintf("no recent issuance (latest: %s)", newest.Format("2006-01-02"))
	default:
		res.Status = report.SeverityPass
		res.Summary = fmt.Sprintf("%d cert(s) in CT, %d issued in last 30d", len(entries), last30)
	}

	return res
}

func fetchCTEntries(ctx context.Context, domain string) ([]ctEntry, error) {
	entries, crtErr := fetchCRTEntries(ctx, domain)
	if crtErr == nil {
		return entries, nil
	}
	if entries, err := fetchCertSpotter(ctx, domain); err == nil {
		return entries, nil
	} else {
		return nil, fmt.Errorf("crt.sh: %v; certspotter: %w", crtErr, err)
	}
}

func fetchCRTEntries(ctx context.Context, domain string) ([]ctEntry, error) {
	q := url.Values{}
	q.Set("q", domain)
	q.Set("output", "json")
	u := "https://crt.sh/?" + q.Encode()

	// crt.sh frequently returns 502/504 from its nginx front-end during peak
	// load. Retry transient failures with exponential backoff.
	backoffs := []time.Duration{0, 1 * time.Second, 3 * time.Second}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		entries, err, retriable := tryFetchCT(ctx, u)
		if err == nil {
			return entries, nil
		}
		lastErr = err
		if !retriable {
			return nil, err
		}
		_ = attempt
	}
	return nil, lastErr
}

type certSpotterIssuance struct {
	DNSNames  []string `json:"dns_names"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	Issuer    struct {
		Name         string `json:"name"`
		FriendlyName string `json:"friendly_name"`
	} `json:"issuer"`
}

func fetchCertSpotter(ctx context.Context, domain string) ([]ctEntry, error) {
	u, err := url.Parse("https://api.certspotter.com/v1/issuances")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("domain", domain)
	q.Set("include_subdomains", "true")
	q.Add("expand", "dns_names")
	q.Add("expand", "issuer")
	u.RawQuery = q.Encode()
	rctx, cancel := context.WithTimeout(ctx, httpx.TimeoutCT)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "domain-checker/1.0 (+ct-fallback)")
	resp, err := httpx.New(httpx.TimeoutCT).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certspotter http %d", resp.StatusCode)
	}
	var issuances []certSpotterIssuance
	if err := json.NewDecoder(resp.Body).Decode(&issuances); err != nil {
		return nil, fmt.Errorf("certspotter decode: %w", err)
	}
	out := make([]ctEntry, 0, len(issuances))
	for _, issuance := range issuances {
		issuer := issuance.Issuer.FriendlyName
		if issuer == "" {
			issuer = issuance.Issuer.Name
		}
		out = append(out, ctEntry{
			IssuerName: issuer,
			NameValue:  strings.Join(issuance.DNSNames, "\n"),
			NotBefore:  issuance.NotBefore,
			NotAfter:   issuance.NotAfter,
		})
	}
	return out, nil
}

func tryFetchCT(ctx context.Context, u string) ([]ctEntry, error, bool) {
	rctx, cancel := context.WithTimeout(ctx, httpx.TimeoutCT)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err, false
	}
	req.Header.Set("User-Agent", "mailchecker/1.0 (+ct-log)")
	req.Header.Set("Accept", "application/json")

	client := httpx.New(httpx.TimeoutCT)
	resp, err := client.Do(req)
	if err != nil {
		// Network-layer error: retriable (TLS reset, connect timeout, etc.).
		return nil, err, true
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var entries []ctEntry
		if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
			return nil, fmt.Errorf("crt.sh decode: %w", err), false
		}
		return entries, nil, false
	case http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusServiceUnavailable, http.StatusTooManyRequests:
		return nil, fmt.Errorf("crt.sh http %d", resp.StatusCode), true
	default:
		return nil, fmt.Errorf("crt.sh http %d", resp.StatusCode), false
	}
}

func parseCTDate(s string) (time.Time, error) {
	for _, f := range []string{
		"2006-01-02T15:04:05",
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02",
	} {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable date %q", s)
}

func shortIssuer(s string) string {
	// crt.sh issuer_name is comma-separated DN; pull the CN if present.
	for _, part := range splitDN(s) {
		if v, ok := dnComponent(part, "CN"); ok {
			return v
		}
	}
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

func splitDN(s string) []string {
	out := []string{}
	depth := 0
	start := 0
	for i, c := range s {
		switch c {
		case '"':
			depth ^= 1
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func dnComponent(part, key string) (string, bool) {
	for i := 0; i < len(part); i++ {
		if part[i] == '=' {
			k := part[:i]
			v := part[i+1:]
			// trim leading whitespace
			for len(k) > 0 && (k[0] == ' ' || k[0] == '\t') {
				k = k[1:]
			}
			if k == key {
				for len(v) > 0 && (v[0] == ' ' || v[0] == '\t') {
					v = v[1:]
				}
				return v, true
			}
			return "", false
		}
	}
	return "", false
}

type issuerCount struct {
	name  string
	count int
}

func topIssuers(m map[string]int, n int) []issuerCount {
	out := make([]issuerCount, 0, len(m))
	for k, v := range m {
		out = append(out, issuerCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].count > out[j].count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}
