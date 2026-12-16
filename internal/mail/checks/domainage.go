package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/httpx"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

type rdapEvent struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

type rdapResponse struct {
	Events   []rdapEvent  `json:"events"`
	Entities []rdapEntity `json:"entities"`
	LdhName  string       `json:"ldhName"`
	Status   []string     `json:"status,omitempty"`
}

type rdapEntity struct {
	Handle     string            `json:"handle"`
	Roles      []string          `json:"roles"`
	VCardArray []json.RawMessage `json:"vcardArray"`
}

func DomainAge(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "domain-age", Refs: []string{"RFC 9083"}, Name: "Domain Age", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	regDomain := registeredDomainOf(domain)
	if regDomain != domain {
		res.Facts = append(res.Facts, report.Fact{Label: "Registered Domain", Value: regDomain, Kind: "from"})
	}

	rdap, err := fetchRDAP(ctx, regDomain)
	if err != nil {
		res.Status = report.SeverityInfo
		res.Summary = "RDAP query failed: " + err.Error()
		res.Findings = append(res.Findings, report.Finding{
			ID:       "lookup-failed",
			Severity: report.SeverityInfo,
			Title:    "Domain age unavailable",
			Detail:   err.Error(),
		})
		return res
	}

	var registered time.Time
	for _, ev := range rdap.Events {
		if strings.EqualFold(ev.EventAction, "registration") {
			t, err := parseRDAPDate(ev.EventDate)
			if err == nil {
				registered = t
				break
			}
		}
	}
	if registered.IsZero() {
		res.Summary = "RDAP returned no registration date"
		return res
	}

	age := time.Since(registered)
	days := int(age.Hours() / 24)
	res.Facts = append(res.Facts,
		report.Fact{Label: "Registered", Value: registered.Format("2006-01-02"), Kind: "from"},
		report.Fact{Label: "Age", Value: humanAge(days), Kind: "from"},
	)

	switch {
	case days < 30:
		res.Status = report.SeverityWarn
		res.Summary = fmt.Sprintf("%s registered %d days ago — high phishing risk", regDomain, days)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "young-domain",
			Severity:    report.SeverityWarn,
			Title:       fmt.Sprintf("Sender domain registered %d days ago (< 30), typical of phishing", days),
			Detail:      "Newly-registered domains are heavily abused for phishing and malware. Treat with extreme caution.",
			Remediation: "Verify legitimacy via out-of-band channel before acting on any link or instruction in this message.",
		})
	case days < 90:
		res.Status = report.SeverityInfo
		res.Summary = fmt.Sprintf("%s registered %d days ago — recent", regDomain, days)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "recent-domain",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("Sender domain registered recently: %d days ago (< 90)", days),
			Detail:   "Recent registration. Common pattern for short-lived phishing infrastructure.",
		})
	case days < 365:
		res.Status = report.SeverityInfo
		res.Summary = fmt.Sprintf("%s registered %d days ago", regDomain, days)
	default:
		res.Status = report.SeverityPass
		years := days / 365
		res.Summary = fmt.Sprintf("%s registered ~%d year(s) ago", regDomain, years)
	}
	return res
}

func fetchRDAP(ctx context.Context, domain string) (*rdapResponse, error) {
	rctx, cancel := context.WithTimeout(ctx, httpx.TimeoutLong)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, "https://rdap.org/domain/"+domain, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", "mailchecker/1.0 (+rdap)")

	client := httpx.New(httpx.TimeoutLong)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("not found in RDAP")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rdap http %d", resp.StatusCode)
	}
	var out rdapResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// parseRDAPDate accepts RFC3339 and a couple of slack variants seen in the wild.
func parseRDAPDate(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable date %q", s)
}

func registeredDomainOf(d string) string {
	etld1, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil {
		return d
	}
	return etld1
}

func humanAge(days int) string {
	switch {
	case days < 60:
		return fmt.Sprintf("%d days", days)
	case days < 730:
		return fmt.Sprintf("%d months", days/30)
	default:
		return fmt.Sprintf("%d years", days/365)
	}
}
