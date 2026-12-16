package checks

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func TLSRPT(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "tls-rpt", Refs: []string{"RFC 8460"}, Name: "TLS-RPT", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts,
		report.Fact{Label: "From Domain", Value: domain, Kind: "from"},
		report.Fact{Label: "Lookup", Value: "_smtp._tls." + domain, Kind: "txt"},
	)
	txts, err := r.TXT(ctx, "_smtp._tls."+domain)
	if err != nil {
		res.Status = report.SeverityInfo
		res.Summary = "DNS error: " + err.Error()
		res.Findings = append(res.Findings, report.Finding{
			ID: "lookup-failed", Severity: report.SeverityInfo, Title: "TLS-RPT lookup failed: could not be checked",
			Detail: err.Error(),
		})
		return res
	}
	var records []string
	for _, t := range txts {
		tr := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(tr), "v=tlsrptv1") {
			records = append(records, tr)
		}
	}
	var rec string
	if len(records) > 0 {
		rec = records[0]
	}
	if rec == "" {
		res.Status = report.SeverityLow
		res.Summary = "no TLS-RPT record"
		res.Findings = append(res.Findings, report.Finding{
			ID: "missing", Severity: report.SeverityLow, Title: "TLS-RPT not configured: encryption failures toward this domain go unreported",
			Detail:      "Without TLS-RPT you receive no reports on TLS/MTA-STS delivery failures.",
			Remediation: `Publish TXT _smtp._tls.` + domain + ` "v=TLSRPTv1; rua=mailto:tls-reports@` + domain + `"`,
		})
		return res
	}
	res.Records = append(res.Records, rec)
	res.Status = report.SeverityPass
	if len(records) > 1 {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "multiple-records",
			Severity: report.SeverityLow,
			Title:    "Multiple TLS-RPT records: senders may send no reports",
			Detail:   fmt.Sprintf("Found %d v=TLSRPTv1 records; publish one authoritative record.", len(records)),
		})
	}
	tags := parseTagValue(rec)
	res.Facts = append(res.Facts,
		report.Fact{Label: "From Domain", Value: domain, Kind: "from"},
		report.Fact{Label: "TLS-RPT", Value: "present", Kind: "tls", Status: report.SeverityPass},
	)
	if tags["rua"] != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "rua=", Value: tags["rua"], Kind: "rua"})
		for _, raw := range strings.Split(tags["rua"], ",") {
			u, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || !validRUA(u) {
				res.Status = worse(res.Status, report.SeverityLow)
				res.Findings = append(res.Findings, report.Finding{
					ID:          "rua-invalid",
					Severity:    report.SeverityLow,
					Title:       "Invalid TLS-RPT rua URI: reports cannot be delivered",
					Detail:      fmt.Sprintf("%q is not a valid mailto: or https: URI.", strings.TrimSpace(raw)),
					Remediation: "Use comma-separated mailto: or https: URIs in rua= (RFC 8460 §3).",
				})
			}
		}
	}
	if tags["rua"] == "" {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{
			ID: "rua-missing", Severity: report.SeverityLow, Title: "TLS-RPT record has no rua=: no one receives the reports",
			Remediation: "Add rua=mailto:tls-reports@yourdomain",
		})
	}
	return res
}

// validRUA accepts the two report URI schemes RFC 8460 §3 defines.
func validRUA(u *url.URL) bool {
	return (u.Scheme == "mailto" && u.Opaque != "") || (u.Scheme == "https" && u.Host != "")
}
