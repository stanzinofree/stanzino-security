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
	res := report.CheckResult{Name: "TLS-RPT", Status: report.SeverityInfo}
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
		res.Status = report.SeverityWarn
		res.Summary = "DNS error: " + err.Error()
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "DNS lookup failed",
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
		res.Status = report.SeverityWarn
		res.Summary = "no TLS-RPT record"
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "TLS-RPT not configured",
			Detail:      "Without TLS-RPT you receive no reports on TLS/MTA-STS delivery failures.",
			Remediation: `Publish TXT _smtp._tls.` + domain + ` "v=TLSRPTv1; rua=mailto:tls-reports@` + domain + `"`,
		})
		return res
	}
	res.Records = append(res.Records, rec)
	res.Status = report.SeverityPass
	if len(records) > 1 {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn,
			Title:    "Multiple TLS-RPT records",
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
			if err != nil || u.Scheme != "mailto" || u.Opaque == "" {
				res.Status = worse(res.Status, report.SeverityWarn)
				res.Findings = append(res.Findings, report.Finding{
					Severity:    report.SeverityWarn,
					Title:       "Invalid TLS-RPT rua URI",
					Detail:      fmt.Sprintf("%q is not a valid mailto URI.", strings.TrimSpace(raw)),
					Remediation: "Use comma-separated mailto: URIs in rua=.",
				})
			}
		}
	}
	if tags["rua"] == "" {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "TLS-RPT missing rua=",
			Remediation: "Add rua=mailto:tls-reports@yourdomain",
		})
	}
	return res
}
