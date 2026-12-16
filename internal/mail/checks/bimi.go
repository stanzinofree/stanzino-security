package checks

import (
	"context"
	"net/url"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func BIMI(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "bimi", Refs: []string{"draft-brand-indicators-for-message-identification"}, Name: "BIMI", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		res.Summary = "no From domain"
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: domain, Kind: "from"})
	res.Facts = append(res.Facts, report.Fact{Label: "Lookup", Value: "default._bimi." + domain, Kind: "txt"})

	txts, err := r.TXT(ctx, "default._bimi."+domain)
	if err != nil {
		res.Summary = "DNS lookup failed: " + err.Error()
		res.Status = report.SeverityInfo
		res.Findings = append(res.Findings, report.Finding{
			ID: "lookup-failed", Severity: report.SeverityInfo, Title: "BIMI status unknown: DNS lookup failed for default._bimi." + domain,
			Detail: err.Error() + " — BIMI may exist but could not be resolved from this network.",
		})
		return res
	}

	var records []string
	for _, t := range txts {
		trimmed := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(trimmed), "v=bimi1") {
			records = append(records, trimmed)
		}
	}
	var rec string
	if len(records) > 0 {
		rec = records[0]
	}
	if rec == "" {
		res.Summary = "no BIMI record"
		res.Facts = append(res.Facts, report.Fact{Label: "BIMI Record", Value: "not found", Kind: "bimi", Status: report.SeverityInfo})
		// include any other TXT records as evidence
		for _, t := range txts {
			res.Records = append(res.Records, "TXT: "+strings.TrimSpace(t))
		}
		res.Findings = append(res.Findings, report.Finding{
			ID: "missing", Severity: report.SeverityInfo, Title: "BIMI not configured (brand logo will not show in mail clients)",
			Detail:      "BIMI lets your logo appear next to mail in supporting clients (Gmail, Apple Mail, Yahoo). Requires DMARC p=quarantine|reject.",
			Remediation: `Publish TXT default._bimi.` + domain + ` "v=BIMI1; l=https://…/logo.svg; a=https://…/vmc.pem"`,
		})
		return res
	}
	if len(records) > 1 {
		res.Status = report.SeverityLow
		res.Findings = append(res.Findings, report.Finding{ID: "multiple-records", Severity: report.SeverityLow, Title: "Multiple BIMI records: mail clients may ignore the brand logo", Detail: "Clients cannot reliably choose between multiple v=BIMI1 records."})
	}

	res.Records = append(res.Records, rec)
	res.Status = report.SeverityPass
	tags := parseTagValue(rec)
	res.Facts = append(res.Facts,
		report.Fact{Label: "BIMI Record", Value: "present", Kind: "bimi", Status: report.SeverityPass},
	)
	if tags["l"] != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "l= (logo)", Value: tags["l"], Kind: "logo"})
	}
	if tags["a"] != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "a= (VMC)", Value: tags["a"], Kind: "vmc"})
	}
	if tags["l"] == "" {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-logo", Severity: report.SeverityLow, Title: "BIMI has no l= (logo URL): no logo can be displayed",
			Remediation: "Add l=<https URL to SVG Tiny P/S>.",
		})
	}
	if tags["l"] != "" && !validHTTPSURL(tags["l"]) {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{ID: "logo-not-https", Severity: report.SeverityLow, Title: "BIMI l= is not a valid HTTPS URL: the logo will not be displayed", Detail: "The logo must be published on a reachable HTTPS endpoint."})
	}
	if tags["a"] == "" {
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-vmc", Severity: report.SeverityInfo, Title: "BIMI has no a= (VMC / Verified Mark Certificate): some providers will not show the logo",
			Detail:      "Gmail and some providers require a VMC for the logo to display.",
			Remediation: "Obtain VMC from Entrust/DigiCert and publish a=https URL.",
		})
	} else if !validHTTPSURL(tags["a"]) {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{ID: "vmc-not-https", Severity: report.SeverityLow, Title: "BIMI a= is not a valid HTTPS URL: the certificate cannot be verified", Detail: "The VMC/CMC certificate must be published over HTTPS."})
	}
	if dmarc, err := r.TXT(ctx, "_dmarc."+domain); err == nil {
		policy := ""
		for _, txt := range dmarc {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
				policy = strings.ToLower(parseTagValue(txt)["p"])
				break
			}
		}
		if policy != "quarantine" && policy != "reject" {
			res.Findings = append(res.Findings, report.Finding{ID: "no-dmarc-enforcement", Severity: report.SeverityInfo, Title: "BIMI without DMARC enforcement: providers will not show the logo", Detail: "BIMI normally requires DMARC p=quarantine or p=reject."})
		}
	}
	return res
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}
