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
	res := report.CheckResult{Name: "BIMI", Status: report.SeverityInfo}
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
		res.Status = report.SeverityWarn
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "DNS lookup failed for default._bimi." + domain,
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
		res.Facts = append(res.Facts, report.Fact{Label: "BIMI Record", Value: "not found", Kind: "bimi", Status: report.SeverityWarn})
		// include any other TXT records as evidence
		for _, t := range txts {
			res.Records = append(res.Records, "TXT: "+strings.TrimSpace(t))
		}
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo, Title: "BIMI not configured",
			Detail:      "BIMI lets your logo appear next to mail in supporting clients (Gmail, Apple Mail, Yahoo). Requires DMARC p=quarantine|reject.",
			Remediation: `Publish TXT default._bimi.` + domain + ` "v=BIMI1; l=https://…/logo.svg; a=https://…/vmc.pem"`,
		})
		return res
	}
	if len(records) > 1 {
		res.Status = report.SeverityFail
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityFail, Title: "Multiple BIMI records", Detail: "I client non possono scegliere in modo affidabile tra più record v=BIMI1."})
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
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "BIMI has no l= (logo URL)",
			Remediation: "Add l=<https URL to SVG Tiny P/S>.",
		})
	}
	if tags["l"] != "" && !validHTTPSURL(tags["l"]) {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "BIMI l= non è un URL HTTPS valido", Detail: "Il logo deve essere pubblicato su un endpoint HTTPS raggiungibile."})
	}
	if tags["a"] == "" {
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn, Title: "BIMI has no a= (VMC / Verified Mark Certificate)",
			Detail:      "Gmail and some providers require a VMC for the logo to display.",
			Remediation: "Obtain VMC from Entrust/DigiCert and publish a=https URL.",
		})
		res.Status = worse(res.Status, report.SeverityWarn)
	} else if !validHTTPSURL(tags["a"]) {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "BIMI a= non è un URL HTTPS valido", Detail: "Il certificato VMC/CMC deve essere pubblicato su HTTPS."})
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
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "BIMI senza DMARC enforcement", Detail: "BIMI richiede normalmente DMARC p=quarantine o p=reject."})
		}
	}
	return res
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}
