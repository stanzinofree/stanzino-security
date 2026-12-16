package checks

import (
	"context"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func DNSSEC(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{Name: "DNSSEC", Status: report.SeverityInfo}

	domain := msg.FromDomain()
	if domain == "" {
		res.Summary = "no sender domain"
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	ad, signed, err := r.DNSSEC(ctx, domain)
	if err != nil {
		res.Status = report.SeverityWarn
		res.Summary = "DNSSEC query failed"
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn,
			Title:    "DNSSEC query error",
			Detail:   err.Error(),
		})
		return res
	}

	if ad {
		res.Status = report.SeverityPass
		res.Summary = "DNSSEC validated for " + domain
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityPass,
			Title:    "AD bit set — DNSSEC chain validated",
			Detail:   "Validating resolver confirmed signed chain to root. SPF/DKIM/DMARC records are tamper-evident in transit.",
		})
		res.Facts = append(res.Facts, report.Fact{
			Label: "Validation", Value: "AD=1", Kind: "tls", Status: report.SeverityPass,
		})
		return res
	}

	if signed {
		res.Status = report.SeverityWarn
		res.Summary = "DNSKEY present but AD bit not set"
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityWarn,
			Title:       "DNSSEC chain validation failed",
			Detail:      "Zone is signed (DNSKEY exists) but the validating resolver returned AD=0. Likely missing/expired DS at parent or signature expiry.",
			Remediation: "Run dnssec-debug or dnsviz on " + domain + "; verify DS at parent registrar matches DNSKEY.",
		})
		res.Facts = append(res.Facts, report.Fact{
			Label: "Validation", Value: "AD=0 (signed but broken)", Kind: "tls", Status: report.SeverityWarn,
		})
		return res
	}

	res.Status = report.SeverityWarn
	res.Summary = domain + " is not DNSSEC-signed"
	res.Findings = append(res.Findings, report.Finding{
		Severity:    report.SeverityWarn,
		Title:       "Domain not DNSSEC-signed",
		Detail:      "Without DNSSEC, SPF/DKIM/DMARC TXT records can be spoofed by an on-path attacker (DNS hijack, cache poisoning, rogue resolver).",
		Remediation: "Enable DNSSEC at the registrar and DNS provider; publish DS records at the parent zone.",
	})
	res.Facts = append(res.Facts, report.Fact{
		Label: "Validation", Value: "unsigned", Kind: "tls", Status: report.SeverityWarn,
	})
	return res
}
