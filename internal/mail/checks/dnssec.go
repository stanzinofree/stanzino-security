package checks

import (
	"context"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func DNSSEC(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dnssec", Refs: []string{"RFC 4033", "RFC 4035"}, Name: "DNSSEC", Status: report.SeverityInfo}

	domain := msg.FromDomain()
	if domain == "" {
		res.Summary = "no sender domain"
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	ad, signed, err := r.DNSSEC(ctx, domain)
	if err != nil {
		res.Status = report.SeverityInfo
		res.Summary = "DNSSEC query failed"
		res.Findings = append(res.Findings, report.Finding{
			ID:       "lookup-failed",
			Severity: report.SeverityInfo,
			Title:    "DNSSEC status unknown: query error",
			Detail:   err.Error(),
		})
		return res
	}

	if ad {
		res.Status = report.SeverityPass
		res.Summary = "DNSSEC validated for " + domain
		res.Findings = append(res.Findings, report.Finding{
			ID:       "validated",
			Severity: report.SeverityPass,
			Title:    "AD bit set — DNSSEC chain validated",
			Detail:   "Validating resolver confirmed signed chain to root. SPF/DKIM/DMARC records are tamper-evident in transit.",
		})
		res.Facts = append(res.Facts, report.Fact{
			Label: "Validation", Value: "AD=1", Kind: "tls", Status: report.SeverityPass,
		})
		return res
	}

	// AD=0 on a signed zone means either a broken chain or a resolver that
	// does not validate (the auto mode can fall back to the system one).
	// We cannot tell which, so this stays medium, not high.
	if signed {
		res.Status = report.SeverityWarn
		res.Summary = "DNSKEY present but AD bit not set"
		res.Findings = append(res.Findings, report.Finding{
			ID:          "not-validated",
			Severity:    report.SeverityWarn,
			Title:       "DNSSEC signatures could not be validated: the chain may be broken",
			Detail:      "Zone is signed (DNSKEY exists) but the resolver returned AD=0: a missing or stale DS at the parent, expired signatures, or a resolver that does not validate.",
			Remediation: "Re-run with --dns doh to rule out the local resolver; then check " + domain + " with dnsviz and verify the DS at the registrar matches the DNSKEY.",
		})
		res.Facts = append(res.Facts, report.Fact{
			Label: "Validation", Value: "AD=0 (signed, not validated)", Kind: "tls", Status: report.SeverityWarn,
		})
		return res
	}

	res.Status = report.SeverityLow
	res.Summary = domain + " is not DNSSEC-signed"
	res.Findings = append(res.Findings, report.Finding{
		ID:          "not-signed",
		Severity:    report.SeverityLow,
		Title:       "Domain not DNSSEC-signed: its SPF/DKIM/DMARC records can be spoofed in transit",
		Detail:      "Without DNSSEC, SPF/DKIM/DMARC TXT records can be spoofed by an on-path attacker (DNS hijack, cache poisoning, rogue resolver).",
		Remediation: "Enable DNSSEC at the registrar and DNS provider; publish DS records at the parent zone.",
	})
	res.Facts = append(res.Facts, report.Fact{
		Label: "Validation", Value: "unsigned", Kind: "tls", Status: report.SeverityLow,
	})
	return res
}
