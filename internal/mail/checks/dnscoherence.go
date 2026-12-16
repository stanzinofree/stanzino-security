package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// DNSCoherence checks that the domain's MX hosts have usable DNS targets.
func DNSCoherence(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dns-coherence", Refs: []string{"RFC 5321 §5.1", "RFC 2181 §10.3"}, Name: "DNS / Coherence", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "dns"})

	mxs, err := r.MX(ctx, domain)
	if err != nil {
		res.Summary = "MX lookup unavailable"
		res.Findings = append(res.Findings, report.Finding{ID: "lookup-failed", Severity: report.SeverityInfo, Title: "MX lookup failed: DNS coherence could not be checked", Detail: err.Error()})
		return res
	}
	if len(mxs) == 0 || IsNullMX(mxs) {
		res.Summary = "no MX to verify"
		return res
	}

	broken := 0
	for _, mx := range mxs {
		host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		a, _ := r.A(ctx, host)
		aaaa, _ := r.AAAA(ctx, host)
		cname, _ := r.CNAME(ctx, host)
		addresses := len(a) + len(aaaa)
		value := fmt.Sprintf("%d %s → %d addresses", mx.Pref, host, addresses)
		if cname != "" {
			value += "; CNAME=" + cname
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{ID: "mx-cname", Severity: report.SeverityWarn, Title: "MX target is a CNAME: " + host + ": some senders may fail to deliver", Detail: "An MX should point directly to a hostname with A/AAAA records; aliases can cause delivery and validation problems.", Remediation: "Point the MX record to a canonical hostname with its own A/AAAA records."})
		}
		res.Records = append(res.Records, value)
		if addresses == 0 {
			broken++
			res.Findings = append(res.Findings, report.Finding{ID: "mx-no-address", Severity: report.SeverityFail, Title: "MX " + host + " has no A/AAAA address: mail cannot be delivered to it", Detail: "The MX host resolves to neither IPv4 nor IPv6; inbound delivery can fail.", Remediation: "Publish at least one valid A or AAAA record for the MX hostname, or fix the MX record."})
		}
	}
	if broken > 0 {
		res.Status = report.SeverityFail
		res.Summary = fmt.Sprintf("%d/%d MX without a usable address", broken, len(mxs))
	} else {
		if res.Status < report.SeverityWarn {
			res.Status = report.SeverityPass
		}
		res.Summary = fmt.Sprintf("%d MX with verifiable DNS targets", len(mxs))
		if res.Status == report.SeverityPass {
			res.Findings = append(res.Findings, report.Finding{ID: "mx-resolvable", Severity: report.SeverityPass, Title: "All MX hosts resolve to A/AAAA addresses"})
		}
	}
	return res
}
