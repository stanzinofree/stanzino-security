package checks

import (
	"context"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func CAA(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "caa", Refs: []string{"RFC 8659"}, Name: "CAA", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	target, records := walkCAA(ctx, domain)
	if len(records) == 0 {
		res.Status = report.SeverityLow
		res.Summary = "no CAA records on " + domain + " or parents"
		res.Findings = append(res.Findings, report.Finding{
			ID:          "missing",
			Severity:    report.SeverityLow,
			Title:       "CAA not configured: any certificate authority may issue certificates for this domain",
			Detail:      "CAA pins which CAs may issue certificates for this domain. Without CAA, any publicly-trusted CA may issue.",
			Remediation: fmt.Sprintf("Publish: %s. CAA 0 issue \"letsencrypt.org\" (and 0 iodef \"mailto:security@%s\").", domain, domain),
		})
		return res
	}

	res.Status = report.SeverityPass
	res.Summary = fmt.Sprintf("CAA published on %s (%d records)", target, len(records))
	for _, r := range records {
		res.Records = append(res.Records, target+" CAA: "+r)
	}
	hasIodef := false
	for _, r := range records {
		if strings.Contains(r, "iodef") {
			hasIodef = true
		}
	}
	res.Findings = append(res.Findings, report.Finding{
		ID:       "published",
		Severity: report.SeverityPass,
		Title:    "CAA published on " + target,
		Detail:   "Publicly-trusted CAs are restricted to those listed; misissuance is prevented at policy layer.",
	})
	if !hasIodef {
		res.Findings = append(res.Findings, report.Finding{
			ID:          "no-iodef",
			Severity:    report.SeverityInfo,
			Title:       "No CAA iodef tag: CAs have no contact for misissuance reports",
			Detail:      "iodef is the contact for misissuance reports.",
			Remediation: fmt.Sprintf("Add: %s. CAA 0 iodef \"mailto:security@%s\"", target, domain),
		})
	}
	return res
}

func walkCAA(ctx context.Context, domain string) (string, []string) {
	target := domain
	for {
		recs, _ := lookupCAA(ctx, target)
		if len(recs) > 0 {
			return target, recs
		}
		i := strings.Index(target, ".")
		if i < 0 {
			return target, nil
		}
		next := target[i+1:]
		if !strings.Contains(next, ".") {
			return target, nil
		}
		target = next
	}
}

func lookupCAA(ctx context.Context, name string) ([]string, error) {
	client := &mdns.Client{Timeout: 4 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), mdns.TypeCAA)
	for _, srv := range []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"} {
		resp, _, err := client.ExchangeContext(ctx, m, srv)
		if err != nil {
			continue
		}
		if resp.Rcode != mdns.RcodeSuccess && resp.Rcode != mdns.RcodeNameError {
			continue
		}
		var out []string
		for _, a := range resp.Answer {
			if c, ok := a.(*mdns.CAA); ok {
				out = append(out, fmt.Sprintf("%d %s %q", c.Flag, c.Tag, c.Value))
			}
		}
		return out, nil
	}
	return nil, nil
}
