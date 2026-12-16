package checks

import (
	"context"
	"fmt"
	"net"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func ReverseDNS(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "fcrdns", Refs: []string{"RFC 8601 §2.7.3", "RFC 1912 §2.1"}, Name: "FCrDNS (Reverse DNS)", Status: report.SeverityInfo}
	ip := msg.OriginIP()
	if ip == nil {
		res.Summary = "no public origin IP"
		return res
	}

	viz := &report.FCrDNSViz{SenderIP: ip.String()}
	res.Facts = append(res.Facts, report.Fact{Label: "Sender IP", Value: ip.String(), Kind: "ip"})

	ptrs, err := r.PTR(ctx, ip)
	if err != nil {
		res.Status = report.SeverityWarn
		res.Summary = "PTR lookup failed: " + err.Error()
		viz.PTRErr = err.Error()
		res.FCrDNS = viz
		return res
	}
	if len(ptrs) == 0 {
		res.Status = report.SeverityWarn
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-ptr", Severity: report.SeverityWarn, Title: "No PTR for origin IP " + ip.String() + ": receivers may reject or spam-folder this mail",
			Remediation: "Configure rDNS for the sending IP; many receivers reject mail from IPs without PTR.",
		})
		res.FCrDNS = viz
		return res
	}
	viz.PTR = ptrs
	for _, p := range ptrs {
		res.Facts = append(res.Facts, report.Fact{Label: "PTR Record", Value: p, Kind: "ptr"})
		res.Records = append(res.Records, "PTR: "+p)
	}

	// Forward confirm: A(ptr) must include ip.
	loop := false
	for _, p := range ptrs {
		ips, ferr := r.A(ctx, p)
		if ferr != nil {
			viz.ForwardErr = ferr.Error()
			continue
		}
		for _, fip := range ips {
			viz.AForward = append(viz.AForward, fip.String())
			res.Facts = append(res.Facts, report.Fact{Label: "A Record", Value: fip.String(), Kind: "a"})
			if fip.Equal(ip) {
				loop = true
			}
		}
	}
	viz.LoopOK = loop
	res.FCrDNS = viz

	if loop {
		res.Status = report.SeverityPass
		res.Summary = fmt.Sprintf("%s → %v → %s (FCrDNS OK)", ip, ptrs, ip)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "fcrdns-ok",
			Severity: report.SeverityPass,
			Title:    "Sender IP matches A record of the PTR record in both directions",
		})
	} else {
		res.Status = report.SeverityWarn
		res.Summary = "PTR exists but forward lookup does not return sender IP"
		res.Findings = append(res.Findings, report.Finding{
			ID:          "ptr-mismatch",
			Severity:    report.SeverityWarn,
			Title:       "Sender IP does not match A record of the PTR record: mail may be treated as spam",
			Detail:      "Forward-confirmed reverse DNS (FCrDNS) loop broken. Spam filters may penalise.",
			Remediation: "Ensure PTR hostname resolves (A/AAAA) back to the sending IP.",
		})
	}
	return res
}

var _ = net.IP{}
