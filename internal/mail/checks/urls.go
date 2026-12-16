package checks

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

var urlRe = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\\\)\]\}]+`)

type uriblZone struct {
	Name string
	Zone string
}

var uriblZones = []uriblZone{
	{"Spamhaus DBL", "dbl.spamhaus.org"},
	{"SURBL", "multi.surbl.org"},
	{"URIBL", "multi.uribl.com"},
}

const maxScanDomains = 20

func URLReputation(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "url-reputation", Refs: []string{"RFC 5782"}, Name: "URL Reputation", Status: report.SeverityInfo}

	domains := extractURLDomains(msg.Body, msg.FromDomain())
	if len(domains) == 0 {
		res.Summary = "no URLs found in body"
		return res
	}
	if len(domains) > maxScanDomains {
		domains = domains[:maxScanDomains]
	}
	res.Facts = append(res.Facts, report.Fact{
		Label: "URLs scanned",
		Value: fmt.Sprintf("%d unique domains", len(domains)),
		Kind:  "ip",
	})

	type job struct {
		domain, blName, zone string
	}
	var jobs []job
	for _, d := range domains {
		for _, b := range uriblZones {
			jobs = append(jobs, job{d, b.Name, b.Zone})
		}
	}

	type uriResult struct {
		Domain string
		BL     string
		Listed bool
		Codes  []string
		Reason string
		Err    error
	}
	out := make([]uriResult, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			r := dnsblQuery(ctx, j.domain+"."+j.zone)
			out[i] = uriResult{
				Domain: j.domain, BL: j.blName,
				Listed: r.Listed, Codes: r.Codes, Reason: r.Reason, Err: r.Err,
			}
		}(i, j)
	}
	wg.Wait()

	listedTotal := 0
	listedByDomain := map[string][]string{}
	policyHits := 0
	for _, r := range out {
		switch {
		case r.Listed:
			listedTotal++
			listedByDomain[r.Domain] = append(listedByDomain[r.Domain], r.BL)
		case r.Err != nil:
			policyHits++
		}
	}

	for d, bls := range listedByDomain {
		res.Findings = append(res.Findings, report.Finding{
			ID:          "listed",
			Severity:    report.SeverityFail,
			Title:       fmt.Sprintf("Link in message points to blocklisted domain %s (%s)", d, strings.Join(bls, ", ")),
			Detail:      "Domain in this email's body is on a URI blocklist — common indicator of phishing or malware.",
			Remediation: "Treat as malicious; do not click. Submit to phishing-tank if not already known.",
		})
		res.Facts = append(res.Facts, report.Fact{
			Label: d, Value: "listed on " + strings.Join(bls, ", "),
			Kind: "ip", Status: report.SeverityFail,
		})
	}

	switch {
	case listedTotal > 0:
		res.Status = report.SeverityFail
		res.Summary = fmt.Sprintf("%d listing(s) across body URLs", listedTotal)
	case policyHits == len(jobs):
		res.Status = report.SeverityInfo
		res.Summary = "URI blocklist queries inconclusive (provider policy)"
	default:
		res.Status = report.SeverityPass
		res.Summary = fmt.Sprintf("%d domain(s) clean across %d blocklists", len(domains), len(uriblZones))
	}
	return res
}

func extractURLDomains(body []byte, fromDomain string) []string {
	matches := urlRe.FindAll(body, -1)
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		clean := strings.TrimRight(string(m), ".,;:!?")
		u, err := url.Parse(clean)
		if err != nil {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if h == "" || seen[h] {
			continue
		}
		// Skip the sender's own domain (e.g. unsubscribe links pointing back to From).
		if fromDomain != "" && (h == fromDomain || strings.HasSuffix(h, "."+fromDomain)) {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
