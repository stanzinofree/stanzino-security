package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/httpx"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func nzMode(m string) string {
	if m == "" {
		return "(unset)"
	}
	return m
}

func MTASTS(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "mta-sts", Refs: []string{"RFC 8461"}, Name: "MTA-STS", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: domain, Kind: "from"})
	res.Facts = append(res.Facts, report.Fact{Label: "Lookup", Value: "_mta-sts." + domain, Kind: "txt"})

	txts, err := r.TXT(ctx, "_mta-sts."+domain)
	if err != nil || len(txts) == 0 {
		res.Status = report.SeverityLow
		res.Summary = "no _mta-sts TXT record"
		res.Findings = append(res.Findings, report.Finding{
			ID:          "missing",
			Severity:    report.SeverityLow,
			Title:       "MTA-STS not configured: senders are not required to encrypt mail to this domain",
			Detail:      "MTA-STS enforces TLS between sending and receiving MTAs and pins MX hostnames, preventing STARTTLS downgrade attacks.",
			Remediation: `Publish TXT _mta-sts.` + domain + ` "v=STSv1; id=20240101000000Z" and host policy at https://mta-sts.` + domain + `/.well-known/mta-sts.txt`,
		})
		return res
	}
	var txt string
	for _, t := range txts {
		tr := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(tr), "v=stsv1") {
			txt = tr
			break
		}
	}
	if txt == "" {
		res.Status = report.SeverityWarn
		res.Summary = "MTA-STS TXT present but no v=STSv1 prefix"
		return res
	}
	res.Records = append(res.Records, txt)
	txtTags := parseTagValue(txt)
	if txtTags["id"] == "" {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "txt-missing-id",
			Severity: report.SeverityWarn,
			Title:    "MTA-STS TXT record lacks id=: senders may ignore the policy",
			Detail:   "The _mta-sts TXT record must contain a non-empty id field.",
		})
	}

	policyURL := fmt.Sprintf("https://mta-sts.%s/.well-known/mta-sts.txt", domain)
	client := httpx.New(httpx.TimeoutShort)
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, policyURL, nil)
	if err != nil {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-request-failed", Severity: report.SeverityWarn, Title: "MTA-STS policy could not be requested",
			Detail: err.Error(), Evidence: []string{policyURL},
		})
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-unreachable", Severity: report.SeverityWarn, Title: "MTA-STS policy unreachable: senders cannot enforce encryption",
			Detail: err.Error(), Evidence: []string{policyURL},
			Remediation: "Publish HTTPS policy at " + policyURL,
		})
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "policy-http-error",
			Severity: report.SeverityWarn,
			Title:    "MTA-STS policy returned HTTP " + resp.Status + ": senders cannot load it",
			Detail:   "The policy endpoint must return 200 OK.",
		})
		return res
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if contentType != "" && !strings.HasPrefix(contentType, "text/plain") {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "policy-content-type",
			Severity: report.SeverityWarn,
			Title:    "MTA-STS policy has unexpected Content-Type: strict senders may reject it",
			Detail:   "RFC 8461 requires a text/plain policy response.",
		})
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	policy := string(body)
	res.Records = append(res.Records, policy)

	version := ""
	mode := ""
	for _, line := range strings.Split(policy, "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "version":
			version = strings.TrimSpace(value)
		case "mode":
			mode = strings.ToLower(strings.TrimSpace(value))
		}
	}
	if version != "STSv1" {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "policy-bad-version",
			Severity: report.SeverityWarn,
			Title:    "MTA-STS policy has invalid version: senders may reject it",
			Detail:   "A valid policy requires version: STSv1.",
		})
	}

	res.Summary = "MTA-STS mode=" + mode
	res.Facts = append(res.Facts,
		report.Fact{Label: "From Domain", Value: domain, Kind: "from"},
		report.Fact{Label: "MTA-STS", Value: "present", Kind: "mode", Status: report.SeverityPass},
		report.Fact{Label: "Mode", Value: nzMode(mode), Kind: "mode"},
	)
	switch mode {
	case "enforce":
		res.Status = worse(res.Status, report.SeverityPass) // keep earlier warnings (missing id=, bad Content-Type)
		res.Findings = append(res.Findings, report.Finding{
			ID: "mode-enforce", Severity: report.SeverityPass, Title: "MTA-STS enforced: senders refuse unencrypted or unverified delivery",
		})
	case "testing":
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID: "mode-testing", Severity: report.SeverityWarn, Title: "MTA-STS in testing mode: encryption failures are reported, not blocked",
			Remediation: "Switch mode to enforce once reports (via TLS-RPT) confirm no failures.",
		})
	case "none":
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{
			ID: "mode-none", Severity: report.SeverityLow, Title: "MTA-STS mode=none: policy disabled, encryption not enforced",
		})
	default:
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID: "mode-missing", Severity: report.SeverityWarn, Title: "MTA-STS policy has no mode: senders may ignore it",
		})
	}
	return res
}
