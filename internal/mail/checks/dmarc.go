package checks

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func DMARC(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dmarc", Refs: []string{"RFC 7489"}, Name: "DMARC", Status: report.SeverityInfo}
	up := ParseUpstream(msg)

	if up.DMARC != "" {
		res.Status = VerdictToSeverity(up.DMARC)
		res.Summary = "upstream verdict: " + up.DMARC
		res.Findings = append(res.Findings, report.Finding{
			ID:       "upstream-verdict",
			Severity: res.Status,
			Title:    "Receiving server reports DMARC=" + up.DMARC,
			Detail:   "Verdict from the receiving mail server (Authentication-Results header).",
		})
	}

	domain := msg.FromDomain()
	if domain == "" {
		res.Status = worse(res.Status, report.SeverityFail)
		res.Summary = "no From domain"
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: domain, Kind: "from"})

	// Always compute Alignment from message headers (no DNS needed).
	{
		fromDom := domain
		var dkimDom string
		if len(msg.DKIMHeaders) > 0 {
			dkimDom = parseFields(msg.DKIMHeaders[0])["d"]
		}
		rp := msg.ReturnPathDomain()
		spfAligned := alignmentOK(fromDom, rp, false)
		dkimAligned := alignmentOK(fromDom, dkimDom, false)

		align := &report.Alignment{From: fromDom}
		if rp != "" {
			sev := report.SeverityPass
			if !spfAligned {
				sev = report.SeverityWarn
			}
			align.Rows = append(align.Rows, report.AlignRow{
				Label: "SPF (Return-Path)", Kind: "spf", Value: rp, Aligned: spfAligned, Status: sev,
			})
		}
		if dkimDom != "" {
			sev := report.SeverityPass
			if !dkimAligned {
				sev = report.SeverityWarn
			}
			align.Rows = append(align.Rows, report.AlignRow{
				Label: "DKIM Signing Domain", Kind: "dkim", Value: dkimDom, Aligned: dkimAligned, Status: sev,
			})
		}
		res.Alignment = align
	}

	txts, err := r.TXT(ctx, "_dmarc."+domain)
	if err != nil {
		if up.DMARC == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Summary = "DNS lookup failed: " + err.Error()
		}
		res.Findings = append(res.Findings, report.Finding{
			ID:       "dns-error",
			Severity: report.SeverityWarn,
			Title:    "DMARC record could not be looked up: protection unknown",
			Detail:   err.Error(),
		})
		return res
	}

	res.Facts = append(res.Facts, report.Fact{Label: "Lookup", Value: "_dmarc." + domain, Kind: "txt"})
	var records []string
	for _, t := range txts {
		tr := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(tr), "v=dmarc1") {
			records = append(records, tr)
		}
	}
	var rec string
	if len(records) > 0 {
		rec = records[0]
	}
	if rec == "" {
		res.Status = worse(res.Status, report.SeverityFail)
		if res.Summary == "" {
			res.Summary = "no DMARC record at _dmarc." + domain
		}
		res.Findings = append(res.Findings, report.Finding{
			ID:          "missing",
			Severity:    report.SeverityFail,
			Title:       "No DMARC record: spoofed mail from this domain may be delivered",
			Detail:      "Receivers have no policy on how to handle SPF/DKIM failures. Spoofed mail may be delivered.",
			Remediation: fmt.Sprintf(`Publish TXT _dmarc.%s "v=DMARC1; p=none; rua=mailto:dmarc@%s"; monitor aggregate reports, then move to p=quarantine and p=reject.`, domain, domain),
		})
		return res
	}

	res.Records = append(res.Records, rec)
	if len(records) > 1 {
		res.Status = worse(res.Status, report.SeverityFail)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "multiple-records",
			Severity:    report.SeverityFail,
			Title:       "Multiple DMARC records: receivers ignore the policy",
			Detail:      fmt.Sprintf("Found %d v=DMARC1 records at _dmarc.%s. Receivers cannot select a reliable policy.", len(records), domain),
			Remediation: "Merge the tags into one DMARC TXT record and remove the duplicates.",
		})
	}
	tags := parseTagValue(rec)
	policy := strings.ToLower(tags["p"])
	subpolicy := strings.ToLower(tags["sp"])
	pct := tags["pct"]
	rua := tags["rua"]
	ruf := tags["ruf"]
	adkim := strings.ToLower(tags["adkim"])
	aspf := strings.ToLower(tags["aspf"])

	if up.DMARC == "" {
		res.Status = report.SeverityPass
	}
	if res.Summary == "" {
		res.Summary = fmt.Sprintf("p=%s sp=%s pct=%s", policy, subpolicy, pct)
	}

	res.Facts = append(res.Facts,
		report.Fact{Label: "DMARC Policy", Value: nz(policy, "(none)"), Kind: "dmarc", Status: policySeverity(policy)},
		report.Fact{Label: "pct=", Value: nz(pct, "100"), Kind: "pct"},
	)
	if rua != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "rua=", Value: rua, Kind: "rua"})
	}
	if ruf != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "ruf=", Value: ruf, Kind: "ruf"})
	}
	if subpolicy != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "sp=", Value: subpolicy, Kind: "sp"})
	}
	if adkim != "" {
		kind := "relaxed"
		if adkim == "s" {
			kind = "strict"
		}
		res.Facts = append(res.Facts, report.Fact{Label: "adkim=", Value: adkim, Kind: kind})
	}
	if aspf != "" {
		kind := "relaxed"
		if aspf == "s" {
			kind = "strict"
		}
		res.Facts = append(res.Facts, report.Fact{Label: "aspf=", Value: aspf, Kind: kind})
	}

	switch policy {
	case "reject":
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-reject", Severity: report.SeverityPass, Title: "DMARC policy is reject: spoofed mail is refused",
		})
	case "quarantine":
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-quarantine", Severity: report.SeverityLow, Title: "DMARC policy is quarantine: spoofed mail goes to spam instead of being refused",
			Remediation: "Move to p=reject once reports confirm no legitimate mail is failing.",
		})
		res.Status = worse(res.Status, report.SeverityLow)
	case "none":
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-none", Severity: report.SeverityWarn, Title: "DMARC policy is none: spoofed mail is still delivered",
			Detail:      "Spoofed mail is NOT rejected. Policy must be tightened.",
			Remediation: "Transition to p=quarantine (pct=25 → 100), then p=reject.",
		})
		res.Status = worse(res.Status, report.SeverityWarn)
	default:
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-invalid", Severity: report.SeverityFail, Title: "DMARC policy (p=) missing or invalid: receivers ignore the record",
			Remediation: "Add p=quarantine or p=reject to the record.",
		})
		res.Status = worse(res.Status, report.SeverityFail)
	}

	if pct != "" {
		value, err := strconv.Atoi(pct)
		if err != nil || value < 0 || value > 100 {
			res.Status = worse(res.Status, report.SeverityFail)
			res.Findings = append(res.Findings, report.Finding{
				ID:          "pct-invalid",
				Severity:    report.SeverityFail,
				Title:       "DMARC pct= is invalid: the record may be ignored",
				Detail:      "pct must be an integer between 0 and 100.",
				Remediation: "Set pct to a value from 0 to 100.",
			})
		} else if value < 100 {
			res.Findings = append(res.Findings, report.Finding{
				ID: "pct-partial", Severity: report.SeverityWarn, Title: "DMARC pct below 100: the policy covers only part of the spoofed mail",
				Detail:      "Policy applied to a subset of mail only.",
				Remediation: "Ramp pct to 100 once metrics allow.",
			})
			res.Status = worse(res.Status, report.SeverityWarn)
		}
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "rua", value: rua},
		{name: "ruf", value: ruf},
	} {
		for _, issue := range invalidDMARCReportURIs(field.value) {
			res.Status = worse(res.Status, report.SeverityLow)
			res.Findings = append(res.Findings, report.Finding{
				ID:          field.name + "-invalid-uri",
				Severity:    report.SeverityLow,
				Title:       fmt.Sprintf("Invalid DMARC %s address: reports will not arrive", field.name),
				Detail:      issue,
				Remediation: fmt.Sprintf("Use comma-separated mailto: URIs in %s=.", field.name),
			})
		}
		for _, issue := range externalDMARCReportIssues(ctx, r, domain, field.value) {
			res.Status = worse(res.Status, report.SeverityLow)
			res.Findings = append(res.Findings, report.Finding{
				ID:          field.name + "-external-unauthorized",
				Severity:    report.SeverityLow,
				Title:       fmt.Sprintf("External DMARC %s destination not authorized: receivers may not send reports", field.name),
				Detail:      issue,
				Remediation: "Publish TXT v=DMARC1 at <destination>._report._dmarc.<domain>, or use a destination in the same domain.",
			})
		}
	}

	if rua == "" {
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-rua", Severity: report.SeverityLow, Title: "No DMARC aggregate reports (rua=): no visibility into who sends as this domain",
			Remediation: "Add rua=mailto:dmarc-agg@yourdomain to receive visibility into who sends on your behalf.",
		})
		res.Status = worse(res.Status, report.SeverityLow)
	}
	if ruf == "" {
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-ruf", Severity: report.SeverityInfo, Title: "No DMARC forensic reports (ruf=)",
			Remediation: "Optional: ruf=mailto:dmarc-forensic@yourdomain (few receivers support it).",
		})
	}

	if adkim == "s" || aspf == "s" {
		res.Findings = append(res.Findings, report.Finding{
			ID: "strict-alignment", Severity: report.SeverityInfo, Title: "Strict DMARC alignment configured",
			Detail: "adkim/aspf = s requires exact domain match.",
		})
	}

	// Alignment requires a real message (Return-Path, DKIM headers, or Received
	// chain). For domain-only audits there is no message context, so skip.
	hasMsgContext := msg.ReturnPath != "" || len(msg.DKIMHeaders) > 0 || len(msg.Received) > 0 || len(msg.AuthResults) > 0

	// Alignment: refine with DMARC adkim/aspf flags.
	if msg.From != nil && hasMsgContext {
		fromDom := msg.FromDomain()
		var dkimDom string
		if len(msg.DKIMHeaders) > 0 {
			dkimDom = parseFields(msg.DKIMHeaders[0])["d"]
		}
		rp := msg.ReturnPathDomain()

		spfAligned := alignmentOK(fromDom, rp, aspf == "s")
		dkimAligned := alignmentOK(fromDom, dkimDom, adkim == "s")

		if res.Alignment != nil {
			res.Alignment.Strict = adkim == "s" || aspf == "s"
			for i := range res.Alignment.Rows {
				row := &res.Alignment.Rows[i]
				switch row.Kind {
				case "spf":
					row.Aligned = spfAligned
				case "dkim":
					row.Aligned = dkimAligned
				}
			}
		}

		if !spfAligned && !dkimAligned {
			res.Findings = append(res.Findings, report.Finding{
				ID:          "not-aligned",
				Severity:    report.SeverityFail,
				Title:       "DMARC alignment fails: neither SPF nor DKIM matches the From domain, so this message fails DMARC",
				Detail:      fmt.Sprintf("From=%s SPF-domain=%s DKIM-d=%s", fromDom, rp, dkimDom),
				Remediation: "Align Return-Path or DKIM d= with the From domain (relaxed = same org domain; strict = exact match).",
			})
			res.Status = worse(res.Status, report.SeverityFail)
		} else {
			res.Findings = append(res.Findings, report.Finding{
				ID:       "aligned",
				Severity: report.SeverityPass,
				Title:    fmt.Sprintf("DMARC alignment OK (spf=%t dkim=%t)", spfAligned, dkimAligned),
			})
		}
	}

	return res
}

func alignmentOK(from, other string, strict bool) bool {
	if other == "" {
		return false
	}
	if strict {
		return from == other
	}
	return org(from) == org(other)
}

func nz(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func policySeverity(p string) report.Severity {
	switch p {
	case "reject":
		return report.SeverityPass
	case "quarantine":
		return report.SeverityLow
	case "none":
		return report.SeverityWarn
	case "":
		return report.SeverityFail
	}
	return report.SeverityInfo
}

func parseTagValue(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
	}
	return out
}

func invalidDMARCReportURIs(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	var issues []string
	for _, raw := range strings.Split(value, ",") {
		raw = strings.TrimSpace(raw)
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "mailto" || u.Opaque == "" {
			issues = append(issues, fmt.Sprintf("%q is not a valid mailto URI", raw))
		}
	}
	return issues
}

func externalDMARCReportIssues(ctx context.Context, r *dns.Resolver, source, value string) []string {
	var issues []string
	for _, raw := range strings.Split(value, ",") {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme != "mailto" || u.Opaque == "" {
			continue
		}
		address := strings.SplitN(u.Opaque, "?", 2)[0]
		_, dest, ok := strings.Cut(address, "@")
		if !ok || dest == "" || org(dest) == org(source) {
			continue
		}
		exact := strings.TrimSuffix(dest, ".") + "._report._dmarc." + strings.TrimSuffix(source, ".")
		wildcard := "*._report._dmarc." + strings.TrimSuffix(source, ".")
		allowed := false
		var lookupErr error
		for _, name := range []string{exact, wildcard} {
			txts, err := r.TXT(ctx, name)
			if err != nil {
				lookupErr = err
				continue
			}
			for _, txt := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			if lookupErr != nil {
				issues = append(issues, fmt.Sprintf("%s is external and the DNS authorization lookup failed: %v", raw, lookupErr))
			} else {
				issues = append(issues, fmt.Sprintf("%s is external but there is no TXT v=DMARC1 at %s", raw, exact))
			}
		}
	}
	return issues
}
