package checks

import (
	"context"
	"fmt"
	"strings"

	spflib "blitiri.com.ar/go/spf"
	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
	"golang.org/x/net/publicsuffix"
)

type spfLookup struct {
	domain  string
	record  string
	records []string
	err     error
}

func lookupSPF(ctx context.Context, r *dns.Resolver, domain string) spfLookup {
	out := spfLookup{domain: domain}
	txts, err := r.TXT(ctx, domain)
	if err != nil {
		out.err = err
		return out
	}
	for _, t := range txts {
		tr := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(tr), "v=spf1") {
			out.records = append(out.records, tr)
		}
	}
	if len(out.records) > 0 {
		out.record = out.records[0]
	}
	return out
}

func SPF(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "spf", Refs: []string{"RFC 7208"}, Name: "SPF", Status: report.SeverityInfo}

	up := ParseUpstream(msg)

	fromDom := msg.FromDomain()
	rpDom := msg.ReturnPathDomain()
	if fromDom == "" && rpDom == "" {
		res.Status = report.SeverityFail
		res.Summary = "no sender domain (From/Return-Path missing)"
		return res
	}

	// Always emit baseline facts so the visualization is never empty.
	if fromDom != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: fromDom, Kind: "from"})
	}
	if rpDom != "" && rpDom != fromDom {
		res.Facts = append(res.Facts, report.Fact{Label: "Return Path", Value: rpDom, Kind: "rp"})
	}
	if ip := msg.OriginIP(); ip != nil {
		res.Facts = append(res.Facts, report.Fact{Label: "Sender IP", Value: ip.String(), Kind: "ip"})
	}

	// Query both From and Return-Path when distinct.
	var lookups []spfLookup
	seen := map[string]bool{}
	for _, d := range []string{fromDom, rpDom} {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		lookups = append(lookups, lookupSPF(ctx, r, d))
	}

	// Pick the audit target: prefer From domain (Redsift-style audit).
	var primary spfLookup
	for _, l := range lookups {
		if l.domain == fromDom {
			primary = l
			break
		}
	}
	if primary.domain == "" && len(lookups) > 0 {
		primary = lookups[0]
	}
	if len(primary.records) > 1 {
		res.Status = worse(res.Status, report.SeverityFail)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "multiple-records",
			Severity:    report.SeverityFail,
			Title:       "Multiple SPF records on " + primary.domain + ": SPF fails for all mail",
			Detail:      fmt.Sprintf("Found %d v=spf1 records. Receivers must treat multiple SPF records as a permanent error.", len(primary.records)),
			Remediation: "Merge the mechanisms into one TXT record and remove the duplicates.",
		})
	}

	// Upstream verdict is authoritative for overall status.
	if up.SPF != "" {
		res.Status = VerdictToSeverity(up.SPF)
		res.Summary = fmt.Sprintf("upstream verdict: %s", up.SPF)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "upstream-verdict",
			Severity: res.Status,
			Title:    fmt.Sprintf("Receiving server reports SPF=%s", up.SPF),
			Detail:   "Verdict from the receiving mail server (Authentication-Results header).",
		})
	}

	// Distinguish DNS error vs missing record.
	if primary.err != nil && primary.record == "" {
		if up.SPF == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Summary = "DNS lookup failed for " + primary.domain
		}
		res.Findings = append(res.Findings, report.Finding{
			ID:       "dns-error",
			Severity: report.SeverityWarn,
			Title:    "SPF record could not be looked up for " + primary.domain + ": protection unknown",
			Detail:   primary.err.Error() + " — SPF may exist but could not be resolved from this network.",
		})
		return res
	}

	if primary.record == "" {
		res.Status = worse(res.Status, report.SeverityFail)
		if res.Summary == "" {
			res.Summary = "no SPF record on " + primary.domain
		}
		res.Findings = append(res.Findings, report.Finding{
			ID:          "missing",
			Severity:    report.SeverityFail,
			Title:       "No SPF record on " + primary.domain + ": anyone can send mail claiming to be this domain",
			Detail:      "Receivers cannot verify authorized senders. Spoofing is easier.",
			Remediation: "Publish TXT: " + primary.domain + ` "v=spf1 include:_spf.provider.com -all"`,
		})
		return res
	}

	res.Records = append(res.Records, fmt.Sprintf("%s TXT: %s", primary.domain, primary.record))
	lookupCount := countSPFDNSLookups(primary.record)
	res.Facts = append(res.Facts, report.Fact{Label: "Potential DNS lookups", Value: fmt.Sprintf("%d", lookupCount), Kind: "dns"})
	if lookupCount > 10 {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "too-many-lookups",
			Severity:    report.SeverityWarn,
			Title:       "SPF exceeds the 10-DNS-lookup limit: receivers may treat SPF as broken",
			Detail:      fmt.Sprintf("The record contains %d DNS-querying mechanisms/modifiers before recursive evaluation.", lookupCount),
			Remediation: "Flatten or reduce include, a, mx, ptr, exists and redirect terms.",
		})
	} else if lookupCount >= 8 {
		res.Status = worse(res.Status, report.SeverityLow)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "near-lookup-limit",
			Severity: report.SeverityLow,
			Title:    "SPF is close to the 10-DNS-lookup limit: adding a sender may break it",
			Detail:   fmt.Sprintf("The record contains %d DNS-querying mechanisms/modifiers before recursive evaluation.", lookupCount),
		})
	}
	if res.Status == report.SeverityInfo {
		res.Status = report.SeverityPass
		res.Summary = "SPF published on " + primary.domain
	}

	res.Facts = append(res.Facts,
		report.Fact{Label: "SPF Domain", Value: primary.domain, Kind: "spf", Status: report.SeverityPass},
		report.Fact{Label: "TXT Record", Value: primary.record, Kind: "txt"},
	)

	// Report record from other domain too if different and present.
	for _, l := range lookups {
		if l.domain == primary.domain {
			continue
		}
		if l.record != "" {
			res.Records = append(res.Records, fmt.Sprintf("%s TXT: %s", l.domain, l.record))
			res.Findings = append(res.Findings, report.Finding{
				ID:       "return-path-record",
				Severity: report.SeverityInfo,
				Title:    "Additional SPF record on " + l.domain,
				Detail:   "MAIL FROM (Return-Path) uses a different domain than From. Per-RFC SPF is evaluated on this domain.",
			})
		} else if l.err == nil {
			res.Findings = append(res.Findings, report.Finding{
				ID:       "return-path-missing",
				Severity: report.SeverityWarn,
				Title:    "No SPF on Return-Path domain " + l.domain + ": SPF cannot pass for this mail",
				Detail:   "Return-Path domain lacks SPF. MAIL FROM evaluation will fail per RFC.",
			})
			if up.SPF == "" {
				res.Status = worse(res.Status, report.SeverityWarn)
			}
		}
	}

	analyzePolicy(&res, primary.record, up.SPF == "")

	// Local eval — advisory only.
	if ip := msg.OriginIP(); ip != nil {
		sender := msg.ReturnPath
		if sender == "" && msg.From != nil {
			sender = msg.From.Address
		}
		evalDom := rpDom
		if evalDom == "" {
			evalDom = fromDom
		}
		r2, err := spflib.CheckHostWithSender(ip, evalDom, sender)
		ev := []string{fmt.Sprintf("ip=%s sender=%s result=%s", ip, sender, r2)}
		if err != nil {
			ev = append(ev, "err: "+err.Error())
		}
		sev := report.SeverityInfo
		if up.SPF == "" {
			switch r2 {
			case spflib.Pass:
				sev = report.SeverityPass
			case spflib.Fail:
				sev = report.SeverityFail
			case spflib.SoftFail, spflib.Neutral:
				sev = report.SeverityWarn
			}
			res.Status = worse(res.Status, sev)
		}
		res.Findings = append(res.Findings, report.Finding{
			ID: "local-eval", Severity: sev, Title: fmt.Sprintf("Local SPF evaluation: %s", r2),
			Detail:   "Evaluated against Received-chain origin IP. Advisory — upstream MTA is authoritative.",
			Evidence: ev,
		})
	}

	if misAlign := checkSPFAlignment(msg); misAlign != "" {
		res.Findings = append(res.Findings, report.Finding{
			ID:          "not-aligned",
			Severity:    report.SeverityInfo,
			Title:       "SPF domain does not align with From: SPF cannot satisfy DMARC for this message",
			Detail:      misAlign + " — different organizational domains, so DMARC must rely on DKIM.",
			Remediation: "Use a MAIL FROM (Return-Path) domain under the From organizational domain, or make sure DKIM is aligned.",
		})
	}

	return res
}

func analyzePolicy(res *report.CheckResult, rec string, driveStatus bool) {
	lower := strings.ToLower(rec)
	policy := "(none)"
	switch {
	case strings.Contains(lower, " -all"):
		policy = "-all"
	case strings.Contains(lower, " ~all"):
		policy = "~all"
	case strings.Contains(lower, " ?all"):
		policy = "?all"
	case strings.Contains(lower, " +all"):
		policy = "+all"
	}
	res.Facts = append(res.Facts, report.Fact{Label: "SPF Policy", Value: policy, Kind: "sp"})
	switch {
	case strings.Contains(lower, " -all"):
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-hardfail", Severity: report.SeverityPass, Title: "SPF policy is -all: unauthorized senders are rejected",
			Detail: "Strongest policy. Unauthorized senders are rejected.",
		})
	case strings.Contains(lower, " ~all"):
		if driveStatus {
			res.Status = worse(res.Status, report.SeverityWarn)
		}
		res.Findings = append(res.Findings, report.Finding{
			ID:          "policy-softfail",
			Severity:    report.SeverityWarn,
			Title:       "SPF uses softfail (~all): mail from unauthorized senders is usually still delivered",
			Detail:      "Unauthorized senders trigger softfail; most receivers still deliver.",
			Remediation: "Switch to -all once DMARC aggregate reports confirm no legitimate sender breaks.",
		})
	case strings.Contains(lower, " ?all"):
		if driveStatus {
			res.Status = worse(res.Status, report.SeverityWarn)
		}
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-neutral", Severity: report.SeverityWarn, Title: "SPF is neutral (?all): unauthorized senders are not flagged",
			Remediation: "Use -all (hardfail) or at least ~all (softfail).",
		})
	case strings.Contains(lower, " +all"):
		if driveStatus {
			res.Status = worse(res.Status, report.SeverityFail)
		}
		res.Findings = append(res.Findings, report.Finding{
			ID: "policy-pass-all", Severity: report.SeverityFail, Title: "SPF allows any server (+all): anyone can send as this domain",
			Detail:      "Any IP passes SPF. Equivalent to no SPF.",
			Remediation: "Replace +all with -all and explicit include: mechanisms.",
		})
	default:
		if driveStatus {
			res.Status = worse(res.Status, report.SeverityWarn)
		}
		res.Findings = append(res.Findings, report.Finding{
			ID: "no-all", Severity: report.SeverityWarn, Title: "SPF has no all mechanism: unauthorized senders are not flagged",
			Remediation: "Append -all at end of record.",
		})
	}
}

func checkSPFAlignment(msg *eml.Message) string {
	from := msg.FromDomain()
	rp := msg.ReturnPathDomain()
	if from == "" || rp == "" {
		return ""
	}
	if from == rp {
		return ""
	}
	if org(from) == org(rp) {
		return ""
	}
	return fmt.Sprintf("From=%s ReturnPath=%s", from, rp)
}

func org(d string) string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if etld1, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return etld1
	}
	return d
}

// countSPFDNSLookups counts terms that can consume SPF's DNS lookup budget.
// It is deliberately conservative: recursive include/mx expansion is left to
// the SPF evaluator, while this diagnostic catches records already near the
// RFC 7208 limit.
func countSPFDNSLookups(record string) int {
	count := 0
	for _, term := range strings.Fields(record) {
		term = strings.TrimPrefix(term, "+")
		if strings.HasPrefix(term, "redirect=") {
			count++
			continue
		}
		mechanism := term
		if i := strings.IndexByte(mechanism, ':'); i >= 0 {
			mechanism = mechanism[:i]
		}
		switch mechanism {
		case "include", "a", "mx", "ptr", "exists":
			count++
		}
	}
	return count
}
