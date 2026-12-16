package mail

import (
	"strings"

	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// severity maps MailChecker's PASS/WARN/FAIL/INFO onto the shared scale.
// ponytail: blanket mapping, per-finding severities (incl. low) come with explicit IDs
func severity(s report.Severity) finding.Severity {
	switch s {
	case report.SeverityFail:
		return finding.SevHigh
	case report.SeverityWarn:
		return finding.SevMedium
	case report.SeverityPass:
		return finding.SevOK
	}
	return finding.SevInfo
}

// convert turns one check result into findings. A check with no findings
// still yields one: its overall status, so a pass is recorded as evidence.
func convert(c report.CheckResult) []finding.Finding {
	area := slug(c.Name)
	var out []finding.Finding
	for _, f := range c.Findings {
		// ponytail: ID derived from title, unstable until each check sets an explicit ID (pre-release only)
		out = append(out, finding.Finding{
			ID:          "mail." + area + "." + slug(f.Title),
			Severity:    severity(f.Severity),
			Title:       f.Title,
			Detail:      f.Detail,
			Remediation: f.Remediation,
			Evidence:    f.Evidence,
		})
	}
	if len(out) == 0 {
		title := c.Name
		if c.Summary != "" {
			title += ": " + c.Summary
		}
		out = append(out, finding.Finding{ID: "mail." + area + ".status", Severity: severity(c.Status), Title: title})
	}
	if records := allRecords(c); len(records) > 0 {
		out = append(out, finding.Finding{
			ID: "mail." + area + ".records", Severity: finding.SevInfo,
			Title: c.Name + " records", Evidence: records,
		})
	}
	return out
}

func allRecords(c report.CheckResult) []string {
	records := append([]string{}, c.Records...)
	for _, g := range c.RecordGroups {
		for _, r := range g.Records {
			records = append(records, g.Title+": "+r)
		}
	}
	return records
}

// slug keeps [a-z0-9], collapses everything else to single '-'.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
