package mail

import (
	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// severity maps the check scale onto the shared one.
func severity(s report.Severity) finding.Severity {
	switch s {
	case report.SeverityFail:
		return finding.SevHigh
	case report.SeverityWarn:
		return finding.SevMedium
	case report.SeverityLow:
		return finding.SevLow
	case report.SeverityPass:
		return finding.SevOK
	}
	return finding.SevInfo
}

// convert turns one check result into findings. A check with no findings
// still yields one: its overall status, so a pass is recorded as evidence.
// IDs come from the checks (c.ID, f.ID), enforced by checks/ids_test.go.
func convert(c report.CheckResult) []finding.Finding {
	prefix := "mail." + c.ID + "."
	var out []finding.Finding
	for _, f := range c.Findings {
		out = append(out, finding.Finding{
			ID:          prefix + f.ID,
			Severity:    severity(f.Severity),
			Title:       f.Title,
			Detail:      f.Detail,
			Remediation: f.Remediation,
			Evidence:    f.Evidence,
			Refs:        append(append([]string{}, c.Refs...), f.Refs...),
		})
	}
	if len(out) == 0 {
		title := c.Name
		if c.Summary != "" {
			title += ": " + c.Summary
		}
		out = append(out, finding.Finding{ID: prefix + "status", Severity: severity(c.Status), Title: title, Refs: c.Refs})
	}
	if records := allRecords(c); len(records) > 0 {
		out = append(out, finding.Finding{
			ID: prefix + "records", Severity: finding.SevInfo,
			Title: c.Name + " records", Evidence: records, Refs: c.Refs,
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
