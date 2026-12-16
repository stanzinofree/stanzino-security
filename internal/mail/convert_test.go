package mail

import (
	"testing"

	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func TestConvert(t *testing.T) {
	if got := slug("MX / STARTTLS -- Policy!"); got != "mx-starttls-policy" {
		t.Fatalf("slug = %q", got)
	}

	passed := convert(report.CheckResult{Name: "DNSSEC", Status: report.SeverityPass, Summary: "signed"})
	if len(passed) != 1 || passed[0].ID != "mail.dnssec.status" || passed[0].Severity != finding.SevOK {
		t.Fatalf("pass without findings must yield one ok finding: %+v", passed)
	}

	failed := convert(report.CheckResult{
		Name:     "DMARC",
		Records:  []string{"v=DMARC1; p=none"},
		Findings: []report.Finding{{Severity: report.SeverityFail, Title: "Policy is p=none"}},
	})
	if len(failed) != 2 || failed[0].ID != "mail.dmarc.policy-is-p-none" || failed[0].Severity != finding.SevHigh ||
		failed[1].ID != "mail.dmarc.records" || failed[1].Evidence[0] != "v=DMARC1; p=none" {
		t.Fatalf("unexpected conversion: %+v", failed)
	}

	rpt := finding.New("mail", "example.com")
	for _, f := range append(passed, failed...) {
		rpt.Add(f)
	}
	if err := rpt.Validate(); err != nil {
		t.Fatal(err)
	}
}
