package mail

import (
	"testing"

	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func TestConvert(t *testing.T) {
	passed := convert(report.CheckResult{ID: "dnssec", Refs: []string{"RFC 4033"}, Name: "DNSSEC", Status: report.SeverityPass, Summary: "signed"})
	if len(passed) != 1 || passed[0].ID != "mail.dnssec.status" || passed[0].Severity != finding.SevOK || passed[0].Refs[0] != "RFC 4033" {
		t.Fatalf("pass without findings must yield one ok finding with refs: %+v", passed)
	}

	failed := convert(report.CheckResult{
		ID: "dmarc", Refs: []string{"RFC 7489"}, Name: "DMARC",
		Records: []string{"v=DMARC1; p=none"},
		Findings: []report.Finding{
			{ID: "policy-none", Severity: report.SeverityFail, Title: "Policy is p=none", Refs: []string{"RFC 7489 §6.3"}},
			{ID: "no-ruf", Severity: report.SeverityLow, Title: "No forensic reports"},
		},
	})
	if len(failed) != 3 || failed[0].ID != "mail.dmarc.policy-none" || failed[0].Severity != finding.SevHigh ||
		len(failed[0].Refs) != 2 || failed[1].Severity != finding.SevLow ||
		failed[2].ID != "mail.dmarc.records" || failed[2].Evidence[0] != "v=DMARC1; p=none" {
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

func TestPlanSkipsInboundChecksForNullMX(t *testing.T) {
	msg := &eml.Message{}
	if got := len(plan(nil, msg, Options{}, false)); got != 11 {
		t.Fatalf("domain plan: %d checks, want 11", got)
	}
	if got := len(plan(nil, msg, Options{}, true)); got != 6 {
		t.Fatalf("null MX plan: %d checks, want 6 (no MTA-STS, TLS-RPT, STARTTLS, DANE, coherence)", got)
	}
}
