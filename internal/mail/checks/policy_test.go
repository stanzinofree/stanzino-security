package checks

import "testing"

func TestCountSPFDNSLookups(t *testing.T) {
	got := countSPFDNSLookups("v=spf1 include:_spf.example a mx ptr exists:foo redirect=other.example -all")
	if got != 6 {
		t.Fatalf("countSPFDNSLookups() = %d, want 6", got)
	}
}

func TestInvalidDMARCReportURIs(t *testing.T) {
	if got := invalidDMARCReportURIs("mailto:dmarc@example.com,mailto:reports@provider.example"); len(got) != 0 {
		t.Fatalf("valid DMARC URIs reported invalid: %v", got)
	}
	if got := invalidDMARCReportURIs("https://example.com/report,broken"); len(got) != 2 {
		t.Fatalf("invalid DMARC URI count = %d, want 2", len(got))
	}
}

func TestOrgUsesPublicSuffix(t *testing.T) {
	if got := org("mail.example.co.uk"); got != "example.co.uk" {
		t.Fatalf("org() = %q, want example.co.uk", got)
	}
}
