package checks

import (
	"context"
	"testing"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func TestARCDetectsIncompleteInstance(t *testing.T) {
	msg := &eml.Message{
		ARCHeaders: []string{"i=1; cv=none; d=forwarder.example; s=arc"},
		ARCSeals:   []string{"i=1; cv=none; d=forwarder.example; s=arc"},
	}
	got := ARC(context.Background(), msg)
	if got.Status != report.SeverityFail {
		t.Fatalf("status=%v, want FAIL", got.Status)
	}
}

func TestBIMIHTTPSURL(t *testing.T) {
	if !validHTTPSURL("https://brand.example/logo.svg") {
		t.Fatal("expected HTTPS URL to be valid")
	}
	if validHTTPSURL("http://brand.example/logo.svg") || validHTTPSURL("https://") {
		t.Fatal("expected invalid BIMI URLs to be rejected")
	}
}
