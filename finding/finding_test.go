package finding

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRoundTripAndValidation(t *testing.T) {
	r := New("mail", "example.com")
	r.Add(Finding{ID: "dns.dmarc.missing", Severity: SevHigh, Title: "No DMARC record"})

	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back.Validate() != nil || back.Findings[0].ID != "dns.dmarc.missing" {
		t.Fatalf("round trip failed: %v %+v", err, back)
	}

	r.Add(Finding{ID: "mail.x", Severity: "critical", Title: "bad"})
	if r.Write(&buf) == nil {
		t.Fatal("unknown severity must be rejected")
	}
}
