package checks

import (
	"bytes"
	"context"
	"fmt"
	"strconv"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// DKIMBody analyses each DKIM-Signature for the `l=` body-length tag.
// `l=` lets a signer cover only the first N bytes of the body. Anything
// appended after that is unsigned and can be tampered with — a known
// replay/append attack vector against forwarded mail (RFC 6376 §3.5).
func DKIMBody(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dkim-body", Refs: []string{"RFC 6376 §3.7", "RFC 6376 §5.4"}, Name: "DKIM Body Coverage", Status: report.SeverityInfo}

	if len(msg.DKIMHeaders) == 0 {
		res.Summary = "no DKIM-Signature headers"
		return res
	}

	// Approximate body length after CRLF normalisation. Exact RFC 6376
	// canonical length depends on canonicalization (simple/relaxed) and
	// trailing-CRLF stripping. We use the parsed-body byte count as a
	// best-effort baseline.
	bodyLen := bodyByteCount(msg.Body)
	res.Facts = append(res.Facts, report.Fact{
		Label: "Body bytes", Value: fmt.Sprintf("%d", bodyLen), Kind: "txt",
	})

	worst := report.SeverityPass
	for i, h := range msg.DKIMHeaders {
		fields := parseFields(h)
		d := fields["d"]
		s := fields["s"]
		idx := fmt.Sprintf("d=%s s=%s", d, s)
		lRaw, hasL := fields["l"]

		switch {
		case !hasL:
			res.Findings = append(res.Findings, report.Finding{
				ID:       "full-body",
				Severity: report.SeverityPass,
				Title:    fmt.Sprintf("DKIM #%d (%s) covers full body (no l= tag)", i+1, idx),
				Detail:   "Default per RFC 6376: signature covers the entire message body.",
			})
			res.Facts = append(res.Facts, report.Fact{
				Label: idx + " l=", Value: "absent (full)", Kind: "algo", Status: report.SeverityPass,
			})
		default:
			n, err := strconv.Atoi(lRaw)
			if err != nil {
				res.Findings = append(res.Findings, report.Finding{
					ID:       "l-malformed",
					Severity: report.SeverityWarn,
					Title:    fmt.Sprintf("DKIM #%d (%s) has malformed l= value %q: the signature may not verify", i+1, idx, lRaw),
				})
				worst = worse(worst, report.SeverityWarn)
				continue
			}
			res.Facts = append(res.Facts, report.Fact{
				Label: idx + " l=", Value: fmt.Sprintf("%d / %d", n, bodyLen),
				Kind: "algo", Status: severityForLValue(n, bodyLen),
			})
			switch {
			case n == 0:
				res.Findings = append(res.Findings, report.Finding{
					ID:          "body-unsigned",
					Severity:    report.SeverityFail,
					Title:       fmt.Sprintf("DKIM #%d (%s) signs zero body bytes (l=0): the body can be replaced", i+1, idx),
					Detail:      "Entire message body is unsigned. An attacker can replace the body without breaking the signature.",
					Remediation: "Remove the l= tag from the signing configuration so the full body is covered.",
				})
				worst = worse(worst, report.SeverityFail)
			case bodyLen > 0 && n < bodyLen-128:
				res.Findings = append(res.Findings, report.Finding{
					ID:          "partial-body",
					Severity:    report.SeverityWarn,
					Title:       fmt.Sprintf("DKIM #%d (%s) only signs first %d/%d body bytes: content can be appended", i+1, idx, n, bodyLen),
					Detail:      "Bytes after the signed prefix can be appended without invalidating the signature (RFC 6376 §3.5).",
					Remediation: "Drop the l= tag unless mailing-list footer rewriting truly requires partial coverage.",
				})
				worst = worse(worst, report.SeverityWarn)
			default:
				res.Findings = append(res.Findings, report.Finding{
					ID:       "body-covered",
					Severity: report.SeverityPass,
					Title:    fmt.Sprintf("DKIM #%d (%s) l=%d covers body within tolerance", i+1, idx, n),
				})
			}
		}
	}

	res.Status = worst
	switch worst {
	case report.SeverityPass:
		res.Summary = "all DKIM signatures cover full body"
	case report.SeverityWarn:
		res.Summary = "partial DKIM body coverage detected"
	case report.SeverityFail:
		res.Summary = "DKIM signature with no body coverage"
	}
	return res
}

func bodyByteCount(body []byte) int {
	// Strip trailing CRLFs to better match RFC 6376 simple canonicalisation.
	b := bytes.TrimRight(body, "\r\n")
	return len(b)
}

func severityForLValue(n, total int) report.Severity {
	switch {
	case n == 0:
		return report.SeverityFail
	case total > 0 && n < total-128:
		return report.SeverityWarn
	}
	return report.SeverityPass
}
