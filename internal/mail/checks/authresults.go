package checks

import (
	"context"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func AuthResults(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "auth-results", Refs: []string{"RFC 8601"}, Name: "Authentication-Results (upstream)", Status: report.SeverityInfo}
	if len(msg.AuthResults) == 0 {
		res.Summary = "no Authentication-Results header"
		return res
	}
	for _, h := range msg.AuthResults {
		res.Records = append(res.Records, h)
		low := strings.ToLower(h)
		for _, mech := range []string{"spf", "dkim", "dmarc"} {
			if i := strings.Index(low, mech+"="); i >= 0 {
				val := low[i+len(mech)+1:]
				val = strings.SplitN(val, " ", 2)[0]
				val = strings.TrimRight(val, ";,")
				sev := report.SeverityInfo
				switch val {
				case "pass":
					sev = report.SeverityPass
				case "fail", "permerror":
					sev = report.SeverityFail
				case "softfail", "temperror", "neutral":
					sev = report.SeverityWarn
				}
				res.Findings = append(res.Findings, report.Finding{
					ID:       mech + "-verdict",
					Severity: sev,
					Title:    "Receiving server reports " + mech + "=" + val,
				})
				res.Status = worse(res.Status, sev)
			}
		}
	}
	if res.Status == report.SeverityInfo {
		res.Status = report.SeverityPass
	}
	return res
}
