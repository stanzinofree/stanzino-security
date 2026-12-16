package checks

import (
	"regexp"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// UpstreamVerdict holds what the receiving MTA concluded.
type UpstreamVerdict struct {
	SPF   string // pass|fail|softfail|neutral|permerror|temperror|none|""
	DKIM  string
	DMARC string
	Raw   []string
}

var reMech = regexp.MustCompile(`(?i)(spf|dkim|dmarc)=([a-z]+)`)

func ParseUpstream(msg *eml.Message) UpstreamVerdict {
	u := UpstreamVerdict{Raw: msg.AuthResults}
	for _, h := range msg.AuthResults {
		for _, m := range reMech.FindAllStringSubmatch(h, -1) {
			mech := strings.ToLower(m[1])
			val := strings.ToLower(m[2])
			switch mech {
			case "spf":
				if u.SPF == "" || priority(val) > priority(u.SPF) {
					u.SPF = val
				}
			case "dkim":
				if u.DKIM == "" || priority(val) > priority(u.DKIM) {
					u.DKIM = val
				}
			case "dmarc":
				if u.DMARC == "" || priority(val) > priority(u.DMARC) {
					u.DMARC = val
				}
			}
		}
	}
	return u
}

func priority(v string) int {
	switch v {
	case "pass":
		return 3
	case "fail", "permerror":
		return 2
	case "softfail", "temperror", "neutral":
		return 1
	}
	return 0
}

func VerdictToSeverity(v string) report.Severity {
	switch v {
	case "pass":
		return report.SeverityPass
	case "fail", "permerror":
		return report.SeverityFail
	case "softfail", "temperror", "neutral":
		return report.SeverityWarn
	case "none", "":
		return report.SeverityInfo
	}
	return report.SeverityInfo
}
