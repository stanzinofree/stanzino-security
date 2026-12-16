package checks

import (
	"context"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// ReceivedChain analyses the Received header chain for timing anomalies.
// Offline by design: hop IPs are personal data and never leave the machine.
func ReceivedChain(_ context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "received", Refs: []string{"RFC 5321 §4.4"}, Name: "Received Chain", Status: report.SeverityInfo}

	if len(msg.Received) == 0 {
		res.Summary = "no Received headers"
		res.Findings = append(res.Findings, report.Finding{
			ID:       "no-received-headers",
			Severity: report.SeverityWarn,
			Title:    "No Received headers: the message path cannot be traced",
			Detail:   "Direct submissions or stripped headers — cannot trace path.",
		})
		res.Status = report.SeverityWarn
		return res
	}

	hops := annotateHops(msg.Received)
	res.Facts = append(res.Facts, report.Fact{
		Label: "Hops", Value: fmt.Sprintf("%d", len(hops)), Kind: "txt",
	})

	worst := report.SeverityPass
	checkChainOrder(&res, hops, &worst)
	checkChainDuration(&res, hops, &worst)

	res.Status = worst
	switch worst {
	case report.SeverityPass:
		res.Summary = fmt.Sprintf("chain looks coherent (%d hops)", len(hops))
	case report.SeverityWarn:
		res.Summary = "chain anomalies detected"
	case report.SeverityFail:
		res.Summary = "chain integrity issues"
	}
	return res
}

type hop struct {
	idx   int
	from  string
	by    string
	ip    net.IP
	when  time.Time
	whenS string
}

func annotateHops(received []eml.ReceivedHop) []hop {
	out := make([]hop, 0, len(received))
	for i, r := range received {
		h := hop{
			idx:  i,
			from: r.From,
			by:   r.By,
			ip:   r.IP,
		}
		if ts, ok := extractReceivedTimestamp(r.Raw); ok {
			h.when = ts
			h.whenS = ts.Format("2006-01-02 15:04:05Z07")
		}
		out = append(out, h)
	}
	return out
}

func extractReceivedTimestamp(raw string) (time.Time, bool) {
	semi := strings.LastIndex(raw, ";")
	if semi < 0 {
		return time.Time{}, false
	}
	tail := strings.TrimSpace(raw[semi+1:])
	tail = strings.TrimSpace(strings.ReplaceAll(tail, "\r", ""))
	tail = strings.ReplaceAll(tail, "\n", " ")
	tail = strings.Join(strings.Fields(tail), " ")
	if t, err := mail.ParseDate(tail); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func checkChainOrder(res *report.CheckResult, hops []hop, worst *report.Severity) {
	// Header order: hops[0] is the most recent (added by the receiving MTA).
	// Timestamps SHOULD decrease as the index increases.
	var prev time.Time
	for i, h := range hops {
		if h.when.IsZero() {
			continue
		}
		if !prev.IsZero() && h.when.After(prev.Add(2*time.Minute)) {
			res.Findings = append(res.Findings, report.Finding{
				ID:          "hop-out-of-order",
				Severity:    report.SeverityWarn,
				Title:       fmt.Sprintf("Possible forged headers: Received hop #%d timestamp is later than the next-newer hop", i+1),
				Detail:      fmt.Sprintf("hop[%d]=%s vs hop[%d]=%s — should decrease toward the origin.", i, h.whenS, i-1, prev.Format(time.RFC3339)),
				Remediation: "Possible clock skew between MTAs; if the gap is large, investigate for header forgery.",
			})
			*worst = worse(*worst, report.SeverityWarn)
		}
		prev = h.when
	}
}

func checkChainDuration(res *report.CheckResult, hops []hop, worst *report.Severity) {
	var first, last time.Time
	for _, h := range hops {
		if h.when.IsZero() {
			continue
		}
		if first.IsZero() || h.when.Before(first) {
			first = h.when
		}
		if h.when.After(last) {
			last = h.when
		}
	}
	if first.IsZero() || last.IsZero() {
		return
	}
	duration := last.Sub(first)
	res.Facts = append(res.Facts, report.Fact{
		Label: "Transit time", Value: humanDuration(duration), Kind: "txt",
	})
	if duration > 24*time.Hour {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "long-transit",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("Long transit time: %s between earliest and latest Received timestamp", humanDuration(duration)),
			Detail:   "Mail typically transits in seconds. Multi-hour or multi-day delays can indicate forwarding loops, queue retries, or replayed messages.",
		})
	}
	if duration < 0 {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "negative-transit",
			Severity: report.SeverityWarn,
			Title:    "Possible forged headers: negative transit time across the chain",
			Detail:   "The earliest Received timestamp is later than the latest. Implies header forgery or severe clock skew.",
		})
		*worst = worse(*worst, report.SeverityWarn)
	}
}

func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
}
