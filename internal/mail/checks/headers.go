package checks

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func HeaderForensics(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "headers", Refs: []string{"RFC 5322"}, Name: "Header Forensics", Status: report.SeverityInfo}

	fromDom := msg.FromDomain()

	checkReplyTo(&res, msg, fromDom)
	checkDisplayName(&res, msg, fromDom)
	checkDateSkew(&res, msg)
	checkMessageID(&res, msg, fromDom)
	checkDKIMKeyStrength(ctx, r, &res, msg)

	if res.Status == report.SeverityInfo {
		res.Status = report.SeverityPass
		res.Summary = "no header anomalies detected"
	} else {
		fails, warns, lows := 0, 0, 0
		for _, f := range res.Findings {
			switch f.Severity {
			case report.SeverityFail:
				fails++
			case report.SeverityWarn:
				warns++
			case report.SeverityLow:
				lows++
			}
		}
		res.Summary = fmt.Sprintf("%d critical, %d warnings, %d low", fails, warns, lows)
	}
	return res
}

func checkReplyTo(res *report.CheckResult, msg *eml.Message, fromDom string) {
	rt := msg.Headers.Get("Reply-To")
	if rt == "" {
		return
	}
	addr, err := mail.ParseAddress(rt)
	if err != nil {
		return
	}
	rtDom := domainOf(addr.Address)
	res.Facts = append(res.Facts, report.Fact{Label: "Reply-To", Value: addr.Address, Kind: "rp"})
	if fromDom == "" || rtDom == "" || rtDom == fromDom || org(rtDom) == org(fromDom) {
		return
	}
	res.Status = worse(res.Status, report.SeverityWarn)
	res.Findings = append(res.Findings, report.Finding{
		ID:          "reply-to-mismatch",
		Severity:    report.SeverityWarn,
		Title:       fmt.Sprintf("Reply-To domain (%s) differs from From (%s): replies may go to someone else", rtDom, fromDom),
		Detail:      "Common phishing pattern: replies are routed to a third-party address while the visible From appears legitimate. Also seen in benign mailing lists with List-* headers.",
		Remediation: "Verify against List-Unsubscribe / List-Id headers; if absent, treat as suspicious.",
	})
}

func checkDisplayName(res *report.CheckResult, msg *eml.Message, fromDom string) {
	if msg.From == nil || msg.From.Name == "" {
		return
	}
	name := msg.From.Name
	res.Facts = append(res.Facts, report.Fact{Label: "Display Name", Value: name, Kind: "from"})

	// Embedded address pattern: "Acme <ceo@example.com>" with name = "ceo@example.com"
	if strings.Contains(name, "@") {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "display-name-address",
			Severity:    report.SeverityWarn,
			Title:       "Display name contains '@' — likely impersonation",
			Detail:      fmt.Sprintf("Display %q masks the real address %s. Many MUAs render only the display name.", name, msg.From.Address),
			Remediation: "Treat as phishing unless sender is verifiably trusted.",
		})
		return
	}

	// Display name looks like a brand keyword while From domain is a freemail/disposable provider.
	freemail := map[string]bool{
		"gmail.com": true, "yahoo.com": true, "outlook.com": true,
		"hotmail.com": true, "live.com": true, "icloud.com": true,
		"aol.com": true, "proton.me": true, "protonmail.com": true,
		"mail.ru": true, "yandex.com": true, "yandex.ru": true,
	}
	brands := []string{"paypal", "apple", "microsoft", "google", "amazon", "bank", "facebook", "instagram", "netflix", "support", "security", "admin", "helpdesk", "customer service"}
	low := strings.ToLower(name)
	if freemail[fromDom] {
		for _, b := range brands {
			if strings.Contains(low, b) && !strings.Contains(fromDom, b) {
				res.Status = worse(res.Status, report.SeverityWarn)
				res.Findings = append(res.Findings, report.Finding{
					ID:          "brand-display-name",
					Severity:    report.SeverityWarn,
					Title:       fmt.Sprintf("Brand-like display name %q from freemail domain %s: likely impersonation", name, fromDom),
					Detail:      "Common phishing pattern: display name impersonates a brand while sending from a free webmail account.",
					Remediation: "Verify the actual From domain matches the claimed brand.",
				})
				break
			}
		}
	}
}

func checkDateSkew(res *report.CheckResult, msg *eml.Message) {
	if msg.Date == "" {
		return
	}
	t, err := mail.ParseDate(msg.Date)
	if err != nil {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "date-unparseable",
			Severity: report.SeverityWarn,
			Title:    "Date header unparseable: possibly crafted by a spam or spoofing tool",
			Detail:   "Got: " + msg.Date,
		})
		return
	}
	skew := time.Since(t)
	switch {
	case skew < -24*time.Hour:
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "date-future",
			Severity: report.SeverityWarn,
			Title:    fmt.Sprintf("Date header is in the future (%s ahead)", (-skew).Truncate(time.Hour)),
			Detail:   "Possible clock skew on sender or spoofed/replayed message.",
		})
	case skew > 365*24*time.Hour:
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "date-old",
			Severity: report.SeverityWarn,
			Title:    fmt.Sprintf("Date header > 1 year old (%s)", skew.Truncate(24*time.Hour)),
			Detail:   "Old message — verify it is not a replayed phishing attempt.",
		})
	}
}

func checkMessageID(res *report.CheckResult, msg *eml.Message, fromDom string) {
	mid := msg.MessageID
	if mid == "" {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "message-id-missing",
			Severity:    report.SeverityWarn,
			Title:       "Message-ID header missing: typical of crude spam or spoofing tools",
			Detail:      "RFC 5322 RECOMMENDS Message-ID. Absence is a hallmark of crude spam/spoof tools.",
			Remediation: "Configure the MTA to add Message-ID on submission.",
		})
		return
	}
	if !strings.HasPrefix(mid, "<") || !strings.HasSuffix(mid, ">") || !strings.Contains(mid, "@") {
		res.Status = worse(res.Status, report.SeverityWarn)
		res.Findings = append(res.Findings, report.Finding{
			ID:       "message-id-malformed",
			Severity: report.SeverityWarn,
			Title:    "Message-ID malformed: typical of crude spam or spoofing tools",
			Detail:   "RFC 5322 syntax is <local@domain>. Got: " + mid,
		})
		return
	}
	at := strings.LastIndex(mid, "@")
	right := strings.TrimSuffix(mid[at+1:], ">")
	right = strings.ToLower(right)
	if fromDom != "" && right != fromDom && org(right) != org(fromDom) {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "message-id-domain-mismatch",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("Message-ID right-hand domain (%s) differs from From (%s)", right, fromDom),
			Detail:   "Often legitimate (relayed via vendor MTA), but worth noting in forensic context.",
		})
	}
}

func checkDKIMKeyStrength(ctx context.Context, r *dns.Resolver, res *report.CheckResult, msg *eml.Message) {
	seen := map[string]bool{}
	for _, h := range msg.DKIMHeaders {
		fields := parseFields(h)
		d := fields["d"]
		s := fields["s"]
		if d == "" || s == "" {
			continue
		}
		key := s + "._domainkey." + d
		if seen[key] {
			continue
		}
		seen[key] = true
		bits, ok := dkimRSABits(ctx, r, key)
		if !ok {
			continue
		}
		sev := report.SeverityPass
		switch {
		case bits < 1024:
			sev = report.SeverityFail
		case bits < 2048:
			sev = report.SeverityLow
		}
		res.Facts = append(res.Facts, report.Fact{
			Label:  fmt.Sprintf("DKIM key %s/%s", d, s),
			Value:  fmt.Sprintf("%d-bit RSA", bits),
			Kind:   "algo",
			Status: sev,
		})
		if sev != report.SeverityPass {
			res.Status = worse(res.Status, sev)
			res.Findings = append(res.Findings, report.Finding{
				ID:          "weak-dkim-key",
				Severity:    sev,
				Title:       fmt.Sprintf("Weak DKIM key on %s/%s: %d-bit, signatures are easier to forge", d, s, bits),
				Detail:      "Modern recommendation: ≥ 2048-bit RSA. Sub-1024-bit keys are factorable on commodity hardware.",
				Remediation: "Rotate selector with a 2048-bit RSA key (or Ed25519); update the DNS TXT and the signing daemon.",
			})
		}
	}
}

func dkimRSABits(ctx context.Context, r *dns.Resolver, name string) (int, bool) {
	txts, err := r.TXT(ctx, name)
	if err != nil || len(txts) == 0 {
		return 0, false
	}
	rec := strings.Join(txts, "")
	idx := strings.Index(rec, "p=")
	if idx < 0 {
		return 0, false
	}
	p := rec[idx+2:]
	if semi := strings.IndexAny(p, ";"); semi >= 0 {
		p = p[:semi]
	}
	p = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, p)
	if p == "" {
		return 0, false
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return 0, false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return 0, false
	}
	if rsaKey, ok := pub.(*rsa.PublicKey); ok {
		return rsaKey.N.BitLen(), true
	}
	return 0, false
}

func domainOf(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(addr[at+1:])
}
