package checks

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

var reDKIMField = regexp.MustCompile(`(?i)\b([a-z]+)=([^;]+)`)

func DKIM(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{Name: "DKIM", Status: report.SeverityInfo}
	up := ParseUpstream(msg)

	if up.DKIM != "" {
		res.Status = VerdictToSeverity(up.DKIM)
		res.Summary = "upstream verdict: " + up.DKIM
		res.Findings = append(res.Findings, report.Finding{
			Severity: res.Status,
			Title:    "Upstream MTA reports DKIM=" + up.DKIM,
			Detail:   "Verdict from receiving mail server (Authentication-Results header).",
		})
	}

	if d := msg.FromDomain(); d != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: d, Kind: "from"})
	}

	if len(msg.DKIMHeaders) == 0 {
		res.Status = report.SeverityFail
		res.Summary = "no DKIM-Signature header"
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityFail,
			Title:       "DKIM signature missing",
			Detail:      "Without DKIM the message body cannot be cryptographically authenticated; receivers cannot detect tampering or confirm the signing domain.",
			Remediation: "Configure your mail provider (or OpenDKIM/rspamd) to sign outbound with a 2048-bit RSA key. Publish selector._domainkey TXT.",
		})
		return res
	}

	for _, h := range msg.DKIMHeaders {
		fields := parseFields(h)
		res.Records = append(res.Records, h)
		d := fields["d"]
		s := fields["s"]
		a := fields["a"]
		h := strings.ToLower(fields["h"])
		res.Facts = append(res.Facts,
			report.Fact{Label: "DKIM Signing Domain", Value: d, Kind: "dkim"},
			report.Fact{Label: "Selector", Value: s, Kind: "selector"},
			report.Fact{Label: "Algorithm", Value: a, Kind: "algo"},
		)
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("DKIM signature d=%s s=%s a=%s", d, s, a),
		})
		if d == "" || s == "" || a == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityWarn,
				Title:    "DKIM signature has missing required fields",
				Detail:   "d=, s= and a= are required to identify the signing domain, selector and algorithm.",
			})
		}

		if strings.Contains(strings.ToLower(a), "rsa-sha1") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityWarn, Title: "weak DKIM algorithm rsa-sha1",
				Remediation: "Switch to rsa-sha256 (a=rsa-sha256) with 2048-bit key.",
			})
		}
		if a != "" && !strings.Contains(strings.ToLower(a), "sha256") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityWarn,
				Title:    "DKIM algorithm is not SHA-256",
				Detail:   "Prefer rsa-sha256 or ed25519-sha256 for new signatures.",
			})
		}
		if h == "" || !containsHeaderToken(h, "from") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityWarn,
				Title:    "DKIM signature does not cover From",
				Detail:   "The From header should be included in h= to bind the visible sender identity.",
			})
		}
		if fields["l"] != "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				Severity:    report.SeverityWarn,
				Title:       "DKIM uses a partial-body length (l=)",
				Detail:      "Content appended after the signed body length can remain unauthenticated.",
				Remediation: "Avoid l= unless partial-body signing is explicitly required.",
			})
		}
		if d != "" && s != "" {
			key, err := r.TXT(ctx, s+"._domainkey."+d)
			if err != nil {
				res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityInfo, Title: "DKIM selector lookup non disponibile", Detail: err.Error()})
			} else {
				issues := dkimKeyIssues(key)
				for _, issue := range issues {
					res.Status = worse(res.Status, report.SeverityWarn)
					res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "DKIM selector da verificare", Detail: issue})
				}
			}
		}
	}

	verifs, err := dkim.Verify(bytes.NewReader(msg.Raw))
	if err != nil {
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo, Title: "Local DKIM verification error",
			Detail: err.Error() + " — advisory only, upstream verdict authoritative.",
		})
		return res
	}

	pass := 0
	for _, v := range verifs {
		ev := []string{fmt.Sprintf("domain=%s", v.Domain)}
		if v.Err == nil {
			pass++
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityPass,
				Title:    fmt.Sprintf("Local DKIM verify OK (d=%s)", v.Domain),
				Evidence: ev,
			})
		} else {
			sev := report.SeverityInfo
			if up.DKIM == "" {
				// No upstream — we drive status
				sev = report.SeverityFail
				res.Status = worse(res.Status, sev)
			}
			res.Findings = append(res.Findings, report.Finding{
				Severity:    sev,
				Title:       fmt.Sprintf("Local DKIM verify failed (d=%s)", v.Domain),
				Detail:      v.Err.Error() + " — advisory, upstream verdict is authoritative.",
				Remediation: "Check selector DNS + body canonicalization if upstream also reports failure.",
				Evidence:    ev,
			})
		}
	}
	if up.DKIM == "" {
		if pass > 0 {
			res.Status = worse(res.Status, report.SeverityPass)
		} else if res.Status == report.SeverityInfo {
			res.Status = report.SeverityFail
		}
		res.Summary = fmt.Sprintf("%d/%d DKIM signatures valid (local)", pass, len(verifs))
	}
	return res
}

func dkimKeyIssues(txts []string) []string {
	var records []string
	for _, txt := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dkim1") {
			records = append(records, txt)
		}
	}
	if len(records) == 0 {
		return []string{"record TXT v=DKIM1 assente"}
	}
	if len(records) > 1 {
		return []string{fmt.Sprintf("trovati %d record TXT v=DKIM1", len(records))}
	}
	tags := parseTagValue(records[0])
	keyType := strings.ToLower(tags["k"])
	if keyType == "" {
		keyType = "rsa"
	}
	pub := strings.TrimSpace(tags["p"])
	if pub == "" {
		return []string{"chiave DKIM revocata o vuota (p=)"}
	}
	b, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		return []string{"chiave DKIM non è Base64 valida"}
	}
	switch keyType {
	case "rsa":
		key, err := x509.ParsePKIXPublicKey(b)
		if err != nil {
			if key, pkcs1Err := x509.ParsePKCS1PublicKey(b); pkcs1Err == nil {
				return rsaKeyIssue(key)
			}
			return []string{"chiave RSA DKIM non interpretabile"}
		}
		return rsaKeyIssue(key)
	case "ed25519":
		if len(b) != 32 {
			return []string{"chiave Ed25519 DKIM di lunghezza non valida"}
		}
	default:
		return []string{"tipo di chiave DKIM non supportato: " + keyType}
	}
	return nil
}

func rsaKeyIssue(key any) []string {
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return []string{"record DKIM non contiene una chiave RSA"}
	}
	if rsaKey.Size()*8 < 2048 {
		return []string{fmt.Sprintf("chiave RSA DKIM troppo corta: %d bit", rsaKey.Size()*8)}
	}
	return nil
}

func parseFields(h string) map[string]string {
	out := map[string]string{}
	for _, m := range reDKIMField.FindAllStringSubmatch(h, -1) {
		out[strings.ToLower(strings.TrimSpace(m[1]))] = strings.TrimSpace(m[2])
	}
	return out
}

func containsHeaderToken(headers, want string) bool {
	for _, header := range strings.Split(headers, ":") {
		if strings.TrimSpace(header) == want {
			return true
		}
	}
	return false
}
