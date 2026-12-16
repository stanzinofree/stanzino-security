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
	res := report.CheckResult{ID: "dkim", Refs: []string{"RFC 6376", "RFC 8301", "RFC 8463"}, Name: "DKIM", Status: report.SeverityInfo}
	up := ParseUpstream(msg)

	if up.DKIM != "" {
		res.Status = VerdictToSeverity(up.DKIM)
		res.Summary = "upstream verdict: " + up.DKIM
		res.Findings = append(res.Findings, report.Finding{
			ID:       "upstream-verdict",
			Severity: res.Status,
			Title:    "Receiving server reports DKIM=" + up.DKIM,
			Detail:   "Verdict from the receiving mail server (Authentication-Results header).",
		})
	}

	if d := msg.FromDomain(); d != "" {
		res.Facts = append(res.Facts, report.Fact{Label: "From Domain", Value: d, Kind: "from"})
	}

	if len(msg.DKIMHeaders) == 0 {
		res.Status = report.SeverityFail
		res.Summary = "no DKIM-Signature header"
		res.Findings = append(res.Findings, report.Finding{
			ID:          "missing",
			Severity:    report.SeverityFail,
			Title:       "No DKIM signature: the sender and content cannot be verified",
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
			ID:       "signature",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("DKIM signature d=%s s=%s a=%s", d, s, a),
		})
		if d == "" || s == "" || a == "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID:       "missing-tags",
				Severity: report.SeverityWarn,
				Title:    "DKIM signature lacks required fields: it cannot be verified",
				Detail:   "d=, s= and a= are required to identify the signing domain, selector and algorithm.",
			})
		}

		if strings.Contains(strings.ToLower(a), "rsa-sha1") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID: "rsa-sha1", Severity: report.SeverityWarn, Title: "DKIM uses the weak rsa-sha1 algorithm: signatures may be rejected or forged",
				Remediation: "Switch to rsa-sha256 (a=rsa-sha256) with 2048-bit key.",
			})
		} else if a != "" && !strings.Contains(strings.ToLower(a), "sha256") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID:       "not-sha256",
				Severity: report.SeverityWarn,
				Title:    "DKIM algorithm is not SHA-256: signatures may be rejected",
				Detail:   "Prefer rsa-sha256 or ed25519-sha256 for new signatures.",
			})
		}
		if h == "" || !containsHeaderToken(h, "from") {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID:       "from-not-signed",
				Severity: report.SeverityWarn,
				Title:    "DKIM signature does not cover From: the visible sender is not protected",
				Detail:   "The From header should be included in h= to bind the visible sender identity.",
			})
		}
		if fields["l"] != "" {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID:          "body-length-limit",
				Severity:    report.SeverityWarn,
				Title:       "DKIM signs only part of the body (l=): content can be appended unsigned",
				Detail:      "Content appended after the signed body length can remain unauthenticated.",
				Remediation: "Avoid l= unless partial-body signing is explicitly required.",
			})
		}
		if d != "" && s != "" {
			key, err := r.TXT(ctx, s+"._domainkey."+d)
			if err != nil {
				res.Findings = append(res.Findings, report.Finding{ID: "selector-lookup-error", Severity: report.SeverityInfo, Title: "DKIM selector lookup unavailable", Detail: err.Error()})
			} else {
				for _, issue := range dkimKeyIssues(key) {
					res.Status = worse(res.Status, issue.severity)
					res.Findings = append(res.Findings, report.Finding{ID: issue.id, Severity: issue.severity, Title: issue.title, Detail: issue.detail})
				}
			}
		}
	}

	verifs, err := dkim.Verify(bytes.NewReader(msg.Raw))
	if err != nil {
		res.Findings = append(res.Findings, report.Finding{
			ID: "local-verify-error", Severity: report.SeverityInfo, Title: "Local DKIM verification error",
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
				ID:       "verified",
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
				ID:          "verify-failed",
				Severity:    sev,
				Title:       fmt.Sprintf("Local DKIM verification failed (d=%s): the message may have been altered or forged", v.Domain),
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

// dkimKeyIssue is one problem with a published DKIM selector key.
type dkimKeyIssue struct {
	id       string
	severity report.Severity
	title    string
	detail   string
}

func keyIssue(id string, sev report.Severity, title, detail string) []dkimKeyIssue {
	return []dkimKeyIssue{{id: id, severity: sev, title: title, detail: detail}}
}

func dkimKeyIssues(txts []string) []dkimKeyIssue {
	var records []string
	for _, txt := range txts {
		if isDKIMKeyRecord(txt) {
			records = append(records, txt)
		}
	}
	if len(records) == 0 {
		return keyIssue("key-missing", report.SeverityWarn, "DKIM selector key not found: signatures cannot be verified", "no TXT v=DKIM1 record")
	}
	if len(records) > 1 {
		return keyIssue("multiple-key-records", report.SeverityWarn, "Multiple DKIM key records: verification is unreliable", fmt.Sprintf("found %d TXT v=DKIM1 records", len(records)))
	}
	tags := parseTagValue(records[0])
	keyType := strings.ToLower(tags["k"])
	if keyType == "" {
		keyType = "rsa"
	}
	pub := strings.TrimSpace(tags["p"])
	if pub == "" {
		return keyIssue("key-revoked", report.SeverityWarn, "DKIM selector key is revoked or empty: signatures cannot be verified", "DKIM key revoked or empty (p=)")
	}
	b, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		return keyIssue("key-invalid", report.SeverityWarn, "DKIM selector key is malformed: signatures cannot be verified", "DKIM key is not valid Base64")
	}
	switch keyType {
	case "rsa":
		key, err := x509.ParsePKIXPublicKey(b)
		if err != nil {
			if key, pkcs1Err := x509.ParsePKCS1PublicKey(b); pkcs1Err == nil {
				return rsaKeyIssue(key)
			}
			return keyIssue("key-invalid", report.SeverityWarn, "DKIM selector key is malformed: signatures cannot be verified", "DKIM RSA key cannot be parsed")
		}
		return rsaKeyIssue(key)
	case "ed25519":
		if len(b) != 32 {
			return keyIssue("key-invalid", report.SeverityWarn, "DKIM selector key is malformed: signatures cannot be verified", "DKIM Ed25519 key has an invalid length")
		}
	default:
		return keyIssue("key-type-unsupported", report.SeverityWarn, "DKIM key type is not supported: signatures may not verify", "unsupported DKIM key type: "+keyType)
	}
	return nil
}

func rsaKeyIssue(key any) []dkimKeyIssue {
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return keyIssue("key-invalid", report.SeverityWarn, "DKIM selector key is malformed: signatures cannot be verified", "DKIM record does not contain an RSA key")
	}
	bits := rsaKey.Size() * 8
	switch {
	case bits < 1024:
		return keyIssue("key-too-short", report.SeverityFail, "DKIM key is too short: signatures can be forged", fmt.Sprintf("DKIM RSA key is %d bits; keys under 1024 bits are factorable", bits))
	case bits < 2048:
		return keyIssue("key-too-short", report.SeverityLow, "DKIM key is shorter than recommended", fmt.Sprintf("DKIM RSA key is %d bits; 2048 bits is recommended", bits))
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

// isDKIMKeyRecord: v= is optional (RFC 6376 §3.6.1) but must come first if
// present; a record without it is a key record when it carries p=.
func isDKIMKeyRecord(txt string) bool {
	lower := strings.ToLower(strings.TrimSpace(txt))
	if strings.HasPrefix(lower, "v=") {
		return strings.HasPrefix(lower, "v=dkim1")
	}
	for _, tag := range strings.Split(lower, ";") {
		if strings.HasPrefix(strings.TrimSpace(tag), "p=") {
			return true
		}
	}
	return false
}
