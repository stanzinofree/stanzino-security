package checks

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func inspectTLSState(state tls.ConnectionState, host string) *tlsInfo {
	info := &tlsInfo{
		Version: tlsVersion(state.Version),
		Cipher:  tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) == 0 {
		return info
	}
	cert := state.PeerCertificates[0]
	info.SubjectCN = cert.Subject.CommonName
	info.SANs = cert.DNSNames
	info.NotAfter = cert.NotAfter
	info.ExpiresIn = time.Until(cert.NotAfter)
	info.HostMatch = cert.VerifyHostname(host) == nil
	info.ChainDepth = len(state.PeerCertificates)
	info.HasCT = hasCTExt(cert)

	pool := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Intermediates: pool, DNSName: host}); err == nil {
		info.ChainOK = true
	} else {
		info.ChainErr = err.Error()
	}
	return info
}

func hasCTExt(cert *x509.Certificate) bool {
	// OID 1.3.6.1.4.1.11129.2.4.2 = SignedCertificateTimestampList
	for _, ext := range cert.Extensions {
		if ext.Id.String() == "1.3.6.1.4.1.11129.2.4.2" {
			return true
		}
	}
	return false
}

func analyzeTLS(res *report.CheckResult, prefix string, t *tlsInfo) report.Severity {
	worst := report.SeverityPass
	res.Facts = append(res.Facts, report.Fact{
		Label:  prefix + " TLS",
		Value:  fmt.Sprintf("%s / %s", t.Version, t.Cipher),
		Kind:   "tls",
		Status: tlsSeverity(t),
	})

	if v := analyzeTLSVersion(res, prefix, t.Version); v > worst {
		worst = v
	}
	if v := analyzeCertExpiry(res, prefix, t); v > worst {
		worst = v
	}
	if v := analyzeCertIdentity(res, prefix, t); v > worst {
		worst = v
	}
	return worst
}

func analyzeTLSVersion(res *report.CheckResult, prefix, version string) report.Severity {
	switch version {
	case "1.3":
		res.Findings = append(res.Findings, report.Finding{
			ID:       "tls-1-3",
			Severity: report.SeverityPass,
			Title:    prefix + " negotiates TLS 1.3",
			Detail:   "Modern protocol; no known practical attacks.",
		})
		return report.SeverityPass
	case "1.2":
		res.Findings = append(res.Findings, report.Finding{
			ID:       "tls-1-2",
			Severity: report.SeverityInfo,
			Title:    prefix + " negotiates TLS 1.2",
			Detail:   "Acceptable; consider enabling TLS 1.3 if peer supports it.",
		})
		return report.SeverityPass
	default:
		res.Findings = append(res.Findings, report.Finding{
			ID:          "tls-legacy",
			Severity:    report.SeverityWarn,
			Title:       prefix + " uses outdated TLS " + version + ": encryption is weakened",
			Detail:      "TLS < 1.2 is deprecated and contains known weaknesses.",
			Remediation: "Disable TLS 1.0 / 1.1 in MTA configuration.",
		})
		return report.SeverityWarn
	}
}

func analyzeCertExpiry(res *report.CheckResult, prefix string, t *tlsInfo) report.Severity {
	days := int(t.ExpiresIn.Hours() / 24)
	res.Facts = append(res.Facts, report.Fact{
		Label:  prefix + " cert expires",
		Value:  fmt.Sprintf("%s (%d days)", t.NotAfter.Format("2006-01-02"), days),
		Kind:   "tls",
		Status: certExpirySeverity(days),
	})
	switch {
	case days < 0:
		res.Findings = append(res.Findings, report.Finding{
			ID:          "cert-expired",
			Severity:    report.SeverityFail,
			Title:       prefix + " TLS certificate expired " + fmt.Sprintf("%d days ago", -days) + ": validating senders cannot connect",
			Remediation: "Renew immediately; TLS handshake will fail on validating clients.",
		})
		return report.SeverityFail
	case days < certWarnDays:
		res.Findings = append(res.Findings, report.Finding{
			ID:          "cert-expiring",
			Severity:    report.SeverityWarn,
			Title:       fmt.Sprintf("%s TLS certificate expires in %d days: renewal is urgent", prefix, days),
			Remediation: "Schedule renewal within the next week.",
		})
		return report.SeverityWarn
	case days < certInfoDays:
		res.Findings = append(res.Findings, report.Finding{
			ID:       "cert-expiry-upcoming",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("%s TLS certificate expires in %d days", prefix, days),
		})
	}
	return report.SeverityPass
}

func analyzeCertIdentity(res *report.CheckResult, prefix string, t *tlsInfo) report.Severity {
	worst := report.SeverityPass
	if !t.HostMatch {
		res.Findings = append(res.Findings, report.Finding{
			ID:          "cert-hostname-mismatch",
			Severity:    report.SeverityWarn,
			Title:       prefix + " TLS certificate does not match the server name: senders cannot verify it",
			Detail:      fmt.Sprintf("Cert CN=%q SANs=%v does not match expected MX hostname.", t.SubjectCN, t.SANs),
			Remediation: "Issue a cert covering the MX hostname (preferred) or use MTA-STS to pin valid names.",
		})
		worst = report.SeverityWarn
	}
	if !t.ChainOK {
		res.Findings = append(res.Findings, report.Finding{
			ID:          "cert-chain-invalid",
			Severity:    report.SeverityWarn,
			Title:       prefix + " TLS certificate chain not trusted: senders cannot verify it",
			Detail:      t.ChainErr,
			Remediation: "Ensure intermediates are served (full chain) and root anchors trace to a public CA.",
		})
		if worst < report.SeverityWarn {
			worst = report.SeverityWarn
		}
	}
	if !t.HasCT {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "cert-no-sct",
			Severity: report.SeverityInfo,
			Title:    prefix + " certificate has no Certificate Transparency SCTs",
			Detail:   "CT logs make rogue issuance detectable. Most modern CAs embed SCTs by default.",
		})
	}
	return worst
}

func tlsSeverity(t *tlsInfo) report.Severity {
	if t.Version != "1.2" && t.Version != "1.3" {
		return report.SeverityWarn
	}
	if !t.ChainOK || !t.HostMatch {
		return report.SeverityWarn
	}
	if t.ExpiresIn < certWarnDays*24*time.Hour {
		return report.SeverityWarn
	}
	return report.SeverityPass
}

func certExpirySeverity(days int) report.Severity {
	switch {
	case days < 0:
		return report.SeverityFail
	case days < certWarnDays:
		return report.SeverityWarn
	case days < certInfoDays:
		return report.SeverityInfo
	}
	return report.SeverityPass
}
