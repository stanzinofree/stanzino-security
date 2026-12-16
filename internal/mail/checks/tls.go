package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func TLS(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "starttls", Refs: []string{"RFC 3207", "RFC 8996"}, Name: "MX / STARTTLS", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}

	mxs, err := r.MX(ctx, domain)
	if err != nil {
		res.Status = report.SeverityWarn
		res.Summary = "MX lookup failed: " + err.Error()
		return res
	}
	if len(mxs) == 0 {
		res.Status = report.SeverityWarn
		res.Summary = "no MX records"
		return res
	}
	if IsNullMX(mxs) {
		res.Summary = "null MX (RFC 7505): no SMTP server to probe"
		return res
	}

	worst := report.SeverityPass
	for _, mx := range mxs {
		select {
		case <-ctx.Done():
			res.Status = report.SeverityWarn
			res.Summary = "STARTTLS probes timed out"
			return res
		default:
		}
		res.Records = append(res.Records, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
		res.Facts = append(res.Facts, report.Fact{Label: "MX", Value: fmt.Sprintf("%d %s", mx.Pref, mx.Host), Kind: "mx"})
		outcome, note := probeSTARTTLS(ctx, mx.Host)
		ev := []string{fmt.Sprintf("%s: %s", mx.Host, note)}
		res.Facts = append(res.Facts, report.Fact{Label: "TLS", Value: note, Kind: "tls", Status: outcome.severity})
		finding := report.Finding{
			ID: outcome.id, Severity: outcome.severity, Title: fmt.Sprintf(outcome.title, mx.Host), Evidence: ev,
		}
		if outcome.severity != report.SeverityPass {
			finding.Remediation = "Ensure MX MTA advertises STARTTLS with a valid cert matching the MX hostname."
		}
		res.Findings = append(res.Findings, finding)
		worst = worse(worst, outcome.severity)
	}
	res.Status = worst
	return res
}

// starttlsOutcome classifies one STARTTLS probe; title takes the MX host.
type starttlsOutcome struct {
	id       string
	severity report.Severity
	title    string
}

var (
	starttlsOK          = starttlsOutcome{"starttls-ok", report.SeverityPass, "Mail server %s encrypts incoming mail (STARTTLS)"}
	starttlsUnreachable = starttlsOutcome{"mx-unreachable", report.SeverityWarn, "Mail server %s not reachable on port 25: delivery may fail"}
	starttlsSMTPError   = starttlsOutcome{"smtp-error", report.SeverityWarn, "Mail server %s returned an SMTP error before encryption"}
	starttlsMissing     = starttlsOutcome{"no-starttls", report.SeverityFail, "Mail server %s does not offer encryption: mail arrives in plaintext"}
	starttlsCertInvalid = starttlsOutcome{"cert-invalid", report.SeverityWarn, "Mail server %s presents an untrusted TLS certificate"}
	starttlsFailed      = starttlsOutcome{"starttls-failed", report.SeverityWarn, "Encryption handshake with mail server %s failed"}
)

func probeSTARTTLS(ctx context.Context, host string) (starttlsOutcome, string) {
	addr := net.JoinHostPort(host, "25")
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return starttlsUnreachable, "dial: " + err.Error()
	}
	defer conn.Close()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return starttlsSMTPError, "smtp: " + err.Error()
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); !ok {
		return starttlsMissing, "no STARTTLS advertised"
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if err := c.StartTLS(cfg); err != nil {
		if strings.Contains(err.Error(), "x509") {
			return starttlsCertInvalid, "STARTTLS cert error: " + err.Error()
		}
		return starttlsFailed, "STARTTLS error: " + err.Error()
	}
	state, ok := c.TLSConnectionState()
	if !ok {
		return starttlsOK, "STARTTLS established (no state)"
	}
	if len(state.PeerCertificates) == 0 {
		return starttlsOK, fmt.Sprintf("TLS %s, no peer certificate presented", tlsVersion(state.Version))
	}
	return starttlsOK, fmt.Sprintf("TLS %s, cert CN=%s", tlsVersion(state.Version), state.PeerCertificates[0].Subject.CommonName)
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	}
	return "?"
}
