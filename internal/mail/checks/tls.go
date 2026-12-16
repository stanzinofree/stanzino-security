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
	res := report.CheckResult{Name: "MX / STARTTLS", Status: report.SeverityInfo}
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
	if isNullMX(mxs) {
		res.Summary = "null MX (RFC 7505): no SMTP server to probe"
		return res
	}

	anyBad := false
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
		ok, note := probeSTARTTLS(ctx, mx.Host)
		ev := []string{fmt.Sprintf("%s: %s", mx.Host, note)}
		if ok {
			res.Facts = append(res.Facts, report.Fact{Label: "TLS", Value: note, Kind: "tls", Status: report.SeverityPass})
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityPass, Title: "STARTTLS OK on " + mx.Host, Evidence: ev,
			})
		} else {
			anyBad = true
			res.Facts = append(res.Facts, report.Fact{Label: "TLS", Value: note, Kind: "tls", Status: report.SeverityWarn})
			res.Findings = append(res.Findings, report.Finding{
				Severity: report.SeverityWarn, Title: "STARTTLS probe issue on " + mx.Host, Evidence: ev,
				Remediation: "Ensure MX MTA advertises STARTTLS with a valid cert matching the MX hostname.",
			})
		}
	}
	if anyBad {
		res.Status = report.SeverityWarn
	} else {
		res.Status = report.SeverityPass
	}
	return res
}

func probeSTARTTLS(ctx context.Context, host string) (bool, string) {
	addr := net.JoinHostPort(host, "25")
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false, "dial: " + err.Error()
	}
	defer conn.Close()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return false, "smtp: " + err.Error()
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); !ok {
		return false, "no STARTTLS advertised"
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if err := c.StartTLS(cfg); err != nil {
		if strings.Contains(err.Error(), "x509") {
			return false, "STARTTLS cert error: " + err.Error()
		}
		return false, "STARTTLS error: " + err.Error()
	}
	state, ok := c.TLSConnectionState()
	if !ok {
		return true, "STARTTLS established (no state)"
	}
	if len(state.PeerCertificates) == 0 {
		return true, fmt.Sprintf("TLS %s, no peer certificate presented", tlsVersion(state.Version))
	}
	return true, fmt.Sprintf("TLS %s, cert CN=%s", tlsVersion(state.Version), state.PeerCertificates[0].Subject.CommonName)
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
