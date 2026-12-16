package checks

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func DANE(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dane", Refs: []string{"RFC 7672", "RFC 6698"}, Name: "DANE / TLSA", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "from"})

	mxs, err := r.MX(ctx, domain)
	if err != nil || len(mxs) == 0 || IsNullMX(mxs) {
		res.Summary = "no MX → cannot probe TLSA"
		return res
	}

	totalRecords, matchedHosts := 0, 0
	signedWithoutTLSA := false // an MX zone answered "no TLSA" with DNSSEC: DANE is deployable there
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		qname := "_25._tcp." + host
		records, ad, err := r.TLSA(ctx, qname)
		if err != nil || len(records) == 0 {
			signedWithoutTLSA = signedWithoutTLSA || (err == nil && ad)
			res.Findings = append(res.Findings, report.Finding{ID: "no-tlsa", Severity: report.SeverityInfo, Title: "No TLSA record at " + qname})
			continue
		}
		totalRecords += len(records)
		for _, rec := range records {
			res.Records = append(res.Records, qname+" TLSA: "+formatTLSA(rec))
		}
		if !ad {
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{
				ID: "tlsa-unsigned", Severity: report.SeverityWarn, Title: "TLSA record on " + host + " not DNSSEC-validated: senders will not trust the pin",
				Detail: "The record exists, but the DNS response lacks the AD flag; the pin cannot be considered trustworthy.",
			})
			continue
		}

		state, probeErr := probeSMTPTLS(ctx, host)
		if probeErr != nil {
			res.Status = worse(res.Status, report.SeverityInfo)
			res.Findings = append(res.Findings, report.Finding{
				ID: "probe-failed", Severity: report.SeverityInfo, Title: "TLSA present, but mail server " + host + " could not be reached to verify it",
				Detail: probeErr.Error(),
			})
			continue
		}
		matched := false
		for _, rec := range records {
			if tlsaMatches(rec, state) {
				matched = true
				break
			}
		}
		if matched {
			matchedHosts++
			res.Facts = append(res.Facts, report.Fact{Label: "TLSA " + host, Value: "match live", Kind: "tls", Status: report.SeverityPass})
			res.Findings = append(res.Findings, report.Finding{ID: "tlsa-match", Severity: report.SeverityPass, Title: "TLSA matches the live certificate of " + host})
		} else {
			res.Status = worse(res.Status, report.SeverityFail)
			res.Findings = append(res.Findings, report.Finding{
				ID: "tlsa-mismatch", Severity: report.SeverityFail, Title: "TLSA does not match the live certificate of " + host + ": DANE senders will refuse delivery",
				Remediation: "Update the TLSA record after certificate rotation, or publish the new pin before the change.",
			})
		}
	}

	if totalRecords == 0 {
		res.Summary = "no TLSA records on any MX"
		sev, title := report.SeverityInfo, "DANE not deployed (MX zone not DNSSEC-signed, so DANE is not possible)"
		if signedWithoutTLSA {
			sev, title = report.SeverityLow, "DANE not deployed: senders cannot authenticate the mail server certificate via DNSSEC"
		}
		res.Status = worse(res.Status, sev)
		res.Findings = append(res.Findings, report.Finding{
			ID: "not-deployed", Severity: sev, Title: title,
			Detail:      "TLSA records pin the SMTP server's certificate hashes via DNSSEC.",
			Remediation: "Publish TLSA at _25._tcp.<mx-host> after enabling DNSSEC.",
		})
		return res
	}
	res.Summary = fmt.Sprintf("%d TLSA records, %d MX with live match", totalRecords, matchedHosts)
	if matchedHosts > 0 && res.Status < report.SeverityFail {
		res.Status = worse(res.Status, report.SeverityPass)
	}
	return res
}

func probeSMTPTLS(ctx context.Context, host string) (tls.ConnectionState, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(probeCtx, "tcp", net.JoinHostPort(host, "25"))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return tls.ConnectionState{}, fmt.Errorf("STARTTLS not advertised")
	}
	if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}); err != nil { // #nosec G402 — the certificate is matched against TLSA manually
		return tls.ConnectionState{}, err
	}
	state, ok := c.TLSConnectionState()
	if !ok || len(state.PeerCertificates) == 0 {
		return tls.ConnectionState{}, fmt.Errorf("no peer certificate available")
	}
	return state, nil
}

func tlsaMatches(rec *mdns.TLSA, state tls.ConnectionState) bool {
	if rec == nil || len(state.PeerCertificates) == 0 || (rec.Usage != 2 && rec.Usage != 3) {
		return false
	}
	want, err := hex.DecodeString(strings.ReplaceAll(rec.Certificate, " ", ""))
	if err != nil {
		return false
	}
	for i, cert := range state.PeerCertificates {
		if rec.Usage == 3 && i > 0 {
			break
		}
		data := cert.Raw
		if rec.Selector == 1 {
			data, err = x509.MarshalPKIXPublicKey(cert.PublicKey)
			if err != nil {
				continue
			}
		} else if rec.Selector != 0 {
			continue
		}
		var got []byte
		switch rec.MatchingType {
		case 0:
			got = data
		case 1:
			sum := sha256.Sum256(data)
			got = sum[:]
		case 2:
			sum := sha512.Sum512(data)
			got = sum[:]
		default:
			continue
		}
		if len(got) == len(want) && string(got) == string(want) {
			return true
		}
	}
	return false
}

func formatTLSA(t *mdns.TLSA) string {
	return fmt.Sprintf("%d %d %d %s", t.Usage, t.Selector, t.MatchingType, truncTLSA(t.Certificate))
}

func truncTLSA(s string) string {
	if len(s) > 32 {
		return s[:32] + "…"
	}
	return s
}
