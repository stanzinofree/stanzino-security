package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// DNSCoherence verifica che il dominio e i suoi MX abbiano destinazioni DNS utilizzabili.
func DNSCoherence(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{Name: "DNS / Coherence", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Domain", Value: domain, Kind: "dns"})

	mxs, err := r.MX(ctx, domain)
	if err != nil {
		res.Summary = "MX lookup non disponibile"
		res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityInfo, Title: "Coerenza DNS non verificabile", Detail: err.Error()})
		return res
	}
	if len(mxs) == 0 || IsNullMX(mxs) {
		res.Summary = "no MX to verify"
		return res
	}

	broken := 0
	for _, mx := range mxs {
		host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		a, _ := r.A(ctx, host)
		aaaa, _ := r.AAAA(ctx, host)
		cname, _ := r.CNAME(ctx, host)
		addresses := len(a) + len(aaaa)
		value := fmt.Sprintf("%d %s → %d indirizzi", mx.Pref, host, addresses)
		if cname != "" {
			value += "; CNAME=" + cname
			res.Status = worse(res.Status, report.SeverityWarn)
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityWarn, Title: "MX target configurato come CNAME: " + host, Detail: "Un MX dovrebbe puntare direttamente a un hostname con A/AAAA; gli alias possono creare problemi di consegna e validazione.", Remediation: "Punta il record MX a un hostname canonico con record A/AAAA propri."})
		}
		res.Records = append(res.Records, value)
		if addresses == 0 {
			broken++
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityFail, Title: "MX senza destinazione A/AAAA: " + host, Detail: "Il server MX non risolve su IPv4 o IPv6; la ricezione può fallire.", Remediation: "Pubblica almeno un record A o AAAA valido per l'hostname MX oppure correggi il record MX."})
		}
	}
	if broken > 0 {
		res.Status = report.SeverityFail
		res.Summary = fmt.Sprintf("%d/%d MX senza indirizzo utilizzabile", broken, len(mxs))
	} else {
		if res.Status < report.SeverityWarn {
			res.Status = report.SeverityPass
		}
		res.Summary = fmt.Sprintf("%d MX con destinazione DNS verificabile", len(mxs))
		if res.Status == report.SeverityPass {
			res.Findings = append(res.Findings, report.Finding{Severity: report.SeverityPass, Title: "MX coerenti con A/AAAA"})
		}
	}
	return res
}
