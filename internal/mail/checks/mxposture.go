package checks

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

const (
	portDialTimeout = 4 * time.Second
	portReadTimeout = 8 * time.Second
	certWarnDays    = 14
	certInfoDays    = 30
)

var smtpProbePorts = []int{25, 465, 587, 2525}

type portProbe struct {
	Host            string
	Port            int
	Reachable       bool
	Banner          string
	Software        string
	Caps            []string
	TLS             *tlsInfo
	AuthOnPlaintext bool
	STARTTLSAdvert  bool
	Err             string
}

type tlsInfo struct {
	Version    string
	Cipher     string
	SubjectCN  string
	SANs       []string
	ExpiresIn  time.Duration
	NotAfter   time.Time
	HostMatch  bool
	ChainOK    bool
	ChainErr   string
	ChainDepth int
	HasCT      bool
}

func MXPosture(ctx context.Context, r *dns.Resolver, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{Name: "MX Posture", Status: report.SeverityInfo}
	domain := msg.FromDomain()
	if domain == "" {
		return res
	}

	mxs, err := r.MX(ctx, domain)
	if err != nil || len(mxs) == 0 {
		res.Status = report.SeverityWarn
		res.Summary = "no MX records"
		return res
	}

	// Detect RFC 7505 null MX ("0 .") — domain advertises that it accepts no mail.
	if IsNullMX(mxs) {
		res.Status = report.SeverityInfo
		res.Summary = "null MX (RFC 7505) — domain accepts no inbound mail"
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo,
			Title:    "Null MX advertised",
			Detail:   "Domain explicitly declares it does not accept mail. Server-posture probe skipped.",
		})
		return res
	}

	providers := map[string][]string{}
	for _, mx := range mxs {
		host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		provider := org(host)
		if provider == "" {
			provider = host
		}
		providers[provider] = append(providers[provider], host)
	}
	res.Facts = append(res.Facts, report.Fact{Label: "MX provider groups", Value: fmt.Sprintf("%d", len(providers)), Kind: "mx"})
	if len(mxs) > 1 && len(providers) == 1 {
		res.Status = report.SeverityWarn
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityWarn,
			Title:       "MX concentrati su un solo provider",
			Detail:      "I record MX sono ridondanti come hostname ma condividono lo stesso dominio organizzativo; un incidente sul provider può interrompere tutta la ricezione.",
			Remediation: "Valuta un secondo provider indipendente solo se il modello operativo lo richiede.",
		})
	} else if len(providers) > 1 {
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo,
			Title:    "MX distribuiti su più provider",
			Detail:   fmt.Sprintf("Rilevati %d domini organizzativi nei target MX; la ridondanza tra provider è presente ma va verificata contrattualmente.", len(providers)),
		})
	}

	probes := probeAllMX(ctx, mxs)

	worst := res.Status
	anyReachable := false
	byHost := map[string][]portProbe{}
	for _, p := range probes {
		if p.Reachable {
			anyReachable = true
		}
		byHost[p.Host] = append(byHost[p.Host], p)
	}
	if !anyReachable {
		res.Status = report.SeverityWarn
		res.Summary = "no MX port reachable"
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityWarn,
			Title:    "All probed MX ports unreachable",
			Detail:   "TCP connect failed on 25/465/587/2525 across all MX hosts. Likely transient network or firewall.",
		})
		return res
	}
	if worst == report.SeverityInfo {
		worst = report.SeverityPass
	}

	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		if cname, cerr := r.CNAME(ctx, host); cerr == nil && cname != "" {
			res.Findings = append(res.Findings, report.Finding{
				Severity:    report.SeverityWarn,
				Title:       "MX target is a CNAME: " + host,
				Detail:      "MX records should point directly to mail hostnames, not aliases.",
				Remediation: "Publish the final mail hostname directly in the MX record.",
			})
			worst = report.SeverityWarn
		}
		res.Facts = append(res.Facts, report.Fact{
			Label: "MX",
			Value: fmt.Sprintf("%d %s", mx.Pref, host),
			Kind:  "mx",
		})
		hostProbes := byHost[host]
		reachablePorts := []string{}
		for _, p := range hostProbes {
			if p.Reachable {
				reachablePorts = append(reachablePorts, fmt.Sprintf("%d", p.Port))
			}
		}
		if len(reachablePorts) > 0 {
			res.Facts = append(res.Facts, report.Fact{
				Label: host + " ports",
				Value: strings.Join(reachablePorts, "/"),
				Kind:  "tls",
			})
		}

		for _, p := range hostProbes {
			if !p.Reachable {
				continue
			}
			sev := analyzeProbe(&res, p)
			if sev > worst {
				worst = sev
			}
		}
	}

	res.Status = worst
	switch worst {
	case report.SeverityPass:
		res.Summary = "MX posture clean"
	case report.SeverityWarn:
		res.Summary = "MX posture issues found"
	case report.SeverityFail:
		res.Summary = "MX posture critical issues"
	}
	return res
}

// probeAllMX scans configured ports across all MX hosts in parallel.
func probeAllMX(ctx context.Context, mxs []*net.MX) []portProbe {
	type job struct {
		host string
		port int
	}
	var jobs []job
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		if host == "" {
			continue
		}
		for _, p := range smtpProbePorts {
			jobs = append(jobs, job{host, p})
		}
	}

	probes := make([]portProbe, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			probes[i] = scanPort(ctx, j.host, j.port)
		}(i, j)
	}
	wg.Wait()
	return probes
}

func analyzeProbe(res *report.CheckResult, p portProbe) report.Severity {
	worst := report.SeverityPass
	prefix := fmt.Sprintf("%s:%d", p.Host, p.Port)

	bannerEv := []string{p.Banner}
	if p.Software != "" {
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("%s — software: %s", prefix, p.Software),
			Evidence: bannerEv,
		})
	} else if p.Banner != "" {
		res.Findings = append(res.Findings, report.Finding{
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("%s — banner captured", prefix),
			Detail:   "No known software fingerprint matched.",
			Evidence: bannerEv,
		})
	}

	if p.Port == 25 && !p.STARTTLSAdvert {
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityWarn,
			Title:       prefix + " advertises no STARTTLS",
			Detail:      "Inbound mail on :25 will be transmitted in plaintext.",
			Remediation: "Configure STARTTLS on the MTA (Postfix smtpd_tls_security_level=may, etc.).",
		})
		worst = report.SeverityWarn
	}
	if p.AuthOnPlaintext {
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityFail,
			Title:       prefix + " advertises AUTH on plaintext :25",
			Detail:      "AUTH should only be advertised on submission ports (587/465). On :25 with no TLS, credentials would be transmitted in clear.",
			Remediation: "Restrict AUTH to authenticated submission ports (587 with STARTTLS, 465 with implicit TLS); disable AUTH on :25.",
		})
		worst = report.SeverityFail
	}
	if p.Port == 587 && !p.STARTTLSAdvert {
		res.Findings = append(res.Findings, report.Finding{
			Severity:    report.SeverityFail,
			Title:       prefix + " (submission) does not advertise STARTTLS",
			Detail:      "RFC 8314: submission MUST use TLS. Plaintext credentials at risk.",
			Remediation: "Enable STARTTLS or switch clients to :465 (implicit TLS).",
		})
		worst = report.SeverityFail
	}

	if p.TLS == nil {
		return worst
	}
	tlsW := analyzeTLS(res, prefix, p.TLS)
	if tlsW > worst {
		worst = tlsW
	}
	return worst
}
