package checks

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

type rblZone struct {
	Name      string
	Zone      string
	SupportV6 bool
}

// rblZones lists IP DNSBLs to consult. Spamhaus ZEN supports IPv6 since
// 2018; the others remain IPv4-only as of this writing.
var rblZones = []rblZone{
	{"Spamhaus ZEN", "zen.spamhaus.org", true},
	{"SpamCop", "bl.spamcop.net", false},
	{"Barracuda", "b.barracudacentral.org", false},
	{"SORBS", "dnsbl.sorbs.net", false},
}

var rblServers = []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"}

type rblOutcome struct {
	Zone   string
	Listed bool
	Codes  []string
	Reason string
	Err    error
}

func reverseIPv4(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
}

// reverseIPv6 returns the dotted-nibble reversed form of the address as
// used by ip6.arpa-style DNSBL queries: 32 nibbles, low-order nibble of
// each byte first, traversing the address from the trailing byte back.
func reverseIPv6(ip net.IP) string {
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	if v6.To4() != nil {
		return ""
	}
	buf := make([]byte, 0, 64)
	for i := 15; i >= 0; i-- {
		b := v6[i]
		buf = append(buf, hexNibble(b&0x0f))
		buf = append(buf, '.')
		buf = append(buf, hexNibble(b>>4))
		if i > 0 {
			buf = append(buf, '.')
		}
	}
	return string(buf)
}

func hexNibble(n byte) byte {
	if n < 10 {
		return '0' + n
	}
	return 'a' + (n - 10)
}

func dnsblQuery(ctx context.Context, qname string) rblOutcome {
	client := &mdns.Client{Timeout: 4 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(qname), mdns.TypeA)

	var lastErr error
	for _, srv := range rblServers {
		resp, _, err := client.ExchangeContext(ctx, m, srv)
		if err != nil {
			lastErr = err
			continue
		}
		switch resp.Rcode {
		case mdns.RcodeNameError:
			return rblOutcome{Listed: false}
		case mdns.RcodeSuccess:
			var codes []string
			policy := false
			for _, a := range resp.Answer {
				rr, ok := a.(*mdns.A)
				if !ok {
					continue
				}
				code := rr.A.String()
				codes = append(codes, code)
				// 127.255.255.x are provider policy/error responses (e.g. Spamhaus
				// rejecting public-resolver queries). 127.0.0.1 is used by URIBL/
				// SURBL to indicate "query refused / rate-limited" via public
				// resolvers. Treat as inconclusive, not listed.
				if strings.HasPrefix(code, "127.255.255.") || code == "127.0.0.1" {
					policy = true
				}
			}
			if len(codes) == 0 {
				return rblOutcome{Listed: false}
			}
			reason := ""
			tm := new(mdns.Msg)
			tm.SetQuestion(mdns.Fqdn(qname), mdns.TypeTXT)
			if r2, _, e2 := client.ExchangeContext(ctx, tm, srv); e2 == nil && r2 != nil {
				for _, a := range r2.Answer {
					if t, ok := a.(*mdns.TXT); ok {
						reason = strings.Join(t.Txt, " ")
						break
					}
				}
			}
			if policy {
				return rblOutcome{Err: fmt.Errorf("provider policy response %s: %s", strings.Join(codes, ","), reason)}
			}
			return rblOutcome{Listed: true, Codes: codes, Reason: reason}
		default:
			lastErr = fmt.Errorf("rcode %s", mdns.RcodeToString[resp.Rcode])
		}
	}
	return rblOutcome{Err: lastErr}
}

func DNSBL(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "dnsbl", Refs: []string{"RFC 5782"}, Name: "DNSBL / Reputation", Status: report.SeverityInfo}

	ip := msg.OriginIP()
	if ip == nil {
		res.Summary = "no public origin IP in Received chain"
		res.Findings = append(res.Findings, report.Finding{
			ID:       "no-origin-ip",
			Severity: report.SeverityInfo,
			Title:    "DNSBL skipped",
			Detail:   "Received headers do not expose a non-private origin IP.",
		})
		return res
	}
	res.Facts = append(res.Facts, report.Fact{Label: "Origin IP", Value: ip.String(), Kind: "ip"})

	isV6 := ip.To4() == nil
	var rev string
	if isV6 {
		rev = reverseIPv6(ip)
	} else {
		rev = reverseIPv4(ip)
	}
	if rev == "" {
		res.Status = report.SeverityInfo
		res.Summary = "could not reverse IP for DNSBL queries"
		return res
	}

	// For IPv6 only the zones that explicitly support it are queried.
	zones := make([]rblZone, 0, len(rblZones))
	for _, z := range rblZones {
		if isV6 && !z.SupportV6 {
			continue
		}
		zones = append(zones, z)
	}
	if len(zones) == 0 {
		res.Status = report.SeverityInfo
		res.Summary = "no DNSBLs in this build cover IPv6"
		return res
	}

	var wg sync.WaitGroup
	out := make([]rblOutcome, len(zones))
	for i, z := range zones {
		wg.Add(1)
		go func(i int, z rblZone) {
			defer wg.Done()
			r := dnsblQuery(ctx, rev+"."+z.Zone)
			r.Zone = z.Name
			out[i] = r
		}(i, z)
	}
	wg.Wait()

	listed := 0
	errs := 0
	for _, o := range out {
		switch {
		case o.Listed:
			listed++
			ev := []string{"return codes: " + strings.Join(o.Codes, ", ")}
			if o.Reason != "" {
				ev = append(ev, "reason: "+o.Reason)
			}
			res.Findings = append(res.Findings, report.Finding{
				ID:          "listed",
				Severity:    report.SeverityFail,
				Title:       "Sending IP is on the " + o.Zone + " blocklist",
				Detail:      "Origin IP is on this DNSBL — receiving MTAs likely reject or quarantine.",
				Remediation: "Remediate the source (compromise/spam) and request delisting via the blocklist provider.",
				Evidence:    ev,
			})
			res.Facts = append(res.Facts, report.Fact{
				Label: o.Zone, Value: "listed", Kind: "ip", Status: report.SeverityFail,
			})
		case o.Err != nil:
			errs++
			res.Findings = append(res.Findings, report.Finding{
				ID:       "inconclusive",
				Severity: report.SeverityInfo,
				Title:    "DNSBL " + o.Zone + ": query inconclusive",
				Detail:   o.Err.Error(),
			})
		default:
			res.Findings = append(res.Findings, report.Finding{
				ID:       "not-listed",
				Severity: report.SeverityPass,
				Title:    "Not listed on " + o.Zone,
			})
			res.Facts = append(res.Facts, report.Fact{
				Label: o.Zone, Value: "clean", Kind: "ip", Status: report.SeverityPass,
			})
		}
	}

	scanned := len(zones)
	clean := scanned - listed - errs
	suffix := ""
	if isV6 {
		suffix = " (IPv6 — only Spamhaus indexes v6 in this list)"
	}
	switch {
	case listed > 0:
		res.Status = report.SeverityFail
		res.Summary = fmt.Sprintf("listed in %d/%d DNSBLs%s", listed, scanned, suffix)
	case clean == scanned:
		res.Status = report.SeverityPass
		res.Summary = fmt.Sprintf("clean across %d DNSBLs%s", scanned, suffix)
	case errs == scanned:
		// No usable signal at all — every provider returned a policy/error
		// response. This is NOT a reputation finding; it's a measurement
		// gap. Do not WARN as if the IP looked suspicious.
		res.Status = report.SeverityInfo
		res.Summary = fmt.Sprintf("no DNSBL signal — %d/%d queries blocked by provider policy%s", errs, scanned, suffix)
		res.Findings = append(res.Findings, report.Finding{
			ID:          "queries-blocked",
			Severity:    report.SeverityInfo,
			Title:       "DNSBL queries blocked by provider policy",
			Detail:      "Spamhaus and similar providers refuse queries from public/open recursive resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9) to prevent abuse. The origin IP may still be clean — we just cannot confirm from here.",
			Remediation: "Run a local recursive resolver (unbound, knot-resolver) and point the scanner at it; or apply for a private rsync feed with the DNSBL provider.",
		})
	default:
		// Mixed: some clean, some inconclusive. Treat as informational —
		// the clean signals are real but the missing ones leave a gap.
		res.Status = report.SeverityInfo
		res.Summary = fmt.Sprintf("%d clean, %d inconclusive%s", clean, errs, suffix)
	}
	return res
}
