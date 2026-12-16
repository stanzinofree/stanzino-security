// Package mail runs the email checks ported from MailChecker and converts
// their results to the shared finding contract.
package mail

import (
	"context"
	"errors"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail/checks"
	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

type Options struct {
	Domain  string // checked domain; with an .eml it overrides the From domain
	EML     []byte // optional raw message: enables message-level checks
	Online  bool   // allow third-party lookups (CT logs, RDAP, DNSBL)
	Timeout time.Duration
	DNSMode dns.Mode
}

type check func(context.Context) report.CheckResult

// Run executes every applicable check and returns one report.
func Run(opts Options) (*finding.Report, error) {
	msg, err := message(opts)
	if err != nil {
		return nil, err
	}
	domain := msg.FromDomain()
	if domain == "" {
		return nil, errors.New("no domain: pass one or an .eml with a From address")
	}

	// ponytail: global 60s budget like MailChecker; per-check budgets if one slow check starves the rest
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resolver := dns.NewWithMode(opts.Timeout, opts.DNSMode)
	mxs, _ := resolver.MX(ctx, domain) // lookup errors surface in the MX checks themselves
	rpt := finding.New("mail", domain)
	for _, c := range plan(resolver, msg, opts, checks.IsNullMX(mxs)) {
		for _, f := range convert(c(ctx)) {
			rpt.Add(f)
		}
	}
	sort.Slice(rpt.Findings, func(i, j int) bool { return rpt.Findings[i].ID < rpt.Findings[j].ID })
	return rpt, nil
}

func message(opts Options) (*eml.Message, error) {
	msg := &eml.Message{Headers: mail.Header{}}
	if len(opts.EML) > 0 {
		parsed, err := eml.Parse(opts.EML)
		if err != nil {
			return nil, err
		}
		msg = parsed
	}
	if d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(opts.Domain)), "."); d != "" {
		msg.From = &mail.Address{Address: "postmaster@" + d}
	}
	return msg, nil
}

// plan lists the checks for this run. Domain checks always run; message
// checks need an .eml; third-party lookups need opts.Online. A null MX
// domain (RFC 7505) receives no mail: inbound transport checks would only
// report the absence of things it must not have.
func plan(r *dns.Resolver, msg *eml.Message, opts Options, nullMX bool) []check {
	withR := func(f func(context.Context, *dns.Resolver, *eml.Message) report.CheckResult) check {
		return func(ctx context.Context) report.CheckResult { return f(ctx, r, msg) }
	}
	noR := func(f func(context.Context, *eml.Message) report.CheckResult) check {
		return func(ctx context.Context) report.CheckResult { return f(ctx, msg) }
	}

	list := []check{
		withR(checks.SPF), withR(checks.DMARC), withR(checks.BIMI), withR(checks.DNSSEC),
		noR(checks.CAA), withR(checks.MXPosture),
	}
	if !nullMX {
		list = append(list, withR(checks.MTASTS), withR(checks.TLSRPT), withR(checks.TLS),
			withR(checks.DANE), withR(checks.DNSCoherence))
	}
	hasMessage := len(opts.EML) > 0
	if hasMessage {
		list = append(list,
			noR(checks.AuthResults), withR(checks.DKIM), noR(checks.ARC), withR(checks.ReverseDNS),
			withR(checks.HeaderForensics), noR(checks.DKIMBody), noR(checks.IDN), noR(checks.ReceivedChain))
	}
	if opts.Online {
		list = append(list, noR(checks.CTLog), noR(checks.DomainAge))
		if hasMessage {
			list = append(list, noR(checks.DNSBL), noR(checks.URLReputation))
		}
	}
	return list
}
