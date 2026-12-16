package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// Mode controls the resolution strategy.
type Mode int

const (
	ModeAuto Mode = iota // UDP → system → DoH
	ModeUDP              // UDP only (miekg)
	ModeDoH              // DoH only (bypass corporate DNS completely)
)

type Resolver struct {
	Servers []string
	Timeout time.Duration
	Mode    Mode
	client  *mdns.Client
	sys     *net.Resolver
	doh     *DoHResolver
}

func New(timeout time.Duration) *Resolver {
	return NewWithMode(timeout, ModeAuto)
}

func NewWithMode(timeout time.Duration, mode Mode) *Resolver {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	return &Resolver{
		Servers: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
		Timeout: timeout,
		Mode:    mode,
		client:  &mdns.Client{Timeout: timeout},
		sys:     net.DefaultResolver,
		doh:     NewDoH(timeout),
	}
}

func (r *Resolver) query(ctx context.Context, name string, qtype uint16) (*mdns.Msg, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	m.RecursionDesired = true

	var lastErr error
	for _, srv := range r.Servers {
		resp, _, err := r.client.ExchangeContext(ctx, m, srv)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("dns query %s %s: %w", name, mdns.TypeToString[qtype], lastErr)
}

func (r *Resolver) TXT(ctx context.Context, name string) ([]string, error) {
	// Mode == DoH: go straight to DoH.
	if r.Mode == ModeDoH {
		return r.doh.TXT(ctx, name)
	}

	var firstErr error
	if r.Mode != ModeUDP {
		if resp, err := r.query(ctx, name, mdns.TypeTXT); err == nil {
			if resp.Rcode == mdns.RcodeNameError {
				return nil, nil
			}
			var out []string
			for _, a := range resp.Answer {
				if t, ok := a.(*mdns.TXT); ok {
					out = append(out, strings.Join(t.Txt, ""))
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		} else {
			firstErr = err
		}
	}

	if r.Mode == ModeUDP {
		return nil, firstErr
	}

	// System resolver fallback.
	sysCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	if out, serr := r.sys.LookupTXT(sysCtx, name); serr == nil && len(out) > 0 {
		return out, nil
	} else if firstErr == nil {
		firstErr = serr
	}

	// DoH last-chance fallback.
	if out, derr := r.doh.TXT(ctx, name); derr == nil {
		return out, nil
	} else if firstErr == nil {
		firstErr = derr
	}

	return nil, firstErr
}

func (r *Resolver) MX(ctx context.Context, name string) ([]*net.MX, error) {
	if r.Mode == ModeDoH {
		return r.doh.MX(ctx, name)
	}

	var firstErr error
	if r.Mode != ModeUDP {
		if resp, err := r.query(ctx, name, mdns.TypeMX); err == nil {
			var out []*net.MX
			for _, a := range resp.Answer {
				if m, ok := a.(*mdns.MX); ok {
					out = append(out, &net.MX{Host: strings.TrimSuffix(m.Mx, "."), Pref: m.Preference})
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		} else {
			firstErr = err
		}
	}

	if r.Mode == ModeUDP {
		return nil, firstErr
	}

	sysCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	if out, serr := r.sys.LookupMX(sysCtx, name); serr == nil && len(out) > 0 {
		return out, nil
	} else if firstErr == nil {
		firstErr = serr
	}

	if out, derr := r.doh.MX(ctx, name); derr == nil {
		return out, nil
	} else if firstErr == nil {
		firstErr = derr
	}

	return nil, firstErr
}

func (r *Resolver) A(ctx context.Context, name string) ([]net.IP, error) {
	if r.Mode == ModeDoH {
		return r.doh.A(ctx, name)
	}

	resp, err := r.query(ctx, name, mdns.TypeA)
	if err == nil {
		var out []net.IP
		for _, a := range resp.Answer {
			if rr, ok := a.(*mdns.A); ok {
				out = append(out, rr.A)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}

	if r.Mode == ModeUDP {
		return nil, err
	}

	if out, derr := r.doh.A(ctx, name); derr == nil {
		return out, nil
	}
	return nil, err
}

// AAAA restituisce gli indirizzi IPv6 pubblicati per il nome.
func (r *Resolver) AAAA(ctx context.Context, name string) ([]net.IP, error) {
	if r.Mode == ModeDoH {
		return r.doh.AAAA(ctx, name)
	}
	resp, err := r.query(ctx, name, mdns.TypeAAAA)
	if err == nil {
		var out []net.IP
		for _, a := range resp.Answer {
			if rr, ok := a.(*mdns.AAAA); ok {
				out = append(out, rr.AAAA)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	if r.Mode == ModeUDP {
		return nil, err
	}
	if out, derr := r.doh.AAAA(ctx, name); derr == nil {
		return out, nil
	}
	return nil, err
}

func (r *Resolver) CNAME(ctx context.Context, name string) (string, error) {
	if r.Mode == ModeDoH {
		return r.doh.CNAME(ctx, name)
	}
	resp, err := r.query(ctx, name, mdns.TypeCNAME)
	if err != nil {
		return "", err
	}
	for _, a := range resp.Answer {
		if c, ok := a.(*mdns.CNAME); ok {
			return strings.TrimSuffix(c.Target, "."), nil
		}
	}
	return "", nil
}

// NS restituisce i nameserver autoritativi pubblicati per un nome.
func (r *Resolver) NS(ctx context.Context, name string) ([]string, error) {
	if r.Mode == ModeDoH {
		return r.doh.NS(ctx, name)
	}
	resp, err := r.query(ctx, name, mdns.TypeNS)
	if err == nil {
		var out []string
		for _, a := range resp.Answer {
			if ns, ok := a.(*mdns.NS); ok {
				out = append(out, strings.TrimSuffix(ns.Ns, "."))
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	if r.Mode == ModeUDP {
		return nil, err
	}
	return r.doh.NS(ctx, name)
}

// AuthoritativeExists verifica A/AAAA/CNAME interrogando direttamente i NS.
// È intenzionalmente limitato a una presenza DNS, non a una scansione di porte.
func (r *Resolver) AuthoritativeExists(ctx context.Context, zone, name string) (bool, error) {
	nameservers, err := r.NS(ctx, zone)
	if err != nil || len(nameservers) == 0 {
		return false, err
	}
	var lastErr error
	client := &mdns.Client{Timeout: r.Timeout}
	for _, server := range nameservers {
		ips, err := r.A(ctx, server)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range ips {
			for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeCNAME} {
				m := new(mdns.Msg)
				m.SetQuestion(mdns.Fqdn(name), qtype)
				m.RecursionDesired = false
				resp, _, err := client.ExchangeContext(ctx, m, net.JoinHostPort(ip.String(), "53"))
				if err != nil {
					lastErr = err
					continue
				}
				if resp.Rcode == mdns.RcodeNameError {
					return false, nil
				}
				if resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0 {
					return true, nil
				}
			}
		}
	}
	return false, lastErr
}

// TLSA restituisce i record TLSA e il flag DNSSEC AD della risposta.
func (r *Resolver) TLSA(ctx context.Context, name string) ([]*mdns.TLSA, bool, error) {
	if r.Mode == ModeDoH {
		return r.doh.TLSA(ctx, name)
	}
	resp, err := r.queryDNSSEC(ctx, name, mdns.TypeTLSA)
	if err == nil {
		var out []*mdns.TLSA
		for _, a := range resp.Answer {
			if t, ok := a.(*mdns.TLSA); ok {
				out = append(out, t)
			}
		}
		return out, resp.AuthenticatedData, nil
	}
	if r.Mode == ModeUDP {
		return nil, false, err
	}
	return r.doh.TLSA(ctx, name)
}

// DNSSEC queries SOA + DNSKEY for the zone, returning whether a validating
// resolver set the AD bit and whether the zone is signed (DNSKEY present).
// Honors the configured Mode (UDP / system / DoH).
func (r *Resolver) DNSSEC(ctx context.Context, name string) (ad, hasDNSKEY bool, err error) {
	if r.Mode == ModeDoH {
		return r.doh.DNSSEC(ctx, name)
	}

	soa, err := r.queryDNSSEC(ctx, name, mdns.TypeSOA)
	if err != nil || soa == nil {
		if r.Mode == ModeUDP {
			return false, false, err
		}
		// Fallback to DoH.
		return r.doh.DNSSEC(ctx, name)
	}
	ad = soa.AuthenticatedData
	key, kerr := r.queryDNSSEC(ctx, name, mdns.TypeDNSKEY)
	if kerr == nil && key != nil {
		for _, a := range key.Answer {
			if _, ok := a.(*mdns.DNSKEY); ok {
				hasDNSKEY = true
				break
			}
		}
	}
	return ad, hasDNSKEY, nil
}

// queryDNSSEC sets DO bit + AD request flag so the upstream resolver returns
// AD when the chain validates.
func (r *Resolver) queryDNSSEC(ctx context.Context, name string, qtype uint16) (*mdns.Msg, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), qtype)
	m.SetEdns0(4096, true)
	m.AuthenticatedData = true
	m.RecursionDesired = true

	var lastErr error
	for _, srv := range r.Servers {
		resp, _, err := r.client.ExchangeContext(ctx, m, srv)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (r *Resolver) PTR(ctx context.Context, ip net.IP) ([]string, error) {
	if r.Mode == ModeDoH {
		return r.doh.PTR(ctx, ip)
	}

	name, err := mdns.ReverseAddr(ip.String())
	if err != nil {
		return nil, err
	}
	resp, qerr := r.query(ctx, name, mdns.TypePTR)
	if qerr == nil {
		var out []string
		for _, a := range resp.Answer {
			if p, ok := a.(*mdns.PTR); ok {
				out = append(out, strings.TrimSuffix(p.Ptr, "."))
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}

	if r.Mode == ModeUDP {
		return nil, qerr
	}

	sysCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	if out, serr := r.sys.LookupAddr(sysCtx, ip.String()); serr == nil {
		var cleaned []string
		for _, p := range out {
			cleaned = append(cleaned, strings.TrimSuffix(p, "."))
		}
		if len(cleaned) > 0 {
			return cleaned, nil
		}
	}

	if out, derr := r.doh.PTR(ctx, ip); derr == nil {
		return out, nil
	}
	return nil, qerr
}
