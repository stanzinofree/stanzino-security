package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/textproto"
	"regexp"
	"strings"
	"time"
)

var smtpBanners = []struct {
	Re   *regexp.Regexp
	Name string
}{
	{regexp.MustCompile(`(?i)\bPostfix\b`), "Postfix"},
	{regexp.MustCompile(`(?i)\bExim\b`), "Exim"},
	{regexp.MustCompile(`(?i)\bSendmail\b`), "Sendmail"},
	{regexp.MustCompile(`(?i)\bMicrosoft\b.*ESMTP`), "Microsoft ESMTP"},
	{regexp.MustCompile(`(?i)\bExchange\b`), "Microsoft Exchange"},
	{regexp.MustCompile(`(?i)\bqmail\b`), "qmail"},
	{regexp.MustCompile(`(?i)\bzimbra\b`), "Zimbra"},
	{regexp.MustCompile(`(?i)\bhMailServer\b`), "hMailServer"},
	{regexp.MustCompile(`(?i)\bMailEnable\b`), "MailEnable"},
	{regexp.MustCompile(`(?i)\bdovecot\b`), "Dovecot"},
	{regexp.MustCompile(`(?i)\bmailcow\b`), "mailcow"},
	{regexp.MustCompile(`(?i)\bhaproxy\b`), "HAProxy"},
}

func scanPort(ctx context.Context, host string, port int) portProbe {
	p := portProbe{Host: host, Port: port}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := net.Dialer{Timeout: portDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		p.Err = err.Error()
		return p
	}
	defer conn.Close()
	p.Reachable = true
	if err := conn.SetDeadline(time.Now().Add(portReadTimeout)); err != nil {
		p.Err = "set deadline: " + err.Error()
		return p
	}

	if port == 465 {
		// implicit TLS
		tcfg := &tls.Config{ServerName: host, InsecureSkipVerify: true} // #nosec G402 — inspecting cert validity is the purpose of this probe
		tlsConn := tls.Client(conn, tcfg)
		if err := tlsConn.Handshake(); err != nil {
			p.Err = "tls handshake: " + err.Error()
			return p
		}
		p.TLS = inspectTLSState(tlsConn.ConnectionState(), host)
		runSMTPSession(tlsConn, host, &p, false)
		return p
	}

	runSMTPSession(conn, host, &p, true)
	return p
}

func runSMTPSession(conn net.Conn, host string, p *portProbe, allowSTARTTLS bool) {
	tp := textproto.NewConn(conn)
	defer tp.Close()

	_, banner, err := tp.ReadResponse(220)
	if err != nil {
		p.Err = "banner: " + err.Error()
		return
	}
	p.Banner = strings.TrimSpace(banner)
	p.Software = detectSoftware(p.Banner)

	if err := tp.PrintfLine("EHLO mailchecker.local"); err != nil {
		p.Err = "ehlo: " + err.Error()
		return
	}
	_, ehlo, err := tp.ReadResponse(250)
	if err != nil {
		p.Err = "ehlo read: " + err.Error()
		return
	}
	p.Caps = parseCaps(ehlo)
	p.STARTTLSAdvert = hasCap(p.Caps, "STARTTLS")
	authBeforeTLS := hasCap(p.Caps, "AUTH")
	if p.Port == 25 {
		p.AuthOnPlaintext = authBeforeTLS
	}

	if !allowSTARTTLS || !p.STARTTLSAdvert || p.TLS != nil {
		return
	}
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		return
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return
	}
	tcfg := &tls.Config{ServerName: host, InsecureSkipVerify: true} // #nosec G402 — inspecting cert validity is the purpose of this probe
	tlsConn := tls.Client(conn, tcfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	p.TLS = inspectTLSState(tlsConn.ConnectionState(), host)
}

func parseCaps(block string) []string {
	var caps []string
	for i, line := range strings.Split(block, "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if i == 0 {
			continue
		}
		if sp := strings.IndexAny(l, " \t"); sp > 0 {
			caps = append(caps, strings.ToUpper(l[:sp]))
		} else {
			caps = append(caps, strings.ToUpper(l))
		}
	}
	return caps
}

func hasCap(caps []string, k string) bool {
	for _, c := range caps {
		if c == k || strings.HasPrefix(c, k+" ") {
			return true
		}
	}
	return false
}

func detectSoftware(banner string) string {
	for _, b := range smtpBanners {
		if b.Re.MatchString(banner) {
			return b.Name
		}
	}
	return ""
}
