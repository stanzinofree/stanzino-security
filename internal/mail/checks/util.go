package checks

import (
	"net"
	"strings"

	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

func worse(a, b report.Severity) report.Severity {
	if b > a {
		return b
	}
	return a
}

// IsNullMX reports an RFC 7505 null MX ("0 ."): the domain accepts no mail,
// so per-MX probes must be skipped, not reported as broken.
func IsNullMX(mxs []*net.MX) bool {
	return len(mxs) == 1 && strings.TrimSuffix(mxs[0].Host, ".") == ""
}
