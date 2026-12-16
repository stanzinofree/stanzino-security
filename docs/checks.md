# Checks

Finding IDs are frozen from 1.0. Until then they are derived from titles and may change.

## mail

| Area | Needs | Source |
|---|---|---|
| `spf` | domain | RFC 7208 |
| `dmarc` | domain | RFC 7489 |
| `bimi` | domain | BIMI draft |
| `mta-sts` | domain | RFC 8461 |
| `tls-rpt` | domain | RFC 8460 |
| `mx-starttls` | domain (connects to MX port 25) | RFC 3207 |
| `dnssec` | domain | RFC 4033 |
| `caa` | domain | RFC 8659 |
| `dane-tlsa` | domain | RFC 7672 |
| `mx-posture` | domain | RFC 5321, RFC 7505 |
| `dns-coherence` | domain | RFC 5321 §5.1 |
| `authentication-results-upstream` | `--eml` | RFC 8601 |
| `dkim` | `--eml` | RFC 6376 |
| `arc` | `--eml` | RFC 8617 |
| `fcrdns-reverse-dns` | `--eml` | RFC 8601 §2.7.3 (iprev) |
| `header-forensics` | `--eml` | RFC 5322 |
| `dkim-body-coverage` | `--eml` | RFC 6376 §3.7 |
| `idn-homograph` | `--eml` | RFC 5890, UTS #39 |
| `received-chain` | `--eml` | RFC 5321 §4.4 |
| `ct-log` | `--online` | RFC 9162 |
| `domain-age` | `--online` | RFC 9083 (RDAP) |
| `dnsbl-reputation` | `--eml --online` | RFC 5782 |
| `url-reputation` | `--eml --online` | RFC 5782 |
