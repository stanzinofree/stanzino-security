# stanzino-security

Local-first security checks for small teams and self-hosters. One Go binary, `ssec`,
one subcommand per area. Every module writes the same JSON report
(`finding`), so results can be diffed, archived or aggregated.

Nothing leaves your machine: no SaaS, no telemetry.

## Modules

| Command | Checks | Status |
|---|---|---|
| `ssec dns <domain>` | SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, CAA | planned (from MailChecker) |
| `ssec web <url>` | TLS, security headers, CSP, cookies, security.txt | planned |
| `ssec host` | identity, persistence, binary drift, outbound, logs, SSH | planned (from kscr) |
| `ssec f2b` | fail2ban jail audit, coverage gaps, ban stats | planned (from f2b-audit) |

## Open core

| Free (this repo, MIT) | Pro (private repo, commercial license) |
|---|---|
| All scanners, JSON output | Local dashboard: aggregation, history, trends |
| Text summary on screen | HTML/PDF report ready for management |
| | Findings mapped to NIS2 / ISO 27001 / CIS controls |
| | Remediation playbooks, hardened fail2ban jail catalog |
| | Evidence pack, scheduled runs, email alerts |

Pro: buy on Gumroad, download the release zip (checksums included). Updates
arrive as new zips, announced by email.

## Output contract

```json
{
  "schema": 1,
  "module": "dns",
  "target": "example.com",
  "scanned_at": "2026-12-16T10:00:00Z",
  "findings": [
    {"id": "dns.dmarc.missing", "severity": "high", "title": "No DMARC record",
     "remediation": "Publish v=DMARC1; p=none; rua=...", "refs": ["RFC 7489"]}
  ]
}
```

Severities: `high`, `medium`, `low`, `info`, `ok`. Finding IDs are stable
across releases; changing the shape bumps `schema`.

## Development

```sh
go test ./...
```
