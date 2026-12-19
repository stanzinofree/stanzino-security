# stanzino-security

Local-first security checks for small teams and self-hosters. One small Go
binary per area (`ssec-mail`, `ssec-f2b`, …): install only what you need.
Every tool writes the same JSON report (`finding`), so results can be diffed,
archived or aggregated.

Nothing leaves your machine: no SaaS, no telemetry.

## Tools

| Command | Checks | Status |
|---|---|---|
| `ssec-mail <domain>` | SPF, DMARC, BIMI, MTA-STS, TLS-RPT, STARTTLS, DNSSEC, CAA, DANE, MX | available |
| `ssec-mail --eml <file>` | + DKIM, ARC, Authentication-Results, headers, Received chain, IDN | available |
| `ssec-web <url>` | TLS, security headers, CSP, cookies, security.txt | planned |
| `ssec-host` | identity, persistence, binary drift, outbound, logs, SSH | planned (from kscr) |
| `ssec-f2b audit` | fail2ban: bans that miss Docker containers, proxy IP bans, weak jails, jails down | available |
| `ssec-f2b jail` | writes jail.d config for sshd, recidive, nginx, postfix, dovecot (Docker-aware) | available |
| `ssec-f2b export` | ban history as JSON, IPs masked by default | available |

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
  "module": "mail",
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

## Usage

### Docker (no install)

```sh
docker run --rm ghcr.io/stanzinofree/ssec-mail example.com

# fail2ban: the host passes its config on stdin and mounts its log read-only
sudo fail2ban-client -d | docker run --rm -i --read-only --cap-drop ALL \
  -v /var/log:/host/log:ro -v /etc/localtime:/etc/localtime:ro \
  ghcr.io/stanzinofree/ssec-f2b audit --dump - --target "$(hostname)" \
  --log /host/log/fail2ban.log --html > f2b.html
```

Each image is one static binary on distroless (no shell, uid 65532), built for
amd64 and arm64. Pin the digest from the release notes and check it:
`gh attestation verify oci://ghcr.io/stanzinofree/ssec-mail@sha256:… --repo stanzinofree/stanzino-security`.
In the container `ssec-f2b audit` cannot see Docker-published ports or running
jails: run the binary on the host for those checks.

### Binary

```sh
go build -o . ./cmd/...                     # or download from the releases page
./ssec-mail example.com                      # summary, exit 1 if any high finding
./ssec-mail -v example.com                   # details, fixes, raw records
./ssec-mail --eml message.eml --json > r.json
./ssec-mail --online example.com             # + CT logs, RDAP (third-party services)

sudo ./ssec-f2b audit                         # fail2ban on this host
sudo ./ssec-f2b audit --html > f2b.html       # one-page report with ban charts
ssh root@host fail2ban-client -d | ./ssec-f2b audit --dump - --target host
./ssec-f2b jail --preset defaults,sshd,recidive,nginx-http-auth --docker > ssec.local
sudo ./ssec-f2b export --since 2160h > bans.json
```

Without `--online` the only network traffic is DNS (system/public resolvers,
DoH fallback) and SMTP connections to the domain's own MX hosts.

All checks and their sources: `docs/checks.md`.

## Development

```sh
go vet ./... && go test ./...
```

![ssec-f2b audit --html (synthetic data)](docs/f2b-report.png)
