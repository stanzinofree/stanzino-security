# Changelog

## Unreleased

### Added
- One binary per tool: `ssec-mail` and `ssec-f2b` (was one `ssec` binary with
  subcommands). Release assets and images are per tool.
- Container images `ghcr.io/stanzinofree/ssec-mail` and `ssec-f2b` (distroless, amd64/arm64), published
  by the release workflow on `v*` tags after a Trivy scan, with build provenance.
- `ssec-f2b audit --log PATH`: ban history from a given log, e.g. the host log
  mounted into the container. `--dump` now requires `--target`, and checks skipped
  for lack of Docker are listed in `f2b.audit.partial`.
- `ssec-f2b audit`: reads the effective fail2ban config (`fail2ban-client -d`),
  running jails, Docker-published ports and the last 7 days of bans. Flags ban
  rules on INPUT for ports Docker publishes (bans never reach containers), bans
  of internal addresses (the proxy hides the client IP), wide public `ignoreip`
  ranges, short or non-increasing ban times, jails configured but not running.
  `--dump -` audits another host's config piped over SSH.
- `ssec-f2b audit --html`: one self-contained page (no script, CSP
  `default-src 'none'`, CSS allowed by hash) with bans per day by jail, a
  weekday × hour heatmap and the most banned networks over the last 30 days,
  each with a data table, plus the findings. Networks always masked.
- `ssec-f2b jail --preset …`: writes a jail.d file from fail2ban's stock filters;
  `--docker` bans in the forward path (nftables `chain_hook=forward`, iptables
  jail-level `chain = DOCKER-USER`). Output checked with `fail2ban-client -t`.
- `ssec-f2b export`: ban history from fail2ban.log and its rotations as JSON
  (`banlog` package, schema 1); addresses masked to /24 and /48 unless `--full-ip`.
- `ssec-mail <domain>`: email DNS posture (SPF, DMARC, BIMI, MTA-STS, TLS-RPT,
  MX STARTTLS, DNSSEC, CAA, DANE, MX posture, DNS coherence), ported from MailChecker.
- `ssec-mail --eml <file|->`: message checks (Authentication-Results, DKIM, ARC,
  reverse DNS, header forensics, DKIM body hash, IDN, Received chain).
- `--online`: opt-in third-party lookups (CT logs, RDAP, DNSBL, URL blocklists).
- `finding` package: shared JSON report contract, text renderer.

### Changed (vs MailChecker)
- Received chain no longer geolocates hop IPs via ip-api.com (plain HTTP,
  personal data to a third party, non-commercial terms).
- Null MX (RFC 7505) no longer reported as a broken MX by coherence, STARTTLS and DANE checks.
- Origin IP ignores link-local addresses.

### Finding IDs and severities (phase B)
- Every check sets an explicit ID and its references (RFCs); finding IDs are
  `mail.<check>.<finding>`, listed in `docs/checks.md`. Enforced per file by
  `internal/mail/checks/ids_test.go`, which also rejects non-English text.
- New `low` severity for missing hardening with no exposure today.
- Severity review against the scale in AGENTS.md. Notable changes:
  - high: STARTTLS missing on an MX (plaintext delivery); DKIM keys < 1024 bits.
  - medium (was high): SPF > 10 lookups; legacy TLS offered; mixed-script domains;
    domain younger than 30 days.
  - low: MTA-STS / TLS-RPT not configured; DMARC p=quarantine; no DMARC rua;
    DNSSEC not signed; CAA missing; DKIM 1024-2047 bits.
  - info: BIMI and VMC (branding, not security); single mail provider; transit time.
- Null MX domains (RFC 7505) skip inbound transport checks instead of reporting
  their absence.

### Fixed
- MTA-STS in enforce mode erased earlier warnings (missing id=, wrong Content-Type).
- TLS-RPT rejected valid https: report URIs (RFC 8460 §3).
- DKIM key records without the optional v= tag were reported as missing (RFC 6376 §3.6.1).
- rsa-sha1 was reported twice; MX-as-CNAME was reported by two checks.
- DNSSEC AD=0 on a signed zone is reported as "not validated" (medium): it can
  come from a non-validating resolver, not only from a broken chain.

### Known
- Finding IDs may still change until 1.0.
- `received.negative-transit` can never fire (min/max timestamps).
- `idn.mixed-script` flags legitimate Japanese labels (Han + Kana).
- `url-reputation`: partial DNS blocking still reports a pass; findings in map order.
- `mx-posture.tls-legacy` cannot fire: the probe uses Go's default TLS 1.2 minimum.
- Port 25 blocked by the scanner's own network shows as `mx-unreachable` (medium).
- Overlaps left: DKIM `l=` (dkim, dkim-body); weak DKIM key (dkim, headers).
- `headers` parses only PKIX DKIM keys; `dmarc` alignment uses the first DKIM signature;
  `spf` lookup count ignores nested includes.
