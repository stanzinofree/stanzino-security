# Checks

Every finding ID is `mail.<check>.<finding>`; each finding also carries
`status` (check outcome when it has no findings) and `records` (raw records).
IDs are frozen from 1.0. Until then they may still change: see `CHANGELOG.md`.

Generated from the sources; `internal/mail/checks/ids_test.go` enforces that
every check sets an ID and its references.

## mail

Domains with a null MX (RFC 7505, "accepts no mail") skip the inbound checks.

| Check | Needs | References | Finding IDs |
|---|---|---|---|
| `arc` | `--eml` | RFC 8617 | `chain-failed`, `incomplete`, `instance-header-missing`, `not-used`, `seal-missing-tags` |
| `auth-results` | `--eml` | RFC 8601 | `dkim-verdict`, `dmarc-verdict`, `spf-verdict` |
| `bimi` | domain | draft-brand-indicators-for-message-identification | `logo-not-https`, `lookup-failed`, `missing`, `multiple-records`, `no-dmarc-enforcement`, `no-logo`, `no-vmc`, `vmc-not-https` |
| `caa` | domain | RFC 8659 | `missing`, `no-iodef`, `published` |
| `ct-log` | `--online` | RFC 9162 | `issuance-burst`, `issuer` |
| `dane` | domain, MX not null | RFC 7672, RFC 6698 | `no-tlsa`, `not-deployed`, `probe-failed`, `tlsa-match`, `tlsa-mismatch`, `tlsa-unsigned` |
| `dkim` | `--eml` | RFC 6376, RFC 8301, RFC 8463 | `body-length-limit`, `from-not-signed`, `key-invalid`, `key-missing`, `key-revoked`, `key-too-short`, `key-type-unsupported`, `local-verify-error`, `missing`, `missing-tags`, `multiple-key-records`, `not-sha256`, `rsa-sha1`, `selector-lookup-error`, `signature`, `upstream-verdict`, `verified`, `verify-failed` |
| `dkim-body` | `--eml` | RFC 6376 §3.7, RFC 6376 §5.4 | `body-covered`, `body-unsigned`, `full-body`, `l-malformed`, `partial-body` |
| `dmarc` | domain | RFC 7489 | `aligned`, `dns-error`, `missing`, `multiple-records`, `no-rua`, `no-ruf`, `not-aligned`, `pct-invalid`, `pct-partial`, `policy-invalid`, `policy-none`, `policy-quarantine`, `policy-reject`, `strict-alignment`, `upstream-verdict`, `rua-external-unauthorized`, `rua-invalid-uri`, `ruf-external-unauthorized`, `ruf-invalid-uri` |
| `dnsbl` | `--eml --online` | RFC 5782 | `inconclusive`, `listed`, `no-origin-ip`, `not-listed`, `queries-blocked` |
| `dns-coherence` | domain, MX not null | RFC 5321 §5.1, RFC 2181 §10.3 | `lookup-failed`, `mx-cname`, `mx-no-address`, `mx-resolvable` |
| `dnssec` | domain | RFC 4033, RFC 4035 | `lookup-failed`, `not-signed`, `not-validated`, `validated` |
| `domain-age` | `--online` | RFC 9083 | `lookup-failed`, `recent-domain`, `young-domain` |
| `headers` | `--eml` | RFC 5322 | `brand-display-name`, `date-future`, `date-old`, `date-unparseable`, `display-name-address`, `message-id-domain-mismatch`, `message-id-malformed`, `message-id-missing`, `reply-to-mismatch`, `weak-dkim-key` |
| `idn` | `--eml` | RFC 5890, Unicode TS #39 | `invalid-idn`, `mixed-script`, `non-latin-script`, `punycode` |
| `mta-sts` | domain, MX not null | RFC 8461 | `missing`, `mode-enforce`, `mode-missing`, `mode-none`, `mode-testing`, `policy-bad-version`, `policy-content-type`, `policy-http-error`, `policy-request-failed`, `policy-unreachable`, `txt-missing-id` |
| `mx-posture` | domain | RFC 5321 §5, RFC 7505 | `auth-plaintext`, `banner`, `cert-chain-invalid`, `cert-expired`, `cert-expiring`, `cert-expiry-upcoming`, `cert-hostname-mismatch`, `cert-no-sct`, `multi-provider`, `mx-unreachable`, `no-starttls`, `null-mx`, `single-provider`, `software`, `submission-no-starttls`, `tls-1-2`, `tls-1-3`, `tls-legacy` |
| `fcrdns` | `--eml` | RFC 8601 §2.7.3, RFC 1912 §2.1 | `fcrdns-ok`, `no-ptr`, `ptr-mismatch` |
| `received` | `--eml` | RFC 5321 §4.4 | `hop-out-of-order`, `long-transit`, `negative-transit`, `no-received-headers` |
| `spf` | domain | RFC 7208 | `dns-error`, `local-eval`, `missing`, `multiple-records`, `near-lookup-limit`, `no-all`, `not-aligned`, `policy-hardfail`, `policy-neutral`, `policy-pass-all`, `policy-softfail`, `return-path-missing`, `return-path-record`, `too-many-lookups`, `upstream-verdict` |
| `starttls` | domain, MX not null | RFC 3207, RFC 8996 | `cert-invalid`, `mx-unreachable`, `no-starttls`, `smtp-error`, `starttls-failed`, `starttls-ok` |
| `tls-rpt` | domain, MX not null | RFC 8460 | `lookup-failed`, `missing`, `multiple-records`, `rua-invalid`, `rua-missing` |
| `url-reputation` | `--eml --online` | RFC 5782 | `listed` |

## f2b

`ssec-f2b audit` runs as root on the host. With `--dump` only the config checks run.

| Finding ID | Severity | Needs | References |
|---|---|---|---|
| `f2b.service.no-jails` / `f2b.service.jails` | high / info | config | jail.conf(5) |
| `f2b.ssh.no-jail` / `f2b.ssh.jail` | medium / ok | host (sshd present) | jail.conf(5) |
| `f2b.recidive.missing` / `f2b.recidive.enabled` | low / ok | config | jail.conf(5) |
| `f2b.jail.bantime-short` | medium / ok | config | jail.conf(5) |
| `f2b.jail.no-increment` | low / ok | config | jail.conf(5) |
| `f2b.jail.maxretry-high` | low / ok | config | jail.conf(5) |
| `f2b.jail.ignoreip-broad` | medium (high for 0.0.0.0/0) / ok | config | jail.conf(5) |
| `f2b.jail.not-running` / `f2b.jail.running` | medium / ok | host (`fail2ban-client status`) | jail.conf(5) |
| `f2b.docker.input-chain` / `f2b.docker.forward-chain` | high / ok | host (`docker ps`) | Docker packet filtering, jail.conf(5) |
| `f2b.ban.private-ip` / `f2b.ban.public-only` | high / ok | host (fail2ban.log) | jail.conf(5) |
| `f2b.ban.summary` | info | host (fail2ban.log) | jail.conf(5) |
| `f2b.audit.partial` | info | — | lists checks skipped and why |
