# Changelog

## Unreleased

### Added
- `ssec mail <domain>`: email DNS posture (SPF, DMARC, BIMI, MTA-STS, TLS-RPT,
  MX STARTTLS, DNSSEC, CAA, DANE, MX posture, DNS coherence), ported from MailChecker.
- `ssec mail --eml <file|->`: message checks (Authentication-Results, DKIM, ARC,
  reverse DNS, header forensics, DKIM body hash, IDN, Received chain).
- `--online`: opt-in third-party lookups (CT logs, RDAP, DNSBL, URL blocklists).
- `finding` package: shared JSON report contract, text renderer.

### Changed (vs MailChecker)
- Received chain no longer geolocates hop IPs via ip-api.com (plain HTTP,
  personal data to a third party, non-commercial terms).
- Null MX (RFC 7505) no longer reported as a broken MX by coherence, STARTTLS and DANE checks.
- Origin IP ignores link-local addresses.

### Known
- Finding IDs are derived from titles and will change before 1.0. Do not map on them yet.
