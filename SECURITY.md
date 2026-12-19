# Security policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting (Security tab → Report a vulnerability).
Do not open public issues for security problems. You will get an answer within 7 days.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: the `ssec-*` binaries, their container images and this repository's code — parsing of untrusted
input (DNS answers, HTTP responses, email messages), command execution,
output escaping, data leaving the machine unexpectedly.

Out of scope: findings about third-party services the tools can query with
`--online`, and results of scanning targets you do not own.

## What the tools send over the network

- Without `--online`: DNS queries (system resolver, public resolvers, DoH
  fallback) and SMTP connections to the target domain's MX hosts.
- With `--online`: the target domain to CT log services and RDAP; sender IPs
  and message URLs (as DNS queries) to public blocklists.
