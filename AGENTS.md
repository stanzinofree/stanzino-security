# AGENTS.md — stanzino-security (public)

Workspace rules live in the parent folder's `AGENTS.md` when this repo is
checked out inside the stanzino-security workspace; this file holds what an
external contributor needs.

## Commands

```bash
go vet ./... && go test ./...
go build -o . ./cmd/...
./ssec-mail example.com
```

Tests never touch the network: use fake resolvers, `httptest`, synthetic fixtures.

## Where things go

| Adding… | Put it in | Wiring |
|---|---|---|
| a tool | `internal/<module>/`, entry `Run(...) (*finding.Report, error)` | own binary `cmd/ssec-<module>/main.go` (shared flags in `internal/cli`), Dockerfile target, `binaries` and image matrix in `release.yml` |
| a mail check | `internal/mail/checks/` | listed in `plan()` in `internal/mail/mail.go` |
| report fields | `finding/finding.go` | breaking: bump `SchemaVersion` |

## Invariants

- Finding ID `<module>.<area>.<check>`; frozen from 1.0. Every check cites a source (`Refs`).
- Read-only. Third-party services only behind `--online`.
- Never collect secrets, password hashes or private keys.

## Never

- Real domains, IPs, email addresses or messages in tests, fixtures, docs or
  commits: `example.com` (RFC 2606), `192.0.2.0/24` (RFC 5737).
- Copy code or text from tools without a compatible license.
- Push to `main`: branch + PR.

## Done means

1. `go vet ./... && go test ./...` green.
2. `CHANGELOG.md` and `docs/checks.md` updated.
3. No personal data, keys or internal hostnames in the diff.
