# One image per tool: `docker build --target ssec-mail` or `--target ssec-f2b`.
# Each is one static binary on distroless (no shell, no package manager,
# uid 65532, CA certificates for DoH and STARTTLS checks).
# Base images pinned by digest; Dependabot bumps them.
FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS ssec-mail
COPY --from=build /out/ssec-mail /usr/local/bin/ssec-mail
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ssec-mail"]
CMD ["--help"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS ssec-f2b
COPY --from=build /out/ssec-f2b /usr/local/bin/ssec-f2b
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ssec-f2b"]
CMD ["--help"]
