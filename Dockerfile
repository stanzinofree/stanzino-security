# ssec in a container: one static binary on distroless (no shell, no package
# manager, uid 65532, CA certificates for DoH and STARTTLS checks).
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
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ssec ./cmd/ssec

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ssec /usr/local/bin/ssec
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ssec"]
CMD ["--help"]
