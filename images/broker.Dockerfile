# syntax=docker/dockerfile:1
# The Go stage runs on the build machine and cross-compiles, so a
# multi-arch release builds natively instead of under emulation.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY catalog ./catalog
COPY internal ./internal
ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/lawi22/adim/internal/version.Version=${VERSION} -X github.com/lawi22/adim/internal/version.Commit=${COMMIT}" \
    -o /out/adimd ./cmd/adimd

# adimd runs as root: it holds the Docker socket, which is root-equivalent
# anyway, and must chown each workspace to its worker's UID. It needs git
# to export target repos.
FROM alpine:3.22
RUN apk add --no-cache git
COPY --from=build /out/adimd /usr/local/bin/adimd
# The toy repo `adim demo` copies out and commits on the PO's machine.
COPY examples/toy-repo /usr/share/adim/toy-repo
ENTRYPOINT ["/usr/local/bin/adimd"]
