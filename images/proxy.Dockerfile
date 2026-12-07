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
    -o /out/adim-proxy ./cmd/adim-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/adim-proxy /usr/local/bin/adim-proxy
# The recorded model responses `adim demo` and -scripted replay: no API
# key needed for them.
COPY examples/scripts /scripts
ENTRYPOINT ["/usr/local/bin/adim-proxy"]
