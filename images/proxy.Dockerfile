# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/lawi22/adim/internal/version.Version=${VERSION} -X github.com/lawi22/adim/internal/version.Commit=${COMMIT}" \
    -o /out/adim-proxy ./cmd/adim-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/adim-proxy /usr/local/bin/adim-proxy
ENTRYPOINT ["/usr/local/bin/adim-proxy"]
