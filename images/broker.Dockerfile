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
    -o /out/adimd ./cmd/adimd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/adimd /usr/local/bin/adimd
ENTRYPOINT ["/usr/local/bin/adimd"]
