# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY catalog ./catalog
COPY internal ./internal
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/lawi22/adim/internal/version.Version=${VERSION} -X github.com/lawi22/adim/internal/version.Commit=${COMMIT}" \
    -o /out/adim-agent ./cmd/adim-agent

# adim/agent-go: the agent and the Go toolchain, for Go roles. Workers run
# it with a read-only root filesystem, as a UID that owns nothing here: the
# agent binary belongs to root and nobody may write it. Go works offline,
# with its caches on the /tmp tmpfs.
FROM golang:1.26-alpine
ENV GOTOOLCHAIN=local \
    GOPROXY=off \
    GOENV=off \
    GOPATH=/tmp/go \
    GOCACHE=/tmp/go-cache \
    CGO_ENABLED=0
COPY --from=build --chown=0:0 --chmod=0555 /out/adim-agent /usr/local/bin/adim-agent
ENTRYPOINT ["/usr/local/bin/adim-agent"]
