BINARIES := adim adimd adim-proxy adim-agent adim-witness
PKG      := github.com/lawi22/adim/internal/version
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)

.PHONY: build build-linux-arm64 smoke-linux-arm64 test lint images integration clean

build:
	@mkdir -p bin
	@for b in $(BINARIES); do \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$b ./cmd/$$b || exit 1; \
	done

build-linux-arm64:
	@mkdir -p bin/linux-arm64
	@for b in $(BINARIES); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/linux-arm64/$$b ./cmd/$$b || exit 1; \
	done

# Stand-in for the Pi: run the arm64 binaries in a Debian arm64 container.
smoke-linux-arm64: build-linux-arm64
	docker run --rm --platform linux/arm64 -v "$(CURDIR)/bin/linux-arm64:/b:ro" debian:bookworm-slim \
		sh -ec 'uname -m; for b in $(BINARIES); do /b/$$b -version; done'

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run

# Images agents run in. adim/agent-go:dev is the M3 placeholder.
images:
	docker build -q -t adim/agent-go:dev -f images/agent.Dockerfile . >/dev/null
	docker build -q -t adim/itest:dev -f images/itest.Dockerfile . >/dev/null
	docker image inspect alpine:3.22 >/dev/null 2>&1 || docker pull -q alpine:3.22 >/dev/null

# Integration tests run in a container in the broker's place: with the
# Docker socket and a state volume, as adimd runs in deploy/compose.yaml.
DOCKER_ARCH = $(shell docker version -f '{{.Server.Arch}}')
ITEST_PKGS  := ./internal/engagement
integration: images
	@mkdir -p bin/itest
	@for p in $(ITEST_PKGS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$(DOCKER_ARCH) go test -c -tags integration \
			-o bin/itest/$$(basename $$p).test $$p || exit 1; \
	done
	docker volume create adim-itest >/dev/null
	@for t in bin/itest/*.test; do \
		docker run --rm \
			-v /var/run/docker.sock:/var/run/docker.sock \
			-v adim-itest:/var/lib/adim \
			-v "$(CURDIR)/bin/itest:/itest:ro" \
			-e ADIM_ITEST_STATE=/var/lib/adim -e ADIM_ITEST_VOLUME=adim-itest \
			adim/itest:dev /itest/$$(basename $$t) -test.v -test.count=1 -test.timeout=10m \
			|| exit 1; \
	done

clean:
	rm -rf bin
