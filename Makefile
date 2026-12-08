BINARIES := adim adimd adim-proxy adim-agent adim-witness
PKG      := github.com/lawi22/adim/internal/version
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)

.PHONY: build build-linux-arm64 smoke-linux-arm64 test lint images integration demo demo-pm demo-ui demo-ui-check witness browser release-cli clean

# The pinned secret scanner; keep in step with checks.DefaultGitleaksImage.
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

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

# The release CLI: adim with its images' digest-pinned refs baked in, so
# it runs exactly the images released with it (internal/stack/images.go).
# The release workflow sets RELEASE_BROKER, RELEASE_PROXY, RELEASE_AGENT.
STACK_PKG   := github.com/lawi22/adim/internal/stack
RELEASE_OUT ?= bin/release/adim
# One logical line: inside a recipe's quotes, GNU make would pass a
# backslash-newline through to the linker.
RELEASE_LDFLAGS = $(LDFLAGS) -X $(STACK_PKG).releaseBroker=$(RELEASE_BROKER) \
	-X $(STACK_PKG).releaseProxy=$(RELEASE_PROXY) -X $(STACK_PKG).releaseAgent=$(RELEASE_AGENT)
release-cli:
	@test -n "$(RELEASE_BROKER)" -a -n "$(RELEASE_PROXY)" -a -n "$(RELEASE_AGENT)" \
		|| { echo "set RELEASE_BROKER, RELEASE_PROXY and RELEASE_AGENT to image@digest refs"; exit 1; }
	@mkdir -p $(dir $(RELEASE_OUT))
	CGO_ENABLED=0 go build -trimpath -ldflags '$(RELEASE_LDFLAGS)' -o $(RELEASE_OUT) ./cmd/adim

# Stand-in for the Pi: run the arm64 binaries in a Debian arm64 container.
smoke-linux-arm64: build-linux-arm64
	docker run --rm --platform linux/arm64 -v "$(CURDIR)/bin/linux-arm64:/b:ro" debian:bookworm-slim \
		sh -ec 'uname -m; for b in $(BINARIES); do /b/$$b -version; done'

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run

# adimd, the proxy, the images agents run in, and the secret scanner.
images:
	docker build -q -t adim/broker:dev -f images/broker.Dockerfile . >/dev/null
	docker build -q -t adim/agent-go:dev -f images/agent.Dockerfile . >/dev/null
	docker build -q -t adim/proxy:dev -f images/proxy.Dockerfile . >/dev/null
	docker build -q -t adim/itest:dev -f images/itest.Dockerfile . >/dev/null
	docker image inspect alpine:3.22 >/dev/null 2>&1 || docker pull -q alpine:3.22 >/dev/null
	docker image inspect $(GITLEAKS_IMAGE) >/dev/null 2>&1 || docker pull -q $(GITLEAKS_IMAGE) >/dev/null

# Integration tests run in a container in the broker's place: with the
# Docker socket, a state volume and the proxy socket volume, as adimd runs
# under `adim up`. The tests start their own scripted proxy.
DOCKER_ARCH = $(shell docker version -f '{{.Server.Arch}}')
ITEST_PKGS  := ./internal/engagement ./internal/stack ./internal/runtime/conformance
integration: images
	@mkdir -p bin/itest
	@for p in $(ITEST_PKGS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$(DOCKER_ARCH) go test -c -tags integration \
			-o bin/itest/$$(basename $$p).test $$p || exit 1; \
	done
	CGO_ENABLED=0 GOOS=linux GOARCH=$(DOCKER_ARCH) go build -o bin/itest/adim-probe ./internal/runtime/conformance/probe
	docker volume create adim-itest >/dev/null
	docker volume create adim-itest-proxy >/dev/null
	@for t in bin/itest/*.test; do \
		docker run --rm \
			-v /var/run/docker.sock:/var/run/docker.sock \
			-v adim-itest:/var/lib/adim \
			-v adim-itest-proxy:/run/adim-proxy \
			-v "$(CURDIR)/bin/itest:/itest:ro" \
			-v "$(CURDIR)/examples:/examples:ro" -e ADIM_ITEST_EXAMPLES=/examples \
			-e ADIM_ITEST_STATE=/var/lib/adim -e ADIM_ITEST_VOLUME=adim-itest \
			-e ADIM_ITEST_PROBE=/itest/adim-probe \
			-e ADIM_ITEST_PROXY_DIR=/run/adim-proxy -e ADIM_ITEST_PROXY_VOLUME=adim-itest-proxy \
			adim/itest:dev /itest/$$(basename $$t) -test.v -test.count=1 -test.timeout=10m \
			|| exit 1; \
	done

# The M6 demo with the scripted model, you as the PM: `adim demo` starts
# the demo stack on its own fresh volumes, then bin/adim drives it.
demo: build images
	bin/adim demo -images local -no-ui
	ADIM=bin/adim ADIM_REPOS="$(ADIM_HOME)/demo" sh examples/demo.sh

# The M7 demo: the PM agent staffs, monitors and reports.
demo-pm: build images
	bin/adim demo -images local -no-ui
	ADIM=bin/adim ADIM_REPOS="$(ADIM_HOME)/demo" sh examples/demo-pm.sh

# The GUI in headless Chrome against an in-process adimd (needs Chrome).
browser:
	go test -tags browser -count=1 -run TestBrowserLoop ./internal/ui/

# The scripted demo in the GUI, by hand: what `adim demo` does for anyone.
demo-ui: build images
	bin/adim demo -images local

# The same demo, clicked through by headless Chrome.
demo-ui-check: build images
	sh examples/demo-ui-check.sh

# A witness on this machine, standing in for the Pi: anchors go to
# $(ADIM_WITNESS_STORE). Copy its witness_ed25519.pub into ADIM_HOME.
ADIM_HOME          ?= $(HOME)/.adim
ADIM_WITNESS_STORE ?= $(HOME)/.adim-witness
witness: build
	bin/adim-witness -listen 127.0.0.1:7400 -store "$(ADIM_WITNESS_STORE)" -broker-key "$(ADIM_HOME)/anchor_ed25519.pub"

clean:
	rm -rf bin
