BINARIES := adim adimd adim-proxy adim-agent adim-witness
PKG      := github.com/lawi22/adim/internal/version
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)

.PHONY: build build-linux-arm64 smoke-linux-arm64 test lint images integration demo-repo demo demo-pm demo-ui demo-ui-check witness browser clean

# The pinned secret scanner; keep in step with checks.DefaultGitleaksImage.
GITLEAKS_IMAGE := ghcr.io/gitleaks/gitleaks:v8.30.1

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
ITEST_PKGS  := ./internal/engagement ./internal/stack
integration: images
	@mkdir -p bin/itest
	@for p in $(ITEST_PKGS); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$(DOCKER_ARCH) go test -c -tags integration \
			-o bin/itest/$$(basename $$p).test $$p || exit 1; \
	done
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
			-e ADIM_ITEST_PROXY_DIR=/run/adim-proxy -e ADIM_ITEST_PROXY_VOLUME=adim-itest-proxy \
			adim/itest:dev /itest/$$(basename $$t) -test.v -test.count=1 -test.timeout=10m \
			|| exit 1; \
	done

# A git repo of examples/toy-repo under $(ADIM_REPOS), for a demo run.
demo-repo:
	@test -n "$(ADIM_REPOS)" || { echo "set ADIM_REPOS"; exit 1; }
	@test ! -e "$(ADIM_REPOS)/toy-repo" || { echo "$(ADIM_REPOS)/toy-repo exists"; exit 1; }
	mkdir -p "$(ADIM_REPOS)" && cp -R examples/toy-repo "$(ADIM_REPOS)/toy-repo"
	git -C "$(ADIM_REPOS)/toy-repo" init -q -b main
	git -C "$(ADIM_REPOS)/toy-repo" add .
	git -C "$(ADIM_REPOS)/toy-repo" -c user.name=adim -c user.email=adim@example.com commit -q -m "toy repo with a seeded bug"
	@echo "$(ADIM_REPOS)/toy-repo is ready"

# The M6 demo with the scripted model, you as the PM: run `adim init` and
# `make demo-repo ADIM_REPOS=...` first. It starts the stack in scripted
# mode and drives it with bin/adim.
demo: build images
	@test -n "$(ADIM_REPOS)" || { echo "set ADIM_REPOS"; exit 1; }
	bin/adim repo add "$(ADIM_REPOS)/toy-repo" && bin/adim up -images local -scripted toy-fix
	ADIM=bin/adim ADIM_REPOS="$(ADIM_REPOS)" sh examples/demo.sh

# The M7 demo: the PM agent staffs, monitors and reports. The scripted PM
# proposes for eng-0001, so run it on a fresh state volume.
demo-pm: build images
	@test -n "$(ADIM_REPOS)" || { echo "set ADIM_REPOS"; exit 1; }
	bin/adim repo add "$(ADIM_REPOS)/toy-repo" && bin/adim up -images local -scripted toy-fix
	ADIM=bin/adim ADIM_REPOS="$(ADIM_REPOS)" sh examples/demo-pm.sh

# The GUI in headless Chrome against an in-process adimd (needs Chrome).
browser:
	go test -tags browser -count=1 -run TestBrowserLoop ./internal/ui/

# The scripted stack with the GUI: open the link adim ui prints and run
# the M7 demo by hand. Start from a fresh state volume: the scripted PM
# proposes for eng-0001.
demo-ui: build images
	@test -n "$(ADIM_REPOS)" || { echo "set ADIM_REPOS"; exit 1; }
	bin/adim repo add "$(ADIM_REPOS)/toy-repo" && bin/adim up -images local -scripted toy-fix
	bin/adim ui

# The same demo, clicked through by headless Chrome.
demo-ui-check: build images
	@test -n "$(ADIM_REPOS)" || { echo "set ADIM_REPOS"; exit 1; }
	@! docker volume inspect adim-state >/dev/null 2>&1 || { echo "adim-state exists: the scripted demo needs a fresh stack (bin/adim down && docker volume rm adim-state, if you mean it)"; exit 1; }
	bin/adim repo add "$(ADIM_REPOS)/toy-repo" && bin/adim up -images local -scripted toy-fix
	sh examples/demo-ui-check.sh

# A witness on this machine, standing in for the Pi: anchors go to
# $(ADIM_WITNESS_STORE). Copy its witness_ed25519.pub into ADIM_HOME.
ADIM_HOME          ?= $(HOME)/.adim
ADIM_WITNESS_STORE ?= $(HOME)/.adim-witness
witness: build
	bin/adim-witness -listen 127.0.0.1:7400 -store "$(ADIM_WITNESS_STORE)" -broker-key "$(ADIM_HOME)/anchor_ed25519.pub"

clean:
	rm -rf bin
