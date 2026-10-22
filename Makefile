BINARIES := adim adimd adim-proxy adim-agent adim-witness
PKG      := github.com/lawi22/adim/internal/version
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS  := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)

.PHONY: build build-linux-arm64 smoke-linux-arm64 test lint integration clean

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

integration:
	go test -race -tags integration ./...

clean:
	rm -rf bin
