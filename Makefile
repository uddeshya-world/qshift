SHELL := /bin/bash
.DEFAULT_GOAL := build

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.0.0-dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN     := bin/qshift
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2

.PHONY: build test lint smoke interop update-chrome-roots site-sample

build: ## static, CGO-free binary
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/qshift

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt needed"; exit 1; }
	go vet ./...
	go run $(STATICCHECK) ./...

# Probe a real OpenSSL 3.5 s_server in a container (needs Docker/Podman).
interop:
	go test -tags interop -count=1 -v -run Interop ./internal/discovery/probe/

# Live run against the public endpoints in testdata/smoke-domains.txt.
# Exit 2 (an endpoint fails the cutoff) is an expected outcome, not an error.
smoke: build
	@mkdir -p dist
	./$(BIN) audit-2027 --domains testdata/smoke-domains.txt -o dist/smoke-scorecard.html --json dist/smoke-probe.json || test $$? -eq 2

# Regenerate the landing page's sample scorecard from a local test lab (loopback only).
site-sample: build
	go run ./tools/samplelab -qshift $(BIN) -out site/sample-scorecard.html

# Refresh the embedded Chrome Root Store from Chromium source (network).
CRS_URL := https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store
update-chrome-roots:
	@mkdir -p dist/crs
	curl -sfL "$(CRS_URL)/root_store.certs?format=TEXT" | base64 -d > dist/crs/root_store.certs
	curl -sfL "$(CRS_URL)/root_store.textproto?format=TEXT" | base64 -d > dist/crs/root_store.textproto
	go run ./tools/chromeroots -certs dist/crs/root_store.certs -textproto dist/crs/root_store.textproto -out internal/truststore/chrome_roots.pem
	go test ./internal/truststore/
