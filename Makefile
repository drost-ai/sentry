# Drost Sentry developer entrypoints. All targets use the toolchain pinned in
# go.mod (go1.27.3); GOTOOLCHAIN=auto downloads it from the Go proxy if needed.

GO        ?= go
PYTHON    ?= python3
BIN       := bin
VERSION   ?= 0.0.0-dev
LDFLAGS   := -s -w -X github.com/drost-ai/sentry/internal/version.Version=$(VERSION)
BINARIES  := sentry-platform sentry-gateway sentry-fixture drostctl

export GOTOOLCHAIN ?= go1.27.3
export GOFLAGS     ?= -trimpath

.PHONY: all build test race vet fmt fmt-check check deps tidy-check clean

all: check build

build:
	@mkdir -p $(BIN)
	@for b in $(BINARIES); do \
		$(GO) build -ldflags '$(LDFLAGS)' -o $(BIN)/$$b ./cmd/$$b || exit 1; \
	done

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

fmt-check:
	@out="$$(gofmt -l cmd internal)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy-check:
	$(GO) mod tidy -diff

# Linked (shipped) non-standard packages and their modules.
deps:
	$(GO) list -deps -f '{{if not .Standard}}{{.ImportPath}} {{with .Module}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/... | sort

check: fmt-check vet tidy-check test

clean:
	rm -rf $(BIN)
