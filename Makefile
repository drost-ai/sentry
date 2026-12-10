# Drost Sentry developer entrypoints. All targets use the toolchain pinned in
# go.mod (go1.27.4); GOTOOLCHAIN=auto downloads it from the Go proxy if needed.

GO        ?= go
PYTHON    ?= python3
# Real PostgreSQL fixtures are process-local: cap concurrent test packages so
# they do not start an unbounded number of durable clusters on one disk.
TEST_PACKAGE_PARALLELISM ?= 4
BIN       := bin
VERSION   ?= 0.0.0-dev
LDFLAGS   := -s -w -X github.com/drost-ai/sentry/internal/version.Version=$(VERSION)
BINARIES  := sentry-platform sentry-gateway sentry-fixture sentry-match drostctl

export GOTOOLCHAIN ?= go1.27.4
export GOFLAGS     ?= -trimpath

.PHONY: all build test race vet fmt fmt-check check deps tidy-check vuln clean exclusions release-eval release-gates

all: check build

build:
	@mkdir -p $(BIN)
	@for b in $(BINARIES); do \
		$(GO) build -ldflags '$(LDFLAGS)' -o $(BIN)/$$b ./cmd/$$b || exit 1; \
	done

test:
	$(GO) test -p $(TEST_PACKAGE_PARALLELISM) ./...

race:
	$(GO) test -race -p $(TEST_PACKAGE_PARALLELISM) ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal scripts

fmt-check:
	@out="$$(gofmt -l cmd internal scripts)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy-check:
	$(GO) mod tidy -diff

# Linked (shipped) non-standard packages and their modules.
deps:
	$(GO) list -deps -f '{{if not .Standard}}{{.ImportPath}} {{with .Module}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/... | sort

# Known-vulnerability scan with a pinned scanner. govulncheck is a developer
# tool run from the module proxy at this exact version; it is not a
# dependency of the module or of any binary, and it downloads the Go
# vulnerability database (network access). See docs/dependencies.md.
GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@v1.8.0

vuln:
	$(GO) run $(GOVULNCHECK) ./...

check: fmt-check vet tidy-check test

# Source and history exclusion gate (E04 CP-12): planning material, raw
# state, secrets and AI-provider code must never be tracked or committed.
exclusions:
	$(GO) run ./scripts/exclusions -tree -history

# Evaluation bundle from a clean clone, built twice and compared, verified
# and scanned (OUT=dir). Signed with a throwaway test key; never published.
OUT ?= dist/eval
release-eval:
	scripts/release-eval.sh $(OUT) $(VERSION)

# Fails while any release gate in docs/release-gates.md is open.
release-gates:
	$(GO) run ./scripts/releasegates docs/release-gates.md

clean:
	rm -rf $(BIN)

# Local development verification. FORMAL_OUT must name a new directory.
FORMAL_TOOLS ?= /tmp/sentry-formal-tools
FORMAL_OUT ?= /tmp/sentry-formal-run
.PHONY: formal-inventory formal-check formal-proof formal-full
formal-inventory:
	$(GO) run ./scripts/formalinventory
formal-check: formal-inventory
	$(PYTHON) scripts/formal/check.py --tools "$(FORMAL_TOOLS)" --out "$(FORMAL_OUT)"
formal-proof:
	$(PYTHON) scripts/formal/check.py --suite proof --tools "$(FORMAL_TOOLS)" --out "$(FORMAL_OUT)"
formal-full: formal-inventory
	$(PYTHON) scripts/formal/check.py --suite full --tools "$(FORMAL_TOOLS)" --out "$(FORMAL_OUT)"
