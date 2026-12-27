# go-truststrap Makefile
# PKI trust bootstrap library

# ---- release wiring for the vendored release-alpha template ----
#
# make/release-alpha.mk (included at the end of this file) is a template shared
# by several repositories and vendored byte for byte. Do not edit it: a newer
# revision then stays a file swap. What this repository has to say about its own
# release goes into three of the variables the template reads: REPO_NAME,
# RELEASE_REMOTE and AGENT_GIT, below. The fourth, VERSION, is given on the
# command line for each release.
#
# This block is at the top of the Makefile because of the `unexport` lines. A
# variable set on the make command line is exported into the environment of
# every subprocess, and building that environment expands the variable. A
# `$(shell ...)` in its value then runs, even if no line of the Makefile names
# the variable. `unexport` prevents that, but only for what make evaluates after
# it, and this Makefile runs `$(shell ...)` while it is parsed (AGENT_GIT and
# BUILD_VERSION, for example). The template has the same two lines, but its
# include comes too late to cover those.
#
# Both name families are listed: the public inputs an operator sets, and the
# template's internal REL_* names, which a command line can set as well.
unexport VERSION RELEASE_REMOTE REPO_NAME AGENT_GIT
unexport REL_VERSION REL_REMOTE REL_REPO REL_AGENT_GIT

# Use `:=` below, not `?=`: `unexport` on an undefined variable defines it as
# empty, after which `?=` does nothing and the value stays empty. A value given
# on the make command line still takes precedence over a `:=` assignment.
#
# REPO_NAME: the name the release is signed and attributed as. Write it out.
# `$(PROJECT)` does not work: the template reads each input through
# `$(value ...)`, which gives the raw text `$(PROJECT)` and not its value.
# `$(notdir $(CURDIR))` does not work either: a checkout directory can have any
# name.
REPO_NAME := go-truststrap

# RELEASE_REMOTE: the git remote the release is pushed to. This repository calls
# it `dev`. If your checkout uses another name, give it on the command line:
# `make release-alpha RELEASE_REMOTE=<name> VERSION=vX.Y.Z-alpha`. The recipe
# stops if no remote has that name.
RELEASE_REMOTE := dev

# AGENT_GIT: the wrapper every git write of the recipe goes through. It sets the
# identity and the signature of the release commit and tag. It is looked up on
# PATH, so that no path of one machine is written in this file. The assignment
# is `:=` because the recipe reads the raw text of the variable: with `=` it
# would see `$(shell ...)` instead of a path. The lookup is skipped when the
# command line or the environment gives a value. If nothing is found, the value
# is empty and the recipe stops before it writes VERSION, so a release is never
# made unsigned by accident.
ifeq ($(filter command line environment,$(origin AGENT_GIT)),)
AGENT_GIT := $(shell command -v agent-git.sh 2>/dev/null)
endif
#
# Two more things the template asks of this Makefile:
#   - It defines no variable named VERSION. The version for local builds is
#     BUILD_VERSION (below).
#   - The repository has one go.mod, at the root. If a nested module is added,
#     make a check that its version matches a prerequisite of release-alpha, so
#     that a mismatch stops the release before a tag exists.

# Colors
CYAN    := \033[36m
GREEN   := \033[32m
RED     := \033[31m
YELLOW  := \033[33m
NC      := \033[0m

# Project
PROJECT     := go-truststrap
MODULE      := github.com/jeremyhahn/go-truststrap
# BUILD_VERSION is the content of the VERSION file, which has no `v` prefix (the
# release tag has one). build-cli and release-binaries put it into the binary.
# Do not name it VERSION: `make release-alpha` takes the release version as
# VERSION=vX.Y.Z-alpha and refuses to run without it. A default in this file
# would hide that the argument is missing.
BUILD_VERSION := $(shell cat VERSION 2>/dev/null || echo "0.0.0-dev")
BUILD_DIR   := bin
CLI_BINARY  := $(BUILD_DIR)/truststrap
COVERAGE_DIR := coverage

# Go
GO          := go
# Do not name this GOFLAGS: go reads an environment variable of that name. When
# the caller's environment sets GOFLAGS, make passes its own value of it on to
# go, and go rejects `CGO_ENABLED=0` because it is not a flag.
GO_ENV      := CGO_ENABLED=0
LDFLAGS     := -ldflags="-s -w -X main.version=$(BUILD_VERSION)"
GOTEST      := $(GO) test -count=1 -race
GOBENCH     := $(GO) test -bench=. -benchmem -count=1

# Tool pins
# The golangci-lint version that install-tools installs. Keep it equal to the
# version in the lint job of .github/workflows/ci.yml, so that `make lint` and CI
# use the same linter. install-tools leaves an installed copy alone, whatever its
# version.
GOLANGCI_LINT_VERSION := v2.14.0

# Docker
DOCKER            := docker
DOCKER_IMAGE      := $(PROJECT)
DOCKER_TAG        := $(BUILD_VERSION)
INTEGRATION_IMAGE := $(PROJECT)-integration:latest

# Packages
PKG_DANE       := ./pkg/dane/...
PKG_NOISEPROTO := ./pkg/noiseproto/...
PKG_P256PROTO  := ./pkg/p256proto/...
PKG_SPKIPIN    := ./pkg/spkipin/...
PKG_TRUSTSTRAP := ./pkg/truststrap/...
PKG_CLI        := ./cmd/truststrap/...

# Coverage threshold
COVERAGE_THRESHOLD := 90

# gosec rules that are switched off, each with its reason. Keep this list
# identical to -exclude in .github/workflows/ci.yml, which gives the reasons at
# greater length.
# G115: narrowing integer conversions. framing.go checks len(data) against
#       MaxFrameSize before it converts to uint16. The others convert values the
#       operator supplies (CLI flags, the port of the server URL), never input
#       from a peer.
# G304: os.ReadFile with a variable path. The operator supplies the paths; none
#       comes from a request.
# G402: InsecureSkipVerify in pkg/dane, pkg/spkipin and pkg/truststrap. Each use
#       switches off WebPKI chain verification and sets a VerifyConnection
#       callback instead: a TLSA match, an SPKI pin check, or the capture of the
#       certificate for trust on first use.
GOSEC_EXCLUDE := G115,G304,G402

.PHONY: all build clean deps tidy build-cli \
	test test-dane test-noiseproto test-p256proto test-spkipin test-truststrap test-cli test-fips \
	coverage coverage-report coverage-dane coverage-noiseproto coverage-p256proto coverage-spkipin coverage-truststrap \
	bench-dane bench-noiseproto bench-p256proto bench-spkipin bench-truststrap \
	integration-test integration-test-host integration-test-bootstrap \
	fmt fmt-check vet lint gosec vuln mod-verify trivy trivy-image security \
	check check-insecure-tls check-releasability \
	ci ci-local \
	install-tools install-gosec install-govulncheck install-trivy install-shellcheck \
	docker-build docker-run \
	version bump-major bump-minor bump-patch \
	release release-binaries help

## ============================================================================
## Build
## ============================================================================

all: deps fmt vet build test ## Download dependencies, format, vet, build and test
	@printf "$(GREEN)All targets completed successfully$(NC)\n"

build: ## Build all packages
	@printf "$(CYAN)Building packages...$(NC)\n"
	@$(GO_ENV) $(GO) build ./...
	@printf "$(GREEN)Build successful$(NC)\n"

build-cli: ## Build CLI binary (CGO_ENABLED=0)
	@printf "$(CYAN)Building CLI binary...$(NC)\n"
	@mkdir -p $(BUILD_DIR)
	@$(GO_ENV) $(GO) build $(LDFLAGS) -o $(CLI_BINARY) ./cmd/truststrap
	@printf "$(GREEN)CLI binary: $(CLI_BINARY)$(NC)\n"

clean: ## Remove bin/, coverage/ and dist/ and clear the Go build and test caches
	@printf "$(CYAN)Cleaning...$(NC)\n"
	@rm -rf $(BUILD_DIR) $(COVERAGE_DIR) dist
	@$(GO) clean -cache -testcache
	@printf "$(GREEN)Clean complete$(NC)\n"

deps: ## Download dependencies
	@printf "$(CYAN)Downloading dependencies...$(NC)\n"
	@$(GO) mod download
	@printf "$(GREEN)Dependencies downloaded$(NC)\n"

tidy: ## Tidy go.mod and go.sum
	@printf "$(CYAN)Tidying modules...$(NC)\n"
	@$(GO) mod tidy
	@printf "$(GREEN)Modules tidied$(NC)\n"

## ============================================================================
## Test
## ============================================================================

test: check-insecure-tls ## Check the InsecureSkipVerify allowlist and run all unit tests
	@printf "$(CYAN)Running all unit tests...$(NC)\n"
	@$(GOTEST) ./...
	@printf "$(GREEN)All tests passed$(NC)\n"

test-dane: ## Run dane package tests
	@printf "$(CYAN)Running dane tests...$(NC)\n"
	@$(GOTEST) $(PKG_DANE)
	@printf "$(GREEN)dane tests passed$(NC)\n"

test-noiseproto: ## Run noiseproto package tests
	@printf "$(CYAN)Running noiseproto tests...$(NC)\n"
	@$(GOTEST) $(PKG_NOISEPROTO)
	@printf "$(GREEN)noiseproto tests passed$(NC)\n"

test-p256proto: ## Run p256proto package tests
	@printf "$(CYAN)Running p256proto tests...$(NC)\n"
	@$(GOTEST) $(PKG_P256PROTO)
	@printf "$(GREEN)p256proto tests passed$(NC)\n"

test-spkipin: ## Run spkipin package tests
	@printf "$(CYAN)Running spkipin tests...$(NC)\n"
	@$(GOTEST) $(PKG_SPKIPIN)
	@printf "$(GREEN)spkipin tests passed$(NC)\n"

test-truststrap: ## Run all truststrap package tests
	@printf "$(CYAN)Running truststrap tests...$(NC)\n"
	@$(GOTEST) $(PKG_TRUSTSTRAP)
	@printf "$(GREEN)truststrap tests passed$(NC)\n"

test-cli: ## Run CLI tests
	@printf "$(CYAN)Running CLI tests...$(NC)\n"
	@$(GOTEST) $(PKG_CLI)
	@printf "$(GREEN)CLI tests passed$(NC)\n"

# Mirrors the nightly `fips` job, which runs the same build and tests once per
# module. GOFIPS140 selects the module: v1.26.0, then `latest`, the toolchain's
# own crypto code, which has no certificate and shows a change in the coming
# module early. For v1.26.0: Built on the Go Cryptographic Module v1.26.0, NIST
# certificate 5581, run in its approved mode.
#
# GODEBUG=fips140=only makes the Go Cryptographic Module reject non-approved
# algorithms instead of merely permitting them, and -tags fips compiles out the
# Noise_NK method, whose protocol-mandated X25519 the module refuses. See
# docs/fips/architecture.md.
#
# -race is deliberately omitted: this target answers "does anything on a tested
# path use non-approved cryptography".
#
# The two modules are written in the loop, not in a variable: a variable given on
# the make command line replaces the Makefile's, and an empty one would make this
# target pass without a build or a test.
test-fips: ## Run build and unit tests in FIPS 140-3 only mode
	@for module in v1.26.0 latest; do \
		printf "$(CYAN)GOFIPS140=%s: FIPS 140-3 (fips140=only) build...$(NC)\n" "$$module"; \
		GOFIPS140=$$module GODEBUG=fips140=only $(GO) build -tags fips ./... || exit 1; \
		printf "$(CYAN)GOFIPS140=%s: FIPS 140-3 (fips140=only) tests...$(NC)\n" "$$module"; \
		GOFIPS140=$$module GODEBUG=fips140=only $(GO) test -tags fips -count=1 -timeout=900s ./... || exit 1; \
	done
	@printf "$(GREEN)FIPS tests passed$(NC)\n"

## ============================================================================
## Coverage
## ============================================================================

coverage: ## Run all unit tests and require 90% coverage in dane, noiseproto, p256proto, spkipin and truststrap
	@printf "$(CYAN)Running per-package coverage analysis...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@FAIL=0; TEST_FAIL=""; \
	printf "%-40s %10s %8s\n" "Package" "Coverage" "Status"; \
	printf "%-40s %10s %8s\n" "-------" "--------" "------"; \
	for pkg in dane noiseproto p256proto spkipin truststrap; do \
		$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/$$pkg.out -covermode=atomic ./pkg/$$pkg/... || TEST_FAIL="$$TEST_FAIL pkg/$$pkg"; \
		COV=$$($(GO) tool cover -func=$(COVERAGE_DIR)/$$pkg.out 2>/dev/null | grep total | awk '{print $$3}' | tr -d '%'); \
		if [ -z "$$COV" ]; then COV="0.0"; fi; \
		INT=$$(echo "$$COV" | cut -d. -f1); \
		if [ "$$INT" -lt $(COVERAGE_THRESHOLD) ]; then \
			printf "$(RED)%-40s %9s%% %8s$(NC)\n" "pkg/$$pkg" "$$COV" "FAIL"; \
			FAIL=1; \
		else \
			printf "$(GREEN)%-40s %9s%% %8s$(NC)\n" "pkg/$$pkg" "$$COV" "PASS"; \
		fi; \
	done; \
	printf "\n"; \
	$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/coverage.out -covermode=atomic ./... || TEST_FAIL="$$TEST_FAIL ./..."; \
	TOTAL=$$($(GO) tool cover -func=$(COVERAGE_DIR)/coverage.out | grep total | awk '{print $$3}'); \
	printf "$(CYAN)Total: %s$(NC)\n" "$$TOTAL"; \
	$(GO) tool cover -html=$(COVERAGE_DIR)/coverage.out -o $(COVERAGE_DIR)/coverage.html; \
	printf "$(CYAN)Report: $(COVERAGE_DIR)/coverage.html$(NC)\n"; \
	if [ "$$FAIL" -eq 1 ]; then \
		printf "$(RED)Coverage threshold ($(COVERAGE_THRESHOLD)%%) not met for one or more packages$(NC)\n"; \
	fi; \
	if [ -n "$$TEST_FAIL" ]; then \
		printf "$(RED)Tests failed in:%s (the FAIL lines above name each package)$(NC)\n" "$$TEST_FAIL"; \
	fi; \
	if [ "$$FAIL" -eq 1 ] || [ -n "$$TEST_FAIL" ]; then \
		exit 1; \
	fi; \
	printf "$(GREEN)All packages meet $(COVERAGE_THRESHOLD)%% coverage threshold$(NC)\n"

coverage-report: ## Generate coverage HTML report (no threshold enforcement)
	@printf "$(CYAN)Generating coverage report...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/coverage.out -covermode=atomic ./...
	@$(GO) tool cover -html=$(COVERAGE_DIR)/coverage.out -o $(COVERAGE_DIR)/coverage.html
	@$(GO) tool cover -func=$(COVERAGE_DIR)/coverage.out
	@printf "$(GREEN)Coverage report: $(COVERAGE_DIR)/coverage.html$(NC)\n"

coverage-dane: ## Run coverage for dane package
	@printf "$(CYAN)Running dane coverage...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/dane.out -covermode=atomic $(PKG_DANE)
	@$(GO) tool cover -func=$(COVERAGE_DIR)/dane.out
	@printf "$(GREEN)dane coverage complete$(NC)\n"

coverage-noiseproto: ## Run coverage for noiseproto package
	@printf "$(CYAN)Running noiseproto coverage...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/noiseproto.out -covermode=atomic $(PKG_NOISEPROTO)
	@$(GO) tool cover -func=$(COVERAGE_DIR)/noiseproto.out
	@printf "$(GREEN)noiseproto coverage complete$(NC)\n"

coverage-p256proto: ## Run coverage for p256proto package
	@printf "$(CYAN)Running p256proto coverage...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/p256proto.out -covermode=atomic $(PKG_P256PROTO)
	@$(GO) tool cover -func=$(COVERAGE_DIR)/p256proto.out
	@printf "$(GREEN)p256proto coverage complete$(NC)\n"

coverage-spkipin: ## Run coverage for spkipin package
	@printf "$(CYAN)Running spkipin coverage...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/spkipin.out -covermode=atomic $(PKG_SPKIPIN)
	@$(GO) tool cover -func=$(COVERAGE_DIR)/spkipin.out
	@printf "$(GREEN)spkipin coverage complete$(NC)\n"

coverage-truststrap: ## Run coverage for truststrap package
	@printf "$(CYAN)Running truststrap coverage...$(NC)\n"
	@mkdir -p $(COVERAGE_DIR)
	@$(GO) test -count=1 -race -coverprofile=$(COVERAGE_DIR)/truststrap.out -covermode=atomic $(PKG_TRUSTSTRAP)
	@$(GO) tool cover -func=$(COVERAGE_DIR)/truststrap.out
	@printf "$(GREEN)truststrap coverage complete$(NC)\n"

## ============================================================================
## Benchmarks
## ============================================================================

bench-dane: ## Run dane package tests and benchmarks
	@printf "$(CYAN)Running dane benchmarks...$(NC)\n"
	@$(GOBENCH) $(PKG_DANE)
	@printf "$(GREEN)dane benchmarks complete$(NC)\n"

bench-noiseproto: ## Run noiseproto package tests and benchmarks
	@printf "$(CYAN)Running noiseproto benchmarks...$(NC)\n"
	@$(GOBENCH) $(PKG_NOISEPROTO)
	@printf "$(GREEN)noiseproto benchmarks complete$(NC)\n"

bench-p256proto: ## Run p256proto package tests and benchmarks
	@printf "$(CYAN)Running p256proto benchmarks...$(NC)\n"
	@$(GOBENCH) $(PKG_P256PROTO)
	@printf "$(GREEN)p256proto benchmarks complete$(NC)\n"

bench-spkipin: ## Run spkipin package tests and benchmarks
	@printf "$(CYAN)Running spkipin benchmarks...$(NC)\n"
	@$(GOBENCH) $(PKG_SPKIPIN)
	@printf "$(GREEN)spkipin benchmarks complete$(NC)\n"

bench-truststrap: ## Run the tests and benchmarks of all packages
	@printf "$(CYAN)Running all benchmarks...$(NC)\n"
	@$(GOBENCH) ./...
	@printf "$(GREEN)All benchmarks complete$(NC)\n"

## ============================================================================
## Integration Tests
## ============================================================================

# The suite drives a real CoreDNS server. The image contains coredns and the
# source, and nothing is mounted, so the host needs only Docker. CI runs this
# target.
integration-test: ## Run all integration tests (containerised)
	@printf "$(CYAN)Building integration test image...$(NC)\n"
	@# `docker build` does not inherit this shell's environment, and go.mod
	@# requires the module go-enclave. Where that module comes from a private
	@# server, the credential is in GIT_CONFIG_KEY_0. The recipe writes it to a
	@# file in a new temporary directory, outside the build context, and passes
	@# the file as a BuildKit secret, so the token is in no layer, no image
	@# metadata and no command line. Without the variable the file is empty and
	@# the build uses the public proxy. Never print the value.
	@set -eu; \
	umask 077; \
	secret_dir=$$(mktemp -d); \
	trap 'rm -rf "$$secret_dir"' EXIT INT TERM; \
	: > "$$secret_dir/gomodauth"; \
	if [ -n "$${GIT_CONFIG_KEY_0:-}" ]; then \
		printf '%s' "$$GIT_CONFIG_KEY_0" > "$$secret_dir/gomodauth"; \
		printf "$(CYAN)Using the staged Gitea module credential$(NC)\n"; \
	else \
		printf "$(YELLOW)No Gitea module credential in this environment; resolving from the public proxy$(NC)\n"; \
	fi; \
	DOCKER_BUILDKIT=1 $(DOCKER) build -f test/integration/Dockerfile \
		--secret id=gomodauth,src="$$secret_dir/gomodauth" \
		-t $(INTEGRATION_IMAGE) .
	@printf "$(CYAN)Running all integration tests...$(NC)\n"
	@$(DOCKER) run --rm $(INTEGRATION_IMAGE)
	@printf "$(GREEN)All integration tests passed$(NC)\n"

# The same suite without a container. The image runs this target. Use it directly
# if coredns is on PATH; the tests fail if it is not.
integration-test-host: build-cli ## Run all integration tests without a container (needs coredns on PATH)
	@printf "$(CYAN)Running all integration tests...$(NC)\n"
	@$(GOTEST) -v -tags=integration -timeout 120s ./test/integration/...
	@printf "$(GREEN)All integration tests passed$(NC)\n"

integration-test-bootstrap: build-cli ## Run the same tests as integration-test-host
	@printf "$(CYAN)Running bootstrap integration tests...$(NC)\n"
	@$(GOTEST) -v -tags=integration -timeout 120s ./test/integration/...
	@printf "$(GREEN)Bootstrap integration tests passed$(NC)\n"

## ============================================================================
## Code Quality
## ============================================================================

fmt: ## Format all Go source files
	@printf "$(CYAN)Formatting code...$(NC)\n"
	@gofmt -s -w .
	@printf "$(GREEN)Formatting complete$(NC)\n"

fmt-check: ## Check formatting without modifying files
	@printf "$(CYAN)Checking formatting...$(NC)\n"
	@test -z "$$(gofmt -l .)" || (printf "$(RED)Files need formatting:$(NC)\n" && gofmt -l . && exit 1)
	@printf "$(GREEN)Formatting check passed$(NC)\n"

check-insecure-tls: ## Enforce InsecureSkipVerify allowlist (fails on unapproved use)
	@printf "$(CYAN)Checking InsecureSkipVerify allowlist...$(NC)\n"
	@violations=$$(grep -rPn 'InsecureSkipVerify[[:space:]]*:[[:space:]]*true' --include="*.go" . \
		| grep -Pv '^[^:]+:[0-9]+:[[:space:]]*//' \
		| grep -v 'pkg/spkipin/pin.go' \
		| grep -v 'pkg/dane/tlsconfig.go' \
		| grep -v 'pkg/truststrap/tofu.go' \
		|| true); \
	if [ -n "$$violations" ]; then \
		printf "$(RED)FORBIDDEN InsecureSkipVerify outside allowlist:$(NC)\n"; \
		printf '%s\n' "$$violations"; \
		exit 1; \
	fi
	@printf "$(GREEN)InsecureSkipVerify allowlist check passed$(NC)\n"

# The Kotlin SDK is built with the host's Gradle. There is no checked-in Gradle
# wrapper, because a wrapper is a pair of scripts and this repository carries no
# shell scripts. The recipe refuses a Gradle older than GRADLE_MIN_MAJOR.
GRADLE ?= gradle
GRADLE_MIN_MAJOR := 9

test-sdk-kotlin: ## Build and test the Kotlin SDK with the host's Gradle (>= 9)
	@command -v $(GRADLE) >/dev/null 2>&1 || { \
		printf "$(RED)$(GRADLE) not found: install Gradle $(GRADLE_MIN_MAJOR)+ and a JDK 17+$(NC)\n"; exit 1; }
	@major=$$($(GRADLE) --version 2>/dev/null | awk '/^Gradle /{split($$2, v, "."); print v[1]; exit}'); \
	if [ -z "$$major" ] || [ "$$major" -lt $(GRADLE_MIN_MAJOR) ]; then \
		printf "$(RED)Gradle $(GRADLE_MIN_MAJOR)+ required, found '%s'$(NC)\n" "$$major"; exit 1; \
	fi
	@$(GRADLE) --project-dir sdk/kotlin --no-daemon test

# The public-releasability gate (docs/public-releasability/engineering.md). `make
# test` runs it too, as part of ./...; this target runs it alone. The check for
# lab values needs the patterns file that LABSTRINGS_PATTERNS names. Without it
# only the check for internal-only files runs.
check-releasability: ## Fail on internal-only files, and on lab values if LABSTRINGS_PATTERNS is set
	@printf "$(CYAN)Checking the tracked tree is publicly releasable...$(NC)\n"
	@$(GO) test -count=1 ./internal/labstrings/
	@printf "$(GREEN)Public-releasability gate passed$(NC)\n"

vet: ## Run go vet
	@printf "$(CYAN)Running go vet...$(NC)\n"
	@$(GO) vet ./...
	@printf "$(GREEN)go vet passed$(NC)\n"

lint: ## Run golangci-lint and actionlint
	@printf "$(CYAN)Running linter...$(NC)\n"
	@GOLANGCI_LINT_BIN=$$(command -v golangci-lint 2>/dev/null || echo "$$HOME/go/bin/golangci-lint"); \
	if [ -x "$$GOLANGCI_LINT_BIN" ]; then \
		if $$GOLANGCI_LINT_BIN run --timeout=5m ./...; then \
			printf "$(GREEN)Lint passed$(NC)\n"; \
		else \
			printf "$(RED)Linting failed$(NC)\n"; \
			exit 1; \
		fi \
	else \
		printf "$(RED)golangci-lint is required but not installed$(NC)\n"; \
		printf "$(YELLOW)  Install with: make install-tools$(NC)\n"; \
		exit 1; \
	fi
	@# actionlint checks the workflows, with the runner labels declared in
	@# .github/actionlint.yaml. shellcheck is required too: without it on PATH
	@# actionlint silently skips its SC* rules and exits 0.
	@printf "$(CYAN)Running actionlint...$(NC)\n"
	@command -v actionlint >/dev/null 2>&1 || { \
		printf "$(RED)actionlint is required but not on PATH$(NC)\n"; \
		printf "$(YELLOW)  Install with: go install github.com/rhysd/actionlint/cmd/actionlint@latest$(NC)\n"; \
		exit 1; }
	@command -v shellcheck >/dev/null 2>&1 || { \
		printf "$(RED)shellcheck is required by actionlint but not on PATH$(NC)\n"; \
		printf "$(YELLOW)  Install the pinned version with: make install-shellcheck$(NC)\n"; \
		exit 1; }
	@actionlint -config-file .github/actionlint.yaml && \
	printf "$(GREEN)actionlint passed$(NC)\n"

gosec: ## Run gosec security scanner (fails on medium+ severity)
	@printf "$(CYAN)Running security scanner...$(NC)\n"
	@mkdir -p $(BUILD_DIR)
	@GOSEC_BIN=$$(command -v gosec 2>/dev/null || echo "$$HOME/go/bin/gosec"); \
	if [ -x "$$GOSEC_BIN" ]; then \
		$$GOSEC_BIN -exclude=$(GOSEC_EXCLUDE) -severity medium -confidence medium \
			-exclude-dir=test -exclude-dir=testdata -exclude-dir=vendor \
			-exclude-generated \
			-fmt=text -out=$(BUILD_DIR)/gosec-report.txt ./... && \
		printf "$(GREEN)Security scan passed - no issues found$(NC)\n" && \
		printf "$(CYAN)Report: $(BUILD_DIR)/gosec-report.txt$(NC)\n" || \
		(printf "$(RED)Security issues found! See $(BUILD_DIR)/gosec-report.txt$(NC)\n" && \
		cat $(BUILD_DIR)/gosec-report.txt && exit 1); \
	else \
		printf "$(RED)gosec is required but not installed$(NC)\n"; \
		printf "$(YELLOW)  Install with: make install-gosec$(NC)\n"; \
		exit 1; \
	fi

vuln: ## Run govulncheck vulnerability scanner
	@printf "$(CYAN)Running vulnerability scanner...$(NC)\n"
	@GOVULNCHECK_BIN=$$(command -v govulncheck 2>/dev/null || echo "$$HOME/go/bin/govulncheck"); \
	if [ -x "$$GOVULNCHECK_BIN" ]; then \
		$$GOVULNCHECK_BIN ./... && \
		printf "$(GREEN)Vulnerability scan passed$(NC)\n"; \
	else \
		printf "$(RED)govulncheck is required but not installed$(NC)\n"; \
		printf "$(YELLOW)  Install with: make install-govulncheck$(NC)\n"; \
		exit 1; \
	fi

mod-verify: ## Verify module integrity against go.sum
	@printf "$(CYAN)Verifying module integrity...$(NC)\n"
	@$(GO) mod verify
	@printf "$(GREEN)Module integrity verified$(NC)\n"

# Both trivy targets fail if trivy is not on PATH, and print this hint. A scan
# that did not run must not look like one that passed.
TRIVY_MISSING_HINT = printf "$(RED)trivy is required but not on PATH$(NC)\n"; \
	printf "$(YELLOW)  Install the pinned version with: make install-trivy (installs to $(TRIVY_INSTALL_DIR); put that directory on PATH)$(NC)\n"; \
	exit 1

trivy: ## Run Trivy filesystem scan (dependency CVEs + leaked secrets)
	@printf "$(CYAN)Running Trivy filesystem scan...$(NC)\n"
	@TRIVY_BIN=$$(command -v trivy 2>/dev/null); \
	if [ -n "$$TRIVY_BIN" ]; then \
		$$TRIVY_BIN fs --scanners vuln,secret --severity CRITICAL,HIGH --exit-code 1 . && \
		printf "$(GREEN)Trivy scan passed - no critical/high findings$(NC)\n"; \
	else \
		$(TRIVY_MISSING_HINT); \
	fi

trivy-image: ## Scan the image that docker-build made for critical/high CVEs
	@printf "$(CYAN)Running Trivy image scan on $(DOCKER_IMAGE):$(DOCKER_TAG)...$(NC)\n"
	@TRIVY_BIN=$$(command -v trivy 2>/dev/null); \
	if [ -n "$$TRIVY_BIN" ]; then \
		$$TRIVY_BIN image --scanners vuln --severity CRITICAL,HIGH --exit-code 1 $(DOCKER_IMAGE):$(DOCKER_TAG) && \
		printf "$(GREEN)Trivy image scan passed$(NC)\n"; \
	else \
		$(TRIVY_MISSING_HINT); \
	fi

# The security job in .github/workflows/ci.yml runs gosec, govulncheck and `go mod
# verify` with its own commands, and the nightly workflow runs trivy. Keep them
# in step with the targets here. The container image is not part of this target:
# docker-build scans it.
security: gosec vuln mod-verify trivy ## Run the full security suite (gosec, govulncheck, go mod verify, trivy fs)
	@printf "$(GREEN)Security suite passed$(NC)\n"

check: fmt-check vet lint security ## Run all code quality and security checks
	@printf "$(GREEN)All checks passed$(NC)\n"

## ============================================================================
## CI Pipeline
## ============================================================================

ci-local: deps fmt-check vet lint security build test test-release-alpha coverage ## Run checks, build, unit tests and coverage (no integration, FIPS or Kotlin tests)
	@printf "$(GREEN)CI pipeline complete$(NC)\n"

ci: ci-local ## Alias for ci-local

## ============================================================================
## Tool Installation
## ============================================================================

install-gosec: ## Install gosec security scanner
	@printf "$(CYAN)Installing gosec...$(NC)\n"
	@if ! command -v gosec >/dev/null 2>&1 && ! [ -x "$$HOME/go/bin/gosec" ]; then \
		$(GO) install github.com/securego/gosec/v2/cmd/gosec@latest; \
		printf "$(GREEN)gosec installed$(NC)\n"; \
	else \
		printf "$(GREEN)gosec already installed$(NC)\n"; \
	fi

install-govulncheck: ## Install govulncheck vulnerability scanner
	@printf "$(CYAN)Installing govulncheck...$(NC)\n"
	@if ! command -v govulncheck >/dev/null 2>&1 && ! [ -x "$$HOME/go/bin/govulncheck" ]; then \
		$(GO) install golang.org/x/vuln/cmd/govulncheck@latest; \
		printf "$(GREEN)govulncheck installed$(NC)\n"; \
	else \
		printf "$(GREEN)govulncheck already installed$(NC)\n"; \
	fi

# ---- pinned, checksum-verified tool installers ----
#
# install-trivy and install-shellcheck work the same way:
#
#   - The version is pinned. If the install directory holds another version, it
#     is replaced.
#   - The download is checked against a SHA-256 before anything in it is
#     executed, and no downloaded script is ever run.
#   - A checksum mismatch stops the install. Do not work around it: run the
#     target again, and if it persists, escalate before you install anything.
#
# The two checksums do not prove the same thing:
#
#   trivy       The expected SHA-256 comes from the checksums file of the same
#               upstream release. That catches a download damaged or changed in
#               transit. It is not a signature: it does not catch a compromised
#               release in which both files were replaced.
#   shellcheck  The expected SHA-256 is pinned below. A compromised release
#               cannot change it. When you change SHELLCHECK_VERSION, update both
#               hashes in the same commit, or the install stops on a mismatch.
#
# The trivy version is declared only in .trivy-version. install-trivy and
# .github/workflows/nightly.yml both read it. The lint job of
# .github/workflows/ci.yml runs `make install-shellcheck`, because actionlint
# silently skips its SC* rules if shellcheck is not on PATH.
TRIVY_INSTALL_DIR      ?= $(shell $(GO) env GOPATH)/bin
SHELLCHECK_INSTALL_DIR ?= $(shell $(GO) env GOPATH)/bin
SHELLCHECK_VERSION     := 0.11.0
SHELLCHECK_SHA256_x86_64  := 8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
SHELLCHECK_SHA256_aarch64 := 12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588

install-trivy: ## Install Trivy vulnerability scanner (pinned, checksum-verified)
	@printf "$(CYAN)Installing trivy...$(NC)\n"
	@set -eu; \
	install_dir='$(TRIVY_INSTALL_DIR)'; \
	test -n "$$install_dir" || { echo "error: TRIVY_INSTALL_DIR is empty" >&2; exit 2; }; \
	test -f .trivy-version || { echo "error: .trivy-version is missing" >&2; exit 1; }; \
	version=$$(tr -d ' \t\n\r' < .trivy-version); \
	printf '%s' "$$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { \
		echo "error: trivy version '$$version' is not a bare semver (expected e.g. 0.75.0)" >&2; exit 1; }; \
	for tool in curl tar sha256sum; do \
		command -v "$$tool" >/dev/null 2>&1 || { echo "error: $$tool is required and was not found" >&2; exit 1; }; \
	done; \
	case "$$(uname -s):$$(uname -m)" in \
		Linux:x86_64)               artifact="trivy_$${version}_Linux-64bit.tar.gz" ;; \
		Linux:aarch64|Linux:arm64)  artifact="trivy_$${version}_Linux-ARM64.tar.gz" ;; \
		*) echo "error: unsupported platform $$(uname -s)/$$(uname -m) -- add its artifact name here" >&2; exit 1 ;; \
	esac; \
	if [ -x "$$install_dir/trivy" ]; then \
		current=$$("$$install_dir/trivy" --version 2>/dev/null | head -1 | sed -n 's/^Version: \([0-9.]*\).*/\1/p'); \
		if [ "$$current" = "$$version" ]; then echo "trivy $$version already installed at $$install_dir/trivy"; exit 0; fi; \
	fi; \
	base="https://github.com/aquasecurity/trivy/releases/download/v$$version"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT INT TERM; \
	echo "-> downloading trivy $$version ($$artifact)"; \
	curl -sSfL --proto '=https' --tlsv1.2 -o "$$tmp/$$artifact" "$$base/$$artifact"; \
	curl -sSfL --proto '=https' --tlsv1.2 -o "$$tmp/checksums.txt" "$$base/trivy_$${version}_checksums.txt"; \
	echo "-> verifying SHA-256"; \
	grep -F " $$artifact" "$$tmp/checksums.txt" > "$$tmp/expected.sha256" || { \
		echo "error: $$artifact is not listed in the published checksums file" >&2; exit 1; }; \
	[ "$$(wc -l < "$$tmp/expected.sha256")" -eq 1 ] || { \
		echo "error: expected exactly one checksum line for $$artifact" >&2; exit 1; }; \
	(cd "$$tmp" && sha256sum -c expected.sha256) || { \
		echo "error: CHECKSUM MISMATCH for $$artifact -- refusing to install" >&2; \
		echo "       Do not work around this. Re-run; if it persists, treat it as a" >&2; \
		echo "       supply-chain event and escalate before installing anything." >&2; exit 1; }; \
	mkdir -p "$$install_dir"; \
	tar -xzf "$$tmp/$$artifact" -C "$$tmp" trivy; \
	install -m 0755 "$$tmp/trivy" "$$install_dir/trivy"; \
	"$$install_dir/trivy" --version | head -1; \
	echo "trivy $$version installed at $$install_dir/trivy"

install-shellcheck: ## Install shellcheck for actionlint's SC* rules (pinned, checksum-verified)
	@printf "$(CYAN)Installing shellcheck...$(NC)\n"
	@set -eu; \
	install_dir='$(SHELLCHECK_INSTALL_DIR)'; \
	version='$(SHELLCHECK_VERSION)'; \
	test -n "$$install_dir" || { echo "error: SHELLCHECK_INSTALL_DIR is empty" >&2; exit 2; }; \
	for tool in curl tar xz sha256sum; do \
		command -v "$$tool" >/dev/null 2>&1 || { echo "error: $$tool is required and was not found" >&2; exit 1; }; \
	done; \
	case "$$(uname -s):$$(uname -m)" in \
		Linux:x86_64)               arch=x86_64;  expected='$(SHELLCHECK_SHA256_x86_64)' ;; \
		Linux:aarch64|Linux:arm64)  arch=aarch64; expected='$(SHELLCHECK_SHA256_aarch64)' ;; \
		*) echo "error: unsupported platform $$(uname -s)/$$(uname -m) -- add its artifact name and checksum here" >&2; exit 1 ;; \
	esac; \
	artifact="shellcheck-v$$version.linux.$$arch.tar.xz"; \
	if [ -x "$$install_dir/shellcheck" ]; then \
		current=$$("$$install_dir/shellcheck" --version 2>/dev/null | sed -n 's/^version: \([0-9.]*\).*/\1/p'); \
		if [ "$$current" = "$$version" ]; then echo "shellcheck $$version already installed at $$install_dir/shellcheck"; exit 0; fi; \
	fi; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT INT TERM; \
	echo "-> downloading shellcheck $$version ($$artifact)"; \
	curl -sSfL --proto '=https' --tlsv1.2 -o "$$tmp/$$artifact" \
		"https://github.com/koalaman/shellcheck/releases/download/v$$version/$$artifact"; \
	echo "-> verifying SHA-256 (pinned in this Makefile)"; \
	printf '%s  %s\n' "$$expected" "$$artifact" > "$$tmp/expected.sha256"; \
	(cd "$$tmp" && sha256sum -c expected.sha256) || { \
		echo "error: CHECKSUM MISMATCH for $$artifact -- refusing to install" >&2; \
		echo "       Do not work around this. Re-run; if it persists, treat it as a" >&2; \
		echo "       supply-chain event and escalate before installing anything." >&2; exit 1; }; \
	mkdir -p "$$install_dir"; \
	tar -xJf "$$tmp/$$artifact" -C "$$tmp" "shellcheck-v$$version/shellcheck"; \
	install -m 0755 "$$tmp/shellcheck-v$$version/shellcheck" "$$install_dir/shellcheck"; \
	"$$install_dir/shellcheck" --version | sed -n '2p'; \
	echo "shellcheck $$version installed at $$install_dir/shellcheck"

install-tools: install-gosec install-govulncheck install-trivy install-shellcheck ## Install gosec, govulncheck, trivy, shellcheck and golangci-lint (not actionlint)
	@printf "$(CYAN)Installing golangci-lint...$(NC)\n"
	@if ! command -v golangci-lint >/dev/null 2>&1 && ! [ -x "$$HOME/go/bin/golangci-lint" ]; then \
		$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION); \
		printf "$(GREEN)golangci-lint installed$(NC)\n"; \
	else \
		printf "$(GREEN)golangci-lint already installed$(NC)\n"; \
	fi
	@printf "$(GREEN)All tools installed$(NC)\n"

## ============================================================================
## Docker
## ============================================================================

docker-build: ## Build Docker image and scan it with Trivy
	@printf "$(CYAN)Building Docker image $(DOCKER_IMAGE):$(DOCKER_TAG)...$(NC)\n"
	@$(DOCKER) build -t $(DOCKER_IMAGE):$(DOCKER_TAG) -t $(DOCKER_IMAGE):latest .
	@printf "$(GREEN)Docker image built$(NC)\n"
	@$(MAKE) --no-print-directory trivy-image

docker-run: ## Run the image that docker-build made, with no arguments
	@printf "$(CYAN)Running Docker container...$(NC)\n"
	@$(DOCKER) run --rm $(DOCKER_IMAGE):$(DOCKER_TAG)
	@printf "$(GREEN)Docker container exited$(NC)\n"

## ============================================================================
## Versioning
## ============================================================================

version: ## Display current version
	@printf "$(CYAN)Version: $(BUILD_VERSION)$(NC)\n"

bump-major: ## Bump major version
	@printf "$(CYAN)Bumping major version...$(NC)\n"
	@MAJOR=$$(echo $(BUILD_VERSION) | cut -d. -f1); \
	NEW_MAJOR=$$(($$MAJOR + 1)); \
	echo "$$NEW_MAJOR.0.0" > VERSION; \
	printf "$(GREEN)Version bumped to $$(cat VERSION)$(NC)\n"

bump-minor: ## Bump minor version
	@printf "$(CYAN)Bumping minor version...$(NC)\n"
	@MAJOR=$$(echo $(BUILD_VERSION) | cut -d. -f1); \
	MINOR=$$(echo $(BUILD_VERSION) | cut -d. -f2); \
	NEW_MINOR=$$(($$MINOR + 1)); \
	echo "$$MAJOR.$$NEW_MINOR.0" > VERSION; \
	printf "$(GREEN)Version bumped to $$(cat VERSION)$(NC)\n"

bump-patch: ## Bump patch version
	@printf "$(CYAN)Bumping patch version...$(NC)\n"
	@MAJOR=$$(echo $(BUILD_VERSION) | cut -d. -f1); \
	MINOR=$$(echo $(BUILD_VERSION) | cut -d. -f2); \
	PATCH=$$(echo $(BUILD_VERSION) | cut -d. -f3 | cut -d- -f1); \
	NEW_PATCH=$$(($$PATCH + 1)); \
	echo "$$MAJOR.$$MINOR.$$NEW_PATCH" > VERSION; \
	printf "$(GREEN)Version bumped to $$(cat VERSION)$(NC)\n"

## ============================================================================
## Release
## ============================================================================

release: check test build-cli ## Run checks and tests and build the CLI (publishes nothing)
	@printf "$(GREEN)Release $(BUILD_VERSION) ready$(NC)\n"

release-binaries: ## Build linux, darwin and windows binaries for amd64 and arm64 in dist/
	@printf "$(CYAN)Building release binaries...$(NC)\n"
	@mkdir -p dist
	@$(GO_ENV) GOOS=linux GOARCH=amd64 $(GO) build $(LDFLAGS) -o dist/truststrap-linux-amd64 ./cmd/truststrap
	@$(GO_ENV) GOOS=linux GOARCH=arm64 $(GO) build $(LDFLAGS) -o dist/truststrap-linux-arm64 ./cmd/truststrap
	@$(GO_ENV) GOOS=darwin GOARCH=amd64 $(GO) build $(LDFLAGS) -o dist/truststrap-darwin-amd64 ./cmd/truststrap
	@$(GO_ENV) GOOS=darwin GOARCH=arm64 $(GO) build $(LDFLAGS) -o dist/truststrap-darwin-arm64 ./cmd/truststrap
	@$(GO_ENV) GOOS=windows GOARCH=amd64 $(GO) build $(LDFLAGS) -o dist/truststrap-windows-amd64.exe ./cmd/truststrap
	@$(GO_ENV) GOOS=windows GOARCH=arm64 $(GO) build $(LDFLAGS) -o dist/truststrap-windows-arm64.exe ./cmd/truststrap
	@printf "$(GREEN)Release binaries built in dist/$(NC)\n"

## ============================================================================
## Help
## ============================================================================

help: ## Show this help message
	@printf "$(CYAN)$(PROJECT) v$(BUILD_VERSION)$(NC)\n"
	@printf "$(CYAN)=============================$(NC)\n"
	@# -h: MAKEFILE_LIST names more than one file, and without -h grep puts the
	@# file name before each match, where awk would print it as the target name.
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "$(CYAN)%-28s$(NC) %s\n", $$1, $$2}'

# Ignore any go.work file: builds use the module versions in go.mod.
export GOWORK=off

# ---- dependency update and release targets ----
#
# deps-latest updates each direct github.com/jeremyhahn dependency to its highest
# version, -alpha prereleases included, and skips one that go.mod replaces with a
# local directory. `go get <module>@latest` is not enough: it prefers a version
# without a prerelease suffix, even an older one.
#
# release-alpha (make/release-alpha.mk) commits VERSION, tags the commit and
# pushes both to RELEASE_REMOTE.

.PHONY: deps-latest test-release-alpha test-sdk-kotlin

# A published release tag must never be moved or deleted, so a fault in the
# release recipe cannot be undone. That is why the recipe has its own tests
# (internal/releasealpha). They run make/release-alpha.mk as this Makefile
# includes and configures it, not a copy written for the test.
#
# The tests use throwaway repositories, a local bare repository as the remote and
# a stand-in for the AGENT_GIT wrapper. They need no network, no signing key and
# no `dev` remote. `make test` runs them too, as part of ./...; this target runs
# them alone.
test-release-alpha: ## Test the vendored release-alpha recipe as included (hermetic)
	@$(GO) test -count=1 ./internal/releasealpha/

# `include`, not `-include`: if the file is missing, make must stop with an error.
# The line comes after the wiring at the top of this file because the template
# reads those variables while it is parsed.
#
# `make help` does not list release-alpha, because the vendored template has no
# `##` text for it. Usage: `make release-alpha VERSION=vX.Y.Z-alpha`.
include make/release-alpha.mk

deps-latest: ## Update direct github.com/jeremyhahn modules to their highest version, then tidy
	@GOWORK=off sh -c ' \
	SELF=$$(go list -m); \
	for m in $$(go list -m -f "{{if not .Indirect}}{{.Path}}{{end}}" all 2>/dev/null | grep "^github.com/jeremyhahn/" | grep -vx "$$SELF"); do \
	  case "$$(go list -m -f "{{if .Replace}}{{.Replace.Path}}{{end}}" "$$m" 2>/dev/null)" in .*|/*) continue;; esac; \
	  V=$$(go list -m -versions "$$m" 2>/dev/null | tr " " "\n" | tail -1); \
	  if [ -n "$$V" ] && [ "$$V" != "$$m" ]; then go get "$$m@$$V" || exit 1; fi; \
	done; go mod tidy'
