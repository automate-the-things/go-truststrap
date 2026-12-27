# syntax=docker/dockerfile:1.7
# Copyright 2026 Jeremy Hahn
# SPDX-License-Identifier: Apache-2.0
#
# Integration test image.
#
# `make integration-test` builds this image from the repository root and runs it.
# The suite starts a CoreDNS server that serves the TLSA records the DANE tests
# look up, so it needs a coredns binary on PATH.
#
# The image contains coredns, the Go modules and a copy of the source, and
# nothing is mounted at run time, so the host needs only Docker.
FROM golang:1.27.5-bookworm

# make builds the CLI and runs the suite. The suite makes its own certificates in
# Go (fixtures_test.go), so the image needs no openssl.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        make \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# `go install` builds CoreDNS from the Go module proxy with the toolchain that is
# already in the image, so no release has to be looked up or downloaded from
# GitHub. The version is not pinned: a build that does not reuse a cached layer
# installs the latest release.
#
# The step makes up to three attempts, because a network error at the module proxy
# or the checksum database would otherwise fail the whole build. `command -v`
# fails the step if none of them installed the binary.
RUN for attempt in 1 2 3; do \
        go install github.com/coredns/coredns@latest && break; \
        echo "coredns install attempt ${attempt} failed; retrying"; \
        sleep 5; \
    done; \
    command -v coredns

WORKDIR /workspace

# Dependencies first so a source-only change does not re-download them.
COPY go.mod go.sum ./
# The gomodauth secret is optional. It lets `go mod download` fetch the
# github.com/jeremyhahn modules in go.mod from a private Git server. Without it,
# the modules come from the public Go module proxy.
#
# The secret holds one Git configuration key, url.<address with token>.insteadOf,
# which redirects https://github.com/jeremyhahn/ to that server. It is mounted
# for this RUN only and is not a build argument or an ENV, so it stays out of the
# image layers and the build history. The quoted "$(cat ...)" takes the value as
# plain text; the shell does not run it.
RUN --mount=type=secret,id=gomodauth \
    set -eu; \
    if [ -s /run/secrets/gomodauth ]; then \
        export GOPRIVATE='github.com/jeremyhahn/*'; \
        export GIT_CONFIG_COUNT=1; \
        export GIT_CONFIG_KEY_0="$(cat /run/secrets/gomodauth)"; \
        export GIT_CONFIG_VALUE_0='https://github.com/jeremyhahn/'; \
    fi; \
    go mod download

COPY . .

# The suite generates new test keys and certificates on every run, so the image
# contains none.
CMD ["make", "integration-test-host"]
