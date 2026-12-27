# Copyright (c) 2025 Jeremy Hahn
# Copyright (c) 2025 Automate The Things, LLC
# SPDX-License-Identifier: Apache-2.0

FROM golang:1.27.5-bookworm

# make runs the project's targets, and xz-utils unpacks the shellcheck archive.
RUN apt-get update && apt-get install -y --no-install-recommends \
    gdb jq tree git vim curl wget ca-certificates openssl bind9-dnsutils \
    make xz-utils \
    && rm -rf /var/lib/apt/lists/*

# The three archives below are chosen by the architecture of the image. The
# build stops on any architecture other than amd64 and arm64, and on an archive
# that does not match its SHA-256. When you change a version, change both of its
# checksums too.

# CoreDNS, for `make integration-test-host`. The checksums are the ones that the
# CoreDNS release publishes next to each archive.
RUN set -eu; \
    version=1.12.0; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) sha256=c835bd5e9ba9a98df9631e5a3f0effc60f03ccb9c687c91ae2c85ebf7ab1fc34 ;; \
        arm64) sha256=4946f3110fee46e53acfaef51ebc1a5a844b50411974fd652fa6935128f56271 ;; \
        *) echo "error: no CoreDNS checksum for architecture $arch; this image supports amd64 and arm64" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/coredns.tgz \
        "https://github.com/coredns/coredns/releases/download/v${version}/coredns_${version}_linux_${arch}.tgz"; \
    echo "$sha256  /tmp/coredns.tgz" | sha256sum -c -; \
    tar -xzf /tmp/coredns.tgz -C /usr/local/bin --no-same-owner coredns; \
    rm /tmp/coredns.tgz; \
    coredns -version

# shellcheck, for `make lint`: actionlint uses it to check the shell code in the
# workflows. Keep the version and the checksums equal to SHELLCHECK_VERSION and
# SHELLCHECK_SHA256_* in the Makefile.
RUN set -eu; \
    version=0.11.0; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) name=x86_64; sha256=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198 ;; \
        arm64) name=aarch64; sha256=12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588 ;; \
        *) echo "error: no shellcheck checksum for architecture $arch; this image supports amd64 and arm64" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/shellcheck.tar.xz \
        "https://github.com/koalaman/shellcheck/releases/download/v${version}/shellcheck-v${version}.linux.${name}.tar.xz"; \
    echo "$sha256  /tmp/shellcheck.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/shellcheck.tar.xz -C /usr/local/bin --no-same-owner --strip-components=1 \
        "shellcheck-v${version}/shellcheck"; \
    rm /tmp/shellcheck.tar.xz; \
    shellcheck --version

# Trivy, for `make trivy`. Keep the version equal to .trivy-version. The
# checksums come from the checksums file of the Trivy release.
RUN set -eu; \
    version=0.75.0; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) name=Linux-64bit; sha256=c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f ;; \
        arm64) name=Linux-ARM64; sha256=a1ee9f6ffb7d112b64ff726a2a0717c21175c1114361391f4a132956751a13b3 ;; \
        *) echo "error: no Trivy checksum for architecture $arch; this image supports amd64 and arm64" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/trivy.tar.gz \
        "https://github.com/aquasecurity/trivy/releases/download/v${version}/trivy_${version}_${name}.tar.gz"; \
    echo "$sha256  /tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin --no-same-owner trivy; \
    rm /tmp/trivy.tar.gz; \
    trivy --version

# Go tools for `make lint`, `make gosec` and `make vuln`. Keep these versions
# equal to the ones that .github/workflows/ci.yml installs.
RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 && \
    go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 && \
    go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0 && \
    go install golang.org/x/vuln/cmd/govulncheck@v1.9.0

# goimports and staticcheck, to run by hand. No make target calls them. These
# are the versions that golangci-lint v2.14.0 has in its go.mod file, so they
# work like the same checks in `make lint`.
RUN go install golang.org/x/tools/cmd/goimports@v0.50.0 && \
    go install honnef.co/go/tools/cmd/staticcheck@v0.8.1

WORKDIR /workspace
