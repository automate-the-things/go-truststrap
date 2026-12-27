# syntax=docker/dockerfile:1.7
# The syntax directive pins the BuildKit frontend that provides the secret
# mount below. Without it an older frontend rejects the RUN as a parse error
# rather than building without the secret.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS builder
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.0.0-dev
WORKDIR /build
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
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /build/bin/truststrap ./cmd/truststrap

FROM gcr.io/distroless/static-debian12
COPY --from=builder /build/bin/truststrap /usr/local/bin/truststrap
COPY --from=builder /build/LICENSE /licenses/LICENSE
ENTRYPOINT ["truststrap"]
