# TrustStrap

**Securely bootstrap CA trust before TLS is available.** TrustStrap is a Go library, a command-line tool and a small server for people who run or build PKI-secured systems. When a new node joins a PKI-secured infrastructure, it needs the CA certificate to establish TLS connections -- but without the CA certificate, it can't connect to get it. TrustStrap breaks this chicken-and-egg problem by fetching CA certificates through channels that do not depend on that CA certificate.

## Features

- **Automatic fallback**: tries the configured methods in priority order and returns the first success. [Architecture](docs/auto-bootstrap/architecture.md)
- **DANE/TLSA**: checks the server against TLSA records (RFC 6698). [Architecture](docs/dane/architecture.md)
- **SPKI Pinning**: TLS 1.3 with a SHA-256 SubjectPublicKeyInfo pin. The client pins the server, or each side pins the other. [Architecture](docs/spki-pinning/architecture.md)
- **Direct HTTPS**: an HTTPS request checked against the system trust store. [Architecture](docs/direct-https/architecture.md)
- **TOFU**: trust-on-first-use, opt-in. [Semantics and caveat](#tofu-semantics-and-security-caveat)
- **Embedded**: an in-process call with no network. [Engineering](docs/embedded/engineering.md)
- **Bootstrap server**: `truststrap serve` serves a CA bundle over TLS 1.3. [User guide](docs/bootstrap-server/user.md)
- **FIPS 140-3 mode**: every method and the server run under the Go Cryptographic Module's FIPS 140-3 only mode. [Architecture](docs/fips/architecture.md)
- **CLI**: fetches and serves bundles, shows SPKI pins, and generates and verifies TLSA records. [Reference](docs/cli/cli.md)
- **Kotlin**: Kotlin/JVM client SDK; `make test-sdk-kotlin` builds and tests it. Source in [`sdk/kotlin/`](sdk/kotlin/)

## Install

### Library

```bash
go get github.com/jeremyhahn/go-truststrap
```

It needs the Go version named in [`go.mod`](go.mod) and does not use cgo.

### CLI

```bash
go install github.com/jeremyhahn/go-truststrap/cmd/truststrap@latest
```

For pre-built binaries, see [Installing the CLI](docs/cli/user.md).

### Docker

Replace `<version>` with a release version, without the leading `v`.

```bash
docker pull ghcr.io/jeremyhahn/go-truststrap:<version>

# Run the bootstrap server
docker run -d --name truststrap \
  -p 8443:8443 \
  -v /path/to/ca-bundle.pem:/etc/truststrap/ca-bundle.pem:ro \
  -v truststrap-key:/var/lib/truststrap \
  ghcr.io/jeremyhahn/go-truststrap:<version> \
  serve \
    --bundle-file /etc/truststrap/ca-bundle.pem \
    --cert-file /var/lib/truststrap/truststrap-tls.crt \
    --key-file /var/lib/truststrap/truststrap-tls.key

# Print the pin that clients need
docker exec truststrap truststrap spki show \
  --cert-file /var/lib/truststrap/truststrap-tls.crt
```

The server creates a key and a self-signed certificate on first start. Keep them on a volume: a container recreated without them generates a new key, and clients that pinned the old one fail. The image runs as root unless you pass `--user`; that user then needs write access to the key directory.

### Service Deployment

The systemd unit runs `/usr/local/bin/truststrap` as the `truststrap` user and reads its settings from `/etc/truststrap/truststrap.env`. From a checkout of this repository:

```bash
# Binary
make build-cli
sudo install -m 0755 bin/truststrap /usr/local/bin/truststrap

# Service user
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin truststrap

# Configuration directory. The service creates its TLS key and certificate here
# on first start, so its user must be able to write to it.
sudo install -d -o truststrap -g truststrap -m 0750 /etc/truststrap
sudo install -m 0644 /path/to/ca-bundle.pem /etc/truststrap/ca-bundle.pem
sudo install -m 0600 init/truststrap.env /etc/truststrap/truststrap.env
# Without truststrap.yaml, serve picks up truststrap.env as its YAML file and fails.
sudo install -m 0644 configs/truststrap.yaml.example /etc/truststrap/truststrap.yaml

# Unit
sudo install -m 0644 init/truststrap.service /etc/systemd/system/truststrap.service
sudo systemctl daemon-reload
sudo systemctl enable --now truststrap

# Print the pin that clients need
sudo /usr/local/bin/truststrap spki show --cert-file /etc/truststrap/truststrap-tls.crt
```

See [Running the bootstrap server](docs/bootstrap-server/user.md) for configuration, Compose and hosts without systemd.

## Quick start

Serve a CA bundle and fetch it back over pinned TLS, on one machine. This needs the `truststrap` command and `openssl`, which makes a throwaway CA certificate. Run it in an empty directory:

```bash
# A throwaway CA certificate
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Example CA" \
  -keyout ca-key.pem -out ca-bundle.pem

# Serve the bundle in the background. The first start makes the server's key
# and a self-signed certificate.
truststrap serve --bundle-file ca-bundle.pem --listen 127.0.0.1:8443 &
sleep 1

# The pin of the server's key; the first line printed is "SPKI SHA-256: <hex>"
PIN=$(truststrap spki show --cert-file truststrap-tls.crt | awk 'NR==1 {print $3}')

# Fetch the bundle with nothing but the pin
truststrap spki fetch --server-url https://127.0.0.1:8443 --pin "$PIN" --output fetched.pem

kill $!
```

`fetched.pem` now holds the CA certificate. In the examples below, replace the host names and pins with your own.

### Fetch from Go

The `AutoFetch` one-liner tries the configured methods in priority order (DANE, SPKI, Direct) and returns the first success:

```go
package main

import (
    "context"
    "crypto/x509"
    "fmt"
    "os"

    "github.com/jeremyhahn/go-truststrap/pkg/truststrap"
)

func main() {
    resp, err := truststrap.AutoFetch(context.Background(), &truststrap.AutoConfig{
        DANE: &truststrap.DANEConfig{
            ServerURL: "https://kms.example.com:8443",
            // Does not require DNSSEC-validated answers; the example below does.
            DNSServer: "127.0.0.1:53",
        },
        SPKI: &truststrap.SPKIConfig{
            ServerURL:     "https://kms.example.com:8443",
            SPKIPinSHA256: "ef56ab78...", // 64-char hex SHA-256 SPKI pin
        },
        Direct: &truststrap.DirectConfig{
            ServerURL: "https://kms.example.com:8443",
        },
    })
    if err != nil {
        fmt.Fprintf(os.Stderr, "bootstrap failed: %v\n", err)
        os.Exit(1)
    }

    // The library returns the bundle; installing it is the caller's step.
    pool := x509.NewCertPool()
    pool.AppendCertsFromPEM(resp.BundlePEM)
    fmt.Printf("Bootstrapped %d CA certificates\n", len(resp.Certificates))
}
```

Configure only methods you accept and have credentials for. AutoFetch skips any method with a nil config, and a method that fails falls through to the next one in the order:

```go
// DANE-only, refusing answers that are not marked as DNSSEC-validated.
// RequireAD is false unless you set it, and the AD flag is only as good as
// the resolver that sets it and the path to it: use a validating resolver on
// this host, or reach one over an authenticated channel (UseTLS).
resolver, err := dane.NewResolver(&dane.ResolverConfig{ // pkg/dane
    Server:    "127.0.0.1:53",
    RequireAD: true,
})
if err != nil {
    return err
}
resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    DANE: &truststrap.DANEConfig{
        ServerURL: "https://kms.example.com:8443",
        Resolver:  resolver,
    },
})
```

```go
// Two-sided SPKI pinning: the server serves only the client it has pinned.
// Start it with `truststrap serve --client-pin <the client's pin>`.
clientCert, err := tls.LoadX509KeyPair("client.crt", "client.key") // self-signed is enough
if err != nil {
    return err
}
resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    SPKI: &truststrap.SPKIConfig{
        ServerURL:     "https://kms.example.com:8443",
        SPKIPinSHA256: "ef56ab78...", // the server's pin
        Certificate:   &clientCert,
    },
})
```

```go
// TOFU -- trust-on-first-use. NewMemoryPinStore keeps pins for this process
// only; use a durable PinStore in production.
store := truststrap.NewMemoryPinStore() // or a replicated implementation
resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    MethodOrder: []truststrap.Method{truststrap.MethodTOFU},
    TOFU: &truststrap.TOFUConfig{
        ServerURL: "https://kms.example.com:8443",
        PinStore:  store,
        // ConfirmFunc is optional; nil means auto-accept with a warning log.
        ConfirmFunc: func(ctx context.Context, pin *truststrap.Pin) error {
            fmt.Printf("TOFU: accepting pin %s for %s:%d\n",
                pin.SPKISHA256, pin.Host, pin.Port)
            return nil
        },
    },
})
```

### Fetch from the command line

```bash
# Auto-fetch: tries methods in priority order, returns first success
truststrap fetch \
  --dane-hostname kms.example.com \
  --dane-port 8443 \
  --server-url https://kms.example.com:8443 \
  --spki-pin <hex-sha256> \
  --output ca-bundle.pem

# DANE-only
truststrap dane fetch \
  --server-url https://kms.example.com:8443 \
  --hostname kms.example.com \
  --port 8443

# SPKI-only
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <hex-sha256>

# Run the bootstrap server (serves the CA bundle to clients)
truststrap serve --bundle-file ca-bundle.pem

# Generate DANE/TLSA records for your CA certificate
truststrap dane generate --cert-file ca.pem --hostname kms.example.com --port 8443
```

## Configuration

Settings are command-line flags; the [CLI reference](docs/cli/cli.md) lists them. The environment supplies these:

| Variable | Purpose | Default | Required | Source |
|----------|---------|---------|----------|--------|
| `TRUSTSTRAP_SERVE_LISTEN` | Listen address of `truststrap serve` | `:8443` | No | Process environment |
| `TRUSTSTRAP_BUNDLE_FILE` | CA bundle to serve, passed as `--bundle-file` | `/etc/truststrap/ca-bundle.pem` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_CERT_FILE` | Server certificate chain, passed as `--cert-file` | `/etc/truststrap/truststrap-tls.crt` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_KEY_FILE` | Private key of that certificate, passed as `--key-file` | `/etc/truststrap/truststrap-tls.key` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_LISTEN` | Listen address, passed as `--listen` | `:8443` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_MAX_CONNECTIONS` | Concurrent connection limit, passed as `--max-connections` | `100` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_LOG_FORMAT` | `text` or `json`, passed as `--log-format` | `text` | With the systemd unit | Unit's environment file |
| `LABSTRINGS_PATTERNS` | Absolute path of the [patterns file](docs/public-releasability/engineering.md#the-patterns-file) for the public-releasability test | None; the content check then has no patterns | No | Developer or CI environment |

The process itself reads only `TRUSTSTRAP_SERVE_LISTEN`. The systemd unit expands the other `TRUSTSTRAP_` variables into flags; their defaults are the values in [`init/truststrap.env`](init/truststrap.env). The listen address can also come from `serve.listen` in `truststrap.yaml`. The precedence is flag, environment, file, default. See [Configuration sources](docs/cli/cli.md#configuration-sources).

## Bootstrap Methods

| Method | Trust Basis | Security | When to Use |
|--------|------------|----------|-------------|
| **DANE/TLSA** | TLSA records from DNS | Highest, but only with DNSSEC validation required; see [below](#dane-and-dnssec) | You control DNS, have DNSSEC deployed, and clients can reach a validating resolver over a trusted path |
| **SPKI Pinning** | SHA-256 hash of the server's SPKI, and of the client's in the two-sided form | High | You can distribute a hex pin out of band, for example by config management |
| **Direct HTTPS** | System trust store (OS CA bundle) | Baseline | Fallback when the OS already has a usable trust store |
| **Embedded** | In-process call (no network) | N/A | KMS runs in the same process |
| **TOFU** | First-use pin capture, then an SPKI pin check | Adaptive | Environments where no out-of-band credential is available; see caveat below |

By default AutoFetch tries DANE, SPKI and Direct, in that order, and returns the first success. Configure only methods you accept and your environment supports: unconfigured methods are skipped, and a failed method falls through to the next one.

- **Embedded** is not part of AutoFetch. Call `NewEmbeddedBootstrapper` directly.
- **TOFU** is opt-in. It runs only when `MethodOrder` includes `MethodTOFU` and `AutoConfig.TOFU` is set.

### DANE and DNSSEC

The DANE method checks the server's TLS certificate chain against the TLSA records it receives. Those records are DNSSEC-validated only when both of these hold:

- `DANEConfig.Resolver` is a resolver built with `dane.ResolverConfig{RequireAD: true}`. It refuses an answer without the DNS Authenticated Data (AD) flag.
- That resolver points at a validating DNS resolver over a trusted path, such as one on the same host or one reached over DNS-over-TLS. The library reads the AD flag; it does not validate DNSSEC signatures itself.

`RequireAD` is false by default. The resolver built from `DANEConfig.DNSServer` does not set it, and neither does the CLI, so both accept answers without the flag. With neither `Resolver` nor `DNSServer` set, the DANE method fails. See [DANE architecture](docs/dane/architecture.md).

### FIPS 140-3

Every method, the bootstrap server and the CLI run under `GODEBUG=fips140=only`,
with one code path. A FIPS build leaves nothing out and switches nothing.

`make test-fips` runs the build and the unit tests in that mode. See
[FIPS 140-3 mode](docs/fips/architecture.md).

### TOFU Semantics and Security Caveat

`TOFUBootstrapper` implements trust-on-first-use SPKI pinning:

1. **First connection**: a TLS handshake is performed solely to capture the server's leaf certificate SPKI pin. No application data is exchanged over this unverified connection. The captured pin is passed to an optional `ConfirmFunc` before being persisted via the `PinStore` interface; without a `ConfirmFunc` the pin is accepted with a warning in the log.
2. **Subsequent connections**: the stored pin is retrieved and used for the SPKI pin check, as in `SPKIBootstrapper`. On a pin mismatch, the TOFU method returns an error; a later connection does not update the stored pin.

**Security caveat**: the first connection is by definition unauthenticated. An attacker who can intercept the initial dial can substitute their own certificate. TOFU is appropriate only when:
- A stronger method (DANE, SPKI) is unavailable at the time of first contact, AND
- The environment is trusted enough that the first dial is unlikely to be intercepted (e.g. a provisioning VLAN, localhost, or a private network segment).

Downstream projects should back the `PinStore` interface with replicated, durable storage (e.g. a Raft KV store) so pins are consistent across cluster members and survive process restarts. `MemoryPinStore` is provided for ephemeral processes and unit tests.

`MethodTOFU` is intentionally absent from `DefaultMethodOrder`. It participates in `AutoBootstrapper` only when the caller explicitly includes it in `MethodOrder` and provides a non-nil `TOFUConfig`, preventing an accidental fallback to TOFU.

## Architecture

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): the CLI in `cmd/`, the library in `pkg/`, the Kotlin client SDK in `sdk/`, and the build-tagged integration suite in `test/`, with the packaging, tooling and release directories `configs/`, `init/`, `make/`, `internal/`, `changelog.d/`, `docs/` and `assets/` beside them.

```
cmd/truststrap/              CLI built on cobra: fetch, dane, spki, serve, version
  main.go                    Entry point; runs rootCmd and exits non-zero on failure
  lockedmemory.go            Installs the process locked-memory budget; wipes at exit
  root.go                    Root command, global flags, logger configuration
  config.go                  serve.listen from the config file or TRUSTSTRAP_SERVE_LISTEN (viper)
  fetch.go                   fetch command: tries methods in priority order
  dane.go                    dane command: fetch, generate, verify, show
  spki.go                    spki command: fetch, show
  serve.go                   serve command: TLS 1.3 bootstrap server
  tlskey.go                  TLS key and certificate files; the stored key bytes are in locked memory
  keyfile.go                 Atomic key file write and the locked-memory buffers
  keyfile_lock.go            Lock that makes first starts on the same files take turns
  keyfile_sync_unix.go       Directory fsync after the key rename (non-Windows)
  keyfile_sync_windows.go    No-op directory sync on Windows
  version.go                 version command: ldflags value or the VERSION file
  errors.go                  Exit codes and sentinel errors for the CLI

pkg/truststrap/              Bootstrapper interface, AutoBootstrapper, AutoFetch
  truststrap.go              Package doc, Bootstrapper/BundleProvider/TLSAResolver interfaces, request and response types
  method.go                  Method identifiers, DefaultMethodOrder, AttemptError, AggregateError
  auto.go                    Tries methods in priority order, returns first success
  dane.go                    DANE/TLSA bootstrapper
  spki.go                    SPKI-pinned TLS bootstrapper
  direct.go                  Direct HTTPS bootstrapper
  embedded.go                In-process bootstrapper and the store-type and algorithm filters
  tofu.go                    Trust-on-first-use SPKI-pinning bootstrapper
  pinstore.go                Pin struct, PinStore interface, MemoryPinStore
  errors.go                  Sentinel errors for the package

pkg/dane/                    RFC 6698 DANE/TLSA primitives
  types.go                   Usage/selector/matching constants, TLSARecord, ResolverConfig
  resolver.go                DNS TLSA lookup, optional AD flag check, DNS-over-TLS
  tlsa.go                    TLSA computation and verification
  tlsconfig.go               DANE-verified tls.Config and peer chain verification
  generate.go                TLSA record generation for DNS zones
  errors.go                  Package doc and sentinel errors

pkg/bootstrapserver/         Bootstrap server: the CA bundle over TLS 1.3
  server.go                  Package doc, Config, Server lifecycle, TLS configuration
  handler.go                 HTTP handler for the bundle endpoint, LoadBundle
  listener.go                Connection limit and rate limit, applied before TLS
  ratelimit.go               Per-IP rate limiting
  errors.go                  Sentinel errors and the Error type

pkg/spkipin/                 SPKI pins and pinned TLS 1.3
  pin.go                     SHA-256 SPKI pin, one-sided client configuration
  mutual.go                  Two-sided client and server configurations, plain server configuration
  exporter.go                tls-exporter channel binding (RFC 9266)
  client.go                  HTTPS client with SPKI verification
  response.go                Reads a bundle response: size limit, ServerError
  errors.go                  Package doc, sentinel errors and PinMismatchError

sdk/kotlin/                  Kotlin/JVM client SDK; `make test-sdk-kotlin` builds and tests it
  src/main/kotlin/com/automatethethings/truststrap/
    TrustStrapClient.kt      Method dispatch
    PinnedTls.kt             Pinned TLS 1.3, one-sided and two-sided; ClientIdentity
    TlsExporter.kt           tls-exporter channel binding (RFC 9266)
    exportedauth/            Exported authenticators (RFC 9261)
    config/                  TrustStrapConfig, BootstrapMethod, per-method configs
    error/                   TrustStrapException hierarchy, MethodAttemptError
    result/                  CABundleResult, the parsed bundle type
  src/test/kotlin/           JUnit tests; GoServerTest runs against `truststrap serve`

test/integration/            Integration suite, guarded by the integration build tag
  integration_test.go        End-to-end CLI flows over DANE and SPKI, and against `truststrap serve`
  fixtures_test.go           Generates the test PKI and CoreDNS zone per run
  Dockerfile                 Test image with coredns baked in

configs/                     Configuration templates
  truststrap.yaml.example    Sample serve config: the listen address and its precedence

init/                        Service-manager integration for truststrap serve
  truststrap.service         systemd unit
  truststrap.env             EnvironmentFile read by the unit

make/                        Makefile fragments
  release-alpha.mk           Release recipe included by the Makefile

internal/                    Repository tooling; not importable by consumers
  labstrings/                Public-releasability gate, run by make test
  fipsgate/                  Tests for the test-fips target
  releasealpha/              Tests for the vendored release-alpha recipe
  gitearelease/              Publishes a release and its assets to Gitea
  cmd/gitea-release/         The release workflow's entry point for it

changelog.d/                 One <issue>-<slug>.md fragment per PR, assembled at release
docs/                        Documentation by feature, indexed by docs/README.md
assets/                      logo.svg, the project logo
```

## Documentation

- [Documentation index](docs/README.md)
- [Roadmap](ROADMAP.md)
- [Standards reference](docs/reference/README.md)

| Feature | Pages |
|---------|-------|
| AutoBootstrapper | [architecture](docs/auto-bootstrap/architecture.md), [engineering](docs/auto-bootstrap/engineering.md), [CLI](docs/auto-bootstrap/cli.md) |
| DANE/TLSA | [architecture](docs/dane/architecture.md), [engineering](docs/dane/engineering.md), [CLI](docs/dane/cli.md), [user guide](docs/dane/user.md) |
| SPKI pinning | [architecture](docs/spki-pinning/architecture.md), [engineering](docs/spki-pinning/engineering.md), [CLI](docs/spki-pinning/cli.md), [user guide](docs/spki-pinning/user.md) |
| Direct HTTPS | [architecture](docs/direct-https/architecture.md), [engineering](docs/direct-https/engineering.md) |
| Embedded | [engineering](docs/embedded/engineering.md) |
| Bootstrap server | [user guide](docs/bootstrap-server/user.md), [CLI](docs/bootstrap-server/cli.md), [engineering](docs/bootstrap-server/engineering.md) |
| FIPS 140-3 mode | [architecture](docs/fips/architecture.md), [engineering](docs/fips/engineering.md) |
| CLI | [reference](docs/cli/cli.md), [installation](docs/cli/user.md) |
| Public releasability | [engineering](docs/public-releasability/engineering.md) |

## Development

| Command | What it does |
|---------|--------------|
| `make build` | Builds all packages |
| `make build-cli` | Builds the CLI as `bin/truststrap` |
| `make test` | Runs all unit tests |
| `make test-fips` | Runs the build and unit tests in FIPS 140-3 only mode |
| `make integration-test` | Runs the integration suite in a container; needs Docker |
| `make test-sdk-kotlin` | Builds the CLI, then builds and tests the Kotlin SDK against the Go code on Java 25 and Java 17; needs Gradle >= 9 and both JDKs |
| `make coverage` | Fails if a library package is below 90% coverage |
| `make lint` | Runs golangci-lint and actionlint; needs shellcheck |
| `make security` | Runs gosec, govulncheck, `go mod verify` and trivy |
| `make ci-local` | Runs the format, vet, lint, security, build, unit test, release-recipe and coverage steps |

`make install-tools` installs golangci-lint, gosec, govulncheck, trivy and shellcheck. Install actionlint separately; `make lint` prints the command if it is missing. `make help` lists most targets with a description.

## License

Copyright 2026 Jeremy Hahn. Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE).
