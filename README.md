# TrustStrap

**Securely bootstrap CA trust before TLS is available.** TrustStrap is a Go library, a command-line tool and a small server for people who run or build PKI-secured systems. When a new node joins a PKI-secured infrastructure, it needs the CA certificate to establish TLS connections -- but without the CA certificate, it can't connect to get it. TrustStrap breaks this chicken-and-egg problem by fetching CA certificates through channels that do not depend on that CA certificate.

## Features

- **Automatic fallback**: tries the configured methods in priority order and returns the first success. [Architecture](docs/auto-bootstrap/architecture.md)
- **DANE/TLSA**: checks the server against TLSA records (RFC 6698). [Architecture](docs/dane/architecture.md)
- **Noise**: fetches over an encrypted channel with a pre-shared responder public key. [Architecture](docs/noise/architecture.md)
- **SPKI Pinning**: TLS with a SHA-256 SubjectPublicKeyInfo pin. [Architecture](docs/spki-pinning/architecture.md)
- **Direct HTTPS**: an HTTPS request with Go's default TLS settings. [Architecture](docs/direct-https/architecture.md)
- **TOFU**: trust-on-first-use, opt-in. [Semantics and caveat](#tofu-semantics-and-security-caveat)
- **Embedded**: an in-process call with no network. [Engineering](docs/embedded/engineering.md)
- **Bootstrap server**: `truststrap serve` serves a CA bundle over Noise. [User guide](docs/bootstrap-server/user.md)
- **Exported authenticators**: a library API with which a peer of a TLS 1.3 connection proves that it holds the key of a further certificate (RFC 9261). No bootstrap method and no `truststrap` command uses it. [Architecture](docs/exported-authenticator/architecture.md)
- **FIPS 140-3 mode**: a build in which the library's Noise method uses the approved P-256 handshake. [Architecture](docs/fips/architecture.md)
- **CLI**: fetches bundles, generates and shows Noise keys, shows SPKI pins, and generates and verifies TLSA records. [Reference](docs/cli/cli.md)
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
  -p 8445:8445 \
  -v /path/to/ca-bundle.pem:/etc/truststrap/ca-bundle.pem:ro \
  -v truststrap-key:/var/lib/truststrap \
  ghcr.io/jeremyhahn/go-truststrap:<version> \
  serve \
    --bundle-file /etc/truststrap/ca-bundle.pem \
    --key-file /var/lib/truststrap/noise.key

# Print the public key that clients pin
docker exec truststrap truststrap noise show \
  --key-file /var/lib/truststrap/noise.key
```

The server creates the key file on first start. Keep it on a volume: a container recreated without it generates a new key, and clients that pinned the old one fail. The image runs as root unless you pass `--user`; that user then needs write access to the key directory.

### Service Deployment

The systemd unit runs `/usr/local/bin/truststrap` as the `truststrap` user and reads its settings from `/etc/truststrap/truststrap.env`. From a checkout of this repository:

```bash
# Binary
make build-cli
sudo install -m 0755 bin/truststrap /usr/local/bin/truststrap

# Service user
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin truststrap

# Configuration directory. The service creates noise.key here on first start,
# so its user must be able to write to it.
sudo install -d -o truststrap -g truststrap -m 0750 /etc/truststrap
sudo install -m 0644 /path/to/ca-bundle.pem /etc/truststrap/ca-bundle.pem
sudo install -m 0600 init/truststrap.env /etc/truststrap/truststrap.env
# Without truststrap.yaml, serve picks up truststrap.env as its YAML file and fails.
sudo install -m 0644 configs/truststrap.yaml.example /etc/truststrap/truststrap.yaml

# Unit
sudo install -m 0644 init/truststrap.service /etc/systemd/system/truststrap.service
sudo systemctl daemon-reload
sudo systemctl enable --now truststrap

# Print the public key that clients pin
sudo /usr/local/bin/truststrap noise show --key-file /etc/truststrap/noise.key
```

See [Running the bootstrap server](docs/bootstrap-server/user.md) for configuration, Compose and hosts without systemd.

## Quick start

Serve a CA bundle and fetch it back over Noise, on one machine. This needs the `truststrap` command and `openssl`, which makes a throwaway CA certificate. It does not work with a `-tags fips` build or under `GODEBUG=fips140=only`, because it uses a Curve25519 key. Run it in an empty directory:

```bash
# A throwaway CA certificate
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Example CA" \
  -keyout ca-key.pem -out ca-bundle.pem

# The server's key pair; the command prints "Public key: <hex>"
KEY=$(truststrap noise generate --output noise.key | awk '{print $3}')

# Serve the bundle in the background
truststrap serve --bundle-file ca-bundle.pem --key-file noise.key --listen 127.0.0.1:8445 &
sleep 1

# Fetch it with nothing but the public key
truststrap noise fetch --server-addr 127.0.0.1:8445 --server-key "$KEY" --output fetched.pem

kill $!
```

`fetched.pem` now holds the CA certificate. In the examples below, replace the host names, keys and pins with your own.

### Fetch from Go

The `AutoFetch` one-liner tries the configured methods in priority order (DANE, Noise, SPKI, Direct) and returns the first success:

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
        Noise: &truststrap.NoiseConfig{
            ServerAddr:      "kms.example.com:8445",
            ServerStaticKey: "ab12cd34...", // 64-char hex Curve25519 public key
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
// Noise-only (no PKI required -- just a pre-shared responder public key)
resp, err := truststrap.AutoFetch(ctx, &truststrap.AutoConfig{
    Noise: &truststrap.NoiseConfig{
        ServerAddr:      "kms.example.com:8445",
        ServerStaticKey: "ab12cd34...", // Curve25519, 64-char hex
        // FIPS: pin the responder's uncompressed P-256 point (130-char hex)
        // and the approved suite is selected where X25519 is unavailable.
        ServerP256StaticKey: "04ef56ab...",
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
  --noise-addr kms.example.com:8445 \
  --noise-server-key <hex-key> \
  --output ca-bundle.pem

# DANE-only
truststrap dane fetch \
  --server-url https://kms.example.com:8443 \
  --hostname kms.example.com \
  --port 8443

# Noise-only
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key <hex-key>

# Run Noise bootstrap server (serves CA bundle to clients)
truststrap serve --bundle-file ca-bundle.pem

# Generate DANE/TLSA records for your CA certificate
truststrap dane generate --cert-file ca.pem --hostname kms.example.com --port 8443
```

## Configuration

Settings are command-line flags; the [CLI reference](docs/cli/cli.md) lists them. The environment supplies these:

| Variable | Purpose | Default | Required | Source |
|----------|---------|---------|----------|--------|
| `TRUSTSTRAP_SERVE_LISTEN` | Listen address of `truststrap serve` | `:8445` | No | Process environment |
| `TRUSTSTRAP_BUNDLE_FILE` | CA bundle to serve, passed as `--bundle-file` | `/etc/truststrap/ca-bundle.pem` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_KEY_FILE` | Noise static key file, passed as `--key-file` | `/etc/truststrap/noise.key` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_LISTEN` | Listen address, passed as `--listen` | `:8445` | No | Unit's environment file |
| `TRUSTSTRAP_MAX_CONNECTIONS` | Concurrent connection limit, passed as `--max-connections` | `100` | With the systemd unit | Unit's environment file |
| `TRUSTSTRAP_LOG_FORMAT` | `text` or `json`, passed as `--log-format` | `text` | No | Unit's environment file |
| `LABSTRINGS_PATTERNS` | Absolute path of the [patterns file](docs/public-releasability/engineering.md#the-patterns-file) for the public-releasability test | None; the content check then has no patterns | No | Developer or CI environment |

Of these, `truststrap` itself reads only `TRUSTSTRAP_SERVE_LISTEN`. Shell completion also reads [`TRUSTSTRAP_COMPLETION_DESCRIPTIONS`](docs/cli/cli.md#truststrap-completion). The systemd unit expands the other `TRUSTSTRAP_` variables in the table into flags; their defaults are the values in [`init/truststrap.env`](init/truststrap.env). The listen address can also come from `serve.listen` in `truststrap.yaml`. The precedence is flag, environment, file, default. See [Configuration sources](docs/cli/cli.md#configuration-sources).

## Bootstrap Methods

| Method | Trust Basis | Security | When to Use |
|--------|------------|----------|-------------|
| **DANE/TLSA** | TLSA records from DNS | Highest, but only with DNSSEC validation required; see [below](#dane-and-dnssec) | You control DNS, have DNSSEC deployed, and clients can reach a validating resolver over a trusted path |
| **Noise** | Pre-shared responder public key (Curve25519 or P-256) | High | Provisioning systems that can distribute a single public key out of band |
| **SPKI Pinning** | SHA-256 hash of server's SPKI | Medium | Can distribute a hex pin via config management |
| **Direct HTTPS** | System trust store (OS CA bundle) | Baseline | Fallback when the OS already has a usable trust store |
| **Embedded** | In-process call (no network) | N/A | KMS runs in the same process |
| **TOFU** | First-use pin capture, then an SPKI pin check | Adaptive | Environments where no out-of-band credential is available; see caveat below |

By default AutoFetch tries DANE, Noise, SPKI and Direct, in that order, and returns the first success. Configure only methods you accept and your environment supports: unconfigured methods are skipped, and a failed method falls through to the next one.

- **Embedded** is not part of AutoFetch. Call `NewEmbeddedBootstrapper` directly.
- **TOFU** is opt-in. It runs only when `MethodOrder` includes `MethodTOFU` and `AutoConfig.TOFU` is set.

### DANE and DNSSEC

The DANE method checks the server's TLS certificate chain against the TLSA records it receives. Those records are DNSSEC-validated only when both of these hold:

- `DANEConfig.Resolver` is a resolver built with `dane.ResolverConfig{RequireAD: true}`. It refuses an answer without the DNS Authenticated Data (AD) flag.
- That resolver points at a validating DNS resolver over a trusted path, such as one on the same host or one reached over DNS-over-TLS. The library reads the AD flag; it does not validate DNSSEC signatures itself.

`RequireAD` is false by default. The resolver built from `DANEConfig.DNSServer` does not set it, and neither does the CLI, so both accept answers without the flag. With neither `Resolver` nor `DNSServer` set, the DANE method fails. See [DANE architecture](docs/dane/architecture.md).

### FIPS 140-3

Noise_NK is `Noise_NK_25519_ChaChaPoly_SHA256`, and its protocol-mandated X25519
key agreement is rejected by the Go Cryptographic Module under
`GODEBUG=fips140=only`. Building with `-tags fips` refuses that suite with
`ErrFIPSUnsupported` instead of performing key agreement.

The Noise *method* still bootstraps there, because the same transport also
speaks the approved `TSBOOT1_P256_AESGCM_SHA256` suite: pin the responder's
P-256 point in `NoiseConfig.ServerP256StaticKey` and that suite is selected
wherever X25519 is unavailable. `AutoBootstrapper` uses the same selection.
Pinning `Suite: truststrap.SuiteNoiseNK` where X25519 is unavailable fails with
`ErrFIPSUnsupported` rather than quietly using the other suite.

The P-256 suite is a library feature. The CLI's `noise`, `fetch` and `serve`
commands use Curve25519 keys only, so CLI Noise does not work in a FIPS build
or under `GODEBUG=fips140=only`.

`make test-fips` runs the build and the unit tests in that mode. See
[FIPS 140-3 mode](docs/fips/architecture.md).

### TOFU Semantics and Security Caveat

`TOFUBootstrapper` implements trust-on-first-use SPKI pinning:

1. **First connection**: a TLS handshake is performed solely to capture the server's leaf certificate SPKI pin. No application data is exchanged over this unverified connection. The captured pin is passed to an optional `ConfirmFunc` before being persisted via the `PinStore` interface; without a `ConfirmFunc` the pin is accepted with a warning in the log.
2. **Subsequent connections**: the stored pin is retrieved and used for the SPKI pin check, as in `SPKIBootstrapper`. On a pin mismatch, the TOFU method returns an error; a later connection does not update the stored pin.

**Security caveat**: the first connection is by definition unauthenticated. An attacker who can intercept the initial dial can substitute their own certificate. TOFU is appropriate only when:
- A stronger method (DANE, Noise, SPKI) is unavailable at the time of first contact, AND
- The environment is trusted enough that the first dial is unlikely to be intercepted (e.g. a provisioning VLAN, localhost, or a private network segment).

Downstream projects should back the `PinStore` interface with replicated, durable storage (e.g. a Raft KV store) so pins are consistent across cluster members and survive process restarts. `MemoryPinStore` is provided for ephemeral processes and unit tests.

`MethodTOFU` is intentionally absent from `DefaultMethodOrder`. It participates in `AutoBootstrapper` only when the caller explicitly includes it in `MethodOrder` and provides a non-nil `TOFUConfig`, preventing an accidental fallback to TOFU.

## Architecture

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): the CLI in `cmd/`, the library in `pkg/`, the Kotlin client SDK in `sdk/`, and the build-tagged integration suite in `test/`, with the packaging, tooling and release directories `configs/`, `init/`, `make/`, `internal/`, `changelog.d/`, `docs/` and `assets/` beside them.

```
cmd/truststrap/              CLI built on cobra: fetch, dane, noise, spki, serve, version
  main.go                    Entry point; runs rootCmd and exits non-zero on failure
  lockedmemory.go            Installs the process locked-memory budget; wipes at exit
  root.go                    Root command, global flags, logger configuration
  config.go                  serve.listen from the config file or TRUSTSTRAP_SERVE_LISTEN (viper)
  fetch.go                   fetch command: tries methods in priority order
  dane.go                    dane command: fetch, generate, verify, show
  noise.go                   noise command: fetch, generate, show
  spki.go                    spki command: fetch, show
  serve.go                   serve command: Noise_NK bootstrap server
  keyfile.go                 Static key file read/write through locked buffers
  keyfile_sync_unix.go       Directory fsync after the key rename (non-Windows)
  keyfile_sync_windows.go    No-op directory sync on Windows
  version.go                 version command: ldflags value or the VERSION file
  errors.go                  Exit codes and sentinel errors for the CLI

pkg/truststrap/              Bootstrapper interface, AutoBootstrapper, AutoFetch
  truststrap.go              Package doc, Bootstrapper/BundleProvider/TLSAResolver interfaces, request and response types
  method.go                  Method identifiers, DefaultMethodOrder, AttemptError, AggregateError
  auto.go                    Tries methods in priority order, returns first success
  dane.go                    DANE/TLSA bootstrapper
  noise.go                   Noise bootstrapper (Noise_NK or P-256 suite)
  spki.go                    SPKI-pinned TLS bootstrapper
  direct.go                  Direct HTTPS bootstrapper
  embedded.go                In-process bootstrapper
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

pkg/noiseproto/              Noise Protocol Framework primitives
  session.go                 Session management (NK and XX patterns)
  keys.go                    Curve25519 key generation and encoding
  dh.go                      Noise cipher suite construction (non-FIPS builds)
  dh_fips.go                 Replaces dh.go under -tags fips; X25519 refused
  wipe.go                    Best-effort zeroing of key material
  errors.go                  Package doc and sentinel errors

pkg/noiseproto/bootstrap/    Bootstrap server and client for both suites
  server.go                  TCP server for both handshakes, with rate limiting
  client.go                  TCP client for both handshakes
  handler.go                 Request dispatch and CA bundle serving
  config.go                  ServerConfig, ClientConfig, BundleProvider interface
  negotiation.go             Per-connection suite selection (Noise_NK or P-256), FIPS probe
  framing.go                 Length-prefixed frame read/write
  ratelimit.go               Per-IP rate limiting
  dh.go                      Noise cipher suite construction (non-FIPS builds)
  dh_fips.go                 Replaces dh.go under -tags fips; X25519 refused
  errors.go                  Package doc and sentinel errors

pkg/p256proto/               TSBOOT1_P256_AESGCM_SHA256, the FIPS-approved handshake
  doc.go                     Package doc: protocol rationale, protected-memory rules
  suite.go                   Protocol identity, suite bytes and exact wire sizes
  handshake.go               Initiator and Responder, message 1 and message 2
  keys.go                    P-256 static key generation and public encoding
  persist.go                 Static key encode/decode via locked buffers
  symmetric.go               Transcript hash and HKDF key schedule
  transport.go               Post-handshake Transport (Seal/Open)
  protected.go               go-enclave seam: budgeted locked-memory allocation
  errors.go                  Sentinel errors for the package

pkg/exportedauth/            Exported authenticators for TLS 1.3 connections (RFC 9261)
  connection.go              Package doc, Config, Connection and its exporter keys
  request.go                 Makes requests and verifies the answers
  authenticator.go           Reads a peer's request and answers or declines it
  messages.go                Handshake message encoding and parsing, size limits
  scheme.go                  Signature schemes, signing and signature checks
  errors.go                  Sentinel errors for the package

pkg/spkipin/                 SPKI pin computation and verification
  pin.go                     SHA-256 SPKI pin, pinned TLS config
  client.go                  HTTPS client with SPKI verification
  errors.go                  Package doc and sentinel errors

sdk/kotlin/                  Kotlin/JVM client SDK; `make test-sdk-kotlin` builds and tests it
  src/main/kotlin/com/automatethethings/truststrap/
    TrustStrapClient.kt      Method dispatch
    NoiseNKSession.kt        Noise_NK handshake and transport encryption
    exportedauth/            Exported authenticators (RFC 9261)
    config/                  TrustStrapConfig, BootstrapMethod, per-method configs
    error/                   TrustStrapException hierarchy, MethodAttemptError
    result/                  CABundleResult, the parsed bundle type
  src/test/kotlin/           JUnit tests mirroring the main source tree

test/integration/            Integration suite, guarded by the integration build tag
  integration_test.go        End-to-end CLI flows over Noise, DANE and SPKI
  fixtures_test.go           Generates the test PKI, Noise key and CoreDNS zone per run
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
- [Specification](docs/SPEC.md)
- [Roadmap](ROADMAP.md)
- [Standards reference](docs/reference/README.md)

| Feature | Pages |
|---------|-------|
| AutoBootstrapper | [architecture](docs/auto-bootstrap/architecture.md), [engineering](docs/auto-bootstrap/engineering.md), [CLI](docs/auto-bootstrap/cli.md) |
| DANE/TLSA | [architecture](docs/dane/architecture.md), [engineering](docs/dane/engineering.md), [CLI](docs/dane/cli.md), [user guide](docs/dane/user.md) |
| Noise | [architecture](docs/noise/architecture.md), [engineering](docs/noise/engineering.md), [CLI](docs/noise/cli.md), [user guide](docs/noise/user.md) |
| Suite negotiation | [architecture](docs/suite-negotiation/architecture.md), [engineering](docs/suite-negotiation/engineering.md) |
| Approved handshake | [architecture](docs/approved-handshake/architecture.md), [engineering](docs/approved-handshake/engineering.md) |
| SPKI pinning | [architecture](docs/spki-pinning/architecture.md), [engineering](docs/spki-pinning/engineering.md), [CLI](docs/spki-pinning/cli.md), [user guide](docs/spki-pinning/user.md) |
| Direct HTTPS | [architecture](docs/direct-https/architecture.md), [engineering](docs/direct-https/engineering.md) |
| Embedded | [engineering](docs/embedded/engineering.md) |
| Bootstrap server | [user guide](docs/bootstrap-server/user.md), [CLI](docs/bootstrap-server/cli.md), [engineering](docs/bootstrap-server/engineering.md) |
| Exported authenticators | [architecture](docs/exported-authenticator/architecture.md), [engineering](docs/exported-authenticator/engineering.md) |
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
| `make test-sdk-kotlin` | Builds and tests the Kotlin SDK with the host's Gradle (>= 9) |
| `make coverage` | Runs the unit tests of all packages with coverage; fails if a test fails, or if `dane`, `noiseproto`, `p256proto`, `spkipin` or `truststrap` is below 90% coverage |
| `make lint` | Runs golangci-lint and actionlint; needs shellcheck |
| `make security` | Runs gosec, govulncheck, `go mod verify` and trivy |
| `make ci-local` | Runs the format, vet, lint, security, build, unit test, release-recipe and coverage steps |

`make install-tools` installs golangci-lint, gosec, govulncheck, trivy and shellcheck. Install actionlint separately; `make lint` prints the command if it is missing. `make help` lists most targets with a description.

## License

Copyright 2026 Jeremy Hahn. Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE).
