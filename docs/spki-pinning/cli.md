# SPKI pinning bootstrap: CLI

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [user.md](user.md). Global flags and exit codes: [CLI reference](../cli/cli.md). To combine SPKI pinning with other methods, use [`truststrap fetch`](../auto-bootstrap/cli.md).

## `truststrap spki fetch`

Fetch a CA bundle using SPKI-pinned TLS.

```bash
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <pin> \
  --output ca-bundle.pem
```

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `--server-url` | Yes | -- | Server HTTPS URL |
| `--pin` | Yes | -- | SPKI pin of the server, see [below](#pins-and-hashes) |
| `--pin-hashes` | No | all | Hashes that the pin may be under, comma-separated |
| `--client-cert` | No | -- | PEM certificate file of this client, for [two-sided pinning](#two-sided-pinning) |
| `--client-key` | With `--client-cert` | -- | PEM PKCS#8 private key file of that certificate |

- The bundle goes to stdout, or to the global `--output` file, which is created with mode `0600`. Logs go to stderr. The command does not install the bundle into a trust store.
- The bundle is written as the server sent it. One over 1 MiB is an error. The command does not check that it contains certificates.
- The command has a 15-second timeout, and the HTTP request within it has a 10-second timeout. Neither is configurable.
- The endpoint path is always `/v1/ca/bootstrap`, and no filters are sent.
- The server must support TLS 1.3.

### Pins and hashes

A pin is the hash of a public key, in one of two forms:

| Form | Hash |
|------|------|
| `<64 hex characters>` | SHA-256, the default |
| `<name>:<hex>` | The named one: `SHA-256` (64 hex characters), `SHA-384` (96) or `SHA-512` (128) |

The name is matched exactly, in upper case and with the hyphen. An unknown name and a digest of another length are errors.

`--pin-hashes` limits the hashes that the command accepts. A pin under another hash, also one that states none, is refused before the command connects:

```bash
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin SHA-384:<hex> \
  --pin-hashes SHA-384,SHA-512
```

The two sides of a two-sided session may use different hashes.

### Two-sided pinning

With `--client-cert` and `--client-key`, the client also proves its own key. A server started with [`--client-pin`](../bootstrap-server/cli.md#two-sided-pinning) serves only the client with that pin.

```bash
# On the client: make a key and a certificate, and print the client's pin
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -days 3650 -subj "/CN=node-1" -keyout client.key -out client.crt
truststrap spki show --cert-file client.crt

# On the server
truststrap serve --bundle-file ca-bundle.pem --client-pin <client-pin>

# On the client
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <server-pin> \
  --client-cert client.crt \
  --client-key client.key
```

## `truststrap spki show`

Compute and display the SPKI pin for a certificate.

```bash
truststrap spki show --cert-file server.pem
```

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `--cert-file` | Yes | -- | Path to PEM-encoded certificate |
| `--hash` | No | `SHA-256` | Hash of the pin: `SHA-256`, `SHA-384` or `SHA-512` |

It prints the pin, the subject and the issuer to stdout, and ignores `--output`:

```
SPKI SHA-256: <64 hex characters>
Subject:      CN=kms.example.com
Issuer:       CN=Example CA
```

The value after `SPKI <hash>: ` is the pin in the form that the other commands take. With `--hash SHA-384` the line is `SPKI SHA-384: SHA-384:<96 hex characters>`.

Only the first PEM block in the file is read, and it must be a certificate. The command makes no network connection.

## Example: extract a pin and fetch

```bash
# 1. Get the server's SPKI pin from its certificate file
truststrap spki show --cert-file server.pem

# 2. Fetch the CA bundle using the pin
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <pin> \
  --output ca-bundle.pem
```
