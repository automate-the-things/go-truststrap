# Noise Bootstrap: CLI

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`truststrap noise` manages Noise static keys and fetches a CA bundle from a
bootstrap server. The server itself is
[`truststrap serve`](../bootstrap-server/cli.md). Global flags and exit codes
are in the [CLI reference](../cli/cli.md).

These verbs use Curve25519 only. The CLI has no option for the P-256 suite that
the Go library offers, so none of them works in a `-tags fips` build or under
`GODEBUG=fips140=only`.

## Key files

A key file holds the private key as 64 hex characters and a newline. Leading and
trailing whitespace is ignored when it is read. A file of 128 bytes or more is
refused.

Each command has its own default, and the two defaults are different files:

| Command | Flag | Default |
|---|---|---|
| `truststrap noise generate` | `--output` | `noise-static.key` |
| `truststrap serve` | `--key-file` | `truststrap-noise.key` |
| `truststrap noise show` | `--key-file` | none; required |

Relative paths are resolved against the working directory. Name the same file in
every command: `serve` generates a new key when its file does not exist, so
running `noise generate` and then `serve` with their defaults gives two
different keys.

## `truststrap noise generate`

Generate a Curve25519 static key pair.

```bash
truststrap noise generate --output server.key
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--output` | string | No | `noise-static.key` | Output file for the private key |

This flag replaces the global `--output` for this verb. Write it in its long
form.

The private key is written with mode 0600 through a temporary file that is
renamed into place. An existing file at that path is **replaced** without a
prompt. The public key is printed to stdout:

```
Public key: <64 hex characters>
```

## `truststrap noise show`

Print the public key that belongs to a private key file, in the same format.

```bash
truststrap noise show --key-file server.key
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--key-file` | string | Yes | -- | Path to the hex-encoded private key file |

`serve` logs its public key at debug level only. Use this verb to read it.

## `truststrap noise fetch`

Fetch the CA bundle from a bootstrap server.

```bash
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key <public-key-hex>
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--server-addr` | string | Yes | -- | Server TCP address (host:port) |
| `--server-key` | string | Yes | -- | Hex-encoded Curve25519 public key (64 characters) |

The PEM bundle goes to stdout, or to the file named by the global `--output`.
That file is created with mode 0600. The verb requests the whole bundle and has
no filter flags.

The whole operation has a 15 second timeout, of which the TCP connection may
take at most 10. Neither is configurable. For a configurable timeout, use
[`truststrap fetch`](../auto-bootstrap/cli.md).

The response must fit in one 65535-byte frame. It carries every certificate
twice, as PEM and as base64 DER. If the server's bundle is too large, the server
logs the error and closes the connection, and the fetch fails.

## Example

```bash
# 1. Generate the server key pair
truststrap noise generate --output server.key

# 2. Show the public key for distribution
truststrap noise show --key-file server.key

# 3. Start the bootstrap server with the same key file
truststrap serve --bundle-file ca-bundle.pem --key-file server.key

# 4. Fetch the CA bundle on the client
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key <public-key-hex> \
  --output ca-bundle.pem
```
