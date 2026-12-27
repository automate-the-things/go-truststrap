# Installing and using the CLI

> **Status: NORMATIVE** · Scope: installing and using the `truststrap` command · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Install a pre-built binary, or build one with the Go version named in
[`go.mod`](../../go.mod). Then see [the commands](#commands) and their flags.

## Pre-built binaries

Download the file for your platform from the
[releases page](https://github.com/jeremyhahn/go-truststrap/releases).

| Platform | File |
|----------|------|
| Linux, x86-64 | `truststrap-linux-amd64` |
| Linux, ARM64 | `truststrap-linux-arm64` |
| macOS, x86-64 | `truststrap-darwin-amd64` |
| macOS, ARM64 | `truststrap-darwin-arm64` |
| Windows, x86-64 | `truststrap-windows-amd64.exe` |
| Windows, ARM64 | `truststrap-windows-arm64.exe` |

Each release also has a `SHA256SUMS.txt`. On Linux, with both files in the
current directory, check the download and install it. On ARM64, use the ARM64
file name:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo install -m 0755 truststrap-linux-amd64 /usr/local/bin/truststrap
```

The check must print `OK` for your file. On macOS and Windows, compute the
file's SHA-256 with the system's own tool, compare it with the line for that
file in `SHA256SUMS.txt`, and put the file in a directory on your `PATH`.

The checksum detects a damaged download. It is not a signature, so it does not
show who published the file.

## Install with Go

```bash
go install github.com/jeremyhahn/go-truststrap/cmd/truststrap@latest
```

The binary goes to the directory in `GOBIN`, or to `bin` under `GOPATH` when
`GOBIN` is not set. That directory must be on your `PATH`.

This does not set the version in the binary, so `truststrap version` prints
`unknown`, unless it finds a file named `VERSION` that is not empty. It looks in
the current directory and then, except on Windows, in the directory of the
binary. It prints the content of the first one it finds.

## Build from a checkout

In the root directory of the checkout:

```bash
make build-cli
sudo install -m 0755 bin/truststrap /usr/local/bin/truststrap
```

The first command writes the binary to `bin/truststrap`, with the version from
the `VERSION` file.

## Check the installation

```bash
truststrap version
```

A release binary prints `truststrap version` and the release number without the
leading `v`.

## Commands

| Command | Purpose |
|---------|---------|
| [`truststrap fetch`](#truststrap-fetch) | Try the configured methods in order until one returns a CA bundle |
| [`truststrap serve`](#truststrap-serve) | Run a Noise_NK server that serves a CA bundle |
| [`truststrap dane fetch`](#truststrap-dane-fetch) | Fetch the CA bundle from a server whose TLSA records are in DNS |
| [`truststrap dane generate`](#truststrap-dane-generate) | Print TLSA records for a certificate |
| [`truststrap dane verify`](#truststrap-dane-verify) | Compare a certificate with the TLSA records in DNS |
| [`truststrap dane show`](#truststrap-dane-show) | Print the TLSA records of a hostname |
| [`truststrap noise fetch`](#truststrap-noise-fetch) | Fetch a CA bundle over Noise_NK |
| [`truststrap noise generate`](#truststrap-noise-generate) | Generate a Noise static key pair |
| [`truststrap noise show`](#truststrap-noise-show) | Print the public key of a private key file |
| [`truststrap spki fetch`](#truststrap-spki-fetch) | Fetch the CA bundle from a server, given the SPKI pin of its certificate |
| [`truststrap spki show`](#truststrap-spki-show) | Print the SPKI pin of a certificate |
| `truststrap version` | Print `truststrap version` and the version |
| [`truststrap completion`](#truststrap-completion) | Print a shell completion script |
| `truststrap help [command]` | Print the help of a command, as `--help` does |

`truststrap`, `truststrap dane`, `truststrap noise`, `truststrap spki` and
`truststrap completion` print their help when no subcommand is given.

For more detail on configuration files and on each method, see the
[CLI reference](cli.md).

## Flags for every command

| Flag | Default | Description |
|------|---------|-------------|
| `--output`, `-o` | stdout | File for the fetched CA bundle. Only the `fetch` commands use it |
| `--format` | `pem` | Has no effect. The help lists `pem`, `der` and `json`, but the format of the bundle does not change |
| `--log-format` | `text` | Log format: `text` or `json`. Any other value selects `text` |
| `--quiet`, `-q` | `false` | Log errors only |
| `--debug`, `-d` | `false` | Log at debug level, with source locations. Takes precedence over `--quiet` |
| `--help`, `-h` | `false` | Print the help of the command |

## Output and exit codes

Results go to stdout and logs go to stderr.

`fetch`, `dane fetch`, `noise fetch` and `spki fetch` write the bundle to stdout
or to the `--output` file. A new file gets mode `0600`. An existing file is
overwritten and keeps its mode. These commands do not install the bundle in a
trust store.

`dane generate`, `dane verify`, `dane show`, `spki show`, `noise show` and
`version` accept `--output` but ignore it: they always print to stdout. To save
the result, redirect stdout. `noise generate` has an `--output` flag of its own,
which names the private key file.

| Exit code | Meaning |
|-----------|---------|
| `0` | Success. Also a command that only printed its help, and `serve` when `SIGINT` or `SIGTERM` stopped it |
| `1` | Any error. The cause is logged to stderr, also with `--quiet` |

An unknown command at the top level, such as `truststrap foo`, is an error. An
unknown subcommand, such as `truststrap dane foo`, prints the help of the group
and exits `0`.

## Environment variables

| Variable | Used by | Description |
|----------|---------|-------------|
| `TRUSTSTRAP_SERVE_LISTEN` | `serve` | Listen address, when `--listen` is not given. An empty value is ignored |
| `TRUSTSTRAP_COMPLETION_DESCRIPTIONS` | Shell completion | Set it to `0` to leave the descriptions out of the suggestions |

No other flag can be set from the environment.

## `truststrap fetch`

Try the configured methods in order. The first one that succeeds gives the
bundle.

```bash
NOISE_KEY='<public-key-hex>'
truststrap fetch \
  --dane-hostname kms.example.com \
  --noise-addr kms.example.com:8445 \
  --noise-server-key "$NOISE_KEY" \
  --output ca-bundle.pem
```

This example tries DANE first. DANE is only as good as the DNS answer: use a DNS
resolver that validates DNSSEC, over a path you trust. The command does not check
that the answer was validated. See
[what DANE needs](../dane/user.md#before-you-start) and
[how to check DNSSEC validation](../dane/user.md#publish-records).

| Flag | Default | Description |
|------|---------|-------------|
| `--server-url` | none | Base URL of the server. Give an `https://` URL, such as `https://kms.example.com:8443` |
| `--dane-hostname` | none | Hostname of the server, for the TLSA lookup |
| `--dane-port` | `443` | Port for the TLSA lookup |
| `--dane-dns-server` | system | DNS server for the TLSA lookup, such as `8.8.8.8:53` or `[2001:db8::53]:53`. See [DNS server addresses](#dns-server-addresses) |
| `--noise-addr` | none | Address of the Noise server, as `host:port` |
| `--noise-server-key` | none | Public key of the Noise server, 64 hex characters |
| `--spki-pin` | none | SPKI pin of the server certificate, 64 hex characters |
| `--method-order` | `dane,noise,spki,direct` | Methods to try, in order, separated by commas |
| `--per-method-timeout` | `15s` | Time limit for each method. Must be more than zero |

A method runs only if it is in `--method-order` and its flags are given:

| Method | Required flags | Optional flags |
|--------|----------------|----------------|
| `dane` | `--dane-hostname` | `--dane-port`, `--dane-dns-server`, `--server-url` |
| `noise` | `--noise-addr` and `--noise-server-key` | none |
| `spki` | `--server-url` and `--spki-pin` | none |
| `direct` | `--server-url` | none |

- Without `--server-url`, `dane` fetches from
  `https://<dane-hostname>:<dane-port>`.
- `--server-url` also configures `direct`, which checks the server only against
  the system trust store. To leave `direct` out, name the other methods in
  `--method-order`, for example `--method-order spki`.
- An unknown name in `--method-order` is ignored. If no method is left to run,
  the command fails.
- The `spki` request has a limit of 10 seconds of its own, which a longer
  `--per-method-timeout` does not extend.

## `truststrap serve`

Serve a CA bundle over Noise_NK until `SIGINT` or `SIGTERM`.

```bash
truststrap serve --bundle-file ca-bundle.pem --key-file server.key
```

| Flag | Default | Description |
|------|---------|-------------|
| `--bundle-file` | required | PEM file with the CA bundle. It is read again for each request |
| `--key-file` | `truststrap-noise.key` | Private key file. If it does not exist, a key is generated and written to it |
| `--listen` | `:8445` | TCP listen address |
| `--max-connections` | `100` | Maximum number of concurrent connections, up to 10000. Zero or less means 100 |
| `--config` | search | YAML configuration file. Without the flag, `truststrap.yaml` is searched for in the current directory, `$HOME/.truststrap` and `/etc/truststrap` |

The configuration file can set only the listen address, as `serve.listen`. The
order of precedence is `--listen`, `TRUSTSTRAP_SERVE_LISTEN`, the file, the
default. A file named with `--config` must exist.

At shutdown, open connections get 10 seconds to finish. To read the server's
public key, use [`truststrap noise show`](#truststrap-noise-show).

## `truststrap dane fetch`

Fetch the CA bundle from a server whose TLSA records are in DNS. The time limit
is 10 seconds.

```bash
truststrap dane fetch --hostname kms.example.com --output ca-bundle.pem
```

DANE is only as good as the DNS answer: use a DNS resolver that validates DNSSEC,
over a path you trust. The command does not check that the answer was validated.
See [what DANE needs](../dane/user.md#before-you-start) and
[how to check DNSSEC validation](../dane/user.md#publish-records).

| Flag | Default | Description |
|------|---------|-------------|
| `--hostname` | required | Hostname of the server, for the TLSA lookup |
| `--port` | `443` | Port for the TLSA lookup |
| `--server-url` | `https://<hostname>:<port>` | Base URL of the server. Give an `https://` URL, such as `https://kms.example.com:8443` |
| `--dns-server` | system | DNS server, such as `8.8.8.8:53` or `[2001:db8::53]:53`. See [DNS server addresses](#dns-server-addresses) |
| `--dns-over-tls` | `false` | Use DNS-over-TLS for the lookup. Give `--dns-server` too, for IPv6 as `[2001:db8::53]:853` |
| `--dns-tls-server-name` | none | Server name to expect in the DNS server's certificate |

### DNS server addresses

This applies to every command that looks up TLSA records.

- Without the flag, the command uses the first DNS server in `/etc/resolv.conf`.
  If the system does not have that file, or that server has an IPv6 address, name
  the server with the flag.
- An IPv4 address or a hostname given without a port uses port 53, or 853 with
  `--dns-over-tls`.
- Give an IPv6 server in brackets with its port, such as `[2001:db8::53]:53`, or
  `[2001:db8::53]:853` for DNS-over-TLS. No port is added to an IPv6 address. Put
  the value in quotes, because some shells give brackets a special meaning.

## `truststrap dane generate`

Print TLSA records for a certificate, in zone file format. The usage field is
always 2 (DANE-TA). The command makes no network connection.

```bash
truststrap dane generate --cert-file ca.pem --hostname kms.example.com
```

```text
_443._tcp.kms.example.com. IN TLSA 2 1 1 <64 hex characters>
```

| Flag | Default | Description |
|------|---------|-------------|
| `--cert-file` | required | PEM certificate file. Only the first PEM block is read |
| `--hostname` | required | Hostname for the record name |
| `--port` | `443` | Port for the record name |
| `--selector` | `1` | `0` for the full certificate, `1` for its public key (SPKI) |
| `--matching-type` | `1` | `0` for the exact data, `1` for SHA-256, `2` for SHA-512 |
| `--all` | `false` | Print four records: both selectors, each with SHA-256 and SHA-512. `--selector` and `--matching-type` are then ignored |

## `truststrap dane verify`

Compare a certificate with each TLSA record in DNS. The time limit is 10
seconds. The command does not connect to the server that the records describe.

```bash
truststrap dane verify --cert-file ca.pem --hostname kms.example.com
```

| Flag | Default | Description |
|------|---------|-------------|
| `--cert-file` | required | PEM certificate file. Only the first PEM block is read |
| `--hostname` | required | Hostname for the TLSA lookup |
| `--port` | `443` | Port for the TLSA lookup |
| `--dns-server` | system | DNS server, such as `8.8.8.8:53` or `[2001:db8::53]:53`. See [DNS server addresses](#dns-server-addresses) |

It prints the records, the certificate's subject, and `PASS` or `FAIL` for each
record. If any record does not match, it exits `1`.

## `truststrap dane show`

Print the usage, selector, matching type and data of each TLSA record in DNS.
The time limit is 10 seconds.

```bash
truststrap dane show --hostname kms.example.com
```

| Flag | Default | Description |
|------|---------|-------------|
| `--hostname` | required | Hostname for the TLSA lookup |
| `--port` | `443` | Port for the TLSA lookup |
| `--dns-server` | system | DNS server, such as `8.8.8.8:53` or `[2001:db8::53]:53`. See [DNS server addresses](#dns-server-addresses) |

## `truststrap noise fetch`

Fetch the CA bundle from a [`truststrap serve`](#truststrap-serve) server. The
time limit is 15 seconds.

```bash
NOISE_KEY='<public-key-hex>'
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key "$NOISE_KEY" \
  --output ca-bundle.pem
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server-addr` | required | Address of the server, as `host:port` |
| `--server-key` | required | Public key of the server, 64 hex characters |

The Noise commands, `serve` and the `noise` method of `fetch` use Curve25519.
They fail in a binary built with the `fips` tag and under
`GODEBUG=fips140=only`.

## `truststrap noise generate`

Generate a Curve25519 key pair. The private key goes to a file with mode `0600`,
and an existing file is replaced without a prompt. The public key is printed.

```bash
truststrap noise generate --output server.key
```

```text
Public key: <64 hex characters>
```

| Flag | Default | Description |
|------|---------|-------------|
| `--output` | `noise-static.key` | File for the private key. It has no short form |

The default is not the default key file of `serve`. Give both commands the same
file name.

## `truststrap noise show`

Print the public key of a private key file, in the same form as
`noise generate`.

```bash
truststrap noise show --key-file server.key
```

| Flag | Default | Description |
|------|---------|-------------|
| `--key-file` | required | Private key file |

## `truststrap spki fetch`

Fetch the CA bundle from a server, given the SPKI pin of its certificate. The
request has a time limit of 10 seconds.

```bash
SPKI_PIN='<sha256-hex>'
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin "$SPKI_PIN" \
  --output ca-bundle.pem
```

| Flag | Default | Description |
|------|---------|-------------|
| `--server-url` | required | Base URL of the server. Give an `https://` URL, such as `https://kms.example.com:8443` |
| `--pin` | required | SPKI pin, 64 hex characters |

## `truststrap spki show`

Print the SPKI pin, subject and issuer of a certificate. The command makes no
network connection.

```bash
truststrap spki show --cert-file server.pem
```

```text
SPKI SHA-256: <64 hex characters>
Subject:      CN=kms.example.com
Issuer:       CN=Example CA
```

| Flag | Default | Description |
|------|---------|-------------|
| `--cert-file` | required | PEM certificate file. Only the first PEM block is read |

## `truststrap completion`

Print a completion script. The subcommands are `bash`, `zsh`, `fish` and
`powershell`. This loads the completions in the current bash session, which needs
the `bash-completion` package:

```bash
source <(truststrap completion bash)
```

| Flag | Default | Description |
|------|---------|-------------|
| `--no-descriptions` | `false` | Leave the descriptions out of the suggestions |

The help of each subcommand, such as `truststrap completion bash --help`, tells
how to load the script in every new session.
