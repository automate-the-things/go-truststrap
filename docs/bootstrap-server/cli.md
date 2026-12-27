# Bootstrap Server: CLI

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Global flags and exit codes are in the [CLI reference](../cli/cli.md). To run the
server as a service, see [user.md](user.md).

## `truststrap serve`

Run a bootstrap server that serves a CA certificate bundle over TLS 1.3. The
command takes no positional arguments, stays in the foreground and logs to
standard error.

```bash
truststrap serve \
  --bundle-file /etc/truststrap/ca-bundle.pem \
  --cert-file /etc/truststrap/truststrap-tls.crt \
  --key-file /etc/truststrap/truststrap-tls.key
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--bundle-file` | string | Yes | -- | Path to the PEM CA bundle file. It must be usable at startup and is read again on every request. |
| `--cert-file` | string | No | `truststrap-tls.crt` | Path to the server's PEM certificate chain, its own certificate first. |
| `--key-file` | string | No | `truststrap-tls.key` | Path to the PEM PKCS#8 private key of that certificate. |
| `--client-pin` | string | No | -- | Hex SHA-256 SPKI pin of the one client to serve. Without it, every client is served. An empty value is an error. |
| `--listen` | string | No | `:8443` | TCP listen address. |
| `--max-connections` | int | No | `100` | Maximum concurrent connections. Zero or a negative value means 100; a value above 10000 is an error. |
| `--config` | string | No | search path | Path to a YAML configuration file. |

At startup the server logs the pin that clients need:

```
level=INFO msg=listening addr=[::]:8443 spki_pin=<64 hex characters> two_sided=false
```

### Certificate and key

If neither file exists, the server generates a P-256 key and a self-signed
certificate that is valid for 10 years, and writes both. The key file gets mode
`0600`. It writes them last, when its configuration is valid and its address is
bound. A first start that fails leaves neither file, so you can repeat it. The
next start completes one that was killed between the two files.

Starts on the same key directory of one host take turns: a second start waits
until the first has written its files or failed, and then uses what is there. A
start that waits for 30 seconds fails. The operating system ends the turn of a
process that is killed.

In every other case where only one of the two exists, the command fails: a new
key would change the pin that clients hold. Any other failure to read a file is
an error. The server never replaces or removes a file that was there before. On
a filesystem where it cannot create a file in one step without that risk, the
first start fails and writes nothing. A relative path, including the defaults, is
resolved against the working directory.

The server stores the bytes of the private key in locked memory, which is not
written to swap. This does not cover every copy: each signature parses the key
into ordinary memory for the time it takes to sign, and so does loading or
generating the key. Such a copy is not wiped; the garbage collector frees it.

Which certificate you need depends on how clients verify the server:

| Clients use | Certificate |
|-------------|-------------|
| [SPKI pinning](../spki-pinning/architecture.md) | Any, including the generated one. Clients check the key only. |
| [DANE](../dane/architecture.md) | A chain that the TLSA records vouch for, with the server's host name |
| [Direct HTTPS](../direct-https/architecture.md) | A chain to a CA in the clients' trust store, with the server's host name |

[`truststrap spki show`](../spki-pinning/cli.md) prints the pin of a certificate
file.

### Two-sided pinning

With `--client-pin`, the server asks for a client certificate and refuses, inside
the handshake, every client whose key is not the pin. That client gets no bundle.
Clients present their certificate with `--client-cert` and `--client-key`; see
[SPKI pinning](../spki-pinning/cli.md#two-sided-pinning).

### Configuration sources

The listen address is the only setting that does not have to be a flag. All other
flags are read from the command line only. Precedence is **flag > environment >
file > default**, and a flag counts only when it is given: a flag left at its
default never displaces a configured value.

| Source | Form | Example |
|--------|------|---------|
| Flag | `--listen` | `truststrap serve --bundle-file ca-bundle.pem --listen 127.0.0.1:8443` |
| Environment | `TRUSTSTRAP_SERVE_LISTEN` | `TRUSTSTRAP_SERVE_LISTEN=127.0.0.1:8443` |
| File | `serve.listen` | see [`configs/truststrap.yaml.example`](../../configs/truststrap.yaml.example) |
| Default | `:8443` | `bootstrapserver.DefaultListenAddr` in `pkg/bootstrapserver/server.go` |

Without `--config`, `truststrap.yaml` is searched for in the working
directory, `$HOME/.truststrap` and `/etc/truststrap`, in that order. The file
is optional. A file named with `--config` that is missing, and any file that
does not parse, is an error rather than a silent fall back to defaults.

The search also matches `truststrap` with no extension and with other
extensions, such as `truststrap.env`, and reads the match as YAML. Within a
directory, `truststrap.json` and `truststrap.toml` come before `truststrap.yaml`,
which comes before `truststrap.yml`, `truststrap.env` and `truststrap`.

```yaml
# truststrap.yaml
serve:
  listen: "127.0.0.1:8443"
```

`TRUSTSTRAP_LISTEN` in [`init/truststrap.env`](../../init/truststrap.env) is a
different thing: the systemd unit expands it into `--listen` on the command
line. `TRUSTSTRAP_SERVE_LISTEN` is read by the process itself.

### Shutdown

On `SIGINT` or `SIGTERM` the server stops accepting connections and waits up to
10 seconds for open ones. If some are still open after that, it logs a warning
and exits with code 0.

### FIPS builds

`serve` works the same in a binary built with the `fips` tag and under
`GODEBUG=fips140=only`. See [FIPS 140-3 mode](../fips/architecture.md).
