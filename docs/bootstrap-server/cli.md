# Bootstrap Server: CLI

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Global flags and exit codes are in the [CLI reference](../cli/cli.md). To run the
server as a service, see [user.md](user.md).

## `truststrap serve`

Run a Noise_NK bootstrap server that serves a CA certificate bundle. The command
takes no positional arguments, stays in the foreground and logs to standard
error.

```bash
truststrap serve \
  --bundle-file /etc/truststrap/ca-bundle.pem \
  --key-file /etc/truststrap/noise.key
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--bundle-file` | string | Yes | -- | Path to the PEM CA bundle file. It must exist at startup and is read again on every request. |
| `--key-file` | string | No | `truststrap-noise.key` | Path to the hex-encoded Curve25519 private key file. |
| `--listen` | string | No | `:8445` | TCP listen address. |
| `--max-connections` | int | No | `100` | Maximum concurrent connections. Zero or a negative value means 100; a value above 10000 is an error. |
| `--config` | string | No | search path | Path to a YAML configuration file. |

### Key file

If the key file does not exist, the server generates a key and writes it with
mode `0600`. Any other failure to read the file is an error; the server never
replaces a key file it cannot read. A relative path, including the default, is
resolved against the working directory.

[`truststrap noise generate`](../noise/cli.md) writes a file in the same format,
and `truststrap noise show` prints the public key that clients need.

### Configuration sources

The listen address is the only setting that does not have to be a flag.
`--bundle-file`, `--key-file` and `--max-connections` are read from the command
line only. Precedence is **flag > environment > file > default**, and a flag
counts only when it is given: a flag left at its default never displaces a
configured value.

| Source | Form | Example |
|--------|------|---------|
| Flag | `--listen` | `truststrap serve --bundle-file ca-bundle.pem --listen 127.0.0.1:8445` |
| Environment | `TRUSTSTRAP_SERVE_LISTEN` | `TRUSTSTRAP_SERVE_LISTEN=127.0.0.1:8445` |
| File | `serve.listen` | see [`configs/truststrap.yaml.example`](../../configs/truststrap.yaml.example) |
| Default | `:8445` | `bootstrap.DefaultListenAddr` in `pkg/noiseproto/bootstrap/config.go` |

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
  listen: "127.0.0.1:8445"
```

`TRUSTSTRAP_LISTEN` in [`init/truststrap.env`](../../init/truststrap.env) is a
different thing: the systemd unit expands it into `--listen` on the command
line. `TRUSTSTRAP_SERVE_LISTEN` is read by the process itself.

### Shutdown

On `SIGINT` or `SIGTERM` the server stops accepting connections and waits up to
10 seconds for open ones. If some are still open after that, it logs a warning
and exits with code 0.

### FIPS builds

`serve` offers only the Curve25519 Noise suite. It does not start in a binary
built with the `fips` tag, or under `GODEBUG=fips140=only`, because X25519 is
unavailable there. The library server also supports the
[P-256 suite](../suite-negotiation/engineering.md); `serve` has no flag for it.
