# CLI Reference

> **Status: NORMATIVE** · Scope: the `truststrap` command · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

This page covers what all `truststrap` commands share. Each command group is
documented with its feature. To install the binary, see [user.md](user.md).

## Commands

| Command | Purpose | Reference |
|---------|---------|-----------|
| `truststrap fetch` | Try the configured methods in order until one returns a CA bundle | [auto-bootstrap](../auto-bootstrap/cli.md) |
| `truststrap serve` | Run a Noise_NK server that serves a CA bundle | [bootstrap-server](../bootstrap-server/cli.md) |
| `truststrap dane fetch` | Fetch a CA bundle, checking the server's TLS chain against TLSA records | [dane](../dane/cli.md) |
| `truststrap dane generate` | Generate TLSA records for a certificate | [dane](../dane/cli.md) |
| `truststrap dane verify` | Check a certificate against the TLSA records in DNS | [dane](../dane/cli.md) |
| `truststrap dane show` | Show the TLSA records for a hostname | [dane](../dane/cli.md) |
| `truststrap noise fetch` | Fetch a CA bundle over Noise_NK | [noise](../noise/cli.md) |
| `truststrap noise generate` | Generate a Noise static key pair | [noise](../noise/cli.md) |
| `truststrap noise show` | Show the public key for a private key file | [noise](../noise/cli.md) |
| `truststrap spki fetch` | Fetch a CA bundle over SPKI-pinned TLS | [spki-pinning](../spki-pinning/cli.md) |
| `truststrap spki show` | Compute the SPKI pin of a certificate | [spki-pinning](../spki-pinning/cli.md) |
| `truststrap version` | Print the version | [below](#truststrap-version) |
| `truststrap completion` | Print a shell completion script | [below](#truststrap-completion) |
| `truststrap help` | Print the help of a command, as `--help` does | `truststrap help <command>` |

## Global flags

| Flag | Default | Description |
|------|---------|-------------|
| `--quiet`, `-q` | `false` | Log errors only |
| `--debug`, `-d` | `false` | Log at debug level, with source locations. Takes precedence over `--quiet` |
| `--log-format` | `text` | Log format: `text` or `json`. Any other value selects `text` |
| `--output`, `-o` | stdout | File to write the fetched CA bundle to. Fetch commands only |
| `--format` | `pem` | Accepted but has no effect: the bundle is written as received |
| `--help`, `-h` | `false` | Print the help of the command and exit |

Logs go to stderr, so they do not mix with a bundle written to stdout. An error
in the command line itself, such as an unknown flag, is logged as text even with
`--log-format json`.

### `--output`

The global `--output` applies to `fetch`, `dane fetch`, `noise fetch` and
`spki fetch`. If the file does not exist, it is created with mode `0600`. An
existing file is overwritten and keeps its mode. To let other users read the
bundle, change the mode afterwards. Windows does not apply these modes.

```bash
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <sha256-hex> \
  --output ca-bundle.pem
chmod 0644 ca-bundle.pem
```

`noise generate` has its own `--output` flag, which names the private key file
and defaults to `noise-static.key`. It has no `-o` short form.

The remaining commands accept the global flag but ignore it. To save what they
print, redirect stdout.

## Configuration sources

Only `truststrap serve` takes a setting from a configuration file or the
environment, and only its listen address. Every other setting, on every command,
is a flag. Shell completion has [a variable of its own](#truststrap-completion).

The precedence is **flag > environment > file > default**. A flag counts only
when it is given on the command line; its default never displaces a configured
value. An empty environment variable counts as not set.

| Source | Form | Example |
|--------|------|---------|
| Flag | `--listen` | `truststrap serve --bundle-file ca-bundle.pem --listen 127.0.0.1:8445` |
| Environment | `TRUSTSTRAP_SERVE_LISTEN` | `TRUSTSTRAP_SERVE_LISTEN=127.0.0.1:8445` |
| File | `serve.listen` | See [`configs/truststrap.yaml.example`](../../configs/truststrap.yaml.example) |
| Default | `:8445` | `bootstrap.DefaultListenAddr` in `pkg/noiseproto/bootstrap/config.go` |

`TRUSTSTRAP_SERVE_LISTEN` is the only variable that sets an option of a command.
The variables in [`init/truststrap.env`](../../init/truststrap.env), such
as `TRUSTSTRAP_LISTEN`, are different: the systemd unit expands them into flags.

### Configuration file

`serve --config <path>` names the file. Without it, `truststrap.yaml` is searched
for in the working directory, `$HOME/.truststrap` and `/etc/truststrap`, in that
order.

The file is optional when it is searched for. A file named with `--config` must
exist, and any file that is found must parse; otherwise `serve` fails. Keys other
than `serve.listen` are ignored.

A file named with `--config` is parsed by its extension, so it needs one: use
`.yaml` or `.yml` for YAML. A file with no extension, or with an unknown one such
as `.conf`, is refused.

The search also matches `truststrap` with no extension and with other
extensions, such as `truststrap.env`, and reads the match as YAML. Within a
directory, `truststrap.json` and `truststrap.toml` come before `truststrap.yaml`,
which comes before `truststrap.yml`, `truststrap.env` and `truststrap`.

The binary itself matches when it is named `truststrap` and is in the working
directory. `serve` then fails with `config: read failed`. Run it from another
directory, or name a file with `--config`.

```yaml
# truststrap.yaml
serve:
  listen: "127.0.0.1:8445"
```

## Noise suites

The CLI offers only the Curve25519 suite, `Noise_NK_25519_ChaChaPoly_SHA256`.
This applies to `noise fetch`, `noise generate`, `noise show`, `serve` and the
`noise` method of `fetch`. The Go library also offers a P-256 suite; see
[suite negotiation](../suite-negotiation/architecture.md).

A binary built with the `fips` tag, or run under `GODEBUG=fips140=only`, refuses
Curve25519, so these Noise operations fail in it. See [FIPS](../fips/architecture.md).

## `truststrap version`

Print the version of the binary. The command has no flags of its own.

```bash
truststrap version
```

The output is one line, `truststrap version <version>`. The value is the first of
these that is available:

1. The version set at build time. `make build-cli` and the release binaries set
   it.
2. The contents of a file named `VERSION` that is not empty, in the working
   directory, then in the directory that holds the binary. On Windows, only the
   working directory is searched.
3. `unknown`.

## `truststrap completion`

Print a completion script for a shell: `truststrap completion bash`, `zsh`,
`fish` or `powershell`. To load the script, follow
`truststrap completion <shell> --help`.

The suggestions include a description of each command and flag. To leave the
descriptions out, do one of these:

- Generate the script with `--no-descriptions`, the only flag of these commands.
- Set `TRUSTSTRAP_COMPLETION_DESCRIPTIONS` to `0` or `false` in the shell that
  uses the script. When it is not set, `COBRA_COMPLETION_DESCRIPTIONS` has the
  same effect.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success, including a command that only prints its help |
| `1` | Any failure, including a missing or invalid flag, a configuration error, and a failed fetch or verification |

The exit code does not tell failures apart. The cause is in the error logged to
stderr, which `--quiet` does not suppress.

An unknown command, such as `truststrap foo`, exits `1`. An unknown subcommand,
such as `truststrap dane foo`, prints the help of its group and exits `0`.

`serve` exits `0` when `SIGINT` or `SIGTERM` stops it, even if some connections
do not finish within the 10-second shutdown limit. In that case it logs a
warning.
