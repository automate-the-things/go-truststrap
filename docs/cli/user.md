# Installing the CLI

> **Status: NORMATIVE** · Scope: installing the `truststrap` command · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Install a pre-built binary, or build one with the Go version named in
[`go.mod`](../../go.mod).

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
current directory, check the download and install it:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo install -m 0755 truststrap-linux-amd64 /usr/local/bin/truststrap
```

The checksum detects a damaged download. It is not a signature, so it does not
show who published the file.

## Install with Go

```bash
go install github.com/jeremyhahn/go-truststrap/cmd/truststrap@latest
```

This does not set the version in the binary, so `truststrap version` normally
prints `unknown`.

## Build from a checkout

```bash
make build-cli
```

The binary is `bin/truststrap`.

## Check the installation

```bash
truststrap version
```

For the commands and flags, see [cli.md](cli.md).
