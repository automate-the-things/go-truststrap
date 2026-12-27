# Installing the CLI

> **Status: NORMATIVE** · Scope: installing the `truststrap` command · Last verified: 2026-12-27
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
`unknown`, unless a file named `VERSION` is in the current directory or next to
the binary. It then prints the content of that file.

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

For the commands and flags, see [cli.md](cli.md).
