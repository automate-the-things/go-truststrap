# AutoBootstrapper: CLI

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [engineering.md](engineering.md). Global flags and exit codes: [CLI reference](../cli/cli.md).

## `truststrap fetch`

Fetch a CA bundle, trying the configured methods in priority order.

```bash
# Try DANE first, then SPKI, then direct HTTPS
truststrap fetch \
  --dane-hostname kms.example.com \
  --dane-port 8443 \
  --server-url https://kms.example.com:8443 \
  --spki-pin <hex-sha256> \
  --output ca-bundle.pem
```

| Flag | Required | Default | Description |
|------|----------|---------|-------------|
| `--server-url` | No | -- | Server URL for SPKI and direct fetch; also the DANE fetch URL when given |
| `--dane-hostname` | No | -- | Hostname for DANE/TLSA verification |
| `--dane-port` | No | `443` | Port for DANE/TLSA verification |
| `--dane-dns-server` | No | system | DNS server for DANE lookups (e.g., `8.8.8.8:53`) |
| `--spki-pin` | No | -- | Hex-encoded SHA-256 SPKI pin |
| `--client-cert` | No | -- | PEM certificate file of this client, for [two-sided pinning](../spki-pinning/cli.md#two-sided-pinning). An empty value is an error. |
| `--client-key` | With `--client-cert` | -- | PEM PKCS#8 private key file of that certificate. An empty value is an error. |
| `--method-order` | No | `dane,spki,direct` | Comma-separated method priority order |
| `--per-method-timeout` | No | `15s` | Timeout per bootstrap method; must be positive |

### Which methods run

At least one method in the order must have its flags:

| Method | Flags that configure it |
|---|---|
| `dane` | `--dane-hostname` |
| `spki` | `--server-url` and `--spki-pin` |
| `direct` | `--server-url` |

- `--server-url` alone configures `direct`. When you give it for `spki`, `direct` is also available as a fallback. To prevent that, leave `direct` out of `--method-order`, for example `--method-order spki`.
- `--client-cert` and `--client-key` are for `spki`. If `spki` is not configured or not in the order, the command fails instead of ignoring them.
- Unknown names in `--method-order` are ignored silently, and names are case-sensitive. If no name matches a configured method, the command fails.
- Without `--server-url`, DANE fetches from `https://<dane-hostname>:<dane-port>`.
- The SPKI request also has a fixed 10-second limit, so a longer `--per-method-timeout` does not extend it. For DANE and direct, the connect and the TLS handshake have a limit of 10 seconds each.

### Output

The bundle goes to stdout, or to the `--output` file, which is created with mode `0600`. Logs go to stderr. The command does not install the bundle into a trust store.

The bundle is written as the server sent it. A body over 1 MiB is an error. The command does not check that the body contains certificates.

### Errors

Each failed method is logged as a warning. If all of them fail, the final error contains only the last method's cause. Every error exits with code 1.

### Differences from the library

- TOFU is not available.
- Direct HTTPS does not use the proxy environment variables. The library's `DirectBootstrapper` does.
- DANE checks the server's TLS chain against the TLSA records. The CLI writes the bundle as received. The library also requires a certificate in the bundle to match a DANE-TA record.
