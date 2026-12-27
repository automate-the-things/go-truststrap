# DANE/TLSA Bootstrap: CLI

> **Status: NORMATIVE** · Scope: `truststrap dane` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Related: [architecture.md](architecture.md), [user.md](user.md) (publishing records), [global flags and exit codes](../cli/cli.md).

The commands work without a running truststrap service: `generate` works offline, `show` and `verify` query DNS, and `fetch` queries DNS and connects to the HTTPS server.

Behavior shared by the commands:

- **DNSSEC is not required.** No `dane` command checks the AD flag, and there is no flag to turn the check on. To require it, use the Go library; see [DNSSEC Requirement](architecture.md#dnssec-requirement).
- `fetch`, `verify` and `show` have a fixed 10-second limit for the whole operation. A single DNS query is limited to 5 seconds.
- Without `--dns-server`, the first nameserver in `/etc/resolv.conf` is used. On a system without that file, pass `--dns-server`.
- Any error exits with code `1`.
- `--output` applies to `dane fetch` only. The other commands print to stdout.

## `truststrap dane fetch`

Fetch a CA bundle over a connection checked against the server's TLSA records.

```bash
truststrap dane fetch --hostname kms.example.com --port 443 --output ca-bundle.pem
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--hostname` | string | Yes | -- | Hostname for the TLSA lookup and the certificate check |
| `--port` | int | No | `443` | Port for the TLSA lookup |
| `--server-url` | string | No | `https://<hostname>:<port>` | Server base URL. Any scheme but `https://` is refused, as is a redirect to one |
| `--dns-server` | string | No | system | DNS server address (e.g., `8.8.8.8:53`) |
| `--dns-over-tls` | bool | No | `false` | Use DNS-over-TLS for the TLSA lookup |
| `--dns-tls-server-name` | string | No | -- | TLS server name for DNS-over-TLS |

- Pass `--dns-server` with `--dns-over-tls`. A server without a port then uses 853; the system nameserver would be contacted on its ordinary DNS port.
- The bundle goes to stdout, or to the `--output` file, which is created with mode 0600. It is not installed in a trust store.
- The server's certificate chain is checked against the TLSA records. The CLI writes the bundle as received.
- The server needs at least one usage 2 or usage 3 record.

[`truststrap fetch`](../auto-bootstrap/cli.md) makes the same DANE check when `--dane-hostname` is given. It has no DNS-over-TLS flags, and its limit is `--per-method-timeout`.

## `truststrap dane generate`

Print TLSA records for a certificate, ready for a DNS zone file.

```bash
truststrap dane generate --cert-file ca.pem --hostname kms.example.com --port 443
```

```
_443._tcp.kms.example.com. IN TLSA 2 1 1 a1b2c3d4...
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--cert-file` | string | Yes | -- | PEM certificate file; only the first PEM block is read |
| `--hostname` | string | Yes | -- | Hostname for the record name |
| `--port` | int | No | `443` | Port for the record name |
| `--selector` | int | No | `1` | Selector (0=full cert, 1=SPKI) |
| `--matching-type` | int | No | `1` | Matching type (0=exact, 1=SHA-256, 2=SHA-512) |
| `--all` | bool | No | `false` | Print the four common DANE-TA records: both selectors with SHA-256 and SHA-512. `--selector` and `--matching-type` are ignored |

The usage is always 2 (DANE-TA).

## `truststrap dane verify`

Compare a certificate with the TLSA records in DNS.

```bash
truststrap dane verify --cert-file ca.pem --hostname kms.example.com --port 443
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--hostname` | string | Yes | -- | Hostname for the TLSA lookup |
| `--port` | int | No | `443` | Port for the TLSA lookup |
| `--cert-file` | string | Yes | -- | PEM certificate file; only the first PEM block is read |
| `--dns-server` | string | No | system | DNS server address |

The command prints PASS or FAIL for each record and succeeds only if **every** record matches the certificate. Bootstrap needs only one match. When records for several certificates are published, such as an old and a new CA, or a CA and a server certificate, `verify` exits `1` even though bootstrap can succeed. Read the per-record lines in that case.

Only the association data is compared. The command does not check the certificate's hostname, validity period or issuer, and does not connect to the server.

## `truststrap dane show`

Print the TLSA records for a hostname.

```bash
truststrap dane show --hostname kms.example.com --port 443
```

| Flag | Type | Required | Default | Description |
|------|------|----------|---------|-------------|
| `--hostname` | string | Yes | -- | Hostname for the TLSA lookup |
| `--port` | int | No | `443` | Port for the TLSA lookup |
| `--dns-server` | string | No | system | DNS server address |

## Example: full DANE workflow

```bash
# 1. Generate TLSA records from the CA certificate
truststrap dane generate --cert-file ca.pem --hostname kms.example.com --port 443 --all

# 2. Publish the records in the DNS zone (manual step)

# 3. Check that every published record matches the CA certificate
truststrap dane verify --cert-file ca.pem --hostname kms.example.com --port 443

# 4. Fetch the bundle on a new node
truststrap dane fetch --hostname kms.example.com --port 443 --output ca-bundle.pem

# 5. Install ca-bundle.pem in the node's trust store (manual step)
```
