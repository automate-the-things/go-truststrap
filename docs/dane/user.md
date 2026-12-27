# DANE/TLSA Bootstrap: User Guide

> **Status: NORMATIVE** · Scope: publishing TLSA records for truststrap clients · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [cli.md](cli.md) (every command and flag), [architecture.md](architecture.md) (what is and is not checked).

## Before you start

- You can edit the DNS zone of the server's hostname, and the zone is signed with DNSSEC.
- Clients use a DNS resolver that validates DNSSEC, over a path you trust. The `truststrap` command uses the first nameserver in `/etc/resolv.conf`, or the one given with `--dns-server`. It does not check that the answer was validated; see [DNSSEC Requirement](architecture.md#dnssec-requirement).
- The server sends its CA certificate in the TLS chain along with its own certificate. A DANE-TA record cannot match otherwise.
- The server certificate is valid for the hostname and is issued by that CA.
- The server answers `GET /v1/ca/bootstrap` over HTTPS with the CA bundle in PEM format. Any web server can do this. `truststrap serve` cannot, because it does not speak HTTPS.

## TLSA record format

```
_port._tcp.hostname. IN TLSA usage selector matching-type cert-data
```

**Usage** (Certificate Usage field):

| Value | Name | Works for bootstrap |
|---|---|---|
| `0` | PKIX-TA: CA constraint with PKIX validation | No |
| `1` | PKIX-EE: server certificate pin with PKIX validation | No |
| `2` | DANE-TA: trust anchor | Yes, recommended |
| `3` | DANE-EE: server certificate pin | With the `truststrap` command. Applications using the Go library also need a usage `2` record. `truststrap dane generate` does not make usage `3` records |

**Selector**:

| Value | Matches |
|---|---|
| `0` | The full DER-encoded certificate |
| `1` | The DER-encoded SubjectPublicKeyInfo (SPKI). The record stays valid when the certificate is reissued with the same key |

**Matching type**:

| Value | Compares |
|---|---|
| `0` | The exact bytes |
| `1` | A SHA-256 hash |
| `2` | A SHA-512 hash |

## Publish records

1. Generate a record from the CA certificate. The default is `2 1 1`: DANE-TA, SPKI, SHA-256.

   ```bash
   truststrap dane generate --cert-file ca.pem --hostname kms.example.com --port 443
   ```

   Use the port clients connect to. Only the first certificate in the file is read, so the CA certificate must come first. Add `--all` to print the four common DANE-TA records: both selectors, each with SHA-256 and SHA-512. The records go to standard output; `--output` has no effect here.

2. Add the output to the zone, sign the zone and publish it.

3. Check that DNSSEC validation works. The `flags` line of the answer must include `ad`:

   ```bash
   dig +dnssec TLSA _443._tcp.kms.example.com
   ```

4. Check the records against the CA certificate:

   ```bash
   truststrap dane verify --cert-file ca.pem --hostname kms.example.com --port 443
   ```

   The command prints `PASS` or `FAIL` for each record. It exits with `0` when every record matches and with `1` otherwise. It does not connect to the server.

5. Fetch the bundle on a client, then install it in the client's trust store. `truststrap` does not install it.

   ```bash
   truststrap dane fetch --hostname kms.example.com --port 443 --output ca-bundle.pem
   ```

   The command exits with `0` when the bundle is written and with `1` on any error.

## Change the CA

Bootstrap needs only one matching record, so old and new records can be published together.

1. Publish the new CA's record next to the old one.
2. Wait until the old record set's TTL has passed.
3. Switch the server to a certificate from the new CA, with the new CA in its chain and in the bundle it serves.
4. Remove the old record.

While both CAs are published, `truststrap dane verify` reports a failure for either certificate, because it requires every record to match. Look for the `PASS` line of the certificate you are checking.

## Troubleshooting

| Message | Likely cause |
|---|---|
| `no TLSA records found` | The DNS name exists but has no TLSA record |
| `DNS lookup failed` | The resolver is unreachable, or no record is published for this hostname and port (`NXDOMAIN`). Check that `--port` is the published port. `SERVFAIL` from a validating resolver can mean that the zone's DNSSEC signatures are not valid |
| `no DANE-TA or DANE-EE TLSA records found` | Only usage `0` or `1` records are published |
| `TLSA verification failed` | The server does not send the CA certificate, its certificate is expired or is for another hostname, or the record belongs to another certificate |
| `server returned HTTP 404` | The TLSA check passed, but the server has no bundle at `/v1/ca/bootstrap` |
| `not all TLSA records matched the certificate` | `dane verify` found a record for a different certificate; see [Change the CA](#change-the-ca) |
| `DNSSEC validation required but AD flag not set` | An application requires DNSSEC and the zone is unsigned or the resolver does not validate |
