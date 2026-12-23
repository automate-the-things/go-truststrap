# Noise Bootstrap: User Guide

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A new machine can fetch its CA bundle over the Noise method once it knows one
thing: the bootstrap server's public key. This page covers getting that key to
the machine. Command details are in [cli.md](cli.md); running the server is
covered in [bootstrap-server](../bootstrap-server/user.md).

## Pre-Shared Key Distribution

### Get the public key

On the server, read it from the server's private key file:

```bash
sudo /usr/local/bin/truststrap noise show --key-file /etc/truststrap/noise.key
```

The command prints `Public key:` followed by 64 hex characters, a 32-byte
Curve25519 key. Use the file that the running server uses. `serve` creates its
key file if it is missing, and logs the public key only at debug level, so
`noise show` is the way to read it.

### Deliver it to clients

Use a channel that an attacker cannot alter. Common choices are:

- Provisioning images or configuration management
- A QR code scanned during physical device enrollment
- Signed firmware images
- An access-controlled internal page or a sealed envelope

The public key is not secret, but its integrity matters: whoever can replace it
can impersonate the server. Distribute only the public key. The private key file
stays on the server.

### Fetch the bundle

```bash
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key <public-key-hex> \
  --output ca-bundle.pem
```

The command writes the bundle to the file. Installing it in the system trust
store is a separate step.

### Using the P-256 suite

A Go program that uses the library can be given the server's P-256 key instead:
an uncompressed point of 65 bytes, 130 hex characters. Distribute it in the same
way. The CLI does not accept P-256 keys and does not serve them.

## Changing the server key

Clients accept only the key they were given. A server that starts with a
different key file has a new identity, and every client that holds the old key
fails until it receives the new one. Keep the key file across restarts and
container replacements, and back it up as a secret.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `noise fetch` fails at the handshake although the server is reachable | The client has another key. Compare it with `noise show` on the key file the server uses. |
| The key changed after a server restart | `serve` did not find its key file and generated a new one. Check `--key-file` and the working directory. |
| `noise fetch` fails with a message that X25519 is unavailable | The binary was built for FIPS, or runs in a mode that forbids X25519. The CLI has no other suite. |
| The connection closes before a reply | The server closes rejected connections without a message, for example when the rate or connection limit is reached. Read the server log. |
| The handshake succeeds but no bundle arrives | The server log names the cause. A bundle too large for one response frame is one of them; see the [size limit](cli.md#truststrap-noise-fetch). |
