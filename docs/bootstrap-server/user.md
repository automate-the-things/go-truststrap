# Bootstrap Server: Deployment

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`truststrap serve` hands a CA bundle over TLS 1.3 to clients that can verify the
server, usually by a pin of its public key. This page covers running it as a service. Every flag is described
in [cli.md](cli.md).

## What the server needs

| Item | Requirement |
|------|-------------|
| CA bundle | A PEM file the service user can read. `--bundle-file` is required, and the file must hold at least one certificate at startup. |
| TLS certificate and key | The server's identity. The service user must be able to read both files, or to create them if neither exists. |
| Port | TCP 8443 by default. |

If neither the certificate nor the key file exists, the server generates a key
and a self-signed certificate and writes them. It creates a temporary file next
to the key file and renames it, so this needs write access to the **directory**.
Existing files need only read access.

A generated certificate serves clients that pin the server's key. For clients
that use DANE or their trust store, supply a certificate chain that they can
verify; see [Certificate and key](cli.md#certificate-and-key).

Clients pin the public key. A server that starts with a new key has a new
identity, and every client that holds the old pin fails to connect. Keep both
files across restarts, upgrades and container replacements. A new certificate for
the same key keeps the pin.

## systemd Service

### Installation

```bash
# Copy the binary
sudo install -m 0755 bin/truststrap /usr/local/bin/truststrap

# Create the service user and its group
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin truststrap

# Create the configuration directory and install the bundle
sudo install -d -m 0755 /etc/truststrap
sudo install -m 0644 your-ca-bundle.pem /etc/truststrap/ca-bundle.pem

# Generate the TLS key and a self-signed certificate, and give the key to the
# service user. To use a certificate you already have, install its files instead.
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -days 3650 -subj "/CN=kms.example.com" \
  -addext "subjectAltName=DNS:kms.example.com" \
  -keyout /etc/truststrap/truststrap-tls.key \
  -out /etc/truststrap/truststrap-tls.crt
sudo chown truststrap:truststrap /etc/truststrap/truststrap-tls.key
sudo chmod 0600 /etc/truststrap/truststrap-tls.key
sudo chmod 0644 /etc/truststrap/truststrap-tls.crt

# Print the pin that clients need
/usr/local/bin/truststrap spki show --cert-file /etc/truststrap/truststrap-tls.crt

# Install the environment file
sudo install -m 0600 init/truststrap.env /etc/truststrap/truststrap.env

# Install the configuration file. Without it, serve picks up truststrap.env
# as its YAML file and fails.
sudo install -m 0644 configs/truststrap.yaml.example /etc/truststrap/truststrap.yaml

# Install and start the unit
sudo install -m 0644 init/truststrap.service /etc/systemd/system/truststrap.service
sudo systemctl daemon-reload
sudo systemctl enable --now truststrap
```

Generate the key only once: a new key changes the pin.

`/etc/truststrap` belongs to root in these steps, so the service user cannot
create files there. To let the server generate its own key and certificate on
first start, skip the `openssl`, `chown`, `chmod` and `spki show` commands and run
`sudo chown truststrap:truststrap /etc/truststrap` instead. The service user can
then also replace the other files in that directory. The server logs its pin when
it starts.

### Configuration

Edit `/etc/truststrap/truststrap.env`, then restart the service:

```sh
TRUSTSTRAP_BUNDLE_FILE=/etc/truststrap/ca-bundle.pem
TRUSTSTRAP_CERT_FILE=/etc/truststrap/truststrap-tls.crt
TRUSTSTRAP_KEY_FILE=/etc/truststrap/truststrap-tls.key
TRUSTSTRAP_LISTEN=:8443
TRUSTSTRAP_MAX_CONNECTIONS=100
TRUSTSTRAP_LOG_FORMAT=text
```

systemd expands these variables into flags on the unit's `ExecStart` line. The
process does not read them. Keep all six set: the unit starts without the
file, but the flags are then empty and `serve` exits with an error.

Because the unit always passes `--listen`, `TRUSTSTRAP_LISTEN` outranks both
`TRUSTSTRAP_SERVE_LISTEN` and `serve.listen` in a configuration file. See
[Configuration sources](cli.md#configuration-sources).

### Management

```bash
sudo systemctl status truststrap
sudo systemctl restart truststrap
sudo journalctl -u truststrap -f
```

## Hosts without systemd

The repository ships no init script. `truststrap serve` needs no wrapper: it
stays in the foreground, logs to standard error, and shuts down on `SIGTERM` or
`SIGINT`, waiting up to 10 seconds for open connections. Run it under the
supervisor the host already has (OpenRC's `supervise-daemon`, runit, s6,
daemontools), as the `truststrap` user:

```bash
/usr/local/bin/truststrap serve \
  --bundle-file /etc/truststrap/ca-bundle.pem \
  --cert-file /etc/truststrap/truststrap-tls.crt \
  --key-file /etc/truststrap/truststrap-tls.key \
  --listen :8443 \
  --max-connections 100
```

Only the listen address can come from somewhere other than a flag: the
`TRUSTSTRAP_SERVE_LISTEN` environment variable, or `serve.listen` in
`truststrap.yaml`. Everything else is a flag only.

## Docker

### Build

```bash
docker build -t truststrap:latest .
```

### Prepare the data directory

Keep the bundle, the certificate and the key in a host directory. Without
persisted files, the server writes its key inside the container, and a recreated
container gets a new identity.

```bash
mkdir -p truststrap-data
cp your-ca-bundle.pem truststrap-data/ca-bundle.pem
```

### Run

```bash
docker run -d --name truststrap \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/truststrap-data:/etc/truststrap" \
  -p 8443:8443 \
  truststrap:latest \
  serve \
    --bundle-file /etc/truststrap/ca-bundle.pem \
    --cert-file /etc/truststrap/truststrap-tls.crt \
    --key-file /etc/truststrap/truststrap-tls.key

# Print the pin that clients need
docker exec truststrap truststrap spki show \
  --cert-file /etc/truststrap/truststrap-tls.crt
```

The server generates the certificate and the key on the first start. After that,
or if you supply them, the mount can be read-only (`:ro`).

The image sets no user, so the process runs as root unless you pass `--user`.
The user you pass must be able to read the files, and to write to the directory
on the first start.

### Docker Compose

Prepare `truststrap-data` as above first.

```yaml
services:
  truststrap:
    build: .
    user: "1000:1000"  # the owner of ./truststrap-data
    ports:
      - "8443:8443"
    volumes:
      - ./truststrap-data:/etc/truststrap
    command: >
      serve
      --bundle-file /etc/truststrap/ca-bundle.pem
      --cert-file /etc/truststrap/truststrap-tls.crt
      --key-file /etc/truststrap/truststrap-tls.key
    restart: unless-stopped
```

## Common tasks

### Get the pin

Clients need the server's pin, delivered over a channel you trust:

```bash
truststrap spki show --cert-file /etc/truststrap/truststrap-tls.crt
```

The server also logs it at startup, as `spki_pin`.

### Check the server from a client

```bash
truststrap spki fetch \
  --server-url https://kms.example.com:8443 \
  --pin <hex-sha256>
```

### Serve one paired client only

Start the server with `--client-pin <hex-sha256>`, the pin of the client's own
certificate. It then refuses every other client. See
[two-sided pinning](cli.md#two-sided-pinning). The systemd unit does not pass this
flag; add it with a drop-in that overrides `ExecStart`.

### Update the bundle

The server reads the bundle file on every request, so a new bundle takes effect
without a restart. Write the new file next to the old one and rename it, so that
no request reads a half-written file:

```bash
sudo install -m 0644 new-ca-bundle.pem /etc/truststrap/ca-bundle.pem.new
sudo mv /etc/truststrap/ca-bundle.pem.new /etc/truststrap/ca-bundle.pem
```

In Docker this works because the examples mount the directory. A bind mount of
the single file keeps showing the old one after a rename.

The bundle may be at most 1 MiB. Only the certificates in the file are sent.

### Renew the certificate or rotate the key

The server reads its certificate and key at startup, so restart it after a
change. A new certificate for the same key keeps the pin. A new key changes it,
and clients that hold the old pin cannot connect: give them the new pin as part of
the change.

## Logging

Logs go to standard error. For structured records:

```bash
truststrap serve --bundle-file ca-bundle.pem --log-format json
```

Under systemd they go to journald:

```bash
# Follow logs
journalctl -u truststrap -f

# Show errors, with the text log format
journalctl -u truststrap -g 'level=ERROR'

# Show errors, with the JSON log format
journalctl -u truststrap -g '"level":"ERROR"'
```

The level is part of the message text. The server does not set a journald
priority, so `journalctl -p err` does not select its errors.

## Security Hardening

- Run as a dedicated non-root user. The systemd unit uses `truststrap`; with
  Docker, pass `--user`.
- The systemd unit sets `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`,
  `ProtectKernelModules`, `RestrictAddressFamilies`, `MemoryDenyWriteExecute`
  and an empty `CapabilityBoundingSet`. Only `/etc/truststrap` and
  the service's private `/tmp` and `/var/tmp` are writable.
- Keep the TLS key file at mode `0600`, owned by the service user.
- The bundle and certificate files hold public data and can be mode `0644`.
- Use firewall rules to admit only the networks that bootstrap from this server.

## Troubleshooting

| Message or symptom | Cause |
|--------------------|-------|
| `serve: --bundle-file is required` | The flag is missing or empty. |
| `serve: bundle file not found` | The path does not exist for the server process. In Docker, check the mount. |
| `serve: bundle file cannot be served` | The file cannot be read, holds no certificate, holds a malformed one or a PEM block that is cut off, or is over 1 MiB. |
| `certificate load failed` | The certificate file is missing while the key file exists, cannot be read, holds a PEM block that is cut off or damaged, or does not belong to the key. |
| `key load failed` | The key file is missing while the certificate file exists, cannot be read, is not a PEM PKCS#8 private key, holds a PEM block that is cut off or damaged, or holds more than one private key. |
| `serve: key generation failed` | Neither file exists and the service user cannot create them in that directory. |
| `config: read failed` | The file named by `--config` is missing, or a configuration file cannot be read or does not parse. If `/etc/truststrap` holds `truststrap.env` but no `truststrap.yaml`, `serve` reads `truststrap.env` as YAML and fails; see [Installation](#installation). |
| `serve: server start failed` | The address cannot be bound, or `--max-connections` is above 10000. |
| Clients report an SPKI pin mismatch after a redeploy | The server started with a new key. Restore the old key and certificate, or distribute the new pin. |
| Clients report a TLS protocol version error | The client does not support TLS 1.3, which the server requires. |
