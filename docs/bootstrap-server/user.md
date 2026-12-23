# Bootstrap Server: Deployment

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`truststrap serve` hands a CA bundle to clients that already hold the server's
public key. This page covers running it as a service. Every flag is described
in [cli.md](cli.md).

## What the server needs

| Item | Requirement |
|------|-------------|
| CA bundle | A PEM file the service user can read. `--bundle-file` is required, and the file must exist at startup. |
| Static key file | The server's identity. The service user must be able to read it, or to create it if it does not exist. |
| Port | TCP 8445 by default. |

If the key file does not exist, the server generates a key and writes it with
mode `0600`. It creates a temporary file next to the key file and renames it,
so generating a key needs write access to the **directory**. Reading an
existing key needs only read access to the file.

Clients pin the public key. A server that starts with a new key file has a new
identity, and every client that holds the old public key fails to connect.
Keep the key file across restarts, upgrades and container replacements.

The key file name depends on what creates it:

| Created by | Default key file |
|------------|------------------|
| `truststrap serve` | `truststrap-noise.key` in the working directory |
| `truststrap noise generate` | `noise-static.key` in the working directory |
| `init/truststrap.env`, used by the systemd unit | `/etc/truststrap/noise.key` |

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

# Generate the static key and give it to the service user.
# This prints the public key that clients need.
sudo /usr/local/bin/truststrap noise generate --output /etc/truststrap/noise.key
sudo chown truststrap:truststrap /etc/truststrap/noise.key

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

Run `noise generate` only once: it replaces an existing key file.

`/etc/truststrap` belongs to root in these steps, so the service user cannot
create a key there. To let the server generate its own key on first start, skip
the two key commands and run
`sudo chown truststrap:truststrap /etc/truststrap` instead. The service user can
then also replace the other files in that directory.

### Configuration

Edit `/etc/truststrap/truststrap.env`, then restart the service:

```sh
TRUSTSTRAP_BUNDLE_FILE=/etc/truststrap/ca-bundle.pem
TRUSTSTRAP_KEY_FILE=/etc/truststrap/noise.key
TRUSTSTRAP_LISTEN=:8445
TRUSTSTRAP_MAX_CONNECTIONS=100
TRUSTSTRAP_LOG_FORMAT=text
```

systemd expands these variables into flags on the unit's `ExecStart` line. The
process does not read them. Keep all five set: the unit starts without the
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
  --key-file /etc/truststrap/noise.key \
  --listen :8445 \
  --max-connections 100
```

Only the listen address can come from somewhere other than a flag: the
`TRUSTSTRAP_SERVE_LISTEN` environment variable, or `serve.listen` in
`truststrap.yaml`. The bundle file, key file and connection limit are flags
only.

## Docker

### Build

```bash
docker build -t truststrap:latest .
```

### Prepare the data directory

Keep the bundle and the key in a host directory. Without a persisted
`--key-file`, the server writes its key inside the container, and a recreated
container gets a new identity.

```bash
mkdir -p truststrap-data
cp your-ca-bundle.pem truststrap-data/ca-bundle.pem

# Generate the key once. This prints the public key that clients need.
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/truststrap-data:/etc/truststrap" \
  truststrap:latest \
  noise generate --output /etc/truststrap/noise.key
```

### Run

```bash
docker run -d --name truststrap \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/truststrap-data:/etc/truststrap:ro" \
  -p 8445:8445 \
  truststrap:latest \
  serve \
    --bundle-file /etc/truststrap/ca-bundle.pem \
    --key-file /etc/truststrap/noise.key \
    --listen :8445
```

The image sets no user, so the process runs as root unless you pass `--user`.
The user you pass must be able to read the bundle and the key. The mount can be
read-only because the key already exists; if the server has to generate the
key, the mount must be writable by that user.

### Docker Compose

Prepare `truststrap-data` as above first.

```yaml
services:
  truststrap:
    build: .
    user: "1000:1000"  # the owner of ./truststrap-data
    ports:
      - "8445:8445"
    volumes:
      - ./truststrap-data:/etc/truststrap:ro
    command: >
      serve
      --bundle-file /etc/truststrap/ca-bundle.pem
      --key-file /etc/truststrap/noise.key
      --listen :8445
    restart: unless-stopped
```

## Common tasks

### Get the public key

Clients need the server's public key, delivered over a channel you trust:

```bash
sudo /usr/local/bin/truststrap noise show --key-file /etc/truststrap/noise.key
```

The server logs its public key only with `--debug`.

### Check the server from a client

```bash
truststrap noise fetch \
  --server-addr kms.example.com:8445 \
  --server-key <public-key-hex>
```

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

The whole reply must fit in one 65535-byte frame, and it carries each
certificate twice, as PEM and as base64. Keep the bundle to the CA certificates
that clients need.

### Rotate the static key

The server holds one static key and reads it at startup. After you replace the
key file and restart, clients that hold the old public key cannot connect.
Give clients the new public key as part of the change.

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
- Keep the key file at mode `0600`, owned by the service user.
- The bundle file holds public certificates and can be mode `0644`.
- Use firewall rules to admit only the networks that bootstrap from this server.

## Troubleshooting

| Message or symptom | Cause |
|--------------------|-------|
| `serve: --bundle-file is required` | The flag is missing or empty. |
| `serve: bundle file not found` | The path does not exist for the server process. In Docker, check the mount. |
| `serve: key load failed` | The key file exists, but the service user cannot read it, its content is not a valid key, or X25519 is unavailable (see [FIPS](cli.md#fips-builds)). |
| `serve: key generation failed` | There is no key file and the service user cannot create one in that directory, or X25519 is unavailable (see [FIPS](cli.md#fips-builds)). |
| `config: read failed` | The file named by `--config` is missing, or a configuration file cannot be read or does not parse. If `/etc/truststrap` holds `truststrap.env` but no `truststrap.yaml`, `serve` reads `truststrap.env` as YAML and fails; see [Installation](#installation). |
| `serve: server start failed` | The address cannot be bound, or `--max-connections` is above 10000. |
| Clients fail the handshake after a redeploy | The server started with a new key file. Restore the old one or distribute the new public key. |
