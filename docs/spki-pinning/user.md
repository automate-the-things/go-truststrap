# SPKI pinning bootstrap: user guide

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Related: [cli.md](cli.md) for every flag, [architecture.md](architecture.md) for how the pin is checked.

## Pin Distribution

The SPKI pin is a hash of the server certificate's SubjectPublicKeyInfo in DER format. By default the hash is SHA-256, and the pin is a 64-character lowercase hex string. If you run `truststrap serve`, the server also logs its pin at startup. Compute it from the server's certificate file:

```bash
truststrap spki show --cert-file server.pem
```

If your policy asks for a longer hash, add `--hash SHA-384` or `--hash SHA-512`. Such a pin starts with the name of its hash, as in `SHA-384:<hex>`; distribute it whole. On the client, `--pin-hashes` refuses a pin under any other hash. See [pins and hashes](cli.md#pins-and-hashes).

Distribution methods:
- Embedded in provisioning configuration
- Included in infrastructure-as-code templates
- Delivered via secure provisioning channel
- Printed on device labels or documentation

The pin survives certificate renewal as long as the key pair remains the same. This is a significant operational advantage over certificate fingerprint pinning.

## Containers

Containers typically start with a minimal trust store. A short-lived container can fetch the bundle into a shared volume before the application starts.

In both patterns:

- Replace `<image>` with a truststrap image whose entrypoint is the `truststrap` binary, as in the repository's `Dockerfile`, and `<pin>` with the pin.
- The bundle file is created with mode `0600`. Run the application as the same user as the bootstrap container, or it cannot read the file.
- truststrap only writes the file. Configure the application to use it as its CA bundle.

### Init container pattern (Kubernetes)

```yaml
spec:
  initContainers:
    - name: bootstrap-trust
      image: <image>
      args:
        - spki
        - fetch
        - --server-url=https://kms.example.com:8443
        - --pin=<pin>
        - --output=/shared/ca-bundle.pem
      volumeMounts:
        - name: trust-store
          mountPath: /shared
  containers:
    - name: app
      image: <app-image>
      volumeMounts:
        - name: trust-store
          mountPath: /etc/ssl/custom
          readOnly: true
  volumes:
    - name: trust-store
      emptyDir: {}
```

### Docker Compose

```yaml
services:
  app:
    image: <app-image>
    depends_on:
      bootstrap:
        condition: service_completed_successfully
    volumes:
      - trust-store:/etc/ssl/custom:ro

  bootstrap:
    image: <image>
    command:
      - spki
      - fetch
      - --server-url=https://kms.example.com:8443
      - --pin=<pin>
      - --output=/trust/ca-bundle.pem
    volumes:
      - trust-store:/trust

volumes:
  trust-store:
```

The application finds the bundle at `/etc/ssl/custom/ca-bundle.pem`. If the fetch fails, the bootstrap container exits with code 1 and the application does not start.
