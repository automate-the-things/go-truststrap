# FIPS 140-3 mode: architecture

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page says what FIPS mode refuses, why, and what the FIPS gate proves. The refusal table, the errors and the tests are in [engineering.md](engineering.md).

## Summary

go-truststrap has a FIPS gate. It builds and tests the module with the `fips` build tag, under the Go Cryptographic Module in **FIPS 140-3 only** mode. It does so twice, once for each value of `GOFIPS140`:

```
GOFIPS140=v1.26.0 GODEBUG=fips140=only go build -tags fips ./...
GOFIPS140=v1.26.0 GODEBUG=fips140=only go test  -tags fips -count=1 -timeout=900s ./...
GOFIPS140=latest  GODEBUG=fips140=only go build -tags fips ./...
GOFIPS140=latest  GODEBUG=fips140=only go test  -tags fips -count=1 -timeout=900s ./...
```

- `v1.26.0`: Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode.
- `latest`: the toolchain's own crypto code, which has no certificate. This run shows a change in the coming module early.

`make test-fips` runs these four commands and fails if any of them fails. The `fips` job in `.github/workflows/nightly.yml` runs them too, as one matrix leg for each value, with `go vet -tags fips ./...` between the build and the tests. The job runs nightly and on demand. It does not run on a push or a pull request.

The gate does not use `GODEBUG=fips140=on`. That mode loads the module but still permits non-approved algorithms, so a gate that used it could pass while a tested path used one.

## What runs in each mode

| Process | X25519 | Noise_NK suite | P-256 suite |
|---------|--------|----------------|-------------|
| Default build | runs | available | available |
| Default build, `GODEBUG=fips140=on` | runs | available | available |
| Default build, `GODEBUG=fips140=only` | refused by the Go module at run time | refused | available |
| `-tags fips` build | refused by this library's helpers | refused | available |

The bootstrap suite selection does not read the build tag or `GODEBUG`. It probes whether X25519 works in the process. See [suite selection policy](../suite-negotiation/architecture.md#suite-selection-policy).

## The finding

One primitive in this library is refused under `fips140=only`: X25519. The Go module reports it as:

```
crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode
```

The **Noise_NK** suite and the Curve25519 static keys that serve it call X25519 directly. The gate also runs the tests of the other methods under `GODEBUG=fips140=only`.

## The approved alternative

`pkg/p256proto` implements `TSBOOT1_P256_AESGCM_SHA256`: P-256 ECDH, AES-GCM, SHA-256 and HKDF. The gate runs its real handshake under `GODEBUG=fips140=only`. [The approved handshake](../approved-handshake/architecture.md) gives the design, and says why it is a separate protocol and not Noise with another curve.

Two layers offer it:

- `pkg/noiseproto/bootstrap`: `ClientConfig.ServerP256StaticKey` and `ServerConfig.P256StaticKey`.
- `pkg/truststrap`: `NoiseConfig.ServerP256StaticKey` and `NoiseConfig.Suite`.

A FIPS client sets the server's P-256 public key and leaves `Suite` at zero. Where X25519 is unavailable, the zero value selects the approved suite. The Noise method of `AutoBootstrapper` uses the same selection.

The CLI does not offer the P-256 suite. `truststrap noise` and `truststrap serve` use Curve25519 keys only, so they refuse in FIPS mode.

## Why Noise_NK is exempt and not repaired

The method implements **`Noise_NK_25519_ChaChaPoly_SHA256`**. X25519 cannot be replaced inside it:

- **The DH function is part of the protocol's identity.** The Noise Protocol Framework (Revision 34) builds the protocol name from the handshake pattern and the cipher-suite functions (§8). It starts the handshake hash from that name (§5.3). Another DH function gives a different protocol, which no existing peer speaks.
- **The Noise library has no other DH function.** `github.com/flynn/noise` v1.1.0 exports one `DHFunc`, `DH25519`. The specification defines only `25519` and `448` (§12), and no NIST curve.
- **The primitive is not approved.** NIST SP 800-56A Rev. 3 §5.7 approves ECC CDH over the NIST curves. X25519 is not among the approved key-agreement schemes.

An external protocol mandates the primitive, so FIPS mode refuses the whole suite.

ChaCha20-Poly1305 is a second reason to refuse the suite as a whole. NIST SP 800-38D approves AES-GCM, not ChaCha20-Poly1305. An approved DH function alone would not make this suite compliant.

## Rejected alternatives

| Alternative | Why not |
|-------------|---------|
| Replace X25519 inside Noise_NK | It makes a new protocol that no peer speaks, and keeps ChaCha20-Poly1305 |
| Remove the Noise API from FIPS builds | Callers would need build tags of their own. The API stays and refuses at the point of use |
| Upgrade a pinned Noise suite to P-256 | A caller who pins a suite gets that suite or an error, never another suite |
| Gate on `fips140=on` | That mode permits non-approved algorithms |

## What the gate does and does not prove

**It shows** that the module builds with `-tags fips`, and that the code its tests run does so without a primitive the Go Cryptographic Module refuses. The tests that need X25519 are excluded, and FIPS tests check the refusal instead.

**It does not show:**

- Anything about code that no FIPS test runs.
- That a FIPS build uses only approved cryptography. `fips140=only` polices the standard library's crypto packages. It cannot see a pure-Go implementation that never enters the module, such as `golang.org/x/crypto/chacha20poly1305`, which `flynn/noise` uses.
- That a binary or a deployment is FIPS 140-3 validated.

## References

- [Noise Protocol Framework, Revision 34](https://noiseprotocol.org/noise.html): §5.3 handshake state, §8 protocol names, §12 DH functions
- NIST SP 800-56A Rev. 3: §5.7 approved key-agreement schemes
- NIST SP 800-186: approved elliptic curves
- NIST SP 800-38D: AES-GCM
- [Go FIPS 140-3 Cryptographic Module](https://go.dev/doc/security/fips140): `GOFIPS140` and `GODEBUG=fips140`
- [Noise_NK bootstrap](../noise/architecture.md): the method this exemption covers
