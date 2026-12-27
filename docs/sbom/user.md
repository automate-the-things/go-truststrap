# Release SBOMs

> **Status: NORMATIVE** · Scope: go-truststrap · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

An SBOM (software bill of materials) lists the modules and packages an artifact contains, with their versions and licences. go-truststrap's are CycloneDX JSON, one for each artifact of a release.

The release workflow does not make them yet, so no published release carries one. They are not signed yet either. Both are open in #126. Until then you can make them yourself from a tagged checkout.

## Names

| File | What it describes |
|------|-------------------|
| `truststrap-module.cdx.json` | The Go module, `github.com/jeremyhahn/go-truststrap` |
| `<binary>.cdx.json`, such as `truststrap-linux-amd64.cdx.json` or `truststrap-windows-arm64.exe.cdx.json` | The binary of that name |
| `truststrap-image-linux-amd64.cdx.json`, `truststrap-image-linux-arm64.cdx.json` | The container image for that platform |

`LICENSE` and `SHA256SUMS.txt` contain no components and have no SBOM.

## Make and check them

Check out the release's tag: the module's SBOM takes its version from it. Put the binaries in `dist/`, then run:

```sh
make install-cyclonedx-gomod
make sbom SBOM_DIST=dist
go run ./internal/cmd/release-sbom-check -dist dist
```

For the image, make one SBOM for each platform and name each to the check. This needs trivy (`make install-trivy`):

```sh
make sbom-image IMAGE=<image reference> SBOM_PLATFORM=linux/amd64
make sbom-image IMAGE=<image reference> SBOM_PLATFORM=linux/arm64
go run ./internal/cmd/release-sbom-check -dist dist \
  -image-sbom truststrap-image-linux-amd64.cdx.json \
  -image-sbom truststrap-image-linux-arm64.cdx.json
```

The check exits non-zero and names every problem it finds:

- an artifact with no SBOM, or an SBOM that is not CycloneDX JSON
- a component with no version or no licence
- a binary whose SBOM differs from the module versions the Go linker recorded in it
- an image whose SBOM does not list the released module at its version

## Read them

List each component with its version and licence:

```sh
jq -r '.components[]
  | [.name, .version, ([(.licenses // [])[], (.evidence.licenses // [])[]
      | .license.id // .license.name // .expression] | join(" "))]
  | @tsv' truststrap-linux-amd64.cdx.json
```

- In the module's and the binaries' SBOMs, a licence is under `evidence.licenses`: the generator detected it in the module's source.
- An image's SBOM gives no licence for the Go modules in the image's binary. The check requires the module's or a binary's SBOM to give it for the same module at the same version, so look there. The Go standard library and the operating system's own entry are the exceptions: they state a version and no licence.
- A binary's SBOM does not list the Go standard library. `go version <binary>` prints the Go version it was built with.
