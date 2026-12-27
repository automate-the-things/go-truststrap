### Added

- **Recipes for the CycloneDX SBOMs of a release, and the gate that checks
  them** (#126). `make sbom` writes one for the Go module and one for each
  binary; `make sbom-image` writes the container image's. `release-sbom-check`
  refuses an artifact with no SBOM, a component with no version or licence, and
  a binary whose SBOM differs from what it was built with. The release workflow
  does not call them yet, so no release carries an SBOM. See
  [docs/sbom/user.md](docs/sbom/user.md).
- **A check that every tracked file states the project's licence** (#126).
  `internal/licencestatement` fails `make test` on an `SPDX-License-Identifier`
  line that names a licence other than Apache-2.0.
