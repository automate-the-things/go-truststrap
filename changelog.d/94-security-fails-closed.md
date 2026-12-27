### Fixed

- **`make security` fails when a scanner is missing or fails** (#94). Without
  trivy on `PATH`, the `trivy` and `trivy-image` targets printed "skipping" and
  passed; they now fail and name `make install-trivy`. `make vuln` now fails when
  govulncheck fails. Released in v0.7.0-alpha.

### Changed

- **`make lint` also checks the workflows** (#98), with actionlint and
  `.github/actionlint.yaml`. actionlint and shellcheck must be on `PATH`. Released
  in v0.7.0-alpha.
