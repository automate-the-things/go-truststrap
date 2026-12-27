### Changed

- **Newer development tools** (#86): golangci-lint v2.14.0, shellcheck 0.11.0 and
  trivy 0.75.0. `make install-tools` installs these versions, and installs gosec
  and govulncheck at `@latest`. CI pins gosec v2.30.0, govulncheck v1.9.0 and
  actionlint v1.7.12. staticcheck runs inside golangci-lint. Released in
  v0.6.0-alpha; the CI pins came later.
