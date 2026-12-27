### Added

- **DNSSEC-validating resolver, first part** (#142): the new package
  `pkg/dnssec` holds the iterative lookup and the validation, moved in from
  `pkg/dnssec` of go-xkms at commit
  `de96d7ba88f33e534262c33b932fa8c0a3d3d122`. It has no exported name yet and
  DANE does not use it. Ed448 signatures are checked with the new dependency
  `github.com/cloudflare/circl` v1.6.5 (BSD-3-Clause).
