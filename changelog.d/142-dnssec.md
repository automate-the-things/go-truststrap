### Added

- **DNSSEC-validating resolver, first part** (#142): the new package
  `pkg/dnssec` holds the iterative lookup and the validation, moved in from
  `pkg/dnssec` of go-xkms at commit
  `de96d7ba88f33e534262c33b932fa8c0a3d3d122`. DANE does not
  use it yet. Ed448 signatures are checked with the new dependency
  `github.com/cloudflare/circl` v1.6.5 (BSD-3-Clause).
- **Limits, trusted keys and policies of the resolver** (#142): `pkg/dnssec`
  exports the resolver. It starts at the root's compiled-in keys or at a key
  the caller names for a zone, each server of that zone on a port of its own
  where it needs one, and the caller may replace the keys while it runs. A
  policy lists the algorithms the answers for a name must carry. Limits on
  keys, key tag collisions, signature checks and NSEC3 work join the others,
  and a lookup that reaches a limit names it. The time limit covers the
  validation too, and the delegation limit covers the walks to CNAME targets
  and to server names. The NS records of a signed wildcard are not taken for a zone
  cut, and a zone whose named DS record matches a key of an unchecked private
  algorithm is insecure.
- **Test zone tree** (#142): `pkg/dnssec/dnssectest` starts authoritative
  servers on loopback with a test root and signed, unsigned, bogus and cut-out
  zones, in any of the resolver's algorithms or several at once, and gives its
  keys and servers as values. The resolver's own tests run on it. `make
  coverage` now covers `pkg/dnssec`.
