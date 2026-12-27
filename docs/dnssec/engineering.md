# DNSSEC Resolver - Engineering

> **Status: NORMATIVE** · Scope: `pkg/dnssec` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`pkg/dnssec` is a DNSSEC-validating resolver. It has no exported name yet, and nothing in go-truststrap uses it: [DANE](../dane/architecture.md#dnssec-requirement) still relies on the resolver it is given. The contract is the row `validating-resolver` of [SPEC.md](../SPEC.md).

## Lookup

- A lookup starts at the servers it is given for the root and follows each delegation to the zone that answers. It asks no upstream resolver and keeps no cache.
- Each query goes over UDP, and again over TCP when the answer is truncated.
- An address in a referral is used only for a server whose name is at or under the delegating zone. Any other server's name is resolved from the root.
- A CNAME target is resolved from the root again.

## Results

Validation starts at a trusted key and checks the keys of each zone on the way, then the answer or the proof that there is none. Every lookup of a valid question returns one result:

| Result | Meaning |
|--------|---------|
| secure | The records are validated from the trusted key |
| secure denial | The zone proves that the name, or the type at the name, does not exist |
| insecure | A zone on the way is proven unsigned, or is signed only with algorithms or DS digests that are not checked |
| bogus | A signature or a proof is missing or false |
| indeterminate | No answer could be checked: a timeout, a server failure, a limit reached, or no trusted key |

- Records are returned only with secure and insecure.
- A server that does not answer, or that answers with a failure, never gives a denial.
- The AD flag of an answer is not read.
- An answer reached through CNAME records is insecure when any zone on the way is.
- A denial that rests on an NSEC3 opt-out record is insecure.

## Algorithms

The table `sigAlgorithms` in `pkg/dnssec/algorithms.go` is the only list of the algorithms that are checked:

| Number | Algorithm |
|--------|-----------|
| 8 | RSA with SHA-256, keys of 1024 to 4096 bits |
| 10 | RSA with SHA-512, keys of 1024 to 4096 bits |
| 13 | ECDSA P-256 with SHA-256 |
| 14 | ECDSA P-384 with SHA-384 |
| 15 | Ed25519 |
| 16 | Ed448 |
| 18 | ML-DSA-44 |
| 254 | ECDSA P-521 with SHA-512, ML-DSA-65 and ML-DSA-87, told apart by the object identifier that leads the key and the signature |

No other number is checked; 1, 3, 5, 6, 7, 12, 17 and 23 never are. DS records are followed for the digests SHA-256 and SHA-384 only.

## FIPS mode

Under `GODEBUG=fips140=only`:

- An NSEC3 denial is indeterminate, because NSEC3 hashes with SHA-1.
- Ed448 is not checked, so a zone signed only with it is insecure.
- The module refuses RSA keys of fewer than 2048 bits, so an answer signed only with such a key is bogus.

## Limits

The limits of one lookup are constants in `pkg/dnssec/limits.go`. A lookup that reaches the limit on time, queries, delegations, CNAME records or nested server names is indeterminate, and the error names the limit.

## Tests

`go test ./pkg/dnssec` runs signed and unsigned test zones on loopback addresses (`127.0.0.0/8`) and needs no network. `make test-fips` runs the same tests in FIPS mode.
