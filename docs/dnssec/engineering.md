# DNSSEC Resolver - Engineering

> **Status: NORMATIVE** · Scope: `pkg/dnssec` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

`pkg/dnssec` is a DNSSEC-validating resolver. Nothing in go-truststrap uses it yet: [DANE](../dane/architecture.md#dnssec-requirement) still relies on the resolver it is given. The contract is the row `validating-resolver` of [SPEC.md](../SPEC.md).

## Lookup

- A lookup starts at the root's servers, or at those of a named key, and follows each delegation to the zone that answers. It asks no upstream resolver and keeps no cache.
- Each query goes over UDP, and again over TCP when the answer is truncated.
- An address in a referral is used only for a server whose name is at or under the delegating zone. Any other server's name is resolved by a lookup of its own.
- An authoritative answer with NS records at a name on the way is a zone cut. It is not one when the zone's validated keys sign the records as a wildcard's and the zone proves that the name does not exist. Without that proof, or where it opts out, the name stays a cut.
- A CNAME target is resolved by a walk of its own, from the root or its named key.
- The system resolver is never used.

## Trusted keys

`New` takes an `AnchorSet`. `RootAnchors` is the set with only the root's compiled-in keys and servers, and `NewAnchorSet` adds named keys to it.

| Compiled in (`pkg/dnssec/root.go`) | Source | Date |
|------|--------|------|
| Root keys, tags 20326 and 38696 | [IANA root trust anchors](https://data.iana.org/root-anchors/root-anchors.xml) | read 2026-12-27; keys valid from 2017-02-02 and 2024-07-18 |
| Root server addresses | [named.root](https://www.internic.net/domain/named.root) | 2026-12-22 |

- A named key is a DNSKEY record, or a DS record with a SHA-256 or SHA-384 digest. The chain for its name and every name under it starts there, and the longest name wins.
- A named key with servers starts the lookup at those servers and never falls back to the root. One without servers is found from the nearest name above it that has servers.
- Each server of a named key has a port, because the server of an internal zone may share its host with a resolver that holds port 53. Port 0 stands for 53. A server a referral names is asked on port 53.
- The DS records of a zone are its parent's, so a question for them starts at the parent's key.
- A DS record of number 254 says which algorithm it is only by the key it matches. The zone is insecure when each of its named keys that may be checked matches a key of an algorithm that is not checked, and bogus when none is checked and one matches no key. The DS records of a delegation are read the same way.
- A key named for a name that is not a zone makes the answers at and under it bogus.
- A key named `.` replaces the root's keys, and its servers too when it has any.
- An empty set, a malformed key or a set entry with no key that can be checked is an `AnchorError`.
- `SetAnchors` replaces the set while the resolver runs. A running lookup keeps the set it started with.

## Policy

A `Policy` lists the algorithms, by their names in the table `Algorithms` returns, that the answers for a name and every name under it must carry. The longest name applies, alone.

- An answer or a denial is secure only with a valid signature of each listed algorithm, and bogus otherwise. An insecure answer is bogus too.
- The policy of the name asked also holds for the target of a CNAME record.
- The policy is on the signatures of the answer. The DNSKEY and DS records above it need one valid signature, as without a policy.
- A name with no policy needs one valid signature.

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
- A denial is insecure when any NSEC3 record that covers a name of its proof opts out: the next closer name's or the wildcard's. The flag of a record that stands at a name does not count, because it says nothing of that name.
- A delegation given the DS records of a wildcard is bogus, but insecure where the proof with them opts out.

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

- An NSEC3 denial is indeterminate, because NSEC3 hashes with SHA-1. So is an answer that rests on one, such as a wildcard's.
- Ed448 is not checked, so a zone signed only with it is insecure.
- The module refuses RSA keys of fewer than 2048 bits, so an answer signed only with such a key is bogus.

## Limits

The limits of one lookup are constants in `pkg/dnssec/limits.go`. No setting raises one. A lookup that reaches one is indeterminate, and its `LimitError` names it:

| Limit | Value |
|-------|-------|
| time | 10 seconds |
| queries | 64 |
| delegations, those to CNAME targets and to server names included | 16 |
| redirections (CNAME records) | 8 |
| servers of one zone | 6 |
| server addresses, of one server | 4 |
| server name depth (nested lookups of server names) | 2 |
| keys of one zone, and its DS records | 16 |
| key tag collisions (keys with one algorithm and tag) | 4 |
| signature checks | 128 |
| NSEC3 work (SHA-1 runs) | 8192 |

The time limit covers the validation too. It is checked before each signature check and each NSEC3 hash, and before the result is returned. A lookup past it is indeterminate, whatever the validation found.

A zone may have more servers or addresses than the limit: the limit is reached when none of those tried answers.

## Tests

`make test-dnssec` runs the tests, which need no network. `make test-fips` runs the same tests in FIPS mode.

The package `pkg/dnssec/dnssectest` is the test zone tree they run on, and any test of a consumer may start it. Production code never imports it.

- `Start` starts the tree, signed with one key of each algorithm it is given, on loopback addresses (`127.0.0.0/8`) and a free port. It stops with the test, and its keys are made when it starts.
- `Anchor` returns a zone's keys and servers as a value that converts to the resolver's `Anchor`. The root's server answers for every zone. Every other zone has a server that needs no root, so a named key can be tested after `StopRoot`.
- The tree does not use the resolver's code to sign or to prove, so a mistake in it is not made twice.

| Zone | What it tests |
|------|---------------|
| `signed.` | secure and secure denial, with NSEC |
| `hashed.`, `optout.` | the same with NSEC3, and with NSEC3 that opts out |
| `unsigned.` | insecure |
| `bogus.` | bogus: the address of `www` is changed after it is signed |
| `cutout.` | the signatures of the last algorithm are missing: bogus with one algorithm, and with two under a policy of both |
| `silent.`, `failing.` | indeterminate: no answer, and a server failure |
