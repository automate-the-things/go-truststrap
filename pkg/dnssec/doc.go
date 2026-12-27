// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package dnssec is the DNSSEC-validating resolver, meant for every DNS lookup
// that decides trust.
//
// A lookup starts at servers the resolver holds and asks the zones' own
// servers, following each delegation, over UDP and then over TCP when an
// answer is truncated. It asks no upstream resolver and keeps no cache: what
// one lookup learns lives for that lookup only. A lookup that cannot reach a
// zone's servers, or that a server answers with a failure, is indeterminate;
// it never falls back to another resolver and never reads as an answer that a
// name does not exist.
//
// Every answer is validated from a trusted key down: the key set of each zone
// on the way is signed by a key its parent's DS records name, and the answer,
// or the proof that there is none, is signed by the zone that gives it. A
// lookup returns one of five results: secure, secure denial, insecure, bogus
// or indeterminate.
//
// A Resolver starts at an AnchorSet: the root's compiled-in keys and servers, and
// a named key for any name its caller gives. A Policy lists the algorithms the
// answers for a name must carry. The work of one lookup is bounded by
// compiled-in limits; a lookup that reaches one is indeterminate and names it.
package dnssec
