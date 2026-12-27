// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec"
	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// fipsOnly reports whether the tests run under GODEBUG=fips140=only. The tree
// is the same in that mode, and the resolver checks less of it:
//
//   - NSEC3 hashes with SHA-1, which the mode refuses, so a denial NSEC3
//     records prove is indeterminate;
//   - Ed448 is not a FIPS algorithm, so a zone signed with it alone is
//     insecure, and an anchor of such a key alone, or a policy that names it,
//     is refused.
func fipsOnly() bool { return strings.Contains(os.Getenv("GODEBUG"), "fips140=only") }

// checked reports whether the resolver checks a in this mode.
func checked(a dnssectest.Algorithm) bool { return a.Name != "Ed448" || !fipsOnly() }

// hashedDenial is the result of a denial that NSEC3 records prove.
func hashedDenial() dnssec.Status {
	if fipsOnly() {
		return dnssec.Indeterminate
	}
	return dnssec.SecureDenial
}

// resolver returns the exported resolver, starting at the tree's anchors of
// zones.
func resolver(t *testing.T, tr *dnssectest.Tree, policies []dnssec.Policy, zones ...string) *dnssec.Resolver {
	t.Helper()
	anchors := make([]dnssec.Anchor, 0, len(zones))
	for _, zone := range zones {
		anchors = append(anchors, dnssec.Anchor(tr.Anchor(zone)))
	}
	set, err := dnssec.NewAnchorSet(anchors...)
	if err != nil {
		t.Fatalf("the anchors of the tree: %v", err)
	}
	r, err := dnssec.New(set, policies...)
	if err != nil {
		t.Fatalf("a resolver of the tree: %v", err)
	}
	return r
}

// want looks the A records of name up and asserts the status, and the address
// 192.0.2.1 exactly when there is an answer to hand out.
func want(t *testing.T, r *dnssec.Resolver, name string, status dnssec.Status) {
	t.Helper()
	res, err := r.Lookup(t.Context(), name, dns.TypeA)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.Status != status {
		t.Errorf("%s: %s (%v), want %s", name, res.Status, res.Err, status)
		return
	}
	answered := false
	for _, rr := range res.Records {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "192.0.2.1" {
			answered = true
		}
	}
	exists := strings.HasPrefix(name, "www.")
	if hands := status == dnssec.Secure || status == dnssec.Insecure && exists; answered != hands {
		t.Errorf("%s: %s with records %v", name, status, res.Records)
	}
	for status, sentinel := range map[dnssec.Status]error{dnssec.Bogus: dnssec.ErrBogus, dnssec.Indeterminate: dnssec.ErrIndeterminate} {
		if (res.Status == status) != errors.Is(res.Err, sentinel) {
			t.Errorf("%s: %s with error %v", name, res.Status, res.Err)
		}
	}
}

// The tree signs with every algorithm the resolver checks, under the same name
// and number.
func TestAlgorithmsAreTheResolvers(t *testing.T) {
	ours, theirs := dnssectest.Algorithms(), dnssec.Algorithms()
	if len(ours) != len(theirs) {
		t.Fatalf("%d algorithms, and the resolver checks %d", len(ours), len(theirs))
	}
	for i, a := range ours {
		oid := ""
		if a.OID != nil {
			oid = a.OID.String()
		}
		if b := theirs[i]; a.Name != b.Name || a.Number != b.Number || oid != b.OID {
			t.Errorf("algorithm %d is %+v, and the resolver's is %+v", i, a, b)
		}
		if a.Name == "Ed448" == theirs[i].FIPS {
			t.Errorf("%s: only Ed448 is outside FIPS mode, and the resolver says FIPS %t", a.Name, theirs[i].FIPS)
		}
	}
}

// resign signs zone, delegated by the root of tr, with one key of a alone.
func resign(t *testing.T, tr *dnssectest.Tree, zone string, a dnssectest.Algorithm) {
	t.Helper()
	key := dnssectest.NewKey(t, zone, a)
	without := func(rrs []dns.RR, qtype uint16) []dns.RR {
		return slices.DeleteFunc(rrs, func(rr dns.RR) bool {
			return rr.Header().Rrtype == qtype && rr.Header().Name == zone
		})
	}
	tr.Change(func() {
		z := tr.Zones[zone]
		z.Keys = []*dnssectest.Key{key}
		z.RRs = append(without(z.RRs, dns.TypeDNSKEY), key.DNSKEY)
		tr.Root.RRs = without(tr.Root.RRs, dns.TypeDS)
		tr.Root.Delegate(zone, dns.SHA256, key)
	})
}

// A consumer starts the tree with any one algorithm and resolves through the
// exported resolver from the root.
func TestTreeEveryAlgorithm(t *testing.T) {
	t.Parallel()
	for _, a := range dnssectest.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			tr := dnssectest.Start(t, a)
			if !checked(a) {
				var ae *dnssec.AnchorError
				if _, err := dnssec.NewAnchorSet(dnssec.Anchor(tr.Anchor("."))); !errors.As(err, &ae) {
					t.Errorf("an anchor of an unchecked key: error %v, want an *AnchorError", err)
				}
				tr = dnssectest.Start(t, dnssectest.Algorithms()[2])
				resign(t, tr, "signed.", a)
				want(t, resolver(t, tr, nil, "."), "www.signed.", dnssec.Insecure)
				want(t, resolver(t, tr, nil, "."), "missing.signed.", dnssec.Insecure)
				return
			}
			r := resolver(t, tr, nil, ".")
			for _, tc := range []struct {
				name string
				want dnssec.Status
			}{
				{"www.signed.", dnssec.Secure},
				{"www.sub.signed.", dnssec.Secure},
				{"www.hashed.", dnssec.Secure},
				{"www.moved.signed.", dnssec.Secure},
				{"www.unsigned.", dnssec.Insecure},
				{"missing.unsigned.", dnssec.Insecure},
				{"www.plain.signed.", dnssec.Insecure},
				{"www.bogus.", dnssec.Bogus},
				{"www.cutout.", dnssec.Bogus},
				{"missing.signed.", dnssec.SecureDenial},
				{"missing.hashed.", hashedDenial()},
			} {
				want(t, r, tc.name, tc.want)
			}
		})
	}
}

// With two algorithms an answer is secure with both signatures. A policy of
// both makes it bogus with one, which is secure where nothing asks for both.
func TestTreeTwoAlgorithms(t *testing.T) {
	t.Parallel()
	byName := map[string]dnssectest.Algorithm{}
	for _, a := range dnssectest.Algorithms() {
		byName[a.Name] = a
	}
	var pairs [][2]dnssectest.Algorithm
	for _, a := range dnssectest.Algorithms() {
		if a.Name != "Ed25519" {
			pairs = append(pairs, [2]dnssectest.Algorithm{a, byName["Ed25519"]})
		}
	}
	// Two algorithms of the one number 254, told apart by their identifiers.
	pairs = append(pairs, [2]dnssectest.Algorithm{byName["ECDSA-P521"], byName["ML-DSA-65"]})
	for _, p := range pairs {
		t.Run(p[0].Name+" and "+p[1].Name, func(t *testing.T) {
			tr := dnssectest.Start(t, p[0], p[1])
			policy := []dnssec.Policy{{Name: ".", Algorithms: []string{p[0].Name, p[1].Name}}}
			free := resolver(t, tr, nil, ".")
			if !checked(p[0]) {
				// The other algorithm alone still makes the tree secure.
				want(t, free, "www.signed.", dnssec.Secure)
				want(t, free, "missing.signed.", dnssec.SecureDenial)
				want(t, free, "www.bogus.", dnssec.Bogus)
				var pe *dnssec.PolicyError
				if _, err := dnssec.New(dnssec.RootAnchors(), policy...); !errors.As(err, &pe) {
					t.Errorf("a policy of %s in FIPS mode: error %v, want a *PolicyError", p[0].Name, err)
				}
				return
			}
			both := resolver(t, tr, policy, ".")
			want(t, both, "www.signed.", dnssec.Secure)
			want(t, both, "missing.signed.", dnssec.SecureDenial)
			want(t, both, "www.bogus.", dnssec.Bogus)
			want(t, both, "www.unsigned.", dnssec.Bogus)
			want(t, both, "www.cutout.", dnssec.Bogus)
			want(t, free, "www.cutout.", dnssec.Secure)
			want(t, free, "www.unsigned.", dnssec.Insecure)
			// The other signature missing.
			tr.Change(func() { z := tr.Zones["cutout."]; z.Omit = z.Keys[0] })
			want(t, both, "www.cutout.", dnssec.Bogus)
			want(t, free, "www.cutout.", dnssec.Secure)
			tr.Change(func() { tr.Zones["cutout."].Omit = nil })
			want(t, both, "www.cutout.", dnssec.Secure)
		})
	}
}

// A server that never answers, and one that answers with a failure, give
// indeterminate for a name that may well be there.
func TestTreeServerFailure(t *testing.T) {
	t.Parallel()
	r := resolver(t, dnssectest.Start(t, dnssectest.Algorithms()[2]), nil, ".")
	want(t, r, "www.silent.", dnssec.Indeterminate)
	want(t, r, "www.failing.", dnssec.Indeterminate)
}

// A name under a named key is secure with the root unreachable, and names that
// need the root are indeterminate.
func TestTreeNamedKeyWithoutTheRoot(t *testing.T) {
	t.Parallel()
	tr := dnssectest.Start(t, dnssectest.Algorithms()[2])
	r := resolver(t, tr, nil, ".", "signed.")
	want(t, r, "www.optout.", dnssec.Secure)
	tr.StopRoot()
	want(t, r, "www.signed.", dnssec.Secure)
	want(t, r, "www.sub.signed.", dnssec.Secure)
	want(t, r, "missing.signed.", dnssec.SecureDenial)
	want(t, r, "www.optout.", dnssec.Indeterminate)
}
