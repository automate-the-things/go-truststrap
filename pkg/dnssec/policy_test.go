// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// dualTree returns a test tree whose zone signed. is signed with Ed25519 and
// with ML-DSA-65.
func dualTree(t *testing.T) *signedTree {
	t.Helper()
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	z := tr.Zones["signed."]
	second := newTestKey(t, "signed.", algByName(t, "ML-DSA-65"))
	tr.Change(func() {
		z.Keys = append(z.Keys, second)
		z.RRs = append(z.RRs, second.DNSKEY)
	})
	return tr
}

// Under a policy of two algorithms an answer, or a denial, is secure with a
// valid signature of each and bogus with one; without a policy one is enough.
func TestPolicyRequiresEveryAlgorithm(t *testing.T) {
	tr := dualTree(t)
	z := tr.Zones["signed."]
	omit := func(k *dnssectest.Key) { tr.Change(func() { z.Omit = k }) }
	root := testRoot("127.0.0.2", tr.Root.Keys[0].DNSKEY)
	both := []string{"Ed25519", "ML-DSA-65"}
	with := tr.resolver(root, Policy{Name: "Signed.", Algorithms: both})
	without := tr.resolver(root, Policy{Name: "other.", Algorithms: both})
	names := map[string]Status{"www.signed.": Secure, "x.wild.signed.": Secure, "alias.signed.": Secure, "none.signed.": SecureDenial}
	for name, want := range names {
		omit(nil)
		wantStatus(t, with, name, dns.TypeA, want)
		for _, k := range z.Keys {
			omit(k)
			wantStatus(t, without, name, dns.TypeA, want)
			res := wantStatus(t, with, name, dns.TypeA, Bogus)
			if !errors.Is(res.Err, ErrBogus) || !strings.Contains(res.Err.Error(), "required") {
				t.Errorf("%s: error %v does not name the required algorithm", name, res.Err)
			}
		}
	}
}

// The longest policy applies alone. The policy of the name asked holds for the
// target of a CNAME record too, and no insecure answer meets a policy.
func TestPolicyScope(t *testing.T) {
	tr := dualTree(t)
	tr.Change(func() {
		z := tr.Zones["signed."]
		z.RRs = append(z.RRs, dnssectest.NewZone(t, "signed.", "out.signed. 60 IN CNAME www.hashed.").RRs...)
	})
	both := []string{"Ed25519", "ML-DSA-65"}
	v := tr.resolver(testRoot("127.0.0.2", tr.Root.Keys[0].DNSKEY),
		Policy{Name: "signed.", Algorithms: both},
		Policy{Name: "sub.signed.", Algorithms: []string{"Ed25519"}},
		Policy{Name: "unsigned.", Algorithms: []string{"Ed25519"}})
	wantStatus(t, v, "www.signed.", dns.TypeA, Secure)
	wantStatus(t, v, "www.sub.signed.", dns.TypeA, Secure)
	wantStatus(t, v, "www.hashed.", dns.TypeA, Secure)
	wantStatus(t, v, "out.signed.", dns.TypeA, Bogus)
	wantStatus(t, v, "www.plain.signed.", dns.TypeA, Bogus)
	wantStatus(t, v, "www.unsigned.", dns.TypeA, Bogus)
}

// A policy that cannot be applied is a *PolicyError.
func TestPolicyErrors(t *testing.T) {
	ed := []string{"Ed25519"}
	for name, in := range map[string][]Policy{
		"no name":           {{Algorithms: ed}},
		"bad name":          {{Name: "a..b", Algorithms: ed}},
		"no algorithm":      {{Name: "a."}},
		"unknown algorithm": {{Name: "a.", Algorithms: []string{"RSA-SHA1"}}},
		"given twice":       {{Name: "a.", Algorithms: ed}, {Name: "A.", Algorithms: ed}},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := New(RootAnchors(), in...)
			var pe *PolicyError
			if v != nil || !errors.As(err, &pe) || pe.Error() == "" || pe.Unwrap() == nil {
				t.Fatalf("resolver %v, error %v, want a *PolicyError", v, err)
			}
		})
	}
}

// Every algorithm of the table can be named in a policy, those a strict FIPS
// build does not check only outside one.
func TestAlgorithms(t *testing.T) {
	for _, a := range Algorithms() {
		if (a.OID != "") != (a.Number == algPrivateOID) {
			t.Errorf("%s has number %d and object identifier %q", a.Name, a.Number, a.OID)
		}
		_, err := New(RootAnchors(), Policy{Name: ".", Algorithms: []string{a.Name}})
		if want := a.FIPS || !strictFIPS(); (err == nil) != want {
			t.Errorf("a policy of %s: error %v", a.Name, err)
		}
	}
}
