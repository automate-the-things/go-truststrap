// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package dnssec

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// dualTree returns a test tree whose zone signed. is signed with Ed25519 and
// with ML-DSA-65, and a function that makes the zone's servers leave out the
// signatures of one number, 0 for none.
func dualTree(t *testing.T) (*signedTree, func(drop uint8)) {
	t.Helper()
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	z := tr.zones["signed."]
	second := newTestKey(t, "signed.", algByName(t, "ML-DSA-65"))
	tr.change(func() {
		z.keys = append(z.keys, second)
		z.rrs = append(z.rrs, second.dnskey)
	})
	return tr, func(drop uint8) {
		tr.change(func() {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDNSKEY {
					return
				}
				gone := func(rr dns.RR) bool {
					sig, ok := rr.(*dns.RRSIG)
					return ok && sig.Algorithm == drop
				}
				m.Answer, m.Ns = slices.DeleteFunc(m.Answer, gone), slices.DeleteFunc(m.Ns, gone)
			}
		})
	}
}

// Under a policy of two algorithms an answer, or a denial, is secure with a
// valid signature of each and bogus with one; without a policy one is enough.
func TestPolicyRequiresEveryAlgorithm(t *testing.T) {
	tr, drop := dualTree(t)
	root := testRoot("127.0.0.2", tr.rootKey.dnskey)
	both := []string{"Ed25519", "ML-DSA-65"}
	with := tr.resolver(root, Policy{Name: "Signed.", Algorithms: both})
	without := tr.resolver(root, Policy{Name: "other.", Algorithms: both})
	names := map[string]Status{"www.signed.": Secure, "x.wild.signed.": Secure, "alias.signed.": Secure, "none.signed.": SecureDenial}
	for name, want := range names {
		drop(0)
		wantStatus(t, with, name, dns.TypeA, want)
		for _, number := range []uint8{dns.ED25519, algPrivateOID} {
			drop(number)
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
	tr, _ := dualTree(t)
	tr.change(func() {
		z := tr.zones["signed."]
		z.rrs = append(z.rrs, newTestZone(t, "signed.", "out.signed. 60 IN CNAME www.hashed.").rrs...)
	})
	both := []string{"Ed25519", "ML-DSA-65"}
	v := tr.resolver(testRoot("127.0.0.2", tr.rootKey.dnskey),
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
