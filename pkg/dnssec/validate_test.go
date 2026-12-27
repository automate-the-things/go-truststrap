// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"context"
	"crypto/fips140"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// wantStatus looks name up and asserts the status, an answer exactly when
// the zone has one, and an error exactly for bogus and indeterminate.
func wantStatus(t *testing.T, v *Resolver, name string, qtype uint16, want Status) *Result {
	t.Helper()
	res, err := v.Lookup(context.Background(), name, qtype)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.Status != want {
		t.Fatalf("%s %s: %s (%v), want %s", name, dns.TypeToString[qtype], res.Status, res.Err, want)
	}
	failed := want == Bogus || want == Indeterminate
	if (res.Err != nil) != failed {
		t.Fatalf("%s: status %s with error %v", name, res.Status, res.Err)
	}
	if want != Secure && want != Insecure && len(res.Records) != 0 {
		t.Fatalf("%s: status %s with records %v", name, res.Status, res.Records)
	}
	if want == Secure && len(res.Records) == 0 {
		t.Fatalf("%s: secure with no record", name)
	}
	return res
}

// hashedDenial is the result of a denial NSEC3 records prove: a secure
// denial, and indeterminate under a strict FIPS build, which cannot hash with
// SHA-1.
func hashedDenial() Status {
	if strictFIPS() {
		return Indeterminate
	}
	return SecureDenial
}

// The five results but indeterminate, in every checked algorithm. Under a
// strict FIPS build a denial by NSEC3 is indeterminate, and Ed448 is not
// checked, so a tree signed with it is insecure throughout.
func TestValidatorEveryCheckedAlgorithm(t *testing.T) {
	for i := range sigAlgorithms {
		t.Run(sigAlgorithms[i].name, func(t *testing.T) {
			t.Parallel()
			v := newSignedTree(t, &sigAlgorithms[i]).validator()
			for _, tc := range []struct {
				name  string
				qtype uint16
				want  Status
			}{
				{"www.signed.", dns.TypeA, Secure},
				{"www.hashed.", dns.TypeA, Secure},
				{"www.sub.signed.", dns.TypeA, Secure},
				{"www.unsigned.", dns.TypeA, Insecure},
				{"missing.unsigned.", dns.TypeA, Insecure},
				{"www.bogus.", dns.TypeA, Bogus},
				{"missing.signed.", dns.TypeA, SecureDenial},
				{"missing.hashed.", dns.TypeA, hashedDenial()},
				{"www.signed.", dns.TypeAAAA, SecureDenial},
				{"www.hashed.", dns.TypeAAAA, hashedDenial()},
			} {
				if !sigAlgorithms[i].fipsOnly && strictFIPS() {
					tc.want = Insecure
				}
				wantStatus(t, v, tc.name, tc.qtype, tc.want)
			}
		})
	}
}

// Each shape of answer and of denial, with NSEC, with NSEC3, and with NSEC3
// that opts out, where a name that is not there may be an unsigned
// delegation, so its denial is insecure.
func TestValidatorAnswerShapes(t *testing.T) {
	v := newSignedTree(t, algByName(t, "Ed25519")).validator()
	for _, tc := range []struct {
		name                   string
		qtype                  uint16
		nsec, nsec3, nsec3Opts Status
	}{
		{"www.", dns.TypeA, Secure, Secure, Secure},
		{"alias.", dns.TypeA, Secure, Secure, Secure},
		{"www.moved.", dns.TypeA, Secure, Secure, Secure},
		{"alias.", dns.TypeCNAME, Secure, Secure, Secure},
		{"www.moved.", dns.TypeCNAME, Secure, Secure, Secure},
		{"moved.", dns.TypeDNAME, Secure, Secure, Secure},
		{"x.wild.", dns.TypeA, Secure, Secure, Insecure},
		{"y.x.wild.", dns.TypeA, Secure, Secure, Insecure},
		{"x.wild.", dns.TypeAAAA, SecureDenial, SecureDenial, Insecure},
		{"ent.", dns.TypeA, SecureDenial, SecureDenial, SecureDenial},
		{"gap.", dns.TypeA, SecureDenial, SecureDenial, Insecure},
		{"gap.", dns.TypeTXT, SecureDenial, SecureDenial, Insecure},
		{"gap.", dns.TypeCAA, SecureDenial, SecureDenial, Insecure},
		{"missing.", dns.TypeA, SecureDenial, SecureDenial, Insecure},
		{"a.b.missing.", dns.TypeA, SecureDenial, SecureDenial, Insecure},
		{"missing.sub.", dns.TypeA, SecureDenial, SecureDenial, SecureDenial},
		{"sub.", dns.TypeDS, Secure, Secure, Secure},
		{"plain.", dns.TypeDS, SecureDenial, SecureDenial, Insecure},
		{"www.plain.", dns.TypeA, Insecure, Insecure, Insecure},
		{"", dns.TypeDNSKEY, Secure, Secure, Secure},
	} {
		wantStatus(t, v, tc.name+"signed.", tc.qtype, tc.nsec)
		// What a strict FIPS build makes of NSEC3 is TestValidatorStrictFIPS.
		fips140.WithoutEnforcement(func() {
			wantStatus(t, v, tc.name+"hashed.", tc.qtype, tc.nsec3)
			wantStatus(t, v, tc.name+"optout.", tc.qtype, tc.nsec3Opts)
		})
	}
	if res := wantStatus(t, v, "alias.signed.", dns.TypeA, Secure); res.Name != "www.signed." {
		t.Fatalf("the name that answered is %s, want www.signed.", res.Name)
	}
}

// An answer reached through redirections is as weak as its weakest zone.
func TestValidatorRedirectionTakesTheWeakestZone(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	links := dnssectest.RRs(t,
		"plain.links.signed. 3600 IN CNAME www.unsigned.",
		"bogus.links.signed. 3600 IN CNAME www.bogus.",
		"missing.links.signed. 3600 IN CNAME missing.hashed.",
		"far.links.signed. 3600 IN CNAME alias.hashed.")
	back := dnssectest.RRs(t, "back.unsigned. 3600 IN CNAME www.signed.")
	tr.Change(func() {
		tr.Zones["signed."].RRs = append(tr.Zones["signed."].RRs, links...)
		tr.Zones["unsigned."].RRs = append(tr.Zones["unsigned."].RRs, back...)
	})
	v := tr.validator()
	wantStatus(t, v, "plain.links.signed.", dns.TypeA, Insecure)
	wantStatus(t, v, "back.unsigned.", dns.TypeA, Insecure)
	wantStatus(t, v, "bogus.links.signed.", dns.TypeA, Bogus)
	wantStatus(t, v, "missing.links.signed.", dns.TypeA, hashedDenial())
	wantStatus(t, v, "far.links.signed.", dns.TypeA, Secure)
	wantStatus(t, v, "plain.links.signed.", dns.TypeCNAME, Secure)
}

// Under a strict FIPS build nothing NSEC3 proves can be checked: the lookup
// is indeterminate, never a denial and never insecure. NSEC proofs and
// signed answers are not touched.
func TestValidatorStrictFIPS(t *testing.T) {
	old := strictFIPS
	t.Cleanup(func() { strictFIPS = old })
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	key := newTestKey(t, "ed448.", algByName(t, "Ed448"))
	addZone(t, tr, "ed448.", dns.SHA256, key)
	v := tr.validator()
	fips140.WithoutEnforcement(func() { wantStatus(t, v, "www.ed448.", dns.TypeA, Secure) })

	// In an ordinary build only the resolver's own check is strict; under
	// make test-fips the build is too, and only the servers hash with SHA-1.
	strictFIPS = func() bool { return true }
	for _, name := range []string{"missing.hashed.", "www.plain.hashed.", "x.wild.hashed.", "missing.optout."} {
		if res := wantStatus(t, v, name, dns.TypeA, Indeterminate); !errors.Is(res.Err, errNSEC3Strict) ||
			!errors.Is(res.Err, ErrIndeterminate) {
			t.Fatalf("%s: %v, want the strict build named", name, res.Err)
		}
	}
	wantStatus(t, v, "www.hashed.", dns.TypeAAAA, Indeterminate)
	wantStatus(t, v, "www.hashed.", dns.TypeA, Secure)
	wantStatus(t, v, "missing.signed.", dns.TypeA, SecureDenial)
	wantStatus(t, v, "www.plain.signed.", dns.TypeA, Insecure)
	wantStatus(t, v, "www.ed448.", dns.TypeA, Insecure)
}

// addZone replaces zone bogus. of tr by origin, signed by keys and delegated
// with DS records of digest type digest.
func addZone(t *testing.T, tr *signedTree, origin string, digest uint8, keys ...*dnssectest.Key) *dnssectest.SignedZone {
	t.Helper()
	ns := dnssectest.RRs(t, origin+" 3600 IN NS ns.unsigned.")
	z := dnssectest.NewSignedZone(t, origin, keys, "www."+origin+" 3600 IN A 192.0.2.1", origin+" 3600 IN NS ns.unsigned.")
	tr.Change(func() {
		tr.Root.RRs = append(tr.Root.RRs, ns...)
		tr.Root.Delegate(origin, digest, keys...)
		*tr.Zones["bogus."] = *z
	})
	return tr.Zones["bogus."]
}

// A zone signed only with a number, an object identifier or a DS digest the
// resolver does not take reads insecure; one more key it checks decides.
func TestValidatorUncheckedAlgorithms(t *testing.T) {
	ed := algByName(t, "Ed25519")
	other := *ed
	other.number, other.oid = algPrivateOID, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	numbers := []uint8{1, 3, 5, 6, 7, 12, 17, 23}
	algs := make([]sigAlgorithm, 0, 1+len(numbers))
	algs = append(algs, other)
	for _, n := range numbers {
		a := *ed
		a.number = n
		algs = append(algs, a)
	}
	tr := newSignedTree(t, ed)
	for i := range algs {
		root := dnssectest.NewSignedZone(t, ".", []*dnssectest.Key{tr.Root.Keys[0]}, "ns.unsigned. 3600 IN A 127.0.0.3")
		tr.Change(func() { *tr.Root = *root })
		key := newTestKey(t, "odd.", &algs[i])
		z := addZone(t, tr, "odd.", dns.SHA256, key)
		wantStatus(t, tr.validator(), "www.odd.", dns.TypeA, Insecure)
		wantStatus(t, tr.validator(), "missing.odd.", dns.TypeA, Insecure)

		good := newTestKey(t, "odd.", ed)
		tr.Change(func() {
			tr.Root.Delegate("odd.", dns.SHA384, good)
			z.Keys, z.RRs = append(z.Keys, good), append(z.RRs, good.DNSKEY)
		})
		wantStatus(t, tr.validator(), "www.odd.", dns.TypeA, Secure)
	}
	addZone(t, tr, "sha1.", dns.SHA1, newTestKey(t, "sha1.", ed))
	wantStatus(t, tr.validator(), "www.sha1.", dns.TypeA, Insecure)
}

// The NS records a signed wildcard gives a name are data and not a zone cut:
// the answers under it are as secure as any other wildcard's.
func TestWildcardNSIsNoZoneCut(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	for _, zone := range []string{"signed.", "hashed.", "optout."} {
		records := dnssectest.RRs(t, "*.ns."+zone+" 3600 IN NS ns.unsigned.", "*.ns."+zone+" 3600 IN A 192.0.2.1",
			"*.ds."+zone+" 3600 IN NS ns.unsigned.", "*.ds."+zone+" 3600 IN A 192.0.2.1")
		tr.Change(func() {
			z := tr.Zones[zone]
			z.RRs = append(z.RRs, records...)
			z.Delegate("*.ds."+zone, dns.SHA256, tr.Zones["sub."+zone].Keys...)
		})
	}
	v := tr.validator()
	for _, tc := range []struct {
		name                   string
		qtype                  uint16
		nsec, nsec3, nsec3Opts Status
	}{
		{"x.ns.", dns.TypeA, Secure, Secure, Insecure},
		{"x.ns.", dns.TypeNS, Secure, Secure, Insecure},
		{"y.x.ns.", dns.TypeA, Secure, Secure, Insecure},
		{"y.x.ns.", dns.TypeNS, Secure, Secure, Insecure},
		{"*.x.ns.", dns.TypeA, Secure, Secure, Insecure},
		{"x.ns.", dns.TypeDS, SecureDenial, SecureDenial, Insecure},
		// The wildcard's own name.
		{"*.ns.", dns.TypeA, Secure, Secure, Secure},
		{"*.ns.", dns.TypeNS, Secure, Secure, Secure},
		// A type list with NS and no SOA denies nothing but DS (RFC 6840,
		// section 4.1), a wildcard's too.
		{"x.ns.", dns.TypeAAAA, Bogus, Bogus, Insecure},
		// A wildcard with DS records too.
		{"x.ds.", dns.TypeA, Secure, Secure, Insecure},
		{"x.ds.", dns.TypeNS, Secure, Secure, Insecure},
		{"x.ds.", dns.TypeDS, Secure, Secure, Insecure},
		{"y.x.ds.", dns.TypeA, Secure, Secure, Insecure},
		{"x.ds.", dns.TypeAAAA, Bogus, Bogus, Insecure},
	} {
		wantStatus(t, v, tc.name+"signed.", tc.qtype, tc.nsec)
		fips140.WithoutEnforcement(func() {
			wantStatus(t, v, tc.name+"hashed.", tc.qtype, tc.nsec3)
			wantStatus(t, v, tc.name+"optout.", tc.qtype, tc.nsec3Opts)
		})
	}

	// A strict FIPS build cannot check the NSEC3 proof that the name is the
	// wildcard's, so it cannot say that anything is wrong.
	old := strictFIPS
	t.Cleanup(func() { strictFIPS = old })
	strictFIPS = func() bool { return true }
	for _, name := range []string{"x.ns.", "y.x.ns.", "x.ds.", "y.x.ds."} {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeNS, dns.TypeDS} {
			for _, zone := range []string{"hashed.", "optout."} {
				res := wantStatus(t, v, name+zone, qtype, Indeterminate)
				if !errors.Is(res.Err, errNSEC3Strict) || errors.Is(res.Err, ErrBogus) {
					t.Errorf("%s %s: error %v, want the refused NSEC3 proof", name+zone, dns.TypeToString[qtype], res.Err)
				}
			}
		}
	}
}

// A server that fails while the zone's keys are asked for proves nothing about
// a wildcard's NS records: the lookup is indeterminate, though the server
// answers the next time.
func TestWildcardNSProofNeedsTheKeys(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	z := tr.Zones["signed."]
	records := dnssectest.RRs(t, "*.ns.signed. 3600 IN NS ns.unsigned.", "*.ns.signed. 3600 IN A 192.0.2.1")
	failed := false
	tr.Change(func() {
		z.RRs = append(z.RRs, records...)
		z.Edit = func(q dns.Question, m *dns.Msg) {
			if q.Qtype == dns.TypeDNSKEY && !failed {
				failed = true
				m.Answer, m.Ns, m.Rcode = nil, nil, dns.RcodeServerFailure
			}
		}
	})
	wantStatus(t, tr.validator(), "x.ns.signed.", dns.TypeA, Indeterminate)
	wantStatus(t, tr.validator(), "x.ns.signed.", dns.TypeA, Secure)
}

// DS records of a wildcard given for a delegation are judged by the proof with
// them: insecure where it opts out, indeterminate where it cannot be checked.
func TestWildcardDSAtADelegation(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	for _, zone := range []string{"signed.", "hashed.", "optout."} {
		tr.Change(func() {
			z := tr.Zones[zone]
			z.Delegate("*."+zone, dns.SHA256, tr.Zones["sub."+zone].Keys...)
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDS && q.Name == "plain."+zone {
					m.Answer = z.Signed(z.Find("*."+zone, dns.TypeDS), q.Name)
					m.Ns = z.Denials(q.Name)
				}
			}
		})
	}
	v := tr.validator()
	wantStatus(t, v, "www.plain.signed.", dns.TypeA, Bogus)
	fips140.WithoutEnforcement(func() {
		wantStatus(t, v, "www.plain.hashed.", dns.TypeA, Bogus)
		wantStatus(t, v, "www.plain.optout.", dns.TypeA, Insecure)
	})
	old := strictFIPS
	t.Cleanup(func() { strictFIPS = old })
	strictFIPS = func() bool { return true }
	for _, name := range []string{"www.plain.hashed.", "www.plain.optout."} {
		if res := wantStatus(t, v, name, dns.TypeA, Indeterminate); !errors.Is(res.Err, errNSEC3Strict) {
			t.Errorf("%s: error %v, want the refused NSEC3 proof", name, res.Err)
		}
	}
}

// An answer that only looks like a wildcard's NS records hides no delegation
// and makes nothing secure: each zone below stays what it is.
func TestWildcardNSHidesNoDelegation(t *testing.T) {
	for _, zone := range []string{"signed.", "hashed.", "optout."} {
		for _, proof := range []string{"", "none.", "sub.", "plain.", "d.gap."} {
			t.Run(zone+" with the proof for "+proof, func(t *testing.T) {
				tr := newSignedTree(t, algByName(t, "Ed25519"))
				parent := tr.Zones[zone]
				wild := dnssectest.RRs(t, "*."+zone+" 3600 IN NS ns.unsigned.")
				tr.Change(func() {
					parent.RRs = append(parent.RRs, wild...)
					for _, child := range []string{"sub.", "plain.", "d.gap."} {
						z := tr.Zones[child+zone]
						z.Edit = func(q dns.Question, m *dns.Msg) {
							if q.Qtype != dns.TypeNS || dns.CanonicalName(q.Name) != z.Origin {
								return
							}
							// The wildcard's own signed records, at the name
							// of a zone that exists.
							m.Answer, m.Ns = parent.Signed(wild, z.Origin), nil
							if proof != "" {
								m.Ns = parent.Denials(proof + zone)
							}
						}
					}
				})
				v := tr.validator()
				fips140.WithoutEnforcement(func() {
					wantStatus(t, v, "www.sub."+zone, dns.TypeA, Secure)
					wantStatus(t, v, "www.plain."+zone, dns.TypeA, Insecure)
					wantStatus(t, v, "www.d.gap."+zone, dns.TypeA, Insecure)
				})
			})
		}
	}
}

// NS records of a wildcard that do not validate are no evidence.
func TestWildcardNSMustValidate(t *testing.T) {
	ed := algByName(t, "Ed25519")
	for what, forge := range map[string]func(t *testing.T, m *dns.Msg){
		"no signature": func(_ *testing.T, m *dns.Msg) { m.Answer = dropType(m.Answer, dns.TypeRRSIG) },
		"no proof":     func(_ *testing.T, m *dns.Msg) { m.Ns = nil },
		"another server": func(_ *testing.T, m *dns.Msg) {
			for _, rr := range m.Answer {
				if ns, ok := rr.(*dns.NS); ok {
					ns.Ns = "ns.attacker."
				}
			}
		},
		"another key": func(t *testing.T, m *dns.Msg) {
			ns := dns.Copy(m.Answer[0])
			ns.Header().Name = "*.ns.signed."
			sig := newTestKey(t, "signed.", ed).Sign([]dns.RR{ns}, time.Now())
			sig.Hdr.Name = m.Answer[0].Header().Name
			m.Answer = []dns.RR{m.Answer[0], sig}
		},
	} {
		t.Run(what, func(t *testing.T) {
			tr := newSignedTree(t, ed)
			z := tr.Zones["signed."]
			records := dnssectest.RRs(t, "*.ns.signed. 3600 IN NS ns.unsigned.", "*.ns.signed. 3600 IN A 192.0.2.1")
			tr.Change(func() {
				z.RRs = append(z.RRs, records...)
				z.Edit = func(q dns.Question, m *dns.Msg) {
					if q.Qtype == dns.TypeNS && q.Name == "x.ns.signed." {
						forge(t, m)
					}
				}
			})
			wantStatus(t, tr.validator(), "x.ns.signed.", dns.TypeA, Bogus)
			wantStatus(t, tr.validator(), "x.ns.signed.", dns.TypeNS, Bogus)
		})
	}
}

// dropType removes the records of type t and their signatures.
func dropType(rrs []dns.RR, t uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); rr.Header().Rrtype != t && (!ok || sig.TypeCovered != t) {
			out = append(out, rr)
		}
	}
	return out
}

// What an attacker, or a broken server, changes on the way is bogus.
func TestValidatorBogus(t *testing.T) {
	ed := algByName(t, "Ed25519")
	nameError := func(_ dns.Question, m *dns.Msg) { m.Answer, m.Rcode = nil, dns.RcodeNameError }
	for _, tc := range []struct {
		what, why, zone, name string
		qtype                 uint16
		change                func(t *testing.T, tr *signedTree, z *dnssectest.SignedZone)
	}{
		{"signatures stripped", "www.signed. A in zone signed.: no signature by a key", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer = dropType(m.Answer, dns.TypeRRSIG)
				}
			}
		}},
		{"signatures expired", "the signature is not valid at", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.At = z.At.Add(-48 * time.Hour)
		}},
		{"keys missing", "no key of zone signed. is one its parent", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) { m.Answer = dropType(m.Answer, dns.TypeDNSKEY) }
		}},
		{"a key the parent does not name", "no key of zone signed. is one its parent", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			k := newTestKey(t, "signed.", ed)
			z.RRs = append(dropType(z.RRs, dns.TypeDNSKEY), k.DNSKEY)
			z.Keys = []*dnssectest.Key{k}
		}},
		{"a key added beside the parent's", "signed. DNSKEY in zone signed.: no signature by a key", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			k := newTestKey(t, "signed.", ed)
			z.RRs = append(z.RRs, k.DNSKEY)
			z.Keys = []*dnssectest.Key{k}
		}},
		{"the DS records removed", "does not prove that signed. is an unsigned delegation", ".", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) { m.Answer = dropType(m.Answer, dns.TypeDS) }
		}},
		{"the DS records of a wildcard", "the DS records of sub.signed. are expanded from a wildcard", "signed.", "www.sub.signed.", dns.TypeA, func(_ *testing.T, tr *signedTree, z *dnssectest.SignedZone) {
			z.Delegate("*.signed.", dns.SHA256, tr.Zones["sub.signed."].Keys...)
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDS && q.Name == "sub.signed." {
					m.Answer = z.Signed(z.Find("*.signed.", dns.TypeDS), "sub.signed.")
				}
			}
		}},
		{"an unsigned delegation without its proof", "does not prove that unsigned. is an unsigned delegation", ".", "www.unsigned.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) { m.Ns = nil }
		}},
		{"a denial without its proof", "does not prove that missing.signed. does not exist", "signed.", "missing.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) { m.Ns = nil }
		}},
		{"a name that exists denied, NSEC", "no NSEC record covers www.signed.", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					nameError(q, m)
					m.Ns = append(z.DenialAt("www.signed."), z.DenialAt("missing.signed.")...)
				}
			}
		}},
		{"a name that exists denied, NSEC3", "no NSEC3 record covers www.hashed.", "hashed.", "www.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					nameError(q, m)
					m.Ns = z.Denials("missing.hashed.")
				}
			}
		}},
		{"a type that exists denied", "www.hashed. has A records", "hashed.", "www.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer, m.Ns = nil, z.DenialAt("www.hashed.")
				}
			}
		}},
		{"a wildcard's record moved to a name that exists", "no NSEC record covers www.signed.", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.RRs = append(z.RRs, dnssectest.RRs(t, "*.signed. 3600 IN A 192.0.2.66")...)
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer = z.Signed(z.Find("*.signed.", dns.TypeA), "www.signed.")
					m.Ns = z.DenialAt("www.signed.")
				}
			}
		}},
		{"a wildcard's record without its proof", "no name is closer to x.wild.hashed.", "hashed.", "x.wild.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Ns = nil
				}
			}
		}},
		{"the target of a DNAME changed", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) {
				for _, rr := range m.Answer {
					if c, ok := rr.(*dns.CNAME); ok {
						c.Target = "www.unsigned."
					}
				}
			}
		}},
		{"the target of a DNAME changed, CNAME asked", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeCNAME, func(_ *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			z.Edit = func(_ dns.Question, m *dns.Msg) {
				for _, rr := range m.Answer {
					if c, ok := rr.(*dns.CNAME); ok {
						c.Target = "www.unsigned."
					}
				}
			}
		}},
		{"a CNAME added beside the one a DNAME gives", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeCNAME, func(t *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			added := dnssectest.RRs(t, "www.moved.signed. 3600 IN CNAME www.unsigned.")
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeCNAME {
					m.Answer = append(m.Answer, added...)
				}
			}
		}},
		{"a delegation made up at a signed name", "the name is not a delegation", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *dnssectest.SignedZone) {
			ns := dnssectest.RRs(t, "www.signed. 3600 IN NS ns.unsigned.")
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeNS && q.Name == "www.signed." {
					m.Answer, m.Ns = ns, nil
				}
			}
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			tr := newSignedTree(t, ed)
			z := tr.Root
			if tc.zone != "." {
				z = tr.Zones[tc.zone]
			}
			tr.Change(func() { tc.change(t, tr, z) })
			var res *Result
			look := func() { res = wantStatus(t, tr.validator(), tc.name, tc.qtype, Bogus) }
			if z.Hashed {
				// A strict FIPS build reads no NSEC3 proof, false or not.
				fips140.WithoutEnforcement(look)
			} else {
				look()
			}
			if !errors.Is(res.Err, ErrBogus) {
				t.Fatalf("error %v is not bogus", res.Err)
			} else if !strings.Contains(res.Err.Error(), tc.why) {
				t.Fatalf("error %v, want %q", res.Err, tc.why)
			}
		})
	}
}

// The trusted key decides: another key for the root is bogus, a key of an
// algorithm the resolver does not check is insecure, and with no key at all
// nothing can be said.
func TestValidatorTrustedKey(t *testing.T) {
	ed := algByName(t, "Ed25519")
	tr := newSignedTree(t, ed)
	v := tr.validator()
	v.walker.anchors.Store(testRoot("127.0.0.2", newTestKey(t, ".", ed).DNSKEY))
	wantStatus(t, v, "www.signed.", dns.TypeA, Bogus)
	forbidden := *ed
	forbidden.number = dns.RSASHA1
	v.walker.anchors.Store(testRoot("127.0.0.2", newTestKey(t, ".", &forbidden).DNSKEY))
	wantStatus(t, v, "www.signed.", dns.TypeA, Insecure)
	v.walker.anchors.Store(testRoot("127.0.0.2"))
	wantStatus(t, v, "www.signed.", dns.TypeA, Indeterminate)
}

// A server that fails or never answers gives indeterminate, for the answer
// and for the keys, never a denial.
func TestValidatorServerFailureIsIndeterminate(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	fail := func(q dns.Question, m *dns.Msg) {
		if q.Qtype == dns.TypeDNSKEY {
			m.Rcode = dns.RcodeServerFailure
		}
	}
	tr.Change(func() { tr.Zones["signed."].Edit = fail })
	wantStatus(t, tr.validator(), "www.signed.", dns.TypeA, Indeterminate)
	tr.Change(func() {
		tr.Zones["signed."].Edit = func(_ dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }
	})
	wantStatus(t, tr.validator(), "missing.signed.", dns.TypeA, Indeterminate)

	n := dnssectest.NewNet(t, "127.0.0.2")
	v := tr.validator()
	v.walker = walkerAt(n, "127.0.0.2")
	wantStatus(t, v, "www.signed.", dns.TypeA, Indeterminate)
}

// The AD flag is a server's word, and no result rests on it: with the flag
// set on every answer each result is the one without it.
func TestValidatorIgnoresADFlag(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	v := tr.validator()
	flagged := map[string]bool{}
	setAD := func(z *dnssectest.SignedZone) {
		edit := z.Edit
		z.Edit = func(q dns.Question, m *dns.Msg) {
			if edit != nil {
				edit(q, m)
			}
			m.AuthenticatedData = true
			flagged[q.Name+dns.TypeToString[q.Qtype]] = true
		}
	}
	cases := []struct {
		name string
		want Status
	}{
		{"www.bogus.", Bogus},
		{"www.unsigned.", Insecure},
		{"missing.unsigned.", Insecure},
		{"www.plain.signed.", Insecure},
		{"missing.signed.", SecureDenial},
		{"www.signed.", Secure},
		{"www.sub.signed.", Indeterminate},
	}
	tr.Change(func() {
		tr.Zones["sub.signed."].Edit = func(_ dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }
	})
	for _, tc := range cases {
		wantStatus(t, v, tc.name, dns.TypeA, tc.want)
	}
	tr.Change(func() {
		setAD(tr.Root)
		for _, z := range tr.Zones {
			setAD(z)
		}
	})
	for _, tc := range cases {
		wantStatus(t, v, tc.name, dns.TypeA, tc.want)
		tr.Change(func() {
			if !flagged[tc.name+"A"] {
				t.Errorf("%s: no answer carried the AD flag, so the test proves nothing", tc.name)
			}
		})
	}
}

// A question with no record set to validate is refused.
func TestValidatorRefusesQuestion(t *testing.T) {
	v, err := New(RootAnchors())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		name  string
		qtype uint16
	}{{"", dns.TypeA}, {"a..b.", dns.TypeA}, {"a.", dns.TypeANY}, {"a.", dns.TypeRRSIG}, {"a.", dns.TypeOPT}, {"a.", dns.TypeAXFR}} {
		if res, err := v.Lookup(context.Background(), q.name, q.qtype); err == nil || res != nil {
			t.Fatalf("%q type %d: got %v, want an error", q.name, q.qtype, res)
		}
	}
}

func TestStatusString(t *testing.T) {
	for s, want := range []string{"indeterminate", "secure", "secure denial", "insecure", "bogus"} {
		if got := Status(s).String(); got != want {
			t.Fatalf("status %d reads %q, want %q", s, got, want)
		}
	}
}
