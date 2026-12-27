// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"context"
	"encoding/asn1"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// deadIP is a loopback address no test server listens on.
const deadIP = "127.0.0.9"

// named returns the anchor of zone with key, served at ips.
func named(zone string, key dns.RR, ips ...string) Anchor {
	a := Anchor{Name: zone, Keys: []dns.RR{key}}
	for _, ip := range ips {
		a.Servers = append(a.Servers, netip.AddrPortFrom(netip.MustParseAddr(ip), 0))
	}
	return a
}

func anchorSet(t *testing.T, anchors ...Anchor) *AnchorSet {
	t.Helper()
	set, err := NewAnchorSet(anchors...)
	if err != nil {
		t.Fatalf("NewAnchorSet: %v", err)
	}
	return set
}

// The compiled-in root keys are the ones the IANA publication gives digests
// for, and every root server has an IPv4 and an IPv6 address.
func TestRootAnchors(t *testing.T) {
	root := RootAnchors().byName["."]
	want := map[uint16]string{
		20326: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
		38696: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
	}
	if len(root.keys) != len(want) || len(root.servers) != 13 {
		t.Fatalf("%d keys and %d servers", len(root.keys), len(root.servers))
	}
	for _, rr := range root.keys {
		k := rr.(*dns.DNSKEY)
		ds := &dns.DS{Hdr: dns.RR_Header{Name: "."}, KeyTag: k.KeyTag(), Algorithm: 8, DigestType: dns.SHA256, Digest: want[k.KeyTag()]}
		if !dsMatches(ds, k) {
			t.Errorf("key %d does not have the published digest", k.KeyTag())
		}
		if ok, err := anchorKey(k, "."); !ok || err != nil {
			t.Errorf("key %d: usable %v, error %v", k.KeyTag(), ok, err)
		}
	}
	for _, s := range root.servers {
		if len(s.addrs) != 2 || !s.addrs[0].Addr().Is4() || !s.addrs[1].Addr().Is6() {
			t.Errorf("server %s has addresses %v", s.name, s.addrs)
		}
	}
}

// Names at and under a named key resolve with the root unreachable, by a
// DNSKEY or a DS record; other names still need the root.
func TestNamedKeyWithRootUnreachable(t *testing.T) {
	ed := algByName(t, "Ed25519")
	tr := newSignedTree(t, ed)
	key := tr.Zones["signed."].Keys[0].DNSKEY
	for _, rr := range []dns.RR{key, dnssectest.DS(key, dns.SHA256), dnssectest.DS(key, dns.SHA384)} {
		v := tr.resolver(anchorSet(t, named(".", tr.Root.Keys[0].DNSKEY, deadIP), named("Signed.", rr, "127.0.0.3")))
		wantStatus(t, v, "www.signed.", dns.TypeA, Secure)
		wantStatus(t, v, "signed.", dns.TypeSOA, Secure)
		wantStatus(t, v, "www.sub.signed.", dns.TypeA, Secure)
		wantStatus(t, v, "none.signed.", dns.TypeA, SecureDenial)
		wantStatus(t, v, "www.plain.signed.", dns.TypeA, Insecure)
		wantStatus(t, v, "www.optout.", dns.TypeA, Indeterminate)
	}
}

// A named key's server is asked on the port given with it, the zones below it
// that it serves too, whatever port other servers are asked on.
func TestNamedKeyServerPort(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	at := named("signed.", tr.Zones["signed."].Keys[0].DNSKEY)
	for _, ip := range []string{"127.0.0.3", "::ffff:127.0.0.3"} {
		at.Servers = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(ip), tr.Net.Port)}
		v := tr.resolver(anchorSet(t, named(".", tr.Root.Keys[0].DNSKEY, deadIP), at))
		v.walker.port = 1 // nothing listens there
		wantStatus(t, v, "www.signed.", dns.TypeA, Secure)
		wantStatus(t, v, "www.sub.signed.", dns.TypeA, Secure)
	}
}

// A named DS record of number 254 says which algorithm it is only by the key
// it matches. The zone is insecure when each named key that may be checked
// matches a key of an algorithm that is not, and bogus when one matches none.
func TestNamedDSOfAnUncheckedAlgorithm(t *testing.T) {
	ed := algByName(t, "Ed25519")
	other := *ed
	other.number, other.oid = algPrivateOID, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	tr := newSignedTree(t, ed)
	odd, second := newTestKey(t, "odd.", &other), newTestKey(t, "odd.", ed)
	z := addZone(t, tr, "odd.", dns.SHA256, odd)
	ds := func(k *dnssectest.Key) dns.RR { return dnssectest.DS(k.DNSKEY, dns.SHA256) }
	resolver := func(policies []Policy, keys ...dns.RR) *Resolver {
		a := named("odd.", nil, "127.0.0.3")
		a.Keys = keys
		return tr.resolver(anchorSet(t, named(".", tr.Root.Keys[0].DNSKEY, deadIP), a), policies...)
	}
	both := func(v *Resolver, want Status) {
		t.Helper()
		wantStatus(t, v, "www.odd.", dns.TypeA, want)
		if want == Secure {
			want = SecureDenial
		}
		wantStatus(t, v, "missing.odd.", dns.TypeA, want)
	}
	absent, absentEd := newTestKey(t, "odd.", &other), newTestKey(t, "odd.", ed)
	both(resolver(nil, ds(odd)), Insecure)
	both(resolver(nil, ds(odd), dnssectest.DS(odd.DNSKEY, dns.SHA384)), Insecure)
	both(resolver(nil, ds(odd), odd.DNSKEY), Insecure)
	both(resolver(nil, ds(absent)), Bogus)
	both(resolver(nil, ds(odd), ds(absent)), Bogus)
	both(resolver(nil, ds(odd), ds(absentEd)), Bogus)
	both(resolver(nil, ds(odd), absentEd.DNSKEY), Bogus)
	both(resolver([]Policy{{Name: "odd.", Algorithms: []string{ed.name}}}, ds(odd)), Bogus)

	tr.Change(func() { z.Keys, z.RRs = append(z.Keys, second), append(z.RRs, second.DNSKEY) })
	both(resolver(nil, ds(odd)), Insecure)
	both(resolver(nil, ds(odd), ds(second)), Secure)
	both(resolver(nil, ds(odd), second.DNSKEY), Secure)
	// A key set without the key that can be checked is not a way around it.
	tr.Change(func() { z.Keys, z.RRs = z.Keys[:1], z.RRs[:len(z.RRs)-1] })
	both(resolver(nil, ds(odd), ds(second)), Bogus)
}

// The chain starts at the longest named key at or above the name, whatever the
// keys above it say. A named key without servers is found from above.
func TestLongestNamedKeyWins(t *testing.T) {
	ed := algByName(t, "Ed25519")
	tr := newSignedTree(t, ed)
	good := func(zone string) dns.RR { return tr.Zones[zone].Keys[0].DNSKEY }
	bad := func(zone string) dns.RR { return newTestKey(t, zone, ed).DNSKEY }
	root := named(".", tr.Root.Keys[0].DNSKEY, "127.0.0.2")
	for _, tc := range []struct {
		name       string
		signed     Anchor
		sub        Anchor
		above, sat Status
	}{
		{"longer is right", named("signed.", bad("signed."), "127.0.0.3"), named("sub.signed.", good("sub.signed.")), Bogus, Secure},
		{"longer is wrong", named("signed.", good("signed."), "127.0.0.3"), named("sub.signed.", bad("sub.signed.")), Secure, Bogus},
		{"no servers", named("signed.", bad("signed.")), named("sub.signed.", good("sub.signed.")), Bogus, Secure},
		{"own servers", named("signed.", good("signed."), deadIP), named("sub.signed.", good("sub.signed."), "127.0.0.3"), Indeterminate, Secure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tr.resolver(anchorSet(t, tc.sub, root, tc.signed))
			wantStatus(t, v, "www.signed.", dns.TypeA, tc.above)
			wantStatus(t, v, "www.sub.signed.", dns.TypeA, tc.sat)
		})
	}
}

// A named key with servers asks no other: not the root while they answer, and
// not when they are dead. A key named for a name that is no zone is bogus.
func TestNamedKeyAsksOnlyItsServers(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	key := tr.Zones["signed."].Keys[0].DNSKEY
	root := &counted{h: dnssectest.Rcode(dns.RcodeServerFailure)}
	n := dnssectest.NewNet(t, "127.0.0.4", "127.0.0.5")
	n.Serve("127.0.0.4", root)
	n.Serve("127.0.0.5", tr.Locked(dnssectest.SignedZones{tr.Zones["signed."], tr.Zones["sub.signed."]}))
	at := func(ip string) *Resolver {
		v := tr.resolver(anchorSet(t, named(".", tr.Root.Keys[0].DNSKEY, "127.0.0.4"), named("signed.", key, ip)))
		v.walker.port = n.Port
		return v
	}
	wantStatus(t, at("127.0.0.5"), "www.sub.signed.", dns.TypeA, Secure)
	wantStatus(t, at(deadIP), "www.signed.", dns.TypeA, Indeterminate)
	if got := root.udp.Load() + root.tcp.Load(); got != 0 {
		t.Fatalf("the root got %d queries", got)
	}
	other := dns.Copy(key)
	other.Header().Name = "www.signed."
	v := tr.resolver(anchorSet(t, named(".", tr.Root.Keys[0].DNSKEY, "127.0.0.2"), named("www.signed.", other)))
	wantStatus(t, v, "www.signed.", dns.TypeA, Bogus)
}

// The set may be replaced while lookups run: each lookup sees one set whole.
func TestSetAnchorsWhileLookupsRun(t *testing.T) {
	ed := algByName(t, "Ed25519")
	tr := newSignedTree(t, ed)
	good := testRoot("127.0.0.2", tr.Root.Keys[0].DNSKEY)
	bad := testRoot("127.0.0.2", newTestKey(t, ".", ed).DNSKEY)
	v := tr.resolver(good)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				res, err := v.Lookup(context.Background(), "www.signed.", dns.TypeA)
				if err != nil || (res.Status != Secure && res.Status != Bogus) {
					t.Errorf("result %+v, error %v", res, err)
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		for _, set := range []*AnchorSet{bad, good} {
			if err := v.SetAnchors(set); err != nil {
				t.Error(err)
			}
		}
		select {
		case <-done:
			running = false
		default:
		}
	}
	wantStatus(t, v, "www.signed.", dns.TypeA, Secure)
	if err := v.SetAnchors(bad); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, v, "www.signed.", dns.TypeA, Bogus)
}

// A malformed or empty set is an *AnchorError, and no resolver runs with it.
func TestAnchorErrors(t *testing.T) {
	ed := algByName(t, "Ed25519")
	key := newTestKey(t, "corp.", ed).DNSKEY
	edit := func(f func(k *dns.DNSKEY)) dns.RR {
		k := dns.Copy(key).(*dns.DNSKEY)
		f(k)
		return k
	}
	ds := func(digest uint8, hex string) dns.RR {
		return &dns.DS{Hdr: dns.RR_Header{Name: "corp.", Class: dns.ClassINET}, Algorithm: 15, DigestType: digest, Digest: hex}
	}
	for name, in := range map[string][]Anchor{
		"no anchor":          nil,
		"no name":            {named("", key)},
		"bad name":           {named("a..b", key)},
		"no key":             {{Name: "corp."}},
		"nil key":            {named("corp.", nil)},
		"typed nil key":      {named("corp.", (*dns.DNSKEY)(nil))},
		"other record":       {named("corp.", &dns.A{Hdr: key.Hdr})},
		"other owner":        {named("other.", key)},
		"other class":        {named("corp.", edit(func(k *dns.DNSKEY) { k.Hdr.Class = dns.ClassCHAOS }))},
		"not a zone key":     {named("corp.", edit(func(k *dns.DNSKEY) { k.Flags = 1 }))},
		"revoked":            {named("corp.", edit(func(k *dns.DNSKEY) { k.Flags |= flagRevoked }))},
		"not base64":         {named("corp.", edit(func(k *dns.DNSKEY) { k.PublicKey = "?" }))},
		"empty public key":   {named("corp.", edit(func(k *dns.DNSKEY) { k.PublicKey = "" }))},
		"short public key":   {named("corp.", edit(func(k *dns.DNSKEY) { k.PublicKey = "AAAA" }))},
		"unchecked number":   {named("corp.", edit(func(k *dns.DNSKEY) { k.Algorithm = dns.RSASHA1 }))},
		"SHA-1 digest":       {named("corp.", ds(dns.SHA1, "00"))},
		"short digest":       {named("corp.", ds(dns.SHA256, "00"))},
		"given twice":        {named("corp.", key), named("CORP.", key)},
		"unusable address":   {named("corp.", key, "0.0.0.0")},
		"one bad of several": {named("corp.", key), {Name: "other."}},
	} {
		t.Run(name, func(t *testing.T) {
			set, err := NewAnchorSet(in...)
			var ae *AnchorError
			if set != nil || !errors.As(err, &ae) || ae.Error() == "" || ae.Unwrap() == nil {
				t.Fatalf("set %v, error %v, want an *AnchorError", set, err)
			}
		})
	}
	v, err := New(RootAnchors())
	if err != nil {
		t.Fatal(err)
	}
	before := v.walker.anchors.Load()
	for _, set := range []*AnchorSet{nil, {}} {
		var ae *AnchorError
		if r, err := New(set); r != nil || !errors.As(err, &ae) {
			t.Fatalf("New of an empty set: %v, %v", r, err)
		}
		if err := v.SetAnchors(set); !errors.As(err, &ae) || v.walker.anchors.Load() != before {
			t.Fatalf("SetAnchors of an empty set: %v", err)
		}
	}
	// Each algorithm's own check takes its keys and refuses a cut one.
	for i := range sigAlgorithms {
		a := &sigAlgorithms[i]
		raw, err := keyBytes(newTestKey(t, "corp.", a).DNSKEY)
		if err != nil {
			t.Fatal(err)
		}
		if a.oid != nil {
			raw = raw[len(oidPrefix(a.oid)):]
		}
		if a.key(raw) != nil || a.key(raw[:20]) == nil {
			t.Errorf("%s: the key check is wrong", a.name)
		}
	}
}

// No lookup goes through the system resolver, or asks a server to recurse.
func TestLookupAsksNoRecursiveResolver(t *testing.T) {
	old := net.DefaultResolver
	defer func() { net.DefaultResolver = old }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("the system resolver was asked")
		return nil, errors.New("not in this test")
	}}
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	n := dnssectest.NewNet(t, "127.0.0.2", "127.0.0.3")
	for ip, h := range map[string]dns.Handler{"127.0.0.2": tr.Root, "127.0.0.3": dnssectest.SignedZones{
		tr.Zones["signed."], tr.Zones["sub.signed."], tr.Zones["unsigned."],
	}} {
		n.Serve(ip, tr.Locked(dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if r.RecursionDesired {
				t.Errorf("a query for %s asks for recursion", r.Question[0].Name)
			}
			h.ServeDNS(w, r)
		})))
	}
	v := tr.validator()
	v.walker.port = n.Port
	wantStatus(t, v, "www.sub.signed.", dns.TypeA, Secure)
	v = tr.resolver(testRoot(deadIP, tr.Root.Keys[0].DNSKEY))
	wantStatus(t, v, "localhost.", dns.TypeA, Indeterminate)
}
