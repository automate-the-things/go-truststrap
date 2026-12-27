// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// The addresses of the tree's two servers.
const (
	rootIP = "127.0.0.2"
	zoneIP = "127.0.0.3"
)

// nameServer is the name every zone's NS records give.
const nameServer = "ns.unsigned."

// Tree is a running test zone tree. Its root server serves every zone, so one
// address is enough to resolve any name, and a second server serves every zone
// but the root, so a zone below it stays reachable without the root. Every
// signed zone has one key of each algorithm the tree was started with, and www
// with the A record 192.0.2.1:
//
//	signed.        NSEC; also alias (CNAME www), *.wild, a.ent and moved
//	               (DNAME signed.); delegates sub. (signed), plain. and
//	               d.gap. (not)
//	hashed.        the same with NSEC3
//	optout.        the same with NSEC3 that opts out
//	unsigned.      delegated with no DS record
//	bogus.         www is changed after it is signed
//	cutout.        the signatures of the last algorithm are left out, except
//	               over the keys
//	silent.        no query is answered
//	failing.       every query is answered with a server failure
type Tree struct {
	// Root is the root zone.
	Root *SignedZone
	// Zones are the zones below the root by name.
	Zones map[string]*SignedZone
	// Net holds the servers.
	Net *Net

	t     testing.TB
	below SignedZones
	// mu is held while a server answers and while a test changes a zone.
	mu sync.Mutex
	// split makes the root server serve the root alone.
	split bool
}

// Start starts a tree whose signed zones have one key of each of algorithms,
// of which there is at least one. It stops with the test.
func Start(t testing.TB, algorithms ...Algorithm) *Tree {
	t.Helper()
	if len(algorithms) == 0 {
		t.Fatal("a tree needs an algorithm to sign with")
	}
	keys := func(zone string) []*Key {
		out := make([]*Key, 0, len(algorithms))
		for _, a := range algorithms {
			out = append(out, NewKey(t, zone, a))
		}
		return out
	}
	tr := &Tree{
		Root:  NewSignedZone(t, ".", keys(".")),
		Zones: map[string]*SignedZone{},
		Net:   NewNet(t, rootIP, zoneIP),
		t:     t,
	}
	for _, o := range []string{"signed.", "hashed.", "optout."} {
		z := tr.add(tr.Root, o, keys(o),
			"alias."+o+" 3600 IN CNAME www."+o,
			"*.wild."+o+" 3600 IN A 192.0.2.1",
			"a.ent."+o+" 3600 IN A 192.0.2.1",
			"moved."+o+" 3600 IN DNAME "+o)
		z.Hashed, z.OptOut = o != "signed.", o == "optout."
		tr.add(z, "sub."+o, keys("sub."+o))
		tr.add(z, "plain."+o, nil)
		tr.add(z, "d.gap."+o, nil)
	}
	tr.add(tr.Root, "unsigned.", nil)
	tr.add(tr.Root, "bogus.", keys("bogus.")).Edit = forgeAddress
	cutout := tr.add(tr.Root, "cutout.", keys("cutout."))
	cutout.Omit = cutout.Keys[len(cutout.Keys)-1]
	tr.add(tr.Root, "silent.", nil).Instead = Silent{}
	tr.add(tr.Root, "failing.", nil).Instead = Rcode(dns.RcodeServerFailure)

	all := append(SignedZones{tr.Root}, tr.below...)
	tr.Net.Serve(rootIP, tr.Locked(dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if tr.split {
			tr.Root.ServeDNS(w, r)
			return
		}
		all.ServeDNS(w, r)
	})))
	tr.Net.Serve(zoneIP, tr.Locked(tr.below))
	return tr
}

// add adds the zone origin, with its www and records, delegated by parent.
func (tr *Tree) add(parent *SignedZone, origin string, keys []*Key, records ...string) *SignedZone {
	tr.t.Helper()
	ns := origin + " 3600 IN NS " + nameServer
	z := NewSignedZone(tr.t, origin, keys, append(records, "www."+origin+" 3600 IN A 192.0.2.1", ns)...)
	parent.RRs = append(parent.RRs, RRs(tr.t, ns)...)
	parent.Delegate(origin, dns.SHA256, keys...)
	tr.Zones[origin] = z
	tr.below = append(tr.below, z)
	return z
}

// forgeAddress puts another address in every A record of m.
func forgeAddress(_ dns.Question, m *dns.Msg) {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			a.A = net.IPv4(192, 0, 2, 66)
		}
	}
}

// Locked returns h answering one query at a time, and none during a Change.
func (tr *Tree) Locked(h dns.Handler) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		h.ServeDNS(w, r)
	})
}

// Change runs f, which may change any zone of the tree, while no server
// answers.
func (tr *Tree) Change(f func()) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	f()
}

// Anchor is a zone's trusted keys and the addresses of its servers. It has the
// fields of the resolver's own Anchor, so a value of one type converts to the
// other.
type Anchor struct {
	Name    string
	Keys    []dns.RR
	Servers []netip.AddrPort
}

// Anchor returns the keys of zone, one of the tree's, and the server to start
// at: the root's for ".", and the one that needs no root for any other.
func (tr *Tree) Anchor(zone string) Anchor {
	tr.t.Helper()
	z, ip := tr.Zones[zone], zoneIP
	if zone == "." {
		z, ip = tr.Root, rootIP
	}
	if z == nil {
		tr.t.Fatalf("the tree has no zone %s", zone)
	}
	a := Anchor{Name: zone, Servers: []netip.AddrPort{tr.Net.Addr(ip)}}
	tr.Change(func() {
		for _, k := range z.Keys {
			a.Keys = append(a.Keys, dns.Copy(k.DNSKEY))
		}
	})
	return a
}

// StopRoot stops the root server, so only the zones below the root can be
// reached.
func (tr *Tree) StopRoot() { tr.Net.Stop(rootIP) }

// SplitRoot makes the root server serve the root alone, and refer to the
// second server for every other zone. A referral carries no port, so only a
// resolver that asks referred servers on Net.Port can follow it.
func (tr *Tree) SplitRoot() {
	tr.t.Helper()
	tr.Change(func() {
		glue := RRs(tr.t, nameServer+" 3600 IN A "+zoneIP)
		tr.Root.RRs = append(tr.Root.RRs, glue...)
		tr.Zones["unsigned."].RRs = append(tr.Zones["unsigned."].RRs, glue...)
		tr.split = true
	})
}
