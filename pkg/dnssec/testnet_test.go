// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// testRoot returns a set that holds only a root served at ip, with keys.
func testRoot(ip string, keys ...dns.RR) *AnchorSet {
	servers := []nameServer{{name: "a.root.test.", addrs: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(ip), 0)}}}
	return &AnchorSet{byName: map[string]*anchor{".": {zone: ".", keys: keys, servers: servers}}}
}

// walkerAt returns a walker that starts at the root server at rootIP of n and
// asks every server on its port, with short timeouts.
func walkerAt(n *dnssectest.Net, rootIP string) *walker {
	w := newWalker(testRoot(rootIP))
	w.port = n.Port
	w.queryTimeout = 300 * time.Millisecond
	w.lookupTime = 5 * time.Second
	return w
}

// counted counts the queries h gets over UDP and over TCP.
type counted struct {
	h        dns.Handler
	udp, tcp atomic.Int32
}

func (c *counted) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		c.tcp.Add(1)
	} else {
		c.udp.Add(1)
	}
	c.h.ServeDNS(w, r)
}

// truncating answers every UDP query with an empty truncated response and
// passes TCP queries to h.
type truncating struct{ h dns.Handler }

func (tr truncating) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		tr.h.ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Truncated = true
	_ = w.WriteMsg(m)
}

// halfServing serves zones, child among them, and gives child's NS records
// with their addresses, but fails for the NS records of any name below
// child: only child's own server answers those.
type halfServing struct {
	zones dnssectest.Zones
	child *dnssectest.Zone
}

func (hs halfServing) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	name := dns.CanonicalName(r.Question[0].Name)
	if r.Question[0].Qtype != dns.TypeNS || !dns.IsSubDomain(hs.child.Origin, name) {
		hs.zones.ServeDNS(w, r)
		return
	}
	if name != hs.child.Origin {
		dnssectest.Rcode(dns.RcodeServerFailure).ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Answer = hs.child.Find(name, dns.TypeNS)
	for _, rr := range m.Answer {
		m.Extra = append(m.Extra, hs.child.Find(rr.(*dns.NS).Ns, dns.TypeA)...)
	}
	_ = w.WriteMsg(m)
}

// newTestKey makes a key for zone that signs as a does, under a's number and
// object identifier.
func newTestKey(t testing.TB, zone string, a *sigAlgorithm) *dnssectest.Key {
	t.Helper()
	return dnssectest.NewKey(t, zone, dnssectest.Algorithm{Name: a.name, Number: a.number, OID: a.oid})
}

// signedTree is the test zone tree with a resolver that asks every server on
// the tree's port. The root server refers to the second server, as the root
// does on the Internet, so the walk follows referrals and finds the zones below
// the first level inside one server.
type signedTree struct {
	*dnssectest.Tree
	t *testing.T
}

// newSignedTree starts a tree signed with alg.
func newSignedTree(t *testing.T, alg *sigAlgorithm) *signedTree {
	t.Helper()
	tr := dnssectest.Start(t, dnssectest.Algorithm{Name: alg.name, Number: alg.number, OID: alg.oid})
	tr.SplitRoot()
	return &signedTree{Tree: tr, t: t}
}

// validator returns a resolver that holds the test root's key.
func (tr *signedTree) validator() *Resolver {
	return tr.resolver(testRoot("127.0.0.2", tr.Root.Keys[0].DNSKEY))
}

// resolver returns a resolver that starts at anchors.
func (tr *signedTree) resolver(anchors *AnchorSet, policies ...Policy) *Resolver {
	tr.t.Helper()
	v, err := New(anchors, policies...)
	if err != nil {
		tr.t.Fatalf("New: %v", err)
	}
	v.walker.port = tr.Net.Port
	v.walker.queryTimeout, v.walker.lookupTime = 2*time.Second, 20*time.Second
	return v
}
