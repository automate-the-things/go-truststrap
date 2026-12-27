// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// ask sends one query to server over network, as large an answer as the header
// allows when edns is set.
func ask(t *testing.T, network string, server netip.AddrPort, name string, qtype uint16, edns bool) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	if edns {
		q.SetEdns0(dns.MaxMsgSize-1, true)
	}
	m, _, err := (&dns.Client{Net: network, Timeout: 5 * time.Second}).Exchange(q, server.String())
	if err != nil {
		t.Fatalf("%s at %s: %v", name, server, err)
	}
	return m
}

// miekg/dns checks what the tree signs, for each algorithm it knows.
func TestSignaturesVerifyElsewhere(t *testing.T) {
	for _, a := range dnssectest.Algorithms() {
		switch a.Number {
		case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		default:
			continue
		}
		k := dnssectest.NewKey(t, "Example.", a)
		rrset := dnssectest.RRs(t, "www.example. 60 IN MX 10 B.example.", "www.example. 60 IN MX 10 a.example.")
		if err := k.Sign(rrset, time.Now()).Verify(k.DNSKEY, rrset); err != nil {
			t.Errorf("%s: %v", a.Name, err)
		}
	}
}

// The root server answers for every zone, and refers to the second server once
// the root is split off. The second server never answers for the root.
func TestSplitRoot(t *testing.T) {
	tr := dnssectest.Start(t, dnssectest.Algorithms()[4])
	root, zones := tr.Anchor(".").Servers[0], tr.Anchor("signed.").Servers[0]
	if m := ask(t, "udp", root, "www.unsigned.", dns.TypeA, true); !m.Authoritative || len(m.Answer) != 1 {
		t.Fatalf("the root server does not answer for a zone below: %v", m)
	}
	tr.SplitRoot()
	m := ask(t, "udp", root, "www.unsigned.", dns.TypeA, true)
	if m.Authoritative || len(m.Answer) != 0 || len(m.Ns) != 1 || len(m.Extra) == 0 {
		t.Fatalf("the split root does not refer: %v", m)
	}
	if glue, ok := m.Extra[0].(*dns.A); !ok || glue.A.String() != zones.Addr().String() {
		t.Fatalf("the referral's address is %v, want %s", m.Extra[0], zones.Addr())
	}
	if m := ask(t, "udp", zones, "nowhere.", dns.TypeA, true); m.Rcode != dns.RcodeRefused {
		t.Fatalf("the second server answers for the root: %v", m)
	}
}

// An answer over the size the query allows is truncated over UDP and whole over
// TCP.
func TestUDPSize(t *testing.T) {
	tr := dnssectest.Start(t, dnssectest.Algorithms()[8])
	server := tr.Anchor("signed.").Servers[0]
	if m := ask(t, "udp", server, "www.signed.", dns.TypeA, false); !m.Truncated || len(m.Answer) != 0 {
		t.Errorf("an answer over 512 bytes without EDNS: %v", m)
	}
	for _, network := range []string{"udp", "tcp"} {
		if m := ask(t, network, server, "www.signed.", dns.TypeA, true); m.Truncated || len(m.Answer) != 2 {
			t.Errorf("the answer over %s: %v", network, m)
		}
	}
}

// Unsigned zones on one server: the nearest zone answers, for DS records the
// one above it.
func TestZones(t *testing.T) {
	n := dnssectest.NewNet(t, "127.0.0.4")
	n.Serve("127.0.0.4", dnssectest.Zones{
		dnssectest.NewZone(t, "a.", "b.a. 60 IN NS ns.b.a.", "b.a. 60 IN DS 1 8 2 00", "alias.a. 60 IN CNAME www.a.",
			"c.a. 60 IN NS ns.c.a.", "ns.c.a. 60 IN A 127.0.0.4"),
		dnssectest.NewZone(t, "b.a.", "www.b.a. 60 IN A 192.0.2.1"),
	})
	for _, tc := range []struct {
		name            string
		qtype           uint16
		rcode           int
		answers, refers int
	}{
		{"www.b.a.", dns.TypeA, dns.RcodeSuccess, 1, 0},
		{"b.a.", dns.TypeDS, dns.RcodeSuccess, 1, 0},
		{"alias.a.", dns.TypeA, dns.RcodeSuccess, 1, 0},
		{"www.c.a.", dns.TypeA, dns.RcodeSuccess, 0, 1},
		{"missing.a.", dns.TypeA, dns.RcodeNameError, 0, 0},
		{"other.", dns.TypeA, dns.RcodeRefused, 0, 0},
	} {
		m := ask(t, "udp", n.Addr("127.0.0.4"), tc.name, tc.qtype, false)
		if m.Rcode != tc.rcode || len(m.Answer) != tc.answers || len(m.Ns) != tc.refers {
			t.Errorf("%s %s: %v", tc.name, dns.TypeToString[tc.qtype], m)
		}
	}
}
