// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// wantLimit fails the test unless err is indeterminate and names limit.
func wantLimit(t *testing.T, err error, limit string) {
	t.Helper()
	var le *LimitError
	if !errors.Is(err, ErrIndeterminate) || !errors.As(err, &le) || le.Limit != limit {
		t.Fatalf("error %v, want indeterminate at the %s limit", err, limit)
	}
}

// Each limit on the walk ends the lookup, which is indeterminate, names the
// limit and returns no answer.
func TestWalkLimits(t *testing.T) {
	const ip = "127.0.0.3"
	deep := func(n int) string { return strings.Repeat("a.", n) }
	// many formats n records, each with its number and the next.
	many := func(n int, format string) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf(format, i, i+1))
		}
		return out
	}
	zone := func(origin string, records ...string) *dnssectest.Zone {
		return dnssectest.NewZone(t, origin, records...)
	}
	nested := make(dnssectest.Zones, 0, maxDelegations+2)
	for n := range maxDelegations + 2 {
		origin := dns.Fqdn(strings.TrimSuffix(deep(n), "."))
		nested = append(nested, zone(origin, origin+" 60 IN NS ns.test.", "ns.test. 60 IN A "+ip))
	}
	servers := zone(".", many(maxServersPerZone+1, "x. 60 IN NS ns%[1]d.x.")...)
	for i := range maxServersPerZone + 1 {
		servers.RRs = append(servers.RRs, zone(".", fmt.Sprintf("ns%d.x. 60 IN A 127.0.0.3", i)).RRs...)
	}
	for _, tc := range []struct {
		limit, name string
		root        dns.Handler
	}{
		{limitTime, "x.", dnssectest.Silent{}},
		{limitQueries, deep(maxQueries + 6), zone(".", deep(maxQueries+6)+" 60 IN A 192.0.2.1")},
		{limitDelegations, "www." + deep(maxDelegations+1), nested},
		{limitRedirections, "c0.", zone(".", many(maxRedirections+1, "c%[1]d. 60 IN CNAME c%[2]d.")...)},
		{limitServers, "www.x.", servers},
		{limitServerAddrs, "www.x.", zone(".", append(many(maxAddrsPerServer+1, "ns.x. 60 IN A 127.0.1.%[1]d"), "x. 60 IN NS ns.x.")...)},
		{limitServerDepth, "www.x0.", zone(".", many(maxServerDepth+2, "x%[1]d. 60 IN NS ns.x%[2]d.")...)},
	} {
		t.Run(tc.limit, func(t *testing.T) {
			n := dnssectest.NewNet(t, "127.0.0.2", ip)
			root := &counted{h: tc.root}
			n.Serve("127.0.0.2", root)
			n.Serve(ip, dnssectest.Rcode(dns.RcodeServerFailure))
			w := walkerAt(n, "127.0.0.2")
			w.queryTimeout, w.lookupTime = 2*time.Second, 10*time.Second
			if tc.limit == limitTime {
				w.lookupTime = 100 * time.Millisecond
			}
			res, err := w.lookup(context.Background(), tc.name, dns.TypeA)
			wantIndeterminate(t, res, err)
			wantLimit(t, err, tc.limit)
			if got := root.udp.Load() + root.tcp.Load(); tc.limit == limitQueries && got != maxQueries {
				t.Fatalf("%d queries sent, want %d", got, maxQueries)
			}
		})
	}
}

// The delegation limit is one lookup's: the walks to a CNAME target and to a
// server's name go on with the count of the walk before.
func TestDelegationLimitCoversTheLookup(t *testing.T) {
	const ip = "127.0.0.3"
	// chain returns n zones, each below the one before, the first directly
	// under the root. record is added to www in the last.
	chain := func(label string, n int, record string) (zones dnssectest.Zones) {
		for i := range n {
			origin := strings.Repeat(label+".", i+1)
			zones = append(zones, dnssectest.NewZone(t, origin,
				origin+" 60 IN NS ns.test.", "ns.test. 60 IN A 127.0.0.2", "www."+origin+" 60 IN "+record))
		}
		return zones
	}
	for _, tc := range []struct {
		what, name string
		zones      dnssectest.Zones
		over       bool
	}{
		{"a CNAME target at the limit", "www." + strings.Repeat("a.", 8), slices.Concat(
			chain("a", 8, "CNAME www."+strings.Repeat("b.", 8)), chain("b", 8, "A 192.0.2.1")), false},
		{"a CNAME target over the limit", "www." + strings.Repeat("a.", 9), slices.Concat(
			chain("a", 9, "CNAME www."+strings.Repeat("b.", 8)), chain("b", 8, "A 192.0.2.1")), true},
		// One delegation to x., then the walks for the A and the AAAA records
		// of its server.
		{"a server's name under the limit", "www.x.", chain("s", 7, "A "+ip), false},
		{"a server's name over the limit", "www.x.", chain("s", 8, "A "+ip), true},
	} {
		t.Run(tc.what, func(t *testing.T) {
			server := "www." + tc.zones[len(tc.zones)-1].Origin
			root := dnssectest.NewZone(t, ".", ". 60 IN NS ns.test.", "x. 60 IN NS "+server)
			n := dnssectest.NewNet(t, "127.0.0.2", ip)
			n.Serve("127.0.0.2", append(dnssectest.Zones{root}, tc.zones...))
			n.Serve(ip, dnssectest.NewZone(t, "x.", "x. 60 IN NS "+server, "www.x. 60 IN A 192.0.2.1"))
			w := walkerAt(n, "127.0.0.2")
			w.queryTimeout, w.lookupTime = 2*time.Second, 10*time.Second
			res, err := w.lookup(t.Context(), tc.name, dns.TypeA)
			if tc.over {
				wantIndeterminate(t, res, err)
				wantLimit(t, err, limitDelegations)
				return
			}
			if err != nil || len(res.answer) != 1 {
				t.Fatalf("result %+v with error %v, want one record", res, err)
			}
		})
	}
}

// swapWords returns key with the 16-bit word of raw, its public key, at off
// swapped with the first.
func swapWords(key *dns.DNSKEY, raw []byte, off int) *dns.DNSKEY {
	b := slices.Clone(raw)
	b[0], b[1], b[off], b[off+1] = b[off], b[off+1], b[0], b[1]
	k := dns.Copy(key).(*dns.DNSKEY)
	k.PublicKey = base64.StdEncoding.EncodeToString(b)
	return k
}

// Each limit on the validation ends the lookup, which is indeterminate and
// hands out no record.
func TestValidationLimits(t *testing.T) {
	ed := algByName(t, "Ed25519")
	for _, tc := range []struct {
		limit, name string
		change      func(z *dnssectest.SignedZone)
	}{
		{limitKeys, "www.signed.", func(z *dnssectest.SignedZone) {
			for range maxKeysPerZone {
				z.RRs = append(z.RRs, newTestKey(t, z.Origin, ed).DNSKEY)
			}
		}},
		{limitKeyTags, "www.signed.", func(z *dnssectest.SignedZone) {
			// A key tag is a sum of 16-bit words, so swapping two words of a
			// key gives another key of the same tag.
			raw, err := keyBytes(z.Keys[0].DNSKEY)
			if err != nil {
				t.Fatal(err)
			}
			for i := range maxKeyTagCollisions {
				z.RRs = append(z.RRs, swapWords(z.Keys[0].DNSKEY, raw, 2*i+2))
			}
		}},
		{limitSignatureChecks, "www.signed.", func(z *dnssectest.SignedZone) {
			z.Edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype != dns.TypeA {
					return
				}
				for _, rr := range m.Answer {
					sig, ok := rr.(*dns.RRSIG)
					if !ok {
						continue
					}
					bad := make([]dns.RR, maxSignatureChecks)
					for i := range bad {
						c := dns.Copy(sig).(*dns.RRSIG)
						c.OrigTtl += uint32(i) + 1
						bad[i] = c
					}
					m.Answer = append(bad, m.Answer...)
					return
				}
			}
		}},
		{limitNSEC3, "none.hashed.", func(z *dnssectest.SignedZone) { z.Iterations = maxNSEC3Work }},
	} {
		t.Run(tc.limit, func(t *testing.T) {
			if tc.limit == limitNSEC3 && strictFIPS() {
				t.Skip("a strict FIPS build hashes no name")
			}
			tr := newSignedTree(t, ed)
			tr.Change(func() { tc.change(tr.Zones[parentName(tc.name)]) })
			res := wantStatus(t, tr.validator(), tc.name, dns.TypeA, Indeterminate)
			wantLimit(t, res.Err, tc.limit)
		})
	}
}

// onVerify runs f at each check of an Ed25519 signature over records of type
// covered, before the check, and returns the count of those checks.
func onVerify(t *testing.T, covered uint16, f func()) *atomic.Int32 {
	t.Helper()
	alg := algByName(t, "Ed25519")
	verify := alg.verify
	t.Cleanup(func() { alg.verify = verify })
	var checked atomic.Int32
	alg.verify = func(key, data, sig []byte) error {
		// The signed data starts with the type the signature covers.
		if binary.BigEndian.Uint16(data) == covered {
			checked.Add(1)
			f()
		}
		return verify(key, data, sig)
	}
	return &checked
}

// A lookup whose time runs out while it validates is indeterminate at the
// time limit, whatever it was about to find, and checks nothing more. Each
// case runs out at the first signature over the type that decides it.
func TestLookupTimeEndsDuringValidation(t *testing.T) {
	const limit = time.Second
	for _, tc := range []struct {
		what, name string
		covered    uint16
	}{
		{"secure", "www.signed.", dns.TypeA},
		{"bogus", "www.bogus.", dns.TypeA},
		{"secure denial, NSEC", "missing.signed.", dns.TypeNSEC},
		{"secure denial, NSEC3", "missing.hashed.", dns.TypeNSEC3},
		{"insecure", "www.unsigned.", dns.TypeNSEC},
	} {
		t.Run(tc.what, func(t *testing.T) {
			tr := newSignedTree(t, algByName(t, "Ed25519"))
			// Every record set of bogus. carries its signature twice, so a
			// second check is there to be made.
			tr.Change(func() { z := tr.Zones["bogus."]; z.Keys = append(z.Keys, z.Keys[0]) })
			checked := onVerify(t, tc.covered, func() { time.Sleep(limit) })
			v := tr.validator()
			v.walker.lookupTime = limit
			res := wantStatus(t, v, tc.name, dns.TypeA, Indeterminate)
			wantLimit(t, res.Err, limitTime)
			if errors.Is(res.Err, ErrBogus) {
				t.Errorf("error %v is bogus too", res.Err)
			}
			if got := checked.Load(); got != 1 {
				t.Errorf("%d signatures checked, want the one the time ran out at", got)
			}
		})
	}
}

// A caller that ends the lookup while it validates gets indeterminate with
// its own cause and no limit named.
func TestLookupCanceledDuringValidation(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checked := onVerify(t, dns.TypeA, cancel)
	res, err := tr.validator().Lookup(ctx, "www.bogus.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	var le *LimitError
	if res.Status != Indeterminate || len(res.Records) != 0 || !errors.Is(res.Err, ErrIndeterminate) ||
		!errors.Is(res.Err, context.Canceled) || errors.As(res.Err, &le) {
		t.Fatalf("%s with records %v and error %v, want indeterminate and canceled", res.Status, res.Records, res.Err)
	}
	if checked.Load() != 1 {
		t.Fatalf("%d signatures checked, want 1", checked.Load())
	}
}
