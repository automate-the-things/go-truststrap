// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// The order of names is that of RFC 4034, section 6.1, its own example.
func TestCompareNames(t *testing.T) {
	names := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.",
		"z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	for i, a := range names {
		for j, b := range names {
			if got := compareNames(a, b); (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("compareNames(%q, %q) = %d", a, b, got)
			}
		}
	}
}

// NSEC records that do not speak for the name, or the type, prove nothing.
func TestNSECProofs(t *testing.T) {
	d := &denial{zone: "example."}
	for _, rr := range dnssectest.RRs(t,
		"example. 300 IN NSEC a.example. NS SOA RRSIG NSEC DNSKEY",
		"a.example. 300 IN NSEC x.ent.example. A RRSIG NSEC",
		"x.ent.example. 300 IN NSEC moved.example. A RRSIG NSEC",
		"moved.example. 300 IN NSEC sub.example. DNAME RRSIG NSEC",
		"sub.example. 300 IN NSEC *.wild.example. NS RRSIG NSEC",
		"*.wild.example. 300 IN NSEC www.example. A RRSIG NSEC",
		"www.example. 300 IN NSEC example. CNAME RRSIG NSEC",
	) {
		d.nsec = append(d.nsec, rr.(*dns.NSEC))
	}
	noData := func(name string, qtype uint16) error { _, err := d.noData(name, qtype); return err }
	nameError := func(name string) error { _, err := d.nameError(name); return err }
	for _, tc := range []struct {
		what   string
		err    error
		proven bool
	}{
		{"a name between two", nameError("b.example."), true},
		{"a name after the last", nameError("zz.example."), true},
		{"a name under one that exists", nameError("b.a.example."), true},
		{"a name that exists", nameError("a.example."), false},
		{"an empty non-terminal", nameError("ent.example."), false},
		{"a name under a delegation", nameError("x.sub.example."), false},
		{"a name under a DNAME", nameError("x.moved.example."), false},
		{"a name outside the zone", nameError("example2."), false},
		{"a name a wildcard answers", nameError("x.wild.example."), false},
		{"no data at a name", noData("a.example.", dns.TypeTXT), true},
		{"no data at an empty non-terminal", noData("ent.example.", dns.TypeA), true},
		{"a type that exists", noData("a.example.", dns.TypeA), false},
		{"a name with a CNAME", noData("www.example.", dns.TypeA), false},
		{"no DS at a delegation", noData("sub.example.", dns.TypeDS), true},
		{"another type at a delegation", noData("sub.example.", dns.TypeA), false},
		{"DS from the child's side", noData("example.", dns.TypeDS), false},
		{"no data at a missing name", noData("b.example.", dns.TypeA), false},
		{"an unsigned delegation", d.unsignedDelegation("sub.example."), true},
		{"a delegation at the apex", d.unsignedDelegation("example."), false},
		{"a delegation at a plain name", d.unsignedDelegation("a.example."), false},
		{"a delegation at a missing name", d.unsignedDelegation("b.example."), false},
	} {
		if (tc.err == nil) != tc.proven {
			t.Errorf("%s: %v, want proven %t", tc.what, tc.err, tc.proven)
		}
		if tc.err != nil && !errors.Is(tc.err, ErrBogus) {
			t.Errorf("%s: %v is not bogus", tc.what, tc.err)
		}
	}
	if _, err := d.noCloser("b.example.", "example."); err != nil {
		t.Errorf("the wildcard of the apex answers b.example.: %v", err)
	}
	if _, err := d.noCloser("b.a.example.", "example."); err == nil {
		t.Error("the wildcard of the apex answered under a.example., which exists")
	}
}

// NSEC3 records prove nothing about a name when one record of the proof is
// missing or speaks for another zone. Each proof is given the records at, or
// covering, the names listed, from the zone as it is or as it opts out.
func TestNSEC3Proofs(t *testing.T) {
	const zone = "example."
	k := newTestKey(t, zone, algByName(t, "Ed25519"))
	z := dnssectest.NewSignedZone(t, zone, []*dnssectest.Key{k},
		"a.example. 3600 IN A 192.0.2.1",
		"*.wild.example. 3600 IN A 192.0.2.1",
		"moved.example. 3600 IN DNAME a.example.",
		"sub.example. 3600 IN NS ns.sub.example.",
		"plain.example. 3600 IN NS ns.plain.example.",
		"d.gap.example. 3600 IN NS ns.plain.example.")
	z.Delegate("sub.example.", dns.SHA256, k)
	z.Hashed = true
	nameError := func(d *denial, name string) error { _, err := d.nameError(name); return err }
	noData := func(d *denial, name string) error {
		optOut, err := d.noData(name, dns.TypeA)
		if optOut != (err == nil && d.nsec3[0].Flags&nsec3OptOut != 0) {
			t.Errorf("no data at %s: opt-out %t with error %v", name, optOut, err)
		}
		return err
	}
	unsigned := func(d *denial, name string) error { return d.unsignedDelegation(name) }
	for _, tc := range []struct {
		what   string
		prove  func(*denial, string) error
		name   string
		optOut bool
		from   []string
		why    string // what the proof lacks, empty when it holds
	}{
		{"a missing name", nameError, "new.example.", false, []string{zone, "new.example.", "*.example."}, ""},
		{"a name a wildcard answers", nameError, "x.wild.example.", false,
			[]string{"wild.example.", "x.wild.example."}, "covers the wildcard of wild.example."},
		{"a name under a delegation", nameError, "www.sub.example.", false,
			[]string{"sub.example.", "www.sub.example.", "*.sub.example."}, "does not hold the names under sub.example."},
		{"a name under a DNAME", nameError, "www.moved.example.", false,
			[]string{"moved.example.", "www.moved.example.", "*.moved.example."}, "does not hold the names under moved.example."},
		{"no data at an empty non-terminal", noData, "wild.example.", false, []string{"wild.example."}, ""},
		{"no data at a missing name", noData, "new.example.", false,
			[]string{zone, "new.example.", "*.example."}, "no NSEC3 record at the wildcard of example."},
		{"no data at a name above an opted-out delegation", noData, "gap.example.", true,
			[]string{zone, "gap.example."}, ""},
		{"no data at a covered name without opt-out", noData, "new.example.", false,
			[]string{zone, "new.example."}, "no NSEC3 record at the wildcard of example."},
		{"an unsigned delegation", unsigned, "plain.example.", false, []string{"plain.example."}, ""},
		{"a delegation opted out", unsigned, "plain.example.", true, []string{zone, "plain.example."}, ""},
		{"a delegation at a missing name", unsigned, "new.example.", false,
			[]string{zone, "new.example."}, "does not opt out"},
	} {
		z.OptOut = tc.optOut
		d := &denial{zone: zone, c: checks{st: &lookupState{ctx: t.Context()}}}
		for _, n := range tc.from {
			d.nsec3 = append(d.nsec3, z.DenialAt(n)[0].(*dns.NSEC3))
		}
		// A strict FIPS build proves nothing with NSEC3
		// (TestValidatorStrictFIPS), so the proofs run outside it.
		var err error
		fips140.WithoutEnforcement(func() { err = tc.prove(d, tc.name) })
		switch {
		case tc.why == "" && err != nil:
			t.Errorf("%s: %v, want proven", tc.what, err)
		case tc.why != "" && (!errors.Is(err, ErrBogus) || !strings.Contains(err.Error(), tc.why)):
			t.Errorf("%s: %v, want bogus with %q", tc.what, err, tc.why)
		}
	}
}

// A proof is as open as any span it rests on: an opt-out flag on the record
// that covers the next closer name, or on the one that covers the wildcard,
// makes the denial insecure. The flag of a record that stands at a name says
// nothing of that name. The records of each proof are distinct, and only the
// ones listed opt out.
func TestNSEC3OptOutOfOneRecord(t *testing.T) {
	const zone = "example."
	z := dnssectest.NewSignedZone(t, zone, []*dnssectest.Key{newTestKey(t, zone, algByName(t, "Ed25519"))},
		"a.example. 3600 IN A 192.0.2.1",
		"b.example. 3600 IN A 192.0.2.1",
		"c.example. 3600 IN A 192.0.2.1",
		"*.wild.example. 3600 IN A 192.0.2.1",
		"plain.example. 3600 IN NS ns.plain.example.")
	z.Hashed = true
	record := func(name string) *dns.NSEC3 { return z.DenialAt(name)[0].(*dns.NSEC3) }
	// missing returns a name directly under above, which does not exist, that
	// a record other than those for names covers.
	missing := func(above string, names ...string) string {
		for i := range 100 {
			name := fmt.Sprintf("n%d.%s", i, above)
			if !slices.ContainsFunc(names, func(n string) bool { return record(n).Hdr.Name == record(name).Hdr.Name }) {
				return name
			}
		}
		t.Fatalf("no name under %s has a record of its own", above)
		return ""
	}
	gone := missing(zone, zone, "*.example.")
	wild := missing("wild.example.", "wild.example.", "*.wild.example.")
	nameError := func(d *denial) (bool, error) { return d.nameError(gone) }
	wildNoData := func(d *denial) (bool, error) { return d.noData(wild, dns.TypeTXT) }
	noCloser := func(d *denial) (bool, error) { return d.noCloser(wild, "wild.example.") }
	noDS := func(d *denial) (bool, error) { return d.noData(gone, dns.TypeDS) }
	unsigned := func(d *denial) (bool, error) { return false, d.unsignedDelegation(gone) }
	nameErrorFrom := []string{zone, gone, "*.example."}
	wildFrom := []string{"wild.example.", wild, "*.wild.example."}
	for _, tc := range []struct {
		what   string
		prove  func(*denial) (bool, error)
		from   []string
		flags  []string
		optOut bool
		bogus  bool
	}{
		{"name error, none", nameError, nameErrorFrom, nil, false, false},
		{"name error, the next closer name", nameError, nameErrorFrom, []string{gone}, true, false},
		{"name error, the wildcard", nameError, nameErrorFrom, []string{"*.example."}, true, false},
		{"name error, both", nameError, nameErrorFrom, []string{gone, "*.example."}, true, false},
		{"name error, the closest encloser", nameError, nameErrorFrom, []string{zone}, false, false},
		{"no data at a wildcard, none", wildNoData, wildFrom, nil, false, false},
		{"no data at a wildcard, the next closer name", wildNoData, wildFrom, []string{wild}, true, false},
		{"no data at a wildcard, the wildcard", wildNoData, wildFrom, []string{"*.wild.example."}, false, false},
		{"a wildcard's answer, none", noCloser, []string{wild}, nil, false, false},
		{"a wildcard's answer, the next closer name", noCloser, []string{wild}, []string{wild}, true, false},
		{"no DS, the next closer name", noDS, []string{zone, gone}, []string{gone}, true, false},
		{"no DS, the closest encloser", noDS, []string{zone, gone}, []string{zone}, false, true},
		{"an unsigned delegation, the next closer name", unsigned, []string{zone, gone}, []string{gone}, false, false},
		{"an unsigned delegation, the closest encloser", unsigned, []string{zone, gone}, []string{zone}, false, true},
	} {
		d := &denial{zone: zone, c: checks{st: &lookupState{ctx: t.Context()}}}
		owners := map[string]bool{}
		for _, name := range tc.from {
			r := record(name)
			owners[r.Hdr.Name] = true
			if slices.Contains(tc.flags, name) {
				r.Flags = nsec3OptOut
			}
			d.nsec3 = append(d.nsec3, r)
		}
		if len(owners) != len(tc.from) {
			t.Fatalf("%s: two names of %v share a record", tc.what, tc.from)
		}
		var optOut bool
		var err error
		fips140.WithoutEnforcement(func() { optOut, err = tc.prove(d) })
		if optOut != tc.optOut || errors.Is(err, ErrBogus) != tc.bogus || (err != nil) != tc.bogus {
			t.Errorf("%s: opt-out %t with error %v, want %t and bogus %t", tc.what, optOut, err, tc.optOut, tc.bogus)
		}
	}
}

// Past the lookup's time no name is hashed and no signature is checked, and
// the proof fails for the time, not as bogus.
func TestDenialStopsAtTheTimeLimit(t *testing.T) {
	const zone = "example."
	k := newTestKey(t, zone, algByName(t, "Ed25519"))
	z := dnssectest.NewSignedZone(t, zone, []*dnssectest.Key{k})
	z.Hashed = true
	ctx, cancel := context.WithTimeoutCause(t.Context(), 0, &LimitError{Limit: limitTime})
	defer cancel()
	st := &lookupState{ctx: ctx}
	c := checks{st: st, at: time.Now()}
	rrs := z.DenialAt("new.example.")
	for what, d := range map[string]*denial{
		"hashing":    {zone: zone, c: c, nsec3: []*dns.NSEC3{rrs[0].(*dns.NSEC3)}},
		"signatures": newDenial(&dns.Msg{Ns: rrs}, zone, []*dns.DNSKEY{k.DNSKEY}, c),
	} {
		var err error
		fips140.WithoutEnforcement(func() { _, err = d.nameError("new.example.") })
		var le *LimitError
		if errors.Is(err, ErrBogus) || !errors.As(err, &le) || le.Limit != limitTime {
			t.Errorf("%s: error %v, want the time limit", what, err)
		}
	}
	if st.nsec3 != 0 || st.signatures != 0 {
		t.Errorf("%d hash runs and %d signature checks past the time limit, want none", st.nsec3, st.signatures)
	}
}

// NSEC3 records with parameters the resolver does not read, and records
// expanded from a wildcard, are not taken.
func TestNewDenialSkips(t *testing.T) {
	now := time.Now()
	k := newTestKey(t, "example.", algByName(t, "Ed25519"))
	z := dnssectest.NewSignedZone(t, "example.", []*dnssectest.Key{k}, "www.example. 3600 IN A 192.0.2.1")
	z.Hashed = true
	take := func(change func(*dns.NSEC3)) int {
		rr := z.DenialAt("example.")[0].(*dns.NSEC3)
		change(rr)
		msg := &dns.Msg{Ns: z.Signed([]dns.RR{rr}, rr.Hdr.Name)}
		return len(newDenial(msg, "example.", []*dns.DNSKEY{k.DNSKEY}, checks{st: &lookupState{ctx: t.Context()}, at: now}).nsec3)
	}
	if take(func(*dns.NSEC3) {}) != 1 {
		t.Fatal("a good record was not taken")
	}
	for what, change := range map[string]func(*dns.NSEC3){
		"hash algorithm": func(n *dns.NSEC3) { n.Hash = 2 },
		"flags":          func(n *dns.NSEC3) { n.Flags = 2 },
		"depth":          func(n *dns.NSEC3) { n.Hdr.Name = "x." + n.Hdr.Name },
	} {
		if take(change) != 0 {
			t.Errorf("%s: the record was taken", what)
		}
	}
	msg := &dns.Msg{Ns: z.Signed(dnssectest.RRs(t, "*.example. 300 IN NSEC example. A"), "x.example.")}
	if d := newDenial(msg, "example.", []*dns.DNSKEY{k.DNSKEY}, checks{st: &lookupState{ctx: t.Context()}, at: now}); len(d.nsec) != 0 || d.skipped == nil {
		t.Error("a record expanded from a wildcard was taken")
	}
}
