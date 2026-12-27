// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest

import (
	"bytes"
	"crypto/fips140"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// parentName returns the name one label above name, "." above the last.
func parentName(name string) string {
	if at := dns.Split(name); len(at) > 1 {
		return name[at[1]:]
	}
	return "."
}

// wildcard returns the wildcard directly under name.
func wildcard(name string) string { return "*." + strings.TrimPrefix(name, ".") }

// labels returns the labels of name in wire form and lower case, the last
// first.
func labels(name string) [][]byte {
	buf := make([]byte, 256)
	n := must(dns.PackDomainName(dns.CanonicalName(name), buf, 0, nil, false))
	var out [][]byte
	for buf = buf[:n]; buf[0] != 0; buf = buf[1+int(buf[0]):] {
		out = append(out, buf[1:1+int(buf[0])])
	}
	slices.Reverse(out)
	return out
}

// compareNames orders names as RFC 4034, section 6.1 does.
func compareNames(a, b string) int { return slices.CompareFunc(labels(a), labels(b), bytes.Compare) }

// Zone is an unsigned zone and the server that answers for it: its records,
// with the NS records of its delegations and their addresses.
type Zone struct {
	Origin string
	RRs    []dns.RR
}

// NewZone returns the zone origin with records, each in zone-file form with a
// full owner name.
func NewZone(t testing.TB, origin string, records ...string) *Zone {
	t.Helper()
	return &Zone{Origin: origin, RRs: RRs(t, records...)}
}

// Find returns the records at name of type qtype.
func (z *Zone) Find(name string, qtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range z.RRs {
		if h := rr.Header(); h.Rrtype == qtype && dns.CanonicalName(h.Name) == dns.CanonicalName(name) {
			out = append(out, rr)
		}
	}
	return out
}

func (z *Zone) exists(name string) bool {
	return slices.ContainsFunc(z.RRs, func(rr dns.RR) bool {
		return dns.IsSubDomain(name, dns.CanonicalName(rr.Header().Name))
	})
}

// cut returns the delegation at or above name, below the origin, or "". The NS
// records of a wildcard are data of the zone and delegate nothing.
func (z *Zone) cut(name string) string {
	best := ""
	for _, rr := range z.RRs {
		owner := dns.CanonicalName(rr.Header().Name)
		if rr.Header().Rrtype == dns.TypeNS && owner != z.Origin &&
			!strings.HasPrefix(owner, "*.") && dns.IsSubDomain(owner, name) && len(owner) > len(best) {
			best = owner
		}
	}
	return best
}

// ServeDNS implements dns.Handler.
func (z *Zone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	// A delegation's DS records are the delegating zone's: DS at the cut is
	// answered here, with authority.
	if cut := z.cut(name); cut != "" && (q.Qtype != dns.TypeDS || cut != name) {
		m.Ns = z.Find(cut, dns.TypeNS)
		for _, rr := range m.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				m.Extra = append(m.Extra, z.Find(ns.Ns, dns.TypeA)...)
				m.Extra = append(m.Extra, z.Find(ns.Ns, dns.TypeAAAA)...)
			}
		}
		_ = w.WriteMsg(m)
		return
	}
	m.Authoritative = true
	if m.Answer = z.Find(name, q.Qtype); len(m.Answer) == 0 {
		m.Answer = z.Find(name, dns.TypeCNAME)
	}
	if len(m.Answer) == 0 && !z.exists(name) {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

// Zones serves several zones from one address, as an authoritative server that
// hosts a zone and a zone below it: a query is answered from the zone nearest
// above its name, so a name in the lower zone is answered with no referral from
// the upper one. DS records, a delegation's, are answered from the zone nearest
// above the name's parent. A name in none of the zones is refused.
type Zones []*Zone

// ServeDNS implements dns.Handler.
func (zs Zones) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	serveNearest(w, r, zs, func(z *Zone) string { return z.Origin })
}

// serveNearest answers r from the zone of zs that is nearest above the name
// asked, as Zones says.
func serveNearest[Z dns.Handler](w dns.ResponseWriter, r *dns.Msg, zs []Z, origin func(Z) string) {
	name := dns.CanonicalName(r.Question[0].Name)
	if r.Question[0].Qtype == dns.TypeDS {
		name = parentName(name)
	}
	var best dns.Handler = Rcode(dns.RcodeRefused)
	depth := -1
	for _, z := range zs {
		if o := origin(z); dns.IsSubDomain(o, name) && dns.CountLabel(o) > depth {
			best, depth = z, dns.CountLabel(o)
		}
	}
	best.ServeDNS(w, r)
}

// SignedZone is a Zone that signs what it answers with every one of its keys,
// at the time it answers, and proves what it does not have with NSEC records,
// or NSEC3 records when Hashed. With no key it is an unsigned zone. A test
// changes its fields to serve what an attacker or a broken signer would.
type SignedZone struct {
	*Zone
	// Keys sign. A key's DNSKEY record is one of the zone's records.
	Keys []*Key
	// At is the time the signatures are made valid around.
	At time.Time
	// Hashed proves with NSEC3 records.
	Hashed bool
	// Iterations is what the NSEC3 records give as their count of iterations
	// when it is above the count the hashes are made with.
	Iterations uint16
	// OptOut leaves unsigned delegations out of the NSEC3 records, which all
	// say so.
	OptOut bool
	// Omit, one of Keys, signs the key set and nothing else.
	Omit *Key
	// Edit changes a response before it is sent, as an attacker would.
	Edit func(q dns.Question, m *dns.Msg)
	// Instead answers in place of the zone.
	Instead dns.Handler
}

// NewSignedZone returns the zone origin with records and a SOA record, signed
// by keys.
func NewSignedZone(t testing.TB, origin string, keys []*Key, records ...string) *SignedZone {
	t.Helper()
	z := &SignedZone{Keys: keys, At: time.Now(), Zone: NewZone(t, origin, append(slices.Clone(records),
		origin+" 3600 IN SOA ns.test. admin.test. 1 3600 600 86400 300")...)}
	for _, k := range keys {
		z.RRs = append(z.RRs, k.DNSKEY)
	}
	return z
}

// Delegate adds a DS record of digest type digest at child for each of keys.
func (z *SignedZone) Delegate(child string, digest uint8, keys ...*Key) {
	for _, k := range keys {
		ds := DS(k.DNSKEY, digest)
		ds.Hdr = dns.RR_Header{Name: child, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 3600}
		z.RRs = append(z.RRs, ds)
	}
}

// Signed returns copies of rrset and its signatures, all renamed to name.
func (z *SignedZone) Signed(rrset []dns.RR, name string) []dns.RR {
	if len(rrset) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rrset)+len(z.Keys))
	for _, rr := range rrset {
		out = append(out, dns.Copy(rr))
	}
	for _, k := range z.Keys {
		if k != z.Omit || rrset[0].Header().Rrtype == dns.TypeDNSKEY {
			out = append(out, k.Sign(rrset, z.At))
		}
	}
	for _, rr := range out {
		rr.Header().Name = name
	}
	return out
}

// encloser returns the closest name at or above name that exists, and the
// name under it that does not.
func (z *SignedZone) encloser(name string) (ce, next string) {
	for ce = name; !z.exists(ce); ce = parentName(ce) {
		next = ce
	}
	return ce, next
}

// owners returns the names a denial record stands at, each with its types.
func (z *SignedZone) owners() map[string][]uint16 {
	out := map[string][]uint16{}
	for _, rr := range z.RRs {
		name := dns.CanonicalName(rr.Header().Name)
		cut := z.cut(name)
		if cut != "" && cut != name {
			continue
		}
		unsigned := cut != "" && len(z.Find(name, dns.TypeDS)) == 0
		if unsigned && z.OptOut {
			continue
		}
		if !slices.Contains(out[name], rr.Header().Rrtype) {
			out[name] = append(out[name], rr.Header().Rrtype)
		}
		if !z.Hashed {
			continue
		}
		// An empty non-terminal has an NSEC3 record too, with no type.
		for up := name; up != z.Origin; up = parentName(up) {
			if _, ok := out[up]; !ok {
				out[up] = nil
			}
		}
	}
	for name, types := range out {
		if !z.Hashed {
			types = append(types, dns.TypeNSEC)
		}
		if len(types) > 0 {
			types = append(types, dns.TypeRRSIG)
		}
		slices.Sort(types)
		out[name] = types
	}
	return out
}

// The NSEC3 parameters of the test zones.
const (
	salt       = "AABB"
	iterations = 2
)

// hashName hashes name for an NSEC3 record, SHA-1 in a strict FIPS build too,
// as DS does.
func hashName(name string) (h string) {
	fips140.WithoutEnforcement(func() { h = dns.HashName(name, dns.SHA1, iterations, salt) })
	return h
}

// DenialAt returns the signed denial record at name, or the one that covers
// it.
func (z *SignedZone) DenialAt(name string) []dns.RR {
	key, order := func(n string) string { return n }, compareNames
	if z.Hashed {
		key, order = hashName, strings.Compare
	}
	owners := z.owners()
	types := make(map[string][]uint16, len(owners))
	keys := make([]string, 0, len(owners))
	for n, t := range owners {
		types[key(n)] = t
		keys = append(keys, key(n))
	}
	slices.SortFunc(keys, order)
	// The last record covers the names before the first too.
	at := len(keys) - 1
	for i, k := range keys {
		if order(k, key(name)) <= 0 {
			at = i
		}
	}
	next := keys[(at+1)%len(keys)]
	h := dns.RR_Header{Name: keys[at], Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}
	if !z.Hashed {
		return z.Signed([]dns.RR{&dns.NSEC{Hdr: h, NextDomain: next, TypeBitMap: types[keys[at]]}}, h.Name)
	}
	h.Name, h.Rrtype = strings.ToLower(keys[at])+"."+strings.TrimPrefix(z.Origin, "."), dns.TypeNSEC3
	n := &dns.NSEC3{Hdr: h, Hash: dns.SHA1, Iterations: max(iterations, z.Iterations), SaltLength: 2, Salt: salt,
		HashLength: 20, NextDomain: next, TypeBitMap: types[keys[at]]}
	if z.OptOut {
		n.Flags = 1
	}
	return z.Signed([]dns.RR{n}, h.Name)
}

// Denials returns the signed records that prove what name does not have.
func (z *SignedZone) Denials(name string) []dns.RR {
	if len(z.Keys) == 0 {
		return nil
	}
	names := []string{name}
	if ce, next := z.encloser(name); next != "" {
		names = []string{ce, next, wildcard(ce)}
	} else if z.OptOut {
		// An unsigned delegation, or a name that exists only through one,
		// has no record of its own (RFC 5155, sections 7.1 and 7.2.4).
		owners := z.owners()
		has := func(n string) bool { _, ok := owners[n]; return ok }
		for ce = name; !has(ce); ce = parentName(ce) {
			next = ce
		}
		if next != "" {
			names = []string{ce, next}
		}
	}
	var out []dns.RR
	seen := map[string]bool{}
	for _, n := range names {
		rrs := z.DenialAt(n)
		if owner := rrs[0].Header().Name; !seen[owner] {
			seen[owner] = true
			out = append(out, rrs...)
		}
	}
	return out
}

// ServeDNS implements dns.Handler.
func (z *SignedZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if z.Instead != nil {
		z.Instead.ServeDNS(w, r)
		return
	}
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	if cut := z.cut(name); cut != "" && (q.Qtype != dns.TypeDS || cut != name) {
		z.Zone.ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	z.answer(m, name, q.Qtype)
	if z.Edit != nil {
		z.Edit(q, m)
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && m.Len() > udpLimit(r) {
		m.Answer, m.Ns, m.Truncated = nil, nil, true
	}
	_ = w.WriteMsg(m)
}

// answer fills m with what the zone has at name, which no delegation takes from it,
// and the proof of what it does not have.
func (z *SignedZone) answer(m *dns.Msg, name string, qtype uint16) {
	from := name
	ce, next := z.encloser(name)
	if next != "" {
		from = wildcard(ce)
		for _, rr := range z.Find(ce, dns.TypeDNAME) {
			if d, ok := rr.(*dns.DNAME); ok {
				m.Answer = append(z.Signed([]dns.RR{d}, ce), &dns.CNAME{
					Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 3600},
					Target: strings.TrimSuffix(name, ce) + d.Target,
				})
				return
			}
		}
	}
	if m.Answer = z.Signed(z.Find(from, qtype), name); len(m.Answer) == 0 {
		m.Answer = z.Signed(z.Find(from, dns.TypeCNAME), name)
	}
	if len(m.Answer) == 0 && !z.exists(from) {
		m.Rcode = dns.RcodeNameError
	}
	if len(m.Answer) == 0 || next != "" {
		m.Ns = z.Denials(name)
	}
}

// udpLimit returns the size of the largest UDP response the sender of r takes.
func udpLimit(r *dns.Msg) int {
	if opt := r.IsEdns0(); opt != nil {
		return max(int(opt.UDPSize()), dns.MinMsgSize)
	}
	return dns.MinMsgSize
}

// SignedZones serves several zones from one address, as Zones does.
type SignedZones []*SignedZone

// ServeDNS implements dns.Handler.
func (zs SignedZones) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	serveNearest(w, r, zs, func(z *SignedZone) string { return z.Origin })
}
