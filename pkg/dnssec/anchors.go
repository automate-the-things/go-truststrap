// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"

	"github.com/miekg/dns"
)

// Anchor is a key a caller trusts for a zone, the named key of that zone. A
// caller needs it to validate names of a zone the root does not vouch for, or
// to trust its own copy of a zone's key over the root's word.
type Anchor struct {
	// Name is the zone's name. The chain of trust for every name at or
	// under it starts at Keys.
	Name string
	// Keys are the zone's trusted keys, each a *dns.DNSKEY or a *dns.DS
	// record (SHA-256 or SHA-384) at Name, class IN. One of them signs the
	// zone's key set.
	Keys []dns.RR
	// Servers are the addresses of the zone's servers, for a zone that is
	// not reached from the root. When given, a lookup at or under Name
	// starts at them and asks no server above them. When empty, the zone is
	// found from the nearest name above it that has servers. An internal
	// zone's server may share its host with a resolver that holds port 53, so
	// each has a port; 0 stands for 53. A referral carries no port, so a
	// server it names is asked on 53.
	Servers []netip.AddrPort
}

// AnchorError is an anchor, or a set of them, that cannot be used. A caller
// needs its type to tell a wrong configuration from a failed lookup: no lookup
// runs with such a set.
type AnchorError struct {
	// Name is the anchor's name; empty when the set itself is at fault.
	Name string
	// Err says what is wrong.
	Err error
}

func (e *AnchorError) Error() string {
	if e.Name == "" {
		return fmt.Sprintf("dnssec: anchor set: %v", e.Err)
	}
	return fmt.Sprintf("dnssec: anchor %q: %v", e.Name, e.Err)
}

// Unwrap returns the cause.
func (e *AnchorError) Unwrap() error { return e.Err }

// AnchorSet is the trusted keys a Resolver starts at. It is a value that never
// changes once made, so a caller replaces it whole (Resolver.SetAnchors) and a
// lookup never sees half of a change. It always holds a key for the root. The
// zero value is empty, and a Resolver refuses it.
type AnchorSet struct {
	byName map[string]*anchor
}

// anchor is one checked entry of a set.
type anchor struct {
	zone    string
	keys    []dns.RR
	servers []nameServer
}

// RootAnchors returns the set that holds only the root's compiled-in keys and
// servers, for a caller that names no key of its own.
func RootAnchors() *AnchorSet {
	return &AnchorSet{byName: map[string]*anchor{".": rootAnchor()}}
}

// NewAnchorSet returns the set of the given named keys and, for every other
// name, the root's compiled-in keys. An anchor named "." replaces those. It
// takes at least one anchor (RootAnchors is the set with none), copies them,
// and returns an *AnchorError when one is malformed, given twice, or has no key
// the resolver can check.
func NewAnchorSet(anchors ...Anchor) (*AnchorSet, error) {
	if len(anchors) == 0 {
		return nil, &AnchorError{Err: errors.New("no anchor given")}
	}
	named := map[string]*anchor{}
	for _, in := range anchors {
		a, err := in.checked()
		if err == nil && named[a.zone] != nil {
			err = errors.New("the name is given twice")
		}
		if err != nil {
			return nil, &AnchorError{Name: in.Name, Err: err}
		}
		named[a.zone] = a
	}
	set := RootAnchors()
	for name, a := range named {
		if name == "." && len(a.servers) == 0 {
			a.servers = set.byName["."].servers
		}
		set.byName[name] = a
	}
	return set, nil
}

// checked returns the anchor in the form a lookup uses, or why it cannot be.
func (in Anchor) checked() (*anchor, error) {
	if _, ok := dns.IsDomainName(in.Name); !ok || in.Name == "" {
		return nil, errors.New("the name is not a domain name")
	}
	if len(in.Keys) == 0 {
		return nil, errors.New("no key given")
	}
	a := &anchor{zone: dns.CanonicalName(in.Name)}
	usable := false
	for i, rr := range in.Keys {
		ok, err := anchorKey(rr, a.zone)
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		usable = usable || ok
		a.keys = append(a.keys, dns.Copy(rr))
	}
	if !usable {
		return nil, fmt.Errorf("no key can be used: %w", errUncheckedAlgorithm)
	}
	for _, server := range in.Servers {
		ip := server.Addr().Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, fmt.Errorf("server address %q cannot be asked", server)
		}
		server = netip.AddrPortFrom(ip, server.Port())
		// The address stands for the server's name, which nobody gave.
		name := server.String()
		if server.Port() == 0 {
			name = ip.String()
		}
		a.servers = append(a.servers, nameServer{name: name, addrs: []netip.AddrPort{server}})
	}
	return a, nil
}

// anchorKey checks that rr is a well-formed trusted key of zone, and reports
// whether the resolver checks its algorithm.
func anchorKey(rr dns.RR, zone string) (usable bool, err error) {
	var check func() (bool, error)
	switch k := rr.(type) {
	case *dns.DNSKEY:
		if k != nil {
			check = func() (bool, error) { return anchorDNSKEY(k) }
		}
	case *dns.DS:
		if k != nil {
			check = func() (bool, error) { return anchorDS(k) }
		}
	}
	switch {
	case check == nil:
		return false, errors.New("the record is not a DNSKEY or a DS record")
	case !isIN(rr) || !ownerIs(rr, zone):
		return false, fmt.Errorf("the record is not one of %s, class IN", zone)
	}
	return check()
}

func anchorDNSKEY(k *dns.DNSKEY) (bool, error) {
	if err := zoneKey(k); err != nil {
		return false, err
	}
	raw, err := keyBytes(k)
	if err != nil {
		return false, err
	}
	if len(raw) == 0 {
		return false, errors.New("the public key is empty")
	}
	if !keyChecked(k) {
		return false, nil // well-formed as far as can be told, and never used
	}
	alg, pub, err := keyAlgorithm(k.Algorithm, raw)
	if err != nil {
		return false, err
	}
	return true, alg.key(pub)
}

func anchorDS(ds *dns.DS) (bool, error) {
	if !dsDigestFollowed(ds.DigestType) {
		return false, fmt.Errorf("digest type %d is not followed", ds.DigestType)
	}
	want := 32
	if ds.DigestType == dns.SHA384 {
		want = 48
	}
	if b, err := hex.DecodeString(ds.Digest); err != nil || len(b) != want {
		return false, fmt.Errorf("the digest is not %d bytes in hexadecimal", want)
	}
	return numberChecked(ds.Algorithm), nil
}

// trust returns the anchor the chain for name starts at: the longest name at
// or above it.
func (s *AnchorSet) trust(name string) *anchor {
	return s.nearest(name, func(*anchor) bool { return true })
}

// start returns the anchor whose servers a walk to name starts at: the longest
// name at or above it that has servers.
func (s *AnchorSet) start(name string) *anchor {
	return s.nearest(name, func(a *anchor) bool { return len(a.servers) > 0 })
}

// nearest returns the anchor of the longest name at or above name that ok
// takes; the root's when none does.
func (s *AnchorSet) nearest(name string, ok func(*anchor) bool) *anchor {
	for ; name != "."; name = parentName(name) {
		if a := s.byName[name]; a != nil && ok(a) {
			return a
		}
	}
	return s.byName["."]
}

// namesKey reports whether rr, a DNSKEY or a DS record trusted for a zone,
// names key, a key of that zone.
func namesKey(rr dns.RR, key *dns.DNSKEY) bool {
	switch k := rr.(type) {
	case *dns.DNSKEY:
		return k.Algorithm == key.Algorithm && k.PublicKey == key.PublicKey
	case *dns.DS:
		return dsMatches(k, key)
	}
	return false
}

// checkable returns the anchor's keys whose algorithm the resolver checks, or
// may check: under number 254 a DS record does not say which one it is.
func (a *anchor) checkable() []dns.RR {
	var out []dns.RR
	for _, rr := range a.keys {
		switch k := rr.(type) {
		case *dns.DNSKEY:
			if keyChecked(k) {
				out = append(out, rr)
			}
		case *dns.DS:
			if numberChecked(k.Algorithm) {
				out = append(out, rr)
			}
		}
	}
	return out
}
