// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// Algorithm is a DNSSEC signature algorithm a test zone can be signed with. A
// test may change Number and OID to sign with a known algorithm under a number
// a resolver must not take.
type Algorithm struct {
	// Name says how to sign: one of the names Algorithms returns, which are
	// those of the resolver.
	Name string
	// Number is the DNSSEC algorithm number the keys and signatures carry.
	Number uint8
	// OID leads each key and signature under number 254; nil for none.
	OID asn1.ObjectIdentifier
}

// Algorithms returns every algorithm the package signs with.
func Algorithms() []Algorithm {
	return []Algorithm{
		{Name: "RSA-SHA256", Number: dns.RSASHA256},
		{Name: "RSA-SHA512", Number: dns.RSASHA512},
		{Name: "ECDSA-P256", Number: dns.ECDSAP256SHA256},
		{Name: "ECDSA-P384", Number: dns.ECDSAP384SHA384},
		{Name: "Ed25519", Number: dns.ED25519},
		{Name: "Ed448", Number: dns.ED448},
		{Name: "ML-DSA-44", Number: 18},
		{Name: "ECDSA-P521", Number: dns.PRIVATEOID, OID: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}},
		{Name: "ML-DSA-65", Number: dns.PRIVATEOID, OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		{Name: "ML-DSA-87", Number: dns.PRIVATEOID, OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}},
	}
}

// oidPrefix returns what leads a key and a signature of a: the length of the
// object identifier and its DER encoding, or nothing.
func (a Algorithm) oidPrefix() []byte {
	if a.OID == nil {
		return nil
	}
	der, err := asn1.Marshal(a.OID)
	if err != nil {
		panic(fmt.Sprintf("dnssectest: object identifier %s: %v", a.OID, err))
	}
	return append([]byte{byte(len(der))}, der...)
}

// Key is a zone's signing key.
type Key struct {
	Algorithm Algorithm
	// DNSKEY is the key's record.
	DNSKEY *dns.DNSKEY
	// sign signs data, the signature in its DNSSEC form without any object
	// identifier.
	sign func(data []byte) []byte
}

// NewKey makes a key of algorithm a for zone.
func NewKey(t testing.TB, zone string, a Algorithm) *Key {
	t.Helper()
	pub, sign, err := generate(a.Name)
	if err != nil {
		t.Fatalf("make a %s key: %v", a.Name, err)
	}
	k := &Key{
		Algorithm: a,
		DNSKEY: &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: dns.CanonicalName(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     dns.ZONE,
			Protocol:  3,
			Algorithm: a.Number,
			PublicKey: base64.StdEncoding.EncodeToString(append(a.oidPrefix(), pub...)),
		},
		sign: sign,
	}
	if k.DNSKEY.KeyTag() == 0 {
		return NewKey(t, zone, a) // miekg/dns signs with no key of tag 0
	}
	return k
}

// generate makes a key pair of the algorithm called name. It returns the public
// key in its DNSKEY form and the function that signs.
func generate(name string) (pub []byte, sign func([]byte) []byte, err error) {
	switch name {
	case "RSA-SHA256":
		return generateRSA(crypto.SHA256)
	case "RSA-SHA512":
		return generateRSA(crypto.SHA512)
	case "ECDSA-P256":
		return generateECDSA(elliptic.P256(), crypto.SHA256)
	case "ECDSA-P384":
		return generateECDSA(elliptic.P384(), crypto.SHA384)
	case "ECDSA-P521":
		return generateECDSA(elliptic.P521(), crypto.SHA512)
	case "Ed25519":
		p, k, err := ed25519.GenerateKey(rand.Reader)
		return p, func(data []byte) []byte { return ed25519.Sign(k, data) }, err
	case "Ed448":
		p, k, err := ed448.GenerateKey(rand.Reader)
		return p, func(data []byte) []byte { return ed448.Sign(k, data, "") }, err
	case "ML-DSA-44":
		return generateMLDSA(mldsa.MLDSA44())
	case "ML-DSA-65":
		return generateMLDSA(mldsa.MLDSA65())
	case "ML-DSA-87":
		return generateMLDSA(mldsa.MLDSA87())
	}
	return nil, nil, fmt.Errorf("no algorithm is called %q", name)
}

// digest hashes data with h.
func digest(h crypto.Hash, data []byte) []byte {
	d := h.New()
	d.Write(data)
	return d.Sum(nil)
}

// must returns v. A key just made signs what it is given, so an error is a
// fault of the package and not of the test.
func must[T any](v T, err error) T {
	if err != nil {
		panic(fmt.Sprintf("dnssectest: %v", err))
	}
	return v
}

func generateRSA(h crypto.Hash) ([]byte, func([]byte) []byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	exp := big.NewInt(int64(k.E)).Bytes()
	pub := slices.Concat([]byte{byte(len(exp))}, exp, k.N.Bytes())
	return pub, func(data []byte) []byte {
		return must(rsa.SignPKCS1v15(rand.Reader, k, h, digest(h, data)))
	}, nil
}

func generateECDSA(curve elliptic.Curve, h crypto.Hash) ([]byte, func([]byte) []byte, error) {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		return nil, nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	return point[1:], func(data []byte) []byte {
		var sig struct{ R, S *big.Int }
		der := must(ecdsa.SignASN1(rand.Reader, k, digest(h, data)))
		must(asn1.Unmarshal(der, &sig))
		out := make([]byte, 2*size)
		sig.R.FillBytes(out[:size])
		sig.S.FillBytes(out[size:])
		return out
	}, nil
}

func generateMLDSA(params mldsa.Parameters) ([]byte, func([]byte) []byte, error) {
	k, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), func(data []byte) []byte { return must(k.Sign(nil, data, nil)) }, nil
}

// Sign returns the key's signature over rrset, one record set, valid from an
// hour before at to an hour after.
func (k *Key) Sign(rrset []dns.RR, at time.Time) *dns.RRSIG {
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Ttl: rrset[0].Header().Ttl},
		Algorithm:  dns.ED25519,
		Expiration: uint32(at.Add(time.Hour).Unix()),
		Inception:  uint32(at.Add(-time.Hour).Unix()),
		KeyTag:     k.DNSKEY.KeyTag(),
		SignerName: k.DNSKEY.Hdr.Name,
	}
	if err := sig.Sign(rawSigner{k}, rrset); err != nil {
		panic(fmt.Sprintf("dnssectest: sign %s: %v", rrset[0].Header().Name, err))
	}
	sig.Algorithm = k.Algorithm.Number
	return sig
}

// rawSigner signs for a key of any number. miekg/dns puts the records in the
// form that is signed, but signs under the numbers it knows only. Ed25519 is
// signed over the data itself, so under its number a rawSigner is given that
// data, and puts the key's own number in its place.
type rawSigner struct{ k *Key }

func (r rawSigner) Public() crypto.PublicKey { return nil }

func (r rawSigner) Sign(_ io.Reader, data []byte, _ crypto.SignerOpts) ([]byte, error) {
	// The number follows the type covered, which is two bytes.
	data[2] = r.k.Algorithm.Number
	return append(r.k.Algorithm.oidPrefix(), r.k.sign(data)...), nil
}

// DS returns the DS record of digest type digest a delegating zone holds for
// key. The zone's signer is not the resolver, so it hashes with SHA-1 in a
// strict FIPS build too; the resolver's own code stays under the build's
// enforcement.
func DS(key *dns.DNSKEY, digest uint8) (ds *dns.DS) {
	fips140.WithoutEnforcement(func() { ds = key.ToDS(digest) })
	return ds
}

// RRs parses records in zone-file form, each with a full owner name.
func RRs(t testing.TB, records ...string) []dns.RR {
	t.Helper()
	out := make([]dns.RR, 0, len(records))
	for _, r := range records {
		rr, err := dns.NewRR(r)
		if err != nil {
			t.Fatalf("record %q: %v", r, err)
		}
		out = append(out, rr)
	}
	return out
}
