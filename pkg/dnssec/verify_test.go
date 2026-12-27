// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-truststrap/pkg/dnssec/dnssectest"
)

// algByName returns the table's row for an algorithm name.
func algByName(t testing.TB, name string) *sigAlgorithm {
	t.Helper()
	for i := range sigAlgorithms {
		if sigAlgorithms[i].name == name {
			return &sigAlgorithms[i]
		}
	}
	t.Fatalf("no algorithm %s in the table", name)
	return nil
}

// TestSigAlgorithmsTable pins the table to the numbers of docs/SPEC.md: every checked
// algorithm, and number 254 only with an object identifier.
func TestSigAlgorithmsTable(t *testing.T) {
	want := map[string]uint8{
		"RSA-SHA256": 8, "RSA-SHA512": 10, "ECDSA-P256": 13, "ECDSA-P384": 14,
		"Ed25519": 15, "Ed448": 16, "ML-DSA-44": 18,
		"ECDSA-P521": 254, "ML-DSA-65": 254, "ML-DSA-87": 254,
	}
	if len(sigAlgorithms) != len(want) {
		t.Fatalf("the table has %d rows, want %d", len(sigAlgorithms), len(want))
	}
	for _, a := range sigAlgorithms {
		if want[a.name] != a.number {
			t.Errorf("%s has number %d, want %d", a.name, a.number, want[a.name])
		}
		if (a.number == algPrivateOID) != (a.oid != nil) {
			t.Errorf("%s: an object identifier belongs to number 254 and only to it", a.name)
		}
	}
}

// TestVerifyRRSIGEveryCheckedAlgorithm checks a signature in every checked
// algorithm, and refuses one over changed data, by another key, or out of
// its validity period.
func TestVerifyRRSIGEveryCheckedAlgorithm(t *testing.T) {
	now := time.Now()
	for i := range sigAlgorithms {
		a := &sigAlgorithms[i]
		t.Run(a.name, func(t *testing.T) {
			k := newTestKey(t, "Example.", a)
			rrset := dnssectest.RRs(t, "WWW.example. 300 IN A 192.0.2.2", "www.example. 300 IN A 192.0.2.1")
			sig := k.Sign(rrset, now)
			if !a.fipsOnly && strictFIPS() {
				if err := verifyRRSIG(sig, k.DNSKEY, rrset, now); !errors.Is(err, errUncheckedAlgorithm) {
					t.Fatalf("under a strict FIPS build: got %v, want an unchecked algorithm", err)
				}
				return
			}
			if err := verifyRRSIG(sig, k.DNSKEY, rrset, now); err != nil {
				t.Fatalf("a good signature: %v", err)
			}
			// The order of the records and a duplicate do not change the signed data.
			again := append([]dns.RR{rrset[1], rrset[0]}, dns.Copy(rrset[0]))
			if err := verifyRRSIG(sig, k.DNSKEY, again, now); err != nil {
				t.Fatalf("the same set reordered: %v", err)
			}
			changed := dnssectest.RRs(t, "www.example. 300 IN A 192.0.2.1", "www.example. 300 IN A 192.0.2.3")
			if err := verifyRRSIG(sig, k.DNSKEY, changed, now); err == nil {
				t.Fatal("a signature over changed records verified")
			}
			other := newTestKey(t, "example.", a)
			forged := *sig
			forged.KeyTag = other.DNSKEY.KeyTag()
			if err := verifyRRSIG(&forged, other.DNSKEY, rrset, now); err == nil {
				t.Fatal("a signature verified under another key")
			}
			if err := verifyRRSIG(sig, k.DNSKEY, rrset, now.Add(2*time.Hour)); err == nil {
				t.Fatal("an expired signature verified")
			}
		})
	}
}

// TestSignedDataMatchesMiekg checks the signed data against miekg/dns's own
// signer and checker, for the numbers it has: a set with upper-case names in
// its RDATA, and a wildcard answer.
func TestSignedDataMatchesMiekg(t *testing.T) {
	now := time.Now()
	type signer struct {
		alg  uint8
		priv crypto.Signer
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for _, s := range []signer{
		{alg: dns.RSASHA256, priv: rsaKey}, {alg: dns.RSASHA512, priv: rsaKey},
		{alg: dns.ECDSAP256SHA256, priv: p256}, {alg: dns.ECDSAP384SHA384, priv: p384},
		{alg: dns.ED25519, priv: ed},
	} {
		t.Run(dns.AlgorithmToString[s.alg], func(t *testing.T) {
			key := &dns.DNSKEY{
				Hdr:   dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
				Flags: flagZoneKey, Protocol: protocolDNSSEC, Algorithm: s.alg,
			}
			key.PublicKey = publicKeyOf(t, s.priv)
			for _, tc := range []struct {
				name     string
				signed   []dns.RR
				answered []dns.RR
			}{
				{
					name:     "upper-case rdata",
					signed:   dnssectest.RRs(t, "example. 300 IN MX 10 MAIL.Example.", "example. 300 IN MX 20 mx2.EXAMPLE."),
					answered: dnssectest.RRs(t, "example. 300 IN MX 10 MAIL.Example.", "example. 300 IN MX 20 mx2.EXAMPLE."),
				},
				{
					name:     "wildcard",
					signed:   dnssectest.RRs(t, "*.example. 300 IN TXT \"w\""),
					answered: dnssectest.RRs(t, "a.b.example. 300 IN TXT \"w\""),
				},
			} {
				sig := &dns.RRSIG{
					Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
					KeyTag: key.KeyTag(), SignerName: key.Hdr.Name, Algorithm: s.alg,
				}
				if err := sig.Sign(s.priv, tc.signed); err != nil {
					t.Fatalf("%s: miekg sign: %v", tc.name, err)
				}
				sig.Hdr.Name = tc.answered[0].Header().Name
				if err := verifyRRSIG(sig, key, tc.answered, now); err != nil {
					t.Errorf("%s: a miekg signature did not verify: %v", tc.name, err)
				}
			}
			// And miekg checks a signature made over this package's signed data.
			rrset := dnssectest.RRs(t, "example. 300 IN NS NS1.Example.", "example. 300 IN NS ns2.example.")
			sig := &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: "example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
				TypeCovered: dns.TypeNS, Algorithm: s.alg, Labels: 1, OrigTtl: 300,
				Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
				KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
			}
			data, err := signedData(sig, rrset)
			if err != nil {
				t.Fatal(err)
			}
			sig.Signature = base64.StdEncoding.EncodeToString(signWith(t, s.priv, s.alg, data))
			if err := sig.Verify(key, rrset); err != nil {
				t.Errorf("miekg did not verify this package's signature: %v", err)
			}
		})
	}
}

// Signed data gives an answer expanded from the root's wildcard the owner "*.",
// the one it was signed with. miekg/dns does not sign that name.
func TestSignedDataOfTheRootsWildcard(t *testing.T) {
	sig := &dns.RRSIG{TypeCovered: dns.TypeA, Algorithm: dns.ED25519, OrigTtl: 300, SignerName: "."}
	signed, err := signedData(sig, dnssectest.RRs(t, "*. 300 IN A 192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	answered, err := signedData(sig, dnssectest.RRs(t, "a.example. 300 IN A 192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	// 18 bytes of signature fields and the signer's name, a root, come first.
	if owner := []byte{1, '*', 0}; !bytes.Equal(signed, answered) || !bytes.HasPrefix(signed[19:], owner) {
		t.Fatalf("signed data %x and %x, want both with owner *.", signed, answered)
	}
}

// publicKeyOf returns priv's public key in its DNSKEY form, base64.
func publicKeyOf(t testing.TB, priv crypto.Signer) string {
	t.Helper()
	var b []byte
	switch p := priv.Public().(type) {
	case *rsa.PublicKey:
		b = append([]byte{byte(len(big.NewInt(int64(p.E)).Bytes()))}, big.NewInt(int64(p.E)).Bytes()...)
		b = append(b, p.N.Bytes()...)
	case *ecdsa.PublicKey:
		u, err := p.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		b = u[1:]
	case ed25519.PublicKey:
		b = p
	default:
		t.Fatalf("no public key form for %T", priv)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// signWith signs data the way number alg does, in the DNSKEY signature form.
func signWith(t testing.TB, priv crypto.Signer, alg uint8, data []byte) []byte {
	t.Helper()
	h := map[uint8]crypto.Hash{
		dns.RSASHA256: crypto.SHA256, dns.RSASHA512: crypto.SHA512,
		dns.ECDSAP256SHA256: crypto.SHA256, dns.ECDSAP384SHA384: crypto.SHA384,
	}[alg]
	digest := data
	if h != 0 {
		d := h.New()
		d.Write(data)
		digest = d.Sum(nil)
	}
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	default:
		sig, err := priv.Sign(rand.Reader, digest, h)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

// TestUncheckedAlgorithmsNeverValidate checks that the forbidden numbers,
// numbers 17 and 23, and number 254 under an unknown object identifier are
// not checked, and that a good signature under one never validates.
func TestUncheckedAlgorithmsNeverValidate(t *testing.T) {
	for _, n := range []uint8{1, 3, 5, 6, 7, 12, 17, 23, 0, 2, 253} {
		if _, _, err := keyAlgorithm(n, make([]byte, 64)); !errors.Is(err, errUncheckedAlgorithm) {
			t.Errorf("number %d: got %v, want an unchecked algorithm", n, err)
		}
	}
	unknown := append(oidPrefix([]int{1, 2, 3, 4}), make([]byte, 32)...)
	if _, _, err := keyAlgorithm(algPrivateOID, unknown); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("number 254 under an unknown identifier: got %v", err)
	}
	if _, _, err := keyAlgorithm(algPrivateOID, []byte{40, 6}); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("number 254 with a truncated identifier: got %v", err)
	}

	// RSA with SHA-1 (number 5), signed and checkable by miekg/dns.
	now := time.Now()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: flagZoneKey, Protocol: protocolDNSSEC, Algorithm: dns.RSASHA1,
	}
	key.PublicKey = publicKeyOf(t, k)
	rrset := dnssectest.RRs(t, "www.example. 300 IN A 192.0.2.1")
	sig := &dns.RRSIG{
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
		KeyTag: key.KeyTag(), SignerName: "example.", Algorithm: dns.RSASHA1,
	}
	// A strict FIPS build signs nothing with SHA-1; the zone's signer does.
	fips140.WithoutEnforcement(func() {
		if err := sig.Sign(k, rrset); err != nil {
			t.Fatal(err)
		}
		if err := sig.Verify(key, rrset); err != nil {
			t.Fatalf("miekg does not check the number-5 signature, so the test proves nothing: %v", err)
		}
	})
	if err := verifyRRSIG(sig, key, rrset, now); !errors.Is(err, errUncheckedAlgorithm) {
		t.Fatalf("a number-5 signature: got %v, want an unchecked algorithm", err)
	}
}

// TestStrictFIPSDoesNotCheckEd448 checks that a strict FIPS build reads
// number 16 as unchecked and still checks the others.
func TestStrictFIPSDoesNotCheckEd448(t *testing.T) {
	now := time.Now()
	ed448Key := newTestKey(t, "example.", algByName(t, "Ed448"))
	ed25519Key := newTestKey(t, "example.", algByName(t, "Ed25519"))
	rrset := dnssectest.RRs(t, "www.example. 300 IN A 192.0.2.1")
	sig448 := ed448Key.Sign(rrset, now)
	sig25519 := ed25519Key.Sign(rrset, now)

	saved := strictFIPS
	t.Cleanup(func() { strictFIPS = saved })
	strictFIPS = func() bool { return true }
	if err := verifyRRSIG(sig448, ed448Key.DNSKEY, rrset, now); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("Ed448 under a strict FIPS build: got %v, want an unchecked algorithm", err)
	}
	if err := verifyRRSIG(sig25519, ed25519Key.DNSKEY, rrset, now); err != nil {
		t.Errorf("Ed25519 under a strict FIPS build: %v", err)
	}
}

// TestMalformedKeysNeverVerify refuses keys whose bytes are not a key of
// their algorithm, and RSA keys of a size the resolver does not check.
func TestMalformedKeysNeverVerify(t *testing.T) {
	rsaKey := func(exp []byte, bits int) []byte {
		mod := make([]byte, bits/8)
		mod[0], mod[len(mod)-1] = 0x80, 1
		return append(append([]byte{byte(len(exp))}, exp...), mod...)
	}
	e := []byte{1, 0, 1}
	for _, bits := range []int{minRSABits, maxRSABits} {
		if _, err := parseRSAKey(rsaKey(e, bits)); err != nil {
			t.Errorf("an RSA key of %d bits: %v", bits, err)
		}
	}
	long := append([]byte{0, 0, 3}, rsaKey(e, 2048)[1:]...)
	if k, err := parseRSAKey(long); err != nil || k.E != 65537 {
		t.Errorf("an RSA key with a three-byte exponent length: %v, %v", k, err)
	}
	for what, key := range map[string][]byte{
		"empty":                    {},
		"a cut exponent length":    {0, 1},
		"no exponent":              append([]byte{0, 0, 0}, e...),
		"an exponent of 5 bytes":   rsaKey([]byte{1, 0, 0, 0, 1}, 2048),
		"no modulus":               append([]byte{3}, e...),
		"a leading zero":           rsaKey([]byte{0, 3}, 2048),
		"a modulus below the size": rsaKey(e, minRSABits-8),
		"a modulus above the size": rsaKey(e, maxRSABits+8),
	} {
		if _, err := parseRSAKey(key); err == nil {
			t.Errorf("an RSA key with %s was read", what)
		}
	}
	for i := range sigAlgorithms {
		a := &sigAlgorithms[i]
		for _, n := range []int{0, 1, 64, 96, 132} {
			if err := a.verify(make([]byte, n), []byte("data"), make([]byte, n)); err == nil {
				t.Errorf("%s: a key of %d zero bytes verified", a.name, n)
			}
		}
	}
}

// TestPrivateOIDSignatureMustCarryTheKeysIdentifier refuses a number-254
// signature led by another algorithm's identifier, or by none.
func TestPrivateOIDSignatureMustCarryTheKeysIdentifier(t *testing.T) {
	now := time.Now()
	k := newTestKey(t, "example.", algByName(t, "ML-DSA-65"))
	rrset := dnssectest.RRs(t, "www.example. 300 IN A 192.0.2.1")
	sig := k.Sign(rrset, now)
	raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
	body := raw[len(oidPrefix(oidMLDSA65)):]
	for name, s := range map[string][]byte{
		"ML-DSA-87's identifier": append(oidPrefix(oidMLDSA87), body...),
		"no identifier":          body,
	} {
		bad := *sig
		bad.Signature = base64.StdEncoding.EncodeToString(s)
		if err := verifyRRSIG(&bad, k.DNSKEY, rrset, now); err == nil {
			t.Errorf("a signature led by %s verified", name)
		}
	}
}

// TestVerifyRRSIGRefusesKeysThatMayNotSign refuses a key without the zone
// flag, a revoked key, and a key of the wrong protocol.
func TestVerifyRRSIGRefusesKeysThatMayNotSign(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*dns.DNSKEY){
		"not a zone key": func(k *dns.DNSKEY) { k.Flags = 0 },
		"revoked":        func(k *dns.DNSKEY) { k.Flags |= flagRevoked },
		"protocol 2":     func(k *dns.DNSKEY) { k.Protocol = 2 },
	} {
		k := newTestKey(t, "example.", algByName(t, "Ed25519"))
		change(k.DNSKEY)
		rrset := dnssectest.RRs(t, "www.example. 300 IN A 192.0.2.1")
		sig := k.Sign(rrset, now)
		if err := verifyRRSIG(sig, k.DNSKEY, rrset, now); err == nil {
			t.Errorf("%s: the signature verified", name)
		}
	}
}

// TestDSMatches follows a DS record of SHA-256 or SHA-384 that names the key,
// and no SHA-1 one.
func TestDSMatches(t *testing.T) {
	k := newTestKey(t, "sub.example.", algByName(t, "ECDSA-P256"))
	for _, dt := range []uint8{dns.SHA256, dns.SHA384} {
		if ds := k.DNSKEY.ToDS(dt); !dsMatches(ds, k.DNSKEY) {
			t.Errorf("digest type %d: the key's own DS record does not match", dt)
		}
	}
	if ds := dnssectest.DS(k.DNSKEY, dns.SHA1); dsMatches(ds, k.DNSKEY) {
		t.Error("a SHA-1 DS record is followed")
	}
	ds := k.DNSKEY.ToDS(dns.SHA256)
	flip := "0"
	if ds.Digest[len(ds.Digest)-1] == '0' {
		flip = "1"
	}
	ds.Digest = ds.Digest[:len(ds.Digest)-1] + flip
	if dsMatches(ds, k.DNSKEY) {
		t.Error("a DS record with another digest matches")
	}
	other := newTestKey(t, "sub.example.", algByName(t, "ECDSA-P256"))
	if dsMatches(other.DNSKEY.ToDS(dns.SHA256), k.DNSKEY) {
		t.Error("another key's DS record matches")
	}
}
