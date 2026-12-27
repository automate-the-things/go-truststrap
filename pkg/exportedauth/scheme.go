// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package exportedauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"sync"
)

// maxRSABits is the size of the largest RSA key that may sign or whose signature
// is checked. It bounds the work a peer can cause, as crypto/tls does.
const maxRSABits = 8192

// signatureContext is the context string of RFC 9261 section 5.2.2.
const signatureContext = "Exported Authenticator"

// classicalSchemes are the classical schemes of RFC 8446 section 4.2.3 that are
// valid in a TLS 1.3 CertificateVerify message and that Go implements. RSASSA-PKCS1-v1_5
// and SHA-1 are not among them (RFC 9261 section 5.2.2).
var classicalSchemes = []tls.SignatureScheme{
	tls.ECDSAWithP256AndSHA256,
	tls.ECDSAWithP384AndSHA384,
	tls.ECDSAWithP521AndSHA512,
	tls.Ed25519,
	tls.PSSWithSHA256,
	tls.PSSWithSHA384,
	tls.PSSWithSHA512,
}

// mldsaSchemes are the three pure ML-DSA schemes.
var mldsaSchemes = []tls.SignatureScheme{tls.MLDSA44, tls.MLDSA65, tls.MLDSA87}

// mldsaAvailable reports whether crypto/mldsa works in this build. It does not
// under the Go Cryptographic Module v1.0.0, whose functions return an error.
var mldsaAvailable = sync.OnceValue(func() bool {
	params := mldsa.MLDSA44()
	_, err := mldsa.NewPublicKey(params, make([]byte, params.PublicKeySize()))
	return err == nil
})

// SupportedSchemes returns the signature schemes that this build can make and
// check. It is what a Config may hold, not a recommendation. The ML-DSA schemes
// are missing in a build with the Go Cryptographic Module v1.0.0, which has no
// ML-DSA. The caller owns the slice.
func SupportedSchemes() []tls.SignatureScheme {
	var schemes []tls.SignatureScheme
	if mldsaAvailable() {
		schemes = append(schemes, mldsaSchemes...)
	}
	return append(schemes, classicalSchemes...)
}

// schemeSupported reports whether scheme is one of SupportedSchemes.
func schemeSupported(scheme tls.SignatureScheme) bool {
	for _, supported := range SupportedSchemes() {
		if scheme == supported {
			return true
		}
	}
	return false
}

// signedContent returns the input of the signature of RFC 9261 section 5.2.2: 64
// octets 0x20, the context string, one zero octet and the hashed transcript.
func signedContent(transcript []byte) []byte {
	content := make([]byte, 0, 64+len(signatureContext)+1+len(transcript))
	for range 64 {
		content = append(content, 0x20)
	}
	content = append(content, signatureContext...)
	content = append(content, 0)
	return append(content, transcript...)
}

// schemeHash returns the hash of scheme, or zero for a scheme that signs the
// message itself.
func schemeHash(scheme tls.SignatureScheme) crypto.Hash {
	switch scheme {
	case tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256:
		return crypto.SHA256
	case tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA384:
		return crypto.SHA384
	case tls.ECDSAWithP521AndSHA512, tls.PSSWithSHA512:
		return crypto.SHA512
	default:
		return 0
	}
}

// schemeFitsKey reports whether scheme can be used with pub. As RFC 8446 section
// 4.2.3 requires, an ECDSA scheme fits the keys of its own curve only.
func schemeFitsKey(scheme tls.SignatureScheme, pub crypto.PublicKey) bool {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		switch scheme {
		case tls.ECDSAWithP256AndSHA256:
			return key.Curve == elliptic.P256()
		case tls.ECDSAWithP384AndSHA384:
			return key.Curve == elliptic.P384()
		case tls.ECDSAWithP521AndSHA512:
			return key.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		return scheme == tls.Ed25519
	case *rsa.PublicKey:
		switch scheme {
		case tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
			// RFC 8017 section 9.1.1: the encoded message holds the hash, a
			// salt of the same length and two more octets.
			return key.N.BitLen() <= maxRSABits && key.Size() >= 2*schemeHash(scheme).Size()+2
		}
	case *mldsa.PublicKey:
		switch scheme {
		case tls.MLDSA44:
			return key.Parameters() == mldsa.MLDSA44()
		case tls.MLDSA65:
			return key.Parameters() == mldsa.MLDSA65()
		case tls.MLDSA87:
			return key.Parameters() == mldsa.MLDSA87()
		}
	}
	return false
}

// sign signs content with scheme (RFC 8446 section 4.4.3).
func sign(signer crypto.Signer, scheme tls.SignatureScheme, content []byte) ([]byte, error) {
	hash := schemeHash(scheme)
	var opts crypto.SignerOpts = hash
	switch scheme {
	case tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
		// RFC 8446 section 4.2.3: the salt is as long as the hash.
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
	}
	// With a zero hash, SignMessage gives the content itself to the signer. For
	// ML-DSA that is the pure variant with an empty context.
	signature, err := crypto.SignMessage(signer, rand.Reader, content, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSigningFailed, err)
	}
	return signature, nil
}

// verifySignature checks signature over content (RFC 8446 section 4.4.3).
func verifySignature(pub crypto.PublicKey, scheme tls.SignatureScheme, content, signature []byte) error {
	if !schemeFitsKey(scheme, pub) {
		return fmt.Errorf("%w: %v does not fit the key of the certificate", ErrInvalidSignature, scheme)
	}
	digest := content
	hash := schemeHash(scheme)
	if hash != 0 {
		h := hash.New()
		h.Write(content)
		digest = h.Sum(nil)
	}
	valid := false
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(key, digest, signature)
	case ed25519.PublicKey:
		valid = ed25519.Verify(key, content, signature)
	case *rsa.PublicKey:
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
		valid = rsa.VerifyPSS(key, hash, digest, signature, opts) == nil
	case *mldsa.PublicKey:
		valid = mldsa.Verify(key, content, signature, nil) == nil
	}
	if !valid {
		return ErrInvalidSignature
	}
	return nil
}
