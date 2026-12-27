// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststrap

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

// EmbeddedBootstrapper implements Bootstrapper for in-process use.
// When the key management system is used as a library (embedded mode),
// the CA bundle is directly accessible without any network communication.
type EmbeddedBootstrapper struct {
	bundler BundleProvider
}

// NewEmbeddedBootstrapper creates a new embedded bootstrapper that
// retrieves the CA bundle directly from the provided BundleProvider.
func NewEmbeddedBootstrapper(bundler BundleProvider) (*EmbeddedBootstrapper, error) {
	if bundler == nil {
		return nil, ErrBundlerNil
	}
	return &EmbeddedBootstrapper{bundler: bundler}, nil
}

// FetchCABundle retrieves the CA bundle directly from the in-process
// BundleProvider. Optional filters for store type and key algorithm are
// applied locally after retrieval.
func (b *EmbeddedBootstrapper) FetchCABundle(ctx context.Context, req *CABundleRequest) (*CABundleResponse, error) {
	bundlePEM, err := b.bundler.CABundle()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFetchFailed, err)
	}

	// Parse individual certificates from PEM.
	certs, derCerts, err := parsePEMCertificates(bundlePEM)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PEM: %w", ErrFetchFailed, err)
	}

	// Apply filters if requested.
	if req != nil && (req.StoreType != "" || req.Algorithm != "") {
		bundlePEM, derCerts, err = filterCertificates(certs, derCerts, req)
		if err != nil {
			return nil, err
		}
	}

	return &CABundleResponse{
		BundlePEM:    bundlePEM,
		Certificates: derCerts,
		ContentType:  contentTypePEMCertChain,
	}, nil
}

// Close is a no-op for the embedded bootstrapper since no network
// resources are held.
func (b *EmbeddedBootstrapper) Close() error {
	return nil
}

// parsePEMCertificates parses all CERTIFICATE PEM blocks from the given data.
// Returns parsed x509.Certificate objects and their corresponding DER bytes.
func parsePEMCertificates(pemData []byte) ([]*x509.Certificate, [][]byte, error) {
	var certs []*x509.Certificate
	var derCerts [][]byte
	rest := pemData

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertificateType {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
		derCerts = append(derCerts, block.Bytes)
	}

	return certs, derCerts, nil
}

// storeTypeMatcher determines if a certificate matches a store type.
type storeTypeMatcher func(cert *x509.Certificate) bool

// storeTypeMatchers provides O(1) lookup for store type matching.
var storeTypeMatchers = map[string]storeTypeMatcher{
	storeTypeRoot: func(cert *x509.Certificate) bool {
		// Root certificates are self-signed CA certificates.
		return cert.IsCA && cert.CheckSignatureFrom(cert) == nil
	},
	storeTypeIntermediate: func(cert *x509.Certificate) bool {
		// Intermediate certificates are CA certificates that are not self-signed.
		return cert.IsCA && cert.CheckSignatureFrom(cert) != nil
	},
	storeTypeLeaf: func(cert *x509.Certificate) bool {
		return !cert.IsCA
	},
	storeTypeEndEntity: func(cert *x509.Certificate) bool {
		return !cert.IsCA
	},
}

// algorithms maps the lower-case name of each accepted key algorithm to its
// x509 value. Matching is case-insensitive.
var algorithms = map[string]x509.PublicKeyAlgorithm{
	strings.ToLower(algorithmRSA):     x509.RSA,
	strings.ToLower(algorithmECDSA):   x509.ECDSA,
	strings.ToLower(algorithmEd25519): x509.Ed25519,
	strings.ToLower(algorithmDSA):     x509.DSA,
	strings.ToLower(algorithmMLDSA):   x509.MLDSA,
}

// filterCertificates filters certificates by store type and algorithm,
// returning the filtered PEM bundle and DER certificates. A filter value it
// does not know is an *UnknownFilterError, not an empty result: a misspelt
// filter must not read as a server without certificates.
func filterCertificates(certs []*x509.Certificate, derCerts [][]byte, req *CABundleRequest) ([]byte, [][]byte, error) {
	storeType, storeTypeKnown := storeTypeMatchers[strings.ToLower(req.StoreType)]
	if req.StoreType != "" && !storeTypeKnown {
		return nil, nil, &UnknownFilterError{Filter: "store type", Value: req.StoreType}
	}
	algorithm, algorithmKnown := algorithms[strings.ToLower(req.Algorithm)]
	if req.Algorithm != "" && !algorithmKnown {
		return nil, nil, &UnknownFilterError{Filter: "algorithm", Value: req.Algorithm}
	}

	var filteredPEM []byte
	filteredDER := make([][]byte, 0, len(certs))
	for i, cert := range certs {
		if storeTypeKnown && !storeType(cert) {
			continue
		}
		if algorithmKnown && cert.PublicKeyAlgorithm != algorithm {
			continue
		}

		block := &pem.Block{
			Type:  pemCertificateType,
			Bytes: derCerts[i],
		}
		filteredPEM = append(filteredPEM, pem.EncodeToMemory(block)...)
		filteredDER = append(filteredDER, derCerts[i])
	}

	return filteredPEM, filteredDER, nil
}
