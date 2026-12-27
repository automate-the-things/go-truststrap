// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

const (
	// maxTLSKeyFileSize bounds the TLS key file. It fits an RSA-8192 key.
	maxTLSKeyFileSize = 8 << 10

	// certFileMode is the permission mask for a generated certificate file.
	certFileMode os.FileMode = 0644

	flagClientCert = "client-cert"
	flagClientKey  = "client-key"

	pemTypePrivateKey  = "PRIVATE KEY"
	pemTypeCertificate = "CERTIFICATE"

	// selfSignedLifetime is the validity of a generated certificate. A pinning
	// client checks the key and not the dates.
	selfSignedLifetime = 10 * 365 * 24 * time.Hour
)

// tlsKey is a TLS private key of this process. The stored PKCS#8 bytes are in
// locked memory. The standard library signs with a parsed key, so each signature
// makes one in ordinary memory, which the garbage collector frees and nothing
// wipes. Loading or generating the key makes one too.
type tlsKey struct {
	der    enclave.ByteAccess
	public crypto.PublicKey
}

var _ crypto.Signer = (*tlsKey)(nil)

// newTLSKey moves der into locked memory. It wipes der in every case.
func newTLSKey(der []byte) (*tlsKey, error) {
	const op = "newTLSKey"
	defer enclave.Wipe(der)

	signer, err := parseSigner(der)
	if err != nil {
		return nil, err
	}
	buf, err := lockedBuffer(op, len(der))
	if err != nil {
		return nil, err
	}
	if err := buf.WithBytes(func(b []byte) error { copy(b, der); return nil }); err != nil {
		return nil, commandWrap(op, ErrKeyOperation, errors.Join(err, buf.Destroy()))
	}
	return &tlsKey{der: buf, public: signer.Public()}, nil
}

// parseSigner parses a PKCS#8 private key.
func parseSigner(der []byte) (crypto.Signer, error) {
	const op = "parseSigner"
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, commandWrap(op, ErrKeyFileMalformed, err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, commandFailure(op, ErrKeyFileMalformed, "the key cannot sign")
	}
	return signer, nil
}

// Public returns the public key.
func (k *tlsKey) Public() crypto.PublicKey { return k.public }

// Sign parses the key from locked memory and signs digest with the parsed copy,
// which is in ordinary memory.
func (k *tlsKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	err = k.der.WithBytes(func(der []byte) error {
		signer, parseErr := parseSigner(der)
		if parseErr != nil {
			return parseErr
		}
		signature, parseErr = signer.Sign(random, digest, opts)
		return parseErr
	})
	if err != nil {
		return nil, commandWrap("tlsKey.Sign", ErrKeyOperation, err)
	}
	return signature, nil
}

// Destroy wipes and releases the locked memory.
func (k *tlsKey) Destroy() {
	if err := k.der.Destroy(); err != nil {
		slog.Error("releasing the TLS key failed", "error", err)
	}
}

// serverIdentity is the certificate of the server and its key, which may not be
// on disk under their names yet. The holder must Destroy the key, and call
// publish or unlock.
type serverIdentity struct {
	cert tls.Certificate // its PrivateKey is key
	key  *tlsKey

	// complete gives the files their names. It is nil when they have them. A
	// failure leaves no file that was not there before.
	complete func() error

	// unlock lets other starts on the same files go on. It is held until the
	// files have their names, and may be called more than once.
	unlock func()
}

// publish gives the files their names, if they do not have them, and unlocks.
func (id *serverIdentity) publish() error {
	defer id.unlock()
	if id.complete == nil {
		return nil
	}
	return id.complete()
}

// prepareIdentity loads the server's certificate and key. If neither file
// exists, it makes a P-256 key and a self-signed certificate. If only one
// exists, it is an error: a new key would change the pin the clients hold. The
// one exception is a key whose certificate an interrupted first start left
// staged: that identity is used.
//
// It writes nothing. The caller calls publish once nothing else can keep the
// server from starting.
//
// An identity that needs publish holds the lock of the key's directory. Without
// it, another start could take the files of this one for an interrupted start
// and complete them, while this one still removes them if it fails.
func prepareIdentity(ctx context.Context, certFile, keyFile string) (*serverIdentity, error) {
	unlock, lockErr := lockDir(ctx, filepath.Dir(keyFile))
	if errors.Is(lockErr, ErrIdentityBusy) {
		return nil, lockErr
	}
	if lockErr != nil {
		unlock = func() {}
	}
	id, err := findIdentity(certFile, keyFile, lockErr)
	if err != nil {
		unlock()
		return nil, err
	}
	id.unlock = unlock
	if id.complete == nil {
		unlock()
	}
	return id, nil
}

// findIdentity is prepareIdentity without the lock. With lockErr the lock could
// not be taken: a certificate and key that are there are still used, for example
// from a directory this process may not read, but nothing is made or completed.
func findIdentity(certFile, keyFile string, lockErr error) (*serverIdentity, error) {
	const op = "prepareIdentity"
	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	if errors.Is(certErr, os.ErrNotExist) {
		if errors.Is(keyErr, os.ErrNotExist) {
			if lockErr != nil {
				return nil, commandWrapDetail("generateIdentity", ErrKeyGeneration, keyFile, lockErr)
			}
			return generateIdentity(certFile, keyFile)
		}
		if lockErr != nil {
			return nil, commandWrapDetail(op, ErrCertificateLoad, certFile, errors.Join(certErr, lockErr))
		}
		id, err := interruptedIdentity(certFile, keyFile)
		if err != nil {
			return nil, commandWrapDetail(op, ErrCertificateLoad, certFile, err)
		}
		if id != nil {
			return id, nil
		}
	}
	cert, key, err := loadIdentity(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &serverIdentity{cert: cert, key: key}, nil
}

// stagedCertPrefix is the start of the name a new certificate is staged under,
// in the directory of certFile.
func stagedCertPrefix(certFile string) string {
	return "." + filepath.Base(certFile) + ".pending-"
}

// interruptedIdentity returns the key in keyFile with its staged certificate, or
// nil if there is none. A first start that was killed between its two files
// leaves one. Publishing it completes that start. The caller holds the lock, so no
// other start is between its two files.
func interruptedIdentity(certFile, keyFile string) (*serverIdentity, error) {
	dir := filepath.Dir(certFile)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), stagedCertPrefix(certFile)) {
			continue
		}
		staged := filepath.Join(dir, entry.Name())
		cert, key, err := loadIdentity(staged, keyFile)
		if err != nil {
			slog.Debug("staged certificate is not used", "path", staged, "error", err)
			continue
		}
		return &serverIdentity{cert: cert, key: key, complete: func() error {
			if err := publishStagedCert(staged, certFile); err != nil {
				return commandWrapDetail("interruptedIdentity", ErrCertificateLoad, certFile, err)
			}
			slog.Info("completed the first start that was interrupted", "key", keyFile, "certificate", certFile)
			return nil
		}}, nil
	}
	return nil, nil
}

// publishStagedCert gives a staged certificate its name on disk. After a failure
// it is staged again, or it has its name.
func publishStagedCert(staged, certFile string) error {
	if err := publishFile(staged, certFile); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(certFile)); err != nil {
		return errors.Join(err, unpublish(staged, certFile))
	}
	removeStaged(staged)
	return nil
}

// unpublish turns the published file path back into the staged one. The staged
// name may still be there as a second link to the same file, and a rename onto
// that would do nothing.
func unpublish(staged, path string) error {
	removeStaged(staged)
	return os.Rename(path, staged)
}

// loadIdentity reads a certificate chain and the key of its first certificate.
// The caller must Destroy the key.
func loadIdentity(certFile, keyFile string) (tls.Certificate, *tlsKey, error) {
	const op = "loadIdentity"

	chain, err := readCertificateFile(certFile)
	if err != nil {
		return tls.Certificate{}, nil, commandWrapDetail(op, ErrCertificateLoad, certFile, err)
	}
	key, err := readTLSKeyFile(keyFile)
	if err != nil {
		return tls.Certificate{}, nil, commandWrapDetail(op, ErrKeyLoad, keyFile, err)
	}
	public, ok := key.public.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(chain[0].PublicKey) {
		key.Destroy()
		return tls.Certificate{}, nil, commandFailure(op, ErrCertificateLoad, certFile+" does not hold the key of "+keyFile)
	}
	slog.Debug("loaded TLS key", "path", keyFile)
	return identity(chain, key), key, nil
}

func identity(chain []*x509.Certificate, key *tlsKey) tls.Certificate {
	cert := tls.Certificate{PrivateKey: key, Leaf: chain[0]}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return cert
}

// generateIdentity makes a key and its self-signed certificate. Publishing
// writes them.
func generateIdentity(certFile, keyFile string) (*serverIdentity, error) {
	const op = "generateIdentity"

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, commandWrap(op, ErrKeyGeneration, err)
	}
	cert, err := selfSign(private)
	if err != nil {
		return nil, commandWrap(op, ErrKeyGeneration, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, commandWrap(op, ErrKeyGeneration, err)
	}
	key, err := newTLSKey(der)
	if err != nil {
		return nil, commandWrap(op, ErrKeyGeneration, err)
	}
	return &serverIdentity{cert: identity([]*x509.Certificate{cert}, key), key: key, complete: func() error {
		if err := writeIdentity(certFile, keyFile, cert, key); err != nil {
			return commandWrapDetail(op, ErrKeyGeneration, "writing "+keyFile+" and "+certFile, err)
		}
		slog.Info("TLS key and self-signed certificate written", "key", keyFile, "certificate", certFile)
		return nil
	}}, nil
}

// writeIdentity writes a new certificate and its key, both or neither. Both are
// staged before the first one gets its name. A failure takes back what this
// call published, so the start can be repeated, and a file that was there
// before is neither replaced nor removed.
//
// A process that is killed between the two names leaves the key and the staged
// certificate, which interruptedIdentity puts together. The caller holds the
// lock, so nobody has loaded a file that this call takes back.
func writeIdentity(certFile, keyFile string, cert *x509.Certificate, key *tlsKey) (err error) {
	certDir, keyDir := filepath.Dir(certFile), filepath.Dir(keyFile)

	encoded := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: cert.Raw})
	stagedCert, err := stageFile(certDir, stagedCertPrefix(certFile)+"*", encoded, certFileMode)
	if err != nil {
		return err
	}
	keepStagedCert := false
	defer func() {
		if !keepStagedCert {
			removeStaged(stagedCert)
		}
	}()
	stagedKey, err := stageTLSKey(keyDir, key)
	if err != nil {
		return err
	}
	defer removeStaged(stagedKey)

	// The staged certificate is on disk before the key has its name, and the
	// key has it on disk before the certificate does.
	if err := syncDir(certDir); err != nil {
		return err
	}
	if err := publishFile(stagedKey, keyFile); err != nil {
		return err
	}
	err = syncDir(keyDir)
	if err == nil {
		err = publishFile(stagedCert, certFile)
	}
	if err == nil {
		if err = syncDir(certDir); err == nil {
			return nil
		}
		if undoErr := unpublish(stagedCert, certFile); undoErr != nil {
			// Both files stay, and the next start loads them.
			return errors.Join(err, undoErr)
		}
	}
	if removeErr := os.Remove(keyFile); removeErr != nil {
		// The key stays, so the next start needs the staged certificate.
		keepStagedCert = true
		err = errors.Join(err, removeErr)
	}
	return err
}

// removeStaged removes a staged file, which may be gone already. A failure is
// logged and not returned: the identity does not depend on it.
func removeStaged(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("a temporary file could not be removed", "path", path, "error", err)
	}
}

func selfSign(key crypto.Signer) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "truststrap bootstrap server"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(selfSignedLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// readCertificateFile reads a PEM certificate chain, the server's own
// certificate first. A file with a PEM block that is cut off is an error.
func readCertificateFile(path string) ([]*x509.Certificate, error) {
	const op = "readCertificateFile"
	data, err := os.ReadFile(path) //#nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	if err := spkipin.CheckPEM(data); err != nil {
		return nil, commandWrap(op, ErrInvalidInput, err)
	}
	var chain []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != pemTypeCertificate {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, commandWrap(op, ErrInvalidInput, err)
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 {
		return nil, commandFailure(op, ErrInvalidInput, "no PEM certificate in the file")
	}
	return chain, nil
}

// readTLSKeyFile reads a PEM PKCS#8 private key through locked memory. A
// missing file is an error that wraps os.ErrNotExist. A file with a PEM block
// that is cut off, or with a second key, is an error too. Certificates may follow the key.
func readTLSKeyFile(path string) (key *tlsKey, err error) {
	const op = "readTLSKeyFile"

	f, err := os.Open(path) //#nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf, err := lockedBuffer(op, maxTLSKeyFileSize)
	if err != nil {
		return nil, err
	}
	defer func() {
		if destroyErr := buf.Destroy(); destroyErr != nil {
			if key != nil {
				key.Destroy()
				key = nil
			}
			err = errors.Join(err, destroyErr)
		}
	}()

	err = buf.WithBytes(func(b []byte) error {
		n, readErr := io.ReadFull(f, b)
		switch {
		case readErr == nil:
			return commandFailure(op, ErrKeyFileMalformed, sizeLimitDetail(path, maxTLSKeyFileSize-1))
		case errors.Is(readErr, io.EOF), errors.Is(readErr, io.ErrUnexpectedEOF):
			// The whole file is in the buffer.
		default:
			return readErr
		}
		if err := spkipin.CheckPEM(b[:n]); err != nil {
			return commandWrap(op, ErrKeyFileMalformed, err)
		}
		block, rest := pem.Decode(b[:n])
		if block == nil {
			return commandFailure(op, ErrKeyFileMalformed, "no PEM block in the file")
		}
		if block.Type != pemTypePrivateKey {
			enclave.Wipe(block.Bytes)
			return commandFailure(op, ErrKeyFileMalformed, "want a PKCS#8 \"PRIVATE KEY\" block")
		}
		for next, after := pem.Decode(rest); next != nil; next, after = pem.Decode(after) {
			enclave.Wipe(next.Bytes)
			if next.Type == pemTypePrivateKey {
				enclave.Wipe(block.Bytes)
				return commandFailure(op, ErrKeyFileMalformed, "more than one private key in the file")
			}
		}
		var keyErr error
		key, keyErr = newTLSKey(block.Bytes)
		return keyErr
	})
	return key, err
}

// stageTLSKey stages key in dir as PEM PKCS#8, encoded in locked memory, and
// returns the path of the file.
func stageTLSKey(dir string, key *tlsKey) (path string, err error) {
	buf, err := lockedBuffer("stageTLSKey", maxTLSKeyFileSize)
	if err != nil {
		return "", err
	}
	defer func() {
		if destroyErr := buf.Destroy(); destroyErr != nil {
			err = errors.Join(err, destroyErr)
			if path != "" {
				removeStaged(path)
			}
		}
	}()

	err = buf.WithBytes(func(b []byte) error {
		return key.der.WithBytes(func(der []byte) error {
			encoded := bytes.NewBuffer(b[:0])
			if err := pem.Encode(encoded, &pem.Block{Type: pemTypePrivateKey, Bytes: der}); err != nil {
				return err
			}
			var stageErr error
			path, stageErr = stageFile(dir, stagedKeyPattern, encoded.Bytes(), keyFileMode)
			return stageErr
		})
	})
	return path, err
}

// addClientIdentityFlags adds the flags of the two-sided form.
func addClientIdentityFlags(cmd *cobra.Command) {
	cmd.Flags().String(flagClientCert, "", "PEM certificate file of this client, for two-sided pinning")
	cmd.Flags().String(flagClientKey, "", "PEM PKCS#8 private key file of this client, for two-sided pinning")
}

// clientIdentityFlags returns the values of the two flags of the two-sided form.
// Both left out means the one-sided form. Otherwise both need a value: an empty
// one is a path that got lost, for example an unset variable, and not the wish
// to go without the client's identity.
func clientIdentityFlags(cmd *cobra.Command) (certFile, keyFile string, err error) {
	certFile, _ = cmd.Flags().GetString(flagClientCert)
	keyFile, _ = cmd.Flags().GetString(flagClientKey)
	given := cmd.Flags().Changed(flagClientCert) || cmd.Flags().Changed(flagClientKey)
	if given && (certFile == "" || keyFile == "") {
		return "", "", commandFailure("clientIdentityFlags", ErrInvalidInput,
			"--"+flagClientCert+" and --"+flagClientKey+" go together and need a value each; leave both out for one-sided pinning")
	}
	return certFile, keyFile, nil
}

// loadClientIdentity reads the client certificate of the two-sided form. Both
// paths empty means the one-sided form and gives nil. The caller must Destroy
// the key when it is not nil.
func loadClientIdentity(certFile, keyFile string) (*tls.Certificate, *tlsKey, error) {
	const op = "loadClientIdentity"
	if certFile == "" && keyFile == "" {
		return nil, nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, nil, commandFailure(op, ErrInvalidInput, "--client-cert and --client-key go together")
	}
	cert, key, err := loadIdentity(certFile, keyFile)
	if err != nil {
		return nil, nil, err
	}
	return &cert, key, nil
}

// pinOf returns the pin of a certificate's key.
func pinOf(cert tls.Certificate) string { return spkipin.ComputeSPKIPin(cert.Leaf) }
