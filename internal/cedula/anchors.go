package cedula

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Anchors are the two certificate authorities a cédula has to chain to.
type Anchors struct {
	// Root is the Autoridad Certificadora Raíz Nacional (ACRN).
	Root *x509.Certificate
	// Issuer is the authority of the Ministerio del Interior that signs the
	// cédula certificates and their revocation list.
	Issuer *x509.Certificate
}

// AnchorFile names a certificate file, DER or PEM, and the SHA-256
// fingerprint it must have.
type AnchorFile struct {
	Path        string
	Fingerprint string // hex, with or without ":" between bytes
}

// LoadAnchors reads the two authority certificates from disk and checks each
// against its pinned fingerprint. They are never downloaded: what the server
// trusts is decided by whoever configures it, not by the network.
func LoadAnchors(root, issuer AnchorFile) (Anchors, error) {
	r, err := loadAnchor(root)
	if err != nil {
		return Anchors{}, fmt.Errorf("cedula: root certificate: %w", err)
	}
	i, err := loadAnchor(issuer)
	if err != nil {
		return Anchors{}, fmt.Errorf("cedula: issuer certificate: %w", err)
	}
	a := Anchors{Root: r, Issuer: i}
	return a, a.check()
}

func (a Anchors) check() error {
	if a.Root == nil || a.Issuer == nil {
		return errors.New("cedula: both the root and the issuer certificate are required")
	}
	if !a.Root.IsCA || !a.Issuer.IsCA {
		return errors.New("cedula: the root and the issuer must be CA certificates")
	}
	if !bytes.Equal(a.Root.RawSubject, a.Root.RawIssuer) {
		return errors.New("cedula: the root certificate is not self signed")
	}
	if err := a.Root.CheckSignatureFrom(a.Root); err != nil {
		return fmt.Errorf("cedula: the root certificate is not self signed: %w", err)
	}
	if err := a.Issuer.CheckSignatureFrom(a.Root); err != nil {
		return fmt.Errorf("cedula: the issuer certificate is not signed by the root: %w", err)
	}
	return nil
}

func loadAnchor(f AnchorFile) (*x509.Certificate, error) {
	want, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(f.Fingerprint), ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("the fingerprint must be a SHA-256 in hex")
	}
	b, err := os.ReadFile(filepath.Clean(f.Path)) // #nosec G304 -- the operator's configuration names the file
	if err != nil {
		return nil, err
	}
	if block, rest := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("the file must hold exactly one certificate")
		}
		b = block.Bytes
	}
	cert, err := x509.ParseCertificate(b)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(cert.Raw)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return nil, fmt.Errorf("its SHA-256 is %x, not the configured fingerprint", got)
	}
	return cert, nil
}
