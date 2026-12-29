package cedula

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"time"
)

// maxCertificate bounds what is parsed. A cédula certificate is about 2 KiB.
const maxCertificate = 8 << 10

// minRSABits is the smallest holder key accepted. The cédula uses RSA 2048.
const minRSABits = 2048

// document is the serialNumber of a certificate issued on an identity card:
// "DNI" and the number without dots or dash, as in DNI11111111 (UCE,
// Política de Certificación de Persona Física, section 3.1.1.1). Certificates
// issued on a passport start with "PSP" and are refused.
var document = regexp.MustCompile(`\ADNI([0-9]{6,8})\z`)

// Revocation answers whether a certificate serial is on the current
// revocation list. It returns an error when there is no current list, and the
// caller then refuses the card.
type Revocation interface {
	Revoked(serial *big.Int, now time.Time) (bool, error)
}

// verifier checks a signed message against the anchors and the revocation
// list. It keeps nothing.
type verifier struct {
	anchors    Anchors
	revocation Revocation
}

// verify returns the holder's document number. The checks run in the order of
// the voter authentication design and stop at the first failure: signature,
// chain, validity, revocation, key usage and document number.
func (v verifier) verify(message, der, signature []byte, now time.Time) (string, error) {
	if len(der) > maxCertificate {
		return "", fmt.Errorf("%w: certificate too large", ErrRejected)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("%w: unreadable certificate", ErrRejected)
	}

	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < minRSABits {
		return "", fmt.Errorf("%w: unexpected key", ErrRejected)
	}
	digest := sha256.Sum256(message)
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return "", fmt.Errorf("%w: the signature does not match the certificate", ErrRejected)
	}

	if refused := v.chain(cert, now); refused != nil {
		return "", refused
	}

	revoked, err := v.revocation.Revoked(cert.SerialNumber, now)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if revoked {
		return "", ErrRevoked
	}

	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "", fmt.Errorf("%w: the certificate is not for authentication", ErrRejected)
	}

	m := document.FindStringSubmatch(cert.Subject.SerialNumber)
	if m == nil {
		return "", fmt.Errorf("%w: the certificate is not from a Uruguayan identity card", ErrRejected)
	}
	return m[1], nil
}

// chain requires exactly holder, pinned issuer and pinned root, all valid now.
// The errors of crypto/x509 are not passed on, so that nothing read from the
// card can end up in a log.
func (v verifier) chain(cert *x509.Certificate, now time.Time) error {
	if cert.IsCA {
		return fmt.Errorf("%w: a CA certificate cannot vote", ErrRejected)
	}
	roots := x509.NewCertPool()
	roots.AddCert(v.anchors.Root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(v.anchors.Issuer)
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		// Client authentication is required of the whole chain, as for
		// crypto/x509 on the server side of a TLS client certificate.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return fmt.Errorf("%w: the certificate is expired or not yet valid", ErrRejected)
		}
		return fmt.Errorf("%w: the certificate does not chain to the national root", ErrRejected)
	}
	for _, c := range chains {
		if len(c) == 3 && c[1].Equal(v.anchors.Issuer) && c[2].Equal(v.anchors.Root) {
			return nil
		}
	}
	return fmt.Errorf("%w: the certificate was not issued by the Ministerio del Interior authority", ErrRejected)
}
