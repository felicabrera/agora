package cedula

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"
)

// testNow is the clock of every test, inside the validity of the test PKI.
var testNow = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

const testElection = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"

var (
	keyOnce                    sync.Once
	rootKey, issuerKey, holder *rsa.PrivateKey
)

func testKeys(t *testing.T) {
	t.Helper()
	keyOnce.Do(func() {
		for _, k := range []**rsa.PrivateKey{&rootKey, &issuerKey, &holder} {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			*k = key
		}
	})
}

// testPKI mimics the three levels of the real one: national root, ministry
// authority and holder certificate, with a throwaway key for each.
type testPKI struct {
	anchors Anchors
}

func makeCert(t *testing.T, tmpl, parent *x509.Certificate, pub *rsa.PublicKey, signer *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func authority(name string, serial int64) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             testNow.AddDate(-5, 0, 0),
		NotAfter:              testNow.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	testKeys(t)
	rootTmpl := authority("Test ACRN", 1)
	root := makeCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	issuer := makeCert(t, authority("Test Ministerio", 2), root, &issuerKey.PublicKey, rootKey)
	return testPKI{anchors: Anchors{Root: root, Issuer: issuer}}
}

func holderTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1000),
		Subject:      pkix.Name{CommonName: "Persona de Prueba", SerialNumber: "DNI00000000"},
		NotBefore:    testNow.AddDate(-1, 0, 0),
		NotAfter:     testNow.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection},
	}
}

// card returns a holder certificate, DER, after the change to the template.
func (p testPKI) card(t *testing.T, change func(*x509.Certificate)) []byte {
	t.Helper()
	tmpl := holderTemplate()
	if change != nil {
		change(tmpl)
	}
	return makeCert(t, tmpl, p.anchors.Issuer, &holder.PublicKey, issuerKey).Raw
}

// sign does what the card does with the challenge.
func sign(t *testing.T, key *rsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// fakeRevocation is a list with the given revoked serials, or no list at all.
type fakeRevocation struct {
	revoked map[int64]bool
	err     error
}

func (f *fakeRevocation) Revoked(serial *big.Int, _ time.Time) (bool, error) {
	return f.revoked[serial.Int64()], f.err
}
