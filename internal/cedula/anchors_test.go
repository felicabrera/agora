package cedula

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAnchors(t *testing.T) {
	p := newTestPKI(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	asPEM := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	fingerprint := func(c *x509.Certificate) string {
		sum := sha256.Sum256(c.Raw)
		return hex.EncodeToString(sum[:])
	}
	colons := func(s string) string {
		var parts []string
		for i := 0; i < len(s); i += 2 {
			parts = append(parts, s[i:i+2])
		}
		return strings.ToUpper(strings.Join(parts, ":"))
	}

	// DER and PEM, plain and openssl style fingerprints.
	root := AnchorFile{Path: write("root.cer", p.anchors.Root.Raw), Fingerprint: fingerprint(p.anchors.Root)}
	issuer := AnchorFile{Path: write("issuer.pem", asPEM(p.anchors.Issuer)), Fingerprint: colons(fingerprint(p.anchors.Issuer))}
	a, err := LoadAnchors(root, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Root.Equal(p.anchors.Root) || !a.Issuer.Equal(p.anchors.Issuer) {
		t.Fatal("loaded other certificates")
	}

	two := write("two.pem", append(asPEM(p.anchors.Issuer), asPEM(p.anchors.Root)...))
	for name, bad := range map[string]AnchorFile{
		"another certificate's fingerprint": {Path: issuer.Path, Fingerprint: root.Fingerprint},
		"short fingerprint":                 {Path: issuer.Path, Fingerprint: "abcd"},
		"no fingerprint":                    {Path: issuer.Path},
		"missing file":                      {Path: filepath.Join(dir, "none"), Fingerprint: issuer.Fingerprint},
		"two certificates":                  {Path: two, Fingerprint: fingerprint(p.anchors.Issuer)},
		"not a certificate":                 {Path: write("x", []byte("x")), Fingerprint: fmt.Sprintf("%x", sha256.Sum256([]byte("x")))},
	} {
		if _, err := LoadAnchors(root, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadAnchors(issuer, root); err == nil {
		t.Error("accepted the authorities swapped")
	}
}
