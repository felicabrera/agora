package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/felicabrera/agora/internal/cedula"
	"github.com/felicabrera/agora/internal/config"
)

type noList struct{ err error }

func (n noList) Revoked(*big.Int, time.Time) (bool, error) { return false, n.err }

func testAnchors(t *testing.T) cedula.Anchors {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	authority := func(name string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	create := func(tmpl, parent *x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rootTmpl := authority("Test root", 1)
	root := create(rootTmpl, rootTmpl)
	return cedula.Anchors{Root: root, Issuer: create(authority("Test issuer", 2), root)}
}

func TestChallengeEndpoint(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	election := strings.Repeat("ab", 32)
	list := &noList{}
	service, err := cedula.NewService(testAnchors(t), list)
	if err != nil {
		t.Fatal(err)
	}

	do := func(h http.Handler, method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, target, http.NoBody))
		return w
	}
	on := routes(logger, service)
	path := "/v1/elections/" + election + "/cedula/challenge"

	w := do(on, http.MethodPost, path)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, headers %v", w.Code, w.Header())
	}
	var got challengeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got.Challenge, "AGORA-AUTH/v1\n") || !strings.Contains(got.Challenge, "election="+election+"\n") {
		t.Errorf("challenge %q", got.Challenge)
	}
	if len(got.Seal) != 32 {
		t.Errorf("seal of %d bytes", len(got.Seal))
	}
	if _, err := time.Parse(time.RFC3339, got.ExpiresAt); err != nil {
		t.Errorf("expires_at: %v", err)
	}

	if w := do(on, http.MethodPost, "/v1/elections/nope/cedula/challenge"); w.Code != http.StatusBadRequest {
		t.Errorf("malformed election: %d", w.Code)
	}
	if w := do(on, http.MethodGet, path); w.Code != http.StatusNotFound {
		t.Errorf("GET: %d", w.Code)
	}
	list.err = context.DeadlineExceeded
	if w := do(on, http.MethodPost, path); w.Code != http.StatusServiceUnavailable {
		t.Errorf("without a revocation list: %d", w.Code)
	}
	if w := do(routes(logger, nil), http.MethodPost, path); w.Code != http.StatusNotFound {
		t.Errorf("feature off: %d", w.Code)
	}
}

func TestStartCedula(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := startCedula(context.Background(), config.Cedula{}, logger)
	if s != nil || err != nil {
		t.Fatalf("not configured: %v, %v", s, err)
	}
	cfg := config.Cedula{
		RootFile: "none", RootFingerprint: strings.Repeat("0", 64),
		IssuerFile: "none", IssuerFingerprint: strings.Repeat("0", 64),
		CRLURL: "http://localhost/ca.crl",
	}
	if _, err := startCedula(context.Background(), cfg, logger); err == nil {
		t.Fatal("started with certificates it cannot read")
	}
}
