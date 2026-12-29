package cedula

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// crlServer serves whatever list the test last gave it, with an ETag per
// version, and counts the downloads in full.
type crlServer struct {
	mu     sync.Mutex
	body   []byte
	etag   string
	status int
	full   int
}

func (s *crlServer) set(etag string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.etag, s.body, s.status = etag, body, 0
}

func (s *crlServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	w.Header().Set("ETag", s.etag)
	if r.Header.Get("If-None-Match") == s.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	s.full++
	_, _ = w.Write(s.body)
}

type listOptions struct {
	number     int64
	thisUpdate time.Time
	nextUpdate time.Time
	revoked    []int64
	extensions []pkix.Extension
	// entryExtensions go on every revoked entry.
	entryExtensions []pkix.Extension
}

func (p testPKI) list(t *testing.T, o listOptions) []byte {
	t.Helper()
	if o.number == 0 {
		o.number = 1
	}
	if o.thisUpdate.IsZero() {
		o.thisUpdate = testNow.Add(-time.Hour)
	}
	if o.nextUpdate.IsZero() {
		o.nextUpdate = testNow.Add(24 * time.Hour)
	}
	var entries []x509.RevocationListEntry
	for _, s := range o.revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: o.thisUpdate, ExtraExtensions: o.entryExtensions})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(o.number),
		ThisUpdate:                o.thisUpdate,
		NextUpdate:                o.nextUpdate,
		RevokedCertificateEntries: entries,
		ExtraExtensions:           o.extensions,
	}, p.anchors.Issuer, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newTestCache(t *testing.T, p testPKI, clock *time.Time) (*CRLCache, *crlServer) {
	t.Helper()
	server := &crlServer{}
	ts := httptest.NewServer(server)
	t.Cleanup(ts.Close)
	c := NewCRLCache(ts.URL, p.anchors.Issuer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.now = func() time.Time { return *clock }
	return c, server
}

func revoked(t *testing.T, c *CRLCache, serial int64, at time.Time) bool {
	t.Helper()
	r, err := c.Revoked(big.NewInt(serial), at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCRLCache(t *testing.T) {
	ctx := context.Background()
	p := newTestPKI(t)
	clock := testNow
	c, server := newTestCache(t, p, &clock)

	if _, err := c.Revoked(big.NewInt(1), clock); err == nil {
		t.Fatal("answered with no list")
	}

	server.set("v1", p.list(t, listOptions{revoked: []int64{7}}))
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !revoked(t, c, 7, clock) || revoked(t, c, 8, clock) {
		t.Fatal("wrong lookup")
	}
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if server.full != 1 {
		t.Fatalf("an unchanged list was downloaded %d times", server.full)
	}

	// A new list in PEM replaces it.
	der := p.list(t, listOptions{number: 2, thisUpdate: testNow.Add(-time.Minute), revoked: []int64{7, 8}})
	server.set("v2", pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !revoked(t, c, 8, clock) {
		t.Fatal("the new revocation is missing")
	}

	// The list is not used past its next update.
	if _, err := c.Revoked(big.NewInt(8), testNow.Add(24*time.Hour)); err == nil {
		t.Fatal("used an expired list")
	}
}

func TestCRLCacheKeepsTheListWhenARefreshFails(t *testing.T) {
	ctx := context.Background()
	p := newTestPKI(t)
	clock := testNow
	c, server := newTestCache(t, p, &clock)
	server.set("v1", p.list(t, listOptions{number: 5, revoked: []int64{7}}))
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	forged := func() []byte {
		der := p.list(t, listOptions{number: 6})
		der[len(der)-1] ^= 1
		return der
	}
	bad := map[string][]byte{
		"not a list":    []byte("not found"),
		"bad signature": forged(),
		"cut short":     p.list(t, listOptions{number: 6})[:40],
		"older number":  p.list(t, listOptions{number: 4}),
		"older date":    p.list(t, listOptions{number: 6, thisUpdate: testNow.Add(-2 * time.Hour)}),
		"expired":       p.list(t, listOptions{number: 6, nextUpdate: testNow.Add(-time.Second)}),
		"from the future": p.list(t, listOptions{
			number: 6, thisUpdate: testNow.Add(time.Hour),
		}),
		// issuingDistributionPoint limited to CA certificates: holders are not covered.
		"critical extension": p.list(t, listOptions{number: 6, extensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x03, 0x81, 0x01, 0xff},
		}}}),
		// certificateIssuer: the entry may belong to another authority.
		"critical entry extension": p.list(t, listOptions{number: 6, revoked: []int64{9}, entryExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0x00},
		}}}),
		"delta": p.list(t, listOptions{number: 6, extensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 1},
		}}}),
	}
	for name, body := range bad {
		server.set(name, body)
		if err := c.Refresh(ctx); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if !revoked(t, c, 7, clock) {
			t.Fatalf("%s: lost the list in use", name)
		}
	}

	server.mu.Lock()
	server.status = http.StatusBadGateway
	server.mu.Unlock()
	if err := c.Refresh(ctx); err == nil {
		t.Error("accepted an error status")
	}

	c.max = 16
	server.set("big", p.list(t, listOptions{number: 6}))
	if err := c.Refresh(ctx); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized list: got %v", err)
	}
	if !revoked(t, c, 7, clock) {
		t.Fatal("lost the list in use")
	}
}

func TestCRLCacheRunFillsAndStops(t *testing.T) {
	p := newTestPKI(t)
	clock := testNow
	c, server := newTestCache(t, p, &clock)
	server.set("v1", p.list(t, listOptions{}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := c.Revoked(big.NewInt(1), clock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not download the list")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestCRLCacheNextRefresh(t *testing.T) {
	clock := testNow
	c := &CRLCache{now: func() time.Time { return clock }}
	if got := c.untilNext(refreshEvery); got != retryEvery {
		t.Errorf("with no list: %v", got)
	}
	c.current = &revocationList{nextUpdate: testNow.Add(24 * time.Hour)}
	if got := c.untilNext(refreshEvery); got != refreshEvery {
		t.Errorf("fresh list: %v", got)
	}
	c.current = &revocationList{nextUpdate: testNow.Add(30 * time.Minute)}
	if got := c.untilNext(refreshEvery); got != 30*time.Minute {
		t.Errorf("list about to expire: %v", got)
	}
	// With less than retryEvery left, the wait does not outlast the list.
	c.current = &revocationList{nextUpdate: testNow.Add(time.Minute)}
	if got := c.untilNext(refreshEvery); got != time.Minute {
		t.Errorf("list one minute from expiring: %v", got)
	}
	c.current = &revocationList{nextUpdate: testNow.Add(-time.Hour)}
	if got := c.untilNext(refreshEvery); got != retryEvery {
		t.Errorf("expired list: %v", got)
	}
}
