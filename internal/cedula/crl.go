package cedula

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// refreshEvery matches the policy of the Ministerio del Interior authority,
	// which publishes a new list within two hours of a revocation.
	refreshEvery = 2 * time.Hour
	retryEvery   = 5 * time.Minute
	// maxCRL caps the download. The list was about 13 MB with more than
	// 250,000 entries in December 2026. A bigger file is reported as too large
	// instead of being cut, because a cut list fails to parse.
	maxCRL = 64 << 20
	// clockSkew is how far in the future a list may say it was made.
	clockSkew = 5 * time.Minute
)

// deltaIndicator marks a delta CRL, which lists only recent revocations.
var deltaIndicator = asn1.ObjectIdentifier{2, 5, 29, 27}

type revocationList struct {
	serials    map[string]struct{}
	number     *big.Int
	thisUpdate time.Time
	nextUpdate time.Time
	// HTTP validators, to ask only for a list that changed.
	etag     string
	modified string
}

// CRLCache keeps the issuer's revocation list in memory and refreshes it. It
// implements Revocation.
//
// The list may be fetched over plain HTTP, because it is used only if the
// pinned issuer signed it. A list stays in use until its next update date. A
// download that fails keeps the previous one, an older one never replaces a
// newer one, and with no current list every card is refused.
type CRLCache struct {
	url    string
	issuer *x509.Certificate
	client *http.Client
	log    *slog.Logger
	now    func() time.Time
	max    int64

	mu      sync.RWMutex
	current *revocationList
}

// NewCRLCache returns an empty cache. Call Run to fill it and keep it fresh.
func NewCRLCache(url string, issuer *x509.Certificate, log *slog.Logger) *CRLCache {
	return &CRLCache{
		url:    url,
		issuer: issuer,
		client: &http.Client{Timeout: 2 * time.Minute},
		log:    log,
		now:    time.Now,
		max:    maxCRL,
	}
}

// Run downloads the list now and then periodically, until ctx ends.
func (c *CRLCache) Run(ctx context.Context) {
	for {
		wait := refreshEvery
		if err := c.Refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			c.log.Error("refreshing the revocation list", "error", err)
			wait = retryEvery
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.untilNext(wait)):
		}
	}
}

// untilNext shortens the wait when the list in use expires sooner.
func (c *CRLCache) untilNext(wait time.Duration) time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.current == nil {
		return min(wait, retryEvery)
	}
	// While the list is current, never wait past its end: Revoked refuses once
	// it has expired, and so does the challenge. After that, retry at the
	// ordinary pace.
	remaining := c.current.nextUpdate.Sub(c.now())
	if remaining <= 0 {
		return min(wait, retryEvery)
	}
	return min(wait, remaining)
}

// Refresh downloads the list once and, if it is acceptable, starts using it.
func (c *CRLCache) Refresh(ctx context.Context) error {
	c.mu.RLock()
	old := c.current
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, http.NoBody)
	if err != nil {
		return fmt.Errorf("cedula: revocation list request: %w", err)
	}
	// Once the list in use has expired, ask for it again in full.
	if old != nil && c.now().Before(old.nextUpdate) {
		if old.etag != "" {
			req.Header.Set("If-None-Match", old.etag)
		}
		if old.modified != "" {
			req.Header.Set("If-Modified-Since", old.modified)
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("cedula: downloading the revocation list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && old != nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cedula: downloading the revocation list: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.max+1))
	if err != nil {
		return fmt.Errorf("cedula: downloading the revocation list: %w", err)
	}
	if int64(len(b)) > c.max {
		return fmt.Errorf("cedula: the revocation list is larger than %d bytes", c.max)
	}
	list, err := c.parse(b)
	if err != nil {
		return err
	}
	list.etag = resp.Header.Get("ETag")
	list.modified = resp.Header.Get("Last-Modified")

	c.mu.Lock()
	defer c.mu.Unlock()
	if cur := c.current; cur != nil && older(list, cur) {
		return errors.New("cedula: the downloaded revocation list is older than the one in use")
	}
	c.current = list
	c.log.Info("revocation list updated", "entries", len(list.serials),
		"this_update", list.thisUpdate, "next_update", list.nextUpdate)
	return nil
}

func older(a, b *revocationList) bool {
	if a.number != nil && b.number != nil && a.number.Cmp(b.number) < 0 {
		return true
	}
	return a.thisUpdate.Before(b.thisUpdate)
}

// parse accepts a complete, current list signed by the issuer, DER or PEM.
func (c *CRLCache) parse(b []byte) (*revocationList, error) {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN")) {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("cedula: the revocation list is not valid PEM")
		}
		b = block.Bytes
	}
	l, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, fmt.Errorf("cedula: reading the revocation list (%d bytes): %w", len(b), err)
	}
	if err := l.CheckSignatureFrom(c.issuer); err != nil {
		return nil, fmt.Errorf("cedula: the revocation list is not signed by the issuer: %w", err)
	}
	for _, e := range l.Extensions {
		if e.Id.Equal(deltaIndicator) {
			return nil, errors.New("cedula: a delta revocation list is not enough")
		}
		// A critical extension this code does not apply may limit what the
		// list covers, and a missing entry would then prove nothing.
		if e.Critical {
			return nil, fmt.Errorf("cedula: the revocation list has a critical extension that is not supported (%s)", e.Id)
		}
	}
	for _, e := range l.RevokedCertificateEntries {
		for _, x := range e.Extensions {
			if x.Critical {
				return nil, fmt.Errorf("cedula: a revocation list entry has a critical extension that is not supported (%s)", x.Id)
			}
		}
	}
	now := c.now()
	if l.ThisUpdate.After(now.Add(clockSkew)) {
		return nil, errors.New("cedula: the revocation list is dated in the future")
	}
	if !now.Before(l.NextUpdate) {
		return nil, errors.New("cedula: the revocation list has expired or has no next update date")
	}
	list := &revocationList{
		serials:    make(map[string]struct{}, len(l.RevokedCertificateEntries)),
		number:     l.Number,
		thisUpdate: l.ThisUpdate,
		nextUpdate: l.NextUpdate,
	}
	for _, e := range l.RevokedCertificateEntries {
		list.serials[string(e.SerialNumber.Bytes())] = struct{}{}
	}
	return list, nil
}

// Revoked reports whether serial is on the list in use.
func (c *CRLCache) Revoked(serial *big.Int, now time.Time) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.current == nil {
		return false, errors.New("cedula: no revocation list yet")
	}
	if !now.Before(c.current.nextUpdate) {
		return false, errors.New("cedula: the revocation list has expired")
	}
	_, ok := c.current.serials[string(serial.Bytes())]
	return ok, nil
}
