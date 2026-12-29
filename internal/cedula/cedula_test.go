package cedula

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

var testClient = netip.MustParseAddr("192.0.2.10")

type fixture struct {
	pki        testPKI
	revocation *fakeRevocation
	service    *Service
	clock      time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{pki: newTestPKI(t), revocation: &fakeRevocation{}, clock: testNow}
	s, err := NewService(f.pki.anchors, f.revocation)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return f.clock }
	f.service = s
	return f
}

// answer signs a fresh challenge with the holder's card.
func (f *fixture) answer(t *testing.T, cert []byte) Answer {
	t.Helper()
	c, err := f.service.Challenge(testElection)
	if err != nil {
		t.Fatal(err)
	}
	return Answer{Message: c.Message, Seal: c.Seal, Certificate: cert, Signature: sign(t, holder, c.Message)}
}

func TestChallengeFormat(t *testing.T) {
	// The expression the app core checks before it asks for a PIN (agora-app,
	// core/internal/challenge).
	app := regexp.MustCompile(`\AAGORA-AUTH/v1\n` +
		`purpose=authentication\n` +
		`election=[0-9a-f]{1,128}\n` +
		`channel=(remoto|mesa:[A-Za-z0-9._-]{1,64})\n` +
		`verifier=([A-Za-z0-9._-]{1,64})\n` +
		`issued=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\n` +
		`nonce=[0-9a-f]{64}\n\z`)

	f := newFixture(t)
	f.clock = testNow.Add(500 * time.Millisecond)
	a, err := f.service.Challenge(testElection)
	if err != nil {
		t.Fatal(err)
	}
	if !app.Match(a.Message) {
		t.Fatalf("the app would refuse to sign %q", a.Message)
	}
	want := "election=" + testElection + "\nchannel=remoto\nverifier=servidor\nissued=2027-03-01T12:00:00Z\n"
	if !strings.Contains(string(a.Message), want) {
		t.Fatalf("challenge %q lacks %q", a.Message, want)
	}
	if !a.Expires.Equal(testNow.Add(2 * time.Minute)) {
		t.Fatalf("expires %v", a.Expires)
	}
	b, err := f.service.Challenge(testElection)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Message, b.Message) {
		t.Fatal("two challenges share their nonce")
	}
}

func TestChallengeRefusals(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"", "0a1b", strings.ToUpper(testElection), testElection + "00", testElection[:63] + "\n"} {
		if _, err := f.service.Challenge(id); !errors.Is(err, ErrElection) {
			t.Errorf("election %q: got %v", id, err)
		}
	}
	f.revocation.err = errors.New("no list")
	if _, err := f.service.Challenge(testElection); !errors.Is(err, ErrUnavailable) {
		t.Errorf("without a revocation list: got %v", err)
	}
}

func TestAuthenticate(t *testing.T) {
	f := newFixture(t)
	a := f.answer(t, f.pki.card(t, nil))
	got, err := f.service.Authenticate(testClient, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Holder{Election: testElection, Document: "00000000"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := f.service.Authenticate(testClient, a); !errors.Is(err, ErrChallenge) {
		t.Fatalf("the same answer twice: got %v", err)
	}
}

func TestAuthenticateAtTheEndOfTheWindow(t *testing.T) {
	f := newFixture(t)
	cert := f.pki.card(t, nil)
	a := f.answer(t, cert)
	f.clock = testNow.Add(Window)
	if _, err := f.service.Authenticate(testClient, a); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	f.clock = testNow
	a = f.answer(t, cert)
	for _, at := range []time.Time{testNow.Add(Window + time.Second), testNow.Add(-time.Second)} {
		f.clock = at
		if _, err := f.service.Authenticate(testClient, a); !errors.Is(err, ErrChallenge) {
			t.Errorf("at %v: got %v", at, err)
		}
	}
}

func TestAuthenticateRejects(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	// A second authority under the same root: chains to the ACRN but is not
	// the ministry's.
	stranger := makeCert(t, authority("Another authority", 3), f.pki.anchors.Root, &issuerKey.PublicKey, rootKey)
	stranger.Subject.CommonName = "Another authority"

	card := func(change func(*x509.Certificate)) func(*Answer) {
		return func(a *Answer) { a.Certificate = f.pki.card(t, change) }
	}
	tests := map[string]struct {
		change func(*Answer)
		want   error
	}{
		"signature of another key": {func(a *Answer) { a.Signature = sign(t, rootKey, a.Message) }, ErrRejected},
		"signature of other text":  {func(a *Answer) { a.Signature = sign(t, holder, []byte("other")) }, ErrRejected},
		"text changed after issue": {func(a *Answer) {
			a.Message = bytes.Replace(a.Message, []byte(testElection[:4]), []byte("ffff"), 1)
			a.Signature = sign(t, holder, a.Message)
		}, ErrChallenge},
		"challenge of another server": {func(a *Answer) { *a = other.answer(t, a.Certificate) }, ErrChallenge},
		"no seal":                     {func(a *Answer) { a.Seal = nil }, ErrChallenge},
		"not a certificate":           {func(a *Answer) { a.Certificate = []byte("x") }, ErrRejected},
		"huge certificate":            {func(a *Answer) { a.Certificate = make([]byte, maxCertificate+1) }, ErrRejected},
		"self signed": {func(a *Answer) {
			tmpl := holderTemplate()
			a.Certificate = makeCert(t, tmpl, tmpl, &holder.PublicKey, holder).Raw
		}, ErrRejected},
		"issued by the root itself": {func(a *Answer) {
			a.Certificate = makeCert(t, holderTemplate(), f.pki.anchors.Root, &holder.PublicKey, rootKey).Raw
		}, ErrRejected},
		"issued by another authority": {func(a *Answer) {
			a.Certificate = makeCert(t, holderTemplate(), stranger, &holder.PublicKey, issuerKey).Raw
		}, ErrRejected},
		"expired":       {card(func(c *x509.Certificate) { c.NotAfter = testNow.Add(-time.Hour) }), ErrRejected},
		"not yet valid": {card(func(c *x509.Certificate) { c.NotBefore = testNow.Add(time.Hour) }), ErrRejected},
		"a CA": {card(func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid = true, true
		}), ErrRejected},
		"no digital signature": {card(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageContentCommitment }), ErrRejected},
		"no client authentication": {card(func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
		}), ErrRejected},
		"passport":           {card(func(c *x509.Certificate) { c.Subject = pkix.Name{SerialNumber: "PSPA000000"} }), ErrRejected},
		"no document number": {card(func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "x"} }), ErrRejected},
		"revoked":            {func(*Answer) { f.revocation.revoked = map[int64]bool{1000: true} }, ErrRevoked},
		"no revocation list": {func(*Answer) { f.revocation.err = errors.New("no list") }, ErrUnavailable},
	}
	for name, tt := range tests {
		f.revocation.revoked, f.revocation.err = nil, nil
		a := f.answer(t, f.pki.card(t, nil))
		tt.change(&a)
		got, err := f.service.Authenticate(testClient, a)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", name, err, tt.want)
			continue
		}
		if got != (Holder{}) {
			t.Errorf("%s: returned %+v with an error", name, got)
		}
		if strings.Contains(err.Error(), "00000000") || strings.Contains(err.Error(), "Persona") {
			t.Errorf("%s: the error carries data from the card: %v", name, err)
		}
	}
}

func TestRejectedAnswerKeepsTheChallenge(t *testing.T) {
	f := newFixture(t)
	a := f.answer(t, f.pki.card(t, nil))
	bad := a
	bad.Signature = sign(t, rootKey, a.Message)
	if _, err := f.service.Authenticate(testClient, bad); !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
	if _, err := f.service.Authenticate(testClient, a); err != nil {
		t.Fatalf("the good answer after a bad one: %v", err)
	}
}

func TestConcurrentReplaysSucceedOnce(t *testing.T) {
	f := newFixture(t)
	a := f.answer(t, f.pki.card(t, nil))
	const n = 16
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := f.service.Authenticate(testClient, a)
			errs <- err
		}()
	}
	ok := 0
	for range n {
		switch err := <-errs; {
		case err == nil:
			ok++
		case !errors.Is(err, ErrChallenge):
			t.Errorf("got %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d answers accepted, want 1", ok)
	}
}

func TestLimitPerHolder(t *testing.T) {
	f := newFixture(t)
	cert := f.pki.card(t, nil)
	// Anyone who holds the public certificate but not the card must not be
	// able to use up the holder's attempts.
	for range 3 * proofsPerHolder {
		a := f.answer(t, cert)
		a.Signature = sign(t, rootKey, a.Message)
		if _, err := f.service.Authenticate(testClient, a); !errors.Is(err, ErrRejected) {
			t.Fatalf("got %v", err)
		}
	}
	for i := range proofsPerHolder {
		if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("over the limit: got %v", err)
	}
	f.clock = f.clock.Add(limitWindow)
	if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); err != nil {
		t.Fatalf("in the next window: %v", err)
	}
}

func TestHolderLimitKeepsTheChallenge(t *testing.T) {
	f := newFixture(t)
	cert := f.pki.card(t, nil)
	for range proofsPerHolder {
		if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); err != nil {
			t.Fatal(err)
		}
	}
	// A challenge issued late in the window, answered over the limit.
	f.clock = f.clock.Add(limitWindow - 30*time.Second)
	a := f.answer(t, cert)
	if _, err := f.service.Authenticate(testClient, a); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("over the limit: got %v", err)
	}
	// The window has passed and the challenge is still valid: it was not used up.
	f.clock = f.clock.Add(30 * time.Second)
	if _, err := f.service.Authenticate(testClient, a); err != nil {
		t.Fatalf("retry of the refused answer: %v", err)
	}
	if _, err := f.service.Authenticate(testClient, a); !errors.Is(err, ErrChallenge) {
		t.Fatalf("second use: got %v", err)
	}
}

func TestReleaseOnlyGivesBackItsOwnReservation(t *testing.T) {
	c, err := newChallenges()
	if err != nil {
		t.Fatal(err)
	}
	o := opened{nonce: "n", expires: testNow.Add(Window)}
	first, err := c.redeem(o, testNow)
	if err != nil {
		t.Fatal(err)
	}
	// Pruned after expiry, then the same nonce reserved by another call.
	later := testNow.Add(3*Window + time.Second)
	again := opened{nonce: "n", expires: later.Add(Window)}
	second, err := c.redeem(again, later)
	if err != nil {
		t.Fatalf("after pruning: %v", err)
	}
	c.release(o, first)
	if _, err := c.redeem(again, later); !errors.Is(err, ErrChallenge) {
		t.Fatalf("a stale release gave back the newer reservation: %v", err)
	}
	c.release(again, second)
	if _, err := c.redeem(again, later); err != nil {
		t.Fatalf("release of its own reservation: %v", err)
	}
}

func TestRedeemRefusesAnExpiredChallenge(t *testing.T) {
	c, err := newChallenges()
	if err != nil {
		t.Fatal(err)
	}
	o := opened{nonce: "n", expires: testNow}
	if _, err := c.redeem(o, testNow.Add(time.Second)); !errors.Is(err, ErrChallenge) {
		t.Fatalf("expired: got %v", err)
	}
	if _, err := c.redeem(o, testNow); err != nil {
		t.Fatalf("at the end of the window: %v", err)
	}
}

func TestAuthorityWithoutClientAuthentication(t *testing.T) {
	testKeys(t)
	rootTmpl := authority("Test ACRN", 1)
	root := makeCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	issuerTmpl := authority("Test Ministerio", 2)
	issuerTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	issuer := makeCert(t, issuerTmpl, root, &issuerKey.PublicKey, rootKey)
	p := testPKI{anchors: Anchors{Root: root, Issuer: issuer}}
	s, err := NewService(p.anchors, &fakeRevocation{})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return testNow }
	c, err := s.Challenge(testElection)
	if err != nil {
		t.Fatal(err)
	}
	a := Answer{Message: c.Message, Seal: c.Seal, Certificate: p.card(t, nil), Signature: sign(t, holder, c.Message)}
	if _, err := s.Authenticate(testClient, a); !errors.Is(err, ErrRejected) {
		t.Fatalf("an authority that excludes client authentication: got %v", err)
	}
}

func TestLimitPerClient(t *testing.T) {
	f := newFixture(t)
	for range attemptsPerClient {
		if _, err := f.service.Authenticate(netip.MustParseAddr("2001:db8::1"), Answer{}); !errors.Is(err, ErrChallenge) {
			t.Fatalf("got %v", err)
		}
	}
	// Another address of the same /64 shares the limit; another network does not.
	if _, err := f.service.Authenticate(netip.MustParseAddr("2001:db8::2"), Answer{}); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("same /64: got %v", err)
	}
	if _, err := f.service.Authenticate(netip.MustParseAddr("2001:db8:0:1::1"), Answer{}); !errors.Is(err, ErrChallenge) {
		t.Fatalf("another /64: got %v", err)
	}
}

func TestLimiterTableIsBounded(t *testing.T) {
	l := newLimiter(1, time.Minute, 2)
	if !l.allow("a", testNow) || !l.allow("b", testNow) {
		t.Fatal("refused within the table size")
	}
	if l.allow("c", testNow) {
		t.Fatal("accepted a key with the table full")
	}
	if !l.allow("c", testNow.Add(time.Minute)) {
		t.Fatal("refused after the old windows ended")
	}
	if len(l.entries) != 1 {
		t.Fatalf("%d entries kept", len(l.entries))
	}
}

func TestUsedNoncesAreForgottenAfterExpiry(t *testing.T) {
	f := newFixture(t)
	cert := f.pki.card(t, nil)
	if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(2*Window + time.Second)
	if _, err := f.service.Authenticate(testClient, f.answer(t, cert)); err != nil {
		t.Fatal(err)
	}
	if n := len(f.service.challenges.used); n != 1 {
		t.Fatalf("%d nonces kept, want 1", n)
	}
}

func TestNewServiceNeedsTheAnchorsAndTheList(t *testing.T) {
	p := newTestPKI(t)
	if _, err := NewService(Anchors{}, &fakeRevocation{}); err == nil {
		t.Error("accepted no anchors")
	}
	if _, err := NewService(Anchors{Root: p.anchors.Issuer, Issuer: p.anchors.Root}, &fakeRevocation{}); err == nil {
		t.Error("accepted swapped anchors")
	}
	if _, err := NewService(p.anchors, nil); err == nil {
		t.Error("accepted no revocation list")
	}
	leaf := makeCert(t, holderTemplate(), p.anchors.Issuer, &holder.PublicKey, issuerKey)
	if _, err := NewService(Anchors{Root: p.anchors.Root, Issuer: leaf}, &fakeRevocation{}); err == nil {
		t.Error("accepted a holder certificate as issuer")
	}
	other := authority("Other root", 9)
	foreign := makeCert(t, other, other, &holder.PublicKey, holder)
	if _, err := NewService(Anchors{Root: foreign, Issuer: p.anchors.Issuer}, &fakeRevocation{}); err == nil {
		t.Error("accepted an issuer that the root did not sign")
	}
}
