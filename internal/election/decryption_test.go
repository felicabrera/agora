package election

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/threshold"
)

// tallyFixture is a frozen election with n=5 and t=3, the authorities' shares
// and an aggregate that encrypts counts, one per option.
type tallyFixture struct {
	g      group.Group
	frozen *Frozen
	shares []threshold.Share
	counts []uint64
	agg    []elgamal.Ciphertext
	rand   *detReader
}

func newTallyFixture(tb testing.TB, seed string) *tallyFixture {
	tb.Helper()
	g := group.NewRistretto255()
	r := newDetReader(seed + "/keys")
	m := sampleManifest(tb, seed)
	n, t := len(m.VerificationKeys), len(m.Commitments)

	// The dealer of section 5.2, keeping the shares that thresholdKeys drops.
	coeffs := make([]group.Scalar, t)
	for k := range coeffs {
		s, err := g.RandomScalar(r)
		if err != nil {
			tb.Fatal(err)
		}
		coeffs[k] = s
	}
	m.Commitments = make([]Key, t)
	for k, a := range coeffs {
		copy(m.Commitments[k][:], g.ScalarBaseMul(a).Bytes())
	}
	m.ElectionKey = m.Commitments[0]
	m.VerificationKeys = make([]Key, n)
	shares := make([]threshold.Share, n)
	for i := range shares {
		x := g.ScalarFromUint64(uint64(i + 1))
		f := coeffs[t-1]
		for k := t - 2; k >= 0; k-- {
			f = f.Mul(x).Add(coeffs[k])
		}
		shares[i] = threshold.Share{Index: uint64(i + 1), Value: f}
		copy(m.VerificationKeys[i][:], g.ScalarBaseMul(f).Bytes())
	}

	pk := elgamal.PublicKeyFrom(g, coeffs[0])
	counts := []uint64{412, 377, 9}
	agg := make([]elgamal.Ciphertext, len(counts))
	for j, c := range counts {
		ct, _, err := elgamal.EncryptRandom(pk, c, r)
		if err != nil {
			tb.Fatal(err)
		}
		agg[j] = *ct
	}
	return &tallyFixture{g: g, frozen: mustFreeze(tb, m), shares: shares, counts: counts, agg: agg, rand: r}
}

func (f *tallyFixture) decryption(tb testing.TB) *Decryption {
	tb.Helper()
	d, err := NewDecryption(f.frozen, f.agg)
	if err != nil {
		tb.Fatalf("NewDecryption: %v", err)
	}
	return d
}

// submission is authority i's honest answer over the fixture's aggregate.
func (f *tallyFixture) submission(tb testing.TB, d *Decryption, i uint64) Submission {
	tb.Helper()
	s := Submission{Authority: i, AggregateHash: d.AggregateHash()}
	for _, c := range f.agg {
		p, err := f.shares[i-1].PartialDecrypt(f.g, f.frozen.ElectionID(), c.A, f.rand)
		if err != nil {
			tb.Fatal(err)
		}
		s.Partials = append(s.Partials, p)
	}
	return s
}

func submitAll(tb testing.TB, f *tallyFixture, d *Decryption, authorities ...uint64) {
	tb.Helper()
	for _, i := range authorities {
		if err := d.Submit(f.submission(tb, d, i)); err != nil {
			tb.Fatalf("Submit(%d): %v", i, err)
		}
	}
}

func (f *tallyFixture) checkResult(tb testing.TB, res *Result, s []uint64) {
	tb.Helper()
	if !slices.Equal(res.S, s) {
		tb.Errorf("S = %v, want %v", res.S, s)
	}
	if res.ElectionID != f.frozen.ElectionID() {
		tb.Error("the result names another election")
	}
	for j, c := range f.counts {
		if !res.Points[j].Equal(elgamal.PointFromCount(f.g, c)) {
			tb.Errorf("option %d does not decrypt to %d", j, c)
		}
		if len(res.Partials[j]) != len(s) {
			tb.Errorf("option %d publishes %d partials, want %d", j, len(res.Partials[j]), len(s))
		}
		for k, p := range res.Partials[j] {
			if p.Index != s[k] || !threshold.VerifyPartial(f.g, res.ElectionID, f.g.ScalarBaseMul(f.shares[p.Index-1].Value), res.Aggregate[j].A, p) {
				tb.Errorf("option %d: published partial %d does not verify", j, k)
			}
		}
	}
}

func TestPublishWithThresholdPartials(t *testing.T) {
	for _, s := range [][]uint64{{1, 2, 3}, {1, 3, 5}, {2, 4, 5}, {1, 2, 3, 4, 5}} {
		t.Run(fmt.Sprint(s), func(t *testing.T) {
			f := newTallyFixture(t, "publish")
			d := f.decryption(t)
			submitAll(t, f, d, s...)
			res, err := d.Publish()
			if err != nil {
				t.Fatalf("Publish: %v", err)
			}
			f.checkResult(t, res, s)
			if got := d.Published(); got == nil || !slices.Equal(got.S, s) {
				t.Error("Published does not return the published result")
			}
		})
	}
}

func TestTMinusOneValidPartialsDoNotPublish(t *testing.T) {
	f := newTallyFixture(t, "t-1")
	d := f.decryption(t)
	submitAll(t, f, d, 2, 5)
	_, err := d.Publish()
	var np *NotPublishableError
	if !errors.As(err, &np) {
		t.Fatalf("Publish with t-1 partials: %v, want *NotPublishableError", err)
	}
	if np.Threshold != 3 || !slices.Equal(np.Valid, []uint64{2, 5}) || len(np.Invalid) != 0 || np.Err == nil {
		t.Errorf("NotPublishableError = %+v", np)
	}
	if d.Published() != nil {
		t.Fatal("a result was published with t-1 partials")
	}

	// The refusal is not a state: the t-th authority can still answer.
	submitAll(t, f, d, 4)
	res, err := d.Publish()
	if err != nil {
		t.Fatalf("Publish with t partials: %v", err)
	}
	f.checkResult(t, res, []uint64{2, 4, 5})
}

func TestNoPartialsDoNotPublish(t *testing.T) {
	f := newTallyFixture(t, "none")
	d := f.decryption(t)
	var np *NotPublishableError
	if _, err := d.Publish(); !errors.As(err, &np) || len(np.Valid) != 0 {
		t.Fatalf("Publish with no partials: %v", err)
	}
}

// tamper returns a copy of s whose partial for option j is wrong in the way
// change describes.
func tamper(s Submission, j int, change func(*threshold.PartialDecryption)) Submission {
	s.Partials = slices.Clone(s.Partials)
	change(&s.Partials[j])
	return s
}

func TestInvalidPartialIsReportedAndBlocksPublication(t *testing.T) {
	f := newTallyFixture(t, "invalid")
	g := f.g
	cases := map[string]func(Submission) Submission{
		"wrong D": func(s Submission) Submission {
			return tamper(s, 1, func(p *threshold.PartialDecryption) { p.D = p.D.Add(g.Generator()) })
		},
		"wrong challenge": func(s Submission) Submission {
			return tamper(s, 1, func(p *threshold.PartialDecryption) { p.Proof.C = p.Proof.C.Add(g.ScalarFromUint64(1)) })
		},
		"wrong response": func(s Submission) Submission {
			return tamper(s, 1, func(p *threshold.PartialDecryption) { p.Proof.S = p.Proof.S.Add(g.ScalarFromUint64(1)) })
		},
		"another authority's share": func(s Submission) Submission {
			p, err := f.shares[0].PartialDecrypt(g, f.frozen.ElectionID(), f.agg[1].A, f.rand)
			if err != nil {
				t.Fatal(err)
			}
			p.Index = s.Authority
			return tamper(s, 1, func(q *threshold.PartialDecryption) { *q = p })
		},
		"proof from another election": func(s Submission) Submission {
			p, err := f.shares[s.Authority-1].PartialDecrypt(g, [32]byte{1}, f.agg[1].A, f.rand)
			if err != nil {
				t.Fatal(err)
			}
			return tamper(s, 1, func(q *threshold.PartialDecryption) { *q = p })
		},
		"proof over another option": func(s Submission) Submission {
			return tamper(s, 1, func(q *threshold.PartialDecryption) { *q = s.Partials[0] })
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := f.decryption(t)
			submitAll(t, f, d, 1, 3, 4, 5)
			bad := mutate(f.submission(t, d, 2))
			err := d.Submit(bad)
			var ip *InvalidProofError
			if !errors.As(err, &ip) || ip.Authority != 2 || !slices.Equal(ip.Options, []int{1}) {
				t.Fatalf("Submit: %v, want an InvalidProofError for authority 2, option 1", err)
			}
			// Four valid authorities, more than t, and still no publication.
			_, err = d.Publish()
			var np *NotPublishableError
			if !errors.As(err, &np) || !slices.Equal(np.Invalid, []uint64{2}) || !slices.Equal(np.Valid, []uint64{1, 3, 4, 5}) {
				t.Fatalf("Publish: %v, want a block naming authority 2", err)
			}
			if d.Published() != nil {
				t.Fatal("a result was published over an invalid partial")
			}
			// The incident stays: the authority cannot replace it with a valid one.
			if err := d.Submit(f.submission(t, d, 2)); !errors.Is(err, ErrDuplicateAuthority) {
				t.Fatalf("valid resubmission after an invalid one: %v", err)
			}
			if err := d.Submit(bad); !errors.As(err, &ip) {
				t.Fatalf("identical repeat of the invalid submission: %v", err)
			}
		})
	}
}

func TestEveryInvalidOptionIsNamed(t *testing.T) {
	f := newTallyFixture(t, "options")
	d := f.decryption(t)
	s := f.submission(t, d, 4)
	s = tamper(s, 0, func(p *threshold.PartialDecryption) { p.D = p.D.Neg() })
	s = tamper(s, 2, func(p *threshold.PartialDecryption) { p.D = p.D.Neg() })
	var ip *InvalidProofError
	if err := d.Submit(s); !errors.As(err, &ip) || !slices.Equal(ip.Options, []int{0, 2}) {
		t.Fatalf("Submit: %v", err)
	}
}

func TestRejectedSubmissionsAreNotRecorded(t *testing.T) {
	f := newTallyFixture(t, "rejected")
	d := f.decryption(t)
	good := func() Submission { return f.submission(t, d, 3) }
	cases := map[string]Submission{
		"authority 0":     func() Submission { s := good(); s.Authority = 0; return s }(),
		"authority n+1":   func() Submission { s := good(); s.Authority = 6; return s }(),
		"other aggregate": func() Submission { s := good(); s.AggregateHash[0] ^= 1; return s }(),
		"missing option":  func() Submission { s := good(); s.Partials = s.Partials[:2]; return s }(),
		"extra option":    func() Submission { s := good(); s.Partials = append(s.Partials, s.Partials[0]); return s }(),
		"index mismatch":  tamper(good(), 1, func(p *threshold.PartialDecryption) { p.Index = 4 }),
		"missing D":       tamper(good(), 1, func(p *threshold.PartialDecryption) { p.D = nil }),
		"missing proof":   tamper(good(), 2, func(p *threshold.PartialDecryption) { p.Proof.S = nil }),
	}
	for name, s := range cases {
		err := d.Submit(s)
		var ip *InvalidProofError
		if err == nil || errors.As(err, &ip) {
			t.Errorf("%s: Submit returned %v, want a rejection", name, err)
		}
	}
	if err := d.Submit(cases["other aggregate"]); !errors.Is(err, ErrAggregateMismatch) {
		t.Errorf("other aggregate: %v, want ErrAggregateMismatch", err)
	}
	// None of them took authority 3's place.
	submitAll(t, f, d, 3, 1, 2)
	res, err := d.Publish()
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	f.checkResult(t, res, []uint64{1, 2, 3})
}

func TestSubmitIsIdempotentPerAuthority(t *testing.T) {
	f := newTallyFixture(t, "idempotent")
	d := f.decryption(t)
	s := f.submission(t, d, 1)
	for range 3 {
		if err := d.Submit(s); err != nil {
			t.Fatalf("repeat of the same submission: %v", err)
		}
	}
	// A second honest answer has fresh proof nonces, so it is a different
	// submission and the first one stays.
	if err := d.Submit(f.submission(t, d, 1)); !errors.Is(err, ErrDuplicateAuthority) {
		t.Fatalf("different submission: %v, want ErrDuplicateAuthority", err)
	}
	submitAll(t, f, d, 2, 3)
	res, err := d.Publish()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Partials[0][0].Proof.C.Equal(s.Partials[0].Proof.C) {
		t.Error("the published partial is not the first submission")
	}
}

func TestPublishIsOneTransition(t *testing.T) {
	f := newTallyFixture(t, "once")
	d := f.decryption(t)
	submitAll(t, f, d, 1, 2, 3)
	res, err := d.Publish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Publish(); !errors.Is(err, ErrPublished) {
		t.Fatalf("second Publish: %v, want ErrPublished", err)
	}
	if err := d.Submit(f.submission(t, d, 4)); !errors.Is(err, ErrPublished) {
		t.Fatalf("Submit after publication: %v, want ErrPublished", err)
	}
	// The caller's copy cannot change the published result.
	res.S[0] = 9
	res.Partials[0][0] = threshold.PartialDecryption{}
	res.Points[0] = f.g.Identity()
	f.checkResult(t, d.Published(), []uint64{1, 2, 3})
}

func TestNewDecryptionValidatesTheAggregate(t *testing.T) {
	f := newTallyFixture(t, "aggregate")
	if _, err := NewDecryption(f.frozen, f.agg[:2]); err == nil {
		t.Error("accepted an aggregate with fewer ciphertexts than options")
	}
	broken := slices.Clone(f.agg)
	broken[1].B = nil
	if _, err := NewDecryption(f.frozen, broken); err == nil {
		t.Error("accepted an incomplete ciphertext")
	}
	// The caller's slice is copied: changing it does not change the pin.
	agg := slices.Clone(f.agg)
	d, err := NewDecryption(f.frozen, agg)
	if err != nil {
		t.Fatal(err)
	}
	h := d.AggregateHash()
	agg[0] = agg[1]
	if d.AggregateHash() != h {
		t.Error("the pinned hash follows the caller's slice")
	}
}

func TestAggregateHashBindsEveryElement(t *testing.T) {
	f := newTallyFixture(t, "hash")
	id := f.frozen.ElectionID()
	hash := func(id [32]byte, agg []elgamal.Ciphertext) [32]byte {
		t.Helper()
		h, err := aggregateHash(id, agg)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	seen := map[[32]byte]string{hash(id, f.agg): "base"}
	add := func(name string, h [32]byte) {
		if prev, dup := seen[h]; dup {
			t.Errorf("%s hashes like %s", name, prev)
		}
		seen[h] = name
	}
	for j := range f.agg {
		a := slices.Clone(f.agg)
		a[j].A = a[j].A.Add(f.g.Generator())
		add(fmt.Sprintf("A_%d", j), hash(id, a))
		b := slices.Clone(f.agg)
		b[j].B = b[j].B.Add(f.g.Generator())
		add(fmt.Sprintf("B_%d", j), hash(id, b))
	}
	swapped := slices.Clone(f.agg)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	add("swapped options", hash(id, swapped))
	add("fewer options", hash(id, f.agg[:2]))
	other := id
	other[0] ^= 1
	add("other election", hash(other, f.agg))

	if _, err := aggregateHash(id, nil); err == nil {
		t.Error("hashed an empty aggregate")
	}
	if _, err := aggregateHash(id, make([]elgamal.Ciphertext, maxOptions+1)); err == nil {
		t.Error("hashed an aggregate with more than maxOptions ciphertexts")
	}
}

// TestConcurrentSubmissionsAndPublication is PT-33: simultaneous and repeated
// submissions leave one partial per authority over the same aggregate and one
// publication. Run with go test -race.
func TestConcurrentSubmissionsAndPublication(t *testing.T) {
	f := newTallyFixture(t, "concurrent")
	d := f.decryption(t)

	// Built before the goroutines start: the fixture's random stream is not
	// meant to be shared.
	honest := make(map[uint64]Submission)
	for i := uint64(1); i <= 5; i++ {
		honest[i] = f.submission(t, d, i)
	}
	rival := f.submission(t, d, 5) // a different, valid answer from authority 5

	var wg sync.WaitGroup
	var mu sync.Mutex
	var accepted5, duplicates5 int
	for i := uint64(1); i <= 4; i++ {
		for range 4 {
			wg.Go(func() {
				if err := d.Submit(honest[i]); err != nil {
					t.Errorf("Submit(%d): %v", i, err)
				}
			})
		}
	}
	for _, s := range []Submission{honest[5], rival} {
		wg.Go(func() {
			err := d.Submit(s)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				accepted5++
			case errors.Is(err, ErrDuplicateAuthority):
				duplicates5++
			default:
				t.Errorf("Submit(5): %v", err)
			}
		})
	}
	wg.Wait()
	if accepted5 != 1 || duplicates5 != 1 {
		t.Fatalf("authority 5: %d accepted and %d duplicates, want one of each", accepted5, duplicates5)
	}

	results := make(chan *Result, 8)
	for range 8 {
		wg.Go(func() {
			res, err := d.Publish()
			switch {
			case err == nil:
				results <- res
			case !errors.Is(err, ErrPublished):
				t.Errorf("Publish: %v", err)
			}
		})
	}
	wg.Wait()
	close(results)
	var published []*Result
	for r := range results {
		published = append(published, r)
	}
	if len(published) != 1 {
		t.Fatalf("%d publications, want exactly one", len(published))
	}
	f.checkResult(t, published[0], []uint64{1, 2, 3, 4, 5})
}

// TestSubmitRacesPublish runs submissions and publications at the same time.
// Whatever the interleaving, there is at most one publication, it combines
// exactly the submissions accepted before it, and every later submission is
// refused.
func TestSubmitRacesPublish(t *testing.T) {
	for round := range 20 {
		f := newTallyFixture(t, fmt.Sprint("race-", round))
		d := f.decryption(t)
		subs := make([]Submission, 5)
		for i := range subs {
			subs[i] = f.submission(t, d, uint64(i+1))
		}

		var wg sync.WaitGroup
		var mu sync.Mutex
		var accepted []uint64
		var published []*Result
		for _, s := range subs {
			wg.Go(func() {
				err := d.Submit(s)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					accepted = append(accepted, s.Authority)
				case !errors.Is(err, ErrPublished):
					t.Errorf("Submit(%d): %v", s.Authority, err)
				}
			})
		}
		for range 3 {
			wg.Go(func() {
				res, err := d.Publish()
				var np *NotPublishableError
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					published = append(published, res)
				case errors.Is(err, ErrPublished), errors.As(err, &np):
				default:
					t.Errorf("Publish: %v", err)
				}
			})
		}
		wg.Wait()

		if len(published) > 1 {
			t.Fatalf("round %d: %d publications", round, len(published))
		}
		if len(published) == 1 {
			slices.Sort(accepted)
			if !slices.Equal(published[0].S, accepted) {
				t.Fatalf("round %d: published S=%v, accepted %v", round, published[0].S, accepted)
			}
			f.checkResult(t, published[0], accepted)
		}
	}
}
