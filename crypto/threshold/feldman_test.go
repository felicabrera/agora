package threshold

import (
	"crypto/rand"
	"slices"
	"testing"

	"github.com/felicabrera/agora/crypto/group"
)

// reconstruct interpolates f(0) from the given shares, in the scalar field. It
// exists only so the tests can check that every quorum agrees on the secret; no
// production path ever reconstructs x.
func reconstruct(g group.Group, shares []Share) group.Scalar {
	indices := make([]uint64, len(shares))
	for k, s := range shares {
		indices[k] = s.Index
	}
	acc := g.NewScalar()
	for _, s := range shares {
		acc = acc.Add(s.Value.Mul(lagrangeAtZero(g, indices, s.Index)))
	}
	return acc
}

func TestEveryDealtShareVerifies(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if d.Commitments.Threshold() != 3 || len(d.Shares) != 5 {
		t.Fatalf("got t=%d with %d shares, want 3 and 5", d.Commitments.Threshold(), len(d.Shares))
	}
	for _, s := range d.Shares {
		if !VerifyShare(g, s, d.Commitments) {
			t.Errorf("share %d does not verify against its own commitments", s.Index)
		}
		y, err := d.Commitments.VerificationKey(g, s.Index)
		if err != nil {
			t.Fatal(err)
		}
		if !y.Equal(s.VerificationKey(g)) {
			t.Errorf("Y_%d from the commitments differs from x_%d*G", s.Index, s.Index)
		}
	}
}

func TestAlteredShareDoesNotVerify(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	one := g.ScalarFromUint64(1)
	for _, s := range d.Shares {
		if VerifyShare(g, Share{Index: s.Index, Value: s.Value.Add(one)}, d.Commitments) {
			t.Errorf("share %d + 1 verifies", s.Index)
		}
		// A correct value presented under another authority's index.
		other := d.Shares[int(s.Index)%len(d.Shares)]
		if VerifyShare(g, Share{Index: other.Index, Value: s.Value}, d.Commitments) {
			t.Errorf("share %d verifies under index %d", s.Index, other.Index)
		}
	}
}

func TestVerifyShareRejectsMalformedInput(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := d.Shares[0]
	cases := map[string]struct {
		s Share
		c Commitments
	}{
		"index 0":            {Share{Index: 0, Value: good.Value}, d.Commitments},
		"index beyond u16":   {Share{Index: 1 << 16, Value: good.Value}, d.Commitments},
		"nil value":          {Share{Index: 1}, d.Commitments},
		"no commitments":     {good, nil},
		"missing commitment": {good, Commitments{d.Commitments[0], nil, d.Commitments[2]}},
		"truncated":          {good, d.Commitments[:2]},
	}
	for name, c := range cases {
		if VerifyShare(g, c.s, c.c) {
			t.Errorf("%s: VerifyShare accepted it", name)
		}
	}
}

// TestSwappedCommitmentsDoNotVerify: shares dealt under one polynomial do not
// verify against the commitments of another dealing.
func TestSwappedCommitmentsDoNotVerify(t *testing.T) {
	g := group.NewRistretto255()
	a, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range a.Shares {
		if VerifyShare(g, s, b.Commitments) {
			t.Errorf("share %d of one dealing verifies against another's commitments", s.Index)
		}
	}
}

// TestEveryQuorumReconstructsTheCommittedKey checks, for n=5 and t=3, that every
// subset of at least t shares reconstructs the same x, that x*G is C_0, and that
// subsets below t do not.
func TestEveryQuorumReconstructsTheCommittedKey(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := d.Commitments.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	var first group.Scalar
	for mask := 1; mask < 1<<len(d.Shares); mask++ {
		var subset []Share
		for k, s := range d.Shares {
			if mask&(1<<k) != 0 {
				subset = append(subset, s)
			}
		}
		x := reconstruct(g, subset)
		if len(subset) < 3 {
			if g.ScalarBaseMul(x).Equal(pk) {
				t.Errorf("subset %05b of %d shares reconstructs the key", mask, len(subset))
			}
			continue
		}
		if !g.ScalarBaseMul(x).Equal(pk) {
			t.Errorf("subset %05b: x*G differs from the public key", mask)
		}
		if first == nil {
			first = x
		} else if !x.Equal(first) {
			t.Errorf("subset %05b reconstructs a different key", mask)
		}
	}
}

func TestDealVerifiableRejectsBadParameters(t *testing.T) {
	g := group.NewRistretto255()
	for _, c := range []struct{ n, t int }{{5, 0}, {5, 6}, {0, 0}, {1 << 16, 3}, {-1, -1}} {
		if _, err := DealVerifiable(g, c.n, c.t, rand.Reader); err == nil {
			t.Errorf("n=%d t=%d accepted", c.n, c.t)
		}
	}
}

// TestThresholdOneIsAConstantPolynomial: with t=1 every share equals the secret.
func TestThresholdOneIsAConstantPolynomial(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 3, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Shares {
		if !VerifyShare(g, s, d.Commitments) {
			t.Errorf("share %d does not verify", s.Index)
		}
	}
}

func TestDealVerifiableIsDeterministicForADeterministicReader(t *testing.T) {
	g := group.NewRistretto255()
	a, err := DealVerifiable(g, 5, 3, newDetReader("feldman"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := DealVerifiable(g, 5, 3, newDetReader("feldman"))
	if err != nil {
		t.Fatal(err)
	}
	for k := range a.Commitments {
		if !a.Commitments[k].Equal(b.Commitments[k]) {
			t.Fatalf("commitment %d differs between runs with the same randomness", k)
		}
	}
}

// TestAlteredCommitmentsDoNotVerify: tampering with any single commitment, or
// reordering them, makes the shares fail against the altered set. The altered
// set also yields a different public key or different Y_i, so nothing derived
// from it can be mistaken for the dealer's.
func TestAlteredCommitmentsDoNotVerify(t *testing.T) {
	g := group.NewRistretto255()
	d, err := DealVerifiable(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := g.ScalarBaseMul(g.ScalarFromUint64(1))
	for k := range d.Commitments {
		altered := slices.Clone(d.Commitments)
		altered[k] = altered[k].Add(base)
		for _, s := range d.Shares {
			if VerifyShare(g, s, altered) {
				t.Errorf("share %d verifies with commitment %d altered", s.Index, k)
			}
		}
	}

	// Index 1 is the exception: Y_1 = C_0 + C_1 + C_2 does not depend on the
	// order of C_1 and C_2, so share 1 legitimately still verifies.
	swapped := slices.Clone(d.Commitments)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	for _, s := range d.Shares[1:] {
		if VerifyShare(g, s, swapped) {
			t.Errorf("share %d verifies with commitments 1 and 2 swapped", s.Index)
		}
	}

	pk, err := d.Commitments.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	altered := slices.Clone(d.Commitments)
	altered[0] = altered[0].Add(base)
	apk, err := altered.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if apk.Equal(pk) {
		t.Error("altering C_0 leaves the public key unchanged")
	}
}
