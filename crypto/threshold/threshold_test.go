package threshold

import (
	"crypto/rand"
	"testing"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
)

// testElectionID is the election every test partial decryption belongs to.
var testElectionID = [32]byte{0: 0xa6, 31: 0x01}

// mustPartial is PartialDecrypt for tests: it fails the test on error.
func mustPartial(t testing.TB, g group.Group, s Share, A group.Element) PartialDecryption {
	t.Helper()
	p, err := s.PartialDecrypt(g, testElectionID, A, rand.Reader)
	if err != nil {
		t.Fatalf("PartialDecrypt(index %d): %v", s.Index, err)
	}
	return p
}

// decryptWith recombines the given shares against ciphertext ct and returns the
// recovered plaintext point B - x*A.
func decryptWith(t testing.TB, g group.Group, shares []Share, ct *elgamal.Ciphertext) group.Element {
	t.Helper()
	partials := make([]PartialDecryption, len(shares))
	for k, s := range shares {
		partials[k] = mustPartial(t, g, s, ct.A)
	}
	xA, err := Combine(g, partials)
	if err != nil {
		panic("threshold: test helper combined an invalid quorum: " + err.Error())
	}
	return ct.B.Sub(xA)
}

func TestThresholdDecryptsWithQuorum(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3

	x, shares, err := Deal(g, n, thresh, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := elgamal.PublicKeyFrom(g, x)

	// Encrypt m=1 and recover it through a quorum of authorities.
	ct, _, err := elgamal.EncryptRandom(pk, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got := decryptWith(t, g, shares[:thresh], ct)
	want := elgamal.PointFromCount(g, 1)
	if !got.Equal(want) {
		t.Fatal("quorum of t shares failed to decrypt")
	}
}

func TestThresholdAnyQuorumAgrees(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3
	x, shares, _ := Deal(g, n, thresh, rand.Reader)
	pk := elgamal.PublicKeyFrom(g, x)
	ct, _, _ := elgamal.EncryptRandom(pk, 1, rand.Reader)

	// Two different quorums must recover the same plaintext point.
	a := decryptWith(t, g, []Share{shares[0], shares[1], shares[2]}, ct)
	b := decryptWith(t, g, []Share{shares[1], shares[3], shares[4]}, ct)
	if !a.Equal(b) {
		t.Fatal("different quorums disagreed on the decryption")
	}
	if !a.Equal(elgamal.PointFromCount(g, 1)) {
		t.Fatal("quorum decrypted to the wrong value")
	}
}

// TestSubThresholdCannotDecrypt is the safety property: t-1 shares must not
// recover the plaintext.
func TestSubThresholdCannotDecrypt(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3
	x, shares, _ := Deal(g, n, thresh, rand.Reader)
	pk := elgamal.PublicKeyFrom(g, x)
	ct, _, _ := elgamal.EncryptRandom(pk, 1, rand.Reader)

	got := decryptWith(t, g, shares[:thresh-1], ct) // only t-1 shares
	if got.Equal(elgamal.PointFromCount(g, 1)) {
		t.Fatal("t-1 shares recovered the plaintext: threshold is broken")
	}
}

func TestCombineRecoversKeyTimesA(t *testing.T) {
	// Combine of a quorum must equal x*A exactly.
	g := group.NewRistretto255()
	const n, thresh = 7, 4
	x, shares, _ := Deal(g, n, thresh, rand.Reader)

	a, _ := g.RandomScalar(rand.Reader)
	A := g.ScalarBaseMul(a)

	partials := make([]PartialDecryption, thresh)
	for k := 0; k < thresh; k++ {
		partials[k] = mustPartial(t, g, shares[k], A)
	}
	combined, err := Combine(g, partials)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	if !combined.Equal(A.ScalarMul(x)) {
		t.Fatal("Lagrange recombination did not yield x*A")
	}
}

// TestCombineRejectsRepeatedAuthority guards the failure mode that motivated
// validating Combine's input. Before it validated, a quorum containing the same
// authority twice produced a well-formed group element that was simply the wrong
// answer: Lagrange interpolation is undefined over repeated indices, and because
// ristretto255 defines the inverse of zero as zero, the degenerate denominator
// went unnoticed. A wrong x*A means a wrong tally, published with proofs and
// indistinguishable from a correct one.
func TestCombineRejectsRepeatedAuthority(t *testing.T) {
	g := group.NewRistretto255()
	_, shares, err := Deal(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	A := g.ScalarBaseMul(g.ScalarFromUint64(7))

	partials := []PartialDecryption{
		mustPartial(t, g, shares[0], A),
		mustPartial(t, g, shares[0], A), // the same authority, twice
		mustPartial(t, g, shares[1], A),
	}
	if _, err := Combine(g, partials); err == nil {
		t.Fatal("Combine accepted a quorum containing the same authority twice")
	}
}

func TestCombineRejectsMalformedQuorums(t *testing.T) {
	g := group.NewRistretto255()
	_, shares, err := Deal(g, 3, 2, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	A := g.ScalarBaseMul(g.ScalarFromUint64(3))
	valid := mustPartial(t, g, shares[0], A)

	cases := []struct {
		name     string
		partials []PartialDecryption
	}{
		{"empty", nil},
		// Index 0 evaluates the polynomial at its constant term, which is the
		// secret itself. It is never dealt, so it must never be accepted.
		{"index zero", []PartialDecryption{{Index: 0, D: A}, valid}},
		{"missing value", []PartialDecryption{{Index: 2, D: nil}, valid}},
	}
	for _, tc := range cases {
		if _, err := Combine(g, tc.partials); err == nil {
			t.Fatalf("%s: Combine = nil error, want an error", tc.name)
		}
	}
}

// TestSplitSecretRejectsIndicesBeyondUint16 checks the dealer never hands out
// an index the proof context cannot encode.
func TestSplitSecretRejectsIndicesBeyondUint16(t *testing.T) {
	g := group.NewRistretto255()
	if _, err := SplitSecret(g, g.ScalarFromUint64(1), maxIndex+1, 2, rand.Reader); err == nil {
		t.Fatalf("SplitSecret accepted n=%d", maxIndex+1)
	}
}

// dealProofs deals a Lite-sized (5, 3) key and returns, for a random A, every
// authority's verification key and honest partial decryption.
func dealProofs(t *testing.T) (g group.Group, x group.Scalar, A group.Element, keys map[uint64]group.Element, partials []PartialDecryption) {
	t.Helper()
	g = group.NewRistretto255()
	x, shares, err := Deal(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := g.RandomScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	A = g.ScalarBaseMul(a)
	keys = make(map[uint64]group.Element, len(shares))
	for _, s := range shares {
		keys[s.Index] = s.VerificationKey(g)
		partials = append(partials, mustPartial(t, g, s, A))
	}
	return g, x, A, keys, partials
}

func TestVerificationKeyIsShareTimesG(t *testing.T) {
	g := group.NewRistretto255()
	_, shares, err := Deal(g, 5, 3, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if !s.VerificationKey(g).Equal(g.Generator().ScalarMul(s.Value)) {
			t.Fatalf("Y_%d != x_%d*G", s.Index, s.Index)
		}
	}
}

func TestHonestPartialVerifies(t *testing.T) {
	g, _, A, keys, partials := dealProofs(t)
	for _, p := range partials {
		if !VerifyPartial(g, testElectionID, keys[p.Index], A, p) {
			t.Fatalf("honest partial decryption of authority %d did not verify", p.Index)
		}
	}
}

// TestVerifyPartialRejectsTampering covers every way the statement or the
// transcript can be changed: the claimed D_i, the index, the election, the
// ciphertext and each half of the proof.
func TestVerifyPartialRejectsTampering(t *testing.T) {
	g, _, A, keys, partials := dealProofs(t)
	p1, p2 := partials[0], partials[1]
	one := g.ScalarFromUint64(1)
	otherElection := testElectionID
	otherElection[0] ^= 0x01
	otherA := A.Add(g.Generator())

	cases := []struct {
		name string
		y, a group.Element
		eid  [32]byte
		p    PartialDecryption
	}{
		{"altered D", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D.Add(g.Generator()), Proof: p1.Proof}},
		{"D of another authority", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p2.D, Proof: p1.Proof}},
		{"proof relabelled to another index", keys[2], A, testElectionID,
			PartialDecryption{Index: 2, D: p1.D, Proof: p1.Proof}},
		{"proof of another index", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: p2.Proof}},
		{"another election", keys[1], A, otherElection, p1},
		{"another A", keys[1], otherA, testElectionID, p1},
		{"altered c", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: DecryptionProof{C: p1.Proof.C.Add(one), S: p1.Proof.S}}},
		{"altered s", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: DecryptionProof{C: p1.Proof.C, S: p1.Proof.S.Add(one)}}},
		{"index zero", keys[1], A, testElectionID,
			PartialDecryption{Index: 0, D: p1.D, Proof: p1.Proof}},
		{"index beyond u16", keys[1], A, testElectionID,
			PartialDecryption{Index: 1 + 1<<16, D: p1.D, Proof: p1.Proof}},
		{"missing D", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, Proof: p1.Proof}},
		{"missing proof", keys[1], A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D}},
		{"missing key", nil, A, testElectionID, p1},
	}
	for _, tc := range cases {
		if VerifyPartial(g, tc.eid, tc.y, tc.a, tc.p) {
			t.Errorf("%s: VerifyPartial accepted it", tc.name)
		}
	}
}

func TestPartialDecryptRejectsIndexOutOfRange(t *testing.T) {
	g := group.NewRistretto255()
	A := g.Generator()
	for _, i := range []uint64{0, maxIndex + 1} {
		s := Share{Index: i, Value: g.ScalarFromUint64(5)}
		if _, err := s.PartialDecrypt(g, testElectionID, A, rand.Reader); err == nil {
			t.Errorf("PartialDecrypt accepted index %d", i)
		}
	}
	// The largest encodable index still works.
	s := Share{Index: maxIndex, Value: g.ScalarFromUint64(5)}
	p, err := s.PartialDecrypt(g, testElectionID, A, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPartial(g, testElectionID, s.VerificationKey(g), A, p) {
		t.Fatalf("partial decryption at index %d did not verify", maxIndex)
	}
}
