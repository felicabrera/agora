package threshold

import (
	"crypto/rand"
	"slices"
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

// keysOf returns the verification keys of shares in index order, keys[i-1] =
// Y_i, the way the manifest lists them.
func keysOf(g group.Group, shares []Share) []group.Element {
	keys := make([]group.Element, len(shares))
	for _, s := range shares {
		keys[s.Index-1] = s.VerificationKey(g)
	}
	return keys
}

// TestEveryQuorumCombinesToXA tries every subset of the five authorities. Each
// subset of at least t verified partials must combine to exactly x*A, and each
// smaller one must be rejected.
func TestEveryQuorumCombinesToXA(t *testing.T) {
	g, x, A, keys, partials := dealProofs(t)
	const thresh = 3
	want := A.ScalarMul(x)
	for mask := 1; mask < 1<<len(partials); mask++ {
		var subset []PartialDecryption
		for k := range partials {
			if mask&(1<<k) != 0 {
				subset = append(subset, partials[k])
			}
		}
		got, err := Combine(g, thresh, testElectionID, keys, A, subset)
		if len(subset) < thresh {
			if err == nil {
				t.Errorf("subset %05b: Combine accepted %d < t partials", mask, len(subset))
			}
			continue
		}
		if err != nil {
			t.Errorf("subset %05b: Combine: %v", mask, err)
			continue
		}
		if !got.XA.Equal(want) {
			t.Errorf("subset %05b: Combine did not yield x*A", mask)
		}
		if len(got.S) != len(subset) || len(got.Invalid) != 0 {
			t.Errorf("subset %05b: S = %v, Invalid = %v, want every index in S", mask, got.S, got.Invalid)
		}
	}
}

// TestThresholdDecryptsEndToEnd encrypts with crypto/elgamal under the dealt
// key, has a quorum of authorities decrypt, and recovers the message, both for
// single ciphertexts and for a homomorphic tally.
func TestThresholdDecryptsEndToEnd(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3
	x, shares, err := Deal(g, n, thresh, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := elgamal.PublicKeyFrom(g, x)
	keys := keysOf(g, shares)

	decrypt := func(ct *elgamal.Ciphertext, quorum []Share) group.Element {
		t.Helper()
		partials := make([]PartialDecryption, len(quorum))
		for k, s := range quorum {
			partials[k] = mustPartial(t, g, s, ct.A)
		}
		res, err := Combine(g, thresh, testElectionID, keys, ct.A, partials)
		if err != nil {
			t.Fatalf("Combine: %v", err)
		}
		return ct.B.Sub(res.XA)
	}

	tally := elgamal.Identity(g)
	var sum uint64
	for _, m := range []uint64{0, 1, 1, 7} {
		ct, _, err := elgamal.EncryptRandom(pk, m, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !decrypt(ct, shares[:thresh]).Equal(elgamal.PointFromCount(g, m)) {
			t.Fatalf("quorum failed to decrypt %d", m)
		}
		tally = elgamal.Add(tally, ct)
		sum += m
	}
	quorum := []Share{shares[1], shares[3], shares[4]}
	if !decrypt(tally, quorum).Equal(elgamal.PointFromCount(g, sum)) {
		t.Fatalf("quorum failed to decrypt the tally %d", sum)
	}
}

// TestSubThresholdCannotDecrypt is the safety property: interpolating t-1
// shares, even honest ones, does not recover the plaintext. Combine refuses to
// try (see TestCombineRejectsMalformedQuorums); this checks the mathematics
// underneath.
func TestSubThresholdCannotDecrypt(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3
	x, shares, err := Deal(g, n, thresh, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := elgamal.PublicKeyFrom(g, x)
	ct, _, err := elgamal.EncryptRandom(pk, 1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	partials := []PartialDecryption{mustPartial(t, g, shares[0], ct.A), mustPartial(t, g, shares[1], ct.A)}
	if ct.B.Sub(interpolate(g, partials)).Equal(elgamal.PointFromCount(g, 1)) {
		t.Fatal("t-1 shares recovered the plaintext: threshold is broken")
	}
}

// TestCombineRejectsMalformedQuorums covers the rules of the Especificación
// Criptográfica, section 5.5. The repeated authority case is the failure mode
// that first motivated validating Combine's input: Lagrange interpolation is
// undefined over repeated indices, and because ristretto255 defines the inverse
// of zero as zero, the degenerate denominator produced a well-formed but wrong
// x*A instead of an error.
func TestCombineRejectsMalformedQuorums(t *testing.T) {
	g, _, A, keys, partials := dealProofs(t)
	const thresh = 3
	p1, p2, p3, p4 := partials[0], partials[1], partials[2], partials[3]
	forged := PartialDecryption{Index: 4, D: p4.D.Add(g.Generator()), Proof: p4.Proof}
	withoutKey3 := []group.Element{keys[0], keys[1], nil, keys[3], keys[4]}

	cases := []struct {
		name     string
		t        int
		keys     []group.Element
		partials []PartialDecryption
	}{
		{"empty", thresh, keys, nil},
		{"t-1 valid partials", thresh, keys, []PartialDecryption{p1, p2}},
		// Index 0 evaluates the polynomial at its constant term, which is the
		// secret itself. It is never dealt, so it must never be accepted.
		{"index zero", thresh, keys, []PartialDecryption{{Index: 0, D: p1.D, Proof: p1.Proof}, p2, p3}},
		{"index beyond n", thresh, keys, []PartialDecryption{{Index: 6, D: p1.D, Proof: p1.Proof}, p2, p3}},
		{"index beyond u16", thresh, keys, []PartialDecryption{{Index: maxIndex + 1, D: p1.D, Proof: p1.Proof}, p2, p3}},
		{"repeated authority", thresh, keys, []PartialDecryption{p1, p1, p2}},
		{"repeated authority with t met", thresh, keys, []PartialDecryption{p1, p2, p3, p1}},
		{"missing verification key", thresh, withoutKey3, []PartialDecryption{p1, p2, p3}},
		{"no verification keys", thresh, nil, []PartialDecryption{p1, p2, p3}},
		{"missing value", thresh, keys, []PartialDecryption{{Index: 1, Proof: p1.Proof}, p2, p3}},
		// A forged partial is left out of S, which leaves only t-1.
		{"one forged among t", thresh, keys, []PartialDecryption{p1, p2, forged}},
		{"t zero", 0, keys, []PartialDecryption{p1, p2, p3}},
		{"t beyond n", 6, keys, []PartialDecryption{p1, p2, p3, p4, partials[4]}},
	}
	for _, tc := range cases {
		if _, err := Combine(g, tc.t, testElectionID, tc.keys, A, tc.partials); err == nil {
			t.Errorf("%s: Combine = nil error, want an error", tc.name)
		}
	}

	// Each proof is bound to its election and ciphertext, so the same honest
	// quorum is rejected under another election_id or another A.
	quorum := []PartialDecryption{p1, p2, p3}
	otherElection := testElectionID
	otherElection[31] ^= 0x80
	if _, err := Combine(g, thresh, otherElection, keys, A, quorum); err == nil {
		t.Error("Combine accepted proofs made for another election")
	}
	if _, err := Combine(g, thresh, testElectionID, keys, A.Add(g.Generator()), quorum); err == nil {
		t.Error("Combine accepted proofs made for another ciphertext")
	}
	if _, err := Combine(g, thresh, testElectionID, keys, A, quorum); err != nil {
		t.Errorf("Combine rejected the honest quorum the cases above derive from: %v", err)
	}
}

// TestCombineExcludesInvalidProofsFromS follows the Especificación
// Criptográfica, section 5.5: S holds only the partials whose proof verifies,
// the interpolation runs over S, and the authorities left out are reported so
// that the caller blocks publication (RF-14, CU-10).
func TestCombineExcludesInvalidProofsFromS(t *testing.T) {
	g, x, A, keys, partials := dealProofs(t)
	const thresh = 3
	p1, p2, p3, p4, p5 := partials[0], partials[1], partials[2], partials[3], partials[4]
	forged := PartialDecryption{Index: 4, D: p4.D.Add(g.Generator()), Proof: p4.Proof}
	badS := PartialDecryption{Index: 2, D: p2.D, Proof: DecryptionProof{C: p2.Proof.C, S: p2.Proof.S.Add(g.ScalarFromUint64(1))}}

	cases := []struct {
		name        string
		partials    []PartialDecryption
		wantS       []uint64
		wantInvalid []uint64
	}{
		{"forged D", []PartialDecryption{forged, p1, p2, p3}, []uint64{1, 2, 3}, []uint64{4}},
		{"altered s", []PartialDecryption{p1, badS, p3, p5}, []uint64{1, 3, 5}, []uint64{2}},
		{"two invalid, t valid", []PartialDecryption{p5, forged, badS, p3, p1}, []uint64{1, 3, 5}, []uint64{2, 4}},
	}
	for _, tc := range cases {
		res, err := Combine(g, thresh, testElectionID, keys, A, tc.partials)
		if err != nil {
			t.Errorf("%s: Combine: %v", tc.name, err)
			continue
		}
		if !slices.Equal(res.S, tc.wantS) || !slices.Equal(res.Invalid, tc.wantInvalid) {
			t.Errorf("%s: S = %v, Invalid = %v, want %v and %v", tc.name, res.S, res.Invalid, tc.wantS, tc.wantInvalid)
		}
		if !res.XA.Equal(A.ScalarMul(x)) {
			t.Errorf("%s: Combine over S did not yield x*A", tc.name)
		}
	}
}

// TestEmptyTallyDecryptsToZero covers an election with no accepted ballots.
// The aggregate starts from the identity (Especificación Criptográfica,
// section 3.8), so A is the identity and every honest D_i is too. Nothing in
// sections 5.4 or 5.5 rejects that, and the result has to be a count of 0. A
// D_i that is not the identity must still fail its proof.
func TestEmptyTallyDecryptsToZero(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh = 5, 3
	_, shares, err := Deal(g, n, thresh, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := keysOf(g, shares)
	empty := elgamal.Identity(g)

	var partials []PartialDecryption
	for _, s := range shares[:thresh] {
		partials = append(partials, mustPartial(t, g, s, empty.A))
	}
	res, err := Combine(g, thresh, testElectionID, keys, empty.A, partials)
	if err != nil {
		t.Fatalf("Combine over an empty tally: %v", err)
	}
	if !empty.B.Sub(res.XA).Equal(elgamal.PointFromCount(g, 0)) {
		t.Fatal("an empty tally did not decrypt to 0")
	}

	forged := partials[0]
	forged.D = g.Generator()
	if VerifyPartial(g, testElectionID, keys[0], empty.A, forged) {
		t.Fatal("a non-identity D_i verified against an identity A")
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
func dealProofs(t *testing.T) (g group.Group, x group.Scalar, A group.Element, keys []group.Element, partials []PartialDecryption) {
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
	keys = keysOf(g, shares)
	for _, s := range shares {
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
		if !VerifyPartial(g, testElectionID, keys[p.Index-1], A, p) {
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
	y1, y2 := keys[0], keys[1]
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
		{"altered D", y1, A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D.Add(g.Generator()), Proof: p1.Proof}},
		{"D of another authority", y1, A, testElectionID,
			PartialDecryption{Index: 1, D: p2.D, Proof: p1.Proof}},
		{"proof relabelled to another index", y2, A, testElectionID,
			PartialDecryption{Index: 2, D: p1.D, Proof: p1.Proof}},
		{"proof of another index", y1, A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: p2.Proof}},
		{"another election", y1, A, otherElection, p1},
		{"another A", y1, otherA, testElectionID, p1},
		{"altered c", y1, A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: DecryptionProof{C: p1.Proof.C.Add(one), S: p1.Proof.S}}},
		{"altered s", y1, A, testElectionID,
			PartialDecryption{Index: 1, D: p1.D, Proof: DecryptionProof{C: p1.Proof.C, S: p1.Proof.S.Add(one)}}},
		{"index zero", y1, A, testElectionID,
			PartialDecryption{Index: 0, D: p1.D, Proof: p1.Proof}},
		{"index beyond u16", y1, A, testElectionID,
			PartialDecryption{Index: 1 + 1<<16, D: p1.D, Proof: p1.Proof}},
		{"missing D", y1, A, testElectionID,
			PartialDecryption{Index: 1, Proof: p1.Proof}},
		{"missing proof", y1, A, testElectionID,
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
