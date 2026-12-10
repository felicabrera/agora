// Package threshold implements (t, n) threshold decryption of exponential
// ElGamal via Shamir secret sharing (Shamir, "How to Share a Secret", CACM
// 1979) applied to the decryption key.
//
// The secret key x is shared among n authorities so that any t of them can
// jointly decrypt, but any t-1 learn nothing. Each authority i holds a share
// x_i = f(i) of a degree-(t-1) polynomial f with f(0) = x. To decrypt a
// ciphertext (A, B) the authorities publish partial decryptions D_i = x_i*A;
// Lagrange interpolation "in the exponent" recombines them into x*A, after which
// the plaintext point is B - x*A. No authority ever reconstructs x.
//
// Proof of correct decryption. A partial decryption is not taken on the
// authority's word. Each authority i has a public verification key Y_i = x_i*G
// and publishes, with D_i, a Chaum-Pedersen proof (Chaum, Pedersen, "Wallet
// Databases with Observers", CRYPTO '92) that log_G(Y_i) = log_A(D_i), made
// non-interactive with the Fiat-Shamir transform (Fiat, Shamir, CRYPTO '86).
// The format follows the Especificación Criptográfica para AGORA:
//
//   - ctx = election_id || u16be(i), with election_id the 32-byte SHA-256 of the
//     election manifest and i in 1..65535 (section 2.4);
//   - the prover picks w, sets t1 = w*G and t2 = w*A, computes
//     c = H512("AGORA/v1/decryption-proof" || ctx || Y_i || A || D_i || t1 || t2)
//     reduced mod l, with elements in their canonical 32-byte encoding, and
//     answers s = w + c*x_i; the proof is (c, s) (section 5.4);
//   - the verifier recomputes t1 = s*G - c*Y_i and t2 = s*A - c*D_i and accepts
//     iff the challenge over them equals c (section 5.4);
//   - Combine verifies every proof and rejects the set, before interpolating, if
//     an index is 0 or repeated, a proof is invalid or fewer than t partials
//     remain (section 5.5).
//
// Binding the election in ctx stops a proof from being replayed in another
// election; binding the index stops one authority's proof from being presented
// as another's. Verification takes Y_i as input and never derives it from a
// share, so it works the same with the dealer's keys and with the DKG of
// ÁGORA Pro (architecture decision 4).
//
// One limitation is load-bearing and is stated here rather than discovered
// later.
//
// Trusted dealer. The polynomial is sampled in one place at setup, which means
// whoever runs the dealer briefly holds x. That is tolerable for ÁGORA Lite,
// where the organisation already administers its own election, but it is the
// weakest link in the threshold story. A dealerless distributed key generation
// (Pedersen, "A Threshold Cryptosystem without a Trusted Party", EUROCRYPT '91)
// removes the assumption and is the intended upgrade for ÁGORA Pro.
package threshold

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/felicabrera/agora/crypto/group"
)

// maxIndex is the largest authority index. The decryption proof context
// encodes the index as a big-endian uint16 (Especificación Criptográfica,
// section 2.4), so no share may be dealt beyond it.
const maxIndex = 1<<16 - 1

// Share is one authority's secret share x_i = f(i). Index is i (1-based; i=0 is
// the secret itself and is never handed out).
type Share struct {
	Index uint64
	Value group.Scalar
}

// domainDecryption is the Fiat-Shamir domain separator of the decryption proof
// (Especificación Criptográfica, section 5.4). It is part of the wire format:
// changing it invalidates every proof produced under the old string.
const domainDecryption = "AGORA/v1/decryption-proof"

// DecryptionProof is a Chaum-Pedersen proof (Chaum, Pedersen, "Wallet Databases
// with Observers", CRYPTO '92) that log_G(Y_i) = log_A(D_i): the authority that
// published D_i used the same secret x_i that its public verification key Y_i
// commits to.
type DecryptionProof struct {
	C group.Scalar // Fiat-Shamir challenge
	S group.Scalar // response w + c*x_i
}

// PartialDecryption is D_i = x_i*A, an authority's contribution to decrypting a
// ciphertext with first component A, together with the proof that it is
// correct.
type PartialDecryption struct {
	Index uint64
	D     group.Element
	Proof DecryptionProof
}

// VerificationKey returns the share's public verification key Y_i = x_i*G.
//
// It exists for the dealer, which is the only place that holds x_i and Y_i at
// the same time in ÁGORA Lite. Verification never calls it: VerifyPartial and
// Combine take Y_i as input, because with a distributed key generation the
// verification keys come from the DKG transcript and not from any share.
func (s Share) VerificationKey(g group.Group) group.Element {
	return g.ScalarBaseMul(s.Value)
}

// proofContext returns ctx = election_id || u16be(i) (Especificación
// Criptográfica, section 2.4). Binding the election stops a proof from being
// replayed in another election, and binding the index stops one authority's
// proof from being presented as another's.
func proofContext(electionID [32]byte, i uint64) ([]byte, error) {
	if i == 0 || i > maxIndex {
		return nil, fmt.Errorf("threshold: authority index %d is outside 1..%d", i, maxIndex)
	}
	ctx := make([]byte, len(electionID)+2)
	copy(ctx, electionID[:])
	binary.BigEndian.PutUint16(ctx[len(electionID):], uint16(i))
	return ctx, nil
}

// decryptionChallenge is the Fiat-Shamir challenge of the decryption proof:
//
//	c = H512("AGORA/v1/decryption-proof" || ctx || Y_i || A || D_i || t1 || t2) mod l
//
// with every element in its canonical 32-byte encoding, in that order. It is
// deliberately separate from the challenge function in crypto/zkp, so that the
// two transcripts can evolve independently.
func decryptionChallenge(g group.Group, ctx []byte, y, a, d, t1, t2 group.Element) group.Scalar {
	h := sha512.New()
	h.Write([]byte(domainDecryption))
	h.Write(ctx)
	for _, e := range []group.Element{y, a, d, t1, t2} {
		h.Write(e.Bytes())
	}
	return g.ScalarFromUniformBytes(h.Sum(nil))
}

// Deal samples a fresh secret x and splits it into n shares with threshold t.
// It returns x (so the caller can form the public key Y = x*G) together with the
// shares. In a real deployment x would be discarded immediately after dealing.
func Deal(g group.Group, n, t int, rand io.Reader) (group.Scalar, []Share, error) {
	if t < 1 || t > n {
		return nil, nil, fmt.Errorf("threshold: need 1 <= t <= n, got t=%d n=%d", t, n)
	}
	x, err := g.RandomScalar(rand)
	if err != nil {
		return nil, nil, err
	}
	shares, err := SplitSecret(g, x, n, t, rand)
	if err != nil {
		return nil, nil, err
	}
	return x, shares, nil
}

// SplitSecret shares a given secret x into n shares with threshold t. The
// polynomial is f(z) = x + a_1 z + … + a_{t-1} z^{t-1} with random coefficients;
// share i is f(i).
func SplitSecret(g group.Group, x group.Scalar, n, t int, rand io.Reader) ([]Share, error) {
	if t < 1 || t > n {
		return nil, fmt.Errorf("threshold: need 1 <= t <= n, got t=%d n=%d", t, n)
	}
	if n > maxIndex {
		return nil, fmt.Errorf("threshold: at most %d authorities, got n=%d", maxIndex, n)
	}
	// coeffs[0] is the secret; the remaining t-1 are random.
	coeffs := make([]group.Scalar, t)
	coeffs[0] = x
	for k := 1; k < t; k++ {
		c, err := g.RandomScalar(rand)
		if err != nil {
			return nil, err
		}
		coeffs[k] = c
	}

	shares := make([]Share, n)
	for idx := 1; idx <= n; idx++ {
		i := g.ScalarFromUint64(uint64(idx))
		// Horner evaluation: f(i) = ((…(c_{t-1})·i + c_{t-2})·i + …)·i + c_0.
		acc := coeffs[t-1]
		for k := t - 2; k >= 0; k-- {
			acc = acc.Mul(i).Add(coeffs[k])
		}
		shares[idx-1] = Share{Index: uint64(idx), Value: acc}
	}
	return shares, nil
}

// PartialDecrypt computes this authority's partial decryption D_i = x_i*A in
// the election electionID, with a proof that log_G(Y_i) = log_A(D_i)
// (Especificación Criptográfica, section 5.4). The proof nonce w is drawn from
// rand, which must be a cryptographically secure source: a repeated or
// predictable w reveals x_i.
func (s Share) PartialDecrypt(g group.Group, electionID [32]byte, A group.Element, rand io.Reader) (PartialDecryption, error) {
	ctx, err := proofContext(electionID, s.Index)
	if err != nil {
		return PartialDecryption{}, err
	}
	if s.Value == nil || A == nil {
		return PartialDecryption{}, fmt.Errorf("threshold: partial decryption for index %d needs a share and a ciphertext", s.Index)
	}
	w, err := g.RandomScalar(rand)
	if err != nil {
		return PartialDecryption{}, fmt.Errorf("threshold: sampling the proof nonce: %w", err)
	}
	y := g.ScalarBaseMul(s.Value)
	d := A.ScalarMul(s.Value)
	t1 := g.ScalarBaseMul(w)
	t2 := A.ScalarMul(w)
	c := decryptionChallenge(g, ctx, y, A, d, t1, t2)
	return PartialDecryption{
		Index: s.Index,
		D:     d,
		Proof: DecryptionProof{C: c, S: w.Add(c.Mul(s.Value))},
	}, nil
}

// VerifyPartial reports whether p carries a valid proof that p.D = x_i*A for
// the x_i behind the verification key y, in the election electionID. It
// recomputes t1 = s*G - c*Y_i and t2 = s*A - c*D_i and accepts iff the
// challenge over them equals c (Especificación Criptográfica, section 5.4).
// An index outside 1..65535 or a missing value is reported as invalid.
func VerifyPartial(g group.Group, electionID [32]byte, y, A group.Element, p PartialDecryption) bool {
	ctx, err := proofContext(electionID, p.Index)
	if err != nil || y == nil || A == nil || p.D == nil || p.Proof.C == nil || p.Proof.S == nil {
		return false
	}
	t1 := g.ScalarBaseMul(p.Proof.S).Sub(y.ScalarMul(p.Proof.C))
	t2 := A.ScalarMul(p.Proof.S).Sub(p.D.ScalarMul(p.Proof.C))
	return decryptionChallenge(g, ctx, y, A, p.D, t1, t2).Equal(p.Proof.C)
}

// lagrangeAtZero returns the Lagrange basis coefficient λ_i evaluated at 0 for
// the interpolation set `indices`:
//
//	λ_i = Π_{j≠i} (0 - j)/(i - j)
//
// The caller must have validated that indices are distinct and non-zero. With a
// repeated index the denominator picks up a zero factor, and ristretto255
// defines the inverse of zero as zero rather than an error, so the result would
// be silently wrong instead of failing. Combine performs that validation.
func lagrangeAtZero(g group.Group, indices []uint64, i uint64) group.Scalar {
	num := g.ScalarFromUint64(1)
	den := g.ScalarFromUint64(1)
	si := g.ScalarFromUint64(i)
	for _, j := range indices {
		if j == i {
			continue
		}
		sj := g.ScalarFromUint64(j)
		num = num.Mul(sj.Neg())   // × (0 - j)
		den = den.Mul(si.Sub(sj)) // × (i - j)
	}
	return num.Mul(den.Invert())
}

// interpolate is Lagrange interpolation in the exponent:
//
//	Σ_i λ_i · D_i = Σ_i λ_i · x_i · A = f(0)·A = x·A
//
// It trusts its input completely: indices must be distinct and non-zero and
// every D_i must be proven. It stays unexported so that the only way to combine
// from outside the package is Combine, which checks all of that first.
func interpolate(g group.Group, partials []PartialDecryption) group.Element {
	indices := make([]uint64, len(partials))
	for k, p := range partials {
		indices[k] = p.Index
	}
	acc := g.Identity()
	for _, p := range partials {
		acc = acc.Add(p.D.ScalarMul(lagrangeAtZero(g, indices, p.Index)))
	}
	return acc
}

// Combine verifies the partial decryptions of the ciphertext with first
// component A in the election electionID and recombines them into x*A. keys
// holds the n public verification keys in index order, keys[i-1] = Y_i, as the
// election manifest lists them (Especificación Criptográfica, section 3.1); t
// is the threshold the key was dealt with. The caller then recovers the
// plaintext point as B - x*A.
//
// It applies the rules of the Especificación Criptográfica, section 5.5, before
// interpolating, and rejects the whole set if any of them fails:
//
//   - t is outside 1..n, or n is beyond 65535,
//   - an index is 0 or greater than n,
//   - an index appears more than once,
//   - a verification key in keys is missing,
//   - any proof is invalid,
//   - fewer than t partial decryptions remain.
//
// Why reject rather than skip. A partial with a bad proof is evidence that an
// authority misbehaved or that something between it and here is broken, and
// that has to surface as an error to whoever runs the tally, not be dropped
// quietly while the result is published anyway. The error names the authority.
//
// Why the index checks matter even with proofs. Lagrange interpolation is only
// defined over distinct, non-zero indices, and neither violation is
// self-announcing. A repeated index puts a zero factor in the denominator, and
// because ristretto255 defines the inverse of zero as zero, the result would be
// a well-formed group element that is simply the wrong answer. Index 0 is
// worse: f(0) is the secret itself, so accepting it would mean accepting a
// share that was never supposed to be handed out. A silently wrong result here
// is a wrong election result, published with proofs, that nobody can
// distinguish from a correct one.
//
// Why t is an input. Fewer than t correct partials interpolate a polynomial of
// the wrong degree, which again yields a well-formed but meaningless element.
// The function cannot tell that from the partials, so it has to be told t.
func Combine(g group.Group, t int, electionID [32]byte, keys []group.Element, A group.Element, partials []PartialDecryption) (group.Element, error) {
	n := len(keys)
	if n > maxIndex {
		return nil, fmt.Errorf("threshold: at most %d authorities, got n=%d", maxIndex, n)
	}
	if t < 1 || t > n {
		return nil, fmt.Errorf("threshold: need 1 <= t <= n, got t=%d n=%d", t, n)
	}
	for k, y := range keys {
		if y == nil {
			return nil, fmt.Errorf("threshold: no verification key for authority %d", k+1)
		}
	}
	if A == nil {
		return nil, fmt.Errorf("threshold: no ciphertext to combine partial decryptions for")
	}
	seen := make(map[uint64]struct{}, len(partials))
	for k, p := range partials {
		if p.Index == 0 {
			return nil, fmt.Errorf("threshold: partial decryption %d has index 0, which is the secret itself", k)
		}
		if p.Index > uint64(n) {
			return nil, fmt.Errorf("threshold: partial decryption %d has index %d, outside 1..%d", k, p.Index, n)
		}
		if _, dup := seen[p.Index]; dup {
			return nil, fmt.Errorf("threshold: authority %d submitted more than one partial decryption", p.Index)
		}
		seen[p.Index] = struct{}{}
	}
	if len(partials) < t {
		return nil, fmt.Errorf("threshold: %d partial decryptions, need at least t=%d", len(partials), t)
	}
	for _, p := range partials {
		if !VerifyPartial(g, electionID, keys[p.Index-1], A, p) {
			return nil, fmt.Errorf("threshold: authority %d: invalid decryption proof", p.Index)
		}
	}
	return interpolate(g, partials), nil
}
