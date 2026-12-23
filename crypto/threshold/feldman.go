package threshold

import (
	"fmt"
	"io"

	"github.com/felicabrera/agora/crypto/group"
)

// Verifiable secret sharing (Feldman, "A Practical Scheme for Non-interactive
// Verifiable Secret Sharing", FOCS 1987).
//
// Shamir sharing alone gives an authority no way to tell a correct share from
// garbage: a faulty or malicious dealer can hand out values that do not lie on
// any degree-(t-1) polynomial, and the failure only shows up at tally time,
// when the authorities cannot decrypt. Feldman's scheme publishes a commitment
// C_k = a_k*G to every coefficient of f(z) = a_0 + a_1 z + … + a_{t-1} z^{t-1}.
// Share i = f(i) is then correct iff
//
//	x_i*G = Σ_k i^k · C_k
//
// which anyone holding the commitments can check without learning anything
// beyond what the commitments already reveal. C_0 = f(0)*G is the election
// public key, and the right-hand side is the verification key Y_i, so the same
// commitments give the public key and every Y_i that Combine needs. That is the
// output a dealerless DKG (Pedersen, EUROCRYPT '91) also ends with, which is
// what lets the dealer of ÁGORA Lite and the DKG of ÁGORA Pro be two
// implementations of one ceremony (architecture decision 4).
//
// The commitments hide the secret only computationally: C_0 = x*G is public by
// design, and the discrete logarithm assumption is what keeps x safe.

// Commitments are the Feldman commitments C_k = a_k*G to the coefficients of the
// sharing polynomial, k = 0..t-1. Its length is the threshold t.
type Commitments []group.Element

// Threshold returns t, the number of shares needed to reconstruct.
func (c Commitments) Threshold() int { return len(c) }

// PublicKey returns C_0 = f(0)*G, the public key of the shared secret.
func (c Commitments) PublicKey() (group.Element, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return c[0], nil
}

// VerificationKey returns Y_i = Σ_k i^k · C_k = f(i)*G, the verification key of
// authority i, computed from the commitments alone.
func (c Commitments) VerificationKey(g group.Group, i uint64) (group.Element, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	if i == 0 || i > maxIndex {
		return nil, fmt.Errorf("threshold: authority index %d is outside 1..%d", i, maxIndex)
	}
	x := g.ScalarFromUint64(i)
	// Horner in the exponent: ((C_{t-1})·i + C_{t-2})·i + … + C_0.
	acc := c[len(c)-1]
	for k := len(c) - 2; k >= 0; k-- {
		acc = acc.ScalarMul(x).Add(c[k])
	}
	return acc, nil
}

func (c Commitments) check() error {
	if len(c) == 0 {
		return fmt.Errorf("threshold: no commitments")
	}
	for k, e := range c {
		if e == nil {
			return fmt.Errorf("threshold: commitment %d is missing", k)
		}
	}
	return nil
}

// VerifyShare reports whether s lies on the polynomial committed to by c, that
// is whether s.Value*G = Σ_k s.Index^k · C_k. An index outside 1..65535, a
// missing value or malformed commitments are reported as invalid.
//
// It takes the commitments as input and never derives them from a share, so an
// authority runs it on what the dealer (or the DKG transcript) published.
func VerifyShare(g group.Group, s Share, c Commitments) bool {
	if s.Value == nil {
		return false
	}
	want, err := c.VerificationKey(g, s.Index)
	if err != nil {
		return false
	}
	return g.ScalarBaseMul(s.Value).Equal(want)
}

// Dealing is the public outcome of a verifiable dealing plus the shares to
// hand out. The secret and the polynomial are not part of it.
type Dealing struct {
	Shares      []Share     // secret; Shares[i-1] has Index i and goes only to authority i
	Commitments Commitments // Feldman commitments, public
}

// DealVerifiable samples a fresh secret x, splits it into n shares with
// threshold t, and returns the shares together with the Feldman commitments
// that let each authority verify its own.
//
// Unlike Deal it never returns x: the polynomial lives only inside this call
// and its references are dropped before returning, so the caller cannot keep
// the secret by accident. The public key is Commitments.PublicKey. The scalars
// are immutable values, so this releases them for collection but does not
// overwrite their memory; it narrows the window in which x is reachable, it does
// not make the dealer trustworthy (see the package comment).
func DealVerifiable(g group.Group, n, t int, rand io.Reader) (Dealing, error) {
	x, err := g.RandomScalar(rand)
	if err != nil {
		return Dealing{}, err
	}
	coeffs, err := samplePolynomial(g, x, n, t, rand)
	if err != nil {
		return Dealing{}, err
	}
	defer clear(coeffs)
	commitments := make(Commitments, t)
	for k, a := range coeffs {
		commitments[k] = g.ScalarBaseMul(a)
	}
	return Dealing{Shares: evaluateShares(g, coeffs, n), Commitments: commitments}, nil
}
