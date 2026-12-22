// Package ceremony is the key ceremony of an election: the step that ends with
// the election public key, one verification key Y_i per authority and one secret
// share per authority.
//
// Why an interface. Architecture decision 4 says the dealer of ÁGORA Lite and
// the distributed key generation of ÁGORA Pro (Pedersen, "A Threshold
// Cryptosystem without a Trusted Party", EUROCRYPT '91) must produce the same
// output, so that tallying does not care how the key came to exist. Ceremony is
// that seam, and Result is that output. Everything downstream (the manifest's
// list of verification keys, threshold.Combine, the decryption proofs) consumes
// Result and nothing implementation-specific.
//
// The minimal shape is deliberate. Only the dealer exists today, so the
// interface carries exactly what both implementations must agree on: the
// parameters in, the common Result out. A DKG is interactive across machines and
// will need more (rounds, transport, complaints); that belongs to its own
// implementation, behind a Run that still returns this Result, and is not
// guessed at here.
//
// What the ceremony does not do. Delivering each share to its holder is the
// operator's job and has to happen over a channel the dealer trusts. This
// package only produces the material and the means to check it: every share
// comes with the Feldman commitments (crypto/threshold) against which its
// holder can verify it without trusting the dealer's word.
package ceremony

import (
	"context"
	"fmt"
	"io"

	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/threshold"
)

// Params are the inputs every ceremony takes.
type Params struct {
	Group group.Group
	N     int       // number of authorities
	T     int       // authorities needed to decrypt, 1 <= T <= N
	Rand  io.Reader // cryptographically secure randomness
}

// Public is the part of the outcome that is published: it goes in the election
// manifest and lets anyone verify decryption proofs.
type Public struct {
	N, T             int
	PublicKey        group.Element         // the election public key, C_0
	Commitments      threshold.Commitments // Feldman commitments; len == T
	VerificationKeys []group.Element       // Y_i in index order, VerificationKeys[i-1] = Y_i
}

// Result is what a ceremony produces, whoever ran it.
//
// Public is the same for every implementation and every participant. Shares is
// not: it holds only the secret shares this run is custodian of, each with its
// own Index, and callers must not assume it has N entries or any order. The
// Lite dealer is custodian of all N shares until it hands them out, so its
// Result has all of them. A participant of the Pro DKG is custodian of its own
// share only, so its Result has exactly one, and no single Run ever returns a
// quorum. That keeps the dealerless custody of decision 4 inside the contract.
//
// The custody holds after the ceremony too: a share never leaves its holder.
// Each holder uses it locally to compute a partial decryption with its proof
// (threshold.Share.PartialDecrypt), and whoever combines receives only those
// partials (threshold.Combine), never the shares themselves.
type Result struct {
	Public Public
	// Shares are secret; each goes to, or stays with, exactly one holder.
	Shares []threshold.Share
}

// Ceremony generates the election key material.
type Ceremony interface {
	Run(ctx context.Context, p Params) (Result, error)
}

// NewPublic derives the published outcome from the Feldman commitments alone:
// the public key is C_0 and Y_i = Σ_k i^k · C_k. Every implementation builds its
// Public through it, so Lite and Pro cannot disagree on how Y_i is derived. For
// a DKG the commitments are the sum of the participants' commitments.
func NewPublic(g group.Group, n int, c threshold.Commitments) (Public, error) {
	t := c.Threshold()
	if err := checkParams(n, t); err != nil {
		return Public{}, err
	}
	pk, err := c.PublicKey()
	if err != nil {
		return Public{}, fmt.Errorf("ceremony: %w", err)
	}
	keys := make([]group.Element, n)
	for i := 1; i <= n; i++ {
		keys[i-1], err = c.VerificationKey(g, uint64(i))
		if err != nil {
			return Public{}, fmt.Errorf("ceremony: verification key of authority %d: %w", i, err)
		}
	}
	return Public{N: n, T: t, PublicKey: pk, Commitments: c, VerificationKeys: keys}, nil
}

// maxAuthorities mirrors the limit of crypto/threshold, which encodes the index
// of an authority as a uint16 in the decryption proof.
const maxAuthorities = 1<<16 - 1

func checkParams(n, t int) error {
	if t < 1 || t > n {
		return fmt.Errorf("ceremony: need 1 <= t <= n, got t=%d n=%d", t, n)
	}
	if n > maxAuthorities {
		return fmt.Errorf("ceremony: at most %d authorities, got n=%d", maxAuthorities, n)
	}
	return nil
}
