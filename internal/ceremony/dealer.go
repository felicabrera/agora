package ceremony

import (
	"context"
	"fmt"

	"github.com/felicabrera/agora/crypto/threshold"
)

// Dealer is the ceremony of ÁGORA Lite: one party samples the secret, splits it
// with a verifiable sharing and hands out the shares.
//
// The trust it asks for is stated, not hidden. For the duration of Run the
// process holds the polynomial, and with it the election secret key. That is
// tolerable when the organisation already administers its own election, and it
// is the reason ÁGORA Pro replaces this with a dealerless DKG. What the dealer
// does give is a checkable result: every share verifies against the published
// commitments, so a corrupted or mistyped share is caught by its holder before
// the election and not at tally time.
//
// Run deletes the polynomial after dealing: the secret and the coefficients
// exist only inside threshold.DealVerifiable and are dropped before it returns,
// so neither the Dealer nor the caller ever holds them. In Go this releases the
// values for collection; it does not overwrite their memory.
type Dealer struct{}

// NewDealer returns the Lite ceremony.
func NewDealer() *Dealer { return &Dealer{} }

var _ Ceremony = (*Dealer)(nil)

// Run deals a fresh (T, N) key. Before returning it checks that every share
// verifies against the commitments it is about to publish, so a Result is
// never returned from a dealing that its own holders would reject.
func (*Dealer) Run(ctx context.Context, p Params) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, fmt.Errorf("ceremony: %w", err)
	}
	if p.Group == nil || p.Rand == nil {
		return Result{}, fmt.Errorf("ceremony: dealer needs a group and a source of randomness")
	}
	if err := checkParams(p.N, p.T); err != nil {
		return Result{}, err
	}
	d, err := threshold.DealVerifiable(p.Group, p.N, p.T, p.Rand)
	if err != nil {
		return Result{}, fmt.Errorf("ceremony: dealing the key: %w", err)
	}
	for _, s := range d.Shares {
		if !threshold.VerifyShare(p.Group, s, d.Commitments) {
			return Result{}, fmt.Errorf("ceremony: share %d does not verify against its own commitments", s.Index)
		}
	}
	pub, err := NewPublic(p.Group, p.N, d.Commitments)
	if err != nil {
		return Result{}, err
	}
	return Result{Public: pub, Shares: d.Shares}, nil
}
