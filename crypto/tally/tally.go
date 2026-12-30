// Package tally accumulates encrypted ballots one at a time. It keeps one
// ciphertext per option and requires callers to serialize access to each
// accumulator. Independent accumulators can be used concurrently.
package tally

import (
	"errors"
	"fmt"
	"slices"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
)

// Accumulator holds the encrypted totals in ballot option order. Use New to
// construct one and call Add and Result from a single goroutine or under a lock.
type Accumulator struct {
	totals []elgamal.Ciphertext
}

// New makes an accumulator with nOptions identity ciphertexts in g.
func New(g group.Group, nOptions int) (*Accumulator, error) {
	if g == nil {
		return nil, errors.New("tally: missing group")
	}
	if nOptions < 1 {
		return nil, fmt.Errorf("tally: number of options must be positive, got %d", nOptions)
	}
	identity := elgamal.Identity(g)
	totals := make([]elgamal.Ciphertext, nOptions)
	for i := range totals {
		totals[i] = *identity
	}
	return &Accumulator{totals: totals}, nil
}

// Add sums a ballot into the running total. Callers supply verified ciphertexts
// in the accumulator's group and under the same election key, in manifest
// order. A wrong option count or a missing ciphertext component leaves the
// total unchanged.
func (a *Accumulator) Add(c []elgamal.Ciphertext) error {
	if len(c) != len(a.totals) {
		return fmt.Errorf("tally: got %d ciphertexts, want %d", len(c), len(a.totals))
	}
	for i, ct := range c {
		if ct.A == nil || ct.B == nil {
			return fmt.Errorf("tally: incomplete ciphertext at index %d", i)
		}
	}
	for i := range c {
		a.totals[i] = *elgamal.Add(&a.totals[i], &c[i])
	}
	return nil
}

// Result returns a snapshot of the encrypted totals. The slice owns its
// ciphertext structs, and the group elements are immutable.
func (a *Accumulator) Result() []elgamal.Ciphertext {
	return slices.Clone(a.totals)
}
