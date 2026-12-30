package tally_test

import (
	"crypto/rand"
	"testing"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/tally"
)

type groupWithTrackedIdentity struct {
	group.Group
	usedIdentity bool
}

func (g *groupWithTrackedIdentity) Identity() group.Element {
	g.usedIdentity = true
	return g.Group.Identity()
}

func TestNew(t *testing.T) {
	g := &groupWithTrackedIdentity{Group: group.NewRistretto255()}
	if acc, err := tally.New(nil, 2); acc != nil || err == nil {
		t.Fatalf("New(nil, 2) = (%v, %v), want (nil, error)", acc, err)
	}
	for _, nOptions := range []int{-1, 0} {
		if acc, err := tally.New(g, nOptions); acc != nil || err == nil {
			t.Fatalf("New(g, %d) = (%v, %v), want (nil, error)", nOptions, acc, err)
		}
	}

	acc, err := tally.New(g, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !g.usedIdentity {
		t.Fatal("New did not use the supplied group's identity")
	}
	result := acc.Result()
	if len(result) != 2 {
		t.Fatalf("len(Result()) = %d, want 2", len(result))
	}
	identity := g.Group.Identity()
	for i, ct := range result {
		if !ct.A.Equal(identity) || !ct.B.Equal(identity) {
			t.Fatalf("initial total for option %d is not the identity ciphertext", i)
		}
	}
}

func TestAccumulatorAddsBallots(t *testing.T) {
	g := group.NewRistretto255()
	sk, pk, err := elgamal.GenerateKey(g, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint64{5, 2, 3}
	acc, err := tally.New(g, len(want))
	if err != nil {
		t.Fatal(err)
	}
	ballot := make([]elgamal.Ciphertext, len(want))
	for _, selected := range []int{0, 1, 2, 0, 2, 0, 1, 0, 2, 0} {
		for option := range ballot {
			var vote uint64
			if option == selected {
				vote = 1
			}
			ct, _, err := elgamal.EncryptRandom(pk, vote, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ballot[option] = *ct
		}
		if err := acc.Add(ballot); err != nil {
			t.Fatal(err)
		}
	}

	result := acc.Result()
	if len(result) != len(want) {
		t.Fatalf("len(Result()) = %d, want %d", len(result), len(want))
	}
	for i, count := range want {
		if !elgamal.DecryptToPoint(sk, &result[i]).Equal(elgamal.PointFromCount(g, count)) {
			t.Fatalf("decrypted total for option %d did not equal %d*G", i, count)
		}
	}
}

func TestAddRejectsInvalidBallotWithoutUpdatingTotals(t *testing.T) {
	g := group.NewRistretto255()
	acc, err := tally.New(g, 2)
	if err != nil {
		t.Fatal(err)
	}
	choice := elgamal.Ciphertext{A: g.Generator(), B: g.Generator()}
	for _, ballot := range [][]elgamal.Ciphertext{
		nil,
		{choice},
		{choice, choice, choice},
		{choice, {A: g.Generator()}},
		{choice, {B: g.Generator()}},
	} {
		if err := acc.Add(ballot); err == nil {
			t.Fatalf("Add(%v) succeeded, want an error", ballot)
		}
	}
	identity := g.Identity()
	for i, ct := range acc.Result() {
		if !ct.A.Equal(identity) || !ct.B.Equal(identity) {
			t.Fatalf("rejected ballot changed the total for option %d", i)
		}
	}
}

func TestResultIsSnapshot(t *testing.T) {
	g := group.NewRistretto255()
	acc, err := tally.New(g, 1)
	if err != nil {
		t.Fatal(err)
	}
	point := g.Generator()
	initial := acc.Result()
	if err := acc.Add([]elgamal.Ciphertext{{A: point, B: point}}); err != nil {
		t.Fatal(err)
	}
	if !initial[0].A.Equal(g.Identity()) || !initial[0].B.Equal(g.Identity()) {
		t.Fatal("Add changed a previously returned snapshot")
	}
	result := acc.Result()
	result[0] = *elgamal.Identity(g)
	current := acc.Result()[0]
	if !current.A.Equal(point) || !current.B.Equal(point) {
		t.Fatal("modifying the returned slice changed the accumulator")
	}
}
