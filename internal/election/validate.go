package election

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"unicode/utf8"

	"filippo.io/edwards25519"
	"golang.org/x/text/unicode/norm"

	"github.com/felicabrera/agora/crypto/group"
)

// Limits from section 3.1. maxOptions keeps a serialised ballot (99 + 192·C
// bytes, section 3.6) within FARO's 65,535-byte entry limit.
const (
	maxOptions = 340
	minQuorum  = 2

	// maxAuthorities bounds n. The encoding has room for 65,535 authorities,
	// but checking the published keys against the Feldman commitments grows
	// with n·t, and an election runs with a handful of custodians (the
	// reference configuration is n=5), so the bound keeps every manifest
	// cheap to validate without limiting any real ceremony.
	maxAuthorities = 255
)

// validate checks every rule of section 3.1 and of the v2 fields. It assumes
// the structure came from decode, so the counts fit their fields.
func validate(m *Manifest) error {
	if err := validateParameters(m); err != nil {
		return err
	}
	if err := validateKeys(group.NewRistretto255(), m); err != nil {
		return err
	}
	if err := validateFaro(m); err != nil {
		return err
	}
	if err := validateChannels(m); err != nil {
		return err
	}
	return nil
}

func validateParameters(m *Manifest) error {
	if m.Mode > ModeDeferred {
		return fmt.Errorf("election: unknown mode %d", m.Mode)
	}
	if len(m.Options) < 1 || len(m.Options) > maxOptions {
		return fmt.Errorf("election: need 1 <= C <= %d options, got %d", maxOptions, len(m.Options))
	}
	seen := make(map[string]bool, len(m.Options))
	for i, o := range m.Options {
		if err := validText(fmt.Sprintf("option %d", i+1), o); err != nil {
			return err
		}
		if seen[o] {
			return fmt.Errorf("election: option %q is listed twice", o)
		}
		seen[o] = true
	}
	n, t := len(m.VerificationKeys), len(m.Commitments)
	if t < minQuorum || t > n || n > maxAuthorities {
		return fmt.Errorf("election: need %d <= t <= n <= %d, got t=%d n=%d", minQuorum, maxAuthorities, t, n)
	}
	if m.MaxVotes < 1 {
		return errors.New("election: N must be at least 1")
	}
	return validInterval("election period", m.Period)
}

// validateKeys checks Y, the Y_i and the Feldman commitments: every element is
// a canonical encoding, Y is not the identity, F_0 = Y and, for every i,
// Y_i = Σ_k i^k·F_k (section 5.2). The last check is what lets each authority
// and any auditor confirm that the published keys come from one polynomial.
func validateKeys(g group.Group, m *Manifest) error {
	y, err := g.ElementFromBytes(m.ElectionKey[:])
	if err != nil {
		return fmt.Errorf("election: election key Y: %w", err)
	}
	if y.Equal(g.Identity()) {
		return errors.New("election: election key Y is the identity")
	}
	commitments := make([]group.Element, len(m.Commitments))
	for k, c := range m.Commitments {
		if commitments[k], err = g.ElementFromBytes(c[:]); err != nil {
			return fmt.Errorf("election: commitment F_%d: %w", k, err)
		}
	}
	if !commitments[0].Equal(y) {
		return errors.New("election: commitment F_0 is not the election key Y")
	}
	keys := make([]group.Element, len(m.VerificationKeys))
	for i, vk := range m.VerificationKeys {
		if keys[i], err = g.ElementFromBytes(vk[:]); err != nil {
			return fmt.Errorf("election: verification key Y_%d: %w", i+1, err)
		}
	}
	if keysMatchCommitments(g, m, keys, commitments) {
		return nil
	}
	// The batch check failed, so some key is wrong. Find which one, so the
	// organiser gets an error that names it.
	for i, yi := range keys {
		if !yi.Equal(evaluateCommitments(g, commitments, uint64(i)+1)) {
			return fmt.Errorf("election: verification key Y_%d does not match the commitments", i+1)
		}
	}
	panic("election: batch key check failed but every key matches its commitments")
}

// domainManifestKeys separates the hash that derives the batch weight from
// every other hash in the protocol (section 2.4).
const domainManifestKeys = "AGORA/v1/manifest-keys"

// keysMatchCommitments checks every Y_i = Σ_k i^k·F_k at once. Checking each
// key on its own costs n·t scalar multiplications; instead the n equations are
// combined with weights ρ^(i-1), so the check becomes
//
//	Σ_i ρ^(i-1)·Y_i = Σ_k c_k·F_k, with c_k = Σ_i ρ^(i-1)·i^k,
//
// which costs n + t scalar multiplications and n·t scalar-field operations.
// If some Y_i is off by D_i, the combined equation fails unless
// Σ_i ρ^(i-1)·D_i = 0, a nonzero polynomial of degree below n in ρ with at
// most n-1 roots. ρ is a hash of every key and commitment, so whoever chose
// them cannot pick ρ, and each attempt succeeds with probability at most
// (n-1)/l, about 2^-244 (Bellare and Rogaway, CCS 1993; the same small-exponent
// batching as Bellare, Garay and Rabin, EUROCRYPT 1998). An honest manifest
// always passes, so the result is the same as checking each key.
func keysMatchCommitments(g group.Group, m *Manifest, keys, commitments []group.Element) bool {
	h := sha512.New()
	h.Write([]byte(domainManifestKeys))
	h.Write(m.ElectionKey[:])
	for _, k := range m.VerificationKeys {
		h.Write(k[:])
	}
	for _, f := range m.Commitments {
		h.Write(f[:])
	}
	rho := g.ScalarFromUniformBytes(h.Sum(nil))

	coeffs := make([]group.Scalar, len(commitments))
	for k := range coeffs {
		coeffs[k] = g.NewScalar()
	}
	left := g.Identity()
	weight := g.ScalarFromUint64(1)
	for i, yi := range keys {
		left = left.Add(yi.ScalarMul(weight))
		x := g.ScalarFromUint64(uint64(i) + 1)
		term := weight // weight·i^k, starting at k = 0
		for k := range coeffs {
			coeffs[k] = coeffs[k].Add(term)
			term = term.Mul(x)
		}
		weight = weight.Mul(rho)
	}
	right := g.Identity()
	for k, f := range commitments {
		right = right.Add(f.ScalarMul(coeffs[k]))
	}
	return left.Equal(right)
}

// evaluateCommitments returns Σ_k i^k·F_k by Horner's rule, from the highest
// degree down.
func evaluateCommitments(g group.Group, commitments []group.Element, i uint64) group.Element {
	x := g.ScalarFromUint64(i)
	acc := commitments[len(commitments)-1]
	for k := len(commitments) - 2; k >= 0; k-- {
		acc = acc.ScalarMul(x).Add(commitments[k])
	}
	return acc
}

func validateFaro(m *Manifest) error {
	if err := validText("FARO origin", m.FaroOrigin); err != nil {
		return err
	}
	if err := validEd25519("FARO key", m.FaroKey); err != nil {
		return err
	}
	if err := validEd25519("acceptance-promise key", m.PromiseKey); err != nil {
		return err
	}
	if m.InclusionDeadline == 0 {
		return errors.New("election: the inclusion deadline must be positive")
	}
	switch m.Extension {
	case ExtensionDisabled:
		if m.ExtensionThreshold != 0 || m.ExtensionMax != 0 {
			return errors.New("election: extension disabled but threshold or maximum is not zero")
		}
	case ExtensionOnOutage:
		if m.ExtensionThreshold == 0 || m.ExtensionMax == 0 {
			return errors.New("election: extension on outage needs a positive threshold and maximum")
		}
	default:
		return fmt.Errorf("election: unknown extension policy %d", m.Extension)
	}
	if int(m.WitnessQuorum) > len(m.Witnesses) {
		return fmt.Errorf("election: witness quorum k=%d exceeds the %d witnesses", m.WitnessQuorum, len(m.Witnesses))
	}
	names := make(map[string]bool, len(m.Witnesses))
	keys := make(map[Key]bool, len(m.Witnesses))
	for _, w := range m.Witnesses {
		if err := validText("witness name", w.Name); err != nil {
			return err
		}
		if err := validEd25519(fmt.Sprintf("key of witness %q", w.Name), w.Key); err != nil {
			return err
		}
		if names[w.Name] {
			return fmt.Errorf("election: witness %q is listed twice", w.Name)
		}
		if keys[w.Key] {
			return fmt.Errorf("election: witness %q reuses another witness's key", w.Name)
		}
		names[w.Name], keys[w.Key] = true, true
	}
	return nil
}

// validateChannels checks the v2 fields (decisions 3, 6 and 7).
func validateChannels(m *Manifest) error {
	if m.Remote == nil && m.InPerson == nil {
		return errors.New("election: the election has no channel")
	}
	// Every seat belongs to exactly one channel or station (decision 3), so the
	// seats committed to across all of them cannot exceed the roll bound N.
	var seats uint64
	addSeats := func(what string, r Roll) error {
		if r.Seats == 0 {
			return fmt.Errorf("election: %s has no seats", what)
		}
		if seats > m.MaxVotes || r.Seats > m.MaxVotes-seats {
			return fmt.Errorf("election: the channels and stations hold more seats than N=%d", m.MaxVotes)
		}
		seats += r.Seats
		return nil
	}
	if r := m.Remote; r != nil {
		if err := validSession("remote channel", r.Period, m.Period); err != nil {
			return err
		}
		if err := addSeats("the remote channel", r.Roll); err != nil {
			return err
		}
	}
	p := m.InPerson
	if p == nil {
		return nil
	}
	if len(p.Tables) == 0 {
		return errors.New("election: the in-person channel declares no stations or urns")
	}
	tables := make(map[string]bool, len(p.Tables))
	urnIDs := make(map[string]bool, len(p.Tables)+len(p.Reserves))
	urnKeys := make(map[Key]bool, len(p.Tables)+len(p.Reserves))
	// addUrn enforces that an urn is assigned to one station at most and is
	// never both assigned and a reserve (decision 3), by identifier and by key:
	// two urns sharing a key could sign each other's batches.
	addUrn := func(role string, u Urn) error {
		if u.ID == "" {
			return fmt.Errorf("election: %s has no urn identifier", role)
		}
		if err := validText("urn identifier of "+role, u.ID); err != nil {
			return err
		}
		if err := validEd25519("key of urn "+fmt.Sprintf("%q", u.ID), u.Key); err != nil {
			return err
		}
		if urnIDs[u.ID] {
			return fmt.Errorf("election: urn %q is declared more than once", u.ID)
		}
		if urnKeys[u.Key] {
			return fmt.Errorf("election: urn %q reuses another urn's key", u.ID)
		}
		urnIDs[u.ID], urnKeys[u.Key] = true, true
		return nil
	}
	for i := range p.Tables {
		t := &p.Tables[i]
		if err := validText("station identifier", t.ID); err != nil {
			return err
		}
		if tables[t.ID] {
			return fmt.Errorf("election: station %q is listed twice", t.ID)
		}
		tables[t.ID] = true
		name := fmt.Sprintf("station %q", t.ID)
		if err := addUrn(name, t.Urn); err != nil {
			return err
		}
		if err := addSeats(name, t.Roll); err != nil {
			return err
		}
		if err := validateSchedule(name, t, m.Period); err != nil {
			return err
		}
	}
	for _, u := range p.Reserves {
		if err := addUrn("a reserve", u); err != nil {
			return err
		}
	}
	switch {
	case len(p.Reserves) > 0 && len(p.TransferMedia) == 0:
		return errors.New("election: reserve urns are declared but no transfer medium to hand over to them")
	case len(p.Reserves) == 0 && len(p.TransferMedia) > 0:
		return errors.New("election: transfer media are declared but no reserve urn to receive them")
	}
	media := make(map[string]bool, len(p.TransferMedia))
	for _, id := range p.TransferMedia {
		if err := validText("transfer medium identifier", id); err != nil {
			return err
		}
		if media[id] {
			return fmt.Errorf("election: transfer medium %q is listed twice", id)
		}
		media[id] = true
	}
	return nil
}

// validateSchedule checks a station's sessions or route. Its urn is the only
// one active at the station, so sessions that overlap would let the same urn
// run two sessions at once; for an itinerant urn they would also put it in two
// places at once. Both are rejected by requiring each session to close no later
// than the next one opens.
func validateSchedule(name string, t *Table, period Interval) error {
	var sessions []Interval
	if t.Itinerant {
		if len(t.Route) == 0 {
			return fmt.Errorf("election: itinerant %s has no stops", name)
		}
		for _, s := range t.Route {
			if err := validText("stop place of "+name, s.Place); err != nil {
				return err
			}
			sessions = append(sessions, s.Session)
		}
	} else {
		if err := validText("place of "+name, t.Place); err != nil {
			return err
		}
		if len(t.Sessions) == 0 {
			return fmt.Errorf("election: %s has no sessions", name)
		}
		sessions = t.Sessions
	}
	for i, s := range sessions {
		what := fmt.Sprintf("session %d of %s", i+1, name)
		if err := validSession(what, s, period); err != nil {
			return err
		}
		if i > 0 && s.Open.Before(sessions[i-1].Close) {
			return fmt.Errorf("election: %s overlaps or precedes the one before it on the same urn", what)
		}
	}
	return nil
}

func validInterval(what string, iv Interval) error {
	if !iv.Open.Before(iv.Close) {
		return fmt.Errorf("election: %s must open before it closes", what)
	}
	return nil
}

// validSession checks that a session opens before it closes and lies within
// the election period.
func validSession(what string, s, period Interval) error {
	if err := validInterval(what, s); err != nil {
		return err
	}
	if s.Open.Before(period.Open) || s.Close.After(period.Close) {
		return fmt.Errorf("election: %s falls outside the election period", what)
	}
	return nil
}

// validText enforces section 3.1 on text: non-empty, valid UTF-8 and in NFC.
func validText(what, s string) error {
	switch {
	case s == "":
		return fmt.Errorf("election: %s is empty", what)
	case !utf8.ValidString(s):
		return fmt.Errorf("election: %s is not valid UTF-8", what)
	case !norm.NFC.IsNormalString(s):
		return fmt.Errorf("election: %s is not in Unicode normalization form C", what)
	}
	return nil
}

// validEd25519 accepts only a canonical encoding of a point outside the
// small-order subgroup. edwards25519.SetBytes alone accepts non-canonical
// encodings, so the key is re-encoded and compared; a small-order point is the
// identity once multiplied by the cofactor.
func validEd25519(what string, k Key) error {
	p, err := new(edwards25519.Point).SetBytes(k[:])
	if err != nil {
		return fmt.Errorf("election: %s is not a valid Ed25519 key: %w", what, err)
	}
	if !bytes.Equal(p.Bytes(), k[:]) {
		return fmt.Errorf("election: %s is not canonically encoded", what)
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return fmt.Errorf("election: %s has small order", what)
	}
	return nil
}
