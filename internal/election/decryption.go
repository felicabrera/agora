package election

// Decryption of the result and the rule that decides when it is publishable.
//
// After the close, the coordinator publishes the aggregate (Atot_j, Btot_j) of
// every option j (Especificación Criptográfica, section 3.8). Each authority i
// recomputes it from the log and answers with D_i,j = x_i*Atot_j and a
// Chaum-Pedersen proof for every option (sections 5.3 and 5.4). Decryption
// collects those answers and is the only way to obtain a Result, which is what
// the result package of section 5.8 is built from.
//
// The rule. A result becomes publishable only through Publish, and Publish
// takes the output of threshold.Combine for every option as its evidence. It
// refuses while:
//
//   - any authority has submitted a partial whose proof does not verify. The
//     combiner could still interpolate over the valid ones (section 5.5), but
//     RF-14, CU-10 and PT-07 of the Segunda Entrega de Ingeniería require that
//     an invalid partial blocks the publication and that the incident names the
//     authority. The block does not lift by itself: the authority's submission
//     is kept, as the incident, and resolving it is for the electoral
//     commission.
//   - fewer than t authorities have submitted valid partials (|S| < t). With
//     t-1 the interpolation yields a well-formed point that does not prove a
//     correct decryption.
//
// Concurrency (row C-12 of section 4.13 of the Segunda Entrega de Ingeniería,
// and of docs/architecture.md). The aggregate is pinned by its hash before any
// partial is requested, and a submission must name that hash, so partials over
// two different aggregates are never combined. Each authority has at most one
// submission, as UNIQUE (election_id, authority index) does in storage: an
// identical repeat is accepted again (rule 4, idempotent by authority index)
// and a different one is rejected. Combining and publishing is one state
// transition under the lock, so there is exactly one publication and no
// partial can arrive between the combination and the publication. PT-33 is
// TestConcurrentSubmissionsAndPublication, run with go test -race.
//
// This is the in-memory rule. internal/storage will persist the same state with
// the constraints above; it does not change the rule.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/threshold"
)

// domainAggregate separates the hash that pins the aggregate. The hash is
// internal to the coordinator and the authorities while the partials are
// collected: the result package publishes the aggregates themselves (section
// 5.8), so the string is not part of the Especificación's wire format.
const domainAggregate = "AGORA/v1/aggregate"

// Errors returned by Decryption. A submission rejected with one of them is not
// recorded.
var (
	// ErrAggregateMismatch means the submission names another aggregate.
	ErrAggregateMismatch = errors.New("election: the partial decryptions are for another aggregate")
	// ErrDuplicateAuthority means the authority already submitted different
	// partials. Only an identical repeat is accepted.
	ErrDuplicateAuthority = errors.New("election: the authority already submitted different partial decryptions")
	// ErrPublished means the result was already published, so no partial can be
	// added and it cannot be published again.
	ErrPublished = errors.New("election: the result was already published")
)

// InvalidProofError reports that an authority's partial decryption of one or
// more options does not carry a valid proof. The submission is recorded as an
// incident and blocks the publication.
type InvalidProofError struct {
	Authority uint64
	Options   []int // indices into Manifest.Options, ascending
}

func (e *InvalidProofError) Error() string {
	return fmt.Sprintf("election: authority %d submitted partial decryptions with an invalid proof for options %v", e.Authority, e.Options)
}

// NotPublishableError reports why Publish refused. Invalid lists the
// authorities whose submissions hold an invalid proof; while it is not empty
// the publication is blocked whatever the number of valid partials. Otherwise
// Valid holds fewer than Threshold authorities.
type NotPublishableError struct {
	Threshold int
	Valid     []uint64 // authorities whose partials all verify, ascending
	Invalid   []uint64 // authorities with an invalid proof, ascending
	Err       error    // the error from threshold.Combine, if it refused
}

func (e *NotPublishableError) Error() string {
	if len(e.Invalid) > 0 {
		return fmt.Sprintf("election: publication blocked: invalid decryption proofs from authorities %v", e.Invalid)
	}
	return fmt.Sprintf("election: %d authorities with valid partial decryptions, need at least t=%d", len(e.Valid), e.Threshold)
}

func (e *NotPublishableError) Unwrap() error { return e.Err }

// Submission is one authority's answer: its partial decryption of every
// option, Partials[j] for Manifest.Options[j], each with Index = Authority.
type Submission struct {
	Authority     uint64
	AggregateHash [32]byte
	Partials      []threshold.PartialDecryption
}

// Result is a published decryption: everything section 5.8 asks for from this
// step. Points[j] = Btot_j - x*Atot_j = m_j*G; recovering the count m_j is the
// bounded discrete logarithm of section 5.7.
type Result struct {
	ElectionID    [32]byte
	AggregateHash [32]byte
	Aggregate     []elgamal.Ciphertext
	S             []uint64                        // authorities combined, ascending
	Partials      [][]threshold.PartialDecryption // Partials[j] for option j, ascending by authority
	Points        []group.Element
}

type submission struct {
	partials []threshold.PartialDecryption
	invalid  []int
	digest   [32]byte
}

// Decryption collects the partial decryptions of one election's aggregate. It
// is safe for concurrent use.
type Decryption struct {
	g          group.Group
	electionID [32]byte
	t          int
	keys       []group.Element
	aggregate  []elgamal.Ciphertext
	hash       [32]byte

	mu          sync.Mutex
	submissions map[uint64]*submission
	published   *Result
}

// NewDecryption pins the aggregate of the frozen election f, one ciphertext per
// option in ballot order, and starts collecting partial decryptions over it.
func NewDecryption(f *Frozen, aggregate []elgamal.Ciphertext) (*Decryption, error) {
	g := group.NewRistretto255()
	m := f.Manifest()
	if len(aggregate) != len(m.Options) {
		return nil, fmt.Errorf("election: the aggregate has %d ciphertexts for %d options", len(aggregate), len(m.Options))
	}
	for j, c := range aggregate {
		if c.A == nil || c.B == nil {
			return nil, fmt.Errorf("election: the aggregate of option %d is incomplete", j)
		}
	}
	keys := make([]group.Element, len(m.VerificationKeys))
	for k, y := range m.VerificationKeys {
		e, err := g.ElementFromBytes(y[:])
		if err != nil {
			// The manifest was validated when it was frozen.
			return nil, fmt.Errorf("election: verification key %d: %w", k+1, err)
		}
		keys[k] = e
	}
	agg := slices.Clone(aggregate)
	id := f.ElectionID()
	hash, err := aggregateHash(id, agg)
	if err != nil {
		return nil, err
	}
	return &Decryption{
		g:           g,
		electionID:  id,
		t:           len(m.Commitments),
		keys:        keys,
		aggregate:   agg,
		hash:        hash,
		submissions: make(map[uint64]*submission),
	}, nil
}

// aggregateHash is SHA-256("AGORA/v1/aggregate" || election_id || u16be(C) ||
// A_1 || B_1 || ... || A_C || B_C), with every element in its canonical 32-byte
// encoding.
func aggregateHash(electionID [32]byte, aggregate []elgamal.Ciphertext) ([32]byte, error) {
	var out [32]byte
	c := len(aggregate)
	if c < 1 || c > maxOptions {
		return out, fmt.Errorf("election: need 1 <= C <= %d ciphertexts in the aggregate, got %d", maxOptions, c)
	}
	h := sha256.New()
	h.Write([]byte(domainAggregate))
	h.Write(electionID[:])
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(c))) //nolint:gosec // c is checked against maxOptions above.
	for _, ct := range aggregate {
		h.Write(ct.A.Bytes())
		h.Write(ct.B.Bytes())
	}
	h.Sum(out[:0])
	return out, nil
}

// AggregateHash returns the hash that pins the aggregate. Authorities include
// it in their submissions.
func (d *Decryption) AggregateHash() [32]byte { return d.hash }

// Submit records an authority's partial decryptions. Malformed submissions,
// submissions for another aggregate and second, different submissions are
// rejected and not recorded. A submission with an invalid proof is recorded,
// because it blocks the publication, and returned as *InvalidProofError.
// Repeating an identical submission returns what the first one returned.
func (d *Decryption) Submit(s Submission) error {
	if s.Authority == 0 || s.Authority > uint64(len(d.keys)) {
		return fmt.Errorf("election: authority %d is outside 1..%d", s.Authority, len(d.keys))
	}
	if s.AggregateHash != d.hash {
		return ErrAggregateMismatch
	}
	if len(s.Partials) != len(d.aggregate) {
		return fmt.Errorf("election: authority %d submitted %d partial decryptions for %d options", s.Authority, len(s.Partials), len(d.aggregate))
	}
	for j, p := range s.Partials {
		if p.Index != s.Authority {
			return fmt.Errorf("election: authority %d submitted a partial decryption of option %d under index %d", s.Authority, j, p.Index)
		}
		if p.D == nil || p.Proof.C == nil || p.Proof.S == nil {
			return fmt.Errorf("election: authority %d submitted an incomplete partial decryption of option %d", s.Authority, j)
		}
	}

	// Verifying is the expensive part and depends only on the input, so it
	// runs outside the lock.
	rec := &submission{partials: slices.Clone(s.Partials), digest: submissionDigest(s.Partials)}
	for j, p := range rec.partials {
		if !threshold.VerifyPartial(d.g, d.electionID, d.keys[s.Authority-1], d.aggregate[j].A, p) {
			rec.invalid = append(rec.invalid, j)
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.published != nil {
		return ErrPublished
	}
	if prev, ok := d.submissions[s.Authority]; ok {
		if prev.digest != rec.digest {
			return ErrDuplicateAuthority
		}
		rec = prev
	} else {
		d.submissions[s.Authority] = rec
	}
	if len(rec.invalid) > 0 {
		return &InvalidProofError{Authority: s.Authority, Options: slices.Clone(rec.invalid)}
	}
	return nil
}

// submissionDigest identifies a submission's content, to tell an identical
// repeat from a different submission.
func submissionDigest(partials []threshold.PartialDecryption) [32]byte {
	h := sha256.New()
	for _, p := range partials {
		h.Write(p.D.Bytes())
		h.Write(p.Proof.C.Bytes())
		h.Write(p.Proof.S.Bytes())
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Publish combines the recorded partials with threshold.Combine and, if the
// rule allows it, publishes the result. It returns *NotPublishableError while
// an invalid partial is recorded or fewer than t authorities have valid ones,
// and ErrPublished once the result has been published. Combining and
// publishing happen under one lock, so there is exactly one publication.
func (d *Decryption) Publish() (*Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.published != nil {
		return nil, ErrPublished
	}

	authorities := make([]uint64, 0, len(d.submissions))
	for i := range d.submissions {
		authorities = append(authorities, i)
	}
	slices.Sort(authorities)
	var valid, invalid []uint64
	for _, i := range authorities {
		if len(d.submissions[i].invalid) > 0 {
			invalid = append(invalid, i)
		} else {
			valid = append(valid, i)
		}
	}
	if len(invalid) > 0 {
		return nil, &NotPublishableError{Threshold: d.t, Valid: valid, Invalid: invalid}
	}

	res := &Result{
		ElectionID:    d.electionID,
		AggregateHash: d.hash,
		Aggregate:     slices.Clone(d.aggregate),
		Partials:      make([][]threshold.PartialDecryption, len(d.aggregate)),
		Points:        make([]group.Element, len(d.aggregate)),
	}
	for j, c := range d.aggregate {
		partials := make([]threshold.PartialDecryption, len(authorities))
		for k, i := range authorities {
			partials[k] = d.submissions[i].partials[j]
		}
		comb, err := threshold.Combine(d.g, d.t, d.electionID, d.keys, c.A, partials)
		if err != nil {
			return nil, &NotPublishableError{Threshold: d.t, Valid: valid, Err: err}
		}
		// Every recorded proof was verified on submission, so Combine finding
		// an invalid one, or leaving an authority out of S, means the two
		// checks disagree. Refuse rather than publish over it.
		if len(comb.Invalid) > 0 {
			return nil, &NotPublishableError{Threshold: d.t, Valid: valid, Invalid: comb.Invalid}
		}
		if !slices.Equal(comb.S, authorities) {
			return nil, fmt.Errorf("election: option %d combined authorities %v, expected %v", j, comb.S, authorities)
		}
		res.Partials[j] = partials
		res.Points[j] = c.B.Sub(comb.XA)
	}
	res.S = authorities
	d.published = res
	return cloneResult(res), nil
}

// Published returns the published result, or nil before Publish succeeds.
func (d *Decryption) Published() *Result {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.published == nil {
		return nil
	}
	return cloneResult(d.published)
}

// cloneResult copies the slices of r so that a caller cannot change the
// published result. Group elements and scalars are immutable values.
func cloneResult(r *Result) *Result {
	c := *r
	c.Aggregate = slices.Clone(r.Aggregate)
	c.S = slices.Clone(r.S)
	c.Points = slices.Clone(r.Points)
	c.Partials = make([][]threshold.PartialDecryption, len(r.Partials))
	for j, p := range r.Partials {
		c.Partials[j] = slices.Clone(p)
	}
	return &c
}
