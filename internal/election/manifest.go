// Package election defines the election manifest: the public, canonical
// description of an election that every other component binds to.
//
// What the manifest is for. Every ballot proof, every partial decryption and
// every FARO entry carries an election_id, and election_id is the SHA-256 of the
// manifest's canonical bytes (Especificación Criptográfica, sections 2.4 and
// 3.1). The manifest therefore has to have exactly one byte representation: if
// two implementations encoded the same election differently they would derive
// different election_ids, and proofs made by one would be rejected by the other.
// The encoding here is a fixed-order concatenation with explicit lengths, no
// optional fields and no unknown fields, and the decoder rejects every input
// that is not the encoding of a valid manifest, including inputs whose sets are
// not in canonical order. A manifest thus round-trips to the same bytes and a
// verifier can recompute election_id from what was published.
//
// Versions. Version 1 of the encoding (section 3.1) covers the cryptographic
// parameters, FARO and the witnesses. Version 2 keeps every v1 field in the
// same position and appends what the platform decisions 2, 3, 6, 7 and 9 of
// docs/architecture.md require: the channels (remote, with one continuous
// period, and in-person), the polling stations ("mesas") with their sessions or,
// for an itinerant urn, their route of stops, the urn assigned to each station,
// the election's reserve urns, the transfer media, a commitment to each
// channel's and station's share of the electoral roll, and the practice-run
// ("simulacro") flag. This package only produces and accepts version 2. The
// field layout is documented at the top of encoding.go.
//
// Freezing. Manifest is a plain value the organiser edits while preparing the
// election. Freeze validates it, encodes it and returns a Frozen manifest that
// holds only the canonical bytes, so nothing reachable from it can change: any
// change is a different manifest with a different election_id. Freezing in
// memory does not by itself serialise against concurrent roll edits (C-11 in
// docs/architecture.md); that takes the exclusive election lock in
// internal/storage, and Frozen is the value that lock protects.
//
// The Feldman commitments are checked against the published keys as in
// Feldman (FOCS 1987). Ed25519 keys (Bernstein et al., CHES 2011) are checked to
// be canonical encodings of points outside the small-order subgroup. Text is
// required to be in Unicode Normalization Form C (Unicode Standard Annex #15),
// so that visually identical names have one encoding.
package election

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"
)

// Mode is FARO's read mode for the election's log (decision 5).
type Mode uint8

// The read modes. The numeric values are part of the encoding.
const (
	ModePublic     Mode = 0 // anyone can read the log during the election
	ModeRestricted Mode = 1 // reads during the election require authorisation
	ModeDeferred   Mode = 2 // the log is published after the close
)

// ExtensionPolicy says whether the close can be extended after an outage
// (section 3.1, "Prórroga").
type ExtensionPolicy uint8

// The extension policies. The numeric values are part of the encoding.
const (
	ExtensionDisabled ExtensionPolicy = 0
	ExtensionOnOutage ExtensionPolicy = 1 // documented unavailability
)

// Key is a 32-byte public key or group element in its canonical encoding.
type Key [32]byte

// Interval is a voting period, session or stop: votes are accepted from Open
// (inclusive) to Close (exclusive). Both are whole seconds in UTC.
type Interval struct {
	Open, Close time.Time
}

// Witness is an independent FARO witness. Its name is its identifier.
type Witness struct {
	Name string
	Key  Key
}

// Roll commits to one channel's or station's share of the electoral roll
// without publishing it (decision 6): the digest of that share, organised by
// seat ("banca") with its holder and substitutes, and the number of seats.
type Roll struct {
	Digest [32]byte
	Seats  uint64
}

// Remote is the remote channel (web and mobile): a single continuous period.
type Remote struct {
	Period Interval
	Roll   Roll
}

// Urn is an ÁGORA Urna and the Ed25519 key it signs its batch with.
type Urn struct {
	ID  string
	Key Key
}

// Stop is one stop of an itinerant urn's route: where it is and when it opens.
type Stop struct {
	Place   string
	Session Interval
}

// Table is an in-person polling station ("mesa") with exactly one assigned urn
// (decision 3). A fixed station has a place and one or more sessions; an
// itinerant one has a route of stops instead, and leaves Place and Sessions
// empty.
type Table struct {
	ID        string
	Urn       Urn
	Roll      Roll
	Itinerant bool
	Place     string
	Sessions  []Interval
	Route     []Stop
}

// InPerson is the in-person channel: its stations, the election's reserve urns
// and the transfer media a failing urn may export its journal to (decision 7).
type InPerson struct {
	Tables        []Table
	Reserves      []Urn
	TransferMedia []string
}

// Manifest is an election manifest as the organiser prepares it. It is a plain
// value with no invariants of its own; Freeze is what validates it.
type Manifest struct {
	Mode     Mode
	Options  []string // ballot options, in ballot order
	MaxVotes uint64   // N, the upper bound of any count (the roll size)
	Period   Interval // the election's opening and initial close

	ElectionKey      Key   // Y
	VerificationKeys []Key // Y_i for i = 1..n
	Commitments      []Key // Feldman F_k for k = 0..t-1, so t = len(Commitments)

	FaroOrigin string
	FaroKey    Key // Ed25519
	PromiseKey Key // Ed25519, signs acceptance promises

	InclusionDeadline  uint32 // seconds
	Extension          ExtensionPolicy
	ExtensionThreshold uint32 // seconds
	ExtensionMax       uint32 // seconds

	WitnessQuorum uint16 // k
	Witnesses     []Witness

	Simulation bool
	Remote     *Remote   // nil if the election has no remote channel
	InPerson   *InPerson // nil if the election has no in-person channel
}

// Frozen is a validated manifest reduced to its canonical bytes. It cannot be
// modified, so it is safe for concurrent use.
type Frozen struct {
	raw []byte
	id  [32]byte
}

// Freeze validates m and returns its frozen form. Sets that the encoding orders
// by identifier (witnesses, stations, reserve urns and transfer media) may be
// given in any order; m itself is not modified.
func (m *Manifest) Freeze() (*Frozen, error) {
	raw, err := encode(canonicalOrder(m))
	if err != nil {
		return nil, err
	}
	// Decoding the bytes just produced runs the one validation path that also
	// guards Decode, so a frozen manifest and a decoded one meet the same rules.
	return Decode(raw)
}

// Decode parses and validates the canonical encoding of a manifest.
func Decode(raw []byte) (*Frozen, error) {
	m, err := decode(raw)
	if err != nil {
		return nil, err
	}
	if err := validate(m); err != nil {
		return nil, err
	}
	return &Frozen{raw: bytes.Clone(raw), id: sha256.Sum256(raw)}, nil
}

// ElectionID returns SHA-256 of the canonical bytes (section 2.4).
func (f *Frozen) ElectionID() [32]byte { return f.id }

// Bytes returns a copy of the canonical encoding. Signatures over the manifest
// are computed on these bytes and travel outside them (section 3.1).
func (f *Frozen) Bytes() []byte { return bytes.Clone(f.raw) }

// Manifest returns a fresh copy of the frozen manifest. Changing it does not
// change f; freezing the changed copy yields another election_id.
func (f *Frozen) Manifest() Manifest {
	m, err := decode(f.raw)
	if err != nil {
		// f.raw was decoded and validated when f was built and is never written.
		panic(fmt.Sprintf("election: frozen manifest no longer decodes: %v", err))
	}
	return *m
}

// canonicalOrder returns a copy of m whose identifier-ordered sets are sorted.
// The copy shares no slices with m.
func canonicalOrder(m *Manifest) *Manifest {
	c := *m
	c.Options = slices.Clone(m.Options)
	c.VerificationKeys = slices.Clone(m.VerificationKeys)
	c.Commitments = slices.Clone(m.Commitments)
	c.Witnesses = slices.Clone(m.Witnesses)
	slices.SortStableFunc(c.Witnesses, func(a, b Witness) int { return compareID(a.Name, b.Name) })
	if m.Remote != nil {
		r := *m.Remote
		c.Remote = &r
	}
	if m.InPerson != nil {
		p := InPerson{
			Tables:        make([]Table, len(m.InPerson.Tables)),
			Reserves:      slices.Clone(m.InPerson.Reserves),
			TransferMedia: slices.Clone(m.InPerson.TransferMedia),
		}
		for i, t := range m.InPerson.Tables {
			t.Sessions = slices.Clone(t.Sessions)
			t.Route = slices.Clone(t.Route)
			p.Tables[i] = t
		}
		slices.SortStableFunc(p.Tables, func(a, b Table) int { return compareID(a.ID, b.ID) })
		slices.SortStableFunc(p.Reserves, func(a, b Urn) int { return compareID(a.ID, b.ID) })
		slices.SortStableFunc(p.TransferMedia, compareID)
		c.InPerson = &p
	}
	return &c
}

// compareID orders identifiers by their UTF-8 bytes, which is the order the
// encoding uses.
func compareID(a, b string) int { return bytes.Compare([]byte(a), []byte(b)) }
