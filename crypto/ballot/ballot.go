// Package ballot defines the ÁGORA ballot and its canonical binary encoding.
//
// The encoded ballot is the entry written to the FARO log, so the encoding is
// consensus: the server, the browser (this package compiled to WebAssembly) and
// the voting machine must produce exactly the same bytes for the same ballot.
// Two implementations that serialised differently would not agree on what was
// voted. There is therefore exactly one encoding, and Decode accepts only that
// one: every ballot has a single valid representation.
//
// # Format, version 1
//
// All integers are big-endian. Group elements and scalars are the 32-byte
// canonical encodings of crypto/group (ristretto255, RFC 9496).
//
//	offset        size  field
//	0             1     version, 0x01
//	1             32    election_id, SHA-256 of the canonical manifest
//	33            2     C, number of choices, u16be, 1 <= C <= 340
//	35            192   choice 1: A, B, c0, c1, r0, r1 (32 bytes each)
//	...                 choices 2..C, in manifest order, 192 bytes each
//	35 + 192*C    64    sum proof: c, s (32 bytes each)
//
// For each choice, (A, B) is the exponential ElGamal ciphertext of the 0/1 vote
// for that option and (c0, c1, r0, r1) is the zkp.BallotProof that it encrypts 0
// or 1. The sum proof is the zkp.SumProof that the homomorphic sum of the C
// ciphertexts encrypts exactly 1.
//
// The total size is 99 + 192*C bytes: 483 bytes for two choices. C is capped at
// 340 so that the largest ballot, 65,379 bytes, fits in a FARO entry, whose
// length prefix is a u16.
//
// The voting token is not part of the entry, so the log cannot be linked to a
// voter's identity. The ballot identifier is ballot_hash = SHA-256(entry), see
// Hash.
//
// Decode rejects, with an error wrapping one of the sentinel errors below:
// input shorter or longer than 99 + 192*C bytes (including trailing bytes), a
// version other than 0x01, C outside 1..340, group elements that are not a
// canonical ristretto255 encoding, and scalars that are not canonical, that is,
// greater than or equal to the group order. It also rejects a choice whose A is
// the group identity: A = r*G is the identity only for r = 0, and then B = m*G
// carries the vote in the clear, which a public log would keep forever. An
// honest ballot has that A with probability about 2^-252, so the rule rejects
// no real ballot. Encode refuses to produce such a ballot.
//
// Decode checks structure only. Whether the election_id is an open election,
// whether C matches its manifest and whether the proofs verify are checks of the
// acceptance path (agora-api and the voting machine), which needs the manifest
// and the election public key.
//
// The format is specified in section 3.6 of the "Especificación Criptográfica
// para AGORA". This comment is the reference for the implementation, and the
// vectors in testdata/ are the reference for any other implementation.
//
// Like the rest of crypto/, this package is pure Go with no I/O and no cgo, so
// that it builds for GOOS=js GOARCH=wasm and for the voting machine.
package ballot

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/zkp"
)

// Format constants. They are part of the wire format: changing any of them
// changes what is written to FARO and requires a new Version.
const (
	// Version is the format version this package encodes and the only one it
	// decodes.
	Version byte = 0x01

	// ElectionIDSize is the size of the election identifier, a SHA-256 digest.
	ElectionIDSize = 32

	// MinChoices and MaxChoices bound C. MaxChoices is the largest C whose
	// encoding fits in a FARO entry (65,535 bytes).
	MinChoices = 1
	MaxChoices = 340

	// HashSize is the size of a ballot_hash.
	HashSize = sha256.Size

	fieldSize    = 32                               // one element or scalar
	headerSize   = 1 + ElectionIDSize + 2           // version, election_id, C
	choiceSize   = 6 * fieldSize                    // A, B, c0, c1, r0, r1
	sumProofSize = 2 * fieldSize                    // c, s
	overhead     = headerSize + sumProofSize        // 99 bytes
	maxSize      = overhead + MaxChoices*choiceSize // 65,379 bytes
)

// Sentinel errors. Encode and Decode wrap one of them, so callers can tell the
// cases apart with errors.Is.
var (
	// ErrVersion reports a version byte other than Version.
	ErrVersion = errors.New("ballot: unsupported format version")
	// ErrChoices reports a choice count outside MinChoices..MaxChoices.
	ErrChoices = errors.New("ballot: choice count out of range")
	// ErrLength reports input that is truncated or has trailing bytes.
	ErrLength = errors.New("ballot: wrong encoded length")
	// ErrEncoding reports a group element or scalar that is not canonical.
	ErrEncoding = errors.New("ballot: non-canonical encoding")
	// ErrIdentity reports a ciphertext whose A is the group identity, which
	// would publish the vote in the clear.
	ErrIdentity = errors.New("ballot: ciphertext A is the identity")
	// ErrIncomplete reports a Ballot with a missing ciphertext or proof.
	ErrIncomplete = errors.New("ballot: incomplete ballot")
)

// ElectionID identifies an election: the SHA-256 digest of its canonical
// manifest.
type ElectionID [ElectionIDSize]byte

// Choice is one option of the ballot: the encryption of the 0/1 vote for that
// option and the proof that it encrypts 0 or 1.
type Choice struct {
	Ciphertext *elgamal.Ciphertext
	Proof      *zkp.BallotProof
}

// Ballot is a complete encrypted ballot: one Choice per option of the election,
// in manifest order, and the proof that exactly one option is selected.
type Ballot struct {
	ElectionID ElectionID
	Choices    []Choice
	Sum        *zkp.SumProof
}

// Size returns the encoded size of a ballot with c choices, 99 + 192*c bytes.
// It does not check that c is in range.
func Size(c int) int {
	return overhead + c*choiceSize
}

// Encode returns the canonical encoding of b. It fails if b has a number of
// choices outside MinChoices..MaxChoices, a missing ciphertext or proof, or a
// ciphertext whose A is the group identity.
func (b *Ballot) Encode() ([]byte, error) {
	c := len(b.Choices)
	if c < MinChoices || c > MaxChoices {
		return nil, fmt.Errorf("%w: %d choices, want %d to %d", ErrChoices, c, MinChoices, MaxChoices)
	}
	if b.Sum == nil || b.Sum.C == nil || b.Sum.S == nil {
		return nil, fmt.Errorf("%w: missing sum proof", ErrIncomplete)
	}

	out := make([]byte, 0, Size(c))
	out = append(out, Version)
	out = append(out, b.ElectionID[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(c)) //nolint:gosec // c is checked against MaxChoices above.

	var err error
	for j, ch := range b.Choices {
		if ch.Ciphertext == nil || ch.Ciphertext.A == nil || ch.Ciphertext.B == nil {
			return nil, fmt.Errorf("%w: choice %d: missing ciphertext", ErrIncomplete, j+1)
		}
		if isIdentity(ch.Ciphertext.A) {
			return nil, fmt.Errorf("%w: choice %d", ErrIdentity, j+1)
		}
		p := ch.Proof
		if p == nil || p.C0 == nil || p.C1 == nil || p.R0 == nil || p.R1 == nil {
			return nil, fmt.Errorf("%w: choice %d: missing proof", ErrIncomplete, j+1)
		}
		for _, f := range [][]byte{
			ch.Ciphertext.A.Bytes(), ch.Ciphertext.B.Bytes(),
			p.C0.Bytes(), p.C1.Bytes(), p.R0.Bytes(), p.R1.Bytes(),
		} {
			if out, err = appendField(out, f); err != nil {
				return nil, fmt.Errorf("choice %d: %w", j+1, err)
			}
		}
	}
	for _, f := range [][]byte{b.Sum.C.Bytes(), b.Sum.S.Bytes()} {
		if out, err = appendField(out, f); err != nil {
			return nil, fmt.Errorf("sum proof: %w", err)
		}
	}
	return out, nil
}

// appendField appends a 32-byte element or scalar encoding. A group backend
// whose encodings are not 32 bytes cannot produce this format, and silently
// emitting a different length would shift every following field.
func appendField(out, f []byte) ([]byte, error) {
	if len(f) != fieldSize {
		return nil, fmt.Errorf("%w: field is %d bytes, want %d", ErrEncoding, len(f), fieldSize)
	}
	return append(out, f...), nil
}

// Decode parses a canonical ballot encoding over the group g. It accepts only
// the exact encoding Encode produces and rejects anything else; see the package
// documentation for the list of checks. It does not verify the proofs.
func Decode(g group.Group, data []byte) (*Ballot, error) {
	if len(data) < overhead {
		return nil, fmt.Errorf("%w: %d bytes, the smallest ballot is %d", ErrLength, len(data), Size(MinChoices))
	}
	if data[0] != Version {
		return nil, fmt.Errorf("%w: 0x%02x, want 0x%02x", ErrVersion, data[0], Version)
	}
	c := int(binary.BigEndian.Uint16(data[1+ElectionIDSize : headerSize]))
	if c < MinChoices || c > MaxChoices {
		return nil, fmt.Errorf("%w: %d choices, want %d to %d", ErrChoices, c, MinChoices, MaxChoices)
	}
	if len(data) != Size(c) {
		return nil, fmt.Errorf("%w: %d bytes, %d choices need %d", ErrLength, len(data), c, Size(c))
	}

	b := &Ballot{Choices: make([]Choice, c)}
	copy(b.ElectionID[:], data[1:1+ElectionIDSize])

	d := decoder{g: g, rest: data[headerSize:]}
	for j := range b.Choices {
		ct := &elgamal.Ciphertext{A: d.element(), B: d.element()}
		p := &zkp.BallotProof{C0: d.scalar(), C1: d.scalar(), R0: d.scalar(), R1: d.scalar()}
		if d.err != nil {
			return nil, fmt.Errorf("choice %d: %w", j+1, d.err)
		}
		if isIdentity(ct.A) {
			return nil, fmt.Errorf("%w: choice %d", ErrIdentity, j+1)
		}
		b.Choices[j] = Choice{Ciphertext: ct, Proof: p}
	}
	b.Sum = &zkp.SumProof{C: d.scalar(), S: d.scalar()}
	if d.err != nil {
		return nil, fmt.Errorf("sum proof: %w", d.err)
	}
	return b, nil
}

// decoder reads consecutive 32-byte fields. The length was checked before any
// field is read, so running out of input is a bug in Decode, not bad input.
// After the first error every read returns nil and the error is kept.
type decoder struct {
	g    group.Group
	rest []byte
	err  error
}

func (d *decoder) next() []byte {
	f := d.rest[:fieldSize]
	d.rest = d.rest[fieldSize:]
	return f
}

func (d *decoder) element() group.Element {
	if d.err != nil {
		return nil
	}
	e, err := d.g.ElementFromBytes(d.next())
	if err != nil {
		d.err = fmt.Errorf("%w: %w", ErrEncoding, err)
		return nil
	}
	return e
}

func (d *decoder) scalar() group.Scalar {
	if d.err != nil {
		return nil
	}
	s, err := d.g.ScalarFromCanonicalBytes(d.next())
	if err != nil {
		d.err = fmt.Errorf("%w: %w", ErrEncoding, err)
		return nil
	}
	return s
}

// isIdentity reports whether e is the group identity. It compares against
// e - e rather than a fixed encoding so that it holds for any group backend.
func isIdentity(e group.Element) bool {
	return e.Equal(e.Sub(e))
}

// Hash returns ballot_hash, the SHA-256 digest of an encoded ballot. It is the
// ballot's identifier in the receipt and in the uniqueness check, and it is
// computed over the encoding, which is why the encoding has to be unique.
func Hash(entry []byte) [HashSize]byte {
	return sha256.Sum256(entry)
}
