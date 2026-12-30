package ceremony

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/threshold"
)

// The ceremony writes two kinds of file. Both are JSON with hex-encoded
// canonical encodings, versioned by a format string so a reader can refuse what
// it does not understand.
//
//   - public: the election public key, the commitments and Y_i. Not secret.
//   - authority: one authority's secret share plus the commitments to verify it
//     against. SECRET: it holds a share of the decryption key.
const (
	formatPublic    = "agora-ceremony-public/v1"
	formatAuthority = "agora-ceremony-authority/v1"
)

type publicFile struct {
	Format           string   `json:"format"`
	Group            string   `json:"group"`
	N                int      `json:"n"`
	T                int      `json:"t"`
	PublicKey        string   `json:"public_key"`
	Commitments      []string `json:"commitments"`
	VerificationKeys []string `json:"verification_keys"`
}

type authorityFile struct {
	Format      string   `json:"format"`
	Group       string   `json:"group"`
	N           int      `json:"n"`
	T           int      `json:"t"`
	Index       uint64   `json:"index"`
	Share       string   `json:"share"`
	Commitments []string `json:"commitments"`
}

// Authority is what one authority receives: its share, and the commitments it
// verifies the share against.
type Authority struct {
	N, T        int
	Share       threshold.Share
	Commitments threshold.Commitments
}

// Verify reports an error if the share does not lie on the committed
// polynomial.
func (a Authority) Verify(g group.Group) error {
	if !threshold.VerifyShare(g, a.Share, a.Commitments) {
		return fmt.Errorf("ceremony: the share of authority %d does not verify against the commitments", a.Share.Index)
	}
	return nil
}

// SameCommitments reports whether the commitments a holds are exactly those of
// the published outcome. Verifying a share against commitments that came in the
// same file proves only that the file is self-consistent; comparing them with
// the published ones is what shows the dealer gave this authority the same
// polynomial as everyone else.
func (a Authority) SameCommitments(p Public) bool {
	if len(a.Commitments) != len(p.Commitments) {
		return false
	}
	for k := range a.Commitments {
		if !a.Commitments[k].Equal(p.Commitments[k]) {
			return false
		}
	}
	return true
}

// MarshalPublic encodes the published outcome. An incomplete Public (a missing
// group, key or element, or counts that disagree with N and T) is an error,
// not a panic or a file that ParsePublic would reject.
func MarshalPublic(g group.Group, p Public) ([]byte, error) {
	if g == nil {
		return nil, errors.New("ceremony: missing group")
	}
	if err := checkCounts(p); err != nil {
		return nil, err
	}
	if len(p.VerificationKeys) != p.N {
		return nil, fmt.Errorf("ceremony: got %d verification keys, want n=%d", len(p.VerificationKeys), p.N)
	}
	pk, err := encodeElements("public key", []group.Element{p.PublicKey})
	if err != nil {
		return nil, err
	}
	commitments, err := encodeElements("commitment", p.Commitments)
	if err != nil {
		return nil, err
	}
	keys, err := encodeElements("verification key", p.VerificationKeys)
	if err != nil {
		return nil, err
	}
	return marshal(publicFile{
		Format:           formatPublic,
		Group:            g.Name(),
		N:                p.N,
		T:                p.T,
		PublicKey:        pk[0],
		Commitments:      commitments,
		VerificationKeys: keys,
	})
}

// MarshalAuthority encodes one authority's file. The result is secret. A share
// or commitment that is missing, or counts that disagree with N and T, are an
// error, not a panic or a file that ParseAuthority would reject.
func MarshalAuthority(g group.Group, p Public, s threshold.Share) ([]byte, error) {
	if g == nil {
		return nil, errors.New("ceremony: missing group")
	}
	if err := checkCounts(p); err != nil {
		return nil, err
	}
	if s.Index < 1 || s.Index > maxAuthorities {
		return nil, fmt.Errorf("ceremony: share index %d is outside 1..%d", s.Index, p.N)
	}
	if index := int(s.Index); index > p.N {
		return nil, fmt.Errorf("ceremony: share index %d is outside 1..%d", s.Index, p.N)
	}
	if s.Value == nil {
		return nil, fmt.Errorf("ceremony: share %d has no value", s.Index)
	}
	commitments, err := encodeElements("commitment", p.Commitments)
	if err != nil {
		return nil, err
	}
	return marshal(authorityFile{
		Format:      formatAuthority,
		Group:       g.Name(),
		N:           p.N,
		T:           p.T,
		Index:       s.Index,
		Share:       hex.EncodeToString(s.Value.Bytes()),
		Commitments: commitments,
	})
}

// ParsePublic decodes and validates a published outcome. Beyond the encodings
// it recomputes the public key and every Y_i from the commitments and rejects a
// file whose values disagree with them.
func ParsePublic(data []byte) (group.Group, Public, error) {
	var f publicFile
	if err := unmarshal(data, &f); err != nil {
		return nil, Public{}, err
	}
	if f.Format != formatPublic {
		return nil, Public{}, fmt.Errorf("ceremony: unsupported public file format %q", f.Format)
	}
	g, err := groupByName(f.Group)
	if err != nil {
		return nil, Public{}, err
	}
	if err = checkParams(f.N, f.T); err != nil {
		return nil, Public{}, err
	}
	commitments, err := decodeElements(g, "commitment", f.Commitments, f.T)
	if err != nil {
		return nil, Public{}, err
	}
	pub, err := NewPublic(g, f.N, commitments)
	if err != nil {
		return nil, Public{}, err
	}
	pk, err := decodeElements(g, "public key", []string{f.PublicKey}, 1)
	if err != nil {
		return nil, Public{}, err
	}
	keys, err := decodeElements(g, "verification key", f.VerificationKeys, f.N)
	if err != nil {
		return nil, Public{}, err
	}
	if !pk[0].Equal(pub.PublicKey) {
		return nil, Public{}, fmt.Errorf("ceremony: the public key is not the first commitment")
	}
	for k := range keys {
		if !keys[k].Equal(pub.VerificationKeys[k]) {
			return nil, Public{}, fmt.Errorf("ceremony: verification key %d does not match the commitments", k+1)
		}
	}
	return g, pub, nil
}

// ParseAuthority decodes and validates an authority's file. It does not verify
// the share; call Authority.Verify for that.
func ParseAuthority(data []byte) (group.Group, Authority, error) {
	var f authorityFile
	if err := unmarshal(data, &f); err != nil {
		return nil, Authority{}, err
	}
	if f.Format != formatAuthority {
		return nil, Authority{}, fmt.Errorf("ceremony: unsupported authority file format %q", f.Format)
	}
	g, err := groupByName(f.Group)
	if err != nil {
		return nil, Authority{}, err
	}
	if err = checkParams(f.N, f.T); err != nil {
		return nil, Authority{}, err
	}
	// Bound the index by the same limit as N before converting it, so the
	// comparison with N happens in int without any narrowing conversion.
	if f.Index < 1 || f.Index > maxAuthorities {
		return nil, Authority{}, fmt.Errorf("ceremony: authority index %d is outside 1..%d", f.Index, f.N)
	}
	if index := int(f.Index); index > f.N {
		return nil, Authority{}, fmt.Errorf("ceremony: authority index %d is outside 1..%d", f.Index, f.N)
	}
	commitments, err := decodeElements(g, "commitment", f.Commitments, f.T)
	if err != nil {
		return nil, Authority{}, err
	}
	raw, err := hex.DecodeString(f.Share)
	if err != nil {
		return nil, Authority{}, fmt.Errorf("ceremony: share is not hex: %w", err)
	}
	v, err := g.ScalarFromCanonicalBytes(raw)
	if err != nil {
		return nil, Authority{}, fmt.Errorf("ceremony: share is not a canonical scalar: %w", err)
	}
	return g, Authority{N: f.N, T: f.T, Share: threshold.Share{Index: f.Index, Value: v}, Commitments: commitments}, nil
}

func groupByName(name string) (group.Group, error) {
	if name == "ristretto255" {
		return group.NewRistretto255(), nil
	}
	return nil, fmt.Errorf("ceremony: unsupported group %q", name)
}

// checkCounts rejects a Public whose N, T and commitments disagree, which the
// parsers would reject on the way back in.
func checkCounts(p Public) error {
	if err := checkParams(p.N, p.T); err != nil {
		return err
	}
	if len(p.Commitments) != p.T {
		return fmt.Errorf("ceremony: got %d commitments, want t=%d", len(p.Commitments), p.T)
	}
	return nil
}

func encodeElements(what string, es []group.Element) ([]string, error) {
	out := make([]string, len(es))
	for k, e := range es {
		if e == nil {
			return nil, fmt.Errorf("ceremony: %s %d is missing", what, k)
		}
		out[k] = hex.EncodeToString(e.Bytes())
	}
	return out, nil
}

func decodeElements(g group.Group, what string, in []string, want int) ([]group.Element, error) {
	if len(in) != want {
		return nil, fmt.Errorf("ceremony: got %d %ss, want %d", len(in), what, want)
	}
	out := make([]group.Element, len(in))
	for k, s := range in {
		raw, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("ceremony: %s %d is not hex: %w", what, k, err)
		}
		out[k], err = g.ElementFromBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("ceremony: %s %d is not a group element: %w", what, k, err)
		}
	}
	return out, nil
}

func marshal(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ceremony: %w", err)
	}
	return append(b, '\n'), nil
}

// unmarshal is strict: unknown fields and trailing data are errors, so a file
// is either exactly what this version writes or it is rejected.
func unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("ceremony: reading file: %w", err)
	}
	// A second Decode must hit EOF. dec.More() alone lets a stray "]" or "}"
	// after the object through; this rejects any extra value or suffix and
	// still allows trailing whitespace.
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("ceremony: reading file: trailing data after the JSON value")
	}
	return nil
}
