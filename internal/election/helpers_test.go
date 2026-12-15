package election

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/felicabrera/agora/crypto/group"
)

// detReader is the deterministic stream the other vectors use: block i is
// SHA-256(seed || u64be(i)).
type detReader struct {
	seed  []byte
	block uint64
	buf   []byte
}

func newDetReader(seed string) *detReader { return &detReader{seed: []byte(seed)} }

func (r *detReader) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			h := sha256.New()
			h.Write(r.seed)
			h.Write(binary.BigEndian.AppendUint64(nil, r.block))
			r.buf = h.Sum(nil)
			r.block++
		}
		p[i], r.buf = r.buf[0], r.buf[1:]
	}
	return len(p), nil
}

func (r *detReader) bytes32() [32]byte {
	var b [32]byte
	_, _ = r.Read(b[:])
	return b
}

func (r *detReader) edKey() Key {
	seed := r.bytes32()
	var k Key
	copy(k[:], ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	return k
}

// thresholdKeys returns Y, Y_1..Y_n and F_0..F_{t-1} for a random polynomial of
// degree t-1, as the dealer of section 5.2 would publish them.
func thresholdKeys(tb testing.TB, r *detReader, n, t int) (Key, []Key, []Key) {
	tb.Helper()
	g := group.NewRistretto255()
	coeffs := make([]group.Scalar, t)
	for k := range coeffs {
		s, err := g.RandomScalar(r)
		if err != nil {
			tb.Fatal(err)
		}
		coeffs[k] = s
	}
	commitments := make([]Key, t)
	for k, a := range coeffs {
		copy(commitments[k][:], g.ScalarBaseMul(a).Bytes())
	}
	keys := make([]Key, n)
	var index uint64
	for i := range keys {
		index++
		x := g.ScalarFromUint64(index)
		f := coeffs[t-1]
		for k := t - 2; k >= 0; k-- {
			f = f.Mul(x).Add(coeffs[k])
		}
		copy(keys[i][:], g.ScalarBaseMul(f).Bytes())
	}
	return commitments[0], keys, commitments
}

var day = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

func at(d, h int) time.Time { return day.AddDate(0, 0, d).Add(time.Duration(h) * time.Hour) }

func iv(d, from, to int) Interval { return Interval{Open: at(d, from), Close: at(d, to)} }

// sampleManifest returns a valid mixed election: a remote channel, a fixed
// station with two sessions, an itinerant station with three stops, two reserve
// urns and one transfer medium. Each seed gives different keys and digests.
func sampleManifest(tb testing.TB, seed string) *Manifest {
	tb.Helper()
	r := newDetReader(seed)
	y, yi, fk := thresholdKeys(tb, r, 5, 3)
	return &Manifest{
		Mode:               ModePublic,
		Options:            []string{"Lista 1", "Lista 2", "En blanco"},
		MaxVotes:           1000,
		Period:             Interval{Open: at(0, 8), Close: at(2, 20)},
		ElectionKey:        y,
		VerificationKeys:   yi,
		Commitments:        fk,
		FaroOrigin:         "faro.felicabrera.com",
		FaroKey:            r.edKey(),
		PromiseKey:         r.edKey(),
		InclusionDeadline:  600,
		Extension:          ExtensionOnOutage,
		ExtensionThreshold: 900,
		ExtensionMax:       7200,
		WitnessQuorum:      1,
		Witnesses: []Witness{
			{Name: "testigo-b", Key: r.edKey()},
			{Name: "testigo-a", Key: r.edKey()},
		},
		Remote: &Remote{Period: Interval{Open: at(0, 8), Close: at(2, 20)}, Roll: Roll{Digest: r.bytes32(), Seats: 600}},
		InPerson: &InPerson{
			Tables: []Table{
				{
					ID:        "mesa-2-itinerante",
					Urn:       Urn{ID: "urna-07", Key: r.edKey()},
					Roll:      Roll{Digest: r.bytes32(), Seats: 150},
					Itinerant: true,
					Route: []Stop{
						{Place: "Paysandú, sede regional", Session: iv(0, 9, 13)},
						{Place: "Salto, local sindical", Session: iv(1, 9, 13)},
						{Place: "Artigas, plaza", Session: iv(2, 9, 13)},
					},
				},
				{
					ID:       "mesa-1",
					Urn:      Urn{ID: "urna-03", Key: r.edKey()},
					Roll:     Roll{Digest: r.bytes32(), Seats: 200},
					Place:    "Montevideo, sede central",
					Sessions: []Interval{iv(0, 8, 12), iv(0, 14, 18)},
				},
			},
			Reserves:      []Urn{{ID: "reserva-2", Key: r.edKey()}, {ID: "reserva-1", Key: r.edKey()}},
			TransferMedia: []string{"medio-01"},
		},
	}
}

func mustFreeze(tb testing.TB, m *Manifest) *Frozen {
	tb.Helper()
	f, err := m.Freeze()
	if err != nil {
		tb.Fatalf("Freeze: %v", err)
	}
	return f
}
