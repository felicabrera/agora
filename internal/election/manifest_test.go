package election

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/felicabrera/agora/crypto/group"
)

func TestFreezeRoundTrips(t *testing.T) {
	f := mustFreeze(t, sampleManifest(t, "round-trip"))
	if f.ElectionID() != sha256.Sum256(f.Bytes()) {
		t.Fatal("election_id is not SHA-256 of the canonical bytes")
	}
	again, err := Decode(f.Bytes())
	if err != nil {
		t.Fatalf("Decode of frozen bytes: %v", err)
	}
	if again.ElectionID() != f.ElectionID() {
		t.Fatal("decoding the frozen bytes changed election_id")
	}
	m := f.Manifest()
	if got := mustFreeze(t, &m); !bytes.Equal(got.Bytes(), f.Bytes()) {
		t.Fatal("freezing the decoded manifest does not reproduce the bytes")
	}
}

func TestFreezeOrdersSetsCanonically(t *testing.T) {
	want := mustFreeze(t, sampleManifest(t, "order")).ElectionID()
	m := sampleManifest(t, "order")
	reverse := func(n int, swap func(i, j int)) {
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			swap(i, j)
		}
	}
	w, p := m.Witnesses, m.InPerson
	reverse(len(w), func(i, j int) { w[i], w[j] = w[j], w[i] })
	reverse(len(p.Tables), func(i, j int) { p.Tables[i], p.Tables[j] = p.Tables[j], p.Tables[i] })
	reverse(len(p.Reserves), func(i, j int) { p.Reserves[i], p.Reserves[j] = p.Reserves[j], p.Reserves[i] })
	if got := mustFreeze(t, m).ElectionID(); got != want {
		t.Fatal("the order sets are given in changes election_id")
	}
}

func TestFreezeDoesNotModifyInput(t *testing.T) {
	m := sampleManifest(t, "input")
	first := m.Witnesses[0].Name
	firstTable := m.InPerson.Tables[0].ID
	mustFreeze(t, m)
	if m.Witnesses[0].Name != first || m.InPerson.Tables[0].ID != firstTable {
		t.Fatal("Freeze reordered the caller's slices")
	}
}

// Every field is covered by election_id: changing any of them yields another
// identifier, which is what makes a frozen manifest unchangeable in practice.
func TestEveryChangeChangesElectionID(t *testing.T) {
	base := mustFreeze(t, sampleManifest(t, "changes")).ElectionID()
	changes := map[string]func(m *Manifest){
		"mode":            func(m *Manifest) { m.Mode = ModeDeferred },
		"option name":     func(m *Manifest) { m.Options[0] = "Lista 7" },
		"option order":    func(m *Manifest) { m.Options[0], m.Options[1] = m.Options[1], m.Options[0] },
		"N":               func(m *Manifest) { m.MaxVotes++ },
		"election close":  func(m *Manifest) { m.Period.Close = m.Period.Close.Add(1e9) },
		"FARO origin":     func(m *Manifest) { m.FaroOrigin = "faro.example" },
		"deadline":        func(m *Manifest) { m.InclusionDeadline++ },
		"extension max":   func(m *Manifest) { m.ExtensionMax++ },
		"witness quorum":  func(m *Manifest) { m.WitnessQuorum = 2 },
		"simulation":      func(m *Manifest) { m.Simulation = true },
		"remote seats":    func(m *Manifest) { m.Remote.Roll.Seats-- },
		"remote digest":   func(m *Manifest) { m.Remote.Roll.Digest[0] ^= 1 },
		"no remote":       func(m *Manifest) { m.Remote = nil },
		"station place":   func(m *Manifest) { m.InPerson.Tables[1].Place = "Montevideo, anexo" },
		"session close":   func(m *Manifest) { m.InPerson.Tables[1].Sessions[0].Close = at(0, 11) },
		"stop place":      func(m *Manifest) { m.InPerson.Tables[0].Route[1].Place = "Rivera" },
		"station digest":  func(m *Manifest) { m.InPerson.Tables[0].Roll.Digest[31] ^= 1 },
		"assigned urn":    func(m *Manifest) { m.InPerson.Tables[1].Urn.ID = "urna-04" },
		"reserve dropped": func(m *Manifest) { m.InPerson.Reserves = m.InPerson.Reserves[:1] },
		"medium":          func(m *Manifest) { m.InPerson.TransferMedia[0] = "medio-02" },
	}
	seen := map[[32]byte]string{base: "base"}
	for name, change := range changes {
		m := sampleManifest(t, "changes")
		change(m)
		id := mustFreeze(t, m).ElectionID()
		if other, ok := seen[id]; ok {
			t.Errorf("%s: same election_id as %s", name, other)
		}
		seen[id] = name
	}
}

func TestFrozenIsUnaffectedByCopies(t *testing.T) {
	m := sampleManifest(t, "isolation")
	f := mustFreeze(t, m)
	want := f.ElectionID()

	m.Options[0] = "cambiada"
	m.InPerson.Tables[0].Route[0].Place = "cambiada"
	got := f.Manifest()
	got.Options[0] = "cambiada"
	got.InPerson.Tables[1].Route[0].Place = "cambiada" // canonical order puts the itinerant station second
	got.Remote.Roll.Seats = 1
	b := f.Bytes()
	b[0] ^= 0xff

	if f.ElectionID() != want || sha256.Sum256(f.Bytes()) != want {
		t.Fatal("changing a copy changed the frozen manifest")
	}
}

// A frozen manifest is read by every request handler at once. Run with -race.
func TestFrozenConcurrentReads(t *testing.T) {
	f := mustFreeze(t, sampleManifest(t, "concurrent"))
	want := f.ElectionID()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				m := f.Manifest()
				m.Options[0] = "x"
				b := f.Bytes()
				b[len(b)-1] ^= 1
				if f.ElectionID() != want {
					t.Error("election_id changed under concurrent reads")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestDeferredModeIsValid(t *testing.T) {
	m := sampleManifest(t, "deferred")
	m.Mode = ModeDeferred
	mustFreeze(t, m)
}

func TestSingleChannelElections(t *testing.T) {
	remoteOnly := sampleManifest(t, "single")
	remoteOnly.InPerson = nil
	mustFreeze(t, remoteOnly)

	inPersonOnly := sampleManifest(t, "single")
	inPersonOnly.Remote = nil
	mustFreeze(t, inPersonOnly)

	noReserves := sampleManifest(t, "single")
	noReserves.InPerson.Reserves, noReserves.InPerson.TransferMedia = nil, nil
	mustFreeze(t, noReserves)
}

func TestFreezeRejectsInvalidManifests(t *testing.T) {
	cases := []struct {
		name   string
		change func(m *Manifest)
		want   string
	}{
		// Validations the card asks for.
		{"in-person channel without urns", func(m *Manifest) { m.InPerson.Tables = nil }, "declares no stations or urns"},
		{"overlapping sessions", func(m *Manifest) { m.InPerson.Tables[1].Sessions[1] = iv(0, 11, 18) }, "overlaps"},
		{"sessions out of order", func(m *Manifest) {
			s := m.InPerson.Tables[1].Sessions
			s[0], s[1] = s[1], s[0]
		}, "overlaps or precedes"},
		{"overlapping stops", func(m *Manifest) { m.InPerson.Tables[0].Route[1].Session = iv(0, 12, 15) }, "overlaps"},
		{"itinerant without stops", func(m *Manifest) { m.InPerson.Tables[0].Route = nil }, "has no stops"},
		{"station without urn", func(m *Manifest) { m.InPerson.Tables[1].Urn = Urn{} }, "has no urn"},
		{"urn assigned twice", func(m *Manifest) { m.InPerson.Tables[1].Urn = m.InPerson.Tables[0].Urn }, "declared more than once"},
		{"urn assigned and reserve", func(m *Manifest) { m.InPerson.Reserves[0] = m.InPerson.Tables[0].Urn }, "declared more than once"},
		{"urn key reused", func(m *Manifest) { m.InPerson.Reserves[0].Key = m.InPerson.Tables[0].Urn.Key }, "reuses another urn's key"},
		// The rest of the v2 rules.
		{"no channel", func(m *Manifest) { m.Remote, m.InPerson = nil, nil }, "no channel"},
		{"fixed station without sessions", func(m *Manifest) { m.InPerson.Tables[1].Sessions = nil }, "has no sessions"},
		{"fixed station without place", func(m *Manifest) { m.InPerson.Tables[1].Place = "" }, "place of station"},
		{"fixed station with route", func(m *Manifest) { m.InPerson.Tables[1].Route = []Stop{{Place: "x", Session: iv(0, 8, 9)}} }, "has a route"},
		{"itinerant station with sessions", func(m *Manifest) { m.InPerson.Tables[0].Sessions = []Interval{iv(0, 8, 9)} }, "has a place or sessions"},
		{"stop without place", func(m *Manifest) { m.InPerson.Tables[0].Route[0].Place = "" }, "stop place"},
		{"session outside the election", func(m *Manifest) { m.InPerson.Tables[1].Sessions[0] = iv(0, 6, 12) }, "outside the election period"},
		{"empty session", func(m *Manifest) { m.InPerson.Tables[1].Sessions[0] = iv(0, 8, 8) }, "open before it closes"},
		{"remote outside the election", func(m *Manifest) { m.Remote.Period.Close = at(3, 0) }, "outside the election period"},
		{"duplicate station", func(m *Manifest) {
			m.InPerson.Tables[1].ID = m.InPerson.Tables[0].ID
		}, "listed twice"},
		{"station without seats", func(m *Manifest) { m.InPerson.Tables[0].Roll.Seats = 0 }, "has no seats"},
		{"seats beyond N", func(m *Manifest) { m.MaxVotes = 949 }, "more seats than N"},
		{"reserves without medium", func(m *Manifest) { m.InPerson.TransferMedia = nil }, "no transfer medium"},
		{"medium without reserves", func(m *Manifest) { m.InPerson.Reserves = nil }, "no reserve urn"},
		{"duplicate medium", func(m *Manifest) { m.InPerson.TransferMedia = []string{"m", "m"} }, "listed twice"},
		{"unknown mode", func(m *Manifest) { m.Mode = 3 }, "unknown mode"},
		// Section 3.1 rules.
		{"no options", func(m *Manifest) { m.Options = nil }, "options"},
		{"too many options", func(m *Manifest) {
			m.Options = make([]string, maxOptions+1)
			for i := range m.Options {
				m.Options[i] = strings.Repeat("o", i+1)
			}
		}, "options"},
		{"duplicate option", func(m *Manifest) { m.Options[1] = m.Options[0] }, "listed twice"},
		{"non-NFC option", func(m *Manifest) { m.Options[0] = "Paysandú" }, "normalization form C"},
		{"invalid UTF-8", func(m *Manifest) { m.Options[0] = "\xff" }, "not valid UTF-8"},
		{"N zero", func(m *Manifest) { m.MaxVotes = 0 }, "N must be at least 1"},
		{"election closes before opening", func(m *Manifest) { m.Period.Close = m.Period.Open }, "open before it closes"},
		{"t below 2", func(m *Manifest) { m.Commitments = m.Commitments[:1] }, "t <= n"},
		{"t above n", func(m *Manifest) { m.VerificationKeys = m.VerificationKeys[:2] }, "t <= n"},
		{"n above 255", func(m *Manifest) {
			m.VerificationKeys = append(m.VerificationKeys, make([]Key, maxAuthorities+1-len(m.VerificationKeys))...)
		}, "n <= 255"},
		{"Y is the identity", func(m *Manifest) { m.ElectionKey = Key{} }, "identity"},
		{"F_0 is not Y", func(m *Manifest) { m.Commitments[0] = m.VerificationKeys[0] }, "F_0"},
		{"Y_i off the polynomial", func(m *Manifest) {
			m.VerificationKeys[1], m.VerificationKeys[2] = m.VerificationKeys[2], m.VerificationKeys[1]
		}, "does not match the commitments"},
		{"non-canonical group element", func(m *Manifest) { m.VerificationKeys[0] = Key{0xff} }, "Y_1"},
		{"no inclusion deadline", func(m *Manifest) { m.InclusionDeadline = 0 }, "inclusion deadline"},
		{"disabled extension with values", func(m *Manifest) { m.Extension = ExtensionDisabled }, "extension disabled"},
		{"outage extension without max", func(m *Manifest) { m.ExtensionMax = 0 }, "positive threshold and maximum"},
		{"unknown extension policy", func(m *Manifest) { m.Extension = 2 }, "unknown extension policy"},
		{"quorum above witnesses", func(m *Manifest) { m.WitnessQuorum = 3 }, "exceeds"},
		{"duplicate witness", func(m *Manifest) { m.Witnesses[1].Name = m.Witnesses[0].Name }, "listed twice"},
		{"witness key reused", func(m *Manifest) { m.Witnesses[1].Key = m.Witnesses[0].Key }, "reuses another witness's key"},
		{"empty FARO origin", func(m *Manifest) { m.FaroOrigin = "" }, "FARO origin is empty"},
		{"small-order FARO key", func(m *Manifest) { m.FaroKey = Key{1} }, "small order"},
		{"non-canonical FARO key", func(m *Manifest) { m.FaroKey = nonCanonicalIdentity() }, "FARO key"},
		{"time before the epoch", func(m *Manifest) { m.Period.Open = at(0, 0).AddDate(-100, 0, 0) }, "Unix epoch"},
		{"time after year 9999", func(m *Manifest) { m.Period.Close = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "end of year 9999"},
		{"time with fraction of a second", func(m *Manifest) { m.Period.Open = at(0, 8).Add(1) }, "whole second"},
	}
	for _, c := range cases {
		m := sampleManifest(t, "invalid")
		c.change(m)
		_, err := m.Freeze()
		if err == nil {
			t.Errorf("%s: Freeze accepted it", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
		if !strings.HasPrefix(err.Error(), "election: ") {
			t.Errorf("%s: error %q lacks the package prefix", c.name, err)
		}
	}
}

// nonCanonicalIdentity encodes the identity (y = 1) as y = 1 + p, which
// edwards25519 decodes but is not the canonical encoding.
func nonCanonicalIdentity() Key {
	var k Key
	k[0] = 0xee
	for i := 1; i < 31; i++ {
		k[i] = 0xff
	}
	k[31] = 0x7f
	return k
}

// Exhaustive over every pair of sessions on a small grid of hours: the pair is
// accepted exactly when the first closes no later than the second opens.
func TestSessionOverlapExhaustive(t *testing.T) {
	const hours = 6
	for a := range hours {
		for b := a + 1; b <= hours; b++ {
			for c := range hours {
				for d := c + 1; d <= hours; d++ {
					m := sampleManifest(t, "grid")
					m.InPerson.Tables[1].Sessions = []Interval{iv(1, a, b), iv(1, c, d)}
					_, err := m.Freeze()
					if ok := b <= c; ok != (err == nil) {
						t.Errorf("sessions [%d,%d) [%d,%d): want accepted=%v, got err=%v", a, b, c, d, ok, err)
					}
				}
			}
		}
	}
}

func TestDecodeRejectsEveryTruncation(t *testing.T) {
	raw := mustFreeze(t, sampleManifest(t, "truncate")).Bytes()
	for n := range len(raw) {
		if _, err := Decode(raw[:n]); err == nil {
			t.Fatalf("accepted the first %d of %d bytes", n, len(raw))
		}
	}
	if _, err := Decode(append(raw, 0)); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing byte: got %v", err)
	}
}

func TestDecodeRejectsMalformedHeaderAndFlags(t *testing.T) {
	m := sampleManifest(t, "flags")
	raw := mustFreeze(t, m).Bytes()
	// With both channels absent the encoding ends in the simulation byte and the
	// channel byte, so its length locates them in the full encoding too.
	v1 := *canonicalOrder(m)
	v1.Remote, v1.InPerson = nil, nil
	short, err := encode(&v1)
	if err != nil {
		t.Fatal(err)
	}
	simulation, channels := len(short)-2, len(short)-1

	patch := func(off int, v byte) []byte {
		b := bytes.Clone(raw)
		b[off] = v
		return b
	}
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"bad magic", patch(0, 'X'), "bad magic"},
		{"version 1", patch(len(magic), 1), "unsupported manifest version 1"},
		{"simulation flag 2", patch(simulation, 2), "simulation flag"},
		{"unknown channel bit", patch(channels, raw[channels]|0x80), "unknown channel bits"},
	}
	for _, c := range cases {
		if _, err := Decode(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error mentioning %q", c.name, err, c.want)
		}
	}
}

func TestDecodeRejectsNonCanonicalOrder(t *testing.T) {
	for _, set := range []string{"witnesses", "stations", "reserve urns", "transfer media"} {
		m := canonicalOrder(sampleManifest(t, "unordered"))
		switch set {
		case "witnesses":
			m.Witnesses[0], m.Witnesses[1] = m.Witnesses[1], m.Witnesses[0]
		case "stations":
			m.InPerson.Tables[0], m.InPerson.Tables[1] = m.InPerson.Tables[1], m.InPerson.Tables[0]
		case "reserve urns":
			m.InPerson.Reserves[0], m.InPerson.Reserves[1] = m.InPerson.Reserves[1], m.InPerson.Reserves[0]
		case "transfer media":
			m.InPerson.TransferMedia = []string{"medio-02", "medio-01"}
		}
		raw, err := encode(m) // encode keeps the order it is given
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(raw); err == nil || !strings.Contains(err.Error(), set+" are not ordered") {
			t.Errorf("%s out of order: got %v", set, err)
		}
	}
}

func TestDecodeRejectsUnknownStationKind(t *testing.T) {
	m := canonicalOrder(sampleManifest(t, "kind"))
	m.Remote = nil
	m.InPerson.Tables = m.InPerson.Tables[:1] // canonical order puts the fixed "mesa-1" first
	raw, err := encode(m)
	if err != nil {
		t.Fatal(err)
	}
	tb := m.InPerson.Tables[0]
	v1 := *m
	v1.InPerson = nil
	short, err := encode(&v1)
	if err != nil {
		t.Fatal(err)
	}
	// Station count, then identifier, urn identifier, urn key, digest and seats.
	off := len(short) + 2 + 2 + len(tb.ID) + 2 + len(tb.Urn.ID) + 32 + 32 + 8
	if raw[off] != kindFixed {
		t.Fatalf("offset %d holds %d, not the station kind", off, raw[off])
	}
	raw[off] = 7
	if _, err := Decode(raw); err == nil || !strings.Contains(err.Error(), "unknown kind 7") {
		t.Fatalf("got %v", err)
	}
}

// Times near math.MaxInt64 wrap inside time.Time and compare backwards, which
// let a reversed period pass. The decoder rejects anything after year 9999.
func TestDecodeRejectsTimesBeyondYear9999(t *testing.T) {
	raw := mustFreeze(t, sampleManifest(t, "far-future")).Bytes()
	// Magic, version, mode, C, n, t and N come before the election period.
	open := len(magic) + 1 + 1 + 6 + 8
	put := func(b []byte, off int, v uint64) { binary.BigEndian.PutUint64(b[off:], v) }

	reversed := bytes.Clone(raw)
	put(reversed, open, 9223371974719179008)
	put(reversed, open+8, 9223371974719179007)
	if _, err := Decode(reversed); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("reversed period near MaxInt64: got %v", err)
	}

	edge := bytes.Clone(raw)
	put(edge, open+8, 253402300799+1) // one second after 9999-12-31T23:59:59Z
	if _, err := Decode(edge); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("close one second after year 9999: got %v", err)
	}
}

// Exhaustive over every verification key of the sample: shifting any one of
// them by G is caught by the batch check and named by the fallback.
func TestEveryAlteredVerificationKeyIsNamed(t *testing.T) {
	g := group.NewRistretto255()
	for i := range sampleManifest(t, "keys").VerificationKeys {
		m := sampleManifest(t, "keys")
		shiftKey(t, g, &m.VerificationKeys[i], g.Generator())
		_, err := m.Freeze()
		want := fmt.Sprintf("Y_%d does not match the commitments", i+1)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Y_%d shifted by G: got %v, want %q", i+1, err, want)
		}
	}
}

// Two errors that cancel in an unweighted sum (Y_1 + G and Y_2 - G) must still
// be caught: the weights ρ^(i-1) are what rule this out.
func TestCancellingKeyErrorsAreCaught(t *testing.T) {
	g := group.NewRistretto255()
	m := sampleManifest(t, "cancel")
	shiftKey(t, g, &m.VerificationKeys[0], g.Generator())
	shiftKey(t, g, &m.VerificationKeys[1], g.Generator().Neg())
	if _, err := m.Freeze(); err == nil || !strings.Contains(err.Error(), "Y_1 does not match") {
		t.Fatalf("got %v", err)
	}
}

// The largest quorum the manifest admits validates; with the batch check it
// costs n + t scalar multiplications instead of n·t.
func TestLargestQuorumValidates(t *testing.T) {
	m := sampleManifest(t, "largest")
	m.ElectionKey, m.VerificationKeys, m.Commitments = thresholdKeys(t, newDetReader("largest-keys"), maxAuthorities, maxAuthorities)
	mustFreeze(t, m)
}

func shiftKey(t *testing.T, g group.Group, k *Key, by group.Element) {
	t.Helper()
	e, err := g.ElementFromBytes(k[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(k[:], e.Add(by).Bytes())
}
