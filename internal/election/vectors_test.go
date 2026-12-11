package election

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/manifest_vectors.json")

const vectorsFile = "manifest_vectors.json"

// vector is one published manifest vector (Especificación Criptográfica,
// section 3.1): the canonical bytes and the election_id derived from them.
// Another implementation reproduces the bytes from the description and the
// deterministic stream seeded with Seed, read in the order sampleManifest
// reads it.
type vector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Seed        string `json:"seed"`
	Manifest    string `json:"manifest"`
	ElectionID  string `json:"election_id"`
}

var vectorCases = []struct {
	name, description, seed string
	build                   func(m *Manifest)
}{
	{
		"mixta",
		"Canal remoto y presencial: una mesa fija con dos sesiones, una mesa itinerante con tres paradas, dos urnas de reserva y un medio de traspaso.",
		"agora/election/v2/mixta",
		func(*Manifest) {},
	},
	{
		"remoto-diferido",
		"Solo canal remoto, modo Diferido, sin prórroga y sin testigos (k=0, solo para pruebas).",
		"agora/election/v2/remoto-diferido",
		func(m *Manifest) {
			m.Mode = ModeDeferred
			m.InPerson = nil
			m.Extension, m.ExtensionThreshold, m.ExtensionMax = ExtensionDisabled, 0, 0
			m.Witnesses, m.WitnessQuorum = nil, 0
		},
	},
	{
		"presencial-simulacro",
		"Simulacro solo presencial, sin urnas de reserva ni medios de traspaso.",
		"agora/election/v2/presencial-simulacro",
		func(m *Manifest) {
			m.Simulation = true
			m.Remote = nil
			m.InPerson.Reserves, m.InPerson.TransferMedia = nil, nil
		},
	},
}

func buildVectors(t *testing.T) []vector {
	t.Helper()
	out := make([]vector, 0, len(vectorCases))
	for _, c := range vectorCases {
		m := sampleManifest(t, c.seed)
		c.build(m)
		f := mustFreeze(t, m)
		id := f.ElectionID()
		out = append(out, vector{
			Name:        c.name,
			Description: c.description,
			Seed:        c.seed,
			Manifest:    hex.EncodeToString(f.Bytes()),
			ElectionID:  hex.EncodeToString(id[:]),
		})
	}
	return out
}

func TestManifestVectors(t *testing.T) {
	path := filepath.Join("testdata", vectorsFile)
	got := buildVectors(t)
	if *update {
		data, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading vectors (run with -update to create them): %v", err)
	}
	var want []vector
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Fatalf("%d vectors on disk, %d generated", len(want), len(got))
	}
	for i, w := range want {
		g := got[i]
		if g != w {
			t.Errorf("vector %q: the generated manifest differs from the published one", w.Name)
			continue
		}
		raw, err := hex.DecodeString(w.Manifest)
		if err != nil {
			t.Fatalf("vector %q: %v", w.Name, err)
		}
		if !bytes.HasPrefix(raw, []byte(magic+"\x02")) {
			t.Errorf("vector %q does not start with the v2 header", w.Name)
		}
		f, err := Decode(raw)
		if err != nil {
			t.Fatalf("vector %q does not decode: %v", w.Name, err)
		}
		sum := sha256.Sum256(raw)
		if id := f.ElectionID(); id != sum || hex.EncodeToString(id[:]) != w.ElectionID {
			t.Errorf("vector %q: election_id is not SHA-256 of the manifest", w.Name)
		}
	}
}
