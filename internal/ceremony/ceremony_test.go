package ceremony

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/felicabrera/agora/crypto/elgamal"
	"github.com/felicabrera/agora/crypto/group"
	"github.com/felicabrera/agora/crypto/threshold"
)

var testElectionID = [32]byte{0: 0xa6, 31: 0x02}

func runDealer(t testing.TB, n, thresh int) (group.Group, Result) {
	t.Helper()
	g := group.NewRistretto255()
	res, err := NewDealer().Run(context.Background(), Params{Group: g, N: n, T: thresh, Rand: rand.Reader})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return g, res
}

// decryptWith has the given authorities decrypt ct.A and returns B - x*A.
func decryptWith(t testing.TB, g group.Group, res Result, ct *elgamal.Ciphertext, quorum []threshold.Share) group.Element {
	t.Helper()
	partials := make([]threshold.PartialDecryption, len(quorum))
	for k, s := range quorum {
		p, err := s.PartialDecrypt(g, testElectionID, ct.A, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		partials[k] = p
	}
	c, err := threshold.Combine(g, res.Public.T, testElectionID, res.Public.VerificationKeys, ct.A, partials)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	return ct.B.Sub(c.XA)
}

// TestDealerResultDecryptsWithAnyQuorum is the contract of the ceremony: with
// n=5 and t=3, the published key and Y_i are enough for every quorum of t
// authorities to decrypt what was encrypted to the public key, and the
// verification keys are the ones the shares imply.
func TestDealerResultDecryptsWithAnyQuorum(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	if res.Public.N != 5 || res.Public.T != 3 || len(res.Shares) != 5 || len(res.Public.VerificationKeys) != 5 {
		t.Fatalf("unexpected shape: %+v", res.Public)
	}
	for _, s := range res.Shares {
		if !res.Public.VerificationKeys[s.Index-1].Equal(s.VerificationKey(g)) {
			t.Errorf("Y_%d is not x_%d*G", s.Index, s.Index)
		}
		if !threshold.VerifyShare(g, s, res.Public.Commitments) {
			t.Errorf("share %d does not verify", s.Index)
		}
	}
	pk := &elgamal.PublicKey{G: g, Y: res.Public.PublicKey}
	ct, _, err := elgamal.EncryptRandom(pk, 42, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := elgamal.PointFromCount(g, 42)
	for mask := 1; mask < 1<<5; mask++ {
		var quorum []threshold.Share
		for k, s := range res.Shares {
			if mask&(1<<k) != 0 {
				quorum = append(quorum, s)
			}
		}
		if len(quorum) < 3 {
			continue
		}
		if !decryptWith(t, g, res, ct, quorum).Equal(want) {
			t.Errorf("quorum %05b did not decrypt to the plaintext", mask)
		}
	}
}

// TestDKGOutputIsInterchangeable shows that a second implementation of the
// ceremony needs nothing but the commitments to produce the same Result shape:
// a Pedersen DKG with three dealers, where each authority's share is the sum of
// the sub-shares it received and the commitments are the sums of the dealers'.
// Each participant ends with its own Result holding only its own share, as the
// Result contract requires, and all of them publish the same Public. Three of
// them each compute a partial decryption locally from their own Result, and the
// combiner, which sees only those partials and the Public, recovers exactly
// what the dealer's key would, which is architecture decision 4.
func TestDKGOutputIsInterchangeable(t *testing.T) {
	g := group.NewRistretto255()
	const n, thresh, dealers = 5, 3, 3
	var sum threshold.Commitments
	shares := make([]threshold.Share, n)
	for d := 0; d < dealers; d++ {
		dealing, err := threshold.DealVerifiable(g, n, thresh, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if d == 0 {
			sum = append(sum, dealing.Commitments...)
		} else {
			for k := range sum {
				sum[k] = sum[k].Add(dealing.Commitments[k])
			}
		}
		for i, s := range dealing.Shares {
			if d == 0 {
				shares[i] = s
			} else {
				shares[i].Value = shares[i].Value.Add(s.Value)
			}
		}
	}
	// One Result per participant, each custodian of its own share only. Every
	// participant derives Public from the summed commitments on its own.
	results := make([]Result, n)
	for i, s := range shares {
		pub, err := NewPublic(g, n, sum)
		if err != nil {
			t.Fatal(err)
		}
		results[i] = Result{Public: pub, Shares: []threshold.Share{s}}
	}
	for i, r := range results {
		if len(r.Shares) != 1 || r.Shares[0].Index != shares[i].Index {
			t.Fatalf("participant %d holds %d shares, want only its own", i+1, len(r.Shares))
		}
		if !threshold.VerifyShare(g, r.Shares[0], r.Public.Commitments) {
			t.Fatalf("combined share %d does not verify", i+1)
		}
		for k := range r.Public.VerificationKeys {
			if !r.Public.VerificationKeys[k].Equal(results[0].Public.VerificationKeys[k]) {
				t.Fatalf("participants %d and 1 disagree on Y_%d", i+1, k+1)
			}
		}
	}
	ct, _, err := elgamal.EncryptRandom(&elgamal.PublicKey{G: g, Y: results[0].Public.PublicKey}, 9, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Each holder decrypts locally with its own share; only partials travel.
	var partials []threshold.PartialDecryption
	for _, r := range results[1:4] {
		p, perr := r.Shares[0].PartialDecrypt(g, testElectionID, ct.A, rand.Reader)
		if perr != nil {
			t.Fatal(perr)
		}
		partials = append(partials, p)
	}
	pub := results[0].Public
	c, err := threshold.Combine(g, pub.T, testElectionID, pub.VerificationKeys, ct.A, partials)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	if !ct.B.Sub(c.XA).Equal(elgamal.PointFromCount(g, 9)) {
		t.Fatal("DKG-shaped result did not decrypt")
	}
}

func TestDealerRejectsBadParams(t *testing.T) {
	g := group.NewRistretto255()
	bad := []Params{
		{Group: g, N: 5, T: 0, Rand: rand.Reader},
		{Group: g, N: 5, T: 6, Rand: rand.Reader},
		{Group: g, N: 1 << 16, T: 3, Rand: rand.Reader},
		{Group: nil, N: 5, T: 3, Rand: rand.Reader},
		{Group: g, N: 5, T: 3, Rand: nil},
	}
	for _, p := range bad {
		if _, err := NewDealer().Run(context.Background(), p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewDealer().Run(ctx, Params{Group: g, N: 5, T: 3, Rand: rand.Reader}); err == nil {
		t.Error("ran with a cancelled context")
	}
}

// TestDealerResultCarriesOnlyShares: nothing in Result lets a caller reach the
// polynomial. The only secret material is the shares, and fewer than t of them
// do not give the key.
func TestDealerResultCarriesOnlyShares(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	for _, s := range res.Shares[:2] {
		if g.ScalarBaseMul(s.Value).Equal(res.Public.PublicKey) {
			t.Errorf("share %d is the secret itself", s.Index)
		}
	}
}

func TestFilesRoundTrip(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	data, err := MarshalPublic(g, res.Public)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := ParsePublic(data)
	if err != nil {
		t.Fatalf("ParsePublic: %v", err)
	}
	if !pub.PublicKey.Equal(res.Public.PublicKey) || pub.N != 5 || pub.T != 3 {
		t.Error("public file did not round trip")
	}
	for _, s := range res.Shares {
		data, err := MarshalAuthority(g, res.Public, s)
		if err != nil {
			t.Fatal(err)
		}
		g2, a, err := ParseAuthority(data)
		if err != nil {
			t.Fatalf("ParseAuthority(%d): %v", s.Index, err)
		}
		if err := a.Verify(g2); err != nil {
			t.Errorf("authority %d: %v", s.Index, err)
		}
		if !a.SameCommitments(pub) {
			t.Errorf("authority %d: commitments differ from the published ones", s.Index)
		}
	}
}

func TestAlteredShareFileDoesNotVerify(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	data, err := MarshalAuthority(g, res.Public, res.Shares[2])
	if err != nil {
		t.Fatal(err)
	}
	orig := res.Shares[2].Value.Bytes()
	origHex := hex.EncodeToString(orig)
	// Flip the lowest bit of the first byte of the share.
	altered := append([]byte(nil), orig...)
	altered[0] ^= 1
	tampered := strings.Replace(string(data), origHex, hex.EncodeToString(altered), 1)
	if tampered == string(data) {
		t.Fatal("test did not alter the file")
	}
	g2, a, err := ParseAuthority([]byte(tampered))
	if err != nil {
		t.Fatalf("ParseAuthority: %v", err)
	}
	if a.Verify(g2) == nil {
		t.Fatal("an altered share verified")
	}
}

// TestAuthorityWithAnotherPolynomialIsCaughtByPublic: a dealer that hands one
// authority a self-consistent file for a different polynomial passes Verify but
// not the comparison with the published commitments.
func TestAuthorityWithAnotherPolynomialIsCaughtByPublic(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	_, other := runDealer(t, 5, 3)
	data, err := MarshalAuthority(g, other.Public, other.Shares[0])
	if err != nil {
		t.Fatal(err)
	}
	g2, a, err := ParseAuthority(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Verify(g2); err != nil {
		t.Fatalf("self-consistent file should verify on its own: %v", err)
	}
	if a.SameCommitments(res.Public) {
		t.Fatal("commitments of another dealing matched the published ones")
	}
}

func TestParseRejectsMalformedFiles(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	pubData, err := MarshalPublic(g, res.Public)
	if err != nil {
		t.Fatal(err)
	}
	authData, err := MarshalAuthority(g, res.Public, res.Shares[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, auth := string(pubData), string(authData)
	keyHex := hex.EncodeToString(res.Public.PublicKey.Bytes())
	otherKey := hex.EncodeToString(g.ScalarBaseMul(g.ScalarFromUint64(7)).Bytes())

	badPublic := map[string]string{
		"unknown field":           strings.Replace(pub, `"n": 5`, `"n": 5, "extra": 1`, 1),
		"other group":             strings.Replace(pub, "ristretto255", "p256", 1),
		"other format":            strings.Replace(pub, "public/v1", "public/v2", 1),
		"t above n":               strings.Replace(pub, `"t": 3`, `"t": 6`, 1),
		"wrong public key":        strings.Replace(pub, `"public_key": "`+keyHex, `"public_key": "`+otherKey, 1),
		"not hex":                 strings.Replace(pub, keyHex, strings.Repeat("zz", 32), 1),
		"trailing data":           pub + "{}",
		"trailing bracket":        pub + "]",
		"trailing brace":          pub + "}",
		"missing key in the list": strings.Replace(pub, `"verification_keys": [`, `"verification_keys": [`+"\n    \""+otherKey+"\",", 1),
	}
	for name, in := range badPublic {
		if _, _, err := ParsePublic([]byte(in)); err == nil {
			t.Errorf("ParsePublic accepted: %s", name)
		}
	}
	badAuthority := map[string]string{
		"index 0":             strings.Replace(auth, `"index": 1`, `"index": 0`, 1),
		"index above n":       strings.Replace(auth, `"index": 1`, `"index": 6`, 1),
		"unknown field":       strings.Replace(auth, `"n": 5`, `"n": 5, "x": 1`, 1),
		"non-canonical share": strings.Replace(auth, hex.EncodeToString(res.Shares[0].Value.Bytes()), strings.Repeat("ff", 32), 1),
		"other format":        strings.Replace(auth, "authority/v1", "authority/v0", 1),
		"trailing brace":      auth + "}",
	}
	for name, in := range badAuthority {
		if _, _, err := ParseAuthority([]byte(in)); err == nil {
			t.Errorf("ParseAuthority accepted: %s", name)
		}
	}
}

// TestMarshalRejectsIncompleteInput: a Public or Share with a missing value is
// reported as an error instead of panicking inside Bytes.
func TestMarshalRejectsIncompleteInput(t *testing.T) {
	g, res := runDealer(t, 5, 3)
	noKey := res.Public
	noKey.PublicKey = nil
	holeInCommitments := res.Public
	holeInCommitments.Commitments = append(threshold.Commitments{}, res.Public.Commitments...)
	holeInCommitments.Commitments[1] = nil
	holeInKeys := res.Public
	holeInKeys.VerificationKeys = append([]group.Element{}, res.Public.VerificationKeys...)
	holeInKeys.VerificationKeys[4] = nil
	for name, p := range map[string]Public{"public key": noKey, "commitment": holeInCommitments, "verification key": holeInKeys} {
		if _, err := MarshalPublic(g, p); err == nil {
			t.Errorf("MarshalPublic accepted a missing %s", name)
		}
	}
	if _, err := MarshalPublic(nil, res.Public); err == nil {
		t.Error("MarshalPublic accepted a missing group")
	}
	if _, err := MarshalAuthority(g, res.Public, threshold.Share{Index: 1}); err == nil {
		t.Error("MarshalAuthority accepted a share without a value")
	}
	if _, err := MarshalAuthority(g, holeInCommitments, res.Shares[0]); err == nil {
		t.Error("MarshalAuthority accepted a missing commitment")
	}

	// Counts that disagree with N and T would produce a file the parsers reject.
	noCommitments := res.Public
	noCommitments.Commitments = nil
	fewKeys := res.Public
	fewKeys.VerificationKeys = res.Public.VerificationKeys[:4]
	for name, p := range map[string]Public{"no commitments": noCommitments, "four verification keys for n=5": fewKeys} {
		if _, err := MarshalPublic(g, p); err == nil {
			t.Errorf("MarshalPublic accepted %s", name)
		}
	}
	if _, err := MarshalAuthority(g, noCommitments, res.Shares[0]); err == nil {
		t.Error("MarshalAuthority accepted no commitments")
	}
	for _, idx := range []uint64{0, 6} {
		if _, err := MarshalAuthority(g, res.Public, threshold.Share{Index: idx, Value: res.Shares[0].Value}); err == nil {
			t.Errorf("MarshalAuthority accepted share index %d for n=5", idx)
		}
	}
}
