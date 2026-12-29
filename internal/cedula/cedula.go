// Package cedula authenticates a remote voter with the Uruguayan identity card
// and its PIN. The server issues a challenge, the card signs it in the ÁGORA
// app, and the server checks the signature, the certificate chain up to the
// national root, the validity period, the revocation list and the key usage.
// The result is the holder's document number, which the eligibility step looks
// up in the electoral roll.
//
// The signature is RSA PKCS#1 v1.5 over the SHA-256 of the challenge (Rivest,
// Shamir and Adleman, CACM 1978; RFC 8017), and the certificate and list checks
// follow RFC 5280. The design follows the challenge and response pattern of
// Web eID (Estonian RIA), with a text format of its own: the card's key also
// signs documents, so it must never sign an opaque digest chosen by a server.
//
// Nothing read from the card is stored or logged. The certificate, the
// signature and the document number live only while the request is handled. The
// limit per holder keys on an HMAC of the number under a random key that dies
// with the process.
//
// The errors are sentinels because the HTTP layer answers each case
// differently.
package cedula

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"time"
)

var (
	// ErrElection means the election identifier is malformed.
	ErrElection = errors.New("cedula: not an election identifier")
	// ErrChallenge means the challenge was not issued here, expired or was
	// already answered.
	ErrChallenge = errors.New("cedula: the challenge is not valid")
	// ErrRejected means the card did not pass a check.
	ErrRejected = errors.New("cedula: card rejected")
	// ErrRevoked means the certificate is on the revocation list.
	ErrRevoked = errors.New("cedula: the certificate is revoked")
	// ErrUnavailable means revocation cannot be checked right now, so no card
	// is accepted.
	ErrUnavailable = errors.New("cedula: revocation cannot be checked")
	// ErrTooManyAttempts means a limit was reached.
	ErrTooManyAttempts = errors.New("cedula: too many attempts")
)

const (
	// Attempts per client address. It leaves room for many voters behind one
	// address, such as a workplace network.
	attemptsPerClient = 120
	// Accepted signatures per holder. It is counted only after the card has
	// proven itself, so that nobody can lock a voter out with their public
	// certificate.
	proofsPerHolder = 5
	limitWindow     = 10 * time.Minute
	limitKeys       = 100_000
)

// Answer is what the app sends back: the challenge as received, the holder
// certificate (DER) and the card's signature.
type Answer struct {
	Message     []byte
	Seal        []byte
	Certificate []byte
	Signature   []byte
}

// Holder is an authenticated voter, before looking them up in the roll.
type Holder struct {
	// Election is the election_id the voter signed, in hex.
	Election string
	// Document is the identity card number: digits only, with the check digit.
	Document string
}

// Service issues challenges and authenticates the answers. It is safe for
// concurrent use. Its state is in memory, so one process serves an election.
type Service struct {
	verifier   verifier
	challenges *challenges
	clients    *limiter
	holders    *limiter
	holderKey  [32]byte
	now        func() time.Time
}

// NewService returns a service that trusts the given authorities and
// revocation list.
func NewService(anchors Anchors, revocation Revocation) (*Service, error) {
	if err := anchors.check(); err != nil {
		return nil, err
	}
	if revocation == nil {
		return nil, errors.New("cedula: a revocation list is required")
	}
	c, err := newChallenges()
	if err != nil {
		return nil, err
	}
	s := &Service{
		verifier:   verifier{anchors: anchors, revocation: revocation},
		challenges: c,
		clients:    newLimiter(attemptsPerClient, limitWindow, limitKeys),
		holders:    newLimiter(proofsPerHolder, limitWindow, limitKeys),
		now:        time.Now,
	}
	if _, err := rand.Read(s.holderKey[:]); err != nil {
		return nil, fmt.Errorf("cedula: drawing the holder key: %w", err)
	}
	return s, nil
}

// Challenge issues a challenge for a remote vote in the election. It refuses
// while revocation cannot be checked, so that the app does not ask for a PIN
// for a signature that would be rejected.
func (s *Service) Challenge(election string) (Challenge, error) {
	now := s.now()
	if _, err := s.verifier.revocation.Revoked(new(big.Int), now); err != nil {
		return Challenge{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return s.challenges.issue(election, now)
}

// Authenticate checks an answer sent from client. A challenge is used up only
// by an answer that passes every check, and then only once.
func (s *Service) Authenticate(client netip.Addr, a Answer) (Holder, error) {
	now := s.now()
	if !s.clients.allow(clientKey(client), now) {
		return Holder{}, ErrTooManyAttempts
	}
	o, err := s.challenges.open(a.Message, a.Seal, now)
	if err != nil {
		return Holder{}, err
	}
	number, err := s.verifier.verify(a.Message, a.Certificate, a.Signature, now)
	if err != nil {
		return Holder{}, err
	}
	// The checks above take time: read the clock again for the single use.
	reserved, err := s.challenges.redeem(o, s.now())
	if err != nil {
		return Holder{}, err
	}
	mac := hmac.New(sha256.New, s.holderKey[:])
	mac.Write([]byte(number))
	if !s.holders.allow(string(mac.Sum(nil)), now) {
		// A refusal must not use the challenge up, so the holder can answer it
		// again once the window allows.
		s.challenges.release(o, reserved)
		return Holder{}, ErrTooManyAttempts
	}
	return Holder{Election: o.election, Document: number}, nil
}

// clientKey groups an IPv6 /64, which one subscriber controls in full.
func clientKey(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}
