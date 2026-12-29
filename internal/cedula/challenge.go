package cedula

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sync"
	"time"
)

// Window is how long a challenge can be answered after it is issued.
const Window = 2 * time.Minute

// electionID is an election_id as text: the SHA-256 of the manifest in hex.
var electionID = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

// remote is the remote channel challenge, one field per line and every line
// ended by "\n". The app core signs this format and refuses anything else, so
// both sides change together.
const remote = "AGORA-AUTH/v1\n" +
	"purpose=authentication\n" +
	"election=%s\n" +
	"channel=remoto\n" +
	"verifier=servidor\n" +
	"issued=%s\n" +
	"nonce=%s\n"

var remoteFields = regexp.MustCompile(`\AAGORA-AUTH/v1\n` +
	`purpose=authentication\n` +
	`election=([0-9a-f]{64})\n` +
	`channel=remoto\n` +
	`verifier=servidor\n` +
	`issued=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\n` +
	`nonce=([0-9a-f]{64})\n\z`)

// Challenge is the text the card signs and the seal that proves this server
// wrote it. Both go back to the server with the signature.
type Challenge struct {
	Message []byte
	Seal    []byte
	Expires time.Time
}

// challenges issues and redeems challenges.
//
// Issuing one stores nothing: the seal is an HMAC of the text under a key that
// lives only in this process, so a flood of requests for challenges cannot fill
// any table. What is stored is the nonce of a challenge already answered by a
// valid card, until the challenge expires, so that it is answered once. A
// restart draws a new key and every outstanding challenge stops being valid.
type challenges struct {
	key    [32]byte
	random io.Reader

	mu     sync.Mutex
	used   map[string]reservation // nonce -> its use
	serial uint64                 // numbers the reservations
	pruned time.Time
}

func newChallenges() (*challenges, error) {
	c := &challenges{random: rand.Reader, used: map[string]reservation{}}
	if _, err := io.ReadFull(c.random, c.key[:]); err != nil {
		return nil, fmt.Errorf("cedula: drawing the challenge key: %w", err)
	}
	return c, nil
}

func (c *challenges) seal(message []byte) []byte {
	m := hmac.New(sha256.New, c.key[:])
	m.Write(message)
	return m.Sum(nil)
}

func (c *challenges) issue(election string, now time.Time) (Challenge, error) {
	if !electionID.MatchString(election) {
		return Challenge{}, ErrElection
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(c.random, nonce); err != nil {
		return Challenge{}, fmt.Errorf("cedula: drawing a nonce: %w", err)
	}
	issued := now.UTC().Truncate(time.Second)
	message := fmt.Appendf(nil, remote, election, issued.Format(time.RFC3339), hex.EncodeToString(nonce))
	return Challenge{Message: message, Seal: c.seal(message), Expires: issued.Add(Window)}, nil
}

// opened is a challenge this server issued and that is still in its window.
type opened struct {
	election string
	nonce    string
	expires  time.Time
}

// open checks that the server issued the text and that it has not expired. It
// does not use the challenge up: redeem does, once the card has proven itself.
func (c *challenges) open(message, seal []byte, now time.Time) (opened, error) {
	if !hmac.Equal(seal, c.seal(message)) {
		return opened{}, ErrChallenge
	}
	m := remoteFields.FindSubmatch(message)
	if m == nil {
		return opened{}, ErrChallenge
	}
	issued, err := time.Parse(time.RFC3339, string(m[2]))
	if err != nil || now.Before(issued) || now.After(issued.Add(Window)) {
		return opened{}, ErrChallenge
	}
	return opened{election: string(m[1]), nonce: string(m[3]), expires: issued.Add(Window)}, nil
}

// reservation is the use of one nonce: when its challenge expires and which
// call made it, so that a call can give back only its own.
type reservation struct {
	expires time.Time
	id      uint64
}

// release gives back a challenge that redeem used up, for an answer that was
// refused afterwards. It does nothing if the entry is no longer the one the
// call made, as when it was pruned and the nonce used again.
func (c *challenges) release(o opened, id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.used[o.nonce]; ok && r.id == id {
		delete(c.used, o.nonce)
	}
}

// redeem uses the challenge up. Only the first call for a nonce succeeds, and
// it gets the number that release needs to give the challenge back.
func (c *challenges) redeem(o opened, now time.Time) (uint64, error) {
	if now.After(o.expires) {
		return 0, ErrChallenge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.pruned) >= Window {
		// One more window of margin, in case the clock is stepped back.
		for nonce, r := range c.used {
			if now.After(r.expires.Add(Window)) {
				delete(c.used, nonce)
			}
		}
		c.pruned = now
	}
	if _, ok := c.used[o.nonce]; ok {
		return 0, ErrChallenge
	}
	c.serial++
	c.used[o.nonce] = reservation{expires: o.expires, id: c.serial}
	return c.serial, nil
}
