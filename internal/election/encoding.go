package election

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
)

// The canonical encoding, version 2. Integers are unsigned big-endian (u8,
// u16be, u32be, u64be); times are u64be whole seconds since the Unix epoch, UTC;
// keys and group elements are 32 bytes; text is NFC UTF-8 preceded by its length
// as u16be. Fields are concatenated in this order with nothing between them.
//
// Version 1 fields (Especificación Criptográfica, section 3.1), unchanged:
//
//	"AGORA-MANIFEST" 0x00
//	version u8 = 2
//	mode u8 (0 public, 1 restricted, 2 deferred)
//	C u16, n u16, t u16
//	N u64, open u64, close u64
//	C option texts, in ballot order
//	Y, then Y_1..Y_n, then F_0..F_{t-1}
//	FARO origin text, FARO key, acceptance-promise key
//	inclusion deadline u32
//	extension policy u8, extension threshold u32, extension maximum u32
//	witness count u16, k u16
//	per witness, ordered by name: name text, key
//
// Version 2 fields:
//
//	simulation u8 (0 or 1)
//	channels u8 (bit 0 remote, bit 1 in-person; other bits zero)
//	if remote:
//	  open u64, close u64, roll digest (32 bytes), seats u64
//	if in-person:
//	  station count u16
//	  per station, ordered by identifier:
//	    identifier text, urn identifier text, urn key,
//	    roll digest (32 bytes), seats u64, kind u8 (0 fixed, 1 itinerant)
//	    fixed: place text, session count u16, per session: open u64, close u64
//	    itinerant: stop count u16, per stop: place text, open u64, close u64
//	  reserve urn count u16
//	  per reserve urn, ordered by identifier: identifier text, key
//	  transfer medium count u16
//	  per transfer medium, ordered: identifier text
//
// Identifiers are ordered by their UTF-8 bytes. Sessions and stops are listed
// in chronological order, which is also the order the route is travelled.
const (
	magic           = "AGORA-MANIFEST\x00"
	formatVersion   = 2
	channelRemote   = 1 << 0
	channelInPerson = 1 << 1
	kindFixed       = 0
	kindItinerant   = 1

	// maxUnix is 9999-12-31T23:59:59Z, the last second RFC 3339 can write.
	// time.Time keeps its seconds from year 1, so Unix values close to
	// math.MaxInt64 wrap inside it and compare in the wrong order; bounding
	// every time here keeps Before and After exact.
	maxUnix = 253402300799
)

type writer struct {
	b   []byte
	err error
}

func (w *writer) fail(format string, args ...any) {
	if w.err == nil {
		w.err = fmt.Errorf("election: "+format, args...)
	}
}

func (w *writer) u8(v uint8)   { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *writer) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *writer) raw(v []byte) { w.b = append(w.b, v...) }

// count writes a list length as u16be.
func (w *writer) count(what string, n int) {
	if n < 0 || n > math.MaxUint16 {
		w.fail("too many %s: %d, the encoding allows %d", what, n, math.MaxUint16)
		return
	}
	w.u16(uint16(n))
}

func (w *writer) text(what, s string) {
	n := len(s)
	if n > math.MaxUint16 {
		w.fail("%s is %d bytes long, the encoding allows %d", what, n, math.MaxUint16)
		return
	}
	w.u16(uint16(n))
	w.raw([]byte(s))
}

func (w *writer) time(what string, t time.Time) {
	secs := t.Unix()
	if t.Nanosecond() != 0 || secs < 0 || secs > maxUnix {
		w.fail("%s must be a whole second from the Unix epoch to the end of year 9999, got %v", what, t)
		return
	}
	w.u64(uint64(secs))
}

func (w *writer) interval(what string, iv Interval) {
	w.time(what+" open", iv.Open)
	w.time(what+" close", iv.Close)
}

func encode(m *Manifest) ([]byte, error) {
	w := &writer{}
	w.raw([]byte(magic))
	w.u8(formatVersion)
	w.u8(uint8(m.Mode))
	w.count("options", len(m.Options))
	w.count("verification keys", len(m.VerificationKeys))
	w.count("commitments", len(m.Commitments))
	w.u64(m.MaxVotes)
	w.interval("election", m.Period)
	for i, o := range m.Options {
		w.text(fmt.Sprintf("option %d", i+1), o)
	}
	w.raw(m.ElectionKey[:])
	for _, k := range m.VerificationKeys {
		w.raw(k[:])
	}
	for _, k := range m.Commitments {
		w.raw(k[:])
	}
	w.text("FARO origin", m.FaroOrigin)
	w.raw(m.FaroKey[:])
	w.raw(m.PromiseKey[:])
	w.u32(m.InclusionDeadline)
	w.u8(uint8(m.Extension))
	w.u32(m.ExtensionThreshold)
	w.u32(m.ExtensionMax)
	w.count("witnesses", len(m.Witnesses))
	w.u16(m.WitnessQuorum)
	for _, wt := range m.Witnesses {
		w.text("witness name", wt.Name)
		w.raw(wt.Key[:])
	}

	if m.Simulation {
		w.u8(1)
	} else {
		w.u8(0)
	}
	var channels uint8
	if m.Remote != nil {
		channels |= channelRemote
	}
	if m.InPerson != nil {
		channels |= channelInPerson
	}
	w.u8(channels)
	if r := m.Remote; r != nil {
		w.interval("remote channel", r.Period)
		w.raw(r.Roll.Digest[:])
		w.u64(r.Roll.Seats)
	}
	if p := m.InPerson; p != nil {
		w.count("stations", len(p.Tables))
		for _, t := range p.Tables {
			encodeTable(w, &t)
		}
		w.count("reserve urns", len(p.Reserves))
		for _, u := range p.Reserves {
			w.text("reserve urn identifier", u.ID)
			w.raw(u.Key[:])
		}
		w.count("transfer media", len(p.TransferMedia))
		for _, id := range p.TransferMedia {
			w.text("transfer medium identifier", id)
		}
	}
	if w.err != nil {
		return nil, w.err
	}
	return w.b, nil
}

func encodeTable(w *writer, t *Table) {
	w.text("station identifier", t.ID)
	w.text("urn identifier", t.Urn.ID)
	w.raw(t.Urn.Key[:])
	w.raw(t.Roll.Digest[:])
	w.u64(t.Roll.Seats)
	if t.Itinerant {
		// A place or sessions on an itinerant station have nowhere to go in the
		// encoding; dropping them silently would freeze something other than
		// what the organiser wrote.
		if t.Place != "" || len(t.Sessions) != 0 {
			w.fail("itinerant station %q has a place or sessions; its stops carry them", t.ID)
		}
		w.u8(kindItinerant)
		w.count("stops", len(t.Route))
		for _, s := range t.Route {
			w.text("stop place", s.Place)
			w.interval("stop", s.Session)
		}
		return
	}
	if len(t.Route) != 0 {
		w.fail("fixed station %q has a route; only itinerant stations do", t.ID)
	}
	w.u8(kindFixed)
	w.text("station place", t.Place)
	w.count("sessions", len(t.Sessions))
	for _, s := range t.Sessions {
		w.interval("session", s)
	}
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("election: "+format, args...)
	}
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < n {
		r.err = errors.New("election: truncated manifest")
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if v := r.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

func (r *reader) key() Key {
	var k Key
	copy(k[:], r.take(len(k)))
	return k
}

func (r *reader) text() string { return string(r.take(int(r.u16()))) }

func (r *reader) time(what string) time.Time {
	v := r.u64()
	if v > maxUnix {
		r.fail("%s %d is out of range", what, v)
		return time.Time{}
	}
	return time.Unix(int64(v), 0).UTC()
}

func (r *reader) interval(what string) Interval {
	return Interval{Open: r.time(what + " open"), Close: r.time(what + " close")}
}

// decode parses the encoding and checks what only the encoding can get wrong:
// lengths, the version, flag bytes and the canonical order of sets. Everything
// else is validate's job.
func decode(raw []byte) (*Manifest, error) {
	r := &reader{b: raw}
	if string(r.take(len(magic))) != magic {
		if r.err != nil {
			return nil, r.err
		}
		return nil, errors.New("election: not a manifest: bad magic")
	}
	if v := r.u8(); r.err == nil && v != formatVersion {
		return nil, fmt.Errorf("election: unsupported manifest version %d, want %d", v, formatVersion)
	}
	m := &Manifest{}
	m.Mode = Mode(r.u8())
	c, n, t := int(r.u16()), int(r.u16()), int(r.u16())
	m.MaxVotes = r.u64()
	m.Period = r.interval("election")
	m.Options = readList(r, c, func() string { return r.text() })
	m.ElectionKey = r.key()
	m.VerificationKeys = readList(r, n, r.key)
	m.Commitments = readList(r, t, r.key)
	m.FaroOrigin = r.text()
	m.FaroKey = r.key()
	m.PromiseKey = r.key()
	m.InclusionDeadline = r.u32()
	m.Extension = ExtensionPolicy(r.u8())
	m.ExtensionThreshold = r.u32()
	m.ExtensionMax = r.u32()
	nw := int(r.u16())
	m.WitnessQuorum = r.u16()
	m.Witnesses = readList(r, nw, func() Witness { return Witness{Name: r.text(), Key: r.key()} })

	switch s := r.u8(); s {
	case 0:
	case 1:
		m.Simulation = true
	default:
		r.fail("simulation flag must be 0 or 1, got %d", s)
	}
	channels := r.u8()
	if channels&^(channelRemote|channelInPerson) != 0 {
		r.fail("unknown channel bits 0x%02x", channels)
	}
	if channels&channelRemote != 0 {
		rc := &Remote{Period: r.interval("remote channel")}
		copy(rc.Roll.Digest[:], r.take(32))
		rc.Roll.Seats = r.u64()
		m.Remote = rc
	}
	if channels&channelInPerson != 0 {
		p := &InPerson{}
		p.Tables = readList(r, int(r.u16()), func() Table { return decodeTable(r) })
		p.Reserves = readList(r, int(r.u16()), func() Urn { return Urn{ID: r.text(), Key: r.key()} })
		p.TransferMedia = readList(r, int(r.u16()), func() string { return r.text() })
		m.InPerson = p
	}
	if r.err != nil {
		return nil, r.err
	}
	if len(r.b) != 0 {
		return nil, fmt.Errorf("election: %d trailing bytes after the manifest", len(r.b))
	}
	if err := checkOrder(m); err != nil {
		return nil, err
	}
	return m, nil
}

func decodeTable(r *reader) Table {
	t := Table{ID: r.text(), Urn: Urn{ID: r.text(), Key: r.key()}}
	copy(t.Roll.Digest[:], r.take(32))
	t.Roll.Seats = r.u64()
	switch kind := r.u8(); kind {
	case kindFixed:
		t.Place = r.text()
		t.Sessions = readList(r, int(r.u16()), func() Interval { return r.interval("session") })
	case kindItinerant:
		t.Itinerant = true
		t.Route = readList(r, int(r.u16()), func() Stop {
			return Stop{Place: r.text(), Session: r.interval("stop")}
		})
	default:
		r.fail("station %q has unknown kind %d", t.ID, kind)
	}
	return t
}

// readList reads n items, stopping at the first error so that a corrupt count
// cannot make the decoder loop over data that is not there.
func readList[T any](r *reader, n int, item func() T) []T {
	var out []T
	for range n {
		v := item()
		if r.err != nil {
			return nil
		}
		out = append(out, v)
	}
	return out
}

// checkOrder rejects sets that are not in canonical order. Equal neighbours are
// left to validate, which reports them as duplicates.
func checkOrder(m *Manifest) error {
	for i := 1; i < len(m.Witnesses); i++ {
		if compareID(m.Witnesses[i-1].Name, m.Witnesses[i].Name) > 0 {
			return errors.New("election: witnesses are not ordered by name")
		}
	}
	p := m.InPerson
	if p == nil {
		return nil
	}
	for i := 1; i < len(p.Tables); i++ {
		if compareID(p.Tables[i-1].ID, p.Tables[i].ID) > 0 {
			return errors.New("election: stations are not ordered by identifier")
		}
	}
	for i := 1; i < len(p.Reserves); i++ {
		if compareID(p.Reserves[i-1].ID, p.Reserves[i].ID) > 0 {
			return errors.New("election: reserve urns are not ordered by identifier")
		}
	}
	for i := 1; i < len(p.TransferMedia); i++ {
		if compareID(p.TransferMedia[i-1], p.TransferMedia[i]) > 0 {
			return errors.New("election: transfer media are not ordered by identifier")
		}
	}
	return nil
}
