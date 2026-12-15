package mdns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Record types (RFC 1035 3.2.2, RFC 3596, RFC 2782, RFC 4034) and classes.
const (
	TypeA    uint16 = 1
	TypePTR  uint16 = 12
	TypeTXT  uint16 = 16
	TypeAAAA uint16 = 28
	TypeSRV  uint16 = 33
	TypeNSEC uint16 = 47
	TypeANY  uint16 = 255

	ClassIN  uint16 = 1
	ClassANY uint16 = 255

	// classTop is cache-flush on records (RFC 6762 10.2) and
	// unicast-response on questions (RFC 6762 5.4).
	classTop uint16 = 0x8000
)

const (
	headerLen    = 12
	flagResponse = 0x8000
	flagAA       = 0x0400
	flagTC       = 0x0200
)

var (
	// ErrOpcode rejects messages with a non-zero opcode (RFC 6762 18.3).
	ErrOpcode = errors.New("mdns: non-zero opcode")
	// ErrRcode rejects messages with a non-zero response code (RFC 6762 18.11).
	ErrRcode     = errors.New("mdns: non-zero rcode")
	errRData     = errors.New("mdns: malformed record data")
	errTooLarge  = errors.New("mdns: message does not fit")
	errTXTString = errors.New("mdns: TXT string over 255 bytes")
)

// Question is one entry of the question section.
type Question struct {
	Name  Name
	Type  uint16
	Class uint16 // without the unicast-response bit
	// Unicast is the QU bit: the querier asks for a unicast answer.
	Unicast bool
}

// Record is a resource record. Class excludes the cache-flush bit.
type Record struct {
	Name       Name
	Class      uint16
	CacheFlush bool
	TTL        uint32
	Data       RData
}

// Type returns the record type of the data.
func (r Record) Type() uint16 { return r.Data.Type() }

func (r Record) String() string {
	return fmt.Sprintf("%s %d %s", r.Name, r.TTL, r.Data)
}

// Message is a DNS message as used by Multicast DNS: opcode and rcode zero.
type Message struct {
	ID            uint16
	Response      bool
	Authoritative bool
	Truncated     bool
	Questions     []Question
	Answers       []Record
	Authorities   []Record
	Additionals   []Record
}

// RData is the typed data of a record.
type RData interface {
	Type() uint16
	pack(p *packer) error
	String() string
}

// PTR points to another name (RFC 1035 3.3.12).
type PTR struct{ Target Name }

// SRV gives the host and port of a service instance (RFC 2782).
type SRV struct {
	Priority, Weight, Port uint16
	Target                 Name
}

// TXT holds character strings (RFC 1035 3.3.14, RFC 6763 6).
type TXT struct{ Strings []string }

// A is an IPv4 address record.
type A struct{ Addr netip.Addr }

// AAAA is an IPv6 address record (RFC 3596).
type AAAA struct{ Addr netip.Addr }

// NSEC asserts which types exist at a name (RFC 4034 4, RFC 6762 6.1).
type NSEC struct {
	Next  Name
	Types []uint16
}

// Unknown keeps the data of other types opaque.
type Unknown struct {
	T    uint16
	Data []byte
}

func (PTR) Type() uint16       { return TypePTR }
func (SRV) Type() uint16       { return TypeSRV }
func (TXT) Type() uint16       { return TypeTXT }
func (A) Type() uint16         { return TypeA }
func (AAAA) Type() uint16      { return TypeAAAA }
func (NSEC) Type() uint16      { return TypeNSEC }
func (u Unknown) Type() uint16 { return u.T }

func (d PTR) String() string { return "PTR " + d.Target.String() }
func (d SRV) String() string {
	return fmt.Sprintf("SRV %d %d %d %s", d.Priority, d.Weight, d.Port, d.Target)
}
func (d TXT) String() string     { return fmt.Sprintf("TXT %q", d.Strings) }
func (d A) String() string       { return "A " + d.Addr.String() }
func (d AAAA) String() string    { return "AAAA " + d.Addr.String() }
func (d NSEC) String() string    { return fmt.Sprintf("NSEC %s %v", d.Next, d.Types) }
func (d Unknown) String() string { return fmt.Sprintf("TYPE%d %x", d.T, d.Data) }

func (d PTR) pack(p *packer) error { return p.name(d.Target) }

func (d SRV) pack(p *packer) error {
	p.u16(d.Priority)
	p.u16(d.Weight)
	p.u16(d.Port)
	return p.name(d.Target)
}

// pack writes a single empty string for an empty TXT (RFC 6763 6.1).
func (d TXT) pack(p *packer) error {
	if len(d.Strings) == 0 {
		p.buf = append(p.buf, 0)
		return nil
	}
	for _, s := range d.Strings {
		if len(s) > 255 {
			return errTXTString
		}
		p.buf = append(p.buf, byte(len(s)))
		p.buf = append(p.buf, s...)
	}
	return nil
}

func (d A) pack(p *packer) error {
	if !d.Addr.Unmap().Is4() {
		return errRData
	}
	a := d.Addr.Unmap().As4()
	p.buf = append(p.buf, a[:]...)
	return nil
}

func (d AAAA) pack(p *packer) error {
	if !d.Addr.Is6() {
		return errRData
	}
	a := d.Addr.As16()
	p.buf = append(p.buf, a[:]...)
	return nil
}

func (d NSEC) pack(p *packer) error {
	if err := p.name(d.Next); err != nil {
		return err
	}
	types := slices.Clone(d.Types)
	slices.Sort(types)
	for i := 0; i < len(types); {
		win := types[i] >> 8
		var bm [32]byte
		n := 0
		for ; i < len(types) && types[i]>>8 == win; i++ {
			lo := types[i] & 0xFF
			bm[lo/8] |= 0x80 >> (lo % 8)
			n = int(lo/8) + 1
		}
		p.buf = append(p.buf, byte(win), byte(n))
		p.buf = append(p.buf, bm[:n]...)
	}
	return nil
}

func (d Unknown) pack(p *packer) error {
	p.buf = append(p.buf, d.Data...)
	return nil
}

// TXTPairs splits each string at the first '=' (RFC 6763 6.3); a string
// without '=' is a key with an empty value.
func TXTPairs(strs []string) [][2]string {
	out := make([][2]string, 0, len(strs))
	for _, s := range strs {
		k, v, _ := strings.Cut(s, "=")
		out = append(out, [2]string{k, v})
	}
	return out
}

// Parse decodes an mDNS message. Messages with a non-zero opcode or rcode are
// refused (RFC 6762 18.3, 18.11).
func Parse(b []byte) (*Message, error) {
	if len(b) < headerLen {
		return nil, errTruncated
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if (flags>>11)&0xF != 0 {
		return nil, ErrOpcode
	}
	if flags&0xF != 0 {
		return nil, ErrRcode
	}
	m := &Message{
		ID:            binary.BigEndian.Uint16(b),
		Response:      flags&flagResponse != 0,
		Authoritative: flags&flagAA != 0,
		Truncated:     flags&flagTC != 0,
	}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}
	off := headerLen
	for range counts[0] {
		name, next, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(b) {
			return nil, errTruncated
		}
		cls := binary.BigEndian.Uint16(b[next+2:])
		m.Questions = append(m.Questions, Question{
			Name:    name,
			Type:    binary.BigEndian.Uint16(b[next:]),
			Class:   cls &^ classTop,
			Unicast: cls&classTop != 0,
		})
		off = next + 4
	}
	sections := []*[]Record{&m.Answers, &m.Authorities, &m.Additionals}
	for s, sec := range sections {
		for range counts[s+1] {
			r, next, err := readRecord(b, off)
			if err != nil {
				return nil, err
			}
			*sec = append(*sec, r)
			off = next
		}
	}
	return m, nil
}

func readRecord(b []byte, off int) (Record, int, error) {
	name, next, err := readName(b, off)
	if err != nil {
		return Record{}, 0, err
	}
	if next+10 > len(b) {
		return Record{}, 0, errTruncated
	}
	typ := binary.BigEndian.Uint16(b[next:])
	cls := binary.BigEndian.Uint16(b[next+2:])
	ttl := binary.BigEndian.Uint32(b[next+4:])
	rdlen := int(binary.BigEndian.Uint16(b[next+8:]))
	start := next + 10
	end := start + rdlen
	if end > len(b) {
		return Record{}, 0, errTruncated
	}
	data, err := readRData(b, typ, start, end)
	if err != nil {
		return Record{}, 0, err
	}
	return Record{Name: name, Class: cls &^ classTop, CacheFlush: cls&classTop != 0, TTL: ttl, Data: data}, end, nil
}

// readRData decodes b[start:end]; names in it may point anywhere before them in b.
func readRData(b []byte, typ uint16, start, end int) (RData, error) {
	rd := b[start:end]
	// Names in the data must end inside it.
	nameIn := func(off int) (Name, int, error) {
		n, next, err := readName(b[:end], off)
		if err != nil {
			return nil, 0, err
		}
		return n, next, nil
	}
	switch typ {
	case TypePTR:
		n, next, err := nameIn(start)
		if err != nil {
			return nil, err
		}
		if next != end {
			return nil, errRData
		}
		return PTR{Target: n}, nil
	case TypeSRV:
		if len(rd) < 7 {
			return nil, errRData
		}
		n, next, err := nameIn(start + 6)
		if err != nil {
			return nil, err
		}
		if next != end {
			return nil, errRData
		}
		return SRV{
			Priority: binary.BigEndian.Uint16(rd),
			Weight:   binary.BigEndian.Uint16(rd[2:]),
			Port:     binary.BigEndian.Uint16(rd[4:]),
			Target:   n,
		}, nil
	case TypeTXT:
		var t TXT
		for i := 0; i < len(rd); {
			l := int(rd[i])
			if i+1+l > len(rd) {
				return nil, errRData
			}
			t.Strings = append(t.Strings, string(rd[i+1:i+1+l]))
			i += 1 + l
		}
		return t, nil
	case TypeA:
		if len(rd) != 4 {
			return nil, errRData
		}
		return A{Addr: netip.AddrFrom4([4]byte(rd))}, nil
	case TypeAAAA:
		if len(rd) != 16 {
			return nil, errRData
		}
		return AAAA{Addr: netip.AddrFrom16([16]byte(rd))}, nil
	case TypeNSEC:
		n, next, err := nameIn(start)
		if err != nil {
			return nil, err
		}
		var types []uint16
		lastWin := -1
		// Windows appear once each, in increasing order (RFC 4034 4.1.2).
		for i := next - start; i < len(rd); {
			if i+2 > len(rd) {
				return nil, errRData
			}
			win, l := uint16(rd[i]), int(rd[i+1])
			if int(win) <= lastWin || l == 0 || l > 32 || i+2+l > len(rd) {
				return nil, errRData
			}
			lastWin = int(win)
			for j, by := range rd[i+2 : i+2+l] {
				for bit := range 8 {
					if by&(0x80>>bit) != 0 {
						types = append(types, win<<8|uint16(j*8+bit))
					}
				}
			}
			i += 2 + l
		}
		return NSEC{Next: n, Types: types}, nil
	}
	return Unknown{T: typ, Data: bytes.Clone(rd)}, nil
}

// packer writes a message, compressing names against those already written.
type packer struct {
	buf      []byte
	base     int            // offset of the message start in buf
	names    map[string]int // name suffix key -> offset from base
	added    []string       // keys added since mark, for rollback
	compress bool
}

func newPacker(buf []byte) *packer {
	return &packer{buf: buf, base: len(buf), names: map[string]int{}, compress: true}
}

func (p *packer) u16(v uint16) { p.buf = binary.BigEndian.AppendUint16(p.buf, v) }
func (p *packer) u32(v uint32) { p.buf = binary.BigEndian.AppendUint32(p.buf, v) }

// name writes n, ending with a pointer to the longest suffix written before.
func (p *packer) name(n Name) error {
	if err := n.check(); err != nil {
		return err
	}
	for i := range n {
		suffix := n[i:]
		k := suffix.key()
		if off, ok := p.names[k]; ok && p.compress {
			p.u16(0xC000 | uint16(off))
			return nil
		}
		if off := len(p.buf) - p.base; off <= 0x3FFF {
			p.names[k] = off
			p.added = append(p.added, k)
		}
		p.buf = append(p.buf, byte(len(n[i])))
		p.buf = append(p.buf, n[i]...)
	}
	p.buf = append(p.buf, 0)
	return nil
}

func (p *packer) question(q Question) error {
	if err := p.name(q.Name); err != nil {
		return err
	}
	cls := q.Class
	if q.Unicast {
		cls |= classTop
	}
	p.u16(q.Type)
	p.u16(cls)
	return nil
}

func (p *packer) record(r Record) error {
	if err := p.name(r.Name); err != nil {
		return err
	}
	cls := r.Class
	if r.CacheFlush {
		cls |= classTop
	}
	p.u16(r.Data.Type())
	p.u16(cls)
	p.u32(r.TTL)
	lenAt := len(p.buf)
	p.u16(0)
	if err := r.Data.pack(p); err != nil {
		return err
	}
	n := len(p.buf) - lenAt - 2
	if n > 0xFFFF {
		return errRData
	}
	binary.BigEndian.PutUint16(p.buf[lenAt:], uint16(n))
	return nil
}

// mark and rollback undo a partly written entry.
type mark struct{ n, added int }

func (p *packer) mark() mark { return mark{len(p.buf), len(p.added)} }

func (p *packer) rollback(m mark) {
	for _, k := range p.added[m.added:] {
		delete(p.names, k)
	}
	p.added = p.added[:m.added]
	p.buf = p.buf[:m.n]
}

// Pack encodes m with name compression.
func (m *Message) Pack() ([]byte, error) {
	b, _, err := m.pack(0)
	return b, err
}

// pack encodes m within limit bytes (0: none), dropping additional records that
// do not fit; it fails when the other sections do not fit. It returns how many
// additionals were written.
func (m *Message) pack(limit int) ([]byte, int, error) {
	p := newPacker(make([]byte, 0, 512))
	p.buf = append(p.buf, make([]byte, headerLen)...)
	var flags uint16
	if m.Response {
		flags |= flagResponse
	}
	if m.Authoritative {
		flags |= flagAA
	}
	if m.Truncated {
		flags |= flagTC
	}
	binary.BigEndian.PutUint16(p.buf, m.ID)
	binary.BigEndian.PutUint16(p.buf[2:], flags)
	if len(m.Questions) > 0xFFFF || len(m.Answers) > 0xFFFF || len(m.Authorities) > 0xFFFF {
		return nil, 0, errTooLarge
	}
	for _, q := range m.Questions {
		if err := p.question(q); err != nil {
			return nil, 0, err
		}
	}
	for _, sec := range [][]Record{m.Answers, m.Authorities} {
		for _, r := range sec {
			if err := p.record(r); err != nil {
				return nil, 0, err
			}
		}
	}
	if limit > 0 && len(p.buf) > limit {
		return nil, 0, errTooLarge
	}
	added := 0
	for _, r := range m.Additionals {
		mk := p.mark()
		if err := p.record(r); err != nil {
			return nil, 0, err
		}
		if (limit > 0 && len(p.buf) > limit) || added == 0xFFFF {
			p.rollback(mk)
			continue
		}
		added++
	}
	binary.BigEndian.PutUint16(p.buf[4:], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(p.buf[6:], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(p.buf[8:], uint16(len(m.Authorities)))
	binary.BigEndian.PutUint16(p.buf[10:], uint16(added))
	return p.buf, added, nil
}
