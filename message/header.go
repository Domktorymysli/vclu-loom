package message

import (
	"encoding/binary"
	"math"
)

// SessionType is the Session Type subfield of the Security Flags (4.4.1.3).
type SessionType uint8

// Session types; 2 and 3 are reserved.
const (
	UnicastSession SessionType = 0
	GroupSession   SessionType = 1
)

// Message Flags (4.4.1.1) and Security Flags (4.4.1.3) bits.
const (
	flagS        = 0x04
	dsizMask     = 0x03
	dsizNone     = 0
	dsizNode     = 1
	dsizGroup    = 2
	secP         = 0x80
	secC         = 0x40
	secMX        = 0x20
	secTypeMask  = 0x03
	fixedSize    = 8 // flags, session ID, security flags, counter
	nodeIDSize   = 8
	groupIDSize  = 2
	versionShift = 4
)

// Header is the message header of spec 4.4 (Table 8). The Message Flags are
// derived from the optional fields; reserved bits are written as zero and
// ignored on reception.
type Header struct {
	SessionID      uint16
	SessionType    SessionType
	Privacy        bool // P flag
	Control        bool // C flag
	MessageCounter uint32

	Source       uint64
	HasSource    bool
	DestNode     uint64
	HasDestNode  bool
	DestGroup    uint16
	HasDestGroup bool

	// Extensions is the Message Extensions payload (4.4.1.7); nil clears the MX flag.
	Extensions []byte
}

// Unsecured reports whether the header names the Unsecured Session (4.4.1.3).
func (h *Header) Unsecured() bool { return h.SessionType == UnicastSession && h.SessionID == 0 }

// MICSize is the length of the Message Integrity Check that follows the payload (4.4.2.1).
func (h *Header) MICSize() int {
	if h.Unsecured() {
		return 0
	}
	return 16
}

// SecurityFlags returns the Security Flags octet as encoded.
func (h *Header) SecurityFlags() byte {
	f := byte(h.SessionType) & secTypeMask
	if h.Privacy {
		f |= secP
	}
	if h.Control {
		f |= secC
	}
	if h.Extensions != nil {
		f |= secMX
	}
	return f
}

func (h *Header) messageFlags() byte {
	var f byte
	if h.HasSource {
		f |= flagS
	}
	switch {
	case h.HasDestNode:
		f |= dsizNode
	case h.HasDestGroup:
		f |= dsizGroup
	}
	return f
}

// Size is the encoded length of the header, Message Extensions included.
func (h *Header) Size() int {
	n := fixedSize
	if h.HasSource {
		n += nodeIDSize
	}
	if h.HasDestNode {
		n += nodeIDSize
	} else if h.HasDestGroup {
		n += groupIDSize
	}
	if h.Extensions != nil {
		n += 2 + len(h.Extensions)
	}
	return n
}

func (h *Header) valid() bool {
	if h.SessionType > GroupSession || (h.HasDestNode && h.HasDestGroup) || len(h.Extensions) > math.MaxUint16 {
		return false
	}
	// A Group ID destination only makes sense in a group session; a Node ID is
	// allowed in both (MCSP, 4.18.3).
	return !h.HasDestGroup || h.SessionType == GroupSession
}

// Append appends the encoded header to b.
func (h *Header) Append(b []byte) ([]byte, error) {
	if !h.valid() {
		return b, ErrMalformed
	}
	b = append(b, h.messageFlags())
	b = binary.LittleEndian.AppendUint16(b, h.SessionID)
	b = append(b, h.SecurityFlags())
	b = binary.LittleEndian.AppendUint32(b, h.MessageCounter)
	if h.HasSource {
		b = binary.LittleEndian.AppendUint64(b, h.Source)
	}
	if h.HasDestNode {
		b = binary.LittleEndian.AppendUint64(b, h.DestNode)
	} else if h.HasDestGroup {
		b = binary.LittleEndian.AppendUint16(b, h.DestGroup)
	}
	if h.Extensions != nil {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(h.Extensions)))
		b = append(b, h.Extensions...)
	}
	return b, nil
}

// DecodeHeader decodes the message header at the start of b and returns it
// with its length; b[n:] is the (possibly encrypted) message payload.
// Extensions alias b.
func DecodeHeader(b []byte) (h Header, n int, err error) {
	if len(b) < fixedSize {
		return h, 0, ErrMalformed
	}
	flags, sec := b[0], b[3]
	if flags>>versionShift != 0 {
		return h, 0, ErrVersion
	}
	h.SessionID = binary.LittleEndian.Uint16(b[1:])
	h.SessionType = SessionType(sec & secTypeMask)
	h.Privacy = sec&secP != 0
	h.Control = sec&secC != 0
	h.MessageCounter = binary.LittleEndian.Uint32(b[4:])
	if h.SessionType > GroupSession {
		return h, 0, ErrMalformed
	}
	n = fixedSize
	if flags&flagS != 0 {
		if len(b) < n+nodeIDSize {
			return h, 0, ErrMalformed
		}
		h.Source, h.HasSource = binary.LittleEndian.Uint64(b[n:]), true
		n += nodeIDSize
	}
	switch flags & dsizMask {
	case dsizNode:
		if len(b) < n+nodeIDSize {
			return h, 0, ErrMalformed
		}
		h.DestNode, h.HasDestNode = binary.LittleEndian.Uint64(b[n:]), true
		n += nodeIDSize
	case dsizGroup:
		if h.SessionType != GroupSession || len(b) < n+groupIDSize {
			return h, 0, ErrMalformed
		}
		h.DestGroup, h.HasDestGroup = binary.LittleEndian.Uint16(b[n:]), true
		n += groupIDSize
	case 3:
		return h, 0, ErrMalformed
	}
	if sec&secMX != 0 {
		if len(b) < n+2 {
			return h, 0, ErrMalformed
		}
		l := int(binary.LittleEndian.Uint16(b[n:]))
		n += 2
		if len(b) < n+l {
			return h, 0, ErrMalformed
		}
		h.Extensions = b[n : n+l : n+l]
		n += l
	}
	return h, n, nil
}
