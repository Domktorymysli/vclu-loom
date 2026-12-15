package message

import (
	"encoding/binary"
	"math"
)

// ProtocolID is a protocol namespaced by its vendor (4.4.3.4, 4.4.3.5).
type ProtocolID struct {
	Vendor uint16
	ID     uint16
}

// Protocol IDs for the Matter Standard Vendor ID (Table 14).
var (
	ProtocolSecureChannel    = ProtocolID{0, 0x0000}
	ProtocolInteractionModel = ProtocolID{0, 0x0001}
	ProtocolBDX              = ProtocolID{0, 0x0002}
	ProtocolUDC              = ProtocolID{0, 0x0003}
	ProtocolForTesting       = ProtocolID{0, 0x0004}
)

// OpStandaloneAck is the MRP Standalone Acknowledgement opcode of the Secure Channel protocol (Table 18, 4.12.7.1).
const OpStandaloneAck = 0x10

// Exchange Flags bits (4.4.3.1).
const (
	exI  = 0x01
	exA  = 0x02
	exR  = 0x04
	exSX = 0x08
	exV  = 0x10

	protocolFixedSize = 6
)

// ProtocolHeader is the protocol header that starts the message payload (Table 9).
// The V and SX flags are derived from Protocol.Vendor and SecuredExtensions.
type ProtocolHeader struct {
	Initiator  bool // I flag
	Ack        bool // A flag; AckCounter is valid
	Reliable   bool // R flag
	Opcode     uint8
	ExchangeID uint16
	Protocol   ProtocolID
	AckCounter uint32

	// SecuredExtensions is the Secured Extensions payload (4.4.3.7); nil clears the SX flag.
	SecuredExtensions []byte
}

// IsStandaloneAck reports whether this is an MRP Standalone Acknowledgement (4.12.7.1).
func (p *ProtocolHeader) IsStandaloneAck() bool {
	return p.Protocol == ProtocolSecureChannel && p.Opcode == OpStandaloneAck
}

func (p *ProtocolHeader) flags() byte {
	var f byte
	if p.Initiator {
		f |= exI
	}
	if p.Ack {
		f |= exA
	}
	if p.Reliable {
		f |= exR
	}
	if p.SecuredExtensions != nil {
		f |= exSX
	}
	if p.Protocol.Vendor != 0 {
		f |= exV
	}
	return f
}

// Size is the encoded length of the protocol header.
func (p *ProtocolHeader) Size() int {
	n := protocolFixedSize
	if p.Protocol.Vendor != 0 {
		n += 2
	}
	if p.Ack {
		n += 4
	}
	if p.SecuredExtensions != nil {
		n += 2 + len(p.SecuredExtensions)
	}
	return n
}

// Append appends the encoded protocol header to b.
func (p *ProtocolHeader) Append(b []byte) ([]byte, error) {
	if len(p.SecuredExtensions) > math.MaxUint16 {
		return b, ErrMalformed
	}
	b = append(b, p.flags(), p.Opcode)
	b = binary.LittleEndian.AppendUint16(b, p.ExchangeID)
	if p.Protocol.Vendor != 0 {
		b = binary.LittleEndian.AppendUint16(b, p.Protocol.Vendor)
	}
	b = binary.LittleEndian.AppendUint16(b, p.Protocol.ID)
	if p.Ack {
		b = binary.LittleEndian.AppendUint32(b, p.AckCounter)
	}
	if p.SecuredExtensions != nil {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(p.SecuredExtensions)))
		b = append(b, p.SecuredExtensions...)
	}
	return b, nil
}

// DecodeProtocolHeader decodes the protocol header at the start of a decrypted
// payload and returns it with its length; b[n:] is the application payload.
// SecuredExtensions alias b.
func DecodeProtocolHeader(b []byte) (p ProtocolHeader, n int, err error) {
	if len(b) < 4 {
		return p, 0, ErrMalformed
	}
	f := b[0]
	p.Initiator, p.Ack, p.Reliable = f&exI != 0, f&exA != 0, f&exR != 0
	p.Opcode = b[1]
	p.ExchangeID = binary.LittleEndian.Uint16(b[2:])
	n = 4
	if f&exV != 0 {
		if len(b) < n+2 {
			return p, 0, ErrMalformed
		}
		p.Protocol.Vendor = binary.LittleEndian.Uint16(b[n:])
		n += 2
	}
	if len(b) < n+2 {
		return p, 0, ErrMalformed
	}
	p.Protocol.ID = binary.LittleEndian.Uint16(b[n:])
	n += 2
	if p.Ack {
		if len(b) < n+4 {
			return p, 0, ErrMalformed
		}
		p.AckCounter = binary.LittleEndian.Uint32(b[n:])
		n += 4
	}
	if f&exSX != 0 {
		if len(b) < n+2 {
			return p, 0, ErrMalformed
		}
		l := int(binary.LittleEndian.Uint16(b[n:]))
		n += 2
		if len(b) < n+l {
			return p, 0, ErrMalformed
		}
		p.SecuredExtensions = b[n : n+l : n+l]
		n += l
	}
	return p, n, nil
}
