package securechannel

import (
	"errors"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// RandomSize is the length of InitiatorRandom and ResponderRandom (4.14.1.2).
const RandomSize = 32

// PBKDF salt lengths of Crypto_PBKDFParameterSet (3.9).
const (
	MinSaltSize = 16
	MaxSaltSize = 32
)

// PBKDFParamRequest is pbkdfparamreq-struct (4.14.1.2).
type PBKDFParamRequest struct {
	InitiatorRandom    []byte
	InitiatorSessionID uint16
	PasscodeID         uint16
	HasPBKDFParameters bool
	SessionParams      dm.Optional[SessionParameters] // initiatorSessionParams
}

// PBKDFParameters is Crypto_PBKDFParameterSet (3.9).
type PBKDFParameters struct {
	Iterations uint32
	Salt       []byte
}

// PBKDFParamResponse is pbkdfparamresp-struct (4.14.1.2). PBKDFParameters is
// absent when the request had HasPBKDFParameters set.
type PBKDFParamResponse struct {
	InitiatorRandom    []byte
	ResponderRandom    []byte
	ResponderSessionID uint16
	PBKDFParameters    dm.Optional[PBKDFParameters]
	SessionParams      dm.Optional[SessionParameters] // responderSessionParams
}

// Pake1 is pake-1-struct, Pake2 pake-2-struct, Pake3 pake-3-struct (4.14.1.2).
type (
	Pake1 struct{ PA []byte }
	Pake2 struct{ PB, CB []byte }
	Pake3 struct{ CA []byte }
)

var errMissing = errors.New("securechannel: mandatory field missing")

// Encode writes the request as an anonymous structure.
func (m *PBKDFParamRequest) Encode() ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.InitiatorRandom)
	w.Uint(tlv.Context(2), uint64(m.InitiatorSessionID))
	w.Uint(tlv.Context(3), uint64(m.PasscodeID))
	w.Bool(tlv.Context(4), m.HasPBKDFParameters)
	if p, ok := m.SessionParams.Get(); ok {
		p.write(w, tlv.Context(5))
	}
	w.End()
	return w.Bytes()
}

// DecodePBKDFParamRequest decodes and checks a PBKDFParamRequest payload.
func DecodePBKDFParamRequest(b []byte) (PBKDFParamRequest, error) {
	var m PBKDFParamRequest
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			m.InitiatorRandom, err = getBytes(r, RandomSize, RandomSize)
		case 2:
			m.InitiatorSessionID, err = dm.GetUint[uint16](r, 16, false)
		case 3:
			m.PasscodeID, err = dm.GetUint[uint16](r, 16, false)
		case 4:
			m.HasPBKDFParameters, err = r.Bool()
		case 5:
			var p SessionParameters
			p, err = readSessionParameters(r)
			m.SessionParams = dm.Some(p)
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	if err == nil && seen&0b11110 != 0b11110 {
		err = errMissing
	}
	return m, err
}

// Encode writes the response as an anonymous structure.
func (m *PBKDFParamResponse) Encode() ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.InitiatorRandom)
	w.OctetString(tlv.Context(2), m.ResponderRandom)
	w.Uint(tlv.Context(3), uint64(m.ResponderSessionID))
	if p, ok := m.PBKDFParameters.Get(); ok {
		w.StartStruct(tlv.Context(4))
		w.Uint(tlv.Context(1), uint64(p.Iterations))
		w.OctetString(tlv.Context(2), p.Salt)
		w.End()
	}
	if p, ok := m.SessionParams.Get(); ok {
		p.write(w, tlv.Context(5))
	}
	w.End()
	return w.Bytes()
}

// DecodePBKDFParamResponse decodes and checks a PBKDFParamResponse payload.
func DecodePBKDFParamResponse(b []byte) (PBKDFParamResponse, error) {
	var m PBKDFParamResponse
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			m.InitiatorRandom, err = getBytes(r, RandomSize, RandomSize)
		case 2:
			m.ResponderRandom, err = getBytes(r, RandomSize, RandomSize)
		case 3:
			m.ResponderSessionID, err = dm.GetUint[uint16](r, 16, false)
		case 4:
			var p PBKDFParameters
			p, err = readPBKDFParameters(r)
			m.PBKDFParameters = dm.Some(p)
		case 5:
			var p SessionParameters
			p, err = readSessionParameters(r)
			m.SessionParams = dm.Some(p)
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	if err == nil && seen&0b1110 != 0b1110 {
		err = errMissing
	}
	return m, err
}

func readPBKDFParameters(r *tlv.Reader) (PBKDFParameters, error) {
	var p PBKDFParameters
	seen := 0
	err := readStruct(r, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			p.Iterations, err = dm.GetUint[uint32](r, 32, false)
		case 2:
			p.Salt, err = getBytes(r, MinSaltSize, MaxSaltSize)
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	if err == nil && seen != 0b110 {
		err = errMissing
	}
	return p, err
}

// encodeOctets writes a structure of octet strings tagged 1, 2, ...
func encodeOctets(fields ...[]byte) ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	for i, f := range fields {
		w.OctetString(tlv.Context(uint8(i+1)), f)
	}
	w.End()
	return w.Bytes()
}

// decodeOctets reads a structure whose tags 1..len(sizes) are octet strings of the given sizes.
func decodeOctets(b []byte, sizes ...int) ([][]byte, error) {
	out := make([][]byte, len(sizes))
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		if tag < 1 || int(tag) > len(sizes) {
			return errSkip
		}
		out[tag-1], err = getBytes(r, sizes[tag-1], sizes[tag-1])
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, f := range out {
		if f == nil {
			return nil, errMissing
		}
	}
	return out, nil
}

// Encode writes Pake1.
func (m *Pake1) Encode() ([]byte, error) { return encodeOctets(m.PA) }

// DecodePake1 decodes Pake1: pA is CRYPTO_PUBLIC_KEY_SIZE_BYTES.
func DecodePake1(b []byte) (Pake1, error) {
	f, err := decodeOctets(b, mcrypto.PublicKeySize)
	if err != nil {
		return Pake1{}, err
	}
	return Pake1{PA: f[0]}, nil
}

// Encode writes Pake2.
func (m *Pake2) Encode() ([]byte, error) { return encodeOctets(m.PB, m.CB) }

// DecodePake2 decodes Pake2: pB a public key, cB CRYPTO_HASH_LEN_BYTES.
func DecodePake2(b []byte) (Pake2, error) {
	f, err := decodeOctets(b, mcrypto.PublicKeySize, mcrypto.HashSize)
	if err != nil {
		return Pake2{}, err
	}
	return Pake2{PB: f[0], CB: f[1]}, nil
}

// Encode writes Pake3.
func (m *Pake3) Encode() ([]byte, error) { return encodeOctets(m.CA) }

// DecodePake3 decodes Pake3: cA is CRYPTO_HASH_LEN_BYTES.
func DecodePake3(b []byte) (Pake3, error) {
	f, err := decodeOctets(b, mcrypto.HashSize)
	if err != nil {
		return Pake3{}, err
	}
	return Pake3{CA: f[0]}, nil
}
